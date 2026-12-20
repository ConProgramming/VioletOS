# Violet Agent protocol

The phone's agent ([apps/open/agent](../apps/open/agent)) and the Mac companion ([companion/mac](../companion/mac)) meet through a relay, the **Chariot** ([tools/chariot-relay](../tools/chariot-relay)). Both make outbound connections; neither needs to reach the other's network. The relay pairs two connections and forwards their messages. It never sees keys or plaintext. Once a session is up the two try to open a **direct path** over UDP (below) and move their records to it, keeping the relay connection as the fallback.

## Relay

`GET /v1/pipe/ROOM?role=phone|mac` with a WebSocket upgrade (RFC 6455), over HTTPS on a Chariot or plain HTTP on a local network. `ROOM` is 32 hex digits. A room holds one connection per role; a newer connection for a role replaces the older one.

- Binary messages are forwarded to the other role as they are, or dropped if it is not connected.
- The relay sends a text message `{"peer":"up"}` to both sides when the second one connects, and `{"peer":"down"}` to the one left when the other goes.
- Both sides ping every 20 s; the relay closes a connection silent for 60 s.
- `GET /health` answers `ok` and counts rooms, connections and forwarded messages.

**Plain HTTP.** A Chariot's proxy refuses WebSocket upgrades (403) and ends any request after about 12 s, so both ends fall back to polling when the upgrade is refused: `POST /v1/send/ROOM?role=R&id=ID` carries messages up and `GET /v1/recv/ROOM?role=R&id=ID` brings them down, held by the relay for up to 8 s. Each message in a body is a kind byte (1 text, 2 binary), a 4-byte big-endian length and the bytes. `ID` is random per connection: a new one is a new connection (and a `peer up`), and one that stops polling for 45 s is gone. One upload is out at a time on each end, carrying what queued meanwhile (the phone waits 20 ms more for company); both ends simply ask again after a 5xx from the proxy.

## Identities and pairing

Each side has a long-term Ed25519 key. The phone keeps its seed and the paired Mac's public key in `/data/agent`; the Mac keeps its seed and the paired phones in the Keychain.

An unpaired phone shows a QR code holding

```
violet-agent:1?r=RELAY_URL&k=PHONE_KEY&s=SECRET&n=NAME
```

with base64url keys (no padding): `k` is the phone's Ed25519 public key and `s` a fresh 32-byte secret, used once. Both sides join the pairing room `hex(SHA-256("violet-agent pair" || s))[0..32]`. After a handshake in which the Mac proves it knows `s` and the phone's key matches `k`, the phone stores the Mac's key, forgets `s` and shows no code, and both move to the session room `hex(SHA-256("violet-agent room" || phone_key || mac_key))[0..32]`. From then on they meet there whenever both are online, from any network.

**The other way round.** The Mac can show the code instead (**Pair a phone…** › *Show this Mac's code*) and the phone read it with its rear camera (**Scan the Mac's code**: `/dev/violet/camera`, each frame in grey and decoded by `rqrr`). Same format, roles reversed, plus `o=m`:

```
violet-agent:1?r=RELAY_URL&k=MAC_KEY&s=SECRET&n=NAME&o=m
```

Values are percent-encoded. Both join the pairing room of `s` on the code's relay. The phone's HELLO carries the proof (the side that read the code proves it knows `s`); the Mac accepts any phone key with a valid proof, and the phone accepts only a Mac HELLO signed by `k`. The phone keeps the code's relay with the Mac's key and meets it there afterwards (the shared setting `relay` still overrides).

Unpairing on either side deletes the other's key and sends `{"t":"unpair"}` if connected. A Mac whose key the phone no longer holds cannot complete a handshake.

## Handshake

The phone leads. On `{"peer":"up"}`, and every 4 s while it has no session, it makes a new X25519 key and sends a HELLO. The Mac answers every phone HELLO with its own, naming the key it answers, and takes that session; the phone completes only with the answer to its latest offer, so crossed reconnects cannot leave the two with different keys. HELLO (binary):

| Bytes | |
| --- | --- |
| 1 | `0x01` |
| 1 | role: `p` (phone) or `m` (Mac) |
| 1 | mode: 0 session, 1 pairing |
| 32 | Ed25519 public key |
| 32 | X25519 ephemeral public key |
| 64 | Ed25519 signature of `"violet-agent hello v1" || role || mode || room (16 bytes) || ed || x || answer` |
| 32 | answer: the phone's X25519 key this Mac HELLO answers (zeros in the phone's) |
| 32 | pairing only, from the side that read the code (the Mac for the phone's code, the phone for the Mac's): HMAC-SHA256(s, `"violet-agent pair" || ed || x`) |

Keys: `HKDF-SHA256(salt = room, ikm = X25519(shared), info = "violet-agent v1" || phone_ed || mac_ed || phone_x || mac_x)`, 64 bytes: the phone-to-Mac key, then the Mac-to-phone key.

## Records

After the handshake every message is `0x02 || counter (8 bytes, big-endian) || ChaCha20-Poly1305(key, nonce = 0x00000000 || counter, plaintext)`. Counters start at 1 for each direction and key. Each counter is accepted once: one higher than any seen, or one of the 64 below the highest not seen yet (records cross when the path changes between the relay and the direct path); anything else is dropped.

A plaintext is a kind byte and a body:

| Kind | Direction | Body |
| --- | --- | --- |
| `0x10` | both | a JSON object (below) |
| `0x20` | phone → Mac | microphone: 16 kHz s16le mono |
| `0x22` | phone → Mac | microphone: 16 kHz G.711 µ-law (what the phone sends) |
| `0x23` | phone → Mac | silence: a sample count (u32 LE) the phone did not send |
| `0x21` | Mac → phone | speech: segment id (u32 LE), then 24 kHz s16le mono (one piece) |
| `0x24` | Mac → phone | speech as `0x21`, but G.711 µ-law samples (half the bytes); only to a phone whose hello has `"speech_mulaw": true` |
| `0x30` | Mac → phone | app install data: offset (u32 LE), then bytes |
| `0x33` | Mac → device | Locomo MP3 data: offset (u32 LE), then bytes |
| `0x34` | Mac → phone | a piece of a whole system: offset (u32 LE), then bytes |
| `0x40` | phone → Mac | an image for an app's `llm` request: request id (u32 LE), image index (u8), offset (u32 LE), then up to 12 KB |
| `0x41` | phone → Mac | Phone Twin `twin_fetch` binary chunk: request id (u32 LE), offset (u32 LE), then up to 12 KB |

**Microphone.** The phone's uplink through a relay cannot carry 32 KB/s, and silence needs none: a noise gate sends µ-law around speech (320 ms before it, 600 ms after) and a count of silent samples every 200 ms otherwise, so the Mac's endpointing, which counts samples, still sees time pass. While a reply plays on the loudspeaker, and for up to about a second after, a chunk no louder than twice the learned echo of that playback goes as a silence count, never as audio, and a louder chunk is sent once a second one confirms it. The echo level is learned per volume step; with headphones there is no echo and no such check.

**Speech.** The phone plays streamed 24 kHz TTS segments and obeys player controls. Mac → phone `{"t":"audio","ctl":{"type":"duck","gain":0.25}}` (and `unduck`, `pause`, `resume`, `stop`); phone → Mac `{"t":"audio_report","msg":{"type":"played","seg":N,"samples":S,"done":B}}` every 100 ms for the piece playing (samples within that piece, 24 kHz) and when it ends, and `{"type":"stopped","seg":N,"samples":S}` after a stop. What still leaks from the loudspeaker into the microphone the Mac sorts out itself, with no message for it. A transcript that began while her reply was audible on the phone is dropped when it is a run of what Violet said then (a word or two garbled), and one that began within 0.8 s after it only when it is three or more of the reply's last words, so a short answer to her question always counts. Speech that begins in either span ducks and pauses the reply once it holds words that are not hers, or after 1 s with no transcript.

JSON messages carry `"t"`:

- phone → Mac (and `llm`, `llm_cancel`: Apps and the model): `hello` (name, version, `listening`, `python`: whether `/bin/python3` is there), `stop` (the user tapped to interrupt), `audio_report`, `installed` (`name`, `ok`, `error`, `ms`), `apps` (`apps`: `name`, `title`, `bytes` stored; `free` bytes; `python`), `uninstalled` (`name`, `ok`, `error`), `phone_result` (`id`, `result`), `opened` (`name`), `unpair`, `direct` (below).
- Mac → phone: `direct` (below), `hello` (`name`: the Mac's, `agent_name`: what the user calls the agent, "Violet" by default), `state` (`thinking`, `speaking`, `listening`, `building`), `transcript` (`who`: `user` or `agent`, `text`, `final`), `audio`, `say_stop`, `install` (`name`, `title`, `size` on the wire, `bytes` and `sha256` of the program, `encoding`: `deflate` or `none`), `install_end`, `apps` (list them), `uninstall` (`name`), `phone` (`id`, `action`: `screenshot`, `gesture` with `points` in display pixels, `open_app`, `home` or `list_apps`, `args`: phone vision control, apps/open/agent/src/control.rs), `open` (`name`), `unpair`.

An install arrives (raw DEFLATE when `encoding` says so), is inflated and checked against its length and SHA-256, written to `/apps/NAME` (a deflated program as `VZ1`, its length and the DEFLATE, which the Open Runtime keeps compressed and runs inflated), and then the agent asks the Open Runtime (`install NAME TITLE` in `/dev/violet/sys`) to keep it on disk. Only an authenticated session can deliver one, so the phone accepts installs only from its paired Mac.

The program may end with its manifest (`caps: ...` lines, their length as u16 LE, then `VMF1`, so a Python app still starts with `#!`; [tools/agent_build.py](../tools/agent_build.py) writes it from the app's `manifest.txt`). The Open Runtime keeps it with the program and runs the program without it ([runtime/open/policy.rs](../runtime/open/policy.rs)): an installed app may hold `net`, `audio-out`, `mic`, `camera` and `hci`, and the user is asked before its first use of `net`, `mic` or `camera`. Without one the app gets only its own `/data`, the screen and touch. The agent writes the program to `/apps/.agent-install`, which only a built-in app with `system` may write.

A Python app is a `#!/bin/python3` script installed the same way. The handset image has no Python, so before the first one the Mac installs the package `python` ([tools/build_python_package.py](../tools/build_python_package.py)): data starting with `VGZ1` that the Open Runtime unpacks into `/bin` and `/lib` at every start rather than keeping as `/apps/python`. The phone's next `hello` says `python: true`.

The Agent also checks installed scripts on connection and after a catalog change. If Python is missing, it sends `ensure_python`. The Mac uses the phone's `hello.arch` (`aarch32` or `aarch64`) to select the package and answers with `store_python_result` carrying `ok` and `restart`. Install messages can carry a `request` ID, which the phone echoes in `installed` so a delayed reply belongs to the right transfer.

**Locomo Music.** The Mac advertises the enabled plugin as `locomo: true` in `hello` and sends `locomo_available` with an `enabled` boolean when availability changes. The device sends `locomo_make` with a request UUID in `id` and generation options `station`, `length` (seconds, 0 for Auto, null for the Mac setting), `count`, and `overnight`. A request with a library track UUID in `track` fetches that song for playback. On reconnect, `resume: true` asks for the status or completed audio of the same request. The Mac responds with `locomo_status` (`id`, `message`, `done`), or `locomo_track` (`id`, `title`, `station`, `durationMs`, `size`, `sha256`), MP3 records, then `locomo_end` with the request ID. The device publishes the file to Music after checking its SHA-256.

The device sends `locomo_browse` with `request` (u32 correlation ID), `query`, `page` (zero-based), and `favorites`. The Mac answers with `locomo_library` containing the same `request`, up to eight `tracks` (`id`, `title`, `station`, `duration_ms`, `favorite`), and `more` for pagination. An optional `error` describes a failed browse request.

The device can send `locomo_control` with `control` set to `stop` for continuous generation or `disarm` for the overnight batch. The Mac reports the outcome in `locomo_control_status` with a `message`.

## Apps and the model

Phone apps can ask the model the Mac builds apps with: Codex when ChatGPT sign-in is set up there, otherwise the local Inkling server ([AppModel.swift](../companion/mac/VioletAgent/AppModel.swift)). Uses: filling in a meal's macronutrients from a description, saying what is in a photo, any short question.

**On the phone.** An app whose manifest has `caps: llm` (asked of the user once, like `net`) opens `/dev/violet/agent`. The Open Runtime connects it to the Agent's listener on loopback port 1000 (`loopback::AGENT_PORT`: below 1024, so only the Agent from the boot image may bind it, and not `serve: apps`, so no app can connect to it directly) and writes `violet-agent 1 APP\n` first, APP being the caller's name, so an app cannot ask as another ([sockets.rs](../runtime/open/sockets.rs) `agent_channel`). Frames both ways are a u32 LE length and bytes. The app sends a JSON request, `prompt`, optional `system`, `schema` (a JSON Schema object), `max_tokens` and `images` (`type`: `jpeg`, `png` or `rgb`; `width`, `height` for `rgb`; `bytes`), then a frame for each image. It reads JSON answers: `status` (`message`), then `done` (`text`, `json` when there was a schema, `model`) or `error` (`code`: `unavailable`, `offline`, `busy`, `denied`, `too_large`, `invalid`, `timeout` or `failed`; `message`). Closing the connection cancels. The SDKs wrap this: `violet.llm(prompt, images=..., schema=...)` in Python, `violet::agent::Ask` in Rust.

**The Agent** ([llm.rs](../apps/open/agent/src/llm.rs)) checks the request (at most 4 images, 4 MB each as sent, 1.5 MB in all after raw frames are scaled to 768 pixels on the longer side), allows each app two requests at once, and answers `offline` without a session and `unavailable` when the Mac's hello did not say `llm: true`. It gives up after 180 s.

**Between them:** phone → Mac `llm` (`id`, `app`, `prompt`, `system`, `schema`, `max_tokens`, `images` with their sizes), the images as `0x40` records, and `llm_cancel` (`id`); Mac → phone `llm_status` (`id`, `message`), `llm_result` (`id`, `ok`, `text`, `json`, `model`, or `code` and `error`), and `llm_available` (`enabled`) when the model comes or goes; the Mac's `hello` carries `llm`.

**The Mac** admits up to four requests per paired phone and twelve across the host, including the running request. It answers the oldest request with all its images ready and gives each attempt 150 s. Request IDs belong to the encrypted phone session. Disconnecting one phone cancels only its requests. Codex receives each question on an ephemeral thread with filesystem and network access denied to tools. The answer uses only the app's submitted text and images. With a schema the reply must parse and match it (type, properties, required, additionalProperties, items, enum, minimum, maximum); the model is asked once more, told what was wrong, and otherwise the app gets `invalid`. Codex is also given the schema as the turn's `outputSchema` when it is one strict structured output takes. The user can turn apps' access off in the Mac window (Codex, *Phone apps may ask this model*).

## Direct path

The relay is slow (the phone's uplink through a Chariot carries a few KB/s, each request goes through a proxy) and adds a round trip through the internet even when the phone and the Mac share a network. So after every handshake the two look for a direct UDP path ([direct.rs](../apps/open/agent/src/direct.rs), [Direct.swift](../companion/mac/VioletAgent/Direct.swift)); the Open Runtime gives apps UDP sockets for it ([runtime/open/sockets.rs](../runtime/open/sockets.rs), Radio's [sockets.c](../targets/moto-g-pure/ip/sockets.c)).

1. **Candidates.** Each side opens one UDP socket and asks STUN servers (RFC 5389 binding requests) for its public address and port: public ones by default (`stun.l.google.com:19302`, `stun.cloudflare.com:3478`), since a Chariot carries HTTPS only; the relay answers STUN itself when it runs with `--stun PORT` on a host that takes UDP. Candidates are those addresses plus each side's address on its own network.
2. **Exchange, inside the session.** The phone sends `{"t":"direct","key":HEX32,"cands":["ip:port",…]}` with a fresh random key; the Mac answers `{"t":"direct","cands":[…]}`. A failure on either side is `{"t":"direct","down":"why"}`.
3. **Punching.** Both send a PROBE to every candidate of the other's every 200 ms, the phone for 12 s and the Mac for 20 s (the phone starts only once the Mac's candidates reach it over the relay). A PROBE is answered with a PROBE_ACK to wherever it came from; a side's path is open when an answer to one of its probes arrives (or data does), at the address it came from. Sending outward first opens each side's NAT to the other; the same network or one full-cone NAT is enough, two symmetric NATs are not.
4. **Records.** With the path open, all records go over it instead of the relay, cut into fragments of up to 1200 bytes, delivered in order: each datagram carries a fragment number and a cumulative acknowledgement, up to 12 fragments are in flight, and the oldest unacknowledged are sent again after three round trips (150 ms to 1 s). The receiver keeps only the next fragment in order, so the Mac sends everything unacknowledged again at once (go back N), on the timer or on a bare acknowledgement that does not advance. The Mac holds bulk records (an app's `install`, its `0x30` pieces and `install_end`; a song's `locomo_track`, `0x33` pieces and `locomo_end`; a system's `0x34` pieces) unsealed and seals the next only when fewer than 12 fragments wait to go out, each piece about 14 KB, so speech, stops and replies pass a transfer instead of waiting behind it. A side pings every 1.5 s when idle and gives the path up after 8 s without a datagram; records not yet acknowledged then go through the relay (the replay window drops any that did arrive), and the phone tries again after 30 s, doubling to 10 minutes. The relay connection stays up all along: the handshake, the exchange and the fallback use it.

Datagram, every one tagged with the session's direct key:

| Bytes | |
| --- | --- |
| 1 | `V` |
| 1 | kind: 1 PROBE, 2 PROBE_ACK, 3 DATA, 4 ACK, 5 PING |
| 4 | DATA: fragment number from 1; PROBE and PROBE_ACK: the probe's random number |
| 4 | the next fragment number expected from the other side |
| 1 | DATA: 1 on a record's last fragment |
| n | DATA: the fragment of a sealed record (`0x02 …` or a HELLO) |
| 16 | HMAC-SHA256(key, everything before), first 16 bytes |

Records stay sealed with the session's keys; the tag only keeps others from injecting, acknowledging or probing on the path. STUN replies arrive on the same socket and are told apart by their first byte (0 or 1).

**Turning it off.** `@sys set stun off` on the phone (or `@sys set stun HOST:PORT` for another STUN server), `--no-direct` or `VIOLET_AGENT_STUN=off` on the Mac. In QEMU `VIOLET_NET_UDP=0` makes the host relay refuse UDP, as a network that blocks it would; `make test-agent` checks both: an install over the direct path, then a boot on which only the relay works.

## A system from the Mac

The Mac can build a whole system from its checkout, sign it as the phone's owner and install it over the link. The phone's `hello` says whether it can: `owner_os` 1 when its system asks the owner before it takes one, `system_version` (the version a build has to have) and `slot_sectors` (the room for it, in 512-byte sectors). `owner_try` 1 is there when it can also run a system for one start only, to be tried first.

| Message | Direction | Meaning |
| --- | --- | --- |
| `staged_offer` `{offer_id, kind: "os_full", title, mac_name, can_try}` | Mac → phone | The card on Home. `can_try` 1 offers *Try it first* beside *Install*; the Mac sends it only to a phone with `owner_try`, for a checkout whose `tools/owner_os.py source` says `"tries": true`. The key on its sheet (*Continue*, or with `can_try` *Install* or *Try it first*) answers with `accept_offer`, and only then does the Mac build. While the Mac has not sent the system, the phone repeats `accept_offer` at each session with `again: true`, which counts only for an offer the Mac has not heard an answer to. `try: 1` in `accept_offer` says that the owner chose to try it |
| `offer_status` `{offer_id, state: "building", pct, message}` | Mac → phone | The build's stages |
| `os_install` `{offer_id, title, mac_name, size, manifest}` | Mac → phone | The system is built: bytes 0 to 224 of its signed manifest as hex, and its size in bytes |
| `os_need` `{offer_id, offset, len}` | phone → Mac | Asks for a range, which comes as `0x34` records: at most 256 KiB at once on the direct path, 64 KiB through the relay |
| `os_cancel` `{offer_id}` | both | Called off |
| `offer_status` `{offer_id, state, pct, message}` | phone → Mac | `approving`, `installing`, `verifying`, `restart_ready`, `trying`, `installed`, `rolled_back`, `went_back` or `failed`. A failure's words are in `message` and in `error` |
| `os_ack` `{offer_id}` | Mac → phone | The Mac knows the result |

The phone takes `os_install` only for the offer its owner tapped. One that was not approved needs another tap. It writes the manifest, has the supervisor check it, and asks for no data before the owner has allowed it on Display's own prompt, which names the Mac and its key's code. A locked phone keeps the question until it is unlocked, for up to 10 minutes; once it is up, the owner has two minutes. The phone then writes the pieces in order into the boot slot that does not run, has Storage read them back, and makes that slot the next start.

Data that was not asked for is ignored. After 30 s without any, the phone asks for the same range again, three times, then fails. When the link is lost it keeps its place for 10 minutes: the same manifest in a new `os_install`, or just a new session, goes on from the last piece written without asking the owner again.

While a system is on its way, or waits for the restart, another `staged_offer` is answered with `failed` and is not kept. A system is also refused while an official update is downloading or waits for the restart.

**Trying it first.** The new system then has one start (`update ask try` on the phone), and any restart goes back to the one before unless the owner keeps it, on Home or in Settings > Updates. The phone says `trying` at each `hello` until then, which the Mac does not acknowledge, and answers every other `staged_offer` and `os_install` with `failed`; the Mac holds such offers back until the try ends. An ordinary `install` of an app is taken as always, and the app stays. Kept is `installed`. `went_back` is the planned end and no failure; a try that stopped before the phone found it healthy is `rolled_back`. A phone that cannot try a system fails such an accept and never installs it for good instead. Messages without these fields mean what they always did.

`installed`, `rolled_back` and `went_back` are sent only after the restart. Before it the Agent writes `/data/agent.os_install.json`; afterwards it compares the slot that runs, and says `installed` once that slot is no longer on trial. The record of a try also has `try`, and `tried` once it was healthy. It repeats the result at each `hello` until `os_ack`. A system that ran but was left for another before the Mac heard of it is reported as `rolled_back` as well. The file keeps a record for each boot slot, so a build that runs is still known as the Mac's after a newer one did not start.

## Chariot publishing over the paired link

The authenticated handset hello includes a public `publisher_workspace` when the signed Agent can read its station-provisioned `/data/.publish-key`. A missing key disables publishing. Provision a new phone-only entitlement through the station's handset adapter, before the phone is set up or with [USB access](../targets/moto-g-play-2024/README.md#usb-access) on. Existing paper and account-linked entitlements require a separate provisioning decision.

For each `publish` (including retirement) or `usage` operation, the companion hashes the exact UTF-8 JSON payload with SHA-256 and requests a 30-second gateway challenge. It sends `publisher_proof_request` with `id`, `workspace`, `operation`, `hash` and `challenge` over the encrypted link. The handset checks the workspace and returns `publisher_proof` with the same ID and a one-use HMAC. The gateway binds the proof to that one payload. Disconnecting invalidates pending requests. A request already submitted can finish. The companion stores app revision numbers by workspace and app key.

## Handset typed conversations

Peers advertise `typed_status: true` in `hello` for acknowledged handset typing. The phone also sends its persisted `conversation_id`, `reset_pending` and up to 64 unresolved `message_ids`. Each handset conversation uses a random 32-character hexadecimal identifier. Each typed request carries `t: typed`, `text`, `message_id` and `conversation_id`. The phone immediately displays and saves the user line. It retains up to 32 unsent requests and 12 displayed lines, and retries the first unacknowledged request every five seconds after an authenticated handshake with a capable Mac.

The Mac saves each request in that phone's private support directory before returning `typed_status` with matching identifiers and `status: accepted`. Acceptance means durably queued. The selected assistant receives queued requests in order when its runtime is ready. `status: error` includes an explanation and ends that request. A duplicate identifier with the same text replays its receipt and any completed reply. Reusing an identifier with different text is refused. Terminal replies and errors can be replayed for the identifiers the phone supplies after reconnect. A request interrupted after dispatch by a Mac restart returns an explicit error, so recovery does not execute an uncertain request again. Requests still durably queued can proceed after restart.

User and assistant `transcript` packets carry the conversation identifier and typed message identifier. `state` packets carry the current conversation identifier. The phone ignores other scopes and deduplicates each final user or assistant message by its identifier. Legacy phones keep the original typed route and receive a visible setup notice when the assistant is unavailable. A capable phone keeps the sent text in its outbox and displays an update notice when connected to a Mac without acknowledgement support.

`new_conversation` carries the new conversation identifier. The Mac persists the reset, invalidates the old worker and its callbacks, and returns `conversation_status` with the identifier and `status: accepted` or `status: error`. Repeated requests for the current identifier are idempotent. Retired identifiers cannot reopen an old conversation. The phone waits for the reset receipt before sending pending words in the new scope. A new chat from the Mac sends the same reset toward the phone. The next `hello` reconciles a lost Mac reset, while `reset_pending` preserves a new chat the phone started offline. Assistant and account choices remain those selected for that phone.

The Mac tags typed handset turns as `phone_text`. Violet and ChatGPT restore completed turns from that phone’s current conversation. Typed handset turns and their replies do not feed the voice journal. They cannot retrieve other conversations through automatic journal context or a journal tool call. Voice turns retain their existing journal behavior.

## Choosing the chat model on the phone

After a successful ChatGPT login, the companion asks each running device in the same Mac profile with stale sign-in state to check the account. An active build delays that check until it finishes. The update does not switch assistants or grant permission to send messages.

The Mac keeps the list of app builds for each phone and is the only one that changes it. A phone with `build_snapshot: 1` in its `hello` receives all of it as `{"t": "builds", "sequence": 12, "builds": [{"id": 178, "title": "Focus Timer", "stage": "building"}]}` after that `hello` and after every change. The list holds every build still going on (`queued`, `building`, `ready`, `installing`), however old, and the latest twelve outcomes (`installed`, `failed`, or `failed` with `stopped: true`). An empty list means that there are none. What the phone was last told of an ended build that has left a list stays on that build's card in the chat, until an empty list. The phone replaces its copy and answers `{"t": "builds_applied", "sequence": 12}` with the number of the list it now holds, also for one that came twice or late. Without that answer the Mac sends the list again after five seconds, then every thirty while the connection lasts. The numbers count up for as long as Violet Agent runs, and the phone starts over with each connection. While the Mac cannot read its saved builds it sends no list. It then tells single builds as `mission_build` with `partial: true`, which says nothing about the others.

The Mac tells and installs nothing before the phone's `hello`. If none comes within five seconds of connecting it sends `{"t": "hello_again"}`, and again every ten seconds. The phone answers with its `hello` and what goes with one ([A system from the Mac](#a-system-from-the-mac)). The Mac sends waiting offers after the first `hello` of a connection only.

The phone shows a build on Home only while it goes on. Twenty seconds after the connection is lost it says "Waiting for your Mac", until the next list. Builds are told apart by `id`, never by title. An `install` carries a `request` that the phone's `installed` repeats, so an answer that comes after the Mac stopped waiting still counts for that attempt and no other. Phones without `build_snapshot` receive one `mission_build` (`number`, `title`, `stage`) per build, the one that Home should show last. Pairing a phone again ends what an earlier pairing left unfinished. It can be retried on the Mac.

The paired Mac sends `chat_models` on connection, on a change, and in response to a refresh. It includes `selected` and three options with an ID, label, availability and setup reason. The IDs are `local` for Violet, `bro` for Bro and `codex` for ChatGPT. A revision identifies the available choices and selection. A sequence number orders snapshots within the authenticated session when relay and direct paths overlap.

The phone asks for confirmation before switching. It sends `select_chat_model` with the ID, current revision and a random 32-character hexadecimal `request_id`. The Mac checks the paired identity, configuration, revision and ongoing work on the affected devices. It saves a valid choice through the same profile picker as the Mac app. The reply is a fresh `chat_models` snapshot with the request ID and an error explanation if the change failed. A duplicate request returns the current selection without repeating the switch. The phone keeps the draft and waits for confirmation before sending. After a timeout it requests a fresh snapshot. Reconnect discards the previous session’s options.

The phone cannot initiate sign-in, install a provider, or grant cloud consent. Bro has its own history. Selecting ChatGPT can share the current conversation context with that service. A Mac without this protocol continues to handle chat but cannot change models from the phone.
