# App-owned operations

Apps may advertise named operations through `violet::app_api`. The request
and response are opaque bytes (up to 1,024 each on the paired Agent channel). The app defines the
contract and what data it exposes. Operations run on the app's event loop,
with its ordinary isolation and permissions. Apps should check their own
state and obtain any confirmation needed for sensitive effects.

```rust
violet::app_api::advertise(&["value", "clear"])?;
if event.kind == violet::device::APP_API {
    if let Some(request) = violet::app_api::take()? {
        // Match the advertised method and validate request.payload.
        // The app owns the operation and the response.
        request.respond(b"0")?;
    }
}
```

The Calculator demonstrates reading its current value and clearing it. It
refuses a request when an input gesture is in progress. The API is optional;
older systems return an error for the advertisement.

The authenticated paired Agent's existing phone channel accepts action
`app_api` with an `args` object. The normal phone response carries the result
inside its `result` field. For example, with Calculator in front:

| Args | Successful result |
| --- | --- |
| `{"verb":"discover"}` | `{"status":"ok","pid":7,"app":"calculator","methods":["value","clear"]}` |
| `{"verb":"call","pid":7,"method":"value","payload":"-"}` | `{"status":"ok","id":1}` |
| `{"verb":"result","id":1}` | `{"status":"ok","payload":"30"}` |
| `{"verb":"cancel","id":1}` | `{"status":"ok"}` |

The PID and request ID are examples. Use the returned IDs. An empty payload
is `-`; other payloads use hexadecimal. A result can report `pending`
until the app replies. Poll the existing request ID, without repeating a
possibly completed operation.

Only the live advertising foreground process receives requests. Runtime confirms the current foreground with Display at the request and reply
boundaries. It refuses calls while locked, off, covered, or quarantined. Registration and
requests end on process exit or exec; outstanding requests also end on
focus loss, agent disconnect, unpair, Preview reconnect/session rotation,
cancellation, or a ten-second timeout.
A request is taken at most once. Cancellation does not undo an effect that
the app has already completed. The developer QEMU SHM shell query supports
the same `app-api discover/call/result/cancel` commands independently of the
paired Agent. Preview accepts up to 208 request bytes in its bounded 484-byte
command slot; replies use the existing large-response transport and support up
to 1,024 bytes. The matching Mac Preview acknowledges large replies after
copying them out of the shared buffer. Each subsequent command waits at the
ring tail until the buffer is available, so a queued reply cannot overwrite
the one Preview is still reading. Runtime neither interprets the payload nor synthesizes input
or grants additional device permissions.
