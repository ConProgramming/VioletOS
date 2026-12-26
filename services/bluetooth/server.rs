//! The Bluetooth service's answers (proto.rs): the Open Runtime's requests
//! for its apps' /dev/violet/hci and /dev/violet/bluetooth, applied to the
//! HCI multiplexer (runtime/open/hcimux.rs, through hci.rs on the phone) and
//! the host (runtime/open/bluetooth.rs `Service` over services/bluetooth).
//! Pure: the hardware, the random generator and Display are behind `Board`,
//! so tests/integration builds this file unchanged over a fake controller.
//!
//! - Every request about a client names its owner and is refused (EBADF)
//!   unless that owner opened the client: one app's calls reach only its own.
//! - The pairing prompt is asked of Display from here (`Prompt`), on this
//!   service's own Display capability: Display decides whether it may show
//!   (not while the phone is locked, asleep, the passcode pad is up or no
//!   app is in front; later while a consent prompt is up) and hands the
//!   answer back to this service alone. Nothing the Open Runtime sends
//!   answers a pairing.
//! - The bond store (link keys and IRKs) lives here. It is read and written
//!   through the Open Runtime to the file bridge (services/files) (STORE_GIVE and
//!   STORE_TAKE, behind `Edge::load` and `Edge::store`), so it leaves only
//!   sealed (`Seal`: encrypted and authenticated with a key Storage derives
//!   from the device root key, which the Open Runtime never holds), and a
//!   store this phone's service did not seal, or one older than a store it
//!   saw since boot, is not loaded: the Open Runtime can neither read the
//!   keys nor plant a bond that skips the pairing prompt.
//! - A HID device's input goes back to the Open Runtime in TICK's answer,
//!   for the app in front (the Open Runtime drops it under system UI).
use super::bluetooth::{self, Edge, Sent, Service};
use super::mux::Refusal;
use super::proto::*;
use super::Message;
use crate::protocol::{BUSY, EXECUTE, OK, PROMPT_ALLOWED, PROMPT_REFUSED, PROMPT_UP, SCREEN_PROMPT, SCREEN_SYNC};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

/// What the service needs of the phone.
pub trait Board {
    /// A monotonic clock, in microseconds.
    fn now_us(&self) -> u64;
    /// The controller is on (hci.rs `up`).
    fn up(&self) -> bool;
    /// A multiplexer client (hci.rs `open`).
    fn open(&mut self, pid: u32, app: &[u8], system: bool) -> Option<u8>;
    fn close(&mut self, c: u8);
    /// The multiplexer's own pass (hci.rs `tick`).
    fn tick(&mut self);
    /// Clients the multiplexer has, the host's own place among them.
    fn clients(&self) -> usize;
    fn readable(&mut self, c: u8) -> bool;
    fn writable(&mut self, c: u8) -> bool;
    fn take(&mut self, c: u8, max: usize) -> Option<Vec<u8>>;
    fn send(&mut self, c: u8, p: &[u8]) -> Result<(), Refusal>;
    /// Random bytes from this process's own generator (false: none yet).
    fn random(&mut self, out: &mut [u8]) -> bool;
    /// A call on this service's Display capability.
    fn display(&mut self, m: Message) -> Message;
    /// The bond store's sealing key: Storage's, derived from the device
    /// root key, once /data is open (None before).
    fn seal_key(&self) -> Option<[u8; 32]>;
    /// The newest store generation this service sealed or took since boot
    /// (kept across a restart after a fault).
    fn generation(&mut self) -> &mut u32;
    /// A pairing prompt of this service's is up on Display (kept across a
    /// restart after a fault, so the next start takes it down).
    fn prompt_up(&mut self) -> &mut bool;
    /// After a fault (`after_fault`): the controller reset at once, the old
    /// multiplexer's state gone (hci.rs `restart`).
    fn restart(&mut self);
}

/// /dev/violet/hci clients (hcimux.rs CLIENTS), /dev/violet/bluetooth places (host.rs CLIENTS).
const HCI_PLACES: usize = super::mux::CLIENTS;
const BT_PLACES: usize = super::bluetooth::bt::host::CLIENTS as usize;
/// Log lines and HID events kept for the Open Runtime's next TICK.
const LOG_LIMIT: usize = 256;
const INPUT_LIMIT: usize = 64;
const LINE_MAX: usize = 1024;

/// The bond store's sealing (system/sentinel/seal.rs, under this label):
/// "g GENERATION" on a line, then the host's store (host.rs `save`).
pub const SEAL_LABEL: &str = "bluetooth bonds";

/// The store as the Open Runtime hands it, opened: Ok(None) for none yet
/// (an empty file), Err for one this key did not seal, a damaged one, or
/// one older than `floor`.
fn unseal(key: &[u8; 32], text: &[u8], floor: u32) -> Result<Option<(u32, Vec<u8>)>, ()> {
    if text.is_empty() {
        return Ok(None);
    }
    let text = core::str::from_utf8(text).map_err(|_| ())?;
    let mut plain = super::seal::Sealer::new(*key).open(SEAL_LABEL, text).ok_or(())?;
    let line = plain.iter().position(|&b| b == b'\n').ok_or(())?;
    let g = core::str::from_utf8(&plain[..line]).ok().and_then(|l| l.strip_prefix("g ")).and_then(|n| n.parse().ok()).ok_or(())?;
    if g < floor {
        return Err(());
    }
    Ok(Some((g, plain.split_off(line + 1))))
}
/// The host's store sealed as generation `g`.
pub fn seal(key: &[u8; 32], g: u32, store: &[u8]) -> Vec<u8> {
    let mut plain = alloc::format!("g {}\n", g).into_bytes();
    plain.extend_from_slice(store);
    super::seal::Sealer::new(*key).seal(SEAL_LABEL, &plain).into_bytes()
}

/// The bond store as it travels through the Open Runtime and the file bridge.
#[derive(Default)]
struct Store {
    /// What the Open Runtime gave (STORE_GIVE), until the host reads it.
    given: Option<Vec<u8>>,
    /// The host asked and nothing was given yet.
    wanted: bool,
    /// What the host wrote, until the Open Runtime takes it (STORE_TAKE).
    save: Option<Vec<u8>>,
}

fn keep(log: &mut VecDeque<String>, line: String) {
    if log.len() >= LOG_LIMIT {
        log.pop_front();
    }
    log.push_back(line);
}

/// The host's edge: the multiplexer, this process's random generator, the
/// store, the log.
struct Wire<'a, B: Board> {
    b: &'a mut B,
    store: &'a mut Store,
    log: &'a mut VecDeque<String>,
}
impl<B: Board> Edge for Wire<'_, B> {
    fn up(&self) -> bool {
        self.b.up()
    }
    fn open(&mut self) -> Option<u8> {
        // The host is a system client of the multiplexer, as pid 0 (no app has it).
        self.b.open(0, b"bluetooth", true)
    }
    fn close(&mut self, c: u8) {
        self.b.close(c);
    }
    fn send(&mut self, c: u8, p: &[u8]) -> Sent {
        match self.b.send(c, p) {
            Ok(()) => Sent::Taken,
            Err(Refusal::Full) => Sent::Full,
            Err(_) => Sent::Refused,
        }
    }
    fn take(&mut self, c: u8) -> Option<Vec<u8>> {
        self.b.take(c, 1100)
    }
    fn random(&mut self, out: &mut [u8]) -> bool {
        self.b.random(out)
    }
    fn load(&mut self) -> Option<Vec<u8>> {
        let got = self.store.given.take();
        self.store.wanted = got.is_none();
        got
    }
    fn store(&mut self, bytes: &[u8]) {
        // The host saves only after it read a store, which needs the key.
        let Some(key) = self.b.seal_key() else { return };
        let g = self.b.generation();
        *g = g.wrapping_add(1);
        let g = *g;
        self.store.save = Some(seal(&key, g, bytes));
    }
    fn log(&mut self, line: &str) {
        keep(self.log, String::from(line));
    }
}

/// The pairing prompt, asked of Display by this service.
#[derive(Default)]
pub struct Prompt {
    /// Up on Display: (link, the digits it shows).
    shown: Option<(u16, Option<u32>)>,
    /// Answered (a passkey's OK): not asked again for this link and digits.
    answered: Option<(u16, Option<u32>)>,
    /// Prompts Display showed, and answers it gave, since start.
    pub asked: u32,
    pub answers: u32,
}

impl Prompt {
    /// One pass: ask for the host's pairing, follow the one that is up, or
    /// withdraw one the host no longer asks for.
    fn step<B: Board>(&mut self, host: &mut bluetooth::bt::host::Host, b: &mut B, log: &mut VecDeque<String>) {
        let want = host.ask.as_ref().map(|a| (a.link, a.digits));
        if let Some(s) = self.shown {
            if want != Some(s) {
                // The pairing ended otherwise (SMP's timeout, the link went).
                self.shown = None;
                *b.prompt_up() = false;
                b.display(Message::new(EXECUTE, SCREEN_PROMPT, 0));
                return;
            }
            let r = b.display(Message::new(EXECUTE, SCREEN_SYNC, 0));
            match if r.op == OK { r.arg } else { 0 } {
                PROMPT_UP => {}
                state @ (PROMPT_ALLOWED | PROMPT_REFUSED) => {
                    let allow = state == PROMPT_ALLOWED;
                    self.shown = None;
                    *b.prompt_up() = false;
                    self.answered = Some(s);
                    self.answers = self.answers.wrapping_add(1);
                    host.answer(s.0, allow);
                    keep(log, String::from(if allow { "bluetooth: pairing confirmed on the trusted UI" } else { "bluetooth: pairing refused on the trusted UI" }));
                }
                _ => {
                    // Display took it down (the app left the front, the phone
                    // locked, the screen went off): no pairing without the user.
                    self.shown = None;
                    *b.prompt_up() = false;
                    host.answer(s.0, false);
                    keep(log, String::from("bluetooth: pairing prompt withdrawn by Display"));
                }
            }
            return;
        }
        let Some(a) = host.ask.clone() else {
            self.answered = None;
            return;
        };
        if self.answered == Some((a.link, a.digits)) {
            return;
        }
        let mut m = Message::new(EXECUTE, SCREEN_PROMPT, CAP_PAIR);
        m.put_text(&bluetooth::prompt_text(&a.name, a.method, a.digits));
        let r = b.display(m);
        if r.op == OK {
            self.shown = Some((a.link, a.digits));
            *b.prompt_up() = true;
            self.asked = self.asked.wrapping_add(1);
            keep(log, String::from("bluetooth: pairing prompt on the trusted UI"));
        } else if r.op != BUSY {
            // Locked, asleep, the passcode pad up or no app in front: refused at once.
            host.answer(a.link, false);
            keep(log, String::from("bluetooth: pairing refused: the trusted UI cannot ask now"));
        }
        // BUSY: a consent prompt is up; the pairing waits (at most SMP's 30 s).
    }
}

/// The developer's client over USB ("@sys bt LINE"), what it hears logged as "bt-usb: ...".
#[derive(Default)]
struct Usb {
    client: Option<u8>,
    /// Addresses whose advertising was logged already (a busy room
    /// advertises many times a second).
    heard: Vec<String>,
    /// "then LINE": lines for the next link that holds (its MTU exchange
    /// answered), "after LINE" for the next that finishes discovery; "$" is its number.
    then: Vec<String>,
    after: Vec<String>,
}

pub struct Server<B: Board> {
    pub b: B,
    pub svc: Service,
    /// The owner (pid) of each multiplexer client and host place opened for an app.
    hci: [Option<u32>; HCI_PLACES],
    bt: [Option<u32>; BT_PLACES],
    store: Store,
    log: VecDeque<String>,
    input: VecDeque<[u8; INPUT_BYTES]>,
    pub prompt: Prompt,
    usb: Usb,
    /// Requests answered and refused since start.
    pub served: u32,
    pub refused: u32,
}

/// A start after a fault (process.rs), before anything is served: a
/// pairing prompt the old start had up on Display goes (Display is called
/// only then: a call before the Open Runtime's first would start Display
/// before /data is open), the controller is reset at once
/// (`Board::restart`), and the answer to the request it was serving, sent
/// first: EIO.
pub fn after_fault<B: Board>(b: &mut B) -> Message {
    if core::mem::take(b.prompt_up()) {
        b.display(Message::new(EXECUTE, SCREEN_PROMPT, 0));
    }
    b.restart();
    answer(Err(EIO))
}

fn held(t: &[Option<u32>], m: &Message) -> Result<u8, i32> {
    let c = m.value as usize;
    if c < t.len() && t[c] == Some(m.key) { Ok(c as u8) } else { Err(EBADF) }
}
fn put(window: &mut [u8], bytes: &[u8]) -> u32 {
    let n = bytes.len().min(window.len());
    window[..n].copy_from_slice(&bytes[..n]);
    n as u32
}

impl<B: Board> Server<B> {
    pub fn new(b: B) -> Server<B> {
        Server {
            b,
            svc: Service::new(),
            hci: [None; HCI_PLACES],
            bt: [None; BT_PLACES],
            store: Store::default(),
            log: VecDeque::new(),
            input: VecDeque::new(),
            prompt: Prompt::default(),
            usb: Usb::default(),
            served: 0,
            refused: 0,
        }
    }

    fn now_ms(&self) -> u64 {
        self.b.now_us() / 1000
    }

    pub fn handle(&mut self, m: &Message, window: &mut [u8]) -> Message {
        let r = self.answer(m, window);
        if r.op == 0 {
            self.served = self.served.wrapping_add(1);
        } else {
            self.refused = self.refused.wrapping_add(1);
        }
        r
    }

    fn answer(&mut self, m: &Message, window: &mut [u8]) -> Message {
        let len = (m.arg as usize).min(WINDOW).min(window.len());
        let up = self.b.up();
        match m.op {
            STATUS => {
                let [v, bonds, clients] = self.status();
                with_words(answer(Ok(v)), &[bonds, clients])
            }
            HCI_OPEN => {
                let name = &window[..len.min(32)];
                match self.b.open(m.key, name, m.value == 1) {
                    Some(c) if (c as usize) < HCI_PLACES => {
                        self.hci[c as usize] = Some(m.key);
                        answer(Ok(c as u32))
                    }
                    Some(c) => {
                        self.b.close(c);
                        answer(Err(EBUSY))
                    }
                    None => answer(Err(EBUSY)),
                }
            }
            HCI_CLOSE => answer(held(&self.hci, m).map(|c| {
                self.hci[c as usize] = None;
                self.b.close(c);
                0
            })),
            HCI_SEND => match held(&self.hci, m) {
                Ok(_) if !up => answer(Err(ENETDOWN)),
                Ok(c) => answer(match self.b.send(c, &window[..len]) {
                    Ok(()) => Ok(len as u32),
                    Err(Refusal::Invalid) => Err(EINVAL),
                    Err(Refusal::Denied) => Err(EPERM),
                    Err(Refusal::Full) => Err(EAGAIN),
                }),
                Err(e) => answer(Err(e)),
            },
            HCI_TAKE => match held(&self.hci, m) {
                Ok(_) if !up => answer(Err(ENETDOWN)),
                Ok(c) => match self.b.take(c, len) {
                    Some(p) => answer(Ok(put(window, &p))),
                    None => answer(Err(EAGAIN)),
                },
                Err(e) => answer(Err(e)),
            },
            HCI_POLL => answer(held(&self.hci, m).map(|c| {
                (self.b.readable(c) as u32) * READABLE | (self.b.writable(c) as u32) * WRITABLE | (up as u32) * 8
            })),
            BT_OPEN => {
                // Not before the bond store is read (bluetooth.rs `loaded`).
                if !self.svc.loaded() {
                    return answer(Err(EBUSY));
                }
                let name = &window[..len.min(32)];
                match self.svc.host.open(m.value == 1, name) {
                    Some(c) if (c as usize) < BT_PLACES => {
                        self.bt[c as usize] = Some(m.key);
                        answer(Ok(c as u32))
                    }
                    Some(c) => {
                        self.svc.host.close(c);
                        answer(Err(EBUSY))
                    }
                    None => answer(Err(EBUSY)),
                }
            }
            BT_CLOSE => answer(held(&self.bt, m).map(|c| {
                self.bt[c as usize] = None;
                self.svc.host.close(c);
                0
            })),
            BT_WRITE => match held(&self.bt, m) {
                Ok(c) => {
                    let now = self.now_ms();
                    lines(&mut self.svc, c, &window[..len], now);
                    answer(Ok(len as u32))
                }
                Err(e) => answer(Err(e)),
            },
            BT_READ => match held(&self.bt, m) {
                Ok(c) => match self.svc.host.take(c) {
                    Some(l) => {
                        let mut b = bluetooth::line_bytes(l);
                        b.truncate(len);
                        answer(Ok(put(window, &b)))
                    }
                    None => answer(Err(EAGAIN)),
                },
                Err(e) => answer(Err(e)),
            },
            BT_POLL => answer(held(&self.bt, m).map(|c| (self.svc.host.readable(c) as u32) * READABLE)),
            USB => {
                let line = String::from_utf8_lossy(&window[..len.min(LINE_MAX)]).into_owned();
                answer(Ok(self.usb(line.trim()) as u32))
            }
            TICK => {
                self.pass(m.value & DATA_OPEN != 0);
                let (n, left) = self.records(window);
                let mut v = (left || self.wanted()) as u32 * AGAIN;
                if self.store.wanted && !self.svc.loaded() {
                    v |= WANT_STORE;
                }
                if self.store.save.is_some() {
                    v |= SAVE_STORE;
                }
                #[cfg(violet_classic_trial)]
                if self.svc.host.classic_playing() {
                    v |= CLASSIC_PLAYING;
                }
                with_words(answer(Ok(v)).with_arg(n), &self.status())
            }
            STORE_GIVE => {
                // Once: the store a running host has read is not replaced from outside.
                if self.svc.loaded() {
                    return answer(Ok(0));
                }
                // No key yet (Storage writes it as /data opens): asked again.
                let Some(key) = self.b.seal_key() else { return answer(Err(EAGAIN)) };
                let floor = *self.b.generation();
                let store = match unseal(&key, &window[..len], floor) {
                    Ok(Some((g, store))) => {
                        *self.b.generation() = g;
                        keep(&mut self.log, alloc::format!("bluetooth: bond store opened with Storage's key (generation {})", g));
                        store
                    }
                    Ok(None) => {
                        keep(&mut self.log, String::from("bluetooth: no bond store yet; it is sealed with Storage's key"));
                        Vec::new()
                    }
                    Err(()) => {
                        keep(&mut self.log, String::from("bluetooth: the bond store was not sealed by this phone's Bluetooth service, or is older than one it has seen: no bonds loaded"));
                        Vec::new()
                    }
                };
                self.store.given = Some(store);
                self.store.wanted = false;
                answer(Ok(0))
            }
            STORE_TAKE => match self.store.save.take() {
                Some(s) if s.len() <= window.len() => answer(Ok(put(window, &s))),
                Some(s) => {
                    self.store.save = Some(s);
                    answer(Err(EINVAL))
                }
                None => answer(Err(EAGAIN)),
            },
            #[cfg(bt_fault_probe)]
            PROBE_FAULT => panic!("Bluetooth service fault probe"),
            _ => answer(Err(EINVAL)),
        }
    }

    /// STATUS's words: UP | READY, the bonds kept, the multiplexer's clients.
    fn status(&self) -> [u32; 3] {
        let ready = self.svc.host.state == bluetooth::bt::host::State::Ready;
        [(self.b.up() as u32) * UP | (ready as u32) * READY, self.svc.host.bonds.len() as u32, self.b.clients() as u32]
    }

    /// Whether the next pass of the Open Runtime should tick: something
    /// needs Bluetooth (bluetooth.rs `needed`), a pairing is asked or shown,
    /// an app's HCI client is open, or the store is waited for.
    fn wanted(&self) -> bool {
        self.svc.host.needed()
            || self.svc.host.ask.is_some()
            || self.hci.iter().any(|o| o.is_some())
            || self.store.save.is_some()
            || (self.store.wanted && !self.svc.loaded())
    }

    /// One pass: the multiplexer, the host, the USB client's lines, HID
    /// input, the pairing prompt.
    pub fn pass(&mut self, data_open: bool) {
        let now = self.now_ms();
        self.b.tick();
        // The store is asked for only while /data is open.
        if !data_open && self.store.given.is_none() && !self.svc.loaded() {
            self.store.wanted = false;
            return;
        }
        let Server { b, svc, store, log, .. } = &mut *self;
        let mut e = Wire { b, store, log };
        svc.poll(&mut e, now);
        if !self.svc.loaded() {
            return;
        }
        self.usb_log();
        let host = &mut self.svc.host;
        if !host.keys.is_empty() || !host.motion.is_empty() {
            let keys = core::mem::take(&mut host.keys);
            let motion = core::mem::take(&mut host.motion);
            for ev in bluetooth::input_events(&keys, &motion, self.b.now_us()) {
                if self.input.len() >= INPUT_LIMIT {
                    self.input.pop_front();
                }
                self.input.push_back(event_bytes(ev.timestamp_us, ev.kind, ev.code, ev.x, ev.y, ev.value));
            }
        }
        let Server { b, svc, log, prompt, .. } = &mut *self;
        prompt.step(&mut svc.host, b, log);
        for l in core::mem::take(&mut self.svc.host.log) {
            keep(&mut self.log, l);
        }
    }

    /// Log lines and HID events into the window as records, as many as fit:
    /// how many bytes, and whether some are left.
    fn records(&mut self, window: &mut [u8]) -> (u32, bool) {
        let mut at = 0;
        while let Some(ev) = self.input.front() {
            if !record(window, &mut at, INPUT, ev) {
                return (at as u32, true);
            }
            self.input.pop_front();
        }
        while let Some(l) = self.log.front() {
            if !record(window, &mut at, LOG, &l.as_bytes()[..l.len().min(LINE_MAX)]) {
                return (at as u32, true);
            }
            self.log.pop_front();
        }
        (at as u32, false)
    }

    /// A line from the Mac (runtime/open/sysui.rs lets only USB give `bt`):
    /// a system client of its own, opened on first use.
    fn usb(&mut self, line: &str) -> bool {
        if !self.svc.loaded() {
            return false;
        }
        let c = match self.usb.client {
            Some(c) => c,
            None => match self.svc.host.open(true, b"usb") {
                Some(c) => {
                    self.usb.client = Some(c);
                    c
                }
                None => return false,
            },
        };
        if line == "close" {
            self.svc.host.close(c);
            self.usb.client = None;
            return true;
        }
        if let Some(rest) = line.strip_prefix("then ").or(line.strip_prefix("after ")) {
            // One line each (USB's open-run carries 40 bytes): they queue up.
            let q = if line.starts_with("then") { &mut self.usb.then } else { &mut self.usb.after };
            if q.len() < 16 {
                q.extend(rest.split(';').map(|l| String::from(l.trim())));
            }
            return true;
        }
        if line.starts_with("scan") {
            // A new scan logs every address again.
            self.usb.heard.clear();
        }
        let now = self.now_ms();
        lines(&mut self.svc, c, line.as_bytes(), now);
        true
    }

    fn usb_log(&mut self) {
        let Some(c) = self.usb.client else { return };
        while let Some(l) = self.svc.host.take(c) {
            if let Some(rest) = l.strip_prefix("adv ") {
                let addr = rest.split(' ').next().unwrap_or("");
                if self.usb.heard.iter().any(|h| h == addr) || self.usb.heard.len() >= 64 {
                    continue;
                }
                self.usb.heard.push(String::from(addr));
            }
            keep(&mut self.log, alloc::format!("bt-usb: {}", l));
            // The peer answered the MTU exchange (the link holds), or discovery ended.
            let queue = if l.starts_with("mtu ") {
                Some(core::mem::take(&mut self.usb.then))
            } else if l.starts_with("discovered ") {
                Some(core::mem::take(&mut self.usb.after))
            } else {
                None
            };
            if let Some(q) = queue {
                let link = String::from(l.split(' ').nth(1).unwrap_or(""));
                let now = self.now_ms();
                for t in q {
                    lines(&mut self.svc, c, t.replace('$', &link).as_bytes(), now);
                }
            }
        }
    }
}

/// One record (kind, length, bytes) at `at`, if it fits.
fn record(window: &mut [u8], at: &mut usize, kind: u8, bytes: &[u8]) -> bool {
    let a = *at;
    if a + 3 + bytes.len() > window.len() {
        return false;
    }
    window[a] = kind;
    window[a + 1..a + 3].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
    window[a + 3..a + 3 + bytes.len()].copy_from_slice(bytes);
    *at = a + 3 + bytes.len();
    true
}

/// Command lines from client `c`.
fn lines(svc: &mut Service, c: u8, data: &[u8], now: u64) {
    for line in data.split(|&b| b == b'\n') {
        if let Ok(t) = core::str::from_utf8(line) {
            if !t.trim().is_empty() {
                svc.host.line_in(c, t.trim(), now);
            }
        }
    }
}
