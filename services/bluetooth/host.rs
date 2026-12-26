//! The Bluetooth LE host: HCI, L2CAP, the Security Manager, ATT/GATT, the
//! bond store, HID over GATT and the app interface of /dev/violet/bluetooth.
//! Pure: H4 packets in and out (it is one client of the HCI multiplexer,
//! runtime/open/hcimux.rs), time and random bytes handed in, text lines to
//! and from its clients, the bond store as bytes. runtime/open/bluetooth.rs
//! joins it to the Open Runtime; README.md beside this file says what it
//! does and does not do.
use super::gatt::{self, Found, Served, Uuid};
use super::hid;
use super::smp::{self, Smp};
use super::text::{self, Addr};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(any(test, violet_classic_trial))]
#[path = "classic/trial.rs"]
mod trial;

/// API clients at once (open file descriptions of /dev/violet/bluetooth).
pub const CLIENTS: u8 = 8;
/// Places one app may hold, and places only system clients may take (so
/// one app cannot keep Settings out).
pub const PER_APP: usize = 2;
const SYSTEM_PLACES: usize = 2;
/// The HID service: the system's (a keyboard's keys are never an app's).
const HID_SERVICE: Uuid = Uuid::Short(0x1812);
/// Pairing Failed reason "Key Rejected": a pairing that would replace
/// another bond (Core v5.4 Vol 3 Part H 3.5.5).
pub const KEY_REJECTED: u8 = 0x0e;
/// Random bytes a pairing must find in the pool before it starts (the key
/// pair's 32 and a nonce's 16, with room): the pool is refilled on every
/// pass once the generator is seeded, and never is before.
pub const PAIR_RANDOM: usize = 64;
/// The host's own procedures (HID, pairing's follow-up): not a client.
pub const HID: u8 = 0xf0;
/// Owner of links nobody asked for.
const NOBODY: u8 = 0xff;
/// Bonds kept.
pub const BONDS: usize = 16;
/// Lines one client may have waiting; past this the oldest go.
const LINE_LIMIT: usize = 128;
/// A connection attempt gives up after this long.
pub const CONNECT_MS: u64 = 15_000;
/// The device name in GAP and in advertising.
pub const NAME: &str = "VioletOS";

const SET_EVENT_MASK: u16 = 0x0c01;
const LE_SET_EVENT_MASK: u16 = 0x2001;
const READ_BD_ADDR: u16 = 0x1009;
const READ_FEATURES: u16 = 0x1003;
const LE_READ_BUFFER_SIZE: u16 = 0x2002;
const LE_SCAN_PARAMS: u16 = 0x200b;
const LE_SCAN_ENABLE: u16 = 0x200c;
const LE_CREATE: u16 = 0x200d;
const LE_CREATE_CANCEL: u16 = 0x200e;
const LE_CONN_UPDATE: u16 = 0x2013;
const LE_START_ENCRYPTION: u16 = 0x2019;
const LE_LTK_REPLY: u16 = 0x201a;
const LE_LTK_NEGATIVE: u16 = 0x201b;
const LE_ADV_PARAMS: u16 = 0x2006;
const LE_ADV_DATA: u16 = 0x2008;
const LE_SCAN_RSP: u16 = 0x2009;
const LE_ADV_ENABLE: u16 = 0x200a;
const DISCONNECT: u16 = 0x0406;
const INQUIRY: u16 = 0x0401;

/// Events the host unmasks: Inquiry Complete and Result, Disconnection
/// Complete, Encryption Change, Hardware Error, Inquiry Result with RSSI,
/// Key Refresh Complete, LE Meta, Extended Inquiry Result.
const EVENT_MASK: u64 = 1 | 1 << 1 | 1 << 4 | 1 << 7 | 1 << 15 | 1 << 33 | 1 << 47 | 1 << 61 | 1 << 62;
#[cfg(any(test, violet_classic_trial))]
const CLASSIC_EVENTS: u64 = 1 << 2 | 1 << 5 | 1 << 21 | 1 << 22 | 0x3f << 48 | 1 << 58;
/// LE: Connection Complete, Advertising Report, Connection Update
/// Complete, Remote Features, Long Term Key Request, Data Length Change.
const LE_EVENT_MASK: u64 = 0x1f | 1 << 6;

fn le16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}
fn cmd(op: u16, params: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + params.len());
    p.extend_from_slice(&[1, op as u8, (op >> 8) as u8, params.len() as u8]);
    p.extend_from_slice(params);
    p
}

/// A device the phone is bonded with.
#[derive(Clone, Debug, PartialEq)]
pub struct Bond {
    /// Its identity address.
    pub addr: Addr,
    pub irk: Option<[u8; 16]>,
    /// Most significant byte first.
    pub ltk: [u8; 16],
    /// Numeric comparison or passkey (not Just Works).
    pub authenticated: bool,
    /// Serves HID: reconnected and read as a keyboard or mouse.
    pub hid: bool,
    pub name: String,
}

/// The prompt the trusted UI should show, until the pairing ends.
#[derive(Clone, Debug, PartialEq)]
pub struct Ask {
    pub link: u16,
    pub method: smp::Method,
    /// The six digits to compare (numeric) or to type on the peer (passkey).
    pub digits: Option<u32>,
    pub name: String,
    /// The client whose request started it (Settings' `pair`), if any.
    pub client: Option<u8>,
}

/// Pointer motion from a HID mouse.
#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub struct Motion {
    pub dx: i32,
    pub dy: i32,
    pub wheel: i32,
    pub buttons: u32,
}

#[derive(Default)]
struct HidLink {
    map: Option<hid::Map>,
    map_handle: u16,
    /// Input reports: value handle, report ID.
    inputs: Vec<(u16, u8)>,
    /// Report Reference descriptors still to read: descriptor, value handle.
    refs: Vec<(u16, u16)>,
    boot: Option<u16>,
    reads: u8,
    ready: bool,
    keyboard: hid::Keyboard,
    buttons: u32,
}

struct Link {
    handle: u16,
    peer: Addr,
    /// The bond's identity once known (a match or pairing's keys).
    identity: Option<Addr>,
    central: bool,
    owner: u8,
    encrypted: bool,
    smp: Option<Smp>,
    pending_ltk: Option<[u8; 16]>,
    /// L2CAP reassembly: the PDU so far and its full length.
    rx: Vec<u8>,
    need: usize,
    client: gatt::Client,
    /// The ATT MTU of this side's server on the link.
    mtu: u16,
    hid: Option<HidLink>,
    /// The client a `pair` was for, to tell it how it ended.
    pair_for: Option<u8>,
    /// Connected only to pair (Settings): let go when that is done.
    pair_only: bool,
    name: String,
    /// Which attempt made it (this side central), until the peer is heard.
    tries: Option<u8>,
}

struct Api {
    system: bool,
    /// The app that opened it (places are counted per app).
    app: Vec<u8>,
    scanning: bool,
    lines: VecDeque<String>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum State {
    Down,
    Starting,
    Ready,
}

pub struct Host {
    /// H4 packets for the controller (the multiplexer takes them in order).
    pub out: VecDeque<Vec<u8>>,
    /// Key changes and pointer motion from HID devices, for the app in front.
    pub keys: Vec<hid::Key>,
    pub motion: Vec<Motion>,
    /// What the trusted UI should ask now.
    pub ask: Option<Ask>,
    /// The bond store changed: save it (`save`).
    pub dirty: bool,
    /// Lines for the Open Runtime's log.
    pub log: Vec<String>,
    pub state: State,
    pub address: Addr,
    /// LMP features (Read Local Supported Features), once read.
    pub features: Option<[u8; 8]>,
    pub bonds: Vec<Bond>,
    #[cfg(any(test, violet_classic_trial))]
    classic: Option<trial::Trial>,
    local_irk: Option<[u8; 16]>,
    links: Vec<Link>,
    clients: [Option<Api>; CLIENTS as usize],
    cmds: VecDeque<(Vec<u8>, u8)>,
    flight: Option<(u16, u8)>,
    random: Vec<u8>,
    acl_len: usize,
    /// The connection being made: peer, owner, since, to pair after.
    connecting: Option<(Addr, u8, u64, bool)>,
    cancelled: bool,
    /// The app's attempt was cancelled for a bonded keyboard or mouse that
    /// came back; until then (or a short while) apps' connects wait.
    preempted: bool,
    hid_next: Option<u64>,
    scan_on: bool,
    /// Names heard in advertising.
    names: Vec<(Addr, String)>,
    pub server: gatt::Server,
    adv_owner: Option<u8>,
    inquiry: Option<(u8, u32)>,
    now: u64,
    /// The IO capability pairing offers (the phone: DisplayYesNo).
    pub io: u8,
    /// Log every L2CAP PDU and HCI event in both directions (a system client's `trace on`).
    trace: bool,
    /// Attempts at the connection being made, and one to make again (the
    /// MediaTek controller often fails a first connection with 0x3e).
    tries: u8,
    retry: Option<(Addr, u8, bool, u8)>,
}

fn put(s: &mut String, parts: &[&str]) {
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(p);
    }
}
fn dec(n: u64) -> String {
    let mut s = String::new();
    text::dec_into(&mut s, n);
    s
}
fn reason_line(head: &str, link: u16, code: u8) -> String {
    let mut s = String::from(head);
    s.push(' ');
    text::dec_into(&mut s, link as u64);
    s.push(' ');
    text::hex_into(&mut s, &[code]);
    s
}

impl Host {
    pub fn new() -> Host {
        Host {
            out: VecDeque::new(),
            keys: Vec::new(),
            motion: Vec::new(),
            ask: None,
            dirty: false,
            log: Vec::new(),
            state: State::Down,
            address: Addr::default(),
            features: None,
            bonds: Vec::new(),
            #[cfg(any(test, violet_classic_trial))]
            classic: None,
            local_irk: None,
            links: Vec::new(),
            clients: Default::default(),
            cmds: VecDeque::new(),
            flight: None,
            random: Vec::new(),
            acl_len: 27,
            connecting: None,
            cancelled: false,
            preempted: false,
            hid_next: None,
            scan_on: false,
            names: Vec::new(),
            server: gatt::Server::new(NAME),
            adv_owner: None,
            inquiry: None,
            now: 0,
            io: smp::OUR_IO,
            trace: false,
            tries: 0,
            retry: None,
        }
    }

    // ---- what the Open Runtime hands in ----

    /// Random bytes (from the runtime's generator) for keys and nonces.
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.random.len() < 512 {
            self.random.extend_from_slice(bytes);
        }
    }
    pub fn wants_random(&self) -> bool {
        self.random.len() < 256
    }
    /// `out` from the pool, or false with `out` untouched when the pool
    /// holds fewer: never zeros in place of random bytes.
    fn take_random(&mut self, out: &mut [u8]) -> bool {
        draw(&mut self.random, out)
    }
    /// Whether the host needs the controller now: a client, or a bonded
    /// HID device to wait for.
    pub fn needed(&self) -> bool {
        #[cfg(any(test, violet_classic_trial))]
        if self.classic.is_some() {
            return true;
        }
        self.clients.iter().any(|c| c.is_some()) || self.bonds.iter().any(|b| b.hid) || !self.links.is_empty()
    }

    #[cfg(violet_classic_trial)]
    pub fn classic_playing(&self) -> bool {
        self.classic.as_ref().is_some_and(trial::Trial::playing)
    }

    #[cfg(any(test, violet_classic_trial))]
    fn classic_step(&mut self, step: impl FnOnce(&mut trial::Trial, &mut Self) -> bool) -> bool {
        let Some(mut trial) = self.classic.take() else { return false };
        let handled = step(&mut trial, self);
        if !trial.ended() {
            self.classic = Some(trial);
        }
        handled
    }

    /// The controller is on (again): set it up.
    pub fn up(&mut self, now: u64) {
        self.now = now;
        self.down_quietly();
        self.state = State::Starting;
        #[cfg(any(test, violet_classic_trial))]
        let event_mask = EVENT_MASK | CLASSIC_EVENTS;
        #[cfg(not(any(test, violet_classic_trial)))]
        let event_mask = EVENT_MASK;
        self.command(SET_EVENT_MASK, &event_mask.to_le_bytes(), NOBODY);
        self.command(LE_SET_EVENT_MASK, &LE_EVENT_MASK.to_le_bytes(), NOBODY);
        self.command(READ_BD_ADDR, &[], NOBODY);
        self.command(READ_FEATURES, &[], NOBODY);
        self.command(LE_READ_BUFFER_SIZE, &[], NOBODY);
    }
    /// The controller went off (or restarted): every link is gone.
    pub fn down(&mut self) {
        self.down_quietly();
        for i in 0..CLIENTS {
            self.line(i, String::from("down"));
        }
    }
    fn down_quietly(&mut self) {
        let handles: Vec<u16> = self.links.iter().map(|l| l.handle).collect();
        for h in handles {
            self.gone(h, 0x16);
        }
        self.state = State::Down;
        self.cmds.clear();
        self.flight = None;
        self.out.clear();
        self.connecting = None;
        self.retry = None;
        self.scan_on = false;
        self.adv_owner = None;
        self.inquiry = None;
        self.ask = None;
        #[cfg(any(test, violet_classic_trial))]
        { self.classic = None; }
    }

    // ---- clients ----

    /// A client for app `app` (`system`: it holds the system capability).
    /// None when every place is taken, when the app holds PER_APP already,
    /// or (an ordinary app) when only the system's places are left.
    pub fn open(&mut self, system: bool, app: &[u8]) -> Option<u8> {
        let app = &app[..app.len().min(32)];
        let open = self.clients.iter().flatten();
        let (taken, mine) = (open.clone().count(), open.filter(|a| a.app == app).count());
        if mine >= PER_APP || (!system && taken + SYSTEM_PLACES >= CLIENTS as usize) {
            return None;
        }
        let i = self.clients.iter().position(|c| c.is_none())?;
        let mut api = Api { system, app: app.to_vec(), scanning: false, lines: VecDeque::new() };
        if self.state == State::Ready {
            let mut s = String::from("ready ");
            self.address.text_into(&mut s);
            api.lines.push_back(s);
        }
        self.clients[i] = Some(api);
        Some(i as u8)
    }
    /// Client `c` closed: its links, connection attempt, advertising,
    /// scanning and attributes go.
    pub fn close(&mut self, c: u8) {
        if self.clients.get(c as usize).map_or(true, |x| x.is_none()) {
            return;
        }
        #[cfg(any(test, violet_classic_trial))]
        self.classic_step(|trial, host| {
            if trial.owner == c {
                trial.stop(host, "client closed");
            }
            false
        });
        self.clients[c as usize] = None;
        let mine: Vec<u16> = self.links.iter().filter(|l| l.owner == c && l.pair_for.is_none()).map(|l| l.handle).collect();
        for h in mine {
            self.disconnect(h);
        }
        // A pairing it asked for goes on (a keyboard paired from Settings
        // becomes the system's), but nothing of it reaches whoever opens
        // place `c` next.
        for l in self.links.iter_mut() {
            if l.owner == c {
                l.owner = NOBODY;
            }
            if l.pair_for == Some(c) {
                l.pair_for = None;
            }
        }
        if let Some(a) = self.ask.as_mut().filter(|a| a.client == Some(c)) {
            a.client = None;
        }
        if self.inquiry.is_some_and(|q| q.0 == c) {
            self.inquiry = None;
        }
        if self.retry.is_some_and(|r| r.1 == c) {
            self.retry = None;
        }
        if let Some(k) = self.connecting.as_mut().filter(|k| k.1 == c) {
            k.1 = NOBODY;
            self.cancel_connect();
        }
        if self.adv_owner == Some(c) {
            self.command(LE_ADV_ENABLE, &[0], NOBODY);
            self.adv_owner = None;
        }
        self.server.remove(c);
        self.scan_update();
    }
    pub fn readable(&self, c: u8) -> bool {
        self.clients.get(c as usize).and_then(|x| x.as_ref()).is_some_and(|a| !a.lines.is_empty())
    }
    /// The next line for client `c`.
    pub fn take(&mut self, c: u8) -> Option<String> {
        self.clients.get_mut(c as usize)?.as_mut()?.lines.pop_front()
    }
    fn line(&mut self, c: u8, s: String) {
        if let Some(Some(a)) = self.clients.get_mut(c as usize) {
            if a.lines.len() >= LINE_LIMIT {
                a.lines.pop_front();
            }
            a.lines.push_back(s);
        }
    }
    fn system(&self, c: u8) -> bool {
        self.clients.get(c as usize).and_then(|x| x.as_ref()).is_some_and(|a| a.system)
    }
    fn note(&mut self, s: String) {
        if self.log.len() < 64 {
            self.log.push(s);
        }
    }

    // ---- HCI ----

    fn command(&mut self, op: u16, params: &[u8], who: u8) {
        self.cmds.push_back((cmd(op, params), who));
        self.next_command();
    }
    fn next_command(&mut self) {
        if self.flight.is_some() {
            return;
        }
        if let Some((p, who)) = self.cmds.pop_front() {
            self.flight = Some((le16(&p, 1), who));
            self.out.push_back(p);
        }
    }
    fn trace(&mut self, dir: &str, h: u16, cid: u16, p: &[u8]) {
        if self.trace {
            let mut s = String::from("bluetooth: ");
            // SMP's key distribution (Encryption Information, Central
            // Identification, Identity Information, Signing Information):
            // only the code and length, never the keys.
            let secret = cid == smp::CID && matches!(p.first(), Some(0x06 | 0x07 | 0x08 | 0x0a));
            let shown = if secret { text::hex(&p[..1]) + " (" + &dec(p.len() as u64) + " bytes, keys not logged)" } else { text::hex(&p[..p.len().min(40)]) };
            put(&mut s, &[dir, &dec(h as u64), &dec(cid as u64), &shown]);
            self.note(s);
        }
    }
    /// One ACL PDU on L2CAP channel `cid` of link `h`, cut to the controller's buffers.
    fn send(&mut self, h: u16, cid: u16, payload: &[u8]) {
        self.trace(">", h, cid, payload);
        let mut pdu = Vec::with_capacity(4 + payload.len());
        pdu.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        pdu.extend_from_slice(&cid.to_le_bytes());
        pdu.extend_from_slice(payload);
        let mut first = true;
        for piece in pdu.chunks(self.acl_len.max(27)) {
            let flags: u16 = if first { 0x0000 } else { 0x1000 };
            first = false;
            let mut p = Vec::with_capacity(5 + piece.len());
            p.push(2);
            p.extend_from_slice(&((h & 0xfff) | flags).to_le_bytes());
            p.extend_from_slice(&(piece.len() as u16).to_le_bytes());
            p.extend_from_slice(piece);
            self.out.push_back(p);
        }
    }

    fn link(&mut self, h: u16) -> Option<&mut Link> {
        self.links.iter_mut().find(|l| l.handle == h)
    }
    fn at(&self, h: u16) -> Option<usize> {
        self.links.iter().position(|l| l.handle == h)
    }

    /// One H4 packet from the controller (through the multiplexer).
    pub fn receive(&mut self, p: &[u8], now: u64) {
        self.now = now;
        match p.first() {
            Some(2) if p.len() >= 5 => {
                #[cfg(any(test, violet_classic_trial))]
                if self.classic_step(|trial, host| trial.acl(host, p)) {
                    self.pump();
                    return;
                }
                self.acl(p);
            }
            Some(4) if p.len() >= 3 && p.len() == 3 + p[2] as usize => self.event(p[1], &p[3..]),
            _ => {}
        }
        self.pump();
    }

    fn event(&mut self, code: u8, e: &[u8]) {
        #[cfg(any(test, violet_classic_trial))]
        if self.classic_step(|trial, host| trial.event(host, code, e)) {
            return;
        }
        if self.trace && !(code == 0x3e && e.first() == Some(&2)) && code != 0x13 {
            self.note(String::from("bluetooth: event ") + &text::hex(&[code]) + " " + &text::hex(&e[..e.len().min(24)]));
        }
        match code {
            0x0e if e.len() >= 4 => {
                let (op, status) = (le16(e, 1), e[3]);
                self.complete(op, status, &e[4..]);
            }
            0x0f if e.len() >= 4 => {
                let (status, op) = (e[0], le16(e, 2));
                self.complete(op, status, &[]);
            }
            0x05 if e.len() >= 4 && e[0] == 0 => self.gone(le16(e, 1) & 0xfff, e[3]),
            0x08 | 0x30 if e.len() >= 3 => {
                let (status, h) = (e[0], le16(e, 1) & 0xfff);
                let on = status == 0 && (code == 0x30 || e.get(3).copied().unwrap_or(0) != 0);
                self.encryption(h, status, on);
            }
            0x10 => {
                self.note(String::from("bluetooth: hardware error"));
            }
            0x3e if !e.is_empty() => self.meta(e),
            // Inquiry Result (with RSSI, extended): the first answer's address and class.
            0x02 | 0x22 | 0x2f if e.len() >= 13 => {
                if let Some((c, n)) = self.inquiry {
                    let mut b = [0u8; 6];
                    b.copy_from_slice(&e[1..7]);
                    let class_at = if code == 0x02 { 10 } else { 9 };
                    let mut s = String::from("inquiry ");
                    Addr { kind: 0, b }.text_into(&mut s);
                    s.push(' ');
                    let mut class = e.get(class_at..class_at + 3).unwrap_or(&[]).to_vec();
                    class.reverse();
                    text::hex_into(&mut s, &class);
                    self.line(c, s);
                    self.inquiry = Some((c, n + 1));
                }
            }
            0x01 => {
                if let Some((c, n)) = self.inquiry.take() {
                    let mut s = String::from("inquiry done ");
                    text::dec_into(&mut s, n as u64);
                    self.note(String::from("bluetooth: BR/EDR inquiry done, ") + &dec(n as u64) + " devices");
                    self.line(c, s);
                }
            }
            _ => {}
        }
    }

    fn complete(&mut self, op: u16, status: u8, ret: &[u8]) {
        let who = match self.flight {
            Some((o, w)) if o == op => {
                self.flight = None;
                w
            }
            _ => return,
        };
        #[cfg(any(test, violet_classic_trial))]
        self.classic_step(|trial, host| {
            trial.complete(host, op, status, ret);
            false
        });
        match op {
            READ_BD_ADDR if status == 0 && ret.len() >= 6 => {
                self.address.b.copy_from_slice(&ret[..6]);
            }
            READ_FEATURES if status == 0 && ret.len() >= 8 => {
                let mut f = [0u8; 8];
                f.copy_from_slice(&ret[..8]);
                self.features = Some(f);
            }
            LE_READ_BUFFER_SIZE => {
                if status == 0 && ret.len() >= 2 && le16(ret, 0) >= 27 {
                    self.acl_len = le16(ret, 0) as usize;
                }
                if self.state == State::Starting {
                    self.ready();
                }
            }
            LE_CREATE if status != 0 => {
                if let Some((addr, owner, _, _)) = self.connecting.take() {
                    let mut s = String::from("error connect ");
                    addr.text_into(&mut s);
                    s.push(' ');
                    text::hex_into(&mut s, &[status]);
                    self.line(owner, s);
                }
            }
            LE_START_ENCRYPTION if status != 0 => {
                self.note(String::from("bluetooth: start encryption refused ") + &text::hex(&[status]));
            }
            LE_ADV_ENABLE | LE_ADV_PARAMS | LE_ADV_DATA | LE_SCAN_RSP if status != 0 && who < CLIENTS => {
                self.adv_owner = None;
                let mut s = String::from("error advertise ");
                text::hex_into(&mut s, &[status]);
                self.line(who, s);
            }
            LE_ADV_ENABLE if who < CLIENTS => {
                let on = self.adv_owner == Some(who);
                self.line(who, String::from(if on { "advertising on" } else { "advertising off" }));
            }
            INQUIRY if status != 0 => {
                if let Some((c, _)) = self.inquiry.take() {
                    self.line(c, String::from("error inquiry ") + &text::hex(&[status]));
                }
            }
            _ => {}
        }
        self.next_command();
    }

    fn ready(&mut self) {
        self.state = State::Ready;
        let bredr = self.features.map(|f| f[4] & 0x20 == 0);
        let mut s = String::from("bluetooth: host ready ");
        self.address.text_into(&mut s);
        s.push_str(" acl=");
        text::dec_into(&mut s, self.acl_len as u64);
        s.push_str(match bredr {
            Some(true) => " br/edr=supported",
            Some(false) => " br/edr=no",
            None => " br/edr=unknown",
        });
        s.push_str(" bonds=");
        text::dec_into(&mut s, self.bonds.len() as u64);
        self.note(s);
        for i in 0..CLIENTS {
            let mut s = String::from("ready ");
            self.address.text_into(&mut s);
            self.line(i, s);
        }
        self.scan_update();
    }

    fn meta(&mut self, e: &[u8]) {
        match e[0] {
            0x01 if e.len() >= 19 => {
                let (status, h, role) = (e[1], le16(e, 2) & 0xfff, e[4]);
                let mut peer = Addr { kind: e[5] & 1, b: [0; 6] };
                peer.b.copy_from_slice(&e[6..12]);
                self.connected(status, h, role == 0, peer);
            }
            0x02 if e.len() >= 2 => self.reports(&e[1..]),
            // Long Term Key Request: handle, Rand, EDIV.
            0x05 if e.len() >= 13 => {
                let h = le16(e, 1) & 0xfff;
                let zero = e[3..13].iter().all(|&b| b == 0);
                let ltk = self.at(h).and_then(|i| {
                    let l = &self.links[i];
                    l.pending_ltk.or_else(|| if zero { self.bond_of(&l.peer).map(|b| self.bonds[b].ltk) } else { None })
                });
                match ltk {
                    Some(k) => {
                        let mut p = h.to_le_bytes().to_vec();
                        p.extend_from_slice(&super::crypto::rev::<16>(&k));
                        self.command(LE_LTK_REPLY, &p, NOBODY);
                    }
                    None => self.command(LE_LTK_NEGATIVE, &h.to_le_bytes(), NOBODY),
                }
            }
            _ => {}
        }
    }

    /// Advertising reports: count, then (in practice one) report each.
    fn reports(&mut self, e: &[u8]) {
        let n = e[0] as usize;
        let mut at = 1;
        for _ in 0..n {
            let Some(head) = e.get(at..at + 9) else { return };
            let (kind, len) = (head[0], head[8] as usize);
            let mut addr = Addr { kind: head[1] & 1, b: [0; 6] };
            addr.b.copy_from_slice(&head[2..8]);
            let Some(data) = e.get(at + 9..at + 9 + len) else { return };
            let rssi = e.get(at + 9 + len).map_or(0, |&r| r as i8);
            at += 10 + len;
            self.report(kind, addr, data, rssi);
        }
    }
    fn report(&mut self, kind: u8, addr: Addr, data: &[u8], rssi: i8) {
        // The complete or shortened local name.
        let mut name = None;
        let mut i = 0;
        while i + 1 < data.len() {
            let l = data[i] as usize;
            if l == 0 || i + 1 + l > data.len() {
                break;
            }
            if matches!(data[i + 1], 0x08 | 0x09) {
                name = core::str::from_utf8(&data[i + 2..i + 1 + l]).ok().map(String::from);
            }
            i += 1 + l;
        }
        if let Some(n) = &name {
            if let Some(e) = self.names.iter_mut().find(|e| e.0 == addr) {
                e.1 = n.clone();
            } else {
                if self.names.len() >= 32 {
                    self.names.remove(0);
                }
                self.names.push((addr, n.clone()));
            }
        }
        // A bonded keyboard or mouse advertising: connect to it.
        let connectable = kind == 0 || kind == 1;
        if connectable && self.state == State::Ready {
            if let Some(b) = self.bond_of(&addr) {
                let linked = self.links.iter().any(|l| l.identity == Some(self.bonds[b].addr) || l.peer == addr);
                if self.bonds[b].hid && !linked {
                    match self.connecting {
                        None => {
                            self.hid_next = None;
                            self.connect(addr, HID, false);
                        }
                        // An app's attempt (not Settings' pairing) gives way:
                        // the keyboard connects on its next advertisement.
                        Some((_, o, _, false)) if o < CLIENTS && !self.cancelled => {
                            self.preempted = true;
                            self.hid_next = Some(self.now);
                            self.cancel_connect();
                        }
                        _ => {}
                    }
                }
            }
        }
        let mut s = String::from("adv ");
        addr.text_into(&mut s);
        s.push(' ');
        text::int_into(&mut s, rssi as i64);
        s.push(' ');
        text::dec_into(&mut s, kind as u64);
        s.push(' ');
        s.push_str(&text::hex(data));
        for c in 0..CLIENTS {
            if self.clients[c as usize].as_ref().is_some_and(|a| a.scanning) {
                self.line(c, s.clone());
            }
        }
    }

    /// The bond whose identity this address is, or whose IRK resolves it.
    fn bond_of(&self, a: &Addr) -> Option<usize> {
        self.bonds.iter().position(|b| b.addr == *a).or_else(|| {
            (a.kind == 1).then(|| self.bonds.iter().position(|b| b.irk.is_some_and(|k| super::crypto::resolves(&k, &a.msb())))).flatten()
        })
    }
    /// Whether this address is (or resolves to) a bonded keyboard or mouse.
    fn hid_bond(&self, a: &Addr) -> bool {
        self.bond_of(a).is_some_and(|b| self.bonds[b].hid)
    }
    /// Whether attribute `handle` on link index `i` lies in the HID service
    /// its discovery found.
    fn in_hid(&self, i: usize, handle: u16) -> bool {
        self.links[i].client.services.iter().any(|s| s.2 == HID_SERVICE && s.0 <= handle && handle <= s.1)
    }
    /// Whether an app may use attribute `handle` on link index `i`: inside a
    /// service its discovery found, and not the HID service.
    fn app_handle(&self, i: usize, handle: u16) -> bool {
        self.links[i].client.services.iter().any(|s| s.2 != HID_SERVICE && s.0 <= handle && handle <= s.1)
    }
    /// Whether a new pairing with this strength may replace bond `b`: only
    /// one the user started from Settings, and never with a weaker one
    /// (Just Works over numeric comparison or a passkey).
    fn may_replace(&self, b: usize, authenticated: bool, system_pair: bool) -> bool {
        system_pair && (authenticated || !self.bonds[b].authenticated)
    }
    /// The pairing on link index `i` was asked for by a system client (Settings).
    fn system_pair(&self, i: usize) -> bool {
        self.links[i].pair_only || self.links[i].pair_for.is_some_and(|c| self.system(c))
    }
    fn name_of(&self, a: &Addr) -> String {
        if let Some(b) = self.bond_of(a) {
            if !self.bonds[b].name.is_empty() {
                return self.bonds[b].name.clone();
            }
        }
        self.names.iter().find(|e| e.0 == *a).map_or_else(String::new, |e| e.1.clone())
    }

    fn connected(&mut self, status: u8, h: u16, central: bool, peer: Addr) {
        let (owner, pair) = if central {
            match self.connecting.take() {
                Some((_, o, _, pair)) => (o, pair),
                None => (NOBODY, false),
            }
        } else {
            // Legacy advertising stops when a connection is made.
            (self.adv_owner.take().unwrap_or(NOBODY), false)
        };
        if status != 0 {
            if owner < CLIENTS {
                let head = if self.preempted {
                    "error connect busy "
                } else if self.cancelled {
                    "error connect timeout "
                } else {
                    "error connect "
                };
                let mut s = String::from(head);
                peer.text_into(&mut s);
                self.line(owner, s);
            }
            self.cancelled = false;
            self.preempted = false;
            return;
        }
        self.cancelled = false;
        self.preempted = false;
        // A bonded keyboard or mouse is the system's: an app whose
        // connection reached one (its address resolved to the bond) does
        // not get the link; HID takes it.
        let owner = if owner < CLIENTS && central && !pair && self.hid_bond(&peer) {
            let mut s = String::from("error connect ");
            peer.text_into(&mut s);
            self.line(owner, s);
            HID
        } else {
            owner
        };
        let pair_for = (pair && owner < CLIENTS).then_some(owner);

        let identity = self.bond_of(&peer).map(|b| self.bonds[b].addr);
        let name = self.name_of(&peer);
        self.links.push(Link {
            handle: h,
            peer,
            identity,
            central,
            owner,
            encrypted: false,
            smp: None,
            pending_ltk: None,
            rx: Vec::new(),
            need: 0,
            client: gatt::Client::new(),
            mtu: 23,
            hid: None,
            pair_for,
            pair_only: pair,
            name,
            tries: central.then_some(self.tries),
        });
        let mut s = String::from("bluetooth: connected ");
        text::dec_into(&mut s, h as u64);
        s.push(' ');
        peer.text_into(&mut s);
        s.push_str(if central { " central" } else { " peripheral" });
        self.note(s);
        if owner < CLIENTS && !pair {
            let mut s = String::from("connected ");
            text::dec_into(&mut s, h as u64);
            s.push(' ');
            peer.text_into(&mut s);
            s.push_str(if central { " central" } else { " peripheral" });
            self.line(owner, s);
        }
        let i = self.links.len() - 1;
        self.links[i].client.mtu();
        if central {
            if pair {
                self.pair(h);
            } else if let Some(b) = self.bond_of(&peer) {
                // A bonded peer: encrypt with the bond's key.
                let ltk = self.bonds[b].ltk;
                self.start_encryption(h, &ltk);
            }
        }
        if owner == HID {
            self.links[i].hid = Some(HidLink::default());
        }
        self.scan_update();
    }

    fn start_encryption(&mut self, h: u16, ltk: &[u8; 16]) {
        let mut p = h.to_le_bytes().to_vec();
        p.extend_from_slice(&[0; 10]);
        p.extend_from_slice(&super::crypto::rev::<16>(ltk));
        self.command(LE_START_ENCRYPTION, &p, NOBODY);
    }

    fn gone(&mut self, h: u16, reason: u8) {
        let Some(i) = self.at(h) else { return };
        let l = self.links.remove(i);
        self.server.link_gone(h);
        // Failed to be established (nothing heard from the peer): try again, twice.
        let again = reason == 0x3e && l.tries.is_some_and(|t| t < 2) && self.state == State::Ready;
        if again {
            self.retry = Some((l.peer, l.owner, l.pair_only, l.tries.unwrap_or(0) + 1));
        }
        if let Some(hl) = l.hid.as_ref() {
            let mut kb = hl.keyboard.clone_held();
            self.keys.extend(kb.release());
        }
        // A pairing still going (or Settings' pairing whose link never held)
        // ends here; one tried again is not over yet.
        let unreported = l.smp.as_ref().map_or(l.pair_only, |s| s.busy());
        if unreported && !again {
            self.pair_ended(&l, false, smp::UNSPECIFIED);
        }
        if self.ask.as_ref().is_some_and(|a| a.link == h) {
            self.ask = None;
        }
        if l.owner < CLIENTS && !l.pair_only {
            self.line(l.owner, reason_line("disconnected", h, reason));
        }
        let mut s = String::from("bluetooth: disconnected ");
        text::dec_into(&mut s, h as u64);
        s.push(' ');
        text::hex_into(&mut s, &[reason]);
        self.note(s);
        self.scan_update();
    }

    fn encryption(&mut self, h: u16, status: u8, on: bool) {
        let Some(i) = self.at(h) else { return };
        self.links[i].encrypted = on;
        let owner = self.links[i].owner;
        if status != 0 {
            // The peer has lost its keys for us (0x06) or refused: the bond is no good on this link.
            self.note(String::from("bluetooth: encryption failed ") + &text::hex(&[status]));
        }
        if let Some(mut s) = self.links[i].smp.take() {
            let outs = if on { s.encrypted() } else { Vec::new() };
            self.links[i].smp = Some(s);
            self.smp_out(h, outs);
        }
        let Some(i) = self.at(h) else { return };
        if owner < CLIENTS && !self.links[i].pair_only {
            let mut s = String::from("encrypted ");
            text::dec_into(&mut s, h as u64);
            s.push_str(if on { " 1" } else { " 0" });
            self.line(owner, s);
        }
        if on && self.links[i].hid.as_ref().is_some_and(|x| !x.ready && x.reads == 0 && x.map.is_none()) {
            self.links[i].client.discover(HID);
        }
    }

    // ---- L2CAP ----

    fn acl(&mut self, p: &[u8]) {
        let (hf, len) = (le16(p, 1), le16(p, 3) as usize);
        let (h, pb) = (hf & 0xfff, hf >> 12 & 3);
        let data = &p[5..];
        if data.len() != len {
            return;
        }
        let Some(i) = self.at(h) else { return };
        let l = &mut self.links[i];
        l.tries = None;
        if pb == 1 {
            if l.need == 0 {
                return;
            }
            l.rx.extend_from_slice(data);
        } else {
            l.rx = data.to_vec();
            l.need = if data.len() >= 4 { le16(data, 0) as usize + 4 } else { 0 };
        }
        if l.need == 0 || l.rx.len() < l.need {
            if l.rx.len() > 1100 {
                l.need = 0;
                l.rx.clear();
            }
            return;
        }
        let pdu = core::mem::take(&mut l.rx);
        let need = core::mem::replace(&mut l.need, 0);
        if pdu.len() != need {
            return;
        }
        let cid = le16(&pdu, 2);
        let payload = &pdu[4..];
        self.trace("<", h, cid, payload);
        match cid {
            gatt::CID => self.att(h, payload),
            5 => self.signalling(h, payload),
            smp::CID => self.smp_in(h, payload),
            _ => {}
        }
    }

    /// The LE signalling channel: parameter updates from a peripheral are
    /// taken; everything else is refused.
    fn signalling(&mut self, h: u16, p: &[u8]) {
        if p.len() < 4 {
            return;
        }
        let (code, id) = (p[0], p[1]);
        let central = self.at(h).is_some_and(|i| self.links[i].central);
        match code {
            0x12 if central && p.len() == 12 => {
                let (min, max, lat, to) = (le16(p, 4), le16(p, 6), le16(p, 8), le16(p, 10));
                let ok = (6..=3200).contains(&min) && min <= max && max <= 3200 && lat <= 499 && (10..=3200).contains(&to);
                self.send(h, 5, &[0x13, id, 2, 0, !ok as u8, 0]);
                if ok {
                    let mut c = h.to_le_bytes().to_vec();
                    c.extend_from_slice(&p[4..12]);
                    c.extend_from_slice(&[0; 4]);
                    self.command(LE_CONN_UPDATE, &c, NOBODY);
                }
            }
            // Credit-based channels: LE_PSM not supported.
            0x14 => self.send(h, 5, &[0x15, id, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0]),
            // Responses and rejects need no answer.
            0x01 | 0x07 | 0x13 | 0x15 | 0x18 => {}
            _ => self.send(h, 5, &[0x01, id, 2, 0, 0, 0]),
        }
    }

    // ---- ATT ----

    fn att(&mut self, h: u16, p: &[u8]) {
        let Some(&op) = p.first() else { return };
        let Some(i) = self.at(h) else { return };
        let response = matches!(op, 0x01 | 0x03 | 0x05 | 0x07 | 0x09 | 0x0b | 0x0d | 0x11 | 0x13 | 0x17 | 0x19 | 0x1b | 0x1d);
        if response {
            let mut found = Vec::new();
            let confirm = self.links[i].client.receive(p, &mut found);
            if let Some(c) = confirm {
                self.send(h, gatt::CID, &c);
            }
            self.found(h, found);
            return;
        }
        let (mtu, encrypted) = (self.links[i].mtu, self.links[i].encrypted);
        let bonded = self.bond_of(&self.links[i].peer).is_some();
        let (reply, served) = self.server.request(h, mtu, encrypted, bonded, p);
        if let Some(r) = reply {
            self.send(h, gatt::CID, &r);
        }
        match served {
            Some(Served::Mtu(m)) => {
                if let Some(l) = self.link(h) {
                    l.mtu = m;
                }
            }
            Some(Served::Written { owner, handle, value }) => {
                let mut s = String::from("write ");
                text::dec_into(&mut s, h as u64);
                s.push(' ');
                text::dec_into(&mut s, handle as u64);
                s.push(' ');
                text::hex_into(&mut s, &value);
                self.line(owner, s);
            }
            Some(Served::Subscribed { owner, handle, bits }) => {
                let mut s = String::from("subscribed ");
                put(&mut s, &[&dec(h as u64), &dec(handle as u64), &dec(bits as u64)]);
                self.line(owner, s);
            }
            _ => {}
        }
    }

    /// What the link's client procedures found.
    fn found(&mut self, h: u16, found: Vec<Found>) {
        for f in found {
            let who = match &f {
                Found::Service { who, .. } | Found::Char { who, .. } | Found::Desc { who, .. } | Found::Discovered { who } => *who,
                Found::Value { who, .. } | Found::Written { who, .. } | Found::Error { who, .. } => *who,
                Found::Notified { .. } | Found::Mtu(_) => self.at(h).map_or(NOBODY, |i| self.links[i].owner),
            };
            if who == HID || (matches!(f, Found::Notified { .. }) && self.at(h).is_some_and(|i| self.links[i].hid.is_some())) {
                self.hid_found(h, f);
                continue;
            }
            // An app never sees the HID service (as on Android and in Web
            // Bluetooth): not in discovery, and no values or reports from it;
            // notifications only from services its discovery found.
            let Some(i) = self.at(h) else { continue };
            let hidden = match &f {
                Found::Service { uuid, .. } => *uuid == HID_SERVICE,
                Found::Char { c, .. } => self.in_hid(i, c.decl),
                Found::Desc { handle, .. } | Found::Value { handle, .. } => self.in_hid(i, *handle),
                Found::Notified { handle, .. } => !self.app_handle(i, *handle),
                _ => false,
            };
            if hidden {
                continue;
            }
            let link = dec(h as u64);
            let s = match f {
                Found::Service { start, end, uuid, .. } => {
                    let mut s = String::from("service ");
                    put(&mut s, &[&link, &dec(start as u64), &dec(end as u64), &uuid.text()]);
                    s
                }
                Found::Char { c, .. } => {
                    let mut s = String::from("char ");
                    put(&mut s, &[&link, &dec(c.value as u64), &text::hex(&[c.props]), &c.uuid.text()]);
                    s
                }
                Found::Desc { handle, uuid, .. } => {
                    let mut s = String::from("desc ");
                    put(&mut s, &[&link, &dec(handle as u64), &uuid.text()]);
                    s
                }
                Found::Discovered { .. } => String::from("discovered ") + &link,
                Found::Value { handle, value, .. } => {
                    let mut s = String::from("value ");
                    put(&mut s, &[&link, &dec(handle as u64), &text::hex(&value)]);
                    s
                }
                Found::Written { handle, .. } => {
                    let mut s = String::from("written ");
                    put(&mut s, &[&link, &dec(handle as u64)]);
                    s
                }
                Found::Error { op, handle, code, .. } => {
                    let mut s = String::from("error att ");
                    put(&mut s, &[&link, &text::hex(&[op]), &dec(handle as u64), &text::hex(&[code])]);
                    s
                }
                Found::Notified { handle, value, indication } => {
                    let mut s = String::from(if indication { "indicated " } else { "notified " });
                    put(&mut s, &[&link, &dec(handle as u64), &text::hex(&value)]);
                    s
                }
                Found::Mtu(m) => {
                    let mut s = String::from("mtu ");
                    put(&mut s, &[&link, &dec(m as u64)]);
                    s
                }
            };
            if who < CLIENTS {
                self.line(who, s);
            }
        }
    }

    // ---- HID over GATT ----

    fn hid_found(&mut self, h: u16, f: Found) {
        let Some(i) = self.at(h) else { return };
        let encrypted = self.links[i].encrypted;
        match f {
            Found::Discovered { .. } => {
                let l = &mut self.links[i];
                let svc = l.client.services.iter().find(|s| s.2 == Uuid::Short(0x1812)).map(|s| (s.0, s.1));
                let Some((start, end)) = svc else {
                    // Not a HID device: pairing (if that is what this was) is done with it.
                    l.hid = None;
                    if l.pair_only {
                        self.disconnect(h);
                    }
                    return;
                };
                let hl = l.hid.get_or_insert_with(HidLink::default);
                let inside = |c: &&gatt::Char| c.decl >= start && c.decl <= end;
                let mut reads = Vec::new();
                for c in l.client.chars.iter().filter(inside) {
                    match c.uuid {
                        Uuid::Short(0x2a4b) => {
                            hl.map_handle = c.value;
                            reads.push(c.value);
                        }
                        Uuid::Short(0x2a22) => hl.boot = Some(c.value),
                        Uuid::Short(0x2a4d) if c.props & gatt::P_NOTIFY != 0 => {
                            for d in l.client.descs.iter().filter(|d| d.2 == c.value && d.1 == Uuid::Short(0x2908)) {
                                hl.refs.push((d.0, c.value));
                                reads.push(d.0);
                            }
                        }
                        _ => {}
                    }
                }
                hl.reads = reads.len() as u8;
                for r in reads {
                    l.client.read(HID, r);
                }
                // A keyboard or mouse paired from Settings stays connected as
                // the system's (an app that had the link loses it).
                let quiet = core::mem::replace(&mut l.pair_only, false);
                let was = core::mem::replace(&mut l.owner, HID);
                if let Some(id) = l.identity {
                    if let Some(b) = self.bonds.iter_mut().find(|b| b.addr == id) {
                        if !b.hid {
                            b.hid = true;
                            self.dirty = true;
                        }
                    }
                }
                if was < CLIENTS && !quiet {
                    self.line(was, reason_line("disconnected", h, 0x16));
                }
                if self.links[i].hid.as_ref().is_some_and(|x| x.reads == 0) {
                    self.hid_subscribe(h);
                }
            }
            Found::Value { handle, value, .. } => {
                let Some(hl) = self.links[i].hid.as_mut() else { return };
                if handle == hl.map_handle {
                    hl.map = hid::parse(&value);
                } else if let Some(&(_, ch)) = hl.refs.iter().find(|r| r.0 == handle) {
                    // Report Reference: ID, type (1 input).
                    if value.len() == 2 && value[1] == 1 {
                        hl.inputs.push((ch, value[0]));
                    }
                }
                hl.reads = hl.reads.saturating_sub(1);
                if hl.reads == 0 {
                    self.hid_subscribe(h);
                }
            }
            Found::Error { .. } => {
                let Some(hl) = self.links[i].hid.as_mut() else { return };
                hl.reads = hl.reads.saturating_sub(1);
                if hl.reads == 0 {
                    self.hid_subscribe(h);
                }
            }
            Found::Notified { handle, value, .. } => {
                // Reports count only over an encrypted link (HOGP 1.0 requires a bond).
                if !encrypted {
                    return;
                }
                let Some(hl) = self.links[i].hid.as_mut() else { return };
                let id = match hl.inputs.iter().find(|x| x.0 == handle) {
                    Some(&(_, id)) => id,
                    None if hl.boot == Some(handle) => 0,
                    None => return,
                };
                let boot;
                let map = if hl.boot == Some(handle) {
                    boot = hid::parse(hid::BOOT_KEYBOARD).unwrap_or_default();
                    &boot
                } else {
                    match hl.map.as_ref() {
                        Some(m) => m,
                        None => return,
                    }
                };
                let d = map.decode(id, &value);
                let keys: Vec<u32> = d.down.iter().copied().filter(|u| u >> 16 != hid::BUTTON as u32).collect();
                let buttons = d.down.iter().filter(|u| *u >> 16 == hid::BUTTON as u32).fold(0u32, |b, u| b | 1 << ((u & 0x1f).saturating_sub(1)));
                if d.dx != 0 || d.dy != 0 || d.wheel != 0 || buttons != hl.buttons {
                    hl.buttons = buttons;
                    self.motion.push(Motion { dx: d.dx, dy: d.dy, wheel: d.wheel, buttons });
                }
                let changes = hl.keyboard.report(&keys);
                if self.keys.len() < 64 {
                    self.keys.extend(changes);
                }
            }
            _ => {}
        }
    }
    fn hid_subscribe(&mut self, h: u16) {
        let Some(i) = self.at(h) else { return };
        let l = &mut self.links[i];
        let Some(hl) = l.hid.as_mut() else { return };
        if hl.ready {
            return;
        }
        hl.ready = true;
        let mut handles: Vec<u16> = hl.inputs.iter().map(|x| x.0).collect();
        if handles.is_empty() {
            handles.extend(hl.boot);
        }
        for v in handles {
            if let Some(c) = l.client.cccd_of(v) {
                l.client.write(HID, c, &[1, 0], true);
            }
        }
        let mut s = String::from("bluetooth: hid ready ");
        l.peer.text_into(&mut s);
        s.push_str(" inputs=");
        text::dec_into(&mut s, l.hid.as_ref().map_or(0, |x| x.inputs.len()) as u64);
        self.note(s);
    }

    // ---- the Security Manager ----

    fn local_addr(&self) -> (u8, [u8; 6]) {
        (self.address.kind, self.address.b)
    }
    /// This side's identity key, made (and saved) the first time from the
    /// pool, with PAIR_RANDOM bytes left for the pairing; None while the
    /// generator has given nothing: no key is made of zeros, and no pairing
    /// starts.
    fn pairing_irk(&mut self) -> Option<[u8; 16]> {
        if let Some(k) = self.local_irk {
            return (self.random.len() >= PAIR_RANDOM).then_some(k);
        }
        if self.random.len() < 16 + PAIR_RANDOM {
            return None;
        }
        let mut k = [0u8; 16];
        if !self.take_random(&mut k) {
            return None;
        }
        self.local_irk = Some(k);
        self.dirty = true;
        Some(k)
    }
    /// A pairing refused because the generator is not seeded yet (the
    /// Bluetooth service gathers its seed between requests, seed.rs): the
    /// peer is told when it asked (`theirs`), the client that asked hears
    /// pair-failed, and a link made only to pair goes (its disconnection
    /// reports it, as for any pairing that never held).
    fn refuse_unseeded(&mut self, h: u16, theirs: bool) {
        self.note(String::from("bluetooth: pairing refused: no random bytes yet (the seed is still being gathered)"));
        if theirs {
            self.send(h, smp::CID, &[smp::FAILED, smp::UNSPECIFIED]);
        }
        if self.link(h).is_some_and(|l| l.pair_only) {
            self.disconnect(h);
        } else {
            self.smp_out(h, Vec::from([smp::Out::Failed(smp::UNSPECIFIED)]));
        }
    }
    /// Starts pairing on link `h` (this side central).
    fn pair(&mut self, h: u16) {
        let Some(l) = self.link(h) else { return };
        if l.smp.as_ref().is_some_and(|s| s.busy()) {
            return;
        }
        let Some(irk) = self.pairing_irk() else {
            self.refuse_unseeded(h, false);
            return;
        };
        let local = self.local_addr();
        let now = self.now;
        let io = self.io;
        let Some(l) = self.link(h) else { return };
        let mut s = Smp::new(true, local, (l.peer.kind, l.peer.b), irk, now);
        s.io = io;
        let outs = s.start();
        l.smp = Some(s);
        self.smp_out(h, outs);
    }
    fn smp_in(&mut self, h: u16, p: &[u8]) {
        let Some(i) = self.at(h) else { return };
        let Some(&code) = p.first() else { return };
        let central = self.links[i].central;
        if code == smp::SECURITY_REQUEST && central {
            // The peripheral asks for security: its bond's key, or pairing.
            if self.links[i].smp.as_ref().is_some_and(|s| s.busy()) || self.links[i].encrypted {
                return;
            }
            match self.bond_of(&self.links[i].peer) {
                Some(b) => {
                    let ltk = self.bonds[b].ltk;
                    self.start_encryption(h, &ltk);
                }
                None => self.pair(h),
            }
            return;
        }
        if code == smp::PAIRING_REQUEST && !central && self.links[i].smp.as_ref().map_or(true, |s| !s.busy()) {
            let Some(irk) = self.pairing_irk() else {
                self.refuse_unseeded(h, true);
                return;
            };
            let local = self.local_addr();
            let io = self.io;
            let l = &mut self.links[i];
            let mut s = Smp::new(false, local, (l.peer.kind, l.peer.b), irk, self.now);
            s.io = io;
            l.smp = Some(s);
        }
        let Some(mut s) = self.links[i].smp.take() else {
            // Not pairing: a request we cannot take.
            if code != smp::FAILED {
                self.send(h, smp::CID, &[smp::FAILED, smp::NOT_SUPPORTED]);
            }
            return;
        };
        let mut pool = core::mem::take(&mut self.random);
        let (outs, short) = drawing(&mut pool, |rnd| s.receive(p, rnd));
        self.random = pool;
        // Short of random bytes: nothing made of the stand-ins goes out,
        // and the pairing ends.
        let outs = if short { self.note(String::from("bluetooth: pairing ended: random bytes ran out")); s.abort(smp::UNSPECIFIED) } else { outs };
        if let Some(i) = self.at(h) {
            self.links[i].smp = Some(s);
        }
        self.smp_out(h, outs);
    }
    /// The user's answer on the trusted UI for link `link`'s pairing.
    pub fn answer(&mut self, link: u16, yes: bool) {
        #[cfg(any(test, violet_classic_trial))]
        if self.classic_step(|trial, host| trial.answer(host, link, yes)) {
            return;
        }
        if self.ask.as_ref().is_some_and(|a| a.link == link) && !(yes && self.ask.as_ref().is_some_and(|a| a.method == smp::Method::Passkey)) {
            self.ask = None;
        }
        let Some(i) = self.at(link) else { return };
        let Some(mut s) = self.links[i].smp.take() else { return };
        let outs = s.user(yes);
        self.links[i].smp = Some(s);
        self.smp_out(link, outs);
        self.pump();
    }
    /// A keyboard-only host (a test's keyboard, not the phone): the digits typed.
    pub fn entered(&mut self, link: u16, passkey: u32) {
        let Some(i) = self.at(link) else { return };
        let Some(mut s) = self.links[i].smp.take() else { return };
        let mut pool = core::mem::take(&mut self.random);
        let (outs, short) = drawing(&mut pool, |rnd| s.entered(passkey, rnd));
        self.random = pool;
        let outs = if short { s.abort(smp::UNSPECIFIED) } else { outs };
        self.links[i].smp = Some(s);
        self.smp_out(link, outs);
        self.pump();
    }
    fn smp_out(&mut self, h: u16, outs: Vec<smp::Out>) {
        for o in outs {
            match o {
                smp::Out::Send(p) => self.send(h, smp::CID, &p),
                smp::Out::Ask(method, digits) => {
                    let Some(i) = self.at(h) else { continue };
                    // A device bonded already (by this address, or one its
                    // address resolves to) is paired again only from Settings,
                    // and never more weakly: the user is not even asked.
                    let peer = self.links[i].peer;
                    if let Some(b) = self.bond_of(&peer) {
                        if !self.may_replace(b, method != smp::Method::JustWorks, self.system_pair(i)) {
                            self.note(String::from("bluetooth: pairing refused, bonded already: forget it in Settings first"));
                            if let Some(mut s) = self.links[i].smp.take() {
                                let outs = s.abort(KEY_REJECTED);
                                self.links[i].smp = Some(s);
                                self.smp_out(h, outs);
                            }
                            continue;
                        }
                    }
                    let l = &self.links[i];
                    let name = if l.name.is_empty() { String::from("UNNAMED DEVICE") } else { l.name.clone() };
                    self.ask = Some(Ask { link: h, method, digits, name, client: l.pair_for });
                }
                smp::Out::Encrypt(ltk) => self.start_encryption(h, &ltk),
                smp::Out::Ltk(ltk) => {
                    if let Some(l) = self.link(h) {
                        l.pending_ltk = Some(ltk);
                    }
                }
                smp::Out::Done(keys) => self.paired(h, keys),
                smp::Out::Failed(reason) => {
                    if let Some(i) = self.at(h) {
                        let l = self.links.remove(i);
                        self.pair_ended(&l, false, reason);
                        let only = l.pair_only;
                        self.links.insert(i, l);
                        if only {
                            self.disconnect(h);
                        }
                    }
                    if self.ask.as_ref().is_some_and(|a| a.link == h) {
                        self.ask = None;
                    }
                }
            }
        }
    }
    fn pair_ended(&mut self, l: &Link, ok: bool, reason: u8) {
        let mut s = String::from(if ok { "paired " } else { "pair-failed " });
        l.identity.unwrap_or(l.peer).text_into(&mut s);
        if !ok {
            s.push(' ');
            text::hex_into(&mut s, &[reason]);
        }
        self.note(String::from("bluetooth: ") + &s);
        let to = l.pair_for.or((l.owner < CLIENTS).then_some(l.owner));
        if let Some(c) = to {
            self.line(c, s);
        }
    }
    fn paired(&mut self, h: u16, keys: smp::Keys) {
        if self.ask.as_ref().is_some_and(|a| a.link == h) {
            self.ask = None;
        }
        let Some(i) = self.at(h) else { return };
        let peer = self.links[i].peer;
        let identity = keys.identity.map_or(peer, |(kind, b)| Addr { kind, b });
        self.links[i].pending_ltk = None;
        let system_pair = self.system_pair(i);
        // The identity the peer sent may claim another device's bond: the
        // same rule as for its address (smp_out's Ask), now that it is known.
        let old = self.bonds.iter().position(|b| b.addr == identity).or_else(|| self.bond_of(&peer));
        if old.is_some_and(|o| !self.may_replace(o, keys.authenticated, system_pair)) {
            self.note(String::from("bluetooth: pairing refused, its identity is bonded already"));
            let l = self.links.remove(i);
            self.pair_ended(&l, false, KEY_REJECTED);
            self.links.insert(i, l);
            self.disconnect(h);
            return;
        }
        self.links[i].identity = Some(identity);
        if keys.bond {
            let name = self.links[i].name.clone();
            if let Some(o) = old {
                self.bonds.remove(o);
            }
            if self.bonds.len() >= BONDS {
                self.bonds.remove(0);
            }
            // A new key is a new device as far as HID goes: it becomes a
            // keyboard or mouse again only by Settings' discovery below.
            self.bonds.push(Bond { addr: identity, irk: keys.irk, ltk: keys.ltk, authenticated: keys.authenticated, hid: false, name });
            self.dirty = true;
            self.scan_update();
        }
        let l = self.links.remove(i);
        self.pair_ended(&l, true, 0);
        self.links.insert(i, l);
        // Paired from Settings: is it a keyboard or mouse? Its services say.
        // An app's own pairing (`secure`) never makes a system HID device.
        if self.links[i].central && system_pair {
            self.links[i].client.discover(HID);
        }
    }

    // ---- the app interface ----

    fn disconnect(&mut self, h: u16) {
        let mut p = h.to_le_bytes().to_vec();
        p.push(0x13);
        self.command(DISCONNECT, &p, NOBODY);
    }
    fn connect(&mut self, a: Addr, owner: u8, pair: bool) {
        self.connect_try(a, owner, pair, 0);
    }
    fn connect_try(&mut self, a: Addr, owner: u8, pair: bool, tries: u8) {
        self.tries = tries;
        self.connecting = Some((a, owner, self.now, pair));
        let mut p = Vec::from([0x60, 0, 0x30, 0, 0, a.kind]);
        p.extend_from_slice(&a.b);
        // Own address public; interval 30-50 ms, no latency, 5 s supervision.
        p.extend_from_slice(&[self.address.kind, 0x18, 0, 0x28, 0, 0, 0, 0xf4, 0x01, 0, 0, 0, 0]);
        self.command(LE_CREATE, &p, owner);
    }
    fn cancel_connect(&mut self) {
        self.cancelled = true;
        self.command(LE_CREATE_CANCEL, &[], NOBODY);
    }
    /// The controller scans while any client asks, or a bonded HID device may come back.
    fn scan_update(&mut self) {
        if self.state != State::Ready {
            return;
        }
        let hid_wait = self.bonds.iter().any(|b| b.hid && !self.links.iter().any(|l| l.identity == Some(b.addr)));
        let want = hid_wait || self.clients.iter().flatten().any(|c| c.scanning);
        if want != self.scan_on {
            self.scan_on = want;
            if want {
                // Active, 100 ms interval, 30 ms window, public address, no filter.
                self.command(LE_SCAN_PARAMS, &[1, 0xa0, 0, 0x30, 0, 0, 0], NOBODY);
                self.command(LE_SCAN_ENABLE, &[1, 0], NOBODY);
            } else {
                self.command(LE_SCAN_ENABLE, &[0, 0], NOBODY);
            }
        }
    }

    /// The links client `c` may act on.
    fn owned(&self, c: u8, h: u16) -> Option<usize> {
        self.at(h).filter(|&i| self.links[i].owner == c)
    }

    /// One command line from client `c`. Errors come back as lines.
    pub fn line_in(&mut self, c: u8, line: &str, now: u64) {
        self.now = now;
        let mut w = line.split_whitespace();
        let verb = w.next().unwrap_or("");
        let args: Vec<&str> = w.collect();
        let link = |k: usize| args.get(k).and_then(|a| text::num(a)).map(|n| n as u16);
        let handle = |k: usize| args.get(k).and_then(|a| text::num(a)).filter(|&n| n > 0 && n <= 0xffff).map(|n| n as u16);
        let ready = self.state == State::Ready;
        let err = |h: &mut Host, what: &str| h.line(c, String::from("error ") + what);
        let system = self.system(c);
        let on_link = matches!(verb, "disconnect" | "discover" | "read" | "write" | "send" | "subscribe" | "secure");
        match (verb, args.len()) {
            _ if !ready && verb != "status" && verb != "bonds" => err(self, "not ready"),
            _ if on_link && link(0).and_then(|h| self.owned(c, h)).is_none() => err(self, "no such link"),
            ("status", 0) => {
                let mut s = String::from("status ");
                s.push_str(match self.state {
                    State::Ready => "ready ",
                    State::Starting => "starting ",
                    State::Down => "down ",
                });
                self.address.text_into(&mut s);
                s.push_str(" links=");
                text::dec_into(&mut s, self.links.len() as u64);
                s.push_str(" bonds=");
                text::dec_into(&mut s, self.bonds.len() as u64);
                self.line(c, s);
            }
            ("scan", 1) if args[0] == "on" || args[0] == "off" => {
                if let Some(Some(a)) = self.clients.get_mut(c as usize) {
                    a.scanning = args[0] == "on";
                }
                self.scan_update();
                self.line(c, String::from("scanning ") + args[0]);
            }
            ("connect", 1) => match Addr::parse(args[0]) {
                _ if self.connecting.is_some() => err(self, "busy"),
                // A bonded keyboard or mouse coming back connects first.
                _ if self.hid_next.is_some_and(|t| now.saturating_sub(t) < 2_000) => err(self, "busy"),
                // A bonded keyboard or mouse is the system's alone (its keys
                // must never reach an app): no app connects to it.
                Some(a) if self.hid_bond(&a) => err(self, "not allowed: a keyboard or mouse of the system's"),
                Some(a) => self.connect(a, c, false),
                None => err(self, "usage: connect aa:bb:cc:dd:ee:ff/p|r"),
            },
            ("cancel", 0) => {
                if self.connecting.is_some_and(|k| k.1 == c) {
                    self.cancel_connect();
                }
            }
            ("disconnect", 1) => match link(0).and_then(|h| self.owned(c, h)) {
                Some(i) => {
                    let h = self.links[i].handle;
                    self.disconnect(h);
                }
                None => err(self, "no such link"),
            },
            ("discover", 1) => match link(0).and_then(|h| self.owned(c, h)) {
                Some(i) => self.links[i].client.discover(c),
                None => err(self, "no such link"),
            },
            // Never the HID service's attributes; an ordinary app's only
            // inside a service its `discover` found (so it cannot reach a
            // report by its handle before discovery shows what it is).
            ("read" | "write" | "send" | "subscribe", _)
                if link(0).and_then(|h| self.owned(c, h)).zip(handle(1)).is_some_and(|(i, a)| self.in_hid(i, a) || (!system && !self.app_handle(i, a))) =>
            {
                err(self, "not allowed: discover first (the HID service is the system's)")
            }
            ("read", 2) => match (link(0).and_then(|h| self.owned(c, h)), handle(1)) {
                (Some(i), Some(a)) => self.links[i].client.read(c, a),
                _ => err(self, "usage: read LINK HANDLE"),
            },
            ("write" | "send", 3) => {
                let value = text::unhex(args[2]);
                match (link(0).and_then(|h| self.owned(c, h)), handle(1), value) {
                    (Some(i), Some(a), Some(v)) if v.len() <= self.links[i].client.mtu as usize - 3 => {
                        self.links[i].client.write(c, a, &v, verb == "write")
                    }
                    (Some(_), Some(_), Some(_)) => err(self, "too long for the MTU"),
                    _ => err(self, "usage: write LINK HANDLE HEX"),
                }
            }
            ("subscribe", 3) => {
                let bits: u16 = match args[2] {
                    "notify" => 1,
                    "indicate" => 2,
                    "off" => 0,
                    _ => 9,
                };
                match (link(0).and_then(|h| self.owned(c, h)), handle(1)) {
                    (Some(i), Some(v)) if bits != 9 => match self.links[i].client.cccd_of(v) {
                        Some(cccd) => self.links[i].client.write(c, cccd, &bits.to_le_bytes(), true),
                        // Its client configuration is found by `discover`.
                        None => err(self, "no client configuration: discover first"),
                    },
                    _ => err(self, "usage: subscribe LINK HANDLE notify|indicate|off"),
                }
            }
            ("secure", 1) => match link(0).and_then(|h| self.owned(c, h)) {
                Some(i) if self.links[i].encrypted => {
                    let h = self.links[i].handle;
                    self.line(c, String::from("encrypted ") + &dec(h as u64) + " 1");
                }
                Some(i) if self.links[i].central => {
                    let h = self.links[i].handle;
                    match self.bond_of(&self.links[i].peer) {
                        Some(b) => {
                            let ltk = self.bonds[b].ltk;
                            self.start_encryption(h, &ltk);
                        }
                        None => self.pair(h),
                    }
                }
                Some(i) => {
                    // Peripheral: ask the central to secure the link.
                    let h = self.links[i].handle;
                    self.send(h, smp::CID, &[smp::SECURITY_REQUEST, smp::OUR_AUTH]);
                }
                None => err(self, "no such link"),
            },
            // The GATT server: a service, its characteristics, their values.
            ("service", 1) => match Uuid::parse(args[0]).and_then(|u| self.server.service(c, u)) {
                Some(h) => self.line(c, String::from("service ") + args[0] + " " + &dec(h as u64)),
                None => err(self, "usage: service UUID"),
            },
            ("char", 2) | ("char", 3) => {
                let mut props = 0u8;
                for ch in args[1].bytes() {
                    props |= match ch {
                        b'r' => gatt::P_READ,
                        b'w' => gatt::P_WRITE,
                        b'n' => gatt::P_WRITE_NR,
                        b'N' => gatt::P_NOTIFY,
                        b'i' => gatt::P_INDICATE,
                        _ => 0,
                    };
                }
                let enc = args.get(2) == Some(&"encrypted");
                let h = Uuid::parse(args[0]).map_or(0, |u| self.server.characteristic(c, u, props, enc));
                if h == 0 {
                    err(self, "usage: char UUID [r][w][n][N][i] [encrypted], after service");
                } else {
                    self.line(c, String::from("char ") + args[0] + " " + &dec(h as u64));
                }
            }
            ("set", 2) => match (handle(0), text::unhex(args[1])) {
                (Some(h), Some(v)) if self.server.set(c, h, &v) => self.line(c, String::from("set ") + args[0]),
                _ => err(self, "usage: set HANDLE HEX (your characteristic)"),
            },
            ("notify" | "indicate", 3) => {
                let ind = verb == "indicate";
                match (link(0).and_then(|h| self.at(h)), handle(1), text::unhex(args[2])) {
                    (Some(i), Some(a), Some(v)) if self.server.owner_of(a) == Some(c) => {
                        let h = self.links[i].handle;
                        let bits = self.server.subscribed(h, a);
                        if bits & if ind { 2 } else { 1 } == 0 {
                            return err(self, "not subscribed");
                        }
                        if v.len() + 3 > self.links[i].mtu as usize {
                            return err(self, "too long for the MTU");
                        }
                        let mut p = Vec::from([if ind { gatt::INDICATE } else { gatt::NOTIFY }]);
                        p.extend_from_slice(&a.to_le_bytes());
                        p.extend_from_slice(&v);
                        self.send(h, gatt::CID, &p);
                    }
                    _ => err(self, "usage: notify LINK HANDLE HEX (your characteristic)"),
                }
            }
            ("advertise", _) if args.first() == Some(&"off") => {
                if self.adv_owner == Some(c) {
                    self.command(LE_ADV_ENABLE, &[0], c);
                    self.adv_owner = None;
                }
            }
            ("advertise", 0..=2) => {
                if self.adv_owner.is_some_and(|o| o != c) {
                    return err(self, "busy");
                }
                let name = args.first().copied().unwrap_or(NAME);
                let mut data = Vec::from([2, 0x01, 0x06]);
                if let Some(u) = args.get(1).and_then(|u| Uuid::parse(u)) {
                    let w = u.wire();
                    data.push(w.len() as u8 + 1);
                    data.push(if w.len() == 2 { 0x03 } else { 0x07 });
                    data.extend_from_slice(&w);
                }
                let mut rsp = Vec::new();
                let n = name.len().min(29);
                rsp.push(n as u8 + 1);
                rsp.push(0x09);
                rsp.extend_from_slice(&name.as_bytes()[..n]);
                if data.len() > 31 {
                    return err(self, "too much to advertise");
                }
                self.adv_owner = Some(c);
                let pad = |mut v: Vec<u8>| {
                    let len = v.len() as u8;
                    v.resize(31, 0);
                    v.insert(0, len);
                    v
                };
                // ADV_IND every 100 ms, public address, all channels.
                self.command(LE_ADV_PARAMS, &[0xa0, 0, 0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0], c);
                self.command(LE_ADV_DATA, &pad(data), c);
                self.command(LE_SCAN_RSP, &pad(rsp), c);
                self.command(LE_ADV_ENABLE, &[1], c);
            }
            // Settings (system): the bonds, pairing, forgetting, the BR/EDR probe.
            ("bonds", 0) if system => {
                for b in self.bonds.clone() {
                    let mut s = String::from("bond ");
                    b.addr.text_into(&mut s);
                    s.push_str(if b.hid { " hid " } else { " device " });
                    s.push_str(if b.authenticated { "authenticated " } else { "unauthenticated " });
                    s.push_str(&text::hex(b.name.as_bytes()));
                    self.line(c, s);
                }
                self.line(c, String::from("bonds ") + &dec(self.bonds.len() as u64));
            }
            ("pair", 1) if system => match Addr::parse(args[0]) {
                Some(a) => {
                    if let Some(i) = self.links.iter().position(|l| l.peer == a || l.identity == Some(a)) {
                        let h = self.links[i].handle;
                        self.links[i].pair_for = Some(c);
                        if self.links[i].central {
                            self.pair(h);
                        } else {
                            self.send(h, smp::CID, &[smp::SECURITY_REQUEST, smp::OUR_AUTH]);
                        }
                    } else if self.connecting.is_some() {
                        err(self, "busy");
                    } else {
                        self.connect(a, c, true);
                        self.line(c, String::from("pairing ") + args[0]);
                    }
                }
                None => err(self, "usage: pair aa:bb:cc:dd:ee:ff/p|r"),
            },
            ("forget", 1) if system => match Addr::parse(args[0]) {
                Some(a) => {
                    let before = self.bonds.len();
                    let at = self.bond_of(&a);
                    if let Some(b) = at {
                        let id = self.bonds[b].addr;
                        self.bonds.remove(b);
                        let linked: Vec<u16> = self.links.iter().filter(|l| l.identity == Some(id) || l.peer == a).map(|l| l.handle).collect();
                        for h in linked {
                            self.disconnect(h);
                        }
                    }
                    self.dirty |= self.bonds.len() != before;
                    self.line(c, String::from(if self.bonds.len() != before { "forgot " } else { "error not bonded " }) + args[0]);
                    self.scan_update();
                }
                None => err(self, "usage: forget aa:bb:cc:dd:ee:ff/p|r"),
            },
            ("trace", 1) if system => {
                self.trace = args[0] == "on";
                self.line(c, String::from("trace ") + args[0]);
            }
            ("inquiry", 0) if system => {
                if self.inquiry.is_none() {
                    self.inquiry = Some((c, 0));
                    // General inquiry, 5.12 s, any number of answers.
                    self.command(INQUIRY, &[0x33, 0x8b, 0x9e, 4, 0], NOBODY);
                }
            }
            ("features", 0) if system => {
                let mut s = String::from("features ");
                text::hex_into(&mut s, &self.features.unwrap_or_default());
                s.push_str(match self.features.map(|f| f[4] & 0x20 == 0) {
                    Some(true) => " br/edr=supported",
                    Some(false) => " br/edr=no",
                    None => " br/edr=unknown",
                });
                self.line(c, s);
            }
            #[cfg(any(test, violet_classic_trial))]
            ("a2dp-test", 1) if system && self.clients[c as usize].as_ref().is_some_and(|a| a.app == b"usb") => {
                if self.classic.is_some() || self.ask.is_some() || self.inquiry.is_some() {
                    err(self, "Bluetooth busy");
                } else if !self.features.is_some_and(|f| f[4] & 0x20 == 0) {
                    err(self, "Classic controller unavailable");
                } else if let Some(peer) = Addr::parse(args[0]).filter(|a| a.kind == 0 && a.b != [0; 6]) {
                    self.classic = Some(trial::Trial::start(self, c, peer));
                } else {
                    err(self, "usage: a2dp-test aa:bb:cc:dd:ee:ff/p");
                }
            }
            #[cfg(any(test, violet_classic_trial))]
            ("a2dp-stop", 0) if system && self.clients[c as usize].as_ref().is_some_and(|a| a.app == b"usb") => {
                self.classic_step(|trial, host| {
                    if trial.owner == c {
                        trial.stop(host, "stopped by user");
                    }
                    false
                });
            }
            _ => err(self, "unknown command"),
        }
        self.pump();
    }

    /// Time passes: connection, ATT and SMP timeouts.
    pub fn tick(&mut self, now: u64) {
        self.now = now;
        #[cfg(any(test, violet_classic_trial))]
        self.classic_step(|trial, host| {
            trial.poll(host);
            false
        });
        if self.connecting.is_none() && self.state == State::Ready {
            if let Some((a, owner, pair, tries)) = self.retry.take() {
                let mut s = String::from("bluetooth: connecting again to ");
                a.text_into(&mut s);
                self.note(s);
                self.connect_try(a, owner, pair, tries);
            }
        }
        if let Some((_, _, since, _)) = self.connecting {
            if now.saturating_sub(since) > CONNECT_MS && !self.cancelled {
                self.cancel_connect();
            }
        }
        let mut late = Vec::new();
        let mut timed_out = Vec::new();
        for l in self.links.iter_mut() {
            if l.client.timed_out(now) {
                late.push(l.handle);
            }
            if let Some(s) = l.smp.as_mut() {
                let outs = s.tick(now);
                if !outs.is_empty() {
                    late.push(l.handle);
                    // After SMP's timeout nothing more is sent on its channel
                    // (Vol 3 Part H 3.4); whoever asked hears pair-failed.
                    timed_out.push((l.handle, outs.into_iter().filter(|o| !matches!(o, smp::Out::Send(_))).collect::<Vec<_>>()));
                }
            }
        }
        for (h, outs) in timed_out {
            self.smp_out(h, outs);
        }
        for h in late {
            self.disconnect(h);
        }
        self.pump();
    }

    /// Each link's next ATT request, once the one before is answered.
    fn pump(&mut self) {
        for i in 0..self.links.len() {
            let mut found = Vec::new();
            let h = self.links[i].handle;
            while let Some(p) = self.links[i].client.next(self.now, &mut found) {
                self.send(h, gatt::CID, &p);
                if p[0] != gatt::WRITE_CMD {
                    break;
                }
            }
            if !found.is_empty() {
                self.found(h, found);
            }
            if i >= self.links.len() {
                break;
            }
        }
    }

    // ---- the bond store (/data/.bluetooth) ----

    /// The store as text: "violet-bt 1", "irk HEX", then a line per bond:
    /// "bond ADDR LTK IRK|- A|U H|D NAMEHEX".
    pub fn save(&mut self) -> Vec<u8> {
        self.dirty = false;
        let mut s = String::from("violet-bt 1\n");
        if let Some(k) = self.local_irk {
            s.push_str("irk ");
            text::hex_into(&mut s, &k);
            s.push('\n');
        }
        for b in &self.bonds {
            s.push_str("bond ");
            b.addr.text_into(&mut s);
            s.push(' ');
            text::hex_into(&mut s, &b.ltk);
            s.push(' ');
            match b.irk {
                Some(k) => text::hex_into(&mut s, &k),
                None => s.push('-'),
            }
            s.push_str(if b.authenticated { " a" } else { " u" });
            s.push_str(if b.hid { " h " } else { " d " });
            text::hex_into(&mut s, b.name.as_bytes());
            s.push('\n');
        }
        s.into_bytes()
    }
    /// Loads a store `save` wrote; lines that do not parse are dropped.
    pub fn load(&mut self, bytes: &[u8]) {
        let Ok(t) = core::str::from_utf8(bytes) else { return };
        let mut lines = t.lines();
        if lines.next() != Some("violet-bt 1") {
            return;
        }
        for l in lines {
            let w: Vec<&str> = l.split(' ').collect();
            let key = |s: &str| text::unhex(s).filter(|v| v.len() == 16).map(|v| { let mut k = [0u8; 16]; k.copy_from_slice(&v); k });
            match w.as_slice() {
                ["irk", k] => self.local_irk = key(k),
                ["bond", addr, ltk, irk, auth, kind, name] => {
                    let (Some(addr), Some(ltk)) = (Addr::parse(addr), key(ltk)) else { continue };
                    let name = text::unhex(name).and_then(|n| String::from_utf8(n).ok()).unwrap_or_default();
                    if self.bonds.len() < BONDS && !self.bonds.iter().any(|b| b.addr == addr) {
                        self.bonds.push(Bond { addr, irk: key(irk), ltk, authenticated: *auth == "a", hid: *kind == "h", name });
                    }
                }
                _ => {}
            }
        }
    }
}

/// `out` from the front of `pool`, or false with both untouched when it
/// holds fewer bytes.
fn draw(pool: &mut Vec<u8>, out: &mut [u8]) -> bool {
    if pool.len() < out.len() {
        return false;
    }
    let n = out.len();
    for (o, b) in out.iter_mut().zip(pool.drain(..n)) {
        *o = b;
    }
    true
}

/// `f` given random bytes from `pool`, and whether it ran short: then it
/// was handed zeros, and nothing it made may be used.
fn drawing<T>(pool: &mut Vec<u8>, f: impl FnOnce(&mut dyn FnMut(&mut [u8])) -> T) -> (T, bool) {
    let mut short = false;
    let r = {
        let mut rnd = |b: &mut [u8]| {
            if !draw(pool, b) {
                b.fill(0);
                short = true;
            }
        };
        f(&mut rnd)
    };
    (r, short)
}
