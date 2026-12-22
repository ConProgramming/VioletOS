//! System VPN packet transport between the network bridge and Radio.
//! No app maps these pages. The bridge owns the sole packet descriptor,
//! and the Radio owns the underlay socket and the L3 interface.
use core::sync::atomic::{AtomicU32, Ordering};

const MAGIC: u32 = 0x31504e56;
const SIGNATURE: usize = 0x40;
const COMMAND: usize = 0x44;
const COMMAND_ACK: usize = 0x48;
const MODE: usize = 0x4c;
const STATUS: usize = 0x50;
const LOCAL: usize = 0x54;
const PEER: usize = 0x58;
const DNS: usize = 0x5c;
const PORT: usize = 0x60;
const MTU: usize = 0x64;
const FROM_RADIO: usize = 0x68;
const FROM_ACK: usize = 0x6c;
const FROM_KIND: usize = 0x70;
const FROM_LEN: usize = 0x74;
const TO_RADIO: usize = 0x78;
const TO_ACK: usize = 0x7c;
const TO_KIND: usize = 0x80;
const TO_LEN: usize = 0x84;
const CLAIM: usize = 0x88;
const HEARTBEAT: usize = 0x8c;
const RESOLVE_SEQ: usize = 0x90;
const RESOLVE_ACK: usize = 0x94;
const RESOLVE_CLAIM: usize = 0x98;
const RESOLVE_LEN: usize = 0x9c;
const RESOLVE_IP: usize = 0xa0;
const FROM_BUF: usize = 0x100;
const TO_BUF: usize = 0x700;
const RESOLVE_NAME: usize = 0xd00;
const START: u32 = 1;
const STOP: u32 = 2;
const LOCK: u32 = 3;
const REVOKED: u32 = 4;

const EPROTO: i32 = -71;
const ENETDOWN: i32 = -100;
const EBADF: i32 = -9;
const EAGAIN: i32 = -11;
const EBUSY: i32 = -16;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EMSGSIZE: i32 = -90;
const EHOSTUNREACH: i32 = -113;
const MAX_OUTER: usize = 1472;
const MAX_FRAME: usize = MAX_OUTER + 1;

fn word(offset: usize) -> &'static AtomicU32 {
    // The NET2 page is aligned, and only the bridge/Radio own these words.
    unsafe { &*((super::base() + offset) as *const AtomicU32) }
}
fn get(offset: usize) -> u32 { word(offset).load(Ordering::Acquire) }
fn put(offset: usize, value: u32) { word(offset).store(value, Ordering::Release); }
fn heartbeat() { put(HEARTBEAT, get(HEARTBEAT).wrapping_add(1)); }
fn copy_out(offset: usize, data: &[u8]) {
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), (super::base() + offset) as *mut u8, data.len()); }
}
fn copy_in(offset: usize, data: &mut [u8]) {
    unsafe { core::ptr::copy_nonoverlapping((super::base() + offset) as *const u8, data.as_mut_ptr(), data.len()); }
}

#[derive(Clone, Copy)]
struct Config {
    local: u32,
    peer: u32,
    dns: u32,
    port: u16,
    mtu: u16,
}
fn real_ipv4(ip: u32) -> bool {
    let first = ip >> 24;
    first != 0 && first != 127 && first < 224 && ip & 0xfffe_0000 != 0xc612_0000
}

fn valid_hostname(name: &[u8]) -> bool {
    let Some(last) = name.rsplit(|b| *b == b'.').next() else { return false; };
    let numeric_tail = last.iter().all(u8::is_ascii_digit) ||
        ((last.starts_with(b"0x") || last.starts_with(b"0X")) && last[2..].iter().all(u8::is_ascii_hexdigit));
    name.len() <= 253 && name.contains(&b'.') && !numeric_tail &&
        name.split(|b| *b == b'.').all(|label| !label.is_empty() && label.len() <= 63 &&
            label[0] != b'-' && label[label.len() - 1] != b'-' &&
            label.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-'))
}

fn resolver_off() -> bool {
    get(SIGNATURE) == MAGIC && matches!(get(MODE), 0 | STOP) &&
        get(STATUS) == 0 && get(COMMAND) == get(COMMAND_ACK)
}

impl Config {
    fn decode(data: &[u8]) -> Result<Self, i32> {
        if data.len() != 20 || &data[..4] != b"VPN1" { return Err(EINVAL); }
        let ip = |i| u32::from_be_bytes(data[i..i + 4].try_into().unwrap());
        let c = Self { local: ip(4), peer: ip(8), dns: ip(12),
            port: u16::from_be_bytes(data[16..18].try_into().unwrap()),
            mtu: u16::from_be_bytes(data[18..20].try_into().unwrap()) };
        if !real_ipv4(c.local) || !real_ipv4(c.peer) || !real_ipv4(c.dns) ||
            c.local == c.peer || c.port == 0 || !(1280..=1420).contains(&c.mtu) {
            return Err(EINVAL);
        }
        Ok(c)
    }
    fn valid_inner(&self, data: &[u8], inbound: bool) -> bool {
        if data.len() < 20 || data.len() > usize::from(self.mtu) || data[0] >> 4 != 4 { return false; }
        let header = usize::from(data[0] & 15) * 4;
        if header < 20 || header > data.len() || usize::from(u16::from_be_bytes([data[2], data[3]])) != data.len() {
            return false;
        }
        let address = if inbound { 16 } else { 12 };
        u32::from_be_bytes(data[address..address + 4].try_into().unwrap()) == self.local
    }
}

/// Enqueue a control transition. A pending START/LOCK already bars physical
/// egress in Radio. The bridge never publishes packet data until the command
/// was acknowledged. Only an explicit STOP permits the physical route again.
fn command(mode: u32, config: Option<Config>) {
    if let Some(c) = config {
        put(LOCAL, c.local);
        put(PEER, c.peer);
        put(DNS, c.dns);
        put(PORT, u32::from(c.port));
        put(MTU, u32::from(c.mtu));
    }
    put(FROM_ACK, get(FROM_RADIO));
    put(MODE, mode);
    put(COMMAND, get(COMMAND).wrapping_add(1));
}

/// The bridge's connection to the image-owned service, not the VPN keys.
/// The claim generation survives bridge restarts in the NET2 page and
/// prevents old duplicated descriptors from operating a new session.
pub struct Service {
    session: Option<(u32, u32)>,
    config: Option<Config>,
    lookup: Option<u32>,
}
impl Service {
    pub const fn new() -> Self { Self { session: None, config: None, lookup: None } }
    pub fn after_fault() -> Self {
        if get(SIGNATURE) == MAGIC { put(RESOLVE_CLAIM, 0); }
        if get(SIGNATURE) == MAGIC && matches!(get(MODE), START | LOCK) {
            command(LOCK, None);
        }
        Self::new()
    }
    pub fn open(&mut self, owner: u32) -> Result<u32, i32> {
        if get(SIGNATURE) != MAGIC { return Err(ENODEV); }
        if owner == 0 { return Err(EBADF); }
        if self.session.is_some() { return Err(EBUSY); }
        let claim = get(CLAIM).wrapping_add(1).max(1);
        put(CLAIM, claim);
        heartbeat();
        self.session = Some((owner, claim));
        Ok(claim)
    }
    fn held(&self, owner: u32, claim: u32) -> Result<(), i32> {
        if self.session == Some((owner, claim)) { Ok(()) } else { Err(EBADF) }
    }
    fn active(&self) -> Result<Config, i32> {
        let c = self.config.ok_or(EAGAIN)?;
        if get(SIGNATURE) != MAGIC { return Err(ENETDOWN); }
        if get(MODE) != START { return Err(EBADF); }
        if get(COMMAND) != get(COMMAND_ACK) { return Err(EAGAIN); }
        // Radio can reopen a carrier-failed interface; a rebooted or expired
        // claim cannot silently re-authorize itself on the old descriptor.
        if get(STATUS) == REVOKED { return Err(EBADF); }
        if get(STATUS) != 2 { return Err(ENETDOWN); }
        Ok(c)
    }
    fn cancel_lookup(&mut self) {
        if self.lookup.take().is_some() { put(RESOLVE_CLAIM, 0); }
    }

    fn begin_lookup(&mut self, claim: u32, name: &[u8]) -> Result<u32, i32> {
        if !resolver_off() { return Err(ENETDOWN); }
        if self.lookup.is_some() { return Err(EBUSY); }
        if !valid_hostname(name) { return Err(EINVAL); }
        // The query is visible only to Radio while the route is off. The
        // claim and sequence bind its one response to this exact descriptor.
        copy_out(RESOLVE_NAME, name);
        put(RESOLVE_LEN, name.len() as u32);
        put(RESOLVE_CLAIM, claim);
        let seq = get(RESOLVE_SEQ).wrapping_add(1).max(1);
        put(RESOLVE_SEQ, seq);
        self.lookup = Some(seq);
        Ok((name.len() + 4) as u32)
    }

    fn read_lookup(&mut self, claim: u32, out: &mut [u8]) -> Result<u32, i32> {
        let seq = self.lookup.ok_or(EAGAIN)?;
        if !resolver_off() || get(RESOLVE_CLAIM) != claim {
            self.cancel_lookup();
            return Err(ENETDOWN);
        }
        if get(RESOLVE_ACK) != seq { return Err(EAGAIN); }
        if out.len() < 4 { return Err(EMSGSIZE); }
        let ip = get(RESOLVE_IP);
        self.cancel_lookup();
        if !real_ipv4(ip) { return Err(EHOSTUNREACH); }
        out[..4].copy_from_slice(&ip.to_be_bytes());
        Ok(4)
    }

    pub fn write(&mut self, owner: u32, claim: u32, data: &[u8]) -> Result<u32, i32> {
        self.held(owner, claim)?;
        heartbeat();
        if self.config.is_none() {
            if get(SIGNATURE) != MAGIC { return Err(ENODEV); }
            if let Some(name) = data.strip_prefix(b"VPNR") { return self.begin_lookup(claim, name); }
            if self.lookup.is_some() { return Err(EBUSY); }
            let config = Config::decode(data)?;
            command(START, Some(config));
            self.config = Some(config);
            return Ok(data.len() as u32);
        }
        let c = self.active()?;
        if data.len() < 2 || data.len() > MAX_FRAME { return Err(EMSGSIZE); }
        let (kind, packet) = (u32::from(data[0]), &data[1..]);
        if kind != 2 && (kind != 1 || !c.valid_inner(packet, true)) { return Err(EINVAL); }
        let seq = get(TO_RADIO);
        if seq != get(TO_ACK) { return Err(EAGAIN); }
        copy_out(TO_BUF, packet);
        put(TO_KIND, kind);
        put(TO_LEN, packet.len() as u32);
        put(TO_RADIO, seq.wrapping_add(1));
        Ok(data.len() as u32)
    }
    pub fn read(&mut self, owner: u32, claim: u32, out: &mut [u8]) -> Result<u32, i32> {
        self.held(owner, claim)?;
        heartbeat();
        if self.config.is_none() { return self.read_lookup(claim, out); }
        let c = self.active()?;
        let seq = get(FROM_RADIO);
        if seq == get(FROM_ACK) { return Err(EAGAIN); }
        let n = get(FROM_LEN) as usize;
        let kind = get(FROM_KIND);
        if n == 0 || n > MAX_OUTER || !matches!(kind, 1 | 2) {
            put(FROM_ACK, seq);
            command(LOCK, None);
            return Err(EPROTO);
        }
        if out.len() < n + 1 { return Err(EMSGSIZE); }
        copy_in(FROM_BUF, &mut out[1..n + 1]);
        put(FROM_ACK, seq);
        if kind == 1 && !c.valid_inner(&out[1..n + 1], false) {
            // An old or non-local packet may never reach the encryptor.
            return Err(EAGAIN);
        }
        out[0] = kind as u8;
        Ok((n + 1) as u32)
    }
    pub fn poll(&self, owner: u32, claim: u32) -> Result<u32, i32> {
        self.held(owner, claim)?;
        heartbeat();
        if self.config.is_none() {
            return Ok(match self.lookup {
                Some(_) if !resolver_off() || get(RESOLVE_CLAIM) != claim => 0x18,
                Some(seq) => u32::from(get(RESOLVE_ACK) == seq),
                None => 4,
            });
        }
        match self.active() {
            Ok(_) => Ok(u32::from(get(FROM_RADIO) != get(FROM_ACK)) |
                (u32::from(get(TO_RADIO) == get(TO_ACK)) << 2)),
            Err(EAGAIN) => Ok(0),
            Err(_) => Ok(0x18),
        }
    }
    pub fn close(&mut self, owner: u32, claim: u32) -> Result<u32, i32> {
        self.held(owner, claim)?;
        self.release(owner);
        Ok(0)
    }
    pub fn release(&mut self, owner: u32) {
        if self.session.is_some_and(|s| s.0 == owner) {
            self.cancel_lookup();
            if self.config.take().is_some() { command(LOCK, None); }
            self.session = None;
        }
    }
    /// State as displayed by the system control (unsupported, off,
    /// starting, running, locked). Running means the interface is up;
    /// it does not claim an authenticated WireGuard handshake yet.
    pub fn status(&self) -> u32 {
        if get(SIGNATURE) != MAGIC { return 0; }
        match get(MODE) {
            START if get(COMMAND) != get(COMMAND_ACK) => 2,
            START if get(STATUS) == 2 => 3,
            START | LOCK => 4,
            STOP if get(COMMAND) != get(COMMAND_ACK) => 4,
            _ => 1,
        }
    }
    pub fn stop(&mut self) -> Result<u32, i32> {
        if get(SIGNATURE) != MAGIC { return Err(ENODEV); }
        self.cancel_lookup();
        self.config = None;
        self.session = None;
        command(STOP, None);
        Ok(0)
    }
}

#[cfg(not(target_os = "none"))]
pub mod host {
    use super::*;
    pub fn support() { put(SIGNATURE, MAGIC); }
    pub fn command_mode() -> u32 { get(MODE) }
    pub fn settings() -> [u32; 5] { [get(LOCAL), get(PEER), get(DNS), get(PORT), get(MTU)] }
    pub fn lookup_request() -> (u32, u32, alloc::vec::Vec<u8>) {
        let mut name = alloc::vec![0; get(RESOLVE_LEN) as usize];
        copy_in(RESOLVE_NAME, &mut name);
        (get(RESOLVE_SEQ), get(RESOLVE_CLAIM), name)
    }
    pub fn lookup_reply(seq: u32, ip: u32) {
        put(RESOLVE_IP, ip);
        put(RESOLVE_ACK, seq);
    }
    pub fn acknowledge(status: u32) {
        put(TO_ACK, get(TO_RADIO));
        put(STATUS, status);
        put(COMMAND_ACK, get(COMMAND));
    }
    pub fn send(kind: u32, data: &[u8]) -> bool {
        let seq = get(FROM_RADIO);
        if seq != get(FROM_ACK) { return false; }
        copy_out(FROM_BUF, data);
        put(FROM_LEN, data.len() as u32);
        put(FROM_KIND, kind);
        put(FROM_RADIO, seq.wrapping_add(1));
        true
    }
    pub fn receive(out: &mut [u8]) -> Option<(u32, usize)> {
        let seq = get(TO_RADIO);
        if seq == get(TO_ACK) { return None; }
        let n = get(TO_LEN) as usize;
        copy_in(TO_BUF, &mut out[..n]);
        let kind = get(TO_KIND);
        put(TO_ACK, seq);
        Some((kind, n))
    }
}
