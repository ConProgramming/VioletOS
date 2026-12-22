//! The Open Runtime's side of the network bridge (component 28,
//! services/net), on AArch64: what net.rs is on AArch32, as requests
//! (services/net/proto.rs) to the process that runs net.rs.
//!
//! This process maps none of the pages Radio serves and holds no resolver
//! table: it forwards an app's socket calls, naming the app (its pid) as
//! the owner, and the bridge refuses a request about a slot that owner does
//! not hold. What it keeps is what forwarding needs: which owner each slot
//! it opened is for, and, for one pass of its loop, each slot's last state
//! (so poll, epoll and the waiters ask once a pass, not once a check). The
//! loopback budget and ports and the source of the last datagram stay here
//! (loopback.rs is between apps on the phone, never Radio).
//!
//! The names and signatures are net.rs's, so sockets.rs, device.rs,
//! guard.rs and timesync.rs call them as they do on AArch32.
use super::names::{self, Live};
use super::slots;
use crate::protocol::Message;
use alloc::string::String;
use alloc::vec::Vec;

#[path = "../../services/net/proto.rs"]
pub mod proto;
use proto::*;

pub const SLOTS: usize = slots::SLOTS;
pub const CMD_CONNECT: u32 = 1;
pub const CMD_CLOSE: u32 = 2;
pub const CMD_UDP: u32 = 3;
pub const CMD_LISTEN: u32 = 4;
pub const CMD_ACCEPT: u32 = 5;
pub const MAX_DATAGRAM: usize = 1472;
pub const IDLE: u32 = 0;
pub const CONNECTING: u32 = 1;
pub const OPEN: u32 = 2;
pub const PEER_CLOSED: u32 = 3;
pub const FAILED: u32 = 4;
pub const EHOSTUNREACH: i32 = -113;

/// How requests travel: the bridge's endpoint and the shared window on the
/// phone, the bridge's own code in memory on a host (tests/integration).
pub trait Link {
    fn call(&mut self, m: Message) -> Message;
    fn window(&mut self) -> &mut [u8];
}

#[cfg(target_os = "none")]
mod wire {
    use super::proto::WINDOW;
    use crate::protocol::Message;
    /// supervisor.c OPEN_SLOT_NET, OPEN_NET_WINDOW. (12 is sys.rs SLOT_PROBE.)
    const SLOT: u32 = 17;
    const WINDOW_VA: usize = 0x0919_0000;
    pub struct Wire;
    impl super::Link for Wire {
        fn call(&mut self, m: Message) -> Message {
            m.call(SLOT)
        }
        fn window(&mut self) -> &mut [u8] {
            unsafe { core::slice::from_raw_parts_mut(WINDOW_VA as *mut u8, WINDOW) }
        }
    }
    pub fn with<R>(f: impl FnOnce(&mut dyn super::Link) -> R) -> R {
        f(&mut Wire)
    }
}
#[cfg(target_os = "none")]
use wire::with;

#[cfg(not(target_os = "none"))]
pub mod host {
    use std::cell::RefCell;
    std::thread_local!(static LINK: RefCell<Option<Box<dyn super::Link>>> = RefCell::new(None));
    /// This thread's bridge (each host test has its own phone).
    pub fn set(link: Box<dyn super::Link>) {
        LINK.with(|l| *l.borrow_mut() = Some(link));
        super::forget_state();
    }
    pub fn with<R>(f: impl FnOnce(&mut dyn super::Link) -> R) -> R {
        LINK.with(|l| f(l.borrow_mut().as_mut().expect("no network bridge on this thread").as_mut()))
    }
}
#[cfg(not(target_os = "none"))]
use host::with;

/// What this side keeps (single-threaded, as the Open Runtime is).
struct State {
    /// The owner each slot was opened for, until it is closed.
    owners: [Option<u32>; SLOTS],
    /// Each slot's STATUS words this pass.
    status: [Option<[u32; 8]>; SLOTS],
    online: Option<u32>,
    /// Some closed slot was still delivering at the last answer.
    lingering: bool,
    /// The bridge's restarts after a fault (EIO answers).
    restarts: u32,
}
const FRESH: State = State { owners: [None; SLOTS], status: [None; SLOTS], online: None, lingering: false, restarts: 0 };
#[cfg(target_os = "none")]
struct Shared(core::cell::UnsafeCell<State>);
#[cfg(target_os = "none")]
unsafe impl Sync for Shared {}
#[cfg(target_os = "none")]
static STATE: Shared = Shared(core::cell::UnsafeCell::new(FRESH));
#[cfg(target_os = "none")]
fn state() -> &'static mut State {
    unsafe { &mut *STATE.0.get() }
}
/// On a host, one per thread (each test is a phone).
#[cfg(not(target_os = "none"))]
fn state() -> &'static mut State {
    std::thread_local!(static STATE: core::cell::UnsafeCell<State> = const { core::cell::UnsafeCell::new(FRESH) });
    STATE.with(|s| unsafe { &mut *s.get() })
}
#[cfg(not(target_os = "none"))]
fn forget_state() {
    *state() = FRESH;
}

fn call(m: Message) -> Message {
    let r = with(|l| l.call(m));
    // The bridge faulted on this request and the supervisor started it
    // again (services/net/process.rs): its resolver is empty, its slots
    // are kept. Nothing cached here is trusted for the rest of the pass.
    if r.op == EIO as u32 {
        let s = state();
        s.status = [None; SLOTS];
        s.online = None;
        s.restarts = s.restarts.wrapping_add(1);
        note_restart(s.restarts);
    }
    r
}
#[cfg(target_os = "none")]
fn note_restart(n: u32) {
    crate::process::Log::line(format_args!("net: the network bridge faulted and was started again ({} since boot): that request failed (EIO); open sockets go on, names are asked again", n));
}
#[cfg(not(target_os = "none"))]
fn note_restart(n: u32) {
    crate::log!("net: the network bridge faulted and was started again ({} since boot): that request failed (EIO); open sockets go on, names are asked again", n);
}
/// Times the bridge was started again after a fault (EIO answers seen).
pub fn restarts() -> u32 {
    state().restarts
}
/// Emulator test images only: make the bridge fault on a request (proto.rs
/// PROBE_FAULT). What that request got, and what the next one did.
#[cfg(net_fault_probe)]
pub fn probe_fault() -> (i32, u32) {
    let got = call(request(PROBE_FAULT, slots::SYSTEM, 0, 0, &[])).op as i32;
    (got, Net::new(true).online())
}
/// A request about `slot`, under the owner it was opened for.
fn about(op: u32, slot: usize, arg: u32, w: &[u32]) -> Result<Message, i32> {
    let owner = state().owners.get(slot).copied().flatten().ok_or(EBADF)?;
    if op != STATUS {
        state().status[slot] = None;
    }
    let r = call(request(op, owner, slot as u32, arg, w));
    result(&r).map(|_| r)
}
fn to_window(bytes: &[u8]) -> u32 {
    with(|l| {
        let w = l.window();
        let n = bytes.len().min(w.len());
        w[..n].copy_from_slice(&bytes[..n]);
        n as u32
    })
}
fn from_window(n: usize) -> Vec<u8> {
    with(|l| l.window()[..n.min(WINDOW)].to_vec())
}

// /dev/violet/vpn never owns a normal socket slot. The Radio owns
// the fixed-peer UDP transport, and the system app owns this packet handle.
pub fn vpn_open(owner: u32) -> Result<u32, i32> {
    result(&call(request(VPN_OPEN, owner, 0, 0, &[])))
}
pub fn vpn_write(owner: u32, claim: u32, data: &[u8]) -> Result<u32, i32> {
    if data.len() > 1473 { return Err(-90); }
    let len = to_window(data);
    result(&call(request(VPN_WRITE, owner, claim, len, &[])))
}
pub fn vpn_read(owner: u32, claim: u32, max: usize) -> Result<Vec<u8>, i32> {
    let r = call(request(VPN_READ, owner, claim, max.min(1473) as u32, &[]));
    result(&r).map(|n| from_window(n as usize))
}
pub fn vpn_poll(owner: u32, claim: u32) -> u32 {
    result(&call(request(VPN_POLL, owner, claim, 0, &[]))).unwrap_or(0x18)
}
pub fn vpn_close(owner: u32, claim: u32) {
    let _ = call(request(VPN_CLOSE, owner, claim, 0, &[]));
}
pub fn vpn_release(owner: u32) {
    let _ = call(request(VPN_RELEASE, owner, 0, 0, &[]));
}
pub fn vpn_status() -> u32 {
    result(&call(request(VPN_STATUS, 0, 0, 0, &[]))).unwrap_or(0)
}
pub fn vpn_stop() -> Result<u32, i32> {
    result(&call(request(VPN_STOP, 0, 0, 0, &[])))
}

pub fn in_use(slot: usize) -> bool {
    slot < SLOTS && state().owners[slot].is_some()
}
pub fn held(owner: u32) -> usize {
    state().owners.iter().filter(|o| **o == Some(owner)).count()
}
pub fn owner(slot: usize) -> Option<u32> {
    state().owners.get(slot).copied().flatten()
}
pub fn literal(ip: u32) -> String {
    alloc::format!("{}.{}.{}.{}", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255)
}
/// Close a connection (the last descriptor for it closed). The bridge may
/// keep it a while to deliver what was sent (net.rs `close`).
pub fn close(slot: usize) {
    if let Ok(r) = about(CLOSE, slot, 0, &[]) {
        state().lingering = r.value != 0;
    }
    if slot < SLOTS {
        state().owners[slot] = None;
        state().status[slot] = None;
    }
}
/// A new pass of the loop: states are asked again, and closes that linger
/// are finished (one request a pass, only while some close lingers).
pub fn linger_tick(_now: u64) {
    let s = state();
    s.status = [None; SLOTS];
    s.online = None;
    if s.lingering {
        s.lingering = call(request(TICK, slots::SYSTEM, 0, 0, &[])).value != 0;
    }
}
/// Every slot an owner holds goes, whatever descriptors still name them
/// (the bridge's RELEASE).
pub fn release(owner: u32) {
    call(request(RELEASE, owner, 0, 0, &[]));
    for o in state().owners.iter_mut().filter(|o| **o == Some(owner)) {
        *o = None;
    }
}

pub struct Net {
    /// The bridge answers (the board has a socket server).
    pub present: bool,
    /// Loopback connections open on the phone (loopback.rs).
    pub pipes: super::loopback::Budget,
    /// Where the next port 0 bind starts looking.
    pub next_port: u16,
    /// The source of the datagram read last (for recvfrom).
    pub last_from: (u32, u16),
}
impl Net {
    pub fn new(present: bool) -> Net {
        Net { present, pipes: super::loopback::Budget::new(), next_port: super::loopback::EPHEMERAL, last_from: (0, 0) }
    }
    fn status(&self, slot: usize) -> [u32; 8] {
        if let Some(w) = state().status.get(slot).copied().flatten() {
            return w;
        }
        let w = match about(STATUS, slot, 0, &[]) {
            Ok(r) => core::array::from_fn(|i| word(&r, i)),
            // A slot this side never opened (or closed): failed, nothing to move.
            Err(e) => [FAILED, (-e) as u32, 0, 0, 0, 0, 0, 0],
        };
        if slot < SLOTS {
            state().status[slot] = Some(w);
        }
        w
    }
    /// 0 offline, 1 joined network, 2 phone relay, 3 the emulator's host.
    pub fn online(&self) -> u32 {
        if !self.present {
            return 0;
        }
        *state().online.get_or_insert_with(|| call(request(ONLINE, slots::SYSTEM, 0, 0, &[])).value)
    }
    /// The Open Runtime's own stand-in address for a name; 0 if none.
    pub fn address_for(&mut self, name: &str) -> u32 {
        let n = to_window(name.as_bytes());
        call(request(RESOLVE, slots::SYSTEM, 0, n, &[])).value
    }
    /// The host an owner means by an address (net.rs `host_of`).
    pub fn host_of(&mut self, owner: u32, ip: u32) -> Option<String> {
        if !names::is_stand_in(ip) {
            return Some(literal(ip));
        }
        let r = call(request(HOST_OF, owner, 0, 0, &[ip]));
        (r.op == 0 && r.value == 1).then(|| String::from_utf8_lossy(&from_window(r.arg as usize)).into_owned())
    }
    pub fn is_stand_in(&self, ip: u32) -> bool {
        names::is_stand_in(ip)
    }
    pub fn forget(&mut self, owner: u32) {
        call(request(FORGET, owner, 0, 0, &[]));
    }
    /// An owner's DNS question to the phone's resolver, in the bridge:
    /// with the stand-in addresses this process's sockets hold.
    pub fn answer_dns(&mut self, owner: u32, query: &[u8], live: &Live) -> Option<Vec<u8>> {
        if query.len() > QUERY_MAX {
            return None;
        }
        let all = live.all || live.addresses.len() > LIVE_MAX;
        let count = if all { 0 } else { live.addresses.len() };
        let n = with(|l| {
            let w = l.window();
            w[..query.len()].copy_from_slice(query);
            for (k, a) in live.addresses.iter().take(count).enumerate() {
                w[QUERY_MAX + 4 * k..QUERY_MAX + 4 * k + 4].copy_from_slice(&a.to_le_bytes());
            }
            query.len() as u32
        });
        let r = call(request(DNS, owner, count as u32, n, &[all as u32]));
        (r.op == 0 && r.value > 0).then(|| from_window(r.value as usize))
    }
    fn open(&mut self, owner: u32, apps: usize, cmd: u32, w: [u32; 3]) -> Result<usize, i32> {
        if !self.present {
            return Err(-101);
        }
        let r = call(request(proto::OPEN, owner, cmd, apps as u32, &w));
        let slot = match result(&r) {
            Ok(slot) => slot as usize,
            Err(e) => {
                // Out of socket slots (slots.rs): said once a second at most,
                // since a browser asks again and again.
                if e == slots::EMFILE || e == slots::ENFILE {
                    static TOLD: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
                    let now = super::sys::now_ns();
                    if now.wrapping_sub(TOLD.load(core::sync::atomic::Ordering::Relaxed)) > 1_000_000_000 {
                        TOLD.store(now, core::sync::atomic::Ordering::Relaxed);
                        let held = state().owners.iter().flatten().count();
                        let own = state().owners.iter().flatten().filter(|&&o| o == owner).count();
                        crate::log!("net: no socket for owner {} ({}): {} of {} slots in use, {} its own", owner, if e == slots::EMFILE { "its share is taken" } else { "none free" }, held, SLOTS, own);
                    }
                }
                return Err(e);
            }
        };
        if slot >= SLOTS {
            return Err(EINVAL);
        }
        state().owners[slot] = Some(owner);
        state().status[slot] = None;
        Ok(slot)
    }
    /// A connection of the Open Runtime's own.
    pub fn connect(&mut self, ip: u32, port: u16) -> Result<usize, i32> {
        if ip == 0 {
            return Err(EHOSTUNREACH);
        }
        self.open(slots::SYSTEM, 0, CMD_CONNECT, [ip, 0, u32::from(port)])
    }
    pub fn connect_for(&mut self, owner: u32, apps: usize, ip: u32, port: u16) -> Result<usize, i32> {
        self.open(owner, apps, CMD_CONNECT, [ip, 0, u32::from(port)])
    }
    pub fn udp_open_for(&mut self, owner: u32, apps: usize) -> Result<usize, i32> {
        self.open(owner, apps, CMD_UDP, [0, 0, 0])
    }
    pub fn udp_bind_for(&mut self, owner: u32, apps: usize, port: u16) -> Result<usize, i32> {
        self.open(owner, apps, CMD_UDP, [0, 0, u32::from(port)])
    }
    pub fn listen_for(&mut self, owner: u32, apps: usize, port: u16, backlog: u32) -> Result<usize, i32> {
        self.open(owner, apps, CMD_LISTEN, [0, backlog, u32::from(port)])
    }
    pub fn accept_for(&mut self, owner: u32, apps: usize, listener: usize) -> Result<usize, i32> {
        self.open(owner, apps, CMD_ACCEPT, [0, listener as u32, 0])
    }
    pub fn waiting(&self, slot: usize) -> u32 {
        self.status(slot)[4]
    }
    pub fn state(&self, slot: usize) -> (u32, i32) {
        let w = self.status(slot);
        (w[0], w[1] as i32)
    }
    pub fn tx_space(&self, slot: usize) -> u32 {
        self.status(slot)[2]
    }
    pub fn rx_ready(&self, slot: usize) -> u32 {
        self.status(slot)[3]
    }
    pub fn send(&mut self, slot: usize, data: &[u8]) -> usize {
        let n = to_window(data);
        about(SEND, slot, n, &[]).map_or(0, |r| r.value as usize)
    }
    pub fn recv(&mut self, slot: usize, max: usize) -> Vec<u8> {
        match about(RECV, slot, max.min(WINDOW) as u32, &[]) {
            Ok(r) => from_window(r.value as usize),
            Err(_) => Vec::new(),
        }
    }
    pub fn local(&self, slot: usize) -> (u32, u16) {
        let w = self.status(slot);
        (w[5], w[6] as u16)
    }
    /// `owner`: whose resolved names `ip` is looked up in (the sender's; a
    /// forked child may send on its parent's socket).
    pub fn send_datagram(&mut self, slot: usize, owner: u32, ip: u32, port: u16, data: &[u8]) -> Result<bool, i32> {
        let n = to_window(&data[..data.len().min(MAX_DATAGRAM)]);
        about(SEND_DATAGRAM, slot, n, &[ip, u32::from(port), owner]).map(|r| r.value != 0)
    }
    pub fn recv_datagram(&mut self, slot: usize) -> Option<((u32, u16), Vec<u8>)> {
        let r = about(RECV_DATAGRAM, slot, 0, &[]).ok()?;
        Some(((word(&r, 0), word(&r, 1) as u16), from_window(r.value as usize)))
    }
    pub fn send_closed(&self, slot: usize) -> bool { self.status(slot)[7] != 0 }
    pub fn shutdown_send(&mut self, slot: usize) {
        let _ = about(SHUTDOWN, slot, 0, &[]);
    }
}
