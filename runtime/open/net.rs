//! TCP and UDP for open apps, through pages shared with Radio (on the handset) or with
//! the emulator's host relay (in QEMU). The layout ("NET2") matches
//! targets/moto-g-pure/ip/sockets.c and tools/net_relay.py; tools/test_net_layout.py
//! checks that the three agree.
//!
//! Page 0: word 0 the magic, word 1 how the server is online, words 2-4 the
//! slots it serves and the ring sizes. A server with another magic or other
//! ring sizes is treated as no network at all. Slot headers of 512 bytes
//! follow from page 1 (16 words, then from byte 64 a name of up to 253 bytes
//! and its NUL; the rest is spare). Each slot has an 8 KiB send ring and a
//! 16 KiB receive ring: slots 0-8 from byte 0x5000, slots 9-31 from byte
//! 0x43000 (the Bluetooth pages, hci.rs, sit between the two runs).
//!
//! Of a slot's ring words the Open Runtime writes 7 (queued to send), 10
//! (read) and 11, the server 8 (sent) and 9 (received). The server empties
//! its two when it takes a command, so until it has (`taken`) they may
//! still be the slot's previous connection's, perhaps another app's: nothing
//! is read, and what is queued to send counts from zero.
//!
//! slots.rs decides who may take a slot; names.rs is the resolver's table.
//! A listening slot (CMD_LISTEN) holds no connection: the server counts the
//! connections waiting on it in word 15, and each accept (CMD_ACCEPT) takes
//! one into a slot of its own, so accepted connections count against the
//! app's share like any other. Loopback sockets never come here (loopback.rs).
//!
//! DNS never leaves the phone as a query: the Open Runtime answers a program's
//! UDP queries to port 53 itself, giving each name an address in 198.18.0.0/15,
//! and a connect to such an address hands Radio the name instead. Radio then
//! resolves it on a joined network, or lets the phone's relay resolve it.
//!
//! On AArch64 this file runs in the network bridge (component 28,
//! services/net), which alone maps these pages beside Radio; the Open
//! Runtime forwards its apps' calls there (netlink.rs). On AArch32 the Open
//! Runtime still maps them and runs this file itself.
use super::names::{self, Lookup, Names};
use super::slots;
#[path = "vpn_mailbox.rs"]
pub mod vpn_mailbox;
use alloc::string::String;
use alloc::vec::Vec;

/// Where the pages are: BASE in the process that serves them (the
/// supervisor maps them there), a buffer of this thread's on a host.
const BASE: usize = 0x0940_0000;
#[cfg(target_os = "none")]
fn base() -> usize {
    BASE
}
#[cfg(not(target_os = "none"))]
fn base() -> usize {
    host::base()
}
/// The pages on a host (tests/integration): one buffer per thread, which a
/// test's stand-in Radio serves through `host::word`.
#[cfg(not(target_os = "none"))]
pub mod host {
    use std::cell::RefCell;
    /// The bytes the supervisor maps.
    #[cfg(not(any(wide_sockets, fogona_wide_sockets)))]
    pub const BYTES: usize = 0xd0000;
    #[cfg(wide_sockets)]
    pub const BYTES: usize = 0x24d000;
    #[cfg(fogona_wide_sockets)]
    pub const BYTES: usize = 0xa43000;
    std::thread_local!(static PAGES: RefCell<Vec<u32>> = RefCell::new(Vec::new()));
    pub fn base() -> usize {
        PAGES.with(|p| {
            let mut p = p.borrow_mut();
            if p.is_empty() {
                *p = vec![0; BYTES / 4];
            }
            p.as_ptr() as usize
        })
    }
    /// Slot `slot`'s header word `i`, as the server sees it.
    pub fn word(slot: usize, i: usize) -> *mut u32 {
        super::word(slot, i)
    }
    /// The server's side of slot `slot`'s rings: (send ring, receive ring).
    pub fn rings(slot: usize) -> (*const u8, *mut u8) {
        (super::tx(slot) as *const u8, super::rx(slot) as *mut u8)
    }
    /// Page 0: the server's magic, how it is online and what it serves.
    pub fn serve(online: u32, slots: u32) {
        let page = base() as *mut u32;
        unsafe {
            for (i, v) in [super::MAGIC, online, slots, super::TX, super::RX].iter().enumerate() {
                page.add(i).write_volatile(*v);
            }
        }
    }
}
#[cfg(target_arch = "arm")]
pub fn vpn_open(_: u32) -> Result<u32, i32> { Err(-19) }
#[cfg(target_arch = "arm")]
pub fn vpn_write(_: u32, _: u32, _: &[u8]) -> Result<u32, i32> { Err(-19) }
#[cfg(target_arch = "arm")]
pub fn vpn_read(_: u32, _: u32, _: usize) -> Result<Vec<u8>, i32> { Err(-19) }
#[cfg(target_arch = "arm")]
pub fn vpn_poll(_: u32, _: u32) -> u32 { 0x18 }
#[cfg(target_arch = "arm")]
pub fn vpn_close(_: u32, _: u32) {}
#[cfg(target_arch = "arm")]
pub fn vpn_release(_: u32) {}
#[cfg(target_arch = "arm")]
pub fn vpn_status() -> u32 { 0 }
#[cfg(target_arch = "arm")]
pub fn vpn_stop() -> Result<u32, i32> { Err(-19) }
pub const SLOTS: usize = slots::SLOTS;
#[cfg(not(any(wide_sockets, fogona_wide_sockets)))]
const TX: u32 = 8192;
#[cfg(wide_sockets)]
const TX: u32 = 8192;
#[cfg(fogona_wide_sockets)]
const TX: u32 = 65536;
const _: () = assert!(TX & (TX - 1) == 0);
/// The receive ring, which is also each connection's TCP window in Radio
/// (lwipopts.h): 256 KiB on Moto G Play 2024 (`fogona_wide_sockets`), 64 KiB
/// on Moto G Pure (`wide_sockets`), and 16 KiB elsewhere.
#[cfg(not(any(wide_sockets, fogona_wide_sockets)))]
const RX: u32 = 16384;
#[cfg(wide_sockets)]
const RX: u32 = 65536;
#[cfg(fogona_wide_sockets)]
const RX: u32 = 262144;
const STRIDE: usize = (TX + RX) as usize;
const MAGIC: u32 = 0x3254_454e;
/// Slot headers: where they start, and the size of one.
const HEADERS: usize = 0x1000;
const HEADER: usize = 512;
/// The name field of a header: from byte 64, NUL-terminated.
const NAME: usize = 256;
// After the name, Radio publishes whether lwIP still owns outgoing payload.
const TX_PENDING: usize = (64 + NAME) / 4;
/// Rings: the first run of slots, how many it holds, and the second run.
const RINGS_A: usize = 0x5000;
#[cfg(not(any(wide_sockets, fogona_wide_sockets)))]
const FIRST: usize = 9;
#[cfg(wide_sockets)]
const FIRST: usize = 3;
#[cfg(fogona_wide_sockets)]
const FIRST: usize = 0;
const RINGS_B: usize = 0x4_3000;
pub const CMD_CONNECT: u32 = 1;
pub const CMD_CLOSE: u32 = 2;
/// Open a UDP socket: the rings then carry datagrams, each a little-endian
/// u16 length of what follows, the IPv4 address (u32), the port (u16), a
/// name length (u8, sending only) and name, then the payload. Radio puts the
/// socket's local port in word 12 and the address it has on the network in 13.
pub const CMD_UDP: u32 = 3;
/// Listen for connections from the network: word 5 the backlog, word 6 the
/// port (never 0: the Open Runtime picks ports, loopback.rs). Radio listens
/// on every address the phone has; OPEN once listening (word 12 the port, 13
/// the phone's address), and word 15 counts the connections waiting to be
/// accepted. FAILED with EADDRINUSE, or EOPNOTSUPP through the phone's relay
/// (it carries outgoing connections only).
pub const CMD_LISTEN: u32 = 4;
/// Take the oldest connection waiting on a listening slot (word 5) of the
/// same owner: OPEN (or PEER_CLOSED) with the peer's port in word 12 and its
/// address in 13; FAILED with EAGAIN when none is waiting, EINVAL when word 5
/// is not that owner's listener.
pub const CMD_ACCEPT: u32 = 5;
/// The largest UDP payload an app can send.
pub const MAX_DATAGRAM: usize = 1472;
pub const IDLE: u32 = 0;
pub const CONNECTING: u32 = 1;
pub const OPEN: u32 = 2;
pub const PEER_CLOSED: u32 = 3;
pub const FAILED: u32 = 4;
const ENETUNREACH: i32 = -101;
/// A stand-in address whose name the resolver no longer has.
pub const EHOSTUNREACH: i32 = -113;

fn word(slot: usize, i: usize) -> *mut u32 {
    (base() + HEADERS + slot * HEADER + i * 4) as *mut u32
}
fn get(slot: usize, i: usize) -> u32 {
    unsafe { word(slot, i).read_volatile() }
}
fn set(slot: usize, i: usize, v: u32) {
    unsafe { word(slot, i).write_volatile(v) }
}
#[allow(unused_comparisons)]
fn tx(slot: usize) -> *mut u8 {
    (base() + if slot < FIRST { RINGS_A + slot * STRIDE } else { RINGS_B + (slot - FIRST) * STRIDE }) as *mut u8
}
fn rx(slot: usize) -> *const u8 {
    unsafe { tx(slot).add(TX as usize) }
}
/// The server has taken the slot's last command: its rings are this use's.
fn taken(slot: usize) -> bool {
    get(slot, 0) == get(slot, 2)
}

/// Who holds each slot. The process serving the pages is single-threaded
/// (a host test has a table per thread: each is a phone).
#[cfg(target_os = "none")]
struct Shared(core::cell::UnsafeCell<slots::Table>);
#[cfg(target_os = "none")]
unsafe impl Sync for Shared {}
#[cfg(target_os = "none")]
static TABLE: Shared = Shared(core::cell::UnsafeCell::new(slots::Table::new()));
#[cfg(target_os = "none")]
fn table() -> &'static mut slots::Table {
    unsafe { &mut *TABLE.0.get() }
}
#[cfg(not(target_os = "none"))]
fn table() -> &'static mut slots::Table {
    std::thread_local!(static TABLE: core::cell::UnsafeCell<slots::Table> = const { core::cell::UnsafeCell::new(slots::Table::new()) });
    TABLE.with(|t| unsafe { &mut *t.get() })
}

/// The slot holds a connection that has not been closed.
pub fn in_use(slot: usize) -> bool {
    table().in_use(slot)
}

/// Slots an owner (a pid, or slots::SYSTEM) holds.
pub fn held(owner: u32) -> usize {
    table().held(owner)
}

/// Who holds a slot (a pid, or slots::SYSTEM).
pub fn owner(slot: usize) -> Option<u32> {
    table().owner(slot)
}

/// An address in dotted form.
pub fn literal(ip: u32) -> String {
    alloc::format!("{}.{}.{}.{}", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255)
}

/// Close a connection; called when the last descriptor for it closes.
pub fn close(slot: usize) {
    if !table().in_use(slot) {
        return;
    }
    // A socket with bytes the server has not sent yet lingers, and is closed
    // once they are gone (a stream also once the peer has closed: it is shut
    // for sending, so the server sends them, then FIN), or after LINGER_NS
    // (linger_tick). As on Linux, `send` then `close` (or exit) delivers
    // what was sent, a datagram included.
    let stream = matches!(get(slot, 1), CMD_CONNECT | CMD_ACCEPT);
    let state = get(slot, 3);
    let stream_active = stream && matches!(state, OPEN | PEER_CLOSED);
    let datagram_active = get(slot, 1) == CMD_UDP && state == OPEN;
    let queued = get(slot, 7) != get(slot, 8);
    core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
    let wait_peer_ack = stream && state == PEER_CLOSED && get(slot, TX_PENDING) != 0;
    if taken(slot) && (((stream_active || datagram_active) && queued) || wait_peer_ack) {
        let l = lingering();
        if l.0 & (1 << slot) == 0 {
            if stream { set(slot, 11, 1); }
            l.0 |= 1 << slot;
            l.1[slot] = super::sys::now_ns() + LINGER_NS;
        }
        return;
    }
    finish_close(slot);
}

fn finish_close(slot: usize) {
    lingering().0 &= !(1 << slot);
    set(slot, 1, CMD_CLOSE);
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    set(slot, 0, get(slot, 0).wrapping_add(1));
    table().free(slot);
}

/// Close every slot `owner` holds (its app ended; the network bridge's
/// RELEASE): what the Open Runtime's descriptors did not close.
pub fn release(owner: u32) {
    for slot in 0..SLOTS {
        if table().owner(slot) == Some(owner) {
            close(slot);
        }
    }
}
/// Some closed socket is still delivering what it sent (linger_tick has work).
pub fn lingers() -> bool {
    lingering().0 != 0
}

/// How long a closed stream may keep its slot to deliver what it sent.
const LINGER_NS: u64 = 5_000_000_000;
/// Closed streams still delivering (a bit per slot) and when each gives up.
#[cfg(target_os = "none")]
struct Linger(core::cell::UnsafeCell<(u32, [u64; SLOTS])>);
#[cfg(target_os = "none")]
unsafe impl Sync for Linger {}
#[cfg(target_os = "none")]
static LINGER: Linger = Linger(core::cell::UnsafeCell::new((0, [0; SLOTS])));
#[cfg(target_os = "none")]
fn lingering() -> &'static mut (u32, [u64; SLOTS]) {
    unsafe { &mut *LINGER.0.get() }
}
#[cfg(not(target_os = "none"))]
fn lingering() -> &'static mut (u32, [u64; SLOTS]) {
    std::thread_local!(static LINGER: core::cell::UnsafeCell<(u32, [u64; SLOTS])> = const { core::cell::UnsafeCell::new((0, [0; SLOTS])) });
    LINGER.with(|l| unsafe { &mut *l.get() })
}
/// Finish the closes that were waiting: sent and answered with the peer's
/// close, failed, or out of time. Run from the loop.
pub fn linger_tick(now: u64) {
    let pending = lingering().0;
    for slot in 0..SLOTS {
        if pending & (1 << slot) == 0 { continue; }
        let empty = get(slot, 7) == get(slot, 8);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let state = get(slot, 3);
        let finished = get(slot, 1) == CMD_UDP || (state == PEER_CLOSED && get(slot, TX_PENDING) == 0);
        if (empty && finished) || state == FAILED || now > lingering().1[slot] {
            finish_close(slot);
        }
    }
}

pub struct Net {
    /// The pages are mapped (the board has a socket server).
    pub present: bool,
    /// Loopback connections open on the phone (loopback.rs).
    pub pipes: super::loopback::Budget,
    /// Where the next port 0 bind starts looking.
    pub next_port: u16,
    /// The resolver's table of stand-in addresses.
    pub names: Names,
    /// The source of the datagram read last (for recvfrom).
    pub last_from: (u32, u16),
}
impl Net {
    pub fn new(present: bool) -> Net {
        Net { present, pipes: super::loopback::Budget::new(), next_port: super::loopback::EPHEMERAL, names: Names::new(), last_from: (0, 0) }
    }
    /// Slots the server serves; 0 unless it speaks this layout.
    fn served(&self) -> usize {
        if !self.present {
            return 0;
        }
        let page = base() as *const u32;
        unsafe {
            if page.read_volatile() != MAGIC || page.add(3).read_volatile() != TX || page.add(4).read_volatile() != RX {
                return 0;
            }
            (page.add(2).read_volatile() as usize).min(SLOTS)
        }
    }
    /// 0 offline, 1 joined network, 2 phone relay, 3 the emulator's host.
    pub fn online(&self) -> u32 {
        if self.served() == 0 {
            return 0;
        }
        unsafe { (base() as *const u32).add(1).read_volatile() }
    }
    /// The Open Runtime's own stand-in address for a name (the Sentinel's
    /// endpoints); 0, which no connect accepts, if the table cannot hold it.
    pub fn address_for(&mut self, name: &str) -> u32 {
        self.names.resolve(slots::SYSTEM, name, &mut |_| false).unwrap_or(0)
    }
    /// The host an owner means by an address: the name behind a stand-in
    /// address, or the address in dotted form. None for a stand-in address
    /// this owner has no name for; that is never a real destination.
    pub fn host_of(&mut self, owner: u32, ip: u32) -> Option<String> {
        match self.names.lookup(owner, ip) {
            Lookup::Name(n) => Some(String::from(n)),
            Lookup::Stale => None,
            Lookup::Literal => Some(literal(ip)),
        }
    }
    /// An address the resolver hands out for names.
    pub fn is_stand_in(&self, ip: u32) -> bool {
        names::is_stand_in(ip)
    }
    /// Forget what an owner resolved (its app exited).
    pub fn forget(&mut self, owner: u32) {
        self.names.purge(owner);
    }
    /// Answer an owner's DNS question to the resolver (names::answer),
    /// never giving a name an address `live` holds.
    pub fn answer_dns(&mut self, owner: u32, query: &[u8], live: &names::Live) -> Option<Vec<u8>> {
        names::answer(&mut self.names, owner, query, &mut |ip| live.holds(ip))
    }
    /// Start a connection of the Open Runtime's own; returns the slot.
    pub fn connect(&mut self, ip: u32, port: u16) -> Result<usize, i32> {
        if ip == 0 {
            return Err(EHOSTUNREACH);
        }
        self.start(slots::SYSTEM, 0, CMD_CONNECT, ip, port)
    }
    /// Start a connection for an app (`owner` is its pid, `apps` how many
    /// apps can run at once); returns the slot.
    pub fn connect_for(&mut self, owner: u32, apps: usize, ip: u32, port: u16) -> Result<usize, i32> {
        self.start(owner, apps, CMD_CONNECT, ip, port)
    }
    /// Open a UDP socket for an app; returns the slot.
    pub fn udp_open_for(&mut self, owner: u32, apps: usize) -> Result<usize, i32> {
        self.start(owner, apps, CMD_UDP, 0, 0)
    }
    /// Open a UDP socket on a port the app bound (0: any).
    pub fn udp_bind_for(&mut self, owner: u32, apps: usize, port: u16) -> Result<usize, i32> {
        self.start(owner, apps, CMD_UDP, 0, port)
    }
    /// Listen on the network for an app; returns the slot.
    pub fn listen_for(&mut self, owner: u32, apps: usize, port: u16, backlog: u32) -> Result<usize, i32> {
        self.start(owner, apps, CMD_LISTEN, backlog, port)
    }
    /// Take a connection waiting on an app's listening slot; returns its new slot.
    pub fn accept_for(&mut self, owner: u32, apps: usize, listener: usize) -> Result<usize, i32> {
        self.start(owner, apps, CMD_ACCEPT, listener as u32, 0)
    }
    /// Connections waiting on a listening slot.
    pub fn waiting(&self, slot: usize) -> u32 {
        if self.state(slot).0 == OPEN { get(slot, 15) } else { 0 }
    }
    fn start(&mut self, owner: u32, apps: usize, cmd: u32, ip: u32, port: u16) -> Result<usize, i32> {
        if self.online() == 0 {
            return Err(ENETUNREACH);
        }
        let mut name = [0u8; NAME];
        // Only a connect's word 5 is an address (a listen's is its backlog, an accept's a slot).
        match if cmd == CMD_CONNECT { self.names.lookup(owner, ip) } else { Lookup::Literal } {
            Lookup::Name(n) if n.len() < NAME => name[..n.len()].copy_from_slice(n.as_bytes()),
            Lookup::Literal => {}
            _ => return Err(EHOSTUNREACH),
        }
        // Every app the runtime can run keeps its floor, whoever asks; the
        // app in front (slots::FRONT) takes what the others do not need.
        let apps = (apps & !slots::FRONT).max(super::MAX_APPS) | (apps & slots::FRONT);
        let slot = table().alloc(owner, self.served(), apps)?;
        for (k, b) in name.iter().enumerate() {
            unsafe { (word(slot, 16) as *mut u8).add(k).write_volatile(*b) };
        }
        set(slot, 5, ip);
        set(slot, 6, u32::from(port));
        // This side's ring words start at zero; the server zeroes its own
        // (8, 9, 12, 13, 15) when it takes the command, after it has let go of
        // the slot's previous connection.
        for i in [7, 10, 11] {
            set(slot, i, 0);
        }
        // Whose socket it is, for the server's per-app limits.
        set(slot, 14, owner);
        set(slot, 3, CONNECTING);
        set(slot, 4, 0);
        set(slot, 1, cmd);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        set(slot, 0, get(slot, 0).wrapping_add(1));
        Ok(slot)
    }
    /// State, and the error (a positive errno) when it failed. A command the
    /// server has not taken yet still counts as connecting.
    pub fn state(&self, slot: usize) -> (u32, i32) {
        if !taken(slot) {
            return (CONNECTING, 0);
        }
        (get(slot, 3), get(slot, 4) as i32)
    }
    pub fn tx_space(&self, slot: usize) -> u32 {
        // Nothing of this use is sent before the server takes its command.
        let sent = if taken(slot) { get(slot, 8) } else { 0 };
        TX.saturating_sub(get(slot, 7).wrapping_sub(sent))
    }
    pub fn rx_ready(&self, slot: usize) -> u32 {
        if !taken(slot) {
            return 0;
        }
        get(slot, 9).wrapping_sub(get(slot, 10)).min(RX)
    }
    pub fn send(&mut self, slot: usize, data: &[u8]) -> usize {
        let n = (self.tx_space(slot) as usize).min(data.len());
        let head = get(slot, 7);
        let start = (head & (TX - 1)) as usize;
        let first = n.min(TX as usize - start);
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), tx(slot).add(start), first);
            if first < n {
                core::ptr::copy_nonoverlapping(data.as_ptr().add(first), tx(slot), n - first);
            }
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        set(slot, 7, head.wrapping_add(n as u32));
        n
    }
    pub fn recv(&mut self, slot: usize, max: usize) -> Vec<u8> {
        let mut out = alloc::vec![0; (self.rx_ready(slot) as usize).min(max)];
        let n = self.recv_into(slot, &mut out);
        out.truncate(n);
        out
    }
    /// At most `out.len()` received bytes into `out`, allocating nothing
    /// (the network bridge reads into its window): how many.
    pub fn recv_into(&mut self, slot: usize, out: &mut [u8]) -> usize {
        let n = (self.rx_ready(slot) as usize).min(out.len());
        if n == 0 { return 0; }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let tail = get(slot, 10);
        // Radio published these bytes before its head, and cannot reuse their
        // storage until we publish the tail. The socket window is shared RAM.
        let start = (tail % RX) as usize;
        let first = n.min(RX as usize - start);
        unsafe {
            core::ptr::copy_nonoverlapping(rx(slot).add(start), out.as_mut_ptr(), first);
            core::ptr::copy_nonoverlapping(rx(slot), out.as_mut_ptr().add(first), n - first);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        set(slot, 10, tail.wrapping_add(n as u32));
        n
    }
    /// A UDP or listening socket's local address: (the phone's address on the
    /// network, port); an accepted connection's peer.
    pub fn local(&self, slot: usize) -> (u32, u16) {
        if !taken(slot) {
            return (0, 0);
        }
        (get(slot, 13), get(slot, 12) as u16)
    }
    /// Queue a datagram on a UDP slot; Ok(false) when the ring has no room
    /// for it. A name `owner` resolved is sent instead of its stand-in
    /// address, for Radio to resolve; a stand-in address with no name is an error.
    pub fn send_datagram(&mut self, slot: usize, owner: u32, ip: u32, port: u16, data: &[u8]) -> Result<bool, i32> {
        let name = match self.names.lookup(owner, ip) {
            Lookup::Name(n) if n.len() < NAME => String::from(n),
            Lookup::Literal => String::new(),
            _ => return Err(EHOSTUNREACH),
        };
        let name = name.as_bytes();
        let data = &data[..data.len().min(MAX_DATAGRAM)];
        let body = 7 + name.len() + data.len();
        if (self.tx_space(slot) as usize) < body + 2 {
            return Ok(false);
        }
        let mut frame = Vec::with_capacity(body + 2);
        frame.extend_from_slice(&(body as u16).to_le_bytes());
        frame.extend_from_slice(&if name.is_empty() { ip } else { 0 }.to_le_bytes());
        frame.extend_from_slice(&port.to_le_bytes());
        frame.push(name.len() as u8);
        frame.extend_from_slice(name);
        frame.extend_from_slice(data);
        Ok(self.send(slot, &frame) == frame.len())
    }
    /// The next datagram a UDP slot received: its source and payload.
    pub fn recv_datagram(&mut self, slot: usize) -> Option<((u32, u16), Vec<u8>)> {
        let mut out = alloc::vec![0; self.rx_ready(slot) as usize];
        let (from, n) = self.recv_datagram_into(slot, &mut out)?;
        out.truncate(n);
        Some((from, out))
    }
    /// The next datagram's source, and its payload into `out` (cut to fit),
    /// allocating nothing: how many bytes of it.
    pub fn recv_datagram_into(&mut self, slot: usize, out: &mut [u8]) -> Option<((u32, u16), usize)> {
        let ready = self.rx_ready(slot) as usize;
        if ready < 2 {
            return None;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let tail = get(slot, 10);
        let at = |k: u32| unsafe { rx(slot).add((tail.wrapping_add(k) % RX) as usize).read_volatile() };
        let body = u16::from_le_bytes([at(0), at(1)]) as usize;
        if ready < body + 2 || body < 7 {
            return None;
        }
        let head: [u8; 9] = core::array::from_fn(|k| at(k as u32));
        let ip = u32::from_le_bytes(head[2..6].try_into().unwrap());
        let port = u16::from_le_bytes([head[6], head[7]]);
        let skip = (9 + head[8] as usize).min(body + 2);
        let n = (body + 2 - skip).min(out.len());
        for (k, o) in out[..n].iter_mut().enumerate() {
            *o = at((skip + k) as u32);
        }
        set(slot, 10, tail.wrapping_add((body + 2) as u32));
        Some(((ip, port), n))
    }
    pub fn send_closed(&self, slot: usize) -> bool { get(slot, 11) != 0 }
    pub fn shutdown_send(&mut self, slot: usize) {
        if get(slot, 11) == 0 {
            set(slot, 11, 1);
        }
    }
}
