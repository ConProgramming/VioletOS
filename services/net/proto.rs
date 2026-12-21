//! The network bridge's requests (server.rs answers them, the Open
//! Runtime's runtime/open/netlink.rs asks). One `Message` per request on
//! the bridge's endpoint, which only the Open Runtime holds; bytes go
//! through one 64 KiB window both map. Plain constants and encoders, no
//! kernel calls: the host tests build both sides with it.
//!
//! A request: `op`, `key` the owner (an app's pid, or slots::SYSTEM, the
//! Open Runtime itself), `value` a slot or a command, `arg` a length or
//! argument, `data` eight u32 words. A reply: `op` 0 or a negative errno
//! as u32, `value`, `data` words. Every request about a slot names its
//! owner, and the bridge refuses one whose slot that owner does not hold
//! (EBADF): one app's calls reach its own sockets only.
//! The module that includes it names `Message`.
use super::Message;

/// The shared window.
pub const WINDOW: usize = 0x1_0000;

/// How the server is online (net.rs `online`): `value`.
pub const ONLINE: u32 = 1;
/// A new socket: `value` the command (net.rs CMD_CONNECT, CMD_UDP,
/// CMD_LISTEN, CMD_ACCEPT), `arg` how many apps may run, words [address,
/// backlog or listening slot (net.rs `start`'s word 5), port]. `value` the slot.
pub const OPEN: u32 = 2;
/// Slot `value`'s state: words [state, error, room to send, bytes to read,
/// connections waiting, local address, local port].
pub const STATUS: u32 = 3;
/// `arg` bytes from the window into slot `value`'s send ring: `value` how many went.
pub const SEND: u32 = 4;
/// At most `arg` bytes of slot `value` into the window: `value` how many.
pub const RECV: u32 = 5;
/// A datagram of `arg` bytes from the window to words [address, port,
/// whose resolved names the address is looked up in]: `value` 1 queued, 0 no room.
pub const SEND_DATAGRAM: u32 = 6;
/// The next datagram into the window: `value` its length, words [address,
/// port]; EAGAIN when none is whole.
pub const RECV_DATAGRAM: u32 = 7;
pub const SHUTDOWN: u32 = 8;
/// Close slot `value` (it may linger): `value` 1 while some slot lingers.
pub const CLOSE: u32 = 9;
/// Finish lingering closes: `value` 1 while some slot still lingers.
pub const TICK: u32 = 10;
/// Whether slot `value` is in use: `value` 1, words [its owner].
pub const SLOT: u32 = 11;
/// A DNS question of `arg` bytes in the window, then from QUERY_MAX `value`
/// live stand-in addresses (u32 each; names::Live), words [1: every
/// address counts as live]. `value` the answer's length in the window (0: none).
pub const DNS: u32 = 12;
/// The Open Runtime's own address for a name of `arg` bytes in the window: `value`.
pub const RESOLVE: u32 = 13;
/// The host the owner means by words [address]: `value` 1 and `arg` bytes
/// of it in the window, or `value` 0 (a stand-in it has no name for).
pub const HOST_OF: u32 = 14;
/// Forget the owner's names (net.rs `forget`).
pub const FORGET: u32 = 15;
/// Close every slot the owner holds (its app ended).
pub const RELEASE: u32 = 16;
/// Privileged packet service; the Open Runtime checks the image identity.
/// Requests use the exact process ID and a generation returned by VPN_OPEN.
pub const VPN_OPEN: u32 = 17;
pub const VPN_WRITE: u32 = 18;
pub const VPN_READ: u32 = 19;
pub const VPN_POLL: u32 = 20;
pub const VPN_CLOSE: u32 = 21;
pub const VPN_STATUS: u32 = 22;
pub const VPN_STOP: u32 = 23;
pub const VPN_RELEASE: u32 = 24;
/// Emulator test images only (cfg net_fault_probe, never the handset nor a
/// release): the bridge panics while serving it, to show the supervisor
/// restarts it alone and the Open Runtime gets EIO (runtime/open/mod.rs).
pub const PROBE_FAULT: u32 = 0x7f;

/// Where a DNS request's live addresses start in the window.
pub const QUERY_MAX: usize = 512;
/// The most live addresses one request carries.
pub const LIVE_MAX: usize = (WINDOW - QUERY_MAX) / 4;

/// The bridge faulted while it served this request, and the supervisor
/// started it again (services/net/process.rs): nothing else answers EIO.
pub const EIO: i32 = -5;
pub const EBADF: i32 = -9;
pub const EAGAIN: i32 = -11;
pub const EINVAL: i32 = -22;

pub fn word(m: &Message, i: usize) -> u32 {
    u32::from_le_bytes(m.data[4 * i..4 * i + 4].try_into().unwrap())
}
pub fn with_words(mut m: Message, w: &[u32]) -> Message {
    for (i, v) in w.iter().take(8).enumerate() {
        m.data[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    m
}
pub fn request(op: u32, owner: u32, value: u32, arg: u32, w: &[u32]) -> Message {
    with_words(Message::new(op, owner, value).with_arg(arg), w)
}
/// An answer: `value`, or a negative errno.
pub fn answer(r: Result<u32, i32>) -> Message {
    match r {
        Ok(v) => Message::new(0, 0, v),
        Err(e) => Message::new(e as u32, 0, 0),
    }
}
pub fn result(m: &Message) -> Result<u32, i32> {
    if m.op == 0 { Ok(m.value) } else { Err(m.op as i32) }
}
