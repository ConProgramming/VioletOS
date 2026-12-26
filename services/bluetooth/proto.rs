//! The Bluetooth service's requests (component 23, AArch64): server.rs
//! answers them, the Open Runtime's runtime/open/btremote.rs asks. One
//! `Message` per request on the service's endpoint, which only the Open
//! Runtime holds; bytes go through one 64 KiB window both map. Plain
//! constants and encoders, no kernel calls: the host tests build both
//! sides with it. The module that includes it names `Message`.
//!
//! A request: `op`, `key` the owner (an app's pid), `value` a client or a
//! flag, `arg` a length, `data` eight u32 words. A reply: `op` 0 or a
//! negative errno as u32, `value`, `arg`, `data` words. Every request about
//! a client names its owner, and the service refuses one whose client that
//! owner did not open (EBADF): one app's calls reach its own clients only.
use super::Message;

/// The shared window.
pub const WINDOW: usize = 0x1_0000;

/// The service's state: `value` UP | READY; words [bonds, HCI clients open].
pub const STATUS: u32 = 1;
/// /dev/violet/hci for app `key` (its pid), `value` 1 for a core app of the
/// boot image, its name (`arg` bytes) in the window: `value` the client.
pub const HCI_OPEN: u32 = 2;
pub const HCI_CLOSE: u32 = 3;
/// One H4 packet of `arg` bytes from the window: EAGAIN (no room now),
/// EPERM (a link the client does not own), EINVAL (not one whole packet),
/// ENETDOWN (the controller is off).
pub const HCI_SEND: u32 = 4;
/// The next packet for the client, cut to `arg` bytes, into the window:
/// `value` its length; EAGAIN when none waits, ENETDOWN when the controller is off.
pub const HCI_TAKE: u32 = 5;
/// `value` READABLE | WRITABLE, and UP.
pub const HCI_POLL: u32 = 6;
/// /dev/violet/bluetooth for app `key`, `value` 1 when it holds the system
/// capability, its name (`arg` bytes) in the window: `value` the client.
pub const BT_OPEN: u32 = 7;
pub const BT_CLOSE: u32 = 8;
/// Command lines, `arg` bytes from the window.
pub const BT_WRITE: u32 = 9;
/// The client's next line, newline ended and cut to `arg` bytes, into the
/// window: `value` its length; EAGAIN when none waits.
pub const BT_READ: u32 = 10;
/// `value` READABLE.
pub const BT_POLL: u32 = 11;
/// A line from the developer's cable ("@sys bt LINE", `arg` bytes): `value`
/// 1 taken, 0 not ready (the bond store is not read yet).
pub const USB: u32 = 12;
/// One pass of the host: `value` DATA_OPEN while /data is open (the bond
/// store may be asked for). The reply's `value`: AGAIN (tick again next
/// pass), WANT_STORE, SAVE_STORE; words STATUS's three (its value, bonds,
/// clients); `arg` bytes of records in the window,
/// each [kind, length (u16), bytes]: LOG a log line, INPUT a HID device's
/// event for the app in front (abi.rs InputEvent, INPUT_BYTES).
pub const TICK: u32 = 13;
/// The bond store, `arg` bytes in the window (none: an empty store).
pub const STORE_GIVE: u32 = 14;
/// The bond store to write: `value` its length in the window.
pub const STORE_TAKE: u32 = 15;
/// Emulator test images only (cfg bt_fault_probe, never the handset nor a
/// release): the service panics while serving it, to show the supervisor
/// restarts it alone and the Open Runtime gets EIO (runtime/open/mod.rs).
pub const PROBE_FAULT: u32 = 0x7f;

pub const UP: u32 = 1;
pub const READY: u32 = 2;
pub const READABLE: u32 = 1;
pub const WRITABLE: u32 = 4;
pub const DATA_OPEN: u32 = 1;
pub const AGAIN: u32 = 1;
pub const WANT_STORE: u32 = 2;
pub const SAVE_STORE: u32 = 4;
#[cfg(violet_classic_trial)]
pub const CLASSIC_PLAYING: u32 = 8;
pub const LOG: u8 = 1;
pub const INPUT: u8 = 2;
/// An InputEvent on the wire: timestamp_us, kind, code, x, y, value.
pub const INPUT_BYTES: usize = 24;

/// Display's answers to the service (system/compositor/server.rs): the
/// pairing prompt is CAP_PAIR there (trusted.rs), and a SYNC from this
/// service's badge says what became of it.
pub const CAP_PAIR: u32 = 1 << 8;

/// The service faulted while it served this request, and the supervisor
/// started it again (services/bluetooth/process.rs): nothing else answers EIO.
pub const EIO: i32 = -5;
pub const EPERM: i32 = -1;
pub const EBADF: i32 = -9;
pub const EAGAIN: i32 = -11;
pub const EBUSY: i32 = -16;
pub const EINVAL: i32 = -22;
pub const ENETDOWN: i32 = -100;

pub fn word(m: &Message, i: usize) -> u32 {
    u32::from_le_bytes(m.data[4 * i..4 * i + 4].try_into().unwrap())
}
pub fn with_words(mut m: Message, w: &[u32]) -> Message {
    for (i, v) in w.iter().take(8).enumerate() {
        m.data[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    m
}
pub fn request(op: u32, owner: u32, value: u32, arg: u32) -> Message {
    Message::new(op, owner, value).with_arg(arg)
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

/// An InputEvent's bytes on the wire (little-endian), and back.
pub fn event_bytes(ts: u64, kind: u16, code: u16, x: i32, y: i32, value: i32) -> [u8; INPUT_BYTES] {
    let mut b = [0u8; INPUT_BYTES];
    b[..8].copy_from_slice(&ts.to_le_bytes());
    b[8..10].copy_from_slice(&kind.to_le_bytes());
    b[10..12].copy_from_slice(&code.to_le_bytes());
    b[12..16].copy_from_slice(&x.to_le_bytes());
    b[16..20].copy_from_slice(&y.to_le_bytes());
    b[20..24].copy_from_slice(&value.to_le_bytes());
    b
}
pub fn event_of(b: &[u8]) -> Option<(u64, u16, u16, i32, i32, i32)> {
    if b.len() != INPUT_BYTES {
        return None;
    }
    let u = |r: core::ops::Range<usize>| -> [u8; 4] { b[r].try_into().unwrap() };
    Some((
        u64::from_le_bytes(b[..8].try_into().unwrap()),
        u16::from_le_bytes([b[8], b[9]]),
        u16::from_le_bytes([b[10], b[11]]),
        i32::from_le_bytes(u(12..16)),
        i32::from_le_bytes(u(16..20)),
        i32::from_le_bytes(u(20..24)),
    ))
}
