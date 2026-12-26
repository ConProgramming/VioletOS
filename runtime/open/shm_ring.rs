//! Pure binary wire definitions and ring-buffer helpers for the QEMU VSHM
//! unified shared-memory transport (`0x4912_0000..0x4919_0000`).
//!
//! Zero OS/kernel dependencies so both `runtime/open` (`no_std`) and host
//! integration tests (`tests/integration`) validate the exact wire layout.

use alloc::string::String;

pub const VSHM_MAGIC: u32 = 0x4d48_5356; // "VSHM" little-endian
pub const VSHM_VERSION: u32 = 1;

pub const CMD_RING_CAP: usize = 128;
pub const CMD_BYTES: usize = 512;
pub const CMD_PAYLOAD_MAX: usize = 484;

pub const EVENT_RING_CAP: usize = 64;
pub const EVENT_BYTES: usize = 256;
pub const EVENT_PAYLOAD_MAX: usize = 220;

pub const TOUCH_RING_CAP: usize = 64;
pub const TOUCH_FRAME_BYTES: usize = 64;
pub const TOUCH_MAX_CONTACTS: usize = 6;

pub const LOG_RING_BYTES: usize = 32 * 1024;
pub const LARGE_RESP_BYTES: usize = 32 * 1024;
pub const BULK_RING_BYTES: usize = 256 * 1024;

// H2G Command Opcodes
pub const CMD_PING: u16 = 1;
pub const CMD_STATUS: u16 = 2;
pub const CMD_TEXT: u16 = 3;
pub const CMD_KEY: u16 = 4;
pub const CMD_LAUNCH_APP: u16 = 5;
pub const CMD_HOME: u16 = 6;
pub const CMD_LIST_APPS: u16 = 7;
pub const CMD_UNINSTALL_APP: u16 = 8;
pub const CMD_INSTALL_BEGIN: u16 = 9;
pub const CMD_INSTALL_CHUNK: u16 = 10;
pub const CMD_INSTALL_COMMIT: u16 = 11;
pub const CMD_INSTALL_ABORT: u16 = 12;
pub const CMD_DATA_WRITE: u16 = 13;
pub const CMD_DATA_READ: u16 = 14;
pub const CMD_POWER: u16 = 15;
pub const CMD_TOUCH_DIAG: u16 = 16;
pub const CMD_PAIR_AGENT: u16 = 17;
pub const CMD_SET_SETTING: u16 = 18;
pub const CMD_SHELL_SYS: u16 = 19;

// Command Flags
pub const CMD_FLAG_NO_WAKE: u16 = 1 << 0;
pub const CMD_FLAG_REPLACE: u16 = 1 << 1;
pub const CMD_FLAG_RAW_ELF: u16 = 1 << 2;
pub const CMD_FLAG_APPEND: u16 = 1 << 3;

// Event Kinds
pub const EV_CMD_DONE: u16 = 1;
pub const EV_LOG_AVAIL: u16 = 2;
pub const EV_STATE_CHANGED: u16 = 3;

// Event Flags
pub const EV_FLAG_LARGE_RESP: u16 = 1 << 0;

// Guest State
pub const STATE_EARLY_BOOT: u32 = 1;
pub const STATE_READY: u32 = 2;
pub const STATE_ASLEEP: u32 = 3;
pub const STATE_LOCKED: u32 = 4;

// Guest Capabilities
pub const CAP_MULTITOUCH: u32 = 1 << 0;
pub const CAP_TEXT_KEY: u32 = 1 << 1;
pub const CAP_APPS: u32 = 1 << 2;
pub const CAP_BULK_INSTALL: u32 = 1 << 3;
pub const CAP_DATA_IO: u32 = 1 << 4;
pub const CAP_POWER: u32 = 1 << 5;
pub const CAP_LOGS: u32 = 1 << 6;
pub const CAP_TELEMETRY: u32 = 1 << 7;
pub const CAP_UNPAIRED_LOCKED_CONTROL: u32 = 1 << 8;

pub const ALL_CAPS: u32 = CAP_MULTITOUCH
    | CAP_TEXT_KEY
    | CAP_APPS
    | CAP_BULK_INSTALL
    | CAP_DATA_IO
    | CAP_POWER
    | CAP_LOGS
    | CAP_TELEMETRY
    | CAP_UNPAIRED_LOCKED_CONTROL;

// Telemetry Flags
pub const TF_LOCKED: u32 = 1 << 0;
pub const TF_OPENED: u32 = 1 << 1;
pub const TF_PIN_SET: u32 = 1 << 2;
pub const TF_COVERS: u32 = 1 << 3;
pub const TF_ASLEEP: u32 = 1 << 4;
pub const TF_FOCUSED: u32 = 1 << 5;
pub const TF_AGENT_PAIRED: u32 = 1 << 6;
pub const TF_AGENT_ON: u32 = 1 << 7;
pub const TF_HOME_READY: u32 = 1 << 8;

// Shared H2G_CMD_HEADER Offsets (4 KiB RO in OPEN_RT)
pub const H2G_OFF_MAGIC: usize = 0x00;
pub const H2G_OFF_VERSION: usize = 0x04;
pub const H2G_OFF_SESSION: usize = 0x08;
pub const H2G_OFF_FLAGS: usize = 0x0c;
pub const H2G_OFF_CMD_HEAD: usize = 0x10;
pub const H2G_OFF_DOORBELL_SEQ: usize = 0x14;
pub const H2G_OFF_BULK_HEAD: usize = 0x18;
pub const H2G_OFF_LARGE_ACK: usize = 0x20;
/// The host acknowledges a large reply only after copying its bytes.
pub const H2G_FLAG_LARGE_ACK: u32 = 1;

/// One shared large response buffer per session. Acknowledging hosts hold the
/// command reader at its current tail while they copy a large reply.
pub struct LargeResponse {
    sequence: u32,
    awaiting_ack: bool,
}

impl LargeResponse {
    pub const fn new(sequence: u32) -> Self {
        Self { sequence, awaiting_ack: false }
    }

    pub fn blocked(&self, ack: u32) -> bool {
        self.awaiting_ack && ack != self.sequence
    }

    pub fn publish(&mut self, requires_ack: bool) -> u32 {
        self.sequence = self.sequence.wrapping_add(1).max(1);
        self.awaiting_ack = requires_ack;
        self.sequence
    }

    pub fn reset_session(&mut self) {
        self.awaiting_ack = false;
    }
}

// Shared G2H_HEADER Offsets (4 KiB RW in OPEN_RT)
pub const G2H_OFF_MAGIC: usize = 0x00;
pub const G2H_OFF_VERSION: usize = 0x04;
pub const G2H_OFF_SESSION_ACK: usize = 0x08;
pub const G2H_OFF_GUEST_STATE: usize = 0x0c;
pub const G2H_OFF_GUEST_CAPS: usize = 0x10;
pub const G2H_OFF_BOOT_EPOCH: usize = 0x14;
pub const G2H_OFF_CMD_TAIL: usize = 0x18;
pub const G2H_OFF_EV_HEAD: usize = 0x1c;
pub const G2H_OFF_BULK_TAIL: usize = 0x20;
pub const G2H_OFF_LOG_HEAD: usize = 0x28;
pub const G2H_OFF_LAST_TOUCH_SEQ: usize = 0x30;
pub const G2H_OFF_LARGE_RESP_SEQ: usize = 0x34;
pub const G2H_OFF_LAST_TOUCH_NS: usize = 0x38;

// G2H Live Telemetry Block (seqlock-guarded at 0x80..0xe0)
pub const TELEM_OFF_SEQ: usize = 0x80;
pub const TELEM_OFF_FLAGS: usize = 0x84;
pub const TELEM_OFF_FG_PID: usize = 0x88;
pub const TELEM_OFF_RUNNING_CNT: usize = 0x8c;
pub const TELEM_OFF_APP_LIMIT: usize = 0x90;
pub const TELEM_OFF_PRESENT_CNT: usize = 0x94;
pub const TELEM_OFF_GUEST_NOW_NS: usize = 0x98;
pub const TELEM_OFF_FG_APP: usize = 0xa0;
pub const TELEM_OFF_MODE_NAME: usize = 0xc0;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ShmCmdRaw {
    pub req_id: u32,
    pub op: u16,
    pub flags: u16,
    pub arg0: u32,
    pub arg1: u32,
    pub arg2: u64,
    pub payload_len: u16,
    pub reserved: u16,
    pub payload: [u8; CMD_PAYLOAD_MAX],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ShmEventRaw {
    pub seq: u32,
    pub kind: u16,
    pub flags: u16,
    pub req_id: u32,
    pub status: i32,
    pub arg0: u32,
    pub arg1: u32,
    pub timestamp_ns: u64,
    pub payload_len: u16,
    pub reserved: u16,
    pub payload: [u8; EVENT_PAYLOAD_MAX],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ShmTouchContactRaw {
    pub x: u16,
    pub y: u16,
    pub slot_id: u8,
    pub state: u8,
    pub reserved: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ShmTouchFrameRaw {
    pub seq: u32,
    pub count: u16,
    pub flags: u16,
    pub host_ts_ns: u64,
    pub contacts: [ShmTouchContactRaw; TOUCH_MAX_CONTACTS],
}

const _: () = assert!(core::mem::size_of::<ShmCmdRaw>() == CMD_BYTES);
const _: () = assert!(core::mem::size_of::<ShmEventRaw>() == EVENT_BYTES);
const _: () = assert!(core::mem::size_of::<ShmTouchContactRaw>() == 8);
const _: () = assert!(core::mem::size_of::<ShmTouchFrameRaw>() == TOUCH_FRAME_BYTES);

impl Default for ShmEventRaw {
    fn default() -> Self {
        Self {
            seq: 0,
            kind: 0,
            flags: 0,
            req_id: 0,
            status: 0,
            arg0: 0,
            arg1: 0,
            timestamp_ns: 0,
            payload_len: 0,
            reserved: 0,
            payload: [0; EVENT_PAYLOAD_MAX],
        }
    }
}

/// Validates and copies `len` bytes from a power-of-2 ring slice at monotonic offset `offset`.
pub fn ring_read_wrapped(
    ring: &[u8],
    head: u64,
    tail: u64,
    offset: u64,
    len: usize,
    out: &mut [u8],
) -> Result<(), i32> {
    let cap = ring.len();
    if !cap.is_power_of_two() || len > cap || out.len() < len {
        return Err(-22); // EINVAL
    }
    if head < tail || head - tail > cap as u64 {
        return Err(-5); // EIO (overflow / invalid cursors)
    }
    if offset < tail || offset.checked_add(len as u64).is_none_or(|end| end > head) {
        return Err(-22); // EINVAL
    }
    if len == 0 {
        return Ok(());
    }
    let mask = cap - 1;
    let start = (offset as usize) & mask;
    let first = (cap - start).min(len);
    out[..first].copy_from_slice(&ring[start..start + first]);
    if first < len {
        out[first..len].copy_from_slice(&ring[..len - first]);
    }
    Ok(())
}

/// Appends `data` into a power-of-2 byte ring starting at `head`, returning the new monotonic head.
pub fn ring_write_wrapped(ring: &mut [u8], head: u64, data: &[u8]) -> u64 {
    let cap = ring.len();
    if cap == 0 || !cap.is_power_of_two() || data.is_empty() {
        return head;
    }
    let mask = cap - 1;
    // If more bytes than ring capacity are written in one call, keep the newest tail.
    let (src, start_head) = if data.len() > cap {
        (&data[data.len() - cap..], head.wrapping_add((data.len() - cap) as u64))
    } else {
        (data, head)
    };
    let start = (start_head as usize) & mask;
    let first = (cap - start).min(src.len());
    ring[start..start + first].copy_from_slice(&src[..first]);
    if first < src.len() {
        ring[..src.len() - first].copy_from_slice(&src[first..]);
    }
    head.wrapping_add(data.len() as u64)
}

/// Splits NUL-terminated/delimited fields out of a command payload.
pub fn split_nul_pair(payload: &[u8]) -> (&[u8], &[u8]) {
    match payload.iter().position(|&b| b == 0) {
        Some(pos) => {
            let rest = &payload[pos + 1..];
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            (&payload[..pos], &rest[..end])
        }
        None => (payload, &[]),
    }
}

/// Formats JSON-escaped string into `out`.
pub fn json_escape_into(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
}
