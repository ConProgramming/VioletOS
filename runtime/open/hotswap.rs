//! Live RAM hot-swap ("VHSP") for QEMU AArch64 built-in `/apps/*` PIE binaries.
//!
//! Layout at `VA 0x1800_0000..0x1900_0000` (PA `0x5900_0000..0x5A00_0000` in
//! shared `guest.ram`, `supervisor.c:open_runtime`):
//!   - Page 0 (`+0x0000`, 4096 B): little-endian `VHSP` control/telemetry header.
//!   - Pages 1..4095 (`+0x1000..`): contiguous single-shot ELF payload buffer.
//!
//! Strictly inactive on physical phones (`moto_board`, `fogona_board`) and on
//! 32-bit QEMU builds; generic `fs.from_layer` / `usb_installs` paths never gain
//! `hotswap_authentic` trust.
#![allow(dead_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use super::small::Small;
use super::{elf, vma};

pub const MAGIC: u32 = 0x5053_4856; // "VHSP"
pub const VERSION: u32 = 1;
pub const HEADER_BYTES: usize = 4096;
pub const MAX_PAYLOAD: usize = 0x0100_0000 - HEADER_BYTES; // 16,773,120 bytes

pub const GUEST_FLAG_READY: u32 = 1 << 0;
pub const GUEST_FLAG_SHADOW_LAUNCH: u32 = 1 << 1;

pub const OP_SWAP_APP: u32 = 1;
pub const OP_ROLLBACK_APP: u32 = 2;
pub const OP_UNSHADOW_TO_STOCK: u32 = 3;
pub const OP_QUERY: u32 = 4;

pub const STATUS_OK: u32 = 0;
pub const STATUS_ROLLED_BACK: u32 = 1;
pub const STATUS_INVALID_ELF: u32 = 2;
pub const STATUS_SHA_MISMATCH: u32 = 3;
pub const STATUS_UNSUPPORTED_APP: u32 = 4;
pub const STATUS_TIMEOUT_HANG: u32 = 5;
pub const STATUS_INTERNAL_ERR: u32 = 6;
pub const STATUS_BUSY: u32 = 7;

pub const SWAP_FLAG_LAUNCH: u32 = 1 << 0;
pub const SWAP_FLAG_SHADOW_PREFER: u32 = 1 << 1;
pub const SWAP_FLAG_ALLOW_PROBATION: u32 = 1 << 2;

pub const OFF_MAGIC: usize = 0x00;
pub const OFF_VERSION: usize = 0x04;
pub const OFF_GUEST_FLAGS: usize = 0x08;
pub const OFF_MAX_PAYLOAD: usize = 0x0C;
pub const OFF_REQ_SEQ: usize = 0x10;
pub const OFF_ACK_SEQ: usize = 0x14;
pub const OFF_OP: usize = 0x18;
pub const OFF_STATUS: usize = 0x1C;
pub const OFF_ROLLBACK_SEQ: usize = 0x20;
pub const OFF_NEW_PID: usize = 0x24;
pub const OFF_GUEST_SWAP_NS: usize = 0x28;
pub const OFF_GUEST_FIRST_FRAME_NS: usize = 0x30;
pub const OFF_PAYLOAD_LEN: usize = 0x38;
pub const OFF_SWAP_FLAGS: usize = 0x3C;
pub const OFF_PAYLOAD_SHA256: usize = 0x40;
pub const OFF_APP_NAME: usize = 0x60;
pub const OFF_ROLLBACK_APP: usize = 0xA0;
pub const OFF_DETAIL: usize = 0xE0;

pub const HOME_APP: &str = "/apps/home";
pub const FIRST_FRAME_TIMEOUT_NS: u64 = 3_500_000_000;
pub const PROBATION_NS: u64 = 5_000_000_000;
pub const MAX_BACKUP_BYTES: usize = 12 * 1024 * 1024;
pub const IDLE_STEP_HOT_NS: u64 = 1_000_000;
pub const IDLE_STEP_FOCUSED_NS: u64 = 2_000_000;

/// Names belonging to `catalog.bin` / `root.bin` `ET_EXEC` seL4 components
/// (or internal boot metadata files) that cannot be hot-swapped in `/apps`.
const SYSTEM_SERVICES: &[&str] = &[
    "supervisor",
    "display",
    "compositor",
    "procmgr",
    "sentinel",
    "storage",
    "files",
    "net",
    "bluetooth",
    "radio",
    "audio",
    "camera",
    "touch",
    "power",
    "fingerprint",
    "gpu",
    "runtime",
    "usb-diagnostics",
    "package-manager",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub req_seq: u32,
    pub op: u32,
    pub payload_len: u32,
    pub swap_flags: u32,
    pub payload_sha256: [u8; 32],
    pub app_name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusReport<'a> {
    pub status: u32,
    pub rollback_seq: u32,
    pub new_pid: u32,
    pub guest_swap_ns: u64,
    pub guest_first_frame_ns: Option<u64>,
    pub rollback_app: &'a str,
    pub detail: &'a str,
}

fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn wr_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn wr_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn rd_cstr(buf: &[u8], off: usize, cap: usize) -> String {
    let slice = &buf[off..off + cap];
    let len = slice.iter().position(|&b| b == 0).unwrap_or(cap);
    String::from(core::str::from_utf8(&slice[..len]).unwrap_or(""))
}

fn wr_cstr(buf: &mut [u8], off: usize, cap: usize, text: &str) {
    let dst = &mut buf[off..off + cap];
    dst.fill(0);
    let bytes = text.as_bytes();
    let n = bytes.len().min(cap.saturating_sub(1));
    dst[..n].copy_from_slice(&bytes[..n]);
}

/// Initialize Page 0 on cold boot (`contain::Entry::Boot`).
pub fn init_page0(buf: &mut [u8], guest_flags: u32) {
    if buf.len() < HEADER_BYTES {
        return;
    }
    buf[..HEADER_BYTES].fill(0);
    wr_u32(buf, OFF_MAGIC, MAGIC);
    wr_u32(buf, OFF_VERSION, VERSION);
    wr_u32(buf, OFF_MAX_PAYLOAD, MAX_PAYLOAD as u32);
    fence(Ordering::Release);
    wr_u32(buf, OFF_GUEST_FLAGS, guest_flags);
    fence(Ordering::Release);
}

/// Fast non-mutating check whether a host request is waiting (`req_seq != ack_seq`).
pub fn has_pending_req(buf: &[u8]) -> bool {
    if buf.len() < HEADER_BYTES {
        return false;
    }
    if rd_u32(buf, OFF_MAGIC) != MAGIC || rd_u32(buf, OFF_VERSION) != VERSION {
        return false;
    }
    rd_u32(buf, OFF_REQ_SEQ) != rd_u32(buf, OFF_ACK_SEQ)
}

/// Inspect Page 0 and decode a pending request when `req_seq != ack_seq`.
pub fn poll_request(buf: &[u8]) -> Option<Request> {
    if buf.len() < HEADER_BYTES {
        return None;
    }
    if rd_u32(buf, OFF_MAGIC) != MAGIC || rd_u32(buf, OFF_VERSION) != VERSION {
        return None;
    }
    let req_seq = rd_u32(buf, OFF_REQ_SEQ);
    let ack_seq = rd_u32(buf, OFF_ACK_SEQ);
    if req_seq == ack_seq {
        return None;
    }
    fence(Ordering::Acquire);
    let op = rd_u32(buf, OFF_OP);
    let payload_len = rd_u32(buf, OFF_PAYLOAD_LEN);
    let swap_flags = rd_u32(buf, OFF_SWAP_FLAGS);
    let mut payload_sha256 = [0u8; 32];
    payload_sha256.copy_from_slice(&buf[OFF_PAYLOAD_SHA256..OFF_PAYLOAD_SHA256 + 32]);
    let app_name = rd_cstr(buf, OFF_APP_NAME, 64);
    Some(Request {
        req_seq,
        op,
        payload_len,
        swap_flags,
        payload_sha256,
        app_name,
    })
}

/// Write a guest telemetry reply and advance `ack_seq` cleanly after a Release barrier.
pub fn write_reply(buf: &mut [u8], ack_seq: u32, report: &StatusReport<'_>) {
    if buf.len() < HEADER_BYTES {
        return;
    }
    wr_u32(buf, OFF_STATUS, report.status);
    wr_u32(buf, OFF_ROLLBACK_SEQ, report.rollback_seq);
    wr_u32(buf, OFF_NEW_PID, report.new_pid);
    wr_u64(buf, OFF_GUEST_SWAP_NS, report.guest_swap_ns);
    if let Some(ff) = report.guest_first_frame_ns {
        wr_u64(buf, OFF_GUEST_FIRST_FRAME_NS, ff);
    }
    if !report.rollback_app.is_empty() || report.status == STATUS_ROLLED_BACK || report.status == STATUS_TIMEOUT_HANG {
        wr_cstr(buf, OFF_ROLLBACK_APP, 64, report.rollback_app);
    }
    wr_cstr(buf, OFF_DETAIL, 128, report.detail);
    fence(Ordering::Release);
    wr_u32(buf, OFF_ACK_SEQ, ack_seq);
    fence(Ordering::Release);
}

/// Record asynchronous first-frame cutover telemetry (once frame 0 hits Display).
pub fn write_first_frame(buf: &mut [u8], first_frame_ns: u64, new_pid: u32) {
    if buf.len() < HEADER_BYTES {
        return;
    }
    wr_u32(buf, OFF_NEW_PID, new_pid);
    fence(Ordering::Release);
    wr_u64(buf, OFF_GUEST_FIRST_FRAME_NS, first_frame_ns.max(1));
    fence(Ordering::Release);
}

/// Record asynchronous rollback telemetry (crash or hang watchdog).
pub fn write_async_rollback(
    buf: &mut [u8],
    status: u32,
    rollback_seq: u32,
    new_pid: u32,
    rollback_app: &str,
    detail: &str,
) {
    if buf.len() < HEADER_BYTES {
        return;
    }
    wr_u32(buf, OFF_STATUS, status);
    wr_u32(buf, OFF_NEW_PID, new_pid);
    wr_cstr(buf, OFF_ROLLBACK_APP, 64, rollback_app);
    wr_cstr(buf, OFF_DETAIL, 128, detail);
    fence(Ordering::Release);
    wr_u32(buf, OFF_ROLLBACK_SEQ, rollback_seq);
    fence(Ordering::Release);
}

/// Validate an app name for `/apps/<name>` hot-swap (rejects traversal, dot files, and system services).
pub fn validate_app_name(name: &str) -> Result<(), (u32, &'static str)> {
    if name.is_empty() || name.len() >= 64 || name == "." || name == ".." || name.starts_with('.') {
        return Err((STATUS_INVALID_ELF, "invalid app name"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err((STATUS_INVALID_ELF, "unsupported characters in app name"));
    }
    if SYSTEM_SERVICES.contains(&name) {
        return Err((
            STATUS_UNSUPPORTED_APP,
            "system service runs from catalog.bin and requires reboot",
        ));
    }
    Ok(())
}

/// Validate that `bytes` is an AArch64 ELF64 PIE (`ET_DYN`) passing W^X layout rules.
pub fn validate_pie_elf(bytes: &[u8]) -> Result<(), (u32, &'static str)> {
    if bytes.is_empty() || bytes.len() > MAX_PAYLOAD {
        return Err((STATUS_INVALID_ELF, "empty or oversized ELF payload"));
    }
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        return Err((STATUS_INVALID_ELF, "not an ELF binary"));
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err((STATUS_INVALID_ELF, "not a 64-bit little-endian ELF"));
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if u32::from(e_machine) != elf::EM_AARCH64 {
        return Err((STATUS_INVALID_ELF, "not an AArch64 executable"));
    }
    if e_type == 2 {
        return Err((
            STATUS_UNSUPPORTED_APP,
            "ET_EXEC fixed-address binary cannot be hot-swapped (PIE ET_DYN required)",
        ));
    }
    if e_type != 3 {
        return Err((STATUS_INVALID_ELF, "not a PIE ELF64 executable (ET_DYN required)"));
    }
    let plan = elf::plan64(bytes, vma::USER_TOP64).map_err(|e| (STATUS_INVALID_ELF, e))?;
    if !plan.pie {
        return Err((STATUS_UNSUPPORTED_APP, "non-PIE executable"));
    }
    let mut vmas = Vec::new();
    for s in &plan.segs {
        elf::region(&mut vmas, s, vma::PIE_BASE64, vma::MMAP_BASE64)
            .map_err(|e| (STATUS_INVALID_ELF, e))?;
    }
    if vma::mixed(&vmas) {
        return Err((STATUS_INVALID_ELF, "code shares a 64 KiB page with data"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backup {
    /// Original boot `initfs` image file (`Fs::unshadow` restores at zero heap cost).
    Stock,
    /// Previously promoted writable layer binary.
    Layer { data: Vec<u8>, digest: [u8; 32] },
}

#[derive(Clone, Debug)]
struct BackupEntry {
    backup: Backup,
    seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSwap {
    pub path: String,
    pub new_slot: usize,
    pub new_pid: u32,
    pub old_slot: Option<usize>,
    pub want_foreground: bool,
    pub is_home: bool,
    pub allow_probation: bool,
    pub fallback_depth: u8,
    pub started_ns: u64,
    pub deadline_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probation {
    pub pid: u32,
    pub slot: usize,
    pub started_ns: u64,
    pub until_ns: u64,
    pub promoted: bool,
    pub allow_probation: bool,
    pub is_home: bool,
    pub fallback_depth: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutoverDecision {
    pub use_shadow: bool,
    pub reap_old: Option<usize>,
}

/// Decide whether a foreground swap may keep `old_slot` live until `new_slot` presents frame 0.
pub fn decide_cutover(
    shadow_prefer: bool,
    old_slot: Option<usize>,
    old_is_foreground: bool,
    exclusive_resource: bool,
    is_agent: bool,
    has_free_slot: bool,
    enough_pool: bool,
) -> CutoverDecision {
    if shadow_prefer
        && old_is_foreground
        && !exclusive_resource
        && !is_agent
        && has_free_slot
        && enough_pool
    {
        if old_slot.is_some() {
            return CutoverDecision {
                use_shadow: true,
                reap_old: None,
            };
        }
    }
    CutoverDecision {
        use_shadow: false,
        reap_old: old_slot,
    }
}

/// Policy state for `VHSP` live swaps, backups, probation, and rollback.
#[derive(Default)]
pub struct State {
    pub ready: bool,
    pub authentic: Small<[u8; 32]>,
    backups: Small<BackupEntry>,
    backup_bytes: usize,
    backup_seq: u64,
    pub pending: Option<PendingSwap>,
    pub probation: Small<Probation>,
    pub rollback_seq: u32,
    pub last_activity_ns: u64,
    pub suppress_reap: bool,
}

impl State {
    pub fn new() -> Self {
        Self::default()
    }

    /// True while a swap, first-frame wait, or recent probation window calls for 1 ms wakeup cadence.
    pub fn is_hot(&self, now_ns: u64) -> bool {
        self.pending.is_some()
            || self.probation.values().any(|p| !p.promoted)
            || (self.last_activity_ns != 0 && now_ns.saturating_sub(self.last_activity_ns) < 2_000_000_000)
    }

    pub fn idle_step_ns(&self, now_ns: u64) -> u64 {
        if self.is_hot(now_ns) {
            IDLE_STEP_HOT_NS
        } else {
            IDLE_STEP_FOCUSED_NS
        }
    }

    pub fn next_deadline(&self) -> Option<u64> {
        let mut wake: Option<u64> = None;
        if let Some(p) = &self.pending {
            wake = Some(p.deadline_ns);
        }
        for p in self.probation.values() {
            if !p.promoted {
                wake = Some(wake.map_or(p.until_ns, |w| w.min(p.until_ns)));
            }
        }
        wake
    }

    pub fn is_authentic(&self, path: &str, digest: &[u8; 32]) -> bool {
        self.authentic.get(path).is_some_and(|d| d == digest)
    }

    pub fn mark_authentic(&mut self, path: &str, digest: [u8; 32]) {
        self.authentic.insert(String::from(path), digest);
    }

    pub fn clear_authentic(&mut self, path: &str) {
        self.authentic.remove(path);
    }

    pub fn backup_bytes(&self) -> usize {
        self.backup_bytes
    }

    pub fn has_backup(&self, path: &str) -> bool {
        self.backups.contains_key(path)
    }

    /// Save the prior binary before staging a new swap for `path`.
    ///
    /// - If `prev_was_stock` (came directly from `initfs`), records `Backup::Stock` at 0 heap cost.
    /// - If `path` is currently pending or in unpromoted probation, preserves the existing backup
    ///   (double-swap probation guard: broken/unproven intermediate swaps never overwrite LKG!).
    /// - Otherwise stores `Backup::Layer` if within `MAX_BACKUP_BYTES` (evicting stale non-home
    ///   non-probation backups first, falling back to `Stock` if `stock_exists`).
    pub fn should_capture_backup(&self, path: &str) -> bool {
        let in_unproven_window = self.pending.as_ref().is_some_and(|p| p.path == path)
            || self.probation.get(path).is_some_and(|p| !p.promoted);
        !(in_unproven_window && self.backups.contains_key(path))
    }

    pub fn record_backup(
        &mut self,
        path: &str,
        prev_was_stock: bool,
        stock_exists: bool,
        prev_layer: Option<(Vec<u8>, [u8; 32])>,
    ) {
        let in_unproven_window = self.pending.as_ref().is_some_and(|p| p.path == path)
            || self.probation.get(path).is_some_and(|p| !p.promoted);
        if in_unproven_window && self.backups.contains_key(path) {
            return;
        }
        if prev_was_stock {
            self.insert_backup(path, Backup::Stock);
            return;
        }
        if let Some((data, digest)) = prev_layer {
            let need = data.len();
            if need <= MAX_BACKUP_BYTES {
                // Free the current slot's backup bytes first so replacing same app doesn't double-count.
                self.remove_backup(path);
                while self.backup_bytes + need > MAX_BACKUP_BYTES {
                    if !self.evict_one_backup(path) {
                        break;
                    }
                }
                if self.backup_bytes + need <= MAX_BACKUP_BYTES {
                    self.insert_backup(path, Backup::Layer { data, digest });
                    return;
                }
            }
        }
        if stock_exists && !self.backups.contains_key(path) {
            self.insert_backup(path, Backup::Stock);
        }
    }

    fn insert_backup(&mut self, path: &str, backup: Backup) {
        self.remove_backup(path);
        let len = match &backup {
            Backup::Stock => 0,
            Backup::Layer { data, .. } => data.len(),
        };
        self.backup_seq = self.backup_seq.wrapping_add(1);
        self.backup_bytes += len;
        self.backups.insert(
            String::from(path),
            BackupEntry {
                backup,
                seq: self.backup_seq,
            },
        );
    }

    pub fn take_backup(&mut self, path: &str) -> Option<Backup> {
        let entry = self.backups.remove(path)?;
        if let Backup::Layer { data, .. } = &entry.backup {
            self.backup_bytes = self.backup_bytes.saturating_sub(data.len());
        }
        Some(entry.backup)
    }

    pub fn remove_backup(&mut self, path: &str) {
        let _ = self.take_backup(path);
    }

    fn evict_one_backup(&mut self, protect_path: &str) -> bool {
        let victim = self
            .backups
            .iter()
            .filter(|(k, e)| {
                k.as_str() != protect_path
                    && k.as_str() != HOME_APP
                    && matches!(e.backup, Backup::Layer { .. })
                    && self.probation.get(k.as_str()).is_none_or(|p| p.promoted)
            })
            .min_by_key(|(_, e)| e.seq)
            .map(|(k, _)| k.clone());
        match victim {
            Some(k) => {
                self.remove_backup(&k);
                true
            }
            None => false,
        }
    }

    /// Promote probation entries once `now_ns >= until_ns`.
    pub fn tick_promotions(&mut self, now_ns: u64) {
        for p in self.probation.values_mut() {
            if !p.promoted && now_ns >= p.until_ns {
                p.promoted = true;
            }
        }
    }

    /// Mark first frame complete, turning a `PendingSwap` into active probation (if requested).
    pub fn complete_first_frame(&mut self, slot: usize, pid: u32, now_ns: u64) -> Option<(PendingSwap, u64)> {
        let p = self.pending.as_ref()?;
        if p.new_slot != slot || p.new_pid != pid {
            return None;
        }
        let pending = self.pending.take()?;
        let elapsed = now_ns.saturating_sub(pending.started_ns).max(1);
        self.last_activity_ns = now_ns;
        self.probation.insert(
            pending.path.clone(),
            Probation {
                pid: pending.new_pid,
                slot: pending.new_slot,
                started_ns: now_ns,
                until_ns: now_ns.saturating_add(PROBATION_NS),
                promoted: !pending.allow_probation,
                allow_probation: pending.allow_probation,
                is_home: pending.is_home,
                fallback_depth: pending.fallback_depth,
            },
        );
        Some((pending, elapsed))
    }

    /// Decide whether `reap(slot, pid)` represents an unexpected crash/exit needing rollback.
    pub fn should_rollback_on_reap(&self, path: &str, pid: u32, exit_code: Option<i32>, now_ns: u64) -> bool {
        if self.suppress_reap {
            return false;
        }
        if let Some(p) = &self.pending {
            if p.path == path && p.new_pid == pid {
                return p.allow_probation;
            }
        }
        if let Some(pr) = self.probation.get(path) {
            if pr.pid == pid && pr.allow_probation {
                // OOM victim eviction (exit 137 on non-home app) shouldn't look like an app bug.
                if !pr.is_home && exit_code == Some(137) {
                    return false;
                }
                // During probation window, any exit/crash triggers rollback; after promotion,
                // only home crashing unexpectedly triggers recovery.
                if !pr.promoted || now_ns < pr.until_ns {
                    return true;
                }
                if pr.is_home && exit_code != Some(0) {
                    return true;
                }
            }
        }
        false
    }
}

/// Format a user-facing short rollback reason string.
pub fn format_crash_detail(exit_code: Option<i32>, before_first_frame: bool) -> String {
    let code = exit_code.unwrap_or(-1);
    if before_first_frame {
        format!("crashed before first frame (status {})", code)
    } else {
        format!("crashed during probation (status {})", code)
    }
}

/// Helper for validating an app binary path `/apps/<name>`.
pub fn app_path(name: &str) -> String {
    format!("/apps/{}", name)
}

#[cfg(all(qemu_board, target_arch = "aarch64"))]
pub mod hw {
    use super::*;
    use super::super::sys;

    pub fn mapped() -> bool {
        sys::hotswap_probe()
    }

    pub unsafe fn page0_mut() -> &'static mut [u8] {
        core::slice::from_raw_parts_mut(sys::HOTSWAP as *mut u8, HEADER_BYTES)
    }

    pub unsafe fn page0() -> &'static [u8] {
        core::slice::from_raw_parts(sys::HOTSWAP as *const u8, HEADER_BYTES)
    }

    pub unsafe fn payload(len: usize) -> &'static [u8] {
        let clamped = len.min(MAX_PAYLOAD);
        core::slice::from_raw_parts((sys::HOTSWAP + HEADER_BYTES) as *const u8, clamped)
    }
}

#[cfg(all(qemu_board, target_arch = "aarch64"))]
mod runtime_impl {
    use super::*;
    use super::super::abi::PresentRect;
    use super::super::{device, sentinel, sys, MAX_APPS, RESERVE_PAGES};
    use crate::log;

    impl super::super::Runtime {
        pub fn hotswap_init_boot(&mut self) {
            if !hw::mapped() {
                self.hotswap.ready = false;
                return;
            }
            unsafe {
                init_page0(hw::page0_mut(), GUEST_FLAG_READY | GUEST_FLAG_SHADOW_LAUNCH);
            }
            self.hotswap.ready = true;
            log!("hotswap: VHSP window ready at {:#x} (16 MiB)", sys::HOTSWAP);
        }

        pub fn hotswap_on_warm_restart(&mut self) {
            if !self.hotswap.ready || !hw::mapped() {
                return;
            }
            let req = unsafe { poll_request(hw::page0()) };
            let Some(req) = req else { return };
            let path = app_path(&req.app_name);
            let _ = self.hotswap_restore_backup(&path);
            self.hotswap.pending = None;
            self.hotswap.rollback_seq = self.hotswap.rollback_seq.wrapping_add(1);
            let rep = StatusReport {
                status: STATUS_INTERNAL_ERR,
                rollback_seq: self.hotswap.rollback_seq,
                new_pid: self.hotswap_pid_of(&path),
                guest_swap_ns: 0,
                guest_first_frame_ns: None,
                rollback_app: &req.app_name,
                detail: "OPEN_RT warm-restarted during hotswap",
            };
            unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
        }

        pub fn hotswap_has_request(&self) -> bool {
            self.hotswap.ready && unsafe { has_pending_req(hw::page0()) }
        }

        pub fn hotswap_poll(&mut self, now_ns: u64) {
            if !self.hotswap.ready {
                return;
            }
            self.hotswap.tick_promotions(now_ns);
            self.hotswap_check_watchdog(now_ns);
            let Some(req) = (unsafe { poll_request(hw::page0()) }) else { return };
            match req.op {
                OP_QUERY => {
                    let path = if req.app_name.is_empty() {
                        String::from(HOME_APP)
                    } else {
                        app_path(&req.app_name)
                    };
                    let pid = self.hotswap_pid_of(&path);
                    let rep = StatusReport {
                        status: STATUS_OK,
                        rollback_seq: self.hotswap.rollback_seq,
                        new_pid: pid,
                        guest_swap_ns: 0,
                        guest_first_frame_ns: None,
                        rollback_app: "",
                        detail: "ok",
                    };
                    unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                }
                OP_ROLLBACK_APP => {
                    self.hotswap_exec_rollback(&req, false, now_ns);
                }
                OP_UNSHADOW_TO_STOCK => {
                    self.hotswap_exec_rollback(&req, true, now_ns);
                }
                OP_SWAP_APP => {
                    self.hotswap_exec_swap(&req, now_ns);
                }
                _ => {
                    let rep = StatusReport {
                        status: STATUS_INVALID_ELF,
                        rollback_seq: self.hotswap.rollback_seq,
                        new_pid: 0,
                        guest_swap_ns: 0,
                        guest_first_frame_ns: None,
                        rollback_app: "",
                        detail: "unknown VHSP op",
                    };
                    unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                }
            }
        }

        pub(crate) fn on_hotswap_present(&mut self, i: usize, buf_idx: u32) -> Option<PresentRect> {
            let p = self.hotswap.pending.as_ref()?;
            if p.new_slot != i {
                return None;
            }
            let (is_home, want_fg, has_shadow_old) = (p.is_home, p.want_foreground, p.old_slot.is_some());
            if has_shadow_old {
                if is_home {
                    self.home = Some(i);
                    self.home_tried = true;
                }
                if want_fg {
                    self.set_foreground(Some(i));
                    self.set_tiers();
                }
                self.shell.dirty = false;
            }
            if want_fg || has_shadow_old {
                Some(PresentRect {
                    x: 0,
                    y: 0,
                    width: device::WIDTH as u32,
                    height: device::HEIGHT as u32,
                    buffer_index: buf_idx,
                    flags: 0,
                })
            } else {
                None
            }
        }

        pub(crate) fn on_hotswap_flushed(&mut self, i: usize) {
            if !self.hotswap.ready {
                return;
            }
            let matches = self.hotswap.pending.as_ref().is_some_and(|p| p.new_slot == i);
            if !matches {
                return;
            }
            let has_frame = self.apps[i]
                .as_ref()
                .and_then(|a| a.surface.as_ref())
                .is_some_and(|s| s.has_frame);
            if !has_frame {
                return;
            }
            let pid = self.apps[i].as_ref().map_or(0, |a| a.pid);
            let now = sys::now_ns();
            if let Some((pending, elapsed)) = self.hotswap.complete_first_frame(i, pid, now) {
                if let Some(old) = pending.old_slot {
                    if self.apps[old].is_some() {
                        self.hotswap.suppress_reap = true;
                        self.reap(old);
                        self.hotswap.suppress_reap = false;
                    }
                }
                self.shell.dirty = true;
                self.apps_changed();
                unsafe { write_first_frame(hw::page0_mut(), elapsed, pid) };
                log!(
                    "hotswap: {} ready in {} ms (pid {})",
                    pending.path,
                    elapsed / 1_000_000,
                    pid
                );
            }
        }

        pub(crate) fn on_hotswap_reaped(
            &mut self,
            _slot: usize,
            path: &str,
            pid: u32,
            exit_code: Option<i32>,
            was_home: bool,
            was_front: bool,
        ) {
            if !self.hotswap.ready || self.hotswap.suppress_reap {
                return;
            }
            let now = sys::now_ns();
            if !self.hotswap.should_rollback_on_reap(path, pid, exit_code, now) {
                if self.hotswap.pending.as_ref().is_some_and(|p| p.path == path && p.new_pid == pid) {
                    self.hotswap.pending = None;
                }
                if self.hotswap.probation.get(path).is_some_and(|pr| pr.pid == pid) {
                    self.hotswap.probation.remove(path);
                }
                return;
            }
            let before_first_frame = self
                .hotswap
                .pending
                .as_ref()
                .is_some_and(|p| p.path == path && p.new_pid == pid);
            let old_slot = if before_first_frame {
                self.hotswap.pending.as_ref().and_then(|p| p.old_slot)
            } else {
                None
            };
            let (want_fg, is_home, depth) = if before_first_frame {
                let p = self.hotswap.pending.take().unwrap();
                (p.want_foreground, p.is_home, p.fallback_depth)
            } else if let Some(pr) = self.hotswap.probation.remove(path) {
                (was_front || pr.is_home, pr.is_home, pr.fallback_depth)
            } else {
                (was_front, was_home, 0)
            };
            let detail = format_crash_detail(exit_code, before_first_frame);
            let app_name = path.strip_prefix("/apps/").unwrap_or(path);
            self.hotswap.rollback_seq = self.hotswap.rollback_seq.wrapping_add(1);
            let rseq = self.hotswap.rollback_seq;
            self.hotswap.last_activity_ns = now;
            if depth >= 2 {
                self.hotswap.remove_backup(path);
                self.hotswap.clear_authentic(path);
                self.fs.local_mut().unshadow(path);
                unsafe {
                    write_async_rollback(hw::page0_mut(), STATUS_ROLLED_BACK, rseq, 0, app_name, &detail);
                }
                log!("hotswap rollback: {} {} (stock fallback exhausted)", app_name, detail);
                return;
            }
            let restored_digest = self.hotswap_restore_backup(path);
            self.warm_failed.retain(|p| p != path);
            if before_first_frame {
                if let Some(old) = old_slot {
                    if let Some(live_pid) = self.apps[old].as_ref().map(|a| a.pid) {
                        self.shell.dirty = true;
                        unsafe {
                            write_async_rollback(hw::page0_mut(), STATUS_ROLLED_BACK, rseq, live_pid, app_name, &detail);
                        }
                        log!("hotswap rollback: {} {}; kept live pid {}", app_name, detail, live_pid);
                        return;
                    }
                }
            }
            let relaunch_fg = was_front || want_fg;
            let live_pid = self.hotswap_relaunch_restored(
                path,
                restored_digest,
                is_home || was_home || path == HOME_APP,
                relaunch_fg,
                depth.saturating_add(1),
            );
            self.shell.dirty = true;
            self.apps_changed();
            unsafe {
                write_async_rollback(hw::page0_mut(), STATUS_ROLLED_BACK, rseq, live_pid, app_name, &detail);
            }
            log!("hotswap rollback: {} {}; restored pid {}", app_name, detail, live_pid);
        }

        fn hotswap_check_watchdog(&mut self, now_ns: u64) {
            let timed_out = self
                .hotswap
                .pending
                .as_ref()
                .is_some_and(|p| p.allow_probation && now_ns >= p.deadline_ns);
            if !timed_out {
                return;
            }
            let p = self.hotswap.pending.take().unwrap();
            let app_name = p.path.strip_prefix("/apps/").unwrap_or(&p.path);
            self.hotswap.suppress_reap = true;
            if self.apps[p.new_slot].as_ref().is_some_and(|a| a.pid == p.new_pid) {
                self.reap(p.new_slot);
            }
            self.hotswap.suppress_reap = false;
            self.hotswap.rollback_seq = self.hotswap.rollback_seq.wrapping_add(1);
            let rseq = self.hotswap.rollback_seq;
            self.hotswap.last_activity_ns = now_ns;
            let restored_digest = self.hotswap_restore_backup(&p.path);
            let mut live_pid = 0u32;
            if let Some(old) = p.old_slot {
                if let Some(a) = self.apps[old].as_ref() {
                    live_pid = a.pid;
                }
            }
            if live_pid == 0 && (p.is_home || p.want_foreground) {
                live_pid = self.hotswap_relaunch_restored(
                    &p.path,
                    restored_digest,
                    p.is_home,
                    p.want_foreground,
                    p.fallback_depth.saturating_add(1),
                );
            }
            self.shell.dirty = true;
            self.apps_changed();
            unsafe {
                write_async_rollback(
                    hw::page0_mut(),
                    STATUS_TIMEOUT_HANG,
                    rseq,
                    live_pid,
                    app_name,
                    "timed out waiting for first frame",
                );
            }
            log!("hotswap timeout: rolled back {} (pid {})", app_name, live_pid);
        }

        fn hotswap_exec_swap(&mut self, req: &Request, started_ns: u64) {
            let app_name = req.app_name.as_str();
            if let Err((status, detail)) = validate_app_name(app_name) {
                let rep = StatusReport {
                    status,
                    rollback_seq: self.hotswap.rollback_seq,
                    new_pid: 0,
                    guest_swap_ns: sys::now_ns().saturating_sub(started_ns),
                    guest_first_frame_ns: None,
                    rollback_app: "",
                    detail,
                };
                unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                return;
            }
            let len = req.payload_len as usize;
            if len == 0 || len > MAX_PAYLOAD {
                let rep = StatusReport {
                    status: STATUS_INVALID_ELF,
                    rollback_seq: self.hotswap.rollback_seq,
                    new_pid: 0,
                    guest_swap_ns: sys::now_ns().saturating_sub(started_ns),
                    guest_first_frame_ns: None,
                    rollback_app: "",
                    detail: "invalid payload length",
                };
                unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                return;
            }
            let payload = unsafe { hw::payload(len) };
            if let Err((status, detail)) = validate_pie_elf(payload) {
                let rep = StatusReport {
                    status,
                    rollback_seq: self.hotswap.rollback_seq,
                    new_pid: 0,
                    guest_swap_ns: sys::now_ns().saturating_sub(started_ns),
                    guest_first_frame_ns: None,
                    rollback_app: "",
                    detail,
                };
                unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                return;
            }
            let actual_sha = sentinel::sha256(payload);
            if actual_sha != req.payload_sha256 {
                let rep = StatusReport {
                    status: STATUS_SHA_MISMATCH,
                    rollback_seq: self.hotswap.rollback_seq,
                    new_pid: 0,
                    guest_swap_ns: sys::now_ns().saturating_sub(started_ns),
                    guest_first_frame_ns: None,
                    rollback_app: "",
                    detail: "SHA-256 verification failed",
                };
                unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                return;
            }
            let path = app_path(app_name);
            let is_home = path == HOME_APP;
            // Stage the binary atomically BEFORE altering any running app or backup.
            if let Err(detail) = self.hotswap_stage_layer(app_name, &path, payload, &actual_sha) {
                let rep = StatusReport {
                    status: STATUS_INTERNAL_ERR,
                    rollback_seq: self.hotswap.rollback_seq,
                    new_pid: 0,
                    guest_swap_ns: sys::now_ns().saturating_sub(started_ns),
                    guest_first_frame_ns: None,
                    rollback_app: "",
                    detail,
                };
                unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                return;
            }

            self.warm_failed.retain(|p| p != &path);
            let launch = (req.swap_flags & SWAP_FLAG_LAUNCH) != 0;
            let shadow_prefer = (req.swap_flags & SWAP_FLAG_SHADOW_PREFER) != 0;
            let allow_probation = (req.swap_flags & SWAP_FLAG_ALLOW_PROBATION) != 0;

            if !launch {
                // Reap any stale warm-started instance so next launch picks up the new binary.
                self.hotswap.suppress_reap = true;
                for i in 0..MAX_APPS {
                    if self.started_from(i, &path) && self.foreground != Some(i) {
                        self.reap(i);
                    }
                }
                self.hotswap.suppress_reap = false;
                self.hotswap.last_activity_ns = sys::now_ns();
                self.shell.dirty = true;
                self.apps_changed();
                let cur_pid = self.hotswap_pid_of(&path);
                let rep = StatusReport {
                    status: STATUS_OK,
                    rollback_seq: self.hotswap.rollback_seq,
                    new_pid: cur_pid,
                    guest_swap_ns: sys::now_ns().saturating_sub(started_ns),
                    guest_first_frame_ns: None,
                    rollback_app: "",
                    detail: "staged in RAM",
                };
                unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                return;
            }

            // If an earlier unpromoted shadow swap was still starting, cancel it quietly.
            if let Some(prev_pending) = self.hotswap.pending.take() {
                self.hotswap.suppress_reap = true;
                if self.apps[prev_pending.new_slot]
                    .as_ref()
                    .is_some_and(|a| a.pid == prev_pending.new_pid)
                {
                    self.reap(prev_pending.new_slot);
                }
                self.hotswap.suppress_reap = false;
            }

            let fg_match = self.foreground.filter(|&i| self.started_from(i, &path));
            let old_slot = fg_match
                .or_else(|| is_home.then_some(self.home).flatten())
                .or_else(|| (0..MAX_APPS).find(|&i| self.started_from(i, &path)));

            // Reap any other duplicate/warm instances besides old_slot.
            self.hotswap.suppress_reap = true;
            for i in 0..MAX_APPS {
                if Some(i) != old_slot && self.started_from(i, &path) {
                    self.reap(i);
                }
            }
            self.hotswap.suppress_reap = false;

            let limit = self.app_limit.min(self.untypeds.len());
            let free_slots = self.apps[..limit].iter().filter(|a| a.is_none()).count();
            let pool_ok = self.pool.available() >= RESERVE_PAGES + 2 * device::BUFFER_BYTES / sys::PAGE;
            let excl = old_slot.is_some_and(|i| self.holds_exclusive_hw(i));
            let dec = decide_cutover(
                shadow_prefer,
                old_slot,
                fg_match.is_some(),
                excl,
                app_name == "agent",
                free_slots >= 1,
                pool_ok,
            );

            let old_was_front = fg_match.is_some();
            if let Some(old) = dec.reap_old {
                self.hotswap.probation.remove(&path);
                self.hotswap.suppress_reap = true;
                self.reap(old);
                self.hotswap.suppress_reap = false;
            }

            let want_foreground = if is_home && !old_was_front && self.foreground.is_some() {
                false
            } else {
                true
            };

            match self.launch_with_preset(&path, &[], None, None, Some(actual_sha)) {
                Ok(new_slot) => {
                    let new_pid = self.apps[new_slot].as_ref().unwrap().pid;
                    let now = sys::now_ns();
                    if !dec.use_shadow {
                        if is_home {
                            self.home = Some(new_slot);
                            self.home_tried = true;
                        }
                        if want_foreground {
                            self.set_foreground(Some(new_slot));
                        }
                    }
                    self.hotswap.pending = Some(PendingSwap {
                        path,
                        new_slot,
                        new_pid,
                        old_slot: if dec.use_shadow { old_slot } else { None },
                        want_foreground,
                        is_home,
                        allow_probation,
                        fallback_depth: 0,
                        started_ns,
                        deadline_ns: now.saturating_add(FIRST_FRAME_TIMEOUT_NS),
                    });
                    self.set_tiers();
                    self.hotswap.last_activity_ns = now;
                    let rep = StatusReport {
                        status: STATUS_OK,
                        rollback_seq: self.hotswap.rollback_seq,
                        new_pid,
                        guest_swap_ns: now.saturating_sub(started_ns),
                        guest_first_frame_ns: None,
                        rollback_app: "",
                        detail: if dec.use_shadow { "shadow-launched" } else { "launched" },
                    };
                    unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                }
                Err(why) => {
                    self.hotswap.rollback_seq = self.hotswap.rollback_seq.wrapping_add(1);
                    let restored_digest = self.hotswap_restore_backup(&path);
                    let mut fallback_pid = old_slot
                        .filter(|_| dec.use_shadow)
                        .and_then(|s| self.apps[s].as_ref().map(|a| a.pid))
                        .unwrap_or(0);
                    if fallback_pid == 0 && (is_home || old_was_front) {
                        fallback_pid = self.hotswap_relaunch_restored(
                            &path,
                            restored_digest,
                            is_home,
                            old_was_front || is_home,
                            1,
                        );
                    }
                    let rep = StatusReport {
                        status: STATUS_ROLLED_BACK,
                        rollback_seq: self.hotswap.rollback_seq,
                        new_pid: fallback_pid,
                        guest_swap_ns: sys::now_ns().saturating_sub(started_ns),
                        guest_first_frame_ns: None,
                        rollback_app: app_name,
                        detail: &why,
                    };
                    unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                    log!("hotswap launch {} failed ({}), rolled back", app_name, why);
                }
            }
        }

        fn hotswap_exec_rollback(&mut self, req: &Request, to_stock: bool, started_ns: u64) {
            let app_name = req.app_name.as_str();
            if let Err((status, detail)) = validate_app_name(app_name) {
                let rep = StatusReport {
                    status,
                    rollback_seq: self.hotswap.rollback_seq,
                    new_pid: 0,
                    guest_swap_ns: sys::now_ns().saturating_sub(started_ns),
                    guest_first_frame_ns: None,
                    rollback_app: "",
                    detail,
                };
                unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
                return;
            }
            let path = app_path(app_name);
            let is_home = path == HOME_APP;
            if self.hotswap.pending.as_ref().is_some_and(|p| p.path == path) {
                self.hotswap.pending = None;
            }
            self.hotswap.probation.remove(&path);
            let mut old_was_home = false;
            let mut old_was_front = false;
            self.hotswap.suppress_reap = true;
            for i in 0..MAX_APPS {
                if self.started_from(i, &path) {
                    if self.home == Some(i) {
                        old_was_home = true;
                    }
                    if self.foreground == Some(i) {
                        old_was_front = true;
                    }
                    self.reap(i);
                }
            }
            self.hotswap.suppress_reap = false;
            let had_layer = self.fs.from_layer(&path) || self.hotswap.has_backup(&path);
            let restored_digest = if to_stock {
                self.hotswap.remove_backup(&path);
                self.hotswap.clear_authentic(&path);
                self.fs.local_mut().unshadow(&path);
                None
            } else {
                self.hotswap_restore_backup(&path)
            };
            if had_layer {
                self.hotswap.rollback_seq = self.hotswap.rollback_seq.wrapping_add(1);
            }
            self.warm_failed.retain(|p| p != &path);
            self.shell.dirty = true;
            self.apps_changed();
            let launch = (req.swap_flags & SWAP_FLAG_LAUNCH) != 0;
            let mut pid = 0u32;
            if (launch || old_was_home || old_was_front) && self.fs.stat(&path).is_some() {
                let want_fg = launch || old_was_front || (is_home && self.foreground.is_none());
                if let Ok(new_slot) = self.launch_with_preset(&path, &[], None, None, restored_digest) {
                    pid = self.apps[new_slot].as_ref().unwrap().pid;
                    if is_home || old_was_home {
                        self.home = Some(new_slot);
                        self.home_tried = true;
                    }
                    if want_fg {
                        self.set_foreground(Some(new_slot));
                    }
                    self.set_tiers();
                    let now = sys::now_ns();
                    self.hotswap.pending = Some(PendingSwap {
                        path: path.clone(),
                        new_slot,
                        new_pid: pid,
                        old_slot: None,
                        want_foreground: want_fg,
                        is_home: is_home || old_was_home,
                        allow_probation: false,
                        fallback_depth: 1,
                        started_ns,
                        deadline_ns: now.saturating_add(FIRST_FRAME_TIMEOUT_NS),
                    });
                }
            }
            self.hotswap.last_activity_ns = sys::now_ns();
            let status = if to_stock { STATUS_OK } else { STATUS_ROLLED_BACK };
            let detail = if to_stock { "unshadowed to stock" } else { "rolled back" };
            let rep = StatusReport {
                status,
                rollback_seq: self.hotswap.rollback_seq,
                new_pid: pid,
                guest_swap_ns: sys::now_ns().saturating_sub(started_ns),
                guest_first_frame_ns: None,
                rollback_app: if to_stock { "" } else { app_name },
                detail,
            };
            unsafe { write_reply(hw::page0_mut(), req.req_seq, &rep) };
            log!("hotswap: {} {}", app_name, detail);
        }

        fn hotswap_stage_layer(
            &mut self,
            _name: &str,
            path: &str,
            bytes: &[u8],
            new_sha: &[u8; 32],
        ) -> Result<(), &'static str> {
            let mut new_buf = Vec::new();
            if new_buf.try_reserve_exact(bytes.len()).is_err() {
                return Err("not enough runtime heap memory for hot-swap payload");
            }
            new_buf.extend_from_slice(bytes);

            let capture_backup = self.hotswap.should_capture_backup(path);
            let prev_was_stock = !self.fs.from_layer(path) && self.fs.image_contents(path).is_some();
            let stock_exists = self.fs.image_contents(path).is_some();
            let prev_layer = if capture_backup && !prev_was_stock {
                let cached_digest = self.hotswap.authentic.get(path).copied();
                let fits = self
                    .fs
                    .local()
                    .stat(path)
                    .is_some_and(|s| s.size as usize <= MAX_BACKUP_BYTES);
                if fits {
                    self.fs.local_mut().take_layer(path).map(|old_vec| {
                        let d = cached_digest.unwrap_or_else(|| sentinel::sha256(&old_vec));
                        (old_vec, d)
                    })
                } else {
                    None
                }
            } else {
                None
            };

            if !self.fs.local_mut().replace_layer_vec(path, new_buf) {
                if let Some((old_vec, _)) = prev_layer {
                    let _ = self.fs.local_mut().replace_layer_vec(path, old_vec);
                }
                return Err("failed to stage hot-swap file");
            }
            self.hotswap.record_backup(path, prev_was_stock, stock_exists, prev_layer);
            self.hotswap.mark_authentic(path, *new_sha);
            Ok(())
        }

        fn hotswap_restore_backup(&mut self, path: &str) -> Option<[u8; 32]> {
            match self.hotswap.take_backup(path) {
                Some(Backup::Layer { data, digest }) => {
                    if self.fs.local_mut().replace_layer_vec(path, data) {
                        self.hotswap.mark_authentic(path, digest);
                        return Some(digest);
                    }
                    self.hotswap.clear_authentic(path);
                    self.fs.local_mut().unshadow(path);
                    None
                }
                Some(Backup::Stock) | None => {
                    self.hotswap.clear_authentic(path);
                    self.fs.local_mut().unshadow(path);
                    None
                }
            }
        }

        fn hotswap_relaunch_restored(
            &mut self,
            path: &str,
            digest: Option<[u8; 32]>,
            is_home: bool,
            want_fg: bool,
            fallback_depth: u8,
        ) -> u32 {
            if self.fs.stat(path).is_none() {
                return 0;
            }
            match self.launch_with_preset(path, &[], None, None, digest) {
                Ok(new_slot) => {
                    let pid = self.apps[new_slot].as_ref().unwrap().pid;
                    if is_home {
                        self.home = Some(new_slot);
                        self.home_tried = true;
                    }
                    if want_fg {
                        self.set_foreground(Some(new_slot));
                    }
                    self.set_tiers();
                    let now = sys::now_ns();
                    self.hotswap.pending = Some(PendingSwap {
                        path: String::from(path),
                        new_slot,
                        new_pid: pid,
                        old_slot: None,
                        want_foreground: want_fg,
                        is_home,
                        allow_probation: true,
                        fallback_depth,
                        started_ns: now,
                        deadline_ns: now.saturating_add(FIRST_FRAME_TIMEOUT_NS),
                    });
                    pid
                }
                Err(_) => 0,
            }
        }

        fn hotswap_pid_of(&self, path: &str) -> u32 {
            self.foreground
                .filter(|&i| self.started_from(i, path))
                .or_else(|| (0..MAX_APPS).find(|&i| self.started_from(i, path)))
                .and_then(|i| self.apps[i].as_ref().map(|a| a.pid))
                .unwrap_or(0)
        }
    }
}
