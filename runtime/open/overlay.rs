//! Signed Personal `/apps/*` Overlay Runtime + Probation Watchdog.
//!
//! Lets the user promote verified personal edits to built-in `/apps/*` PIE
//! binaries onto physical handsets (both Fogona AArch64 and slot-A-only
//! Moto G Pure ARMv7) and QEMU without flashing `boot.img`:
//! - Uses VioletOS's native `Fs::layer` backed by `/data/.overlays/` so
//!   stock `initfs` stays untouched.
//! - Verifies a P-256 signature from an explicitly enrolled LocalMac key
//!   (enrolled only behind unlocked Trusted UI consent), monotonic `local_seq`,
//!   exact `base_os_digest` match (auto-invalidating overlays after any Official
//!   OS update), static PIE ELF (`ET_DYN`, target `e_machine`, W^X, 64 KiB page
//!   separation), and built-in app allowlisting (explicitly blocking `/apps/agent`
//!   unless a recovery/safe-mode flag is set).
//! - Grants `Origin::Image` trust ONLY when `(path, digest)` matches an active
//!   verified overlay (same authenticity pattern as `is_hotswap_authentic`).
//! - Persists `probation_active = true` before launching an overlaid app and
//!   enforces a 3.5 s first-frame deadline + 10 s post-frame probation window.
//!   Any pre-frame hang/crash, probation-window crash, or reboot during
//!   probation automatically unshadows back to stock `initfs` (`Fs::unshadow`)
//!   and relaunches stock `home` cleanly.
#![allow(dead_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::small::Small;
use super::{elf, vma};

pub const OVERLAY_DIR: &str = "/data/.overlays";
pub const STATE_FILE: &str = "/data/.overlays/state";
pub const HOME_APP: &str = "/apps/home";
pub const AGENT_APP: &str = "/apps/agent";
pub const MAX_OVERLAY_BYTES: usize = 16 * 1024 * 1024;
pub const FIRST_FRAME_TIMEOUT_NS: u64 = 3_500_000_000;
pub const PROBATION_NS: u64 = 10_000_000_000;
pub const SIGNING_DOMAIN: &[u8] = b"VOVL1\0";
const EM_ARM: u32 = 40;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    Aarch64,
    Armv7,
}

impl Arch {
    pub const fn current() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self::Armv7
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::Armv7 => "armv7",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "aarch64" | "arm64" => Some(Self::Aarch64),
            "armv7" | "arm" | "armhf" => Some(Self::Armv7),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayMeta {
    pub app_name: String,
    pub arch: Arch,
    pub base_os_digest: [u8; 32],
    pub local_seq: u64,
    pub sha256: [u8; 32],
    /// Raw 64-byte `(r || s)` or ASN.1 DER-encoded P-256 ECDSA signature.
    pub p256_sig: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrolledKey {
    /// Uncompressed P-256 public key (`0x04 || X(32) || Y(32)`).
    pub pubkey: [u8; 65],
    pub mac_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveOverlay {
    pub meta: OverlayMeta,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverlayError {
    InvalidAppName,
    AgentProtected,
    NotBuiltInApp,
    NotEnrolled,
    InvalidPublicKey,
    ArchMismatch,
    BaseOsMismatch,
    StaleSequence,
    Sha256Mismatch,
    BadSignature,
    InvalidElf(&'static str),
    UnsupportedElf(&'static str),
    LockedOrCovered,
    Busy,
    StorageError(&'static str),
}

impl OverlayError {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidAppName => "invalid app name",
            Self::AgentProtected => "/apps/agent overlay blocked without recovery safe-mode flag",
            Self::NotBuiltInApp => "app is not a built-in /apps/* image app",
            Self::NotEnrolled => "no LocalMac signing key enrolled",
            Self::InvalidPublicKey => "invalid P-256 public key (expected 65-byte uncompressed 0x04||X||Y)",
            Self::ArchMismatch => "overlay architecture does not match device",
            Self::BaseOsMismatch => "overlay base_os_digest does not match running OS",
            Self::StaleSequence => "overlay local_seq is stale (monotonicity violation)",
            Self::Sha256Mismatch => "overlay payload SHA-256 mismatch",
            Self::BadSignature => "overlay P-256 signature verification failed",
            Self::InvalidElf(s) | Self::UnsupportedElf(s) | Self::StorageError(s) => s,
            Self::LockedOrCovered => "device is locked or covered by system UI",
            Self::Busy => "another overlay probation or consent prompt is active",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingOverlay {
    pub path: String,
    pub app_name: String,
    pub new_slot: usize,
    pub new_pid: u32,
    pub is_home: bool,
    pub want_foreground: bool,
    pub started_ns: u64,
    pub deadline_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbationEntry {
    pub path: String,
    pub app_name: String,
    pub pid: u32,
    pub slot: usize,
    pub started_ns: u64,
    pub until_ns: u64,
    pub is_home: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchdogEvent {
    None,
    FirstFrameTimeout(PendingOverlay),
    Promoted { app_name: String, path: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackTrigger {
    pub app_name: String,
    pub path: String,
    pub is_home: bool,
    pub before_first_frame: bool,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BootReconcilePlan {
    pub rollback_probation: Option<String>,
    pub invalidated_os_update: Vec<String>,
    pub to_mount: Vec<String>,
}

pub fn app_path(name: &str) -> String {
    format!("/apps/{}", name)
}

pub fn binary_store_path(name: &str) -> String {
    format!("{}/{}.elf", OVERLAY_DIR, name)
}

pub fn staging_path(caller_path: &str) -> String {
    format!("/data/{}.overlay-staging", caller_path.trim_start_matches("/apps/"))
}

/// What `overlay apply APP ARCH BASE_HEX SEQ SHA256_HEX SIG_HEX` says of the
/// staged program. Where it is staged is not the caller's to say: it is always
/// the caller's own `staging_path`, and any word after the signature is ignored.
pub fn parse_apply<'a>(mut words: impl Iterator<Item = &'a str>) -> Result<OverlayMeta, &'static str> {
    let (Some(app_name), Some(arch), Some(base), Some(seq), Some(sha), Some(sig)) =
        (words.next(), words.next(), words.next(), words.next(), words.next(), words.next())
    else {
        return Err("usage: overlay apply APP ARCH BASE_HEX SEQ SHA256_HEX SIG_HEX");
    };
    let (Some(arch), Some(base_os_digest), Ok(local_seq), Some(sha256), Some(p256_sig)) =
        (Arch::parse(arch), decode_hex_32(base), seq.parse::<u64>(), decode_hex_32(sha), decode_hex(sig))
    else {
        return Err("invalid overlay metadata fields");
    };
    Ok(OverlayMeta { app_name: String::from(app_name), arch, base_os_digest, local_seq, sha256, p256_sig })
}

/// Validate an app name for `/apps/<name>` overlay.
/// Explicitly blocks `agent` unless `allow_agent_recovery` is true.
pub fn validate_app_name(name: &str, allow_agent_recovery: bool) -> Result<(), OverlayError> {
    if name.is_empty() || name.len() >= 64 || name == "." || name == ".." || name.starts_with('.') {
        return Err(OverlayError::InvalidAppName);
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(OverlayError::InvalidAppName);
    }
    if SYSTEM_SERVICES.contains(&name) {
        return Err(OverlayError::InvalidAppName);
    }
    if name == "agent" && !allow_agent_recovery {
        return Err(OverlayError::AgentProtected);
    }
    Ok(())
}

/// Validate that `bytes` is a static PIE ELF (`ET_DYN`, no `PT_INTERP`) for `arch`
/// passing W^X and 64 KiB page separation rules.
pub fn validate_pie_elf(bytes: &[u8], arch: Arch) -> Result<(), OverlayError> {
    if bytes.is_empty() || bytes.len() > MAX_OVERLAY_BYTES {
        return Err(OverlayError::InvalidElf("empty or oversized ELF payload"));
    }
    if bytes.len() < 52 || &bytes[..4] != b"\x7fELF" {
        return Err(OverlayError::InvalidElf("not an ELF binary"));
    }
    match arch {
        Arch::Aarch64 => {
            if bytes.len() < 64 || bytes[4] != 2 || bytes[5] != 1 {
                return Err(OverlayError::InvalidElf("not a 64-bit little-endian ELF"));
            }
            let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
            let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
            if u32::from(e_machine) != elf::EM_AARCH64 {
                return Err(OverlayError::InvalidElf("not an AArch64 executable"));
            }
            if e_type == 2 {
                return Err(OverlayError::UnsupportedElf(
                    "ET_EXEC fixed-address binary cannot be overlaid (static PIE ET_DYN required)",
                ));
            }
            if e_type != 3 {
                return Err(OverlayError::InvalidElf("not a PIE ELF64 executable (ET_DYN required)"));
            }
            let plan = elf::plan64(bytes, vma::USER_TOP64).map_err(OverlayError::InvalidElf)?;
            if !plan.pie {
                return Err(OverlayError::UnsupportedElf("non-PIE executable"));
            }
            if plan.interp {
                return Err(OverlayError::UnsupportedElf("dynamic PT_INTERP not allowed (static PIE required)"));
            }
            let mut vmas = Vec::new();
            for s in &plan.segs {
                elf::region(&mut vmas, s, vma::PIE_BASE64, vma::MMAP_BASE64)
                    .map_err(OverlayError::InvalidElf)?;
            }
            if vma::mixed(&vmas) {
                return Err(OverlayError::InvalidElf("code shares a 64 KiB page with data"));
            }
            Ok(())
        }
        Arch::Armv7 => {
            if bytes[4] != 1 || bytes[5] != 1 {
                return Err(OverlayError::InvalidElf("not a 32-bit little-endian ELF"));
            }
            let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
            let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
            if u32::from(e_machine) != EM_ARM {
                return Err(OverlayError::InvalidElf("not an ARMv7 executable"));
            }
            if e_type == 2 {
                return Err(OverlayError::UnsupportedElf(
                    "ET_EXEC fixed-address binary cannot be overlaid (static PIE ET_DYN required)",
                ));
            }
            if e_type != 3 {
                return Err(OverlayError::InvalidElf("not a PIE ELF32 executable (ET_DYN required)"));
            }
            let plan = elf::plan32(bytes).map_err(OverlayError::InvalidElf)?;
            if !plan.pie {
                return Err(OverlayError::UnsupportedElf("non-PIE executable"));
            }
            if plan.interp {
                return Err(OverlayError::UnsupportedElf("dynamic PT_INTERP not allowed (static PIE required)"));
            }
            let mut vmas = Vec::new();
            let pie_base = vma::Layout::fixed().pie_base;
            for s in &plan.segs {
                elf::region(&mut vmas, s, pie_base, vma::MMAP_BASE)
                    .map_err(OverlayError::InvalidElf)?;
            }
            if vma::mixed(&vmas) {
                return Err(OverlayError::InvalidElf("code shares a 64 KiB page with data"));
            }
            Ok(())
        }
    }
}

/// Canonical byte string signed by the enrolled LocalMac P-256 key.
pub fn signing_payload(meta: &OverlayMeta) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        SIGNING_DOMAIN.len() + meta.app_name.len() + 1 + meta.arch.as_str().len() + 1 + 32 + 8 + 32,
    );
    out.extend_from_slice(SIGNING_DOMAIN);
    out.extend_from_slice(meta.app_name.as_bytes());
    out.push(0);
    out.extend_from_slice(meta.arch.as_str().as_bytes());
    out.push(0);
    out.extend_from_slice(&meta.base_os_digest);
    out.extend_from_slice(&meta.local_seq.to_le_bytes());
    out.extend_from_slice(&meta.sha256);
    out
}

/// Convert a 64-byte raw `(r || s)` P-256 signature to canonical ASN.1 DER.
pub fn raw_p256_sig_to_der(raw: &[u8; 64]) -> Vec<u8> {
    fn encode_int(val: &[u8], out: &mut Vec<u8>) {
        let first_nz = val.iter().position(|&b| b != 0).unwrap_or(val.len() - 1);
        let slice = &val[first_nz..];
        let need_zero = (slice[0] & 0x80) != 0;
        out.push(0x02);
        out.push((slice.len() + usize::from(need_zero)) as u8);
        if need_zero {
            out.push(0x00);
        }
        out.extend_from_slice(slice);
    }
    let mut body = Vec::with_capacity(70);
    encode_int(&raw[..32], &mut body);
    encode_int(&raw[32..], &mut body);
    let mut der = Vec::with_capacity(body.len() + 2);
    der.push(0x30);
    der.push(body.len() as u8);
    der.extend_from_slice(&body);
    der
}

/// Normalize a P-256 signature to ASN.1 DER (accepts either 64-byte raw `r||s` or ASN.1 DER).
pub fn normalize_p256_sig(sig: &[u8]) -> Option<Vec<u8>> {
    if sig.len() == 64 && sig[0] != 0x30 {
        let mut raw = [0u8; 64];
        raw.copy_from_slice(sig);
        return Some(raw_p256_sig_to_der(&raw));
    }
    if sig.len() >= 8 && sig.len() <= 72 && sig[0] == 0x30 {
        return Some(sig.to_vec());
    }
    None
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for pair in b.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

pub fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let v = decode_hex(s)?;
    if v.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Some(out)
}

pub fn decode_hex_65(s: &str) -> Option<[u8; 65]> {
    let v = decode_hex(s)?;
    if v.len() != 65 || v[0] != 0x04 {
        return None;
    }
    let mut out = [0u8; 65];
    out.copy_from_slice(&v);
    Some(out)
}

pub fn clean_mac_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| !c.is_control() && *c != '\t')
        .take(40)
        .collect();
    if cleaned.is_empty() {
        String::from("Local Mac")
    } else {
        cleaned
    }
}

/// `name` as Display's prompt shows it: at most `max` bytes, cut between
/// characters (a Mac's name may hold any).
pub fn prompt_name(name: &str, max: usize) -> &str {
    let mut n = name.len().min(max);
    while !name.is_char_boundary(n) {
        n -= 1;
    }
    &name[..n]
}

/// Overlay runtime state (pure, host-testable).
#[derive(Default)]
pub struct State {
    pub base_os_digest: [u8; 32],
    pub enrolled: Option<EnrolledKey>,
    pub last_seq: Small<u64>,
    pub active: Small<ActiveOverlay>,
    /// Persisted to `/data/.overlays/state` BEFORE launching an overlaid app.
    /// Cleared only after the 10 s probation window passes or rollback completes.
    pub probation_active: bool,
    pub probation_app: Option<String>,
    pub pending: Option<PendingOverlay>,
    pub probation: Option<ProbationEntry>,
    pub suppress_reap: bool,
    pub rollback_count: u32,
    pub last_rollback_reason: String,
    pub allow_agent_recovery: bool,
    /// What is kept in /data is another system's and is not touched (`leave_alone`).
    pub left_alone: bool,
}

impl State {
    pub fn new(base_os_digest: [u8; 32]) -> Self {
        Self {
            base_os_digest,
            ..Self::default()
        }
    }

    /// True ONLY when `(path, digest)` matches a verified active overlay.
    pub fn is_authentic(&self, path: &str, digest: &[u8; 32]) -> bool {
        self.active.get(path).is_some_and(|a| &a.meta.sha256 == digest)
    }

    pub fn last_seq_for(&self, app_name: &str) -> u64 {
        self.last_seq.get(app_name).copied().unwrap_or(0)
    }

    pub fn next_deadline(&self) -> Option<u64> {
        if let Some(p) = &self.pending {
            return Some(p.deadline_ns);
        }
        if let Some(pr) = &self.probation {
            return Some(pr.until_ns);
        }
        None
    }

    /// Enroll a LocalMac P-256 public key. Callers MUST gate this behind unlocked
    /// Trusted UI consent (`!locked && !covered` + explicit user Allow).
    pub fn enroll_key(
        &mut self,
        pubkey: [u8; 65],
        mac_name: &str,
        unlocked_ui_consented: bool,
    ) -> Result<(), OverlayError> {
        if !unlocked_ui_consented {
            return Err(OverlayError::LockedOrCovered);
        }
        if pubkey[0] != 0x04 {
            return Err(OverlayError::InvalidPublicKey);
        }
        self.enrolled = Some(EnrolledKey {
            pubkey,
            mac_name: clean_mac_name(mac_name),
        });
        Ok(())
    }

    /// Revoke the enrolled LocalMac key and revert all active overlays.
    /// Returns the list of reverted app names.
    pub fn revoke_key(&mut self, unlocked: bool) -> Result<Vec<String>, OverlayError> {
        if !unlocked {
            return Err(OverlayError::LockedOrCovered);
        }
        self.enrolled = None;
        Ok(self.revert_all())
    }

    /// Verify an overlay candidate against all security, integrity, and monotonicity rules.
    pub fn verify_candidate(
        &self,
        meta: &OverlayMeta,
        elf_bytes: &[u8],
        expected_arch: Arch,
        is_builtin_app: bool,
        allow_agent_recovery: bool,
        sha256_fn: fn(&[u8]) -> [u8; 32],
        p256_verify_fn: fn(&[u8; 65], &[u8; 32], &[u8]) -> bool,
    ) -> Result<(), OverlayError> {
        validate_app_name(&meta.app_name, allow_agent_recovery || self.allow_agent_recovery)?;
        if !is_builtin_app {
            return Err(OverlayError::NotBuiltInApp);
        }
        let enrolled = self.enrolled.as_ref().ok_or(OverlayError::NotEnrolled)?;
        if meta.arch != expected_arch {
            return Err(OverlayError::ArchMismatch);
        }
        if meta.base_os_digest != self.base_os_digest {
            return Err(OverlayError::BaseOsMismatch);
        }
        if meta.local_seq == 0 || meta.local_seq <= self.last_seq_for(&meta.app_name) {
            return Err(OverlayError::StaleSequence);
        }
        validate_pie_elf(elf_bytes, expected_arch)?;
        let actual_sha = sha256_fn(elf_bytes);
        if actual_sha != meta.sha256 {
            return Err(OverlayError::Sha256Mismatch);
        }
        let der_sig = normalize_p256_sig(&meta.p256_sig).ok_or(OverlayError::BadSignature)?;
        let msg = signing_payload(meta);
        let msg_hash = sha256_fn(&msg);
        if !p256_verify_fn(&enrolled.pubkey, &msg_hash, &der_sig) {
            return Err(OverlayError::BadSignature);
        }
        Ok(())
    }

    /// Re-verify a persisted overlay on boot (does not require `local_seq > last_seq`,
    /// only `local_seq > 0` and exact `base_os_digest` + `arch` + ELF + SHA-256 + P-256).
    pub fn verify_persisted(
        &self,
        meta: &OverlayMeta,
        elf_bytes: &[u8],
        expected_arch: Arch,
        is_builtin_app: bool,
        sha256_fn: fn(&[u8]) -> [u8; 32],
        p256_verify_fn: fn(&[u8; 65], &[u8; 32], &[u8]) -> bool,
    ) -> Result<(), OverlayError> {
        validate_app_name(&meta.app_name, self.allow_agent_recovery)?;
        if !is_builtin_app {
            return Err(OverlayError::NotBuiltInApp);
        }
        let enrolled = self.enrolled.as_ref().ok_or(OverlayError::NotEnrolled)?;
        if meta.arch != expected_arch {
            return Err(OverlayError::ArchMismatch);
        }
        if meta.base_os_digest != self.base_os_digest {
            return Err(OverlayError::BaseOsMismatch);
        }
        if meta.local_seq == 0 {
            return Err(OverlayError::StaleSequence);
        }
        validate_pie_elf(elf_bytes, expected_arch)?;
        if sha256_fn(elf_bytes) != meta.sha256 {
            return Err(OverlayError::Sha256Mismatch);
        }
        let der_sig = normalize_p256_sig(&meta.p256_sig).ok_or(OverlayError::BadSignature)?;
        let msg_hash = sha256_fn(&signing_payload(meta));
        if !p256_verify_fn(&enrolled.pubkey, &msg_hash, &der_sig) {
            return Err(OverlayError::BadSignature);
        }
        Ok(())
    }

    /// Stage an overlay as active + persistent probation BEFORE launching the app.
    pub fn stage_activation(&mut self, meta: OverlayMeta) {
        let path = app_path(&meta.app_name);
        let name = meta.app_name.clone();
        self.last_seq.insert(name.clone(), meta.local_seq);
        self.active.insert(
            path.clone(),
            ActiveOverlay {
                meta,
                path,
            },
        );
        self.probation_active = true;
        self.probation_app = Some(name);
    }

    /// Record the launched process for the active probation watchdog (3.5 s first-frame deadline).
    pub fn attach_launched(
        &mut self,
        app_name: &str,
        new_slot: usize,
        new_pid: u32,
        is_home: bool,
        want_foreground: bool,
        now_ns: u64,
    ) {
        self.probation = None;
        self.pending = Some(PendingOverlay {
            path: app_path(app_name),
            app_name: String::from(app_name),
            new_slot,
            new_pid,
            is_home,
            want_foreground,
            started_ns: now_ns,
            deadline_ns: now_ns.saturating_add(FIRST_FRAME_TIMEOUT_NS),
        });
    }

    /// Frame 0 presented: transition from first-frame wait into the 10 s probation window.
    pub fn complete_first_frame(&mut self, slot: usize, pid: u32, now_ns: u64) -> Option<PendingOverlay> {
        let p = self.pending.as_ref()?;
        if p.new_slot != slot || p.new_pid != pid {
            return None;
        }
        let pending = self.pending.take()?;
        self.probation = Some(ProbationEntry {
            path: pending.path.clone(),
            app_name: pending.app_name.clone(),
            pid: pending.new_pid,
            slot: pending.new_slot,
            started_ns: now_ns,
            until_ns: now_ns.saturating_add(PROBATION_NS),
            is_home: pending.is_home,
        });
        Some(pending)
    }

    /// Advance timers: detects 3.5 s first-frame hang OR promotes after 10 s probation.
    pub fn tick(&mut self, now_ns: u64) -> WatchdogEvent {
        if let Some(p) = &self.pending {
            if now_ns >= p.deadline_ns {
                let timed_out = self.pending.take().unwrap();
                self.active.remove(&timed_out.path);
                self.probation_active = false;
                self.probation_app = None;
                self.rollback_count = self.rollback_count.wrapping_add(1);
                self.last_rollback_reason = format!("{} timed out before first frame", timed_out.app_name);
                return WatchdogEvent::FirstFrameTimeout(timed_out);
            }
        }
        if let Some(pr) = &self.probation {
            if now_ns >= pr.until_ns {
                let promoted = self.probation.take().unwrap();
                self.probation_active = false;
                self.probation_app = None;
                return WatchdogEvent::Promoted {
                    app_name: promoted.app_name,
                    path: promoted.path,
                };
            }
        }
        WatchdogEvent::None
    }

    /// Inspect an app exit/reap. Returns `Some(RollbackTrigger)` if the overlaid app
    /// crashed before frame 0 or during its 10 s probation window.
    pub fn on_reap(
        &mut self,
        path: &str,
        pid: u32,
        exit_code: Option<i32>,
        now_ns: u64,
    ) -> Option<RollbackTrigger> {
        if self.suppress_reap {
            return None;
        }
        if self.pending.as_ref().is_some_and(|p| p.path == path && p.new_pid == pid) {
            let p = self.pending.take().unwrap();
            self.active.remove(&p.path);
            self.probation_active = false;
            self.probation_app = None;
            self.rollback_count = self.rollback_count.wrapping_add(1);
            let reason = format!(
                "{} crashed before first frame (status {})",
                p.app_name,
                exit_code.unwrap_or(-1)
            );
            self.last_rollback_reason = reason.clone();
            return Some(RollbackTrigger {
                app_name: p.app_name,
                path: p.path,
                is_home: p.is_home,
                before_first_frame: true,
                reason,
            });
        }
        if self.probation.as_ref().is_some_and(|pr| pr.path == path && pr.pid == pid) {
            let pr = self.probation.take().unwrap();
            // OOM eviction (exit 137) on a non-home app is memory pressure, not an app crash.
            if !pr.is_home && exit_code == Some(137) {
                self.probation_active = false;
                self.probation_app = None;
                return None;
            }
            if now_ns < pr.until_ns {
                self.active.remove(&pr.path);
                self.probation_active = false;
                self.probation_app = None;
                self.rollback_count = self.rollback_count.wrapping_add(1);
                let reason = format!(
                    "{} crashed during probation (status {})",
                    pr.app_name,
                    exit_code.unwrap_or(-1)
                );
                self.last_rollback_reason = reason.clone();
                return Some(RollbackTrigger {
                    app_name: pr.app_name,
                    path: pr.path,
                    is_home: pr.is_home,
                    before_first_frame: false,
                    reason,
                });
            }
            // Past probation window: treat as promoted.
            self.probation_active = false;
            self.probation_app = None;
        }
        None
    }

    /// Reconcile persisted state on boot:
    /// 1. If `probation_active == true`, the device rebooted during probation -> auto-rollback!
    /// 2. Any overlay whose `base_os_digest != self.base_os_digest` or `arch != expected_arch`
    ///    is auto-invalidated (e.g. after an Official OS update).
    /// 3. Remaining overlays are returned in `to_mount`.
    pub fn reconcile_on_boot(&mut self, expected_arch: Arch) -> BootReconcilePlan {
        let mut plan = BootReconcilePlan::default();
        if self.probation_active {
            if let Some(app) = self.probation_app.take() {
                let path = app_path(&app);
                self.active.remove(&path);
                self.rollback_count = self.rollback_count.wrapping_add(1);
                self.last_rollback_reason = format!("{} rebooted during probation", app);
                plan.rollback_probation = Some(app);
            }
            self.probation_active = false;
        }
        let mut drop_paths = Vec::new();
        for (path, ov) in self.active.iter() {
            if ov.meta.base_os_digest != self.base_os_digest
                || ov.meta.arch != expected_arch
                || self.enrolled.is_none()
            {
                drop_paths.push((path.clone(), ov.meta.app_name.clone()));
            } else {
                plan.to_mount.push(ov.meta.app_name.clone());
            }
        }
        for (path, name) in drop_paths {
            self.active.remove(&path);
            plan.invalidated_os_update.push(name);
        }
        plan
    }

    /// While a system is only being tried (`trying`), or while that cannot be
    /// told (None): what is kept was made for the one that a restart goes back
    /// to, so nothing of it is mounted, dropped or saved. False, and nothing
    /// changed, when all of it is for this very system.
    pub fn leave_alone(&mut self, trying: Option<bool>) -> bool {
        if trying == Some(false) || self.active.values().all(|ov| ov.meta.base_os_digest == self.base_os_digest) {
            return false;
        }
        self.active.clear();
        self.probation_active = false;
        self.probation_app = None;
        self.left_alone = true;
        true
    }

    /// Revert a single app overlay back to stock `initfs`. Preserves `last_seq` floor.
    pub fn revert_app(&mut self, app_name: &str) -> bool {
        let path = app_path(app_name);
        let removed = self.active.remove(&path).is_some();
        if self.pending.as_ref().is_some_and(|p| p.path == path) {
            self.pending = None;
        }
        if self.probation.as_ref().is_some_and(|p| p.path == path) {
            self.probation = None;
        }
        if self.probation_app.as_deref() == Some(app_name) {
            self.probation_active = false;
            self.probation_app = None;
        }
        removed
    }

    /// Revert all active overlays back to stock `initfs`. Preserves `last_seq` floors.
    pub fn revert_all(&mut self) -> Vec<String> {
        let names: Vec<String> = self.active.values().map(|a| a.meta.app_name.clone()).collect();
        self.active.clear();
        self.pending = None;
        self.probation = None;
        self.probation_active = false;
        self.probation_app = None;
        names
    }

    /// Serialize persistent state for `/data/.overlays/state`.
    pub fn format_state(&self) -> String {
        let mut out = String::from("VOVL_STATE 1\n");
        if let Some(k) = &self.enrolled {
            out.push_str(&format!("key {} {}\n", encode_hex(&k.pubkey), k.mac_name));
        }
        for (app, seq) in self.last_seq.iter() {
            out.push_str(&format!("seq {} {}\n", app, seq));
        }
        if self.probation_active {
            if let Some(app) = &self.probation_app {
                out.push_str(&format!("probation {}\n", app));
            }
        }
        for ov in self.active.values() {
            out.push_str(&format!(
                "overlay {} {} {} {} {} {}\n",
                ov.meta.app_name,
                ov.meta.arch.as_str(),
                encode_hex(&ov.meta.base_os_digest),
                ov.meta.local_seq,
                encode_hex(&ov.meta.sha256),
                encode_hex(&ov.meta.p256_sig),
            ));
        }
        out
    }

    /// Parse `/data/.overlays/state` into a fresh `State` anchored to `base_os_digest`.
    pub fn parse_state(text: &str, base_os_digest: [u8; 32]) -> Self {
        let mut st = Self::new(base_os_digest);
        let mut lines = text.lines();
        if lines.next().map(str::trim) != Some("VOVL_STATE 1") {
            return st;
        }
        for line in lines {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("key ") {
                let mut parts = rest.splitn(2, ' ');
                if let (Some(hex_k), Some(mac)) = (parts.next(), parts.next()) {
                    if let Some(pubkey) = decode_hex_65(hex_k) {
                        st.enrolled = Some(EnrolledKey {
                            pubkey,
                            mac_name: clean_mac_name(mac),
                        });
                    }
                }
            } else if let Some(rest) = line.strip_prefix("seq ") {
                let mut parts = rest.split_whitespace();
                if let (Some(app), Some(seq_s)) = (parts.next(), parts.next()) {
                    if let Ok(seq) = seq_s.parse::<u64>() {
                        st.last_seq.insert(String::from(app), seq);
                    }
                }
            } else if let Some(app) = line.strip_prefix("probation ") {
                let app = app.trim();
                if !app.is_empty() {
                    st.probation_active = true;
                    st.probation_app = Some(String::from(app));
                }
            } else if let Some(rest) = line.strip_prefix("overlay ") {
                let mut w = rest.split_whitespace();
                let (Some(app), Some(arch_s), Some(base_s), Some(seq_s), Some(sha_s), Some(sig_s)) =
                    (w.next(), w.next(), w.next(), w.next(), w.next(), w.next())
                else {
                    continue;
                };
                let (Some(arch), Some(base_os_digest), Ok(local_seq), Some(sha256), Some(p256_sig)) = (
                    Arch::parse(arch_s),
                    decode_hex_32(base_s),
                    seq_s.parse::<u64>(),
                    decode_hex_32(sha_s),
                    decode_hex(sig_s),
                ) else {
                    continue;
                };
                let path = app_path(app);
                let prev = st.last_seq.get(app).copied().unwrap_or(0);
                if local_seq > prev {
                    st.last_seq.insert(String::from(app), local_seq);
                }
                st.active.insert(
                    path.clone(),
                    ActiveOverlay {
                        meta: OverlayMeta {
                            app_name: String::from(app),
                            arch,
                            base_os_digest,
                            local_seq,
                            sha256,
                            p256_sig,
                        },
                        path,
                    },
                );
            }
        }
        st
    }
}

#[cfg(target_os = "none")]
mod runtime_impl {
    use super::*;
    use super::super::{sentinel, sys, trusted_ui, update, MAX_APPS};
    use crate::log;

    extern "C" {
        fn sentinel_p256_verify(key: *const u8, hash: *const u8, sig: *const u8, sig_len: usize) -> i32;
    }

    fn verify_p256(key: &[u8; 65], hash: &[u8; 32], der_sig: &[u8]) -> bool {
        unsafe { sentinel_p256_verify(key.as_ptr(), hash.as_ptr(), der_sig.as_ptr(), der_sig.len()) == 1 }
    }

    impl super::super::Runtime {
        /// Persist `/data/.overlays/state` (creating `/data/.overlays` if needed).
        fn overlay_save_state(&mut self) {
            if self.overlay.left_alone {
                return;
            }
            if !self.fs.is_dir(OVERLAY_DIR) {
                let _ = self.fs.mkdir(OVERLAY_DIR);
            }
            let text = self.overlay.format_state();
            let _ = self.fs.replace(STATE_FILE, text.as_bytes(), 0);
        }

        /// Load persisted overlays once `/data` is open (at boot or after passcode unlock).
        pub fn overlay_load(&mut self) {
            let base = self.overlay.base_os_digest;
            let raw = self.fs.with(STATE_FILE, |d| core::str::from_utf8(d).ok().map(String::from)).flatten();
            let Some(text) = raw else { return };
            self.overlay = State::parse_state(&text, base);
            if self.overlay.leave_alone(update::trying()) {
                log!("overlay: the apps of the system before are left alone");
                return;
            }
            let plan = self.overlay.reconcile_on_boot(Arch::current());
            let mut dirty = false;

            if let Some(app) = plan.rollback_probation {
                let path = app_path(&app);
                self.fs.local_mut().unshadow(&path);
                let _ = self.fs.unlink(&binary_store_path(&app), false);
                dirty = true;
                log!("overlay: reboot during probation -> rolled back {} to stock initfs", app);
            }
            for app in plan.invalidated_os_update {
                let path = app_path(&app);
                self.fs.local_mut().unshadow(&path);
                let _ = self.fs.unlink(&binary_store_path(&app), false);
                dirty = true;
                log!("overlay: auto-invalidated {} (OS update / base_os_digest mismatch)", app);
            }
            for app in plan.to_mount {
                let path = app_path(&app);
                let Some(meta) = self.overlay.active.get(&path).map(|a| a.meta.clone()) else { continue };
                let bin_path = binary_store_path(&app);
                let bytes = self.fs.with(&bin_path, |d| d.to_vec());
                let is_builtin = self.fs.local().has_image_app(&app);
                let ok = match bytes {
                    Some(buf) => {
                        match self.overlay.verify_persisted(&meta, &buf, Arch::current(), is_builtin, sentinel::sha256, verify_p256) {
                            Ok(()) => self.fs.local_mut().replace_layer_vec(&path, buf),
                            Err(e) => {
                                log!("overlay: boot verify failed for {} ({}), reverting to stock", app, e.as_str());
                                false
                            }
                        }
                    }
                    None => {
                        log!("overlay: missing persisted binary for {}, reverting to stock", app);
                        false
                    }
                };
                if ok {
                    log!("overlay: mounted signed {} (seq {})", path, meta.local_seq);
                } else {
                    self.overlay.active.remove(&path);
                    self.fs.local_mut().unshadow(&path);
                    let _ = self.fs.unlink(&bin_path, false);
                    dirty = true;
                }
            }
            if dirty {
                self.overlay_save_state();
            }
        }

        /// Called on warm restart of OPEN_RT after a fault.
        pub fn overlay_on_warm_restart(&mut self) {
            if let Some(p) = self.overlay.pending.take() {
                self.overlay_execute_rollback(&p.app_name, &p.path, p.is_home, "OPEN_RT warm-restarted during overlay activation");
            }
        }

        /// Periodic tick from the main serve loop: enforces 3.5 s first-frame timeout and 10 s promotion.
        pub fn overlay_poll(&mut self, now_ns: u64) {
            match self.overlay.tick(now_ns) {
                WatchdogEvent::None => {}
                WatchdogEvent::FirstFrameTimeout(p) => {
                    self.overlay.suppress_reap = true;
                    if self.apps[p.new_slot].as_ref().is_some_and(|a| a.pid == p.new_pid) {
                        self.reap(p.new_slot);
                    }
                    self.overlay.suppress_reap = false;
                    self.overlay_execute_rollback(&p.app_name, &p.path, p.is_home, "timed out waiting for first frame");
                }
                WatchdogEvent::Promoted { app_name, path } => {
                    self.overlay_save_state();
                    log!("overlay: {} ({}) passed 10 s probation and promoted", app_name, path);
                }
            }
        }

        /// Called when app `i` presents frame 0 and it flushes.
        pub(crate) fn on_overlay_flushed(&mut self, i: usize) {
            if !self.overlay.pending.as_ref().is_some_and(|p| p.new_slot == i) {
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
            if let Some(p) = self.overlay.complete_first_frame(i, pid, now) {
                log!(
                    "overlay: {} first frame in {} ms (pid {}), entering 10 s probation",
                    p.path,
                    now.saturating_sub(p.started_ns) / 1_000_000,
                    pid
                );
            }
        }

        /// Called when an app exits / is reaped.
        pub(crate) fn on_overlay_reaped(
            &mut self,
            path: &str,
            pid: u32,
            exit_code: Option<i32>,
            was_home: bool,
            was_front: bool,
        ) {
            let now = sys::now_ns();
            let Some(trig) = self.overlay.on_reap(path, pid, exit_code, now) else { return };
            self.overlay_execute_rollback(
                &trig.app_name,
                &trig.path,
                trig.is_home || was_home || was_front && trig.path == HOME_APP,
                &trig.reason,
            );
        }

        fn overlay_execute_rollback(&mut self, app_name: &str, path: &str, relaunch_home: bool, reason: &str) {
            // Programs the replaced app started of itself end with it: once the image's own
            // file is back, they would pass for the image's app.
            let left: Vec<usize> = (0..MAX_APPS).filter(|&i| self.started_from(i, path)).collect();
            self.fs.local_mut().unshadow(path);
            let mut was_front = false;
            self.overlay.suppress_reap = true;
            for slot in left {
                if self.foreground == Some(slot) {
                    was_front = true;
                    self.foreground = None;
                }
                self.reap(slot);
            }
            self.overlay.suppress_reap = false;
            let _ = self.fs.unlink(&binary_store_path(app_name), false);
            self.overlay_save_state();
            self.warm_failed.retain(|p| p != path);
            self.shell.dirty = true;
            self.apps_changed();
            log!("overlay rollback: {} ({}) -> restored stock initfs", app_name, reason);
            if relaunch_home || path == HOME_APP {
                // Relaunch stock home cleanly.
                if let Ok(slot) = self.launch(HOME_APP, &[], None) {
                    self.home = Some(slot);
                    self.home_tried = true;
                    self.set_foreground(Some(slot));
                    self.set_tiers();
                }
            } else if was_front {
                self.show_home();
            }
        }

        /// Called by `trusted_ui.rs` when the user taps Allow on the LocalMac enrollment prompt.
        pub fn overlay_finish_enroll(&mut self, pubkey: [u8; 65], mac_name: &str) {
            if self.overlay.enroll_key(pubkey, mac_name, true).is_ok() {
                self.overlay_save_state();
                log!("overlay: enrolled LocalMac key for {}", mac_name);
            }
        }

        /// `/dev/violet/sys` command handler for `overlay ...`.
        pub fn overlay_command<'a>(&mut self, caller_slot: usize, mut words: impl Iterator<Item = &'a str>) -> String {
            let caller_path = self.apps[caller_slot].as_ref().map_or(String::new(), |a| a.path.clone());
            let verb = words.next();
            if matches!(verb, Some("enroll" | "revoke" | "revert" | "revert-all" | "apply")) {
                match update::trying() {
                    // What is kept in /data belongs to the system a restart goes back to.
                    Some(true) => return String::from(update::TRYING),
                    None => return String::from(update::NOT_READ),
                    // (left alone only because that could not be told at the start)
                    Some(false) if self.overlay.left_alone => self.overlay_load(),
                    Some(false) => {}
                }
            }
            match verb {
                Some("status") => {
                    let enrolled = self.overlay.enrolled.as_ref();
                    let mac = enrolled.map_or("none", |k| k.mac_name.as_str());
                    let mut active_list = String::new();
                    for ov in self.overlay.active.values() {
                        if !active_list.is_empty() {
                            active_list.push(',');
                        }
                        active_list.push_str(&format!("{}:{}", ov.meta.app_name, ov.meta.local_seq));
                    }
                    if active_list.is_empty() {
                        active_list.push_str("none");
                    }
                    format!(
                        "enrolled={} mac={} arch={} base={} probation={} active={} rollbacks={}\n",
                        usize::from(enrolled.is_some()),
                        mac,
                        Arch::current().as_str(),
                        encode_hex(&self.overlay.base_os_digest),
                        usize::from(self.overlay.probation_active),
                        active_list,
                        self.overlay.rollback_count,
                    )
                }
                Some("enroll") => {
                    let Some(hex_key) = words.next() else {
                        return String::from("error usage: overlay enroll PUBKEY_HEX MAC_NAME\n");
                    };
                    let Some(pubkey) = decode_hex_65(hex_key) else {
                        return format!("error {}\n", OverlayError::InvalidPublicKey.as_str());
                    };
                    let mac_name: String = words.collect::<Vec<_>>().join(" ");
                    let mac = clean_mac_name(&mac_name);
                    match self.request_overlay_enroll(pubkey, &mac) {
                        Ok(status) => format!("ok {}\n", status),
                        Err(reason) => format!("error {}\n", reason),
                    }
                }
                Some("revoke") => {
                    if trusted_ui::locked() || trusted_ui::covers() {
                        return format!("error {}\n", OverlayError::LockedOrCovered.as_str());
                    }
                    match self.overlay.revoke_key(true) {
                        Ok(reverted) => {
                            for app in &reverted {
                                self.overlay_revert_live(app);
                            }
                            self.overlay_save_state();
                            log!("overlay: revoked LocalMac key ({} overlays reverted)", reverted.len());
                            String::from("ok\n")
                        }
                        Err(e) => format!("error {}\n", e.as_str()),
                    }
                }
                Some("revert") => {
                    let Some(app_name) = words.next() else {
                        return String::from("error usage: overlay revert APP_NAME\n");
                    };
                    if let Err(e) = validate_app_name(app_name, true) {
                        return format!("error {}\n", e.as_str());
                    }
                    self.overlay.revert_app(app_name);
                    self.overlay_revert_live(app_name);
                    self.overlay_save_state();
                    String::from("ok\n")
                }
                Some("revert-all") => {
                    let reverted = self.overlay.revert_all();
                    for app in &reverted {
                        self.overlay_revert_live(app);
                    }
                    self.overlay_save_state();
                    String::from("ok\n")
                }
                Some("apply") => {
                    let meta = match parse_apply(words) {
                        Ok(meta) => meta,
                        Err(reason) => return format!("error {}\n", reason),
                    };
                    let (name, local_seq, sha256) = (meta.app_name.clone(), meta.local_seq, meta.sha256);
                    let app_name = name.as_str();
                    if self.overlay.pending.is_some() || self.overlay.probation.is_some() {
                        return format!("error {}\n", OverlayError::Busy.as_str());
                    }
                    let staged = staging_path(&caller_path);
                    let Some(bytes) = self.fs.with(&staged, |d| d.to_vec()) else {
                        return String::from("error staged overlay binary not found\n");
                    };
                    let _ = self.fs.unlink(&staged, false);
                    let is_builtin = self.fs.local().has_image_app(app_name);
                    if let Err(e) = self.overlay.verify_candidate(
                        &meta,
                        &bytes,
                        Arch::current(),
                        is_builtin,
                        false,
                        sentinel::sha256,
                        verify_p256,
                    ) {
                        return format!("error {}\n", e.as_str());
                    }
                    if !self.fs.is_dir(OVERLAY_DIR) {
                        let _ = self.fs.mkdir(OVERLAY_DIR);
                    }
                    let bin_path = binary_store_path(app_name);
                    if !self.fs.replace(&bin_path, &bytes, 0) {
                        return String::from("error failed to persist overlay binary\n");
                    }
                    let path = app_path(app_name);
                    if !self.fs.local_mut().replace_layer_vec(&path, bytes) {
                        let _ = self.fs.unlink(&bin_path, false);
                        return String::from("error failed to mount overlay layer\n");
                    }
                    // Persist probation_active = true BEFORE launching the overlaid app.
                    self.overlay.stage_activation(meta);
                    self.overlay_save_state();

                    let is_home = path == HOME_APP;
                    let mut old_was_front = false;
                    self.overlay.suppress_reap = true;
                    for slot in 0..MAX_APPS {
                        if self.started_from(slot, &path) {
                            if self.foreground == Some(slot) {
                                old_was_front = true;
                            }
                            self.reap(slot);
                        }
                    }
                    self.overlay.suppress_reap = false;
                    self.warm_failed.retain(|p| p != &path);

                    let want_fg = old_was_front || is_home || self.foreground.is_none();
                    match self.launch_with_preset(&path, &[], None, None, Some(sha256)) {
                        Ok(new_slot) => {
                            let new_pid = self.apps[new_slot].as_ref().unwrap().pid;
                            if is_home {
                                self.home = Some(new_slot);
                                self.home_tried = true;
                            }
                            if want_fg {
                                self.set_foreground(Some(new_slot));
                            }
                            self.set_tiers();
                            self.overlay.attach_launched(app_name, new_slot, new_pid, is_home, want_fg, sys::now_ns());
                            self.shell.dirty = true;
                            self.apps_changed();
                            log!("overlay: activated signed {} (seq {}, pid {}) under probation", path, local_seq, new_pid);
                            format!("ok pid={}\n", new_pid)
                        }
                        Err(why) => {
                            self.overlay.revert_app(app_name);
                            self.overlay_execute_rollback(app_name, &path, is_home || old_was_front, &why);
                            format!("error launch failed ({}), rolled back to stock\n", why)
                        }
                    }
                }
                _ => String::from("error usage: overlay status|enroll|revoke|apply|revert|revert-all\n"),
            }
        }

        fn overlay_revert_live(&mut self, app_name: &str) {
            let path = app_path(app_name);
            let is_home = path == HOME_APP;
            let mut was_front = false;
            let mut was_running = false;
            self.overlay.suppress_reap = true;
            for slot in 0..MAX_APPS {
                if self.started_from(slot, &path) {
                    was_running = true;
                    if self.foreground == Some(slot) {
                        was_front = true;
                    }
                    self.reap(slot);
                }
            }
            self.overlay.suppress_reap = false;
            self.fs.local_mut().unshadow(&path);
            let _ = self.fs.unlink(&binary_store_path(app_name), false);
            self.warm_failed.retain(|p| p != &path);
            self.shell.dirty = true;
            self.apps_changed();
            if (is_home || was_front || was_running) && self.fs.stat(&path).is_some() {
                if let Ok(slot) = self.launch(&path, &[], None) {
                    if is_home {
                        self.home = Some(slot);
                        self.home_tried = true;
                    }
                    if was_front || (is_home && self.foreground.is_none()) {
                        self.set_foreground(Some(slot));
                    }
                    self.set_tiers();
                }
            }
        }
    }
}
