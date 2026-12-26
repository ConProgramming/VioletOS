//! Host unit tests for Signed Personal `/apps/*` Overlay Runtime + Probation Watchdog
//! (`runtime/open/overlay.rs`).
#![allow(dead_code)]
extern crate alloc;

#[path = "../small.rs"]
mod small;
#[path = "../vma.rs"]
mod vma;
#[path = "../elf.rs"]
mod elf;
#[path = "../overlay.rs"]
mod overlay;

use overlay::*;

fn make_aarch64_elf(
    e_type: u16,
    e_machine: u16,
    segs: &[(u64, u64, u64, u64, u32)],
    interp: Option<&[u8]>,
) -> Vec<u8> {
    let mut ph_count = segs.len();
    if interp.is_some() {
        ph_count += 1;
    }
    let phoff = 64u64;
    let phentsize = 56u16;
    let mut total = phoff as usize + ph_count * (phentsize as usize);
    for &(off, filesz, _, _, _) in segs {
        total = total.max((off + filesz) as usize);
    }
    let interp_off = if let Some(ip) = interp {
        let at = (total + 15) & !15;
        total = at + ip.len();
        at
    } else {
        0
    };
    let mut img = vec![0u8; total.max(4096)];
    img[..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&e_type.to_le_bytes());
    img[18..20].copy_from_slice(&e_machine.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    let entry = segs.first().map_or(0x10000u64, |s| s.2);
    img[24..32].copy_from_slice(&entry.to_le_bytes());
    img[32..40].copy_from_slice(&phoff.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&phentsize.to_le_bytes());
    img[56..58].copy_from_slice(&(ph_count as u16).to_le_bytes());

    let mut idx = 0usize;
    let write_ph = |buf: &mut [u8], slot: usize, ptype: u32, pflags: u32, off: u64, va: u64, filesz: u64, memsz: u64| {
        let h = phoff as usize + slot * (phentsize as usize);
        buf[h..h + 4].copy_from_slice(&ptype.to_le_bytes());
        buf[h + 4..h + 8].copy_from_slice(&pflags.to_le_bytes());
        buf[h + 8..h + 16].copy_from_slice(&off.to_le_bytes());
        buf[h + 16..h + 24].copy_from_slice(&va.to_le_bytes());
        buf[h + 24..h + 32].copy_from_slice(&va.to_le_bytes());
        buf[h + 32..h + 40].copy_from_slice(&filesz.to_le_bytes());
        buf[h + 40..h + 48].copy_from_slice(&memsz.to_le_bytes());
        buf[h + 48..h + 56].copy_from_slice(&0x10000u64.to_le_bytes());
    };
    for &(off, filesz, va, memsz, flags) in segs {
        write_ph(&mut img, idx, 1, flags, off, va, filesz, memsz);
        idx += 1;
    }
    if let Some(ip) = interp {
        img[interp_off..interp_off + ip.len()].copy_from_slice(ip);
        write_ph(&mut img, idx, 3, 4, interp_off as u64, 0, ip.len() as u64, ip.len() as u64);
    }
    img
}

fn make_armv7_elf(
    e_type: u16,
    e_machine: u16,
    segs: &[(u32, u32, u32, u32, u32)],
    interp: Option<&[u8]>,
) -> Vec<u8> {
    let mut ph_count = segs.len();
    if interp.is_some() {
        ph_count += 1;
    }
    let phoff = 52u32;
    let phentsize = 32u16;
    let mut total = phoff as usize + ph_count * (phentsize as usize);
    for &(off, filesz, _, _, _) in segs {
        total = total.max((off + filesz) as usize);
    }
    let interp_off = if let Some(ip) = interp {
        let at = (total + 15) & !15;
        total = at + ip.len();
        at
    } else {
        0
    };
    let mut img = vec![0u8; total.max(4096)];
    img[..4].copy_from_slice(b"\x7fELF");
    img[4] = 1; // ELFCLASS32
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&e_type.to_le_bytes());
    img[18..20].copy_from_slice(&e_machine.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    let entry = segs.first().map_or(0x10000u32, |s| s.2);
    img[24..28].copy_from_slice(&entry.to_le_bytes());
    img[28..32].copy_from_slice(&phoff.to_le_bytes());
    img[40..42].copy_from_slice(&52u16.to_le_bytes());
    img[42..44].copy_from_slice(&phentsize.to_le_bytes());
    img[44..46].copy_from_slice(&(ph_count as u16).to_le_bytes());

    let mut idx = 0usize;
    let write_ph = |buf: &mut [u8], slot: usize, ptype: u32, off: u32, va: u32, filesz: u32, memsz: u32, pflags: u32| {
        let h = phoff as usize + slot * (phentsize as usize);
        buf[h..h + 4].copy_from_slice(&ptype.to_le_bytes());
        buf[h + 4..h + 8].copy_from_slice(&off.to_le_bytes());
        buf[h + 8..h + 12].copy_from_slice(&va.to_le_bytes());
        buf[h + 12..h + 16].copy_from_slice(&va.to_le_bytes());
        buf[h + 16..h + 20].copy_from_slice(&filesz.to_le_bytes());
        buf[h + 20..h + 24].copy_from_slice(&memsz.to_le_bytes());
        buf[h + 24..h + 28].copy_from_slice(&pflags.to_le_bytes());
        buf[h + 28..h + 32].copy_from_slice(&0x10000u32.to_le_bytes());
    };
    for &(off, filesz, va, memsz, flags) in segs {
        write_ph(&mut img, idx, 1, off, va, filesz, memsz, flags);
        idx += 1;
    }
    if let Some(ip) = interp {
        img[interp_off..interp_off + ip.len()].copy_from_slice(ip);
        write_ph(&mut img, idx, 3, interp_off as u32, 0, ip.len() as u32, ip.len() as u32, 4);
    }
    img
}

fn valid_aarch64_pie() -> Vec<u8> {
    make_aarch64_elf(
        3,
        183,
        &[
            (0x1000, 0x200, 0x0, 0x200, 4),
            (0x10000, 0x400, 0x10000, 0x400, 5),
            (0x20000, 0x300, 0x20000, 0x1000, 6),
        ],
        None,
    )
}

fn valid_armv7_pie() -> Vec<u8> {
    make_armv7_elf(
        3,
        40,
        &[
            (0x1000, 0x200, 0x0, 0x200, 4),
            (0x10000, 0x400, 0x10000, 0x400, 5),
            (0x20000, 0x300, 0x20000, 0x1000, 6),
        ],
        None,
    )
}

/// Deterministic test hash (FNV-1a expanded to 32 bytes) for pure host tests.
fn test_sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for chunk in 0..4 {
        let mut h = 0xcbf29ce484222325u64 ^ (chunk as u64).wrapping_mul(0x9e3779b97f4a7c15);
        for &b in data {
            h = (h ^ u64::from(b)).wrapping_mul(0x100000001b3);
        }
        out[chunk * 8..(chunk + 1) * 8].copy_from_slice(&h.to_le_bytes());
    }
    out
}

fn test_key(seed: u8) -> [u8; 65] {
    let mut k = [seed; 65];
    k[0] = 0x04;
    k
}

/// Mock P-256 signature: raw 64 bytes where r = hash ^ key[1..33], s = hash ^ key[33..65].
fn mock_sign_raw(key: &[u8; 65], meta: &OverlayMeta) -> Vec<u8> {
    let msg_hash = test_sha256(&signing_payload(meta));
    let mut raw = [0u8; 64];
    for i in 0..32 {
        raw[i] = msg_hash[i] ^ key[1 + i];
        raw[32 + i] = msg_hash[i] ^ key[33 + i];
    }
    raw.to_vec()
}

fn mock_verify_der(key: &[u8; 65], hash: &[u8; 32], der_sig: &[u8]) -> bool {
    let mut expected_raw = [0u8; 64];
    for i in 0..32 {
        expected_raw[i] = hash[i] ^ key[1 + i];
        expected_raw[32 + i] = hash[i] ^ key[33 + i];
    }
    let expected_der = raw_p256_sig_to_der(&expected_raw);
    der_sig == expected_der.as_slice()
}

fn make_signed_meta(
    key: &[u8; 65],
    app_name: &str,
    arch: Arch,
    base_os_digest: [u8; 32],
    local_seq: u64,
    elf: &[u8],
) -> OverlayMeta {
    let mut meta = OverlayMeta {
        app_name: String::from(app_name),
        arch,
        base_os_digest,
        local_seq,
        sha256: test_sha256(elf),
        p256_sig: Vec::new(),
    };
    meta.p256_sig = mock_sign_raw(key, &meta);
    meta
}

#[test]
fn valid_overlay_acceptance_both_arches_and_origin_trust() {
    let base = [0x11u8; 32];
    let key = test_key(0x5a);
    let mut st = State::new(base);

    // Enrollment must be refused without unlocked Trusted UI consent.
    assert_eq!(st.enroll_key(key, "Ryan's Mac", false), Err(OverlayError::LockedOrCovered));
    let mut bad_key = key;
    bad_key[0] = 0x02;
    assert_eq!(st.enroll_key(bad_key, "Ryan's Mac", true), Err(OverlayError::InvalidPublicKey));
    assert!(st.enroll_key(key, "Ryan's Mac", true).is_ok());

    // AArch64 static PIE overlay accepted.
    let elf64 = valid_aarch64_pie();
    let meta64 = make_signed_meta(&key, "home", Arch::Aarch64, base, 1, &elf64);
    assert!(st
        .verify_candidate(&meta64, &elf64, Arch::Aarch64, true, false, test_sha256, mock_verify_der)
        .is_ok());

    // Also verify DER signature directly (not only raw 64-byte).
    let mut meta64_der = meta64.clone();
    meta64_der.p256_sig = normalize_p256_sig(&meta64.p256_sig).unwrap();
    assert!(st
        .verify_candidate(&meta64_der, &elf64, Arch::Aarch64, true, false, test_sha256, mock_verify_der)
        .is_ok());

    // ARMv7 static PIE overlay accepted on ARMv7 target (Moto G Pure).
    let elf32 = valid_armv7_pie();
    let meta32 = make_signed_meta(&key, "music", Arch::Armv7, base, 1, &elf32);
    assert!(st
        .verify_candidate(&meta32, &elf32, Arch::Armv7, true, false, test_sha256, mock_verify_der)
        .is_ok());

    // Cross-arch rejected.
    assert_eq!(
        st.verify_candidate(&meta32, &elf32, Arch::Aarch64, true, false, test_sha256, mock_verify_der),
        Err(OverlayError::ArchMismatch)
    );

    // Origin::Image authenticity ONLY matches exact (path, digest).
    st.stage_activation(meta64.clone());
    assert!(st.is_authentic("/apps/home", &meta64.sha256));
    assert!(!st.is_authentic("/apps/home", &[0x99u8; 32]));
    assert!(!st.is_authentic("/apps/music", &meta64.sha256));

    // Tampered signature or SHA-256 rejected.
    let mut bad_sig = make_signed_meta(&key, "settings", Arch::Aarch64, base, 1, &elf64);
    bad_sig.p256_sig[0] ^= 0xff;
    assert_eq!(
        st.verify_candidate(&bad_sig, &elf64, Arch::Aarch64, true, false, test_sha256, mock_verify_der),
        Err(OverlayError::BadSignature)
    );
    let mut bad_elf = elf64.clone();
    bad_elf[128] ^= 0x01;
    let good_for_orig = make_signed_meta(&key, "settings", Arch::Aarch64, base, 1, &elf64);
    assert_eq!(
        st.verify_candidate(&good_for_orig, &bad_elf, Arch::Aarch64, true, false, test_sha256, mock_verify_der),
        Err(OverlayError::Sha256Mismatch)
    );
}

#[test]
fn agent_protection_and_elf_validation() {
    let base = [0x22u8; 32];
    let key = test_key(0x77);
    let mut st = State::new(base);
    st.enroll_key(key, "MacBook", true).unwrap();

    let elf64 = valid_aarch64_pie();
    let agent_meta = make_signed_meta(&key, "agent", Arch::Aarch64, base, 1, &elf64);

    // Explicitly blocks /apps/agent by default!
    assert_eq!(
        st.verify_candidate(&agent_meta, &elf64, Arch::Aarch64, true, false, test_sha256, mock_verify_der),
        Err(OverlayError::AgentProtected)
    );
    // Allowed ONLY when recovery safe-mode flag is explicitly set.
    assert!(st
        .verify_candidate(&agent_meta, &elf64, Arch::Aarch64, true, true, test_sha256, mock_verify_der)
        .is_ok());

    // Non-built-in app rejected.
    let custom_meta = make_signed_meta(&key, "userapp", Arch::Aarch64, base, 1, &elf64);
    assert_eq!(
        st.verify_candidate(&custom_meta, &elf64, Arch::Aarch64, false, false, test_sha256, mock_verify_der),
        Err(OverlayError::NotBuiltInApp)
    );

    // System service rejected.
    assert_eq!(validate_app_name("supervisor", true), Err(OverlayError::InvalidAppName));
    assert_eq!(validate_app_name("../home", true), Err(OverlayError::InvalidAppName));

    // ET_EXEC, RWX, shared 64 KiB page, and dynamic PT_INTERP rejected.
    let exec = make_aarch64_elf(2, 183, &[(0x10000, 0x200, 0x100000, 0x200, 5)], None);
    assert!(matches!(validate_pie_elf(&exec, Arch::Aarch64), Err(OverlayError::UnsupportedElf(_))));

    let rwx = make_aarch64_elf(3, 183, &[(0x10000, 0x200, 0x10000, 0x200, 7)], None);
    assert!(matches!(validate_pie_elf(&rwx, Arch::Aarch64), Err(OverlayError::InvalidElf(_))));

    let shared_64k = make_aarch64_elf(
        3,
        183,
        &[(0x1000, 0x200, 0x1000, 0x200, 5), (0x2000, 0x200, 0x2000, 0x200, 6)],
        None,
    );
    assert!(matches!(validate_pie_elf(&shared_64k, Arch::Aarch64), Err(OverlayError::InvalidElf(_))));

    let dyn_pie = make_aarch64_elf(
        3,
        183,
        &[(0x10000, 0x200, 0x10000, 0x200, 5)],
        Some(b"/lib/ld-musl-aarch64.so.1\0"),
    );
    assert!(matches!(validate_pie_elf(&dyn_pie, Arch::Aarch64), Err(OverlayError::UnsupportedElf(_))));
}

#[test]
fn stale_local_seq_rejection_and_monotonic_floor() {
    let base = [0x33u8; 32];
    let key = test_key(0x21);
    let mut st = State::new(base);
    st.enroll_key(key, "Mac", true).unwrap();
    let elf64 = valid_aarch64_pie();

    // local_seq == 0 always rejected.
    let seq0 = make_signed_meta(&key, "home", Arch::Aarch64, base, 0, &elf64);
    assert_eq!(
        st.verify_candidate(&seq0, &elf64, Arch::Aarch64, true, false, test_sha256, mock_verify_der),
        Err(OverlayError::StaleSequence)
    );

    // local_seq == 5 accepted and staged.
    let seq5 = make_signed_meta(&key, "home", Arch::Aarch64, base, 5, &elf64);
    assert!(st
        .verify_candidate(&seq5, &elf64, Arch::Aarch64, true, false, test_sha256, mock_verify_der)
        .is_ok());
    st.stage_activation(seq5.clone());

    // Equal (5) or older (4) rejected even after revert-to-stock!
    st.revert_app("home");
    assert!(!st.is_authentic("/apps/home", &seq5.sha256));
    assert_eq!(
        st.verify_candidate(&seq5, &elf64, Arch::Aarch64, true, false, test_sha256, mock_verify_der),
        Err(OverlayError::StaleSequence)
    );
    let seq4 = make_signed_meta(&key, "home", Arch::Aarch64, base, 4, &elf64);
    assert_eq!(
        st.verify_candidate(&seq4, &elf64, Arch::Aarch64, true, false, test_sha256, mock_verify_der),
        Err(OverlayError::StaleSequence)
    );

    // Strictly newer (6) accepted.
    let seq6 = make_signed_meta(&key, "home", Arch::Aarch64, base, 6, &elf64);
    assert!(st
        .verify_candidate(&seq6, &elf64, Arch::Aarch64, true, false, test_sha256, mock_verify_der)
        .is_ok());
}

#[test]
fn base_os_digest_mismatch_and_os_update_auto_invalidation() {
    let os_v1 = [0xaa; 32];
    let os_v2 = [0xbb; 32];
    let key = test_key(0x44);
    let mut st = State::new(os_v1);
    st.enroll_key(key, "Mac", true).unwrap();
    let elf64 = valid_aarch64_pie();

    // Live apply with wrong base_os_digest rejected.
    let wrong_base = make_signed_meta(&key, "home", Arch::Aarch64, os_v2, 1, &elf64);
    assert_eq!(
        st.verify_candidate(&wrong_base, &elf64, Arch::Aarch64, true, false, test_sha256, mock_verify_der),
        Err(OverlayError::BaseOsMismatch)
    );

    // Apply valid overlay on OS v1 and promote it past probation.
    let v1_meta = make_signed_meta(&key, "home", Arch::Aarch64, os_v1, 1, &elf64);
    st.stage_activation(v1_meta.clone());
    st.attach_launched("home", 0, 101, true, true, 1_000_000);
    st.complete_first_frame(0, 101, 20_000_000).unwrap();
    assert_eq!(
        st.tick(20_000_000 + PROBATION_NS),
        WatchdogEvent::Promoted {
            app_name: String::from("home"),
            path: String::from("/apps/home"),
        }
    );
    assert!(!st.probation_active);
    let saved = st.format_state();

    // Reboot into Official OS v2 -> persisted overlay is auto-invalidated!
    let mut rebooted = State::parse_state(&saved, os_v2);
    let plan = rebooted.reconcile_on_boot(Arch::Aarch64);
    assert_eq!(plan.rollback_probation, None);
    assert_eq!(plan.invalidated_os_update, vec![String::from("home")]);
    assert!(plan.to_mount.is_empty());
    assert!(!rebooted.is_authentic("/apps/home", &v1_meta.sha256));

    // While that system is only being tried, what is there is the other one's: none of it runs,
    // none of it is dropped, and the Mac and its floors are as they were.
    let mut trying = State::parse_state(&saved, os_v2);
    assert!(!trying.leave_alone(Some(false)) && !trying.left_alone, "kept, or an ordinary update");
    // (a slot's record that cannot be read at the start is no reason to drop them)
    let mut untold = State::parse_state(&saved, os_v2);
    assert!(untold.leave_alone(None) && untold.left_alone);
    assert!(trying.leave_alone(Some(true)) && trying.left_alone);
    assert!(trying.active.is_empty() && !trying.is_authentic("/apps/home", &v1_meta.sha256));
    assert!(trying.enrolled.is_some() && trying.last_seq_for("home") == 1);
    let plan = trying.reconcile_on_boot(Arch::Aarch64);
    assert!(plan.invalidated_os_update.is_empty() && plan.rollback_probation.is_none() && plan.to_mount.is_empty());
    // Back on the system before, its app is there; a try of that same system runs it too.
    let mut back = State::parse_state(&saved, os_v1);
    assert!(!back.leave_alone(Some(true)) && !back.leave_alone(None) && !back.left_alone);
    assert_eq!(back.reconcile_on_boot(Arch::Aarch64).to_mount, vec![String::from("home")]);
}

#[test]
fn pre_frame_crash_and_timeout_auto_rollback() {
    let base = [0x55; 32];
    let key = test_key(0x11);
    let mut st = State::new(base);
    st.enroll_key(key, "Mac", true).unwrap();
    let elf64 = valid_aarch64_pie();

    // 1) Pre-frame crash auto-rollback.
    let meta1 = make_signed_meta(&key, "home", Arch::Aarch64, base, 1, &elf64);
    st.stage_activation(meta1.clone());
    st.attach_launched("home", 1, 201, true, true, 10_000_000);
    assert!(st.probation_active);
    assert!(st.is_authentic("/apps/home", &meta1.sha256));

    let trig = st.on_reap("/apps/home", 201, Some(139), 50_000_000).expect("must rollback");
    assert!(trig.before_first_frame);
    assert!(trig.is_home);
    assert_eq!(trig.app_name, "home");
    assert!(!st.probation_active);
    assert!(!st.is_authentic("/apps/home", &meta1.sha256));
    assert_eq!(st.rollback_count, 1);

    // 2) Pre-frame hang past 3.5 s deadline auto-rollback.
    let meta2 = make_signed_meta(&key, "home", Arch::Aarch64, base, 2, &elf64);
    st.stage_activation(meta2.clone());
    st.attach_launched("home", 2, 202, true, true, 100_000_000);
    assert_eq!(st.tick(100_000_000 + FIRST_FRAME_TIMEOUT_NS - 1), WatchdogEvent::None);
    let ev = st.tick(100_000_000 + FIRST_FRAME_TIMEOUT_NS);
    assert!(matches!(ev, WatchdogEvent::FirstFrameTimeout(p) if p.new_pid == 202 && p.app_name == "home"));
    assert!(!st.probation_active);
    assert!(!st.is_authentic("/apps/home", &meta2.sha256));
    assert_eq!(st.rollback_count, 2);
}

#[test]
fn probation_window_crash_and_promotion() {
    let base = [0x66; 32];
    let key = test_key(0x22);
    let mut st = State::new(base);
    st.enroll_key(key, "Mac", true).unwrap();
    let elf64 = valid_aarch64_pie();

    // 1) Crash during 10 s probation window -> auto-rollback.
    let meta1 = make_signed_meta(&key, "music", Arch::Aarch64, base, 1, &elf64);
    st.stage_activation(meta1.clone());
    st.attach_launched("music", 3, 301, false, true, 1_000_000);
    st.complete_first_frame(3, 301, 50_000_000).unwrap();
    assert!(st.probation_active);

    let trig = st
        .on_reap("/apps/music", 301, Some(134), 50_000_000 + 4_000_000_000)
        .expect("crash during 10 s probation must rollback");
    assert!(!trig.before_first_frame);
    assert_eq!(trig.app_name, "music");
    assert!(!st.probation_active);
    assert!(!st.is_authentic("/apps/music", &meta1.sha256));

    // 2) Survives full 10 s probation window -> promoted!
    let meta2 = make_signed_meta(&key, "music", Arch::Aarch64, base, 2, &elf64);
    st.stage_activation(meta2.clone());
    st.attach_launched("music", 4, 302, false, true, 10_000_000_000);
    st.complete_first_frame(4, 302, 10_050_000_000).unwrap();
    assert_eq!(st.tick(10_050_000_000 + PROBATION_NS - 1), WatchdogEvent::None);
    assert!(st.probation_active);
    assert_eq!(
        st.tick(10_050_000_000 + PROBATION_NS),
        WatchdogEvent::Promoted {
            app_name: String::from("music"),
            path: String::from("/apps/music"),
        }
    );
    assert!(!st.probation_active);
    assert!(st.is_authentic("/apps/music", &meta2.sha256));
}

#[test]
fn reboot_during_probation_auto_rollback_and_revert_to_stock() {
    let base = [0x77; 32];
    let key = test_key(0x33);
    let mut st = State::new(base);
    st.enroll_key(key, "Ryan's MacBook Pro", true).unwrap();
    let elf64 = valid_aarch64_pie();

    // Activate overlay (probation_active = true persisted BEFORE launch).
    let meta = make_signed_meta(&key, "home", Arch::Aarch64, base, 1, &elf64);
    st.stage_activation(meta.clone());
    assert!(st.probation_active);
    let persisted = st.format_state();

    // Simulate power cut / reboot before probation completed.
    let mut after_reboot = State::parse_state(&persisted, base);
    assert!(after_reboot.probation_active);
    assert_eq!(after_reboot.probation_app.as_deref(), Some("home"));
    let plan = after_reboot.reconcile_on_boot(Arch::Aarch64);
    assert_eq!(plan.rollback_probation, Some(String::from("home")));
    assert!(plan.to_mount.is_empty());
    assert!(!after_reboot.probation_active);
    assert!(!after_reboot.is_authentic("/apps/home", &meta.sha256));
    // Monotonicity floor still prevents replaying seq 1!
    assert_eq!(after_reboot.last_seq_for("home"), 1);

    // Promote seq 2 and seq 1 for music, then test revert-all + revoke_key.
    let home2 = make_signed_meta(&key, "home", Arch::Aarch64, base, 2, &elf64);
    let music1 = make_signed_meta(&key, "music", Arch::Aarch64, base, 1, &elf64);
    after_reboot.stage_activation(home2.clone());
    after_reboot.probation_active = false;
    after_reboot.probation_app = None;
    after_reboot.stage_activation(music1.clone());
    after_reboot.probation_active = false;
    after_reboot.probation_app = None;
    assert!(after_reboot.is_authentic("/apps/home", &home2.sha256));
    assert!(after_reboot.is_authentic("/apps/music", &music1.sha256));

    // Revoking key while locked fails; while unlocked reverts all overlays to stock.
    assert_eq!(after_reboot.revoke_key(false), Err(OverlayError::LockedOrCovered));
    let mut reverted = after_reboot.revoke_key(true).unwrap();
    reverted.sort();
    assert_eq!(reverted, vec![String::from("home"), String::from("music")]);
    assert!(after_reboot.enrolled.is_none());
    assert!(!after_reboot.is_authentic("/apps/home", &home2.sha256));
    assert!(!after_reboot.is_authentic("/apps/music", &music1.sha256));
}

#[test]
fn apply_reads_only_the_callers_own_staging_file() {
    let (base, sha) = ([0x11u8; 32], [0x22u8; 32]);
    let line = format!("home aarch64 {} 7 {} 3045", encode_hex(&base), encode_hex(&sha));
    let meta = parse_apply(line.split_whitespace()).unwrap();
    assert_eq!((meta.app_name.as_str(), meta.arch, meta.local_seq), ("home", Arch::Aarch64, 7));
    assert_eq!((meta.base_os_digest, meta.sha256, meta.p256_sig.as_slice()), (base, sha, &[0x30u8, 0x45][..]));
    // A path after the signature changes nothing: the command takes none.
    assert_eq!(parse_apply(format!("{line} /data/notes").split_whitespace()), Ok(meta));
    assert_eq!(staging_path("/apps/agent"), "/data/agent.overlay-staging");
    let source = include_str!("../overlay.rs");
    assert!(source.contains("let staged = staging_path(&caller_path);"));
    for bad in ["home aarch64", &line.replace("aarch64", "mips"), &line.replace(" 7 ", " x "), &line.replace("3045", "30z5")] {
        assert!(parse_apply(bad.split_whitespace()).is_err(), "{bad}");
    }
}

#[test]
fn a_mac_name_is_shortened_between_characters() {
    assert_eq!(prompt_name("Studio Mac", 24), "Studio Mac");
    assert_eq!(prompt_name("abcdefghijklmnopqrstuvwxyz", 24), "abcdefghijklmnopqrstuvwx");
    // Byte 24 falls inside a character: that one is left out whole.
    for lead in 18..24 {
        let name = format!("{}\u{1f4bb}\u{e9}\u{e9}", "m".repeat(lead));
        let short = prompt_name(&clean_mac_name(&name), 24).to_string();
        assert!(short.len() <= 24 && name.starts_with(&short), "{lead}: {short}");
    }
    assert_eq!(prompt_name("\u{e9}", 1), "");
}
