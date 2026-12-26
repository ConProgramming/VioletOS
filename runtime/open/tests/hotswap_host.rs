//! Host unit tests for the QEMU AArch64 VHSP live RAM hot-swap module
//! (`runtime/open/hotswap.rs`), part of `make test-unit`.
#![allow(dead_code)]
extern crate alloc;

#[path = "../small.rs"]
mod small;
#[path = "../vma.rs"]
mod vma;
#[path = "../elf.rs"]
mod elf;
#[path = "../hotswap.rs"]
mod hotswap;

use hotswap::*;

fn make_aarch64_elf(e_type: u16, e_machine: u16, segs: &[(u64, u64, u64, u64, u32)], interp: Option<&[u8]>) -> Vec<u8> {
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

fn valid_pie_sample() -> Vec<u8> {
    make_aarch64_elf(
        3,
        183,
        &[
            (0x1000, 0x200, 0x0, 0x200, 4),          // R
            (0x10000, 0x400, 0x10000, 0x400, 5),     // RX (separate 64 KiB page)
            (0x20000, 0x300, 0x20000, 0x1000, 6),    // RW (separate 64 KiB page)
        ],
        None,
    )
}

#[test]
fn vhsp_header_roundtrip_and_barriers() {
    let mut page = vec![0xffu8; HEADER_BYTES];
    init_page0(&mut page, GUEST_FLAG_READY | GUEST_FLAG_SHADOW_LAUNCH);

    assert_eq!(u32::from_le_bytes(page[OFF_MAGIC..OFF_MAGIC + 4].try_into().unwrap()), MAGIC);
    assert_eq!(u32::from_le_bytes(page[OFF_VERSION..OFF_VERSION + 4].try_into().unwrap()), VERSION);
    assert_eq!(
        u32::from_le_bytes(page[OFF_GUEST_FLAGS..OFF_GUEST_FLAGS + 4].try_into().unwrap()),
        GUEST_FLAG_READY | GUEST_FLAG_SHADOW_LAUNCH
    );
    assert_eq!(
        u32::from_le_bytes(page[OFF_MAX_PAYLOAD..OFF_MAX_PAYLOAD + 4].try_into().unwrap()),
        MAX_PAYLOAD as u32
    );
    assert!(!has_pending_req(&page));
    assert_eq!(poll_request(&page), None);

    // Host populates a SWAP_APP request at exact VHSP offsets.
    let sha = [0x42u8; 32];
    page[OFF_OP..OFF_OP + 4].copy_from_slice(&OP_SWAP_APP.to_le_bytes());
    page[OFF_PAYLOAD_LEN..OFF_PAYLOAD_LEN + 4].copy_from_slice(&123456u32.to_le_bytes());
    page[OFF_SWAP_FLAGS..OFF_SWAP_FLAGS + 4].copy_from_slice(&(SWAP_FLAG_LAUNCH | SWAP_FLAG_SHADOW_PREFER | SWAP_FLAG_ALLOW_PROBATION).to_le_bytes());
    page[OFF_PAYLOAD_SHA256..OFF_PAYLOAD_SHA256 + 32].copy_from_slice(&sha);
    page[OFF_APP_NAME..OFF_APP_NAME + 64].fill(0);
    page[OFF_APP_NAME..OFF_APP_NAME + 4].copy_from_slice(b"home");
    page[OFF_REQ_SEQ..OFF_REQ_SEQ + 4].copy_from_slice(&7u32.to_le_bytes());

    assert!(has_pending_req(&page));
    let req = poll_request(&page).expect("request decoded");
    assert_eq!(req.req_seq, 7);
    assert_eq!(req.op, OP_SWAP_APP);
    assert_eq!(req.payload_len, 123456);
    assert_eq!(req.app_name, "home");
    assert_eq!(req.payload_sha256, sha);

    write_reply(
        &mut page,
        7,
        &StatusReport {
            status: STATUS_OK,
            rollback_seq: 1,
            new_pid: 142,
            guest_swap_ns: 14_500_000,
            guest_first_frame_ns: None,
            rollback_app: "",
            detail: "shadow-launched",
        },
    );
    assert!(!has_pending_req(&page));
    assert_eq!(u32::from_le_bytes(page[OFF_ACK_SEQ..OFF_ACK_SEQ + 4].try_into().unwrap()), 7);
    assert_eq!(u32::from_le_bytes(page[OFF_NEW_PID..OFF_NEW_PID + 4].try_into().unwrap()), 142);

    write_first_frame(&mut page, 29_123_000, 142);
    assert_eq!(
        u64::from_le_bytes(page[OFF_GUEST_FIRST_FRAME_NS..OFF_GUEST_FIRST_FRAME_NS + 8].try_into().unwrap()),
        29_123_000
    );

    write_async_rollback(&mut page, STATUS_TIMEOUT_HANG, 2, 100, "home", "timed out waiting for first frame");
    assert_eq!(u32::from_le_bytes(page[OFF_ROLLBACK_SEQ..OFF_ROLLBACK_SEQ + 4].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(page[OFF_STATUS..OFF_STATUS + 4].try_into().unwrap()), STATUS_TIMEOUT_HANG);
}

#[test]
fn app_name_and_elf_boundaries() {
    for good in ["home", "arcade", "settings", "agent", "ladybird", "abi64", "c64", "app-v2.1"] {
        assert!(validate_app_name(good).is_ok(), "expected valid app name {good}");
    }
    for bad in ["", ".", "..", ".manifests", ".home", "a/b", "../home", "HOME", "foo bar", "foo\0bar"] {
        assert_eq!(validate_app_name(bad).unwrap_err().0, STATUS_INVALID_ELF, "expected reject {bad}");
    }
    for svc in ["supervisor", "display", "procmgr", "files", "net", "storage", "sentinel", "usb-diagnostics"] {
        assert_eq!(validate_app_name(svc).unwrap_err().0, STATUS_UNSUPPORTED_APP, "expected service reject {svc}");
    }

    assert!(validate_pie_elf(&valid_pie_sample()).is_ok());

    // ET_EXEC (fixed-address service ELF) must be rejected cleanly as unsupported.
    let exec = make_aarch64_elf(2, 183, &[(0x10000, 0x200, 0x100000, 0x200, 5)], None);
    assert_eq!(validate_pie_elf(&exec).unwrap_err().0, STATUS_UNSUPPORTED_APP);

    // Non-AArch64 (ARM32) and Mach-O rejected as invalid ELF.
    let arm32 = make_aarch64_elf(3, 40, &[(0x10000, 0x200, 0x10000, 0x200, 5)], None);
    assert_eq!(validate_pie_elf(&arm32).unwrap_err().0, STATUS_INVALID_ELF);
    assert_eq!(validate_pie_elf(b"\xcf\xfa\xed\xfehello").unwrap_err().0, STATUS_INVALID_ELF);

    // W^X segment (R|W|X = 7) rejected.
    let rwx = make_aarch64_elf(3, 183, &[(0x10000, 0x200, 0x10000, 0x200, 7)], None);
    assert_eq!(validate_pie_elf(&rwx).unwrap_err().0, STATUS_INVALID_ELF);

    // Code sharing a 64 KiB page with data rejected.
    let shared_64k = make_aarch64_elf(
        3,
        183,
        &[
            (0x1000, 0x200, 0x1000, 0x200, 5),  // RX at 0x1000..0x1200
            (0x2000, 0x200, 0x2000, 0x200, 6),  // RW at 0x2000..0x2200 (same 64 KiB window!)
        ],
        None,
    );
    assert_eq!(validate_pie_elf(&shared_64k).unwrap_err().0, STATUS_INVALID_ELF);

    // Unsupported PT_INTERP rejected.
    let bad_interp = make_aarch64_elf(
        3,
        183,
        &[(0x10000, 0x200, 0x10000, 0x200, 5)],
        Some(b"/lib/ld-linux-aarch64.so.1\0"),
    );
    assert_eq!(validate_pie_elf(&bad_interp).unwrap_err().0, STATUS_INVALID_ELF);
}

#[test]
fn cutover_policy_and_probation_double_swap() {
    assert_eq!(
        decide_cutover(true, Some(0), true, false, false, true, true),
        CutoverDecision { use_shadow: true, reap_old: None }
    );
    // Agent, exclusive HW, low slots/memory, or background always reap-first.
    assert_eq!(
        decide_cutover(true, Some(2), true, false, true, true, true),
        CutoverDecision { use_shadow: false, reap_old: Some(2) }
    );
    assert_eq!(
        decide_cutover(true, Some(2), true, true, false, true, true),
        CutoverDecision { use_shadow: false, reap_old: Some(2) }
    );
    assert_eq!(
        decide_cutover(true, Some(2), true, false, false, false, true),
        CutoverDecision { use_shadow: false, reap_old: Some(2) }
    );
    assert_eq!(
        decide_cutover(true, Some(2), false, false, false, true, true),
        CutoverDecision { use_shadow: false, reap_old: Some(2) }
    );

    let mut st = State::new();
    let d1 = [1u8; 32];
    let d2 = [2u8; 32];
    let d3 = [3u8; 32];

    // Swap 1 on stock Home -> Backup::Stock (0 bytes heap).
    st.record_backup(HOME_APP, true, true, None);
    st.mark_authentic(HOME_APP, d1);
    assert!(st.is_authentic(HOME_APP, &d1));
    assert!(!st.is_authentic(HOME_APP, &d2));
    assert_eq!(st.backup_bytes(), 0);
    st.pending = Some(PendingSwap {
        path: String::from(HOME_APP),
        new_slot: 1,
        new_pid: 101,
        old_slot: Some(0),
        want_foreground: true,
        is_home: true,
        allow_probation: true,
        fallback_depth: 0,
        started_ns: 1_000_000,
        deadline_ns: 1_000_000 + FIRST_FRAME_TIMEOUT_NS,
    });
    // Pre-first-frame crash rolls back cleanly!
    assert!(st.should_rollback_on_reap(HOME_APP, 101, Some(139), 2_000_000));

    // Complete first frame -> enters probation.
    let (_, ff) = st.complete_first_frame(1, 101, 21_000_000).unwrap();
    assert_eq!(ff, 20_000_000);
    assert!(st.should_rollback_on_reap(HOME_APP, 101, Some(134), 30_000_000));
    assert!(!st.should_rollback_on_reap(HOME_APP, 999, Some(134), 30_000_000));

    // Swap 2 BEFORE promotion must preserve Backup::Stock (not unproven v1!).
    st.record_backup(HOME_APP, false, true, Some((vec![0xaa; 1024], d1)));
    assert_eq!(st.backup_bytes(), 0);
    assert_eq!(st.take_backup(HOME_APP), Some(Backup::Stock));

    // Re-enter probation & advance past PROBATION_NS -> promoted!
    st.pending = Some(PendingSwap {
        path: String::from(HOME_APP),
        new_slot: 2,
        new_pid: 102,
        old_slot: None,
        want_foreground: true,
        is_home: true,
        allow_probation: true,
        fallback_depth: 0,
        started_ns: 50_000_000,
        deadline_ns: 50_000_000 + FIRST_FRAME_TIMEOUT_NS,
    });
    st.complete_first_frame(2, 102, 70_000_000);
    st.tick_promotions(70_000_000 + PROBATION_NS);
    assert!(st.probation.get(HOME_APP).unwrap().promoted);

    // Swap 3 AFTER promotion preserves promoted v2 as Layer backup!
    st.record_backup(HOME_APP, false, true, Some((vec![0xbb; 4096], d2)));
    assert_eq!(st.backup_bytes(), 4096);
    assert_eq!(st.take_backup(HOME_APP), Some(Backup::Layer { data: vec![0xbb; 4096], digest: d2 }));
    assert_eq!(st.backup_bytes(), 0);

    // Backup budget eviction protects HOME_APP while keeping total <= MAX_BACKUP_BYTES.
    st.record_backup(HOME_APP, false, true, Some((vec![1u8; 5 * 1024 * 1024], d1)));
    st.record_backup("/apps/arcade", false, true, Some((vec![2u8; 5 * 1024 * 1024], d2)));
    st.record_backup("/apps/settings", false, true, Some((vec![3u8; 5 * 1024 * 1024], d3)));
    assert!(st.backup_bytes() <= MAX_BACKUP_BYTES);
    assert!(st.has_backup(HOME_APP));
    assert!(!st.has_backup("/apps/arcade")); // oldest non-home evicted to stay within 12 MiB
    assert!(st.has_backup("/apps/settings"));
}
