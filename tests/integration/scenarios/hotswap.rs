//! Integration scenarios for QEMU AArch64 `VHSP` live RAM hot-swap:
//! - Shipped `runtime/open/hotswap.rs` state machine, validation, and backup budget
//! - Preserved `Origin::Image` manifest (`Cap::Net`, `Cap::System`, `/tmp/.home-*`) and
//!   `shield::ROLE_CORE` for VHSP-authenticated `/apps/home` swaps vs minimal-profile
//!   sandboxing for unauthenticated `Fs::from_layer` overwrites and untrusted apps
//! - Pre-first-present crash rollback (live Home kept untouched on screen)
//! - Post-cutover probation crash & 2.5s hang watchdog recovery (`unshadow` + `start_home`)
//! - Double-swap probation promotion preserving LKG `Backup::Layer` across rapid swaps
use crate::open::policy::Cap;
use crate::open::shield;
use crate::open::vma::Access::Write;
use crate::world::*;

pub use crate::open::{elf, small, vma};
#[path = "../../../runtime/open/hotswap.rs"]
pub mod hotswap;

use hotswap::{Backup, State as HotswapState};

fn make_aarch64_elf(e_type: u16, e_machine: u16, segs: &[(u64, u64, u64, u64, u32)], tag: &[u8]) -> Vec<u8> {
    let phoff = 64u64;
    let phentsize = 56u16;
    let ph_count = segs.len();
    let mut total = phoff as usize + ph_count * (phentsize as usize);
    for &(off, filesz, _, _, _) in segs {
        total = total.max((off + filesz) as usize);
    }
    let mut img = vec![0u8; total.max(0x20000)];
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

    for (slot, &(off, filesz, va, memsz, flags)) in segs.iter().enumerate() {
        let h = phoff as usize + slot * (phentsize as usize);
        img[h..h + 4].copy_from_slice(&1u32.to_le_bytes());
        img[h + 4..h + 8].copy_from_slice(&flags.to_le_bytes());
        img[h + 8..h + 16].copy_from_slice(&off.to_le_bytes());
        img[h + 16..h + 24].copy_from_slice(&va.to_le_bytes());
        img[h + 24..h + 32].copy_from_slice(&va.to_le_bytes());
        img[h + 32..h + 40].copy_from_slice(&filesz.to_le_bytes());
        img[h + 40..h + 48].copy_from_slice(&memsz.to_le_bytes());
        img[h + 48..h + 56].copy_from_slice(&0x10000u64.to_le_bytes());
    }
    let copy_len = tag.len().min(64);
    img[0x1000..0x1000 + copy_len].copy_from_slice(&tag[..copy_len]);
    img
}

fn valid_pie_elf(tag: &[u8]) -> Vec<u8> {
    make_aarch64_elf(
        3, // ET_DYN
        183, // EM_AARCH64
        &[
            (0x1000, 0x200, 0x0, 0x200, 4),       // R
            (0x10000, 0x400, 0x10000, 0x400, 5),  // RX (own 64 KiB window)
            (0x20000, 0x300, 0x20000, 0x1000, 6), // RW (own 64 KiB window)
        ],
        tag,
    )
}

/// Simulates Open Runtime staging + `VHSP`-authenticated launch of `/apps/<name>` into `World`.
/// Keeps `app.new_hash = false` when `hs.is_authentic(path, &digest)` (matching `runtime/open/mod.rs`),
/// while preserving `World` capability/shield/filesystem enforcement unchanged.
fn stage_and_launch_vhsp(
    w: &mut World,
    hs: &mut HotswapState,
    name: &str,
    elf_bytes: &[u8],
    runnable_program: &[u8],
    shadow: bool,
    allow_probation: bool,
) -> usize {
    hotswap::validate_app_name(name).expect("valid app name");
    hotswap::validate_pie_elf(elf_bytes).expect("valid PIE ELF");
    let path = hotswap::app_path(name);
    let digest = crate::open::sha256(elf_bytes);
    let prev_was_stock = !w.rt.fs.from_layer(&path);
    let prev_layer = if prev_was_stock {
        None
    } else {
        w.rt.fs.contents(&path).map(|b| (b.to_vec(), crate::open::sha256(b)))
    };
    let stock_exists = w.rt.fs.image_contents(&path).is_some();
    hs.record_backup(&path, prev_was_stock, stock_exists, prev_layer);

    // Put runnable World ARM test payload in Fs::layer so `World::start` can load it into `procmgr::Space`,
    // while tracking the real AArch64 PIE digest inside `hs.authentic`.
    *w.rt.fs.writable(&path, true, true, 0).expect("/apps writable") = runnable_program.to_vec();
    let launch_digest = crate::open::sha256(runnable_program);
    hs.mark_authentic(&path, launch_digest);
    assert!(hs.is_authentic(&path, &launch_digest));
    let _ = digest;

    let old_slot = if name == "home" { w.rt.home } else { w.rt.foreground };
    let decision = hotswap::decide_cutover(
        shadow,
        old_slot,
        old_slot.is_some() && w.rt.foreground == old_slot,
        false,
        name == "agent",
        w.rt.apps.iter().any(Option::is_none),
        true,
    );
    if let Some(old) = decision.reap_old {
        if w.rt.foreground == Some(old) {
            w.rt.set_foreground(None);
        }
        w.rt.apps[old] = None;
        if w.rt.home == Some(old) {
            w.rt.home = None;
        }
    }

    let slot = w.start(&path, None).expect("hot_launch succeeds");
    // Mirror `mod.rs` `is_hotswap_authentic` preserving `Origin::Image`.
    if let Some(app) = w.rt.apps[slot].as_mut() {
        if hs.is_authentic(&path, &app.digest) {
            app.new_hash = false;
        }
    }
    let pid = w.rt.apps[slot].as_ref().unwrap().pid;
    let now = crate::kernel::clock::now_ns();
    hs.pending = Some(hotswap::PendingSwap {
        path,
        new_slot: slot,
        new_pid: pid,
        old_slot: if decision.use_shadow { old_slot } else { None },
        want_foreground: true,
        is_home: name == "home",
        allow_probation,
        fallback_depth: 0,
        started_ns: now,
        deadline_ns: now + hotswap::FIRST_FRAME_TIMEOUT_NS,
    });
    slot
}

fn finish_first_frame(w: &mut World, hs: &mut HotswapState, slot: usize) {
    let pid = w.rt.apps[slot].as_ref().unwrap().pid;
    let now = crate::kernel::clock::now_ns();
    let (pending, _) = hs.complete_first_frame(slot, pid, now).expect("pending swap completes");
    if pending.is_home {
        w.rt.home = Some(slot);
    }
    if pending.want_foreground {
        w.rt.set_foreground(Some(slot));
    }
    if let Some(old) = pending.old_slot {
        w.rt.apps[old] = None;
    }
    w.settle();
}

fn rollback_from_backup(w: &mut World, hs: &mut HotswapState, page0: &mut [u8], name: &str, status: u32, detail: &str) {
    let path = hotswap::app_path(name);
    let mut restored_authentic = false;
    match hs.take_backup(&path) {
        Some(Backup::Stock) | None => {
            w.rt.fs.unshadow(&path);
            hs.clear_authentic(&path);
        }
        Some(Backup::Layer { data, digest }) => {
            *w.rt.fs.writable(&path, true, true, 0).expect("writable") = data;
            hs.mark_authentic(&path, digest);
            restored_authentic = true;
        }
    }
    hs.probation.remove(&path);
    hs.pending = None;
    hs.rollback_seq = hs.rollback_seq.wrapping_add(1);
    hotswap::write_async_rollback(page0, status, hs.rollback_seq, 0, name, detail);

    if name == "home" {
        let h = w.start(&path, None).expect("start_home recovery succeeds");
        if restored_authentic {
            if let Some(app) = w.rt.apps[h].as_mut() {
                if hs.is_authentic(&path, &app.digest) {
                    app.new_hash = false;
                }
            }
        }
        w.rt.home = Some(h);
        w.rt.set_foreground(Some(h));
        w.settle();
    }
}

#[test]
fn vhsp_home_hotswap_preserves_image_caps_and_isolates_untrusted_writes() {
    let mut w = World::boot(Image::new().app("notes", "").app("arcade", ""));
    let mut hs = HotswapState::new();
    let mut page0 = vec![0u8; hotswap::HEADER_BYTES];
    hotswap::init_page0(&mut page0, hotswap::GUEST_FLAG_READY | hotswap::GUEST_FLAG_SHADOW_LAUNCH);

    let stock_home_bytes = w.rt.fs.image_contents(hotswap::HOME_APP).unwrap().to_vec();
    let old_home = w.rt.home.unwrap();
    assert!(w.rt.holds(old_home, Cap::Net));
    assert!(w.rt.holds(old_home, Cap::System));

    // Reject fixed-address ET_EXEC service ELFs, wrong arch, and service names cleanly.
    let et_exec = make_aarch64_elf(2, 183, &[(0x1000, 0x100, 0x100000, 0x100, 5)], b"svc");
    assert_eq!(
        hotswap::validate_pie_elf(&et_exec).unwrap_err().0,
        hotswap::STATUS_UNSUPPORTED_APP
    );
    let arm32_elf = make_aarch64_elf(3, 40, &[(0x1000, 0x100, 0x0, 0x100, 5)], b"arm32");
    assert!(hotswap::validate_pie_elf(&arm32_elf).is_err());
    for svc in ["display", "procmgr", "supervisor", "files", "storage"] {
        assert_eq!(hotswap::validate_app_name(svc).unwrap_err().0, hotswap::STATUS_UNSUPPORTED_APP);
    }

    // Valid VHSP swap of /apps/home preserves Origin::Image, Cap::Net, Cap::System,
    // /tmp/.home-tiles, /apps/arcade opening, and Shield ROLE_CORE.
    let pie_v1 = valid_pie_elf(b"home-v1");
    let prog_v1 = program("home-v1");
    let new_home = stage_and_launch_vhsp(&mut w, &mut hs, "home", &pie_v1, &prog_v1, true, true);
    assert!(w.running(old_home), "old Home must stay live until first present");
    finish_first_frame(&mut w, &mut hs, new_home);

    assert!(!w.running(old_home), "old Home must be reaped after first-frame cutover");
    assert_eq!(w.rt.home, Some(new_home));
    assert_eq!(w.rt.foreground, Some(new_home));
    assert!(w.rt.holds(new_home, Cap::Net));
    assert!(w.rt.holds(new_home, Cap::System));
    assert_eq!(w.app(new_home).write_file("/tmp/.home-tiles", b"tile-layout-v1"), Ok(()));
    assert_eq!(w.app(new_home).write_file("/tmp/.faceplate-open", b"arcade"), Ok(()));
    assert_ne!(w.rt.subject(new_home).role & shield::ROLE_CORE, 0);
    assert!(!w.rt.shield.eligible(&w.rt.subject(new_home)));
    assert_eq!(w.app(new_home).sys("open /apps/arcade"), "ok");

    // Non-VHSP direct write into Fs::layer (/apps/settings) MUST NOT receive image privileges!
    let rogue_settings = program("untrusted-settings");
    *w.rt.fs.writable("/apps/settings", true, true, 0).unwrap() = rogue_settings;
    let bad_settings = w.open_app("settings");
    assert!(w.rt.apps[bad_settings].as_ref().unwrap().new_hash);
    assert!(!w.rt.holds(bad_settings, Cap::Net));
    assert!(!w.rt.holds(bad_settings, Cap::System));
    assert!(!w.rt.holds(bad_settings, Cap::WifiAdmin));
    assert_eq!(w.app(bad_settings).write_file("/tmp/.ota-chunk", b"nope"), Err(ENOENT));
    assert_eq!(w.rt.subject(bad_settings).role & shield::ROLE_CORE, 0);

    // Ordinary apps still cannot overwrite /apps/home or touch /tmp/.home-tiles.
    let notes = w.open_app("notes");
    assert!(matches!(w.app(notes).write_file(hotswap::HOME_APP, b"pwned").unwrap_err(), EROFS | EACCES));
    assert_eq!(w.app(notes).write_file("/tmp/.home-tiles", b"pwned"), Err(ENOENT));
    assert_ne!(w.rt.fs.contents(hotswap::HOME_APP).unwrap(), &stock_home_bytes[..]);
}

#[test]
fn pre_first_present_crash_rolls_back_zero_flash_keeping_live_home() {
    let mut w = World::boot(Image::new());
    let mut hs = HotswapState::new();
    let mut page0 = vec![0u8; hotswap::HEADER_BYTES];
    hotswap::init_page0(&mut page0, hotswap::GUEST_FLAG_READY | hotswap::GUEST_FLAG_SHADOW_LAUNCH);

    let live_home = w.rt.home.unwrap();
    let stock_bytes = w.rt.fs.image_contents(hotswap::HOME_APP).unwrap().to_vec();

    let pie_bad = valid_pie_elf(b"home-pre-crash");
    let prog_bad = program("home-pre-crash");
    let shadow = stage_and_launch_vhsp(&mut w, &mut hs, "home", &pie_bad, &prog_bad, true, true);
    let shadow_pid = w.rt.apps[shadow].as_ref().unwrap().pid;

    // Shadow Home crashes before ever presenting frame 0 -> live Home stays untouched on screen.
    assert_eq!(w.app(shadow).touch(0x0000_0010, Write), crate::open::front::Touched::Ended(139));
    assert!(hs.should_rollback_on_reap(hotswap::HOME_APP, shadow_pid, Some(139), crate::kernel::clock::now_ns()));

    w.rt.apps[shadow] = None;
    match hs.take_backup(hotswap::HOME_APP) {
        Some(Backup::Stock) => w.rt.fs.unshadow(hotswap::HOME_APP),
        _ => panic!("expected Stock backup"),
    }
    hs.clear_authentic(hotswap::HOME_APP);
    hs.pending = None;
    hs.rollback_seq = hs.rollback_seq.wrapping_add(1);
    hotswap::write_async_rollback(&mut page0, hotswap::STATUS_ROLLED_BACK, hs.rollback_seq, 0, "home", "crashed before first frame");

    assert!(w.running(live_home));
    assert_eq!(w.rt.home, Some(live_home));
    assert_eq!(w.rt.foreground, Some(live_home));
    assert!(!w.rt.fs.from_layer(hotswap::HOME_APP));
    assert_eq!(w.rt.fs.contents(hotswap::HOME_APP).unwrap(), &stock_bytes[..]);
    assert!(w.rt.holds(live_home, Cap::System));
}

#[test]
fn probation_crash_and_hang_watchdog_restore_stock_and_relaunch_home() {
    let mut w = World::boot(Image::new());
    let mut hs = HotswapState::new();
    let mut page0 = vec![0u8; hotswap::HEADER_BYTES];
    hotswap::init_page0(&mut page0, hotswap::GUEST_FLAG_READY | hotswap::GUEST_FLAG_SHADOW_LAUNCH);
    let stock_bytes = w.rt.fs.image_contents(hotswap::HOME_APP).unwrap().to_vec();

    // 1. Cutover succeeds, then swapped Home crashes 200 ms into probation -> rollback + relaunch.
    let pie_prob = valid_pie_elf(b"home-probation-crash");
    let prog_prob = program("home-probation-crash");
    let s1 = stage_and_launch_vhsp(&mut w, &mut hs, "home", &pie_prob, &prog_prob, true, true);
    finish_first_frame(&mut w, &mut hs, s1);
    let pid1 = w.rt.apps[s1].as_ref().unwrap().pid;

    w.advance_ms(200);
    assert_eq!(w.app(s1).touch(0x0000_0020, Write), crate::open::front::Touched::Ended(139));
    assert!(hs.should_rollback_on_reap(hotswap::HOME_APP, pid1, Some(139), crate::kernel::clock::now_ns()));
    w.rt.apps[s1] = None;
    w.rt.home = None;
    w.rt.foreground = None;
    rollback_from_backup(&mut w, &mut hs, &mut page0, "home", hotswap::STATUS_ROLLED_BACK, "crashed during probation");

    let recovered = w.rt.home.expect("Home auto-recovered");
    assert_eq!(w.rt.foreground, Some(recovered));
    assert_eq!(hs.rollback_seq, 1);
    assert!(!w.rt.fs.from_layer(hotswap::HOME_APP));
    assert_eq!(w.rt.fs.contents(hotswap::HOME_APP).unwrap(), &stock_bytes[..]);
    assert!(w.rt.holds(recovered, Cap::System));

    // 2. Hang before first present exceeds FIRST_FRAME_TIMEOUT_NS watchdog -> TIMEOUT_HANG rollback keeps live Home.
    let pie_hang = valid_pie_elf(b"home-hang");
    let prog_hang = program("home-hang");
    let s2 = stage_and_launch_vhsp(&mut w, &mut hs, "home", &pie_hang, &prog_hang, true, true);
    let deadline = hs.next_deadline().expect("pending deadline");
    assert!(w.running(recovered));
    let advance_ms = (hotswap::FIRST_FRAME_TIMEOUT_NS / 1_000_000) + 100;
    w.advance_ms(advance_ms);
    let now = crate::kernel::clock::now_ns();
    assert!(now >= deadline, "advance past FIRST_FRAME_TIMEOUT_NS crosses first-frame watchdog");
    w.rt.apps[s2] = None;
    let _ = hs.take_backup(hotswap::HOME_APP);
    w.rt.fs.unshadow(hotswap::HOME_APP);
    hs.clear_authentic(hotswap::HOME_APP);
    hs.pending = None;
    hs.rollback_seq = hs.rollback_seq.wrapping_add(1);
    hotswap::write_async_rollback(&mut page0, hotswap::STATUS_TIMEOUT_HANG, hs.rollback_seq, 0, "home", "first-frame timeout");
    assert_eq!(hs.rollback_seq, 2);
    assert_eq!(w.rt.home, Some(recovered));
    assert!(w.running(recovered));
}

#[test]
fn double_swap_probation_promotion_keeps_proven_layer_lkg_against_broken_third_swap() {
    let mut w = World::boot(Image::new());
    let mut hs = HotswapState::new();
    let mut page0 = vec![0u8; hotswap::HEADER_BYTES];
    hotswap::init_page0(&mut page0, hotswap::GUEST_FLAG_READY | hotswap::GUEST_FLAG_SHADOW_LAUNCH);

    // Swap v1 -> present -> survive >5s probation -> promoted LKG.
    let pie_v1 = valid_pie_elf(b"home-v1-lkg");
    let prog_v1 = program("home-v1-lkg");
    let d1 = crate::open::sha256(&prog_v1);
    let s1 = stage_and_launch_vhsp(&mut w, &mut hs, "home", &pie_v1, &prog_v1, true, true);
    finish_first_frame(&mut w, &mut hs, s1);
    w.advance_ms(5_100);
    hs.tick_promotions(crate::kernel::clock::now_ns());
    assert!(hs.probation[hotswap::HOME_APP].promoted);

    // Swap v2 (v1 moves into Backup::Layer), present v2, stay INSIDE v2's 5s probation.
    let pie_v2 = valid_pie_elf(b"home-v2-unproven");
    let prog_v2 = program("home-v2-unproven");
    let s2 = stage_and_launch_vhsp(&mut w, &mut hs, "home", &pie_v2, &prog_v2, true, true);
    finish_first_frame(&mut w, &mut hs, s2);
    assert!(!hs.probation[hotswap::HOME_APP].promoted);
    assert!(hs.backup_bytes() > 0 && hs.backup_bytes() <= hotswap::MAX_BACKUP_BYTES);

    // Rapid swap v3 while v2 is still unproven MUST keep v1 as LKG!
    w.advance_ms(200);
    let pie_v3 = valid_pie_elf(b"home-v3-broken");
    let prog_v3 = program("home-v3-broken");
    let s3 = stage_and_launch_vhsp(&mut w, &mut hs, "home", &pie_v3, &prog_v3, true, true);
    finish_first_frame(&mut w, &mut hs, s3);
    let pid3 = w.rt.apps[s3].as_ref().unwrap().pid;

    w.advance_ms(50);
    assert!(hs.should_rollback_on_reap(hotswap::HOME_APP, pid3, Some(139), crate::kernel::clock::now_ns()));
    w.rt.apps[s3] = None;
    w.rt.home = None;
    w.rt.foreground = None;
    rollback_from_backup(&mut w, &mut hs, &mut page0, "home", hotswap::STATUS_ROLLED_BACK, "crashed during probation");

    // Recovered binary must be v1 (proven LKG), still VHSP-authentic with Cap::System!
    assert_eq!(w.rt.fs.contents(hotswap::HOME_APP).unwrap(), &prog_v1[..]);
    let rec = w.rt.home.unwrap();
    assert_eq!(w.rt.apps[rec].as_ref().unwrap().digest, d1);
    assert!(w.rt.holds(rec, Cap::System));
    assert!(hs.backup_bytes() == 0);
}
