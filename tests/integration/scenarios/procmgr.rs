//! The process manager (component 27, system/procmgr) holds every app's
//! memory; the Open Runtime asks it (runtime/open/memory.rs). These tests
//! join the two shipped sides through an in-memory link and check what the
//! split is for: the runtime maps no frame it was not given, sees no app's
//! pages but the screen surfaces it shares on purpose, a request names one
//! app's memory only, a running app is never loaded into again, an app's
//! regions are bounded, and a fault of the runtime in the middle of a
//! request sequence leaves nothing behind (contain.rs).
use crate::kernel::{self, sys::HW};
use crate::open::contain;
use crate::open::memory::{self, proto, Link, Space};
use crate::open::vma::MAX_REGIONS;
use crate::open::pool::{Kernel, Pool, PAGES};
use crate::open::procmgr::{self, frames, Access, Layout, PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::open::server::Server;
use crate::protocol::Message;
use crate::world::program;
use std::cell::RefCell;
use std::rc::Rc;
// The shipped sizes (the process manager's heap among them), as sys.rs includes them.
#[allow(dead_code)]
#[derive(Clone, Copy)]
enum Object {
    SmallPage,
    LargePage,
}
#[allow(dead_code)]
#[path = "../../../runtime/open/pages.rs"]
mod pages;

pub(crate) struct Phone {
    server: Server,
    window: Vec<u8>,
    status: Vec<u32>,
}
struct Wire(Rc<RefCell<Phone>>);
impl Link for Wire {
    fn call(&mut self, m: Message) -> Message {
        let mut p = self.0.borrow_mut();
        let Phone { server, window, status } = &mut *p;
        let r = server.handle(&m, window);
        server.status(status);
        r
    }
    fn window(&mut self) -> &mut [u8] {
        // The link is borrowed for one copy at a time.
        let p = unsafe { &mut *self.0.as_ptr() };
        &mut p.window
    }
    fn status(&self, word: usize) -> u32 {
        self.0.borrow().status[word]
    }
}

/// A process manager with `pages` pool pages and four app slots, linked to this thread's runtime side.
pub(crate) fn manager(pages: usize) -> Rc<RefCell<Phone>> {
    kernel::reset();
    *procmgr::ledger() = frames::Frames::new(0, u32::MAX);
    let server = Server::new(Kernel::new(), Pool::with_pages(pages), vec![501, 502, 503, 504], pages);
    let phone = Rc::new(RefCell::new(Phone { server, window: vec![0; proto::WINDOW], status: vec![0; proto::ST_WORDS] }));
    {
        let mut p = phone.borrow_mut();
        let Phone { server, status, .. } = &mut *p;
        server.status(status);
    }
    memory::host::set(Box::new(Wire(phone.clone())));
    phone
}

/// A raw request, as a runtime that ignores memory.rs could send it.
fn ask(op: u32, slot: usize, value: u32, w: &[u64]) -> Message {
    memory::host::with(|l| l.call(proto::request(op, slot, value, 0, w)))
}

/// THREAD for thread `n` of slot `j`, its TCB copied to the runtime's slot `rt`, with the badge it must have.
fn thread(j: usize, n: u32, rt: u64) -> Message {
    memory::host::with(|l| l.call(proto::request(proto::THREAD, j, n, proto::fault_badge(j, n as usize), &[rt, 0])))
}

/// A program loaded in slot `j` at the fixed layout, with one thread.
pub(crate) fn started(j: usize, tag: &str) -> Space {
    let mut k = Kernel::new();
    let mut s = Space::new(&mut k, j as u32).expect("a new space");
    let mut nothing = ();
    let image = program(tag);
    let l = memory::load(&mut s, &mut k, &mut nothing, &image, None, &["/apps/x".to_string()], &[], [7; 16], Layout::fixed()).expect("loaded");
    s.add(s.layout.stubs, s.layout.stubs + memory::WINDOW, PROT_READ | PROT_EXEC);
    assert!(s.resolve(&mut k, &mut nothing, s.layout.stubs).is_some());
    assert!(s.sp_ok(l.sp));
    s
}

trait SpOk {
    fn sp_ok(&self, sp: u64) -> bool;
}
impl SpOk for Space {
    fn sp_ok(&self, sp: u64) -> bool {
        self.find(sp).is_some_and(|v| v.prot & PROT_WRITE != 0)
    }
}

#[test]
fn the_runtime_sees_no_app_page_only_the_surfaces_it_shares() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let mut b = started(1, "b");
    let (mut k, mut p) = (Kernel::new(), ());
    let sp = a.layout.stack_top - 4096;
    assert!(a.write(&mut k, &mut p, sp, b"secret of app a"));
    assert!(b.fault(&mut k, &mut p, sp, Access::Write));
    // Loading, faulting and copying showed the runtime no page.
    assert!(HW.with(|h| h.borrow().runtime_view.is_empty()), "the runtime sees an app page");
    // A screen surface is the one window: exactly its pages, and only while the app holds it.
    let pages = memory::surface(0, 8).expect("a surface");
    assert_eq!(HW.with(|h| h.borrow().runtime_view.iter().copied().collect::<Vec<_>>()), {
        let mut v = pages.clone();
        v.sort();
        v
    });
    memory::drop_slot(0);
    assert!(HW.with(|h| h.borrow().runtime_view.is_empty()), "a closed app's surface stays visible");
    drop(phone);
}

#[test]
fn the_runtime_cannot_map_a_frame_it_was_not_given() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let _b = started(1, "b");
    let (mut k, mut p) = (Kernel::new(), ());
    let sp = a.layout.stack_top - 4096;
    assert!(a.write(&mut k, &mut p, sp, b"secret"));
    // The pool page behind app a's stack, which a compromised runtime might name.
    let pd_a = phone.borrow().server.spaces[0].as_ref().unwrap().pd;
    let a_page = (0..PAGES as u32).find(|&i| procmgr::ledger().owner(i) == pd_a).expect("a page of a's");
    let free_page = (0..PAGES as u32).rev().find(|&i| procmgr::ledger().owner(i) == 0).unwrap();
    let mmap = 0x3000_0000;
    assert_eq!(ask(proto::ADD, 1, PROT_READ | PROT_WRITE, &[mmap, mmap + 0x10000]).op, 0);
    for page in [a_page, free_page] {
        let r = ask(proto::MAP, 1, page, &[mmap]);
        assert_eq!(r.op as i32, -13, "page {page} mapped into app b");
    }
    // Not even app a's own surface page goes to app b, and a's goes to a once.
    let surface = memory::surface(0, 4).unwrap();
    assert_eq!(ask(proto::MAP, 1, surface[0], &[mmap]).op as i32, -13);
    assert_eq!(ask(proto::ADD, 0, PROT_READ | PROT_WRITE, &[mmap, mmap + 0x10000]).op, 0);
    assert_eq!(ask(proto::MAP, 0, surface[0], &[mmap]).op, 0);
    assert_ne!(ask(proto::MAP, 0, surface[0], &[mmap + 0x1000]).op, 0, "a page mapped twice");
    // Threads go only into the runtime's own dynamic slots, never over one in use.
    assert_ne!(thread(0, 0, 8).op, 0, "a TCB copied over a supervisor slot");
    assert_eq!(thread(0, 0, 100).op, 0);
    assert_ne!(thread(0, 1, 100).op, 0, "a TCB copied over another");
    assert_ne!(thread(0, 300, 101).op, 0, "a thread past the app's CNode");
}

#[test]
fn a_request_reads_and_writes_one_apps_own_memory_only() {
    let _phone = manager(PAGES);
    let mut a = started(0, "a");
    let mut b = started(1, "b");
    let (mut k, mut p) = (Kernel::new(), ());
    let sp = a.layout.stack_top - 4096;
    assert!(a.write(&mut k, &mut p, sp, b"secret of app a"));
    // The same address in app b is app b's memory.
    let mut got = [0u8; 15];
    assert!(b.read(&mut k, &mut p, sp, &mut got));
    assert_ne!(&got, b"secret of app a");
    assert!(a.read(&mut k, &mut p, sp, &mut got));
    assert_eq!(&got, b"secret of app a");
    // Outside an app's regions, or into its code, nothing moves, whoever asks.
    for (op, va) in [(proto::READ, 0x1000u64), (proto::WRITE, 0x20d90)] {
        let r = ask(op, 0, 0, &[va, 4, 0, 4]);
        assert_eq!(r.op as i32, proto::EFAULT, "op {op} at {va:#x}");
    }
    // A piece of a range is checked against the whole range.
    let r = ask(proto::WRITE, 0, 0, &[sp, 0x0100_0000, 0, 4]);
    assert_eq!(r.op as i32, proto::EFAULT, "a write whose range runs off the stack");
    // No executable memory from the runtime: data cannot become code.
    assert_ne!(ask(proto::ADD, 0, PROT_READ | PROT_EXEC, &[0x3000_0000, 0x3001_0000]).op, 0);
    assert_ne!(ask(proto::PROTECT, 0, PROT_READ | PROT_EXEC, &[sp & !0xffff, (sp & !0xffff) + 0x10000]).op, 0);
    // Nor a second trampoline region.
    let stubs = a.layout.stubs;
    assert_ne!(ask(proto::ADD, 0, PROT_READ | PROT_EXEC, &[stubs, stubs + 0x10000]).op, 0);
}

#[test]
fn the_runtimes_copy_of_the_regions_follows_the_process_manager() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let at = a.free_range(0x40000).unwrap();
    a.add(at, at + 0x40000, PROT_READ | PROT_WRITE);
    a.remove(&mut k, &mut p, at + 0x10000, at + 0x20000);
    assert!(a.protect(at + 0x20000, at + 0x30000, PROT_READ).is_ok());
    let brk = a.brk;
    assert_eq!(a.set_brk(&mut k, &mut p, brk + 0x5000), brk + 0x5000);
    assert_eq!(a.set_brk(&mut k, &mut p, brk + 0x1000), brk + 0x1000);
    // munmap over the trampoline keeps it, on both sides.
    a.remove(&mut k, &mut p, a.layout.stubs - 0x10000, a.layout.stubs + 0x20000);
    let server_vmas = phone.borrow().server.spaces[0].as_ref().unwrap().vmas.clone();
    assert_eq!(a.vmas, server_vmas);
    let mut fresh = Space { near: Default::default(), index: 0, vmas: Vec::new(), brk_start: 0, brk: 0, layout: Layout::native(), object_slots: Vec::new(), files: Vec::new() };
    assert!(fresh.refresh());
    assert_eq!((fresh.vmas, fresh.brk), (server_vmas, a.brk));
}

#[test]
fn fork_copies_and_drop_gives_everything_back() {
    let phone = manager(PAGES);
    let free = phone.borrow().server.pool.available();
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let sp = a.layout.stack_top - 4096;
    assert!(a.write(&mut k, &mut p, sp, b"parent"));
    let mut child = Space::new(&mut k, 2).unwrap();
    assert!(a.fork_into(&mut child, &mut k, &mut p).is_ok());
    let mut got = [0u8; 6];
    assert!(child.read(&mut k, &mut p, sp, &mut got));
    assert_eq!(&got, b"parent");
    assert!(child.write(&mut k, &mut p, sp, b"child!"));
    assert!(a.read(&mut k, &mut p, sp, &mut got));
    assert_eq!(&got, b"parent", "fork shared a page");
    let _ = memory::surface(0, 8).unwrap();
    for j in [0, 2] {
        memory::drop_slot(j);
    }
    assert_eq!(phone.borrow().server.pool.available(), free, "pages kept after the apps went");
    assert!(HW.with(|h| h.borrow().revoked.contains(&501) && h.borrow().revoked.contains(&503)));
    // The slot is free for the next app.
    assert!(Space::new(&mut k, 0).is_ok());
}

#[test]
fn a_running_app_is_never_loaded_into_again() {
    let _phone = manager(PAGES);
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let sp = a.layout.stack_top - 4096;
    assert!(a.write(&mut k, &mut p, sp, b"kept"));
    let (code, layout) = (a.find(a.layout.pie_base).copied(), a.layout);
    // Another program, its code planned over app a's: refused at its first step.
    let other = program("evil");
    let r = memory::load(&mut a, &mut k, &mut p, &other, None, &["/apps/x".to_string()], &[], [1; 16], Layout::fixed());
    assert!(r.is_err(), "a program loaded into a running app");
    for step in [proto::LOAD_BEGIN, proto::LOAD_DATA, proto::LOAD_ARGS, proto::LOAD_FINISH] {
        assert_ne!(ask(proto::LOAD, 0, step, &[0, 16]).op, 0, "LOAD step {step} taken by a running app");
    }
    assert!(a.refresh());
    assert_eq!((a.find(a.layout.pie_base).copied(), a.layout), (code, layout), "its code or layout changed");
    let mut got = [0u8; 4];
    assert!(a.read(&mut k, &mut p, sp, &mut got));
    assert_eq!(&got, b"kept");
    // Nor is a forked child (its memory is the copy), nor a space given regions first.
    let mut child = Space::new(&mut k, 2).unwrap();
    assert!(a.fork_into(&mut child, &mut k, &mut p).is_ok());
    assert!(memory::load(&mut child, &mut k, &mut p, &other, None, &[], &[], [1; 16], Layout::fixed()).is_err());
    let mut fresh = Space::new(&mut k, 3).unwrap();
    assert_eq!(ask(proto::FORK, 0, 3, &[]).op, 0, "fork into a new space");
    assert_ne!(ask(proto::FORK, 0, 3, &[]).op, 0, "a second fork over the first copy");
    fresh.index = 3;
    memory::drop_slot(3);
    let mut used = Space::new(&mut k, 3).unwrap();
    used.add(0x3000_0000, 0x3001_0000, PROT_READ | PROT_WRITE);
    assert!(memory::load(&mut used, &mut k, &mut p, &other, None, &[], &[], [1; 16], Layout::fixed()).is_err(), "a load over regions added first");
    // A new space takes one program, and its trampoline once that is loaded.
    memory::drop_slot(3);
    let mut new = Space::new(&mut k, 3).unwrap();
    let stubs = Layout::fixed().stubs;
    assert_ne!(ask(proto::ADD, 3, PROT_READ | PROT_EXEC, &[stubs, stubs + memory::WINDOW]).op, 0, "a trampoline before any program");
    assert!(memory::load(&mut new, &mut k, &mut p, &other, None, &["/apps/x".to_string()], &[], [1; 16], Layout::fixed()).is_ok());
}

#[test]
fn a_runtime_fault_in_the_middle_of_a_load_leaves_nothing_behind() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let sp = a.layout.stack_top - 4096;
    assert!(a.write(&mut k, &mut p, sp, b"app a goes on"));
    let free = phone.borrow().server.pool.available();
    // The runtime (contain.rs) starts work for slot 1 and loads a program
    // there part way: its headers, its plan, one piece of a segment.
    let state = contain::State::new();
    assert_eq!(state.enter(), contain::Entry::Cold);
    state.settle(0x1000_0000);
    state.serve(1);
    let _b = Space::new(&mut k, 1).unwrap();
    let image = program("b");
    let n = image.len().min(proto::WINDOW);
    memory::host::with(|l| l.window()[..n].copy_from_slice(&image[..n]));
    assert_eq!(ask(proto::LOAD, 1, proto::LOAD_HEAD, &[image.len() as u64, n as u64]).op, 0);
    memory::host::with(|l| proto::encode_layout(&Layout::fixed(), &mut l.window()[..proto::LAYOUT_BYTES]));
    assert_eq!(ask(proto::LOAD, 1, proto::LOAD_BEGIN, &[]).op, 0);
    let plan = memory::elf::plan(&image).unwrap();
    let seg = &plan.segs[0];
    let len = (seg.filesz as usize).min(proto::WINDOW);
    memory::host::with(|l| l.window()[..len].copy_from_slice(&image[seg.offset as usize..seg.offset as usize + len]));
    assert_eq!(ask(proto::LOAD, 1, proto::LOAD_DATA, &[seg.offset, len as u64]).op, 0);
    assert!(phone.borrow().server.pool.available() < free, "the load placed pages");
    // Here the runtime faults. The supervisor starts it again; it finds the
    // slot it was working for empty in its table and gives it back.
    let served = match state.enter() {
        contain::Entry::Warm { served, .. } => served,
        e => panic!("not a warm start: {e:?}"),
    };
    struct Table {
        present: [bool; 4],
        revoked: Vec<usize>,
        home: Option<usize>,
        front: Option<usize>,
    }
    impl contain::Host for Table {
        fn slots(&self) -> usize {
            4
        }
        fn present(&self, i: usize) -> bool {
            self.present[i]
        }
        fn close(&mut self, i: usize) {
            self.present[i] = false;
            memory::drop_slot(i);
        }
        fn revoke(&mut self, i: usize) {
            self.revoked.push(i);
            memory::drop_slot(i); // mod.rs `revoke`
        }
        fn home(&mut self) -> &mut Option<usize> {
            &mut self.home
        }
        fn front(&mut self) -> &mut Option<usize> {
            &mut self.front
        }
        fn home_tried(&self) -> bool {
            false
        }
        fn start_home(&mut self) {}
        fn show_home(&mut self) {}
    }
    let mut table = Table { present: [true, false, false, false], revoked: Vec::new(), home: Some(0), front: Some(0) };
    assert_eq!(contain::recover(&mut table, served), contain::Verdict::Reclaim(1));
    assert!(table.revoked.contains(&1));
    // Every page of the half-made program is back, its load is gone, its kernel memory revoked.
    assert_eq!(phone.borrow().server.pool.available(), free, "pages kept by the half-made load");
    assert_ne!(ask(proto::LOAD, 1, proto::LOAD_DATA, &[seg.offset, len as u64]).op, 0, "the old load goes on");
    assert!(HW.with(|h| h.borrow().revoked.contains(&502)));
    // The slot takes the next app, and app a never noticed.
    let mut b = started(1, "b");
    let mut got = [0u8; 13];
    assert!(a.read(&mut k, &mut p, sp, &mut got));
    assert_eq!(&got, b"app a goes on");
    assert!(b.read(&mut k, &mut p, sp, &mut got));
    assert_ne!(&got, b"app a goes on");
}

#[test]
fn an_apps_regions_are_bounded_and_all_reach_the_runtime() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let base = 0x3000_0000u64;
    let mut added = 0;
    loop {
        let at = base + added * 0x2000;
        let r = ask(proto::ADD, 0, PROT_READ | PROT_WRITE, &[at, at + 0x1000]);
        if r.op != 0 {
            assert_eq!(r.op as i32, -12, "refused with ENOMEM");
            break;
        }
        added += 1;
        assert!(added as usize <= MAX_REGIONS, "no bound on an app's regions");
    }
    let count = phone.borrow().server.spaces[0].as_ref().unwrap().vmas.len();
    assert!(count <= MAX_REGIONS && count + 1 >= MAX_REGIONS, "{count} regions");
    // At the bound: a split is ENOMEM too, a whole region still goes.
    assert_eq!(ask(proto::REMOVE, 0, 0, &[base + 0x400, base + 0x800]).op as i32, -12);
    assert_eq!(ask(proto::PROTECT, 0, PROT_READ, &[base + 0x400, base + 0x800]).op as i32, -12);
    assert_eq!(ask(proto::REMOVE, 0, 0, &[base, base + 0x1000]).op, 0);
    // The runtime's copy is every region, more than one window holds.
    assert!(count > proto::max_regions());
    assert!(a.refresh());
    assert_eq!(a.vmas, phone.borrow().server.spaces[0].as_ref().unwrap().vmas);
    // And fork's child has them all.
    let mut child = Space::new(&mut k, 2).unwrap();
    assert!(a.fork_into(&mut child, &mut k, &mut p).is_ok());
    assert_eq!(child.vmas.len(), count - 1);
    assert!(!a.room(base + 0x2400, base + 0x2800, 1), "the runtime's own check agrees");
}

#[test]
fn an_apps_fault_endpoint_cannot_receive_and_names_its_own_threads_only() {
    use crate::open::sender;
    let _phone = manager(PAGES);
    let _a = started(0, "a");
    let _b = started(1, "b");
    // Each thread's fault endpoint may send (and grant-reply, for the
    // kernel's fault) but neither receive nor grant: an app that held a
    // receiving copy could take other apps' calls off the Open Runtime's
    // endpoint and answer them with registers of its choosing.
    assert_eq!(thread(0, 0, 100).op, 0);
    assert_eq!(thread(1, 0, 101).op, 0);
    assert_eq!(thread(1, 1, 102).op, 0);
    let rights = HW.with(|h| h.borrow().fault_rights.clone());
    assert_eq!(rights.len(), 3);
    for r in rights {
        assert_eq!(r & 1, 1, "a fault endpoint that cannot send");
        assert_eq!(r & 8, 8, "a fault endpoint without grant-reply (the kernel would not deliver faults)");
        assert_eq!(r & 2, 0, "an app may receive on the Open Runtime's fault endpoint");
        assert_eq!(r & 4, 0, "an app may grant the Open Runtime capabilities");
    }
    // The badge minted is the slot's and the thread's: a runtime asking for
    // another app's badge, or none, is refused.
    let badges: Vec<u32> = HW.with(|h| h.borrow().threads.iter().map(|t| t.2).collect());
    assert_eq!(badges, [proto::fault_badge(0, 0), proto::fault_badge(1, 0), proto::fault_badge(1, 1)]);
    for (j, n, badge) in [(0, 1, proto::fault_badge(1, 1)), (0, 1, 0), (1, 2, proto::fault_badge(1, 3))] {
        let r = memory::host::with(|l| l.call(proto::request(proto::THREAD, j, n, badge, &[110, 0])));
        assert_ne!(r.op, 0, "slot {j} thread {n} minted badge {badge:#x}");
    }
    // Every badge decodes to the app and thread it was made for; the
    // notification bits and 0 name no app.
    for j in 0..proto::SLOTS {
        for n in [0, 1, 200] {
            assert_eq!(sender::fault_sender(proto::fault_badge(j, n)), Some((j, n)));
        }
    }
    for badge in [0, 1 << 26, 1 << 27, (1 << 27) | (1 << 26), 5 << 12] {
        assert_eq!(sender::fault_sender(badge), None, "badge {badge:#x}");
    }
    // A thread's own message on the endpoint is served like its call; one
    // naming a sibling that ended or waits in a saved call cannot be the
    // kernel's (it would overwrite the saved call, leaking a slot of the
    // runtime's CSpace each time): mod.rs closes the app.
    assert_eq!(sender::forged(true, false), None);
    assert!(sender::forged(false, false).is_some());
    assert!(sender::forged(true, true).is_some());
    assert!(sender::forged(false, true).is_some());
}

#[test]
fn add_code_maps_ro_exec_shared_library_and_enforces_wx() {
    let _phone = manager(PAGES);
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let base = a.free_range(0x1_0000).unwrap();
    // ADD_CODE maps read+exec (never writable) and POKE_CODE writes the bytes.
    assert!(a.add_code(base, base + 0x1_0000).is_ok());
    let code = [0xd65f_03c0u32.to_le_bytes()].concat(); // AArch64 `ret`
    assert!(a.poke_code(&mut k, &mut p, base, &code));
    a.sync_code(base, base + 0x1_0000);
    // Writable write to the RO+exec region is refused.
    assert!(!a.write(&mut k, &mut p, base, &code));
    // POKE_CODE into a writable region is refused.
    let rw = a.free_range(0x1_0000).unwrap();
    a.add(rw, rw + 0x1_0000, PROT_READ | PROT_WRITE);
    assert!(!a.poke_code(&mut k, &mut p, rw, &code));
    // Ordinary ADD with PROT_WRITE | PROT_EXEC is still refused.
    let wx = a.free_range(0x1_0000).unwrap();
    assert_ne!(ask(proto::ADD, 0, PROT_READ | PROT_WRITE | PROT_EXEC, &[wx, wx + 0x1_0000]).op, 0);
}

/// An AArch64 app's vDSO (runtime/arch/vdso64.rs): GATE64 writes the image
/// and its clock data into the trampoline window beside the signal gate,
/// where AT_SYSINFO_EHDR points; the app cannot change, unmap or remap it;
/// CLOCK64 brings a new wall clock under the sequence word; fork copies it
/// and each process's data then goes its own way.
#[test]
fn an_aarch64_apps_vdso_is_in_its_trampoline_window_and_follows_the_wall_clock() {
    use crate::open::{signal64, vdso64};
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let stubs = a.layout.stubs;
    let (hz, wall) = (19_200_000u64, 1_795_000_000 * 1_000_000_000u64);
    assert!(memory::install_gate(&mut a, &mut k, &mut p, hz, wall));
    let read = |s: &mut Space, k: &mut Kernel, at: u64, n: usize| {
        let mut b = vec![0u8; n];
        assert!(s.read(k, &mut (), stubs + at, &mut b), "reading the window at {at:#x}");
        b
    };
    assert_eq!(read(&mut a, &mut k, vdso64::OFFSET, vdso64::LEN), vdso64::IMAGE, "the image at AT_SYSINFO_EHDR");
    assert_eq!(read(&mut a, &mut k, vdso64::VVAR, vdso64::VVAR_BYTES), vdso64::vvar(2, hz, wall), "its clock data");
    assert_eq!(read(&mut a, &mut k, signal64::GATE_OFFSET, 4), signal64::GATE[0].to_le_bytes(), "the gate is still there");
    assert_eq!(procmgr::vdso_ehdr(&a.layout, true), Some(stubs + vdso64::OFFSET), "AArch64: AT_SYSINFO_EHDR");
    assert_eq!(procmgr::vdso_ehdr(&a.layout, false), None, "AArch32: none");
    // Read-execute and the runtime's: no write, no other protection, no unmapping.
    assert_eq!(a.find(stubs + vdso64::VVAR).map(|v| v.prot), Some(PROT_READ | PROT_EXEC));
    assert!(!a.write(&mut k, &mut p, stubs + vdso64::VVAR, b"x"));
    assert!(a.refuses(stubs + vdso64::VVAR, stubs + vdso64::VVAR + 0x1000, PROT_READ));
    a.remove(&mut k, &mut p, stubs, stubs + memory::WINDOW);
    assert!(a.find(stubs + vdso64::OFFSET).is_some(), "munmap kept the window");
    // The wall clock is set: the new base, the sequence two on.
    assert!(a.clock64(hz, wall + 5));
    assert_eq!(read(&mut a, &mut k, vdso64::VVAR, vdso64::VVAR_BYTES), vdso64::vvar(4, hz, wall + 5));
    // fork: the child has the parent's data, then its own.
    let mut child = Space::new(&mut k, 2).unwrap();
    assert!(a.fork_into(&mut child, &mut k, &mut p).is_ok());
    assert_eq!(read(&mut child, &mut k, vdso64::OFFSET, vdso64::LEN), vdso64::IMAGE);
    assert!(child.clock64(hz, wall + 9));
    assert_eq!(read(&mut child, &mut k, vdso64::VVAR, vdso64::VVAR_BYTES), vdso64::vvar(6, hz, wall + 9));
    assert_eq!(read(&mut a, &mut k, vdso64::VVAR, vdso64::VVAR_BYTES), vdso64::vvar(4, hz, wall + 5), "the parent's own");
    // An app without the gate's page (AArch32) takes no page for it, and an empty slot none.
    let b = started(1, "b");
    let free = phone.borrow().server.pool.available();
    if !cfg!(page64) {
        assert!(!b.clock64(hz, wall), "no vDSO page: refused");
    }
    assert_eq!(phone.borrow().server.pool.available(), free);
    assert_ne!(ask(proto::CLOCK64, 3, 0, &[hz, wall]).op, 0, "an empty slot");
}

/// A small read fetches the bytes around it for the rest of the call
/// (memory.rs `Near`): reads beside it see what the app holds, and a write,
/// a change of regions or the next call never leaves an old byte behind.
#[test]
fn bytes_read_near_a_small_read_are_never_stale() {
    let _phone = manager(PAGES);
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let at = a.free_range(0x1_0000).unwrap();
    a.add(at, at + 0x1_0000, PROT_READ | PROT_WRITE);
    assert!(a.write(&mut k, &mut p, at + 0x100, b"msghdr..iovec..."));
    memory::new_call();
    let mut got = [0u8; 6];
    assert!(a.read(&mut k, &mut p, at + 0x100, &mut got));
    assert_eq!(&got, b"msghdr");
    // Beside it, in the same call: the same bytes as the app has.
    assert!(a.read(&mut k, &mut p, at + 0x108, &mut got[..5]));
    assert_eq!(&got[..5], b"iovec");
    // A write in this call is seen by the next read.
    assert!(a.write(&mut k, &mut p, at + 0x108, b"IOVEC"));
    assert!(a.read(&mut k, &mut p, at + 0x108, &mut got[..5]));
    assert_eq!(&got[..5], b"IOVEC");
    // Unmapped in this call: refused, never answered from what was read.
    assert!(a.read(&mut k, &mut p, at + 0x100, &mut got));
    a.remove(&mut k, &mut p, at, at + 0x1_0000);
    assert!(!a.read(&mut k, &mut p, at + 0x100, &mut got));
    // Mapped again: fresh zeroed memory, not the old bytes.
    a.add(at, at + 0x1_0000, PROT_READ | PROT_WRITE);
    assert!(a.read(&mut k, &mut p, at + 0x100, &mut got));
    assert_eq!(got, [0u8; 6]);
    // A read next to a region the app cannot read still works (only the read's own bytes are asked for).
    let guard = a.free_range(0x2_0000).unwrap();
    a.add(guard, guard + 0x1_0000, 0);
    a.add(guard + 0x1_0000, guard + 0x2_0000, PROT_READ | PROT_WRITE);
    assert!(a.write(&mut k, &mut p, guard + 0x1_0000, b"edge"));
    memory::new_call();
    assert!(a.read(&mut k, &mut p, guard + 0x1_0000, &mut got[..4]));
    assert_eq!(&got[..4], b"edge");
    memory::drop_slot(0);
}

/// memfd_create and MAP_SHARED (memory.rs `Shm`): Ladybird's shared bitmaps
/// (Core::AnonymousBuffer) and LibIPC's large payloads are one memfd that
/// two processes map. Its pages are the same in both, in the runtime's
/// reads and writes too, and stay out of every app's own pages and family.
#[test]
fn a_memfd_mapped_shared_is_the_same_memory_in_two_apps() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let mut b = started(1, "b");
    let (mut k, mut p) = (Kernel::new(), ());
    let free = phone.borrow().server.pool.available();
    let shm = memory::Shm::new().expect("a memfd");
    let page = shm.page;
    let len = 3 * page;
    shm.resize(len).unwrap();
    assert_eq!(shm.size(), len);
    shm.write(page + 5, b"from the runtime").unwrap();
    let family = |phone: &Rc<RefCell<Phone>>, j: usize| phone.borrow().server.spaces[j].as_ref().unwrap().family();
    let (fa, fb) = (family(&phone, 0), family(&phone, 1));
    // Each app maps it where its mmap put it.
    let at_a = a.free_range(len).unwrap();
    a.add(at_a, at_a + len, PROT_READ | PROT_WRITE);
    a.map_shm(at_a, &shm, 0, 3).expect("mapped in a");
    let at_b = b.free_range(len).unwrap() - 0x10000;
    b.add(at_b, at_b + len, PROT_READ | PROT_WRITE);
    b.map_shm(at_b, &shm, 0, 3).expect("mapped in b");
    let mut got = [0u8; 16];
    assert!(b.read(&mut k, &mut p, at_b + page + 5, &mut got));
    assert_eq!(&got, b"from the runtime");
    // A store in one app is seen by the other and by read(2) of the memfd.
    assert!(a.write(&mut k, &mut p, at_a + 2 * page, b"painted by app a"));
    assert!(b.read(&mut k, &mut p, at_b + 2 * page, &mut got));
    assert_eq!(&got, b"painted by app a");
    assert_eq!(shm.read(2 * page, 16), b"painted by app a");
    assert_eq!(shm.read(len - 4, 100).len(), 4, "a read stops at the end");
    // The runtime's own: nobody's family pays for it, and its pages are no app's to MAP.
    assert_eq!((family(&phone, 0), family(&phone, 1)), (fa, fb));
    let shared = (0..PAGES as u32).find(|&i| procmgr::ledger().owner(i) == frames::SHARED).expect("a shared page");
    let mmap = 0x3000_0000;
    assert_eq!(ask(proto::ADD, 0, PROT_READ | PROT_WRITE, &[mmap, mmap + 0x10000]).op, 0);
    assert_eq!(ask(proto::MAP, 0, shared, &[mmap]).op as i32, -13, "a shared page through MAP");
    // Not outside an app's regions, nor past the object.
    assert_eq!(ask(proto::SHM_MAP, 0, shm.id, &[0, 0, 1]).op as i32, proto::EFAULT);
    assert_eq!(ask(proto::SHM_MAP, 0, shm.id, &[mmap, 2, 2]).op as i32, proto::EINVAL);
    // fork keeps it shared with the child, as Linux does.
    let mut child = Space::new(&mut k, 2).unwrap();
    assert!(a.fork_into(&mut child, &mut k, &mut p).is_ok());
    assert!(child.write(&mut k, &mut p, at_a, b"child"));
    assert!(b.read(&mut k, &mut p, at_b, &mut got[..5]));
    assert_eq!(&got[..5], b"child");
    // The last descriptor closing leaves the mappings working; their pages
    // return to the pool with the last of them.
    drop(shm);
    assert!(a.read(&mut k, &mut p, at_a + 2 * page, &mut got));
    assert_eq!(&got, b"painted by app a");
    a.remove(&mut k, &mut p, at_a, at_a + len);
    memory::drop_slot(2);
    assert!(b.read(&mut k, &mut p, at_b + 2 * page, &mut got));
    assert_eq!(&got, b"painted by app a", "a page went while app b mapped it");
    b.remove(&mut k, &mut p, at_b, at_b + len);
    assert_eq!(procmgr::ledger().shared, 0, "shared pages left behind");
    assert!(procmgr::ledger().owner(shared) == 0);
    memory::drop_slot(0);
    memory::drop_slot(1);
    let _ = free;
}

/// An app's memfd counts in its family, wherever it is mapped: one app
/// cannot hold more than its share through shared memory either.
#[test]
fn an_apps_memfd_counts_in_its_family_and_under_its_cap() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let mut b = started(1, "b");
    let (mut k, mut p) = (Kernel::new(), ());
    let family = |j: usize| phone.borrow().server.spaces[j].as_ref().unwrap().family();
    let (fa, fb) = (family(0), family(1));
    let shm = memory::Shm::made_by(Some(0)).unwrap();
    let page = shm.page;
    shm.write(0, &vec![7; (2 * page) as usize]).unwrap();
    assert_eq!((family(0), family(1)), (fa + 2, fb), "app a made it: a pays");
    // Mapped in b too: still a's, once.
    let at_b = b.free_range(2 * page).unwrap();
    b.add(at_b, at_b + 2 * page, PROT_READ | PROT_WRITE);
    b.map_shm(at_b, &shm, 0, 2).unwrap();
    assert_eq!((family(0), family(1)), (fa + 2, fb));
    // Shrinking it gives the page back to a's count.
    shm.resize(page).unwrap();
    assert_eq!(family(0), fa + 1);
    // Up to a's cap and no further, though shared memory as a whole has room.
    let cap = family(0) + 2;
    phone.borrow_mut().server.spaces[0].as_mut().unwrap().cap = cap;
    let big = memory::Shm::made_by(Some(0)).unwrap();
    big.resize(4 * page).unwrap();
    assert!(big.write(0, b"x").is_ok() && big.write(page, b"x").is_ok());
    assert_eq!(big.write(2 * page, b"x"), Err(proto::ENOMEM), "app a went past its cap through a memfd");
    assert_eq!(family(0), cap);
    drop(big);
    drop(shm);
    b.remove(&mut k, &mut p, at_b, at_b + 2 * page);
    assert_eq!(family(0), fa, "a's count back once its memfds are gone");
    memory::drop_slot(0);
    memory::drop_slot(1);
}

#[test]
fn open_file_preservation_is_complete_or_releases_every_page() {
    let phone = manager(PAGES);
    let free = phone.borrow().server.pool.available();
    let size = 2 * proto::WINDOW as u64 + 1;
    let short = memory::Shm::preserve(size, |at, n| Some(vec![3; if at == 0 { n } else { n - 1 }]));
    assert_eq!(short.err(), Some(crate::open::syscall::EIO));
    assert_eq!(phone.borrow().server.pool.available(), free);
    let large = memory::Shm::preserve(17 << 20, |_, _| panic!("refuse before reading"));
    assert_eq!(large.err(), Some(proto::EFBIG));
    assert_eq!(phone.borrow().server.pool.available(), free);
    let file = memory::Shm::preserve(size, |at, n| {
        assert!(n <= proto::WINDOW);
        Some(vec![(at / proto::WINDOW as u64) as u8; n])
    }).unwrap();
    assert_eq!(file.size(), size);
    assert_eq!(file.read(size - 2, 3), vec![1, 2]);
    drop(file);
    assert_eq!(phone.borrow().server.pool.available(), free);
}

/// ftruncate shrinking a memfd zeroes what it cut off, an object never
/// written takes no page, and all of them together have a bound.
#[test]
fn a_memfd_shrinks_to_zeros_and_shared_memory_is_bounded() {
    let phone = manager(PAGES);
    let free = phone.borrow().server.pool.available();
    let shm = memory::Shm::new().unwrap();
    let page = shm.page;
    shm.write(0, &vec![0xaa; (2 * page) as usize]).unwrap();
    shm.resize(page + 10).unwrap();
    shm.resize(2 * page).unwrap();
    let back = shm.read(0, (2 * page) as usize);
    assert!(back[..(page + 10) as usize].iter().all(|&b| b == 0xaa));
    assert!(back[(page + 10) as usize..].iter().all(|&b| b == 0), "cut bytes came back");
    // A big, untouched object holds no memory.
    let big = memory::Shm::new().unwrap();
    big.resize(64 * page).unwrap();
    assert_eq!(phone.borrow().server.pool.available(), free - 2);
    assert!(big.read(10 * page, 8).iter().all(|&b| b == 0));
    // Past the bound on shared memory: EFBIG for the length, ENOMEM for pages.
    let cap = u64::from(phone.borrow().server.shm_cap);
    assert_eq!(big.resize((cap + 1) * page), Err(proto::EFBIG));
    big.resize(cap * page).unwrap();
    let mut wrote = 0;
    while big.write(wrote * page, b"x").is_ok() {
        wrote += 1;
        assert!(wrote <= cap);
    }
    assert_eq!(wrote, cap - 2, "the bound counts every object's pages");
    drop(big);
    drop(shm);
    assert_eq!(phone.borrow().server.pool.available(), free);
    assert_eq!(procmgr::ledger().shared, 0);
}

/// A file `pages` pages long whose page n is all byte n (and n as a word at
/// its start), as a library of the system image would be: `Source::Bytes`.
fn sealed_file(pages: usize, page: usize) -> &'static [u8] {
    let mut b = Vec::with_capacity(pages * page);
    for n in 0..pages {
        let mut p = vec![n as u8; page];
        p[..4].copy_from_slice(&(n as u32).to_le_bytes());
        b.extend_from_slice(&p);
    }
    Box::leak(b.into_boxed_slice())
}

/// The hardware rights of slot `j`'s page at `va`: (writable, executable).
fn rights(phone: &Rc<RefCell<Phone>>, j: usize, va: u64) -> Option<(bool, bool)> {
    kernel::sys::at(phone.borrow().server.spaces[j].as_ref().unwrap().pd, va)
}

pub(crate) fn word_at(s: &mut Space, va: u64) -> u32 {
    let (mut k, mut p) = (Kernel::new(), ());
    let mut b = [0u8; 4];
    assert!(s.read(&mut k, &mut p, va, &mut b), "read at {va:#x}");
    u32::from_le_bytes(b)
}

/// Libraries from `/lib` and sealed bundles (memory.rs `FileObj`, proto.rs
/// FILE_*): mmap reads nothing; the first touch of a page brings in its
/// window of the file, once, into a page cache every app mapping that file
/// shares and no family pays for; a copy for a system call sees the file's
/// bytes, not zeros. Ladybird's helper processes map the same liblagom-*.so
/// files (about 255 MB of them) this way.
#[test]
fn a_sealed_code_page_is_made_ready_for_instruction_fetches_once_for_every_app() {
    let _phone = manager(PAGES);
    procmgr::ledger().limit(0, PAGES as u32);
    let mut a = started(0, "a");
    let mut b = started(1, "b");
    let (mut k, mut p) = (Kernel::new(), ());
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let n_pages = 16u64;
    let len = n_pages * page;
    let object = Rc::new(memory::FileObj::new("/lib/libcode.so\0image".into(), len, memory::Source::Bytes(sealed_file(n_pages as usize, page as usize))).unwrap());
    let flushes = || HW.with(|h| h.borrow().unified.len());
    let run = |s: &mut Space, k: &mut Kernel, p: &mut ()| {
        let at = s.free_range(len).unwrap() & !(memory::WINDOW as u64 - 1);
        assert!(s.add_code(at, at + len).is_ok());
        s.back(at, at + len, object.clone(), 0);
        assert!(s.fault(k, p, at + 3 * page, Access::Exec));
    };
    let before = flushes();
    run(&mut a, &mut k, &mut p);
    let first = flushes() - before;
    assert!(first >= 1, "code from the page cache was never made ready for instruction fetches");
    run(&mut b, &mut k, &mut p);
    assert_eq!(flushes() - before, first, "a second app's mapping cleaned the caches again");
}

#[test]
fn a_sealed_file_is_paged_in_on_first_touch_and_shared_by_every_app_mapping_it() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let mut b = started(1, "b");
    let (mut k, mut p) = (Kernel::new(), ());
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let n_pages = 40u64;
    let len = n_pages * page;
    let object = Rc::new(memory::FileObj::new("/lib/libx.so\0image".into(), len, memory::Source::Bytes(sealed_file(n_pages as usize, page as usize))).unwrap());
    let cluster = (proto::WINDOW as u64 / page).max(1);
    let family = |phone: &Rc<RefCell<Phone>>, j: usize| phone.borrow().server.spaces[j].as_ref().unwrap().family();
    let (fa, fb) = (family(&phone, 0), family(&phone, 1));
    let free = phone.borrow().server.pool.available();
    // musl maps the whole span first: nothing is read for it.
    let at_a = a.free_range(len).unwrap();
    a.add(at_a, at_a + len, PROT_READ);
    a.back(at_a, at_a + len, object.clone(), 0);
    assert_eq!(phone.borrow().server.pool.available(), free, "mmap read the file");
    assert_eq!(procmgr::ledger().sealed, 0);
    // The first touch brings in its window of the file, and only that.
    let n = 5;
    assert!(a.fault(&mut k, &mut p, at_a + n * page + 8, Access::Read));
    assert_eq!(u64::from(procmgr::ledger().sealed), cluster.min(n_pages));
    let mut got = [0u8; 8];
    assert!(a.read(&mut k, &mut p, at_a + n * page, &mut got));
    assert_eq!(got, [n as u8, 0, 0, 0, n as u8, n as u8, n as u8, n as u8]);
    assert_eq!(rights(&phone, 0, at_a + n * page), Some((false, false)));
    // A copy for a system call from a page not touched yet: the file's bytes.
    let far = n_pages - 2;
    assert_eq!(word_at(&mut a, at_a + far * page), far as u32, "a system call read zeros of a mapped file");
    // read() of filled pages comes from the page cache; of pages not filled, it is refused.
    assert_eq!(object.read_cached(n * page + 4, 8), Some(vec![n as u8; 8]), "read() missed the page cache");
    if object.filled(n + 1) {
        let got = object.read_cached(n * page + 4, page as usize).unwrap();
        assert_eq!(got[page as usize - 4..], ((n + 1) as u32).to_le_bytes(), "a read across pages");
    }
    let cold = (0..n_pages).find(|&m| !object.filled(m)).expect("a page not filled");
    assert_eq!(object.read_cached(cold * page, 4), None, "read() of a page not filled");
    let cached = procmgr::ledger().sealed;
    // A second app mapping the same file takes no page more.
    let at_b = b.free_range(len).unwrap() - 0x10000;
    b.add(at_b, at_b + len, PROT_READ);
    b.back(at_b, at_b + len, object.clone(), 0);
    let before = phone.borrow().server.pool.available();
    assert!(b.fault(&mut k, &mut p, at_b + n * page, Access::Read));
    assert_eq!(word_at(&mut b, at_b + n * page), n as u32);
    assert_eq!(phone.borrow().server.pool.available(), before, "the second app got pages of its own");
    assert_eq!(procmgr::ledger().sealed, cached);
    assert_eq!((family(&phone, 0), family(&phone, 1)), (fa, fb), "a family paid for the page cache");
    // A filled page is never written again, by any request.
    memory::host::with(|l| l.window()[..page as usize].fill(0xee));
    let r = ask(proto::FILE_FILL, 0, object.id, &[n, 1]);
    assert_eq!((r.op, r.value), (0, 0), "a filled page was filled again");
    assert_eq!(word_at(&mut b, at_b + n * page + 4), u32::from_le_bytes([n as u8; 4]));
    // Nor through the memfd requests, nor MAP; and FILE_* takes no memfd.
    assert_eq!(ask(proto::SHM_WRITE, 0, object.id, &[0, 4]).op as i32, -13);
    assert_eq!(ask(proto::SHM_MAP, 0, object.id, &[at_a, 0, 1]).op as i32, -13);
    let sealed = (0..PAGES as u32).find(|&i| procmgr::ledger().owner(i) == frames::SEALED).expect("a sealed page");
    let mmap = 0x3000_0000;
    assert_eq!(ask(proto::ADD, 0, PROT_READ | PROT_WRITE, &[mmap, mmap + 0x10000]).op, 0);
    assert_eq!(ask(proto::MAP, 0, sealed, &[mmap]).op as i32, -13, "a sealed page through MAP");
    let shm = memory::Shm::new().unwrap();
    assert_eq!(ask(proto::FILE_FILL, 0, shm.id, &[0, 1]).op as i32, -13);
    drop(shm);
    // A writable private mapping (a library's data) gets copies of its own.
    let data = b.free_range(2 * page).unwrap() - 0x20000;
    b.add(data, data + 2 * page, PROT_READ | PROT_WRITE);
    b.back(data, data + 2 * page, object.clone(), n);
    assert!(b.write(&mut k, &mut p, data + 4, b"relocated"));
    assert_eq!(word_at(&mut b, data), n as u32, "the rest of the page is the file's");
    assert_eq!(word_at(&mut a, at_a + n * page + 4), u32::from_le_bytes([n as u8; 4]), "a private write reached the page cache");
    assert!(family(&phone, 1) > fb);
    assert_eq!(rights(&phone, 1, data), Some((true, false)));
    // mprotect to writable over shared pages: still read-only in hardware;
    // a write makes the app a copy (copy-on-write), the other keeps the file's.
    a.protect(at_a, at_a + len, PROT_READ | PROT_WRITE).unwrap();
    assert_eq!(rights(&phone, 0, at_a + n * page), Some((false, false)), "a sealed page mapped writable");
    assert!(a.fault(&mut k, &mut p, at_a + n * page, Access::Write));
    assert_eq!(rights(&phone, 0, at_a + n * page), Some((true, false)));
    assert!(a.write(&mut k, &mut p, at_a + n * page + 4, b"A"));
    assert!(a.write(&mut k, &mut p, at_a + far * page + 4, b"B"));
    assert_eq!(word_at(&mut a, at_a + n * page), n as u32, "copy-on-write lost the file's bytes");
    assert_eq!(word_at(&mut b, at_b + n * page + 4), u32::from_le_bytes([n as u8; 4]), "a write in one app changed another's library");
    assert_eq!(word_at(&mut b, at_b + far * page + 4), u32::from_le_bytes([far as u8; 4]));
    // fork shares the cache with the child.
    let before = procmgr::ledger().sealed;
    let mut child = Space::new(&mut k, 2).unwrap();
    assert!(b.fork_into(&mut child, &mut k, &mut p).is_ok());
    assert_eq!(child.files.len(), b.files.len());
    assert_eq!(word_at(&mut child, at_b + n * page), n as u32);
    assert_eq!(procmgr::ledger().sealed, before);
    memory::drop_slot(2);
    drop(child);
    // The pages go back with the last mapping, the object or no object.
    drop(object);
    a.remove(&mut k, &mut p, at_a, at_a + len);
    assert!(procmgr::ledger().sealed > 0, "a page went while app b maps it");
    assert_eq!(word_at(&mut b, at_b + n * page), n as u32);
    b.remove(&mut k, &mut p, at_b, at_b + len);
    b.remove(&mut k, &mut p, data, data + 2 * page);
    assert!(a.files.is_empty() && b.files.is_empty());
    assert_eq!(procmgr::ledger().sealed, 0, "sealed pages left behind");
    assert_eq!(procmgr::ledger().shared, 0);
    a.remove(&mut k, &mut p, mmap, mmap + 0x10000);
    assert_eq!(phone.borrow().server.pool.available(), free);
}

/// musl's loader maps a library's whole span, then each segment again over
/// it (MAP_FIXED), code read-execute through ADD_CODE: the ranges follow,
/// each part pages in from its own file offset, code is mapped read-execute
/// and never writable, and nothing is read before it is touched.
#[test]
fn a_library_mapped_span_first_then_segment_by_segment_pages_in_from_the_right_offsets() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let w = memory::WINDOW;
    // Three 64 KiB windows: read-only data, code, data.
    let len = 3 * w;
    let bytes = sealed_file((len / page) as usize, page as usize);
    let object = Rc::new(memory::FileObj::new("/apps/web/lib/liblagom-web.so.0\0bundle".into(), len, memory::Source::Bytes(bytes)).unwrap());
    let base = a.free_range(len + w).unwrap();
    a.add(base, base + len, PROT_READ);
    a.back(base, base + len, object.clone(), 0);
    a.remove(&mut k, &mut p, base + w, base + 2 * w);
    a.add_code(base + w, base + 2 * w).unwrap();
    a.back(base + w, base + 2 * w, object.clone(), w / page);
    a.remove(&mut k, &mut p, base + 2 * w, base + 3 * w);
    a.add(base + 2 * w, base + 3 * w, PROT_READ | PROT_WRITE);
    a.back(base + 2 * w, base + 3 * w, object.clone(), 2 * w / page);
    assert_eq!(a.files.len(), 3);
    assert_eq!(procmgr::ledger().sealed, 0, "a mapping read the file");
    for part in 0..3 {
        let off = (w / page - 1) * page;
        assert_eq!(u64::from(word_at(&mut a, base + part * w + off)), (part * w + off) / page, "part {part} paged in from the wrong offset");
    }
    assert!(a.fault(&mut k, &mut p, base + w, Access::Exec));
    assert_eq!(rights(&phone, 0, base + w), Some((false, true)));
    assert!(!a.write(&mut k, &mut p, base + w, b"x"), "a write into shared code");
    assert!(a.write(&mut k, &mut p, base + 2 * w + 8, b"x"));
    drop(object);
    a.remove(&mut k, &mut p, base, base + len);
    assert_eq!(procmgr::ledger().sealed, 0);
}

/// madvise(MADV_DONTNEED) (memory.rs `discard`): an app's own pages go
/// back to the pool and its family's count, the region stays and reads
/// zeros, a file mapping's page its file's bytes again; a memfd's shared
/// pages keep their contents.
#[test]
fn dontneed_gives_an_apps_own_pages_back_and_keeps_shared_memory() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let family = |phone: &Rc<RefCell<Phone>>| phone.borrow().server.spaces[0].as_ref().unwrap().family();
    let heap = a.free_range(4 * page).unwrap();
    a.add(heap, heap + 4 * page, PROT_READ | PROT_WRITE);
    for n in 0..4 {
        assert!(a.write(&mut k, &mut p, heap + n * page, b"used"));
    }
    let (held, free) = (family(&phone), phone.borrow().server.pool.available());
    a.discard(heap, heap + 4 * page);
    assert_eq!(family(&phone), held - 4);
    assert_eq!(phone.borrow().server.pool.available(), free + 4);
    assert_eq!(word_at(&mut a, heap + page), 0, "a discarded page kept its bytes");
    // A private file page written, then discarded: the file's bytes again.
    let object = Rc::new(memory::FileObj::new("/lib/liby.so\0image".into(), 2 * page, memory::Source::Bytes(sealed_file(2, page as usize))).unwrap());
    let data = a.free_range(2 * page).unwrap() - 0x10000;
    a.add(data, data + 2 * page, PROT_READ | PROT_WRITE);
    a.back(data, data + 2 * page, object, 0);
    assert!(a.write(&mut k, &mut p, data + page, &7u32.to_le_bytes()));
    assert_eq!(word_at(&mut a, data + page), 7);
    a.discard(data, data + 2 * page);
    assert_eq!(word_at(&mut a, data + page), 1);
    // A memfd mapped shared keeps its page.
    let shm = memory::Shm::new().unwrap();
    shm.resize(page).unwrap();
    let at = a.free_range(page).unwrap() - 0x20000;
    a.add(at, at + page, PROT_READ | PROT_WRITE);
    a.map_shm(at, &shm, 0, 1).unwrap();
    assert!(a.write(&mut k, &mut p, at, b"kept"));
    a.discard(at, at + page);
    assert_eq!(shm.read(0, 4), b"kept");
    assert!(a.holds(at));
}

/// One library of a Ladybird bundle as musl's loader maps it: the span
/// read-only, then its code read-execute (ADD_CODE) and its data read-write
/// over it, each backed by the file from its own offset. Some pages of each
/// part are touched (code run, constants read, data written), so the page
/// cache ends up partly filled, as on the phone.
fn map_library(s: &mut Space, object: &Rc<memory::FileObj>, touch: u64) -> (u64, u64) {
    let (mut k, mut p) = (Kernel::new(), ());
    let w = memory::WINDOW;
    let page = object.page;
    let len = object.pages * page;
    let base = s.free_range(len + w).expect("room for a library");
    s.add(base, base + len, PROT_READ);
    s.back(base, base + len, object.clone(), 0);
    // [0, 2w) constants, [2w, len - 2w) code, [len - 2w, len) data.
    let (code, data) = (base + 2 * w, base + len - 2 * w);
    s.remove(&mut k, &mut p, code, data);
    s.add_code(code, data).expect("code mapped");
    s.back(code, data, object.clone(), 2 * w / page);
    s.remove(&mut k, &mut p, data, base + len);
    s.add(data, base + len, PROT_READ | PROT_WRITE);
    s.back(data, base + len, object.clone(), (len - 2 * w) / page);
    for n in 0..touch {
        let at = code + (n * 3 * page) % (data - code);
        assert!(s.fault(&mut k, &mut p, at, Access::Exec), "code at {at:#x}");
    }
    assert_eq!(word_at(s, base + page), 1);
    assert!(s.write(&mut k, &mut p, data + 8, b"relocated"));
    (base, len)
}

/// A process of the family: `parent` forks into slot `j` (memfd mappings
/// and file mappings shared with the child), and the child execs a new
/// program in place (the old space retired, a new one joined to its family).
fn spawn(parent: &Space, j: usize, tag: &str) -> Space {
    let (mut k, mut p) = (Kernel::new(), ());
    let mut child = Space::new(&mut k, j as u32).expect("a slot for the child");
    parent.fork_into(&mut child, &mut k, &mut p).expect("fork");
    // execve (syscall.rs `retire`): DESTROY, DROP, then the new image in the same slot.
    child.destroy(&mut k, &mut p);
    memory::drop_slot(j);
    drop(child);
    let s = started(j, tag);
    assert_eq!(ask(proto::JOIN, j, j as u32, &[]).op, 0);
    s
}

/// mod.rs `reap`: DROP (the slot's kernel memory and pages), then DESTROY of
/// the now empty slot, then the runtime's copy goes with its file mappings
/// (the last mapping of a file object frees it: SHM_FREE).
fn reap(mut s: Space) {
    let (mut k, mut p) = (Kernel::new(), ());
    memory::drop_slot(s.index);
    s.destroy(&mut k, &mut p);
    drop(s);
}

/// The same files' objects as syscall.rs `file_object` finds them: the one a
/// running process maps, else a new one.
fn file_object(running: &[&Space], key: &str, bytes: &'static [u8]) -> Rc<memory::FileObj> {
    for s in running {
        if let Some(f) = s.files.iter().find(|f| f.object.key == key) {
            return f.object.clone();
        }
    }
    Rc::new(memory::FileObj::new(key.into(), bytes.len() as u64, memory::Source::Bytes(bytes)).unwrap())
}

/// The Moto's Ladybird restart, which reset the phone (the process manager
/// faulted): the browser and its helpers (net, gpu, render x2) map the same
/// bundle libraries from the page cache and share memfd memory; a probe maps
/// them and exits; the browser is reaped with every helper in a row; a new
/// browser makes fresh objects for the same files and does it all again,
/// once with the old helpers still running. Every page and slot comes back,
/// and nothing in the process manager panics on the way.
#[test]
fn a_bundle_family_restarted_maps_its_libraries_again_and_gives_everything_back() {
    let pages = PAGES;
    kernel::reset();
    *procmgr::ledger() = frames::Frames::new(0, u32::MAX);
    let server = Server::new(Kernel::new(), Pool::with_pages(pages), (501..509).collect(), pages);
    let phone = Rc::new(RefCell::new(Phone { server, window: vec![0; proto::WINDOW], status: vec![0; proto::ST_WORDS] }));
    {
        let mut p = phone.borrow_mut();
        let Phone { server, status, .. } = &mut *p;
        server.status(status);
    }
    memory::host::set(Box::new(Wire(phone.clone())));
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let w = memory::WINDOW;
    // Five libraries of 8 to 16 windows (liblagom-*.so), one file each.
    let libs: Vec<(String, &'static [u8])> =
        (0..5u64).map(|n| (format!("/apps/ladybird-web/lib/liblagom-{n}.so\0bundle"), sealed_file(((8 + 2 * n) * w / page) as usize, page as usize))).collect();
    let free = phone.borrow().server.pool.available();
    let frames_left = || kernel::sys::HW.with(|h| h.borrow().frames.len());
    let caps = frames_left();
    let (mut k, mut p) = (Kernel::new(), ());
    let mut old_helpers: Vec<Space> = Vec::new();
    for round in 0..3 {
        // The browser: every library, and a memfd it shares with its helpers.
        let mut browser = started(0, "ladybird");
        {
            let running: Vec<&Space> = old_helpers.iter().collect();
            let objects: Vec<_> = libs.iter().map(|(key, b)| file_object(&running, key, b)).collect();
            for o in &objects {
                map_library(&mut browser, o, 6);
            }
        }
        let shm = memory::Shm::new().unwrap();
        shm.resize(4 * page).unwrap();
        let at = browser.free_range(4 * page).unwrap();
        browser.add(at, at + 4 * page, PROT_READ | PROT_WRITE);
        browser.map_shm(at, &shm, 0, 4).unwrap();
        assert!(browser.write(&mut k, &mut p, at + page, b"bitmap"));
        // Helpers: forked and exec'd, each maps the libraries again (the same
        // objects) and the memfd, touching other pages too.
        let mut helpers: Vec<Space> = Vec::new();
        for (n, tag) in ["ladybird-net", "ladybird-gpu", "ladybird-render", "ladybird-render"].iter().enumerate() {
            // Slots 1-4; 5 and 6 while the old helpers hold 1-4 (fewer of them then).
            let j = if round == 2 { 5 + n } else { 1 + n };
            if j > 6 {
                break;
            }
            let mut h = spawn(&browser, j, tag);
            let running: Vec<&Space> = core::iter::once(&browser).chain(helpers.iter()).chain(old_helpers.iter()).collect();
            let objects: Vec<_> = libs.iter().map(|(key, b)| file_object(&running, key, b)).collect();
            for (i, o) in objects.iter().enumerate() {
                map_library(&mut h, o, 4 + i as u64 + n as u64);
            }
            let hat = h.free_range(4 * page).unwrap();
            h.add(hat, hat + 4 * page, PROT_READ | PROT_WRITE);
            h.map_shm(hat, &shm, 0, 4).unwrap();
            let mut got = [0u8; 6];
            assert!(h.read(&mut k, &mut p, hat + page, &mut got));
            assert_eq!(&got, b"bitmap");
            helpers.push(h);
        }
        // The probe: a short-lived process that maps many libraries and exits.
        let mut probe = spawn(&helpers[0], 7, "ladybird-probe");
        {
            let running: Vec<&Space> = core::iter::once(&browser).chain(helpers.iter()).chain(old_helpers.iter()).collect();
            let objects: Vec<_> = libs.iter().map(|(key, b)| file_object(&running, key, b)).collect();
            for o in &objects {
                map_library(&mut probe, o, 12);
            }
        }
        reap(probe);
        // The browser's pages, and its helpers', are intact after the probe went.
        let mut got = [0u8; 6];
        let lib0 = helpers[0].files[0].start;
        assert!(helpers[0].read(&mut k, &mut p, lib0 + page, &mut got[..4]));
        assert_eq!(u32::from_le_bytes(got[..4].try_into().unwrap()), 1);
        drop(shm);
        if round == 1 {
            // Restarted while the helpers live on (frozen): the browser alone goes.
            reap(browser);
            old_helpers = helpers;
            continue;
        }
        // The restart: the browser, then every helper, in a row (exit 137).
        reap(browser);
        for h in helpers {
            reap(h);
        }
        for h in old_helpers.drain(..) {
            reap(h);
        }
        let ledger = procmgr::ledger();
        assert_eq!((ledger.shared, ledger.sealed), (0, 0), "round {round}: shared pages left behind");
        assert_eq!(phone.borrow().server.pool.available(), free, "round {round}: pages left out of the pool");
        assert_eq!(frames_left(), caps, "round {round}: page capabilities left behind");
    }
}


/// The process manager's heap at its margin (system/procmgr/sys.rs
/// `heap_low`): a fault of a library page, a new object, region or space is
/// refused (the app is closed as out of memory) instead of an allocation
/// failing, which is a fault of the process manager and resets the phone;
/// and an app still ends, giving everything back, with nothing allocated.
#[test]
fn at_the_heaps_margin_new_mappings_are_refused_and_apps_still_end() {
    let phone = manager(PAGES);
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let free = phone.borrow().server.pool.available();
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let n = 32u64;
    let object = Rc::new(memory::FileObj::new("/lib/libz.so\0image".into(), n * page, memory::Source::Bytes(sealed_file(n as usize, page as usize))).unwrap());
    let at = a.free_range(n * page).unwrap();
    a.add(at, at + n * page, PROT_READ);
    a.back(at, at + n * page, object.clone(), 0);
    assert!(a.fault(&mut k, &mut p, at, Access::Read));
    let heap = a.free_range(4 * page).unwrap() - 0x10000;
    a.add(heap, heap + 4 * page, PROT_READ | PROT_WRITE);
    let shm = memory::Shm::new().unwrap();
    shm.resize(page).unwrap();
    kernel::sys::set_heap_low(true);
    // No page record more: a file page, an anonymous page, a memfd page.
    assert!(!a.fault(&mut k, &mut p, at + (n - 1) * page, Access::Read), "a page record added at the margin");
    assert!(!a.holds(at + (n - 1) * page));
    assert!(!a.fault(&mut k, &mut p, heap, Access::Write));
    let shared = a.free_range(page).unwrap() - 0x20000;
    assert_eq!(ask(proto::ADD, 0, PROT_READ | PROT_WRITE, &[shared, shared + page]).op as i32, proto::ENOMEM);
    // Nothing new that allocates.
    assert_eq!(ask(proto::NEW, 1, 0, &[]).op as i32, proto::ENOMEM);
    assert_eq!(ask(proto::FILE_NEW, 0, 0, &[4]).op as i32, proto::ENOMEM);
    assert_eq!(ask(proto::SHM_NEW, 0, 0, &[]).op as i32, proto::ENOMEM);
    assert_eq!(memory::FileObj::new("/lib/libw.so\0image".into(), page, memory::Source::Bytes(sealed_file(1, page as usize))).err(), Some(proto::ENOMEM));
    // What was mapped still works, and the app ends with everything back.
    assert_eq!(word_at(&mut a, at), 0);
    drop(shm);
    memory::drop_slot(0);
    a.destroy(&mut k, &mut p);
    drop(a);
    drop(object);
    assert_eq!((procmgr::ledger().shared, procmgr::ledger().sealed), (0, 0));
    assert_eq!(phone.borrow().server.pool.available(), free);
    kernel::sys::set_heap_low(false);
    let b = started(1, "b");
    drop(b);
}

/// What one mapping costs the process manager's heap is within what its
/// heap is sized for (pages.rs `MAPPING_BYTES`, `manager_heap_bytes`): a
/// space's page records, as procmgr.rs keeps them (a BTreeMap of 12-byte
/// records by page number), filled in fault order and in any order.
#[test]
fn a_page_record_costs_the_process_manager_no_more_than_its_heap_is_sized_for() {
    #[derive(Clone, Copy)]
    struct Record(#[allow(dead_code)] [u32; 3]);
    let budget = pages::MAPPING_BYTES - 4;
    let n = 50_000u64;
    let mut x = 7u64;
    for order in ["in a row", "scattered"] {
        let before = crate::heapcount::live();
        let mut pages = std::collections::BTreeMap::new();
        for i in 0..n {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            pages.insert(if order == "in a row" { i } else { x >> 16 }, Record([0; 3]));
        }
        let each = (crate::heapcount::live() - before) / n as usize;
        assert!(each <= budget, "{order}: a page record costs {each} bytes, the heap is sized for {budget}");
        drop(pages);
    }
    // The 64-bit handset's heap holds every mapping its CSpace has slots for.
    let moto64 = pages::manager_heap_bytes(20, (2usize << 30) >> 12);
    assert!(moto64 <= 40 << 20 && moto64 > 8 << 20, "{moto64}");
}

// ---- the page cache kept across launches, and fills off the loop (memory.rs pagein.rs) ----

use crate::open::fs::BundleBacking;
use crate::open::memory::pagein::{self, Sectors, Waiter};
use crate::open::memory::Source;

/// The installed apps' extent as pagein.rs reaches it (data.rs `app_send`,
/// `app_take`; the file bridge on AArch64): Storage reads a request while
/// the loop goes on, here until the test lets it answer (`held`).
#[derive(Default)]
struct Extent {
    bytes: Vec<u8>,
    held: bool,
    asked: Option<(u32, u32)>,
    /// Requests sent (off the loop) and reads waited for (in the loop).
    sends: u32,
    reads: u32,
    fail_next: bool,
}
impl Extent {
    fn sectors(&self, first: u32, count: u32) -> Vec<u8> {
        let (a, n) = (first as usize * 512, count as usize * 512);
        let mut out = vec![0u8; n];
        let have = self.bytes.len().saturating_sub(a).min(n);
        out[..have].copy_from_slice(&self.bytes[a..a + have]);
        out
    }
}
struct Disk(Rc<RefCell<Extent>>);
impl Sectors for Disk {
    fn read(&mut self, first: u32, count: u32, out: &mut Vec<u8>) -> bool {
        let mut e = self.0.borrow_mut();
        e.reads += 1;
        out.extend_from_slice(&e.sectors(first, count));
        true
    }
    fn send(&mut self, first: u32, count: u32) -> bool {
        let mut e = self.0.borrow_mut();
        if e.asked.is_some() {
            return false; // one request with Storage at a time
        }
        e.asked = Some((first, count));
        e.sends += 1;
        true
    }
    fn take(&mut self, out: &mut Vec<u8>) -> Option<bool> {
        let mut e = self.0.borrow_mut();
        let Some((first, count)) = e.asked else { return Some(false) };
        if e.held {
            return None;
        }
        e.asked = None;
        if std::mem::take(&mut e.fail_next) {
            return Some(false);
        }
        *out = e.sectors(first, count);
        Some(true)
    }
}

/// A sealed bundle's file of `n_pages` pages (page k's words say k) at a
/// page-aligned offset of a bundle at sector 8, on an extent the test holds.
fn bundle_file(n_pages: usize) -> (Rc<RefCell<Extent>>, BundleBacking) {
    let page = 1usize << kernel::sys::PAGE_BITS;
    let b = BundleBacking { first_sector: 8, offset: page as u32, len: (n_pages * page) as u32, mode: 0o644 };
    let at = 8 * 512 + page;
    let mut bytes = vec![0u8; at];
    bytes.extend_from_slice(sealed_file(n_pages, page));
    let e = Rc::new(RefCell::new(Extent { bytes, ..Extent::default() }));
    pagein::host::set(Box::new(Disk(e.clone())));
    (e, b)
}
fn key(path: &str, b: &BundleBacking) -> String {
    format!("{}\0bundle {} {} {}", path, b.first_sector, b.offset, b.len)
}
/// `len` bytes of addresses in `s`, read-only, backed by `object` from its first page.
fn map_file(s: &mut Space, object: &Rc<memory::FileObj>, len: u64) -> u64 {
    let at = s.free_range(len + 0x10000).unwrap();
    s.add(at, at + len, PROT_READ);
    s.back(at, at + len, object.clone(), 0);
    at
}

/// The first touch of a bundle page waits for nothing in the loop: the
/// thread waits (mod.rs Wait::Page), Storage reads its window while other
/// faults are served, a fault on a page whose fill is under way joins it,
/// and once it lands the waiting threads fault again and are served from
/// the filled pages, nothing read again.
#[test]
fn a_bundle_page_is_read_while_the_loop_serves_and_faults_on_it_join_the_one_fill() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let mut b = started(1, "b");
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let cluster = (proto::WINDOW as u64 / page).max(1);
    let n_pages = 3 * cluster;
    let (disk, backing) = bundle_file(n_pages as usize);
    let object = pagein::object(key("/apps/web/lib/liblagom-web.so", &backing), u64::from(backing.len), Source::Bundle(backing)).unwrap();
    let len = n_pages * page;
    let (at_a, at_b) = (map_file(&mut a, &object, len), map_file(&mut b, &object, len));
    let (wa, wb) = (Waiter { app: 0, pid: 10, slot: 0 }, Waiter { app: 1, pid: 11, slot: 2 });
    // App a's thread touches a page: it waits; one request goes to Storage.
    let first = (cluster - 1).min(1);
    disk.borrow_mut().held = true;
    assert_eq!(a.fault_or_wait(at_a + first * page + 8, Access::Read, Some(wa)), None, "the fault waited in the loop");
    assert_eq!((disk.borrow().sends, disk.borrow().reads), (1, 0));
    assert_eq!(procmgr::ledger().sealed, 0);
    // App b's thread touches a page of the same window: it joins that fill.
    let last = cluster - 1;
    assert_eq!(b.fault_or_wait(at_b + last * page, Access::Read, Some(wb)), None);
    assert_eq!(disk.borrow().sends, 1, "a second request for the same pages");
    // Another window's page: queued behind the first (one request at a time).
    let wa2 = Waiter { app: 0, pid: 10, slot: 1 };
    assert_eq!(a.fault_or_wait(at_a + cluster * page, Access::Read, Some(wa2)), None);
    assert!(pagein::busy());
    // Meanwhile the loop serves everything else: anonymous memory, /lib, calls.
    let anon = a.free_range(0x10000).unwrap();
    a.add(anon, anon + 0x10000, PROT_READ | PROT_WRITE);
    assert_eq!(a.fault_or_wait(anon, Access::Write, Some(wa)), Some(true));
    let lib = Rc::new(memory::FileObj::new("/lib/libc.so\0image".into(), 2 * page, Source::Bytes(sealed_file(2, page as usize))).unwrap());
    let at_lib = map_file(&mut b, &lib, 2 * page);
    assert_eq!(b.fault_or_wait(at_lib + page, Access::Read, Some(wb)), Some(true), "a /lib page is in memory: served at once");
    assert!(pagein::poll().is_empty(), "nothing landed yet");
    // Storage answers: both windows land in one pass (this one answers at
    // once once let go), and every thread that waited is named.
    disk.borrow_mut().held = false;
    let woken = pagein::poll();
    assert_eq!(woken.len(), 3, "{woken:?}");
    assert!(woken.contains(&wa) && woken.contains(&wb) && woken.contains(&wa2));
    assert!(!pagein::busy());
    assert_eq!(u64::from(procmgr::ledger().sealed), 2 * cluster + lib.filled_pages(), "two windows of the bundle file and /lib's");
    // They fault again: served from the filled pages, nothing read.
    assert_eq!(a.fault_or_wait(at_a + first * page + 8, Access::Read, Some(wa)), Some(true));
    assert_eq!(b.fault_or_wait(at_b + last * page, Access::Read, Some(wb)), Some(true));
    assert_eq!(a.fault_or_wait(at_a + cluster * page, Access::Read, Some(wa2)), Some(true));
    assert_eq!(word_at(&mut a, at_a + first * page), first as u32);
    assert_eq!(word_at(&mut b, at_b + last * page), last as u32);
    assert_eq!(word_at(&mut a, at_a + cluster * page), cluster as u32);
    assert_eq!((disk.borrow().sends, disk.borrow().reads), (2, 0), "a page was read twice, or in the loop");
    assert_eq!(rights(&phone, 0, at_a + first * page), Some((false, false)));
    // A system call's copy of a page no app touched yet reads it at once (memory.rs `populate`).
    assert_eq!(word_at(&mut b, at_b + (n_pages - 1) * page), (n_pages - 1) as u32);
    assert_eq!(disk.borrow().reads, 1);
}

/// An app that exits while its fill is with Storage: the fill lands into
/// the object as usual, its waiter is named and passed over (mod.rs
/// `page_ins`: no app with that pid), and the pages are kept for the next
/// launch, which maps them without a read.
#[test]
fn an_app_that_exits_while_its_fill_is_with_storage_leaves_nothing_wrong() {
    let phone = manager(PAGES);
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let cluster = (proto::WINDOW as u64 / page).max(1);
    let (disk, backing) = bundle_file(2 * cluster as usize);
    let name = key("/apps/web/lib/liblagom-web.so", &backing);
    let object = pagein::object(name.clone(), u64::from(backing.len), Source::Bundle(backing)).unwrap();
    let id = object.id;
    let at = map_file(&mut a, &object, 2 * cluster * page);
    drop(object);
    disk.borrow_mut().held = true;
    let w = Waiter { app: 0, pid: 20, slot: 0 };
    assert_eq!(a.fault_or_wait(at, Access::Read, Some(w)), None);
    // The app ends (mod.rs `reap`): its space, then its slot.
    a.destroy(&mut k, &mut p);
    memory::drop_slot(0);
    drop(a);
    assert_eq!(pagein::kept().1, 0, "the fill under way holds the object");
    disk.borrow_mut().held = false;
    assert_eq!(pagein::poll(), vec![w]);
    assert_eq!(u64::from(procmgr::ledger().sealed), cluster, "the window landed into the object");
    let (objects, idle, pages) = pagein::kept();
    assert_eq!((objects, idle, pages), (1, 1, cluster), "the pages are kept for the next launch");
    // The next launch maps the same object and its pages, reading nothing.
    let mut again = started(0, "a");
    let object = pagein::object(name, u64::from(backing.len), Source::Bundle(backing)).unwrap();
    assert_eq!(object.id, id);
    let at = map_file(&mut again, &object, 2 * cluster * page);
    let w = Waiter { app: 0, pid: 21, slot: 0 };
    assert_eq!(again.fault_or_wait(at + page / 2, Access::Read, Some(w)), Some(true));
    assert_eq!(word_at(&mut again, at), 0);
    assert_eq!((disk.borrow().sends, disk.borrow().reads), (1, 0));
    let _ = phone;
}

/// A fill that fails (Storage's read, or the process manager's page cache
/// full) wakes its threads, and their next fault reads the page at once and
/// falls back as before (a page of the app's own when the cache cannot take it).
#[test]
fn a_failed_fill_is_read_at_once_when_the_thread_faults_again() {
    let _phone = manager(PAGES);
    let mut a = started(0, "a");
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let cluster = (proto::WINDOW as u64 / page).max(1);
    let (disk, backing) = bundle_file(cluster as usize);
    let object = pagein::object(key("/apps/web/bin/ladybird", &backing), u64::from(backing.len), Source::Bundle(backing)).unwrap();
    let at = map_file(&mut a, &object, cluster * page);
    disk.borrow_mut().fail_next = true;
    let w = Waiter { app: 0, pid: 30, slot: 0 };
    assert_eq!(a.fault_or_wait(at, Access::Read, Some(w)), None);
    assert_eq!(pagein::poll(), vec![w]);
    assert_eq!(procmgr::ledger().sealed, 0);
    // Faulting again: read in the loop this once, as before, and served.
    assert_eq!(a.fault_or_wait(at, Access::Read, Some(w)), Some(true));
    assert_eq!(word_at(&mut a, at), 0);
    assert_eq!(disk.borrow().reads, 1);
    // A request that cannot be made fails its job at once, the same way.
    let other = pagein::object(key("/apps/web/lib/libz.so", &backing), u64::from(backing.len), Source::Bundle(backing)).unwrap();
    let at2 = map_file(&mut a, &other, cluster * page);
    disk.borrow_mut().asked = Some((0, 1)); // Storage busy with something else
    disk.borrow_mut().held = true;
    assert_eq!(a.fault_or_wait(at2, Access::Read, Some(w)), None);
    assert_eq!(pagein::poll(), vec![w]);
    disk.borrow_mut().asked = None;
    assert_eq!(a.fault_or_wait(at2, Access::Read, Some(w)), Some(true));
    assert_eq!(disk.borrow().reads, 2);
}

/// Objects no app maps are kept, least recently used let go first past
/// their bound; the process manager's page cache at its own bound lets
/// them go for a new page; memory running short lets them all go.
#[test]
fn sealed_files_are_kept_across_launches_within_a_bound_and_let_go_when_memory_is_short() {
    let phone = manager(PAGES);
    let free = phone.borrow().server.pool.available();
    let mut a = started(0, "a");
    let (mut k, mut p) = (Kernel::new(), ());
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let cluster = (proto::WINDOW as u64 / page).max(1);
    let file = |name: &str| {
        let bytes = sealed_file(cluster as usize, page as usize);
        pagein::object(format!("/lib/{name}\0image {}", bytes.len()), bytes.len() as u64, Source::Bytes(bytes)).unwrap()
    };
    // Run an app that maps a file, touch it, end the mapping.
    let run = |a: &mut Space, o: Rc<memory::FileObj>| {
        let (mut k, mut p) = (Kernel::new(), ());
        let at = map_file(a, &o, cluster * page);
        assert!(a.fault(&mut k, &mut p, at, Access::Read));
        a.remove(&mut k, &mut p, at, at + cluster * page);
        o.id
    };
    pagein::set_limit(cluster + cluster / 2);
    let x = run(&mut a, file("libx.so"));
    assert_eq!(pagein::kept(), (1, 1, cluster), "kept after its last mapping");
    assert_eq!(u64::from(procmgr::ledger().sealed), cluster);
    assert_eq!(file("libx.so").id, x, "a later launch finds the same object");
    // A second file: past the bound, the least recently used goes.
    let y = run(&mut a, file("liby.so"));
    pagein::trim();
    assert_eq!(pagein::kept(), (1, 1, cluster));
    assert_eq!(file("liby.so").id, y);
    assert_ne!(file("libx.so").id, x, "the older one was let go");
    assert_eq!(u64::from(procmgr::ledger().sealed), cluster, "its pages went back");
    // The process manager's page cache full: a fill lets idle objects go first.
    pagein::release_all();
    pagein::set_limit(u64::MAX);
    let y = run(&mut a, file("liby.so"));
    phone.borrow_mut().server.file_cap = (cluster + cluster / 2) as u32;
    let z = file("libz.so");
    let at = map_file(&mut a, &z, cluster * page);
    assert!(a.fault(&mut k, &mut p, at, Access::Read));
    assert_eq!(word_at(&mut a, at + (cluster - 1) * page), (cluster - 1) as u32);
    assert_eq!(z.filled_pages(), cluster, "the cache's bound took the new pages");
    assert_ne!(file("liby.so").id, y, "an idle object stayed while a fill was refused");
    a.remove(&mut k, &mut p, at, at + cluster * page);
    drop(z);
    // Memory short (mod.rs pressure, a fault out of pages): every idle one goes.
    assert!(pagein::release_all() > 0);
    assert_eq!(pagein::kept().1, 0);
    assert_eq!((procmgr::ledger().sealed, procmgr::ledger().shared), (0, 0));
    a.destroy(&mut k, &mut p);
    memory::drop_slot(0);
    drop(a);
    assert_eq!(phone.borrow().server.pool.available(), free, "pages lost");
}

/// A bundle installed over (or removed) forgets the objects of its files
/// (appstore.rs mounts through pagein::forget): a launch after it makes a
/// new object and reads the new bytes, never the old pages. An app still
/// mapping the old object keeps it until it lets go.
#[test]
fn a_bundle_installed_over_is_never_mapped_from_the_pages_kept_for_the_old_one() {
    let _phone = manager(PAGES);
    let mut a = started(0, "a");
    let mut b = started(1, "b");
    let (mut k, mut p) = (Kernel::new(), ());
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let cluster = (proto::WINDOW as u64 / page).max(1);
    let (disk, backing) = bundle_file(cluster as usize);
    let name = key("/apps/web/lib/libweb.so", &backing);
    let old = pagein::object(name.clone(), u64::from(backing.len), Source::Bundle(backing)).unwrap();
    let at = map_file(&mut a, &old, cluster * page);
    assert_eq!(word_at(&mut a, at), 0);
    let lib = pagein::object("/lib/libc.so\0image 1".into(), 1, Source::Bytes(&[7])).unwrap();
    drop(lib);
    // The same sectors now hold another build of the bundle (an install over it).
    let base = 8 * 512 + page as usize;
    disk.borrow_mut().bytes[base..base + 4].copy_from_slice(&0xbeefu32.to_le_bytes());
    pagein::forget("/apps/web/");
    assert_eq!(pagein::kept().0, 1, "only /lib's object is left");
    let new = pagein::object(name, u64::from(backing.len), Source::Bundle(backing)).unwrap();
    assert_ne!(new.id, old.id);
    let at_b = map_file(&mut b, &new, cluster * page);
    assert_eq!(word_at(&mut b, at_b), 0xbeef, "the old pages were mapped for the new bundle");
    assert_eq!(word_at(&mut a, at), 0, "the running app keeps what it mapped");
    drop((old, new));
    a.remove(&mut k, &mut p, at, at + cluster * page);
    b.remove(&mut k, &mut p, at_b, at_b + cluster * page);
    assert_eq!(pagein::kept(), (2, 2, cluster), "/lib's and the new bundle's are kept, the old one is gone");
}

/// The background check of a large bundle (appstore.rs `verify_next`)
/// reads through the same queue, after any fill, and never while a fill
/// waits for Storage.
#[test]
fn the_bundle_check_reads_behind_the_fills() {
    let _phone = manager(PAGES);
    let mut a = started(0, "a");
    let page = 1u64 << kernel::sys::PAGE_BITS;
    let cluster = (proto::WINDOW as u64 / page).max(1);
    let (disk, backing) = bundle_file(cluster as usize);
    let object = pagein::object(key("/apps/web/lib/libweb.so", &backing), u64::from(backing.len), Source::Bundle(backing)).unwrap();
    let at = map_file(&mut a, &object, cluster * page);
    disk.borrow_mut().held = true;
    let w = Waiter { app: 0, pid: 40, slot: 0 };
    assert_eq!(a.fault_or_wait(at, Access::Read, Some(w)), None);
    assert!(pagein::raw_send(0, 4));
    assert!(!pagein::raw_send(0, 4), "one window of the check at a time");
    assert_eq!(disk.borrow().asked, Some((8 + (page / 512) as u32, (cluster * page / 512) as u32)), "the fill goes first");
    disk.borrow_mut().held = false;
    assert_eq!(pagein::poll(), vec![w]);
    let got = pagein::raw_take().expect("the check's window landed after the fill");
    assert_eq!(got.unwrap(), disk.borrow().sectors(0, 4));
    assert!(!pagein::raw_busy() && !pagein::busy());
    assert_eq!(disk.borrow().sends, 2);
}
