//! VioletOS host integration tests: the shipped component sources, built for
//! this machine and joined by in-memory fakes of the kernel and hardware
//! edges (kernel/). See README.md beside this file.
//!
//!     tests/integration/run.sh           build and run (make test-integration)
#![allow(dead_code, unused_imports, unused_macros, static_mut_refs)]
extern crate alloc;

/// The Open Runtime's `log!` (runtime/open/mod.rs writes its log page): the
/// same lines, kept per machine for the tests to read.
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {{
        $crate::kernel::serial::write(format!($($arg)*));
    }};
}

#[path = "../../runtime/protocol.rs"]
pub mod protocol;
#[path = "../../services/storage/tests/testdisk.rs"]
pub mod testdisk;
#[path = "../../services/storage/blockdev.rs"]
pub mod blockdev;
/// Storage's crate-level modules, as storage.rs's crate has them: the
/// checksum, where the data volume lies, and its own stand-in disk driver.
#[path = "../../services/storage/journal.rs"]
pub mod journal;
#[path = "../../services/storage/extent.rs"]
pub mod extent;
#[path = "../../services/storage/tests/block.rs"]
pub mod block;

pub mod storage;
/// Power's policy: wake locks and the thermal and frequency governors.
#[path = "../../services/power/policy.rs"]
pub mod power;
/// Power's suspend to RAM decisions (the handset's sleeps).
#[path = "../../services/power/suspend.rs"]
pub mod suspend;
/// The supervisor's check of full-system update manifests.
#[path = "../../system/package-manager/ota.rs"]
pub mod ota;
/// system/package-manager/verify.rs built as the image builds it (not as a
/// test), so its C entry `ota_verify` is linked here (run.sh builds it with
/// VIOLET_SYSTEM_VERSION=4).
extern crate violet_verify;

/// The air around the phone's Bluetooth controller: a fake controller and remote hosts.
pub mod bluetooth;
/// Classic Bluetooth profiles (host-tested only; not in the image).
#[path = "../../services/bluetooth/classic/mod.rs"]
pub mod classic;
pub mod display;
/// The supervisor's M4U table for the display engine (scenarios/swap.rs).
#[path = "../../system/supervisor/m4u.rs"]
pub mod m4u;
pub mod kernel;
/// The network bridge (component 28) and the Open Runtime's side of it.
pub mod netbridge;
/// The Bluetooth service (component 23) and the Open Runtime's side of it.
pub mod btservice;
/// The file bridge (component 29) and the Open Runtime's side of it.
pub mod filebridge;
pub mod open;
/// Radio's handset Wi-Fi station (targets/moto-g-pure) and a software access point.
pub mod radio;
pub mod world;

mod scenarios;
#[path = "../../runtime/open/app_api.rs"]
mod app_api;

/// What each test thread has allocated, counted as the phone's heap
/// (runtime/open/heap.rs) costs it: the size rounded to 8 and a two-word
/// header, and a reallocation holding old and new at once (heap.rs has no
/// realloc of its own). Each test is its own thread, so a test can measure
/// what a component it drives would take of its heap (scenarios/netbridge.rs).
pub mod heapcount {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    std::thread_local! {
        static LIVE: Cell<usize> = const { Cell::new(0) };
        static PEAK: Cell<usize> = const { Cell::new(0) };
    }
    fn cost(size: usize) -> usize {
        ((size.max(1) + 7) & !7) + 16
    }
    fn add(n: usize, transient: usize) {
        let _ = LIVE.try_with(|l| {
            l.set(l.get() + n);
            let _ = PEAK.try_with(|p| p.set(p.get().max(l.get() + transient)));
        });
    }
    fn sub(n: usize) {
        let _ = LIVE.try_with(|l| l.set(l.get().saturating_sub(n)));
    }
    pub struct Counting;
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let p = System.alloc(l);
            if !p.is_null() {
                add(cost(l.size()), 0);
            }
            p
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            let p = System.alloc_zeroed(l);
            if !p.is_null() {
                add(cost(l.size()), 0);
            }
            p
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            sub(cost(l.size()));
            System.dealloc(p, l)
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
            let q = System.realloc(p, l, new);
            if !q.is_null() {
                sub(cost(l.size()));
                add(cost(new), cost(l.size()));
            }
            q
        }
    }
    /// Start counting this thread afresh.
    pub fn reset() {
        LIVE.with(|l| l.set(0));
        PEAK.with(|p| p.set(0));
    }
    /// Bytes this thread holds now, and the most it held at once.
    pub fn live() -> usize {
        LIVE.with(|l| l.get())
    }
    pub fn peak() -> usize {
        PEAK.with(|p| p.get())
    }
}
#[global_allocator]
static COUNTING: heapcount::Counting = heapcount::Counting;
#[path = "../../targets/moto-g-play-2024/storage_layout.rs"]
mod fogona_layout;
