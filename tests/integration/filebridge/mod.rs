//! The file bridge (component 29, services/files) and the Open Runtime's
//! side of it (runtime/open/vfs.rs routing paths, datalink.rs asking), both
//! shipped and unchanged, joined by an in-memory link, over the shipped
//! Storage on a test disk (crate::storage). The runtime side here is its
//! file layer alone: `Runtime` below has only what vfs.rs `who` reads.
pub use crate::protocol::Message;

/// The bridge's process (services/files/process.rs's modules).
pub mod bridge;

#[path = "../../../runtime/open/vma.rs"]
pub mod vma;
#[path = "../../../runtime/open/fs.rs"]
pub mod fs;
#[path = "../../../runtime/open/fileops.rs"]
pub mod fileops;
/// runtime/open/mod.rs's `data` on AArch64.
#[path = "../../../runtime/open/datalink.rs"]
pub mod data;
#[path = "../../../runtime/open/mapsync.rs"]
pub mod mapsync;
#[path = "../../../runtime/open/twin.rs"]
pub mod twin;
#[path = "../../../runtime/open/vfs.rs"]
pub mod vfs;
pub use vfs::{Files, Who};
pub mod syscall {
    pub const ENOENT: i32 = -2;
    pub const EEXIST: i32 = -17;
    pub const ENOTDIR: i32 = -20;
    pub const EISDIR: i32 = -21;
    pub const ENOTEMPTY: i32 = -39;
}

/// What vfs.rs `who` reads of an app: its owner, and the manifest it runs
/// under (policy.rs `Profile`: the origin, as common.rs numbers it, and the text).
pub struct App {
    pub owner: String,
    pub origin: u8,
    pub manifest: String,
}
pub struct Profile {
    pub origin: u8,
    text: String,
}
impl Profile {
    pub fn text(&self) -> &str {
        &self.text
    }
}
pub struct Runtime {
    pub fs: Files,
    pub apps: Vec<Option<App>>,
}
impl Runtime {
    pub fn profile(&self, i: usize) -> Profile {
        let a = self.apps[i].as_ref().unwrap();
        Profile { origin: a.origin, text: a.manifest.clone() }
    }
}

use std::cell::RefCell;
use std::rc::Rc;

pub struct Bridge {
    pub server: bridge::server::Server,
    pub window: Vec<u8>,
    /// The next request faults the bridge: as the supervisor and
    /// services/files/process.rs do then, the request gets EIO, the
    /// write-back and the heap start afresh, /data unloaded.
    pub fault_next: bool,
    /// Requests the bridge was sent, by op.
    pub seen: Vec<u32>,
}
struct Wire(Rc<RefCell<Bridge>>);
impl data::Link for Wire {
    fn call(&mut self, m: Message) -> Message {
        let mut b = self.0.borrow_mut();
        b.seen.push(m.op);
        if std::mem::take(&mut b.fault_next) {
            let starts = b.server.starts + 1;
            bridge::data::after_fault();
            b.server = bridge::server::Server::new(starts);
            return bridge::server::after_fault(starts);
        }
        let Bridge { server, window, .. } = &mut *b;
        server.handle(&m, window)
    }
    fn window(&mut self) -> &mut [u8] {
        // One copy at a time, as on the phone.
        let b = unsafe { &mut *self.0.as_ptr() };
        &mut b.window
    }
}

/// A phone's Storage (a fresh test disk, the volume opened with the root
/// key) and a file bridge with /data read in, for this thread's runtime side.
pub fn phone(apps: Vec<Option<App>>) -> (Runtime, Rc<RefCell<Bridge>>) {
    phone_with(crate::storage::SECTORS, apps)
}
/// The same on a disk of `sectors` (512 bytes each).
pub fn phone_with(sectors: usize, apps: Vec<Option<App>>) -> (Runtime, Rc<RefCell<Bridge>>) {
    crate::storage::start(crate::testdisk::TestDisk::new(sectors), crate::storage::mount::Root::Given(crate::storage::root_key()));
    let entropy: Vec<u8> = (0..bridge::data::writeback::proto::ENTROPY).map(|i| (i as u8).wrapping_mul(37) ^ 0xa5).collect();
    let b = Rc::new(RefCell::new(Bridge { server: bridge::server::Server::new(1), window: vec![0; bridge::proto::WINDOW], fault_next: false, seen: Vec::new() }));
    data::host::set(Box::new(Wire(b.clone())));
    // The Open Runtime's volume key request at boot (volume.rs `unlock`),
    // relayed by the bridge to Storage.
    let (info, _) = data::writeback::key_call(&mut data::Storage(0), data::writeback::proto::UNLOCK, &entropy).expect("the volume opens");
    assert_eq!(info.state, data::writeback::proto::OPEN);
    let mut rt = Runtime { fs: Files::new(&[]), apps };
    assert!(data::load(&mut rt.fs), "/data is read whole");
    (rt, b)
}

/// The bridge, as a phone after a clean restart finds it: a new one, /data
/// read in again from the same Storage.
pub fn restart(b: &Rc<RefCell<Bridge>>, rt: &mut Runtime) {
    assert!(data::sync(&mut rt.fs), "everything is on the volume before the restart");
    bridge::data::after_fault();
    b.borrow_mut().server = bridge::server::Server::new(1);
    data::host::set(Box::new(Wire(b.clone())));
    assert!(data::load(&mut rt.fs));
}

/// The power goes off now and the phone starts again: a new Storage on the
/// disk as it was (what no commit covered is gone, and no file is open), a
/// new bridge, /data read in.
pub fn power_cut(b: &Rc<RefCell<Bridge>>, rt: &mut Runtime) {
    let image = crate::storage::disk().expect("a disk").image();
    crate::storage::start(crate::testdisk::TestDisk::from_image(image), crate::storage::mount::Root::Given(crate::storage::root_key()));
    bridge::data::after_fault();
    b.borrow_mut().server = bridge::server::Server::new(1);
    data::host::set(Box::new(Wire(b.clone())));
    let entropy: Vec<u8> = (0..bridge::data::writeback::proto::ENTROPY).map(|i| (i as u8).wrapping_mul(37) ^ 0xa5).collect();
    let (info, _) = data::writeback::key_call(&mut data::Storage(0), data::writeback::proto::UNLOCK, &entropy).expect("the volume opens");
    assert_eq!(info.state, data::writeback::proto::OPEN);
    assert!(data::load(&mut rt.fs));
}

/// A raw request, as an Open Runtime that ignores datalink.rs could send it.
pub fn ask(op: u32, value: u32, w: &[u32], paths: &bridge::proto::Paths, bytes: &[u8]) -> Message {
    data::host::with(|l| {
        let n = bridge::proto::put(l.window(), paths, bytes).expect("fits");
        l.call(bridge::proto::request(op, value, n as u32, w))
    })
}
