//! The file bridge as services/files/process.rs builds it: the shipped
//! server, /data (fs.rs, fileops.rs), its write-back (data.rs, which runs
//! writeback.rs) and the policy's path rule (decide.rs), with Storage's edge
//! (`host_storage`, what data.rs reaches through Runtime and the window on
//! the phone) joined to the shipped Storage (crate::storage).
pub use crate::protocol::Message;

/// data.rs's sync calls name their app; the server checked it already.
pub type Who = ();
pub mod syscall {
    pub const ENOENT: i32 = -2;
    pub const EIO: i32 = -5;
    pub const EEXIST: i32 = -17;
    pub const ENOTDIR: i32 = -20;
    pub const EISDIR: i32 = -21;
    pub const ENOTEMPTY: i32 = -39;
}
pub mod sys {
    pub fn pause() {}
}

#[path = "../../../../runtime/open/vma.rs"]
pub mod vma;
#[path = "../../../../runtime/open/fs.rs"]
pub mod fs;
#[path = "../../../../runtime/open/fileops.rs"]
pub mod fileops;
#[path = "../../../../runtime/open/data.rs"]
pub mod data;
#[path = "../../../../system/sentinel/common.rs"]
pub mod common;
#[path = "../../../../system/sentinel/decide.rs"]
pub mod decide;
#[path = "../../../../services/files/proto.rs"]
pub mod proto;
#[path = "../../../../services/files/server.rs"]
pub mod server;

/// data.rs's edge on the phone (Runtime's Storage lane, Storage's window),
/// here the shipped Storage in memory, answering at once.
pub mod host_storage {
    use super::data::writeback::{self, proto, Reply};
    use crate::protocol::{Message, EXECUTE, OFFLINE};
    use std::cell::RefCell;

    std::thread_local!(static WINDOW: RefCell<Vec<u8>> = RefCell::new(vec![0; proto::WINDOW]));
    /// Storage's window as the bridge maps it (relayed requests are copied in).
    pub fn storage_window() -> &'static mut [u8] {
        WINDOW.with(|w| unsafe { core::slice::from_raw_parts_mut(w.borrow_mut().as_mut_ptr(), proto::WINDOW) })
    }
    pub fn settle() {}
    pub fn forget_landed() {
        JOB.with(|j| *j.borrow_mut() = None);
    }

    /// The shipped Storage's port (crate::storage, its own build of writeback.rs).
    fn storage(r: &proto::Req, path: &[u8], data: &[u8]) -> Reply {
        storage_full(r, path, b"", b"", data)
    }
    fn storage_full(r: &proto::Req, path: &[u8], path2: &[u8], who: &[u8], data: &[u8]) -> Reply {
        use crate::storage::writeback::{proto::Req, Port};
        let r = Req { op: r.op, flags: r.flags, offset: r.offset, len: r.len, mode: r.mode, time: r.time, epoch: r.epoch };
        let a = crate::storage::Port.call_full(&r, path, path2, who, data);
        Reply { status: a.status, epoch: a.epoch, value: a.value, more: a.more }
    }
    fn storage_data() -> &'static [u8] {
        use crate::storage::writeback::Port;
        // The window outlives the call in the thread-local Storage.
        let d = crate::storage::Port.data();
        unsafe { core::slice::from_raw_parts(d.as_ptr(), d.len()) }
    }

    pub struct Storage(pub usize);
    impl writeback::Port for Storage {
        fn call(&mut self, r: &proto::Req, path: &[u8], data: &[u8]) -> Reply {
            storage(r, path, data)
        }
        fn call_full(&mut self, r: &proto::Req, path: &[u8], path2: &[u8], who: &[u8], data: &[u8]) -> Reply {
            storage_full(r, path, path2, who, data)
        }
        fn data(&self) -> &[u8] {
            storage_data()
        }
    }
    /// A request already in the window: decoded and handed to Storage, its
    /// answer's data put back after REPLY.
    pub fn call_encoded(n: usize, len: &mut usize) -> Reply {
        let win = storage_window();
        let Some((r, parts)) = proto::decode(win, n) else { return Reply { status: -22, epoch: 0, value: 0, more: false } };
        let (path, data) = (win[parts[0].0..parts[0].1].to_vec(), win[parts[3].0..parts[3].1].to_vec());
        let a = storage(&r, &path, &data);
        let d = storage_data();
        *len = d.len();
        win[proto::REPLY..proto::REPLY + d.len()].copy_from_slice(d);
        a
    }
    // A read or write not waited for (HSEND): made at once here, its answer
    // kept; the first `job_take` finds Storage still working, as a phone's
    // would, so that what waits for it is seen to wait.
    std::thread_local!(static JOB: RefCell<Option<(Reply, Vec<u8>, bool)>> = RefCell::new(None));
    pub fn job_send(r: &proto::Req, path: &[u8], data: &[u8]) -> bool {
        if JOB.with(|j| j.borrow().is_some()) {
            return false;
        }
        let a = storage(r, path, data);
        JOB.with(|j| *j.borrow_mut() = Some((a, storage_data().to_vec(), false)));
        true
    }
    pub fn job_take() -> Option<(Reply, Vec<u8>)> {
        JOB.with(|j| {
            let mut j = j.borrow_mut();
            match j.as_mut() {
                None => Some((Reply { status: -5, epoch: 0, value: 0, more: false }, Vec::new())),
                Some(job) if !job.2 => {
                    job.2 = true;
                    None
                }
                Some(_) => j.take().map(|(a, d, _)| (a, d)),
            }
        })
    }
    pub fn job_busy() -> bool {
        JOB.with(|j| j.borrow().is_some())
    }
    std::thread_local!(static READ: RefCell<Option<Option<Vec<u8>>>> = RefCell::new(None));
    /// A read not waited for (SECTORS_SEND): here it is made at once and
    /// its answer kept for `app_take`.
    pub fn app_send(first: u32, count: u32) -> bool {
        if READ.with(|r| r.borrow().is_some()) {
            return false;
        }
        let got = (app_call(crate::protocol::GET, first, count).op == crate::protocol::OK).then(|| storage_window()[..count as usize * 512].to_vec());
        READ.with(|r| *r.borrow_mut() = Some(got));
        true
    }
    pub fn app_take(out: &mut Vec<u8>) -> Option<bool> {
        match READ.with(|r| r.borrow_mut().take()) {
            Some(Some(b)) => {
                *out = b;
                Some(true)
            }
            _ => Some(false),
        }
    }
    type SlotHandler = Box<dyn FnMut(bool, u32, u32, &mut [u8]) -> Message>;
    std::thread_local!(static SLOT_HANDLER: RefCell<Option<SlotHandler>> = RefCell::new(None));
    /// Wire a slot-backed OTA Storage handler (`services/storage/storage.rs` `ota::serve`)
    /// for `first & proto::SLOT != 0` requests on this thread. Pass `None` to clear.
    pub fn set_slot_handler(handler: Option<SlotHandler>) {
        SLOT_HANDLER.with(|h| *h.borrow_mut() = handler);
    }
    /// storage.rs `apps` (or `ota::serve` when `SLOT` is set and a slot handler is attached) through the window.
    pub fn app_call(op: u32, first: u32, count: u32) -> Message {
        if first & super::proto::SLOT != 0 {
            let win = storage_window();
            let handled = SLOT_HANDLER.with(|h| {
                h.borrow_mut().as_mut().map(|f| f(op == EXECUTE, first & !super::proto::SLOT, count, win))
            });
            if let Some(m) = handled {
                return m;
            }
        }
        match crate::storage::apps(op == EXECUTE, first as usize, count as usize, storage_window()) {
            Ok(v) => Message::result(v),
            Err(_) => Message::error(OFFLINE),
        }
    }
}
