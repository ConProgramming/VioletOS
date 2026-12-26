//! /data: files that survive a restart. They are kept by the Storage
//! service in a filesystem of its own (services/storage/vfs.rs on VioletFS):
//! folders, names of up to 255 bytes, files as large as memory holds. The runtime loads
//! them at startup and writes a file back after it changes: whole, so a
//! power cut leaves the old file or the new one. fsync, fdatasync and sync
//! write back and commit at once and say whether it worked (`fsync`). A
//! rename is the new name first, then the old one goes: a cut between them
//! leaves both names.
//!
//! What is sent when, what happens when a save fails and what a sync
//! reports is decided in services/storage/writeback.rs, which the host tests
//! run against the real Storage server; this file is its link to Storage,
//! through Runtime's Storage lane and the window. It runs in the 32-bit Open
//! Runtime and, on AArch64, in the file bridge (services/files, built with
//! `--cfg files_bridge`), whose /data it is there: the AArch64 Open Runtime
//! asks the bridge instead (datalink.rs, with these names).
use crate::log;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use super::fs::Fs;

#[path = "../../services/storage/writeback.rs"]
pub mod writeback;
use writeback::{Limiter, Saver, View, Why};

pub const DIR: &str = "/data";
// The runtime is one thread; these are touched only from its loop.
#[cfg(target_os = "none")]
static mut SAVER: Saver = Saver::new();
#[cfg(target_os = "none")]
static mut LIMIT: Limiter = Limiter::new();
#[cfg(target_os = "none")]
static mut NEXT_WANT: u32 = 0;
#[cfg(target_os = "none")]
fn saver() -> &'static mut Saver {
    unsafe { &mut *core::ptr::addr_of_mut!(SAVER) }
}
#[cfg(target_os = "none")]
fn limit() -> &'static mut Limiter {
    unsafe { &mut *core::ptr::addr_of_mut!(LIMIT) }
}
#[cfg(target_os = "none")]
fn next_want() -> &'static mut u32 {
    unsafe { &mut *core::ptr::addr_of_mut!(NEXT_WANT) }
}
// On a host, one of each per thread (each test is a phone).
#[cfg(not(target_os = "none"))]
std::thread_local!(static HERE: core::cell::UnsafeCell<(Saver, Limiter, u32)> = const { core::cell::UnsafeCell::new((Saver::new(), Limiter::new(), 0)) });
#[cfg(not(target_os = "none"))]
fn saver() -> &'static mut Saver {
    HERE.with(|h| unsafe { &mut (*h.get()).0 })
}
#[cfg(not(target_os = "none"))]
fn limit() -> &'static mut Limiter {
    HERE.with(|h| unsafe { &mut (*h.get()).1 })
}
#[cfg(not(target_os = "none"))]
fn next_want() -> &'static mut u32 {
    HERE.with(|h| unsafe { &mut (*h.get()).2 })
}

// Storage itself, through Runtime's Storage lane and the window: the
// kernel's edge, which a host test replaces (`super::host_storage`, with the
// same names: tests/integration filebridge.rs).
#[cfg(not(target_os = "none"))]
pub use super::host_storage::*;
#[cfg(target_os = "none")]
pub use edge::*;
#[cfg(target_os = "none")]
mod edge {
    use super::writeback;
    use super::writeback::proto::{answer_raw, encode_raw, Req, REPLY, VFS};
    use super::writeback::{Port, Reply};
    use crate::protocol::*;

    /// The 64 KiB window shared with Storage (also appstore.rs's and update.rs's;
    /// one at a time): the Open Runtime's on AArch32, the file bridge's on AArch64.
    pub const WINDOW: *mut u8 = super::super::sys::STORAGE_WINDOW as *mut u8;

    /// The background write-back's request on its way to Storage (its
    /// Runtime ticket: Runtime's Storage lane makes the call while this
    /// process's loop goes on serving apps), and its answer once Storage gave
    /// it, kept until the write-back takes it. The window is that request's
    /// until then: every other user of it waits first (`settle`).
    static mut TICKET: Option<u32> = None;
    static mut LANDED: Option<Reply> = None;

    /// The answer to a request through the window, from Runtime's answer `p`.
    fn reply_of(p: &Message, len: &mut usize) -> Reply {
        let mut a = unsafe { answer_raw(WINDOW) };
        match p.op {
            // Storage says what stopped /data's filesystem (vfs.rs `fault`).
            OK if a.status != 0 && a.len > 0 => {
                let text = unsafe { core::slice::from_raw_parts(WINDOW.add(REPLY), a.len.min(160)) };
                crate::log!("storage: /data error {}: {}", a.status, core::str::from_utf8(text).unwrap_or("?"));
            }
            OK => *len = a.len,
            // Storage has no disk at all (a disk with no room for a data
            // volume, or whose volume is not where it was made, is ENODEV).
            OFFLINE => a.status = writeback::ENXIO,
            _ => a.status = super::super::syscall::EIO,
        }
        Reply { status: a.status, epoch: a.epoch, value: a.value, more: a.more }
    }

    /// An app's read or write of an open file, asked of Storage and not
    /// waited for (`job_send`: the file bridge's HSEND), its Runtime ticket
    /// while Storage works; its answer and data if another use of the
    /// window had to wait for it first (`settle`), until `job_take`.
    static mut JOB: Option<u32> = None;
    static mut JOB_LANDED: Option<(Reply, alloc::vec::Vec<u8>)> = None;
    fn job() -> &'static mut Option<u32> {
        unsafe { &mut *core::ptr::addr_of_mut!(JOB) }
    }
    fn job_landed() -> &'static mut Option<(Reply, alloc::vec::Vec<u8>)> {
        unsafe { &mut *core::ptr::addr_of_mut!(JOB_LANDED) }
    }
    fn job_reply(p: &Message) -> (Reply, alloc::vec::Vec<u8>) {
        let mut len = 0;
        let r = reply_of(p, &mut len);
        (r, unsafe { core::slice::from_raw_parts(WINDOW.add(REPLY), len.min(writeback::proto::DATA_MAX)) }.to_vec())
    }
    fn settle_job() {
        let Some(ticket) = job().take() else { return };
        let p = loop {
            let p = Message::new(POLL, 0, ticket).call(super::super::sys::SLOT_RUNTIME);
            if p.op != BUSY {
                break p;
            }
            super::super::sys::pause();
        };
        *job_landed() = Some(job_reply(&p));
    }
    /// The request handed to Runtime's Storage lane, and this returns:
    /// `job_take` has its answer. False while an earlier one is not taken.
    pub fn job_send(r: &Req, path: &[u8], data: &[u8]) -> bool {
        if job().is_some() || job_landed().is_some() {
            return false;
        }
        settle();
        let win = unsafe { core::slice::from_raw_parts_mut(WINDOW, writeback::proto::WINDOW) };
        let Some(n) = writeback::proto::encode(win, r, path, b"", b"", data) else {
            *job_landed() = Some((Reply { status: -22, epoch: 0, value: 0, more: false }, alloc::vec::Vec::new()));
            return true;
        };
        let p = Message::new(EXECUTE, APPSTORE, VFS).with_arg(n as u32).call(super::super::sys::SLOT_RUNTIME);
        if p.op == OK {
            *job() = Some(p.value);
        } else {
            *job_landed() = Some(job_reply(&p));
        }
        true
    }
    /// The answer to `job_send` and its data: None while Storage works;
    /// EIO if none was asked (a bridge started again has none).
    pub fn job_take() -> Option<(Reply, alloc::vec::Vec<u8>)> {
        if let Some(got) = job_landed().take() {
            return Some(got);
        }
        let Some(ticket) = *job() else { return Some((Reply { status: super::super::syscall::EIO, epoch: 0, value: 0, more: false }, alloc::vec::Vec::new())) };
        let p = Message::new(POLL, 0, ticket).call(super::super::sys::SLOT_RUNTIME);
        if p.op == BUSY {
            return None;
        }
        *job() = None;
        Some(job_reply(&p))
    }
    /// Is Storage working on `job_send`'s request?
    pub fn job_busy() -> bool {
        job().is_some()
    }

    /// Wait for the background write-back's request on its way, if there is
    /// one, and keep its answer for the write-back: the window is free after.
    /// Everything else that uses the window calls this first (appstore.rs,
    /// update.rs, the synchronous requests here).
    pub fn settle() {
        settle_read();
        settle_job();
        let Some(ticket) = (unsafe { TICKET.take() }) else { return };
        let p = loop {
            let p = Message::new(POLL, 0, ticket).call(super::super::sys::SLOT_RUNTIME);
            if p.op != BUSY {
                break p;
            }
            super::super::sys::pause();
        };
        let r = reply_of(&p, &mut 0);
        unsafe { LANDED = Some(r) };
    }

    /// A request to Storage's filesystem server already in the window (`n`
    /// bytes, vfsproto.rs): its answer, waited for, and the length of its data
    /// (from REPLY in the window).
    pub fn call_encoded(n: usize, len: &mut usize) -> Reply {
        settle();
        *len = 0;
        let mut p = Message::new(EXECUTE, APPSTORE, VFS).with_arg(n as u32).call(super::super::sys::SLOT_RUNTIME);
        if p.op == OK {
            let ticket = p.value;
            loop {
                p = Message::new(POLL, 0, ticket).call(super::super::sys::SLOT_RUNTIME);
                if p.op != BUSY {
                    break;
                }
                super::super::sys::pause();
            }
        }
        reply_of(&p, len)
    }

    /// Storage's filesystem server, through Runtime and the window.
    pub struct Storage(pub usize);
    impl Port for Storage {
        fn call(&mut self, r: &Req, path: &[u8], data: &[u8]) -> Reply {
            settle();
            let n = unsafe { encode_raw(WINDOW, r, path, data) };
            call_encoded(n, &mut self.0)
        }
        fn call_full(&mut self, r: &Req, path: &[u8], path2: &[u8], who: &[u8], data: &[u8]) -> Reply {
            settle();
            let win = unsafe { core::slice::from_raw_parts_mut(WINDOW, writeback::proto::WINDOW) };
            match writeback::proto::encode(win, r, path, path2, who, data) {
                Some(n) => call_encoded(n, &mut self.0),
                None => Reply { status: -36, epoch: 0, value: 0, more: false },
            }
        }
        /// The background pass: hand the request to Runtime and return; the
        /// answer is polled once per pass (`answer`).
        fn send(&mut self, r: &Req, path: &[u8], data: &[u8]) -> bool {
            settle();
            if unsafe { LANDED.is_some() } {
                return false; // an answer the write-back has not taken: it asks synchronously
            }
            self.0 = 0;
            let n = unsafe { encode_raw(WINDOW, r, path, data) };
            let p = Message::new(EXECUTE, APPSTORE, VFS).with_arg(n as u32).call(super::super::sys::SLOT_RUNTIME);
            if p.op == OK {
                unsafe { TICKET = Some(p.value) };
            } else {
                let r = reply_of(&p, &mut 0);
                unsafe { LANDED = Some(r) };
            }
            true
        }
        fn answer(&mut self) -> Option<Reply> {
            if let Some(r) = unsafe { LANDED.take() } {
                return Some(r);
            }
            let ticket = unsafe { TICKET }?;
            let p = Message::new(POLL, 0, ticket).call(super::super::sys::SLOT_RUNTIME);
            if p.op == BUSY {
                return None;
            }
            unsafe { TICKET = None };
            Some(reply_of(&p, &mut 0))
        }
        fn finish(&mut self) -> Reply {
            settle();
            unsafe { LANDED.take() }.unwrap_or(Reply { status: super::super::syscall::EIO, epoch: 0, value: 0, more: false })
        }
        fn data(&self) -> &[u8] {
            unsafe { core::slice::from_raw_parts(WINDOW.add(REPLY), self.0) }
        }
    }
    /// One request to Storage through Runtime (APPSTORE: the installed apps'
    /// extent, the inactive boot slot), waiting for its answer.
    pub fn app_call(op: u32, first: u32, count: u32) -> Message {
        settle();
        let m = Message::new(op, APPSTORE, first).with_arg(count);
        let r = m.call(super::super::sys::SLOT_RUNTIME);
        if r.op != OK {
            return r;
        }
        loop {
            let p = Message::new(POLL, 0, r.value).call(super::super::sys::SLOT_RUNTIME);
            if p.op != BUSY {
                return p;
            }
            super::super::sys::pause();
        }
    }


    /// A read of the installed apps' extent asked for and not waited for
    /// (`app_send`: a page-in or the bundle check, runtime/open/pagein.rs):
    /// its Runtime ticket and sectors while Storage reads; its bytes (None:
    /// it failed) if another use of the window had to wait for it first
    /// (`settle`), until `app_take` takes them.
    static mut READ: Option<(u32, u32)> = None;
    static mut READ_LANDED: Option<Option<alloc::vec::Vec<u8>>> = None;
    // The loop's thread alone touches them (as TICKET and LANDED).
    fn read() -> &'static mut Option<(u32, u32)> {
        unsafe { &mut *core::ptr::addr_of_mut!(READ) }
    }
    fn read_landed() -> &'static mut Option<Option<alloc::vec::Vec<u8>>> {
        unsafe { &mut *core::ptr::addr_of_mut!(READ_LANDED) }
    }

    fn read_poll(ticket: u32) -> Message {
        Message::new(POLL, 0, ticket).call(super::super::sys::SLOT_RUNTIME)
    }
    fn read_bytes(p: &Message, count: u32, out: &mut alloc::vec::Vec<u8>) -> bool {
        out.clear();
        if p.op != OK {
            return false;
        }
        out.extend_from_slice(unsafe { core::slice::from_raw_parts(WINDOW, count as usize * 512) });
        true
    }
    /// Wait for the read on its way, if there is one, and keep its bytes.
    fn settle_read() {
        let Some((ticket, count)) = read().take() else { return };
        let p = loop {
            let p = read_poll(ticket);
            if p.op != BUSY {
                break p;
            }
            super::super::sys::pause();
        };
        let mut b = alloc::vec::Vec::new();
        let ok = read_bytes(&p, count, &mut b);
        *read_landed() = Some(ok.then_some(b));
    }
    /// Sectors [first, first + count) of the installed apps' extent asked
    /// of Storage (through Runtime) and not waited for: `app_take` has them.
    /// False while an earlier one is not taken.
    pub fn app_send(first: u32, count: u32) -> bool {
        if read().is_some() || read_landed().is_some() {
            return false;
        }
        settle();
        let r = Message::new(GET, APPSTORE, first).with_arg(count).call(super::super::sys::SLOT_RUNTIME);
        if r.op == OK {
            *read() = Some((r.value, count));
        } else {
            *read_landed() = Some(None);
        }
        true
    }
    /// The answer to `app_send`: None while Storage reads; Some(true) with
    /// the sectors in `out`; Some(false) if the read failed or none was asked.
    pub fn app_take(out: &mut alloc::vec::Vec<u8>) -> Option<bool> {
        if let Some(got) = read_landed().take() {
            return Some(got.map(|b| *out = b).is_some());
        }
        let Some((ticket, count)) = *read() else { return Some(false) };
        let p = read_poll(ticket);
        if p.op == BUSY {
            return None;
        }
        *read() = None;
        Some(read_bytes(&p, count, out))
    }

    /// The window's answer to the write-back's last request is forgotten
    /// (the file bridge starting again: data.rs `after_fault`), and a read's.
    pub fn forget_landed() {
        unsafe {
            LANDED = None;
            *read() = None;
            *job() = None;
            core::ptr::write(core::ptr::addr_of_mut!(JOB_LANDED), None);
            // Not dropped: the bytes were on the heap that is forgotten.
            core::ptr::write(core::ptr::addr_of_mut!(READ_LANDED), None);
        }
    }
    /// Storage's window, for the file bridge's relayed requests (services/files).
    pub fn storage_window() -> &'static mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(WINDOW, writeback::proto::WINDOW) }
    }
}

impl View for Fs {
    fn changed(&self) -> &BTreeSet<String> {
        &self.changed
    }
    fn set_changed(&mut self, path: &str, on: bool) {
        if on {
            self.changed.insert(String::from(path));
        } else {
            self.changed.remove(path);
        }
    }
    fn contents(&self, path: &str) -> Option<&[u8]> {
        Fs::contents(self, path)
    }
    fn is_dir(&self, path: &str) -> bool {
        Fs::is_dir(self, path)
    }
    fn mtime(&self, path: &str) -> u32 {
        self.stat(path).map_or(0, |s| s.mtime)
    }
    fn stored(&self, path: &str) -> Option<&[u8]> {
        self.stored.get(path).map(|d| &d[..])
    }
    fn renamed(&self, path: &str) -> bool {
        self.moved.contains(path)
    }
    fn removed(&mut self, path: &str) {
        self.moved.remove(path);
    }
    fn set_stored(&mut self, path: &str, data: Option<Vec<u8>>) {
        match data {
            Some(d) => self.stored.insert(String::from(path), d),
            None => self.stored.remove(path),
        };
    }
    fn loaded(&mut self, path: &str, file: Option<Vec<u8>>, mtime: u32) {
        match file {
            None => drop(self.mkdir(path)),
            Some(data) => {
                if let Some(f) = self.writable(path, true, true, mtime) {
                    *f = data;
                }
            }
        }
    }
    fn loaded_remote(&mut self, path: &str, size: u64, mtime: u32) {
        Fs::loaded_remote(self, path, size, mtime);
    }
    fn evict_clean(&mut self, path: &str) {
        #[cfg(any(files_bridge, not(target_os = "none")))]
        Fs::evict_clean(self, path);
        #[cfg(not(any(files_bridge, not(target_os = "none"))))]
        let _ = path;
    }
}

/// Put everything Storage keeps into /data. True if all of it was read (or
/// Storage has no data volume at all): only then does a missing file mean
/// it is not stored, which the passcode depends on (trusted_ui.rs `boot`).
/// False: the volume is there and could not be read whole. /data then
/// holds what was read, and nothing is written back this run, so that the
/// volume is not written over with less than it has.
pub fn load(fs: &mut Fs) -> bool {
    let (files, status) = load_counted(fs);
    log!("/data: {} saved files, status {}", files, status);
    status == 0 || status == writeback::ENXIO
}
/// `load`'s files read and status (0; ENXIO: no data volume; another errno:
/// not read whole).
pub fn load_counted(fs: &mut Fs) -> (usize, i32) {
    let _ = fs.mkdir(DIR);
    let mut found = Err(0);
    // An error is tried again (Storage may be starting), unless it has no volume.
    for _ in 0..3 {
        // The bridge holds the system's own names; the apps' files stay
        // on the volume (services/files/server.rs `stored`).
        #[cfg(any(files_bridge, not(target_os = "none")))]
        {
            found = saver().load_system(fs, &mut Storage(0));
        }
        #[cfg(not(any(files_bridge, not(target_os = "none"))))]
        {
            found = saver().load(fs, &mut Storage(0));
        }
        if !matches!(found, Err(e) if e != writeback::ENXIO) {
            break;
        }
        super::sys::pause();
    }
    fs.changed.clear();
    // Status -6: Storage has no data volume and nothing is kept. Any other
    // but 0: /data could not be read whole and nothing is written back.
    (found.unwrap_or(0), found.err().unwrap_or(0))
}

/// One request to Storage about a file the bridge does not hold (an app's:
/// writeback.rs `direct`), for the app `who`; the answer's data is copied
/// to the start of `out` and its length returned with the answer.
#[cfg(any(files_bridge, not(target_os = "none")))]
#[allow(clippy::too_many_arguments)]
pub fn direct(fs: &mut Fs, op: u32, flags: u32, offset: u64, mode: u32, time: u32, path: &[u8], path2: &[u8], who: &[u8], data: &[u8], out: &mut [u8]) -> Result<(writeback::Reply, usize), i32> {
    let mut port = Storage(0);
    let a = saver().direct(fs, &mut port, op, flags, offset, mode, time, path, path2, who, data)?;
    let d = writeback::Port::data(&port);
    let n = d.len().min(out.len());
    out[..n].copy_from_slice(&d[..n]);
    Ok((a, n))
}
/// An app's read or write of an open file handed to Storage and not waited
/// for (the answer: `job_take`). False: not now (the write-back's own
/// request or an earlier one is on its way, or there is no volume).
#[cfg(any(files_bridge, not(target_os = "none")))]
pub fn direct_send(op: u32, flags: u32, offset: u64, mode: u32, time: u32, handle: u64, data: &[u8]) -> bool {
    if job_busy() {
        return false;
    }
    let Some(r) = saver().direct_req(op, flags, offset, mode, time) else { return false };
    job_send(&r, &handle.to_le_bytes(), data)
}
/// Its answer, once Storage gave it.
#[cfg(any(files_bridge, not(target_os = "none")))]
pub fn direct_take() -> Option<(writeback::Reply, Vec<u8>)> {
    let got = job_take()?;
    saver().direct_landed(got.0.status);
    Some(got)
}
/// Is the write-back sending a file in pieces just now?
#[cfg(any(files_bridge, not(target_os = "none")))]
pub fn staging() -> bool {
    saver().staging()
}

/// Stream a chunk of a disk-backed `/data` file directly from Storage (VioletFS).
#[cfg(any(files_bridge, not(target_os = "none")))]
pub fn read_chunk(fs: &mut Fs, path: &str, offset: u64, max_len: usize) -> Result<Vec<u8>, i32> {
    saver().read_chunk(fs, &mut Storage(0), path, offset, max_len)
}

/// Mutate a disk-only file in Storage. The bridge keeps only its current
/// metadata. A short write is progress, including when quota stops it.
#[cfg(any(files_bridge, not(target_os = "none")))]
pub fn write_at(fs: &mut Fs, path: &str, at: u64, append: bool, data: &[u8], now: u32) -> Result<super::fileops::Written, i32> {
    let Some(size) = fs.remote_size(path).filter(|_| !data.is_empty()) else {
        return fs.write_at(path, at, append, data, now);
    };
    let start = if append { size } else { at };
    if start.saturating_add(data.len() as u64) > super::vma::FILE_MAX {
        return Err(super::vma::EFBIG);
    }
    let (count, end, size) = saver().write_remote(fs, &mut Storage(0), path, at, append, data, now)?;
    fs.loaded_remote(path, size, now);
    Ok(super::fileops::Written { count, end })
}

#[cfg(any(files_bridge, not(target_os = "none")))]
pub fn resize(fs: &mut Fs, path: &str, len: u64, now: u32) -> Result<(), i32> {
    if fs.remote_size(path).is_none() {
        return fs.resize(path, len, now);
    }
    if len > super::vma::FILE_MAX {
        return Err(super::vma::EFBIG);
    }
    saver().resize_remote(fs, &mut Storage(0), path, len, now)?;
    fs.loaded_remote(path, len, now);
    Ok(())
}

/// Materialize a disk-backed `/data` file into RAM before renaming it.
#[cfg(any(files_bridge, not(target_os = "none")))]
pub fn materialize(fs: &mut Fs, path: &str) -> Result<(), i32> {
    let Some(size) = fs.remote_size(path) else { return Ok(()) };
    if size > isize::MAX as u64 {
        return Err(writeback::ENOMEM);
    }
    let mut buf = Vec::new();
    if buf.try_reserve_exact(size as usize).is_err() {
        return Err(writeback::ENOMEM);
    }
    while (buf.len() as u64) < size {
        let chunk = match saver().read_chunk(fs, &mut Storage(0), path, buf.len() as u64, writeback::proto::DATA_MAX) {
            Ok(c) => c,
            Err(e) => {
                log!("/data: {} ({} bytes) could not be read from Storage at {}: error {}", path, size, buf.len(), e);
                return Err(e);
            }
        };
        if chunk.is_empty() {
            log!("/data: {} is {} bytes here but Storage has only {}", path, size, buf.len());
            return Err(super::syscall::EIO);
        }
        buf.extend_from_slice(&chunk);
    }
    fs.set_resident(path, buf);
    Ok(())
}

/// Write back every changed file now, however long it takes (the runtime's
/// own saves: settings, grants). True if all of them are on the volume and
/// committed when it returns.
pub fn sync(fs: &mut Fs) -> bool {
    loop {
        match saver().sync(fs, &mut Storage(0), None).0 {
            Err(Why::Later) => {}
            r => return r.is_ok(),
        }
    }
}

/// fsync and fdatasync of the file or directory at `scope`, or sync (None),
/// for app `app`: write back what is in scope and changed, and commit.
/// `Now(result)` is the call's answer at once; `Later(id)`: the thread waits
/// (mod.rs Wait::Sync) and `answer(id, app)` has its result after a pass of
/// the loop heard Storage commit it, while the loop serves every other call.
///   0        every file in scope is on the volume as it is now, durably
///   EIO      Storage failed, or /data could not be read at startup
///   ENOSPC   the volume is full; EDQUOT: the file's owner is at its quota.
///            The file is not stored (an older version may be), and a
///            failed save is tried again.
///   EINTR    not finished: one call sends a bounded number of requests, and
///            an app that has used up its allowance is not served until it is
///            back within it. Call again.
/// The allowance (writeback::Limiter) keeps one app's syncs from taking
/// more than a part of Storage's time.
pub enum Sync {
    Now(i32),
    Later(u32),
}
pub fn fsync(fs: &mut Fs, _who: &super::Who, scope: Option<&str>, app: usize, now_ns: u64) -> Sync {
    if scope.is_some_and(|s| s != DIR && !s.starts_with("/data/")) {
        return Sync::Now(0); // nothing outside /data is ever stored
    }
    let limit = limit();
    if !limit.ready(app, now_ns) {
        return Sync::Now(Why::Later as i32);
    }
    // 24 bits: the file bridge tells its starts apart by the rest (services/files).
    let id = {
        let n = next_want();
        *n = *n % 0xff_ffff + 1;
        *n
    };
    match saver().want(fs, id, scope) {
        Some(a) => Sync::Now(result(a, app, limit)),
        None => Sync::Later(id),
    }
}
/// The answer to the sync `id` of app `app`, once the write-back has it.
pub fn answer(id: u32, app: usize) -> Option<i32> {
    let a = saver().take_answer(id)?;
    Some(result(a, app, limit()))
}
fn result((r, used): writeback::Synced, app: usize, limit: &mut Limiter) -> i32 {
    limit.charge(app, used);
    // Why's numbers are the errors: EIO, ENOSPC, EDQUOT and EINTR.
    match r {
        Ok(()) => 0,
        Err(why) => why as i32,
    }
}
/// Threads never wait for a read or write of a file here (AArch64 only:
/// datalink.rs `submit`).
pub fn files_busy() -> bool {
    false
}
pub fn files_tick(_alive: impl Fn(u32) -> bool) {}

/// A sync waits for its answer: the loop runs the write-back every pass
/// and wakes soon.
pub fn wanted() -> bool {
    saver().wanted()
}

/// Is what changes in /data written back? (It was loaded whole and
/// Storage is well; false with no data volume.)
pub fn kept() -> bool {
    saver().ready()
}

/// Is something on its way to Storage? The loop should come round again soon.
pub fn busy() -> bool {
    saver().busy()
}
/// Is a write-back request with Storage now, its answer not yet heard? The
/// loop then asks for it every pass and wakes within a millisecond.
pub fn waiting() -> bool {
    saver().waiting()
}

/// One pass of the runtime's loop: one piece of the file being written
/// back (or a folder, or a removal), so a save never holds the runtime for
/// long, and the commit when the last has gone. The request goes to
/// Runtime's Storage lane and this returns at once; a later pass hears the
/// answer (writeback.rs `Port::send`), so apps' calls are served while
/// Storage writes.
pub fn flush(fs: &mut Fs) {
    saver().pass(fs, &mut Storage(0));
}

/// The bridge started again after a fault (services/files/process.rs), its
/// heap empty: the write-back's request with Storage is heard, and the
/// write-back and the sync allowance start afresh, unloaded (what they held
/// was on the heap, which is not freed but forgotten).
#[cfg(any(files_bridge, not(target_os = "none")))]
pub fn after_fault() {
    settle();
    unsafe {
        forget_landed();
        core::ptr::write(saver(), Saver::new());
        core::ptr::write(limit(), Limiter::new());
    }
}

// The volume key and the installed apps' extent: the Open Runtime's, not the
// file bridge's (which relays them for it on AArch64: datalink.rs).
#[cfg(all(target_os = "none", not(files_bridge)))]
#[path = "volume.rs"]
mod volume;
#[cfg(all(target_os = "none", not(files_bridge)))]
pub use volume::{log_rate, unlock, AppWindow};

#[cfg(target_os = "none")]
pub fn wipe_credential_window() { for b in storage_window() { unsafe { core::ptr::write_volatile(b,0) } } }
#[cfg(all(target_os = "none", not(files_bridge)))]
pub use volume::credential_call;
