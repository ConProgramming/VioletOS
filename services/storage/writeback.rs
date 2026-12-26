//! The Open Runtime's side of /data: the client of Storage's filesystem
//! server (vfs.rs, over the requests of vfsproto.rs). It is here, with no
//! IPC and no runtime in it, so that the host tests drive this very code
//! against the real server (tests/writeback_tests.rs); runtime/open/data.rs
//! supplies the window and the files.
//!
//! The bridge may keep only metadata for a large committed file. Storage
//! handles those reads, writes and resizes directly, on this same mount
//! and commit path. For resident files the client writes back what changed:
//!   - A file is sent whole as a replacement (`PUT`), a piece per pass of the
//!     runtime's loop (`PASS`), so a save never holds the runtime for long.
//!     The volume shows none of it before the last piece; then it is the new
//!     file. A folder is made, a removed name removed.
//!   - Files and folders to write go before names to remove, so a rename
//!     leaves both names for a moment, never neither. The name a rename
//!     took a file from is not removed while any save is failing, for
//!     whatever reason (it may be the other half); other removals are held
//!     back only while a failed save is being tried again (they may be what
//!     makes room for it).
//!   - A file is not copied to be sent: its pieces are read from the view
//!     as they go, and a file written to meanwhile starts over.
//!   - What was sent survives a power cut once it is committed: when a pass
//!     has nothing left to send, and before `sync` says yes.
//!   - A save that fails stays queued and is tried again: after an error,
//!     with growing waits; when the volume or the quota was full, only when
//!     a removal has made room, the file changed size, or a sync asks (not
//!     sent again and again for nothing). What the volume holds for that
//!     name is then not known, so the file is sent again even if it goes
//!     back to its old contents.
//!   - Storage numbers its mounts of the volume. When it had to mount again
//!     (after a device error), what was sent since the last commit is gone
//!     and requests are answered ESTALE: from then on nothing is written
//!     until the restart, and `sync` says EIO (as when the disk is lost).
//!   - Nothing is ever sent before /data was loaded whole: a volume that
//!     could not be read is not written over with what little was read. A
//!     file is read into memory sized once (no regrowth); one the runtime
//!     has no memory for is left on the volume unseen if it is an app's,
//!     and fails the load if it is the system's (a dot name).
//!   - `sync` says what happened: an error for a file that is not stored.
//!   - The background pass never waits for Storage when the port can send a
//!     request and hear its answer later (`Port::send`, `answer`): it sends
//!     one request and returns, and the pass that finds the answer finishes
//!     it, so the runtime's loop goes on serving apps while Storage writes
//!     (runtime/open/data.rs). One request is on its way at a time; `sync`
//!     and everything else first wait for it (`finish`).
//!   - An app's fsync, fdatasync or sync does not wait either (`want`): its
//!     scope goes first in the passes that follow, then a commit, and the
//!     pass that hears the commit (or a failure in scope) gives its answer
//!     (`take_answer`), which `sync` would have given. Meanwhile the runtime
//!     serves every other call. The runtime's own saves still `sync`.
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

#[path = "vfsproto.rs"]
pub mod proto;
use proto::*;

/// The bytes of a file one request carries (56 KiB inside the 60 KiB DATA_MAX window).
pub const PIECE: usize = 56 * 1024;
/// Requests to Storage in one pass of the runtime's loop.
pub const PASS: u32 = 1;
/// Requests one fsync, fdatasync or sync may send: a megabyte of file.
pub const SYNC: u32 = 128;
/// Files up to this size are remembered as stored, to skip a save that
/// would change nothing; a larger one is sent whenever it was opened to write.
pub const KEEP: usize = 65536;
/// Passes before a failed save is tried again; doubles up to 16 times this.
const WAIT: u16 = 32;
/// Passes a change may wait for its commit while more keep coming.
const LINGER: u16 = 64;
/// In a reply's status: Storage has no data volume at all (data.rs's
/// translation of an OFFLINE answer). Nothing can have been kept.
pub const ENXIO: i32 = -6;
/// The runtime has no memory for a system file of /data.
pub const ENOMEM: i32 = -12;
pub const DIR: &str = "/data";

/// Why a file is not on the volume; as a number, the errno fsync returns.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(i32)]
pub enum Why {
    /// The volume is full (as far as apps may fill it), or a folder that is
    /// not empty yet is where the file goes. ENOSPC.
    Full = -28,
    /// The file's owner is at its quota. EDQUOT.
    Quota = -122,
    /// Storage or its disk failed; the save is tried again. EIO.
    Io = -5,
    /// Not written yet: the call's allowance ran out. Call again. EINTR.
    Later = -4,
}

pub struct Reply {
    pub status: i32,
    pub epoch: u32,
    pub value: u64,
    pub more: bool,
}

/// Storage, as the client reaches it.
pub trait Port {
    /// One request (`path` relative to /data) and its answer. A request
    /// that got no answer at all is `EIO`.
    fn call(&mut self, r: &Req, path: &[u8], data: &[u8]) -> Reply;
    /// The data of the last answer.
    fn data(&self) -> &[u8];
    /// A request with a second path (a rename) and the app it is made for
    /// (`who`; empty: the client itself). A port that cannot carry them
    /// answers `EIO` when one is given.
    fn call_full(&mut self, r: &Req, path: &[u8], path2: &[u8], who: &[u8], data: &[u8]) -> Reply {
        if path2.is_empty() && who.is_empty() {
            self.call(r, path, data)
        } else {
            Reply { status: EIO, epoch: 0, value: 0, more: false }
        }
    }
    /// Send a request and return at once: its answer comes from `answer`
    /// on a later pass. False: this port answers only at once (`call`).
    fn send(&mut self, _r: &Req, _path: &[u8], _data: &[u8]) -> bool {
        false
    }
    /// The answer to what `send` sent, once Storage has given it (None:
    /// not yet). Only after a `send` that said true.
    fn answer(&mut self) -> Option<Reply> {
        None
    }
    /// Wait for that answer.
    fn finish(&mut self) -> Reply {
        Reply { status: EIO, epoch: 0, value: 0, more: false }
    }
}

/// The files, as the client sees them. Paths are absolute ("/data/...").
/// Names the volume cannot hold (a part over 255 bytes, a path over 1024)
/// are the view's to refuse: runtime/open/fs.rs does not make them.
pub trait View {
    /// Paths written, made, removed or renamed since they were last saved.
    fn changed(&self) -> &BTreeSet<String>;
    fn set_changed(&mut self, path: &str, on: bool);
    fn contents(&self, path: &str) -> Option<&[u8]>;
    fn is_dir(&self, path: &str) -> bool;
    /// When the file was last written, in seconds (kept with it).
    fn mtime(&self, path: &str) -> u32;
    /// What the volume was last known to hold for the path.
    fn stored(&self, path: &str) -> Option<&[u8]>;
    /// A rename took a file away from this name, which is to be removed.
    fn renamed(&self, path: &str) -> bool;
    /// The removal of that name is on the volume.
    fn removed(&mut self, path: &str);
    fn set_stored(&mut self, path: &str, data: Option<Vec<u8>>);
    /// At start: a folder or a file as the volume has it.
    fn loaded(&mut self, path: &str, file: Option<Vec<u8>>, mtime: u32);
    /// At start (lazy load): a large app file whose bytes stay on Storage until read.
    fn loaded_remote(&mut self, _path: &str, _size: u64, _mtime: u32) {}
    /// After commit: release a cleanly saved large file's RAM buffer back to the heap.
    fn evict_clean(&mut self, _path: &str) {}
}

/// The volume key (vfsproto.rs UNLOCK, SETPIN; mount.rs answers): the
/// state and what the lock screen needs, and for CLOSED Storage's reason.
/// `data` starts with ENTROPY random bytes. `Err`: the request's status
/// (`ENXIO`: Storage has no disk at all, nothing is kept).
pub fn key_call(port: &mut dyn Port, op: u32, data: &[u8]) -> Result<(KeyInfo, Vec<u8>), i32> {
    let r = Req { op, ..Req::default() };
    let a = port.call(&r, b"", data);
    if a.status != 0 {
        return Err(a.status);
    }
    let reply = port.data();
    let info = KeyInfo::decode(a.value, reply);
    Ok((info, reply.get(KEYINFO..).unwrap_or(&[]).to_vec()))
}

/// The name under /data, if the path is one the volume keeps. Pieces of a
/// full-system update (runtime/open/update.rs `staging`) are not: each is
/// replaced by the next within the second, is worth nothing after a restart,
/// and would take the app's quota and wear the disk.
pub fn key(path: &str) -> Option<&str> {
    let name = path.strip_prefix("/data/")?;
    (!name.is_empty() && !name.ends_with(".ota-staging")).then_some(name)
}

/// Is the name at the top of /data the system's own (vfs.rs `owner_key`:
/// the dot names, saved networks and the relay choice)? Those are few and
/// small, and the runtime reads them at every start; every other name is
/// an app's and stays on the volume.
/// So are the pieces of a full-system update (`kept`: never stored).
pub fn system_name(name: &str) -> bool {
    name.starts_with('.') || name == "networks" || name == "relay" || name.ends_with(".ota-staging")
}
/// Is `path` (under /data) one a client that leaves the apps' files on the
/// volume still holds itself?
pub fn resident(path: &str) -> bool {
    match path.strip_prefix("/data/") {
        Some(rest) => system_name(rest.split('/').next().unwrap_or("")),
        None => true,
    }
}

/// The path as Storage wants it: without "/data/".
fn rel(path: &str) -> &[u8] {
    path.as_bytes().get(DIR.len() + 1..).unwrap_or(&[])
}

/// An empty buffer that holds `size` bytes, if there is the memory: sized
/// once, so that loading a file never needs two copies of it at a time.
fn room(size: u64) -> Option<Vec<u8>> {
    if size == 0 || size > isize::MAX as u64 {
        return (size == 0).then(Vec::new);
    }
    // SAFETY: a size of 1 to isize::MAX with alignment 1 is a valid layout,
    // and `p` is that many bytes from the global allocator, as Vec's own.
    let p = unsafe { alloc::alloc::alloc(core::alloc::Layout::from_size_align_unchecked(size as usize, 1)) };
    (!p.is_null()).then(|| unsafe { Vec::from_raw_parts(p, 0, size as usize) })
}

struct Stage {
    path: String,
    at: usize,
    time: u32,
}
/// What to do with the answer to a request on its way (`Port::send`).
enum Then {
    Dir(String),
    Gone(String),
    /// A piece of `stage` up to `end`; `keep`: what the file is once it is the last.
    Piece { st: Stage, end: usize, last: bool, keep: Option<Vec<u8>> },
    Commit,
}
struct Flight {
    op: u32,
    then: Then,
}
/// An fsync, fdatasync or sync waiting for its scope (`want`).
struct Want {
    id: u32,
    scope: Option<String>,
    /// Requests sent while it was first.
    used: u32,
}
/// What a want is answered: `sync`'s result and the requests it took.
pub type Synced = (Result<(), Why>, u32);
/// Answers kept for the runtime to take (one per waiting call; a call
/// whose thread is gone leaves one, and the oldest go first).
const ANSWERS: usize = 32;
struct Bad {
    path: String,
    why: Why,
    tries: u8,
    /// Passes left before the next try.
    wait: u16,
    /// The file's size then (a full volume or quota: tried again when it changes).
    size: usize,
}

pub struct Saver {
    /// The replacement in progress: Storage has the first `at` bytes.
    stage: Option<Stage>,
    /// Files that are not stored as they are now, and why.
    bad: Vec<Bad>,
    epoch: u32,
    /// /data was loaded whole and Storage has not lost what was sent: only
    /// then is anything sent.
    ready: bool,
    /// Something was sent since the last commit.
    dirty: bool,
    /// Passes since something was sent that is not committed yet.
    age: u16,
    /// The request on its way (the background pass with a port that sends).
    flight: Option<Flight>,
    /// Syncs waiting, the first being served.
    wants: Vec<Want>,
    answers: Vec<(u32, Synced)>,
    /// Large files (> KEEP) written to Storage, ready to evict from RAM once committed.
    evict_on_commit: Vec<String>,
}

fn within(path: &str, scope: Option<&str>) -> bool {
    match scope {
        None => true,
        Some(s) => path == s || (path.starts_with(s) && path.as_bytes().get(s.len()) == Some(&b'/')),
    }
}

impl Saver {
    pub const fn new() -> Self {
        Saver { stage: None, bad: Vec::new(), epoch: 0, ready: false, dirty: false, age: 0, flight: None, wants: Vec::new(), answers: Vec::new(), evict_on_commit: Vec::new() }
    }
    /// Is something on its way to Storage? (The loop should come round soon.)
    pub fn busy(&self) -> bool {
        self.flight.is_some() || !self.wants.is_empty() || (self.ready && (self.stage.is_some() || self.dirty))
    }
    /// A sync waits for its answer (`want`): every pass should run now.
    pub fn wanted(&self) -> bool {
        !self.wants.is_empty()
    }

    /// fsync, fdatasync or sync of `scope` (as `sync`), answered later:
    /// `Some` is the answer now (nothing to wait for, or /data is not
    /// written back), `None` that `take_answer(id)` will have it after some
    /// pass. A failed save in scope is tried at once, as `sync` does.
    pub fn want(&mut self, v: &mut dyn View, id: u32, scope: Option<&str>) -> Option<Synced> {
        if !self.ready {
            return Some((Err(Why::Io), 0));
        }
        if let Some(why) = self.bad.iter().find(|b| within(&b.path, scope) && !v.changed().contains(b.path.as_str())).map(|b| b.why) {
            return Some((Err(why), 0)); // not queued: nothing will try it again
        }
        for b in &mut self.bad {
            if within(&b.path, scope) {
                b.wait = 0;
            }
        }
        if self.flight.is_none() && !self.dirty && !self.pending(v, scope) {
            return Some((Ok(()), 0));
        }
        self.wants.push(Want { id, scope: scope.map(String::from), used: 0 });
        None
    }
    /// The answer to want `id`, once a pass gave it.
    pub fn take_answer(&mut self, id: u32) -> Option<Synced> {
        let at = self.answers.iter().position(|a| a.0 == id)?;
        Some(self.answers.remove(at).1)
    }
    fn give(&mut self, at: usize, r: Result<(), Why>) {
        let w = self.wants.remove(at);
        if self.answers.len() >= ANSWERS {
            let _ = self.answers.remove(0);
        }
        self.answers.push((w.id, (r, w.used)));
    }
    /// Synced every want whose scope is on the volume and committed, or
    /// that cannot be: a save in scope failed since it asked, or /data is
    /// no longer written back.
    fn settle_wants(&mut self, v: &dyn View) {
        let mut at = 0;
        while at < self.wants.len() {
            let scope = self.wants[at].scope.clone();
            let scope = scope.as_deref();
            let failed = self.bad.iter().find(|b| within(&b.path, scope) && b.wait > 0).map(|b| b.why);
            let r = match failed {
                _ if !self.ready => Some(Err(Why::Io)),
                Some(why) => Some(Err(why)),
                None if self.flight.is_none() && !self.dirty && !self.pending(v, scope) => Some(Ok(())),
                None if self.wants[at].used >= SYNC => Some(Err(Why::Later)),
                None => None,
            };
            match r {
                Some(r) => self.give(at, r),
                None => at += 1,
            }
        }
    }
    /// The pass while a sync waits: its scope first (the first want's),
    /// then the commit, without waiting for Storage when the port can send.
    fn pass_wanted(&mut self, v: &mut dyn View, port: &mut dyn Port) -> u32 {
        let scope = self.wants[0].scope.clone();
        let scope = scope.as_deref();
        // A replacement of a file nobody waits for starts over later (as `sync`).
        if let Some(st) = &self.stage {
            if !within(&st.path, scope) && self.pending(v, scope) {
                v.set_changed(&st.path, true);
                self.stage = None;
            }
        }
        let mut used = self.run_sending(v, port, PASS, scope, true);
        self.wants[0].used += used;
        if self.flight.is_some() {
            return used;
        }
        self.settle_wants(v);
        if self.wants.is_empty() {
            return used;
        }
        let scope = self.wants[0].scope.clone();
        let scope = scope.as_deref();
        if self.pending(v, scope) {
            // Nothing could be sent: a removal held back by a save that failed.
            if used == 0 {
                self.give(0, Err(Why::Io));
            }
            return used;
        }
        // Its scope is all sent: the commit.
        if self.dirty {
            let before = used;
            if !self.sent(port, true, COMMIT, 0, 0, 0, DIR, &[], Then::Commit, &mut used) && !self.commit(port, &mut used) {
                // Storage would not commit: what was sent may not survive a cut.
                self.wants[0].used += used - before;
                while !self.wants.is_empty() {
                    self.give(0, Err(Why::Io));
                }
                return used;
            }
            self.wants[0].used += used - before;
        }
        if self.flight.is_none() {
            self.settle_wants(v);
        }
        used
    }
    /// A request is on its way to Storage (`Port::send`).
    pub fn waiting(&self) -> bool {
        self.flight.is_some()
    }
    /// Is what changes written back? (/data was loaded whole, Storage is well.)
    pub fn ready(&self) -> bool {
        self.ready
    }

    /// At start: put every folder and file of the volume into the view;
    /// returns how many files. The caller clears the view's `changed`
    /// afterwards. An error is a request's status: `ENXIO` when Storage has
    /// no data volume at all (nothing was ever kept, nothing will be); any
    /// other means the volume is there and could not be read whole. Either
    /// way nothing is written this run.
    pub fn load(&mut self, v: &mut dyn View, port: &mut dyn Port) -> Result<usize, i32> {
        self.load_inner(v, port, false, false)
    }
    /// Metadata-only load for large app files (> KEEP = 64 KiB): keeps boot
    /// fast and RAM lean so apps can store gigabytes on VioletFS eMMC.
    pub fn load_lazy(&mut self, v: &mut dyn View, port: &mut dyn Port) -> Result<usize, i32> {
        self.load_inner(v, port, true, false)
    }
    /// The system's own names only (`system_name`), each whole: for a
    /// client that leaves the apps' files on the volume and asks Storage
    /// for them (`direct`). What apps store cannot make this fail or grow.
    pub fn load_system(&mut self, v: &mut dyn View, port: &mut dyn Port) -> Result<usize, i32> {
        self.load_inner(v, port, false, true)
    }
    fn load_inner(&mut self, v: &mut dyn View, port: &mut dyn Port, lazy: bool, system: bool) -> Result<usize, i32> {
        self.ready = false;
        self.epoch = 0;
        self.evict_on_commit.clear();
        self.ask(port, HELLO, 0, 0, 0, DIR, &[], &mut 0)?;
        let mut dirs = alloc::vec![String::from(DIR)];
        let mut files = 0;
        while let Some(dir) = dirs.pop() {
            let mut cookie = 0;
            loop {
                let r = self.ask(port, LIST, 0, cookie, 0, &dir, &[], &mut 0)?;
                // The window is used again for each file read below.
                let page = port.data().to_vec();
                let mut at = 0;
                while let Some((e, to)) = entry(&page, at) {
                    at = to;
                    // A name that is not text was not made by this client.
                    let Ok(name) = core::str::from_utf8(e.name) else { continue };
                    if system && dir == DIR && !system_name(name) {
                        continue;
                    }
                    let mut path = dir.clone();
                    path.push('/');
                    path.push_str(name);
                    if e.mode & 0xf000 == 0x4000 {
                        v.loaded(&path, None, e.mtime);
                        dirs.push(path);
                        continue;
                    }
                    let is_sys = system || (dir == DIR && name.starts_with('.'));
                    if lazy && !is_sys && e.size > KEEP as u64 {
                        v.loaded_remote(&path, e.size, e.mtime);
                        files += 1;
                        continue;
                    }
                    let Some(mut data) = room(e.size) else {
                        if is_sys {
                            return Err(ENOMEM);
                        }
                        continue;
                    };
                    while (data.len() as u64) < e.size {
                        // Kept short would be worse than not there (a passcode record).
                        if self.ask(port, READ, 0, data.len() as u64, 0, &path, &[], &mut 0)?.value == 0 {
                            return Err(EIO);
                        }
                        data.extend_from_slice(port.data());
                    }
                    if data.len() <= KEEP {
                        v.set_stored(&path, Some(data.clone()));
                    }
                    v.loaded(&path, Some(data), e.mtime);
                    files += 1;
                }
                if !r.more {
                    break;
                }
                cookie = r.value;
            }
        }
        self.ready = true;
        // With `system`, Storage may hold changes an earlier client made
        // straight on the volume (`direct`) and did not commit before it
        // faulted: only a commit makes the next fsync's answer true.
        self.dirty = system;
        self.age = 0;
        Ok(files)
    }

    /// One request about a file this client does not hold: it is on the
    /// volume and Storage answers for it (`path` and `path2` as Storage
    /// takes them, without "/data/"; `who` the app it is made for), on the
    /// write-back's mount and after the request it has on its way. The
    /// answer's data is the port's. What it changes is committed as the
    /// write-back's own changes are: by the next sync, or by a pass soon.
    #[allow(clippy::too_many_arguments)]
    pub fn direct(&mut self, v: &mut dyn View, port: &mut dyn Port, op: u32, flags: u32, offset: u64, mode: u32, time: u32,
                  path: &[u8], path2: &[u8], who: &[u8], data: &[u8]) -> Result<Reply, i32> {
        self.settle(v, port);
        if !self.ready {
            return Err(EIO);
        }
        let r = Req { op, flags, offset, len: 0, mode, time, epoch: self.epoch };
        let a = port.call_full(&r, path, path2, who, data);
        let reads = matches!(op, LIST | READ | STAT | STATFS | HCLOSE) || (op == HOPEN && flags & (CREATE | TRUNC) == 0);
        // (A request that failed may have changed something first.)
        self.dirty |= !reads;
        if a.status == ESTALE {
            self.ready = false;
        }
        if a.status == 0 { Ok(a) } else { Err(a.status) }
    }
    /// The head of a request `direct` would make, for a client that sends
    /// it itself and does not wait (the file bridge's HSEND): None while
    /// the write-back's own request is on its way, or with no volume. What
    /// it changes waits for a commit as `direct`'s changes do; its answer's
    /// status goes to `direct_landed`.
    pub fn direct_req(&mut self, op: u32, flags: u32, offset: u64, mode: u32, time: u32) -> Option<Req> {
        if !self.ready || self.flight.is_some() {
            return None;
        }
        self.dirty |= !matches!(op, LIST | READ | STAT | STATFS);
        Some(Req { op, flags, offset, len: 0, mode, time, epoch: self.epoch })
    }
    pub fn direct_landed(&mut self, status: i32) {
        if status == ESTALE {
            self.ready = false;
        }
    }
    /// A file is on its way to Storage in pieces (`pass`): nothing else
    /// may send a file in pieces until it is there (Storage stages one).
    pub fn staging(&self) -> bool {
        self.stage.is_some()
    }

    /// Stream one chunk (up to `DATA_MAX` = 60 KiB) of a disk-backed file directly from Storage.
    pub fn read_chunk(&mut self, v: &mut dyn View, port: &mut dyn Port, path: &str, offset: u64, max_len: usize) -> Result<Vec<u8>, i32> {
        self.settle(v, port);
        if !self.ready {
            return Err(EIO);
        }
        let want = max_len.min(DATA_MAX) as u32;
        self.ask(port, READ, 0, offset, want, path, &[], &mut 0)?;
        Ok(port.data().to_vec())
    }

    /// A file represented only by metadata in the bridge has no pending
    /// PUT. Mutate it on the same mount and commit lane as the write-back.
    /// Never fall back to writing the empty placeholder on failure.
    pub fn write_remote(&mut self, v: &mut dyn View, port: &mut dyn Port, path: &str, at: u64,
                        append: bool, data: &[u8], now: u32) -> Result<(usize, u64, u64), i32> {
        self.settle(v, port);
        if !self.ready || self.pending(v, Some(path)) {
            return Err(EIO);
        }
        let flags = WRITE_RESULT | if append { APPEND } else { 0 };
        let r = self.ask(port, WRITE, flags, at, now, path, data, &mut 0)?;
        let reply = port.data();
        if reply.len() != 16 || r.value > data.len() as u64 {
            return Err(EIO);
        }
        Ok((r.value as usize, le64(reply, 0), le64(reply, 8)))
    }
    pub fn resize_remote(&mut self, v: &mut dyn View, port: &mut dyn Port, path: &str, len: u64, now: u32) -> Result<(), i32> {
        self.settle(v, port);
        if !self.ready || self.pending(v, Some(path)) {
            return Err(EIO);
        }
        self.ask(port, TRUNCATE, 0, len, now, path, &[], &mut 0).map(|_| ())
    }

    /// One pass of the runtime's loop: at most `PASS` requests, and a commit
    /// when due.
    pub fn pass(&mut self, v: &mut dyn View, port: &mut dyn Port) -> u32 {
        // A request on its way: nothing more until Storage has answered it.
        if let Some(f) = self.flight.take() {
            match port.answer() {
                None => {
                    self.flight = Some(f);
                    return 0;
                }
                Some(r) => self.land(v, f, r),
            }
        }
        for b in &mut self.bad {
            b.wait = b.wait.saturating_sub(1);
        }
        if !self.wants.is_empty() {
            return self.pass_wanted(v, port);
        }
        let mut used = self.run_sending(v, port, PASS, None, true);
        if self.flight.is_some() {
            return used;
        }
        self.age = if self.dirty { self.age.saturating_add(1) } else { 0 };

        // Between files, not in the middle of one: when nothing is left to
        // send, or `LINGER` passes after the first change not committed.
        if self.dirty && self.ready && self.stage.is_none() && (self.age >= LINGER || v.changed().is_empty()) {
            if self.sent(port, true, COMMIT, 0, 0, 0, DIR, &[], Then::Commit, &mut used) {
                return used;
            }
            if self.commit(port, &mut used) {
                for p in self.evict_on_commit.drain(..) {
                    v.evict_clean(&p);
                }
            }
        }
        used
    }
    /// The answer to the request that was on its way, as `run` would have
    /// taken it had it waited.
    fn land(&mut self, v: &mut dyn View, f: Flight, r: Reply) {
        let r = self.answered(f.op, r);
        match f.then {
            Then::Dir(path) => self.done(v, path, r.err()),
            Then::Gone(path) => {
                let e = r.err().filter(|&e| e != ENOENT);
                if e.is_none() {
                    self.gone(v, &path);
                }
                self.done(v, path, e)
            }
            Then::Piece { mut st, end, last, keep } => {
                let e = r.err();
                if e.is_none() && !last {
                    st.at = end;
                    self.stage = Some(st);
                    return;
                }
                if e.is_none() {
                    if keep.is_none() && end > KEEP {
                        self.evict_on_commit.push(st.path.clone());
                    }
                    v.set_stored(&st.path, keep);
                }
                self.done(v, st.path, e)
            }
            Then::Commit => {
                self.dirty = r.is_err();
                if r.is_err() {
                    // A sync waiting on it is not durable: EIO, as `sync` says.
                    let waiting: Vec<usize> = (0..self.wants.len()).filter(|&i| !self.pending(v, self.wants[i].scope.as_deref())).collect();
                    for i in waiting.into_iter().rev() {
                        self.give(i, Err(Why::Io));
                    }
                } else {
                    for p in self.evict_on_commit.drain(..) {
                        v.evict_clean(&p);
                    }
                    self.settle_wants(v);
                }
            }
        }
    }
    /// Wait for the request on its way, if there is one (`sync`, before
    /// anything else uses the port).
    pub fn settle(&mut self, v: &mut dyn View, port: &mut dyn Port) {
        if let Some(f) = self.flight.take() {
            let r = port.finish();
            self.land(v, f, r);
        }
    }
    /// Write back now what is in `scope` (a file, a folder and all under
    /// it, or everything) and commit: what fsync, fdatasync and sync wait
    /// for. At most `SYNC` requests; returns how many were sent, and `Ok`
    /// only if every file in scope is on the volume as it is now (or gone
    /// from it, if it was removed) and would survive a power cut.
    pub fn sync(&mut self, v: &mut dyn View, port: &mut dyn Port, scope: Option<&str>) -> (Result<(), Why>, u32) {
        self.settle(v, port);
        // What the caller waits for is tried now, however long it had to wait.
        for b in &mut self.bad {
            if within(&b.path, scope) {
                b.wait = 0;
            }
        }
        // A replacement of a file nobody is waiting for while there is one
        // somebody is starts over later (one written to since does anyway).
        if let Some(st) = &self.stage {
            if !within(&st.path, scope) && self.pending(v, scope) {
                // Nothing of it shows on the volume: the file there is as it was.
                v.set_changed(&st.path, true);
                self.stage = None;
            }
        }
        let mut used = self.run(v, port, SYNC, scope);
        let bad = self.bad.iter().find(|b| within(&b.path, scope)).map(|b| b.why);
        let r = match bad {
            _ if !self.ready => Err(Why::Io),
            Some(why) => Err(why),
            // Nothing could be sent: a removal held back by a save that failed.
            None if self.pending(v, scope) && used == 0 => Err(Why::Io),
            None if self.pending(v, scope) => Err(Why::Later),
            None if self.dirty && !self.commit(port, &mut used) => Err(Why::Io),
            None => Ok(()),
        };
        if r.is_ok() {
            for p in self.evict_on_commit.drain(..) {
                v.evict_clean(&p);
            }
        }
        // What this committed answers the syncs waiting for it too.
        if r.is_ok() && scope.is_none() {
            self.settle_wants(v);
        }
        (r, used)
    }
    /// Why the path is not stored as it is now, if a save found that out.
    pub fn failure(&self, path: &str) -> Option<Why> {
        self.bad.iter().find(|b| b.path == path).map(|b| b.why)
    }

    /// One request. `Err`: its status, when that is not 0.
    fn ask(&mut self, port: &mut dyn Port, op: u32, flags: u32, offset: u64, time: u32, path: &str, data: &[u8], used: &mut u32) -> Result<Reply, i32> {
        *used += 1;
        let r = port.call(&self.req(op, flags, offset, time), rel(path), data);
        self.answered(op, r)
    }
    fn req(&self, op: u32, flags: u32, offset: u64, time: u32) -> Req {
        // `mode`: a file's or folder's permission bits; for READ, how much.
        let mode = match op {
            READ => if time != 0 { time.min(DATA_MAX as u32) } else { DATA_MAX as u32 },
            MKDIR => 0o755,
            _ => 0o644,
        };
        Req { op, flags, offset, len: 0, mode, time, epoch: self.epoch }
    }
    /// The request `op` was sent with `send`, if `sending` and the port can:
    /// the pass ends there, and `then` takes the answer (`land`).
    fn sent(&mut self, port: &mut dyn Port, sending: bool, op: u32, flags: u32, offset: u64, time: u32, path: &str, data: &[u8], then: Then, used: &mut u32) -> bool {
        if !sending || !port.send(&self.req(op, flags, offset, time), rel(path), data) {
            return false;
        }
        *used += 1;
        self.flight = Some(Flight { op, then });
        true
    }
    /// An answer to request `op`: `Err` its status, when that is not 0.
    fn answered(&mut self, op: u32, r: Reply) -> Result<Reply, i32> {
        if op == HELLO {
            self.epoch = r.epoch;
        }
        match r.status {
            0 => {
                self.dirty |= op >= PUT && op != COMMIT && op != FSYNC;
                Ok(r)
            }
            e => {
                // ESTALE: Storage mounted the volume again. It is as it was
                // at some earlier commit, and what was sent since is not there.
                self.ready &= e != ESTALE;
                Err(e)
            }
        }
    }
    fn commit(&mut self, port: &mut dyn Port, used: &mut u32) -> bool {
        let ok = self.ask(port, COMMIT, 0, 0, 0, DIR, &[], used).is_ok();
        self.dirty = !ok;
        ok
    }

    fn pending(&self, v: &dyn View, scope: Option<&str>) -> bool {
        self.stage.as_ref().is_some_and(|st| within(&st.path, scope)) || v.changed().iter().any(|p| within(p, scope))
    }
    fn run(&mut self, v: &mut dyn View, port: &mut dyn Port, budget: u32, scope: Option<&str>) -> u32 {
        self.run_sending(v, port, budget, scope, false)
    }
    /// `run`; with `sending`, the first request the port can send without
    /// waiting ends the run, its answer due on a later pass.
    fn run_sending(&mut self, v: &mut dyn View, port: &mut dyn Port, budget: u32, scope: Option<&str>, sending: bool) -> u32 {
        let mut used = 0;
        while self.ready && used < budget && self.pending(v, scope) && self.flight.is_none() {
            let Some(mut st) = self.stage.take() else {
                let Some(path) = self.pick(v, scope) else { break };
                v.set_changed(&path, false);
                if key(&path).is_none() {
                    continue; // never kept: nothing to send, nothing to remove
                }
                let r = if v.is_dir(&path) {
                    if self.sent(port, sending, MKDIR, FORCE, 0, 0, &path, &[], Then::Dir(path.clone()), &mut used) {
                        break;
                    }
                    self.ask(port, MKDIR, FORCE, 0, 0, &path, &[], &mut used).err()
                } else if let Some(data) = v.contents(&path) {
                    if v.stored(&path) == Some(data) {
                        self.forget(&path); // opened for writing, not changed
                    } else {
                        self.stage = Some(Stage { time: v.mtime(&path), path, at: 0 });
                    }
                    continue;
                } else {
                    if self.sent(port, sending, REMOVE, 0, 0, 0, &path, &[], Then::Gone(path.clone()), &mut used) {
                        break;
                    }
                    // ENOENT: the volume has no such name, which is what was wanted.
                    let r = self.ask(port, REMOVE, 0, 0, 0, &path, &[], &mut used).err().filter(|&e| e != ENOENT);
                    if r.is_none() {
                        self.gone(v, &path);
                    }
                    r
                };
                self.done(v, path, r);
                continue;
            };
            // Written to (or removed) since it was staged: it is queued
            // again, and what was sent of it shows nowhere.
            let Some(data) = v.contents(&st.path).filter(|_| !v.changed().contains(st.path.as_str())) else { continue };
            let end = (st.at + PIECE).min(data.len());
            let last = end == data.len();
            let flags = FORCE | if st.at == 0 { FIRST } else { 0 } | if last { LAST } else { 0 };
            if sending && port.send(&self.req(PUT, flags, st.at as u64, st.time), rel(&st.path), &data[st.at..end]) {
                // What the volume holds once this is the last piece: the file as it was sent.
                let keep = (last && data.len() <= KEEP).then(|| data.to_vec());
                used += 1;
                self.flight = Some(Flight { op: PUT, then: Then::Piece { st, end, last, keep } });
                break;
            }
            let r = self.ask(port, PUT, flags, st.at as u64, st.time, &st.path, &data[st.at..end], &mut used).err();
            if r.is_none() && !last {
                st.at = end;
                self.stage = Some(st);
                continue;
            }
            if r.is_none() {
                let keep = (data.len() <= KEEP).then(|| data.to_vec());
                if keep.is_none() && data.len() > KEEP {
                    self.evict_on_commit.push(st.path.clone());
                }
                v.set_stored(&st.path, keep);
            }
            self.done(v, st.path, r);
        }
        used
    }
    /// `path`'s removal is on the volume.
    fn gone(&mut self, v: &mut dyn View, path: &str) {
        v.set_stored(path, None);
        v.removed(path);
        // There is room again: saves that found none need not wait.
        for b in &mut self.bad {
            if b.why != Why::Io {
                b.wait = 0;
            }
        }
    }
    /// A request for `path` was answered `r`. A failure keeps the path
    /// queued: nothing of a replacement shows on the volume.
    fn done(&mut self, v: &mut dyn View, path: String, r: Option<i32>) {
        let tries = self.bad.iter().find(|b| b.path == path).map_or(0, |b| b.tries);
        self.forget(&path);
        let Some(r) = r else { return };
        v.set_changed(&path, true);
        let (why, wait) = match r {
            ESTALE => return,
            ENOSPC | ENOTEMPTY => (Why::Full, u16::MAX),
            EDQUOT => (Why::Quota, u16::MAX),
            _ => {
                // The old file, or the new one if only the reply was lost.
                v.set_stored(&path, None);
                (Why::Io, WAIT << tries.min(4))
            }
        };
        let size = v.contents(&path).map_or(0, |d| d.len());
        self.bad.push(Bad { path, why, tries: tries.saturating_add(1), wait, size });
    }
    /// The next path to work on: a file or folder to write (one the caller
    /// waits for first; a folder sorts before what is in it), else a name
    /// to remove (the last in order: what is in a folder before the
    /// folder). While any save is failing the names a rename left are held
    /// back; other removals do not wait (they may be what makes room).
    fn pick(&self, v: &dyn View, scope: Option<&str>) -> Option<String> {
        let (mut write, mut gone, mut free): (Option<&String>, Option<&String>, Option<&String>) = (None, None, None);
        let mut failing = false;
        for p in v.changed() {
            let bad = self.bad.iter().find(|b| b.path == *p);
            let waiting = bad.is_some_and(|b| b.wait > 0 && (b.why == Why::Io || Some(b.size) == v.contents(p).map(<[u8]>::len)));
            let wanted = scope.is_some() && within(p, scope);
            if v.is_dir(p) || v.contents(p).is_some() {
                failing |= bad.is_some();
                if !waiting && (write.is_none() || (wanted && !write.is_some_and(|w| within(w, scope)))) {
                    write = Some(p);
                }
            } else if !waiting {
                gone = Some(p);
                if !v.renamed(p) {
                    free = Some(p);
                }
            }
        }
        write.or(if failing { free } else { gone }).cloned()
    }
    fn forget(&mut self, path: &str) {
        // There is at most one (`done` forgets before it adds).
        if let Some(i) = self.bad.iter().position(|b| b.path == path) {
            self.bad.swap_remove(i);
        }
    }
}

/// Keeps one app's fsync and sync calls from holding the runtime: each app
/// may send `BURST` requests at once and one more every `REFILL_NS` after
/// (2 MiB, then 1 MiB a second). An app that has used more than that is not
/// served (`ready`) until it is back within its allowance; the call that
/// went over is answered late (`charge` says how late).
pub struct Limiter {
    /// Requests used beyond what has come back (the allowance is `BURST`
    /// minus this): zero to start with, so the static takes no image bytes.
    spent: [i32; APPS],
    last: [u64; APPS],
}
const APPS: usize = 16;
pub const BURST: i32 = 256;
pub const REFILL_NS: u64 = 8_000_000;

impl Limiter {
    pub const fn new() -> Self {
        Limiter { spent: [0; APPS], last: [0; APPS] }
    }
    pub fn ready(&mut self, app: usize, now_ns: u64) -> bool {
        let a = app % APPS;
        let add = now_ns.saturating_sub(self.last[a]) / REFILL_NS;
        if add >= self.spent[a] as u64 {
            self.spent[a] = 0;
            self.last[a] = now_ns;
        } else {
            self.spent[a] -= add as i32;
            self.last[a] += add * REFILL_NS;
        }
        self.spent[a] < BURST
    }
    /// Count `used` requests; returns for how long the app is over.
    pub fn charge(&mut self, app: usize, used: u32) -> u64 {
        let a = app % APPS;
        self.spent[a] = self.spent[a].saturating_add(used.min(i32::MAX as u32) as i32).min(BURST + (1 << 20));
        (self.spent[a] - BURST).max(0) as u64 * REFILL_NS
    }
}
