//! The files apps see, by path: `Files`, which the system calls and the
//! runtime's own saves use.
//!
//! On AArch32 it is the in-memory file system itself (fs.rs, with the
//! operations of fileops.rs): the /apps image, the writable layer and /data,
//! which data.rs writes back to Storage.
//!
//! On AArch64 (and in the host tests, tests/integration filebridge.rs) /data
//! is the file bridge's (component 29, services/files),
//! which holds Storage's window and the write-back: every path under /data
//! goes there (datalink.rs), the rest stays here. A call an app makes names
//! the app (`Who`: its owner and the manifest it runs under, `Runtime::who`)
//! and the bridge applies the policy's path rule to it again, so an app's
//! calls reach only its own view; the runtime's own requests (its settings,
//! the consent answers, the Bluetooth bonds, an uninstalled app's files)
//! name nobody (`Who::RUNTIME`). `contents` and `writable`, which lend the
//! bytes themselves, are for the files here only: a /data file is read and
//! written through `with`, `read_at`, `write_as` and `replace`.
#[cfg(all(target_os = "none", not(target_arch = "aarch64")))]
use super::fs::{Fs, Stat};
#[cfg(all(target_os = "none", not(target_arch = "aarch64")))]
use alloc::{string::String, vec::Vec};

#[cfg(all(target_os = "none", not(target_arch = "aarch64")))]
pub type Files = Fs;
#[cfg(all(target_os = "none", not(target_arch = "aarch64")))]
pub type Who = ();

/// AArch32: the app named in a call changes nothing (the runtime holds /data).
#[cfg(all(target_os = "none", not(target_arch = "aarch64")))]
impl Fs {
    pub fn local(&self) -> &Fs {
        self
    }
    pub fn local_mut(&mut self) -> &mut Fs {
        self
    }
    #[inline]
    pub fn stat_as(&self, _: &Who, path: &str) -> Option<Stat> {
        self.stat(path)
    }
    #[inline]
    pub fn list_as(&self, _: &Who, path: &str) -> Vec<(String, bool)> {
        self.list(path)
    }
    #[inline]
    pub fn mkdir_as(&mut self, _: &Who, path: &str) -> Result<(), i32> {
        self.mkdir(path)
    }
    #[inline]
    pub fn unlink_as(&mut self, _: &Who, path: &str, dir: bool) -> Result<(), i32> {
        self.unlink(path, dir)
    }
    #[inline]
    pub fn rename_as(&mut self, _: &Who, from: &str, to: &str) -> Result<(), i32> {
        self.rename(from, to)
    }
    #[inline]
    pub fn create_as(&mut self, _: &Who, path: &str, create: bool, truncate: bool, now: u32) -> bool {
        self.create(path, create, truncate, now)
    }
    #[inline]
    pub fn write_as(&mut self, _: &Who, path: &str, at: u64, append: bool, data: &[u8], now: u32) -> Result<super::fileops::Written, i32> {
        self.write_at(path, at, append, data, now)
    }
    #[inline]
    pub fn resize_as(&mut self, _: &Who, path: &str, len: u64, now: u32) -> Result<(), i32> {
        self.resize(path, len, now)
    }
    #[inline]
    pub fn read_at_as(&self, _: &Who, path: &str, offset: u64, len: usize) -> Option<Vec<u8>> {
        self.read_at(path, offset, len)
    }
    #[inline]
    pub fn mark_twin_dirty(&mut self) {}
    #[inline]
    pub fn take_twin_dirty(&mut self) -> bool {
        false
    }
    #[inline]
    pub fn take_settings_dirty(&mut self) -> bool {
        false
    }
}
#[cfg(all(target_os = "none", not(target_arch = "aarch64")))]
impl super::Runtime {
    /// Who app `i` is to the files (nobody but the runtime holds them here).
    #[inline]
    pub fn who(&self, _i: usize, _path: &str) -> Who {}
}

#[cfg(any(target_arch = "aarch64", not(target_os = "none")))]
pub use bridged::*;
#[cfg(any(target_arch = "aarch64", not(target_os = "none")))]
mod bridged {
    use super::super::data;
    use super::super::fs::{Fs, Stat, S_IFDIR, S_IFMT};
    use alloc::string::String;
    use alloc::vec::Vec;

    const ENOENT: i32 = -2;
    const EXDEV: i32 = -18;

    /// Who a call is made for: an app's owner name, the origin and text of
    /// the manifest it runs under (policy.rs `Profile`); the runtime itself
    /// when the owner is empty.
    #[derive(Clone)]
    pub struct Who {
        pub owner: String,
        pub origin: u8,
        pub manifest: String,
    }
    impl Who {
        pub const RUNTIME: Who = Who { owner: String::new(), origin: 2, manifest: String::new() };
        /// An app the bridge serves nothing of but /data's own listing: "/"
        /// can own no name (sentinel/common.rs `owns_data`).
        pub fn nobody() -> Who {
            Who { owner: String::from("/"), origin: 2, manifest: String::new() }
        }
    }

    /// Paths the file bridge holds.
    pub fn bridged(path: &str) -> bool {
        path == data::DIR || path.strip_prefix(data::DIR).is_some_and(|r| r.starts_with('/'))
    }

    pub struct Files {
        local: Fs,
        twin_dirty: bool,
        settings_dirty: bool,
    }
    impl Files {
        pub fn new(image: &'static [u8]) -> Files {
            Files { local: Fs::new(image), twin_dirty: false, settings_dirty: false }
        }
        #[inline]
        pub fn note_mutation(&mut self, path: &str) {
            match super::super::twin::classify_twin_path(path) {
                super::super::twin::TwinPathKind::Tracked => self.twin_dirty = true,
                super::super::twin::TwinPathKind::Settings => self.settings_dirty = true,
                super::super::twin::TwinPathKind::Ignored => {}
            }
        }
        #[inline]
        pub fn mark_twin_dirty(&mut self) {
            self.twin_dirty = true;
        }
        #[inline]
        pub fn take_twin_dirty(&mut self) -> bool {
            core::mem::replace(&mut self.twin_dirty, false)
        }
        #[inline]
        pub fn take_settings_dirty(&mut self) -> bool {
            core::mem::replace(&mut self.settings_dirty, false)
        }
        /// The files here: the image and the layer over it (appstore.rs's
        /// /apps, the USB push, /tmp).
        pub fn local(&self) -> &Fs {
            &self.local
        }
        pub fn local_mut(&mut self) -> &mut Fs {
            &mut self.local
        }
        pub fn files(&self) -> usize {
            self.local.files()
        }
        pub fn image_contents(&self, path: &str) -> Option<&'static [u8]> {
            self.local.image_contents(path)
        }
        /// A file of a mounted VBDL1 bundle (fs.rs `bundle_file`); never /data.
        pub fn bundle_file(&self, path: &str) -> Option<&super::super::fs::BundleBacking> {
            self.local.bundle_file(path)
        }
        /// The bytes of a file here; None for /data (`with`, `read_at_as`).
        pub fn contents(&self, path: &str) -> Option<&[u8]> {
            if bridged(path) { None } else { self.local.contents(path) }
        }
        /// A file here to write in place; None for /data (`write_as`, `replace`).
        pub fn writable(&mut self, path: &str, create: bool, truncate: bool, now: u32) -> Option<&mut Vec<u8>> {
            if bridged(path) {
                return None;
            }
            let out = self.local.writable(path, create, truncate, now);
            if out.is_some() {
                match super::super::twin::classify_twin_path(path) {
                    super::super::twin::TwinPathKind::Tracked => self.twin_dirty = true,
                    super::super::twin::TwinPathKind::Settings => self.settings_dirty = true,
                    super::super::twin::TwinPathKind::Ignored => {}
                }
            }
            out
        }
        /// Written since boot rather than shipped in the image (every /data file).
        pub fn from_layer(&self, path: &str) -> bool {
            if bridged(path) {
                self.stat(path).is_some_and(|s| s.mode & S_IFMT != S_IFDIR)
            } else {
                self.local.from_layer(path)
            }
        }

        // ---- the runtime's own word (Who::RUNTIME) ----
        pub fn stat(&self, path: &str) -> Option<Stat> {
            self.stat_as(&Who::RUNTIME, path)
        }
        pub fn is_dir(&self, path: &str) -> bool {
            self.stat(path).is_some_and(|s| s.mode & S_IFMT == S_IFDIR)
        }
        pub fn list(&self, path: &str) -> Vec<(String, bool)> {
            self.list_as(&Who::RUNTIME, path)
        }
        pub fn with<R>(&self, path: &str, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
            if bridged(path) {
                return data::read(&Who::RUNTIME, path).map(|d| f(&d));
            }
            #[cfg(target_os = "none")]
            if let Some(b) = self.local.bundle_file(path) {
                return super::super::appstore::read_bundle_slice(&mut data::AppWindow, b, 0, b.len as usize).map(|d| f(&d));
            }
            self.local.with(path, f)
        }
        pub fn replace(&mut self, path: &str, bytes: &[u8], now: u32) -> bool {
            let ok = if !bridged(path) {
                self.local.replace(path, bytes, now)
            } else {
                data::replace(&Who::RUNTIME, path, bytes, now).is_ok()
            };
            if ok {
                self.note_mutation(path);
            }
            ok
        }
        pub fn mkdir(&mut self, path: &str) -> Result<(), i32> {
            self.mkdir_as(&Who::RUNTIME, path)
        }
        pub fn unlink(&mut self, path: &str, dir: bool) -> Result<(), i32> {
            self.unlink_as(&Who::RUNTIME, path, dir)
        }
        pub fn rename(&mut self, from: &str, to: &str) -> Result<(), i32> {
            self.rename_as(&Who::RUNTIME, from, to)
        }
        /// `path` is not there (for /data: the bridge answered ENOENT, not
        /// some other failure such as EIO after a fault in it).
        pub fn absent(&self, path: &str) -> bool {
            if bridged(path) { data::absent(&Who::RUNTIME, path) } else { self.local.stat(path).is_none() }
        }
        /// Does the volume hold exactly `bytes` for the runtime's file `path`?
        pub fn saved(&self, path: &str, bytes: &[u8]) -> bool {
            if bridged(path) { data::stored(path, bytes) } else { self.local.saved(path, bytes) }
        }

        // ---- for an app (`Runtime::who`) ----
        pub fn stat_as(&self, who: &Who, path: &str) -> Option<Stat> {
            if bridged(path) { data::stat(who, path) } else { self.local.stat(path) }
        }
        pub fn list_as(&self, who: &Who, path: &str) -> Vec<(String, bool)> {
            if bridged(path) { data::list(who, path) } else { self.local.list(path) }
        }
        pub fn mkdir_as(&mut self, who: &Who, path: &str) -> Result<(), i32> {
            if bridged(path) { data::mkdir(who, path) } else { self.local.mkdir(path) }
        }
        pub fn unlink_as(&mut self, who: &Who, path: &str, dir: bool) -> Result<(), i32> {
            let res = if bridged(path) { data::unlink(who, path, dir) } else { self.local.unlink(path, dir) };
            if res.is_ok() {
                self.note_mutation(path);
            }
            res
        }
        /// A rename within /data, or within the rest, moves the file; one
        /// across (/tmp to /data, /data to /tmp) copies it, then removes the
        /// old name, as a move between file systems does.
        pub fn rename_as(&mut self, who: &Who, from: &str, to: &str) -> Result<(), i32> {
            let res = match (bridged(from), bridged(to)) {
                (true, true) => data::rename(who, from, to),
                (false, false) => self.local.rename(from, to),
                (true, false) => {
                    let st = data::stat(who, from).ok_or(ENOENT)?;
                    if st.mode & S_IFMT == S_IFDIR {
                        return Err(EXDEV);
                    }
                    let bytes = data::read(who, from).filter(|v| v.len() as u64 == st.size).ok_or(data::proto::EIO)?;
                    self.local.publish(to, bytes, st.mtime, || data::unlink(who, from, false))
                }
                (false, true) => {
                    let st = self.local.stat(from).ok_or(ENOENT)?;
                    if st.mode & S_IFMT == S_IFDIR {
                        return Err(EXDEV);
                    }
                    let bytes = self.local.contents(from).ok_or(ENOENT)?;
                    data::replace(who, to, bytes, st.mtime)?;
                    self.local.unlink(from, false)
                }
            };
            if res.is_ok() {
                self.note_mutation(from);
                self.note_mutation(to);
            }
            res
        }
        pub fn create_as(&mut self, who: &Who, path: &str, create: bool, truncate: bool, now: u32) -> bool {
            let ok = if bridged(path) { data::create(who, path, create, truncate, now) } else { self.local.create(path, create, truncate, now) };
            if ok && truncate {
                self.note_mutation(path);
            }
            ok
        }
        pub fn write_as(&mut self, who: &Who, path: &str, at: u64, append: bool, bytes: &[u8], now: u32) -> Result<super::super::fileops::Written, i32> {
            let res = if bridged(path) { data::write_at(who, path, at, append, bytes, now) } else { self.local.write_at(path, at, append, bytes, now) };
            if res.as_ref().is_ok_and(|w| w.count > 0) {
                self.note_mutation(path);
            }
            res
        }
        pub fn resize_as(&mut self, who: &Who, path: &str, len: u64, now: u32) -> Result<(), i32> {
            let res = if bridged(path) { data::resize(who, path, len, now) } else { self.local.resize(path, len, now) };
            if res.is_ok() {
                self.note_mutation(path);
            }
            res
        }
        pub fn read_at_as(&self, who: &Who, path: &str, offset: u64, len: usize) -> Option<Vec<u8>> {
            if bridged(path) {
                return data::read_at(who, path, offset, len);
            }
            #[cfg(target_os = "none")]
            if let Some(b) = self.local.bundle_file(path) {
                // Pages a mapping of the file brought in already (a library
                // another process loaded): no Storage read, no chunk check.
                if let Some(d) = super::super::memory::pagein::cached_bundle(b).and_then(|o| o.read_cached(offset, len)) {
                    return Some(d);
                }
                return super::super::appstore::read_bundle_slice(&mut data::AppWindow, b, offset, len);
            }
            self.local.read_at(path, offset, len)
        }
    }

    impl super::super::Runtime {
        /// Who app `i` is to the file bridge, for a call about `path`: its
        /// owner and manifest (only paths the bridge holds need them).
        pub fn who(&self, i: usize, path: &str) -> Who {
            match self.apps[i].as_ref() {
                Some(app) if bridged(path) => {
                    let p = self.profile(i);
                    Who { owner: app.owner.clone(), origin: p.origin as u8, manifest: String::from(p.text()) }
                }
                _ => Who::nobody(),
            }
        }
    }
}
