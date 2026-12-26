//! What the system calls do to a file by its path, on the in-memory file
//! system (fs.rs): read a range, open (make or empty), write at an offset,
//! resize, replace whole. The Open Runtime runs these on its own files; on
//! AArch64 the file bridge (services/files, component 29) runs the same
//! functions on /data, which the runtime forwards there (vfs.rs). The host
//! tests (tests/integration) build this file with fs.rs.
//!
//! Sizes come from apps, so they only grow through `vma::resize_file`
//! (bounded at 16 MiB, fallible: EFBIG, ENOSPC), never a wrap or an abort.
use super::fs::Fs;
use alloc::vec::Vec;

const EIO: i32 = -5;

/// Progress of one write. Append can start elsewhere than the caller's offset.
#[derive(Debug, PartialEq, Eq)]
pub struct Written {
    pub count: usize,
    pub end: u64,
}

impl Fs {
    /// `f` over the bytes of a regular file.
    pub fn with<R>(&self, path: &str, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.contents(path).map(f)
    }
    /// At most `len` bytes of a regular file from `offset` (none past its end).
    pub fn read_at(&self, path: &str, offset: u64, len: usize) -> Option<Vec<u8>> {
        let c = self.contents(path)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(c.len());
        let end = start.saturating_add(len).min(c.len());
        Some(c[start..end].to_vec())
    }
    /// open(): the file is there afterwards (made if `create`, emptied if
    /// `truncate`); false if it is not and cannot be. Opening a file that is
    /// there without `truncate` changes nothing (as on Linux): its bytes are
    /// not sent to Storage again, and a large /data file whose bytes are on
    /// the volume only (fs.rs `remote_size`) is not taken for an empty one.
    pub fn create(&mut self, path: &str, create: bool, truncate: bool, now: u32) -> bool {
        if !truncate {
            if let Some(s) = self.stat(path) {
                return s.mode & super::fs::S_IFMT == super::fs::S_IFREG;
            }
        }
        self.writable(path, create, truncate, now).is_some()
    }
    /// write(): `data` at `at` (or at the end, `append`); the count and offset after it.
    pub fn write_at(&mut self, path: &str, at: u64, append: bool, data: &[u8], now: u32) -> Result<Written, i32> {
        // Even append leaves the offset alone. Validate the file without
        // copying it up, changing mtime, or dirtying a disk-only entry.
        if data.is_empty() {
            return self.stat(path).filter(|s| s.mode & super::fs::S_IFMT == super::fs::S_IFREG)
                .map(|_| Written { count: 0, end: at }).ok_or(EIO);
        }
        let content = self.writable(path, false, false, now).ok_or(EIO)?;
        let start = if append { content.len() as u64 } else { at };
        let end = start.saturating_add(data.len() as u64);
        super::vma::resize_file(content, end, false)?;
        let start = start as usize;
        content[start..start + data.len()].copy_from_slice(data);
        Ok(Written { count: data.len(), end })
    }
    /// truncate() and ftruncate(): ENOENT if there is no such file.
    pub fn resize(&mut self, path: &str, len: u64, now: u32) -> Result<(), i32> {
        match self.writable(path, false, false, now) {
            Some(data) => super::vma::resize_file(data, len, true),
            None => Err(-2),
        }
    }
    /// The runtime's own saves (settings, consent answers, bonds): the file
    /// made or emptied, then `data`. False: it cannot be made, or no memory.
    pub fn replace(&mut self, path: &str, data: &[u8], now: u32) -> bool {
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(data.len()).is_err() {
            return false;
        }
        bytes.extend_from_slice(data);
        self.publish(path, bytes, now, || Ok(())).is_ok()
    }
    /// Does the volume hold exactly `data` for this /data file, as far as
    /// the write-back knows (services/storage/writeback.rs `stored`)?
    pub fn saved(&self, path: &str, data: &[u8]) -> bool {
        self.stored.get(path).is_some_and(|d| d.as_slice() == data)
    }
}
