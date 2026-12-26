//! Shared mappings (`MAP_SHARED`) of `/data` files that Storage holds open.
//!
//! The runtime has no page cache: a mapping is the app's own pages, read
//! from the file when it is mapped. Two rules keep it the file all the same:
//!
//! 1. Whatever is written to the file (write, pwrite, a truncation, another
//!    mapping's write-back) is copied into every mapping of it at once
//!    (`written`, `cut`). So a mapping differs from its file only where its
//!    own process wrote into it and has not written back.
//! 2. Write-back (`sync`: msync, munmap, the process's end) sends exactly
//!    those bytes, and by rule 1 they reach the other mappings too.
//!
//! So a write-back never puts an old byte over a newer one. What remains
//! unlike Linux: what a process writes into a mapping is seen by read() and
//! by other mappings only after its write-back.
//!
//! Everything here is plain: the app's memory and the file are the caller's
//! (`Mem`, `Store`), so the host tests run it over the shipped file bridge
//! and Storage (tests/integration/scenarios/filebridge.rs).
use super::vma::Va;
use alloc::vec::Vec;

/// [start, end) of a process's memory is file `ino` from `offset`, open as
/// `handle`. `writes`: the descriptor it was mapped from may write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Map {
    pub start: Va,
    pub end: Va,
    pub ino: u64,
    pub handle: u64,
    pub offset: u64,
    pub writes: bool,
}

/// The memory of process `who` (the caller's number for it).
pub trait Mem {
    /// None: not all there (unmapped since, or no page to be had).
    fn read(&mut self, who: usize, va: Va, len: usize) -> Option<Vec<u8>>;
    fn write(&mut self, who: usize, va: Va, data: &[u8]);
}
/// The files, by Storage's handle.
pub trait Store {
    fn size(&mut self, handle: u64) -> u64;
    /// The bytes there (fewer at the file's end), None if it cannot be read.
    fn read(&mut self, handle: u64, at: u64, len: usize) -> Option<Vec<u8>>;
    /// Whether all of it was written.
    fn write(&mut self, handle: u64, at: u64, data: &[u8]) -> bool;
}

/// `data` is now in file `ino` at `at`: every mapping of it has it too,
/// but `from` (the mapping it came from).
pub fn written(maps: &[(usize, Map)], from: Option<(usize, Va)>, ino: u64, at: u64, data: &[u8], mem: &mut impl Mem) {
    let end = at + data.len() as u64;
    for (who, m) in maps.iter().filter(|(who, m)| m.ino == ino && from != Some((*who, m.start))) {
        let (lo, hi) = (at.max(m.offset), end.min(m.offset + (m.end - m.start) as u64));
        if lo < hi {
            mem.write(*who, m.start + (lo - m.offset) as Va, &data[(lo - at) as usize..(hi - at) as usize]);
        }
    }
}

/// File `ino` now ends at `size`: what its mappings hold past that is zero
/// (so that nothing cut off comes back if the file grows again).
pub fn cut(maps: &[(usize, Map)], ino: u64, size: u64, mem: &mut impl Mem) {
    let zero = [0u8; 4096];
    for (who, m) in maps.iter().filter(|(_, m)| m.ino == ino) {
        let mut va = m.start + size.saturating_sub(m.offset).min((m.end - m.start) as u64) as Va;
        while va < m.end {
            let n = ((m.end - va) as usize).min(zero.len());
            mem.write(*who, va, &zero[..n]);
            va += n as Va;
        }
    }
}

/// Write-back of [from, to) of process `who`: where a writable mapping of
/// its differs from the file, those bytes go to the file and to the file's
/// other mappings; never past the file's end (as on Linux). At most `piece`
/// bytes a request. False if the file refused some (the owner's quota, a
/// full volume, a fault).
pub fn sync(maps: &[(usize, Map)], who: usize, from: Va, to: Va, piece: usize, mem: &mut impl Mem, store: &mut impl Store) -> bool {
    let mut ok = true;
    for (_, m) in maps.iter().filter(|(w, m)| *w == who && m.writes && m.start < to && from < m.end) {
        let (lo, hi) = (m.start.max(from), m.end.min(to));
        let at = m.offset + (lo - m.start) as u64;
        let mut left = ((hi - lo) as u64).min(store.size(m.handle).saturating_sub(at)) as usize;
        let mut done = 0usize;
        while left > 0 {
            let n = left.min(piece);
            let (va, file_at) = (lo + done as Va, at + done as u64);
            done += n;
            left -= n;
            // (A page the app unmapped since is not the file's any more.)
            let Some(mine) = mem.read(who, va, n) else { continue };
            // Without the file's bytes nobody can say which are new: none is written.
            let Some(theirs) = store.read(m.handle, file_at, n) else {
                ok = false;
                continue;
            };
            let n = n.min(theirs.len());
            let differs = |k: usize| mine[k] != theirs[k];
            let Some(first) = (0..n).find(|&k| differs(k)) else { continue };
            let last = (0..n).rev().find(|&k| differs(k)).unwrap_or(first);
            // The other mappings get each changed run alone: what lies
            // between two runs may be their own unwritten bytes.
            let mut k = first;
            while k <= last {
                if !differs(k) {
                    k += 1;
                    continue;
                }
                let run = (k..=last).find(|&j| !differs(j)).unwrap_or(last + 1);
                written(maps, Some((who, m.start)), m.ino, file_at + k as u64, &mine[k..run], mem);
                k = run;
            }
            // (Between its first and last change the mapping has the file's own bytes.)
            if !store.write(m.handle, file_at + first as u64, &mine[first..=last]) {
                ok = false;
                break;
            }
        }
    }
    ok
}

/// [from, to) of a process's memory is unmapped or mapped anew: what is left
/// of its mappings there. One cut in the middle is two.
pub fn unmap(maps: &mut Vec<Map>, from: Va, to: Va) {
    let mut kept = Vec::with_capacity(maps.len() + 1);
    for m in maps.drain(..) {
        if to <= m.start || m.end <= from {
            kept.push(m);
            continue;
        }
        if m.start < from {
            kept.push(Map { end: from, ..m });
        }
        if to < m.end {
            kept.push(Map { start: to, offset: m.offset + (to - m.start) as u64, ..m });
        }
    }
    *maps = kept;
}
