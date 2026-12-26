//! The data volume: where VioletFS sits on Storage's disk, and the rule for
//! formatting it. Hardware-free (the host tests run it on the test disk).
//!
//! The disk driver hands over one extent of sectors (block.rs and emmc.rs say
//! which). Its first eight sectors are the volume's header; the next eight
//! are the key block (crypt/keys.rs: the volume key wrapped under the device
//! root key and the passcode); the filesystem takes the rest, encrypted
//! sector by sector under the volume key (`crypt::open`, XTS-AES-256).
//! mount.rs gets the volume key from the key block; this file only uses it.
//!
//! The header (sector 0 and a copy in sector 1) says "a filesystem was made
//! here, this many sectors, under this cipher". It is written after `format`
//! finished, and it is what makes formatting happen once:
//!   - no header and nothing that mounts: format, then write the header
//!     (a format that was cut short is simply done again);
//!   - a header: mount. If that fails, nothing is formatted: under a cipher
//!     a wrong key looks like an empty disk, and the files of a volume that
//!     only failed to open must not be erased. /data is then unavailable and
//!     Storage's diagnostic says so.
//!   - a header of the earlier, unencrypted builds (`Head::Plain`): never
//!     mounted, neither as it is nor through the cipher. mount.rs erases it
//!     and makes a new encrypted volume (`erase`); nothing is moved over.
use crate::blockdev::BlockDev;
use super::crypt;
use super::violetfs::{crc32, Error, Fs};

/// Sectors `first..first + count` of a device, and nothing else of it.
#[derive(Clone)]
pub struct Part<D: BlockDev> {
    dev: D,
    first: u64,
    count: u64,
}
impl<D: BlockDev> Part<D> {
    pub fn new(dev: D, first: u64, count: u64) -> Self {
        Part { dev, first, count }
    }
    fn at(&self, lba: u64, bytes: usize) -> Result<u64, ()> {
        let n = (bytes / 512) as u64;
        if bytes % 512 != 0 || lba.checked_add(n).map_or(true, |end| end > self.count) {
            return Err(());
        }
        Ok(self.first + lba)
    }
}
impl<D: BlockDev> BlockDev for Part<D> {
    fn sectors(&self) -> u64 {
        self.count
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
        let at = self.at(lba, buf.len())?;
        self.dev.read(at, buf)
    }
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), ()> {
        let at = self.at(lba, buf.len())?;
        self.dev.write(at, buf)
    }
    fn flush(&mut self) -> Result<(), ()> {
        self.dev.flush()
    }
    fn discard(&mut self, lba: u64, sectors: u64) -> Result<(), ()> {
        if lba.checked_add(sectors).map_or(true, |end| end > self.count) {
            return Err(());
        }
        self.dev.discard(self.first + lba, sectors)
    }
}

/// A device that may not be there yet: the filesystem is a static built
/// before the disk is known, and gets its device when the volume opens.
pub struct Slot<D: BlockDev>(pub Later<D>);

/// An Option whose empty value is all zero bytes. Option may mark None with
/// another value, and one nonzero byte in Storage's 55 KB static server puts
/// all of it in the package (storage.rs MOUNT).
#[repr(u8)]
pub enum Later<T> {
    Empty = 0,
    Held(T),
}
impl<T> Later<T> {
    pub fn as_ref(&self) -> Option<&T> {
        match self {
            Later::Empty => None,
            Later::Held(t) => Some(t),
        }
    }
    pub fn as_mut(&mut self) -> Option<&mut T> {
        match self {
            Later::Empty => None,
            Later::Held(t) => Some(t),
        }
    }
}
impl<D: BlockDev> BlockDev for Slot<D> {
    fn sectors(&self) -> u64 {
        self.0.as_ref().map_or(0, |d| d.sectors())
    }
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.0.as_mut().ok_or(())?.read(lba, buf)
    }
    fn write(&mut self, lba: u64, buf: &[u8]) -> Result<(), ()> {
        self.0.as_mut().ok_or(())?.write(lba, buf)
    }
    fn flush(&mut self) -> Result<(), ()> {
        self.0.as_mut().ok_or(())?.flush()
    }
    fn discard(&mut self, lba: u64, sectors: u64) -> Result<(), ()> {
        self.0.as_mut().ok_or(())?.discard(lba, sectors)
    }
    fn mac(&self, kind: u8, parts: &[&[u8]]) -> Option<[u8; 32]> {
        self.0.as_ref()?.mac(kind, parts)
    }
    fn side_read(&mut self, k: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.0.as_mut().ok_or(())?.side_read(k, buf)
    }
    fn side_write(&mut self, k: u64, buf: &[u8]) -> Result<(), ()> {
        self.0.as_mut().ok_or(())?.side_write(k, buf)
    }
}

/// What the filesystem sits on.
pub type Stack<D> = Slot<crypt::Dev<Part<D>>>;

pub const HEADER: u64 = 8;
/// The key block's sectors, after the header.
pub const KEYS: u64 = crypt::HEADER_SECTORS;
const TAG: &[u8] = b"VioletOS data volume v1\n";
/// The smallest extent worth a filesystem: 64 blocks after the header and the key block.
pub const MIN_SECTORS: u64 = HEADER + KEYS + 64 * 8;

/// The cipher in the header: 2 is XTS-AES-256 under the key block that
/// follows the header (crypt/). 1 was "none", the earlier builds' volume:
/// a filesystem in the clear right after the header.
const CIPHER: u32 = 2;
const PLAIN: u32 = 1;

fn header(sectors: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..TAG.len()].copy_from_slice(TAG);
    h[24..28].copy_from_slice(&CIPHER.to_le_bytes());
    h[28..36].copy_from_slice(&sectors.to_le_bytes());
    let sum = crc32(&h[..508]);
    h[508..].copy_from_slice(&sum.to_le_bytes());
    h
}

/// What the header sectors say.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Head {
    /// No header: nothing was made here, or making it was cut short.
    None,
    /// An earlier build's unencrypted volume.
    Plain,
    /// Ours: the filesystem's size in sectors.
    Ours(u64),
}
fn parse(h: &[u8; 512]) -> Result<Head, &'static [u8]> {
    let sum = u32::from_le_bytes([h[508], h[509], h[510], h[511]]);
    if &h[..TAG.len()] != TAG || crc32(&h[..508]) != sum {
        return Ok(Head::None);
    }
    let mut n = [0u8; 8];
    n.copy_from_slice(&h[28..36]);
    match u32::from_le_bytes(h[24..28].try_into().unwrap()) {
        CIPHER => Ok(Head::Ours(u64::from_le_bytes(n))),
        PLAIN => Ok(Head::Plain),
        _ => Err(b"DATA CIPHER"),
    }
}
/// The header of the extent `raw`: ours if either copy is, else an earlier
/// build's if either copy is one.
pub fn head<D: BlockDev>(raw: &mut D) -> Result<Head, &'static [u8]> {
    let mut found = Head::None;
    for copy in 0..2 {
        let mut h = [0u8; 512];
        raw.read(copy, &mut h).map_err(|_| b"DATA HEADER READ" as &[u8])?;
        match (parse(&h)?, found) {
            (Head::Ours(n), _) => return Ok(Head::Ours(n)),
            (Head::Plain, _) => found = Head::Plain,
            _ => {}
        }
    }
    Ok(found)
}

/// The key block's device: the extent from the end of the header on (the
/// key block in its first KEYS sectors, then the filesystem's ciphertext).
pub fn keyed<D: BlockDev>(raw: D) -> Part<D> {
    let count = raw.sectors().saturating_sub(HEADER);
    Part { dev: raw, first: HEADER, count }
}

/// Sectors at the start of an extent that `erase` overwrites: all of a
/// small volume, and the first megabyte of a large one, where VioletFS
/// keeps its superblocks and journal (about 10 s at the handset driver's
/// 100 KiB a second). The new filesystem's format then writes its inode
/// tables over the old ones' place.
pub const ERASE: u64 = 2048;

/// Before a new volume is made over an old one (an earlier build's
/// plaintext volume, or one whose root key is gone): the header's two
/// copies and sectors HEADER..ERASE become zeros, and that is flushed
/// before anything new is written. Sectors 2..HEADER are left as they are:
/// the volume never uses them, and in the first megabyte's volume they hold
/// mount.rs's record of where /data is. A larger extent's later blocks keep
/// what they held (file data of the old volume, in the clear for a
/// plaintext one) until they are reused: overwriting a gibibyte at the
/// eMMC's speed would take hours. docs/encryption-at-rest.md says so.
pub fn erase<D: BlockDev>(raw: &mut D) -> Result<(), &'static [u8]> {
    let end = raw.sectors().min(ERASE);
    let zero = [0u8; 8 * 512];
    raw.write(0, &zero[..2 * 512]).map_err(|_| b"DATA ERASE" as &[u8])?;
    if end > HEADER {
        let _ = raw.discard(HEADER, end - HEADER);
    }
    let mut at = HEADER;
    while at < end {
        let n = (end - at).min(8);
        raw.write(at, &zero[..n as usize * 512]).map_err(|_| b"DATA ERASE" as &[u8])?;
        at += n;
    }
    raw.flush().map_err(|_| b"DATA ERASE" as &[u8])
}

/// Inodes and journal slots for a new filesystem of `blocks` blocks: half
/// as many files as blocks (62 to 8192), and a small journal on a small
/// volume, where the default (64 slots and up) would take much of it. With
/// 16 slots a write is all-or-nothing a block at a time, with 32 nine.
pub fn shape(blocks: u64) -> (u32, u32) {
    let slots = match blocks {
        0..=255 => 16,
        256..=1023 => 32,
        _ => 0,
    };
    ((blocks / 2).clamp(62, 8192) as u32, slots)
}

/// Open the volume on `raw` under `key` (the volume key mount.rs unwrapped
/// from the key block) and mount its filesystem into `fs`, formatting it only
/// the first time (the rule is at the top of this file), and only if
/// `fresh`: a volume that was made and filled before (mount.rs's record
/// says so) and is not there now is lost, "DATA LOST", not made again
/// empty. mount.rs passes `fresh` also for a key block it made just now
/// (nothing could have been kept under that key). `Ok(true)` when it was
/// formatted now. An error is a short text for the diagnostic; the
/// filesystem is then not mounted and nothing was erased.
pub fn open<D: BlockDev + Clone>(fs: &mut Fs<Stack<D>>, raw: D, key: &[u8; 32], fresh: bool) -> Result<bool, &'static [u8]> {
    let mut head_dev = raw.clone();
    let total = raw.sectors();
    if total < MIN_SECTORS {
        return Err(b"DATA EXTENT SMALL");
    }
    let known = match head(&mut head_dev)? {
        Head::Ours(n) => Some(n),
        Head::None => None,
        // Never read through the cipher, never in the clear (mount.rs erases it).
        Head::Plain => return Err(b"DATA PLAINTEXT"),
    };
    let room = (total - HEADER - KEYS) / 8 * 8;
    let sectors = match known {
        Some(n) if n % 8 == 0 && n >= MIN_SECTORS - HEADER - KEYS && n <= room => n,
        Some(_) => return Err(b"DATA HEADER BOUNDS"),
        None => room,
    };
    *fs.device() = Slot(Later::Held(crypt::open(Part { dev: raw, first: HEADER, count: KEYS + sectors }, key)));
    let mounted = fs.mount();
    let formatted = match (mounted, known) {
        (Ok(()), _) => false,
        // Nothing was ever made here (or making it was cut short).
        (Err(Error::NotFormatted), None) if !fresh => return Err(b"DATA LOST"),
        (Err(Error::NotFormatted), None) => {
            let (inodes, slots) = shape(sectors / 8);
            fs.format(inodes, slots).map_err(|_| b"DATA FORMAT" as &[u8])?;
            true
        }
        (Err(Error::Io), _) => return Err(b"DATA READ"),
        // A metadata block or the integrity record is not what the last
        // commit left (violetfs/seal.rs): nothing is served or written.
        (Err(Error::Integrity), _) => return Err(b"DATA INTEGRITY"),
        (Err(_), _) => return Err(b"DATA MOUNT"),
    };
    if known.is_none() {
        let h = header(sectors);
        for copy in 0..2 {
            head_dev.write(copy, &h).and_then(|_| head_dev.flush()).map_err(|_| b"DATA HEADER WRITE" as &[u8])?;
        }
    }
    Ok(formatted)
}
