//! Copy a recovered plaintext filesystem into a separate device one block
//! smaller (the encrypted volume needs one block for keys). Host only.
use super::*;
use alloc::vec;

impl<D: BlockDev> Fs<D> {
    fn indirect_reference(
        &mut self,
        blk: u32,
        depth: usize,
        wanted: u32,
    ) -> Result<Option<(u32, usize)>, Error> {
        for slot in 0..P as usize {
            let ptr = self.rd(blk, slot * 4)?;
            if ptr == wanted {
                return Ok(Some((blk, slot * 4)));
            }
            if depth > 1 && ptr != 0 {
                if let Some(reference) = self.indirect_reference(ptr, depth - 1, wanted)? {
                    return Ok(Some(reference));
                }
            }
        }
        Ok(None)
    }
    fn block_reference(&mut self, wanted: u32) -> Result<(u32, usize), Error> {
        for ino in 1..=self.g.inodes {
            let n = self.iget(ino)?;
            if n.mode == 0 {
                continue;
            }
            for (slot, &ptr) in n.ptr.iter().enumerate() {
                if ptr == wanted {
                    let (blk, at) = self.iat(ino)?;
                    return Ok((blk, at + 48 + slot * 4));
                }
                if slot >= 12 && ptr != 0 {
                    if let Some(reference) = self.indirect_reference(ptr, slot - 11, wanted)? {
                        return Ok(reference);
                    }
                }
            }
        }
        Err(Error::Corrupt)
    }

    /// Keep inode numbers, names, ownership, hard links, sparse files and quota
    /// rows intact. Read back every live block before the destination is mounted.
    pub fn copy_to_shorter_device(&mut self, dst: &mut impl BlockDev) -> Result<(), Error> {
        let old = self.g;
        let g = Geo::layout(dst.sectors() / SPB, old.inodes, old.slots).ok_or(Error::Invalid)?;
        if g.blocks.checked_add(1) != Some(old.blocks) || g.data_start != old.data_start {
            return Err(Error::Invalid);
        }
        let mut map = vec![0; (old.blocks as usize).div_ceil(8)];
        let report = self.check(&mut map, &mut vec![0; old.inodes as usize + 1])?;
        if report.free_blocks == 0 {
            return Err(Error::NoSpace);
        }
        let used = |b: u32| map[b as usize / 8] & (1 << (b % 8)) != 0;
        let last = g.blocks;
        let movement = if used(last) {
            let free = (g.data_start..last)
                .find(|&b| !used(b))
                .ok_or(Error::NoSpace)?;
            Some((free, self.block_reference(last)?))
        } else {
            None
        };
        let mut bytes = [0; BLOCK];
        let mut back = [0; BLOCK];
        for b in (0..old.blocks).filter(|&b| used(b)) {
            Self::dread(&mut self.dev, b, &mut bytes)?;
            if b < 2 {
                g.encode(&mut bytes);
            } else if (g.journal..g.state).contains(&b) {
                // The checked source has replayed every committed transaction.
                bytes.fill(0);
            } else if b == g.state {
                put32(&mut bytes, S_FREE, report.free_blocks - 1);
                if le32(&bytes, S_CURSOR) >= last {
                    put32(&mut bytes, S_CURSOR, g.data_start);
                }
                seal(&mut bytes);
            } else if (g.bitmap_start..g.itable_start).contains(&b) {
                for block in [Some(last), movement.map(|m| m.0)].into_iter().flatten() {
                    if b == g.bitmap_start + block / BITS {
                        let bit = (block % BITS) as usize;
                        bytes[bit / 8] |= 1 << (bit % 8);
                    }
                }
                seal(&mut bytes);
            } else if let Some((replacement, (container, offset))) = movement {
                if b == container {
                    put32(&mut bytes, offset, replacement);
                    seal(&mut bytes);
                }
            }
            let out = if b == last {
                movement.ok_or(Error::Corrupt)?.0
            } else {
                b
            };
            dst.write(out as u64 * SPB, &bytes).map_err(|_| Error::Io)?;
            dst.read(out as u64 * SPB, &mut back)
                .map_err(|_| Error::Io)?;
            if back != bytes {
                return Err(Error::Io);
            }
        }
        dst.flush().map_err(|_| Error::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdisk::TestDisk;
    use crate::{crypt, volume};
    #[test]
    fn migration_keeps_allocated_tail_sparse_bytes_links_and_quota_after_reopen() {
        let blocks = 320;
        for indirect in [false, true] {
            let original = TestDisk::new(blocks * 8);
            let mut old = Fs::new(original.clone());
            old.format(62, 32).unwrap();
            let creds = old.create(ROOT, b"networks", S_FILE | 0o600, 17).unwrap();
            let alias = old.create(ROOT, b"folder", S_DIR | 0o700, 17).unwrap();
            old.link(alias, b"saved", creds).unwrap();
            old.set_quota(17, 64, 9).unwrap();
            old.set_quota(83, 7, 3).unwrap(); // no files yet
            old.st_set(S_CURSOR, blocks as u32 - 1).unwrap();
            let offset = if indirect { 12 * B } else { 0 };
            old.write(creds, offset, b"synthetic saved Wi-Fi").unwrap();
            old.commit().unwrap();
            let inode = old.stat(creds).unwrap();
            assert_eq!(inode.ptr[if indirect { 12 } else { 0 }], blocks as u32 - 1);
            let src = original.image();
            let raw = TestDisk::new((blocks - 1) * 8 + 16);
            let key = [45; 32];
            let mut encrypted = crypt::open(volume::keyed(raw.clone()), &key);
            old.copy_to_shorter_device(&mut encrypted).unwrap();
            assert_eq!(original.image(), src);
            let mut restored = Fs::new(volume::Slot(volume::Later::Empty));
            volume::open(&mut restored, raw.clone(), &key, false).unwrap();
            restored.commit().unwrap();
            volume::open(&mut restored, raw.clone(), &key, false).unwrap();
            restored
                .check(&mut vec![0; blocks.div_ceil(8)], &mut vec![0; 63])
                .unwrap();
            assert_eq!(restored.lookup(ROOT, b"networks"), Ok(creds));
            assert_eq!(restored.lookup(alias, b"saved"), Ok(creds));
            assert_eq!(restored.stat(creds).unwrap().owner, 17);
            assert_eq!(restored.usage(83).unwrap().block_limit, 7);
            assert_eq!(restored.usage(17).unwrap().inode_limit, 9);
            let mut bytes = vec![0; offset as usize + 21];
            assert_eq!(restored.read(creds, 0, &mut bytes), Ok(bytes.len()));
            assert_eq!(&bytes[offset as usize..], b"synthetic saved Wi-Fi");
            assert!(bytes[..offset as usize].iter().all(|b| *b == 0));
            assert!(!raw
                .image()
                .windows(21)
                .any(|s| s == b"synthetic saved Wi-Fi"));
        }
    }
}
