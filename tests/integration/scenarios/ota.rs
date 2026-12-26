//! Full-system updates across restarts: what targets/qemu/test_ota.py
//! checked through Settings and a model bootloader, against the shipped
//! pieces themselves: the supervisor's manifest check (system/package-manager/
//! ota.rs) with the real P-256 verification (BearSSL, built for the host),
//! Storage's slot writer (services/storage/slotwrite.rs) and the slot
//! metadata and bootloader choice (targets/moto-g-pure/slot.rs `choose`).
//! The manifests are signed by tools/test_ota_bundle.py --fixtures
//! (tests/integration/run.sh makes them).
//!
//! The fakes are the disk (sectors in memory) and the restart. One real
//! slot switch across a real reboot stays in targets/qemu/test_system.py.
use crate::ota::{self, Mark, Refusal};
use crate::storage::slotwrite::slot::{Control, ACTIVE_TRIES};
use crate::storage::slotwrite::{Approvals, Error, Geometry, Medium, Sector, Updater, HASH_STEP};
use std::collections::BTreeMap;

include!(env!("VIOLET_PACKAGE_KEYS_RS"));

extern "C" {
    fn package_p256_verify(key: *const u8, hash: *const u8, signature: *const u8) -> i32;
}
pub fn p256(key: &[u8; 65], hash: &[u8; 32], signature: &[u8; 64]) -> bool {
    unsafe { package_p256_verify(key.as_ptr(), hash.as_ptr(), signature.as_ptr()) == 1 }
}
pub fn fixture(name: &str) -> Vec<u8> {
    let dir = std::env::var("OTA_FIXTURES").expect("OTA_FIXTURES: run through tests/integration/run.sh");
    std::fs::read(format!("{dir}/{name}")).unwrap_or_else(|e| panic!("{dir}/{name}: {e}"))
}

/// The boot disk: bootloader_control and two slots of 64 sectors.
const GEO: Geometry = Geometry { control: 4, first: [16, 16 + 64], sectors: 64 };
#[derive(Clone, Default)]
pub struct Disk {
    sectors: BTreeMap<u32, Sector>,
    flushes: u32,
}
impl Medium for Disk {
    fn read(&mut self, lba: u32) -> Result<Sector, ()> {
        Ok(self.sectors.get(&lba).copied().unwrap_or([0; 512]))
    }
    fn write(&mut self, lba: u32, s: &mut Sector) -> Result<(), ()> {
        self.sectors.insert(lba, *s);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), ()> {
        self.flushes += 1;
        Ok(())
    }
}
impl Disk {
    /// A phone that has always run slot A.
    fn factory() -> Disk {
        let mut d = Disk::default();
        let mut s = [0u8; 512];
        let mut c = Control::initial(0);
        c.set_suffix(0);
        s[..32].copy_from_slice(&c.encode());
        d.sectors.insert(GEO.control, s);
        d
    }
    fn control(&mut self) -> Control {
        Control::decode(&self.read(GEO.control).unwrap()).unwrap()
    }
    /// The bootloader: choose a slot (slot.rs `choose`, which spends a try
    /// of an unproven slot) and record it. None: nothing is bootable.
    fn bootloader(&mut self) -> Option<usize> {
        let mut c = self.control();
        let chosen = c.choose();
        let mut s = self.read(GEO.control).unwrap();
        s[..32].copy_from_slice(&c.encode());
        self.sectors.insert(GEO.control, s);
        chosen
    }
}

/// One boot of the system: Storage's updater for the slot the bootloader started.
struct Boot {
    slot: usize,
    updater: Updater,
    /// The running system's version (the rollback floor of what it accepts).
    version: u32,
}
fn boot(disk: &mut Disk, versions: [u32; 2]) -> Option<Boot> {
    let slot = disk.bootloader()?;
    let updater = Updater::from_control(Some(GEO), disk);
    assert_eq!(updater.running(), Some(slot));
    Some(Boot { slot, updater, version: versions[slot] })
}

impl Boot {
    /// What Settings > Updates does with a bundle (update.rs `command`:
    /// write, manifest, hash) and then the supervisor with "update apply":
    /// check the manifest Storage holds, compare the digest Storage read
    /// back, and only then switch slots.
    fn update(&mut self, disk: &mut Disk, manifest: &[u8], image: &[u8]) -> Result<ota::Manifest, String> {
        let mut sectors: Vec<Sector> = image.chunks(512).map(|c| {
            let mut s = [0u8; 512];
            s[..c.len()].copy_from_slice(c);
            s
        }).collect();
        self.updater.write(disk, 0, &mut sectors).map_err(|e| format!("write: {e:?}"))?;
        let mut m = [[0u8; 512]];
        m[0][..manifest.len().min(512)].copy_from_slice(&manifest[..manifest.len().min(512)]);
        self.updater.write(disk, GEO.sectors - 1, &mut m).map_err(|e| format!("manifest: {e:?}"))?;
        let mut hashed = 0;
        while hashed < sectors.len() as u32 {
            hashed = self.updater.hash(disk, hashed, (sectors.len() as u32 - hashed).min(HASH_STEP)).map_err(|e| format!("hash: {e:?}"))?;
        }
        self.apply(disk)
    }
    /// The supervisor's part ("update apply").
    fn apply(&mut self, disk: &mut Disk) -> Result<ota::Manifest, String> {
        let staged = self.updater.manifest(disk).map_err(|e| format!("{e:?}"))?;
        let m = ota::check(&staged, TARGET, KEYS, self.version, GEO.sectors, crate::open::sha256, p256).map_err(|e| format!("{e:?}"))?;
        let digest = self.updater.digest(m.sectors()).map_err(|e| format!("{e:?}"))?;
        ota::matches(&m, &digest).map_err(|e| format!("{e:?}"))?;
        self.updater.switch(disk, m.sectors(), &m.digest).map_err(|e| format!("{e:?}"))?;
        Ok(m)
    }
    /// The supervisor marks the slot once the system is healthy (ota.rs `Mark`).
    fn mark_when_healthy(&mut self, disk: &mut Disk) {
        let mut mark = Mark::new();
        assert!(!mark.due(false, 0), "nothing is marked before the system is healthy");
        assert!(mark.due(true, 10));
        let ok = self.updater.mark_successful(disk).is_ok();
        mark.result(ok, 10, 1);
        assert!(mark.done());
    }
}

#[test]
fn a_signed_update_is_staged_boots_as_a_trial_and_is_marked() {
    let (good, image) = (fixture("good.manifest"), fixture("image.bin"));
    let mut disk = Disk::factory();
    let mut a = boot(&mut disk, [2, 0]).unwrap();
    assert_eq!(a.slot, 0);
    let m = a.update(&mut disk, &good, &image).expect("a signed update is accepted");
    assert_eq!((m.version, m.layout), (3, ota::LAYOUT_QEMU));
    // The image is in slot B, byte for byte, and slot A is untouched.
    for (k, chunk) in image.chunks(512).enumerate() {
        assert_eq!(&disk.read(GEO.first[1] + k as u32).unwrap()[..chunk.len()], chunk);
    }
    assert!((GEO.first[0]..GEO.first[0] + GEO.sectors).all(|lba| !disk.sectors.contains_key(&lba)));
    let c = disk.control();
    assert!(c.slot(1).priority > c.slot(0).priority && !c.slot(1).successful && c.slot(1).tries == ACTIVE_TRIES);
    // Restart: the bootloader starts B as a trial; nothing more may be staged until it is proven.
    let mut b = boot(&mut disk, [2, 3]).unwrap();
    assert_eq!(b.slot, 1);
    assert_eq!(b.updater.proven(&mut disk), Ok(false));
    assert_eq!(disk.control().slot(1).tries, ACTIVE_TRIES - 1);
    assert_eq!(b.updater.write(&mut disk, 0, &mut [[1u8; 512]]), Err(Error::Trial));
    b.mark_when_healthy(&mut disk);
    assert_eq!(b.updater.proven(&mut disk), Ok(true));
    // Proven: later restarts stay on B and spend no tries.
    for _ in 0..10 {
        assert_eq!(disk.bootloader(), Some(1));
    }
    assert!(disk.control().slot(1).successful);
}

#[test]
fn older_forged_and_foreign_bundles_are_refused_and_nothing_changes() {
    let image = fixture("image.bin");
    let mut disk = Disk::factory();
    let mut a = boot(&mut disk, [4, 0]).unwrap();
    let before = disk.control().encode();
    // Older than the running system (version 3 against a floor of 4).
    assert_eq!(a.update(&mut disk, &fixture("good.manifest"), &image), Err(format!("{:?}", Refusal::Version)));
    a.version = 2;
    // A forged signature, a key this image does not trust, another device's bundle, an image too big for the slot.
    let mut forged = fixture("good.manifest");
    forged[ota::SIGNED + 5] ^= 1;
    for (bytes, why) in [(forged, Refusal::Signature), (fixture("wrong-key.manifest"), Refusal::Signature), (fixture("unknown-key.manifest"), Refusal::Key),
                         (fixture("other-target.manifest"), Refusal::Target), (fixture("huge.manifest"), Refusal::Size), (vec![0u8; 128], Refusal::Format)] {
        assert_eq!(a.update(&mut disk, &bytes, &image), Err(format!("{why:?}")));
    }
    // A signed manifest over a different image: the digest Storage read back does not match.
    let mut tampered = image.clone();
    tampered[100] ^= 0x80;
    assert_eq!(a.update(&mut disk, &fixture("good.manifest"), &tampered), Err(format!("{:?}", Refusal::Digest)));
    // A version field raised by hand is no longer what was signed.
    let mut raised = fixture("good.manifest");
    raised[8] = 9;
    assert_eq!(a.update(&mut disk, &raised, &image), Err(format!("{:?}", Refusal::Signature)));
    // Through all of it the running slot stays the one that boots. (The
    // inactive slot was made unbootable before its first sector was written.)
    let c = disk.control();
    assert_eq!(c.slot(0), Control::decode(&before).unwrap().slot(0));
    assert!(!c.bootable(1));
    assert_eq!(disk.bootloader(), Some(0));
}

#[test]
fn a_release_that_does_not_start_falls_back_after_six_tries() {
    let (good, image) = (fixture("good.manifest"), fixture("image.bin"));
    let mut disk = Disk::factory();
    let mut a = boot(&mut disk, [2, 0]).unwrap();
    a.update(&mut disk, &good, &image).unwrap();
    // The new system never gets far enough to mark itself: six tries, then the old slot.
    for attempt in 1..=ACTIVE_TRIES {
        assert_eq!(disk.bootloader(), Some(1), "attempt {attempt}");
    }
    assert_eq!(disk.bootloader(), Some(0), "fallback to the slot that worked");
    let c = disk.control();
    assert!(!c.bootable(1) && c.slot(0).successful);
    // Back on A, proven: the update can be tried again.
    let mut again = Updater::from_control(Some(GEO), &mut disk);
    assert_eq!(again.running(), Some(0));
    assert_eq!(again.proven(&mut disk), Ok(true));
    assert!(again.write(&mut disk, 0, &mut [[2u8; 512]]).is_ok());
}

#[test]
fn a_power_cut_before_the_switch_leaves_the_running_system() {
    // Everything up to `switch` leaves slot A the one that boots, whatever
    // was written; only the metadata write changes it.
    let (good, image) = (fixture("good.manifest"), fixture("image.bin"));
    let mut disk = Disk::factory();
    let mut a = boot(&mut disk, [2, 0]).unwrap();
    let mut sectors: Vec<Sector> = image.chunks(512).map(|c| {
        let mut s = [0u8; 512];
        s[..c.len()].copy_from_slice(c);
        s
    }).collect();
    a.updater.write(&mut disk, 0, &mut sectors).unwrap();
    let mut cut = disk.clone();
    assert_eq!(cut.bootloader(), Some(0), "half an image in B never boots");
    let mut m = [[0u8; 512]];
    m[0][..good.len()].copy_from_slice(&good);
    a.updater.write(&mut disk, GEO.sectors - 1, &mut m).unwrap();
    a.updater.hash(&mut disk, 0, sectors.len() as u32).unwrap();
    let mut cut = disk.clone();
    assert_eq!(cut.bootloader(), Some(0));
    // Hashing out of order, or a digest for fewer sectors, is not a digest.
    assert_eq!(a.updater.hash(&mut disk, 3, 1), Err(Error::Order));
    assert_eq!(a.updater.digest(sectors.len() as u32 - 1), Err(Error::Digest));
    a.apply(&mut disk).unwrap();
    assert_eq!(disk.bootloader(), Some(1));
    // Writes outside the inactive slot are refused.
    let mut b = Updater::from_control(Some(GEO), &mut disk);
    b.mark_successful(&mut disk).unwrap();
    assert_eq!(b.write(&mut disk, GEO.sectors - 1, &mut [[0u8; 512]; 2]), Err(Error::Bounds));
    assert_eq!(b.write(&mut disk, GEO.sectors, &mut [[0u8; 512]]), Err(Error::Bounds));
    // Without a known running slot nothing is allowed at all.
    let mut blind = Updater::new(Some(GEO), None);
    assert_eq!(blind.write(&mut disk, 0, &mut [[0u8; 512]]), Err(Error::Unavailable));
}

extern "C" {
    /// system/package-manager/verify.rs, the entry supervisor.c's
    /// `ota_request` calls on "update check" (digest null) and "update
    /// apply" (the digest Storage read back). Built by run.sh with
    /// VIOLET_SYSTEM_VERSION=4, the image's own rollback floor.
    fn ota_verify(manifest: *const u8, slot_sectors: u32, digest: *const u8, sectors: *mut u32, why: *mut u32) -> u32;
    /// The same for a manifest that carries its owner's key (supervisor.c `ota_checked`).
    fn ota_verify_owner(manifest: *const u8, slot_sectors: u32, digest: *const u8, approved: *const u8, sectors: *mut u32, why: *mut u32) -> u32;
}
/// (version, sectors, why) from the shipped entry.
fn shipped_verify(manifest: &[u8], digest: Option<[u8; 32]>) -> (u32, u32, u32) {
    let mut m = vec![0u8; ota::MANIFEST.max(manifest.len())];
    m[..manifest.len()].copy_from_slice(manifest);
    let (mut sectors, mut why) = (u32::MAX, u32::MAX);
    let d = digest.as_ref().map_or(core::ptr::null(), |d| d.as_ptr());
    let version = unsafe { ota_verify(m.as_ptr(), GEO.sectors, d, &mut sectors, &mut why) };
    (version, sectors, why)
}

#[test]
fn the_supervisors_own_check_applies_the_builds_floor_and_the_read_back_digest() {
    let image = fixture("image.bin");
    let digest = crate::open::sha256(&image);
    // Older than the image it runs in (version 3 against the build's floor of 4): refused (5).
    assert_eq!(shipped_verify(&fixture("good.manifest"), None), (0, 0, 5));
    assert_eq!(shipped_verify(&fixture("good.manifest"), Some(digest)), (0, 0, 5));
    // A newer signed release passes the check, and the apply with the
    // digest Storage read back.
    let release = fixture("release.manifest");
    let (version, sectors, why) = shipped_verify(&release, None);
    assert_eq!((version, why), (7, 0));
    assert_eq!(sectors as usize, image.len().div_ceil(512));
    assert_eq!(shipped_verify(&release, Some(digest)), (7, sectors, 0));
    // The same signed manifest with another image read back: refused (7) on apply.
    let mut other = digest;
    other[0] ^= 1;
    assert_eq!(shipped_verify(&release, Some(other)), (0, 0, 7));
    // Each refusal the supervisor reports, through the same entry.
    let mut forged = release.clone();
    forged[ota::SIGNED + 5] ^= 1;
    for (bytes, why) in [(forged, 4), (fixture("unknown-key.manifest"), 3), (fixture("other-target.manifest"), 2),
                         (fixture("version0.manifest"), 5), (vec![0u8; 512], 1)] {
        assert_eq!(shipped_verify(&bytes, None).2, why);
    }
}

fn shipped_owner_verify(manifest: &Sector, digest: Option<[u8; 32]>, approved: Option<[u8; 32]>) -> (u32, u32, u32) {
    let (mut sectors, mut why) = (u32::MAX, u32::MAX);
    let at = |d: &Option<[u8; 32]>| d.as_ref().map_or(core::ptr::null(), |d| d.as_ptr());
    let version = unsafe { ota_verify_owner(manifest.as_ptr(), GEO.sectors, at(&digest), at(&approved), &mut sectors, &mut why) };
    (version, sectors, why)
}

/// supervisor.c `ota_request`: the version, or the refusal; the image's
/// sectors and the manifest's key ID beside it.
fn ota_request(disk: &mut Disk, updater: &mut Updater, apply: bool, sectors: &mut u32, key: &mut u32) -> Result<u32, u32> {
    *sectors = 0;
    let m = updater.manifest(disk).map_err(|_| 8u32)?;
    *key = u32::from_le_bytes(m[4..8].try_into().unwrap());
    let approved = Approvals::<Disk>::staged(updater).approved();
    let mut checked = |digest| {
        let (version, n, why) = if *key == 3 { shipped_owner_verify(&m, digest, approved) } else { shipped_verify(&m, digest) };
        *sectors = n;
        if version == 0 { Err(why) } else { Ok((version, n)) }
    };
    let (version, n) = checked(None)?;
    if !apply {
        return Ok(version);
    }
    let digest = updater.digest(n).map_err(|_| 8u32)?;
    checked(Some(digest))?;
    updater.switch(disk, n, &digest).map_err(|_| 9u32)?;
    Ok(version)
}

/// One boot where the supervisor is the shipped check (its floor is 4, run.sh)
/// and the person answers on Display.
struct Phone {
    disk: Disk,
    updater: Updater,
}
impl Phone {
    fn start(mut disk: Disk) -> Phone {
        assert!(disk.bootloader().is_some());
        let updater = Updater::from_control(Some(GEO), &mut disk);
        Phone { disk, updater }
    }
    fn write(&mut self, first: u32, bytes: &[u8]) -> Result<(), Error> {
        let mut sectors: Vec<Sector> = bytes.chunks(512).map(|c| {
            let mut s = [0u8; 512];
            s[..c.len()].copy_from_slice(c);
            s
        }).collect();
        self.updater.write(&mut self.disk, first, &mut sectors)
    }
    fn manifest(&mut self, name: &str) {
        self.write(GEO.sectors - 1, &fixture(name)).unwrap();
    }
    fn request(&mut self, apply: bool) -> Result<u32, u32> {
        let (mut sectors, mut key) = (0, 0);
        ota_request(&mut self.disk, &mut self.updater, apply, &mut sectors, &mut key)
    }
    /// The person's yes to what Display read from Storage.
    fn approve(&mut self) {
        let staged = Approvals::<Disk>::staged(&mut self.updater);
        let digest = crate::open::sha256(staged.owner().unwrap());
        assert_eq!(staged.approved(), None);
        Approvals::<Disk>::approve(&mut self.updater, &digest, false).unwrap();
    }
    fn image(&mut self, image: &[u8]) -> Result<(), Error> {
        self.write(0, image)?;
        self.updater.hash(&mut self.disk, 0, image.len().div_ceil(512) as u32).map(|_| ())
    }
}

#[test]
fn an_owners_system_is_installed_only_with_the_persons_approval() {
    let image = fixture("image.bin");
    let mut p = Phone::start(Disk::factory());
    let untouched = p.disk.sectors.clone();
    // Everything else is checked first: too old (5), another board's (2), no key in it (1).
    for (name, why) in [("owner-old.manifest", 5), ("owner-target.manifest", 2), ("owner-fogona.manifest", 2), ("owner-bare.manifest", 1)] {
        p.manifest(name);
        assert_eq!(p.request(false), Err(why), "{name}");
    }
    let mut forged = fixture("owner.manifest");
    forged[132..197].copy_from_slice(&fixture("owner-other-key.manifest")[132..197]);
    p.write(GEO.sectors - 1, &forged).unwrap();
    p.approve();
    assert_eq!(p.request(false), Err(4), "an approval does not make up for a signature");

    // The running version again is fine (4, the build's floor), and waits for a yes.
    p.manifest("owner.manifest");
    assert_eq!(p.request(false), Err(10));
    assert_eq!(p.request(true), Err(10));
    assert_eq!(p.image(&image), Err(Error::Approval));
    assert_eq!(p.disk.sectors, untouched, "the fallback is as it was");
    // A yes to it does not cover the one that takes its place: not another
    // version, nor the same system under another key or name.
    p.approve();
    assert_eq!(p.request(false), Ok(4));
    for other in ["owner-new.manifest", "owner-other-key.manifest"] {
        p.manifest(other);
        assert_eq!(p.request(false), Err(10), "{other}");
    }
    let mut renamed = fixture("owner.manifest");
    renamed[198] = b'X';
    p.write(GEO.sectors - 1, &renamed).unwrap();
    assert_eq!(p.request(false), Err(10));

    p.manifest("owner.manifest");
    p.approve();
    // Another image than the one signed: the digest read back differs (7).
    let mut other = image.clone();
    other[700] ^= 1;
    p.image(&other).unwrap();
    assert_eq!(p.request(true), Err(7));
    p.image(&image).unwrap();
    assert_eq!(p.request(true), Ok(4));
    assert_eq!(p.disk.control().slot(1).tries, ACTIVE_TRIES);

    // It starts as a trial, marks itself, and the next one needs its own yes.
    let mut b = Phone::start(p.disk);
    assert_eq!(b.updater.running(), Some(1));
    b.updater.mark_successful(&mut b.disk).unwrap();
    b.manifest("owner.manifest");
    assert_eq!(b.request(false), Err(10));

    // Official updates are as they were, from an owner's system too.
    b.manifest("release.manifest");
    assert_eq!(b.request(false), Ok(7));
    b.image(&image).unwrap();
    assert_eq!(b.request(true), Ok(7));
    assert_eq!(b.disk.bootloader(), Some(0));
}

#[test]
fn an_approval_is_gone_after_a_restart() {
    let image = fixture("image.bin");
    let mut p = Phone::start(Disk::factory());
    p.manifest("owner.manifest");
    p.approve();
    p.image(&image).unwrap();
    // Cut the power before the switch: the same manifest must be approved again.
    let mut p = Phone::start(p.disk);
    assert_eq!(p.updater.running(), Some(0));
    p.manifest("owner.manifest");
    assert_eq!(p.request(false), Err(10));
    assert_eq!(p.image(&image), Err(Error::Approval));
}

#[test]
fn the_previous_system_starts_again_once_approved() {
    let image = fixture("image.bin");
    let mut a = Phone::start(Disk::factory());
    assert_eq!(a.updater.can_go_back(&mut a.disk), Ok(false), "nothing ran before");
    a.manifest("release.manifest");
    a.image(&image).unwrap();
    assert_eq!(a.request(true), Ok(7));
    let mut b = Phone::start(a.disk);
    assert_eq!(b.updater.can_go_back(&mut b.disk), Ok(false), "still a trial");
    b.updater.mark_successful(&mut b.disk).unwrap();
    assert_eq!(b.updater.can_go_back(&mut b.disk), Ok(true));
    assert_eq!(b.updater.go_back(&mut b.disk), Err(Error::Approval));
    b.updater.approve_back(&mut b.disk).unwrap();
    b.updater.go_back(&mut b.disk).unwrap();
    // A starts as a counted trial and, healthy, stays.
    let mut a = Phone::start(b.disk);
    assert_eq!((a.updater.running(), a.disk.control().slot(0).tries), (Some(0), ACTIVE_TRIES - 1));
    a.updater.mark_successful(&mut a.disk).unwrap();
    assert_eq!(a.disk.bootloader(), Some(0));
    assert_eq!(a.updater.can_go_back(&mut a.disk), Ok(true), "and the other way round");
}

/// RAII guard so every test clears its thread-local slot handler on exit.
struct SlotHandlerGuard;
impl Drop for SlotHandlerGuard {
    fn drop(&mut self) {
        crate::filebridge::bridge::host_storage::set_slot_handler(None);
    }
}

/// A phone's slots and their writer, as storage.rs holds them: the QEMU phone's here, the Moto
/// G Play's in scenarios/try_first.rs.
pub trait Slots: Sized + 'static {
    type Medium;
    type Writer: Approvals<Self::Medium>;
    fn split(&mut self) -> (&mut Self::Medium, &mut Self::Writer);
    fn info(&mut self) -> u32;
    fn hash(&mut self, first: u32, count: u32) -> Result<u32, Error>;
    fn flush(&mut self) -> Result<(), ()>;
    fn write(&mut self, first: u32, sectors: &mut [Sector]) -> Result<(), Error>;
    fn read(&mut self, first: u32, sectors: &mut [Sector]) -> Result<(), Error>;
    /// supervisor.c `ota_request`.
    fn request(&mut self, apply: bool, sectors: &mut u32, key: &mut u32) -> Result<u32, u32>;
    fn can_go_back(&mut self) -> Result<bool, Error>;
    fn approve_back(&mut self) -> Result<(), Error>;
    fn go_back(&mut self) -> Result<(), Error>;
    /// The phone restarts: the bootloader chooses, and Storage starts anew.
    fn restarted(&mut self) -> Self;
}
impl Slots for (Disk, Updater) {
    type Medium = Disk;
    type Writer = Updater;
    fn split(&mut self) -> (&mut Disk, &mut Updater) {
        (&mut self.0, &mut self.1)
    }
    fn info(&mut self) -> u32 {
        self.1.info(&mut self.0)
    }
    fn hash(&mut self, first: u32, count: u32) -> Result<u32, Error> {
        self.1.hash(&mut self.0, first, count)
    }
    fn flush(&mut self) -> Result<(), ()> {
        self.0.flush()
    }
    fn write(&mut self, first: u32, sectors: &mut [Sector]) -> Result<(), Error> {
        self.1.write(&mut self.0, first, sectors)
    }
    fn read(&mut self, first: u32, sectors: &mut [Sector]) -> Result<(), Error> {
        self.1.read(&mut self.0, first, sectors)
    }
    fn request(&mut self, apply: bool, sectors: &mut u32, key: &mut u32) -> Result<u32, u32> {
        ota_request(&mut self.0, &mut self.1, apply, sectors, key)
    }
    fn can_go_back(&mut self) -> Result<bool, Error> {
        self.1.can_go_back(&mut self.0)
    }
    fn approve_back(&mut self) -> Result<(), Error> {
        self.1.approve_back(&mut self.0)
    }
    fn go_back(&mut self) -> Result<(), Error> {
        self.1.go_back(&mut self.0)
    }
    fn restarted(&mut self) -> Self {
        let mut disk = self.0.clone();
        assert!(disk.bootloader().is_some());
        let updater = Updater::from_control(Some(GEO), &mut disk);
        (disk, updater)
    }
}

/// storage.rs `ota::answer`.
fn answer(r: Result<u32, Error>) -> crate::protocol::Message {
    use crate::protocol::{Message, DENIED, INVALID, OFFLINE};
    match r {
        Ok(v) => Message::result(v),
        Err(Error::Bounds | Error::Order | Error::Trial | Error::Approval | Error::NoPrevious | Error::NothingToKeep) => Message::error(DENIED),
        Err(Error::Digest | Error::Metadata(_) | Error::NoTry) => Message::error(INVALID),
        Err(Error::Unavailable | Error::Io) => Message::error(OFFLINE),
    }
}

/// Mirror `services/storage/storage.rs` `ota::serve` over shared slots
/// so AArch64 `filebridge` (`services/files/server.rs` `UPDATE_*`) drives the shipped
/// slot writer end-to-end.
fn attach_slot_handler<S: Slots>(state: std::rc::Rc<std::cell::RefCell<S>>) -> SlotHandlerGuard {
    use crate::filebridge::bridge::proto;
    use crate::protocol::{Message, DENIED};
    crate::filebridge::bridge::host_storage::set_slot_handler(Some(Box::new(move |write, value, count, win| {
        let slots = &mut *state.borrow_mut();
        if !write && value == 0 && count == 0 {
            return Message::result(slots.info());
        }
        if write && value & proto::HASH != 0 {
            if count == 0 || count > HASH_STEP {
                return Message::error(DENIED);
            }
            return answer(slots.hash(value & !proto::HASH, count));
        }
        if write && count == 0 {
            return answer(slots.flush().map(|_| 0).map_err(|_| Error::Io));
        }
        if count == 0 || count as usize > 128 {
            return Message::error(DENIED);
        }
        let mut sectors: Vec<Sector> = (0..count as usize)
            .map(|k| {
                let mut s = [0u8; 512];
                if write {
                    s.copy_from_slice(&win[k * 512..(k + 1) * 512]);
                }
                s
            })
            .collect();
        let r = if write {
            slots.write(value, &mut sectors)
        } else {
            slots.read(value, &mut sectors).map(|_| {
                for (k, s) in sectors.iter().enumerate() {
                    win[k * 512..(k + 1) * 512].copy_from_slice(s);
                }
            })
        };
        match r {
            Ok(()) => Message::result(count),
            Err(e) => answer(Err(e)),
        }
    })));
    SlotHandlerGuard
}

/// Stage a chunk via Settings' `/data/settings.ota-staging` through the shipped AArch64 File Bridge.
fn bridge_stage_write(
    rt: &mut crate::filebridge::Runtime,
    who_settings: &crate::filebridge::Who,
    sector: u32,
    exact: u32,
    bytes: &[u8],
) -> Result<(crate::protocol::Message, u32), i32> {
    use crate::filebridge::{self as fb, bridge::proto};
    let path = "/data/settings.ota-staging";
    assert!(rt.fs.create_as(who_settings, path, true, true, 10));
    assert_eq!(rt.fs.write_as(who_settings, path, 0, false, bytes, 10).map(|w| w.end), Ok(bytes.len() as u64));
    fb::data::update(proto::UPDATE_WRITE, path, &[sector, exact])
}

#[test]
fn aarch64_file_bridge_stages_verifies_switches_and_marks_update() {
    use crate::filebridge::{self as fb, bridge::proto, App};
    use crate::protocol::{DENIED, OK};
    use std::cell::RefCell;
    use std::rc::Rc;

    let settings = Some(App { owner: "settings".into(), origin: 0, manifest: "caps: net system\n".into() });
    let notes = Some(App { owner: "notes".into(), origin: 2, manifest: String::new() });
    let (mut rt, bridge) = fb::phone(vec![settings, notes]);
    let who_settings = rt.who(0, "/data/settings.ota-staging");
    let who_notes = rt.who(1, "/data/notes");
    // Save ordinary user data to verify it survives the full OTA lifecycle untouched.
    assert!(rt.fs.create_as(&who_notes, "/data/notes", true, true, 1));
    assert_eq!(rt.fs.write_as(&who_notes, "/data/notes", 0, false, b"keep-across-ota", 1).map(|w| w.end), Ok(15));
    assert!(fb::data::sync(&mut rt.fs));

    let mut disk = Disk::factory();
    assert_eq!(disk.bootloader(), Some(0));
    let updater = Updater::from_control(Some(GEO), &mut disk);
    let slot_state = Rc::new(RefCell::new((disk, updater)));
    let _guard = attach_slot_handler(slot_state.clone());

    // UPDATE_INFO reports slot capacity, running slot A, and trial=0.
    let (info, _) = fb::data::update(proto::UPDATE_INFO, "", &[]).unwrap();
    assert_eq!(info.op, OK);
    assert_eq!(info.value & !(3 << 30), GEO.sectors);
    assert_eq!(info.value >> 31, 0, "running slot A");
    assert_eq!((info.value >> 30) & 1, 0, "slot A is proven");

    // Stage signed release v7 manifest via Settings' staging file and verify via supervisor `ota_verify` (floor 4).
    let manifest = fixture("release.manifest");
    let image = fixture("image.bin");
    let (r, written) = bridge_stage_write(&mut rt, &who_settings, GEO.sectors - 1, 512, &manifest).unwrap();
    assert_eq!((r.op, written), (OK, 1));
    assert!(rt.fs.absent("/data/settings.ota-staging"), "bridge unlinks staging file after write");
    let staged_manifest = {
        let mut s = slot_state.borrow_mut();
        let (d, u) = &mut *s;
        u.manifest(d).unwrap()
    };
    let (version, expected_sectors, why) = shipped_verify(&staged_manifest, None);
    assert_eq!((version, why), (7, 0));

    // Stream image in 4-sector (2 KiB) pieces through the File Bridge.
    let mut sector = 0u32;
    for chunk in image.chunks(4 * 512) {
        let (r, n) = bridge_stage_write(&mut rt, &who_settings, sector, 0, chunk).unwrap();
        assert_eq!(r.op, OK);
        assert_eq!(n, chunk.len().div_ceil(512) as u32);
        assert!(rt.fs.absent("/data/settings.ota-staging"));
        sector += n;
    }
    assert_eq!(sector, expected_sectors);

    // Read-back hash in two steps through the File Bridge.
    let (h1, _) = fb::data::update(proto::UPDATE_HASH, "", &[0, 5]).unwrap();
    assert_eq!((h1.op, h1.value), (OK, 5));
    let (h2, _) = fb::data::update(proto::UPDATE_HASH, "", &[5, expected_sectors - 5]).unwrap();
    assert_eq!((h2.op, h2.value), (OK, expected_sectors));

    // Supervisor `ota_verify` checks read-back digest and switches to slot B.
    {
        let mut s = slot_state.borrow_mut();
        let (d, u) = &mut *s;
        let digest = u.digest(expected_sectors).unwrap();
        assert_eq!(shipped_verify(&staged_manifest, Some(digest)), (7, expected_sectors, 0));
        u.switch(d, expected_sectors, &digest).unwrap();
    }

    // Reboot into trial slot B; restart File Bridge on the same Storage.
    fb::restart(&bridge, &mut rt);
    let who_settings = rt.who(0, "/data/settings.ota-staging");
    let who_notes = rt.who(1, "/data/notes");
    {
        let mut s = slot_state.borrow_mut();
        let (d, u) = &mut *s;
        assert_eq!(d.bootloader(), Some(1), "trial boots slot B");
        *u = Updater::from_control(Some(GEO), d);
    }

    // During trial, UPDATE_INFO reports running=b, trial=1, and UPDATE_WRITE is refused with DENIED.
    let (info, _) = fb::data::update(proto::UPDATE_INFO, "", &[]).unwrap();
    assert_eq!((info.op, info.value >> 31, (info.value >> 30) & 1), (OK, 1, 1));
    let (r, _) = bridge_stage_write(&mut rt, &who_settings, 0, 0, &[9u8; 512]).unwrap();
    assert_eq!(r.op, DENIED, "writes refused while running slot is a trial");

    // Supervisor marks slot B successful after healthy period; UPDATE_INFO now reports trial=0.
    {
        let mut s = slot_state.borrow_mut();
        let (d, u) = &mut *s;
        let mut mark = Mark::new();
        assert!(!mark.due(false, 0));
        assert!(mark.due(true, 20));
        assert_eq!(u.mark_successful(d), Ok(true));
        mark.result(true, 20, 1);
        assert!(mark.done());
        for _ in 0..5 {
            assert_eq!(d.bootloader(), Some(1));
        }
    }
    let (info, _) = fb::data::update(proto::UPDATE_INFO, "", &[]).unwrap();
    assert_eq!((info.op, info.value >> 31, (info.value >> 30) & 1), (OK, 1, 0));
    assert_eq!(rt.fs.read_at_as(&who_notes, "/data/notes", 0, 64).as_deref(), Some(&b"keep-across-ota"[..]));
}

/// `Medium` adapter over `services/storage/tests/testdisk.rs` for torn-sector & reorder power-cut sweeps.
struct TestDiskMedium(crate::testdisk::TestDisk);
impl Medium for TestDiskMedium {
    fn read(&mut self, lba: u32) -> Result<Sector, ()> {
        use crate::blockdev::BlockDev;
        let mut s = [0u8; 512];
        self.0.read(u64::from(lba), &mut s)?;
        Ok(s)
    }
    fn write(&mut self, lba: u32, s: &mut Sector) -> Result<(), ()> {
        use crate::blockdev::BlockDev;
        self.0.write(u64::from(lba), s)
    }
    fn flush(&mut self) -> Result<(), ()> {
        use crate::blockdev::BlockDev;
        self.0.flush()
    }
}

#[test]
fn power_cut_sweep_over_slotwrite_preserves_bootable_slot_and_recovers() {
    let manifest = fixture("release.manifest");
    let image = fixture("image.bin");
    let total_sectors = (GEO.first[1] + GEO.sectors + 4) as usize;
    let mut raw = vec![0u8; total_sectors * 512];
    // Populate slot A with recognizable factory bytes so we verify zero corruption across every cut.
    for s in 0..GEO.sectors as usize {
        raw[(GEO.first[0] as usize + s) * 512..(GEO.first[0] as usize + s + 1) * 512].fill((0xa0 + (s % 13)) as u8);
    }
    let slot_a_snapshot = raw[GEO.first[0] as usize * 512..(GEO.first[0] + GEO.sectors) as usize * 512].to_vec();
    let mut c = Control::initial(0);
    c.set_unbootable(1).unwrap();
    c.set_suffix(0);
    raw[GEO.control as usize * 512..GEO.control as usize * 512 + 32].copy_from_slice(&c.encode());

    let td = crate::testdisk::TestDisk::from_image(raw);
    td.record();
    let mut med = TestDiskMedium(td.clone());
    let mut u = Updater::from_control(Some(GEO), &mut med);
    let mut sectors: Vec<Sector> = image.chunks(512).map(|ch| {
        let mut s = [0u8; 512];
        s[..ch.len()].copy_from_slice(ch);
        s
    }).collect();
    let n_sectors = sectors.len() as u32;
    u.write(&mut med, 0, &mut sectors).unwrap();
    let mut m_sec = [[0u8; 512]];
    m_sec[0][..manifest.len()].copy_from_slice(&manifest);
    u.write(&mut med, GEO.sectors - 1, &mut m_sec).unwrap();
    assert_eq!(u.hash(&mut med, 0, n_sectors), Ok(n_sectors));
    let digest = u.digest(n_sectors).unwrap();
    u.switch(&mut med, n_sectors, &digest).unwrap();

    let (base, log_len) = {
        let st = td.0.borrow();
        (st.base.clone(), st.log.len())
    };
    assert!(log_len > 10, "expected write+flush log entries");
    let st = td.0.borrow();
    let mut intact_a = 0usize;
    let mut intact_b = 0usize;
    let mut torn_control = 0usize;
    let images = crate::testdisk::sweep(&base, &st.log, |cut, cut_img| {
        // Slot A is NEVER modified by any cut.
        assert_eq!(
            &cut_img[GEO.first[0] as usize * 512..(GEO.first[0] + GEO.sectors) as usize * 512],
            &slot_a_snapshot[..],
            "cut {cut}: slot A was modified"
        );
        let ctrl_sector = &cut_img[GEO.control as usize * 512..(GEO.control as usize + 1) * 512];
        match Control::decode(ctrl_sector) {
            Err(_) => {
                // Single-sector AOSP bootloader_control torn mid-write fails closed (CRC/magic).
                torn_control += 1;
            }
            Ok(mut ctrl) => match ctrl.choose() {
                Some(0) => {
                    intact_a += 1;
                    // Rebooting on A after any pre-switch cut allows a clean full retry.
                    let mut retry_img = cut_img.clone();
                    retry_img[GEO.control as usize * 512..GEO.control as usize * 512 + 32].copy_from_slice(&ctrl.encode());
                    let mut retry_med = TestDiskMedium(crate::testdisk::TestDisk::from_image(retry_img));
                    let mut retry_u = Updater::from_control(Some(GEO), &mut retry_med);
                    let mut s_copy = sectors.clone();
                    retry_u.write(&mut retry_med, 0, &mut s_copy).unwrap();
                    let mut m_copy = m_sec;
                    retry_u.write(&mut retry_med, GEO.sectors - 1, &mut m_copy).unwrap();
                    assert_eq!(retry_u.hash(&mut retry_med, 0, n_sectors), Ok(n_sectors));
                    let d = retry_u.digest(n_sectors).unwrap();
                    assert_eq!(d, digest);
                    retry_u.switch(&mut retry_med, n_sectors, &d).unwrap();
                }
                Some(1) => {
                    intact_b += 1;
                    // Whenever slot B is chosen, its full image AND manifest MUST already be durable and valid!
                    let b_start = GEO.first[1] as usize * 512;
                    let b_img = &cut_img[b_start..b_start + n_sectors as usize * 512];
                    let b_man = &cut_img[(GEO.first[1] + GEO.sectors - 1) as usize * 512..(GEO.first[1] + GEO.sectors) as usize * 512];
                    let parsed = ota::check(b_man, TARGET, KEYS, 4, GEO.sectors, crate::open::sha256, p256)
                        .expect("cut {cut}: switched slot B manifest must be valid");
                    assert_eq!(ota::matches(&parsed, &crate::open::sha256(b_img)), Ok(()), "cut {cut}: switched slot B image must be durable");
                }
                other => panic!("cut {cut}: unexpected chosen slot {other:?}"),
            },
        }
    });
    assert!(images > 20 && intact_a > 0 && intact_b > 0, "images={images} a={intact_a} b={intact_b} torn={torn_control}");
}

#[test]
fn file_bridge_fault_mid_staging_fails_cleanly_and_recovers_on_retry() {
    use crate::filebridge::{self as fb, bridge::proto, App};
    use crate::protocol::OK;
    use std::cell::RefCell;
    use std::rc::Rc;

    let settings = Some(App { owner: "settings".into(), origin: 0, manifest: "caps: net system\n".into() });
    let notes = Some(App { owner: "notes".into(), origin: 2, manifest: String::new() });
    let (mut rt, bridge) = fb::phone(vec![settings, notes]);
    let who_settings = rt.who(0, "/data/settings.ota-staging");
    let who_notes = rt.who(1, "/data/notes");
    assert!(rt.fs.create_as(&who_notes, "/data/notes", true, true, 1));
    assert_eq!(rt.fs.write_as(&who_notes, "/data/notes", 0, false, b"important-user-file", 1).map(|w| w.end), Ok(19));
    assert!(fb::data::sync(&mut rt.fs));

    let mut disk = Disk::factory();
    assert_eq!(disk.bootloader(), Some(0));
    let updater = Updater::from_control(Some(GEO), &mut disk);
    let slot_state = Rc::new(RefCell::new((disk, updater)));
    let _guard = attach_slot_handler(slot_state.clone());

    let manifest = fixture("release.manifest");
    let image = fixture("image.bin");
    let n_sectors = image.len().div_ceil(512) as u32;

    // Stage manifest + first 4 sectors, then inject a File Bridge fault mid-staging write!
    assert_eq!(bridge_stage_write(&mut rt, &who_settings, GEO.sectors - 1, 512, &manifest).unwrap().0.op, OK);
    assert_eq!(bridge_stage_write(&mut rt, &who_settings, 0, 0, &image[..4 * 512]).unwrap().0.op, OK);
    assert!(rt.fs.create_as(&who_settings, "/data/settings.ota-staging", true, true, 11));
    assert_eq!(rt.fs.write_as(&who_settings, "/data/settings.ota-staging", 0, false, &image[4 * 512..8 * 512], 11).map(|w| w.end), Ok(4 * 512));
    bridge.borrow_mut().fault_next = true;
    assert_eq!(fb::data::update(proto::UPDATE_WRITE, "/data/settings.ota-staging", &[4, 0]).err(), Some(proto::EIO));
    assert_eq!(fb::data::restarts(), 1);
    // Staging file was never persisted to /data; user data is intact; slot A still boots.
    assert!(rt.fs.absent("/data/settings.ota-staging"));
    assert_eq!(rt.fs.read_at_as(&who_notes, "/data/notes", 0, 64).as_deref(), Some(&b"important-user-file"[..]));
    {
        let s = slot_state.borrow();
        let mut copy = s.0.clone();
        assert_eq!(copy.bootloader(), Some(0));
        assert!(!copy.control().bootable(1));
    }

    // Retry: stage everything cleanly, then fault once during UPDATE_HASH and retry hash + apply.
    assert_eq!(bridge_stage_write(&mut rt, &who_settings, GEO.sectors - 1, 512, &manifest).unwrap().0.op, OK);
    let mut sector = 0u32;
    for chunk in image.chunks(4 * 512) {
        let (r, n) = bridge_stage_write(&mut rt, &who_settings, sector, 0, chunk).unwrap();
        assert_eq!(r.op, OK);
        sector += n;
    }
    bridge.borrow_mut().fault_next = true;
    assert_eq!(fb::data::update(proto::UPDATE_HASH, "", &[0, n_sectors]).err(), Some(proto::EIO));
    assert_eq!(fb::data::restarts(), 2);

    // Retry hash cleanly and switch.
    let (h, _) = fb::data::update(proto::UPDATE_HASH, "", &[0, n_sectors]).unwrap();
    assert_eq!((h.op, h.value), (OK, n_sectors));
    {
        let mut s = slot_state.borrow_mut();
        let (d, u) = &mut *s;
        let digest = u.digest(n_sectors).unwrap();
        assert_eq!(shipped_verify(&u.manifest(d).unwrap(), Some(digest)), (7, n_sectors, 0));
        u.switch(d, n_sectors, &digest).unwrap();
        assert_eq!(d.bootloader(), Some(1));
        for (k, chunk) in image.chunks(512).enumerate() {
            assert_eq!(&d.read(GEO.first[1] + k as u32).unwrap()[..chunk.len()], chunk);
        }
    }
    assert_eq!(rt.fs.read_at_as(&who_notes, "/data/notes", 0, 64).as_deref(), Some(&b"important-user-file"[..]));
}

#[test]
fn unhealthy_trial_boot_restarts_never_marks_and_rolls_back_preserving_data() {
    use crate::filebridge::{self as fb, bridge::proto, App};
    use crate::protocol::OK;
    use std::cell::RefCell;
    use std::rc::Rc;

    let settings = Some(App { owner: "settings".into(), origin: 0, manifest: "caps: net system\n".into() });
    let notes = Some(App { owner: "notes".into(), origin: 2, manifest: String::new() });
    let (mut rt, bridge) = fb::phone(vec![settings, notes]);
    let who_settings = rt.who(0, "/data/settings.ota-staging");
    let who_notes = rt.who(1, "/data/notes");
    assert!(rt.fs.create_as(&who_notes, "/data/notes", true, true, 1));
    assert_eq!(rt.fs.write_as(&who_notes, "/data/notes", 0, false, b"survives-rollback", 1).map(|w| w.end), Ok(17));
    assert!(fb::data::sync(&mut rt.fs));

    let mut disk = Disk::factory();
    assert_eq!(disk.bootloader(), Some(0));
    let updater = Updater::from_control(Some(GEO), &mut disk);
    let slot_state = Rc::new(RefCell::new((disk, updater)));
    let _guard = attach_slot_handler(slot_state.clone());

    let manifest = fixture("release.manifest");
    let image = fixture("image.bin");
    let n_sectors = image.len().div_ceil(512) as u32;

    assert_eq!(bridge_stage_write(&mut rt, &who_settings, GEO.sectors - 1, 512, &manifest).unwrap().0.op, OK);
    assert_eq!(bridge_stage_write(&mut rt, &who_settings, 0, 0, &image).unwrap().0.op, OK);
    assert_eq!(fb::data::update(proto::UPDATE_HASH, "", &[0, n_sectors]).unwrap().0.op, OK);
    {
        let mut s = slot_state.borrow_mut();
        let (d, u) = &mut *s;
        let digest = u.digest(n_sectors).unwrap();
        u.switch(d, n_sectors, &digest).unwrap();
    }

    // Boot B ACTIVE_TRIES times; each boot runs components that fault before health -> Mark never marks.
    for attempt in 1..=ACTIVE_TRIES {
        fb::restart(&bridge, &mut rt);
        let mut s = slot_state.borrow_mut();
        let (d, u) = &mut *s;
        assert_eq!(d.bootloader(), Some(1), "trial attempt {attempt}");
        *u = Updater::from_control(Some(GEO), d);
        assert_eq!(u.proven(d), Ok(false));
        let mut mark = Mark::new();
        assert!(!mark.due(false, 15));
        mark.restart(); // component fault before 20 s health gate
        assert!(!mark.due(false, 19));
        assert!(!mark.done());
        let c = d.control();
        assert!(!c.slot(1).successful);
        assert_eq!(c.slot(1).tries, ACTIVE_TRIES - attempt);
    }

    // Next boot: B's tries are exhausted -> bootloader rolls back to proven slot A, /data intact.
    fb::restart(&bridge, &mut rt);
    let who_settings = rt.who(0, "/data/settings.ota-staging");
    let who_notes = rt.who(1, "/data/notes");
    {
        let mut s = slot_state.borrow_mut();
        let (d, u) = &mut *s;
        assert_eq!(d.bootloader(), Some(0), "fallback to slot A");
        let c = d.control();
        assert!(!c.bootable(1) && c.slot(0).successful);
        *u = Updater::from_control(Some(GEO), d);
        assert_eq!(u.proven(d), Ok(true));
    }
    assert_eq!(rt.fs.read_at_as(&who_notes, "/data/notes", 0, 64).as_deref(), Some(&b"survives-rollback"[..]));

    // Back on proven slot A, a fixed signed update can be cleanly staged, switched, booted, and marked.
    assert_eq!(bridge_stage_write(&mut rt, &who_settings, GEO.sectors - 1, 512, &manifest).unwrap().0.op, OK);
    assert_eq!(bridge_stage_write(&mut rt, &who_settings, 0, 0, &image).unwrap().0.op, OK);
    assert_eq!(fb::data::update(proto::UPDATE_HASH, "", &[0, n_sectors]).unwrap().0.op, OK);
    {
        let mut s = slot_state.borrow_mut();
        let (d, u) = &mut *s;
        let digest = u.digest(n_sectors).unwrap();
        u.switch(d, n_sectors, &digest).unwrap();
        assert_eq!(d.bootloader(), Some(1));
        *u = Updater::from_control(Some(GEO), d);
        assert_eq!(u.mark_successful(d), Ok(true));
        assert!(d.control().slot(1).successful);
    }
}

#[test]
fn cross_board_and_layout_refusal_matrix() {
    const TARGET_MOTO: u32 = 0x4f54_4f4d; // "MOTO"
    let image = fixture("image.bin");
    let good_digest = crate::open::sha256(&image);
    let mut bad_digest = good_digest;
    bad_digest[15] ^= 0x80;

    // 1. Fogona (FOGO) accepts valid LAYOUT_ANDROID_V4 manifests (dev v3 & release v7) with matching digest.
    let fogo_dev = fixture("fogona.manifest");
    let m = ota::check(&fogo_dev, ota::TARGET_FOGONA, KEYS, 3, GEO.sectors, crate::open::sha256, p256)
        .expect("FOGO + LAYOUT_ANDROID_V4 accepted");
    assert_eq!((m.version, m.layout, m.key_id), (3, ota::LAYOUT_ANDROID_V4, 2));
    assert_eq!(ota::matches(&m, &good_digest), Ok(()));
    assert_eq!(ota::matches(&m, &bad_digest), Err(Refusal::Digest));

    let fogo_rel = fixture("fogona-release.manifest");
    let mr = ota::check(&fogo_rel, ota::TARGET_FOGONA, KEYS, 7, GEO.sectors, crate::open::sha256, p256)
        .expect("FOGO release v7 accepted");
    assert_eq!((mr.version, mr.layout, mr.key_id), (7, ota::LAYOUT_ANDROID_V4, 1));

    // 2. Fogona refuses QEMU & MOTO bundles (Target), non-V4 layouts (Format), bad/unknown keys, forged sig, downgrade, malformed.
    let mut fogo_forged = fogo_dev.clone();
    fogo_forged[ota::SIGNED + 7] ^= 1;
    let fogo_refusals: [(&[u8], u32, Refusal); 9] = [
        (&fixture("good.manifest"), 1, Refusal::Target),
        (&fixture("other-target.manifest"), 1, Refusal::Target),
        (&fixture("fogona-bad-layout.manifest"), 1, Refusal::Format),
        (&fixture("fogona-wrong-key.manifest"), 1, Refusal::Signature),
        (&fixture("fogona-unknown-key.manifest"), 1, Refusal::Key),
        (&fogo_forged, 1, Refusal::Signature),
        (&fogo_dev, 4, Refusal::Version),
        (&fixture("huge.manifest"), 1, Refusal::Target),
        (&[0u8; 512], 1, Refusal::Format),
    ];
    for (bytes, floor, why) in fogo_refusals {
        assert_eq!(ota::check(bytes, ota::TARGET_FOGONA, KEYS, floor, GEO.sectors, crate::open::sha256, p256), Err(why));
    }

    // 3. QEMU refuses Fogona bundles (Target) and LAYOUT_ANDROID_V4 on QEMU (Format), both in ota::check and shipped ota_verify.
    assert_eq!(ota::check(&fogo_dev, TARGET, KEYS, 1, GEO.sectors, crate::open::sha256, p256), Err(Refusal::Target));
    assert_eq!(ota::check(&fixture("layout.manifest"), TARGET, KEYS, 1, GEO.sectors, crate::open::sha256, p256), Err(Refusal::Format));
    assert_eq!(shipped_verify(&fogo_rel, None).2, 2, "ota_verify rejects FOGO target on QEMU build");
    assert_eq!(shipped_verify(&fixture("layout.manifest"), None).2, 1, "ota_verify rejects LAYOUT_ANDROID_V4 on QEMU build");

    // 4. Ellis (MOTO) refuses Fogona bundles (Target), QEMU bundles (Target), and LAYOUT_ANDROID_V4 on MOTO (Format).
    assert_eq!(ota::check(&fogo_dev, TARGET_MOTO, KEYS, 1, GEO.sectors, crate::open::sha256, p256), Err(Refusal::Target));
    assert_eq!(ota::check(&fixture("good.manifest"), TARGET_MOTO, KEYS, 1, GEO.sectors, crate::open::sha256, p256), Err(Refusal::Target));
    assert_eq!(ota::check(&fixture("moto-v4-layout.manifest"), TARGET_MOTO, KEYS, 1, GEO.sectors, crate::open::sha256, p256), Err(Refusal::Format));
}

#[test]
fn the_supervisor_and_storage_number_their_requests_alike() {
    let supervisor = include_str!("../../../system/supervisor/supervisor.c");
    let storage = include_str!("../../../services/storage/storage.rs");
    for (name, number) in [("INFO", "4149"), ("MANIFEST", "414d"), ("DIGEST", "4144"), ("SWITCH", "4153"), ("APPROVED", "4150"), ("BACK", "4142")] {
        assert!(supervisor.contains(&format!("ota_storage(0x4f54{number}, ")), "{name}");
        // Once for each slot writer.
        assert_eq!(storage.matches(&format!("pub const {name}: u32 = 0x4f54_{number};")).count(), 2, "{name}");
    }
    assert_eq!(crate::storage::slotwrite::OWNER_KEY_ID, ota::OWNER_KEY_ID);
    assert_eq!(crate::storage::slotwrite::OWNER_BLOCK, ota::OWNER_BLOCK);
}

/// A phone with its screen: the shipped `update` commands (runtime/open/update.rs), Display's
/// prompts and pad, the file bridge's steps into the slot, Storage's slot writer and the
/// supervisor's check. What joins them is stood in for: supervisor.c's answer to INSTALL and
/// storage.rs `ota::display`.
pub struct Handset<S: Slots = (Disk, Updater)> {
    pub w: crate::world::World,
    files: crate::filebridge::Runtime,
    pub slots: std::rc::Rc<std::cell::RefCell<S>>,
    _guard: (SlotHandlerGuard, OwnerOsGuard),
}
/// The same for Storage's side of Display's questions.
struct OwnerOsGuard;
impl Drop for OwnerOsGuard {
    fn drop(&mut self) {
        crate::storage::set_owner_os(None);
    }
}
/// The QEMU phone's slots, always run from A.
pub fn factory() -> (Disk, Updater) {
    (Disk::factory(), Updater::new(None, None)).restarted()
}
impl Handset {
    fn start(disk: Disk) -> Handset {
        Handset::with((disk, Updater::new(None, None)).restarted())
    }
}
impl<S: Slots> Handset<S> {
    /// A phone that has started with these slots.
    pub fn with(slots: S) -> Handset<S> {
        use crate::world::{Image, World};
        Handset::over(World::boot(Image::new().app("settings", "caps: system\n").app("agent", "caps: system\n").app("home", "caps: system\n").app("notes", "")), slots)
    }
    fn over(w: crate::world::World, slots: S) -> Handset<S> {
        use crate::filebridge::App;
        use crate::protocol::*;
        use crate::world::serve_through_runtime;
        let slots = std::rc::Rc::new(std::cell::RefCell::new(slots));
        let app = |name: &str| Some(App { owner: name.into(), origin: 0, manifest: "caps: system\n".into() });
        let (files, _) = crate::filebridge::phone(vec![app("settings"), app("agent"), app("home")]);
        let handler = attach_slot_handler(slots.clone());
        let supervisor = slots.clone();
        serve_through_runtime(move |m| {
            let slots = &mut *supervisor.borrow_mut();
            let (mut sectors, mut key) = (0, 0);
            let r = match (m.key, m.value) {
                (INSTALL, 0x3141_544f) => slots.request(false, &mut sectors, &mut key),
                (INSTALL, 0x3241_544f) => slots.request(true, &mut sectors, &mut key),
                (INSTALL, 0x3441_544f) => slots.go_back().map(|_| 1).map_err(|_| 9),
                _ => return Message::error(DENIED),
            };
            let mut a = match r {
                Ok(v) => Message::result(v),
                Err(why) => Message::new(DENIED, 0, why),
            }.with_arg(4);
            a.data[..4].copy_from_slice(&sectors.to_le_bytes());
            a.data[4..8].copy_from_slice(&key.to_le_bytes());
            a
        });
        let storage = slots.clone();
        crate::storage::set_owner_os(Some(Box::new(move |badge, m| {
            let slots = &mut *storage.borrow_mut();
            if badge != DISPLAY_COMPONENT {
                return Message::error(DENIED);
            }
            match m.op - STORAGE_OWNER_OS {
                0 => {
                    let at = m.value as usize;
                    match slots.split().1.staged().owner().and_then(|b| b.get(at..at + 40)) {
                        Some(b) => {
                            let mut r = Message::result(0);
                            r.put_text(b);
                            r
                        }
                        None => Message::error(DENIED),
                    }
                }
                1 => answer(slots.split().1.approve(&m.data, m.value & 1 != 0).map(|_| 0)),
                2 => answer(slots.can_go_back().map(u32::from)),
                3 => answer(slots.approve_back().map(|_| 0)),
                op => {
                    let (disk, updater) = slots.split();
                    match op {
                        4 => answer(updater.can_keep(disk).map(u32::from)),
                        _ => answer(updater.keep(disk).map(|_| 0)),
                    }
                }
            }
        })));
        Handset { w, files, slots, _guard: (handler, OwnerOsGuard) }
    }
    pub fn sys(&mut self, app: &str, line: &str) -> String {
        let path = format!("/apps/{app}");
        let i = self.w.rt.apps.iter().position(|a| a.as_ref().is_some_and(|a| a.path == path));
        let i = i.unwrap_or_else(|| self.w.open_app(app));
        let answer = self.w.app(i).sys(line);
        self.w.settle();
        answer
    }
    /// One piece staged by `app` and the command that takes it.
    pub fn put(&mut self, app: &str, bytes: &[u8], line: &str) -> String {
        let path = format!("/data/{app}.ota-staging");
        let who = self.files.who(["settings", "agent", "home"].iter().position(|a| *a == app).unwrap(), &path);
        assert!(self.files.fs.create_as(&who, &path, true, true, 10));
        assert_eq!(self.files.fs.write_as(&who, &path, 0, false, bytes, 10).map(|w| w.end), Ok(bytes.len() as u64));
        self.sys(app, line)
    }
    fn image(&mut self, app: &str) -> String {
        self.send(app, &fixture("image.bin"))
    }
    pub fn send(&mut self, app: &str, image: &[u8]) -> String {
        let wrote = self.put(app, image, "update write 0");
        if !wrote.starts_with("ok") {
            return wrote;
        }
        self.sys(app, &format!("update hash 0 {}", image.len().div_ceil(512)))
    }
    /// The system of the slot that starts next, over the same /data and key block.
    pub fn reboot(self) -> Handset<S> {
        let slots = self.slots.borrow_mut().restarted();
        let Handset { w, _guard, .. } = self;
        drop(_guard);
        Handset::over(w.reboot(), slots)
    }
}

#[test]
fn the_agent_installs_the_owners_system_once_the_person_allows_it() {
    use crate::open::sysui::Mode;
    let sectors = fixture("image.bin").len().div_ceil(512);
    let mut h = Handset::start(Disk::factory());
    assert_eq!(h.sys("notes", "update ask"), "error not allowed (needs system)");
    assert_eq!(h.sys("agent", "update answer"), "none");
    assert_eq!(h.sys("agent", "update ask"), "error refused=1 system=4 sectors=0 key=0");
    // Anything else wrong with it is never asked about.
    assert_eq!(h.put("agent", &fixture("owner-old.manifest"), "update manifest"), "ok 1");
    assert_eq!(h.sys("agent", "update ask"), "error refused=5 system=4 sectors=0 key=3");

    assert_eq!(h.put("agent", &fixture("owner.manifest"), "update manifest"), "ok 1");
    let waits = format!("error refused=10 system=4 sectors={sectors} key=3");
    assert_eq!((h.sys("agent", "update check"), h.sys("agent", "update apply")), (waits.clone(), waits.clone()));
    // Not a sector before the yes: the runtime refuses the Agent, Storage whoever asks.
    assert_eq!((h.image("agent"), h.image("settings")), (waits.clone(), "error write failed".into()));
    assert_eq!(h.sys("agent", "update ask"), "ok pending");
    assert_eq!(h.w.mode(), Mode::Prompt);
    assert_eq!(crate::display::with(|d, _| d.ui.prompt.unwrap().title().to_vec()), b"Studio Mac");
    assert_eq!((h.sys("agent", "update ask"), h.sys("agent", "update answer")), ("ok pending".into(), "pending".into()));
    assert_eq!((h.sys("settings", "update ask"), h.sys("settings", "update answer")), ("error busy".into(), "none".into()));
    // The Open Runtime's word to Storage is worth nothing: it has another badge.
    let digest = crate::open::sha256(&fixture("owner.manifest")[..ota::OWNER_BLOCK]);
    let mut forged = crate::protocol::Message::new(crate::protocol::STORAGE_OWNER_OS + 1, 0, 0);
    forged.data = digest;
    assert_eq!(crate::storage::serve_owner_os(3, forged).op, crate::protocol::DENIED);
    assert_eq!(h.sys("agent", "update check"), waits);

    h.w.answer_prompt(false);
    assert_eq!((h.sys("agent", "update answer"), h.sys("agent", "update check")), ("denied".into(), waits.clone()));
    // Another manifest while the prompt is up: the prompt goes, and nothing is approved.
    assert_eq!(h.sys("agent", "update ask"), "ok pending");
    assert_eq!(h.put("agent", &fixture("owner-other-key.manifest"), "update manifest"), "ok 1");
    assert_eq!((h.w.mode(), h.sys("agent", "update answer")), (Mode::App, "denied".into()));

    assert_eq!(h.put("agent", &fixture("owner.manifest"), "update manifest"), "ok 1");
    assert_eq!((h.sys("agent", "update answer"), h.sys("agent", "update ask")), ("none".into(), "ok pending".into()));
    h.w.answer_prompt(true);
    assert_eq!(h.sys("agent", "update answer"), "allowed");
    let fine = format!("ok version=4 system=4 sectors={sectors} key=3");
    assert_eq!(h.sys("agent", "update check"), fine);
    assert_eq!((h.sys("agent", "update ask"), h.w.mode()), ("ok pending".into(), Mode::App), "not asked twice");
    assert_eq!(h.sys("agent", "update answer"), "allowed");
    assert_eq!(h.image("agent"), format!("ok {sectors}"));
    assert_eq!(h.sys("agent", "update apply"), fine);
    assert_eq!(h.sys("agent", "update answer"), "none");

    // It runs, and once it has run well the person can go back; the other way needs their yes too.
    let mut h = h.reboot();
    assert!(h.sys("settings", "update info").contains("running=b trial=1"));
    assert_eq!((h.sys("settings", "update can-back"), h.sys("settings", "update back")), ("ok no".into(), "error no previous system".into()));
    {
        let (disk, updater) = &mut *h.slots.borrow_mut();
        updater.mark_successful(disk).unwrap();
    }
    assert_eq!(h.sys("settings", "update can-back"), "ok yes");
    assert_eq!(h.sys("settings", "update back-apply"), "error not approved");
    assert_eq!(h.sys("settings", "update back"), "ok pending");
    assert_eq!(h.sys("settings", "update back-apply"), "error not approved");
    h.w.answer_prompt(true);
    assert_eq!(h.sys("agent", "update back-apply"), "error not approved", "it did not ask");
    assert_eq!((h.sys("settings", "update answer"), h.sys("settings", "update back-apply")), ("allowed".into(), "ok".into()));
    let mut h = h.reboot();
    assert!(h.sys("settings", "update info").contains("running=a trial=1"));
    // The manifest left in the other slot is not one sent: it is not asked about.
    assert_eq!((h.sys("agent", "update check"), h.sys("agent", "update ask")), (waits, "error no manifest".into()));
}

#[test]
fn an_owners_system_stopped_half_sent_leaves_none_to_go_back_to() {
    let image = fixture("image.bin");
    let mut a = Phone::start(Disk::factory());
    a.manifest("release.manifest");
    a.image(&image).unwrap();
    assert_eq!(a.request(true), Ok(7));
    let mut b = Phone::start(a.disk);
    b.updater.mark_successful(&mut b.disk).unwrap();

    let mut h = Handset::start(b.disk);
    assert_eq!(h.put("agent", &fixture("owner.manifest"), "update manifest"), "ok 1");
    assert_eq!(h.sys("agent", "update ask"), "ok pending");
    h.w.answer_prompt(true);
    assert_eq!((h.sys("agent", "update answer"), h.sys("settings", "update can-back")), ("allowed".into(), "ok yes".into()));
    // The first piece comes, then the owner stops it: the other slot holds no whole system.
    assert_eq!(h.put("agent", &image[..512], "update write 0"), "ok 1");
    for _ in 0..2 {
        assert_eq!((h.sys("settings", "update can-back"), h.sys("settings", "update back")), ("ok no".into(), "error no previous system".into()));
        h = h.reboot();
        assert!(h.sys("settings", "update info").contains("running=b trial=0"));
    }
}

#[test]
fn only_settings_and_home_install_a_release() {
    let mut h = Handset::start(Disk::factory());
    let sectors = fixture("image.bin").len().div_ceil(512);
    let release = format!("ok version=7 system=4 sectors={sectors} key=1");
    let only = "error only Settings and Home install a release";
    // The Agent cannot cost the phone its fallback: not with no manifest, one nobody signed or a
    // release, nor once Settings has sent the image.
    let untouched = h.slots.borrow().0.sectors.clone();
    let unsigned = "error refused=1 system=4 sectors=0 key=0";
    assert_eq!((h.image("agent"), h.sys("agent", "update apply")), (unsigned.into(), unsigned.into()));
    assert_eq!(h.put("agent", &fixture("wrong-key.manifest"), "update manifest"), "ok 1");
    assert!(h.image("agent").starts_with("error refused=4 "));
    for app in ["agent", "settings"] {
        assert_eq!(h.put(app, &fixture("release.manifest"), "update manifest"), "ok 1");
        assert_eq!(h.sys(app, "update check"), release);
        assert_eq!(h.sys(app, "update ask"), "error a release needs no approval");
    }
    assert_eq!((h.image("agent"), h.sys("agent", "update apply")), (only.into(), only.into()));
    assert!(h.slots.borrow().0.sectors == untouched, "the other slot and its metadata are as they were");
    assert_eq!(h.image("settings"), format!("ok {sectors}"));
    assert_eq!(h.sys("agent", "update apply"), only);
    assert_eq!(h.slots.borrow_mut().0.bootloader(), Some(0));
    assert_eq!(h.sys("settings", "update apply"), release);
    assert_eq!(h.slots.borrow_mut().0.bootloader(), Some(1));
}

#[test]
fn a_home_from_the_mac_installs_a_release_but_no_developers_system() {
    let mut h = Handset::start(Disk::factory());
    let sectors = fixture("image.bin").len().div_ceil(512);
    // The Mac's Home over the image's, as `overlay apply` leaves it.
    let program = h.w.rt.fs.image_contents("/apps/home").unwrap().to_vec();
    *h.w.rt.fs.writable("/apps/home", true, true, 0).unwrap() = program;
    let home = h.w.open_app("home");
    h.w.rt.apps[home].as_mut().unwrap().new_hash = false;

    let untouched = h.slots.borrow().0.sectors.clone();
    let only = "error an app from the Mac installs only a release or an approved system";
    assert!(h.image("home").starts_with("error refused=1 "), "nothing staged");
    assert_eq!(h.put("home", &fixture("developer.manifest"), "update manifest"), "ok 1");
    let developers = format!("ok version=4 system=4 sectors={sectors} key=2");
    assert_eq!(h.sys("home", "update check"), developers);
    assert_eq!((h.image("home"), h.sys("home", "update apply")), (only.into(), only.into()));
    assert!(h.image("home") == only && h.slots.borrow().0.sectors == untouched);
    // The owner's system still needs the person's yes.
    assert_eq!(h.put("home", &fixture("owner.manifest"), "update manifest"), "ok 1");
    assert!(h.image("home").starts_with("error refused=10 "));

    assert_eq!(h.put("home", &fixture("release.manifest"), "update manifest"), "ok 1");
    assert_eq!(h.image("home"), format!("ok {sectors}"));
    assert_eq!(h.sys("home", "update apply"), format!("ok version=7 system=4 sectors={sectors} key=1"));
    assert_eq!(h.slots.borrow_mut().0.bootloader(), Some(1));

    // The image's own Settings installs what the supervisor takes.
    let mut h = Handset::start(Disk::factory());
    assert_eq!(h.put("settings", &fixture("developer.manifest"), "update manifest"), "ok 1");
    assert_eq!((h.image("settings"), h.sys("settings", "update apply")), (format!("ok {sectors}"), developers));
}

#[test]
fn the_owners_system_needs_the_passcode_and_a_phone_that_stays_awake() {
    use crate::open::sysui::Mode;
    let mut h = Handset::start(Disk::factory());
    let settings = h.w.open_app("settings");
    assert_eq!(h.w.app(settings).sys("passcode set"), "ok");
    h.w.settle();
    h.w.enter("1357");
    h.w.enter("1357");
    assert_eq!(h.w.logged("trusted ui: passcode set"), 1, "{}", h.w.log());
    assert_eq!(h.put("agent", &fixture("owner.manifest"), "update manifest"), "ok 1");
    let approved = |h: &Handset| Approvals::<Disk>::staged(&mut h.slots.borrow_mut().1).approved().is_some();

    // CANCEL on the pad, and the screen going off over the prompt and over the pad.
    for how in ["cancel", "prompt", "pad"] {
        assert_eq!(h.sys("agent", "update ask"), "ok pending", "{how}");
        if how != "prompt" {
            h.w.answer_prompt(true);
            assert_eq!((h.w.mode(), h.sys("agent", "update answer")), (Mode::Entry, "pending".into()));
        }
        if how == "cancel" {
            h.w.key(12);
        } else {
            crate::open::trusted_ui::screen_off();
            crate::open::trusted_ui::screen_on();
            h.w.settle();
            assert!(h.w.locked());
            assert_eq!(h.sys("agent", "update ask"), "error busy", "locked");
            h.w.enter("1357");
        }
        assert_eq!((h.w.mode(), h.sys("agent", "update answer"), approved(&h)), (Mode::App, "denied".into(), false), "{how}");
    }
    assert_eq!(h.sys("agent", "update ask"), "ok pending");
    h.w.answer_prompt(true);
    h.w.enter("0000");
    assert_eq!((h.sys("agent", "update answer"), approved(&h)), ("pending".into(), false));
    h.w.enter("1357");
    assert_eq!((h.sys("agent", "update answer"), approved(&h)), ("allowed".into(), true));
    assert!(h.sys("agent", "update check").starts_with("ok version=4"));
}
