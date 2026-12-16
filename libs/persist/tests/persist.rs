//! Disk policy and snapshot tests on an in-memory device.
use ffs::{BLOCK_SIZE, BlockDevice, IoError};
use persist::snap::{self, DecodeError};
use persist::{OpenError, Origin, Probe, Store, probe};
use vfs::Vfs;

#[derive(Clone)]
struct Mem {
    data: Vec<u8>,
    writes: u64,
    /// Writes numbered from this one on fail and change nothing (the machine lost power).
    cut_at: Option<u64>,
}

impl Mem {
    fn new(blocks: usize) -> Mem {
        Mem {
            data: vec![0; blocks * BLOCK_SIZE],
            writes: 0,
            cut_at: None,
        }
    }
}

impl BlockDevice for Mem {
    fn block_count(&self) -> u64 {
        (self.data.len() / BLOCK_SIZE) as u64
    }
    fn read_block(&mut self, b: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), IoError> {
        let o = b as usize * BLOCK_SIZE;
        buf.copy_from_slice(
            self.data
                .get(o..o + BLOCK_SIZE)
                .ok_or(IoError::OutOfRange)?,
        );
        Ok(())
    }
    fn write_block(&mut self, b: u64, buf: &[u8; BLOCK_SIZE]) -> Result<(), IoError> {
        let n = self.writes;
        self.writes += 1;
        if self.cut_at.is_some_and(|c| n >= c) {
            return Err(IoError::Device);
        }
        let o = b as usize * BLOCK_SIZE;
        self.data
            .get_mut(o..o + BLOCK_SIZE)
            .ok_or(IoError::OutOfRange)?
            .copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

const CAP: usize = 1 << 20;

fn tree(n: u8) -> Vfs {
    let mut v = Vfs::new();
    v.capacity = CAP;
    v.now = 100 + n as u64;
    v.mkdir("/", "/etc", 0o755).unwrap();
    v.mkdir("/", "/home", 0o755).unwrap();
    v.write_file("/", "/etc/shadow", &[n; 300], false).unwrap();
    v.chmod("/", "/etc/shadow", 0o600).unwrap();
    v.chown("/", "/etc/shadow", Some(50), Some(50)).unwrap();
    v.symlink("/etc/shadow", "/", "/home/link").unwrap();
    v
}

fn fingerprint(v: &Vfs) -> Vec<u8> {
    snap::encode(v, 0)
}

#[test]
fn blank_disk_is_formatted_then_remounted_with_the_data() {
    let dev = Mem::new(256);
    let o = Store::open(dev, CAP).unwrap();
    assert_eq!(o.origin, Origin::Formatted);
    assert!(!o.found_snapshot);
    let mut store = o.store;
    let v = tree(7);
    assert_eq!(store.commit(&v).unwrap(), 1);
    assert_eq!(store.commit(&v).unwrap(), 2);
    let o = Store::open(store.into_device(), CAP).unwrap();
    assert_eq!(o.origin, Origin::Mounted);
    assert!(o.found_snapshot);
    assert_eq!(o.store.generation(), 2);
    assert_eq!(fingerprint(&o.vfs), fingerprint(&v));
    let st = o.vfs.stat("/", "/etc/shadow", true).unwrap();
    assert_eq!((st.mode, st.uid, st.gid, st.size), (0o600, 50, 50, 300));
}

#[test]
fn a_disk_with_data_but_an_empty_first_block_is_not_formatted() {
    let mut dev = Mem::new(64);
    dev.data[17 * BLOCK_SIZE + 5] = 1;
    let before = dev.data.clone();
    let e = Store::open(dev.clone(), CAP).err().unwrap();
    assert_eq!(e, OpenError::NotBlank { block: 17 });
    assert_eq!(probe(&mut dev).err(), Some(e));
    assert_eq!(dev.data, before);
}

#[test]
fn a_disk_that_fails_verification_is_refused_and_left_alone() {
    let mut dev = Mem::new(64);
    dev.data[..16].copy_from_slice(b"not a filesystem");
    let before = dev.data.clone();
    let e = Store::open(dev.clone(), CAP).err().unwrap();
    assert!(matches!(e, OpenError::Fs(_)), "{e:?}");
    assert_eq!(probe(&mut dev), Ok(Probe::InUse));
    assert_eq!(dev.data, before, "a refused disk must not be written");
}

#[test]
fn a_flipped_bit_anywhere_is_never_silently_accepted() {
    let mut s = Store::open(Mem::new(256), CAP).unwrap().store;
    let v = tree(3);
    s.commit(&v).unwrap();
    let good = s.into_device();
    let want = fingerprint(&v);
    let (mut refused, mut harmless) = (0, 0);
    for blk in 0..256usize {
        for off in [0usize, 100, 4095] {
            let mut dev = good.clone();
            dev.data[blk * BLOCK_SIZE + off] ^= 0x10;
            let before = dev.data.clone();
            match Store::open(dev.clone(), CAP) {
                Ok(o) => {
                    // only a block nothing refers to may be damaged without anyone noticing
                    assert_eq!(fingerprint(&o.vfs), want, "block {blk} offset {off}");
                    harmless += 1;
                }
                Err(_) => {
                    assert_eq!(dev.data, before, "refused disk was modified");
                    refused += 1;
                }
            }
        }
    }
    assert!(
        refused > 5 && harmless > 5,
        "refused {refused} harmless {harmless}"
    );
}

#[test]
fn power_cut_at_every_write_leaves_the_old_or_the_new_snapshot() {
    let mut s = Store::open(Mem::new(256), CAP).unwrap().store;
    let old = tree(1);
    s.commit(&old).unwrap();
    let base = s.into_device();
    let new = tree(2);
    let (fo, fn_) = (fingerprint(&old), fingerprint(&new));
    let mut cuts = 0;
    for cut in 0.. {
        let mut dev = base.clone();
        dev.writes = 0;
        dev.cut_at = Some(cut);
        let o = Store::open(dev.clone(), CAP).unwrap();
        let mut store = o.store;
        let finished = store.commit(&new).is_ok();
        let mut dev = store.into_device();
        dev.cut_at = None;
        let o = Store::open(dev, CAP).expect("a power cut must never make the disk unmountable");
        let got = fingerprint(&o.vfs);
        assert!(
            got == fo || got == fn_,
            "cut at write {cut}: neither old nor new"
        );
        if finished {
            assert_eq!(got, fn_);
            break;
        }
        cuts += 1;
        assert!(cut < 500);
    }
    assert!(cuts > 3, "only {cuts} cut points exercised");
}

#[test]
fn snapshot_codec_is_strict() {
    let v = tree(9);
    let good = snap::encode(&v, 5);
    let (back, g) = snap::decode(&good, CAP).unwrap();
    assert_eq!(g, 5);
    assert_eq!(snap::encode(&back, 5), good);
    for n in 0..good.len() {
        assert!(snap::decode(&good[..n], CAP).is_err(), "truncated to {n}");
    }
    let mut t = good.clone();
    t.push(0);
    assert!(snap::decode(&t, CAP).is_err());
    for i in 0..good.len() {
        let mut t = good.clone();
        t[i] ^= 1;
        assert!(snap::decode(&t, CAP).is_err(), "flip at {i}");
    }
    let mut t = good.clone();
    t[7] = 2; // a future version
    assert_eq!(snap::decode(&t, CAP).err(), Some(DecodeError::BadMagic));
    assert_eq!(
        snap::decode(b"FSNAXXXX....", CAP).err(),
        Some(DecodeError::BadMagic)
    );
    // a hostile slot count with a valid checksum must not allocate or be believed
    let mut h = Vec::new();
    h.extend_from_slice(&snap::MAGIC);
    h.extend_from_slice(&[0; 16]);
    h.extend_from_slice(&u32::MAX.to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes());
    let crc = ffs::crc32c(&h);
    h.extend_from_slice(&crc.to_le_bytes());
    assert_eq!(snap::decode(&h, CAP).err(), Some(DecodeError::TooManySlots));
    // too much content for the capacity
    assert!(matches!(snap::decode(&good, 10), Err(DecodeError::Tree(_))));
}

#[test]
fn a_commit_without_changes_does_not_touch_the_disk() {
    let o = Store::open(Mem::new(256), CAP).unwrap();
    let (mut store, mut v) = (o.store, o.vfs);
    v.mkdir("/", "/etc", 0o755).unwrap();
    v.write_file("/", "/etc/shadow", b"secret", false).unwrap();
    v.chmod("/", "/etc/shadow", 0o600).unwrap();
    assert_eq!(store.commit_if_changed(&v).unwrap(), Some(1));
    assert_eq!(store.commit_if_changed(&v).unwrap(), None);
    // everything a user without rights can ask for is refused and leaves nothing to save
    v.cred = Some(perm::Cred::new(1000, 100, &[]).unwrap());
    assert!(v.write_file("/", "/etc/shadow", b"x", false).is_err());
    assert!(v.write_file("/", "/etc/new", b"x", false).is_err());
    assert!(v.truncate("/", "/etc/shadow", 0).is_err());
    assert!(v.touch("/", "/etc/shadow").is_err());
    assert!(v.mkdir("/", "/etc/d", 0o755).is_err());
    assert!(v.symlink("/x", "/", "/etc/l").is_err());
    assert!(v.link("/", "/etc/shadow", "/etc/l").is_err());
    assert!(v.unlink("/", "/etc/shadow").is_err());
    assert!(v.rename("/", "/etc/shadow", "/etc/s").is_err());
    assert!(v.chmod("/", "/etc/shadow", 0o666).is_err());
    assert!(v.chown("/", "/etc/shadow", Some(1000), None).is_err());
    assert_eq!(store.commit_if_changed(&v).unwrap(), None);
    assert_eq!(store.generation(), 1);
    let dev = store.into_device();
    let writes = dev.writes;
    let o = Store::open(dev, CAP).unwrap();
    let (mut store, mut v) = (o.store, o.vfs);
    // a tree that was just loaded is already saved
    assert_eq!(store.commit_if_changed(&v).unwrap(), None);
    v.chmod("/", "/etc/shadow", 0o640).unwrap();
    assert_eq!(store.commit_if_changed(&v).unwrap(), Some(2));
    assert!(store.into_device().writes > writes);
}

#[test]
fn quota_accounting_is_the_same_after_a_reload() {
    let o = Store::open(Mem::new(256), CAP).unwrap();
    let (mut store, mut v) = (o.store, o.vfs);
    v.mkdir_p("/", "/home/alice/deep", 0o755).unwrap();
    v.write_file("/", "/home/alice/a", &[1; 500], false)
        .unwrap();
    v.link("/", "/home/alice/a", "/home/alice/deep/another-name")
        .unwrap();
    v.symlink("/home/alice/a", "/", "/home/alice/l").unwrap();
    v.create_file("/", "/home/alice/empty", 0o644).unwrap();
    v.create_file("/", "/home/alice/gone", 0o644).unwrap();
    v.unlink("/", "/home/alice/gone").unwrap();
    v.rename("/", "/home/alice/empty", "/home/alice/a-much-longer-name")
        .unwrap();
    v.rename("/", "/home/alice/l", "/home/alice/a-much-longer-name")
        .unwrap();
    v.mkdir("/", "/scratch", 0o755).unwrap();
    v.rmdir("/", "/scratch").unwrap();
    assert!(v.metadata_bytes() > 0);
    store.commit(&v).unwrap();
    let o = Store::open(store.into_device(), CAP).unwrap();
    assert_eq!(o.vfs.used_bytes(), v.used_bytes());
    assert_eq!(o.vfs.metadata_bytes(), v.metadata_bytes());
    assert_eq!(o.vfs.metadata_capacity, CAP);
}

#[test]
fn a_tree_saved_before_nodes_and_names_were_charged_still_mounts() {
    let mut old = Vfs::new();
    for i in 0..500 {
        old.create_file("/", &format!("/f{i}"), 0o644).unwrap();
    }
    let small = 16 * 1024;
    assert!(old.metadata_bytes() > small);
    let mut store = Store::open(Mem::new(256), small).unwrap().store;
    store.commit(&old).unwrap();
    let mut v = Store::open(store.into_device(), small).unwrap().vfs;
    assert_eq!(v.readdir(0).unwrap().len(), 500);
    // over the limit: nothing new, but what is there works, can shrink and can go
    assert!(v.create_file("/", "/more", 0o644).is_err());
    v.write_file("/", "/f1", b"contents still fit", false)
        .unwrap();
    v.rename("/", "/f2", "/g").unwrap();
    for i in 3..500 {
        v.unlink("/", &format!("/f{i}")).unwrap();
    }
    v.create_file("/", "/more", 0o644).unwrap();
}

#[test]
fn a_first_format_cut_at_any_write_is_finished_on_the_next_boot() {
    let mut probe_run = Mem::new(256);
    ffs::Fs::format(&mut probe_run, 64).unwrap();
    let total = probe_run.writes;
    assert!(total > 60, "{total}");
    for cut in 0..total {
        let mut dev = Mem::new(256);
        dev.cut_at = Some(cut);
        assert!(ffs::Fs::format(&mut Shared(&mut dev), 64).is_err());
        dev.cut_at = None;
        let o = Store::open(dev, CAP)
            .unwrap_or_else(|e| panic!("format cut at write {cut}: refused with {e:?}"));
        let mut store = o.store;
        store.commit(&tree(4)).unwrap();
        let o = Store::open(store.into_device(), CAP).unwrap();
        assert_eq!(fingerprint(&o.vfs), fingerprint(&tree(4)), "cut at {cut}");
    }
}

struct Shared<'a>(&'a mut Mem);
impl BlockDevice for Shared<'_> {
    fn block_count(&self) -> u64 {
        self.0.block_count()
    }
    fn read_block(&mut self, b: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), IoError> {
        self.0.read_block(b, buf)
    }
    fn write_block(&mut self, b: u64, buf: &[u8; BLOCK_SIZE]) -> Result<(), IoError> {
        self.0.write_block(b, buf)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.0.flush()
    }
}

#[test]
fn a_disk_with_data_behind_a_format_marker_is_not_formatted() {
    let mut s = Store::open(Mem::new(256), CAP).unwrap().store;
    s.commit(&tree(5)).unwrap();
    let mut dev = s.into_device();
    let mut marked = Mem::new(256);
    marked.cut_at = Some(1);
    assert!(ffs::Fs::format(&mut Shared(&mut marked), 64).is_err());
    dev.data[..BLOCK_SIZE].copy_from_slice(&marked.data[..BLOCK_SIZE]);
    let before = dev.data.clone();
    assert_eq!(probe(&mut dev), Ok(Probe::InUse));
    let e = Store::open(dev.clone(), CAP).err().unwrap();
    assert!(matches!(e, OpenError::Fs(_)), "{e:?}");
    assert_eq!(dev.data, before);
}

#[test]
fn a_slot_count_too_large_for_the_tree_is_refused_before_the_table_is_allocated() {
    // a well-formed header and checksum, a million declared slots and a byte for each
    let slots: u32 = snap::MAX_SLOTS;
    let mut img = Vec::new();
    img.extend_from_slice(&snap::MAGIC);
    img.extend_from_slice(&[0; 16]);
    img.extend_from_slice(&slots.to_le_bytes());
    img.extend_from_slice(&0u32.to_le_bytes());
    img.resize(img.len() + slots as usize, 0);
    let crc = ffs::crc32c(&img);
    img.extend_from_slice(&crc.to_le_bytes());
    assert_eq!(
        snap::decode(&img, CAP).err(),
        Some(DecodeError::TooManySlots)
    );
}
