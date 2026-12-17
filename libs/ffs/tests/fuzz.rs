//! Images damaged at random: probe, mount and reads return, they never panic.
mod common;
use common::*;
use ffs::{BLOCK_SIZE, Volume, block_crc};

fn exercise(mut d: RamDisk) {
    let _ = ffs::probe(&mut d);
    let Ok(mut v) = Volume::mount(d, false, 8) else {
        return;
    };
    let _ = v.read_meta();
    let inodes = v.inodes().to_vec();
    for (n, i) in inodes.iter().enumerate() {
        if i.kind.is_some() {
            let mut buf = vec![0; i.data.size.min(100_000) as usize];
            let _ = v.read(n as u32, 0, &mut buf);
        }
    }
    let _ = v.write(1, 123, b"after");
    let _ = v.set_len(1, 7);
    let _ = v.commit(9);
    while v.idle() {}
}

fn image() -> RamDisk {
    let mut v = mount(fresh(256));
    create(&mut v, 1);
    v.write(1, 0, &pat(1, 30_000)).unwrap();
    create(&mut v, 2);
    v.write(2, 0, &pat(2, 900)).unwrap();
    v.write_meta(b"protected paths").unwrap();
    v.commit(1).unwrap();
    let mut d = v.into_device();
    d.settle();
    d
}

#[test]
fn mutated_images_never_panic() {
    let base = image();
    let mut r = Rng(0xf022);
    for _ in 0..4000 {
        let mut d = base.clone();
        for _ in 0..1 + r.below(6) {
            let b = r.below(48);
            let at = r.below(BLOCK_SIZE as u64) as usize;
            d.raw_mut(b)[at] = r.next() as u8;
        }
        exercise(d);
    }
}

/// With the checksums made right again, so the damage reaches the parsers behind them.
#[test]
fn mutated_inode_tables_with_valid_checksums_never_panic() {
    let base = image();
    let sb = ffs::Super::decode(base.raw(0).try_into().unwrap()).unwrap();
    let table = u64::from(sb.itable.root.block);
    let mut r = Rng(0xf023);
    for _ in 0..4000 {
        let mut d = base.clone();
        for _ in 0..1 + r.below(4) {
            let at = r.below(3 * 64) as usize;
            d.raw_mut(table)[at] = r.next() as u8;
        }
        let crc = block_crc(table as u32, d.raw(table).try_into().unwrap());
        let slot = d.raw_mut(0);
        slot[60..64].copy_from_slice(&crc.to_le_bytes());
        let sum = ffs::crc32c(&slot[..508]);
        slot[508..512].copy_from_slice(&sum.to_le_bytes());
        exercise(d);
    }
}

#[test]
fn degenerate_images_are_rejected() {
    for fill in [0u8, 0xff] {
        let mut d = RamDisk::new(64);
        for b in 0..64 {
            d.raw_mut(b).fill(fill);
        }
        assert!(Volume::mount(d, false, 0).is_err());
    }
    assert!(Volume::mount(RamDisk::new(0), false, 0).is_err());
}
