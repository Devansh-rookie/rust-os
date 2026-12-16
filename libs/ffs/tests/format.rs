//! A format that loses power must be recognisable as one, and nothing else may be.
mod common;
use common::*;
use ffs::{BLOCK_SIZE, BlockDevice, Fs, check, interrupted_format, seal};

const BLOCKS: u64 = 256;
const INODES: u32 = 64;

#[test]
fn power_loss_at_every_write_leaves_a_blank_interrupted_or_finished_disk() {
    let mut whole = RamDisk::new(BLOCKS);
    Fs::format(&mut whole, INODES).unwrap();
    let total = whole.writes;
    let (mut blank, mut interrupted, mut finished) = (0, 0, 0);
    for n in 0..total {
        for torn in [None, Some(1), Some(511), Some(512), Some(2048), Some(4095)] {
            let mut d = RamDisk::new(BLOCKS);
            d.crash_at = Some((n, torn));
            assert!(Fs::format(&mut d, INODES).is_err());
            for mode in [
                PowerLoss::KeepAll,
                PowerLoss::DropAll,
                PowerLoss::Random(n * 2 + 1),
                PowerLoss::Random(n * 7 + 3),
            ] {
                let mut after = d.power_loss(mode);
                let what = format!("cut at write {n}, torn {torn:?}, {mode:?}");
                let zero = (0..BLOCKS).all(|b| after.raw(b).iter().all(|&x| x == 0));
                if zero {
                    assert!(!interrupted_format(&mut after, INODES).unwrap(), "{what}");
                    blank += 1;
                } else if interrupted_format(&mut after, INODES).unwrap() {
                    // and formatting it again works, whatever the first attempt left
                    Fs::format(&mut after, INODES).unwrap();
                    assert!(check(&mut after).unwrap().is_clean(), "{what}");
                    interrupted += 1;
                } else {
                    // the only other possibility: the superblock made it
                    Fs::mount(after).unwrap_or_else(|e| panic!("{what}: {e:?}"));
                    finished += 1;
                }
            }
        }
    }
    assert!(
        blank > 0 && interrupted > 100,
        "{blank} {interrupted} {finished}"
    );
}

#[test]
fn a_second_power_loss_while_formatting_again_is_recoverable_too() {
    let mut d = RamDisk::new(BLOCKS);
    d.crash_at = Some((40, None));
    assert!(Fs::format(&mut d, INODES).is_err());
    let first = d.power_loss(PowerLoss::KeepAll);
    for n in 0..30 {
        let mut again = first.clone();
        again.crash_at = Some((n, Some(100)));
        assert!(Fs::format(&mut again, INODES).is_err());
        let mut after = again.power_loss(PowerLoss::KeepAll);
        assert!(
            interrupted_format(&mut after, INODES).unwrap(),
            "cut at {n}"
        );
    }
}

#[test]
fn a_formatted_disk_is_not_interrupted() {
    let mut d = fresh(BLOCKS, INODES);
    assert!(!interrupted_format(&mut d, INODES).unwrap());
}

#[test]
fn a_used_disk_is_not_interrupted_however_its_superblock_is_damaged() {
    let mut fs = Fs::mount(fresh(BLOCKS, INODES)).unwrap();
    fs.write_file("/keep", &pat(1, 9000)).unwrap();
    let used = fs.into_device();
    let marker = {
        let mut d = RamDisk::new(BLOCKS);
        d.crash_at = Some((1, None));
        let _ = Fs::format(&mut d, INODES);
        let mut d = d.power_loss(PowerLoss::KeepAll);
        let mut b = [0u8; BLOCK_SIZE];
        d.read_block(0, &mut b).unwrap();
        b
    };
    // the marker itself, a torn marker, a torn superblock over the marker
    let mut torn_marker = [0u8; BLOCK_SIZE];
    torn_marker[..300].copy_from_slice(&marker[..300]);
    let mut torn_sb = marker;
    torn_sb[..2048].copy_from_slice(&used.raw(0)[..2048]);
    let mut bad_crc = [0u8; BLOCK_SIZE];
    bad_crc.copy_from_slice(used.raw(0));
    bad_crc[BLOCK_SIZE - 1] ^= 0x10;
    for (what, b0) in [
        ("marker", marker),
        ("torn marker", torn_marker),
        ("torn superblock", torn_sb),
        ("bad checksum", bad_crc),
    ] {
        let mut d = used.clone();
        d.settle();
        d.raw_mut(0).copy_from_slice(&b0);
        assert!(!interrupted_format(&mut d, INODES).unwrap(), "{what}");
    }
}

#[test]
fn a_foreign_block_zero_is_not_interrupted() {
    let mut texts: Vec<[u8; BLOCK_SIZE]> = Vec::new();
    let mut b = [0u8; BLOCK_SIZE];
    b[..16].copy_from_slice(b"not a filesystem");
    texts.push(b);
    let mut b = [0u8; BLOCK_SIZE];
    b[510] = 0x55;
    b[511] = 0xAA;
    texts.push(b);
    let mut b = [0xFFu8; BLOCK_SIZE];
    texts.push(b);
    seal(0, &mut b);
    texts.push(b);
    for t in texts {
        let mut d = RamDisk::new(BLOCKS);
        d.raw_mut(0).copy_from_slice(&t);
        assert!(!interrupted_format(&mut d, INODES).unwrap());
    }
}
