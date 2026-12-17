//! What probe says about a disk, and formatting under power loss.
mod common;
use common::*;
use ffs::{Probe, Volume, format, probe};

const BLOCKS: u64 = 256;

#[test]
fn power_loss_at_every_write_leaves_a_blank_interrupted_or_finished_disk() {
    for at in 0..3 {
        for torn in [None, Some(3), Some(200), Some(511)] {
            let mut d = RamDisk::new(BLOCKS);
            d.crash_at = Some((at, torn));
            assert!(format(&mut d).is_err());
            for mode in [
                PowerLoss::KeepAll,
                PowerLoss::DropAll,
                PowerLoss::Random(at + 1),
                PowerLoss::Random(at + 99),
            ] {
                let mut after = d.power_loss(mode);
                match probe(&mut after).unwrap() {
                    Probe::Blank | Probe::Interrupted => {
                        format(&mut after).unwrap();
                        assert_eq!(probe(&mut after), Ok(Probe::Volume));
                    }
                    Probe::Volume => {}
                    // a marker torn inside its sector: not something a disk with atomic sectors
                    // does, and it is refused
                    Probe::Unknown => assert!(at == 0 && torn.is_some_and(|k| k < 512)),
                    other => panic!("write {at} {torn:?} {mode:?}: {other:?}"),
                }
            }
        }
    }
}

#[test]
fn a_second_power_loss_while_formatting_again_is_recoverable_too() {
    let mut d = RamDisk::new(BLOCKS);
    d.crash_at = Some((1, None));
    assert!(format(&mut d).is_err());
    let mut d = d.power_loss(PowerLoss::KeepAll);
    assert_eq!(probe(&mut d), Ok(Probe::Interrupted));
    d.crash_at = Some((2, None));
    assert!(format(&mut d).is_err());
    let mut d = d.power_loss(PowerLoss::KeepAll);
    assert_eq!(probe(&mut d), Ok(Probe::Interrupted));
    format(&mut d).unwrap();
    assert!(Volume::mount(d, false, 0).is_ok());
}

#[test]
fn a_formatted_disk_is_a_volume() {
    let mut d = fresh(BLOCKS);
    assert_eq!(probe(&mut d), Ok(Probe::Volume));
}

#[test]
fn a_used_disk_is_never_blank_or_interrupted_however_its_superblocks_are_damaged() {
    let mut v = mount(fresh(BLOCKS));
    create(&mut v, 1);
    v.write(1, 0, &pat(1, 30_000)).unwrap();
    v.commit(1).unwrap();
    let used = v.into_device();
    for damage in [0b01, 0b10, 0b11] {
        for zero in [false, true] {
            let mut d = used.clone();
            for slot in 0..2 {
                if damage & (1 << slot) != 0 {
                    if zero {
                        d.raw_mut(slot).fill(0);
                    } else {
                        d.flip_bit(slot, 301);
                    }
                }
            }
            let said = probe(&mut d).unwrap();
            assert!(
                !matches!(said, Probe::Blank | Probe::Interrupted),
                "{damage} {zero}: {said:?}"
            );
        }
    }
}

#[test]
fn a_foreign_block_zero_is_unknown() {
    let mut d = RamDisk::new(BLOCKS);
    d.raw_mut(0)[..16].copy_from_slice(b"not a filesystem");
    assert_eq!(probe(&mut d), Ok(Probe::Unknown));
}

#[test]
fn data_anywhere_on_the_disk_means_it_is_not_blank() {
    for block in [2, 17, BLOCKS - 1] {
        let mut d = RamDisk::new(BLOCKS);
        d.raw_mut(block)[4095] = 1;
        assert_eq!(probe(&mut d), Ok(Probe::NotBlank { block }));
    }
}

#[test]
fn a_volume_in_the_old_format_is_recognised_and_left_alone() {
    let mut d = RamDisk::new(BLOCKS);
    d.raw_mut(0)
        .copy_from_slice(include_bytes!("fixtures/v1-superblock.bin"));
    assert_eq!(probe(&mut d), Ok(Probe::Version1));
    assert_eq!(d.writes, 0);
}
