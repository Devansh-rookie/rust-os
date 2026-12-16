//! Boot self-test of the virtio-blk driver.
use super::*;
use alloc::vec;
use alloc::vec::Vec;
use alloc::{format, string::String};
use blkdev::{BLOCK_SIZE, Block4k};

/// A request the device is slow to answer (here: one it is never notified of) times out without
/// taking the disk out of service. Only reads.
fn timeout_selftest(dev: &mut BlockDev) -> Result<(), BlkError> {
    let mut sec = [0u8; SECTOR_SIZE];
    dev.start(T_IN, 0, SECTOR_SIZE, true)?;
    assert_eq!(dev.wait_done(30), Err(BlkError::Timeout));
    assert!(dev.in_flight());
    dev.read(0, &mut sec)?;
    assert!(!dev.in_flight());
    crate::println!("selftest: virtio-blk timeout OK (a timed-out request left the disk usable)");
    Ok(())
}

/// The read-only part of the self-test: single sectors (first, second, middle, last) and a transfer
/// larger than the bounce buffer, compared with single-sector reads of the same range.
fn read_selftest(dev: &mut BlockDev, cap: u64) -> Result<(), String> {
    let mut sec = [0u8; SECTOR_SIZE];
    let read = |dev: &mut BlockDev, s: u64, buf: &mut [u8]| {
        dev.read(s, buf)
            .map_err(|e| format!("cannot read sector {s}: {e:?}"))
    };
    for s in [0, 1, cap / 2, cap - 1] {
        read(dev, s, &mut sec)?;
    }
    let mut big = vec![0u8; MULTI_SECTORS * SECTOR_SIZE];
    read(dev, 2, &mut big)?;
    for (i, part) in big.chunks(SECTOR_SIZE).enumerate() {
        read(dev, 2 + i as u64, &mut sec)?;
        if sec != *part {
            return Err(String::from("a multi-chunk read returned other data"));
        }
    }
    Ok(())
}

/// Sectors of the self-test's large transfer: more than the bounce buffer holds (35 KiB).
const MULTI_SECTORS: usize = 70;

fn pattern(sector: u64, buf: &mut [u8]) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (sector as u8) ^ (i as u8).wrapping_mul(31) ^ 0xa5;
    }
}

/// Boot self-test. Without `write_test` it only reads, so it is safe on a disk that holds data. With
/// it (`ferrite.blk-write-test=1`, for a scratch disk) it writes patterns over live sectors, the
/// superblock included, and restores them afterwards: a machine that stops in between loses them.
/// Prints SKIPPED (not OK) when no device is attached; ktest decides whether that is acceptable
/// (scripts/ktest.sh with KTEST_NO_DISK=1). A disk that is too small or cannot be read is reported
/// (FAILED) and left unused: the machine boots without it.
pub fn selftest(write_test: bool) -> Option<BlockDev> {
    let mut dev = match BlockDev::init() {
        Ok(d) => d,
        Err(InitError::NoDevice) => {
            crate::println!(
                "selftest: virtio-blk SKIPPED: no virtio-blk device attached (use -device virtio-blk-device)"
            );
            return None;
        }
        Err(e) => panic!("virtio-blk: device present but init failed: {e:?}"),
    };
    // until [install] says otherwise: a disk that fails one of the checks below is still a disk
    ATTACHED.store(true, Ordering::Release);
    let geo = dev.geometry();
    let cap = geo.capacity_sectors;
    if cap < 128 {
        crate::println!(
            "selftest: virtio-blk FAILED: the disk has {cap} sectors and at least 128 are needed; continuing without it"
        );
        return None;
    }
    if let Err(why) = read_selftest(&mut dev, cap) {
        crate::println!("selftest: virtio-blk FAILED: {why}; continuing without the disk");
        return None;
    }

    // requests that must be rejected before reaching the device (same on read-only disks)
    let mut sec = [0u8; SECTOR_SIZE];
    let mut two = [0u8; 2 * SECTOR_SIZE];
    assert_eq!(dev.read(cap, &mut sec), Err(BlkError::OutOfRange));
    assert_eq!(dev.read(cap - 1, &mut two), Err(BlkError::OutOfRange));
    assert_eq!(dev.read(u64::MAX, &mut sec), Err(BlkError::OutOfRange));
    assert_eq!(dev.read(0, &mut sec[..100]), Err(BlkError::Misaligned));
    assert_eq!(dev.read(0, &mut sec[..0]), Err(BlkError::ZeroLength));
    assert_eq!(dev.write(cap - 1, &two), Err(BlkError::OutOfRange));
    assert_eq!(dev.write(0, &sec[..511]), Err(BlkError::Misaligned));
    const REJECTED: usize = 7;

    if let Err(e) = timeout_selftest(&mut dev) {
        crate::println!(
            "selftest: virtio-blk FAILED: cannot read sector 0: {e:?}; continuing without the disk"
        );
        return None;
    }

    if geo.read_only {
        assert_eq!(dev.write(0, &sec), Err(BlkError::ReadOnly));
        crate::println!(
            "selftest: virtio-blk OK ({cap} sectors, READ-ONLY device: reads and {REJECTED}+1 rejections checked, write path not exercised)"
        );
        return Some(dev);
    }

    // single sectors: first, second, middle, last
    let mut sectors = [0, 1, cap / 2, cap - 1];
    sectors.sort_unstable();
    const N: usize = MULTI_SECTORS;

    if !write_test {
        // the reads themselves were checked above, before anything that may panic
        crate::println!(
            "selftest: virtio-blk OK ({cap} sectors, read-only checks: first/last/middle read, 35 KiB multi-chunk read, {REJECTED} bad requests rejected; the write test needs ferrite.blk-write-test=1)"
        );
        return Some(dev);
    }

    let mut saved: Vec<[u8; SECTOR_SIZE]> = Vec::new();
    for &s in &sectors {
        dev.read(s, &mut sec).expect("save sector");
        saved.push(sec);
    }
    for &s in &sectors {
        pattern(s, &mut sec);
        dev.write(s, &sec).expect("write pattern");
    }
    dev.flush()
        .expect("flush (VIRTIO_BLK_F_FLUSH must be negotiated)");
    for &s in &sectors {
        let mut want = [0u8; SECTOR_SIZE];
        pattern(s, &mut want);
        dev.read(s, &mut sec).expect("read back");
        assert!(sec == want, "virtio-blk: sector {s} read back wrong data");
    }

    let mut orig = vec![0u8; N * SECTOR_SIZE];
    dev.read(2, &mut orig).expect("save multi");
    let mut big = vec![0u8; N * SECTOR_SIZE];
    pattern(2, &mut big);
    dev.write(2, &big).expect("write multi");
    let mut back = vec![0u8; N * SECTOR_SIZE];
    dev.read(2, &mut back).expect("read multi");
    assert!(back == big, "virtio-blk: multi-chunk transfer corrupted");
    dev.write(2, &orig).expect("restore multi");

    // restore the single sectors, then verify the restore
    for (&s, o) in sectors.iter().zip(&saved) {
        dev.write(s, o).expect("restore sector");
    }
    dev.flush().expect("flush");
    for (&s, o) in sectors.iter().zip(&saved) {
        dev.read(s, &mut sec).expect("verify restore");
        assert!(sec == *o, "virtio-blk: sector {s} not restored");
    }

    // the 4096-byte adapter the filesystem will use
    let mut b4 = Block4k::new(dev);
    let last = b4.capacity_blocks() - 1;
    let mut blk = vec![0u8; BLOCK_SIZE];
    let mut keep = vec![0u8; BLOCK_SIZE];
    let mut want = vec![0u8; BLOCK_SIZE];
    pattern(last, &mut want);
    b4.read_block(last, &mut keep).expect("adapter save");
    b4.write_block(last, &want).expect("adapter write");
    b4.read_block(last, &mut blk).expect("adapter read");
    assert!(
        blk == want,
        "virtio-blk: 4 KiB adapter read back wrong data"
    );
    b4.write_block(last, &keep).expect("adapter restore");
    b4.flush().expect("adapter flush");
    assert_eq!(b4.read_block(last + 1, &mut blk), Err(BlkError::OutOfRange));

    crate::println!(
        "selftest: virtio-blk OK ({cap} sectors, first/last/middle patterned and restored, 35 KiB multi-chunk transfer, flush, {REJECTED} bad requests rejected, 4 KiB adapter)"
    );
    Some(b4.into_inner())
}
