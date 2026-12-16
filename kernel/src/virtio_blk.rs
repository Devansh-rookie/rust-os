//! virtio-blk driver (polled, one request in flight): 512-byte sector read/write and FLUSH.
//!
//! A caller waiting for the device polls for a moment and then sleeps between polls, so a slow
//! request does not keep its CPU's interrupts masked. A request that exceeds its deadline fails with
//! [BlkError::Timeout] and stays outstanding; later requests wait for it to finish before they touch
//! the queue or the bounce buffer, so the disk works again as soon as the device does.
//!
//! Request validation, status mapping and the 4096-byte block adapter live in the host-tested
//! `blkdev` crate; this file only moves requests across the virtqueue.
use crate::mm::{frame, phys_to_virt, virt_to_phys};
use crate::virtio::{self, Transport};
use alloc::vec;
use alloc::vec::Vec;
use alloc::{format, string::String};
use blkdev::{
    BLOCK_SIZE, BlkError, Block4k, BlockDevice, Geometry, SECTOR_SIZE, T_FLUSH, T_IN, T_OUT,
    request_header, status_to_result,
};
use core::sync::atomic::{AtomicUsize, Ordering, fence};

const DEVICE_ID: u32 = 2;
const QN: usize = 8;
const F_RO: u32 = 1 << 5;
const F_FLUSH: u32 = 1 << 9;
/// Pages of the bounce buffer: caller memory is never handed to the device, so a caller bug or a
/// timed-out request cannot make the device scribble over kernel memory it does not own.
const BOUNCE_PAGES: usize = 8;
const BOUNCE_BYTES: usize = BOUNCE_PAGES * 4096;
const STATUS_PENDING: u8 = 0xff; // not a valid virtio-blk status: tells us the device never wrote one
/// How long a waiter polls before it starts sleeping between polls (well under a 10 ms tick).
const SPIN_MS: u64 = 2;
/// How long a request may take before its caller gets [BlkError::Timeout].
const TIMEOUT_MS: u64 = 10_000;
/// How long a later request waits for one that timed out, before it times out itself.
const STALE_WAIT_MS: u64 = 1_000;

/// Gives up the CPU until the next timer tick. Whatever runs meanwhile (the idle thread, if nothing
/// else) has interrupts enabled, also when the caller has them masked. A killed caller sleeps too:
/// it has to see its request through before it can die.
fn sleep_tick() {
    crate::sched::sleep_tick_uninterruptible();
}

const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum InitError {
    /// No virtio-mmio slot holds a block device.
    NoDevice,
    /// The device rejected our feature set.
    Negotiation,
    NoMemory,
    /// The device does not offer a queue large enough for us.
    Queue,
    /// Config space reports 0 sectors.
    ZeroCapacity,
}

pub struct BlockDev {
    t: Transport,
    geo: Geometry,
    ring: usize,
    /// request header at +0 (16 bytes), status byte at +16
    io: usize,
    bounce: usize,
    last_used: u16,
    avail_idx: u16,
    /// A request was handed to the device and its completion has not been seen yet.
    in_flight: bool,
    broken: bool,
}

impl BlockDev {
    /// Probes the virtio-mmio slots for the first block device and brings it up.
    pub fn init() -> Result<BlockDev, InitError> {
        let base = *virtio::find(DEVICE_ID).first().ok_or(InitError::NoDevice)?;
        let (t, offered, accepted) =
            Transport::begin_with(base, F_RO | F_FLUSH).ok_or(InitError::Negotiation)?;
        // config space: capacity (le64, in 512-byte sectors) at offset 0x100; static, so no generation check
        let capacity_sectors =
            virtio::rd(base, 0x100) as u64 | (virtio::rd(base, 0x104) as u64) << 32;
        if capacity_sectors == 0 {
            return Err(InitError::ZeroCapacity);
        }
        let mem_pa = frame::alloc_contig(3 + BOUNCE_PAGES).ok_or(InitError::NoMemory)?;
        let mem = phys_to_virt(mem_pa);
        if !t.setup_queue(0, QN, mem_pa) {
            return Err(InitError::Queue);
        }
        t.driver_ok();
        Ok(BlockDev {
            t,
            geo: Geometry {
                capacity_sectors,
                // read-only is a device property: honour it even if the driver did not ack the bit
                read_only: offered & F_RO != 0,
                flush: accepted & F_FLUSH != 0,
            },
            ring: mem,
            io: mem + 8192,
            bounce: mem + 12288,
            last_used: 0,
            avail_idx: 0,
            in_flight: false,
            broken: false,
        })
    }

    pub fn geometry(&self) -> Geometry {
        self.geo
    }

    /// Runs one request to completion. `data` is the byte count in the bounce buffer
    /// (device-writable for reads); 0 for FLUSH.
    fn submit(
        &mut self,
        ty: u32,
        sector: u64,
        data: usize,
        device_writes: bool,
    ) -> Result<(), BlkError> {
        self.start(ty, sector, data, device_writes)?;
        self.t.notify(0);
        self.wait_done(TIMEOUT_MS)?;
        // SAFETY: status byte in the io frame, written by the device before the used entry.
        let s = unsafe { ((self.io + 16) as *const u8).read_volatile() };
        status_to_result(s)
    }

    /// Makes sure the queue and the bounce buffer are ours: a request that timed out earlier has
    /// to finish first. The queue is notified again, in case the device never saw that request.
    fn settle(&mut self) -> Result<(), BlkError> {
        if self.broken {
            return Err(BlkError::DeviceBroken);
        }
        if self.in_flight {
            self.t.notify(0);
            // its status is dropped: that caller was already told Timeout
            self.wait_done(STALE_WAIT_MS)?;
        }
        Ok(())
    }

    /// Puts one request on the queue, without notifying the device.
    fn start(
        &mut self,
        ty: u32,
        sector: u64,
        data: usize,
        device_writes: bool,
    ) -> Result<(), BlkError> {
        self.settle()?;
        let status = self.io + 16;
        let hdr = request_header(ty, sector);
        // SAFETY: ring, io and bounce are private frames owned by this driver; descriptors 0..3 and
        // avail slots are inside the QN-entry rings; the device only sees them after the fence below.
        unsafe {
            core::ptr::copy_nonoverlapping(hdr.as_ptr(), self.io as *mut u8, hdr.len());
            (status as *mut u8).write_volatile(STATUS_PENDING);
            let desc = |i: usize, addr: usize, len: usize, flags: u16, next: u16| {
                let d = (self.ring + i * 16) as *mut u8;
                (d as *mut u64).write_volatile(virt_to_phys(addr) as u64); // the device wants a physical address
                (d.add(8) as *mut u32).write_volatile(len as u32);
                (d.add(12) as *mut u16).write_volatile(flags);
                (d.add(14) as *mut u16).write_volatile(next);
            };
            if data > 0 {
                desc(0, self.io, hdr.len(), DESC_NEXT, 1);
                let f = DESC_NEXT | if device_writes { DESC_WRITE } else { 0 };
                desc(1, self.bounce, data, f, 2);
                desc(2, status, 1, DESC_WRITE, 0);
            } else {
                desc(0, self.io, hdr.len(), DESC_NEXT, 1);
                desc(1, status, 1, DESC_WRITE, 0);
            }
            let avail = self.ring + QN * 16;
            ((avail + 4 + (self.avail_idx as usize % QN) * 2) as *mut u16).write_volatile(0);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            fence(Ordering::SeqCst);
            ((avail + 2) as *mut u16).write_volatile(self.avail_idx);
        }
        self.in_flight = true;
        Ok(())
    }

    /// Waits until the device has finished the request on the queue, at most `timeout_ms`.
    fn wait_done(&mut self, timeout_ms: u64) -> Result<(), BlkError> {
        let used = self.ring + 4096;
        let t0 = crate::desktop::uptime_ms();
        loop {
            fence(Ordering::SeqCst);
            // SAFETY: reading the used ring the device updates in our queue memory.
            let idx = unsafe { ((used + 2) as *const u16).read_volatile() };
            if idx != self.last_used {
                // the entry, the status and the data may only be read after the index
                fence(Ordering::Acquire);
                // SAFETY: slot index is masked into the QN-entry used ring.
                let id = unsafe {
                    ((used + 4 + (self.last_used as usize % QN) * 8) as *const u32).read_volatile()
                };
                self.last_used = self.last_used.wrapping_add(1);
                self.in_flight = false;
                self.t.ack_interrupts();
                if id != 0 {
                    // we only ever submit head 0: anything else means the device is not behaving
                    self.broken = true;
                    return Err(BlkError::DeviceBroken);
                }
                return Ok(());
            }
            let waited = crate::desktop::uptime_ms() - t0;
            if waited >= timeout_ms {
                return Err(BlkError::Timeout);
            }
            if waited < SPIN_MS {
                core::hint::spin_loop();
            } else {
                sleep_tick();
            }
        }
    }
}

impl BlockDevice for BlockDev {
    fn capacity_sectors(&self) -> u64 {
        self.geo.capacity_sectors
    }

    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        self.geo.check_io(sector, buf.len(), false)?;
        let mut s = sector;
        for chunk in buf.chunks_mut(BOUNCE_BYTES) {
            self.submit(T_IN, s, chunk.len(), true)?;
            // SAFETY: bounce holds BOUNCE_BYTES >= chunk.len() bytes the device just filled.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.bounce as *const u8,
                    chunk.as_mut_ptr(),
                    chunk.len(),
                )
            };
            s += (chunk.len() / SECTOR_SIZE) as u64;
        }
        Ok(())
    }

    fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), BlkError> {
        self.geo.check_io(sector, buf.len(), true)?;
        let mut s = sector;
        for chunk in buf.chunks(BOUNCE_BYTES) {
            self.settle()?;
            // SAFETY: bounce holds BOUNCE_BYTES >= chunk.len() bytes and no request is in flight.
            unsafe {
                core::ptr::copy_nonoverlapping(chunk.as_ptr(), self.bounce as *mut u8, chunk.len())
            };
            self.submit(T_OUT, s, chunk.len(), false)?;
            s += (chunk.len() / SECTOR_SIZE) as u64;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlkError> {
        self.geo.check_flush()?;
        self.submit(T_FLUSH, 0, 0, false)
    }
}

/// A request the device is slow to answer (here: one it is never notified of) times out without
/// taking the disk out of service. Only reads.
fn timeout_selftest(dev: &mut BlockDev) -> Result<(), BlkError> {
    let mut sec = [0u8; SECTOR_SIZE];
    dev.start(T_IN, 0, SECTOR_SIZE, true)?;
    assert_eq!(dev.wait_done(30), Err(BlkError::Timeout));
    assert!(dev.in_flight);
    dev.read(0, &mut sec)?;
    assert!(!dev.in_flight);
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

enum Slot {
    Absent,
    Idle(BlockDev),
    /// A thread has taken the device out to run a request, and may be asleep waiting for it.
    Busy(Geometry),
}

/// The one device, kept after the boot self-test for the file service (the driver stays in the
/// kernel, like the network driver: EL0 has no way to map device registers or get DMA memory).
/// The lock is only held to look at or swap the slot, never across a request: see [with_dev].
static DEV: spin::Mutex<Slot> = spin::Mutex::new(Slot::Absent);
/// Threads waiting for the device. While there are any, a newcomer waits too, so a process that
/// issues one request after the other cannot keep the shutdown flush out.
static WAITERS: AtomicUsize = AtomicUsize::new(0);

fn geometry() -> Option<Geometry> {
    crate::sched::without_irq(|| match &*DEV.lock() {
        Slot::Absent => None,
        Slot::Idle(d) => Some(d.geometry()),
        Slot::Busy(g) => Some(*g),
    })
}
/// True when the machine has a block device that the boot brought up.
#[cfg(feature = "dev-accounts")]
pub fn present() -> bool {
    geometry().is_some()
}

/// A device was found, whether or not the self-test accepted it.
static ATTACHED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// True when the machine has a block device at all, usable or not. A disk that cannot be used is
/// not the same as no disk: the system on it has accounts, so nothing may run in its place.
pub fn attached() -> bool {
    ATTACHED.load(Ordering::Acquire)
}

const NO_OWNER: u64 = u64::MAX;
/// Thread id of the process that holds the device (see [claim]).
static OWNER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(NO_OWNER);

/// Keeps the device the self-test brought up.
pub fn install(dev: BlockDev) {
    *DEV.lock() = Slot::Idle(dev);
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClaimError {
    NoDevice,
    /// A device is attached and the boot self-test did not accept it.
    Unusable,
    ReadOnly,
    /// Another live process holds the device.
    Busy,
}

/// Gives the device to process `id` (at most one live holder: two file services on one disk
/// would corrupt it). A holder that has died (`alive` says so) loses it. Returns the capacity in
/// 4 KiB blocks. Callers decide who may ask; this only enforces exclusivity.
pub fn claim(id: u32, alive: impl Fn(u32) -> bool) -> Result<u64, ClaimError> {
    crate::sched::without_irq(|| {
        let geo = geometry().ok_or(if attached() {
            ClaimError::Unusable
        } else {
            ClaimError::NoDevice
        })?;
        if geo.read_only {
            return Err(ClaimError::ReadOnly);
        }
        // compare-and-swap: two CPUs may both find the previous holder dead, only one may take over
        let mut cur = OWNER.load(Ordering::Acquire);
        loop {
            if cur != NO_OWNER && cur != u64::from(id) && alive(cur as u32) {
                return Err(ClaimError::Busy);
            }
            match OWNER.compare_exchange(cur, u64::from(id), Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(geo.capacity_sectors / blkdev::SECTORS_PER_BLOCK),
                Err(now) => cur = now,
            }
        }
    })
}

/// True when process `id` is the holder.
pub fn holds(id: u32) -> bool {
    OWNER.load(Ordering::Acquire) == u64::from(id)
}

/// Takes the device out of its slot, waiting while another thread (on this or another CPU) has it.
fn take_dev() -> Result<BlockDev, BlkError> {
    let t0 = crate::desktop::uptime_ms();
    let mut waiting = false;
    let r = loop {
        {
            let mut g = DEV.lock();
            match &*g {
                Slot::Absent => break Err(BlkError::DeviceBroken),
                Slot::Idle(d) if waiting || WAITERS.load(Ordering::Relaxed) == 0 => {
                    let busy = Slot::Busy(d.geometry());
                    if let Slot::Idle(d) = core::mem::replace(&mut *g, busy) {
                        break Ok(d);
                    }
                }
                _ => {}
            }
        }
        if crate::sched::killed_user() || crate::desktop::uptime_ms() - t0 >= TIMEOUT_MS {
            break Err(BlkError::Timeout);
        }
        if !waiting {
            waiting = true;
            WAITERS.fetch_add(1, Ordering::Relaxed);
        }
        sleep_tick();
    };
    if waiting {
        WAITERS.fetch_sub(1, Ordering::Relaxed);
    }
    r
}

#[cfg(feature = "dev-accounts")]
/// The idle device, taken out of service for a boot self-test: whoever asks for it waits, as behind
/// a slow request, until this is dropped.
pub struct Held(Option<BlockDev>);

#[cfg(feature = "dev-accounts")]
pub fn hold() -> Option<Held> {
    crate::sched::without_irq(take_dev)
        .ok()
        .map(|d| Held(Some(d)))
}

#[cfg(feature = "dev-accounts")]
impl Drop for Held {
    fn drop(&mut self) {
        if let Some(dev) = self.0.take() {
            crate::sched::without_irq(|| *DEV.lock() = Slot::Idle(dev));
        }
    }
}

#[cfg(feature = "dev-accounts")]
/// How many threads are waiting for the device.
pub fn waiters() -> usize {
    WAITERS.load(Ordering::Relaxed)
}

/// Runs f on the device. IRQs stay masked while this thread runs, so a kill cannot tear it down
/// from the timer interrupt with the device taken out; they are served whenever it sleeps.
fn with_dev<R>(f: impl FnOnce(&mut BlockDev) -> Result<R, BlkError>) -> Result<R, BlkError> {
    crate::sched::without_irq(|| {
        let mut dev = take_dev()?;
        let r = f(&mut dev);
        *DEV.lock() = Slot::Idle(dev);
        r
    })
}

/// Reads filesystem block `block` (4096 bytes).
pub fn read_block(block: u64, buf: &mut [u8]) -> Result<(), BlkError> {
    with_dev(|d| {
        let s = block
            .checked_mul(blkdev::SECTORS_PER_BLOCK)
            .ok_or(BlkError::OutOfRange)?;
        if buf.len() != BLOCK_SIZE {
            return Err(BlkError::BadBlockBuffer);
        }
        d.read(s, buf)
    })
}

/// Writes filesystem block `block` (4096 bytes).
pub fn write_block(block: u64, buf: &[u8]) -> Result<(), BlkError> {
    with_dev(|d| {
        let s = block
            .checked_mul(blkdev::SECTORS_PER_BLOCK)
            .ok_or(BlkError::OutOfRange)?;
        if buf.len() != BLOCK_SIZE {
            return Err(BlkError::BadBlockBuffer);
        }
        d.write(s, buf)
    })
}

pub fn flush() -> Result<(), BlkError> {
    with_dev(|d| d.flush())
}

/// Called before the machine stops: makes everything written so far durable. Silent when there is
/// no (writable) device; a failure is reported, there is nothing else left to do about it.
pub fn shutdown_flush() {
    if !geometry().is_some_and(|g| !g.read_only) {
        return;
    }
    match flush() {
        Ok(()) => crate::println!("virtio-blk: flushed at shutdown"),
        Err(e) => crate::println!("virtio-blk: FLUSH AT SHUTDOWN FAILED: {e:?}"),
    }
}
