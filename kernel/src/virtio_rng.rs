//! virtio-rng (device id 4) as the boot entropy source for TCP initial sequence numbers.
//!
//! Polled, one queue of one descriptor, used once at boot to obtain a 32-byte seed. The device's
//! reported length is untrusted: it is clamped to what was requested, and a device that returns
//! nothing (or never answers) is an error, never a silent zero seed. The seed is also run through
//! `net::rng::seed_looks_random`, which rejects the obvious failure modes (all zero, one repeated
//! byte, a short counter).
//!
//! There is deliberately no fallback to timer jitter: without this device (or with a device that
//! fails), TCP stays disabled and every socket call returns an explicit error (netdev, "no entropy").
use crate::mm::{frame, phys_to_virt, virt_to_phys};
use crate::virtio::{self, Transport};
use core::sync::atomic::{Ordering, fence};

const DEVICE_ID: u32 = 4;
const DESC_WRITE: u16 = 2;
pub const SEED_LEN: usize = 32;
/// Requests made before giving up (a device may return fewer bytes than asked for).
const MAX_REQUESTS: usize = 16;
/// Spins per request (the device answers within microseconds under QEMU).
const POLL_LIMIT: u32 = 20_000_000;

#[derive(Debug, PartialEq, Eq)]
pub enum RngError {
    /// No virtio-rng device is attached (use -device virtio-rng-device).
    NoDevice,
    Negotiation,
    NoMemory,
    Queue,
    /// The device did not answer in time, or answered with no bytes too often.
    Stalled,
    /// The bytes failed the health check.
    Unhealthy,
}

/// Reads a seed from the first virtio-rng device.
pub fn seed() -> Result<[u8; SEED_LEN], RngError> {
    let base = *virtio::find(DEVICE_ID).first().ok_or(RngError::NoDevice)?;
    let t = Transport::begin(base).ok_or(RngError::Negotiation)?;
    let ring_pa = frame::alloc_contig(2).ok_or(RngError::NoMemory)?;
    let buf_pa = match frame::alloc_contig(1) {
        Some(p) => p,
        None => {
            frame::free(ring_pa);
            frame::free(ring_pa + 4096);
            return Err(RngError::NoMemory);
        }
    };
    let r = run(t, ring_pa, buf_pa);
    // reset the device first so it can no longer touch the memory, then wipe and release it
    virtio::wr(base, 0x70, 0);
    // SAFETY: buf_pa is a page this function allocated and the (reset) device no longer uses it.
    unsafe { core::ptr::write_bytes(phys_to_virt(buf_pa) as *mut u8, 0, 4096) };
    frame::free(buf_pa);
    frame::free(ring_pa);
    frame::free(ring_pa + 4096);
    r
}

fn run(t: Transport, ring_pa: usize, buf_pa: usize) -> Result<[u8; SEED_LEN], RngError> {
    if !t.setup_queue(0, 1, ring_pa) {
        return Err(RngError::Queue);
    }
    t.driver_ok();
    let ring = phys_to_virt(ring_pa);
    let buf = phys_to_virt(buf_pa);
    let mut out = [0u8; SEED_LEN];
    let (mut have, mut avail_idx, mut last_used) = (0usize, 0u16, 0u16);
    for _ in 0..MAX_REQUESTS {
        if have == SEED_LEN {
            break;
        }
        let want = SEED_LEN - have;
        // SAFETY: the descriptor table (16 bytes), the avail ring (at ring + 16) and the used ring
        // (at ring + 4096) all lie inside the two pages this function owns; the device reads the
        // descriptor only after the avail index is published below.
        unsafe {
            (ring as *mut u64).write_volatile(virt_to_phys(buf) as u64);
            ((ring + 8) as *mut u32).write_volatile(want as u32);
            ((ring + 12) as *mut u16).write_volatile(DESC_WRITE);
            ((ring + 14) as *mut u16).write_volatile(0);
            ((ring + 16 + 4) as *mut u16).write_volatile(0); // ring[0] = descriptor 0
        }
        avail_idx = avail_idx.wrapping_add(1);
        fence(Ordering::SeqCst);
        // SAFETY: the avail index field of the same driver-owned ring.
        unsafe { ((ring + 16 + 2) as *mut u16).write_volatile(avail_idx) };
        t.notify(0);
        let mut got = None;
        for _ in 0..POLL_LIMIT {
            fence(Ordering::SeqCst);
            // SAFETY: the used ring index, written by the device inside our queue memory.
            let idx = unsafe { ((ring + 4096 + 2) as *const u16).read_volatile() };
            if idx != last_used {
                // the element and the bytes must not be read before the index that announces them
                fence(Ordering::Acquire);
                // SAFETY: the used element 0 (queue size 1), written before the index we saw.
                let len = unsafe { ((ring + 4096 + 4 + 4) as *const u32).read_volatile() };
                last_used = idx;
                got = Some(len as usize);
                break;
            }
            core::hint::spin_loop();
        }
        t.ack_interrupts();
        let Some(len) = got else {
            return Err(RngError::Stalled);
        };
        // the length is device input: never more than was asked for
        let n = len.min(want);
        // SAFETY: n <= want <= SEED_LEN bytes at the start of the owned buffer page; the device
        // has returned the buffer (used index advanced).
        let src = unsafe { core::slice::from_raw_parts(buf as *const u8, n) };
        out[have..have + n].copy_from_slice(src);
        have += n;
    }
    if have < SEED_LEN {
        return Err(RngError::Stalled);
    }
    if !net::rng::seed_looks_random(&out) {
        return Err(RngError::Unhealthy);
    }
    Ok(out)
}
