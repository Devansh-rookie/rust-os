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
use crate::mm::{frame, phys_to_virt};
use crate::virtio::{self, Queue, QueueError, Transport};
use virtq::Buf;

const DEVICE_ID: u32 = 4;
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
    let buf_pa = frame::alloc_contig(1).ok_or(RngError::NoMemory)?;
    let mut q = match t.queue::<1>(0) {
        Ok(q) => q,
        Err(e) => {
            virtio::wr(base, 0x70, 0);
            frame::free(buf_pa);
            return Err(match e {
                QueueError::NoMemory => RngError::NoMemory,
                QueueError::Unsupported => RngError::Queue,
            });
        }
    };
    let r = run(t, &mut q, buf_pa);
    // reset the device first so it can no longer touch the memory, then wipe and release it
    virtio::wr(base, 0x70, 0);
    // SAFETY: buf_pa is a page this function allocated and the (reset) device no longer uses it.
    unsafe { core::ptr::write_bytes(phys_to_virt(buf_pa) as *mut u8, 0, 4096) };
    frame::free(buf_pa);
    virtio::free_queue(q);
    r
}

fn run(t: Transport, q: &mut Queue<1>, buf_pa: usize) -> Result<[u8; SEED_LEN], RngError> {
    t.driver_ok();
    let buf = phys_to_virt(buf_pa);
    let mut out = [0u8; SEED_LEN];
    let mut have = 0usize;
    for _ in 0..MAX_REQUESTS {
        if have == SEED_LEN {
            break;
        }
        let want = SEED_LEN - have;
        q.add(0, &[Buf::writable(buf_pa as u64, want as u32)])
            .map_err(|_| RngError::Stalled)?;
        t.notify(0);
        let mut got = None;
        for _ in 0..POLL_LIMIT {
            match q.pop() {
                Ok(Some(used)) => {
                    got = Some(used);
                    break;
                }
                Ok(None) => core::hint::spin_loop(),
                Err(_) => break, // the device broke the protocol: no seed from it
            }
        }
        t.ack_interrupts();
        let Some(used) = got else {
            return Err(RngError::Stalled);
        };
        // the length is device input: never more than was asked for
        let n = used.written();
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
