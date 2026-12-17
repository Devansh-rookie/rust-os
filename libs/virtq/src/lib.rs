//! The driver's side of a virtio split virtqueue (virtio 1.2, section 2.7), shared by every virtio
//! driver in the kernel. It owns the ring mechanics: descriptor allocation, publishing with the
//! barriers the spec requires, and taking completions out of the used ring. How long to wait for the
//! device, what to do when it does not answer and when to notify it are the driver's business.
//!
//! Ring memory is shared with the device, so nothing is read back from it except the used index and
//! the used elements, and those are checked: the free list, the chains and their sizes live in
//! driver-private memory. A device that returns a descriptor it does not own, or more completions
//! than it was given requests, faults the queue for good ([Fault]).
//!
//! A chain belongs to the device from [Virtqueue::add] until [Virtqueue::pop] hands it back, however
//! long that takes. There is no way to take it back earlier: after a timeout its descriptors stay
//! out of the free list, and a late completion is returned like any other. The caller must keep the
//! buffers of the chain untouched for the same time.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::sync::atomic::{Ordering, fence};

/// Bytes of queue memory: descriptors and the available ring in the first page, the used ring in
/// the second (the legacy layout with a 4096-byte alignment, which modern devices accept too).
pub const RING_BYTES: usize = 8192;
/// Offset of the used ring in the queue memory.
pub const USED_OFFSET: usize = 4096;

const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;

/// Queue memory: [RING_BYTES] bytes the device reads and writes concurrently with the driver.
/// Offsets are in bytes and naturally aligned for the access; values are little-endian.
pub trait RingMemory {
    fn read16(&self, off: usize) -> u16;
    fn read32(&self, off: usize) -> u32;
    fn write16(&mut self, off: usize, v: u16);
    fn write32(&mut self, off: usize, v: u32);
    fn write64(&mut self, off: usize, v: u64);

    /// Everything before this (descriptors, the available ring entry, the buffers, and the driver's
    /// reads of a buffer it is handing out again) happens before the index store that follows.
    fn release(&self) {
        fence(Ordering::Release);
    }

    /// Before the used index is read. An acquire after the load is what the spec asks for; the
    /// drivers always had a full barrier here as well, and it stays until something that can catch a
    /// missing barrier (TCG cannot) says it is not needed.
    fn before_poll(&self) {
        fence(Ordering::SeqCst);
    }

    /// Everything after this (the used element, the buffers the device filled) is read after the
    /// used index that was loaded before it.
    fn acquire(&self) {
        fence(Ordering::Acquire);
    }
}

/// One element of a descriptor chain. `addr` is the address the device uses (physical).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Buf {
    pub addr: u64,
    pub len: u32,
    pub device_writes: bool,
}

impl Buf {
    /// A buffer the device only reads.
    pub const fn readable(addr: u64, len: u32) -> Buf {
        Buf {
            addr,
            len,
            device_writes: false,
        }
    }

    /// A buffer the device fills.
    pub const fn writable(addr: u64, len: u32) -> Buf {
        Buf {
            addr,
            len,
            device_writes: true,
        }
    }
}

/// The device broke the protocol. The queue is not used again: which buffers it still writes to is
/// unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The used index announces more completions than there are chains with the device.
    UsedIndex,
    /// A used element names something that is not the head of a chain the device holds: an id out of
    /// range, a descriptor from the middle of a chain, or a chain it has already returned.
    UsedId(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddError {
    /// Not enough free descriptors for the chain. Nothing was written.
    Full,
    /// The chain is empty, longer than the queue, or has a device-readable buffer after a
    /// device-writable one (virtio 1.2, 2.7.4.2). Nothing was written.
    BadChain,
    Fault(Fault),
}

/// A chain the device has handed back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Used {
    /// The value given to [Virtqueue::add] for this chain.
    pub token: u16,
    /// The number of bytes the device says it wrote. Device input, unchecked: legacy devices are
    /// known to get it wrong, so whether it matters is up to the driver.
    pub len: u32,
    /// Total size of the chain's device-writable buffers.
    pub capacity: u32,
}

impl Used {
    /// `len`, limited to what the device could have written.
    pub fn written(&self) -> usize {
        self.len.min(self.capacity) as usize
    }
}

#[derive(Clone, Copy)]
struct Chain {
    /// The descriptors of the chain that starts here; 0 when no chain with the device does.
    descs: u64,
    capacity: u32,
    token: u16,
}

const NO_CHAIN: Chain = Chain {
    descs: 0,
    capacity: 0,
    token: 0,
};

/// A split virtqueue of `N` descriptors in the memory `M`.
pub struct Virtqueue<M, const N: usize> {
    mem: M,
    avail_idx: u16,
    last_used: u16,
    /// Chains the device holds.
    outstanding: u16,
    /// Bit i set: descriptor i is free.
    free: u64,
    /// By head descriptor.
    chains: [Chain; N],
    fault: Option<Fault>,
}

impl<M: RingMemory, const N: usize> Virtqueue<M, N> {
    /// Offset of the available ring in the queue memory. The descriptor table is at 0.
    pub const AVAIL_OFFSET: usize = N * 16;

    const VALID: () = {
        assert!(
            N.is_power_of_two(),
            "a split virtqueue has a power-of-two size"
        );
        assert!(N <= 64, "the free list is one u64");
        assert!(N * 16 + 6 + N * 2 <= USED_OFFSET);
        assert!(USED_OFFSET + 6 + N * 8 <= RING_BYTES);
    };

    /// An empty queue in `mem`. The device must not know about the memory yet.
    pub fn new(mut mem: M) -> Self {
        let () = Self::VALID;
        // flags (no suppression) and idx of both rings
        for ring in [Self::AVAIL_OFFSET, USED_OFFSET] {
            mem.write16(ring, 0);
            mem.write16(ring + 2, 0);
        }
        Virtqueue {
            mem,
            avail_idx: 0,
            last_used: 0,
            outstanding: 0,
            free: u64::MAX >> (64 - N),
            chains: [NO_CHAIN; N],
            fault: None,
        }
    }

    pub fn memory(&self) -> &M {
        &self.mem
    }

    /// Gives the queue memory back. Only of use once the device has been reset.
    pub fn into_memory(self) -> M {
        self.mem
    }

    /// Chains that were added and have not come back.
    pub fn outstanding(&self) -> usize {
        usize::from(self.outstanding)
    }

    pub fn fault(&self) -> Option<Fault> {
        self.fault
    }

    fn fail(&mut self, f: Fault) -> Fault {
        self.fault = Some(f);
        f
    }

    /// The used index, checked against the number of chains the device holds. Returns how many
    /// completions are waiting.
    fn pending(&mut self) -> Result<u16, Fault> {
        if let Some(f) = self.fault {
            return Err(f);
        }
        self.mem.before_poll();
        let n = self
            .mem
            .read16(USED_OFFSET + 2)
            .wrapping_sub(self.last_used);
        if n > self.outstanding {
            return Err(self.fail(Fault::UsedIndex));
        }
        Ok(n)
    }

    /// Puts one chain on the available ring and publishes it. The device may start on it at once,
    /// but is not notified: that is up to the caller, which may want to add more first. `token`
    /// comes back with the completion.
    pub fn add(&mut self, token: u16, bufs: &[Buf]) -> Result<(), AddError> {
        // also catches a completion for nothing, before it could pass for this chain's
        self.pending().map_err(AddError::Fault)?;
        if bufs.is_empty()
            || bufs.len() > N
            || bufs
                .windows(2)
                .any(|w| w[0].device_writes && !w[1].device_writes)
        {
            return Err(AddError::BadChain);
        }
        if (self.free.count_ones() as usize) < bufs.len() {
            return Err(AddError::Full);
        }
        let head = self.free.trailing_zeros() as usize;
        let mut chain = Chain {
            descs: 0,
            capacity: 0,
            token,
        };
        let mut i = head;
        for (k, b) in bufs.iter().enumerate() {
            self.free &= !(1 << i);
            chain.descs |= 1 << i;
            let mut flags = 0;
            let mut next = 0;
            if b.device_writes {
                flags |= DESC_WRITE;
                chain.capacity = chain.capacity.saturating_add(b.len);
            }
            if k + 1 < bufs.len() {
                flags |= DESC_NEXT;
                next = self.free.trailing_zeros() as u16;
            }
            let d = i * 16;
            self.mem.write64(d, b.addr);
            self.mem.write32(d + 8, b.len);
            self.mem.write16(d + 12, flags);
            self.mem.write16(d + 14, next);
            i = usize::from(next);
        }
        self.chains[head] = chain;
        self.outstanding += 1;
        let slot = usize::from(self.avail_idx) % N;
        self.mem
            .write16(Self::AVAIL_OFFSET + 4 + slot * 2, head as u16);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.mem.release();
        self.mem.write16(Self::AVAIL_OFFSET + 2, self.avail_idx);
        Ok(())
    }

    /// Takes the next chain the device has finished with, if there is one. Its descriptors are free
    /// again and its buffers are the caller's.
    pub fn pop(&mut self) -> Result<Option<Used>, Fault> {
        if self.pending()? == 0 {
            return Ok(None);
        }
        self.mem.acquire();
        let e = USED_OFFSET + 4 + usize::from(self.last_used) % N * 8;
        let id = self.mem.read32(e);
        let len = self.mem.read32(e + 4);
        let chain = match self.chains.get(id as usize) {
            Some(c) if c.descs != 0 => *c,
            _ => return Err(self.fail(Fault::UsedId(id))),
        };
        self.chains[id as usize] = NO_CHAIN;
        self.free |= chain.descs;
        self.outstanding -= 1;
        self.last_used = self.last_used.wrapping_add(1);
        Ok(Some(Used {
            token: chain.token,
            len,
            capacity: chain.capacity,
        }))
    }
}

#[cfg(test)]
mod tests;
