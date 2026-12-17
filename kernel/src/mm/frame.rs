//! Physical frame allocator: one bit per 4 KiB frame.
use super::{PAGE, RAM_BASE, RAM_SIZE};
use spin::Mutex;

const FRAMES: usize = RAM_SIZE / PAGE;
const WORDS: usize = FRAMES / 64;

struct Frames {
    bits: [u64; WORDS], // 1 = used
    free: usize,
    /// Every frame below this index is used: searches start here.
    first_free: usize,
}

static FRAMES_ALLOC: Mutex<Frames> = Mutex::new(Frames {
    bits: [!0; WORDS],
    free: 0,
    first_free: 0,
});

impl Frames {
    fn is_used(&self, i: usize) -> bool {
        self.bits[i / 64] >> (i % 64) & 1 == 1
    }
    fn set(&mut self, i: usize, used: bool) {
        let m = 1u64 << (i % 64);
        if used {
            self.bits[i / 64] |= m
        } else {
            self.bits[i / 64] &= !m
        }
    }
}

/// Runs f on the allocator with IRQs masked. The scheduler frees frames (reaping dead processes)
/// from inside the timer interrupt path, so a thread preempted while it holds this lock would
/// deadlock the CPU: every access must therefore be IRQ-masked.
fn with_frames<R>(f: impl FnOnce(&mut Frames) -> R) -> R {
    crate::sched::without_irq(|| f(&mut FRAMES_ALLOC.lock()))
}

/// Marks everything from first_free to the end of RAM as free.
pub fn init(first_free: usize) {
    with_frames(|f| {
        let start = (first_free - RAM_BASE).div_ceil(PAGE);
        for i in start..FRAMES {
            f.set(i, false);
        }
        f.free = FRAMES - start;
        f.first_free = start;
    })
}

/// Takes n frames starting at addr out of circulation (they must all be free). For fixed regions
/// such as the kernel stack arena.
pub fn reserve(addr: usize, n: usize) {
    with_frames(|f| {
        let first = (addr - RAM_BASE) / PAGE;
        for i in first..first + n {
            assert!(
                !f.is_used(i),
                "reserved frame {:#x} is already in use",
                RAM_BASE + i * PAGE
            );
            f.set(i, true);
        }
        f.free -= n;
    })
}

pub fn free_count() -> usize {
    with_frames(|f| f.free)
}
pub const fn total() -> usize {
    FRAMES
}

/// Allocates n physically contiguous zeroed frames; returns the physical address.
pub fn alloc_contig(n: usize) -> Option<usize> {
    let addr = with_frames(|f| {
        if n == 0 {
            return None;
        }
        let found = kvm::bitmap::find_run(&f.bits, f.first_free, n);
        let first = found.run?;
        for j in first..first + n {
            f.set(j, true);
        }
        f.first_free = if first == found.first_clear {
            first + n
        } else {
            found.first_clear
        };
        f.free -= n;
        Some(RAM_BASE + first * PAGE)
    })?;
    // SAFETY: the frames were marked used above, so nothing else references them; RAM is mapped RW
    // in the linear map. Zeroed outside the lock so large allocations do not keep interrupts masked.
    unsafe { core::ptr::write_bytes(super::phys_to_virt(addr) as *mut u8, 0, n * PAGE) };
    Some(addr)
}

pub fn alloc() -> Option<usize> {
    alloc_contig(1)
}

pub fn free(addr: usize) {
    with_frames(|f| {
        let i = (addr - RAM_BASE) / PAGE;
        assert!(f.is_used(i), "double free of frame {addr:#x}");
        f.set(i, false);
        f.first_free = f.first_free.min(i);
        f.free += 1;
    })
}
