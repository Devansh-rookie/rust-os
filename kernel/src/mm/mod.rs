//! Memory management: higher-half kernel map (TTBR1, W^X), frame allocator, kernel heap.
//!
//! Physical addresses (frames, device DMA addresses, page-table descriptors) and kernel virtual
//! addresses (everything the CPU dereferences) are different numbers: VA = KBASE + PA. Frames are
//! handed out as physical addresses; use [phys_to_virt] to touch one and [virt_to_phys] to give a
//! kernel buffer to a device.
pub mod frame;
pub mod heap;
pub mod kstack;
pub mod mmu;
pub mod uspace;

pub const RAM_BASE: usize = 0x4000_0000;
/// Matches QEMU "-m 512M". Replaced by device-tree parsing later.
pub const RAM_SIZE: usize = 512 * 1024 * 1024;
pub const PAGE: usize = 4096;
pub const HEAP_FRAMES: usize = 32768; // 128 MiB

/// Kernel virtual address of a physical address (RAM or device). Panics on an address outside the
/// 39-bit space the kernel map covers: that is a kernel bug, not a recoverable condition.
pub fn phys_to_virt(pa: usize) -> usize {
    match kvm::phys_to_virt(pa as u64) {
        Ok(va) => va as usize,
        Err(e) => panic!("phys_to_virt({pa:#x}): {e:?}"),
    }
}

/// Physical address behind a kernel virtual address (image, heap, stacks, linear map). Panics on a
/// user or identity address: handing such a pointer to a device would be a kernel bug.
pub fn virt_to_phys(va: usize) -> usize {
    match kvm::virt_to_phys(va as u64) {
        Ok(pa) => pa as usize,
        Err(e) => panic!("virt_to_phys({va:#x}): {e:?}"),
    }
}

/// Kernel virtual address of a device register at physical address pa (the device gigabyte of the
/// linear map). Usable in constants.
pub const fn mmio(pa: usize) -> usize {
    kvm::KBASE as usize + pa
}

unsafe extern "C" {
    static __kernel_end: u8;
}

/// Physical address of the end of the kernel image (first byte the frame allocator may hand out).
pub fn kernel_end_phys() -> usize {
    virt_to_phys(core::ptr::addr_of!(__kernel_end) as usize)
}

pub fn init() {
    frame::init(kernel_end_phys());
    frame::reserve(kstack::ARENA_BASE, kstack::ARENA_FRAMES);
    let base = frame::alloc_contig(HEAP_FRAMES).expect("heap frames");
    // SAFETY: the range was just reserved exclusively for the heap and is mapped RW in the linear map.
    unsafe { crate::ALLOC.init(phys_to_virt(base) as *mut u8, HEAP_FRAMES * PAGE) };
    crate::println!(
        "mm: higher-half kernel at {:#x}, identity map removed, W^X, {} MiB RAM, {} frames free, heap {} MiB at {:#x}",
        kvm::KBASE + RAM_BASE as u64,
        RAM_SIZE >> 20,
        frame::free_count(),
        (HEAP_FRAMES * PAGE) >> 20,
        phys_to_virt(base)
    );
}
