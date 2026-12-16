//! The snapshot parser on a machine as small as the file service: a count read from the disk must
//! not turn into an allocation that cannot be served.
use persist::snap;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Limited;

thread_local! {
    static LIMIT: Cell<usize> = const { Cell::new(usize::MAX) };
}

// SAFETY: allocations are either refused (null) or forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for Limited {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.size() > LIMIT.try_with(Cell::get).unwrap_or(usize::MAX) {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller's obligations are passed on as they are.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: as above.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Limited = Limited;

#[test]
fn a_huge_slot_count_is_an_error_not_an_abort() {
    // a well-formed header and checksum, a million declared slots and a byte for each
    let slots: u32 = snap::MAX_SLOTS;
    let mut img = Vec::new();
    img.extend_from_slice(&snap::MAGIC);
    img.extend_from_slice(&[0; 16]);
    img.extend_from_slice(&slots.to_le_bytes());
    img.extend_from_slice(&0u32.to_le_bytes());
    img.resize(img.len() + slots as usize, 0);
    let crc = ffs::crc32c(&img);
    img.extend_from_slice(&crc.to_le_bytes());
    // vfsd's whole heap
    LIMIT.with(|l| l.set(6 * 1024 * 1024));
    let r = snap::decode(&img, 1 << 20);
    LIMIT.with(|l| l.set(usize::MAX));
    assert!(r.is_err());
}
