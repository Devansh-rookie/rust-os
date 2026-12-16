//! Listing a directory entry by entry must not cost the whole directory per entry.
use fsproto::wire::*;
use fsserver::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

thread_local! {
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: every call is forwarded unchanged to the system allocator; only a counter is added.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
        // SAFETY: the caller's obligations are passed on as they are.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: as above.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn entry(s: &mut Server, slot: usize, index: u32) -> Option<String> {
    let mut buf = vec![0u8; BUF_SIZE];
    let r = s.handle(slot, Request::ReadDir { path: "/d", index }, &mut buf);
    match r.status {
        OK => Some(r.name().to_string()),
        END => None,
        e => panic!("readdir: {e}"),
    }
}

fn dir_with(n: usize) -> (Server, usize) {
    let mut s = Server::new(16 << 20);
    let v = s.vfs_mut();
    v.mkdir("/", "/d", 0o755).unwrap();
    for i in 0..n {
        v.create_file("/", &format!("/d/f{i:05}"), 0o644).unwrap();
    }
    let slot = s.open_session(1, perm::Cred::ROOT).unwrap();
    (s, slot)
}

#[test]
fn a_full_listing_is_not_quadratic() {
    let n = 2000;
    let (mut s, slot) = dir_with(n);
    let before = ALLOCS.with(Cell::get);
    let mut i = 0u32;
    while let Some(name) = entry(&mut s, slot, i) {
        assert!(name.starts_with('f'));
        i += 1;
    }
    let allocs = ALLOCS.with(Cell::get) - before;
    assert_eq!(i as usize, n);
    assert!(allocs < 50 * n, "{allocs} allocations to list {n} entries");
}

#[test]
fn entries_are_right_whatever_the_order_of_indices_and_changes() {
    let (mut s, slot) = dir_with(20);
    let name = |i: usize| Some(format!("f{i:05}"));
    for i in [0u32, 1, 2, 2, 7, 8, 3, 4, 19, 20, 5, 6] {
        let want = if i < 20 { name(i as usize) } else { None };
        assert_eq!(entry(&mut s, slot, i), want, "index {i}");
    }
    // entries removed and added in the middle of a listing: indices mean the current directory
    assert_eq!(entry(&mut s, slot, 9), name(9));
    s.vfs_mut().unlink("/", "/d/f00000").unwrap();
    assert_eq!(entry(&mut s, slot, 10), name(11));
    s.vfs_mut().create_file("/", "/d/a", 0o644).unwrap();
    assert_eq!(entry(&mut s, slot, 11), name(11));
    s.vfs_mut().rename("/", "/d/a", "/d/z").unwrap();
    assert_eq!(entry(&mut s, slot, 12), name(13));
    // another directory with the same index in between
    s.vfs_mut().mkdir("/", "/e", 0o755).unwrap();
    s.vfs_mut().create_file("/", "/e/only", 0o644).unwrap();
    let mut buf = vec![0u8; BUF_SIZE];
    let r = s.handle(
        slot,
        Request::ReadDir {
            path: "/e",
            index: 0,
        },
        &mut buf,
    );
    assert_eq!(r.name(), "only");
    assert_eq!(entry(&mut s, slot, 13), name(14));
}
