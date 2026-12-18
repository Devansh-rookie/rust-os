//! Inode-level access used by the VFS server: offset reads/writes and unlink-while-open.
#[path = "common/disk.rs"]
mod disk;
use vfs::{Errno, Vfs};

fn file(v: &mut Vfs, path: &str) -> usize {
    v.create_file("/", path, 0o644).unwrap()
}

#[test]
fn offset_read_and_write() {
    let mut v = disk::vfs();
    let f = file(&mut v, "/a");
    assert_eq!(v.write_at(f, 0, b"hello").unwrap(), 5);
    assert_eq!(v.write_at(f, 10, b"world").unwrap(), 5); // gap is zero-filled
    let mut buf = [0xffu8; 32];
    let n = v.read_at(f, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello\0\0\0\0\0world");
    assert_eq!(v.read_at(f, 12, &mut buf[..2]).unwrap(), 2);
    assert_eq!(v.read_at(f, 15, &mut buf).unwrap(), 0, "at EOF");
    assert_eq!(
        v.read_at(f, usize::MAX, &mut buf).unwrap(),
        0,
        "far past EOF"
    );
    assert_eq!(v.write_at(f, 2, b"LL").unwrap(), 2); // overwrite in place keeps the size
    assert_eq!(v.stat_ino(f).unwrap().size, 15);
}

#[test]
fn write_at_errors_leave_file_unchanged() {
    let mut v = disk::vfs();
    v.capacity = 100;
    let f = file(&mut v, "/a");
    v.write_at(f, 0, b"abc").unwrap();
    assert_eq!(v.write_at(f, 98, b"xyz").err(), Some(Errno::NoSpace));
    assert_eq!(
        v.write_at(f, usize::MAX, b"x").err(),
        Some(Errno::NoSpace),
        "offset overflow"
    );
    assert_eq!(v.stat_ino(f).unwrap().size, 3);
    let d = v.mkdir("/", "/d", 0o755).unwrap();
    assert_eq!(v.write_at(d, 0, b"x").err(), Some(Errno::IsDir));
    assert_eq!(v.read_at(d, 0, &mut [0u8; 4]).err(), Some(Errno::IsDir));
}

#[test]
fn huge_lengths_are_no_space_not_overflow() {
    let mut v = disk::vfs();
    let f = file(&mut v, "/a");
    v.write_at(f, 0, b"x").unwrap();
    assert_eq!(v.set_len(f, usize::MAX).err(), Some(Errno::NoSpace));
    assert_eq!(
        v.write_at(f, usize::MAX - 1, b"xx").err(),
        Some(Errno::NoSpace)
    );
    assert_eq!(
        v.truncate("/", "/a", usize::MAX).err(),
        Some(Errno::NoSpace)
    );
    assert_eq!(v.stat_ino(f).unwrap().size, 1);
}

#[test]
fn unlinked_open_file_survives_until_last_close() {
    let mut v = disk::vfs();
    let f = file(&mut v, "/a");
    v.write_at(f, 0, b"data").unwrap();
    let used = v.used_bytes();
    v.pin(f).unwrap();
    v.pin(f).unwrap();
    v.unlink("/", "/a").unwrap();
    assert!(!v.exists("/", "/a"));
    let mut b = [0u8; 4];
    assert_eq!(
        v.read_at(f, 0, &mut b).unwrap(),
        4,
        "still readable through the open handle"
    );
    assert_eq!(v.used_bytes(), used, "space is not released yet");
    v.unpin(f);
    assert!(v.read_at(f, 0, &mut b).is_ok(), "one handle still open");
    v.unpin(f);
    assert_eq!(
        v.read_at(f, 0, &mut b).err(),
        Some(Errno::NoEnt),
        "freed with the last close"
    );
    assert_eq!(v.used_bytes(), used - 4);
    // the inode number is reusable and the new file does not inherit the old data
    let g = file(&mut v, "/b");
    assert_eq!(v.read_at(g, 0, &mut b).unwrap(), 0);
}

#[test]
fn pinned_file_with_remaining_link_is_not_freed_by_unpin() {
    let mut v = disk::vfs();
    let f = file(&mut v, "/a");
    v.link("/", "/a", "/b").unwrap();
    v.pin(f).unwrap();
    v.unlink("/", "/a").unwrap();
    v.unpin(f);
    assert!(v.exists("/", "/b"));
}
