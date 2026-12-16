//! What the tree costs in memory is what the quota charges for.
use vfs::{Errno, Kind, Node, Vfs};

fn file_capacity(v: &Vfs, ino: usize) -> usize {
    match &v.node(ino).unwrap().kind {
        Kind::File(d) => d.capacity(),
        _ => panic!("not a file"),
    }
}

#[test]
fn a_truncated_file_gives_its_memory_back() {
    let mut v = Vfs::new();
    let mut inos = Vec::new();
    for i in 0..5 {
        let path = format!("/f{i}");
        let f = v.create_file("/", &path, 0o644).unwrap();
        v.write_at(f, 0, &vec![7u8; 512 * 1024]).unwrap();
        v.set_len(f, 0).unwrap();
        inos.push(f);
    }
    assert_eq!(v.used_bytes(), 0);
    let held: usize = inos.iter().map(|&i| file_capacity(&v, i)).sum();
    assert_eq!(held, 0, "bytes still allocated by empty files");
}

#[test]
fn every_way_of_shrinking_a_file_gives_memory_back() {
    let big = vec![7u8; 512 * 1024];
    let mut v = Vfs::new();
    v.write_file("/", "/a", &big, false).unwrap();
    let a = v.resolve("/", "/a", true).unwrap();
    v.truncate("/", "/a", 10).unwrap();
    assert!(file_capacity(&v, a) < 1024, "truncate by path");
    v.write_file("/", "/a", &big, false).unwrap();
    v.write_file("/", "/a", b"short", false).unwrap();
    assert!(file_capacity(&v, a) < 1024, "overwrite with less");
    assert_eq!(v.read_file("/", "/a").unwrap(), b"short");
    v.write_at(a, 0, &big).unwrap();
    v.set_len(a, 100).unwrap();
    assert!(file_capacity(&v, a) < 1024, "set_len");
}

/// An empty tree with the limits a saved tree of `capacity` bytes is loaded with.
fn limited(capacity: usize) -> Vfs {
    let root = Node {
        kind: Kind::Dir {
            entries: Default::default(),
            parent: 0,
        },
        mode: 0o755,
        uid: 0,
        gid: 0,
        mtime: 0,
        ctime: 0,
        nlink: 2,
    };
    Vfs::restore(vec![Some(root)], Vec::new(), capacity, 0).unwrap()
}

/// How many times `make` succeeds before the first NoSpace (there must be one).
fn until_full(v: &mut Vfs, mut make: impl FnMut(&mut Vfs, usize) -> Result<(), Errno>) -> usize {
    for i in 0..100_000 {
        match make(v, i) {
            Ok(()) => {}
            Err(Errno::NoSpace) => return i,
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    panic!("100000 nodes or names were created without reaching the quota");
}

#[test]
fn empty_files_cost_quota() {
    let mut v = limited(64 * 1024);
    let n = until_full(&mut v, |v, i| {
        v.create_file("/", &format!("/f{i}"), 0o644).map(|_| ())
    });
    assert!(n > 10 && n < 1024, "{n}");
    // removing one makes room for one
    v.unlink("/", "/f0").unwrap();
    v.create_file("/", "/f0", 0o644).unwrap();
}

#[test]
fn directories_cost_quota() {
    let mut v = limited(64 * 1024);
    let n = until_full(&mut v, |v, i| {
        v.mkdir("/", &format!("/d{i}"), 0o755).map(|_| ())
    });
    assert!(n > 10 && n < 1024, "{n}");
    v.rmdir("/", "/d0").unwrap();
    v.mkdir("/", "/d0", 0o755).unwrap();
}

#[test]
fn names_cost_quota() {
    // hard links add no inode and no contents: only the name
    let mut v = limited(64 * 1024);
    v.create_file("/", "/f", 0o644).unwrap();
    let pad = "x".repeat(200);
    let n = until_full(&mut v, |v, i| v.link("/", "/f", &format!("/{pad}{i}")));
    assert!(n > 10 && n < 512, "{n}");
    // a rename to a longer name is charged, one to a shorter name always fits
    assert_eq!(
        v.rename("/", "/f", &format!("/{}", "y".repeat(255))),
        Err(Errno::NoSpace)
    );
    assert!(v.exists("/", "/f"));
    v.rename("/", &format!("/{pad}0"), "/s").unwrap();
}

#[test]
fn symlinks_cost_an_inode() {
    let mut v = limited(1024 * 1024);
    v.capacity = 1024 * 1024;
    let n = until_full(&mut v, |v, i| v.symlink("t", "/", &format!("/l{i}")));
    assert!(n < 10_000, "{n}");
}

#[test]
fn a_refused_creation_leaves_nothing_behind() {
    let mut v = limited(4 * 1024);
    let n = until_full(&mut v, |v, i| {
        v.create_file("/", &format!("/f{i}"), 0o644).map(|_| ())
    });
    let slots = v.slot_count();
    assert!(!v.exists("/", &format!("/f{n}")));
    assert_eq!(
        v.create_file("/", "/again", 0o644).err(),
        Some(Errno::NoSpace)
    );
    assert_eq!(v.slot_count(), slots);
    assert_eq!(v.readdir(0).unwrap().len(), n);
}
