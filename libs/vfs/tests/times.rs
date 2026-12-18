//! What moves a file's modification and change times. The clock is the caller's (`Vfs::now`).
use vfs::Vfs;

fn times(v: &Vfs, path: &str) -> (u64, u64) {
    let s = v.stat("/", path, false).unwrap();
    (s.mtime, s.ctime)
}

fn tree() -> Vfs {
    let mut v = Vfs::new();
    v.now = 100;
    v.mkdir("/", "/d", 0o755).unwrap();
    v.create_file("/", "/d/f", 0o644).unwrap();
    v
}

#[test]
fn a_new_file_has_the_time_it_was_made_and_so_does_its_directory() {
    let v = tree();
    assert_eq!(times(&v, "/d/f"), (100, 100));
    assert_eq!(times(&v, "/d"), (100, 100));
}

#[test]
fn contents_move_both_times() {
    let mut v = tree();
    let f = v.resolve("/", "/d/f", true).unwrap();
    v.now = 200;
    v.write_at(f, 0, b"x").unwrap();
    assert_eq!(times(&v, "/d/f"), (200, 200));
    v.now = 300;
    v.set_len(f, 0).unwrap();
    assert_eq!(times(&v, "/d/f"), (300, 300));
    assert_eq!(times(&v, "/d"), (100, 100));
}

#[test]
fn mode_and_links_move_the_change_time_only() {
    let mut v = tree();
    v.now = 200;
    v.chmod("/", "/d/f", 0o600).unwrap();
    assert_eq!(times(&v, "/d/f"), (100, 200));
    v.now = 300;
    v.link("/", "/d/f", "/d/g").unwrap();
    assert_eq!(times(&v, "/d/f"), (100, 300));
    assert_eq!(times(&v, "/d"), (300, 300));
    v.now = 400;
    v.unlink("/", "/d/g").unwrap();
    assert_eq!(times(&v, "/d/f"), (100, 400));
    assert_eq!(times(&v, "/d"), (400, 400));
}

#[test]
fn reading_moves_nothing() {
    let mut v = tree();
    let f = v.resolve("/", "/d/f", true).unwrap();
    v.now = 200;
    v.read_at(f, 0, &mut [0; 4]).unwrap();
    assert_eq!(times(&v, "/d/f"), (100, 100));
}

#[test]
fn touch_moves_both_times() {
    let mut v = tree();
    v.now = 200;
    v.touch("/", "/d/f").unwrap();
    assert_eq!(times(&v, "/d/f"), (200, 200));
}
