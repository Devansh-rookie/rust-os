//! A rename must not push anything below the renamed directory past the longest path a request
//! can name.
#[path = "common/disk.rs"]
mod disk;
use fsproto::wire::*;
use fsserver::*;

fn call(s: &mut Server, badge: u64, r: Request) -> i32 {
    let slot = s.session_for(badge).unwrap();
    let mut buf = vec![0u8; BUF_SIZE];
    s.handle(slot, r, &mut buf).status
}

fn rename(s: &mut Server, badge: u64, from: &str, to: &str) -> i32 {
    call(s, badge, Request::Rename { from, to })
}

#[test]
fn a_parent_cannot_be_renamed_so_that_a_child_becomes_unreachable() {
    let mut s = disk::server(1 << 20);
    s.bind(1, perm::Cred::ROOT).unwrap();
    let child = "c".repeat(60);
    let v = s.vfs_mut();
    v.mkdir_p("/", "/a/sub", 0o755).unwrap();
    v.create_file("/", &format!("/a/sub/{child}"), 0o644)
        .unwrap();
    // "/" + name + "/sub/" + child: the longest name that still fits, and one more
    let fits = format!("/{}", "n".repeat(MAX_PATH - 6 - child.len()));
    let over = format!("/{}", "n".repeat(MAX_PATH - 5 - child.len()));
    assert_eq!(rename(&mut s, 1, "/a", &over), ENAMETOOLONG);
    assert!(s.vfs().exists("/", &format!("/a/sub/{child}")));
    assert_eq!(rename(&mut s, 1, "/a", &fits), OK);
    let deepest = format!("{fits}/sub/{child}");
    assert_eq!(deepest.len(), MAX_PATH);
    assert_eq!(call(&mut s, 1, Request::Stat { path: &deepest }), OK);
}

#[test]
fn moving_under_a_deeper_parent_counts_the_parent_too() {
    let mut s = disk::server(1 << 20);
    s.bind(1, perm::Cred::ROOT).unwrap();
    let long = "p".repeat(70);
    let child = "c".repeat(50);
    let v = s.vfs_mut();
    v.mkdir("/", &format!("/{long}"), 0o755).unwrap();
    v.mkdir("/", "/a", 0o755).unwrap();
    v.create_file("/", &format!("/a/{child}"), 0o644).unwrap();
    assert_eq!(rename(&mut s, 1, "/a", &format!("/{long}/a")), ENAMETOOLONG);
    // a symbolic link does not make the destination look shorter
    s.vfs_mut().symlink(&format!("/{long}"), "/", "/s").unwrap();
    assert_eq!(rename(&mut s, 1, "/a", "/s/a"), ENAMETOOLONG);
}

#[test]
fn a_tree_that_is_already_too_deep_can_still_be_moved_up() {
    let mut s = disk::server(1 << 20);
    s.bind(1, perm::Cred::ROOT).unwrap();
    let v = s.vfs_mut();
    let deep = format!("/{}/{}", "a".repeat(70), "b".repeat(70));
    v.mkdir_p("/", &deep, 0o755).unwrap();
    let from = format!("/{}", "a".repeat(70));
    assert_eq!(rename(&mut s, 1, &from, "/short"), OK);
}

#[test]
fn a_confined_session_is_measured_from_its_root() {
    let mut s = disk::server(1 << 20);
    let root = format!("/{}", "r".repeat(80));
    let child = "c".repeat(60);
    let v = s.vfs_mut();
    v.mkdir("/", &root, 0o755).unwrap();
    v.mkdir("/", &format!("{root}/a"), 0o755).unwrap();
    v.create_file("/", &format!("{root}/a/{child}"), 0o644)
        .unwrap();
    let ino = v.resolve("/", &root, true).unwrap();
    v.set_owner(ino, 10_000, 10_000).unwrap();
    let cred = perm::Cred::new(10_000, 10_000, &[]).unwrap();
    s.bind_confined(2, cred, &root).unwrap();
    // name + "/" + child
    let fits = "n".repeat(MAX_PATH - 1 - child.len());
    let over = "n".repeat(MAX_PATH - child.len());
    assert_eq!(rename(&mut s, 2, "a", &over), ENAMETOOLONG);
    assert_eq!(rename(&mut s, 2, "a", &fits), OK);
}
