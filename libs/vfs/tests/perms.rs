//! Permission-checked path resolution and chmod/chown (OSTEP ch. 39 semantics).
#[path = "common/disk.rs"]
mod disk;
use perm::{Access, Cred};
use vfs::{Errno, Vfs};

fn user(uid: u32, gid: u32) -> Cred {
    Cred::new(uid, gid, &[]).unwrap()
}

/// /pub (755) /pub/f ; /priv (700, owner 1000) /priv/f ; /grp (750, owner 1000, group 100)
fn tree() -> Vfs {
    let mut v = disk::vfs();
    for (p, mode, uid, gid) in [
        ("/pub", 0o755, 0, 0),
        ("/priv", 0o700, 1000, 1000),
        ("/grp", 0o750, 1000, 100),
    ] {
        let d = v.mkdir("/", p, mode).unwrap();
        v.set_owner(d, uid, gid).unwrap();
        let f = v.create_file("/", &format!("{p}/f"), 0o644).unwrap();
        v.set_owner(f, uid, gid).unwrap();
    }
    v
}

#[test]
fn search_permission_needed_on_every_directory_on_the_way() {
    let v = tree();
    let alice = user(1000, 1000);
    let eve = user(2000, 2000);
    assert!(v.resolve_as(&alice, "/", "/priv/f", true).is_ok());
    assert_eq!(v.resolve_as(&eve, "/", "/priv/f", true), Err(Errno::Access));
    // the directory itself can be named (stat'ed) by anyone who can search its parent
    assert!(v.resolve_as(&eve, "/", "/priv", true).is_ok());
    assert!(v.resolve_as(&eve, "/", "/pub/f", true).is_ok());
    // group class
    let bob = user(3000, 100);
    assert!(v.resolve_as(&bob, "/", "/grp/f", true).is_ok());
    assert_eq!(v.resolve_as(&eve, "/", "/grp/f", true), Err(Errno::Access));
    // a missing name in a searchable directory is NoEnt, in an unsearchable one Access (no probing)
    assert_eq!(
        v.resolve_as(&eve, "/", "/pub/nope", true),
        Err(Errno::NoEnt)
    );
    assert_eq!(
        v.resolve_as(&eve, "/", "/priv/nope", true),
        Err(Errno::Access)
    );
    // root searches everything
    assert!(v.resolve_as(&Cred::ROOT, "/", "/priv/f", true).is_ok());
}

#[test]
fn a_file_in_the_middle_of_a_path_is_notdir_whatever_the_mode_or_user() {
    let mut v = tree();
    for mode in [0o644, 0o755, 0o000] {
        v.chmod("/", "/pub/f", mode).unwrap();
        for c in [Cred::ROOT, user(2000, 2000), user(1000, 1000)] {
            assert_eq!(
                v.resolve_as(&c, "/", "/pub/f/x", true),
                Err(Errno::NotDir),
                "mode {mode:o}"
            );
            assert_eq!(
                v.resolve_as(&c, "/", "/pub/f/x/y", false),
                Err(Errno::NotDir)
            );
        }
    }
}

#[test]
fn dot_and_dotdot_need_search_too() {
    let v = tree();
    let eve = user(2000, 2000);
    assert_eq!(
        v.resolve_as(&eve, "/", "/priv/./f", true),
        Err(Errno::Access)
    );
    assert_eq!(v.resolve_as(&eve, "/", "/priv/.", true), Err(Errno::Access));
    assert_eq!(
        v.resolve_as(&eve, "/", "/priv/../pub", true),
        Err(Errno::Access)
    );
    assert!(v.resolve_as(&eve, "/", "/pub/../pub/f", true).is_ok());
    // trailing slash on the final directory is not a lookup inside it
    assert!(v.resolve_as(&eve, "/", "/priv/", true).is_ok());
}

#[test]
fn symlinks_do_not_bypass_search_permission() {
    let mut v = tree();
    v.symlink("/priv/f", "/", "/pub/link").unwrap();
    v.symlink("/priv", "/", "/pub/dirlink").unwrap();
    let eve = user(2000, 2000);
    assert_eq!(
        v.resolve_as(&eve, "/", "/pub/link", true),
        Err(Errno::Access)
    );
    assert_eq!(
        v.resolve_as(&eve, "/", "/pub/dirlink/f", true),
        Err(Errno::Access)
    );
    // the link itself can be examined without following it
    assert!(v.resolve_as(&eve, "/", "/pub/link", false).is_ok());
    assert!(
        v.resolve_as(&user(1000, 1000), "/", "/pub/link", true)
            .is_ok()
    );
}

#[test]
fn removing_search_permission_takes_effect_immediately() {
    let mut v = tree();
    let eve = user(2000, 2000);
    assert!(v.resolve_as(&eve, "/", "/pub/f", true).is_ok());
    let d = v.resolve("/", "/pub", true).unwrap();
    v.chmod_as(&Cred::ROOT, d, 0o700).unwrap();
    assert_eq!(v.resolve_as(&eve, "/", "/pub/f", true), Err(Errno::Access));
    v.chmod_as(&Cred::ROOT, d, 0o711).unwrap(); // x without r still lets you reach known names
    assert!(v.resolve_as(&eve, "/", "/pub/f", true).is_ok());
    assert_eq!(v.check_access(&eve, d, Access::R), Err(Errno::Access));
}

#[test]
fn split_parent_checks_the_way_to_the_parent_not_the_parent() {
    let v = tree();
    let eve = user(2000, 2000);
    // /pub is searchable: the parent is found (what may be done in it is the caller's check)
    assert!(v.split_parent_as(&eve, "/", "/pub/new").is_ok());
    assert!(v.split_parent_as(&eve, "/", "/priv/new").is_ok());
    assert_eq!(
        v.split_parent_as(&eve, "/", "/priv/sub/new"),
        Err(Errno::Access)
    );
}

#[test]
fn chmod_as_rules() {
    let mut v = tree();
    let f = v.resolve("/", "/priv/f", true).unwrap();
    let alice = user(1000, 1000);
    let eve = user(2000, 2000);
    assert_eq!(v.chmod_as(&eve, f, 0o777), Err(Errno::Perm));
    v.chmod_as(&alice, f, 0o600).unwrap();
    assert_eq!(v.stat_ino(f).unwrap().mode, 0o600);
    assert_eq!(v.chmod_as(&alice, f, 0o4755), Err(Errno::Inval));
    assert_eq!(v.chmod_as(&alice, f, 0o1000), Err(Errno::Inval));
    assert_eq!(
        v.stat_ino(f).unwrap().mode,
        0o600,
        "failed chmod changes nothing"
    );
    v.chmod_as(&Cred::ROOT, f, 0).unwrap();
    // the owner can still chmod a file whose mode locks the owner out
    v.chmod_as(&alice, f, 0o644).unwrap();
}

#[test]
fn chown_as_rules() {
    let mut v = tree();
    let f = v.resolve("/", "/priv/f", true).unwrap();
    let alice = Cred::new(1000, 1000, &[100]).unwrap();
    let eve = user(2000, 2000);
    assert_eq!(v.chown_as(&eve, f, Some(2000), None), Err(Errno::Perm));
    assert_eq!(
        v.chown_as(&alice, f, Some(2000), None),
        Err(Errno::Perm),
        "no giving files away"
    );
    assert_eq!(
        v.chown_as(&alice, f, None, Some(555)),
        Err(Errno::Perm),
        "not into a foreign group"
    );
    v.chown_as(&alice, f, None, Some(100)).unwrap();
    assert_eq!(v.stat_ino(f).unwrap().gid, 100);
    v.chown_as(&Cred::ROOT, f, Some(2000), Some(2000)).unwrap();
    let s = v.stat_ino(f).unwrap();
    assert_eq!((s.uid, s.gid), (2000, 2000));
}
