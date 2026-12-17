//! Space is limited per owner as well as in total: one user who fills their share does not leave
//! the other users, or the system, without room.
#[path = "common/disk.rs"]
mod disk;
use perm::Cred;
use vfs::{Errno, Vfs};

const CAP: usize = 64 * 1024;

fn fs() -> Vfs {
    let mut v = disk::vfs();
    v.capacity = CAP;
    v.metadata_capacity = CAP;
    v.mkdir("/", "/tmp", 0o777).unwrap();
    v
}

fn as_uid(v: &mut Vfs, uid: u32) {
    v.cred = (uid != 0).then(|| Cred::new(uid, uid, &[]).unwrap());
}

/// Writes 1 KiB files owned by `uid` until one is refused; how many went in.
fn fill_contents(v: &mut Vfs, uid: u32) -> usize {
    as_uid(v, uid);
    let mut n = 0;
    loop {
        match v.write_file("/", &format!("/tmp/u{uid}-{n}"), &[7; 1024], false) {
            Ok(()) => n += 1,
            Err(e) => {
                assert_eq!(e, Errno::NoSpace);
                return n;
            }
        }
        assert!(n <= CAP / 1024, "nothing stopped uid {uid}");
    }
}

/// Creates empty files owned by `uid` until one is refused; how many went in.
fn fill_names(v: &mut Vfs, uid: u32) -> usize {
    as_uid(v, uid);
    let mut n = 0;
    loop {
        match v.create_file("/", &format!("/tmp/e{uid}-{n}"), 0o644) {
            Ok(_) => n += 1,
            Err(e) => {
                assert_eq!(e, Errno::NoSpace);
                return n;
            }
        }
        assert!(n <= CAP, "nothing stopped uid {uid}");
    }
}

#[test]
fn a_user_who_fills_their_share_of_contents_leaves_room_for_the_others() {
    let mut v = fs();
    let n = fill_contents(&mut v, 1000);
    assert!(
        n * 1024 <= CAP / 2,
        "one user took {n} KiB of {} KiB",
        CAP / 1024
    );
    as_uid(&mut v, 1001);
    v.write_file("/", "/tmp/bobs", &[1; 4096], false).unwrap();
    as_uid(&mut v, 0);
    v.write_file("/", "/system", &[1; 4096], false).unwrap();
}

#[test]
fn a_user_who_fills_their_share_of_names_leaves_room_for_the_others() {
    let mut v = fs();
    fill_names(&mut v, 1000);
    assert!(v.metadata_bytes() <= CAP / 2);
    as_uid(&mut v, 1001);
    v.create_file("/", "/tmp/bobs", 0o644).unwrap();
    v.mkdir("/", "/tmp/bobs-dir", 0o755).unwrap();
    as_uid(&mut v, 0);
    v.create_file("/", "/system", 0o644).unwrap();
}

#[test]
fn all_users_together_leave_headroom_for_system_files() {
    let mut v = fs();
    for uid in 1000..1010 {
        fill_contents(&mut v, uid);
    }
    as_uid(&mut v, 0);
    v.write_file("/", "/system", &[1; CAP / 8], false).unwrap();
    let mut v = fs();
    for uid in 1000..1010 {
        fill_names(&mut v, uid);
    }
    as_uid(&mut v, 0);
    for i in 0..10 {
        v.create_file("/", &format!("/system-{i}"), 0o644).unwrap();
    }
}

#[test]
fn system_owners_are_limited_only_by_the_total() {
    let mut v = fs();
    v.write_file("/", "/big", &[1; CAP], false).unwrap();
    let mut v = fs();
    as_uid(&mut v, 50);
    v.write_file("/", "/tmp/authd", &[1; CAP], false).unwrap();
}

#[test]
fn growing_a_file_counts_against_its_owner_whoever_writes() {
    let mut v = fs();
    as_uid(&mut v, 1000);
    let ino = v.create_file("/", "/tmp/a", 0o666).unwrap();
    as_uid(&mut v, 0);
    assert_eq!(v.write_at(ino, 0, &[1; CAP / 2]), Err(Errno::NoSpace));
    assert_eq!(v.set_len(ino, CAP / 2), Err(Errno::NoSpace));
    assert_eq!(v.truncate("/", "/tmp/a", CAP / 2), Err(Errno::NoSpace));
    assert_eq!(v.used_bytes(), 0);
}

#[test]
fn what_is_freed_comes_back_to_its_owner() {
    let mut v = fs();
    let first = fill_contents(&mut v, 1000);
    for i in 0..first {
        v.unlink("/", &format!("/tmp/u1000-{i}")).unwrap();
    }
    assert_eq!(fill_contents(&mut v, 1000), first);
    // also when the last reference was an open handle
    let ino = v.resolve("/", "/tmp/u1000-0", true).unwrap();
    v.pin(ino).unwrap();
    v.unlink("/", "/tmp/u1000-0").unwrap();
    as_uid(&mut v, 1000);
    assert_eq!(
        v.write_file("/", "/tmp/again", &[1; 1024], false),
        Err(Errno::NoSpace)
    );
    v.unpin(ino);
    v.write_file("/", "/tmp/again", &[1; 1024], false).unwrap();
}

#[test]
fn giving_a_file_away_moves_what_it_costs() {
    let mut v = fs();
    let first = fill_contents(&mut v, 1000);
    as_uid(&mut v, 0);
    for i in 0..first {
        let given = format!("/tmp/given-{i}");
        v.rename("/", &format!("/tmp/u1000-{i}"), &given).unwrap();
        v.chown("/", &given, Some(0), None).unwrap();
    }
    assert!(fill_contents(&mut v, 1000) > 0);
}

#[test]
fn a_restored_tree_is_charged_to_the_same_owners() {
    if disk::on_disk() {
        return; // saves and reloads with Vfs::restore, which is for a tree in memory; see persist
    }
    let mut v = fs();
    let first = fill_contents(&mut v, 1000);
    let mut r = restored(&v);
    as_uid(&mut r, 1000);
    assert_eq!(
        r.write_file("/", "/tmp/more", &[1; 1024], false),
        Err(Errno::NoSpace)
    );
    assert!(fill_contents(&mut r, 1001) > 0);
    as_uid(&mut r, 1000);
    for i in 0..first {
        r.unlink("/", &format!("/tmp/u1000-{i}")).unwrap();
    }
}

fn restored(v: &Vfs) -> Vfs {
    let nodes = v.slots().map(|n| n.cloned()).collect();
    let mut r = Vfs::restore(nodes, v.extra_protected().to_vec(), v.capacity, 0).unwrap();
    r.metadata_capacity = v.metadata_capacity;
    r
}

#[test]
fn the_books_match_a_recount_after_mixed_operations() {
    let mut v = fs();
    as_uid(&mut v, 1000);
    v.mkdir("/", "/tmp/a", 0o777).unwrap();
    v.write_file("/", "/tmp/a/one", &[1; 3000], false).unwrap();
    v.write_file("/", "/tmp/a/two", &[2; 2000], false).unwrap();
    v.write_file("/", "/tmp/a/one", &[3; 500], false).unwrap();
    v.write_file("/", "/tmp/a/two", &[4; 700], true).unwrap();
    v.truncate("/", "/tmp/a/two", 100).unwrap();
    v.symlink("/tmp/a/one", "/", "/tmp/a/link").unwrap();
    as_uid(&mut v, 1001);
    v.write_file("/", "/tmp/a/bobs", &[5; 900], false).unwrap();
    as_uid(&mut v, 0);
    v.link("/", "/tmp/a/one", "/tmp/a/one-again").unwrap();
    v.rename("/", "/tmp/a/two", "/tmp/a/a-much-longer-name")
        .unwrap();
    // over a file of another owner
    v.rename("/", "/tmp/a/a-much-longer-name", "/tmp/a/bobs")
        .unwrap();
    v.chown("/", "/tmp/a/one", Some(1002), None).unwrap();
    v.mkdir("/", "/tmp/a/empty", 0o755).unwrap();
    v.rmdir("/", "/tmp/a/empty").unwrap();
    v.unlink("/", "/tmp/a/link").unwrap();
    v.capacity = CAP;
    // what is left: /tmp/a/one (500 bytes, 1002's) under two names, and the 100 bytes of what was
    // two, which replaced 1001's file
    assert_eq!(v.used_bytes(), 600);
    if disk::on_disk() {
        return; // the recount is made with Vfs::restore, which is for a tree in memory
    }
    // the same questions, asked of the tree as it is and of a recount of it
    let recount = restored(&v);
    for uid in [1000, 1001, 1002] {
        assert_eq!(v.owner_usage(uid), recount.owner_usage(uid), "uid {uid}");
    }
    assert_eq!(v.used_bytes(), recount.used_bytes());
    assert_eq!(v.metadata_bytes(), recount.metadata_bytes());
}

// ---- a write that does not fit must not leave the file it would have created ----

#[test]
fn a_write_that_does_not_fit_leaves_no_empty_file_behind() {
    let mut v = fs();
    let (used, names) = (v.used_bytes(), v.metadata_bytes());
    assert_eq!(
        v.write_file("/", "/tmp/big", &[1; CAP + 1], false),
        Err(Errno::NoSpace)
    );
    assert!(!v.exists("/", "/tmp/big"));
    assert_eq!((v.used_bytes(), v.metadata_bytes()), (used, names));
    // a file that was there already stays
    v.write_file("/", "/tmp/kept", b"old", false).unwrap();
    assert_eq!(
        v.write_file("/", "/tmp/kept", &[1; CAP + 1], false),
        Err(Errno::NoSpace)
    );
    assert_eq!(v.read_file("/", "/tmp/kept").unwrap(), b"old");
}
