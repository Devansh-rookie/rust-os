//! The system paths (see vfs::SYSTEM_PATHS) cannot be removed, moved or replaced, whoever asks and
//! however the path is spelled.
#[path = "common/disk.rs"]
mod disk;
use vfs::{Errno, SYSTEM_PATHS, Vfs};

/// A tree with every protected path, a file in each directory and an unprotected neighbour.
fn system() -> Vfs {
    let mut v = disk::vfs();
    for d in [
        "/bin",
        "/etc",
        "/dev",
        "/home/root",
        "/home/alice",
        "/mnt",
        "/opt",
        "/root",
        "/tmp",
        "/usr/bin",
        "/var/log",
        "/scratch",
    ] {
        v.mkdir_p("/", d, 0o755).unwrap();
    }
    for f in [
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/motd",
        "/home/root/rc",
    ] {
        v.write_file("/", f, b"data", false).unwrap();
    }
    v
}

fn assert_intact(v: &Vfs) {
    for p in SYSTEM_PATHS {
        assert!(v.exists("/", p), "{p} disappeared");
    }
    assert_eq!(v.read_file("/", "/etc/passwd").unwrap(), b"data");
}

#[test]
fn every_system_path_refuses_unlink_rmdir_and_rename_away() {
    for p in SYSTEM_PATHS {
        let mut v = system();
        // the protected file/dir must also be refused when empty (rmdir would otherwise work)
        let is_dir = v.is_dir("/", p);
        assert_eq!(v.unlink("/", p), Err(Errno::Perm), "unlink {p}");
        assert_eq!(v.rmdir("/", p), Err(Errno::Perm), "rmdir {p}");
        assert_eq!(
            v.rename("/", p, "/scratch/moved"),
            Err(Errno::Perm),
            "mv {p}"
        );
        assert_eq!(
            v.rename("/", p, "/scratch/moved/"),
            Err(Errno::Perm),
            "mv {p}/"
        );
        if is_dir && p != "/" {
            assert_eq!(v.rename("/", p, "/scratch2"), Err(Errno::Perm));
        }
        assert!(v.exists("/", p), "{p}");
        assert!(!v.exists("/", "/scratch/moved"));
    }
}

#[test]
fn empty_protected_directories_are_still_refused() {
    let mut v = system();
    // /mnt and /opt are empty: plain POSIX would let rmdir succeed
    assert!(
        v.readdir(v.resolve("/", "/mnt", true).unwrap())
            .unwrap()
            .is_empty()
    );
    assert_eq!(v.rmdir("/", "/mnt"), Err(Errno::Perm));
    assert_eq!(v.rmdir("/", "/opt"), Err(Errno::Perm));
    assert!(v.exists("/", "/mnt"));
}

#[test]
fn every_path_spelling_is_covered() {
    let forms: &[(&str, &str)] = &[
        ("/", "/etc/"),
        ("/", "/etc//"),
        ("/", "etc"),
        ("/", "./etc"),
        ("/", "/./etc/."),
        ("/", "/etc/."),
        ("/", "/etc/../etc"),
        ("/", "/home/../etc"),
        ("/", "/tmp/../etc/"),
        ("/etc", "."),
        ("/etc", "./"),
        ("/etc", "../etc"),
        ("/etc", "../../etc"),
        ("/etc/", "../etc/"),
        ("/home/alice", "../../etc"),
        ("/home/alice", "../.."),
        ("/home/alice", "../../.."),
        ("/home/root", "."),
        ("/home/root", "../root"),
        ("/home", "root"),
        ("/home", "./root/"),
        ("/usr/bin", ".."),
        ("/usr/bin", "../../usr"),
        ("/", "/.."),
        ("/", "/../.."),
        ("/", "."),
        ("/etc", "/"),
        ("/etc", "passwd"),
        ("/etc", "./passwd"),
        ("/etc", "../etc/passwd"),
        ("/home/alice", "../../etc/shadow"),
    ];
    for (cwd, p) in forms {
        let mut v = system();
        assert!(v.is_protected(cwd, p), "is_protected({cwd:?}, {p:?})");
        let r = v.rmdir(cwd, p);
        let u = v.unlink(cwd, p);
        // never succeeds; dot forms may report Inval/Perm, but must not remove anything
        assert!(r.is_err() && u.is_err(), "{cwd:?} {p:?}: {r:?} {u:?}");
        assert_intact(&v);
    }
}

#[test]
fn removing_root_and_dotted_forms_is_perm() {
    let mut v = system();
    for p in [
        "/",
        "//",
        "/.",
        "/..",
        "/etc/..",
        "/home/alice/../..",
        "/etc/../",
    ] {
        assert_eq!(v.rmdir("/", p), Err(Errno::Perm), "rmdir {p}");
        assert_eq!(v.unlink("/", p), Err(Errno::Perm), "unlink {p}");
        assert_eq!(v.rename("/", p, "/scratch/r"), Err(Errno::Perm), "mv {p}");
    }
    assert_eq!(v.rename("/", "/scratch", "/"), Err(Errno::Perm));
    assert_eq!(v.rename("/", "/scratch", "/."), Err(Errno::Perm));
    assert_eq!(v.rename("/", "/scratch", "/etc/.."), Err(Errno::Perm));
    assert_eq!(v.rmdir("/etc", "."), Err(Errno::Perm));
    assert_eq!(v.rmdir("/etc", ".."), Err(Errno::Perm));
    assert_intact(&v);
}

#[test]
fn symlinks_to_protected_paths_cannot_be_used_to_remove_them() {
    let mut v = system();
    v.symlink("/etc", "/", "/scratch/etc_link").unwrap();
    v.symlink("/etc/passwd", "/", "/scratch/pw_link").unwrap();
    v.symlink("/", "/", "/scratch/root_link").unwrap();
    v.symlink("../etc", "/scratch", "/scratch/rel_link")
        .unwrap();
    // names reached through a symlinked directory
    for p in [
        "/scratch/etc_link/passwd",
        "/scratch/etc_link/shadow",
        "/scratch/root_link/etc",
        "/scratch/root_link/home/root",
        "/scratch/root_link/etc/group",
        "/scratch/rel_link/passwd",
        "/scratch/etc_link/../etc/passwd",
    ] {
        assert!(v.is_protected("/", p), "{p}");
        assert_eq!(v.unlink("/", p), Err(Errno::Perm), "unlink {p}");
        assert_eq!(v.rmdir("/", p), Err(Errno::Perm), "rmdir {p}");
        assert_eq!(v.rename("/", p, "/scratch/x"), Err(Errno::Perm), "mv {p}");
    }
    // a trailing slash on a symlink to a directory must not turn into removing the directory
    assert!(v.rmdir("/", "/scratch/root_link/").is_err());
    assert!(v.rmdir("/", "/scratch/etc_link/").is_err());
    assert_intact(&v);
}

#[test]
fn removing_a_symlink_removes_only_the_link() {
    let mut v = system();
    v.symlink("/etc", "/", "/scratch/etc_link").unwrap();
    v.symlink("/etc/passwd", "/", "/scratch/pw_link").unwrap();
    v.unlink("/", "/scratch/etc_link").unwrap();
    v.unlink("/", "/scratch/pw_link").unwrap();
    assert_intact(&v);
    // moving a symlink around is fine too
    v.symlink("/etc", "/", "/scratch/l2").unwrap();
    v.rename("/", "/scratch/l2", "/scratch/l3").unwrap();
    assert_intact(&v);
}

#[test]
fn a_symlink_cannot_replace_or_hide_a_protected_name() {
    let mut v = system();
    // /home/alice/x -> /etc ; renaming something over it replaces the link only
    v.symlink("/etc", "/", "/home/alice/x").unwrap();
    v.write_file("/", "/scratch/f", b"f", false).unwrap();
    v.rename("/", "/scratch/f", "/home/alice/x").unwrap();
    assert_intact(&v);
    assert!(v.is_dir("/", "/etc"));
}

#[test]
fn rename_over_a_protected_target_is_refused() {
    let mut v = system();
    v.write_file("/", "/scratch/passwd", b"evil", false)
        .unwrap();
    assert_eq!(
        v.rename("/", "/scratch/passwd", "/etc/passwd"),
        Err(Errno::Perm)
    );
    assert_eq!(
        v.rename("/", "/scratch/passwd", "/etc/shadow"),
        Err(Errno::Perm)
    );
    assert_eq!(
        v.rename("/", "/scratch/passwd", "/etc/group"),
        Err(Errno::Perm)
    );
    assert_eq!(v.rename("/", "/scratch/passwd", "/etc"), Err(Errno::Perm));
    assert_eq!(v.rename("/", "/scratch/passwd", "/etc/"), Err(Errno::Perm));
    assert_eq!(v.rename("/", "/scratch/passwd", "/bin"), Err(Errno::Perm));
    assert_eq!(v.rename("/", "/scratch/passwd", "/tmp/"), Err(Errno::Perm));
    assert_eq!(
        v.rename("/", "/scratch/passwd", "/home/root"),
        Err(Errno::Perm)
    );
    assert_eq!(v.rename("/", "/scratch/passwd", "/"), Err(Errno::Perm));
    // an empty directory over an empty protected directory
    v.mkdir("/", "/scratch/emptydir", 0o755).unwrap();
    assert_eq!(v.rename("/", "/scratch/emptydir", "/mnt"), Err(Errno::Perm));
    assert_eq!(
        v.rename("/", "/scratch/emptydir", "/opt/"),
        Err(Errno::Perm)
    );
    // through relative and symlinked spellings
    v.symlink("/etc", "/", "/scratch/e").unwrap();
    assert_eq!(v.rename("/scratch", "passwd", "e/passwd"), Err(Errno::Perm));
    assert_eq!(
        v.rename("/etc", "../scratch/passwd", "./passwd"),
        Err(Errno::Perm)
    );
    assert_eq!(v.read_file("/", "/scratch/passwd").unwrap(), b"evil");
    assert_intact(&v);
    // the same name in an unprotected place is an ordinary rename
    v.rename("/", "/scratch/passwd", "/tmp/passwd").unwrap();
    v.write_file("/", "/tmp/other", b"o", false).unwrap();
    v.rename("/", "/tmp/other", "/tmp/passwd").unwrap();
}

#[test]
fn hard_link_tricks() {
    let mut v = system();
    // a second name for /etc/passwd is an ordinary name: it can go, the protected one stays
    v.link("/", "/etc/passwd", "/scratch/pw").unwrap();
    v.rename("/", "/scratch/pw", "/scratch/pw2").unwrap();
    v.unlink("/", "/scratch/pw2").unwrap();
    assert_intact(&v);
    // ... but it cannot be linked over a protected name or used to replace one
    v.link("/", "/etc/passwd", "/scratch/pw").unwrap();
    assert_eq!(
        v.rename("/", "/scratch/pw", "/etc/shadow"),
        Err(Errno::Perm)
    );
    assert_eq!(v.link("/", "/scratch/pw", "/etc/shadow"), Err(Errno::Perm));
    assert_eq!(v.link("/", "/scratch/pw", "/etc/passwd"), Err(Errno::Perm));
    assert_eq!(v.link("/", "/scratch/pw", "/etc"), Err(Errno::Perm));
    assert_eq!(v.link("/", "/scratch/pw", "/tmp/"), Err(Errno::Perm));
    // unprotected existing target keeps its plain error
    assert_eq!(v.link("/", "/scratch/pw", "/etc/motd"), Err(Errno::Exist));
    // directories cannot be hard linked at all (so no second name for a protected directory)
    assert_eq!(v.link("/", "/etc", "/scratch/etc2"), Err(Errno::Perm));
    // unlinking the hard link while its twin is protected leaves the twin
    v.unlink("/", "/scratch/pw").unwrap();
    assert_eq!(v.stat("/", "/etc/passwd", true).unwrap().nlink, 1);
    assert_intact(&v);
}

#[test]
fn children_of_protected_directories_stay_removable() {
    let mut v = system();
    v.unlink("/", "/etc/motd").unwrap();
    v.rmdir("/", "/home/alice").unwrap();
    v.write_file("/", "/tmp/x", b"x", false).unwrap();
    v.unlink("/", "/tmp/x").unwrap();
    v.rename("/", "/home/root/rc", "/home/root/rc2").unwrap();
    v.mkdir("/", "/home/root/sub", 0o755).unwrap();
    v.rmdir("/", "/home/root/sub").unwrap();
    assert_intact(&v);
}

#[test]
fn missing_protected_paths_are_refused_and_can_be_created_by_rename() {
    let mut v = disk::vfs();
    // a protected name is refused (Perm) whether or not it exists yet
    assert_eq!(v.rmdir("/", "/etc"), Err(Errno::Perm));
    assert_eq!(v.unlink("/", "/etc/passwd"), Err(Errno::NoEnt));
    // a protected name that did not exist yet may be created by rename; once there it is protected
    v.mkdir("/", "/new", 0o755).unwrap();
    v.rename("/", "/new", "/etc").unwrap();
    assert_eq!(v.rmdir("/", "/etc"), Err(Errno::Perm));
    v.write_file("/", "/etc/shadow", b"s", false).unwrap();
    assert_eq!(v.unlink("/", "/etc/shadow"), Err(Errno::Perm));
}

#[test]
fn protect_adds_paths_and_their_ancestors() {
    let mut v = disk::vfs();
    v.mkdir_p("/", "/srv/data/keep", 0o755).unwrap();
    v.mkdir_p("/", "/srv/data/other", 0o755).unwrap();
    assert_eq!(v.protect("relative"), Err(Errno::Inval));
    v.protect("/srv/data/keep/").unwrap();
    v.protect("/srv/data/keep").unwrap(); // idempotent
    for p in ["/srv/data/keep", "/srv/data", "/srv"] {
        assert_eq!(v.rmdir("/", p), Err(Errno::Perm), "{p}");
        assert_eq!(v.rename("/", p, "/moved"), Err(Errno::Perm), "{p}");
    }
    v.rmdir("/", "/srv/data/other").unwrap();
    assert!(vfs::is_system_path("/etc/./passwd"));
    assert!(!vfs::is_system_path("/etc/motd"));
}

#[test]
fn protection_follows_the_directory_not_the_name() {
    // swapping which directory sits at a path moves the protection with the name, never lets the
    // protected inode be moved elsewhere: /etc cannot be renamed, so nothing can take its place
    let mut v = system();
    v.mkdir("/", "/scratch/etc", 0o755).unwrap();
    assert_eq!(v.rename("/", "/etc", "/scratch/etc"), Err(Errno::Perm));
    assert_eq!(v.rename("/", "/scratch/etc", "/etc"), Err(Errno::Perm));
    assert!(v.exists("/", "/etc/passwd"));
    // a directory nested inside /etc is not protected merely because of its name
    v.mkdir("/", "/etc/passwd.d", 0o755).unwrap();
    v.rmdir("/", "/etc/passwd.d").unwrap();
    v.mkdir("/", "/scratch/home", 0o755).unwrap();
    v.rmdir("/", "/scratch/home").unwrap();
    v.mkdir("/", "/home/alice/etc", 0o755).unwrap();
    v.rmdir("/", "/home/alice/etc").unwrap();
}

#[test]
fn errors_are_unchanged_for_unprotected_paths() {
    let mut v = system();
    assert_eq!(v.unlink("/", "/scratch"), Err(Errno::IsDir));
    assert_eq!(v.rmdir("/", "/home"), Err(Errno::Perm));
    assert_eq!(v.rmdir("/", "/nope"), Err(Errno::NoEnt));
    assert_eq!(v.unlink("/", ""), Err(Errno::NoEnt));
    assert_eq!(v.rmdir("/", ""), Err(Errno::NoEnt));
    assert_eq!(v.rename("/", "/scratch", "/scratch/in"), Err(Errno::Inval));
}
