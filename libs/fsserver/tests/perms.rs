//! Sessions carry credentials and every file operation is checked against them.
#[path = "common/disk.rs"]
mod disk;
use fsproto::wire::*;
use fsserver::*;
use perm::Cred;

const ROOT: u64 = 1;
const ALICE: u64 = 2; // uid 1000 gid 100, supplementary 10 (wheel)
const BOB: u64 = 3; // uid 1001 gid 100
const EVE: u64 = 4; // uid 2000 gid 2000
const AUTHD: u64 = 5; // uid 50 gid 50

fn cred(badge: u64) -> Cred {
    match badge {
        ROOT => Cred::ROOT,
        ALICE => Cred::new(1000, 100, &[10]).unwrap(),
        BOB => Cred::new(1001, 100, &[]).unwrap(),
        EVE => Cred::new(2000, 2000, &[]).unwrap(),
        AUTHD => Cred::new(50, 50, &[]).unwrap(),
        _ => unreachable!(),
    }
}

struct T {
    s: Server,
    buf: Vec<u8>,
}

impl T {
    /// Seeded the way a setup program would: /etc with passwd (644) and shadow (600, owned by
    /// authd), /home/alice (700), /tmp (777), /shared (770, group wheel).
    fn new() -> T {
        let mut s = disk::server(1 << 20);
        let v = s.vfs_mut();
        let mut add = |dir: bool, path: &str, mode: u16, uid: u32, gid: u32, data: &[u8]| {
            let ino = if dir {
                v.mkdir("/", path, mode).unwrap()
            } else {
                let i = v.create_file("/", path, mode).unwrap();
                v.write_at(i, 0, data).unwrap();
                i
            };
            v.set_owner(ino, uid, gid).unwrap();
        };
        add(true, "/etc", 0o755, 0, 0, b"");
        add(false, "/etc/passwd", 0o644, 0, 0, b"root:x:0:0\n");
        add(false, "/etc/shadow", 0o600, 50, 50, b"root:!\n");
        add(true, "/home", 0o755, 0, 0, b"");
        add(true, "/home/alice", 0o700, 1000, 100, b"");
        add(false, "/home/alice/diary", 0o600, 1000, 100, b"dear diary");
        add(true, "/tmp", 0o777, 0, 0, b"");
        add(true, "/shared", 0o770, 1000, 10, b"");
        add(false, "/shared/doc", 0o660, 1000, 10, b"shared");
        T {
            s,
            buf: vec![0; BUF_SIZE],
        }
    }
    fn call(&mut self, badge: u64, r: Request) -> Reply {
        let slot = self.s.open_session(badge, cred(badge)).unwrap();
        let mut m = [0u8; MAX_MSG];
        let n = r.encode(&mut m).unwrap();
        let req = Request::decode(&m[..n]).unwrap();
        self.s.handle(slot, req, &mut self.buf)
    }
    fn st(&mut self, badge: u64, r: Request) -> i32 {
        self.call(badge, r).status
    }
    fn open(&mut self, badge: u64, path: &str, flags: u32) -> i32 {
        self.st(badge, Request::Open { flags, path })
    }
    fn exists(&self, path: &str) -> bool {
        self.s.vfs().exists("/", path)
    }
    fn read_all(&mut self, badge: u64, path: &str) -> Result<Vec<u8>, i32> {
        let h = self.open(badge, path, O_READ);
        if h < 0 {
            return Err(h);
        }
        let r = self.call(
            badge,
            Request::Read {
                handle: h as u32,
                offset: 0,
                len: 4096,
            },
        );
        assert_eq!(r.status, OK);
        let out = self.buf[..r.a as usize].to_vec();
        self.call(badge, Request::Close { handle: h as u32 });
        Ok(out)
    }
}

#[test]
fn shadow_is_readable_only_by_its_owner_and_root() {
    let mut t = T::new();
    assert_eq!(t.read_all(AUTHD, "/etc/shadow").unwrap(), b"root:!\n");
    assert_eq!(t.read_all(ROOT, "/etc/shadow").unwrap(), b"root:!\n");
    for who in [ALICE, BOB, EVE] {
        assert_eq!(t.read_all(who, "/etc/shadow"), Err(EACCES), "badge {who}");
        assert_eq!(t.open(who, "/etc/shadow", O_WRITE), EACCES);
        assert_eq!(t.open(who, "/etc/shadow", O_WRITE | O_TRUNC), EACCES);
    }
    // everyone can read passwd, only root writes it
    for who in [ALICE, EVE, AUTHD] {
        assert!(t.read_all(who, "/etc/passwd").is_ok());
        assert_eq!(t.open(who, "/etc/passwd", O_WRITE), EACCES);
    }
    assert!(t.open(ROOT, "/etc/passwd", O_WRITE) >= 0);
}

#[test]
fn read_only_access_grants_a_read_only_handle_and_denied_open_changes_nothing() {
    let mut t = T::new();
    assert_eq!(t.open(BOB, "/etc/passwd", O_READ | O_WRITE), EACCES);
    assert_eq!(t.open(BOB, "/etc/passwd", O_WRITE | O_TRUNC), EACCES);
    assert_eq!(
        t.read_all(BOB, "/etc/passwd").unwrap(),
        b"root:x:0:0\n",
        "not truncated"
    );
    let h = t.open(BOB, "/etc/passwd", O_READ);
    t.buf[..1].copy_from_slice(b"x");
    assert_eq!(
        t.st(
            BOB,
            Request::Write {
                handle: h as u32,
                offset: 0,
                len: 1
            }
        ),
        EBADF
    );
}

#[test]
fn private_directory_blocks_traversal_but_not_naming_it() {
    let mut t = T::new();
    assert_eq!(
        t.read_all(ALICE, "/home/alice/diary").unwrap(),
        b"dear diary"
    );
    for who in [BOB, EVE] {
        assert_eq!(t.read_all(who, "/home/alice/diary"), Err(EACCES));
        assert_eq!(
            t.st(
                who,
                Request::Stat {
                    path: "/home/alice/diary"
                }
            ),
            EACCES
        );
        assert_eq!(
            t.st(
                who,
                Request::Stat {
                    path: "/home/alice/nothing"
                }
            ),
            EACCES,
            "no probing for names"
        );
        assert_eq!(
            t.st(
                who,
                Request::Stat {
                    path: "/home/alice"
                }
            ),
            OK
        );
        assert_eq!(
            t.st(
                who,
                Request::ReadDir {
                    path: "/home/alice",
                    index: 0
                }
            ),
            EACCES
        );
        assert_eq!(t.open(who, "/home/alice/new", O_WRITE | O_CREATE), EACCES);
    }
    assert!(!t.exists("/home/alice/new"));
    assert_eq!(
        t.st(
            ROOT,
            Request::ReadDir {
                path: "/home/alice",
                index: 0
            }
        ),
        OK
    );
}

#[test]
fn owner_class_is_final_even_when_group_and_other_could_read() {
    let mut t = T::new();
    let v = t.s.vfs_mut();
    let i = v.create_file("/", "/tmp/locked_out", 0o077).unwrap();
    v.set_owner(i, 1000, 100).unwrap();
    assert_eq!(t.read_all(ALICE, "/tmp/locked_out"), Err(EACCES));
    assert!(
        t.read_all(BOB, "/tmp/locked_out").is_ok(),
        "group member bob can"
    );
    assert!(t.read_all(EVE, "/tmp/locked_out").is_ok(), "other can");
}

#[test]
fn group_membership_primary_and_supplementary() {
    let mut t = T::new();
    // /shared is group 10 (wheel): alice has it as a supplementary group; bob (primary 100) does not
    assert_eq!(t.read_all(ALICE, "/shared/doc").unwrap(), b"shared");
    assert!(t.open(ALICE, "/shared/doc", O_READ | O_WRITE) >= 0);
    assert_eq!(t.read_all(BOB, "/shared/doc"), Err(EACCES));
    assert_eq!(t.read_all(EVE, "/shared/doc"), Err(EACCES));
}

#[test]
fn creation_needs_write_and_search_on_the_directory_and_sets_the_owner() {
    let mut t = T::new();
    assert_eq!(
        t.open(ALICE, "/etc/mine", O_WRITE | O_CREATE),
        EACCES,
        "/etc is root's"
    );
    assert_eq!(t.st(ALICE, Request::Mkdir { path: "/etc/d" }), EACCES);
    assert!(!t.exists("/etc/mine") && !t.exists("/etc/d"));
    let h = t.open(ALICE, "/tmp/a", O_WRITE | O_CREATE);
    assert!(h >= 0);
    assert_eq!(t.st(ALICE, Request::Mkdir { path: "/tmp/ad" }), OK);
    let a = t.s.vfs().stat("/", "/tmp/a", true).unwrap();
    assert_eq!((a.uid, a.gid, a.mode), (1000, 100, 0o644));
    let d = t.s.vfs().stat("/", "/tmp/ad", true).unwrap();
    assert_eq!((d.uid, d.gid, d.mode), (1000, 100, 0o755));
    // other users read but do not write alice's new file, and cannot create in her new directory
    assert!(t.read_all(EVE, "/tmp/a").is_ok());
    assert_eq!(t.open(EVE, "/tmp/a", O_WRITE), EACCES);
    assert_eq!(t.open(EVE, "/tmp/ad/x", O_WRITE | O_CREATE), EACCES);
    // write without search: a 0o722 directory cannot be used to create (no x for others)
    let v = t.s.vfs_mut();
    let i = v.mkdir("/", "/tmp/wonly", 0o722).unwrap();
    v.set_owner(i, 1000, 100).unwrap();
    assert_eq!(t.open(EVE, "/tmp/wonly/x", O_WRITE | O_CREATE), EACCES);
    // search without write: 0o711
    t.s.vfs_mut().chmod("/", "/tmp/wonly", 0o755).unwrap();
    assert_eq!(t.open(EVE, "/tmp/wonly/x", O_WRITE | O_CREATE), EACCES);
}

#[test]
fn create_with_o_excl_on_existing_unreadable_file_is_exist_not_access() {
    let mut t = T::new();
    assert_eq!(t.open(EVE, "/tmp", O_READ), EISDIR);
    t.open(ALICE, "/tmp/f", O_WRITE | O_CREATE);
    t.s.vfs_mut().chmod("/", "/tmp/f", 0).unwrap();
    assert_eq!(t.open(EVE, "/tmp/f", O_WRITE | O_CREATE | O_EXCL), EEXIST);
}

#[test]
fn listing_needs_read_not_just_search() {
    let mut t = T::new();
    t.s.vfs_mut().chmod("/", "/shared", 0o771).unwrap();
    t.s.vfs_mut().chmod("/", "/shared/doc", 0o666).unwrap();
    // eve: other bits are --x on /shared
    assert_eq!(
        t.st(
            EVE,
            Request::ReadDir {
                path: "/shared",
                index: 0
            }
        ),
        EACCES
    );
    assert!(
        t.read_all(EVE, "/shared/doc").is_ok(),
        "x lets a known name be opened"
    );
    assert_eq!(
        t.st(
            ALICE,
            Request::ReadDir {
                path: "/shared",
                index: 0
            }
        ),
        OK
    );
}

#[test]
fn unlink_and_rmdir_need_write_and_search_on_the_parent_not_the_file() {
    let mut t = T::new();
    // alice's 0o600 file in world-writable /tmp: eve may not remove it only if sticky, which this OS
    // does not have: eve can (documented POSIX behaviour without the sticky bit)
    t.open(ALICE, "/tmp/f", O_WRITE | O_CREATE);
    assert_eq!(t.st(EVE, Request::Unlink { path: "/tmp/f" }), OK);
    // a read-only file in a writable directory can be removed by whoever can write the directory
    t.open(ALICE, "/tmp/ro", O_WRITE | O_CREATE);
    t.s.vfs_mut().chmod("/", "/tmp/ro", 0o000).unwrap();
    assert_eq!(t.st(BOB, Request::Unlink { path: "/tmp/ro" }), OK);
    // a writable file in an unwritable directory cannot be removed
    assert_eq!(
        t.st(
            BOB,
            Request::Unlink {
                path: "/shared/doc"
            }
        ),
        EACCES
    );
    assert_eq!(
        t.st(
            ALICE,
            Request::Unlink {
                path: "/etc/passwd"
            }
        ),
        EACCES
    );
    assert!(
        t.exists("/shared/doc") && t.exists("/etc/passwd"),
        "denied unlink removes nothing"
    );
    assert_eq!(
        t.st(
            EVE,
            Request::Rmdir {
                path: "/home/alice"
            }
        ),
        EACCES
    );
    assert_eq!(
        t.st(
            ALICE,
            Request::Rmdir {
                path: "/home/alice"
            }
        ),
        EACCES,
        "/home is root's"
    );
    assert!(t.exists("/home/alice"));
    t.st(ALICE, Request::Mkdir { path: "/tmp/dd" });
    assert_eq!(t.st(ALICE, Request::Rmdir { path: "/tmp/dd" }), OK);
}

#[test]
fn rename_needs_write_on_both_parents_and_on_a_moved_directory() {
    let mut t = T::new();
    t.open(ALICE, "/tmp/f", O_WRITE | O_CREATE);
    assert_eq!(
        t.st(
            ALICE,
            Request::Rename {
                from: "/tmp/f",
                to: "/etc/f"
            }
        ),
        EACCES
    );
    assert_eq!(
        t.st(
            ALICE,
            Request::Rename {
                from: "/etc/passwd",
                to: "/tmp/p"
            }
        ),
        EACCES
    );
    assert!(
        t.exists("/tmp/f") && t.exists("/etc/passwd") && !t.exists("/etc/f") && !t.exists("/tmp/p")
    );
    assert_eq!(
        t.st(
            ALICE,
            Request::Rename {
                from: "/tmp/f",
                to: "/tmp/g"
            }
        ),
        OK
    );
    // replacing an existing name in a directory you cannot write is refused too
    assert_eq!(
        t.st(
            ALICE,
            Request::Rename {
                from: "/tmp/g",
                to: "/etc/passwd"
            }
        ),
        EACCES
    );
    // moving a directory to another parent needs write permission on the directory itself
    t.st(ALICE, Request::Mkdir { path: "/tmp/src" });
    t.st(ALICE, Request::Mkdir { path: "/tmp/dst" });
    t.s.vfs_mut().chmod("/", "/tmp/src", 0o555).unwrap();
    assert_eq!(
        t.st(
            ALICE,
            Request::Rename {
                from: "/tmp/src",
                to: "/tmp/dst/src"
            }
        ),
        EACCES
    );
    assert_eq!(
        t.st(
            ALICE,
            Request::Rename {
                from: "/tmp/src",
                to: "/tmp/src2"
            }
        ),
        OK,
        "same parent: fine"
    );
    t.s.vfs_mut().chmod("/", "/tmp/src2", 0o755).unwrap();
    assert_eq!(
        t.st(
            ALICE,
            Request::Rename {
                from: "/tmp/src2",
                to: "/tmp/dst/src"
            }
        ),
        OK
    );
}

#[test]
fn symlinks_cannot_be_used_to_reach_private_files() {
    let mut t = T::new();
    t.s.vfs_mut()
        .symlink("/home/alice/diary", "/", "/tmp/link")
        .unwrap();
    t.s.vfs_mut()
        .symlink("/home/alice", "/", "/tmp/dirlink")
        .unwrap();
    assert_eq!(t.read_all(EVE, "/tmp/link"), Err(EACCES));
    assert_eq!(t.read_all(EVE, "/tmp/dirlink/diary"), Err(EACCES));
    assert_eq!(t.read_all(ALICE, "/tmp/link").unwrap(), b"dear diary");
}

#[test]
fn a_file_used_as_a_directory_is_enotdir_for_everyone() {
    let mut t = T::new();
    for mode in [0o644, 0o755] {
        t.s.vfs_mut().chmod("/", "/etc/passwd", mode).unwrap();
        for who in [ROOT, ALICE, EVE] {
            assert_eq!(
                t.st(
                    who,
                    Request::Stat {
                        path: "/etc/passwd/x"
                    }
                ),
                ENOTDIR,
                "mode {mode:o}"
            );
            assert_eq!(t.open(who, "/etc/passwd/x", O_READ), ENOTDIR);
            assert_eq!(t.open(who, "/etc/passwd/x", O_WRITE | O_CREATE), ENOTDIR);
        }
    }
}

#[test]
fn dotdot_cannot_be_used_to_escape_a_search_check() {
    let mut t = T::new();
    assert_eq!(
        t.st(
            EVE,
            Request::Stat {
                path: "/home/alice/../alice/diary"
            }
        ),
        EACCES
    );
    assert_eq!(
        t.st(
            EVE,
            Request::Stat {
                path: "/home/alice/."
            }
        ),
        EACCES
    );
}

#[test]
fn permissions_are_checked_at_open_an_open_handle_survives_chmod() {
    let mut t = T::new();
    let h = t.open(ALICE, "/home/alice/diary", O_READ);
    assert!(h >= 0);
    t.s.vfs_mut().chmod("/", "/home/alice/diary", 0).unwrap();
    let r = t.call(
        ALICE,
        Request::Read {
            handle: h as u32,
            offset: 0,
            len: 4,
        },
    );
    assert_eq!(
        (r.status, r.a),
        (OK, 4),
        "POSIX: access was decided when the file was opened"
    );
    assert_eq!(
        t.open(ALICE, "/home/alice/diary", O_READ),
        EACCES,
        "a new open is refused"
    );
}

#[test]
fn chmod_takes_effect_for_the_next_open() {
    let mut t = T::new();
    assert_eq!(t.read_all(EVE, "/shared/doc"), Err(EACCES));
    t.s.vfs_mut().chmod("/", "/shared", 0o775).unwrap();
    t.s.vfs_mut().chmod("/", "/shared/doc", 0o664).unwrap();
    assert!(t.read_all(EVE, "/shared/doc").is_ok());
}

#[test]
fn a_session_cannot_change_its_identity() {
    let mut t = T::new();
    t.call(EVE, Request::Stat { path: "/" });
    assert_eq!(t.s.open_session(EVE, Cred::ROOT).err(), Some(EPERM));
    assert!(t.s.open_session(EVE, cred(EVE)).is_ok());
    let slot = t.s.slot(EVE).unwrap();
    assert_eq!(t.s.cred(slot), Some(&cred(EVE)));
    // after the session closes the badge may be bound afresh (a new login)
    t.s.close_session(EVE);
    assert!(t.s.open_session(EVE, Cred::ROOT).is_ok());
}

#[test]
fn sessions_are_isolated_by_credentials_even_with_equal_handle_numbers() {
    let mut t = T::new();
    let ha = t.open(ALICE, "/home/alice/diary", O_READ);
    let he = t.open(EVE, "/etc/passwd", O_READ);
    assert_eq!(ha, he, "both got handle 0");
    let r = t.call(
        EVE,
        Request::Read {
            handle: he as u32,
            offset: 0,
            len: 4,
        },
    );
    assert_eq!(&t.buf[..r.a as usize], b"root");
}

#[test]
fn root_is_not_special_for_execute_only_exists_for_search() {
    let mut t = T::new();
    // root can read and write a mode-000 file and search a mode-000 directory
    t.s.vfs_mut().chmod("/", "/home/alice/diary", 0).unwrap();
    t.s.vfs_mut().chmod("/", "/home/alice", 0).unwrap();
    assert_eq!(
        t.read_all(ROOT, "/home/alice/diary").unwrap(),
        b"dear diary"
    );
    assert!(t.open(ROOT, "/home/alice/diary", O_WRITE) >= 0);
    // but the owner is locked out by her own mode bits
    assert_eq!(t.read_all(ALICE, "/home/alice/diary"), Err(EACCES));
}
