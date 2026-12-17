//! Replace and ReplaceFrom: new contents for an existing file in one request, the file staying the
//! same file.
#[path = "common/disk.rs"]
mod disk;
use fsproto::wire::*;
use fsserver::*;
use perm::Cred;

const ROOT: u64 = 1;
const ALICE: u64 = 2;

struct T {
    s: Server,
    buf: Vec<u8>,
}

impl T {
    fn new(capacity: usize) -> T {
        let mut t = T {
            s: disk::server(capacity),
            buf: vec![0; BUF_SIZE],
        };
        t.s.bind(ROOT, Cred::ROOT).unwrap();
        t.s.bind(ALICE, Cred::new(1000, 100, &[]).unwrap()).unwrap();
        t.ok(ROOT, Request::Mkdir { path: "/home" });
        t.ok(
            ROOT,
            Request::Chmod {
                path: "/home",
                mode: 0o777,
            },
        );
        t.ok(ROOT, Request::Mkdir { path: "/locked" });
        t
    }

    fn call(&mut self, badge: u64, r: Request) -> Reply {
        let slot = self.s.session_for(badge).unwrap();
        let mut m = [0u8; MAX_MSG];
        let n = r.encode(&mut m).unwrap();
        let req = Request::decode(&m[..n]).unwrap();
        self.s.handle(slot, req, &mut self.buf)
    }

    fn ok(&mut self, badge: u64, r: Request) -> Reply {
        let reply = self.call(badge, r);
        assert_eq!(reply.status, OK, "{r:?}");
        reply
    }

    fn make(&mut self, badge: u64, path: &str, data: &[u8]) {
        let flags = O_WRITE | O_CREATE | O_TRUNC;
        let h = self.ok(badge, Request::Open { flags, path }).a as u32;
        self.buf[..data.len()].copy_from_slice(data);
        let len = data.len() as u32;
        let offset = 0;
        self.ok(
            badge,
            Request::Write {
                handle: h,
                offset,
                len,
            },
        );
        self.ok(badge, Request::Close { handle: h });
    }

    fn read(&mut self, path: &str) -> Vec<u8> {
        let h = self
            .ok(
                ROOT,
                Request::Open {
                    flags: O_READ,
                    path,
                },
            )
            .a as u32;
        let len = BUF_SIZE as u32;
        let r = self.ok(
            ROOT,
            Request::Read {
                handle: h,
                offset: 0,
                len,
            },
        );
        let data = self.buf[..r.a as usize].to_vec();
        self.ok(ROOT, Request::Close { handle: h });
        data
    }

    fn owner(&mut self, path: &str) -> (u64, u64, u16) {
        let o = self.ok(ROOT, Request::Owner { path });
        let st = StatInfo::from_reply(&self.ok(ROOT, Request::Stat { path }));
        (o.a, o.b, st.mode)
    }

    fn replace_from(&mut self, from: &str, to: &str) -> i32 {
        self.call(ALICE, Request::ReplaceFrom { from, to }).status
    }
}

#[test]
fn replace_sets_the_whole_contents_longer_or_shorter() {
    let mut t = T::new(1 << 20);
    t.make(ROOT, "/f", b"a rather long old text");
    let flags = O_WRITE;
    let h = t.ok(ROOT, Request::Open { flags, path: "/f" }).a as u32;
    for text in [&b"short"[..], b"", b"longer than it has ever been before"] {
        t.buf[..text.len()].copy_from_slice(text);
        let len = text.len() as u32;
        t.ok(ROOT, Request::Replace { handle: h, len });
        assert_eq!(t.read("/f"), text);
        assert_eq!(t.s.vfs().used_bytes(), text.len());
    }
}

#[test]
fn replace_needs_a_handle_for_writing_and_a_length_that_fits_the_buffer() {
    let mut t = T::new(1 << 20);
    t.make(ROOT, "/f", b"kept");
    let h = t
        .ok(
            ROOT,
            Request::Open {
                flags: O_READ,
                path: "/f",
            },
        )
        .a as u32;
    assert_eq!(
        t.call(ROOT, Request::Replace { handle: h, len: 1 }).status,
        EBADF
    );
    let w = t
        .ok(
            ROOT,
            Request::Open {
                flags: O_WRITE,
                path: "/f",
            },
        )
        .a as u32;
    let len = BUF_SIZE as u32 + 1;
    assert_eq!(
        t.call(ROOT, Request::Replace { handle: w, len }).status,
        EINVAL
    );
    assert_eq!(t.read("/f"), b"kept");
}

#[test]
fn a_replacement_that_does_not_fit_changes_nothing() {
    let mut t = T::new(2048);
    t.make(ROOT, "/f", b"kept");
    let h = t
        .ok(
            ROOT,
            Request::Open {
                flags: O_WRITE,
                path: "/f",
            },
        )
        .a as u32;
    let r = t.call(
        ROOT,
        Request::Replace {
            handle: h,
            len: 2049,
        },
    );
    assert_eq!(r.status, ENOSPC);
    assert_eq!(t.read("/f"), b"kept");
    assert_eq!(t.s.vfs().used_bytes(), 4);
}

#[test]
fn replace_from_keeps_owner_group_and_mode_of_the_target() {
    let mut t = T::new(1 << 20);
    t.make(ROOT, "/home/shared", b"root's file, writable by all");
    t.ok(
        ROOT,
        Request::Chmod {
            path: "/home/shared",
            mode: 0o666,
        },
    );
    t.make(ALICE, "/home/.new", b"alice's edit");
    assert_eq!(t.replace_from("/home/.new", "/home/shared"), OK);
    assert_eq!(t.read("/home/shared"), b"alice's edit");
    assert_eq!(t.owner("/home/shared"), (0, 0, 0o666));
    let gone = t.call(ROOT, Request::Stat { path: "/home/.new" });
    assert_eq!(gone.status, ENOENT);
    assert_eq!(t.s.vfs().used_bytes(), 12);
    assert_eq!(t.s.vfs().owner_usage(1000).0, 0);
}

#[test]
fn replace_from_reaches_a_writable_file_in_a_directory_that_is_not() {
    let mut t = T::new(1 << 20);
    t.make(ROOT, "/locked/f", b"old");
    t.ok(
        ROOT,
        Request::Chmod {
            path: "/locked/f",
            mode: 0o666,
        },
    );
    t.make(ALICE, "/home/.new", b"new text");
    assert_eq!(t.replace_from("/home/.new", "/locked/f"), OK);
    assert_eq!(t.read("/locked/f"), b"new text");
}

#[test]
fn replace_from_needs_write_access_to_the_target() {
    let mut t = T::new(1 << 20);
    t.make(ROOT, "/home/theirs", b"old");
    t.make(ALICE, "/home/.new", b"new text");
    assert_eq!(t.replace_from("/home/.new", "/home/theirs"), EACCES);
    assert_eq!(t.read("/home/theirs"), b"old");
    assert_eq!(t.read("/home/.new"), b"new text");
}

#[test]
fn replace_from_needs_the_right_to_read_the_source_and_to_remove_its_name() {
    let mut t = T::new(1 << 20);
    t.make(ALICE, "/home/mine", b"mine");
    t.make(ROOT, "/home/secret", b"secret");
    t.ok(
        ROOT,
        Request::Chmod {
            path: "/home/secret",
            mode: 0o600,
        },
    );
    assert_eq!(t.replace_from("/home/secret", "/home/mine"), EACCES);
    t.make(ROOT, "/locked/open", b"readable");
    assert_eq!(t.replace_from("/locked/open", "/home/mine"), EACCES);
    assert_eq!(t.read("/home/mine"), b"mine");
    assert_eq!(t.read("/home/secret"), b"secret");
    assert_eq!(t.read("/locked/open"), b"readable");
}

#[test]
fn replace_from_takes_only_a_source_of_the_callers_own() {
    let mut t = T::new(1 << 20);
    t.make(ALICE, "/home/mine", b"mine");
    t.make(ROOT, "/home/other", b"somebody else's text");
    t.ok(
        ROOT,
        Request::Chmod {
            path: "/home/other",
            mode: 0o666,
        },
    );
    assert_eq!(t.replace_from("/home/other", "/home/mine"), EACCES);
    assert_eq!(t.read("/home/mine"), b"mine");
    assert_eq!(t.read("/home/other"), b"somebody else's text");
    // root is not held to that
    let (from, to) = ("/home/other", "/home/mine");
    t.ok(ROOT, Request::ReplaceFrom { from, to });
    assert_eq!(t.read("/home/mine"), b"somebody else's text");
}

#[test]
fn replace_from_if_happens_only_to_the_file_that_was_named() {
    let mut t = T::new(1 << 20);
    t.make(ALICE, "/home/f", b"old");
    let id = t.ok(ALICE, Request::Ident { path: "/home/f" });
    let (ino, uid) = (id.a, id.b as u32);
    assert_eq!(uid, 1000);
    t.make(ALICE, "/home/.new", b"new text");
    let replace = |t: &mut T, ino, uid| {
        let (from, to) = ("/home/.new", "/home/f");
        t.call(ALICE, Request::ReplaceFromIf { from, to, ino, uid })
            .status
    };
    assert_eq!(replace(&mut t, ino + 1000, uid), ESTALE);
    assert_eq!(replace(&mut t, ino, uid + 1), ESTALE);
    assert_eq!(t.read("/home/f"), b"old");
    assert_eq!(t.read("/home/.new"), b"new text");
    assert_eq!(replace(&mut t, ino, uid), OK);
    assert_eq!(t.read("/home/f"), b"new text");
}

#[test]
fn replace_from_refuses_directories_itself_and_a_source_that_is_open() {
    let mut t = T::new(1 << 20);
    t.make(ALICE, "/home/a", b"a");
    t.make(ALICE, "/home/b", b"b");
    t.ok(ALICE, Request::Mkdir { path: "/home/d" });
    assert_eq!(t.replace_from("/home/a", "/home/d"), EISDIR);
    assert_eq!(t.replace_from("/home/d", "/home/a"), EISDIR);
    assert_eq!(t.replace_from("/home/a", "/home/a"), EINVAL);
    assert_eq!(t.replace_from("/home/a", "/home/missing"), ENOENT);
    let flags = O_READ;
    let path = "/home/b";
    t.ok(ROOT, Request::Open { flags, path });
    assert_eq!(t.replace_from("/home/b", "/home/a"), EINVAL);
    assert_eq!(t.read("/home/a"), b"a");
    assert_eq!(t.read("/home/b"), b"b");
}

#[test]
fn replace_from_that_the_targets_owner_cannot_pay_for_changes_nothing() {
    // capacity 4096: one user's share of it is smaller than the file root's target would get
    let mut t = T::new(4096);
    t.ok(ROOT, Request::Mkdir { path: "/home/bobs" });
    t.make(ROOT, "/home/bobs/f", b"old");
    t.ok(
        ROOT,
        Request::Chown {
            path: "/home/bobs/f",
            uid: 1001,
            gid: 100,
        },
    );
    t.ok(
        ROOT,
        Request::Chmod {
            path: "/home/bobs/f",
            mode: 0o666,
        },
    );
    t.make(ROOT, "/home/bobs/big", &vec![7; 4000]);
    // the source has to be the caller's own
    t.ok(
        ROOT,
        Request::Chown {
            path: "/home/bobs/big",
            uid: 1000,
            gid: 100,
        },
    );
    t.ok(
        ROOT,
        Request::Chown {
            path: "/home/bobs",
            uid: 1000,
            gid: 100,
        },
    );
    let before = (t.s.vfs().used_bytes(), t.s.vfs().owner_usage(1001));
    assert_eq!(t.replace_from("/home/bobs/big", "/home/bobs/f"), ENOSPC);
    assert_eq!(
        (t.s.vfs().used_bytes(), t.s.vfs().owner_usage(1001)),
        before
    );
    assert_eq!(t.read("/home/bobs/f"), b"old");
    assert_eq!(t.read("/home/bobs/big"), vec![7; 4000]);
}

#[test]
fn fident_names_the_file_behind_the_handle_also_after_its_name_moved_on() {
    let mut t = T::new(1 << 20);
    t.make(ALICE, "/home/f", b"old");
    let was = t.ok(ALICE, Request::Ident { path: "/home/f" });
    let (flags, path) = (O_READ, "/home/f");
    let handle = t.ok(ALICE, Request::Open { flags, path }).a as u32;
    t.ok(ALICE, Request::Unlink { path: "/home/f" });
    t.make(ROOT, "/home/f", b"another");
    assert_eq!(t.ok(ALICE, Request::Fident { handle }), was);
    assert_ne!(t.ok(ALICE, Request::Ident { path: "/home/f" }), was);
    t.ok(ALICE, Request::Close { handle });
    assert_eq!(t.call(ALICE, Request::Fident { handle }).status, EBADF);
}

#[test]
fn who_may_not_write_the_target_is_not_told_whether_a_guess_at_it_is_right() {
    let mut t = T::new(1 << 20);
    t.make(ROOT, "/home/roots", b"old");
    t.make(ALICE, "/home/.new", b"new text");
    let id = t.ok(
        ALICE,
        Request::Ident {
            path: "/home/roots",
        },
    );
    for ino in [id.a, id.a + 1000] {
        let (from, to, uid) = ("/home/.new", "/home/roots", id.b as u32);
        let r = t.call(ALICE, Request::ReplaceFromIf { from, to, ino, uid });
        assert_eq!(r.status, EACCES);
    }
}

#[test]
fn replace_from_if_does_not_take_a_new_file_that_got_the_old_ones_inode() {
    let mut t = T::new(1 << 20);
    t.make(ALICE, "/home/f", b"old");
    let slot = t.s.vfs().resolve("/", "/home/f", true).unwrap();
    let was = t.ok(ALICE, Request::Ident { path: "/home/f" });
    // nothing holds the file open, so its inode is free for the next one
    t.ok(ALICE, Request::Unlink { path: "/home/f" });
    t.make(ALICE, "/home/f", b"new");
    assert_eq!(t.s.vfs().resolve("/", "/home/f", true).unwrap(), slot);
    let is = t.ok(ALICE, Request::Ident { path: "/home/f" });
    assert_ne!(is, was);
    t.make(ALICE, "/home/.new", b"stale text");
    let (from, to) = ("/home/.new", "/home/f");
    let (ino, uid) = (was.a, was.b as u32);
    let r = t.call(ALICE, Request::ReplaceFromIf { from, to, ino, uid });
    assert_eq!(r.status, ESTALE);
    assert_eq!(t.read("/home/f"), b"new");
    let (ino, uid) = (is.a, is.b as u32);
    t.ok(ALICE, Request::ReplaceFromIf { from, to, ino, uid });
    assert_eq!(t.read("/home/f"), b"stale text");
}

#[test]
fn a_file_named_before_a_restart_of_the_service_is_not_recognised_after_it() {
    if disk::on_disk() {
        return; // saves and reloads with Vfs::restore, which is for a tree in memory; see persist
    }
    let mut t = T::new(1 << 20);
    t.make(ALICE, "/home/f", b"old");
    let was = t.ok(ALICE, Request::Ident { path: "/home/f" });
    // the same tree comes back from the disk, in the same slots
    let saved = t.s.vfs().slots().map(|n| n.cloned()).collect();
    *t.s.vfs_mut() = vfs::Vfs::restore(saved, Vec::new(), 1 << 20, 0).unwrap();
    t.s.vfs_mut().set_id_base(7 << 32);
    t.make(ALICE, "/home/.new", b"stale text");
    let (from, to) = ("/home/.new", "/home/f");
    let (ino, uid) = (was.a, was.b as u32);
    let r = t.call(ALICE, Request::ReplaceFromIf { from, to, ino, uid });
    assert_eq!(r.status, ESTALE);
    assert_eq!(t.read("/home/f"), b"old");
}
