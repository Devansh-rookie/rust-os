//! One user's files do not use up the file service for everyone else.
#[path = "common/disk.rs"]
mod disk;
use fsproto::wire::*;
use fsserver::Server;
use perm::Cred;

const CAP: usize = 64 * 1024;

struct T {
    s: Server,
    buf: Vec<u8>,
}

impl T {
    fn new() -> T {
        let mut s = disk::server(CAP);
        s.vfs_mut().mkdir("/", "/tmp", 0o777).unwrap();
        s.vfs_mut().chmod("/", "/tmp", 0o1777).unwrap();
        T {
            s,
            buf: vec![0; BUF_SIZE],
        }
    }
    fn call(&mut self, uid: u32, r: Request) -> Reply {
        let cred = Cred::new(uid, uid, &[]).unwrap();
        let slot = self.s.open_session(u64::from(uid) + 1, cred).unwrap();
        self.s.handle(slot, r, &mut self.buf)
    }
    /// Creates a file of `len` bytes; the first status that is not OK.
    fn create(&mut self, uid: u32, path: &str, len: u32) -> i32 {
        let flags = O_WRITE | O_CREATE | O_EXCL;
        let r = self.call(uid, Request::Open { flags, path });
        if r.status != OK {
            return r.status;
        }
        let handle = r.a as u32;
        let w = if len == 0 {
            OK
        } else {
            let req = Request::Write {
                handle,
                offset: 0,
                len,
            };
            self.call(uid, req).status
        };
        assert_eq!(self.call(uid, Request::Close { handle }).status, OK);
        w
    }
}

#[test]
fn contents_are_limited_per_user() {
    let mut t = T::new();
    let mut n = 0;
    while t.create(1000, &format!("/tmp/a{n}"), 1024) == OK {
        n += 1;
        assert!(n <= CAP / 2048, "one user took more than half of the space");
    }
    assert_eq!(t.create(1001, "/tmp/bobs", 4096), OK);
    assert_eq!(t.create(0, "/system", 4096), OK);
}

#[test]
fn files_are_charged_to_their_creator_before_they_exist() {
    let mut t = T::new();
    let mut n = 0;
    loop {
        match t.create(1000, &format!("/tmp/a{n}"), 0) {
            OK => n += 1,
            e => {
                assert_eq!(e, ENOSPC);
                break;
            }
        }
        assert!(
            n < CAP / 2 / 192,
            "one user took more than half of the names"
        );
    }
    let path = "/tmp/a-directory";
    assert_eq!(t.call(1000, Request::Mkdir { path }).status, ENOSPC);
    assert_eq!(t.create(1001, "/tmp/bobs", 0), OK);
    assert_eq!(t.call(1001, Request::Mkdir { path }).status, OK);
}
