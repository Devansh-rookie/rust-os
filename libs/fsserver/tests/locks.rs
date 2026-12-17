//! The advisory lock table: who conflicts with whom, and every way a lock ends.
use fsproto::wire::*;
use fsserver::*;
use perm::Cred;

const A: u64 = 1;
const B: u64 = 2;
const C: u64 = 3;

struct T {
    s: Server,
    buf: Vec<u8>,
}

impl T {
    fn new() -> T {
        let mut s = Server::new(1 << 20);
        for badge in [A, B, C] {
            s.bind(badge, Cred::ROOT).unwrap();
        }
        let v = s.vfs_mut();
        v.write_file("/", "/f", b"", false).unwrap();
        v.write_file("/", "/g", b"", false).unwrap();
        T {
            s,
            buf: vec![0; BUF_SIZE],
        }
    }
    fn call(&mut self, who: u64, r: Request) -> Reply {
        let slot = self.s.session_for(who).unwrap();
        self.s.handle(slot, r, &mut self.buf)
    }
    fn open(&mut self, who: u64, path: &str) -> u32 {
        let r = self.call(
            who,
            Request::Open {
                flags: O_READ,
                path,
            },
        );
        assert_eq!(r.status, OK);
        r.a as u32
    }
    fn shared(&mut self, who: u64, handle: u32) -> i32 {
        let exclusive = false;
        self.call(who, Request::Lock { handle, exclusive }).status
    }
    fn exclusive(&mut self, who: u64, handle: u32) -> i32 {
        let exclusive = true;
        self.call(who, Request::Lock { handle, exclusive }).status
    }
    fn unlock(&mut self, who: u64, handle: u32) -> i32 {
        self.call(who, Request::Unlock { handle }).status
    }
}

#[test]
fn shared_locks_share() {
    let mut t = T::new();
    let (a, b) = (t.open(A, "/f"), t.open(B, "/f"));
    assert_eq!(t.shared(A, a), OK);
    assert_eq!(t.shared(B, b), OK);
}

#[test]
fn an_exclusive_lock_excludes_both_kinds() {
    let mut t = T::new();
    let (a, b) = (t.open(A, "/f"), t.open(B, "/f"));
    assert_eq!(t.exclusive(A, a), OK);
    assert_eq!(t.shared(B, b), EAGAIN);
    assert_eq!(t.exclusive(B, b), EAGAIN);
    assert_eq!(t.unlock(A, a), OK);
    assert_eq!(t.exclusive(B, b), OK);
}

#[test]
fn a_shared_lock_keeps_an_exclusive_one_out() {
    let mut t = T::new();
    let (a, b) = (t.open(A, "/f"), t.open(B, "/f"));
    assert_eq!(t.shared(A, a), OK);
    assert_eq!(t.exclusive(B, b), EAGAIN);
}

#[test]
fn the_lock_is_the_handles_even_within_one_session() {
    let mut t = T::new();
    let (first, second) = (t.open(A, "/f"), t.open(A, "/f"));
    assert_eq!(t.exclusive(A, first), OK);
    assert_eq!(t.exclusive(A, second), EAGAIN);
    // unlocking the other handle takes nothing from the first
    assert_eq!(t.unlock(A, second), OK);
    assert_eq!(t.exclusive(A, second), EAGAIN);
}

#[test]
fn a_handle_converts_its_own_lock_or_keeps_it() {
    let mut t = T::new();
    let (a, b) = (t.open(A, "/f"), t.open(B, "/f"));
    assert_eq!(t.shared(A, a), OK);
    assert_eq!(t.exclusive(A, a), OK);
    assert_eq!(t.shared(B, b), EAGAIN);
    assert_eq!(t.shared(A, a), OK);
    assert_eq!(t.shared(B, b), OK);
    // two readers: neither can become the writer, and the attempt costs nothing
    assert_eq!(t.exclusive(A, a), EAGAIN);
    assert_eq!(t.unlock(B, b), OK);
    assert_eq!(t.exclusive(A, a), OK);
}

#[test]
fn locks_on_different_files_do_not_meet() {
    let mut t = T::new();
    let (f, g) = (t.open(A, "/f"), t.open(B, "/g"));
    assert_eq!(t.exclusive(A, f), OK);
    assert_eq!(t.exclusive(B, g), OK);
}

#[test]
fn the_lock_is_on_the_file_whatever_name_it_was_opened_by() {
    let mut t = T::new();
    let v = t.s.vfs_mut();
    v.link("/", "/f", "/hard").unwrap();
    v.symlink("/f", "/", "/soft").unwrap();
    let (a, b, c) = (t.open(A, "/f"), t.open(B, "/hard"), t.open(C, "/soft"));
    assert_eq!(t.exclusive(A, a), OK);
    assert_eq!(t.exclusive(B, b), EAGAIN);
    assert_eq!(t.exclusive(C, c), EAGAIN);
    let from = "/f";
    let renamed = Request::Rename { from, to: "/moved" };
    assert_eq!(t.call(C, renamed).status, OK);
    assert_eq!(t.exclusive(B, b), EAGAIN);
}

#[test]
fn close_releases_and_a_new_handle_in_the_same_place_has_no_lock() {
    let mut t = T::new();
    let (a, b) = (t.open(A, "/f"), t.open(B, "/f"));
    assert_eq!(t.exclusive(A, a), OK);
    assert_eq!(t.call(A, Request::Close { handle: a }).status, OK);
    assert_eq!(t.open(A, "/f"), a);
    assert_eq!(t.exclusive(B, b), OK);
}

#[test]
fn the_end_of_a_session_releases_its_locks() {
    let mut t = T::new();
    let (a, b) = (t.open(A, "/f"), t.open(B, "/f"));
    assert_eq!(t.exclusive(A, a), OK);
    t.s.close_session(A);
    assert_eq!(t.exclusive(B, b), OK);
}

#[test]
fn unbinding_releases_its_locks() {
    let mut t = T::new();
    let (a, b) = (t.open(A, "/f"), t.open(B, "/f"));
    assert_eq!(t.exclusive(A, a), OK);
    assert_eq!(t.s.control(Request::Unbind { badge: A }).status, OK);
    assert_eq!(t.exclusive(B, b), OK);
}

#[test]
fn revoking_a_delegated_session_releases_its_locks() {
    let mut t = T::new();
    t.open(A, "/g");
    let child = t.s.delegate(A).unwrap();
    let (c, b) = (t.open(child, "/f"), t.open(B, "/f"));
    assert_eq!(t.exclusive(child, c), OK);
    assert_eq!(t.exclusive(B, b), EAGAIN);
    t.s.revoke(A, child).unwrap();
    assert_eq!(t.exclusive(B, b), OK);
}

#[test]
fn the_holders_in_the_way_are_named() {
    let mut t = T::new();
    let (a, b, c) = (t.open(A, "/f"), t.open(B, "/f"), t.open(C, "/f"));
    let slot = |t: &mut T, who| t.s.session_for(who).unwrap();
    let (sa, sb, sc) = (slot(&mut t, A), slot(&mut t, B), slot(&mut t, C));
    assert_eq!(t.shared(A, a), OK);
    assert_eq!(t.shared(B, b), OK);
    assert_eq!(t.s.lock_holders(sc, c, true), [sa, sb]);
    assert!(t.s.lock_holders(sc, c, false).is_empty());
    assert_eq!(t.s.lock_holders(sa, a, true), [sb]);
    // ending the sessions it names is what clears the way
    t.s.close_session(A);
    t.s.close_session(B);
    assert_eq!(t.exclusive(C, c), OK);
}

#[test]
fn a_handle_that_is_not_open_cannot_be_locked() {
    let mut t = T::new();
    assert_eq!(t.exclusive(A, 3), EBADF);
    assert_eq!(t.unlock(A, 3), EBADF);
    let a = t.open(A, "/f");
    assert_eq!(t.call(A, Request::Close { handle: a }).status, OK);
    assert_eq!(t.shared(A, a), EBADF);
}
