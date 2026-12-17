#![no_std]
#![no_main]

//! Boot test of advisory file locks, between real processes. Started without arguments it runs a
//! file service and holds locks on one file against two children of its own: `wait` must wait for
//! the lock until it is released, and `hold` is killed while it has the lock.

use userland::fs::{Control, File, Fs};
use userland::*;

use fsproto::wire::{O_CREATE, O_READ, O_WRITE};

const FILE: &str = "/locked";
/// Created by a child to say that it has got as far as the lock.
const WAITING: &str = "/waiting";
const HELD: &str = "/held";

fn fail(code: u64, what: &str) -> ! {
    uprintln!("lockcheck: FAILED check {code}: {what}");
    exit(code)
}

fn open<'a>(fs: &'a Fs, path: &str) -> File<'a> {
    fs.open(path, O_READ | O_WRITE | O_CREATE)
        .unwrap_or_else(|_| fail(40, "cannot open a file"))
}

fn child(role: &str) -> ! {
    let fs = Fs::connect(0).unwrap_or_else(|_| fail(41, "a child cannot reach the file service"));
    let f = open(&fs, FILE);
    match role {
        "wait" => {
            if f.try_lock(true) != Ok(false) {
                fail(42, "got a lock that another process holds");
            }
            drop(open(&fs, WAITING));
            if f.lock(true).is_err() {
                fail(43, "waiting for the lock failed");
            }
            let mut b = [0u8; 8];
            if f.read(0, &mut b) != Ok(8) || &b != b"released" {
                fail(44, "the lock was granted before its holder let go");
            }
        }
        "hold" => {
            if f.try_lock(true) != Ok(true) {
                fail(45, "cannot lock a free file");
            }
            drop(open(&fs, HELD));
            loop {
                sleep_ms(1000);
            }
        }
        _ => fail(46, "unknown role"),
    }
    exit(0)
}

fn start(ep: u64, badge: u64, role: &str) -> i64 {
    let c = cap_derive_badged(ep, R_SEND | R_GRANT, badge);
    if c < 0 {
        fail(10, "cannot make a capability for a child");
    }
    let pid = spawn_args("lockcheck", &[role], c as u64, R_SEND);
    if pid < 0 {
        fail(11, "cannot start a child");
    }
    cap_close(c as u64);
    pid
}

fn await_file(fs: &Fs, path: &str) {
    let t0 = uptime_ms();
    while fs.stat(path).is_err() {
        if uptime_ms() > t0 + 10_000 {
            fail(12, "a child never got to the lock");
        }
        sleep_ms(10);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let a = args(ptr, len).unwrap_or_else(|_| fail(1, "undecodable arguments"));
    if let Some(role) = a.get(0) {
        child(role);
    }
    let ep = ep_create() as u64;
    let vfsd = spawn("vfsd", ep, R_RECV | R_SEND | R_GRANT);
    if vfsd < 0 {
        fail(2, "cannot start vfsd");
    }
    {
        let ctl = cap_derive(ep, R_SEND);
        let Ok(ctl) = Control::connect(ctl as u64) else {
            fail(3, "no control channel")
        };
        for badge in 1..=3 {
            if ctl.bind(badge, 0, 0, &[]).is_err() {
                fail(4, "cannot bind a session");
            }
        }
    }
    let own = cap_derive_badged(ep, R_SEND | R_GRANT, 1);
    let fs = Fs::connect(own as u64).unwrap_or_else(|_| fail(5, "cannot reach the file service"));
    let f = open(&fs, FILE);

    // two processes, one of them waiting
    if f.try_lock(true) != Ok(true) {
        fail(20, "cannot lock a free file");
    }
    let waiter = start(ep, 2, "wait");
    await_file(&fs, WAITING);
    if wait_timeout(400).0 != ETIMEDOUT {
        fail(21, "the second process did not wait");
    }
    if f.write(0, b"released") != Ok(8) || f.unlock().is_err() {
        fail(22, "cannot unlock");
    }
    let (pid, code) = wait_timeout(10_000);
    if pid != waiter || code != 0 {
        fail(23, "the second process did not get the lock");
    }
    uprintln!("lockcheck: a second process waited for the lock and got it when it was released");

    // a holder that is killed
    let holder = start(ep, 3, "hold");
    await_file(&fs, HELD);
    if f.try_lock(true) != Ok(false) || f.try_lock(false) != Ok(false) {
        fail(30, "got a lock that another process holds");
    }
    if kill(holder) != 0 || wait().0 != holder {
        fail(31, "cannot kill the holder");
    }
    // the kernel finishes tearing a killed process down shortly after its parent has collected it
    let t0 = uptime_ms();
    loop {
        match f.try_lock(true) {
            Ok(true) => break,
            Ok(false) if uptime_ms() < t0 + 10_000 => sleep_ms(20),
            Ok(false) => fail(32, "the lock outlived the process that held it"),
            Err(_) => fail(33, "locking failed"),
        }
    }
    uprintln!("lockcheck: the lock of a killed process was taken back");

    drop(f);
    kill(vfsd);
    wait(); // collect the service so nothing outlives the test
    uprintln!("lockcheck: advisory locks OK");
    exit(0)
}
