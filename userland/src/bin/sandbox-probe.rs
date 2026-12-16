#![no_std]
#![no_main]

//! Adversarial test of the spawn policy (libs/sandbox). Started by the kernel it is a system process
//! and starts an unprivileged copy of itself ("unpriv"), which then tries to start every system
//! program, to exhaust its job with a spawn bomb and to dig too deep with a chain of spawns. Every
//! attempt must fail with the exact error; the exit status names the failing check.

use sandbox::{Class, MAX_JOB_PROCS, MAX_SPAWN_DEPTH, SYSTEM_PROGRAMS};
use userland::*;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EAGAIN: i64 = -11;

fn fail(code: u64, what: &str) -> ! {
    uprintln!("sandbox-probe: FAILED check {code}: {what}");
    exit(code)
}

/// Waits for one child and returns its exit status; fails the probe if there is none.
fn reap() -> i64 {
    let (pid, code) = wait();
    if pid < 0 {
        fail(90, "wait found no child");
    }
    code
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else {
        fail(1, "undecodable arguments")
    };
    match (a.get(0), a.get(1)) {
        (None, _) => system(),
        (Some("unpriv"), _) => unpriv(),
        (Some("asuser"), _) => asuser(),
        (Some("inherit"), _) => inherit(),
        (Some("nonet"), _) => nonet(),
        (Some("deep"), _) => nonet_child(),
        (Some("nap"), _) => loop {
            sleep_ms(1000);
        },
        (Some("dive"), Some(k)) => dive(k.as_bytes()[0] - b'0'),
        (Some("kernel"), _) => kernel(),
        (Some("serve-once"), _) => serve_once(),
        _ => fail(2, "unknown mode"),
    }
}

fn identity() -> (u64, u64, u64) {
    let (class, rest) = syscall2(SYS_SANDBOX_INFO, 0, 0, 0);
    (class as u64, rest as u64 & 0xffff_ffff, rest as u64 >> 32)
}

const ENOMEM: i64 = -12;
const SPAWN_NO_NET: u64 = 1 << 32;
const EBADF: i64 = -9;
const EINVAL: i64 = -22;
/// The account the system probe starts a child as.
const USER_UID: u32 = 1000;

/// The system process chooses uids through the checked path: what it may and may not ask for.
fn system_choose_uid() {
    // the kernel refuses a uid that is no account, system programs, and a mask word with stray bits
    if spawn_user("sandbox-probe", &["asuser"], NO_CAP, 0, u32::MAX) != EINVAL {
        fail(50, "uid u32::MAX was accepted");
    }
    if spawn_user("login", &[], NO_CAP, 0, USER_UID) != EPERM {
        fail(51, "a system program was started as a user");
    }
    if spawn_user_raw(
        "sandbox-probe",
        NO_CAP,
        1 << 9 | (USER_UID as u64) << 32,
        0,
        0,
    ) != EINVAL
    {
        fail(52, "stray bits in the mask word were accepted");
    }
    if spawn_user("no-such-program", &[], NO_CAP, 0, USER_UID) != ENOENT {
        fail(53, "an unknown program was not reported");
    }
    // a child as the user: it checks its own identity and what it cannot do
    if spawn_user("sandbox-probe", &["asuser"], NO_CAP, 0, USER_UID) < 0 {
        fail(54, "cannot start a child as a user");
    }
    if reap() != 0 {
        fail(55, "the user probe failed");
    }
    // a child without network access: neither it nor what it starts can use sockets
    if spawn_args("sandbox-probe", &["nonet"], NO_CAP, SPAWN_NO_NET) < 0 {
        fail(56, "cannot start the no-network probe");
    }
    if reap() != 0 {
        fail(57, "the no-network probe failed");
    }
    // the job memory quota ended the user's memory bomb, and the system still has memory
    let (used, limit) = job_pages();
    if used == 0 || used >= limit {
        fail(58, "the system probe's own meter is not sane");
    }
}

/// A process the system started as uid 1000: it is an unprivileged session process and it cannot
/// change that.
fn asuser() -> ! {
    if identity() != (Class::Session.as_u64(), USER_UID as u64, 1) {
        fail(60, "child is not (session, uid 1000, depth 1)");
    }
    // 1. it cannot choose a uid, not even its own, nor start a system program as a user
    for uid in [0u32, USER_UID, 1001, 10000] {
        if spawn_user("sandbox-probe", &["inherit"], NO_CAP, 0, uid) != EPERM {
            fail(61, "an unprivileged process chose a uid");
        }
    }
    // 2. its children keep its uid
    if spawn_args("sandbox-probe", &["inherit"], NO_CAP, 0) < 0 {
        fail(62, "cannot start a child");
    }
    if reap() != 0 {
        fail(63, "the child did not keep the uid");
    }
    // 3. nothing it holds reaches a service: every handle number is dead
    for h in 0..64u64 {
        if send(h, b"x", NO_CAP) != EBADF {
            fail(64, "a handle exists in a process that was given none");
        }
    }
    // 4. a memory bomb (create, map and close the handle, so only the mapping keeps the pages) ends
    // in ENOMEM at the job limit, the pages come back when they are unmapped, and the meter never
    // exceeds the limit
    let (base, limit) = job_pages();
    let mut n = 0u64;
    loop {
        if n == 600 {
            fail(65, "the memory bomb was never stopped");
        }
        let h = shm_create(16);
        if h == ENOMEM {
            break;
        }
        if h < 0 {
            fail(66, "the memory bomb failed with another error");
        }
        match shm_map(h as u64, SHM_BASE + n * 0x1_0000) {
            0 => {}
            // the page table for the mapping did not fit any more: with the object still held, the
            // next object cannot fit either
            ENOMEM => {
                if shm_create(16) != ENOMEM || cap_close(h as u64) != 0 {
                    fail(74, "the quota refused a mapping but not the next object");
                }
                break;
            }
            _ => fail(72, "cannot map the shared memory"),
        }
        if cap_close(h as u64) != 0 {
            fail(69, "cannot close a handle");
        }
        n += 1;
        if job_pages().0 > limit {
            fail(67, "the job holds more than its limit");
        }
    }
    let (full, _) = job_pages();
    // (an object the quota refused to map has been closed again: that leaves at most 16 more pages)
    if limit - full > 16 || n == 0 {
        fail(68, "the bomb stopped before the limit");
    }
    for i in 0..n {
        if shm_unmap(SHM_BASE + i * 0x1_0000) != 0 {
            fail(73, "cannot unmap shared memory");
        }
    }
    // not above the starting level: every page the bomb took is credited back. It may be below it,
    // because on several CPUs a process of this job that exited just before `base` was read can be
    // reaped (and its pages credited) afterwards.
    if job_pages().0 > base {
        fail(70, "released memory was not credited back to the job");
    }
    if shm_create(1) < 0 {
        fail(71, "no shared memory after the bomb was released");
    }
    uprintln!("sandbox-probe: user process confined (no uid change, memory quota enforced)");
    exit(0)
}

/// A grandchild: the identity of a session process's child.
fn inherit() -> ! {
    let (class, uid, depth) = identity();
    if class != Class::Session.as_u64() || depth < 1 {
        fail(80, "not a session process");
    }
    if uid == 0 {
        // started by the unprivileged probe (uid 0, via spawn): nothing to check about uid 1000
        exit(0)
    }
    if uid != USER_UID as u64 || depth != 2 {
        fail(81, "child of the user did not inherit uid 1000 at depth 2");
    }
    exit(0)
}

/// Started without network access: every socket call is refused, also in what it starts.
fn nonet() -> ! {
    if syscall(SYS_SOCKET, 0, 0, 0) != EPERM {
        fail(90, "a process without network access opened a socket");
    }
    // the right does not come back through a child
    if spawn_args("sandbox-probe", &["deep"], NO_CAP, 0) < 0 {
        fail(92, "cannot start the child");
    }
    if reap() != 0 {
        fail(
            93,
            "the child of a process without network access has network access",
        );
    }
    exit(0)
}

fn nonet_child() -> ! {
    if syscall(SYS_SOCKET, 0, 0, 0) != EPERM {
        fail(94, "inherited network access");
    }
    exit(0)
}

/// Checks of the kernel's process and IPC primitives, run by the kernel as a system process. The
/// exit status names the failing check.
fn kernel() -> ! {
    dead_server();
    uprintln!("sandbox-probe: kernel primitives OK");
    exit(0)
}

/// Receives one message, stays alive for a while without receiving again, then exits.
fn serve_once() -> ! {
    let mut buf = [0u8; 256];
    if recv(0, &mut buf).0 < 0 {
        fail(110, "the server could not receive");
    }
    sleep_ms(300);
    exit(0)
}

/// A client of a server that died gets EPIPE; a server that has not started yet does not look dead.
fn dead_server() {
    let ep = ep_create();
    if ep < 0 {
        fail(111, "no endpoint");
    }
    let ep = ep as u64;
    if send_timeout(ep, b"early", NO_CAP, 50) != ETIMEDOUT {
        fail(112, "an endpoint nobody has received on yet looks dead");
    }
    if spawn_args("sandbox-probe", &["serve-once"], ep, R_RECV) < 0 {
        fail(113, "cannot start the server");
    }
    if send(ep, b"one", NO_CAP) != 0 {
        fail(114, "the server did not take the first message");
    }
    // the server is alive but not receiving: this waits until it exits, with no timeout
    if send(ep, b"two", NO_CAP) != EPIPE {
        fail(115, "a sender was not told that the server died");
    }
    if reap() != 0 {
        fail(116, "the server failed");
    }
    if send(ep, b"three", NO_CAP) != EPIPE {
        fail(117, "a new sender was not told that the server is dead");
    }
    // a restarted server brings the endpoint back
    if spawn_args("sandbox-probe", &["serve-once"], ep, R_RECV) < 0 {
        fail(118, "cannot restart the server");
    }
    let t0 = uptime_ms();
    loop {
        match send_timeout(ep, b"four", NO_CAP, 1000) {
            0 => break,
            EPIPE if uptime_ms() < t0 + 5000 => sleep_ms(10),
            _ => fail(119, "the restarted server was not reached"),
        }
    }
    if reap() != 0 {
        fail(120, "the restarted server failed");
    }
    cap_close(ep);
}

/// The system process: starts the unprivileged probe, then shows system spawns still work.
fn system() -> ! {
    if identity() != (Class::System.as_u64(), 0, 0) {
        fail(3, "kernel-started process is not (system, uid 0, depth 0)");
    }
    if spawn_args("sandbox-probe", &["unpriv"], NO_CAP, 0) < 0 {
        fail(4, "cannot start the unprivileged probe");
    }
    if reap() != 0 {
        fail(5, "the unprivileged probe failed");
    }
    system_choose_uid();
    // after the bomb, a system process can still start programs and a job slot is free again
    if spawn("hello", NO_CAP, 0) < 0 {
        fail(6, "system process cannot start a program after the bomb");
    }
    if reap() != 0 {
        fail(7, "hello failed");
    }
    uprintln!("sandbox-probe: spawn policy OK");
    exit(0)
}

/// The attacker: a session process one spawn below the system probe.
fn unpriv() -> ! {
    if identity() != (Class::Session.as_u64(), 0, 1) {
        fail(
            10,
            "child of a system process is not (session, inherited uid 0, depth 1)",
        );
    }
    // 1. no system program, with or without arguments or a capability argument
    for name in SYSTEM_PROGRAMS {
        if spawn(name, NO_CAP, 0) != EPERM {
            fail(11, name);
        }
        if spawn_args(name, &["-x", "y"], NO_CAP, 0) != EPERM {
            fail(12, name);
        }
    }
    // names are matched exactly: near misses are just programs that do not exist
    for name in ["authd2", "Authd", "login ", "/init"] {
        if spawn(name, NO_CAP, 0) != ENOENT {
            fail(13, name);
        }
    }
    // 2. a spawn bomb ends in EAGAIN at exactly the job limit (this process counts as one)
    let mut kids = [0i64; MAX_JOB_PROCS + 8];
    let mut n = 0;
    loop {
        if n == kids.len() {
            fail(20, "the bomb was never stopped");
        }
        let pid = spawn_args("sandbox-probe", &["nap"], NO_CAP, 0);
        if pid == EAGAIN {
            break;
        }
        if pid < 0 {
            fail(21, "bomb spawn failed with another error");
        }
        kids[n] = pid;
        n += 1;
    }
    if n != MAX_JOB_PROCS - 1 {
        fail(22, "the bomb stopped at the wrong count");
    }
    for &pid in &kids[..n] {
        if kill(pid) != 0 {
            fail(23, "cannot kill a bomb child");
        }
    }
    for _ in 0..n {
        if reap() != 137 {
            fail(24, "a bomb child did not end as killed");
        }
    }
    // the slots are free again once the children are gone
    let pid = spawn_args("sandbox-probe", &["nap"], NO_CAP, 0);
    if pid < 0 || kill(pid) != 0 || reap() != 137 {
        fail(25, "no spawn slot after the bomb was cleaned up");
    }
    // 3. a chain of spawns stops at the depth limit: this process is depth 1, so the deepest process
    // that is allowed is MAX_SPAWN_DEPTH and it reports its own depth
    if spawn_args("sandbox-probe", &["dive", "1"], NO_CAP, 0) < 0 {
        fail(30, "cannot start the dive chain");
    }
    let r = reap();
    if r != 100 + MAX_SPAWN_DEPTH as i64 {
        fail(31, "the spawn chain was not stopped at the depth limit");
    }
    uprintln!("sandbox-probe: unprivileged process confined");
    exit(0)
}

/// Starts the next link of the chain until the kernel refuses; the last link exits with 100 + its depth.
fn dive(k: u8) -> ! {
    let (_, _, depth) = identity();
    if depth != k as u64 + 1 {
        fail(40, "chain link has the wrong depth");
    }
    let next = [b'0' + k + 1];
    let next = core::str::from_utf8(&next).unwrap_or("9");
    let pid = spawn_args("sandbox-probe", &["dive", next], NO_CAP, 0);
    if pid == EAGAIN {
        exit(100 + depth)
    }
    if pid < 0 {
        fail(41, "chain spawn failed with another error");
    }
    exit(reap() as u64)
}
