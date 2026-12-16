//! Checks of the kernel's authority rules (console input, the process list, syscall filters) and a
//! bounded syscall fuzzer, run as part of sandbox-probe's `kernel` mode. A failing check ends the
//! probe with its number, as the other checks do.

use super::{EPERM, fail, reap};
use userland::*;

/// A uid the probes below run as.
const UID: u32 = 1000;
/// What a probe that was started from another boot test exits with when its checks hold: not 0,
/// because those tests count the processes that exit with 0.
pub const HELD: u64 = 42;

pub fn run() {
    console_input();
    process_list();
    syscall_filters();
}

/// The pids the calling process is shown by SYS_PS.
fn visible(out: &mut [u64; 64]) -> &[u64] {
    let mut buf = [0u8; 64 * psinfo::RECORD_SIZE];
    let n = ps(&mut buf);
    if n < 0 {
        fail(240, "cannot list the processes");
    }
    for (pid, rec) in out.iter_mut().zip(buf.chunks_exact(psinfo::RECORD_SIZE)) {
        let Ok(e) = psinfo::PsEntry::decode(rec) else {
            fail(241, "a process record does not decode");
        };
        *pid = e.pid;
    }
    &out[..n as usize]
}

/// A system process sees every process; any other process sees the processes of its own uid.
fn process_list() {
    let other = spawn_user("sandbox-probe", &["nap"], NO_CAP, 0, UID + 1);
    if other < 0 {
        fail(242, "cannot start a process of another user");
    }
    let mut pids = [0u64; 64];
    let all = visible(&mut pids);
    if !all.contains(&getpid()) || !all.contains(&(other as u64)) {
        fail(243, "a system process was not shown every process");
    }
    if spawn_user("sandbox-probe", &["ps-own"], NO_CAP, 0, UID) < 0 || reap() != 0 {
        fail(
            244,
            "a user's process was not shown exactly the processes of its own uid",
        );
    }
    if kill(other) != 0 || reap() != 137 {
        fail(245, "cannot end the other user's process");
    }
}

/// Mode `ps-own`: runs as [UID] while the system probe and a process of another uid are alive.
pub fn ps_own() -> ! {
    let child = spawn_args("sandbox-probe", &["nap"], NO_CAP, 0);
    if child < 0 {
        exit(1);
    }
    let mut pids = [0u64; 64];
    let seen = visible(&mut pids);
    let ok = seen.len() == 2 && seen.contains(&getpid()) && seen.contains(&(child as u64));
    if !ok {
        uprintln!(
            "sandbox-probe: FAILED: uid {UID} was shown {} processes: {seen:?}",
            seen.len()
        );
    }
    if kill(child) != 0 || reap() != 137 {
        exit(2);
    }
    exit(if ok { 0 } else { 3 })
}

/// Console input is a capability. This process was started by the kernel without one.
fn console_input() {
    let mut b = [0u8; 8];
    if console_read(&mut b, 0) != EPERM {
        fail(
            230,
            "a process without the console capability read console input",
        );
    }
    if console_cap(false) != EPERM {
        fail(
            231,
            "a process without the console capability made itself one",
        );
    }
    if spawn_args("sandbox-probe", &["no-console"], NO_CAP, 0) < 0 || reap() != 0 {
        fail(
            232,
            "a child of a process without the console capability can read the console",
        );
    }
    if spawn_user("sandbox-probe", &["no-console"], NO_CAP, 0, UID) < 0 || reap() != 0 {
        fail(
            233,
            "a user's program that was not given the console can read it",
        );
    }
}

const ESRCH: i64 = -3;
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;

const fn bit(n: u64) -> u64 {
    1 << n
}

fn can_list() -> i64 {
    let mut buf = [0u8; 64 * psinfo::RECORD_SIZE];
    ps(&mut buf)
}

/// A process's syscall filter narrows only, and what it starts inherits it.
fn syscall_filters() {
    if spawn_args("sandbox-probe", &["filter-self"], NO_CAP, 0) < 0 || reap() != 0 {
        fail(250, "a self-imposed syscall filter does not hold");
    }
    if spawn_args("sandbox-probe", &["filter-children"], NO_CAP, 0) < 0 || reap() != 0 {
        fail(251, "a syscall filter for children does not hold");
    }
    // a utility is filtered from its first instruction, a program that is no utility is not
    let Ok((r, w)) = pipe() else {
        fail(252, "no pipe")
    };
    let header = [
        "stage1", "/", "nofs", "in:null", "out:cap", "err:cap", "30000",
    ];
    let pid = spawn_caps("sleep", &header, &[(w, R_SEND), (w, R_SEND)]);
    if pid < 0 {
        fail(253, "cannot start a utility");
    }
    let (status, mask) = syscall2(SYS_SANDBOX_INFO, 2, pid as u64, 0);
    let mask = mask as u64;
    let needed = bit(SYS_EXIT) | bit(SYS_SLEEP) | bit(SYS_STREAM_WRITE) | bit(SYS_CAP_CLOSE);
    let denied = [
        SYS_SPAWN,
        SYS_SPAWN_CAPS,
        SYS_SPAWN_USER,
        SYS_SPAWN_CAPS_USER,
        SYS_WRITE,
        SYS_CONSOLE_READ,
        SYS_CONSOLE_CAP,
        SYS_PS,
        SYS_KILL,
        SYS_KILL_JOB,
        SYS_PIPE,
        SYS_SOCKET,
        SYS_CONNECT,
        SYS_RESOLVE,
        SYS_NET_PING,
        SYS_BLK_OPEN,
    ];
    if status != 0 || mask & needed != needed || denied.iter().any(|&n| mask & bit(n) != 0) {
        fail(254, "a utility was not started with its syscall filter");
    }
    if kill(pid) != 0 || reap() != 137 {
        fail(255, "cannot end the utility");
    }
    cap_close(r);
    cap_close(w);
    let pid = spawn_args("sandbox-probe", &["nap"], NO_CAP, 0);
    if syscall2(SYS_SANDBOX_INFO, 2, pid as u64, 0) != (0, -1) {
        fail(
            246,
            "a program that is no utility was started with a filter",
        );
    }
    if kill(pid) != 0 || reap() != 137 {
        fail(247, "cannot end the unfiltered child");
    }
    if syscall2(SYS_SANDBOX_INFO, 2, getpid(), 0).0 != ESRCH {
        fail(
            248,
            "the filter of a process that is no child was disclosed",
        );
    }
}

/// Exits with the number of the first check that does not hold, or 0.
fn expect(n: u64, holds: bool) {
    if !holds {
        uprintln!("sandbox-probe: FAILED: syscall filter check {n}");
        exit(n)
    }
}

/// Mode `filter-self`: narrows its own filter step by step.
pub fn filter_self() -> ! {
    expect(1, filter(u64::MAX, FILTER_SELF) == (0, u64::MAX));
    expect(2, can_list() > 0);
    expect(3, filter(!bit(SYS_PS), FILTER_SELF) == (0, !bit(SYS_PS)));
    expect(4, can_list() == EPERM);
    expect(5, getpid() as i64 > 0);
    // asking for everything again gives nothing back
    expect(6, filter(u64::MAX, FILTER_SELF) == (0, !bit(SYS_PS)));
    expect(7, can_list() == EPERM);
    expect(8, filter(u64::MAX, FILTER_CHILDREN) == (0, !bit(SYS_PS)));
    expect(9, filter(u64::MAX, 2).0 == EINVAL);
    // nor does a child get it back, or a child of the child
    expect(
        10,
        spawn_args("sandbox-probe", &["filter-child"], NO_CAP, 0) >= 0 && reap() == HELD as i64,
    );
    // down to nothing: every call is refused except narrowing further and exiting
    expect(11, filter(0, FILTER_SELF) == (0, 0));
    expect(12, getpid() as i64 == EPERM);
    expect(13, cap_close(0) == EPERM);
    expect(14, syscall(9999, 0, 0, 0) == ENOSYS);
    expect(15, filter(u64::MAX, FILTER_SELF) == (0, 0));
    exit(0)
}

/// Mode `filter-children`: narrows what it starts and keeps its own calls.
pub fn filter_children() -> ! {
    expect(
        21,
        filter(!bit(SYS_PS), FILTER_CHILDREN) == (0, !bit(SYS_PS)),
    );
    expect(22, can_list() > 0);
    expect(
        23,
        spawn_args("sandbox-probe", &["filter-grandchild"], NO_CAP, 0) >= 0
            && reap() == HELD as i64,
    );
    expect(24, filter(u64::MAX, FILTER_CHILDREN) == (0, !bit(SYS_PS)));
    expect(
        25,
        spawn_caps("sandbox-probe", &["filter-grandchild"], &[]) >= 0 && reap() == HELD as i64,
    );
    expect(26, can_list() > 0);
    exit(0)
}

/// Mode `filter-child`: started by a process that may not list processes.
pub fn filter_child() -> ! {
    expect(31, can_list() == EPERM);
    expect(32, filter(u64::MAX, FILTER_SELF) == (0, !bit(SYS_PS)));
    expect(33, can_list() == EPERM);
    expect(
        34,
        spawn_args("sandbox-probe", &["filter-grandchild"], NO_CAP, 0) >= 0
            && reap() == HELD as i64,
    );
    exit(HELD)
}

pub fn filter_grandchild() -> ! {
    expect(41, can_list() == EPERM);
    expect(42, filter(u64::MAX, FILTER_SELF) == (0, !bit(SYS_PS)));
    expect(43, can_list() == EPERM);
    exit(HELD)
}

/// True if this process has no way to console input: not by the read call, not by minting a
/// capability and not through anything in its capability table.
fn without_console() -> bool {
    let mut b = [0u8; 8];
    console_read(&mut b, 0) == EPERM
        && console_cap(false) == EPERM
        && (0..64).all(|h| matches!(stream_read(h, &mut b, 0), -9 | -1))
}

/// Mode `no-console`, also run by hand from a session's shell (`run sandbox-probe no-console`): this
/// process and a program it starts must both be refused console input. With a second argument the
/// success status is [HELD] instead of 0.
pub fn no_console(quiet: bool) -> ! {
    let ok = without_console()
        && spawn_args("sandbox-probe", &["no-console-child"], NO_CAP, 0) >= 0
        && reap() == HELD as i64;
    if !ok {
        uprintln!("sandbox-probe: FAILED: console input was not refused");
        exit(1)
    }
    if quiet {
        exit(HELD)
    }
    uprintln!("sandbox-probe: console input refused, also to what this program starts");
    exit(0)
}

/// Mode `console-holder`: started with console input as handle 0, without the right to grant it.
pub fn console_holder() -> ! {
    let mut b = [0u8; 8];
    let ok = console_read(&mut b, 0) == ETIMEDOUT
        && stream_read(0, &mut b, 0) == ETIMEDOUT
        && console_cap(false) == EPERM
        && spawn_args("sandbox-probe", &["no-console-child"], 0, R_RECV) == EPERM
        && spawn_caps("sandbox-probe", &["no-console-child"], &[(0, R_RECV)]) == EPERM
        && spawn_args("sandbox-probe", &["no-console-child"], NO_CAP, 0) >= 0
        && reap() == HELD as i64;
    exit(if ok { HELD } else { 1 })
}

pub fn no_console_child() -> ! {
    exit(if without_console() { HELD } else { 1 })
}
