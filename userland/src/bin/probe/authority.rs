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
