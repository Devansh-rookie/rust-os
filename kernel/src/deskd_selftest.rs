//! Boot test of the desktop's Terminal path, without a display: the kernel's end of the link to
//! `deskd` starts a session as alice, types into her EL0 shell and reads what it prints, uses the
//! file requests the file manager and editor use and checks that her identity is enforced. Then the
//! session lifecycle: the shell runs as her uid, a shell that prints a lot does not keep the daemon
//! from its commands, what a session left running dies when she signs out and when her shell exits,
//! and a new session replaces one that was never stopped. Finally the link is closed (the daemon
//! must stop its file service and exit).
use crate::{deskd, desktop, irq, sched};
use alloc::{format, string::String, vec::Vec};
use deskproto::{FromDeskd, FsRep, FsReq, ToDeskd};

/// Reads the daemon's messages until `done` accepts what has arrived; false after `ms`.
fn arrives(
    link: &mut deskd::Link,
    ms: u64,
    what: &str,
    seen: &mut Vec<FromDeskd>,
    mut done: impl FnMut(&[FromDeskd]) -> bool,
) -> bool {
    let t0 = desktop::uptime_ms();
    loop {
        link.poll(seen)
            .unwrap_or_else(|e| panic!("desktop session: {what}: {e}"));
        if done(seen) {
            return true;
        }
        if desktop::uptime_ms() >= t0 + ms {
            return false;
        }
        irq::wait();
    }
}

/// Like [arrives]; panics after `ms`.
fn until(
    link: &mut deskd::Link,
    ms: u64,
    what: &str,
    seen: &mut Vec<FromDeskd>,
    done: impl FnMut(&[FromDeskd]) -> bool,
) {
    assert!(
        arrives(link, ms, what, seen, done),
        "desktop session: timed out waiting for {what}; got {} messages, the last {:?}",
        seen.len(),
        seen.last()
    );
}

fn text(seen: &[FromDeskd]) -> String {
    let mut b = Vec::new();
    for m in seen {
        if let FromDeskd::Output { data, .. } = m {
            b.extend_from_slice(data);
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

fn send(link: &mut deskd::Link, m: &ToDeskd) {
    link.send(m)
        .unwrap_or_else(|e| panic!("desktop session: {e}"));
}

fn fs(link: &mut deskd::Link, id: u32, req: FsReq) -> FsRep {
    send(link, &ToDeskd::Fs { id, req });
    let mut seen = Vec::new();
    until(link, 20_000, "a file reply", &mut seen, |s| {
        s.iter()
            .any(|m| matches!(m, FromDeskd::Fs { id: i, .. } if *i == id))
    });
    seen.into_iter()
        .find_map(|m| match m {
            FromDeskd::Fs { id: i, rep } if i == id => Some(rep),
            _ => None,
        })
        .expect("reply present")
}

fn start_message(session: u32) -> ToDeskd {
    ToDeskd::Start {
        session,
        uid: 1000,
        gid: 100,
        groups: Vec::new(),
        home: "/home/alice".into(),
    }
}

fn start(link: &mut deskd::Link, session: u32) {
    send(link, &start_message(session));
    let mut seen = Vec::new();
    until(link, 20_000, "the shell prompt", &mut seen, |s| {
        s.contains(&FromDeskd::Started { session }) && text(s).ends_with("$ ")
    });
}

/// Types a command line and waits for the prompt that follows it.
fn command(link: &mut deskd::Link, line: &str) -> String {
    send(link, &ToDeskd::Input(format!("{line}\n").into_bytes()));
    let mut seen = Vec::new();
    until(link, 60_000, line, &mut seen, |s| {
        text(s).contains('\n') && text(s).ends_with("$ ")
    });
    text(&seen)
}

/// True once no live process named `name` is left. A kill only marks a process, so this waits a
/// while, reading the daemon's messages meanwhile; what is still there afterwards is killed, so a
/// failure does not leave it running.
fn all_gone(link: &mut deskd::Link, name: &str) -> bool {
    let mut seen = Vec::new();
    let gone = arrives(link, 5_000, name, &mut seen, |_| {
        sched::live_named(name).is_empty()
    });
    for (id, _) in sched::live_named(name) {
        sched::kill(id);
    }
    gone
}

/// Starts `spin` from the session's shell and waits until it exists.
fn leave_a_program_running(link: &mut deskd::Link) {
    command(link, "bg spin");
    let mut seen = Vec::new();
    until(link, 10_000, "the background program", &mut seen, |_| {
        !sched::live_named("spin").is_empty()
    });
}

/// Failures of the lifecycle checks, reported together at the end.
struct Checks(Vec<&'static str>);

impl Checks {
    fn expect(&mut self, ok: bool, what: &'static str) {
        if !ok {
            crate::println!("selftest: desktop session: FAILED: {what}");
            self.0.push(what);
        }
    }
}

/// A shell that prints far more than fits in the pipes (built-ins, so nothing slows it down), read
/// slowly: a file request sent after the first of it must be answered long before the output ends.
fn printing_does_not_block_commands(link: &mut deskd::Link, checks: &mut Checks) {
    // what one `help` prints: the answer to a typed one, less the echoed line and the prompt
    let help = command(link, "help").len() - "help\n$ ".len();
    const PER_LINE: usize = 36;
    const LINES: usize = 10;
    let mut line = "help;".repeat(PER_LINE - 1);
    line.push_str("help\n");
    let total = help * PER_LINE * LINES;
    assert!(
        total > 64 * 1024,
        "desktop session: too little output to tell"
    );
    for _ in 0..LINES {
        send(link, &ToDeskd::Input(line.clone().into_bytes()));
    }
    let printed = |s: &[FromDeskd]| -> usize {
        s.iter()
            .map(|m| match m {
                FromDeskd::Output { data, .. } => data.len(),
                _ => 0,
            })
            .sum()
    };
    let mut seen = Vec::new();
    let slowly = |link: &mut deskd::Link, seen: &mut Vec<FromDeskd>| {
        // slower than the shell prints, as a desktop that has to repaint is
        sched::sleep_ms(10);
        link.poll_at_most(1024, seen)
            .unwrap_or_else(|e| panic!("desktop session: {e}"));
    };
    until(link, 20_000, "the first output", &mut seen, |s| {
        printed(s) > 4096
    });
    // by now the daemon waits for room in its pipe and the shell's pipe has filled up behind it
    for _ in 0..15 {
        slowly(link, &mut seen);
    }
    send(
        link,
        &ToDeskd::Fs {
            id: 21,
            req: FsReq::Stat {
                path: "/home/alice".into(),
            },
        },
    );
    let t0 = desktop::uptime_ms();
    let answered = |s: &[FromDeskd]| {
        s.iter()
            .position(|m| matches!(m, FromDeskd::Fs { id: 21, .. }))
    };
    let at = loop {
        if let Some(at) = answered(&seen) {
            break at;
        }
        assert!(
            desktop::uptime_ms() < t0 + 120_000,
            "desktop session: no answer to a file request during output"
        );
        slowly(link, &mut seen);
    };
    checks.expect(
        printed(&seen[..at]) < total / 2,
        "commands are served while the shell prints",
    );
    until(link, 120_000, "the end of the output", &mut seen, |s| {
        printed(s) >= total && text(&s[s.len().saturating_sub(2)..]).ends_with("$ ")
    });
}

pub fn run() {
    let mut link = deskd::spawn().unwrap_or_else(|e| panic!("desktop session: {e}"));
    let pid = link.pid;
    let mut seen = Vec::new();
    until(&mut link, 90_000, "the file service", &mut seen, |s| {
        s.contains(&FromDeskd::Ready)
    });
    let mut checks = Checks(Vec::new());

    start(&mut link, 1);
    let shells = sched::live_named("sh");
    checks.expect(
        shells.len() == 1 && shells[0].1 == 1000,
        "the shell runs as the signed-in uid",
    );
    let out = command(&mut link, "echo hi from the desktop shell");
    assert!(out.contains("\nhi from the desktop shell\n"), "{out:?}");

    // the file requests of the file manager and the editor, as alice
    let path = || String::from("/home/alice/desk-note.txt");
    let w = fs(
        &mut link,
        1,
        FsReq::Write {
            path: path(),
            offset: 0,
            truncate: true,
            data: b"written by the desktop".to_vec(),
        },
    );
    assert_eq!(w, FsRep::Wrote(22), "write through the daemon");
    let r = fs(
        &mut link,
        2,
        FsReq::Read {
            path: path(),
            offset: 0,
            len: 100,
        },
    );
    assert_eq!(r, FsRep::Data(b"written by the desktop".to_vec()));
    assert!(matches!(
        fs(&mut link, 3, FsReq::Stat { path: path() }),
        FsRep::Stat {
            size: 22,
            dir: false,
            ..
        }
    ));
    assert!(matches!(
        fs(
            &mut link,
            4,
            FsReq::Entry {
                path: "/home/alice".into(),
                index: 0
            }
        ),
        FsRep::Entry(Some(_))
    ));
    // and the shell sees the same file
    let out = command(&mut link, "cat desk-note.txt");
    assert!(out.contains("written by the desktop"), "{out:?}");
    // her identity is enforced: no reading the password hashes, no writing in /etc
    assert_eq!(
        fs(
            &mut link,
            5,
            FsReq::Read {
                path: "/etc/shadow".into(),
                offset: 0,
                len: 10
            }
        ),
        FsRep::Err(fsproto::wire::EACCES)
    );
    assert_eq!(
        fs(
            &mut link,
            6,
            FsReq::Write {
                path: "/etc/evil".into(),
                offset: 0,
                truncate: true,
                data: b"x".to_vec()
            }
        ),
        FsRep::Err(fsproto::wire::EACCES)
    );

    printing_does_not_block_commands(&mut link, &mut checks);

    // exit ends the session; the shell's status comes back, and what it left running is ended
    leave_a_program_running(&mut link);
    send(&mut link, &ToDeskd::Input(b"exit\n".to_vec()));
    let mut seen = Vec::new();
    until(&mut link, 20_000, "the shell to exit", &mut seen, |s| {
        s.contains(&FromDeskd::Exited {
            session: 1,
            code: 0,
        })
    });
    checks.expect(
        all_gone(&mut link, "spin"),
        "a background program dies when its shell exits",
    );

    // a second session sees the files of the first (the file service lives for the whole boot),
    // and Stop ends it, with what it started, without the shell's help
    start(&mut link, 2);
    assert_eq!(
        fs(
            &mut link,
            7,
            FsReq::Read {
                path: path(),
                offset: 0,
                len: 100
            }
        ),
        FsRep::Data(b"written by the desktop".to_vec())
    );
    leave_a_program_running(&mut link);
    send(&mut link, &ToDeskd::Stop);
    assert_eq!(
        fs(&mut link, 8, FsReq::Stat { path: path() }),
        FsRep::Err(fsproto::wire::EACCES),
        "after Stop nobody may use the user's identity"
    );
    checks.expect(
        all_gone(&mut link, "spin"),
        "a background program dies when its user signs out",
    );

    // a Start while a session is still open ends that session and runs the new one
    start(&mut link, 3);
    let old = sched::live_named("sh");
    send(&mut link, &start_message(4));
    let mut seen = Vec::new();
    let replaced = arrives(&mut link, 20_000, "the replacing shell", &mut seen, |s| {
        s.contains(&FromDeskd::Started { session: 4 }) && text(s).ends_with("$ ")
    });
    checks.expect(replaced, "a new session replaces one that was not stopped");
    if replaced {
        let now = sched::live_named("sh");
        checks.expect(
            now.len() == 1 && !old.contains(&now[0]),
            "the replaced session's shell is gone",
        );
    }
    send(&mut link, &ToDeskd::Stop);
    checks.expect(all_gone(&mut link, "sh"), "no shell is left after Stop");

    assert!(
        checks.0.is_empty(),
        "desktop session: {} check(s) failed: {:?}",
        checks.0.len(),
        checks.0
    );

    // closing the link stops the daemon and its file service
    drop(link);
    let t0 = desktop::uptime_ms();
    while sched::snapshot().iter().any(|t| t.0 == pid) {
        assert!(
            desktop::uptime_ms() < t0 + 10_000,
            "deskd did not exit when the link closed"
        );
        sched::yield_now();
        irq::wait();
    }
    crate::println!(
        "selftest: desktop session OK (EL0 shell on pipes as alice, file requests, identity, output flood, logout and exit kill the job, restart, stop)"
    );
}
