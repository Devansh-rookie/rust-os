//! `deskd`: the desktop's session daemon in EL0.
//!
//! Started by the kernel at boot with two stream capabilities: handle 0 is the pipe the desktop
//! sends [`ToDeskd`] frames on, handle 1 the pipe it reads [`FromDeskd`] frames from. The daemon
//! starts the file service, runs the installer (the system files and the accounts), and says
//! [`FromDeskd::Ready`]. On `Start` it binds a file-service identity for the signed-in user, starts
//! `sh -t HOME` with the user's session and two pipes for the terminal, and relays: keystrokes to
//! the shell, the shell's output to the desktop. The desktop's file manager and editor send file
//! requests that the daemon carries out in a second session of the same user. The shell runs as
//! the user's uid and heads a job of its own. On `Stop`, on a new `Start` and when the shell ends,
//! that whole job is killed (background programs and what they started included), the shell is
//! collected and the user's identity is revoked. The file service lives for the whole boot, so
//! files survive log-outs.
//!
//! A frame that does not decode ends the daemon: a stream that is out of step cannot be trusted.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::{string::String, vec, vec::Vec};
use deskproto::session::{Drained, PUMP_BUDGET, drain};
use deskproto::{Framer, FromDeskd, FsRep, FsReq, Message, ToDeskd, chunks};
use fsproto::wire::*;
use linked_list_allocator::LockedHeap;
use userland::fs::{Control, Fs, FsError};
use userland::*;

const HEAP_SIZE: usize = 1024 * 1024;
const CMD_IN: u64 = 0;
const EVENTS_OUT: u64 = 1;
/// How long the daemon waits for the desktop between looks at the shell's output.
const TICK_MS: u64 = 10;
/// How long the last output of a shell that has ended is waited for. Its job has been killed by
/// then, so this is the time those processes take to die.
const LAST_OUTPUT_MS: u64 = 500;
const INSTALLER_BADGE: u64 = 1;
/// Badges of user sessions start here (below are the installer's).
const USER_BADGE_BASE: u64 = 1000;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

fn die(why: &str) -> ! {
    uprintln!("deskd: {why}");
    exit(1)
}

fn send(m: &FromDeskd) {
    let Ok(bytes) = m.encode() else {
        die("a message does not fit a frame")
    };
    if stream_write_all(EVENTS_OUT, &bytes).is_err() {
        // the desktop closed the pipe: nobody is left to serve
        exit(0)
    }
}

fn fail(session: u32, why: &str) {
    uprintln!("deskd: {why}");
    send(&FromDeskd::Fail {
        session,
        why: String::from(why),
    });
}

struct Session {
    /// The identity the desktop gave the session; every message about it carries this.
    id: u32,
    shell: i64,
    /// The file-service badges of the shell's session and of the daemon's own (a badge can be
    /// attached by one client only).
    badge: u64,
    fs_badge: u64,
    /// The identity the user's file requests run under (a second session next to the shell's).
    fs: Fs,
    /// The capability `fs` was connected with.
    fs_cap: u64,
    /// Handle of the pipe the shell reads, and of the one it prints to.
    to_shell: u64,
    from_shell: u64,
    /// Keystrokes the pipe did not take yet.
    pending: Vec<u8>,
}

struct Daemon {
    ep: u64,
    control: Control,
    vfsd: i64,
    next_badge: u64,
    session: Option<Session>,
}

fn is_dir(kind: u8) -> bool {
    kind == b'd'
}

fn serve(fs: &Fs, req: FsReq) -> FsRep {
    let r: Result<FsRep, FsError> = (|| {
        Ok(match req {
            FsReq::Stat { path } => {
                let st = fs.stat(&path)?;
                FsRep::Stat {
                    size: st.size,
                    dir: is_dir(st.kind),
                    mode: st.mode,
                }
            }
            FsReq::Entry { path, index } => {
                FsRep::Entry(fs.read_dir(&path, index)?.map(|n| String::from(n.as_str())))
            }
            FsReq::Read { path, offset, len } => {
                let f = fs.open(&path, O_READ)?;
                let mut buf = vec![0u8; len as usize];
                let n = f.read(offset, &mut buf)?;
                buf.truncate(n);
                f.close()?;
                FsRep::Data(buf)
            }
            FsReq::Write {
                path,
                offset,
                truncate,
                data,
            } => {
                let flags = if truncate {
                    O_WRITE | O_CREATE | O_TRUNC
                } else {
                    O_WRITE
                };
                let f = fs.open(&path, flags)?;
                let n = f.write(offset, &data)?;
                f.close()?;
                FsRep::Wrote(n as u32)
            }
            FsReq::Mkdir { path } => {
                fs.mkdir(&path)?;
                FsRep::Done
            }
            FsReq::Remove { path } => {
                if is_dir(fs.stat(&path)?.kind) {
                    fs.rmdir(&path)?;
                } else {
                    fs.unlink(&path)?;
                }
                FsRep::Done
            }
        })
    })();
    r.unwrap_or_else(|e| FsRep::Err(e.0))
}

impl Daemon {
    fn boot() -> Daemon {
        let ep = ep_create();
        if ep < 0 {
            die("no endpoint")
        }
        let ep = ep as u64;
        let vfsd = spawn("vfsd", ep, R_RECV | R_SEND | R_GRANT);
        if vfsd < 0 {
            die("cannot start the file service")
        }
        let root = cap_derive(ep, R_SEND | R_GRANT);
        if root < 0 {
            die("cannot derive the control capability")
        }
        let control = Control::connect(root as u64)
            .unwrap_or_else(|_| die("cannot reach the file service control channel"));
        if control.bind(INSTALLER_BADGE, 0, 0, &[]).is_err() {
            die("cannot bind the installer")
        }
        let cap = cap_derive_badged(ep, R_SEND | R_GRANT, INSTALLER_BADGE);
        if cap < 0 {
            die("cannot derive the installer capability")
        }
        let installer = spawn("installer", cap as u64, R_SEND);
        cap_close(cap as u64);
        if installer < 0 {
            die("cannot start the installer")
        }
        loop {
            let (p, code) = wait();
            if p == installer {
                if code != 0 {
                    die("the installer failed")
                }
                break;
            }
            if p < 0 {
                die("lost the installer")
            }
        }
        if control.unbind(INSTALLER_BADGE).is_err() {
            die("cannot retire the installer session")
        }
        Daemon {
            ep,
            control,
            vfsd,
            next_badge: USER_BADGE_BASE,
            session: None,
        }
    }

    fn start(&mut self, id: u32, uid: u32, gid: u32, groups: &[u32], home: &str) {
        let fail = |why: &str| fail(id, why);
        // a session that was never stopped must not outlive the sign-in that replaces it, also
        // when the new one then fails to start
        self.end();
        let (badge, fs_badge) = (self.next_badge, self.next_badge + 1);
        self.next_badge += 2;
        if self.control.bind(badge, uid, gid, groups).is_err() {
            return fail("cannot bind the user's identity at the file service");
        }
        if self.control.bind(fs_badge, uid, gid, groups).is_err() {
            let _ = self.control.unbind(badge);
            return fail("cannot bind the user's identity at the file service");
        }
        let undo = |d: &Daemon| {
            let _ = d.control.unbind(badge);
            let _ = d.control.unbind(fs_badge);
        };
        let mine = cap_derive_badged(self.ep, R_SEND | R_GRANT, fs_badge);
        let theirs = cap_derive_badged(self.ep, R_SEND | R_GRANT, badge);
        if mine < 0 || theirs < 0 {
            for c in [mine, theirs] {
                if c >= 0 {
                    cap_close(c as u64);
                }
            }
            undo(self);
            return fail("cannot derive the session capabilities");
        }
        let Ok(fs) = Fs::connect(mine as u64) else {
            cap_close(theirs as u64);
            cap_close(mine as u64);
            undo(self);
            return fail("cannot open the user's file-service session");
        };
        let (Ok((in_r, in_w)), Ok((out_r, out_w))) = (pipe(), pipe()) else {
            cap_close(theirs as u64);
            fs.close();
            cap_close(mine as u64);
            undo(self);
            return fail("cannot create the terminal pipes");
        };
        let shell = spawn_caps_user(
            "sh",
            &["-t", home],
            // the shell passes its stream capabilities on to the programs it starts, so it needs the
            // right to grant them (as the console capabilities it mints for itself have)
            &[
                (theirs as u64, R_SEND),
                (in_r, R_RECV | R_GRANT),
                (out_w, R_SEND | R_GRANT),
            ],
            uid,
        );
        // the shell has its own copies now: ours must go, or the pipes never report end of file
        for c in [theirs as u64, in_r, out_w] {
            cap_close(c);
        }
        if shell < 0 {
            for c in [in_w, out_r] {
                cap_close(c);
            }
            fs.close();
            cap_close(mine as u64);
            undo(self);
            return fail("cannot start the shell");
        }
        self.session = Some(Session {
            id,
            shell,
            badge,
            fs_badge,
            fs,
            fs_cap: mine as u64,
            to_shell: in_w,
            from_shell: out_r,
            pending: Vec::new(),
        });
        send(&FromDeskd::Started { session: id });
    }

    /// Drops everything a finished session held and revokes its identity at the file service.
    fn teardown(&self, s: Session) {
        cap_close(s.to_shell);
        cap_close(s.from_shell);
        s.fs.close();
        cap_close(s.fs_cap);
        for b in [s.badge, s.fs_badge] {
            if self.control.unbind(b).is_err() {
                uprintln!("deskd: cannot revoke the session identity");
            }
        }
    }

    /// Ends the session, if there is one: the shell and everything it started are killed, the
    /// shell is collected, its pipes and identity are dropped.
    fn end(&mut self) {
        let Some(s) = self.session.take() else { return };
        // the shell heads the session's job. An error means nothing of the job is left to kill;
        // either way the shell's exit is collected below
        let _ = kill_job(s.shell);
        loop {
            let (p, _) = wait();
            if p == s.shell || p < 0 {
                break; // collected now, or there is no such child any more
            }
        }
        self.teardown(s);
    }

    fn handle(&mut self, m: ToDeskd) {
        match m {
            ToDeskd::Start {
                session,
                uid,
                gid,
                groups,
                home,
            } => self.start(session, uid, gid, &groups, &home),
            ToDeskd::Input(b) => {
                // without a session this was typed at one that has just ended
                if let Some(s) = &mut self.session {
                    s.pending.extend_from_slice(&b);
                }
            }
            // the shell may have ended by itself while the request was on its way
            ToDeskd::Stop => self.end(),
            ToDeskd::Fs { id, req } => {
                let rep = match &self.session {
                    Some(s) => serve(&s.fs, req),
                    None => FsRep::Err(EACCES),
                };
                send(&FromDeskd::Fs { id, rep });
            }
        }
    }

    /// Moves keystrokes into the shell's pipe and a bounded amount of its output out; reports the
    /// shell's end. True if more output is waiting.
    fn pump(&mut self) -> bool {
        let Some(s) = &mut self.session else {
            return false;
        };
        while !s.pending.is_empty() {
            let n = stream_write(s.to_shell, &s.pending, 0);
            if n <= 0 {
                break; // full (the shell is busy) or gone: try again next tick
            }
            s.pending.drain(..n as usize);
        }
        let (id, out) = (s.id, s.from_shell);
        let forward = |bytes: &[u8]| {
            for c in chunks(bytes) {
                send(&FromDeskd::Output {
                    session: id,
                    data: c.to_vec(),
                });
            }
        };
        let mut buf = [0u8; 512];
        let drained = drain(PUMP_BUDGET, &mut buf, |b| stream_read(out, b, 0), forward);
        let (p, code) = wait_timeout(0);
        if p == s.shell {
            // already collected. What it left running is killed, which also closes the last
            // writers of its output; then the rest of that output goes out before the end is told
            let s = self.session.take().expect("session");
            let _ = kill_job(s.shell);
            let t0 = uptime_ms();
            drain(
                4 * PUMP_BUDGET,
                &mut buf,
                |b| stream_read(out, b, LAST_OUTPUT_MS.saturating_sub(uptime_ms() - t0)),
                forward,
            );
            self.teardown(s);
            send(&FromDeskd::Exited { session: id, code });
            return false;
        } else if p >= 0 {
            uprintln!("deskd: unexpected child {p} exited");
        }
        drained == Drained::More
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    let mut d = Daemon::boot();
    send(&FromDeskd::Ready);
    let mut framer = Framer::new();
    let mut buf = [0u8; 512];
    let mut more = false;
    loop {
        // with output waiting, only look whether a command has arrived
        let wait_ms = match (&d.session, more) {
            (None, _) => FOREVER,
            (Some(_), false) => TICK_MS,
            (Some(_), true) => 0,
        };
        let n = stream_read(CMD_IN, &mut buf, wait_ms);
        if n > 0 {
            framer.push(&buf[..n as usize]);
            loop {
                match framer.pop::<ToDeskd>() {
                    Ok(Some(m)) => d.handle(m),
                    Ok(None) => break,
                    Err(_) => die("the desktop sent a frame that does not decode"),
                }
            }
        } else if n == 0 {
            // the desktop is gone: stop everything
            d.end();
            kill(d.vfsd);
            exit(0)
        } else if n != ETIMEDOUT {
            die("reading the desktop's pipe failed")
        }
        more = d.pump();
    }
}
