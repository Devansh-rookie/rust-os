//! First-boot installer: creates the directory skeleton and the user database in the file service.
//!
//! Runs as root (handle 0 is a file-service session bound to root). Creates /etc, /home, /root,
//! the home directories, and /etc/passwd, /etc/group and /etc/shadow: from the documented
//! development defaults in authd::defaults when built with `dev-accounts`, otherwise a root
//! account without a password (authd::firstboot). Then fixes owners and modes: shadow is 0600 owned by the
//! authd service account, so only authd and root can read the password hashes. It never overwrites
//! anything: a file that exists already is an error (O_EXCL), and every step is checked.
//!
//! It runs once per disk: its last step creates `/etc/installed`. When that marker is there the
//! accounts are checked to be present and the installer ends with status 0 without touching them.
//! When /etc exists without the marker, an earlier install was cut short; that is an error that
//! needs a person, not something to redo over the top of what is there.
#![no_std]
#![no_main]

extern crate alloc;

#[cfg(feature = "dev-accounts")]
use alloc::vec;
use alloc::{string::String, vec::Vec};
use authd::defaults::{AUTHD_GID, AUTHD_UID, Files};
use fsproto::wire::*;
use linked_list_allocator::LockedHeap;
use userland::fs::{Fs, FsError};
use userland::*;

/// 4 MiB of Argon2 memory plus the files and bookkeeping.
const HEAP_SIZE: usize = 6 * 1024 * 1024;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

/// Created last: its presence says the install finished.
const MARKER: &str = "/etc/installed";

/// The account files to install, the home directories they need under /home with their owners, and
/// what to say about them.
#[cfg(feature = "dev-accounts")]
fn accounts() -> (Files, Vec<(&'static str, u32, u32)>, String) {
    use authd::argon2::ZERO_BLOCK;
    use authd::defaults::{self, DEV_PARAMS};
    use authd::phc::PasswordHash;
    let t0 = uptime_ms();
    let mut scratch = vec![ZERO_BLOCK; DEV_PARAMS.blocks()];
    let files = defaults::render(|u, pw| {
        PasswordHash::create(DEV_PARAMS, pw.as_bytes(), &u.salt, &mut scratch)
    })
    .unwrap_or_else(|e| {
        print(&alloc::format!(
            "installer: cannot render the account files: {e:?}\n"
        ));
        exit(1)
    });
    let homes = defaults::USERS
        .iter()
        .filter(|u| u.home.starts_with("/home/"))
        .map(|u| (u.home, u.uid, u.gid))
        .collect();
    let what = alloc::format!(
        "{} accounts (development passwords, see README); hashing took {} ms",
        defaults::USERS.len(),
        uptime_ms() - t0
    );
    (files, homes, what)
}

#[cfg(not(feature = "dev-accounts"))]
fn accounts() -> (Files, Vec<(&'static str, u32, u32)>, String) {
    (
        authd::firstboot::files(),
        Vec::new(),
        String::from("root (no password yet: the first sign-in asks for one)"),
    )
}

fn fail(what: &str, e: FsError) -> ! {
    print(&alloc::format!("installer: {what}: {}\n", status_msg(e.0)));
    exit(1)
}

fn write_file(fs: &Fs, path: &str, text: &str, mode: u16, owner: Option<(u32, u32)>) {
    let f = fs
        .open(path, O_WRITE | O_CREATE | O_EXCL)
        .unwrap_or_else(|e| fail(path, e));
    if f.write(0, text.as_bytes()) != Ok(text.len()) {
        print(&alloc::format!("installer: {path}: short write\n"));
        exit(1);
    }
    f.close().unwrap_or_else(|e| fail(path, e));
    fs.chmod(path, mode).unwrap_or_else(|e| fail(path, e));
    if let Some((uid, gid)) = owner {
        fs.chown(path, Some(uid), Some(gid))
            .unwrap_or_else(|e| fail(path, e));
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    let fs = Fs::connect(0).unwrap_or_else(|e| fail("cannot connect to the file service", e));
    match fs.whoami() {
        Ok((0, 0)) => {}
        Ok((uid, gid)) => {
            print(&alloc::format!(
                "installer: must run as root (this session is {uid}:{gid})\n"
            ));
            exit(1)
        }
        Err(e) => fail("whoami", e),
    }

    match fs.stat(MARKER) {
        Ok(_) => {
            for p in ["/etc/passwd", "/etc/group", "/etc/shadow"] {
                fs.stat(p).unwrap_or_else(|e| fail(p, e));
            }
            print(
                "installer: already installed (/etc/installed exists): accounts and files left as they are\n",
            );
            exit(0)
        }
        Err(FsError(ENOENT)) => {}
        Err(e) => fail(MARKER, e),
    }
    if fs.stat("/etc").is_ok() {
        print(
            "installer: /etc exists but /etc/installed does not: an earlier install was interrupted, refusing to guess\n",
        );
        exit(1)
    }

    let (files, homes, what) = accounts();

    for dir in ["/etc", "/home", "/root"] {
        fs.mkdir(dir).unwrap_or_else(|e| fail(dir, e));
    }
    fs.chmod("/root", 0o700)
        .unwrap_or_else(|e| fail("/root", e));
    for (home, uid, gid) in homes {
        fs.mkdir(home).unwrap_or_else(|e| fail(home, e));
        // private before it is handed over: users do not read each other's files
        fs.chmod(home, 0o700).unwrap_or_else(|e| fail(home, e));
        fs.chown(home, Some(uid), Some(gid))
            .unwrap_or_else(|e| fail(home, e));
    }
    write_file(&fs, "/etc/passwd", &files.passwd, 0o644, None);
    write_file(&fs, "/etc/group", &files.group, 0o644, None);
    write_file(
        &fs,
        "/etc/shadow",
        &files.shadow,
        0o600,
        Some((AUTHD_UID, AUTHD_GID)),
    );

    write_file(&fs, MARKER, "installed\n", 0o644, None);

    print(&alloc::format!(
        "installer: created /etc/passwd, /etc/group and /etc/shadow for {what}\n"
    ));
    exit(0)
}
