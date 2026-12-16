//! The system files (accounts and password hashes): what the installer and the login service do
//! to them, over [SystemFs] so that host tests can cut the power between any two requests.
use crate::defaults::{AUTHD_GID, AUTHD_UID, Files};
use alloc::{format, vec::Vec};
pub use fsproto::sysfs::{Errno, SystemFs};

pub const SHADOW: &str = "/etc/shadow";

/// Replaces the text of /etc/shadow. The strict parser reads this file at every boot, so there is
/// no moment at which it may hold anything but the whole old text or the whole new one. (A
/// temporary file and a rename is not open to the login service: /etc is root's.)
pub fn store_shadow<F: SystemFs>(fs: &mut F, text: &str) -> Result<(), Errno> {
    fs.replace(SHADOW, text.as_bytes())
}

/// Created last: its presence says the install finished.
pub const MARKER: &str = "/etc/installed";
const PASSWD: &str = "/etc/passwd";
const GROUP: &str = "/etc/group";

/// A home directory the installer makes: its path, owner and group.
pub type Home = (&'static str, u32, u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    /// The file service refused what was asked about this path.
    Fs(&'static str, Errno),
    /// An account file that must be there is not, or is empty.
    Missing(&'static str),
}

/// Installs the system files, or finishes an install that a power cut interrupted, or finds that
/// there is nothing to do; true if something was installed.
///
/// Every step can be done again, and an account file only gets its name once it is complete, mode
/// and owner included. /etc/shadow comes last of the three: while it is missing or empty nobody has
/// ever had a password on this disk and all three are written; once it has contents they are all
/// left exactly as they are, so a password that was set is never reset.
///
/// `accounts` gives the three texts and the home directories, and is only called when they are
/// needed (hashing the development passwords takes a while).
pub fn install<F: SystemFs>(
    fs: &mut F,
    accounts: impl FnOnce() -> (Files, Vec<Home>),
) -> Result<bool, InstallError> {
    let size = |fs: &mut F, p: &'static str| fs.size(p).map_err(|e| InstallError::Fs(p, e));
    if size(fs, MARKER)?.is_some() {
        for p in [PASSWD, GROUP, SHADOW] {
            size(fs, p)?.ok_or(InstallError::Missing(p))?;
        }
        return Ok(false);
    }
    let have_accounts = size(fs, SHADOW)?.is_some_and(|n| n > 0);
    for dir in ["/etc", "/home", "/root"] {
        if size(fs, dir)?.is_none() {
            fs.mkdir(dir).map_err(|e| InstallError::Fs(dir, e))?;
        }
    }
    fs.chmod("/root", 0o700)
        .map_err(|e| InstallError::Fs("/root", e))?;
    let authd = Some((AUTHD_UID, AUTHD_GID));
    if have_accounts {
        for p in [PASSWD, GROUP] {
            if size(fs, p)?.is_none_or(|n| n == 0) {
                return Err(InstallError::Missing(p));
            }
        }
        // an older installer set these after the contents, in requests of their own
        own(fs, SHADOW, 0o600, authd).map_err(|e| InstallError::Fs(SHADOW, e))?;
        for p in [PASSWD, GROUP] {
            own(fs, p, 0o644, None).map_err(|e| InstallError::Fs(p, e))?;
        }
    } else {
        let (files, homes) = accounts();
        for (home, uid, gid) in homes {
            if size(fs, home)?.is_none() {
                fs.mkdir(home).map_err(|e| InstallError::Fs(home, e))?;
            }
            // private before it is handed over: users do not read each other's files
            own(fs, home, 0o700, Some((uid, gid))).map_err(|e| InstallError::Fs(home, e))?;
        }
        put(fs, PASSWD, &files.passwd, 0o644, None).map_err(|e| InstallError::Fs(PASSWD, e))?;
        put(fs, GROUP, &files.group, 0o644, None).map_err(|e| InstallError::Fs(GROUP, e))?;
        put(fs, SHADOW, &files.shadow, 0o600, authd).map_err(|e| InstallError::Fs(SHADOW, e))?;
    }
    put(fs, MARKER, "installed\n", 0o644, None).map_err(|e| InstallError::Fs(MARKER, e))?;
    Ok(true)
}

fn own<F: SystemFs>(
    fs: &mut F,
    path: &str,
    mode: u16,
    owner: Option<(u32, u32)>,
) -> Result<(), Errno> {
    fs.chmod(path, mode)?;
    match owner {
        Some((uid, gid)) => fs.chown(path, uid, gid),
        None => Ok(()),
    }
}

/// Makes `path` a file with this text, mode and owner. A name that is free is given to a finished
/// temporary file; one that is taken (by an older installer that was cut short: the account files
/// cannot be renamed over) gets its contents in one step, after its mode and owner.
fn put<F: SystemFs>(
    fs: &mut F,
    path: &str,
    text: &str,
    mode: u16,
    owner: Option<(u32, u32)>,
) -> Result<(), Errno> {
    if fs.size(path)?.is_some() {
        own(fs, path, mode, owner)?;
        return fs.replace(path, text.as_bytes());
    }
    let temp = format!("{path}.new");
    if fs.size(&temp)?.is_some() {
        fs.unlink(&temp)?;
    }
    fs.write_new(&temp, text.as_bytes())?;
    own(fs, &temp, mode, owner)?;
    fs.rename(&temp, path)
}
