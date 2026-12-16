//! The system files (accounts and password hashes): what the installer and the login service do
//! to them, over [SystemFs] so that host tests can cut the power between any two requests.
pub use fsproto::sysfs::{Errno, SystemFs};

pub const SHADOW: &str = "/etc/shadow";

/// Replaces the text of /etc/shadow. The strict parser reads this file at every boot, so there is
/// no moment at which it may hold anything but the whole old text or the whole new one. (A
/// temporary file and a rename is not open to the login service: /etc is root's.)
pub fn store_shadow<F: SystemFs>(fs: &mut F, text: &str) -> Result<(), Errno> {
    fs.replace(SHADOW, text.as_bytes())
}
