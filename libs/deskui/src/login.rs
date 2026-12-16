//! The login and lock screens' state: which fields hold what, the message, a sign-in attempt in
//! flight. Pure data and rules; authentication itself happens in `Desk` against `authd`, or in the
//! desktop's owner.
use alloc::{format, string::String, vec::Vec};
use authd::auth::AuthError;
use authd::firstboot::{ACCOUNT, MIN_PASSWORD};
use authd::userdb::MAX_NAME_LEN;

/// A password on its way to whoever checks it: not printed by Debug, overwritten when dropped.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(Vec<u8>);

impl Secret {
    pub fn new(bytes: Vec<u8>) -> Secret {
        Secret(bytes)
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret(..)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

/// What an attempt that was handed to the desktop's owner is waiting to hear about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Asked {
    SignIn,
    Setup,
}

/// Longest password accepted from the keyboard (bytes).
pub const MAX_PASSWORD: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Field {
    Name,
    Password,
}

/// Why the last attempt did not sign in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Notice {
    /// Nothing was typed in the user name field.
    EmptyName,
    /// "Log out" was pressed on the lock screen with the password field empty.
    PasswordNeeded,
    /// Wrong name or password (the two are not told apart).
    Denied,
    /// Too many recent failures for this name; the lock ends at this uptime (ms).
    Locked {
        until_ms: u64,
    },
    /// The lockout table is full of locked names.
    TableFull,
    PasswordTooLong,
    /// authd was given too little scratch memory: a configuration bug, said as such.
    Misconfigured,
    /// The right password, but the account's groups do not fit a credential.
    BadAccount,
    /// There is no account database to check against.
    NoAccounts,
    /// The login service could not be asked, or did not finish.
    Unavailable,
    /// The first password as typed is shorter than the system accepts.
    TooShort,
    /// The first password was typed differently the second time.
    Mismatch,
    /// The machine has no random number source, so a first password cannot be stored.
    NoEntropy,
    /// The first password could not be stored.
    NotStored,
    /// Some account has a password already, so there is no first one to set.
    AlreadySet,
    /// The first password is set. Not an error.
    PasswordSet,
    /// The disk with the accounts cannot be used, so nobody can sign in.
    DiskUnusable,
    /// The sign-in of this boot is the one on the serial console.
    ConsoleLogin,
    /// The session service ended and is being started again.
    Restarting,
    /// The session service ended and is not coming back in this boot.
    ServiceLost,
}

impl Notice {
    /// Maps an authd refusal; `now_ms` anchors the lock countdown.
    pub fn from_auth(e: AuthError, now_ms: u64) -> Notice {
        match e {
            AuthError::Denied => Notice::Denied,
            AuthError::Locked { retry_after_ms } => Notice::Locked {
                until_ms: now_ms.saturating_add(retry_after_ms),
            },
            AuthError::Busy => Notice::TableFull,
            AuthError::PasswordTooLong => Notice::PasswordTooLong,
            AuthError::ScratchTooSmall => Notice::Misconfigured,
            AuthError::Cred(_) => Notice::BadAccount,
        }
    }

    /// The message shown under the form.
    pub fn text(&self, now_ms: u64) -> String {
        match *self {
            Notice::EmptyName => "Enter a user name".into(),
            Notice::PasswordNeeded => "Enter your password to log out".into(),
            Notice::Denied => "Incorrect user name or password".into(),
            Notice::Locked { until_ms } => {
                let left = until_ms.saturating_sub(now_ms).div_ceil(1000);
                if left == 0 {
                    "The lock has ended: try again".into()
                } else {
                    format!("Too many attempts. Try again in {left} s")
                }
            }
            Notice::TableFull => "Too many locked accounts. Try again later".into(),
            Notice::PasswordTooLong => "That password is too long".into(),
            Notice::Misconfigured => "Sign-in is misconfigured (authd scratch memory)".into(),
            Notice::BadAccount => "This account cannot sign in (too many groups)".into(),
            Notice::NoAccounts => "No accounts are available".into(),
            Notice::Unavailable => "The login service is not available".into(),
            Notice::TooShort => format!("Use at least {MIN_PASSWORD} characters"),
            Notice::Mismatch => "The passwords do not match. Choose one again".into(),
            Notice::NoEntropy => "No random number source: cannot store a password".into(),
            Notice::NotStored => "The password could not be stored".into(),
            Notice::AlreadySet => "A password is already set. Sign in with it".into(),
            Notice::PasswordSet => "Password set. Sign in as root".into(),
            Notice::DiskUnusable => "The disk cannot be used. Sign-in is disabled".into(),
            Notice::ConsoleLogin => "Sign in on the serial console".into(),
            Notice::Restarting => "The session service stopped. Starting it again".into(),
            Notice::ServiceLost => "The session service stopped. Restart the computer".into(),
        }
    }

    /// A lock is a warning, everything else an error.
    pub fn is_lock(&self) -> bool {
        matches!(self, Notice::Locked { .. })
    }
}

/// A submitted attempt waiting to be checked.
#[derive(Debug)]
pub struct Pending {
    pub name: String,
    pub password: Vec<u8>,
    /// Set once the "signing in" state has been painted: only then is the (slow) hash computed, so
    /// the screen never freezes without saying why.
    pub painted: bool,
}

/// The form.
#[derive(Debug)]
pub struct Login {
    /// Accounts offered as buttons (those that can sign in).
    pub users: Vec<String>,
    pub name: String,
    password: Vec<u8>,
    pub focus: Field,
    pub notice: Option<Notice>,
    pub pending: Option<Pending>,
    /// The attempt on the lock screen is for logging out, not for unlocking.
    pub(crate) logging_out: bool,
    /// The pending attempt is with the desktop's owner.
    pub(crate) awaiting: Option<Asked>,
    /// No account has a password yet: the form chooses the first one.
    setup: bool,
    /// The first password as typed once, waiting to be typed again.
    first: Option<Secret>,
    /// Nobody can sign in on this screen, for this reason: the form takes nothing.
    pub(crate) closed: Option<Notice>,
}

impl Login {
    pub fn new(users: Vec<String>) -> Login {
        let name = users.first().cloned().unwrap_or_default();
        Login {
            users,
            name,
            password: Vec::new(),
            focus: Field::Password,
            notice: None,
            pending: None,
            logging_out: false,
            awaiting: None,
            setup: false,
            first: None,
            closed: None,
        }
    }

    /// Whether the form is for choosing the system's first password.
    pub fn setup(&self) -> bool {
        self.setup
    }

    /// Whether the first password has been typed once and is wanted again.
    pub fn confirming(&self) -> bool {
        self.first.is_some()
    }

    /// Replaces the accounts offered. A name somebody is typing is left alone.
    pub(crate) fn set_accounts(&mut self, users: Vec<String>, setup: bool) {
        self.users = users;
        if setup {
            self.name = ACCOUNT.into();
        } else {
            self.first = None;
            if self.selected().is_none() && (self.name.is_empty() || self.setup) {
                self.name = self.users.first().cloned().unwrap_or_default();
            }
        }
        self.setup = setup;
    }

    /// Takes what was typed as one of the two entries of the first password. Returns the password
    /// once both entries are in and equal; otherwise the form says what it wants next.
    pub(crate) fn chosen(&mut self) -> Option<Vec<u8>> {
        let mut typed = self.take_password();
        self.notice = None;
        match self.first.take() {
            None if typed.len() < MIN_PASSWORD => self.notice = Some(Notice::TooShort),
            None => {
                self.first = Some(Secret::new(typed));
                return None;
            }
            Some(first) if first.expose() == typed => return Some(typed),
            Some(_) => self.notice = Some(Notice::Mismatch),
        }
        typed.fill(0);
        None
    }

    pub fn password_len(&self) -> usize {
        self.password.chars_len()
    }

    /// Types a character into the focused field; control characters are ignored.
    pub fn type_char(&mut self, ch: char) {
        if ch.is_control() {
            return;
        }
        match self.focus {
            Field::Name => {
                // account names are ASCII and bounded (authd::userdb::valid_name)
                if ch.is_ascii() && self.name.len() < MAX_NAME_LEN {
                    self.name.push(ch);
                }
            }
            Field::Password => {
                let mut b = [0u8; 4];
                let s = ch.encode_utf8(&mut b).as_bytes();
                if self.password.len() + s.len() <= MAX_PASSWORD {
                    self.password.extend_from_slice(s);
                }
            }
        }
        self.notice = None;
    }

    /// Deletes the last character of the focused field.
    pub fn backspace(&mut self) {
        match self.focus {
            Field::Name => {
                self.name.pop();
            }
            Field::Password => {
                // drop one whole UTF-8 character
                while let Some(b) = self.password.pop() {
                    if b & 0xC0 != 0x80 {
                        break;
                    }
                }
            }
        }
        self.notice = None;
    }

    pub fn toggle_focus(&mut self) {
        self.focus = match self.focus {
            Field::Name => Field::Password,
            Field::Password => Field::Name,
        };
    }

    /// Selects an offered account: its name goes in the name field and the password field is
    /// emptied and focused.
    pub fn select(&mut self, i: usize) {
        if let Some(u) = self.users.get(i) {
            self.name = u.clone();
            self.wipe_password();
            self.focus = Field::Password;
            self.notice = None;
        }
    }

    /// The index of the offered account named in the name field.
    pub fn selected(&self) -> Option<usize> {
        self.users.iter().position(|u| *u == self.name)
    }

    /// Steps the selection through the offered accounts (wraps).
    pub fn step_selection(&mut self, forward: bool) {
        let n = self.users.len();
        if n == 0 {
            return;
        }
        let i = match (self.selected(), forward) {
            (Some(i), true) => (i + 1) % n,
            (Some(i), false) => (i + n - 1) % n,
            (None, _) => 0,
        };
        self.select(i);
    }

    /// Overwrites and empties the password buffer.
    pub fn wipe_password(&mut self) {
        self.password.fill(0);
        self.password.clear();
    }

    /// Takes the password out for an attempt (the buffer is left empty).
    pub fn take_password(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.password)
    }

    /// The password dots to draw: how many characters it has.
    pub fn dots(&self) -> usize {
        self.password_len()
    }

    /// Resets everything for a fresh screen (after logout or lock).
    pub fn reset(&mut self) {
        self.wipe_password();
        if let Some(p) = &mut self.pending {
            p.password.fill(0);
        }
        self.pending = None;
        self.awaiting = None;
        self.first = None;
        self.logging_out = false;
        self.notice = self.closed;
        self.focus = Field::Password;
        self.name = if self.setup {
            ACCOUNT.into()
        } else {
            self.users.first().cloned().unwrap_or_default()
        };
    }
}

trait CharsLen {
    fn chars_len(&self) -> usize;
}

impl CharsLen for Vec<u8> {
    /// Characters of a UTF-8 buffer (counts the non-continuation bytes).
    fn chars_len(&self) -> usize {
        self.iter().filter(|b| **b & 0xC0 != 0x80).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> Login {
        Login::new(["alice".into(), "bob".into(), "root".into()].into())
    }

    #[test]
    fn typing_goes_to_the_focused_field_and_clears_the_notice() {
        let mut l = form();
        l.notice = Some(Notice::Denied);
        assert_eq!(l.focus, Field::Password);
        for c in "pw\u{e9}".chars() {
            l.type_char(c);
        }
        assert_eq!(l.dots(), 3);
        assert!(l.notice.is_none());
        l.toggle_focus();
        l.backspace();
        assert_eq!(l.name, "alic");
        l.type_char('e');
        l.type_char('\n'); // control characters are dropped
        assert_eq!(l.name, "alice");
    }

    #[test]
    fn backspace_removes_whole_characters_and_stops_at_empty() {
        let mut l = form();
        for c in "a\u{e9}\u{65e5}".chars() {
            l.type_char(c);
        }
        assert_eq!(l.dots(), 3);
        l.backspace();
        l.backspace();
        assert_eq!(l.dots(), 1);
        l.backspace();
        l.backspace();
        assert_eq!(l.dots(), 0);
    }

    #[test]
    fn fields_are_bounded() {
        let mut l = form();
        for _ in 0..500 {
            l.type_char('x');
        }
        assert_eq!(l.password_len(), MAX_PASSWORD);
        l.toggle_focus();
        l.name.clear();
        for _ in 0..500 {
            l.type_char('n');
        }
        assert_eq!(l.name.len(), MAX_NAME_LEN);
        // non-ASCII cannot be part of an account name
        l.name.clear();
        l.type_char('\u{e9}');
        assert_eq!(l.name, "");
    }

    #[test]
    fn selection_wraps_and_wipes_the_password() {
        let mut l = form();
        assert_eq!(l.name, "alice");
        l.type_char('x');
        l.step_selection(true);
        assert_eq!((l.name.as_str(), l.dots()), ("bob", 0));
        l.step_selection(true);
        l.step_selection(true);
        assert_eq!(l.name, "alice");
        l.step_selection(false);
        assert_eq!(l.name, "root");
        l.name = "mallory".into();
        assert_eq!(l.selected(), None);
        l.step_selection(true);
        assert_eq!(l.name, "alice");
        l.select(9); // out of range: ignored
        assert_eq!(l.name, "alice");
    }

    #[test]
    fn every_authd_refusal_has_its_own_message() {
        use perm::CredError;
        let now = 10_000;
        let all = [
            AuthError::Denied,
            AuthError::Locked {
                retry_after_ms: 2_500,
            },
            AuthError::Busy,
            AuthError::PasswordTooLong,
            AuthError::ScratchTooSmall,
            AuthError::Cred(CredError::TooManyGroups),
        ];
        let texts: Vec<String> = all
            .iter()
            .map(|e| Notice::from_auth(*e, now).text(now))
            .collect();
        for (i, a) in texts.iter().enumerate() {
            assert!(!a.is_empty());
            for b in &texts[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(texts[1], "Too many attempts. Try again in 3 s");
    }

    #[test]
    fn the_lock_countdown_rounds_up_and_ends() {
        let n = Notice::Locked { until_ms: 13_000 };
        assert_eq!(n.text(10_000), "Too many attempts. Try again in 3 s");
        assert_eq!(n.text(12_001), "Too many attempts. Try again in 1 s");
        assert_eq!(n.text(13_000), "The lock has ended: try again");
        assert_eq!(n.text(99_000), "The lock has ended: try again");
        assert!(n.is_lock() && !Notice::Denied.is_lock());
    }

    #[test]
    fn reset_clears_the_secret() {
        let mut l = form();
        l.type_char('s');
        l.pending = Some(Pending {
            name: "alice".into(),
            password: b"secret".to_vec(),
            painted: true,
        });
        l.reset();
        assert!(l.pending.is_none() && l.dots() == 0 && l.name == "alice");
        assert_eq!(l.take_password(), Vec::<u8>::new());
    }
}
