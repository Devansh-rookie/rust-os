//! The accounts of a system without built-in passwords, and how it gets its first one.
//!
//! An image built without the `dev-accounts` feature installs one login account, root, with no
//! password at all (`!` in /etc/shadow, which nothing matches). While no account has a password
//! the console and the desktop ask the person at the machine to choose one for root; authd stores
//! it and from then on it is an ordinary login. There is no other way in.
use crate::argon2::{self, Block, Params};
use crate::defaults::{AUTHD_GID, AUTHD_UID, Files};
use crate::phc::{NEW_SALT_LEN, PasswordHash};
use crate::userdb::UserDb;
use alloc::{format, string::String};

/// The account the first password is for.
pub const ACCOUNT: &str = "root";
/// Shortest first password accepted, in bytes.
pub const MIN_PASSWORD: usize = 8;
/// How the salts of the public development hashes begin (see `defaults`).
const DEVELOPMENT_SALT: &[u8] = b"ferrite-dev-";

/// The account files of a fresh system.
pub fn files() -> Files {
    Files {
        passwd: format!(
            "root:x:0:0:Super User:/root:/bin/sh\nauthd:x:{AUTHD_UID}:{AUTHD_GID}:Login service:/:/bin/false\n"
        ),
        group: format!("root:x:0:\nauthd:x:{AUTHD_GID}:\n"),
        shadow: String::from("root:!\nauthd:!\n"),
    }
}

/// Takes the password away from every account whose hash is one of the public development ones.
/// An image without the development accounts calls this on what it reads from the disk, so a disk
/// that a development build installed does not bring those passwords with it.
pub fn lock_development_hashes(db: &mut UserDb) {
    let public: alloc::vec::Vec<String> = db
        .users()
        .iter()
        .filter(|u| {
            u.hash
                .as_ref()
                .is_some_and(|h| h.salt().starts_with(DEVELOPMENT_SALT))
        })
        .map(|u| u.name.clone())
        .collect();
    for name in public {
        db.set_hash(&name, None)
            .expect("the name came from the database");
    }
}

/// True while nobody can sign in and there is an account to give the first password to, which is
/// when one may be set. A database without that account (an empty one, say) asks for nothing.
pub fn password_needed(db: &UserDb) -> bool {
    db.user(ACCOUNT).is_some() && db.users().iter().all(|u| u.hash.is_none())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Some account has a password already.
    AlreadySet,
    TooShort,
    /// The database has no root account to give the password to.
    NoAccount,
    Hash(argon2::Error),
}

/// Checks that `password` may become the system's first password, before any work is done for it.
pub fn check(db: &UserDb, password: &[u8]) -> Result<(), Refused> {
    if db.user(ACCOUNT).is_none() {
        return Err(Refused::NoAccount);
    }
    if !password_needed(db) {
        return Err(Refused::AlreadySet);
    }
    if password.len() < MIN_PASSWORD {
        return Err(Refused::TooShort);
    }
    Ok(())
}

/// The database with `password` as root's password, hashed with `salt` (which must be random).
pub fn with_password(
    db: &UserDb,
    password: &[u8],
    params: Params,
    salt: &[u8; NEW_SALT_LEN],
    scratch: &mut [Block],
) -> Result<UserDb, Refused> {
    check(db, password)?;
    let hash = PasswordHash::create(params, password, salt, scratch).map_err(Refused::Hash)?;
    let mut new = db.clone();
    new.set_hash(ACCOUNT, Some(hash))
        .map_err(|_| Refused::NoAccount)?;
    Ok(new)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::argon2::ZERO_BLOCK;
    use crate::auth::{AuthError, Authenticator};
    use crate::defaults;
    use crate::lockout::Policy;
    use std::vec;

    const TINY: Params = Params {
        m_kib: 16,
        t: 1,
        p: 1,
    };

    fn fresh() -> UserDb {
        let f = files();
        UserDb::parse(&f.passwd, &f.group, &f.shadow).unwrap()
    }

    fn signs_in(db: UserDb, name: &str, password: &str) -> Result<u32, AuthError> {
        let mut a = Authenticator::new(db, Policy::DEFAULT, defaults::DEV_PARAMS).unwrap();
        let mut s = vec![ZERO_BLOCK; a.scratch_blocks()];
        a.authenticate(name, password.as_bytes(), 0, &mut s)
            .map(|c| c.uid())
    }

    #[test]
    fn a_fresh_system_accepts_no_password_at_all() {
        let db = fresh();
        assert!(password_needed(&db));
        for (name, password) in [
            ("root", "ferrite"),
            ("root", ""),
            ("root", "!"),
            ("alice", "wonderland"),
            ("bob", "builder"),
            ("authd", ""),
        ] {
            assert_eq!(signs_in(db.clone(), name, password), Err(AuthError::Denied));
        }
    }

    #[test]
    fn the_first_password_signs_root_in_and_is_set_once() {
        let mut mem = vec![ZERO_BLOCK; TINY.blocks()];
        let db = with_password(&fresh(), b"correct horse", TINY, &[7; 16], &mut mem).unwrap();
        assert!(!password_needed(&db));
        // what authd stores parses again and is the same
        let stored = UserDb::parse(&db.to_passwd(), &db.to_group(), &db.to_shadow()).unwrap();
        assert_eq!(stored, db);
        assert_eq!(signs_in(db.clone(), "root", "correct horse"), Ok(0));
        assert_eq!(
            signs_in(db.clone(), "root", "correct hors"),
            Err(AuthError::Denied)
        );
        assert_eq!(
            with_password(&db, b"another one", TINY, &[8; 16], &mut mem),
            Err(Refused::AlreadySet)
        );
    }

    #[test]
    fn a_short_first_password_is_refused() {
        let db = fresh();
        assert_eq!(check(&db, b""), Err(Refused::TooShort));
        assert_eq!(check(&db, b"1234567"), Err(Refused::TooShort));
        assert_eq!(check(&db, b"12345678"), Ok(()));
    }

    #[test]
    fn a_database_without_root_gets_no_password() {
        let db = UserDb::parse("u:x:1:1::/h:/s\n", "u:x:1:\n", "u:!\n").unwrap();
        assert_eq!(check(&db, b"long enough"), Err(Refused::NoAccount));
    }

    #[test]
    fn a_database_without_root_asks_for_no_first_password() {
        let empty = UserDb::parse("", "", "").unwrap();
        assert!(!password_needed(&empty));
        let other = UserDb::parse("u:x:1:1::/h:/s\n", "u:x:1:\n", "u:!\n").unwrap();
        assert!(!password_needed(&other));
    }

    #[test]
    fn a_disk_from_a_development_build_loses_its_public_passwords() {
        let mut db = defaults::dev_db().unwrap();
        assert!(!password_needed(&db));
        lock_development_hashes(&mut db);
        assert!(password_needed(&db));
        assert_eq!(signs_in(db, "root", "ferrite"), Err(AuthError::Denied));
    }

    #[test]
    fn a_password_somebody_chose_is_left_alone() {
        let mut mem = vec![ZERO_BLOCK; TINY.blocks()];
        let mut db = with_password(&fresh(), b"correct horse", TINY, &[7; 16], &mut mem).unwrap();
        let before = db.clone();
        lock_development_hashes(&mut db);
        assert_eq!(db, before);
    }
}
