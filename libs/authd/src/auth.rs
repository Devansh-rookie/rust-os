//! Password login: lockout, hash verification and credential creation in one place.
//!
//! Every failure a caller can observe about a name or password is the same error (Denied), and
//! the work done is the same: a name that does not exist, an account with no password and a wrong
//! password all cost one Argon2id run with the same parameters, so neither the answer nor the
//! timing reveals which usernames exist. The one thing that differs is Locked, and it is produced
//! for any syntactically valid name (existing or not) by identical bookkeeping.

use crate::argon2::{self, Block, Params};
use crate::lockout::{Locked, Policy, Table};
use crate::phc::NEW_SALT_LEN;
use crate::userdb::{self, UserDb};
use perm::{Cred, CredError};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthError {
    /// wrong name or password (indistinguishable), or an account without password login
    Denied,
    /// too many recent failures; retry later
    Locked { retry_after_ms: u64 },
    /// the lockout table is full of locked names: no new name can be tracked until a lock expires
    Busy,
    /// a password of 4 GiB or more (cannot match any stored hash; not counted as a failed login)
    PasswordTooLong,
    /// scratch memory smaller than the hash parameters need: a service configuration bug
    ScratchTooSmall,
    /// correct password but the account's groups do not fit a credential
    Cred(CredError),
}

pub struct Authenticator {
    db: UserDb,
    table: Table,
    policy: Policy,
    /// Parameters of the stand-in hash computed when there is nothing real to check; should equal
    /// the parameters new passwords are hashed with.
    dummy_params: Params,
}

/// The salt of the stand-in hash: fixed, since its result is thrown away.
const DUMMY_SALT: [u8; NEW_SALT_LEN] = [0x5a; NEW_SALT_LEN];

impl Authenticator {
    pub fn new(
        db: UserDb,
        policy: Policy,
        dummy_params: Params,
    ) -> Result<Authenticator, argon2::Error> {
        dummy_params.validate()?;
        Ok(Authenticator {
            db,
            table: Table::new(),
            policy,
            dummy_params,
        })
    }

    pub fn db(&self) -> &UserDb {
        &self.db
    }
    pub fn db_mut(&mut self) -> &mut UserDb {
        &mut self.db
    }

    /// Blocks needed by authenticate() for the current database: the largest of every stored
    /// hash's parameters and the stand-in's.
    pub fn scratch_blocks(&self) -> usize {
        self.db
            .users()
            .iter()
            .filter_map(|u| u.hash.as_ref().map(|h| h.params().blocks()))
            .chain([self.dummy_params.blocks()])
            .max()
            .unwrap_or(0)
    }

    pub fn authenticate(
        &mut self,
        name: &str,
        password: &[u8],
        now_ms: u64,
        scratch: &mut [Block],
    ) -> Result<Cred, AuthError> {
        // Names that cannot exist are neither tracked (unbounded memory) nor looked up, but still
        // cost the same hash and give the same answer as any other failure.
        let trackable = userdb::valid_name(name);
        if trackable && let Err(Locked { retry_after_ms }) = self.table.check(name, now_ms) {
            return Err(AuthError::Locked { retry_after_ms });
        }
        let real = if trackable {
            self.db.user(name).and_then(|u| u.hash.as_ref())
        } else {
            None
        };
        let ok = match real {
            Some(h) => h.verify(password, scratch),
            None => {
                let mut sink = [0u8; 32];
                argon2::argon2id(
                    &self.dummy_params,
                    password,
                    &DUMMY_SALT,
                    &[],
                    &[],
                    scratch,
                    &mut sink,
                )
                .map(|()| false)
            }
        }
        .map_err(|e| match e {
            argon2::Error::ScratchTooSmall => AuthError::ScratchTooSmall,
            argon2::Error::InputTooLong => AuthError::PasswordTooLong,
            // parameters, salt and output length were validated at parse/construction
            other => unreachable!("argon2 failed on validated parameters: {other:?}"),
        })?;
        if !ok {
            if trackable
                && self
                    .table
                    .record_failure(name, now_ms, &self.policy)
                    .is_err()
            {
                return Err(AuthError::Busy);
            }
            return Err(AuthError::Denied);
        }
        self.table.record_success(name);
        match self.db.credentials(name) {
            Some(Ok(c)) => Ok(c),
            Some(Err(e)) => Err(AuthError::Cred(e)),
            None => unreachable!("a verified hash belongs to an existing user"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argon2::ZERO_BLOCK;
    use crate::phc::PasswordHash;

    const P: Params = Params {
        m_kib: 16,
        t: 1,
        p: 1,
    };

    fn h(pw: &[u8]) -> String {
        let mut mem = vec![ZERO_BLOCK; P.blocks()];
        PasswordHash::create(P, pw, &[7; 16], &mut mem)
            .unwrap()
            .encode()
    }

    fn auth() -> Authenticator {
        let passwd = "root:x:0:0::/root:/bin/sh\nalice:x:1000:100::/home/alice:/bin/sh\nsvc:x:50:50::/:/bin/false\n";
        let group = "root:x:0:\nusers:x:100:alice\nsvc:x:50:\nwheel:x:10:alice\n";
        let shadow = format!(
            "root:{}\nalice:{}\nsvc:!\n",
            h(b"toor"),
            h(b"correct horse")
        );
        let db = UserDb::parse(passwd, group, &shadow).unwrap();
        Authenticator::new(
            db,
            Policy {
                max_tracked: 8,
                ..Policy::DEFAULT
            },
            P,
        )
        .unwrap()
    }

    fn scratch(a: &Authenticator) -> Vec<Block> {
        vec![ZERO_BLOCK; a.scratch_blocks()]
    }

    #[test]
    fn success_returns_credentials() {
        let mut a = auth();
        let mut s = scratch(&a);
        let c = a
            .authenticate("alice", b"correct horse", 0, &mut s)
            .unwrap();
        assert_eq!(
            (c.uid(), c.gid(), c.supplementary()),
            (1000, 100, &[10][..])
        );
        assert!(
            a.authenticate("root", b"toor", 0, &mut s)
                .unwrap()
                .is_root()
        );
    }

    #[test]
    fn unknown_user_wrong_password_and_locked_account_look_identical() {
        let mut a = auth();
        let mut s = scratch(&a);
        for (n, pw) in [
            ("alice", &b"nope"[..]),
            ("ghost", b"nope"),
            ("svc", b"nope"),
            ("svc", b""),
            ("", b"x"),
            ("a:b", b"x"),
            ("ALICE", b"correct horse"),
        ] {
            assert_eq!(
                a.authenticate(n, pw, 0, &mut s),
                Err(AuthError::Denied),
                "{n:?}"
            );
        }
    }

    #[test]
    fn lockout_applies_equally_to_real_and_made_up_names() {
        for name in ["alice", "ghost", "svc"] {
            let mut a = auth();
            let mut s = scratch(&a);
            for i in 0..3 {
                assert_eq!(
                    a.authenticate(name, b"bad", i, &mut s),
                    Err(AuthError::Denied)
                );
            }
            // the 4th failure arms the first lock; the 5th attempt is refused outright
            assert_eq!(
                a.authenticate(name, b"bad", 3, &mut s),
                Err(AuthError::Denied)
            );
            assert_eq!(
                a.authenticate(name, b"bad", 3, &mut s),
                Err(AuthError::Locked {
                    retry_after_ms: 1000
                }),
                "{name}"
            );
            assert_eq!(
                a.authenticate(name, b"bad", 1003, &mut s),
                Err(AuthError::Denied),
                "lock expired, failure counts again and doubles the delay"
            );
            assert_eq!(
                a.authenticate(name, b"bad", 1003, &mut s),
                Err(AuthError::Locked {
                    retry_after_ms: 2000
                })
            );
        }
    }

    #[test]
    fn correct_password_is_refused_while_locked_then_accepted() {
        let mut a = auth();
        let mut s = scratch(&a);
        for _ in 0..4 {
            let _ = a.authenticate("alice", b"bad", 0, &mut s);
        }
        assert_eq!(
            a.authenticate("alice", b"correct horse", 500, &mut s),
            Err(AuthError::Locked {
                retry_after_ms: 500
            })
        );
        assert!(
            a.authenticate("alice", b"correct horse", 1000, &mut s)
                .is_ok()
        );
        // success cleared the count: three more free failures
        for _ in 0..3 {
            assert_eq!(
                a.authenticate("alice", b"bad", 1000, &mut s),
                Err(AuthError::Denied)
            );
        }
    }

    #[test]
    fn locking_one_name_does_not_affect_another() {
        let mut a = auth();
        let mut s = scratch(&a);
        for _ in 0..6 {
            let _ = a.authenticate("alice", b"bad", 0, &mut s);
        }
        assert!(a.authenticate("root", b"toor", 0, &mut s).is_ok());
    }

    #[test]
    fn untrackable_names_do_not_grow_the_table() {
        let mut a = auth();
        let mut s = scratch(&a);
        for i in 0..50 {
            let n = format!("Bad Name {i}");
            assert_eq!(a.authenticate(&n, b"x", 0, &mut s), Err(AuthError::Denied));
        }
        assert!(a.table.is_empty());
    }

    #[test]
    fn flooding_with_locked_names_reports_busy_not_a_silent_pass() {
        let mut a = auth();
        let mut s = scratch(&a);
        for i in 0..8 {
            let n = format!("u{i}");
            for _ in 0..4 {
                let _ = a.authenticate(&n, b"x", 0, &mut s);
            }
        }
        assert_eq!(
            a.authenticate("fresh", b"x", 0, &mut s),
            Err(AuthError::Busy)
        );
        // a name that is already tracked and locked still says Locked, and a valid login for an
        // untracked, correct account still works (success needs no table slot)
        assert!(matches!(
            a.authenticate("u0", b"x", 0, &mut s),
            Err(AuthError::Locked { .. })
        ));
        assert!(a.authenticate("alice", b"correct horse", 0, &mut s).is_ok());
    }

    #[test]
    fn a_full_table_does_not_give_unlimited_guesses() {
        let mut a = auth();
        let mut s = scratch(&a);
        for i in 0..8 {
            let n = format!("u{i}");
            for _ in 0..4 {
                let _ = a.authenticate(&n, b"x", 0, &mut s);
            }
        }
        for _ in 0..4 {
            assert_eq!(
                a.authenticate("root", b"guess", 0, &mut s),
                Err(AuthError::Busy)
            );
        }
        // not checked at all any more, the right password included
        for pw in [&b"guess"[..], b"toor"] {
            assert!(matches!(
                a.authenticate("root", pw, 0, &mut s),
                Err(AuthError::Locked { .. })
            ));
        }
        // once the locks have run out so has this one
        assert!(a.authenticate("root", b"toor", 1000, &mut s).is_ok());
    }

    #[test]
    fn flooding_answers_the_same_for_a_real_and_a_made_up_name() {
        let run = |name: &str| {
            let mut a = auth();
            let mut s = scratch(&a);
            let mut replies = Vec::new();
            let mut now = 0;
            for _ in 0..3 {
                replies.push(a.authenticate(name, b"bad", now, &mut s));
            }
            for i in 0..40 {
                let n = format!("flood{i}");
                replies.push(a.authenticate(&n, b"bad", now, &mut s));
            }
            for _ in 0..3 {
                replies.push(a.authenticate(name, b"bad", now, &mut s));
            }
            now += 1_000_000;
            for i in 0..12 {
                let n = format!("locked{i}");
                for _ in 0..5 {
                    replies.push(a.authenticate(&n, b"bad", now, &mut s));
                }
            }
            for _ in 0..6 {
                replies.push(a.authenticate(name, b"bad", now, &mut s));
            }
            replies
        };
        let real = run("alice");
        assert_eq!(real, run("ghost"));
        assert!(
            matches!(real[44], Err(AuthError::Locked { .. })),
            "the failures from before the flood still count"
        );
    }

    #[test]
    fn small_scratch_is_reported_not_counted_as_a_failed_login() {
        let mut a = auth();
        let mut tiny = vec![ZERO_BLOCK; 2];
        for n in ["alice", "ghost"] {
            for _ in 0..10 {
                assert_eq!(
                    a.authenticate(n, b"x", 0, &mut tiny),
                    Err(AuthError::ScratchTooSmall)
                );
            }
        }
        let mut s = scratch(&a);
        assert!(a.authenticate("alice", b"correct horse", 0, &mut s).is_ok());
    }

    #[test]
    fn too_many_groups_after_correct_password_is_explicit() {
        let mut g = String::from("users:x:100:u\n");
        for i in 0..=perm::MAX_GROUPS {
            g += &format!("g{i}:x:{}:u\n", 200 + i);
        }
        let db = UserDb::parse("u:x:1:100::/h:/s\n", &g, &format!("u:{}\n", h(b"pw"))).unwrap();
        let mut a = Authenticator::new(db, Policy::DEFAULT, P).unwrap();
        let mut s = scratch(&a);
        assert_eq!(
            a.authenticate("u", b"pw", 0, &mut s),
            Err(AuthError::Cred(CredError::TooManyGroups))
        );
    }

    #[test]
    fn password_change_takes_effect() {
        let mut a = auth();
        let mut s = scratch(&a);
        let new = PasswordHash::parse(&h(b"new pw")).unwrap();
        a.db_mut().set_hash("alice", Some(new)).unwrap();
        assert_eq!(
            a.authenticate("alice", b"correct horse", 0, &mut s),
            Err(AuthError::Denied)
        );
        assert!(a.authenticate("alice", b"new pw", 0, &mut s).is_ok());
    }

    #[test]
    fn rejects_invalid_dummy_params() {
        let db = UserDb::default();
        assert!(
            Authenticator::new(
                db,
                Policy::DEFAULT,
                Params {
                    m_kib: 1,
                    t: 1,
                    p: 1
                }
            )
            .is_err()
        );
    }
}
