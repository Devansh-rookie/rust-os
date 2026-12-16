//! The login and lock screens when the desktop's owner checks the passwords (the kernel does, by
//! asking authd), including the choice of a system's first password.
use deskui::{Desk, Event, Key, Mode, Mods, Net, Notice, Stats};
use gfx::Canvas;

const NOMODS: Mods = Mods {
    shift: false,
    ctrl: false,
    alt: false,
};

fn stats() -> Stats {
    Stats {
        uptime_s: 10,
        unix_time: 1_796_565_789,
        net: Net::Up { ip: [10, 0, 2, 15] },
        frames_total: 100,
        heap_total_kib: 100,
        ..Stats::default()
    }
}

struct Screen {
    d: Desk,
    c: Canvas<Vec<u32>>,
    now: u64,
}

impl Screen {
    fn new(users: &[&str], setup: bool) -> Screen {
        let mut d = Desk::new(1152, 720, 1, "test");
        d.set_remote_auth();
        d.set_accounts(users.iter().map(|u| u.to_string()).collect(), setup);
        d.begin_login().unwrap();
        d.tick(10_000, stats);
        let mut c = Canvas::new(1152, 720, 0);
        d.render(&mut c);
        Screen { d, c, now: 10_000 }
    }

    /// Types `text`, presses Enter, paints and ticks; returns what the desktop reported.
    fn enter(&mut self, text: &str) -> Vec<Event> {
        for ch in text.chars() {
            self.d.key(Key::Char(ch), NOMODS);
        }
        self.d.key(Key::Enter, NOMODS);
        self.d.render(&mut self.c);
        self.now += 100;
        self.d.tick(self.now, stats);
        self.painted();
        self.d.take_events()
    }

    /// A partial repaint of the pending damage must equal a full repaint.
    fn painted(&mut self) {
        self.d.render(&mut self.c);
        let mut full = Canvas::new(1152, 720, 0);
        self.d.render_full(&mut full);
        assert!(self.c.px == full.px, "partial repaint differs from full");
    }
}

fn asked(events: &[Event]) -> (String, Vec<u8>, bool) {
    match events {
        [
            Event::Authenticate {
                name,
                password,
                unlock,
            },
        ] => (name.clone(), password.expose().to_vec(), *unlock),
        other => panic!("expected one sign-in request, got {other:?}"),
    }
}

fn alice() -> perm::Cred {
    perm::Cred::new(1000, 100, &[]).unwrap()
}

#[test]
fn an_attempt_is_reported_and_waits_for_the_answer() {
    let mut s = Screen::new(&["alice", "root"], false);
    let ev = s.enter("some words");
    assert_eq!(asked(&ev), ("alice".into(), b"some words".to_vec(), false));
    assert!(s.d.login_busy() && s.d.mode() == Mode::Login);
    // it is asked once, however long the answer takes
    s.d.tick(99_000, stats);
    assert!(s.d.take_events().is_empty());
    assert!(s.d.auth_result(Ok(alice())));
    assert_eq!(s.d.mode(), Mode::Desktop);
    assert_eq!(
        s.d.take_events(),
        [Event::LoggedIn {
            name: "alice".into(),
            cred: alice()
        }]
    );
}

#[test]
fn nothing_typed_signs_in_without_the_owners_answer() {
    let mut s = Screen::new(&["root"], false);
    s.enter("ferrite");
    assert_eq!(s.d.mode(), Mode::Login);
    assert!(s.d.user().is_none());
    assert!(s.d.auth_result(Err(Notice::Denied)));
    assert_eq!(s.d.mode(), Mode::Login);
    assert_eq!(s.d.login_notice(), Some(Notice::Denied));
    assert!(!s.d.login_busy());
}

#[test]
fn an_answer_nobody_waits_for_is_ignored() {
    let mut s = Screen::new(&["alice"], false);
    assert!(!s.d.auth_result(Ok(alice())));
    assert!(!s.d.setup_result(Ok(())));
    assert!(s.d.user().is_none() && s.d.take_events().is_empty());
}

#[test]
fn unlocking_is_asked_as_an_unlock_and_only_for_the_same_account() {
    let mut s = Screen::new(&["alice"], false);
    s.enter("pw");
    s.d.auth_result(Ok(alice()));
    s.d.take_events();
    s.d.lock();
    s.d.take_events();
    let ev = s.enter("pw");
    assert_eq!(asked(&ev), ("alice".into(), b"pw".to_vec(), true));
    assert!(s.d.auth_result(Ok(perm::Cred::new(0, 0, &[]).unwrap())));
    assert_eq!(s.d.mode(), Mode::Locked);
    assert_eq!(s.d.login_notice(), Some(Notice::Denied));
    s.enter("pw");
    assert!(s.d.auth_result(Ok(alice())));
    assert_eq!(s.d.mode(), Mode::Desktop);
    assert_eq!(s.d.take_events(), [Event::Unlocked]);
}

#[test]
fn an_answer_for_a_screen_that_was_reset_is_ignored() {
    let mut s = Screen::new(&["alice"], false);
    s.enter("pw");
    s.d.auth_result(Ok(alice()));
    s.d.take_events();
    s.d.lock();
    s.enter("pw");
    s.d.logout(); // the shell exited while the attempt was out
    s.d.take_events();
    assert!(!s.d.auth_result(Ok(alice())));
    assert_eq!(s.d.mode(), Mode::Login);
    assert!(s.d.user().is_none());
}

#[test]
fn a_password_is_not_printed() {
    let mut s = Screen::new(&["alice"], false);
    let ev = s.enter("hunter2");
    let printed = format!("{ev:?}");
    assert!(printed.contains("Secret(..)"));
    assert!(!printed.contains("104, 117"), "{printed}");
}

#[test]
fn the_first_password_is_typed_twice() {
    let mut s = Screen::new(&[], true);
    assert_eq!(s.d.login_name(), "root");
    assert!(s.enter("correct horse").is_empty());
    let ev = s.enter("correct horse");
    let [Event::SetPassword { password }] = &ev[..] else {
        panic!("expected the chosen password, got {ev:?}");
    };
    assert_eq!(password.expose(), b"correct horse");
    assert!(s.d.login_busy() && s.d.user().is_none());
    assert!(!s.d.auth_result(Ok(alice())), "a setup is not a sign-in");
    assert!(s.d.setup_result(Ok(())));
    s.painted();
    assert_eq!(s.d.login_notice(), Some(Notice::PasswordSet));
    assert_eq!(s.d.login_users(), ["root"]);
    assert!(
        s.d.user().is_none(),
        "choosing a password is not signing in"
    );
    let ev = s.enter("correct horse");
    assert_eq!(
        asked(&ev),
        ("root".into(), b"correct horse".to_vec(), false)
    );
}

#[test]
fn two_different_entries_start_the_choice_again() {
    let mut s = Screen::new(&[], true);
    assert!(s.enter("correct horse").is_empty());
    assert!(s.enter("correct house").is_empty());
    assert_eq!(s.d.login_notice(), Some(Notice::Mismatch));
    // the next entry is a first one again
    assert!(s.enter("battery staple").is_empty());
    assert_eq!(s.enter("battery staple").len(), 1);
}

#[test]
fn a_short_first_password_is_refused_at_once() {
    let mut s = Screen::new(&[], true);
    assert!(s.enter("short").is_empty());
    assert_eq!(s.d.login_notice(), Some(Notice::TooShort));
    assert!(!s.d.login_busy());
    assert!(s.enter("").is_empty());
    assert_eq!(s.d.login_notice(), Some(Notice::TooShort));
}

#[test]
fn a_password_that_could_not_be_stored_is_said() {
    let mut s = Screen::new(&[], true);
    s.enter("correct horse");
    s.enter("correct horse");
    assert!(s.d.setup_result(Err(Notice::NoEntropy)));
    s.painted();
    assert_eq!(s.d.login_notice(), Some(Notice::NoEntropy));
    assert!(!s.d.login_busy() && s.d.user().is_none());
}

#[test]
fn accounts_that_arrive_leave_a_half_typed_name_alone() {
    let mut s = Screen::new(&[], false);
    s.d.key(Key::Tab, NOMODS);
    for ch in "bo".chars() {
        s.d.key(Key::Char(ch), NOMODS);
    }
    s.d.set_accounts(vec!["alice".into(), "bob".into()], false);
    assert_eq!(s.d.login_name(), "bo");
}

#[test]
fn a_closed_login_screen_takes_nothing_and_keeps_its_reason() {
    let mut s = Screen::new(&["alice"], false);
    s.d.close_login(Notice::DiskUnusable);
    s.painted();
    assert!(s.d.login_users().is_empty());
    assert!(s.enter("correct horse").is_empty());
    assert!(s.enter("correct horse").is_empty());
    s.d.key(Key::Escape, NOMODS);
    s.d.key(Key::Tab, NOMODS);
    s.d.key(Key::Char('r'), NOMODS);
    assert_eq!(s.d.login_name(), "");
    assert_eq!(s.d.login_password_len(), 0);
    assert!(!s.d.login_busy() && s.d.user().is_none());
    assert_eq!(s.d.login_notice(), Some(Notice::DiskUnusable));
}

#[test]
fn a_reopened_login_screen_signs_in_again() {
    let mut s = Screen::new(&["alice"], false);
    s.d.close_login(Notice::Restarting);
    assert!(s.enter("pw").is_empty());
    s.d.reopen_login();
    s.d.set_accounts(vec!["alice".into()], false);
    assert_eq!(s.d.login_notice(), None);
    s.enter("pw");
    assert!(s.d.login_busy());
    s.d.auth_result(Ok(alice()));
    assert!(s.d.user().is_some());
}

#[test]
fn closing_the_login_screen_ends_an_open_session() {
    let mut s = Screen::new(&["alice"], false);
    s.enter("pw");
    s.d.auth_result(Ok(alice()));
    s.d.take_events();
    s.d.close_login(Notice::Unavailable);
    assert_eq!(s.d.mode(), Mode::Login);
    assert!(s.d.user().is_none());
    assert_eq!(s.d.login_notice(), Some(Notice::Unavailable));
}
