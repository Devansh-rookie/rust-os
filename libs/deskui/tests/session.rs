//! Behaviour of the session: login, lock, logout, minimise, Alt-Tab, tray and popups.
mod common;
use common::tiny_auth;
use deskui::layout::UserItem;
use deskui::{Desk, Event, Key, Kind, Mode, Mods, Net, NoAccounts, Notice, Popup, Stats, Wall};
use gfx::Canvas;

const NOMODS: Mods = Mods {
    shift: false,
    ctrl: false,
    alt: false,
};
const ALT: Mods = Mods {
    shift: false,
    ctrl: false,
    alt: true,
};
const T0: u64 = 10_000;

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

fn canvas(d: &Desk) -> Canvas<Vec<u32>> {
    Canvas::new(d.w * d.scale, d.h * d.scale, 0)
}

fn login_desk() -> (Desk, Canvas<Vec<u32>>) {
    let mut d = Desk::new(1152, 720, 1, "test");
    d.set_authenticator(tiny_auth());
    d.begin_login().unwrap();
    d.tick(T0, stats);
    let mut c = canvas(&d);
    d.render(&mut c);
    (d, c)
}

fn type_str(d: &mut Desk, s: &str) {
    for ch in s.chars() {
        assert!(d.key(Key::Char(ch), NOMODS));
    }
}

/// Enter, a render that paints the busy state, then the tick that checks the password.
fn attempt(d: &mut Desk, c: &mut Canvas<Vec<u32>>, now: &mut u64) {
    d.key(Key::Enter, NOMODS);
    d.render(c);
    *now += 100;
    d.tick(*now, stats);
    d.render(c);
}

fn pick(d: &mut Desk, who: &str) {
    while d.user().is_none() && deskui_name(d) != who {
        d.key(Key::Down, NOMODS);
    }
}

fn deskui_name(d: &Desk) -> String {
    // the selected account is the one whose chip is highlighted: read it back from the layout
    // order by stepping until the form's name field matches (the field is public through Login)
    d.login_name().to_string()
}

fn sign_in(d: &mut Desk, c: &mut Canvas<Vec<u32>>, who: &str, pw: &str, now: &mut u64) {
    pick(d, who);
    type_str(d, pw);
    attempt(d, c, now);
}

fn click(d: &mut Desk, x: i32, y: i32) {
    d.pointer_to(x, y);
    d.button(true);
    d.button(false);
}

fn centre(r: (i32, i32, i32, i32)) -> (i32, i32) {
    (r.0 + r.2 / 2, r.1 + r.3 / 2)
}

/// A partial repaint of the pending damage must equal a full repaint.
fn check(d: &mut Desk, inc: &mut Canvas<Vec<u32>>, what: &str) {
    d.render(inc);
    let mut full = canvas(d);
    d.render_full(&mut full);
    if let Some(i) = (0..inc.px.len()).find(|&i| inc.px[i] != full.px[i]) {
        panic!(
            "{what}: partial repaint differs from full at ({}, {})",
            i % inc.w as usize,
            i / inc.w as usize
        );
    }
}

fn desktop(user: &str) -> (Desk, Canvas<Vec<u32>>) {
    let mut d = Desk::new(1152, 720, 1, "test");
    d.adopt_session_unchecked(user, perm::Cred::new(1000, 100, &[10]).unwrap());
    d.tick(T0, stats);
    let mut c = canvas(&d);
    d.render(&mut c);
    (d, c)
}

fn win(d: &Desk, k: Kind) -> deskui::Win {
    d.windows().iter().find(|w| w.kind == k).unwrap().clone()
}

// ---------------------------------------------------------------- login

#[test]
fn begin_login_needs_accounts() {
    let mut d = Desk::new(800, 600, 1, "t");
    assert_eq!(d.begin_login(), Err(NoAccounts));
    assert_eq!(d.mode(), Mode::Desktop);
}

#[test]
fn the_login_screen_lists_the_accounts_that_can_sign_in() {
    let (d, _) = login_desk();
    assert_eq!(d.mode(), Mode::Login);
    // root, alice and bob can sign in; the authd service account has no password
    assert_eq!(d.login_users(), ["root", "alice", "bob"]);
    assert!(d.user().is_none() && d.top_kind().is_none());
}

#[test]
fn a_correct_password_signs_in_with_the_right_credential() {
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    assert_eq!(d.mode(), Mode::Desktop);
    let u = d.user().unwrap();
    assert_eq!(
        (u.name.as_str(), u.cred.uid(), u.cred.gid()),
        ("alice", 1000, 100)
    );
    assert!(!u.cred.is_root());
    let ev = d.take_events();
    assert!(
        matches!(&ev[..], [Event::LoggedIn { name, cred }] if name == "alice" && cred.uid() == 1000)
    );
    assert_eq!(d.login_password_len(), 0, "the password is wiped");
    assert_eq!(d.top_kind(), Some(Kind::Terminal));
    // root signs in with its own password and is root
    let (mut d, mut c) = login_desk();
    sign_in(&mut d, &mut c, "root", "ferrite", &mut now);
    assert!(d.user().unwrap().cred.is_root());
}

#[test]
fn nothing_happens_until_the_busy_state_has_been_painted() {
    let (mut d, mut c) = login_desk();
    d.key(Key::Down, NOMODS);
    type_str(&mut d, "wonderland");
    d.key(Key::Enter, NOMODS);
    assert!(d.login_busy());
    // a tick before any render does not run the (slow) check
    d.tick(T0 + 100, stats);
    assert_eq!(d.mode(), Mode::Login);
    assert!(d.login_busy());
    // keys and clicks are ignored while it runs
    type_str(&mut d, "zzz");
    assert_eq!(d.login_password_len(), 0);
    d.render(&mut c);
    d.tick(T0 + 200, stats);
    assert_eq!(d.mode(), Mode::Desktop);
}

#[test]
fn wrong_passwords_and_unknown_names_are_denied_alike() {
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    sign_in(&mut d, &mut c, "alice", "nope", &mut now);
    assert_eq!(d.login_notice(), Some(Notice::Denied));
    assert_eq!(d.mode(), Mode::Login);
    assert_eq!(d.login_password_len(), 0);
    // an unknown name typed into the field
    d.key(Key::Tab, NOMODS);
    for _ in 0..10 {
        d.key(Key::Backspace, NOMODS);
    }
    type_str(&mut d, "mallory");
    d.key(Key::Tab, NOMODS);
    type_str(&mut d, "wonderland");
    attempt(&mut d, &mut c, &mut now);
    assert_eq!(d.login_notice(), Some(Notice::Denied));
    // the passwordless service account cannot sign in either
    d.key(Key::Tab, NOMODS);
    for _ in 0..10 {
        d.key(Key::Backspace, NOMODS);
    }
    type_str(&mut d, "authd");
    d.key(Key::Tab, NOMODS);
    attempt(&mut d, &mut c, &mut now);
    assert_eq!(d.login_notice(), Some(Notice::Denied));
    assert!(d.take_events().is_empty());
}

#[test]
fn an_empty_name_is_reported_without_an_attempt() {
    let (mut d, mut c) = login_desk();
    d.key(Key::Tab, NOMODS); // name field
    for _ in 0..10 {
        d.key(Key::Backspace, NOMODS);
    }
    d.key(Key::Enter, NOMODS);
    assert_eq!(d.login_notice(), Some(Notice::EmptyName));
    assert!(!d.login_busy());
    d.render(&mut c);
}

#[test]
fn the_fourth_wrong_attempt_locks_the_name_and_the_countdown_runs() {
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    d.key(Key::Down, NOMODS);
    for i in 0..4 {
        type_str(&mut d, "wrong");
        attempt(&mut d, &mut c, &mut now);
        assert_eq!(d.login_notice(), Some(Notice::Denied), "attempt {i}");
    }
    // the next attempt, even with the right password, is refused as locked
    type_str(&mut d, "wonderland");
    attempt(&mut d, &mut c, &mut now);
    let n = d.login_notice().unwrap();
    assert!(n.is_lock(), "{n:?}");
    assert!(n.text(now).starts_with("Too many attempts. Try again in"));
    assert_eq!(d.mode(), Mode::Login);
    // after the lock (3 s) the right password works
    now += 4_000;
    type_str(&mut d, "wonderland");
    attempt(&mut d, &mut c, &mut now);
    assert_eq!(d.mode(), Mode::Desktop);
}

#[test]
fn the_lock_message_is_repainted_as_it_counts_down() {
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    d.key(Key::Down, NOMODS);
    for _ in 0..5 {
        type_str(&mut d, "wrong");
        attempt(&mut d, &mut c, &mut now);
    }
    d.render(&mut c);
    d.tick(now + 1_000, stats);
    assert!(d.has_damage(), "the countdown must repaint");
    check(&mut d, &mut c, "countdown");
}

#[test]
fn escape_clears_the_password_and_the_message() {
    let (mut d, _) = login_desk();
    type_str(&mut d, "abc");
    d.key(Key::Escape, NOMODS);
    assert_eq!(d.login_password_len(), 0);
}

#[test]
fn clicking_an_account_selects_it_and_buttons_do_their_job() {
    let (mut d, mut c) = login_desk();
    let l = d.login_layout();
    let (x, y) = centre(l.chips[2].1);
    click(&mut d, x, y);
    assert_eq!(d.login_name(), "bob");
    check(&mut d, &mut c, "chip click");
    // typing into the password field then clicking the button signs in
    type_str(&mut d, "builder");
    let (x, y) = centre(l.button);
    click(&mut d, x, y);
    d.render(&mut c);
    d.tick(T0 + 100, stats);
    assert_eq!(d.user().map(|u| u.name.as_str()), Some("bob"));
    assert_eq!(d.user().unwrap().cred.supplementary(), &[] as &[u32]);
}

#[test]
fn shut_down_and_restart_buttons_emit_events() {
    let (mut d, _) = login_desk();
    let l = d.login_layout();
    let (x, y) = centre(l.shutdown);
    click(&mut d, x, y);
    let (x, y) = centre(l.restart);
    click(&mut d, x, y);
    assert_eq!(d.take_events(), vec![Event::Shutdown, Event::Restart]);
}

#[test]
fn login_layout_fits_small_screens() {
    for (w, h) in [(640, 400), (800, 480), (1152, 720), (1920, 1080)] {
        let mut d = Desk::new(w, h, 1, "t");
        d.set_authenticator(tiny_auth());
        d.begin_login().unwrap();
        let l = d.login_layout();
        for r in [
            l.card, l.name, l.pass, l.button, l.notice, l.shutdown, l.restart,
        ] {
            assert!(
                r.0 >= 0 && r.1 >= 0 && r.0 + r.2 <= w && r.1 + r.3 <= h,
                "{w}x{h}: {r:?}"
            );
        }
        for (_, r) in &l.chips {
            assert!(
                r.0 >= l.card.0 && r.0 + r.2 <= l.card.0 + l.card.2,
                "{w}x{h} chip {r:?}"
            );
        }
        let mut c = canvas(&d);
        d.render_full(&mut c);
    }
}

// ---------------------------------------------------------------- lock and logout

#[test]
fn lock_hides_the_windows_and_only_the_same_user_can_unlock() {
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.take_events();
    d.lock();
    assert_eq!(d.mode(), Mode::Locked);
    assert_eq!(d.take_events(), vec![Event::Locked]);
    assert!(d.top_kind().is_none(), "no window has focus while locked");
    // another account's correct password does not unlock
    type_str(&mut d, "builder");
    attempt(&mut d, &mut c, &mut now);
    assert_eq!(d.mode(), Mode::Locked);
    assert_eq!(d.login_notice(), Some(Notice::Denied));
    // a wrong password for the session user is denied
    type_str(&mut d, "x");
    attempt(&mut d, &mut c, &mut now);
    assert_eq!(d.mode(), Mode::Locked);
    // the right one unlocks, keeping the session and its windows
    type_str(&mut d, "wonderland");
    attempt(&mut d, &mut c, &mut now);
    assert_eq!(d.mode(), Mode::Desktop);
    assert_eq!(d.take_events(), vec![Event::Unlocked]);
    assert_eq!(d.user().unwrap().name, "alice");
    assert_eq!(d.windows().len(), 3);
    check(&mut d, &mut c, "after unlock");
}

#[test]
fn the_user_menu_locks_and_logs_out() {
    let (mut d, mut c) = desktop("alice");
    let b = d.bar_layout();
    let (x, y) = centre(b.user.expect("a user button"));
    click(&mut d, x, y);
    assert_eq!(d.popup(), Popup::User);
    check(&mut d, &mut c, "menu open");
    let m = d.menu_layout();
    let item = |it| m.items.iter().find(|(i, _)| *i == it).unwrap().1;
    let (x, y) = centre(item(UserItem::Lock));
    click(&mut d, x, y);
    assert_eq!((d.mode(), d.popup()), (Mode::Locked, Popup::None));
    check(&mut d, &mut c, "locked");
}

#[test]
fn logging_out_returns_to_the_login_screen_and_forgets_the_session() {
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.take_events();
    let (x, y) = centre(d.bar_layout().user.unwrap());
    click(&mut d, x, y);
    let m = d.menu_layout();
    let (x, y) = centre(
        m.items
            .iter()
            .find(|(i, _)| *i == UserItem::Logout)
            .unwrap()
            .1,
    );
    click(&mut d, x, y);
    assert_eq!(d.mode(), Mode::Login);
    assert!(d.user().is_none());
    assert_eq!(d.take_events(), vec![Event::LoggedOut]);
    assert!(d.windows().is_empty());
    check(&mut d, &mut c, "logged out");
    // a different user can sign in afterwards and gets fresh windows
    sign_in(&mut d, &mut c, "bob", "builder", &mut now);
    assert_eq!(d.user().unwrap().name, "bob");
    assert_eq!(d.windows().len(), 3);
}

#[test]
fn shutdown_and_restart_from_the_user_menu() {
    let (mut d, _) = desktop("alice");
    for (item, ev) in [
        (UserItem::Shutdown, Event::Shutdown),
        (UserItem::Restart, Event::Restart),
    ] {
        let (x, y) = centre(d.bar_layout().user.unwrap());
        click(&mut d, x, y);
        let m = d.menu_layout();
        let (x, y) = centre(m.items.iter().find(|(i, _)| *i == item).unwrap().1);
        click(&mut d, x, y);
        assert_eq!(d.take_events(), vec![ev]);
    }
}

// ---------------------------------------------------------------- minimise and Alt-Tab

#[test]
fn minimise_hides_the_window_and_the_dock_restores_it() {
    let (mut d, mut c) = desktop("alice");
    let t = win(&d, Kind::Terminal);
    let (bx, by) = Desk::min_button(&t);
    click(&mut d, bx, by);
    assert!(win(&d, Kind::Terminal).is_minimized());
    assert_ne!(
        d.top_kind(),
        Some(Kind::Terminal),
        "focus moved to a visible window"
    );
    assert!(d.top_kind().is_some());
    check(&mut d, &mut c, "minimised");
    // clicking where the window was does not hit it
    click(&mut d, t.x + 100, t.y + 200);
    assert!(win(&d, Kind::Terminal).is_minimized());
    // the dock icon restores and focuses it
    let (ix, iy, iw, ih) = d.dock_icon(0);
    click(&mut d, ix + iw / 2, iy + ih / 2);
    assert!(!win(&d, Kind::Terminal).is_minimized());
    assert_eq!(d.top_kind(), Some(Kind::Terminal));
    check(&mut d, &mut c, "restored");
}

#[test]
fn minimising_everything_leaves_no_focus_and_a_dock_click_brings_one_back() {
    let (mut d, mut c) = desktop("alice");
    for k in [Kind::Terminal, Kind::Monitor, Kind::About] {
        d.minimize(k);
        check(&mut d, &mut c, "minimise");
    }
    assert_eq!(d.top_kind(), None);
    assert!(d.windows().iter().all(|w| w.is_minimized()));
    let (ix, iy, iw, ih) = d.dock_icon(1);
    click(&mut d, ix + iw / 2, iy + ih / 2);
    assert_eq!(d.top_kind(), Some(Kind::Monitor));
    check(&mut d, &mut c, "one back");
}

#[test]
fn alt_tab_cycles_in_recency_order_and_commits_on_alt_release() {
    let (mut d, mut c) = desktop("alice");
    // stack from the top: Terminal, Monitor, About
    assert_eq!(d.top_kind(), Some(Kind::Terminal));
    assert!(d.key(Key::Tab, ALT));
    assert!(d.switcher_open());
    assert_eq!(d.switcher_selection(), Some(1));
    check(&mut d, &mut c, "switcher open");
    d.key(Key::Tab, ALT);
    assert_eq!(d.switcher_selection(), Some(2));
    d.key(Key::Tab, Mods { shift: true, ..ALT });
    assert_eq!(d.switcher_selection(), Some(1));
    d.key(Key::Tab, ALT);
    d.key(Key::Tab, ALT); // wraps to the focused window
    assert_eq!(d.switcher_selection(), Some(0));
    d.key(Key::Tab, ALT);
    assert_eq!(d.switcher_selection(), Some(1));
    d.mods_changed(NOMODS);
    assert!(!d.switcher_open());
    assert_eq!(d.top_kind(), Some(Kind::Monitor));
    check(&mut d, &mut c, "committed");
    // a quick Alt-Tab goes back to the previous window
    d.key(Key::Tab, ALT);
    d.mods_changed(NOMODS);
    assert_eq!(d.top_kind(), Some(Kind::Terminal));
}

#[test]
fn alt_tab_restores_a_minimised_window_and_escape_cancels() {
    let (mut d, mut c) = desktop("alice");
    d.minimize(Kind::Monitor);
    // stack: Terminal, About, Monitor(minimised)
    d.key(Key::Tab, ALT);
    d.key(Key::Tab, ALT);
    assert_eq!(d.switcher_selection(), Some(2));
    d.mods_changed(NOMODS);
    assert_eq!(d.top_kind(), Some(Kind::Monitor));
    assert!(!win(&d, Kind::Monitor).is_minimized());
    check(&mut d, &mut c, "restored by switcher");
    d.key(Key::Tab, ALT);
    let before = d.top_kind();
    assert!(d.key(Key::Escape, NOMODS));
    assert!(!d.switcher_open());
    d.mods_changed(NOMODS);
    assert_eq!(d.top_kind(), before, "cancelled: nothing switched");
}

#[test]
fn alt_tab_with_one_window_does_nothing_and_with_none_does_not_panic() {
    let mut d = Desk::new(800, 600, 1, "t");
    for k in [Kind::Monitor, Kind::About] {
        let pid = win(&d, k).pid;
        d.close_pid(pid);
    }
    d.key(Key::Tab, ALT);
    assert!(!d.switcher_open());
    d.minimize(Kind::Terminal);
    d.key(Key::Tab, ALT); // restores the only window
    assert_eq!(d.top_kind(), Some(Kind::Terminal));
    let pid = win(&d, Kind::Terminal).pid;
    d.close_pid(pid);
    assert!(d.key(Key::Tab, ALT) || !d.switcher_open());
    assert!(!d.switcher_open());
}

#[test]
fn keys_are_left_to_the_terminal_on_the_desktop() {
    let (mut d, _) = desktop("alice");
    assert!(!d.key(Key::Char('a'), NOMODS));
    assert!(!d.key(Key::Enter, NOMODS));
    assert!(!d.key(Key::Tab, NOMODS), "plain Tab is for completion");
}

// ---------------------------------------------------------------- tray

#[test]
fn the_clock_shows_the_rtc_or_says_it_has_none() {
    let (mut d, _) = desktop("alice");
    assert_eq!(d.wall(), Wall::Rtc(1_796_565_789));
    let mut d2 = Desk::new(800, 600, 1, "t");
    d2.tick(5_000, || Stats {
        uptime_s: 5,
        unix_time: 0,
        ..Stats::default()
    });
    assert_eq!(d2.wall(), Wall::Uptime(5));
    // a clock that was never set (a few seconds after the epoch) is not shown as a date
    d2.tick(6_000, || Stats {
        uptime_s: 6,
        unix_time: 42,
        ..Stats::default()
    });
    assert_eq!(d2.wall(), Wall::Uptime(6));
    d.tick(T0 + 61_000, || Stats {
        uptime_s: 71,
        unix_time: 1_796_565_789 + 61,
        ..Stats::default()
    });
    assert_eq!(d.wall().bar_text(), "Sun 6 Dec  14:04");
}

#[test]
fn the_tray_opens_quick_settings_and_an_outside_click_closes_it() {
    let (mut d, mut c) = desktop("alice");
    let (x, y) = centre(d.bar_layout().tray);
    click(&mut d, x, y);
    assert_eq!(d.popup(), Popup::Quick);
    check(&mut d, &mut c, "quick open");
    // clicks inside the panel keep it open
    let q = d.quick_layout();
    let (x, y) = centre(q.title);
    click(&mut d, x, y);
    assert_eq!(d.popup(), Popup::Quick);
    // a click on the desktop closes it and does not reach the window below
    let t = win(&d, Kind::Terminal);
    let before = (t.x, t.y);
    click(&mut d, t.x + 50, t.y + 10);
    assert_eq!(d.popup(), Popup::None);
    assert_eq!(
        (win(&d, Kind::Terminal).x, win(&d, Kind::Terminal).y),
        before
    );
    check(&mut d, &mut c, "quick closed");
    // the tray button toggles
    let (x, y) = centre(d.bar_layout().tray);
    click(&mut d, x, y);
    click(&mut d, x, y);
    assert_eq!(d.popup(), Popup::None);
    // Escape closes it too
    click(&mut d, x, y);
    assert!(d.key(Key::Escape, NOMODS));
    assert_eq!(d.popup(), Popup::None);
    check(&mut d, &mut c, "escape");
}

#[test]
fn switching_between_the_two_popups() {
    let (mut d, mut c) = desktop("alice");
    let (x, y) = centre(d.bar_layout().tray);
    click(&mut d, x, y);
    let (x, y) = centre(d.bar_layout().user.unwrap());
    click(&mut d, x, y);
    assert_eq!(d.popup(), Popup::User);
    check(&mut d, &mut c, "switched");
}

#[test]
fn without_an_audio_device_the_volume_controls_are_disabled() {
    let (mut d, mut c) = desktop("alice");
    assert_eq!(d.volume_view(), audio::View::Unavailable);
    d.toggle_quick();
    let q = d.quick_layout();
    for r in [q.mute, q.slider] {
        let (x, y) = centre(r);
        click(&mut d, x, y);
    }
    assert_eq!(d.volume_view(), audio::View::Unavailable);
    assert_eq!(d.popup(), Popup::Quick);
    check(&mut d, &mut c, "disabled volume");
}

#[test]
fn the_volume_slider_and_mute_drive_the_device() {
    let (mut d, mut c) = desktop("alice");
    d.set_audio(Box::new(audio::Fake::default()));
    d.toggle_quick();
    let q = d.quick_layout();
    // the far left is 0%, the far right 100%, the middle about half
    click(&mut d, q.slider.0 + q.slider.2 / 2, q.slider.1 + 10);
    let audio::View::Level { volume } = d.volume_view() else {
        panic!("{:?}", d.volume_view())
    };
    assert!((48..=52).contains(&volume), "{volume}");
    check(&mut d, &mut c, "slider");
    click(&mut d, q.slider.0 + q.slider.2 - 1, q.slider.1 + 10);
    assert_eq!(d.volume_view(), audio::View::Level { volume: 99 });
    click(&mut d, q.slider.0, q.slider.1 + 10);
    assert_eq!(d.volume_view(), audio::View::Level { volume: 0 });
    let (x, y) = centre(q.mute);
    click(&mut d, x, y);
    assert!(matches!(d.volume_view(), audio::View::Muted { .. }));
    check(&mut d, &mut c, "muted");
    click(&mut d, x, y);
    assert!(matches!(d.volume_view(), audio::View::Level { .. }));
}

#[test]
fn a_battery_is_shown_in_the_tray_and_changes_the_layout() {
    use power::{Battery, Charge, Fake, Mains, Status};
    let (mut d, mut c) = desktop("alice");
    let ac = d.bar_layout();
    d.set_power_supply(Box::new(Fake(Status {
        mains: Mains::Offline,
        battery: Some(Battery::new(7, Charge::Discharging, None).unwrap()),
    })));
    assert!(d.power_status().battery.is_some());
    let bat = d.bar_layout();
    assert!(
        bat.tray.2 > ac.tray.2,
        "the battery needs more room than the AC label"
    );
    check(&mut d, &mut c, "battery");
    // the supply is polled each second: a charge change shows up
    d.set_power_supply(Box::new(Fake(Status {
        mains: Mains::Online,
        battery: Some(Battery::new(100, Charge::Full, None).unwrap()),
    })));
    d.tick(T0 + 1_000, stats);
    check(&mut d, &mut c, "charged");
}

#[test]
fn network_states_repaint_the_tray() {
    let (mut d, mut c) = desktop("alice");
    for (i, net) in [
        Net::NoLease,
        Net::NoDevice,
        Net::Up {
            ip: [192, 168, 1, 2],
        },
    ]
    .into_iter()
    .enumerate()
    {
        d.tick(T0 + 1_000 * (i as u64 + 1), || Stats {
            net,
            uptime_s: 10 + i as u64,
            unix_time: 1_796_565_789 + i as u64,
            ..Stats::default()
        });
        assert_eq!(d.stats().net, net);
        check(&mut d, &mut c, "net state");
    }
}

#[test]
fn timers_repaint_only_the_bar_when_nothing_else_changes() {
    let (mut d, mut c) = desktop("alice");
    d.tick(T0 + 1_000, stats);
    let rects = d.render(&mut c);
    let area: u64 = rects.iter().map(|r| r.w as u64 * r.h as u64).sum();
    // the right-hand half of the bar and, at most, the monitor window
    assert!(area < 1152 * 32 + 520 * 320, "{area}");
}

// ---------------------------------------------------------------- leaving with a password or unsaved text

/// Presses the lock screen's "Log out" and lets the attempt, if one started, run.
fn lock_screen_logout(d: &mut Desk, c: &mut Canvas<Vec<u32>>, now: &mut u64) {
    let (x, y) = centre(d.login_layout().logout);
    click(d, x, y);
    d.render(c);
    *now += 100;
    d.tick(*now, stats);
    d.render(c);
}

fn menu(d: &mut Desk, it: UserItem) {
    let (x, y) = centre(d.bar_layout().user.unwrap());
    click(d, x, y);
    assert_eq!(d.popup(), Popup::User);
    let m = d.menu_layout();
    let (x, y) = centre(m.items.iter().find(|(i, _)| *i == it).unwrap().1);
    click(d, x, y);
}

/// Alice signed in, with text typed into the Editor and not saved.
fn alice_with_unsaved_text() -> (Desk, Canvas<Vec<u32>>, u64) {
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.session_started("/home/alice");
    d.open(Kind::Editor);
    for ch in "draft".chars() {
        d.key(Key::Char(ch), NOMODS);
    }
    assert!(d.editor().dirty);
    d.take_events();
    d.render(&mut c);
    (d, c, now)
}

#[test]
fn logging_out_from_the_lock_screen_needs_the_session_users_password() {
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.lock();
    d.take_events();
    // no password at all
    lock_screen_logout(&mut d, &mut c, &mut now);
    assert_eq!(d.mode(), Mode::Locked);
    assert!(d.take_events().is_empty());
    assert!(
        d.login_notice().is_some(),
        "the screen says what is missing"
    );
    // a wrong one, and somebody else's
    for pw in ["nope", "builder"] {
        type_str(&mut d, pw);
        lock_screen_logout(&mut d, &mut c, &mut now);
        assert_eq!(d.mode(), Mode::Locked, "{pw}");
        assert_eq!(d.login_notice(), Some(Notice::Denied), "{pw}");
        assert!(d.take_events().is_empty());
        assert_eq!(d.user().unwrap().name, "alice");
    }
    type_str(&mut d, "wonderland");
    lock_screen_logout(&mut d, &mut c, &mut now);
    assert_eq!(d.mode(), Mode::Login);
    assert!(d.user().is_none());
    assert_eq!(d.take_events(), vec![Event::LoggedOut]);
    check(&mut d, &mut c, "logged out from the lock screen");
}

#[test]
fn the_lock_screen_logout_counts_towards_the_lockout() {
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.lock();
    d.take_events();
    // pressing it with nothing typed is not an attempt
    for _ in 0..6 {
        lock_screen_logout(&mut d, &mut c, &mut now);
    }
    for _ in 0..4 {
        type_str(&mut d, "wrong");
        lock_screen_logout(&mut d, &mut c, &mut now);
        assert_eq!(d.login_notice(), Some(Notice::Denied));
    }
    type_str(&mut d, "wonderland");
    lock_screen_logout(&mut d, &mut c, &mut now);
    assert!(d.login_notice().unwrap().is_lock());
    assert_eq!(d.mode(), Mode::Locked);
    assert!(d.take_events().is_empty());
}

#[test]
fn leaving_with_unsaved_text_asks_first() {
    for it in [UserItem::Logout, UserItem::Shutdown, UserItem::Restart] {
        let (mut d, mut c, _) = alice_with_unsaved_text();
        menu(&mut d, it);
        assert!(
            d.take_events().is_empty(),
            "{it:?} did not wait for an answer"
        );
        assert_eq!(d.mode(), Mode::Desktop);
        assert_eq!(d.editor().text(), "draft");
        check(&mut d, &mut c, "question shown");
    }
}

fn answer(d: &mut Desk, proceed: bool) {
    let l = d.confirm_layout();
    let (x, y) = centre(if proceed { l.proceed } else { l.cancel });
    click(d, x, y);
}

#[test]
fn confirming_goes_ahead_and_cancelling_does_not() {
    for (it, ev) in [
        (UserItem::Logout, Event::LoggedOut),
        (UserItem::Shutdown, Event::Shutdown),
        (UserItem::Restart, Event::Restart),
    ] {
        let (mut d, mut c, _) = alice_with_unsaved_text();
        menu(&mut d, it);
        assert_eq!(d.popup(), Popup::Confirm(it));
        answer(&mut d, false);
        assert_eq!(d.popup(), Popup::None);
        assert!(d.take_events().is_empty());
        check(&mut d, &mut c, "cancelled");
        menu(&mut d, it);
        answer(&mut d, true);
        assert_eq!(d.take_events(), vec![ev]);
        check(&mut d, &mut c, "confirmed");
    }
}

#[test]
fn the_question_takes_every_key_and_enter_or_escape_cancel_it() {
    let (mut d, _, _) = alice_with_unsaved_text();
    for cancel in [Key::Enter, Key::Escape] {
        menu(&mut d, UserItem::Logout);
        for k in [Key::Char('x'), Key::Backspace, Key::Delete, Key::Tab] {
            assert!(d.key(k, NOMODS));
        }
        assert!(d.key(Key::Tab, ALT));
        assert!(!d.switcher_open());
        assert_eq!(d.editor().text(), "draft");
        assert_eq!(d.popup(), Popup::Confirm(UserItem::Logout));
        assert!(d.key(cancel, NOMODS));
        assert_eq!(d.popup(), Popup::None);
        assert!(d.take_events().is_empty());
    }
    // a press outside the question cancels it too and reaches nothing below
    menu(&mut d, UserItem::Logout);
    let (x, y, w, h) = d.dock_icon(6);
    click(&mut d, x + w / 2, y + h / 2);
    assert_eq!(d.popup(), Popup::None);
    assert!(d.windows().iter().all(|w| w.kind != Kind::Calculator));
}

#[test]
fn text_discarded_by_a_confirmed_logout_does_not_come_back() {
    let (mut d, mut c, mut now) = alice_with_unsaved_text();
    menu(&mut d, UserItem::Logout);
    answer(&mut d, true);
    assert_eq!(d.mode(), Mode::Login);
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.session_started("/home/alice");
    assert_eq!(d.editor().text(), "");
    assert!(!d.editor().dirty);
}

#[test]
fn a_shell_that_exits_keeps_the_unsaved_text_for_the_same_user() {
    let (mut d, mut c, mut now) = alice_with_unsaved_text();
    // a save was on its way when the shell went
    d.key(
        Key::Char('s'),
        Mods {
            ctrl: true,
            ..NOMODS
        },
    );
    assert!(d.editor().busy());
    d.logout();
    assert_eq!(d.mode(), Mode::Login);
    assert_eq!(d.take_events(), vec![Event::LoggedOut]);
    assert_eq!(d.editor().text(), "", "it is not on show while signed out");
    // somebody else does not see it
    sign_in(&mut d, &mut c, "bob", "builder", &mut now);
    d.session_started("/home/bob");
    assert_eq!(d.editor().text(), "");
    d.logout();
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.session_started("/home/alice");
    assert_eq!(d.editor().text(), "draft");
    assert!(d.editor().dirty && !d.editor().busy());
    assert!(
        d.editor().status.contains("Not saved"),
        "{}",
        d.editor().status
    );
    assert_eq!(d.top_kind(), Some(Kind::Editor));
    check(&mut d, &mut c, "text given back");
}

#[test]
fn powering_off_while_text_is_kept_for_somebody_asks_first() {
    let (mut d, mut c, mut now) = alice_with_unsaved_text();
    d.logout();
    d.take_events();
    d.render(&mut c);
    // from the login screen
    let l = d.login_layout();
    let (x, y) = centre(l.shutdown);
    click(&mut d, x, y);
    assert_eq!(d.popup(), Popup::Confirm(UserItem::Shutdown));
    assert!(d.take_events().is_empty());
    check(&mut d, &mut c, "question on the login screen");
    assert!(d.key(Key::Escape, NOMODS));
    check(&mut d, &mut c, "login screen again");
    let (x, y) = centre(l.restart);
    click(&mut d, x, y);
    answer(&mut d, true);
    assert_eq!(d.take_events(), vec![Event::Restart]);
    // and from another user's menu, whose own logout loses nothing
    sign_in(&mut d, &mut c, "bob", "builder", &mut now);
    d.session_started("/home/bob");
    d.take_events();
    menu(&mut d, UserItem::Shutdown);
    assert_eq!(d.popup(), Popup::Confirm(UserItem::Shutdown));
    answer(&mut d, false);
    menu(&mut d, UserItem::Logout);
    assert_eq!(d.take_events(), vec![Event::LoggedOut]);
}

#[test]
fn logging_out_from_the_lock_screen_with_unsaved_text_asks_first_and_stays_locked() {
    let (mut d, mut c, mut now) = alice_with_unsaved_text();
    d.lock();
    d.take_events();
    type_str(&mut d, "wonderland");
    lock_screen_logout(&mut d, &mut c, &mut now);
    assert_eq!(d.mode(), Mode::Locked);
    assert_eq!(d.popup(), Popup::Confirm(UserItem::Logout));
    assert!(d.take_events().is_empty());
    check(&mut d, &mut c, "question on the lock screen");
    answer(&mut d, false);
    assert_eq!(d.mode(), Mode::Locked);
    check(&mut d, &mut c, "locked again");
    type_str(&mut d, "wonderland");
    lock_screen_logout(&mut d, &mut c, &mut now);
    answer(&mut d, true);
    assert_eq!(d.mode(), Mode::Login);
    assert_eq!(d.take_events(), vec![Event::LoggedOut]);
}

// ---------------------------------------------------------------- how much is repainted

fn repainted(d: &mut Desk, c: &mut Canvas<Vec<u32>>) -> u64 {
    let rects = d.render(c);
    rects.iter().map(|r| r.w as u64 * r.h as u64).sum()
}

#[test]
fn typing_a_password_repaints_only_the_password_field() {
    let (mut d, mut c) = login_desk();
    let pass = d.login_layout().pass;
    let field = (pass.2 * pass.3) as u64;
    for ch in "secret".chars() {
        d.key(Key::Char(ch), NOMODS);
        let area = repainted(&mut d, &mut c);
        assert!(area > 0 && area <= field, "{ch:?} repainted {area} px");
    }
    d.key(Key::Backspace, NOMODS);
    let area = repainted(&mut d, &mut c);
    assert!(area > 0 && area <= field, "backspace repainted {area} px");
    // a key that changes nothing repaints nothing
    d.key(Key::Left, NOMODS);
    assert!(!d.has_damage());
}

#[test]
fn every_change_of_the_login_form_leaves_no_stale_pixels() {
    for (w, h, scale) in [(1152, 720, 1), (640, 400, 1), (640, 400, 2)] {
        let mut d = Desk::new(w, h, scale, "test");
        d.set_authenticator(tiny_auth());
        d.begin_login().unwrap();
        d.tick(T0, stats);
        let mut c = canvas(&d);
        d.render(&mut c);
        let mut now = T0;
        let card = d.login_layout().card;
        let press = |d: &mut Desk, c: &mut Canvas<Vec<u32>>, k: Key| {
            d.key(k, NOMODS);
            check(d, c, &format!("{w}x{h}@{scale} {k:?}"));
        };
        press(&mut d, &mut c, Key::Char('x'));
        press(&mut d, &mut c, Key::Escape);
        press(&mut d, &mut c, Key::Down);
        press(&mut d, &mut c, Key::Up);
        press(&mut d, &mut c, Key::Tab);
        for _ in 0..8 {
            press(&mut d, &mut c, Key::Backspace);
        }
        press(&mut d, &mut c, Key::Enter); // empty name: a message
        // the longest name there is, in the widest letters
        for _ in 0..32 {
            press(&mut d, &mut c, Key::Char('W'));
        }
        press(&mut d, &mut c, Key::Backspace);
        press(&mut d, &mut c, Key::Enter); // on to the password
        for _ in 0..40 {
            press(&mut d, &mut c, Key::Char('p'));
        }
        press(&mut d, &mut c, Key::Enter); // busy
        now += 100;
        d.tick(now, stats);
        check(&mut d, &mut c, "denied");
        assert_eq!(d.login_notice(), Some(Notice::Denied));
        press(&mut d, &mut c, Key::Char('q'));
        click(&mut d, card.0 + 4, card.1 + 4);
        check(&mut d, &mut c, "click on nothing");
        let l = d.login_layout();
        let (x, y) = centre(l.name);
        click(&mut d, x, y);
        check(&mut d, &mut c, "click on the name field");
        let (x, y) = centre(l.chips[0].1);
        click(&mut d, x, y);
        check(&mut d, &mut c, "click on an account");
        // the lock screen
        d.adopt_session_unchecked("alice", perm::Cred::new(1000, 100, &[10]).unwrap());
        d.lock();
        check(&mut d, &mut c, "locked");
        let l = d.login_layout();
        let (x, y) = centre(l.logout);
        click(&mut d, x, y);
        check(&mut d, &mut c, "log out without a password");
        press(&mut d, &mut c, Key::Char('n'));
        let (x, y) = centre(l.button);
        click(&mut d, x, y);
        check(&mut d, &mut c, "unlock pressed");
        now += 100;
        d.tick(now, stats);
        check(&mut d, &mut c, "unlock denied");
    }
}

#[test]
fn a_second_in_which_nothing_shown_changed_repaints_nothing() {
    let (mut d, mut c) = desktop("alice");
    for i in 1..=5 {
        d.tick(T0 + 1_000 * i, stats);
        assert_eq!(repainted(&mut d, &mut c), 0, "second {i}");
    }
    d.toggle_quick();
    d.render(&mut c);
    d.tick(T0 + 6_000, stats);
    assert_eq!(repainted(&mut d, &mut c), 0, "with quick settings open");
    let (mut d, mut c) = login_desk();
    d.tick(T0 + 1_000, stats);
    assert_eq!(repainted(&mut d, &mut c), 0, "login screen");
}

#[test]
fn a_new_uptime_repaints_the_monitors_changed_rows_only() {
    let (mut d, mut c) = desktop("alice");
    d.open(Kind::Monitor);
    d.render(&mut c);
    let m = win(&d, Kind::Monitor);
    for i in 1..=5u64 {
        d.tick(T0 + 1_000 * i, || Stats {
            uptime_s: 10 + i,
            unix_time: 1_796_565_789 + i,
            ..stats()
        });
        let rects = d.render(&mut c);
        assert!(!rects.is_empty());
        for r in &rects {
            assert!(
                r.x >= m.x && r.x + r.w as i32 <= m.x + m.w && r.y > m.y,
                "second {i}: {r:?} is outside the monitor"
            );
        }
        let area: u64 = rects.iter().map(|r| r.w as u64 * r.h as u64).sum();
        assert!(area < (m.w * m.h) as u64 / 3, "second {i}: {area} px");
        let mut full = canvas(&d);
        let frames = d.frames;
        d.render_full(&mut full);
        d.frames = frames;
        assert_eq!(c.px, full.px, "second {i}");
    }
}

#[test]
fn every_kind_of_timer_change_leaves_no_stale_pixels() {
    timer_changes(1);
    timer_changes(2);
}

fn timer_changes(scale: i32) {
    let mut d = Desk::new(1152, 720, scale, "test");
    d.adopt_session_unchecked("alice", perm::Cred::new(1000, 100, &[10]).unwrap());
    d.tick(T0, stats);
    let mut c = canvas(&d);
    d.render(&mut c);
    d.open(Kind::Monitor);
    let base = stats();
    let steps = [
        Stats {
            heap_used_kib: 60,
            ..base.clone()
        },
        Stats {
            frames_used: 70,
            ..base.clone()
        },
        Stats {
            tasks: 9,
            ..base.clone()
        },
        Stats {
            unix_time: base.unix_time + 120,
            ..base.clone()
        },
        Stats {
            net: Net::NoLease,
            ..base.clone()
        },
        Stats {
            unix_time: 0,
            uptime_s: 99,
            ..base.clone()
        },
    ];
    for (i, s) in steps.into_iter().enumerate() {
        d.tick(T0 + 1_000 * (i as u64 + 1), || s);
        check(&mut d, &mut c, &format!("desktop, change {i}"));
    }
    d.toggle_quick();
    d.tick(T0 + 20_000, || Stats {
        net: Net::Up { ip: [10, 9, 8, 7] },
        ..base.clone()
    });
    check(&mut d, &mut c, "quick settings");
    let (mut d, mut c) = login_desk();
    d.tick(T0 + 1_000, || Stats {
        unix_time: base.unix_time + 180,
        ..base.clone()
    });
    assert!(d.has_damage(), "a new minute repaints the big clock");
    check(&mut d, &mut c, "login clock");
}

#[test]
fn a_save_that_has_not_finished_counts_as_unsaved() {
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.session_started("/home/alice");
    d.open(Kind::Editor);
    let ctrl = Mods {
        ctrl: true,
        ..NOMODS
    };
    d.key(Key::Char('s'), ctrl);
    assert!(d.editor().busy() && !d.editor().dirty);
    d.take_events();
    menu(&mut d, UserItem::Logout);
    assert_eq!(d.popup(), Popup::Confirm(UserItem::Logout));
    answer(&mut d, false);
    // the shell exits under it: the text comes back marked as not saved
    d.logout();
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.session_started("/home/alice");
    assert!(d.editor().dirty && !d.editor().busy());
}

/// Text that outlives its session is still the text of one file: the save after the next sign-in
/// names the file that was loaded, so the daemon can refuse it if the name was given to another.
#[test]
fn kept_text_is_saved_over_the_file_it_was_loaded_from() {
    use deskproto::{FsRep, FsReq, Ident};
    let file = Ident { ino: 42, uid: 1000 };
    let next = |d: &mut Desk| {
        let mut reqs = d.take_fs_requests();
        assert_eq!(reqs.len(), 1, "{reqs:?}");
        reqs.pop().unwrap()
    };
    let (mut d, mut c) = login_desk();
    let mut now = T0;
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.session_started("/home/alice");
    d.open(Kind::Files);
    // the folder holds one file, which is opened from there
    let (id, _) = next(&mut d);
    d.fs_reply(id, FsRep::Entry(Some("notes".into())));
    let (id, _) = next(&mut d);
    d.fs_reply(id, FsRep::Entry(None));
    let (id, _) = next(&mut d);
    let (size, dir, mode) = (4, false, 0o600);
    d.fs_reply(id, FsRep::Stat { size, dir, mode });
    d.key(Key::Enter, NOMODS);
    let (id, req) = next(&mut d);
    assert!(
        matches!(&req, FsReq::Load { path, .. } if path == "/home/alice/notes"),
        "{req:?}"
    );
    let data = b"text".to_vec();
    d.fs_reply(id, FsRep::Loaded { file, data });
    assert_eq!(d.editor().text(), "text");
    d.key(Key::Char('!'), NOMODS);
    assert!(d.editor().dirty);
    d.logout();
    sign_in(&mut d, &mut c, "alice", "wonderland", &mut now);
    d.session_started("/home/alice");
    assert_eq!(d.editor().text(), "!text");
    d.take_fs_requests();
    let ctrl = Mods {
        ctrl: true,
        ..NOMODS
    };
    d.key(Key::Char('s'), ctrl);
    let (id, req) = next(&mut d);
    assert!(matches!(req, FsReq::Create { .. }), "{req:?}");
    d.fs_reply(id, FsRep::Done);
    let (id, req) = next(&mut d);
    assert!(matches!(req, FsReq::Write { .. }), "{req:?}");
    d.fs_reply(id, FsRep::Wrote(5));
    let (_, req) = next(&mut d);
    let FsReq::Commit { to, over, .. } = req else {
        panic!("{req:?}")
    };
    assert_eq!((to.as_str(), over), ("/home/alice/notes", Some(file)));
}
