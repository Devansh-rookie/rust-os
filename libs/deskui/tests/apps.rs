//! The application windows through the desktop: keys, file requests, repaints.
use deskproto::{FsRep, FsReq};
use deskui::{Desk, Key, Kind, Mods, Stats};
use gfx::Canvas;
use std::collections::BTreeMap;

const CTRL: Mods = Mods {
    shift: false,
    ctrl: true,
    alt: false,
};

fn desk() -> (Desk, Canvas<Vec<u32>>) {
    let mut d = Desk::new(1280, 800, 1, "0.0.0-test");
    d.tick(1000, Stats::default);
    let mut c = Canvas::new(1280, 800, 0);
    d.render(&mut c);
    d.session_started("/home/alice");
    (d, c)
}

fn typed(d: &mut Desk, s: &str) {
    for ch in s.chars() {
        assert!(d.key(Key::Char(ch), Mods::default()), "{ch:?} was not used");
    }
}

/// Renders the pending damage and a full reference and requires identical pixels.
fn same(d: &mut Desk, inc: &mut Canvas<Vec<u32>>, what: &str) {
    d.render(inc);
    let mut full = Canvas::new(inc.w, inc.h, 0);
    d.render_full(&mut full);
    if let Some(i) = (0..inc.px.len()).find(|&i| inc.px[i] != full.px[i]) {
        panic!(
            "{what}: partial repaint differs at ({}, {})",
            i % inc.w as usize,
            i / inc.w as usize
        );
    }
}

struct Fs(BTreeMap<String, Vec<u8>>);

impl Fs {
    fn serve(&mut self, req: FsReq) -> FsRep {
        match req {
            FsReq::Entry { path, index } => {
                let mut names: Vec<String> = self
                    .0
                    .keys()
                    .filter_map(|p| p.strip_prefix(&format!("{path}/")))
                    .filter(|n| !n.contains('/'))
                    .map(String::from)
                    .collect();
                names.sort();
                FsRep::Entry(names.get(index as usize).cloned())
            }
            FsReq::Stat { path } => match self.0.get(&path) {
                Some(d) => FsRep::Stat {
                    size: d.len() as u64,
                    dir: false,
                    mode: 0o644,
                },
                None => FsRep::Err(-2),
            },
            FsReq::Read { path, offset, len } => match self.0.get(&path) {
                Some(d) => {
                    let s = (offset as usize).min(d.len());
                    FsRep::Data(d[s..(s + len as usize).min(d.len())].to_vec())
                }
                None => FsRep::Err(-2),
            },
            FsReq::Load { path, offset, len } => match self.0.get(&path) {
                Some(d) => {
                    let s = (offset as usize).min(d.len());
                    FsRep::Loaded {
                        file: deskproto::Ident { ino: 1, uid: 1000 },
                        data: d[s..(s + len as usize).min(d.len())].to_vec(),
                    }
                }
                None => FsRep::Err(-2),
            },
            FsReq::Write {
                path,
                truncate,
                data,
                ..
            } => {
                let f = self.0.entry(path).or_default();
                if truncate {
                    f.clear();
                }
                f.extend_from_slice(&data);
                FsRep::Wrote(data.len() as u32)
            }
            FsReq::Stage { path, data, .. } => match self.0.get_mut(&path) {
                Some(f) => {
                    f.extend_from_slice(&data);
                    FsRep::Wrote(data.len() as u32)
                }
                None => FsRep::Err(-2),
            },
            FsReq::Abort { path } => {
                self.0.remove(&path);
                FsRep::Done
            }
            FsReq::Mkdir { path } => {
                self.0.insert(path, Vec::new());
                FsRep::Done
            }
            FsReq::Remove { path } => match self.0.remove(&path) {
                Some(_) => FsRep::Done,
                None => FsRep::Err(-2),
            },
            FsReq::Create { path } => {
                if self.0.contains_key(&path) {
                    return FsRep::Err(-17);
                }
                self.0.insert(path, Vec::new());
                FsRep::Done
            }
            FsReq::Commit { from, to, over, .. } => {
                if over.is_none() && self.0.contains_key(&to) {
                    return FsRep::Err(-17);
                }
                let Some(data) = self.0.remove(&from) else {
                    return FsRep::Err(-2);
                };
                self.0.insert(to, data);
                FsRep::Saved(deskproto::Ident { ino: 1, uid: 1000 })
            }
        }
    }

    /// Answers requests until the desktop has none left.
    fn pump(&mut self, d: &mut Desk) {
        for _ in 0..100 {
            let reqs = d.take_fs_requests();
            if reqs.is_empty() {
                return;
            }
            for (id, r) in reqs {
                let rep = self.serve(r);
                d.fs_reply(id, rep);
            }
        }
        panic!("the requests do not end");
    }
}

#[test]
fn the_calculator_takes_keys() {
    let (mut d, mut c) = desk();
    d.open(Kind::Calculator);
    typed(&mut d, "7*6");
    assert!(d.key(Key::Enter, Mods::default()));
    assert_eq!(d.calculator().shown, Some(Ok("42".into())));
    typed(&mut d, "/0");
    d.key(Key::Enter, Mods::default());
    assert!(d.calculator().shown.as_ref().unwrap().is_err());
    assert!(!d.key(Key::Char('x'), Mods::default()) || d.calculator().expr.ends_with('0'));
    same(&mut d, &mut c, "calculator");
}

#[test]
fn files_open_in_the_editor_and_save_back() {
    let (mut d, mut c) = desk();
    let mut fs = Fs(BTreeMap::new());
    fs.0.insert("/home/alice/a.txt".into(), b"hello\n".to_vec());
    fs.0.insert("/home/alice/b.txt".into(), b"bee".to_vec());
    d.open(Kind::Files);
    fs.pump(&mut d);
    let names: Vec<_> = d.files().entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["a.txt", "b.txt"]);
    same(&mut d, &mut c, "files listed");
    // second entry, open it
    assert!(d.key(Key::Down, Mods::default()));
    assert!(d.key(Key::Enter, Mods::default()));
    fs.pump(&mut d);
    assert_eq!(d.editor().text(), "bee");
    assert_eq!(
        d.windows().last().unwrap().kind,
        Kind::Editor,
        "the editor is raised"
    );
    typed(&mut d, "!");
    assert!(d.editor().dirty);
    // unsaved changes block opening another file over them
    d.open(Kind::Files);
    fs.pump(&mut d);
    assert!(d.key(Key::Up, Mods::default()));
    assert!(d.key(Key::Enter, Mods::default()));
    assert!(d.take_fs_requests().is_empty());
    assert!(d.files().status.contains("unsaved"), "{}", d.files().status);
    d.open(Kind::Editor);
    assert!(d.key(Key::Char('s'), CTRL));
    fs.pump(&mut d);
    assert_eq!(fs.0["/home/alice/b.txt"], b"!bee");
    assert!(!d.editor().dirty);
    same(&mut d, &mut c, "editor saved");
}

#[test]
fn a_dead_daemon_ends_the_requests_with_an_error() {
    let (mut d, _c) = desk();
    d.open(Kind::Files);
    assert_eq!(d.take_fs_requests().len(), 1);
    d.fs_abort();
    assert!(!d.files().busy());
    assert!(
        d.files().status.contains("not available"),
        "{}",
        d.files().status
    );
    // a late reply for a request nobody waits for is dropped
    d.fs_reply(1, FsRep::Done);
}

#[test]
fn settings_toggle_and_sessions_start_fresh() {
    let (mut d, mut c) = desk();
    d.open(Kind::Settings);
    assert!(d.settings().blinking_cursor);
    assert!(d.key(Key::Enter, Mods::default()));
    assert!(!d.settings().blinking_cursor);
    same(&mut d, &mut c, "settings");
    // the cursor stays on while blinking is off
    for ms in [1500, 2100, 2600] {
        d.tick(ms, Stats::default);
        same(&mut d, &mut c, "tick without blinking");
    }
    d.open(Kind::Calculator);
    typed(&mut d, "1+1");
    d.session_started("/home/bob");
    assert!(d.calculator().expr.is_empty());
    assert_eq!(d.files().cwd, "/home/bob");
    assert!(!d.settings().blinking_cursor, "settings outlive a session");
}

#[test]
fn every_app_window_repaints_incrementally() {
    let (mut d, mut c) = desk();
    let mut fs = Fs(BTreeMap::new());
    fs.0.insert("/home/alice/a.txt".into(), b"one\ntwo\n".to_vec());
    for k in [Kind::Files, Kind::Editor, Kind::Calculator, Kind::Settings] {
        d.open(k);
        fs.pump(&mut d);
        same(&mut d, &mut c, "open");
    }
    let mut s = 7u64;
    for step in 0..300 {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let (x, y) = (((s >> 33) % 1280) as i32, ((s >> 13) % 800) as i32);
        d.pointer_to(x, y);
        if step % 5 == 0 {
            d.button(true);
            d.button(false);
        }
        fs.pump(&mut d);
        same(&mut d, &mut c, &format!("step {step} at ({x}, {y})"));
    }
}

#[test]
fn a_new_document_does_not_replace_an_existing_untitled_file() {
    let (mut d, _c) = desk();
    let mut fs = Fs(BTreeMap::new());
    fs.0.insert("/home/alice/untitled.txt".into(), b"keep me".to_vec());
    fs.0.insert("/home/alice/untitled-2.txt".into(), b"me too".to_vec());
    d.open(Kind::Editor);
    fs.pump(&mut d);
    typed(&mut d, "new");
    assert!(d.key(Key::Char('s'), CTRL));
    fs.pump(&mut d);
    assert_eq!(fs.0["/home/alice/untitled.txt"], b"keep me");
    assert_eq!(fs.0["/home/alice/untitled-2.txt"], b"me too");
    assert_eq!(fs.0["/home/alice/untitled-3.txt"], b"new");
    assert_eq!(d.editor().path, "/home/alice/untitled-3.txt");
    assert!(!d.editor().dirty);
    // from now on it is that file
    typed(&mut d, "!");
    assert!(d.key(Key::Char('s'), CTRL));
    fs.pump(&mut d);
    assert_eq!(fs.0["/home/alice/untitled-3.txt"], b"new!");
    assert_eq!(fs.0.len(), 3);
}

#[test]
fn a_new_document_takes_the_plain_name_when_it_is_free() {
    let (mut d, _c) = desk();
    let mut fs = Fs(BTreeMap::new());
    d.open(Kind::Editor);
    typed(&mut d, "first");
    assert!(d.key(Key::Char('s'), CTRL));
    fs.pump(&mut d);
    assert_eq!(fs.0["/home/alice/untitled.txt"], b"first");
}

#[test]
fn a_reply_to_the_previous_session_is_not_given_to_the_next_one() {
    let (mut d, _c) = desk();
    d.open(Kind::Files);
    let old = d.take_fs_requests();
    assert_eq!(old.len(), 1);
    d.session_started("/home/bob");
    d.open(Kind::Files);
    let new = d.take_fs_requests();
    assert_eq!(new.len(), 1);
    assert_ne!(
        old[0].0, new[0].0,
        "request numbers are reused across sessions"
    );
    // the late answer to alice's listing
    d.fs_reply(old[0].0, FsRep::Entry(Some("alices-diary".into())));
    assert!(d.take_fs_requests().is_empty());
    assert!(
        d.files().busy(),
        "bob's listing still waits for its own answer"
    );
}

/// Answers the desktop's requests until it has none left, except that a save over a file is
/// refused: the name stands for another file by now.
fn pump_replaced(fs: &mut Fs, d: &mut Desk) {
    for _ in 0..100 {
        let reqs = d.take_fs_requests();
        if reqs.is_empty() {
            return;
        }
        for (id, r) in reqs {
            let rep = match r {
                FsReq::Commit { over: Some(_), .. } => FsRep::Err(-116),
                r => fs.serve(r),
            };
            d.fs_reply(id, rep);
        }
    }
    panic!("the requests do not end");
}

#[test]
fn text_whose_file_was_replaced_is_saved_as_a_copy_in_the_home() {
    let (mut d, _c) = desk();
    let mut fs = Fs(BTreeMap::new());
    fs.0.insert("/home/alice/notes.txt".into(), b"old".to_vec());
    d.open(Kind::Files);
    fs.pump(&mut d);
    assert!(d.key(Key::Enter, Mods::default()));
    fs.pump(&mut d);
    typed(&mut d, "!");
    fs.0.insert("/home/alice/notes.txt".into(), b"new".to_vec());
    assert!(d.key(Key::Char('s'), CTRL));
    pump_replaced(&mut fs, &mut d);
    assert!(d.editor().dirty);
    assert_eq!(d.editor().text(), "!old");
    let status = &d.editor().status;
    assert!(
        status.contains("replaced") && status.contains("copy in /home/alice"),
        "{status}"
    );
    assert!(d.key(Key::Char('s'), CTRL));
    pump_replaced(&mut fs, &mut d);
    assert_eq!(fs.0["/home/alice/notes.txt"], b"new");
    assert_eq!(fs.0["/home/alice/notes-2.txt"], b"!old");
    assert_eq!(d.editor().status, "Saved /home/alice/notes-2.txt");
    assert!(!d.editor().dirty);
}
