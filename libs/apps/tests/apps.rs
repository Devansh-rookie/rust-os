//! The editor and the file manager against a small in-memory file service.
use apps::editor::Editor;
use apps::files::{Act, Files, join, parent};
use apps::xfer::MAX_FILE;
use deskproto::{FsRep, FsReq, Ident, MAX_DATA};
use fsproto::wire::{EACCES, EEXIST, ENOENT, ENOSPC, ESTALE};
use std::collections::BTreeMap;

#[derive(Default)]
struct Fake {
    files: BTreeMap<String, Vec<u8>>,
    dirs: Vec<String>,
    /// Bytes that can still be written before the disk is full (None: no end).
    room: Option<usize>,
    /// Which file each name stands for, once somebody has asked.
    inos: BTreeMap<String, u64>,
    last_ino: u64,
    /// The names that commits were to keep nobody else's to read.
    private: Vec<String>,
}

impl Fake {
    fn ident(&mut self, path: &str) -> Ident {
        if !self.inos.contains_key(path) {
            self.last_ino += 1;
            self.inos.insert(path.into(), self.last_ino);
        }
        Ident {
            ino: self.inos[path],
            uid: 1000,
        }
    }
    fn new() -> Fake {
        let mut f = Fake {
            dirs: vec!["/".into(), "/home".into(), "/home/alice".into()],
            ..Fake::default()
        };
        f.files
            .insert("/home/alice/a.txt".into(), b"hello\nworld\n".to_vec());
        f.files
            .insert("/home/alice/big.bin".into(), vec![b'x'; 2000]);
        f.files.insert("/home/alice/secret".into(), b"s".to_vec());
        f
    }
    fn names(&self, dir: &str) -> Vec<String> {
        let mut v: Vec<String> = self
            .files
            .keys()
            .chain(self.dirs.iter())
            .filter(|p| p.as_str() != "/" && parent(p) == dir)
            .map(|p| p.rsplit('/').next().unwrap().to_string())
            .collect();
        v.sort();
        v
    }
    fn serve(&mut self, req: FsReq) -> FsRep {
        match req {
            FsReq::Stat { path } => {
                if let Some(d) = self.files.get(&path) {
                    FsRep::Stat {
                        size: d.len() as u64,
                        dir: false,
                        mode: 0o644,
                    }
                } else if self.dirs.contains(&path) {
                    FsRep::Stat {
                        size: 0,
                        dir: true,
                        mode: 0o755,
                    }
                } else {
                    FsRep::Err(ENOENT)
                }
            }
            FsReq::Entry { path, index } => {
                if !self.dirs.contains(&path) {
                    return FsRep::Err(ENOENT);
                }
                FsRep::Entry(self.names(&path).get(index as usize).cloned())
            }
            FsReq::Read { path, offset, len } => match self.files.get(&path) {
                Some(d) => {
                    let s = (offset as usize).min(d.len());
                    let e = (s + len as usize).min(d.len());
                    FsRep::Data(d[s..e].to_vec())
                }
                None => FsRep::Err(ENOENT),
            },
            FsReq::Load { path, offset, len } => {
                let Some(d) = self.files.get(&path) else {
                    return FsRep::Err(ENOENT);
                };
                let s = (offset as usize).min(d.len());
                let data = d[s..(s + len as usize).min(d.len())].to_vec();
                let file = self.ident(&path);
                FsRep::Loaded { file, data }
            }
            req @ (FsReq::Write { .. } | FsReq::Stage { .. }) => {
                let (path, offset, truncate, data) = match req {
                    FsReq::Write {
                        path,
                        offset,
                        truncate,
                        data,
                    } => (path, offset, truncate, data),
                    FsReq::Stage { path, offset, data } => {
                        if !self.files.contains_key(&path) {
                            return FsRep::Err(ENOENT);
                        }
                        (path, offset, false, data)
                    }
                    _ => unreachable!(),
                };
                if path.ends_with("/secret") {
                    return FsRep::Err(EACCES);
                }
                if let Some(left) = &mut self.room {
                    let Some(rest) = left.checked_sub(data.len()) else {
                        return FsRep::Err(ENOSPC);
                    };
                    *left = rest;
                }
                let f = self.files.entry(path).or_default();
                if truncate {
                    f.clear();
                }
                assert_eq!(f.len() as u64, offset, "chunks arrive in order");
                f.extend_from_slice(&data);
                FsRep::Wrote(data.len() as u32)
            }
            FsReq::Mkdir { path } => {
                if self.dirs.contains(&path) {
                    return FsRep::Err(-17);
                }
                self.dirs.push(path);
                FsRep::Done
            }
            FsReq::Remove { path } => {
                if self.files.remove(&path).is_some() {
                    FsRep::Done
                } else if let Some(i) = self.dirs.iter().position(|d| *d == path) {
                    self.dirs.remove(i);
                    FsRep::Done
                } else {
                    FsRep::Err(ENOENT)
                }
            }
            FsReq::Abort { path } => {
                self.files.remove(&path);
                FsRep::Done
            }
            FsReq::Create { path } => {
                if self.files.contains_key(&path) || self.dirs.contains(&path) {
                    return FsRep::Err(EEXIST);
                }
                self.files.insert(path, Vec::new());
                FsRep::Done
            }
            FsReq::Commit {
                from,
                to,
                over,
                private,
            } => {
                if private {
                    self.private.push(to.clone());
                }
                if to.ends_with("/secret") {
                    return FsRep::Err(EACCES);
                }
                let taken = self.files.contains_key(&to) || self.dirs.contains(&to);
                match over {
                    Some(file) if !taken || self.ident(&to) != file => return FsRep::Err(ESTALE),
                    None if taken => return FsRep::Err(EEXIST),
                    _ => {}
                }
                let Some(data) = self.files.remove(&from) else {
                    return FsRep::Err(ENOENT);
                };
                if over.is_none() {
                    self.inos.remove(&to);
                }
                let file = self.ident(&to);
                self.files.insert(to, data);
                FsRep::Saved(file)
            }
        }
    }
}

/// Runs a request chain to its end.
fn run_files(fs: &mut Fake, f: &mut Files, first: Option<FsReq>) {
    let mut next = first;
    let mut guard = 0;
    while let Some(r) = next {
        guard += 1;
        assert!(guard < 1000, "the chain does not end");
        let rep = fs.serve(r);
        next = f.reply(rep);
    }
}

fn run_editor(fs: &mut Fake, e: &mut Editor, first: FsReq) {
    let mut next = Some(first);
    while let Some(r) = next {
        let rep = fs.serve(r);
        next = e.reply(rep);
    }
}

#[test]
fn path_helpers() {
    assert_eq!(join("/", "a"), "/a");
    assert_eq!(join("/home", "a"), "/home/a");
    assert_eq!(parent("/home/alice"), "/home");
    assert_eq!(parent("/home"), "/");
    assert_eq!(parent("/"), "/");
}

#[test]
fn listing_navigation_and_activation() {
    let mut fs = Fake::new();
    let mut f = Files::new("/home/alice");
    let r = f.refresh();
    run_files(&mut fs, &mut f, r);
    let names: Vec<&str> = f.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["a.txt", "big.bin", "secret"]);
    assert_eq!(f.entries[1].size, 2000);
    assert_eq!(f.sel, Some(0));
    // up to /home: a folder
    let r = f.go_up();
    run_files(&mut fs, &mut f, r);
    assert_eq!(f.cwd, "/home");
    assert!(f.entries[0].dir && f.entries[0].name == "alice");
    // enter it again
    match f.activate() {
        Act::Request(r) => run_files(&mut fs, &mut f, Some(r)),
        other => panic!("{other:?}"),
    }
    assert_eq!(f.cwd, "/home/alice");
    f.select(0);
    assert_eq!(f.activate(), Act::Edit("/home/alice/a.txt".into()));
    // a failing listing keeps the old folder and says why
    let r = f.list("/nowhere");
    run_files(&mut fs, &mut f, r);
    assert_eq!(f.cwd, "/home/alice");
    assert!(f.status.contains("no such file"), "{}", f.status);
    assert!(!f.busy());
}

#[test]
fn new_folder_and_delete() {
    let mut fs = Fake::new();
    let mut f = Files::new("/home/alice");
    let r = f.refresh();
    run_files(&mut fs, &mut f, r);
    for want in ["New Folder", "New Folder 2"] {
        let r = f.new_folder();
        run_files(&mut fs, &mut f, r);
        assert!(f.entries.iter().any(|e| e.name == want), "{want}");
    }
    let i = f
        .entries
        .iter()
        .position(|e| e.name == "New Folder")
        .unwrap();
    f.select(i);
    let r = f.delete_selected();
    run_files(&mut fs, &mut f, r);
    assert!(!f.entries.iter().any(|e| e.name == "New Folder"));
}

#[test]
fn a_busy_manager_refuses_a_second_request() {
    let mut f = Files::new("/");
    assert!(f.refresh().is_some());
    assert!(f.refresh().is_none());
    assert!(f.new_folder().is_none());
}

#[test]
fn large_folders_are_cut_and_said_so() {
    let mut fs = Fake::new();
    for i in 0..250 {
        fs.files.insert(format!("/home/alice/f{i:03}"), vec![]);
    }
    let mut f = Files::new("/home/alice");
    let r = f.refresh();
    run_files(&mut fs, &mut f, r);
    assert_eq!(f.entries.len(), apps::files::MAX_ENTRIES);
    assert!(f.status.contains("cut"), "{}", f.status);
}

#[test]
fn editor_loads_edits_and_saves_across_chunks() {
    let mut fs = Fake::new();
    let mut e = Editor::new("/home/alice/new.txt");
    let r = e.open("/home/alice/a.txt");
    run_editor(&mut fs, &mut e, r);
    assert_eq!(e.text(), "hello\nworld\n");
    assert_eq!(e.lines().len(), 3);
    assert!(!e.dirty);
    // edit: go to the end of the first line and add text, split a line, join it back
    e.down();
    e.end();
    for c in " again".chars() {
        assert!(e.type_char(c));
    }
    e.newline();
    e.type_char('x');
    e.backspace();
    e.backspace();
    assert_eq!(e.text(), "hello\nworld again\n");
    assert!(e.dirty);
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert!(!e.dirty, "{}", e.status);
    assert_eq!(fs.files["/home/alice/a.txt"], e.text().into_bytes());
    // a file of several chunks round-trips
    let big: String = (0..60)
        .map(|l| format!("line {l:02} {}\n", "x".repeat(50)))
        .collect();
    assert!(big.len() > 3 * MAX_DATA);
    let mut e2 = Editor::new("/home/alice/long.txt");
    for ch in big.chars() {
        if ch == '\n' {
            e2.newline();
        } else {
            e2.type_char(ch);
        }
    }
    let r = e2.save().unwrap();
    run_editor(&mut fs, &mut e2, r);
    assert!(
        fs.files["/home/alice/long.txt"] == big.as_bytes(),
        "saved text differs"
    );
    let mut e3 = Editor::new("/x");
    let r = e3.open("/home/alice/long.txt");
    run_editor(&mut fs, &mut e3, r);
    assert!(
        e3.text().as_bytes() == big.as_bytes(),
        "loaded text differs"
    );
}

#[test]
fn editor_refuses_what_it_cannot_edit() {
    let mut fs = Fake::new();
    fs.files.insert("/home/alice/bin".into(), vec![0, 1, 2]);
    fs.files
        .insert("/home/alice/crlf".into(), b"a\r\nb".to_vec());
    fs.files.insert("/home/alice/latin".into(), vec![0xe9]);
    fs.files
        .insert("/home/alice/huge".into(), vec![b'a'; MAX_FILE + 1]);
    for (name, why) in [
        ("bin", "control"),
        ("crlf", "control"),
        ("latin", "UTF-8"),
        ("huge", "larger"),
        ("missing", "no such file"),
    ] {
        let mut e = Editor::new("/x");
        let r = e.open(&format!("/home/alice/{name}"));
        run_editor(&mut fs, &mut e, r);
        assert!(e.status.contains(why), "{name}: {}", e.status);
        assert!(!e.busy());
        assert_eq!(e.text(), "", "{name} leaves an empty document");
    }
    // a refused save reports it and keeps the text and the dirty flag
    let mut e = Editor::new("/home/alice/secret");
    e.type_char('q');
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert!(
        e.dirty && e.status.contains("permission denied"),
        "{}",
        e.status
    );
    // typing while a transfer runs is refused
    let r = e.open("/home/alice/a.txt");
    assert!(!e.type_char('z'));
    run_editor(&mut fs, &mut e, r);
}

#[test]
fn cursor_movement_and_scrolling() {
    let mut e = Editor::new("/x");
    e.set_text("ab\n\ncdefgh".as_bytes()).unwrap();
    e.end();
    assert_eq!(e.col, 2);
    e.right();
    assert_eq!((e.row, e.col), (1, 0));
    e.down();
    e.end();
    e.up();
    assert_eq!(
        (e.row, e.col),
        (1, 0),
        "the column is clamped to the shorter line"
    );
    e.left();
    assert_eq!((e.row, e.col), (0, 2));
    e.delete();
    assert_eq!(e.text(), "ab\ncdefgh");
    e.page(10, true);
    assert_eq!(e.row, 1);
    e.scroll_to_cursor(1, 3);
    assert_eq!(e.top, 1);
    e.end();
    e.scroll_to_cursor(1, 3);
    assert_eq!(e.left, 4);
    e.tab();
    assert_eq!(e.lines()[1], "cdefgh  ");
}

// ---- regressions: a failed open, edits during a save, new documents, deleting twice ----

#[test]
fn a_file_too_large_to_open_leaves_the_document_and_its_path_alone() {
    let mut fs = Fake::new();
    fs.files
        .insert("/home/alice/big.log".into(), vec![b'x'; MAX_FILE + 1]);
    let mut e = Editor::new("/x");
    let r = e.open("/home/alice/a.txt");
    run_editor(&mut fs, &mut e, r);
    let r = e.open("/home/alice/big.log");
    run_editor(&mut fs, &mut e, r);
    assert!(e.status.contains("big.log"), "{}", e.status);
    assert!(e.status.contains("larger"), "{}", e.status);
    assert_eq!(e.path, "/home/alice/a.txt");
    assert_eq!(e.text(), "hello\nworld\n");
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert_eq!(fs.files["/home/alice/a.txt"], b"hello\nworld\n");
    assert_eq!(fs.files["/home/alice/big.log"].len(), MAX_FILE + 1);
}

#[test]
fn a_file_that_is_not_text_leaves_the_document_and_its_path_alone() {
    let mut fs = Fake::new();
    for (name, bytes) in [
        ("photo.bin", vec![0xff, 0x00, 0xfe]),
        ("nul", vec![0, 1, 2]),
        ("wide", vec![b'a'; apps::editor::MAX_LINE + 1]),
    ] {
        let path = format!("/home/alice/{name}");
        fs.files.insert(path.clone(), bytes.clone());
        let mut e = Editor::new("/x");
        let r = e.open("/home/alice/a.txt");
        run_editor(&mut fs, &mut e, r);
        let r = e.open(&path);
        assert_eq!(
            e.path, "/home/alice/a.txt",
            "the path changed before the load"
        );
        run_editor(&mut fs, &mut e, r);
        assert!(e.status.contains(name), "{}", e.status);
        let r = e.save().unwrap();
        run_editor(&mut fs, &mut e, r);
        assert_eq!(fs.files[&path], bytes, "{name} was overwritten");
        assert_eq!(e.text(), "hello\nworld\n");
    }
}

#[test]
fn keys_typed_while_a_save_is_in_flight_are_kept_and_stay_unsaved() {
    let mut fs = Fake::new();
    let mut e = Editor::new("/home/alice/t.txt");
    e.type_char('a');
    let r = e.save().unwrap();
    assert!(e.busy());
    assert!(e.type_char('b'), "typing during a save was refused");
    e.newline();
    e.type_char('c');
    e.backspace();
    e.left();
    e.delete();
    assert_eq!(e.text(), "ab");
    run_editor(&mut fs, &mut e, r);
    assert_eq!(
        fs.files["/home/alice/t.txt"], b"a",
        "the snapshot is what is written"
    );
    assert!(e.dirty, "text newer than the snapshot is not saved");
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert_eq!(fs.files["/home/alice/t.txt"], b"ab");
    assert!(!e.dirty);
}

#[test]
fn a_save_of_several_chunks_writes_one_snapshot() {
    let mut fs = Fake::new();
    let mut e = Editor::new("/home/alice/t.txt");
    let text: String = (0..30).map(|_| format!("{}\n", "y".repeat(100))).collect();
    e.set_text(text.as_bytes()).unwrap();
    let mut second = e.save().unwrap();
    while !matches!(second, FsReq::Stage { offset: 1.., .. }) {
        let rep = fs.serve(second);
        second = e.reply(rep).expect("a second chunk");
    }
    assert!(e.type_char('!'));
    run_editor(&mut fs, &mut e, second);
    assert_eq!(fs.files["/home/alice/t.txt"], text.as_bytes());
    assert!(e.dirty);
}

#[test]
fn deleting_twice_does_not_delete_a_file_that_was_never_selected() {
    let mut fs = Fake {
        dirs: vec!["/".into(), "/home".into(), "/home/alice".into()],
        ..Fake::default()
    };
    fs.files
        .insert("/home/alice/thesis.txt".into(), b"years".to_vec());
    fs.files.insert("/home/alice/z.txt".into(), b"z".to_vec());
    let mut f = Files::new("/home/alice");
    let r = f.refresh();
    run_files(&mut fs, &mut f, r);
    f.select(1);
    let r = f.delete_selected();
    run_files(&mut fs, &mut f, r);
    assert_eq!(f.entries.len(), 1);
    assert_eq!(f.selected_path(), None);
    assert_eq!(f.delete_selected(), None);
    // reading the folder again does not select something either
    let r = f.refresh();
    run_files(&mut fs, &mut f, r);
    assert_eq!(f.selected_path(), None);
    assert!(fs.files.contains_key("/home/alice/thesis.txt"));
    // the arrow keys still pick an entry
    f.select_next(true);
    assert_eq!(f.selected_path().as_deref(), Some("/home/alice/thesis.txt"));
}

#[test]
fn a_selection_that_vanished_behind_our_back_is_dropped() {
    let mut fs = Fake::new();
    let mut f = Files::new("/home/alice");
    let r = f.refresh();
    run_files(&mut fs, &mut f, r);
    f.select(1);
    fs.files.remove("/home/alice/big.bin");
    let r = f.refresh();
    run_files(&mut fs, &mut f, r);
    assert_eq!(f.sel, None);
}

// ---- regressions: a save never leaves half a file, and never takes a name that is in use ----

fn long_text(c: char) -> String {
    (0..30)
        .map(|_| format!("{}\n", c.to_string().repeat(100)))
        .collect()
}

#[test]
fn a_save_that_runs_out_of_space_leaves_the_old_contents() {
    let text = long_text('n');
    for room in [0, 1, MAX_DATA, 3 * MAX_DATA] {
        let mut fs = Fake::new();
        let before = fs.names("/home/alice");
        let mut e = Editor::new("/x");
        let r = e.open("/home/alice/a.txt");
        run_editor(&mut fs, &mut e, r);
        e.set_text(text.as_bytes()).unwrap();
        e.type_char('!');
        fs.room = Some(room);
        let r = e.save().unwrap();
        run_editor(&mut fs, &mut e, r);
        assert_eq!(
            fs.files["/home/alice/a.txt"], b"hello\nworld\n",
            "room for {room}"
        );
        assert!(e.dirty && !e.busy());
        assert!(e.status.contains("no space"), "{}", e.status);
        assert_eq!(fs.names("/home/alice"), before, "nothing is left behind");
    }
}

#[test]
fn a_save_cut_off_after_any_request_leaves_the_old_or_the_new_contents() {
    let text = long_text('n');
    for answered in 0.. {
        let mut fs = Fake::new();
        let mut e = Editor::new("/x");
        let r = e.open("/home/alice/a.txt");
        run_editor(&mut fs, &mut e, r);
        e.set_text(text.as_bytes()).unwrap();
        let mut next = Some(e.save().unwrap());
        for _ in 0..answered {
            let Some(r) = next.take() else { break };
            let rep = fs.serve(r);
            next = e.reply(rep);
        }
        let now = &fs.files["/home/alice/a.txt"];
        assert!(
            now == b"hello\nworld\n" || now == text.as_bytes(),
            "half a file after {answered} requests ({} bytes)",
            now.len()
        );
        if next.is_none() {
            assert_eq!(now, text.as_bytes());
            break;
        }
        assert!(answered < 100, "the save does not end");
    }
}

#[test]
fn what_an_interrupted_save_left_behind_does_not_stop_the_next_one() {
    let mut fs = Fake::new();
    let mut e = Editor::new("/home/alice/t.txt");
    e.set_text(long_text('a').as_bytes()).unwrap();
    let r = e.save().unwrap();
    let rep = fs.serve(r);
    assert!(e.reply(rep).is_some());
    e.interrupted();
    assert!(!e.busy());
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert_eq!(
        fs.files["/home/alice/t.txt"],
        long_text('a').as_bytes(),
        "{}",
        e.status
    );
}

#[test]
fn a_file_that_appears_while_a_new_document_is_being_saved_is_not_replaced() {
    // the other program gets in after each request of the save in turn
    for before in 1.. {
        let mut fs = Fake::new();
        let taken = "/home/alice/untitled.txt";
        let mut e = Editor::untitled(taken);
        e.type_char('m');
        let mut next = Some(e.save().unwrap());
        let mut served = 0;
        let mut theirs = false;
        while let Some(r) = next {
            if served == before && !fs.files.contains_key(taken) {
                fs.files.insert(taken.into(), b"theirs".to_vec());
                theirs = true;
            }
            let rep = fs.serve(r);
            served += 1;
            next = e.reply(rep);
        }
        if !theirs {
            assert!(before > 1, "the save took no requests");
            break;
        }
        assert_eq!(
            fs.files[taken], b"theirs",
            "replaced after {before} requests"
        );
        assert_eq!(e.path, "/home/alice/untitled-2.txt");
        assert_eq!(fs.files["/home/alice/untitled-2.txt"], b"m");
        assert!(!e.dirty, "{}", e.status);
    }
}

// ---- regressions: a document is saved over the file it came from, or not at all ----

#[test]
fn a_document_is_not_saved_over_another_file_of_the_same_name() {
    let mut fs = Fake::new();
    let mut e = Editor::new("/x");
    let r = e.open("/home/alice/a.txt");
    run_editor(&mut fs, &mut e, r);
    e.type_char('!');
    // the session ends, and while its user is away the name is given to another file
    e.interrupted();
    fs.inos.remove("/home/alice/a.txt");
    fs.files
        .insert("/home/alice/a.txt".into(), b"bait".to_vec());
    fs.ident("/home/alice/a.txt");
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert_eq!(fs.files["/home/alice/a.txt"], b"bait");
    assert!(e.dirty && e.status.contains("replaced"), "{}", e.status);
}

#[test]
fn a_load_that_is_rejected_leaves_the_document_with_the_file_it_came_from() {
    let mut fs = Fake::new();
    let mut e = Editor::new("/x");
    let r = e.open("/home/alice/a.txt");
    run_editor(&mut fs, &mut e, r);
    let was = fs.ident("/home/alice/a.txt");
    // the same name, another file by now, and one the Editor does not take
    fs.inos.remove("/home/alice/a.txt");
    fs.files.insert("/home/alice/a.txt".into(), vec![0]);
    let r = e.open("/home/alice/a.txt");
    run_editor(&mut fs, &mut e, r);
    assert_eq!(e.text(), "hello\nworld\n");
    assert_ne!(fs.ident("/home/alice/a.txt"), was);
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert_eq!(fs.files["/home/alice/a.txt"], [0]);
    assert!(e.status.contains("replaced"), "{}", e.status);
}

#[test]
fn chunks_of_two_different_files_are_not_one_document() {
    let mut e = Editor::new("/x");
    e.open("/home/alice/a.txt");
    let file = Ident { ino: 1, uid: 1000 };
    let data = vec![b'a'; MAX_DATA];
    assert!(e.reply(FsRep::Loaded { file, data }).is_some());
    let file = Ident { ino: 2, uid: 1000 };
    let data = b"b".to_vec();
    assert!(e.reply(FsRep::Loaded { file, data }).is_none());
    assert_eq!(e.text(), "");
    assert_eq!(e.path, "/x");
}

#[test]
fn text_whose_file_was_replaced_goes_to_a_free_name_in_the_home() {
    let mut fs = Fake::new();
    fs.dirs.push("/shared".into());
    fs.files.insert("/shared/a.txt".into(), b"old".to_vec());
    let mut e = Editor::new("/x");
    e.set_home("/home/alice");
    let r = e.open("/shared/a.txt");
    run_editor(&mut fs, &mut e, r);
    e.type_char('!');
    fs.inos.remove("/shared/a.txt");
    fs.files.insert("/shared/a.txt".into(), b"bait".to_vec());
    fs.ident("/shared/a.txt");
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert!(e.dirty, "{}", e.status);
    assert_eq!(e.text(), "!old");
    assert_eq!(
        e.status,
        "File was replaced. Ctrl+S saves a copy in /home/alice"
    );
    // the home has a file of that name already, which is not touched either
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert_eq!(fs.files["/shared/a.txt"], b"bait");
    assert_eq!(fs.files["/home/alice/a.txt"], b"hello\nworld\n");
    assert_eq!(fs.files["/home/alice/a-2.txt"], b"!old");
    assert_eq!(e.status, "Saved /home/alice/a-2.txt");
    assert!(!e.dirty);
    assert!(!fs.files.keys().any(|p| p.contains(".save~")));
}

#[test]
fn text_without_changes_whose_file_was_replaced_is_unsaved_and_copied_privately() {
    let mut fs = Fake::new();
    fs.dirs.push("/shared".into());
    fs.files.insert("/shared/b.txt".into(), b"private".to_vec());
    let mut e = Editor::new("/x");
    e.set_home("/home/alice");
    let r = e.open("/shared/b.txt");
    run_editor(&mut fs, &mut e, r);
    assert!(!e.dirty);
    fs.inos.remove("/shared/b.txt");
    fs.files.insert("/shared/b.txt".into(), b"bait".to_vec());
    fs.ident("/shared/b.txt");
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    // the text is nowhere but here now: ending the session has to ask
    assert!(e.dirty && e.unsaved(), "{}", e.status);
    assert!(fs.private.is_empty());
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert_eq!(fs.files["/home/alice/b.txt"], b"private");
    assert_eq!(fs.private, ["/home/alice/b.txt"]);
    assert!(!e.dirty);
    // it stays that way for later saves of the copy, and not for the next document
    e.type_char('!');
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert_eq!(fs.private, ["/home/alice/b.txt", "/home/alice/b.txt"]);
    let r = e.open("/home/alice/a.txt");
    run_editor(&mut fs, &mut e, r);
    let r = e.save().unwrap();
    run_editor(&mut fs, &mut e, r);
    assert_eq!(fs.private.len(), 2);
}
