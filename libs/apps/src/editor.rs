//! Text editor: a buffer of lines with a cursor, plus loading and saving through file requests.
use crate::xfer::{Loader, MAX_FILE, Saver, Step, XferError};
use alloc::{format, string::String, vec, vec::Vec};
use deskproto::{FsRep, FsReq, Ident, MAX_PATH};
use fsproto::wire::{EEXIST, ENAMETOOLONG, ESTALE};

/// Longest line in characters (the window scrolls sideways).
pub const MAX_LINE: usize = 400;

/// How many names a new document tries before it gives up: `untitled.txt`, `untitled-2.txt`, ...
const MAX_NAMES: u32 = 100;

/// How many names a save tries for its temporary file (saves that were cut off leave theirs behind).
const MAX_TEMPS: usize = 100;

#[derive(Debug)]
enum Io {
    Idle,
    /// Reading `path`. The document and its path change only once the whole file has been read
    /// and accepted: a load that fails leaves both as they were.
    Loading {
        path: String,
        loader: Loader,
    },
    /// Saving a snapshot, taken at edit count `edits`, as `path` (for a new document: candidate
    /// number `n`). It is written to the new file `temp` beside it and renamed once it is all
    /// there, so a failure or a power cut on the way leaves what `path` names as it was.
    Saving {
        path: String,
        n: u32,
        temp: String,
        edits: u64,
        phase: Phase,
    },
}

#[derive(Debug)]
enum Phase {
    /// Asking for `temp` to be created, the `tried`-th name for it.
    Creating {
        tried: usize,
        data: Vec<u8>,
    },
    Writing(Saver),
    /// Asking for `temp` to be given its real name.
    Committing,
    /// Removing `temp` after the save failed for this reason.
    Cleaning(XferError),
}

/// The `k`-th name to try for the temporary file of a save to `path`, if there is one that fits.
fn temp_name(path: &str, k: usize) -> Option<String> {
    let dir = &path[..path.rfind('/').map_or(0, |i| i + 1)];
    let room = MAX_PATH.checked_sub(dir.len())?;
    if room >= 8 {
        return (k < MAX_TEMPS).then(|| format!("{dir}.save~{k:02}"));
    }
    // a path this close to the length limit leaves room for a very short name only
    let c = "0123456789~#%+=@".chars().nth(k).filter(|_| room > 0)?;
    Some(format!("{dir}{c}"))
}

/// The `n`-th name to try for a new document suggested as `path`: the path itself, then
/// `name-2.ext`, `name-3.ext`, ...
fn numbered(path: &str, n: u32) -> String {
    if n <= 1 {
        return path.into();
    }
    let name = path.rfind('/').map_or(0, |i| i + 1);
    match path[name..].rfind('.').filter(|i| *i > 0) {
        Some(i) => format!("{}-{n}{}", &path[..name + i], &path[name + i..]),
        None => format!("{path}-{n}"),
    }
}

#[derive(Debug)]
pub struct Editor {
    lines: Vec<String>,
    /// Cursor line and column (in characters).
    pub row: usize,
    pub col: usize,
    /// First visible line and column.
    pub top: usize,
    pub left: usize,
    pub path: String,
    pub dirty: bool,
    pub status: String,
    /// Counts changes to the text, so a finished save knows whether it wrote the latest text.
    edits: u64,
    /// `path` is only a suggested name: no file has been read from or written to it yet, so the
    /// first save takes the first numbered name that is free.
    untitled: bool,
    /// The file the text was loaded from or last saved as. A save goes over this file or not at
    /// all; without one it takes only a name that is free. It stays with the text when the text
    /// outlives its session.
    file: Option<Ident>,
    /// The user's home directory, if the Editor was told: where the text goes once it can no
    /// longer be saved over its file.
    home: Option<String>,
    /// The text came from a file that was replaced since, which may have been nobody else's to
    /// read: the files its saves make are not either.
    private: bool,
    io: Io,
}

fn byte_at(s: &str, col: usize) -> usize {
    s.char_indices().nth(col).map_or(s.len(), |(i, _)| i)
}

/// Why text cannot be edited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextError {
    NotUtf8,
    /// A control character other than newline and tab (for example NUL or CR).
    Control,
    LineTooLong,
}

impl TextError {
    pub fn message(&self) -> &'static str {
        match self {
            TextError::NotUtf8 => "not a UTF-8 text file",
            TextError::Control => "not a plain text file (it has control characters)",
            TextError::LineTooLong => "a line is longer than the editor takes",
        }
    }
}

impl Editor {
    /// An empty document that will be saved as `path`.
    pub fn new(path: &str) -> Editor {
        Editor {
            lines: vec![String::new()],
            row: 0,
            col: 0,
            top: 0,
            left: 0,
            path: path.into(),
            dirty: false,
            status: format!("New file {path}"),
            edits: 0,
            untitled: false,
            file: None,
            home: None,
            private: false,
            io: Io::Idle,
        }
    }

    pub fn set_home(&mut self, home: &str) {
        self.home = Some(home.into());
    }

    /// An empty document nobody named: it is saved as `path` if that is free, otherwise under
    /// the first free numbered name next to it.
    pub fn untitled(path: &str) -> Editor {
        Editor {
            untitled: true,
            ..Editor::new(path)
        }
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// The whole text; lines are joined with newlines (a final newline is an empty last line).
    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    pub fn busy(&self) -> bool {
        !matches!(self.io, Io::Idle)
    }

    /// A file is being read into the buffer. Editing waits for it; a save works from a snapshot,
    /// so editing goes on during one.
    fn loading(&self) -> bool {
        matches!(self.io, Io::Loading { .. })
    }

    /// Whether ending the session now would lose text: it has unsaved changes, or a save has not
    /// finished (the file still has its old contents then, or does not exist).
    pub fn unsaved(&self) -> bool {
        self.dirty || matches!(self.io, Io::Saving { .. })
    }

    /// The transfer in flight will never be answered (the session ended). The text stays.
    pub fn interrupted(&mut self) {
        self.dirty = self.unsaved();
        self.io = Io::Idle;
        if self.dirty {
            self.status = "Not saved: the session ended".into();
        }
    }

    /// Replaces the document with `bytes`, which must be plain UTF-8 text.
    pub fn set_text(&mut self, bytes: &[u8]) -> Result<(), TextError> {
        let s = core::str::from_utf8(bytes).map_err(|_| TextError::NotUtf8)?;
        if s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
            return Err(TextError::Control);
        }
        let lines: Vec<String> = s.split('\n').map(String::from).collect();
        if lines.iter().any(|l| l.chars().count() > MAX_LINE) {
            return Err(TextError::LineTooLong);
        }
        self.lines = lines;
        (self.row, self.col, self.top, self.left) = (0, 0, 0, 0);
        self.dirty = false;
        Ok(())
    }

    /// Starts loading `path`; the first request is returned. Unsaved changes are the caller's to ask about.
    pub fn open(&mut self, path: &str) -> FsReq {
        let (loader, r) = Loader::start(path);
        self.io = Io::Loading {
            path: path.into(),
            loader,
        };
        self.status = format!("Loading {path}...");
        r
    }

    /// Starts saving to the current path.
    pub fn save(&mut self) -> Result<FsReq, XferError> {
        if self.busy() {
            self.status = "Busy".into();
            return Err(XferError::Protocol);
        }
        let data = self.text().into_bytes();
        let path = self.path.clone();
        let temp = match temp_name(&path, 0) {
            _ if data.len() > MAX_FILE => Err(XferError::TooLarge),
            Some(t) => Ok(t),
            None => Err(XferError::Fs(ENAMETOOLONG)),
        };
        let temp = temp.inspect_err(|e| self.status = e.message())?;
        self.status = format!("Saving {path}...");
        let r = FsReq::Create { path: temp.clone() };
        self.io = Io::Saving {
            path,
            n: 1,
            temp,
            edits: self.edits,
            phase: Phase::Creating { tried: 0, data },
        };
        Ok(r)
    }

    fn not_saved(&mut self, why: XferError) -> Option<FsReq> {
        self.status = match &self.home {
            // the name stands for another file now, and always will for this text: the next save
            // makes a new file of the user's own, under a name that is free
            Some(home) if why == XferError::Fs(ESTALE) => {
                let dir = home.trim_end_matches('/');
                let name = &self.path[self.path.rfind('/').map_or(0, |i| i + 1)..];
                let mut to = format!("{dir}/{name}");
                if to.len() > MAX_PATH {
                    to = format!("{dir}/untitled.txt");
                }
                let status = format!("File was replaced. Ctrl+S saves a copy in {home}");
                (self.path, self.untitled, self.file) = (to, true, None);
                // nor is it saved anywhere, even if nothing was typed
                (self.dirty, self.private) = (true, true);
                status
            }
            _ => format!("Not saved: {}", why.message()),
        };
        None
    }

    /// One answer of the file service during a save; returns the next request, if any.
    fn save_step(
        &mut self,
        rep: FsRep,
        mut path: String,
        mut n: u32,
        mut temp: String,
        edits: u64,
        phase: Phase,
    ) -> Option<FsReq> {
        let (phase, r) = match phase {
            Phase::Creating { tried, data } => match rep {
                FsRep::Done => match Saver::start(&temp, data) {
                    Ok((saver, r)) => (Phase::Writing(saver), r),
                    Err(e) => (Phase::Cleaning(e), FsReq::Abort { path: temp.clone() }),
                },
                FsRep::Err(EEXIST) => {
                    let Some(next) = temp_name(&path, tried + 1) else {
                        return self.not_saved(XferError::Fs(EEXIST));
                    };
                    temp = next;
                    let r = FsReq::Create { path: temp.clone() };
                    let tried = tried + 1;
                    (Phase::Creating { tried, data }, r)
                }
                FsRep::Err(e) => return self.not_saved(XferError::Fs(e)),
                _ => return self.not_saved(XferError::Protocol),
            },
            Phase::Writing(mut saver) => match saver.reply(rep) {
                Step::Request(r) => (Phase::Writing(saver), r),
                Step::Done(()) => (
                    Phase::Committing,
                    FsReq::Commit {
                        from: temp.clone(),
                        to: path.clone(),
                        over: self.file,
                        private: self.private,
                    },
                ),
                Step::Failed(e) => (Phase::Cleaning(e), FsReq::Abort { path: temp.clone() }),
            },
            Phase::Committing => {
                let why = match rep {
                    FsRep::Saved(file) => {
                        self.file = Some(file);
                        self.dirty = self.edits != edits;
                        self.status = if self.dirty {
                            format!("Saved {path}, without the changes made since")
                        } else {
                            format!("Saved {path}")
                        };
                        self.path = path;
                        self.untitled = false;
                        return None;
                    }
                    FsRep::Err(e) => XferError::Fs(e),
                    _ => XferError::Protocol,
                };
                let next = numbered(&self.path, n + 1);
                if why == XferError::Fs(EEXIST)
                    && self.untitled
                    && n < MAX_NAMES
                    && next.len() <= MAX_PATH
                {
                    // the name is somebody's: the finished file takes the next one
                    (path, n) = (next, n + 1);
                    let r = FsReq::Commit {
                        from: temp.clone(),
                        to: path.clone(),
                        over: None,
                        private: self.private,
                    };
                    (Phase::Committing, r)
                } else {
                    (Phase::Cleaning(why), FsReq::Abort { path: temp.clone() })
                }
            }
            // whether or not the temporary file could be removed, the first failure is the news
            Phase::Cleaning(why) => return self.not_saved(why),
        };
        self.io = Io::Saving {
            path,
            n,
            temp,
            edits,
            phase,
        };
        Some(r)
    }

    /// Handles the file service's reply; returns the next request of the transfer, if any.
    pub fn reply(&mut self, rep: FsRep) -> Option<FsReq> {
        match core::mem::replace(&mut self.io, Io::Idle) {
            Io::Idle => None,
            Io::Loading { path, mut loader } => match loader.reply(rep) {
                Step::Request(r) => {
                    self.io = Io::Loading { path, loader };
                    Some(r)
                }
                Step::Done((file, bytes)) => {
                    match self.set_text(&bytes) {
                        Ok(()) => {
                            self.status = format!("Loaded {path} ({} bytes)", bytes.len());
                            self.path = path;
                            self.untitled = false;
                            self.file = Some(file);
                            self.private = false;
                        }
                        Err(e) => self.status = format!("{path}: {}", e.message()),
                    }
                    None
                }
                Step::Failed(e) => {
                    self.status = format!("{path}: {}", e.message());
                    None
                }
            },
            Io::Saving {
                path,
                n,
                temp,
                edits,
                phase,
            } => self.save_step(rep, path, n, temp, edits, phase),
        }
    }

    fn total_bytes(&self) -> usize {
        self.lines.iter().map(|l| l.len() + 1).sum::<usize>() - 1
    }

    fn edited(&mut self) {
        self.dirty = true;
        self.edits += 1;
    }

    /// Types a character; control characters and a full buffer or line are refused.
    pub fn type_char(&mut self, c: char) -> bool {
        if c.is_control()
            || self.loading()
            || self.total_bytes() + c.len_utf8() > MAX_FILE
            || self.lines[self.row].chars().count() >= MAX_LINE
        {
            return false;
        }
        let at = byte_at(&self.lines[self.row], self.col);
        self.lines[self.row].insert(at, c);
        self.col += 1;
        self.edited();
        true
    }

    /// Tab inserts spaces up to the next multiple of four columns.
    pub fn tab(&mut self) {
        for _ in 0..4 - self.col % 4 {
            self.type_char(' ');
        }
    }

    pub fn newline(&mut self) {
        if self.loading() || self.total_bytes() + 1 > MAX_FILE {
            return;
        }
        let at = byte_at(&self.lines[self.row], self.col);
        let rest = self.lines[self.row].split_off(at);
        self.lines.insert(self.row + 1, rest);
        self.row += 1;
        self.col = 0;
        self.edited();
    }

    pub fn backspace(&mut self) {
        if self.loading() {
            return;
        }
        if self.col > 0 {
            let at = byte_at(&self.lines[self.row], self.col - 1);
            self.lines[self.row].remove(at);
            self.col -= 1;
            self.edited();
        } else if self.row > 0 {
            let line = self.lines.remove(self.row);
            self.row -= 1;
            self.col = self.lines[self.row].chars().count();
            if self.col + line.chars().count() > MAX_LINE {
                // joining would make a line the editor cannot hold: undo
                self.lines.insert(self.row + 1, line);
                self.row += 1;
                self.col = 0;
                return;
            }
            self.lines[self.row].push_str(&line);
            self.edited();
        }
    }

    pub fn delete(&mut self) {
        if self.loading() {
            return;
        }
        let len = self.lines[self.row].chars().count();
        if self.col < len {
            let at = byte_at(&self.lines[self.row], self.col);
            self.lines[self.row].remove(at);
            self.edited();
        } else if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = 0;
            self.backspace();
        }
    }

    pub fn left(&mut self) {
        if self.col > 0 {
            self.col -= 1;
        } else if self.row > 0 {
            self.row -= 1;
            self.col = self.lines[self.row].chars().count();
        }
    }

    pub fn right(&mut self) {
        if self.col < self.lines[self.row].chars().count() {
            self.col += 1;
        } else if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = 0;
        }
    }

    fn clamp_col(&mut self) {
        self.col = self.col.min(self.lines[self.row].chars().count());
    }

    pub fn up(&mut self) {
        self.row = self.row.saturating_sub(1);
        self.clamp_col();
    }

    pub fn down(&mut self) {
        self.row = (self.row + 1).min(self.lines.len() - 1);
        self.clamp_col();
    }

    pub fn home(&mut self) {
        self.col = 0;
    }

    pub fn end(&mut self) {
        self.col = self.lines[self.row].chars().count();
    }

    pub fn page(&mut self, rows: usize, down: bool) {
        self.row = if down {
            (self.row + rows).min(self.lines.len() - 1)
        } else {
            self.row.saturating_sub(rows)
        };
        self.clamp_col();
    }

    /// The first visible line and column of a window of `rows` by `cols` characters that keeps
    /// the cursor inside it.
    pub fn view(&self, rows: usize, cols: usize) -> (usize, usize) {
        let (rows, cols) = (rows.max(1), cols.max(1));
        let top = if self.row < self.top {
            self.row
        } else if self.row >= self.top + rows {
            self.row + 1 - rows
        } else {
            self.top
        };
        let left = if self.col < self.left {
            self.col
        } else if self.col >= self.left + cols {
            self.col + 1 - cols
        } else {
            self.left
        };
        (top, left)
    }

    /// Scrolls so the cursor is inside a window of `rows` by `cols` characters.
    pub fn scroll_to_cursor(&mut self, rows: usize, cols: usize) {
        (self.top, self.left) = self.view(rows, cols);
    }
}
