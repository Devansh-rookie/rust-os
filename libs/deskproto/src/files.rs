//! The file requests of the desktop's applications, carried out with the signed-in user's
//! file-service session: what the session daemon does with an [FsReq]. Over a trait, so host tests
//! run it against the real file service.
//!
//! The Editor loads a document with `Load`, which also tells it which file it got, and saves in
//! three steps: `Create` a temporary file, `Stage` the text in it, `Commit` it under the target's
//! name (or `Abort`). Only these reach the temporary file, and they reach nothing else: every
//! other request means the path it says. Whether the user may save is a question about the target
//! alone, and the commit keeps it that way: an existing file takes the temporary file's contents
//! and stays the same file, with its owner, group and mode.
//!
//! Other users may be able to change what a name stands for, between any two requests and while
//! the user is signed out. So the temporary file is kept in the user's home, whose path only the
//! user (or root) can change, whatever directory the Editor asked for it in; and a commit over an
//! existing file names the file the document was loaded from or saved as, and happens only while
//! the target's name still stands for that file, with that owner. Nothing about that is remembered
//! here: it travels with the document, which can outlive this session.
pub use crate::Ident;
use crate::{FsRep, FsReq};
use alloc::{format, string::String, vec::Vec};
use fsproto::wire::{EACCES, EEXIST, EISDIR, ENOENT, ESTALE};

/// A file-service session of the user. Error values are the file service's error numbers.
pub trait UserFs {
    /// Size, whether it is a directory, and the permission bits.
    fn stat(&mut self, path: &str) -> Result<(u64, bool, u16), i32>;
    /// Whether the name itself is a directory: a symbolic link is not one, whatever it names.
    fn is_dir_name(&mut self, path: &str) -> Result<bool, i32>;
    fn ident(&mut self, path: &str) -> Result<Ident, i32>;
    fn entry(&mut self, path: &str, index: u32) -> Result<Option<String>, i32>;
    fn read(&mut self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, i32>;
    /// Opens a file for reading: a handle for [UserFs::read_open], and which file it is.
    fn open(&mut self, path: &str) -> Result<(u32, Ident), i32>;
    fn read_open(&mut self, handle: u32, offset: u64, len: usize) -> Result<Vec<u8>, i32>;
    fn close(&mut self, handle: u32);
    /// Writes at `offset`; `truncate` first creates or empties the file.
    fn write(&mut self, path: &str, offset: u64, truncate: bool, data: &[u8])
    -> Result<usize, i32>;
    /// Creates an empty file only its owner can read; EEXIST if the name is taken.
    fn create(&mut self, path: &str) -> Result<(), i32>;
    fn mkdir(&mut self, path: &str) -> Result<(), i32>;
    fn unlink(&mut self, path: &str) -> Result<(), i32>;
    fn rmdir(&mut self, path: &str) -> Result<(), i32>;
    fn rename(&mut self, from: &str, to: &str) -> Result<(), i32>;
    /// A rename that is EEXIST if anything has the name `to`.
    fn rename_new(&mut self, from: &str, to: &str) -> Result<(), i32>;
    fn chmod(&mut self, path: &str, mode: u16) -> Result<(), i32>;
    /// The existing file `to` takes the contents of the file `from`, and `from` is removed.
    /// Only while `to` is the file `expect`; ESTALE otherwise.
    fn replace_from(&mut self, from: &str, to: &str, expect: Ident) -> Result<(), i32>;
}

/// How many names are tried for a temporary file in the home directory.
const MAX_ASIDE: u32 = 100;

/// How many names are tried for the text of saves that were cut off: `recovered-1.txt`, ...
const MAX_RECOVERED: u32 = 1000;

fn aside_name(home: &str, n: u32) -> String {
    format!("{}/.save~{n:02}", home.trim_end_matches('/'))
}

/// The temporary file of a save in progress.
struct Aside {
    /// The name it was asked for under.
    asked: String,
    /// The name it really has.
    real: String,
    file: Ident,
}

/// The document that is being loaded.
struct Loading {
    path: String,
    handle: u32,
    file: Ident,
}

/// One session's file requests.
pub struct Files {
    home: String,
    /// The user the session acts as.
    uid: u32,
    loading: Option<Loading>,
    aside: Option<Aside>,
    /// What earlier sessions left of their saves has been cleared away.
    swept: bool,
}

impl Files {
    pub fn new(home: &str, uid: u32) -> Files {
        Files {
            home: home.into(),
            uid,
            loading: None,
            aside: None,
            swept: false,
        }
    }

    /// Whether only this user (and root) can change what `dir` names and what the names in it
    /// stand for: every directory on the way to it is theirs or root's, and closed to others.
    fn private<F: UserFs>(&self, fs: &mut F, dir: &str) -> bool {
        let mut ok = |at: &str| {
            matches!(fs.stat(at), Ok((_, true, mode)) if mode & 0o022 == 0)
                && fs.ident(at).is_ok_and(|d| d.uid == self.uid || d.uid == 0)
        };
        let mut at = String::new();
        if !dir.starts_with('/') || !ok("/") {
            return false;
        }
        for name in dir.split('/').filter(|n| !n.is_empty()) {
            if name == "." || name == ".." {
                return false;
            }
            at.push('/');
            at.push_str(name);
            if !ok(&at) {
                return false;
            }
        }
        true
    }

    /// The temporary file of the save that asked for it as `path`; ENOENT when that save has
    /// none (any more). Never `path` itself: that can be anybody's file.
    fn staged<F: UserFs>(&self, fs: &mut F, path: &str) -> Result<String, i32> {
        match &self.aside {
            Some(a) if a.asked == path && fs.ident(&a.real) == Ok(a.file) => Ok(a.real.clone()),
            _ => Err(ENOENT),
        }
    }

    pub fn serve<F: UserFs>(&mut self, fs: &mut F, req: FsReq) -> FsRep {
        self.answer(fs, req).unwrap_or_else(FsRep::Err)
    }

    fn answer<F: UserFs>(&mut self, fs: &mut F, req: FsReq) -> Result<FsRep, i32> {
        Ok(match req {
            FsReq::Stat { path } => {
                let (size, dir, mode) = fs.stat(&path)?;
                FsRep::Stat { size, dir, mode }
            }
            FsReq::Entry { path, index } => FsRep::Entry(fs.entry(&path, index)?),
            FsReq::Read { path, offset, len } => {
                FsRep::Data(fs.read(&path, offset, len as usize)?)
            }
            FsReq::Load { path, offset, len } => self.load(fs, path, offset, len as usize)?,
            FsReq::Write {
                path,
                offset,
                truncate,
                data,
            } => FsRep::Wrote(fs.write(&path, offset, truncate, &data)? as u32),
            FsReq::Stage { path, offset, data } => {
                let real = self.staged(fs, &path)?;
                FsRep::Wrote(fs.write(&real, offset, false, &data)? as u32)
            }
            FsReq::Abort { path } => {
                if let Ok(real) = self.staged(fs, &path) {
                    fs.unlink(&real)?;
                }
                self.finished(&path);
                FsRep::Done
            }
            FsReq::Mkdir { path } => {
                fs.mkdir(&path)?;
                FsRep::Done
            }
            FsReq::Remove { path } => {
                if fs.is_dir_name(&path)? {
                    fs.rmdir(&path)?;
                } else {
                    fs.unlink(&path)?;
                }
                FsRep::Done
            }
            FsReq::Create { path } => {
                self.create(fs, path)?;
                FsRep::Done
            }
            FsReq::Commit {
                from,
                to,
                over,
                private,
            } => {
                let mut real = self.staged(fs, &from)?;
                // the temporary file got the name the save is for: it moves out of the way
                if fs.ident(&to) == fs.ident(&real) {
                    real = self.move_aside(fs, &real)?;
                }
                let file = self.commit(fs, &real, &to, over, private)?;
                self.finished(&from);
                FsRep::Saved(file)
            }
        })
    }

    /// The temporary file asked for as `path` is gone.
    fn finished(&mut self, path: &str) {
        if matches!(&self.aside, Some(a) if a.asked == path) {
            self.aside = None;
        }
    }

    fn load<F: UserFs>(
        &mut self,
        fs: &mut F,
        path: String,
        offset: u64,
        len: usize,
    ) -> Result<FsRep, i32> {
        if offset == 0 {
            if let Some(old) = self.loading.take() {
                fs.close(old.handle);
            }
            let (handle, file) = fs.open(&path)?;
            self.loading = Some(Loading { path, handle, file });
        } else if !matches!(&self.loading, Some(l) if l.path == path) {
            // never from a second open: the name may stand for another file by now
            return Err(ESTALE);
        }
        let Some(&Loading { handle, file, .. }) = self.loading.as_ref() else {
            return Err(ESTALE);
        };
        let data = fs.read_open(handle, offset, len);
        if !matches!(&data, Ok(d) if d.len() == len) {
            fs.close(handle);
            self.loading = None;
        }
        Ok(FsRep::Loaded { file, data: data? })
    }

    fn create<F: UserFs>(&mut self, fs: &mut F, path: String) -> Result<(), i32> {
        if let Some(old) = &self.aside {
            let live = self.staged(fs, &old.asked);
            if old.asked == path && live.is_ok() {
                return Err(EEXIST);
            }
            // a save that was given up without removing its temporary file
            if let Ok(real) = live {
                let _ = fs.unlink(&real);
            }
            self.aside = None;
        }
        // a home that others can rearrange is no place for text that is nobody else's business
        if !self.private(fs, &self.home) {
            return Err(EACCES);
        }
        if !self.swept {
            self.sweep(fs);
            self.swept = true;
        }
        for n in 0..MAX_ASIDE {
            let real = aside_name(&self.home, n);
            match fs.create(&real) {
                Ok(()) => {
                    let file = fs.ident(&real).inspect_err(|_| {
                        let _ = fs.unlink(&real);
                    })?;
                    self.aside = Some(Aside {
                        asked: path,
                        real,
                        file,
                    });
                    return Ok(());
                }
                Err(EEXIST) => {}
                Err(e) => return Err(e),
            }
        }
        Err(EEXIST)
    }

    /// Gives the temporary file of the save, now called `real`, another of its names.
    fn move_aside<F: UserFs>(&mut self, fs: &mut F, real: &str) -> Result<String, i32> {
        for n in 0..MAX_ASIDE {
            let name = aside_name(&self.home, n);
            match fs.rename_new(real, &name) {
                Ok(()) => {
                    if let Some(a) = &mut self.aside {
                        a.real = name.clone();
                    }
                    return Ok(name);
                }
                Err(EEXIST) => {}
                Err(e) => return Err(e),
            }
        }
        Err(EEXIST)
    }

    /// Clears away the temporary files of saves that were cut off, which would otherwise use up
    /// the names for good. One with text in it may be the only copy of that text: it gets a name
    /// that is free and can be seen. Called before the session's first save, when none of them
    /// can be its own.
    fn sweep<F: UserFs>(&self, fs: &mut F) {
        let home = self.home.trim_end_matches('/');
        let mut next = 1;
        for n in 0..MAX_ASIDE {
            let name = aside_name(&self.home, n);
            if !fs.ident(&name).is_ok_and(|f| f.uid == self.uid) {
                continue;
            }
            match fs.stat(&name) {
                Ok((0, false, _)) => {
                    let _ = fs.unlink(&name);
                }
                Ok((_, false, _)) => {
                    while next <= MAX_RECOVERED {
                        let to = format!("{home}/recovered-{next}.txt");
                        next += 1;
                        if fs.rename_new(&name, &to) != Err(EEXIST) {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Gives the finished file `from` the name `to`, and says which file `to` is then. Until the
    /// one request that does it succeeds, what `to` names is untouched. A file that is there takes
    /// the contents and stays the same file, so nothing about its owner, group or mode has to be
    /// reproduced (which the user often could not).
    fn commit<F: UserFs>(
        &self,
        fs: &mut F,
        from: &str,
        to: &str,
        over: Option<Ident>,
        private: bool,
    ) -> Result<Ident, i32> {
        if let Some(file) = over {
            match fs.stat(to) {
                Ok((_, true, _)) => return Err(EISDIR),
                Ok((_, false, _)) => {
                    fs.replace_from(from, to, file)?;
                    return Ok(file);
                }
                // gone since it was loaded: only the user can have done that in a directory of
                // their own, and then it is made again. Elsewhere a new file would be one for
                // others to read.
                Err(ENOENT) => {
                    let dir = match to.rfind('/') {
                        Some(0) | None => "/",
                        Some(i) => &to[..i],
                    };
                    if !self.private(fs, dir) {
                        return Err(ESTALE);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        let file = fs.ident(from)?;
        // under the name of a temporary file it is as private as one
        let private = private || (0..MAX_ASIDE).any(|n| aside_name(&self.home, n) == to);
        fs.chmod(from, if private { 0o600 } else { 0o644 })?;
        fs.rename_new(from, to)?;
        Ok(file)
    }
}
