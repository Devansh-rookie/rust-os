//! The file requests of the desktop's applications, carried out with the signed-in user's
//! file-service session: what the session daemon does with an [FsReq]. Over a trait, so host tests
//! run it against the real file service.
//!
//! The Editor saves in three steps: `Create` a temporary file beside the target, `Write` the text
//! to it, `Commit` it under the target's name. Whether the user may save is a question about the
//! target alone, and the commit keeps it that way: an existing file takes the temporary file's
//! contents and stays the same file, with its owner, group and mode, and a temporary file for which
//! the target's directory has no room is put in the user's home instead.
//!
//! Other users may be able to change what a name stands for between the requests. So the temporary
//! file is only put beside the target in a directory that is the user's alone (anywhere else it
//! goes to the home, where nobody can swap it for a file of theirs before the text is written), and
//! a commit to a file the Editor loaded happens only while the name still stands for that file,
//! with that owner.
use crate::{FsRep, FsReq};
use alloc::{format, string::String, vec::Vec};
use fsproto::wire::{EACCES, EEXIST, EISDIR, ENOENT, ESTALE};

/// Which file a name stands for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ident {
    pub ino: u64,
    /// The owner: inode numbers are used again.
    pub uid: u32,
}

/// A file-service session of the user. Error values are the file service's error numbers.
pub trait UserFs {
    /// Size, whether it is a directory, and the permission bits.
    fn stat(&mut self, path: &str) -> Result<(u64, bool, u16), i32>;
    fn ident(&mut self, path: &str) -> Result<Ident, i32>;
    fn entry(&mut self, path: &str, index: u32) -> Result<Option<String>, i32>;
    fn read(&mut self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, i32>;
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
/// How many opened files are remembered for their next save; the oldest is forgotten first.
const MAX_REMEMBERED: usize = 32;

/// One session's file requests.
pub struct Files {
    home: String,
    /// The user the session acts as.
    uid: u32,
    /// The files that were opened or saved, by path, as they were then; the newest last.
    seen: Vec<(String, Ident)>,
    /// A temporary file that was asked for in a directory the user cannot create files in: the
    /// name it was asked for under, and the name it really has.
    aside: Option<(String, String)>,
}

impl Files {
    pub fn new(home: &str, uid: u32) -> Files {
        Files {
            home: home.into(),
            uid,
            seen: Vec::new(),
            aside: None,
        }
    }

    fn remember(&mut self, path: &str, id: Ident) {
        self.forget(path);
        if self.seen.len() >= MAX_REMEMBERED {
            self.seen.remove(0);
        }
        self.seen.push((path.into(), id));
    }

    fn forget(&mut self, path: &str) {
        self.seen.retain(|(p, _)| p != path);
    }

    fn remembered(&self, path: &str) -> Option<Ident> {
        let found = self.seen.iter().find(|(p, _)| p == path);
        found.map(|(_, id)| *id)
    }

    /// Whether only this user can change what the names in the directory of `path` stand for.
    fn private<F: UserFs>(&self, fs: &mut F, path: &str) -> bool {
        let dir = match path.rfind('/') {
            Some(0) | None => "/",
            Some(i) => &path[..i],
        };
        matches!(fs.stat(dir), Ok((_, true, mode)) if mode & 0o022 == 0)
            && fs.ident(dir).is_ok_and(|d| d.uid == self.uid)
    }

    fn real<'a>(&'a self, path: &'a str) -> &'a str {
        match &self.aside {
            Some((asked, real)) if asked == path => real,
            _ => path,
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
                // a file is opened with a read from its start; which file it is, is asked first
                let id = match offset {
                    0 => Some(fs.ident(&path)?),
                    _ => None,
                };
                let data = fs.read(&path, offset, len as usize)?;
                if let Some(id) = id {
                    self.remember(&path, id);
                }
                FsRep::Data(data)
            }
            FsReq::Write {
                path,
                offset,
                truncate,
                data,
            } => FsRep::Wrote(fs.write(self.real(&path), offset, truncate, &data)? as u32),
            FsReq::Mkdir { path } => {
                fs.mkdir(&path)?;
                FsRep::Done
            }
            FsReq::Remove { path } => {
                let real = String::from(self.real(&path));
                if fs.stat(&real)?.1 {
                    fs.rmdir(&real)?;
                } else {
                    fs.unlink(&real)?;
                }
                if real != path {
                    self.aside = None;
                }
                self.forget(&path);
                FsRep::Done
            }
            FsReq::Create { path } => {
                self.create(fs, path)?;
                FsRep::Done
            }
            FsReq::Commit { from, to, replace } => {
                let real = String::from(self.real(&from));
                self.commit(fs, &real, &to, replace)?;
                if real != from {
                    self.aside = None;
                }
                FsRep::Done
            }
        })
    }

    fn create<F: UserFs>(&mut self, fs: &mut F, path: String) -> Result<(), i32> {
        if self.private(fs, &path) {
            match fs.create(&path) {
                Err(EACCES) => {}
                other => return other,
            }
        }
        // a save that was given up without removing its temporary file
        if let Some((_, old)) = self.aside.take() {
            let _ = fs.unlink(&old);
        }
        for n in 0..MAX_ASIDE {
            let real = format!("{}/.save~{n:02}", self.home.trim_end_matches('/'));
            match fs.create(&real) {
                Ok(()) => {
                    self.aside = Some((path, real));
                    return Ok(());
                }
                Err(EEXIST) => {}
                // nowhere to put it: the answer is about the directory that was asked for
                Err(_) => break,
            }
        }
        Err(EACCES)
    }

    /// Gives the finished file `from` the name `to`. Until the one request that does it succeeds,
    /// what `to` names is untouched. A file that is there takes the contents and stays the same
    /// file, so nothing about its owner, group or mode has to be reproduced (which the user often
    /// could not).
    fn commit<F: UserFs>(
        &mut self,
        fs: &mut F,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<(), i32> {
        if replace {
            let seen = self.remembered(to);
            match fs.stat(to) {
                Ok((_, true, _)) => return Err(EISDIR),
                Ok((_, false, _)) => {
                    let id = match seen {
                        Some(id) => id,
                        None => fs.ident(to)?,
                    };
                    fs.replace_from(from, to, id)?;
                    self.remember(to, id);
                    return Ok(());
                }
                // gone since it was opened: only the user can have done that in a directory of
                // their own. Elsewhere a new file would be one for others to read.
                Err(ENOENT) if seen.is_some() && !self.private(fs, to) => return Err(ESTALE),
                Err(ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        let id = fs.ident(from)?;
        fs.chmod(from, 0o644)?;
        if replace {
            fs.rename(from, to)?;
        } else {
            fs.rename_new(from, to)?;
        }
        self.remember(to, id);
        Ok(())
    }
}
