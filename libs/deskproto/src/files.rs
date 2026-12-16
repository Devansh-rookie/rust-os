//! The file requests of the desktop's applications, carried out with the signed-in user's
//! file-service session: what the session daemon does with an [FsReq]. Over a trait, so host tests
//! run it against the real file service.
//!
//! The Editor saves in three steps: `Create` a temporary file beside the target, `Write` the text
//! to it, `Commit` it under the target's name. Whether the user may save is a question about the
//! target alone, and the commit keeps it that way: an existing file takes the temporary file's
//! contents and stays the same file, with its owner, group and mode, and a temporary file for which
//! the target's directory has no room is put in the user's home instead.
use crate::{FsRep, FsReq};
use alloc::{format, string::String, vec::Vec};
use fsproto::wire::{EACCES, EEXIST, EISDIR, ENOENT};

/// A file-service session of the user. Error values are the file service's error numbers.
pub trait UserFs {
    /// Size, whether it is a directory, and the permission bits.
    fn stat(&mut self, path: &str) -> Result<(u64, bool, u16), i32>;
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
    fn replace_from(&mut self, from: &str, to: &str) -> Result<(), i32>;
}

/// How many names are tried for a temporary file in the home directory.
const MAX_ASIDE: u32 = 100;

/// One session's file requests.
pub struct Files {
    home: String,
    /// A temporary file that was asked for in a directory the user cannot create files in: the
    /// name it was asked for under, and the name it really has.
    aside: Option<(String, String)>,
}

impl Files {
    pub fn new(home: &str) -> Files {
        Files {
            home: home.into(),
            aside: None,
        }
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
                FsRep::Data(fs.read(&path, offset, len as usize)?)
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
                FsRep::Done
            }
            FsReq::Create { path } => {
                self.create(fs, path)?;
                FsRep::Done
            }
            FsReq::Commit { from, to, replace } => {
                let real = String::from(self.real(&from));
                commit(fs, &real, &to, replace)?;
                if real != from {
                    self.aside = None;
                }
                FsRep::Done
            }
        })
    }

    fn create<F: UserFs>(&mut self, fs: &mut F, path: String) -> Result<(), i32> {
        match fs.create(&path) {
            Err(EACCES) => {}
            other => return other,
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
}

/// Gives the finished file `from` the name `to`. Until the one request that does it succeeds, what
/// `to` names is untouched. A file that is there takes the contents and stays the same file, so
/// nothing about its owner, group or mode has to be reproduced (which the user often could not).
fn commit<F: UserFs>(fs: &mut F, from: &str, to: &str, replace: bool) -> Result<(), i32> {
    if replace {
        match fs.stat(to) {
            Ok((_, true, _)) => return Err(EISDIR),
            Ok((_, false, _)) => return fs.replace_from(from, to),
            Err(ENOENT) => {}
            Err(e) => return Err(e),
        }
    }
    fs.chmod(from, 0o644)?;
    if replace {
        fs.rename(from, to)
    } else {
        fs.rename_new(from, to)
    }
}
