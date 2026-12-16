//! Whole-file transfers over the daemon's chunked file requests, one request at a time.
use alloc::{format, string::String, vec::Vec};
use deskproto::{FsRep, FsReq, Ident, MAX_DATA};

/// Largest file the desktop's applications load or save.
pub const MAX_FILE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XferError {
    /// The file service refused; a negative error number.
    Fs(i32),
    TooLarge,
    /// A reply that does not answer the request.
    Protocol,
    /// The service took fewer bytes than were sent.
    ShortWrite,
}

impl XferError {
    pub fn message(&self) -> String {
        match self {
            XferError::Fs(e) => errno_message(*e),
            XferError::TooLarge => format!("the file is larger than {} KiB", MAX_FILE / 1024),
            XferError::Protocol => "the file service sent an unexpected reply".into(),
            XferError::ShortWrite => "the file service took only part of the data".into(),
        }
    }
}

/// The error the desktop reports for a request that could not be carried out because the session
/// daemon is gone (not a number the file service itself uses).
pub const EIO: i32 = -5;

/// Text for a file-service error number.
pub fn errno_message(e: i32) -> String {
    use fsproto::wire::{
        EACCES, EEXIST, EISDIR, ENAMETOOLONG, ENOENT, ENOSPC, ENOTDIR, ENOTEMPTY, ESTALE,
    };
    match e {
        EIO => "the session is not available".into(),
        ENOENT => "no such file or directory".into(),
        EACCES => "permission denied".into(),
        ESTALE => "somebody replaced the file since it was opened".into(),
        EEXIST => "already exists".into(),
        ENOTDIR => "not a directory".into(),
        EISDIR => "is a directory".into(),
        ENOSPC => "no space left".into(),
        ENOTEMPTY => "directory not empty".into(),
        ENAMETOOLONG => "name too long".into(),
        e => format!("file service error {e}"),
    }
}

/// What a transfer wants next.
#[derive(Debug, PartialEq, Eq)]
pub enum Step<T> {
    Request(FsReq),
    Done(T),
    Failed(XferError),
}

/// Reads a whole document, and learns which file it is.
#[derive(Debug)]
pub struct Loader {
    path: String,
    /// The file the chunks so far were read from.
    file: Option<Ident>,
    data: Vec<u8>,
}

impl Loader {
    pub fn start(path: &str) -> (Loader, FsReq) {
        let l = Loader {
            path: path.into(),
            file: None,
            data: Vec::new(),
        };
        let r = l.next();
        (l, r)
    }

    fn next(&self) -> FsReq {
        FsReq::Load {
            path: self.path.clone(),
            offset: self.data.len() as u64,
            len: MAX_DATA as u32,
        }
    }

    pub fn reply(&mut self, rep: FsRep) -> Step<(Ident, Vec<u8>)> {
        match rep {
            FsRep::Loaded { file, data: d } => {
                if *self.file.get_or_insert(file) != file {
                    return Step::Failed(XferError::Protocol);
                }
                if self.data.len() + d.len() > MAX_FILE {
                    return Step::Failed(XferError::TooLarge);
                }
                let last = d.len() < MAX_DATA;
                self.data.extend_from_slice(&d);
                if last {
                    Step::Done((file, core::mem::take(&mut self.data)))
                } else {
                    Step::Request(self.next())
                }
            }
            FsRep::Err(e) => Step::Failed(XferError::Fs(e)),
            _ => Step::Failed(XferError::Protocol),
        }
    }
}

/// Writes a whole file (creating or emptying it first).
#[derive(Debug)]
pub struct Saver {
    path: String,
    data: Vec<u8>,
    sent: usize,
    chunk: usize,
}

impl Saver {
    pub fn start(path: &str, data: Vec<u8>) -> Result<(Saver, FsReq), XferError> {
        if data.len() > MAX_FILE {
            return Err(XferError::TooLarge);
        }
        let mut s = Saver {
            path: path.into(),
            data,
            sent: 0,
            chunk: 0,
        };
        let r = s.next();
        Ok((s, r))
    }

    fn next(&mut self) -> FsReq {
        let end = (self.sent + MAX_DATA).min(self.data.len());
        self.chunk = end - self.sent;
        FsReq::Write {
            path: self.path.clone(),
            offset: self.sent as u64,
            truncate: self.sent == 0,
            data: self.data[self.sent..end].to_vec(),
        }
    }

    pub fn reply(&mut self, rep: FsRep) -> Step<()> {
        match rep {
            FsRep::Wrote(n) if n as usize == self.chunk => {
                self.sent += self.chunk;
                if self.sent >= self.data.len() {
                    Step::Done(())
                } else {
                    Step::Request(self.next())
                }
            }
            FsRep::Wrote(_) => Step::Failed(XferError::ShortWrite),
            FsRep::Err(e) => Step::Failed(XferError::Fs(e)),
            _ => Step::Failed(XferError::Protocol),
        }
    }
}
