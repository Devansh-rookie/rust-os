//! Client of the file service: connects over IPC and moves bulk data through shared memory.
//!
//! One request is in flight at a time per client. Every call has a timeout, so a dead or stuck
//! server surfaces as an error instead of hanging the caller.
use crate::*;
use fsproto::wire::*;

/// A negative status from the server or the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsError(pub i32);

pub type Res<T> = Result<T, FsError>;

/// Errors that come from encoding a request locally.
const E_ENCODE: i32 = EINVAL;

pub struct Fs {
    ep: u64,
    reply: u64,
    /// The transfer buffer, kept to attach it again should the service drop the session.
    shm: u64,
}

fn wire(e: WireError) -> FsError {
    let _ = e; // every local encoding failure is an invalid argument for the caller
    FsError(E_ENCODE)
}

impl Fs {
    /// Connects through `ep`, a send capability whose badge identifies this client to the server.
    pub fn connect(ep: u64) -> Res<Fs> {
        let reply = ep_create();
        if reply < 0 {
            return Err(FsError(reply as i32));
        }
        let mut fs = Fs {
            ep,
            reply: reply as u64,
            shm: NO_CAP,
        };
        // 1. give the server a send-only endpoint to answer on
        let tx = cap_derive(fs.reply, R_SEND | R_GRANT);
        if tx < 0 {
            return Err(FsError(tx as i32));
        }
        let r = fs.call_with(Request::AttachReply, tx as u64);
        cap_close(tx as u64);
        r?;
        // 2. share the transfer buffer
        let shm = shm_create(BUF_PAGES as u64);
        if shm < 0 {
            return Err(FsError(shm as i32));
        }
        let m = shm_map(shm as u64, SHM_BASE);
        if m < 0 {
            return Err(FsError(m as i32));
        }
        fs.shm = shm as u64;
        fs.attach_buffer()?;
        Ok(fs)
    }

    fn attach_buffer(&self) -> Res<()> {
        let tx = cap_derive(self.shm, R_MAP | R_WRITE | R_GRANT);
        if tx < 0 {
            return Err(FsError(tx as i32));
        }
        let r = self.call_with(
            Request::AttachShm {
                pages: BUF_PAGES as u32,
            },
            tx as u64,
        );
        cap_close(tx as u64);
        r.map(|_| ())
    }

    /// For after a call that got no answer in time: the service gets a new endpoint to answer on, so
    /// that the answer to that call, if it still comes, is not taken for the answer to a later one.
    /// The service takes requests in order, so once this has succeeded it is done with the earlier
    /// call. The identity and the buffer stay. The session may not have: the service drops one that
    /// sends anything else while an answer is owed (the Close of a [File] dropped on the timeout,
    /// say), and makes a new one here, which is given the buffer again. Files that were open in the
    /// old one are closed then.
    pub fn reattach(&mut self) -> Res<()> {
        let reply = ep_create();
        if reply < 0 {
            return Err(FsError(reply as i32));
        }
        cap_close(self.reply);
        self.reply = reply as u64;
        let tx = cap_derive(self.reply, R_SEND | R_GRANT);
        if tx < 0 {
            return Err(FsError(tx as i32));
        }
        let r = self.call_with(Request::AttachReply, tx as u64);
        cap_close(tx as u64);
        r?;
        match self.attach_buffer() {
            // EBUSY: the session is the old one and still has it
            Ok(()) | Err(FsError(EBUSY)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Ends the client side of the session: the transfer buffer is unmapped (so another session
    /// can be opened in this process) and the reply endpoint is closed. The caller ends the identity
    /// at the service (unbind or revoke) and closes the capability it connected with.
    pub fn close(self) {
        shm_unmap(SHM_BASE);
        cap_close(self.shm);
        cap_close(self.reply);
    }

    fn call(&self, req: Request) -> Res<Reply> {
        self.call_with(req, NO_CAP)
    }

    fn call_with(&self, req: Request, xfer: u64) -> Res<Reply> {
        rpc(self.ep, self.reply, req, xfer)
    }

    /// Asks the service for a session of its own for a child process, with this session's identity.
    /// Returns (a send capability to give the child, its badge); the child attaches with
    /// [Fs::connect]. The badge is needed to [Fs::revoke] the session when the child is gone.
    pub fn delegate(&self) -> Res<(u64, u64)> {
        let (r, cap) = rpc_cap(self.ep, self.reply, Request::Delegate, NO_CAP)?;
        if cap < 0 {
            return Err(FsError(EPROTO)); // the service answered OK without the capability
        }
        Ok((cap as u64, r.a))
    }

    /// Ends a session made by [Fs::delegate]; the service closes its files and frees its buffer.
    pub fn revoke(&self, badge: u64) -> Res<()> {
        self.call(Request::Revoke { badge }).map(|_| ())
    }

    /// Takes back an open file that was given up with [File::into_handle].
    pub fn file(&self, handle: u32) -> File<'_> {
        File {
            fs: self,
            h: handle,
        }
    }

    pub fn open(&self, path: &str, flags: u32) -> Res<File<'_>> {
        let r = self.call(Request::Open { flags, path })?;
        Ok(File {
            fs: self,
            h: r.a as u32,
        })
    }
    pub fn mkdir(&self, path: &str) -> Res<()> {
        self.call(Request::Mkdir { path }).map(|_| ())
    }
    pub fn unlink(&self, path: &str) -> Res<()> {
        self.call(Request::Unlink { path }).map(|_| ())
    }
    pub fn rmdir(&self, path: &str) -> Res<()> {
        self.call(Request::Rmdir { path }).map(|_| ())
    }
    pub fn rename(&self, from: &str, to: &str) -> Res<()> {
        self.call(Request::Rename { from, to }).map(|_| ())
    }
    /// Like [Fs::rename], but EEXIST instead of replacing anything at `to`.
    pub fn rename_new(&self, from: &str, to: &str) -> Res<()> {
        self.call(Request::RenameNew { from, to }).map(|_| ())
    }
    /// Gives the existing file `to` the contents of the file `from` and removes `from`, in one
    /// step. `to` keeps its owner, group and mode.
    pub fn replace_from(&self, from: &str, to: &str) -> Res<()> {
        self.call(Request::ReplaceFrom { from, to }).map(|_| ())
    }
    /// [Fs::replace_from], only while `to` is still the file [Fs::ident] gave as `(ino, uid)`
    /// (ESTALE otherwise).
    pub fn replace_from_if(&self, from: &str, to: &str, (ino, uid): (u64, u32)) -> Res<()> {
        let r = Request::ReplaceFromIf { from, to, ino, uid };
        self.call(r).map(|_| ())
    }
    /// (file id, owning uid) of the file a path names (see [Request::Ident]).
    pub fn ident(&self, path: &str) -> Res<(u64, u32)> {
        let r = self.call(Request::Ident { path })?;
        Ok((r.a, r.b as u32))
    }
    pub fn chmod(&self, path: &str, mode: u16) -> Res<()> {
        self.call(Request::Chmod { path, mode }).map(|_| ())
    }
    /// Changes owner and/or group; None leaves it as it is.
    pub fn chown(&self, path: &str, uid: Option<u32>, gid: Option<u32>) -> Res<()> {
        let r = Request::Chown {
            path,
            uid: uid.unwrap_or(NO_ID),
            gid: gid.unwrap_or(NO_ID),
        };
        self.call(r).map(|_| ())
    }
    /// (uid, gid) this session acts as, as the file service sees it.
    pub fn whoami(&self) -> Res<(u32, u32)> {
        let r = self.call(Request::Whoami)?;
        Ok((r.a as u32, r.b as u32))
    }
    /// Size and activity of the disk behind the file service (None without one), and whether it is
    /// read-only.
    pub fn statfs(&self) -> Res<Option<(FsStat, bool)>> {
        let r = self.call(Request::StatFs)?;
        match r.a as usize {
            0 => Ok(None),
            FsStat::BYTES => {
                let mut b = [0u8; FsStat::BYTES];
                // SAFETY: as in File::read: the transfer buffer is mapped at SHM_BASE and holds at
                // least FsStat::BYTES bytes; the server is idle until the next request.
                unsafe { core::ptr::copy_nonoverlapping(shm_slice(), b.as_mut_ptr(), b.len()) };
                Ok(Some((FsStat::from_bytes(&b), r.b == 1)))
            }
            _ => Err(FsError(EPROTO)),
        }
    }
    /// (uid, gid) owning a file.
    pub fn owner(&self, path: &str) -> Res<(u32, u32)> {
        let r = self.call(Request::Owner { path })?;
        Ok((r.a as u32, r.b as u32))
    }
    pub fn stat(&self, path: &str) -> Res<StatInfo> {
        Ok(StatInfo::from_reply(&self.call(Request::Stat { path })?))
    }
    /// The index-th entry name of a directory, or None past the end.
    pub fn read_dir(&self, path: &str, index: u32) -> Res<Option<Name>> {
        let r = self.call(Request::ReadDir { path, index })?;
        if r.status == END {
            return Ok(None);
        }
        Ok(Some(Name::new(r.name())))
    }
}

/// Puts the data of the next request into the buffer shared with the file service.
fn fill_buffer(data: &[u8]) {
    assert!(data.len() <= BUF_SIZE);
    // SAFETY: as in read: the buffer is mapped, and the data fits it.
    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), shm_slice(), data.len()) };
}

impl fsproto::sysfs::SystemFs for Fs {
    fn size(&mut self, path: &str) -> Result<Option<u64>, i32> {
        match self.stat(path) {
            Ok(st) => Ok(Some(st.size)),
            Err(FsError(ENOENT)) => Ok(None),
            Err(e) => Err(e.0),
        }
    }
    fn mkdir(&mut self, path: &str) -> Result<(), i32> {
        Fs::mkdir(self, path).map_err(|e| e.0)
    }
    fn chmod(&mut self, path: &str, mode: u16) -> Result<(), i32> {
        Fs::chmod(self, path, mode).map_err(|e| e.0)
    }
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), i32> {
        Fs::chown(self, path, Some(uid), Some(gid)).map_err(|e| e.0)
    }
    fn write_new(&mut self, path: &str, data: &[u8]) -> Result<(), i32> {
        let f = self
            .open(path, O_WRITE | O_CREATE | O_EXCL | O_PRIVATE)
            .map_err(|e| e.0)?;
        if f.write(0, data).map_err(|e| e.0)? != data.len() {
            return Err(ENOSPC);
        }
        f.close().map_err(|e| e.0)
    }
    fn rename(&mut self, from: &str, to: &str) -> Result<(), i32> {
        Fs::rename(self, from, to).map_err(|e| e.0)
    }
    fn unlink(&mut self, path: &str) -> Result<(), i32> {
        Fs::unlink(self, path).map_err(|e| e.0)
    }
    fn replace(&mut self, path: &str, data: &[u8]) -> Result<(), i32> {
        let f = self.open(path, O_WRITE).map_err(|e| e.0)?;
        f.replace(data).map_err(|e| e.0)?;
        f.close().map_err(|e| e.0)
    }
}

/// A directory entry name (fixed capacity, no allocation).
#[derive(Clone, Copy)]
pub struct Name {
    buf: [u8; MAX_PATH],
    len: usize,
}

impl Name {
    fn new(s: &str) -> Name {
        let mut buf = [0u8; MAX_PATH];
        buf[..s.len()].copy_from_slice(s.as_bytes());
        Name { buf, len: s.len() }
    }
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

/// An open file. Closed on drop (errors on that implicit close are ignored, as with std::fs::File);
/// call `close` to see them.
pub struct File<'a> {
    fs: &'a Fs,
    h: u32,
}

fn shm_slice() -> *mut u8 {
    SHM_BASE as *mut u8
}

impl File<'_> {
    pub fn handle(&self) -> u32 {
        self.h
    }

    /// Keeps the file open beyond this value, for a caller that holds it across other uses of the
    /// session. [Fs::file] takes it back.
    pub fn into_handle(self) -> u32 {
        let h = self.h;
        core::mem::forget(self);
        h
    }

    /// [Fs::ident] of the file that is open, whatever its name stands for by now.
    pub fn ident(&self) -> Res<(u64, u32)> {
        let r = self.fs.call(Request::Fident { handle: self.h })?;
        Ok((r.a, r.b as u32))
    }

    /// Reads at offset; returns the number of bytes (0 at end of file). Large reads are chunked
    /// through the shared buffer.
    pub fn read(&self, offset: u64, buf: &mut [u8]) -> Res<usize> {
        let mut done = 0;
        while done < buf.len() {
            let want = (buf.len() - done).min(BUF_SIZE);
            let r = self.fs.call(Request::Read {
                handle: self.h,
                offset: offset + done as u64,
                len: want as u32,
            })?;
            let n = r.a as usize;
            if n > want {
                return Err(FsError(EPROTO));
            }
            // SAFETY: the transfer buffer of BUF_SIZE bytes is mapped at SHM_BASE by Fs::connect and
            // n <= want <= BUF_SIZE; the server is idle until the next request.
            unsafe { core::ptr::copy_nonoverlapping(shm_slice(), buf[done..].as_mut_ptr(), n) };
            done += n;
            if n < want {
                break; // end of file
            }
        }
        Ok(done)
    }

    /// Writes all of data at offset (chunked through the shared buffer).
    pub fn write(&self, offset: u64, data: &[u8]) -> Res<usize> {
        let mut done = 0;
        while done < data.len() {
            let n = (data.len() - done).min(BUF_SIZE);
            fill_buffer(&data[done..done + n]);
            let r = self.fs.call(Request::Write {
                handle: self.h,
                offset: offset + done as u64,
                len: n as u32,
            })?;
            if r.a as usize != n {
                return Err(FsError(EPROTO));
            }
            done += n;
        }
        Ok(done)
    }

    /// Makes `data` the whole contents of the file, in one step: a failure or a power cut leaves
    /// the old contents. At most [BUF_SIZE] bytes (EINVAL otherwise): it is a single request.
    pub fn replace(&self, data: &[u8]) -> Res<()> {
        if data.len() > BUF_SIZE {
            return Err(FsError(EINVAL));
        }
        fill_buffer(data);
        self.fs
            .call(Request::Replace {
                handle: self.h,
                len: data.len() as u32,
            })
            .map(|_| ())
    }

    pub fn truncate(&self, len: u64) -> Res<()> {
        self.fs
            .call(Request::Truncate {
                handle: self.h,
                len,
            })
            .map(|_| ())
    }
    pub fn stat(&self) -> Res<StatInfo> {
        Ok(StatInfo::from_reply(
            &self.fs.call(Request::Fstat { handle: self.h })?,
        ))
    }
    pub fn close(self) -> Res<()> {
        let r = self.fs.call(Request::Close { handle: self.h }).map(|_| ());
        core::mem::forget(self);
        r
    }
}

impl Drop for File<'_> {
    fn drop(&mut self) {
        let _ = self.fs.call(Request::Close { handle: self.h });
    }
}

/// The control channel of the file service: the unbadged capability. Whoever holds it decides which
/// user each badge acts as.
pub struct Control {
    ep: u64,
    reply: u64,
}

impl Control {
    /// Connects through `ep`, a send capability without a badge.
    pub fn connect(ep: u64) -> Res<Control> {
        let reply = ep_create();
        if reply < 0 {
            return Err(FsError(reply as i32));
        }
        let c = Control {
            ep,
            reply: reply as u64,
        };
        let tx = cap_derive(c.reply, R_SEND | R_GRANT);
        if tx < 0 {
            return Err(FsError(tx as i32));
        }
        let r = c.call(Request::AttachReply, tx as u64);
        cap_close(tx as u64);
        r.map(|_| c)
    }

    fn call(&self, req: Request, xfer: u64) -> Res<Reply> {
        rpc(self.ep, self.reply, req, xfer)
    }

    /// Makes sessions arriving with `badge` act as this user.
    pub fn bind(&self, badge: u64, uid: u32, gid: u32, groups: &[u32]) -> Res<()> {
        let mut g = [0u32; MAX_GROUPS];
        if groups.len() > MAX_GROUPS {
            return Err(FsError(EINVAL));
        }
        g[..groups.len()].copy_from_slice(groups);
        let r = Request::Bind {
            badge,
            uid,
            gid,
            groups: g,
            ngroups: groups.len() as u8,
        };
        self.call(r, NO_CAP).map(|_| ())
    }

    /// Like [Control::bind], but sessions with this badge can only name things beneath `root` (an
    /// absolute directory path): the sandbox's private root. Never uid 0.
    pub fn bind_confined(
        &self,
        badge: u64,
        uid: u32,
        gid: u32,
        groups: &[u32],
        root: &str,
    ) -> Res<()> {
        let mut g = [0u32; MAX_GROUPS];
        if groups.len() > MAX_GROUPS {
            return Err(FsError(EINVAL));
        }
        g[..groups.len()].copy_from_slice(groups);
        let r = Request::BindConfined {
            badge,
            uid,
            gid,
            groups: g,
            ngroups: groups.len() as u8,
            root,
        };
        self.call(r, NO_CAP).map(|_| ())
    }

    pub fn unbind(&self, badge: u64) -> Res<()> {
        self.call(Request::Unbind { badge }, NO_CAP).map(|_| ())
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        cap_close(self.reply);
    }
}

/// One request and its reply, with timeouts on both halves. A capability that arrives with the
/// reply is closed: only [rpc_cap] callers expect one.
fn rpc(ep: u64, reply: u64, req: Request, xfer: u64) -> Res<Reply> {
    let (r, cap) = rpc_cap(ep, reply, req, xfer)?;
    if cap >= 0 {
        cap_close(cap as u64);
    }
    Ok(r)
}

/// Like [rpc], also returning the handle of the capability that came with the reply (-1 = none).
fn rpc_cap(ep: u64, reply: u64, req: Request, xfer: u64) -> Res<(Reply, i64)> {
    let mut m = [0u8; MAX_MSG];
    let n = req.encode(&mut m).map_err(wire)?;
    let s = send_timeout(ep, &m[..n], xfer, CALL_TIMEOUT_MS);
    if s < 0 {
        return Err(FsError(s as i32));
    }
    let mut b = [0u8; 256];
    let (n, cap) = recv_reply(reply, &mut b, CALL_TIMEOUT_MS);
    if n < 0 {
        return Err(FsError(n as i32));
    }
    let r = match Reply::decode(&b[..n as usize]) {
        Ok(r) => r,
        Err(_) => {
            if cap >= 0 {
                cap_close(cap as u64);
            }
            return Err(FsError(EPROTO));
        }
    };
    if r.status < 0 {
        if cap >= 0 {
            cap_close(cap as u64);
        }
        return Err(FsError(r.status));
    }
    Ok((r, cap))
}
