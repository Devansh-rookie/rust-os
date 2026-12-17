//! The session daemon's side of an Editor save, against the real file service with real
//! credentials: Create a temporary file, Write the text, Commit it.
use deskproto::files::{Files, Ident, UserFs};
use deskproto::{FsRep, FsReq};
use fsproto::wire::*;
use fsserver::Server;
use perm::Cred;

const ROOT: u64 = 1;
const ALICE: u64 = 2;
const BOBS: u64 = 3;

struct Service {
    s: Server,
    buf: Vec<u8>,
    badge: u64,
}

impl Service {
    fn call(&mut self, r: Request) -> Result<Reply, i32> {
        let slot = self.s.session_for(self.badge).unwrap();
        let reply = self.s.handle(slot, r, &mut self.buf);
        if reply.status < 0 {
            Err(reply.status)
        } else {
            Ok(reply)
        }
    }

    fn open(&mut self, path: &str, flags: u32) -> Result<u32, i32> {
        Ok(self.call(Request::Open { flags, path })?.a as u32)
    }

    fn close(&mut self, handle: u32) {
        self.call(Request::Close { handle }).unwrap();
    }
}

impl UserFs for Service {
    fn stat(&mut self, path: &str) -> Result<(u64, bool, u16), i32> {
        let st = StatInfo::from_reply(&self.call(Request::Stat { path })?);
        Ok((st.size, st.kind == b'd', st.mode))
    }
    fn is_dir_name(&mut self, path: &str) -> Result<bool, i32> {
        let st = StatInfo::from_reply(&self.call(Request::Lstat { path })?);
        Ok(st.kind == b'd')
    }
    fn ident(&mut self, path: &str) -> Result<Ident, i32> {
        let r = self.call(Request::Ident { path })?;
        Ok(Ident {
            ino: r.a,
            uid: r.b as u32,
        })
    }
    fn entry(&mut self, path: &str, index: u32) -> Result<Option<String>, i32> {
        let r = self.call(Request::ReadDir { path, index })?;
        Ok((r.status != END).then(|| r.name().into()))
    }
    fn read(&mut self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, i32> {
        let handle = self.open(path, O_READ)?;
        let len = len as u32;
        let n = self.call(Request::Read {
            handle,
            offset,
            len,
        });
        let data = n.map(|r| self.buf[..r.a as usize].to_vec());
        Service::close(self, handle);
        data
    }
    fn open(&mut self, path: &str) -> Result<(u32, Ident), i32> {
        let handle = Service::open(self, path, O_READ)?;
        let r = self.call(Request::Fident { handle })?;
        let file = Ident {
            ino: r.a,
            uid: r.b as u32,
        };
        Ok((handle, file))
    }
    fn read_open(&mut self, handle: u32, offset: u64, len: usize) -> Result<Vec<u8>, i32> {
        let len = len as u32;
        let r = self.call(Request::Read {
            handle,
            offset,
            len,
        })?;
        Ok(self.buf[..r.a as usize].to_vec())
    }
    fn close(&mut self, handle: u32) {
        self.call(Request::Close { handle }).unwrap();
    }
    fn write(
        &mut self,
        path: &str,
        offset: u64,
        truncate: bool,
        data: &[u8],
    ) -> Result<usize, i32> {
        let flags = if truncate {
            O_WRITE | O_CREATE | O_TRUNC
        } else {
            O_WRITE
        };
        let handle = self.open(path, flags)?;
        self.buf[..data.len()].copy_from_slice(data);
        let len = data.len() as u32;
        let n = self.call(Request::Write {
            handle,
            offset,
            len,
        });
        Service::close(self, handle);
        Ok(n?.a as usize)
    }
    fn create(&mut self, path: &str) -> Result<(), i32> {
        let handle = self.open(path, O_WRITE | O_CREATE | O_EXCL | O_PRIVATE)?;
        Service::close(self, handle);
        Ok(())
    }
    fn mkdir(&mut self, path: &str) -> Result<(), i32> {
        self.call(Request::Mkdir { path }).map(|_| ())
    }
    fn unlink(&mut self, path: &str) -> Result<(), i32> {
        self.call(Request::Unlink { path }).map(|_| ())
    }
    fn rmdir(&mut self, path: &str) -> Result<(), i32> {
        self.call(Request::Rmdir { path }).map(|_| ())
    }
    fn rename(&mut self, from: &str, to: &str) -> Result<(), i32> {
        self.call(Request::Rename { from, to }).map(|_| ())
    }
    fn rename_new(&mut self, from: &str, to: &str) -> Result<(), i32> {
        self.call(Request::RenameNew { from, to }).map(|_| ())
    }
    fn chmod(&mut self, path: &str, mode: u16) -> Result<(), i32> {
        self.call(Request::Chmod { path, mode }).map(|_| ())
    }
    fn replace_from(&mut self, from: &str, to: &str, expect: Ident) -> Result<(), i32> {
        let Ident { ino, uid } = expect;
        self.call(Request::ReplaceFromIf { from, to, ino, uid })
            .map(|_| ())
    }
}

impl Service {
    fn owner(&mut self, path: &str) -> Result<(u32, u32), i32> {
        let r = self.call(Request::Owner { path })?;
        Ok((r.a as u32, r.b as u32))
    }
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), i32> {
        self.call(Request::Chown { path, uid, gid }).map(|_| ())
    }
}

/// alice's session at the daemon, over a file service that root has prepared.
struct Desk {
    fs: Service,
    files: Files,
    /// What the Editor holds besides its text: the file the document was loaded from or saved as.
    doc: Option<(String, Ident)>,
}

impl Desk {
    fn new() -> Desk {
        let mut s = Server::new(1 << 20);
        s.bind(ROOT, Cred::ROOT).unwrap();
        s.bind(ALICE, Cred::new(1000, 100, &[]).unwrap()).unwrap();
        s.bind(BOBS, Cred::new(1001, 100, &[]).unwrap()).unwrap();
        let mut fs = Service {
            s,
            buf: vec![0; BUF_SIZE],
            badge: ROOT,
        };
        fs.mkdir("/home").unwrap();
        fs.mkdir("/home/alice").unwrap();
        fs.chown("/home/alice", 1000, 100).unwrap();
        fs.mkdir("/srv").unwrap();
        fs.badge = ALICE;
        Desk {
            fs,
            files: Files::new("/home/alice", 1000),
            doc: None,
        }
    }

    fn file(&mut self, path: &str, text: &str, owner: (u32, u32), mode: u16) {
        self.fs.badge = ROOT;
        self.fs.write(path, 0, true, text.as_bytes()).unwrap();
        self.fs.chown(path, owner.0, owner.1).unwrap();
        self.fs.chmod(path, mode).unwrap();
        self.fs.badge = ALICE;
    }

    /// (contents, owner, mode), as root sees them.
    fn look(&mut self, path: &str) -> (String, (u32, u32), u16) {
        self.fs.badge = ROOT;
        let text = String::from_utf8(self.fs.read(path, 0, 4096).unwrap()).unwrap();
        let seen = (
            text,
            self.fs.owner(path).unwrap(),
            self.fs.stat(path).unwrap().2,
        );
        self.fs.badge = ALICE;
        seen
    }

    fn names(&mut self, dir: &str) -> Vec<String> {
        self.fs.badge = ROOT;
        let names = (0..)
            .map_while(|i| self.fs.entry(dir, i).unwrap())
            .collect();
        self.fs.badge = ALICE;
        names
    }

    fn ask(&mut self, req: FsReq) -> FsRep {
        self.files.serve(&mut self.fs, req)
    }

    /// What the Editor does for a save: the reply to the commit, or to the step that failed. A save
    /// that fails after its temporary file was created removes it.
    fn save(&mut self, to: &str, text: &str, replace: bool) -> FsRep {
        self.save_as(to, text, replace, false)
    }

    fn save_as(&mut self, to: &str, text: &str, replace: bool, private: bool) -> FsRep {
        let dir = &to[..to.rfind('/').unwrap()];
        let temp = format!("{dir}/.save~00");
        let path = || temp.clone();
        match self.ask(FsReq::Create { path: path() }) {
            FsRep::Done => {}
            other => return other,
        }
        let wrote = self.ask(FsReq::Stage {
            path: path(),
            offset: 0,
            data: text.as_bytes().to_vec(),
        });
        assert_eq!(wrote, FsRep::Wrote(text.len() as u32));
        // a document that has a file is saved over that file, any other only to a free name
        let over = match &self.doc {
            Some((path, file)) if replace && path == to => Some(*file),
            _ => None,
        };
        let done = self.ask(FsReq::Commit {
            from: path(),
            to: to.into(),
            over,
            private,
        });
        if let FsRep::Saved(file) = done {
            self.doc = Some((to.into(), file));
            return FsRep::Done;
        }
        assert_eq!(self.ask(FsReq::Abort { path: path() }), FsRep::Done);
        done
    }
}

#[test]
fn a_file_of_the_users_own_keeps_its_mode() {
    let mut d = Desk::new();
    d.file("/home/alice/notes", "old", (1000, 100), 0o640);
    d.load("/home/alice/notes");
    assert_eq!(d.save("/home/alice/notes", "new text", true), FsRep::Done);
    assert_eq!(
        d.look("/home/alice/notes"),
        ("new text".into(), (1000, 100), 0o640)
    );
    assert_eq!(d.names("/home/alice"), ["notes"]);
}

#[test]
fn a_file_of_somebody_else_that_everyone_may_write() {
    let mut d = Desk::new();
    d.file("/home/alice/shared", "old", (0, 0), 0o666);
    d.load("/home/alice/shared");
    assert_eq!(d.save("/home/alice/shared", "new text", true), FsRep::Done);
    assert_eq!(
        d.look("/home/alice/shared"),
        ("new text".into(), (0, 0), 0o666)
    );
    assert_eq!(d.names("/home/alice"), ["shared"]);
}

#[test]
fn a_file_of_somebody_else_that_the_users_group_may_write() {
    let mut d = Desk::new();
    d.file("/home/alice/team", "old", (1001, 100), 0o664);
    d.load("/home/alice/team");
    assert_eq!(d.save("/home/alice/team", "new text", true), FsRep::Done);
    assert_eq!(
        d.look("/home/alice/team"),
        ("new text".into(), (1001, 100), 0o664)
    );
}

#[test]
fn a_file_in_a_group_the_user_cannot_give_files_to() {
    let mut d = Desk::new();
    d.file("/home/alice/odd", "old", (1000, 7), 0o644);
    d.load("/home/alice/odd");
    assert_eq!(d.save("/home/alice/odd", "new text", true), FsRep::Done);
    assert_eq!(
        d.look("/home/alice/odd"),
        ("new text".into(), (1000, 7), 0o644)
    );
}

#[test]
fn a_writable_file_in_a_directory_that_is_not() {
    let mut d = Desk::new();
    d.file("/srv/board", "old", (0, 0), 0o666);
    d.load("/srv/board");
    assert_eq!(d.save("/srv/board", "new text", true), FsRep::Done);
    assert_eq!(d.look("/srv/board"), ("new text".into(), (0, 0), 0o666));
    assert_eq!(d.names("/srv"), ["board"]);
    assert_eq!(d.names("/home/alice"), [] as [&str; 0]);
}

#[test]
fn a_file_the_user_may_not_write_is_refused_and_nothing_is_left_behind() {
    let mut d = Desk::new();
    d.file("/home/alice/roots", "old", (0, 0), 0o644);
    d.load("/home/alice/roots");
    assert_eq!(
        d.save("/home/alice/roots", "new text", true),
        FsRep::Err(EACCES)
    );
    assert_eq!(d.look("/home/alice/roots"), ("old".into(), (0, 0), 0o644));
    assert_eq!(d.names("/home/alice"), ["roots"]);
    d.file("/srv/roots", "old", (0, 0), 0o644);
    d.load("/srv/roots");
    assert_eq!(d.save("/srv/roots", "new text", true), FsRep::Err(EACCES));
    assert_eq!(d.look("/srv/roots"), ("old".into(), (0, 0), 0o644));
    assert_eq!(d.names("/home/alice"), ["roots"]);
}

#[test]
fn nothing_new_can_be_made_in_a_directory_that_is_not_writable() {
    let mut d = Desk::new();
    assert_eq!(d.save("/srv/mine", "text", true), FsRep::Err(EACCES));
    assert_eq!(d.save("/srv/mine", "text", false), FsRep::Err(EACCES));
    assert!(d.names("/srv").is_empty());
    assert!(d.names("/home/alice").is_empty());
}

#[test]
fn a_new_file_is_readable_and_the_users() {
    let mut d = Desk::new();
    assert_eq!(d.save("/home/alice/fresh", "text", true), FsRep::Done);
    assert_eq!(
        d.look("/home/alice/fresh"),
        ("text".into(), (1000, 100), 0o644)
    );
}

#[test]
fn a_new_document_does_not_take_a_name_that_is_somebodys() {
    let mut d = Desk::new();
    d.file("/home/alice/untitled.txt", "kept", (1000, 100), 0o644);
    assert_eq!(
        d.save("/home/alice/untitled.txt", "text", false),
        FsRep::Err(EEXIST)
    );
    assert_eq!(d.look("/home/alice/untitled.txt").0, "kept");
    assert_eq!(
        d.save("/home/alice/untitled-2.txt", "text", false),
        FsRep::Done
    );
}

#[test]
fn until_the_commit_the_target_is_untouched() {
    let mut d = Desk::new();
    d.file("/srv/board", "old", (0, 0), 0o666);
    let temp = || String::from("/srv/.save~00");
    assert_eq!(d.ask(FsReq::Create { path: temp() }), FsRep::Done);
    for offset in [0, 4] {
        let data = b"half".to_vec();
        let req = FsReq::Stage {
            path: temp(),
            offset,
            data,
        };
        assert_eq!(d.ask(req), FsRep::Wrote(4));
        assert_eq!(d.look("/srv/board").0, "old");
    }
}

const BOB: (u32, u32) = (1001, 100);

impl Desk {
    /// What the Editor does to open a file it then accepts. The reply is shortened to the text.
    fn load(&mut self, path: &str) -> FsRep {
        match self.read_document(path, 0) {
            FsRep::Loaded { file, data } => {
                self.doc = Some((path.into(), file));
                FsRep::Data(data)
            }
            other => other,
        }
    }

    fn read_document(&mut self, path: &str, offset: u64) -> FsRep {
        self.ask(FsReq::Load {
            path: path.into(),
            offset,
            len: 800,
        })
    }

    /// A directory that belongs to somebody else, who can put what they like under its names.
    fn bobs_dir(&mut self, path: &str, mode: u16) {
        self.fs.badge = ROOT;
        self.fs.mkdir(path).unwrap();
        self.fs.chown(path, BOB.0, BOB.1).unwrap();
        self.fs.chmod(path, mode).unwrap();
        self.fs.badge = ALICE;
    }

    fn remove(&mut self, path: &str) {
        self.fs.badge = ROOT;
        self.fs.unlink(path).unwrap();
        self.fs.badge = ALICE;
    }
}

#[test]
fn a_file_that_was_swapped_for_somebody_elses_since_it_was_opened() {
    let mut d = Desk::new();
    d.bobs_dir("/srv/bob", 0o755);
    d.file("/srv/bob/notes", "text", (1000, 100), 0o644);
    assert_eq!(d.load("/srv/bob/notes"), FsRep::Data(b"text".to_vec()));
    d.remove("/srv/bob/notes");
    d.file("/srv/bob/notes", "text", BOB, 0o666);
    assert_eq!(
        d.save("/srv/bob/notes", "private", true),
        FsRep::Err(ESTALE)
    );
    assert_eq!(d.look("/srv/bob/notes"), ("text".into(), BOB, 0o666));
    assert_eq!(d.names("/srv/bob"), ["notes"]);
    assert!(d.names("/home/alice").is_empty());
}

#[test]
fn a_file_that_changed_hands_since_it_was_opened() {
    let mut d = Desk::new();
    d.file("/srv/notes", "text", (1000, 100), 0o644);
    assert_eq!(d.load("/srv/notes"), FsRep::Data(b"text".to_vec()));
    d.fs.badge = ROOT;
    d.fs.chown("/srv/notes", BOB.0, BOB.1).unwrap();
    d.fs.chmod("/srv/notes", 0o666).unwrap();
    d.fs.badge = ALICE;
    assert_eq!(d.save("/srv/notes", "private", true), FsRep::Err(ESTALE));
    assert_eq!(d.look("/srv/notes"), ("text".into(), BOB, 0o666));
}

#[test]
fn a_file_that_was_taken_away_is_not_made_anew_for_others_to_read() {
    let mut d = Desk::new();
    d.bobs_dir("/srv/bob", 0o777);
    d.file("/srv/bob/notes", "text", (1000, 100), 0o600);
    assert_eq!(d.load("/srv/bob/notes"), FsRep::Data(b"text".to_vec()));
    d.remove("/srv/bob/notes");
    assert_eq!(
        d.save("/srv/bob/notes", "private", true),
        FsRep::Err(ESTALE)
    );
    assert!(d.names("/srv/bob").is_empty());
}

#[test]
fn a_file_the_user_took_away_from_a_directory_of_their_own_can_be_saved_again() {
    let mut d = Desk::new();
    d.file("/home/alice/notes", "text", (1000, 100), 0o644);
    assert_eq!(d.load("/home/alice/notes"), FsRep::Data(b"text".to_vec()));
    d.remove("/home/alice/notes");
    assert_eq!(d.save("/home/alice/notes", "again", true), FsRep::Done);
    assert_eq!(d.look("/home/alice/notes").0, "again");
    assert_eq!(d.save("/home/alice/notes", "once more", true), FsRep::Done);
}

#[test]
fn a_file_that_was_removed_and_made_again_under_the_same_name() {
    let mut d = Desk::new();
    d.file("/home/alice/notes", "text", (1000, 100), 0o644);
    assert_eq!(d.load("/home/alice/notes"), FsRep::Data(b"text".to_vec()));
    // rm notes; echo new > notes: same name, same owner, and the inode the old file had
    let slot = d.fs.s.vfs().resolve("/", "/home/alice/notes", true);
    d.remove("/home/alice/notes");
    d.file("/home/alice/notes", "new", (1000, 100), 0o644);
    assert_eq!(d.fs.s.vfs().resolve("/", "/home/alice/notes", true), slot);
    assert_eq!(
        d.save("/home/alice/notes", "text and more", true),
        FsRep::Err(ESTALE)
    );
    assert_eq!(d.look("/home/alice/notes").0, "new");
}

#[test]
fn a_new_file_that_was_swapped_before_the_second_save() {
    let mut d = Desk::new();
    d.bobs_dir("/srv/bob", 0o777);
    assert_eq!(d.save("/srv/bob/fresh", "one", true), FsRep::Done);
    d.remove("/srv/bob/fresh");
    d.file("/srv/bob/fresh", "one", BOB, 0o666);
    assert_eq!(d.save("/srv/bob/fresh", "two", true), FsRep::Err(ESTALE));
    assert_eq!(d.look("/srv/bob/fresh").0, "one");
}

#[test]
fn a_file_of_somebody_else_that_was_opened_and_not_touched_since() {
    let mut d = Desk::new();
    d.bobs_dir("/srv/bob", 0o755);
    d.file("/srv/bob/shared", "old", BOB, 0o666);
    assert_eq!(d.load("/srv/bob/shared"), FsRep::Data(b"old".to_vec()));
    assert_eq!(d.save("/srv/bob/shared", "new text", true), FsRep::Done);
    assert_eq!(d.save("/srv/bob/shared", "newer", true), FsRep::Done);
    assert_eq!(d.look("/srv/bob/shared"), ("newer".into(), BOB, 0o666));
}

#[test]
fn the_text_is_not_written_where_somebody_else_could_put_another_file() {
    let mut d = Desk::new();
    d.bobs_dir("/srv/bob", 0o777);
    d.file("/srv/bob/notes", "text", (1000, 100), 0o644);
    let temp = || String::from("/srv/bob/.save~00");
    assert_eq!(d.ask(FsReq::Create { path: temp() }), FsRep::Done);
    assert_eq!(d.names("/srv/bob"), ["notes"]);
    assert_eq!(d.names("/home/alice"), [".save~00"]);
    assert_eq!(d.ask(FsReq::Abort { path: temp() }), FsRep::Done);
    assert!(d.names("/home/alice").is_empty());
}

impl Desk {
    /// What bob does from a session of his own.
    fn bob(&mut self, f: impl FnOnce(&mut Service)) {
        self.fs.badge = BOBS;
        f(&mut self.fs);
        self.fs.badge = ALICE;
    }

    /// The session ends and its user signs in again: the daemon's state of it is gone.
    fn sign_in_again(&mut self) {
        self.files = Files::new("/home/alice", 1000);
    }
}

#[test]
fn a_file_that_was_swapped_while_the_user_was_signed_out() {
    let mut d = Desk::new();
    d.bobs_dir("/shared", 0o777);
    d.file("/shared/notes", "text", (1000, 100), 0o600);
    assert_eq!(d.load("/shared/notes"), FsRep::Data(b"text".to_vec()));
    d.sign_in_again();
    d.bob(|fs| {
        fs.unlink("/shared/notes").unwrap();
        fs.write("/shared/notes", 0, true, b"bait").unwrap();
        fs.chmod("/shared/notes", 0o666).unwrap();
    });
    assert_eq!(d.save("/shared/notes", "private", true), FsRep::Err(ESTALE));
    assert_eq!(d.look("/shared/notes"), ("bait".into(), BOB, 0o666));
}

#[test]
fn a_file_that_was_taken_away_while_the_user_was_signed_out() {
    let mut d = Desk::new();
    d.bobs_dir("/shared", 0o777);
    d.file("/shared/notes", "text", (1000, 100), 0o600);
    assert_eq!(d.load("/shared/notes"), FsRep::Data(b"text".to_vec()));
    d.sign_in_again();
    d.bob(|fs| fs.unlink("/shared/notes").unwrap());
    assert_eq!(d.save("/shared/notes", "private", true), FsRep::Err(ESTALE));
    assert!(d.names("/shared").is_empty());
}

#[test]
fn a_load_that_the_editor_rejects_changes_nothing_about_the_next_save() {
    let mut d = Desk::new();
    d.bobs_dir("/shared", 0o777);
    d.file("/shared/notes", "text", (1000, 100), 0o600);
    assert_eq!(d.load("/shared/notes"), FsRep::Data(b"text".to_vec()));
    d.bob(|fs| {
        fs.unlink("/shared/notes").unwrap();
        fs.write("/shared/notes", 0, true, b"\0").unwrap();
        fs.chmod("/shared/notes", 0o666).unwrap();
    });
    // the Editor does not take a file with a NUL in it, and keeps the text, the path and the file
    // it has
    let rejected = d.read_document("/shared/notes", 0);
    assert!(matches!(rejected, FsRep::Loaded { data, .. } if data == [0]));
    assert_eq!(d.save("/shared/notes", "private", true), FsRep::Err(ESTALE));
    assert_eq!(d.look("/shared/notes"), ("\0".into(), BOB, 0o666));
}

#[test]
fn a_directory_that_is_swapped_from_above_during_a_save() {
    let mut d = Desk::new();
    d.bobs_dir("/srv/bob", 0o777);
    d.fs.mkdir("/srv/bob/mine").unwrap();
    let temp = || String::from("/srv/bob/mine/.save~00");
    assert_eq!(d.ask(FsReq::Create { path: temp() }), FsRep::Done);
    d.bob(|fs| {
        fs.rename("/srv/bob/mine", "/srv/bob/was").unwrap();
        fs.mkdir("/srv/bob/mine").unwrap();
        fs.write("/srv/bob/mine/.save~00", 0, true, b"").unwrap();
        fs.chmod("/srv/bob/mine/.save~00", 0o666).unwrap();
    });
    let req = FsReq::Stage {
        path: temp(),
        offset: 0,
        data: b"private".to_vec(),
    };
    assert_eq!(d.ask(req), FsRep::Wrote(7));
    assert_eq!(d.look("/srv/bob/mine/.save~00").0, "");
}

#[test]
fn all_chunks_of_a_load_come_from_the_file_that_was_opened() {
    let mut d = Desk::new();
    d.bobs_dir("/shared", 0o777);
    let text = "a".repeat(1000);
    d.file("/shared/notes", &text, (1000, 100), 0o644);
    let FsRep::Loaded { file, data } = d.read_document("/shared/notes", 0) else {
        panic!("the load did not start");
    };
    assert_eq!(data, text.as_bytes()[..800]);
    d.bob(|fs| {
        fs.unlink("/shared/notes").unwrap();
        fs.write("/shared/notes", 0, true, &[b'b'; 1000]).unwrap();
    });
    let data = text.as_bytes()[800..].to_vec();
    assert_eq!(
        d.read_document("/shared/notes", 800),
        FsRep::Loaded { file, data }
    );
    // that was the end of it: there is nothing to go on with, least of all the new file
    assert_eq!(d.read_document("/shared/notes", 800), FsRep::Err(ESTALE));
}

#[test]
fn a_load_is_not_taken_up_in_the_middle() {
    let mut d = Desk::new();
    d.file("/home/alice/notes", &"a".repeat(1000), (1000, 100), 0o644);
    d.file("/home/alice/other", "text", (1000, 100), 0o644);
    assert_eq!(
        d.read_document("/home/alice/notes", 800),
        FsRep::Err(ESTALE)
    );
    d.read_document("/home/alice/notes", 0);
    assert_eq!(
        d.read_document("/home/alice/other", 800),
        FsRep::Err(ESTALE)
    );
    d.sign_in_again();
    assert_eq!(
        d.read_document("/home/alice/notes", 800),
        FsRep::Err(ESTALE)
    );
}

#[test]
fn loads_do_not_use_up_the_sessions_handles() {
    let mut d = Desk::new();
    d.file("/home/alice/long", &"a".repeat(1000), (1000, 100), 0o644);
    d.file("/home/alice/short", "text", (1000, 100), 0o644);
    for _ in 0..3 * fsserver::MAX_HANDLES {
        d.read_document("/home/alice/long", 0);
        d.read_document("/home/alice/short", 0);
    }
    assert_eq!(d.load("/home/alice/short"), FsRep::Data(b"text".to_vec()));
}

#[test]
fn text_kept_over_a_new_sign_in_is_saved_if_the_file_is_unchanged() {
    let mut d = Desk::new();
    d.file("/home/alice/notes", "text", (1000, 100), 0o600);
    d.load("/home/alice/notes");
    d.sign_in_again();
    assert_eq!(d.save("/home/alice/notes", "more text", true), FsRep::Done);
    assert_eq!(
        d.look("/home/alice/notes"),
        ("more text".into(), (1000, 100), 0o600)
    );
}

#[test]
fn a_commit_without_a_file_never_goes_over_one() {
    let mut d = Desk::new();
    d.file("/home/alice/notes", "text", (1000, 100), 0o600);
    assert_eq!(
        d.save("/home/alice/notes", "private", true),
        FsRep::Err(EEXIST)
    );
    assert_eq!(d.look("/home/alice/notes").0, "text");
}

#[test]
fn no_text_is_staged_in_a_home_that_others_can_rearrange() {
    let mut d = Desk::new();
    d.fs.chmod("/home/alice", 0o777).unwrap();
    let path = String::from("/home/alice/.save~00");
    assert_eq!(d.ask(FsReq::Create { path }), FsRep::Err(EACCES));
    assert!(d.names("/home/alice").is_empty());
}

#[test]
fn no_text_is_staged_in_a_home_that_others_can_swap_from_above() {
    let mut d = Desk::new();
    d.fs.badge = ROOT;
    d.fs.chmod("/home", 0o777).unwrap();
    d.fs.badge = ALICE;
    let path = String::from("/home/alice/.save~00");
    assert_eq!(d.ask(FsReq::Create { path }), FsRep::Err(EACCES));
    assert!(d.names("/home/alice").is_empty());
}

#[test]
fn a_file_gone_from_a_directory_that_others_can_swap_is_not_made_anew() {
    let mut d = Desk::new();
    d.bobs_dir("/srv/bob", 0o755);
    d.fs.badge = ROOT;
    d.fs.mkdir("/srv/bob/mine").unwrap();
    d.fs.chown("/srv/bob/mine", 1000, 100).unwrap();
    d.fs.badge = ALICE;
    d.file("/srv/bob/mine/notes", "text", (1000, 100), 0o600);
    d.load("/srv/bob/mine/notes");
    d.remove("/srv/bob/mine/notes");
    assert_eq!(
        d.save("/srv/bob/mine/notes", "private", true),
        FsRep::Err(ESTALE)
    );
    assert!(d.names("/srv/bob/mine").is_empty());
}

#[test]
fn deleting_a_file_named_like_the_temporary_file_does_not_touch_a_save() {
    let mut d = Desk::new();
    d.bobs_dir("/shared", 0o777);
    d.file("/shared/.save~00", "bobs", BOB, 0o666);
    let temp = || String::from("/shared/.save~00");
    let chunk = |offset, text: &str| FsReq::Stage {
        path: temp(),
        offset,
        data: text.as_bytes().to_vec(),
    };
    assert_eq!(d.ask(FsReq::Create { path: temp() }), FsRep::Done);
    assert_eq!(d.ask(chunk(0, "priv")), FsRep::Wrote(4));
    // Delete in the Files app, between two chunks: it is about the file that is listed
    assert_eq!(d.ask(FsReq::Remove { path: temp() }), FsRep::Done);
    assert!(d.names("/shared").is_empty());
    assert_eq!(d.names("/home/alice"), [".save~00"]);
    d.bob(|fs| {
        fs.write("/shared/.save~00", 0, true, b"bait").unwrap();
        fs.chmod("/shared/.save~00", 0o666).unwrap();
    });
    assert_eq!(d.ask(chunk(4, "ate")), FsRep::Wrote(3));
    assert_eq!(d.look("/shared/.save~00").0, "bait");
    let done = d.ask(FsReq::Commit {
        from: temp(),
        to: "/home/alice/mine".into(),
        over: None,
        private: false,
    });
    assert!(matches!(done, FsRep::Saved(_)), "{done:?}");
    assert_eq!(d.look("/home/alice/mine").0, "private");
}

#[test]
fn a_save_without_its_temporary_file_reaches_nothing() {
    let mut d = Desk::new();
    d.bobs_dir("/shared", 0o777);
    let temp = || String::from("/shared/.save~00");
    let chunk = |offset| FsReq::Stage {
        path: temp(),
        offset,
        data: b"private".to_vec(),
    };
    let commit = || FsReq::Commit {
        from: temp(),
        to: "/home/alice/mine".into(),
        over: None,
        private: false,
    };
    let bait = |d: &mut Desk| {
        d.bob(|fs| {
            fs.write("/shared/.save~00", 0, true, b"bait").unwrap();
            fs.chmod("/shared/.save~00", 0o666).unwrap();
        });
    };
    let refused = |d: &mut Desk| {
        assert_eq!(d.ask(chunk(7)), FsRep::Err(ENOENT));
        assert_eq!(d.ask(commit()), FsRep::Err(ENOENT));
        assert_eq!(d.ask(FsReq::Abort { path: temp() }), FsRep::Done);
        assert_eq!(d.look("/shared/.save~00").0, "bait");
        assert!(!d.names("/home/alice").contains(&"mine".into()));
    };
    bait(&mut d);
    refused(&mut d);
    // the daemon's state of the save went with its session
    assert_eq!(d.ask(FsReq::Create { path: temp() }), FsRep::Done);
    assert_eq!(d.ask(chunk(0)), FsRep::Wrote(7));
    d.sign_in_again();
    refused(&mut d);
    // the user removed the file itself, and another one has its name
    d.fs.unlink("/home/alice/.save~00").unwrap();
    assert_eq!(d.ask(FsReq::Create { path: temp() }), FsRep::Done);
    d.fs.unlink("/home/alice/.save~00").unwrap();
    d.fs.write("/home/alice/.save~00", 0, true, b"other")
        .unwrap();
    refused(&mut d);
    assert_eq!(d.look("/home/alice/.save~00").0, "other");
}

#[test]
fn what_earlier_sessions_left_behind_is_cleared_away() {
    let mut d = Desk::new();
    for n in 0..100 {
        match n {
            5 => d.fs.mkdir("/home/alice/.save~05").unwrap(),
            7 => d.file("/home/alice/.save~07", "not hers", BOB, 0o644),
            _ => d.fs.create(&format!("/home/alice/.save~{n:02}")).unwrap(),
        }
    }
    d.file(
        "/home/alice/.save~notes",
        "a name of another kind",
        (1000, 100),
        0o600,
    );
    d.sign_in_again();
    assert_eq!(d.save("/home/alice/fresh", "text", true), FsRep::Done);
    let mut names = d.names("/home/alice");
    names.sort();
    assert_eq!(names, [".save~05", ".save~07", ".save~notes", "fresh"]);
    assert_eq!(d.look("/home/alice/.save~07").0, "not hers");
}

#[test]
fn text_that_a_cut_off_save_left_behind_gets_a_name_of_its_own() {
    let mut d = Desk::new();
    d.file(
        "/home/alice/.save~00",
        "never committed",
        (1000, 100),
        0o600,
    );
    d.file("/home/alice/.save~42", "another one", (1000, 100), 0o600);
    d.file("/home/alice/recovered-1.txt", "kept", (1000, 100), 0o644);
    d.sign_in_again();
    assert_eq!(d.save("/home/alice/fresh", "text", true), FsRep::Done);
    let mut names = d.names("/home/alice");
    names.sort();
    assert_eq!(
        names,
        [
            "fresh",
            "recovered-1.txt",
            "recovered-2.txt",
            "recovered-3.txt"
        ]
    );
    assert_eq!(d.look("/home/alice/recovered-1.txt").0, "kept");
    assert_eq!(
        d.look("/home/alice/recovered-2.txt"),
        ("never committed".into(), (1000, 100), 0o600)
    );
    assert_eq!(
        d.look("/home/alice/recovered-3.txt"),
        ("another one".into(), (1000, 100), 0o600)
    );
}

#[test]
fn a_leftover_that_is_open_and_saved_loses_nothing() {
    let mut d = Desk::new();
    let left = "/home/alice/.save~00";
    d.file(left, "never committed", (1000, 100), 0o600);
    d.sign_in_again();
    d.load(left);
    assert_eq!(d.save(left, "never committed, and more", true), FsRep::Done);
    assert_eq!(
        d.look(left),
        ("never committed, and more".into(), (1000, 100), 0o600)
    );
    assert_eq!(
        d.look("/home/alice/recovered-1.txt"),
        ("never committed".into(), (1000, 100), 0o600)
    );
    let mut names = d.names("/home/alice");
    names.sort();
    assert_eq!(names, [".save~00", "recovered-1.txt"]);
}

#[test]
fn a_temporary_file_does_not_keep_the_name_its_save_is_for() {
    let mut d = Desk::new();
    assert_eq!(d.save("/home/alice/first", "text", false), FsRep::Done);
    // the name is free, so it is the first one a temporary file gets
    assert_eq!(d.save("/home/alice/.save~00", "text", false), FsRep::Done);
    assert_eq!(d.look("/home/alice/.save~00").0, "text");
    let mut names = d.names("/home/alice");
    names.sort();
    assert_eq!(names, [".save~00", "first"]);
}

#[test]
fn a_private_copy_is_nobody_elses_to_read() {
    let mut d = Desk::new();
    let copy = "/home/alice/copy";
    assert_eq!(d.save_as(copy, "private", false, true), FsRep::Done);
    assert_eq!(d.look(copy), ("private".into(), (1000, 100), 0o600));
    assert_eq!(d.save_as(copy, "more", true, true), FsRep::Done);
    assert_eq!(d.look(copy), ("more".into(), (1000, 100), 0o600));
    // deleted since, and made anew
    d.remove(copy);
    assert_eq!(d.save_as(copy, "again", true, true), FsRep::Done);
    assert_eq!(d.look(copy), ("again".into(), (1000, 100), 0o600));
}

#[test]
fn deleting_a_symbolic_link_deletes_the_link() {
    let mut d = Desk::new();
    d.file("/home/alice/kept", "text", (1000, 100), 0o644);
    for (target, name) in [
        ("/home", "to-dir"),
        ("kept", "to-file"),
        ("gone", "dangling"),
    ] {
        let path = format!("/home/alice/{name}");
        d.fs.call(Request::Symlink {
            target,
            path: &path,
        })
        .unwrap();
        assert_eq!(d.ask(FsReq::Remove { path }), FsRep::Done, "{name}");
    }
    assert_eq!(d.names("/home/alice"), ["kept"]);
}
