//! The session daemon's side of an Editor save, against the real file service with real
//! credentials: Create a temporary file, Write the text, Commit it.
use deskproto::files::{Files, Ident, UserFs};
use deskproto::{FsRep, FsReq};
use fsproto::wire::*;
use fsserver::Server;
use perm::Cred;

const ROOT: u64 = 1;
const ALICE: u64 = 2;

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
        self.close(handle);
        data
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
        self.close(handle);
        Ok(n?.a as usize)
    }
    fn create(&mut self, path: &str) -> Result<(), i32> {
        let handle = self.open(path, O_WRITE | O_CREATE | O_EXCL | O_PRIVATE)?;
        self.close(handle);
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
}

impl Desk {
    fn new() -> Desk {
        let mut s = Server::new(1 << 20);
        s.bind(ROOT, Cred::ROOT).unwrap();
        s.bind(ALICE, Cred::new(1000, 100, &[]).unwrap()).unwrap();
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
        let dir = &to[..to.rfind('/').unwrap()];
        let temp = format!("{dir}/.save~00");
        let path = || temp.clone();
        match self.ask(FsReq::Create { path: path() }) {
            FsRep::Done => {}
            other => return other,
        }
        let wrote = self.ask(FsReq::Write {
            path: path(),
            offset: 0,
            truncate: true,
            data: text.as_bytes().to_vec(),
        });
        assert_eq!(wrote, FsRep::Wrote(text.len() as u32));
        let done = self.ask(FsReq::Commit {
            from: path(),
            to: to.into(),
            replace,
        });
        if done != FsRep::Done {
            assert_eq!(self.ask(FsReq::Remove { path: path() }), FsRep::Done);
        }
        done
    }
}

#[test]
fn a_file_of_the_users_own_keeps_its_mode() {
    let mut d = Desk::new();
    d.file("/home/alice/notes", "old", (1000, 100), 0o640);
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
    assert_eq!(d.save("/srv/board", "new text", true), FsRep::Done);
    assert_eq!(d.look("/srv/board"), ("new text".into(), (0, 0), 0o666));
    assert_eq!(d.names("/srv"), ["board"]);
    assert_eq!(d.names("/home/alice"), [] as [&str; 0]);
}

#[test]
fn a_file_the_user_may_not_write_is_refused_and_nothing_is_left_behind() {
    let mut d = Desk::new();
    d.file("/home/alice/roots", "old", (0, 0), 0o644);
    assert_eq!(
        d.save("/home/alice/roots", "new text", true),
        FsRep::Err(EACCES)
    );
    assert_eq!(d.look("/home/alice/roots"), ("old".into(), (0, 0), 0o644));
    assert_eq!(d.names("/home/alice"), ["roots"]);
    d.file("/srv/roots", "old", (0, 0), 0o644);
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
    for (offset, truncate) in [(0, true), (4, false)] {
        let data = b"half".to_vec();
        let req = FsReq::Write {
            path: temp(),
            offset,
            truncate,
            data,
        };
        assert_eq!(d.ask(req), FsRep::Wrote(4));
        assert_eq!(d.look("/srv/board").0, "old");
    }
}

const BOB: (u32, u32) = (1001, 100);

impl Desk {
    /// What the Editor does to open a file.
    fn load(&mut self, path: &str) -> FsRep {
        self.ask(FsReq::Read {
            path: path.into(),
            offset: 0,
            len: 4096,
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
    assert_eq!(d.ask(FsReq::Remove { path: temp() }), FsRep::Done);
    assert!(d.names("/home/alice").is_empty());
}
