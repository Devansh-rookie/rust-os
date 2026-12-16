//! The power going out while the system files are being written: the real request handler on the
//! real disk format, stopped after every request in turn and then booted again from the disk.
use authd::argon2::{Params, ZERO_BLOCK};
use authd::firstboot;
use authd::phc::PasswordHash;
use authd::sysfs::{self, Errno, SystemFs};
use authd::userdb::UserDb;
use ffs::{BLOCK_SIZE, BlockDevice, IoError};
use fsproto::wire::*;
use fsserver::Server;
use persist::Store;
use std::{cell::RefCell, rc::Rc};

const CAPACITY: usize = 256 * 1024;
const POWER_OFF: Errno = -32;

#[derive(Clone)]
struct Disk(Rc<RefCell<Vec<[u8; BLOCK_SIZE]>>>);

impl Disk {
    fn blank() -> Disk {
        Disk(Rc::new(RefCell::new(vec![[0; BLOCK_SIZE]; 512])))
    }
}

impl BlockDevice for Disk {
    fn block_count(&self) -> u64 {
        self.0.borrow().len() as u64
    }
    fn read_block(&mut self, block: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), IoError> {
        *buf = self.0.borrow()[block as usize];
        Ok(())
    }
    fn write_block(&mut self, block: u64, buf: &[u8; BLOCK_SIZE]) -> Result<(), IoError> {
        self.0.borrow_mut()[block as usize] = *buf;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// A file service on a disk, as vfsd runs it: what a request changed is committed before the
/// request is answered. After `budget` requests the power is off.
struct Machine {
    server: Server,
    store: Store<Disk>,
    buf: Vec<u8>,
    budget: usize,
    requests: usize,
}

impl Machine {
    fn boot(disk: &Disk) -> Machine {
        let opened = Store::open(disk.clone(), CAPACITY).expect("the disk opens");
        let mut server = Server::new(CAPACITY);
        *server.vfs_mut() = opened.vfs;
        server.bind(1, perm::Cred::ROOT).unwrap();
        Machine {
            server,
            store: opened.store,
            buf: vec![0; BUF_SIZE],
            budget: usize::MAX,
            requests: 0,
        }
    }

    fn call(&mut self, r: Request) -> Result<u64, Errno> {
        if self.requests == self.budget {
            return Err(POWER_OFF);
        }
        self.requests += 1;
        let slot = self.server.session_for(1).unwrap();
        let reply = self.server.handle(slot, r, &mut self.buf);
        if r.mutates() {
            self.store.commit_if_changed(self.server.vfs()).unwrap();
        }
        if reply.status < 0 {
            Err(reply.status)
        } else {
            Ok(reply.a)
        }
    }

    fn open(&mut self, path: &str, flags: u32) -> Result<u32, Errno> {
        Ok(self.call(Request::Open { flags, path })? as u32)
    }

    fn read(&mut self, path: &str) -> Option<String> {
        let h = self.open(path, O_READ).ok()?;
        let len = BUF_SIZE as u32;
        let n = self
            .call(Request::Read {
                handle: h,
                offset: 0,
                len,
            })
            .unwrap() as usize;
        let text = String::from_utf8(self.buf[..n].to_vec()).unwrap();
        self.call(Request::Close { handle: h }).unwrap();
        Some(text)
    }
}

impl SystemFs for Machine {
    fn size(&mut self, path: &str) -> Result<Option<u64>, Errno> {
        if self.requests == self.budget {
            return Err(POWER_OFF);
        }
        self.requests += 1;
        match self.server.vfs().stat("/", path, true) {
            Ok(st) => Ok(Some(st.size as u64)),
            Err(_) => Ok(None),
        }
    }
    fn mkdir(&mut self, path: &str) -> Result<(), Errno> {
        self.call(Request::Mkdir { path }).map(|_| ())
    }
    fn chmod(&mut self, path: &str, mode: u16) -> Result<(), Errno> {
        self.call(Request::Chmod { path, mode }).map(|_| ())
    }
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), Errno> {
        self.call(Request::Chown { path, uid, gid }).map(|_| ())
    }
    fn write_new(&mut self, path: &str, data: &[u8]) -> Result<(), Errno> {
        let handle = self.open(path, O_WRITE | O_CREATE | O_EXCL | O_PRIVATE)?;
        self.buf[..data.len()].copy_from_slice(data);
        let len = data.len() as u32;
        self.call(Request::Write {
            handle,
            offset: 0,
            len,
        })?;
        self.call(Request::Close { handle }).map(|_| ())
    }
    fn rename(&mut self, from: &str, to: &str) -> Result<(), Errno> {
        self.call(Request::Rename { from, to }).map(|_| ())
    }
    fn unlink(&mut self, path: &str) -> Result<(), Errno> {
        self.call(Request::Unlink { path }).map(|_| ())
    }
    fn replace(&mut self, path: &str, data: &[u8]) -> Result<(), Errno> {
        let handle = self.open(path, O_WRITE)?;
        self.buf[..data.len()].copy_from_slice(data);
        let len = data.len() as u32;
        self.call(Request::Replace { handle, len })?;
        self.call(Request::Close { handle }).map(|_| ())
    }
}

const TINY: Params = Params {
    m_kib: 16,
    t: 1,
    p: 1,
};

/// The account files of a disk a development image installed: three accounts with a hash. A release
/// image locks those hashes when it reads them, so the shadow it writes for the first password is
/// shorter than the one it replaces.
fn development_files() -> (String, String, String) {
    let mut mem = vec![ZERO_BLOCK; TINY.blocks()];
    let mut shadow = String::new();
    let salts = [
        ("root", b"ferrite-dev-root"),
        ("alice", b"ferrite-dev-alic"),
        ("bob", b"ferrite-dev-bob!"),
    ];
    for (name, salt) in salts {
        let hash = PasswordHash::create(TINY, b"a public password", salt, &mut mem).unwrap();
        shadow += &format!("{name}:{}\n", hash.encode());
    }
    shadow += "authd:!\n";
    let passwd = "root:x:0:0:Super User:/root:/bin/sh\nalice:x:1000:100:Alice:/home/alice:/bin/sh\nbob:x:1001:100:Bob:/home/bob:/bin/sh\nauthd:x:50:50:Login service:/:/bin/false\n";
    let group = "root:x:0:\nusers:x:100:\nauthd:x:50:\n";
    (passwd.into(), group.into(), shadow)
}

#[test]
fn a_power_cut_while_the_first_password_is_stored_leaves_a_shadow_that_parses() {
    let (passwd, group, old) = development_files();
    let mut db = UserDb::parse(&passwd, &group, &old).unwrap();
    firstboot::lock_development_hashes(&mut db);
    let mut mem = vec![ZERO_BLOCK; TINY.blocks()];
    let new = firstboot::with_password(&db, b"correct horse", TINY, &[7; 16], &mut mem)
        .unwrap()
        .to_shadow();
    assert!(
        new.len() < old.len(),
        "the case of interest is a text that gets shorter"
    );

    for cut in 0.. {
        let disk = Disk::blank();
        let mut m = Machine::boot(&disk);
        m.mkdir("/etc").unwrap();
        m.write_new(sysfs::SHADOW, old.as_bytes()).unwrap();
        m.requests = 0;
        m.budget = cut;
        let finished = sysfs::store_shadow(&mut m, &new).is_ok();
        drop(m);
        let found = Machine::boot(&disk).read(sysfs::SHADOW).unwrap();
        UserDb::parse(&passwd, &group, &found)
            .unwrap_or_else(|e| panic!("after a cut behind request {cut}: {e:?}\n{found}"));
        assert!(
            found == old || found == new,
            "after a cut behind request {cut}: {found}"
        );
        if finished {
            assert_eq!(found, new);
            assert!(cut >= 2, "the store took {cut} requests");
            break;
        }
    }
}
