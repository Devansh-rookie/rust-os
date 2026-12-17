//! The filesystem proper: format, mount, namespace and file operations.

use crate::disk::{
    BITS_PER_BITMAP_BLOCK, DIRENTS_PER_BLOCK, FileKind, INODE_SIZE, INODES_PER_BLOCK, Inode,
    Layout, MAX_FILE_BLOCKS, MAX_TXN_BLOCKS, NDIRECT, PAYLOAD, PTRS_PER_BLOCK, Payload, ROOT_INO,
    decode_dirent, encode_dirent, encode_superblock, get_u32, put_u32, read_layout, read_payload,
    write_payload, zero_payload,
};
use crate::{BLOCK_SIZE, BlockDevice, Error, Ino, MAX_FILE_SIZE, NAME_MAX, PATH_MAX, journal};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

type Result<T> = core::result::Result<T, Error>;

/// Result of `stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    /// Inode number.
    pub ino: Ino,
    /// File or directory.
    pub kind: FileKind,
    /// Size in bytes (directories: bytes of directory blocks).
    pub size: u64,
    /// Hard-link count (directories: 2 + number of subdirectories).
    pub nlink: u16,
    /// Data blocks allocated, including the indirect block and directory blocks.
    pub blocks: u32,
}

/// One `readdir` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Entry name.
    pub name: String,
    /// Inode it refers to.
    pub ino: Ino,
    /// Whether it is a file or a directory.
    pub kind: FileKind,
}

/// An open file. Not `Clone`: each open must be matched by exactly one [`Fs::close`]. While any
/// handle is open, an unlinked file's data stays on disk.
#[derive(Debug)]
pub struct Handle {
    id: u64,
    ino: Ino,
}

impl Handle {
    /// Inode this handle refers to.
    pub fn ino(&self) -> Ino {
        self.ino
    }
}

struct Ent {
    blk: u32,
    slot: usize,
    ino: u32,
    name: String,
}

/// A mounted filesystem. Every public operation is atomic and durable when it returns.
pub struct Fs<D: BlockDevice> {
    dev: D,
    layout: Layout,
    /// Metadata blocks modified by the operation in progress (the open transaction).
    tx: BTreeMap<u32, Box<Payload>>,
    /// Blocks released by the operation in progress; freed only at commit so they cannot be
    /// reallocated (and overwritten) before the operation that released them is durable.
    pending_free: Vec<u32>,
    next_seq: u64,
    open: BTreeMap<u64, Ino>,
    next_handle: u64,
    poisoned: bool,
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains(['/', '\0']) || name == "." || name == ".." {
        return Err(Error::InvalidName);
    }
    if name.len() > NAME_MAX {
        return Err(Error::NameTooLong);
    }
    Ok(())
}

fn components(path: &str) -> Result<Vec<&str>> {
    if path.len() > PATH_MAX {
        return Err(Error::PathTooLong);
    }
    if !path.starts_with('/') {
        return Err(Error::InvalidPath);
    }
    if path.contains('\0') {
        return Err(Error::InvalidName);
    }
    Ok(path.split('/').filter(|c| !c.is_empty()).collect())
}

impl<D: BlockDevice> Fs<D> {
    /// Writes a fresh, empty filesystem with `inode_count` usable inodes onto `dev`.
    ///
    /// Not crash-atomic: the superblock is written last, so an interrupted format leaves a device
    /// that fails to mount rather than a half-initialised one. Block 0 holds a marker until then,
    /// by which [`crate::interrupted_format`] tells such a device from one that holds data.
    pub fn format(dev: &mut D, inode_count: u32) -> Result<()> {
        let l = Layout::compute(dev.block_count(), inode_count)?;
        dev.write_block(0, &crate::interrupted::marker())?;
        dev.flush()?;
        let zero = zero_payload();
        for b in l.journal_start..l.journal_start + l.journal_len {
            write_payload(dev, b, &zero)?;
        }
        journal::write_idle(dev, &l, 0)?;
        for bi in 0..l.bitmap_len {
            let mut p = zero_payload();
            let base = u64::from(bi) * BITS_PER_BITMAP_BLOCK;
            for i in 0..BITS_PER_BITMAP_BLOCK {
                let g = base + i;
                if g < u64::from(l.data_start) || g >= u64::from(l.total_blocks) {
                    p[(i / 8) as usize] |= 1 << (i % 8);
                }
            }
            write_payload(dev, l.bitmap_start + bi, &p)?;
        }
        for ti in 0..l.itable_len {
            let mut p = zero_payload();
            let (root_blk, root_off) = l.inode_loc(ROOT_INO)?;
            if l.itable_start + ti == root_blk {
                let root = Inode {
                    kind: Some(FileKind::Dir),
                    nlink: 2,
                    parent: ROOT_INO,
                    ..Inode::FREE
                };
                root.encode(&mut p[root_off..root_off + INODE_SIZE]);
            }
            write_payload(dev, l.itable_start + ti, &p)?;
        }
        dev.flush()?;
        write_payload(dev, 0, &encode_superblock(&l))?;
        dev.flush()?;
        Ok(())
    }

    /// Mounts `dev`: validates the superblock, replays a committed journal transaction if one is
    /// pending, and frees inodes left unlinked-but-open by a crash.
    pub fn mount(mut dev: D) -> Result<Self> {
        let layout = read_layout(&mut dev)?;
        let next_seq = match journal::read_state(&mut dev, &layout)? {
            journal::State::Idle { next_seq } => next_seq,
            journal::State::Committed(c) => {
                journal::checkpoint(&mut dev, &layout, c.seq, &c.blocks)?;
                c.seq + 1
            }
        };
        let mut fs = Fs {
            dev,
            layout,
            tx: BTreeMap::new(),
            pending_free: Vec::new(),
            next_seq,
            open: BTreeMap::new(),
            next_handle: 1,
            poisoned: false,
        };
        let root = fs.get_inode(ROOT_INO)?;
        if root.kind != Some(FileKind::Dir) {
            return Err(Error::Corrupt("root inode is not a directory"));
        }
        // No handle survives a mount, so any allocated inode with no links is a crash leftover.
        let mut orphans = Vec::new();
        for (i, r) in crate::disk::read_all_inodes(&mut fs.dev, &layout)?
            .into_iter()
            .enumerate()
            .skip(1)
        {
            let n = r?; // an unreadable or undecodable inode table block fails the mount
            if n.kind.is_some() && n.nlink == 0 {
                orphans.push(i as u32);
            }
        }
        for ino in orphans {
            fs.txn(|fs| fs.release(ino))?;
        }
        Ok(fs)
    }

    /// Geometry of the mounted filesystem.
    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// Borrows the underlying device.
    pub fn device(&self) -> &D {
        &self.dev
    }

    /// Mutably borrows the underlying device (for tests and tools; bypasses the filesystem).
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    /// Unmounts and returns the device. Everything is already durable.
    pub fn into_device(self) -> D {
        self.dev
    }

    /// Block numbers owned by the file or directory at `path` (data, directory and indirect blocks).
    pub fn block_map(&mut self, path: &str) -> Result<Vec<u32>> {
        self.live()?;
        let ino = self.resolve(path)?;
        let inode = self.get_inode(ino)?;
        let mut out = Vec::new();
        for idx in 0..MAX_FILE_BLOCKS {
            let b = self.bmap(&inode, idx)?;
            if b != 0 {
                out.push(b);
            }
        }
        if inode.indirect != 0 {
            out.push(inode.indirect);
        }
        Ok(out)
    }

    /// Whether the allocation bitmap marks `block` as in use.
    pub fn block_allocated(&mut self, block: u32) -> Result<bool> {
        self.live()?;
        if block >= self.layout.total_blocks {
            return Err(Error::Io(crate::IoError::OutOfRange));
        }
        let (bb, byte, bit) = self.bit_loc(block);
        Ok(self.rd(bb)?[byte] >> bit & 1 == 1)
    }

    // ---- transactions -------------------------------------------------------------------------

    fn live(&self) -> Result<()> {
        if self.poisoned {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }

    fn txn<R>(&mut self, f: impl FnOnce(&mut Self) -> Result<R>) -> Result<R> {
        self.live()?;
        debug_assert!(self.tx.is_empty() && self.pending_free.is_empty());
        match f(self) {
            Ok(v) => {
                self.commit()?;
                Ok(v)
            }
            Err(e) => {
                self.tx.clear();
                self.pending_free.clear();
                Err(e)
            }
        }
    }

    fn commit(&mut self) -> Result<()> {
        let r = self.commit_inner();
        self.tx.clear();
        self.pending_free.clear();
        r
    }

    fn commit_inner(&mut self) -> Result<()> {
        for b in core::mem::take(&mut self.pending_free) {
            self.bit_set(b, false)?;
        }
        if self.tx.is_empty() {
            return Ok(());
        }
        if self.tx.len() > MAX_TXN_BLOCKS {
            return Err(Error::TxnTooLarge);
        }
        match journal::commit(&mut self.dev, &self.layout, self.next_seq, &self.tx) {
            Ok(()) => {
                self.next_seq += 1;
                Ok(())
            }
            Err(e) => {
                self.poisoned = true;
                Err(e)
            }
        }
    }

    /// Reads a block through the open transaction.
    fn rd(&mut self, b: u32) -> Result<Box<Payload>> {
        if let Some(p) = self.tx.get(&b) {
            return Ok(p.clone());
        }
        if b >= self.layout.total_blocks {
            return Err(Error::Corrupt("block number out of range"));
        }
        read_payload(&mut self.dev, b)
    }

    fn wr(&mut self, b: u32, p: Box<Payload>) {
        self.tx.insert(b, p);
    }

    /// Writes file data straight to its (newly allocated) home block: the "ordered" half of
    /// ordered journaling. Nothing references the block until the transaction commits.
    fn write_data(&mut self, b: u32, p: &Payload) -> Result<()> {
        write_payload(&mut self.dev, b, p)
    }

    // ---- bitmap -------------------------------------------------------------------------------

    fn bit_loc(&self, b: u32) -> (u32, usize, u32) {
        let idx = u64::from(b);
        let bb = self.layout.bitmap_start + (idx / BITS_PER_BITMAP_BLOCK) as u32;
        let within = idx % BITS_PER_BITMAP_BLOCK;
        (bb, (within / 8) as usize, (within % 8) as u32)
    }

    fn bit_set(&mut self, b: u32, val: bool) -> Result<()> {
        if b < self.layout.data_start || b >= self.layout.total_blocks {
            return Err(Error::Corrupt("freeing a block outside the data area"));
        }
        let (bb, byte, bit) = self.bit_loc(b);
        let mut p = self.rd(bb)?;
        if val {
            p[byte] |= 1 << bit;
        } else {
            p[byte] &= !(1 << bit);
        }
        self.wr(bb, p);
        Ok(())
    }

    fn alloc_block(&mut self) -> Result<u32> {
        let l = self.layout;
        for bi in u64::from(l.data_start) / BITS_PER_BITMAP_BLOCK..u64::from(l.bitmap_len) {
            let blk = l.bitmap_start + bi as u32;
            let mut p = self.rd(blk)?;
            for byte in 0..PAYLOAD {
                if p[byte] == 0xFF {
                    continue;
                }
                for bit in 0..8u32 {
                    if p[byte] >> bit & 1 == 1 {
                        continue;
                    }
                    let g = bi * BITS_PER_BITMAP_BLOCK + (byte as u64) * 8 + u64::from(bit);
                    if g < u64::from(l.data_start) || g >= u64::from(l.total_blocks) {
                        return Err(Error::Corrupt(
                            "bitmap marks a metadata or nonexistent block free",
                        ));
                    }
                    p[byte] |= 1 << bit;
                    self.wr(blk, p);
                    return Ok(g as u32);
                }
            }
        }
        Err(Error::NoSpace)
    }

    fn free_block(&mut self, b: u32) -> Result<()> {
        self.check_ptr(b)?;
        self.pending_free.push(b);
        Ok(())
    }

    fn check_ptr(&self, b: u32) -> Result<()> {
        if b < self.layout.data_start || b >= self.layout.total_blocks {
            return Err(Error::Corrupt("block pointer outside the data area"));
        }
        Ok(())
    }

    // ---- inodes -------------------------------------------------------------------------------

    fn get_inode(&mut self, ino: u32) -> Result<Inode> {
        let (blk, off) = self.layout.inode_loc(ino)?;
        let p = self.rd(blk)?;
        Inode::decode(&p[off..off + INODE_SIZE])
    }

    fn put_inode(&mut self, ino: u32, inode: &Inode) -> Result<()> {
        let (blk, off) = self.layout.inode_loc(ino)?;
        let mut p = self.rd(blk)?;
        inode.encode(&mut p[off..off + INODE_SIZE]);
        self.wr(blk, p);
        Ok(())
    }

    fn get_kind(&mut self, ino: u32, kind: FileKind) -> Result<Inode> {
        let i = self.get_inode(ino)?;
        match i.kind {
            Some(k) if k == kind => {
                if i.size > MAX_FILE_SIZE {
                    return Err(Error::Corrupt("inode size exceeds the maximum file size"));
                }
                Ok(i)
            }
            Some(FileKind::Dir) => Err(Error::IsDir),
            Some(FileKind::File) => Err(Error::NotDir),
            None => Err(Error::Corrupt("directory entry refers to a free inode")),
        }
    }

    fn alloc_inode(&mut self, init: Inode) -> Result<u32> {
        for ti in 0..self.layout.itable_len {
            let blk = self.layout.itable_start + ti;
            let mut p = self.rd(blk)?;
            for slot in 0..INODES_PER_BLOCK {
                let ino = ti * INODES_PER_BLOCK + slot;
                if ino == 0 || ino > self.layout.inode_count {
                    continue;
                }
                let off = slot as usize * INODE_SIZE;
                if Inode::decode(&p[off..off + INODE_SIZE])?.kind.is_none() {
                    init.encode(&mut p[off..off + INODE_SIZE]);
                    self.wr(blk, p);
                    return Ok(ino);
                }
            }
        }
        Err(Error::NoInodes)
    }

    /// Frees an inode and every block it owns (queued in `pending_free`).
    fn release(&mut self, ino: u32) -> Result<()> {
        let mut inode = self.get_inode(ino)?;
        self.free_from(&mut inode, 0)?;
        self.put_inode(ino, &Inode::FREE)
    }

    fn is_open(&self, ino: u32) -> bool {
        self.open.values().any(|&i| i == ino)
    }

    /// Drops one link; frees the inode unless a handle still has it open.
    fn drop_link(&mut self, ino: u32) -> Result<()> {
        let mut inode = self.get_inode(ino)?;
        inode.nlink = inode
            .nlink
            .checked_sub(1)
            .ok_or(Error::Corrupt("link count underflow"))?;
        if inode.nlink == 0 && !self.is_open(ino) {
            self.release(ino)
        } else {
            self.put_inode(ino, &inode)
        }
    }

    // ---- block mapping ------------------------------------------------------------------------

    fn bmap(&mut self, inode: &Inode, idx: usize) -> Result<u32> {
        let b = if idx < NDIRECT {
            inode.direct[idx]
        } else if idx < MAX_FILE_BLOCKS {
            if inode.indirect == 0 {
                0
            } else {
                self.check_ptr(inode.indirect)?;
                get_u32(&self.rd(inode.indirect)?[..], (idx - NDIRECT) * 4)
            }
        } else {
            return Err(Error::FileTooBig);
        };
        if b != 0 {
            self.check_ptr(b)?;
        }
        Ok(b)
    }

    fn set_ptr(&mut self, inode: &mut Inode, idx: usize, b: u32) -> Result<()> {
        if idx < NDIRECT {
            inode.direct[idx] = b;
            return Ok(());
        }
        if idx >= MAX_FILE_BLOCKS {
            return Err(Error::FileTooBig);
        }
        let mut ind = if inode.indirect == 0 {
            if b == 0 {
                return Ok(());
            }
            let nb = self.alloc_block()?;
            inode.indirect = nb;
            zero_payload()
        } else {
            self.check_ptr(inode.indirect)?;
            self.rd(inode.indirect)?
        };
        put_u32(&mut ind[..], (idx - NDIRECT) * 4, b);
        let blk = inode.indirect;
        self.wr(blk, ind);
        Ok(())
    }

    /// Queues for freeing every block at index >= `from` (and the indirect block if no pointer
    /// remains), clearing the pointers in `inode`.
    fn free_from(&mut self, inode: &mut Inode, from: usize) -> Result<()> {
        for i in from..NDIRECT {
            if inode.direct[i] != 0 {
                self.free_block(inode.direct[i])?;
                inode.direct[i] = 0;
            }
        }
        if inode.indirect != 0 {
            self.check_ptr(inode.indirect)?;
            let mut ind = self.rd(inode.indirect)?;
            let start = from.saturating_sub(NDIRECT);
            for i in start..PTRS_PER_BLOCK {
                let p = get_u32(&ind[..], i * 4);
                if p != 0 {
                    self.free_block(p)?;
                    put_u32(&mut ind[..], i * 4, 0);
                }
            }
            if start == 0 {
                self.free_block(inode.indirect)?;
                inode.indirect = 0;
            } else {
                let blk = inode.indirect;
                self.wr(blk, ind);
            }
        }
        Ok(())
    }

    // ---- directories --------------------------------------------------------------------------

    fn dir_entries(&mut self, dino: u32) -> Result<Vec<Ent>> {
        let inode = self.get_kind(dino, FileKind::Dir)?;
        if !inode.size.is_multiple_of(PAYLOAD as u64)
            || inode.size / PAYLOAD as u64 > MAX_FILE_BLOCKS as u64
        {
            return Err(Error::Corrupt("directory size"));
        }
        let mut out = Vec::new();
        for idx in 0..(inode.size / PAYLOAD as u64) as usize {
            let blk = self.bmap(&inode, idx)?;
            if blk == 0 {
                return Err(Error::Corrupt("hole in directory"));
            }
            let p = self.rd(blk)?;
            for slot in 0..DIRENTS_PER_BLOCK {
                if let Some((ino, name)) = decode_dirent(&p[..], slot, self.layout.inode_count)? {
                    out.push(Ent {
                        blk,
                        slot,
                        ino,
                        name,
                    });
                }
            }
        }
        Ok(out)
    }

    fn dir_lookup(&mut self, dino: u32, name: &str) -> Result<Option<u32>> {
        Ok(self
            .dir_entries(dino)?
            .into_iter()
            .find(|e| e.name == name)
            .map(|e| e.ino))
    }

    fn dir_add(&mut self, dino: u32, name: &str, ino: u32) -> Result<()> {
        let mut inode = self.get_kind(dino, FileKind::Dir)?;
        let nblocks = (inode.size / PAYLOAD as u64) as usize;
        for idx in 0..nblocks {
            let blk = self.bmap(&inode, idx)?;
            if blk == 0 {
                return Err(Error::Corrupt("hole in directory"));
            }
            let mut p = self.rd(blk)?;
            if let Some(slot) = (0..DIRENTS_PER_BLOCK).find(|&s| get_u32(&p[..], s * 64) == 0) {
                encode_dirent(&mut p[..], slot, ino, name);
                self.wr(blk, p);
                return Ok(());
            }
        }
        if nblocks >= MAX_FILE_BLOCKS {
            return Err(Error::FileTooBig);
        }
        let nb = self.alloc_block()?;
        let mut p = zero_payload();
        encode_dirent(&mut p[..], 0, ino, name);
        self.wr(nb, p);
        self.set_ptr(&mut inode, nblocks, nb)?;
        inode.size += PAYLOAD as u64;
        self.put_inode(dino, &inode)
    }

    fn dir_remove(&mut self, dino: u32, name: &str) -> Result<u32> {
        let e = self
            .dir_entries(dino)?
            .into_iter()
            .find(|e| e.name == name)
            .ok_or(Error::NotFound)?;
        let mut p = self.rd(e.blk)?;
        p[e.slot * 64..(e.slot + 1) * 64].fill(0);
        self.wr(e.blk, p);
        Ok(e.ino)
    }

    // ---- path resolution ----------------------------------------------------------------------

    fn step(&mut self, cur: u32, comp: &str) -> Result<u32> {
        match comp {
            "." => self.get_kind(cur, FileKind::Dir).map(|_| cur),
            ".." => Ok(self.get_kind(cur, FileKind::Dir)?.parent),
            name => {
                if name.len() > NAME_MAX {
                    return Err(Error::NameTooLong);
                }
                self.dir_lookup(cur, name)?.ok_or(Error::NotFound)
            }
        }
    }

    fn resolve(&mut self, path: &str) -> Result<u32> {
        let mut cur = ROOT_INO;
        for c in components(path)? {
            cur = self.step(cur, c)?;
        }
        Ok(cur)
    }

    /// Splits `path` into (directory inode, final name); the name must be valid for creation.
    fn resolve_parent<'a>(&mut self, path: &'a str) -> Result<(u32, &'a str)> {
        let mut comps = components(path)?;
        let name = comps.pop().ok_or(Error::InvalidName)?;
        validate_name(name)?;
        let mut cur = ROOT_INO;
        for c in comps {
            cur = self.step(cur, c)?;
        }
        self.get_kind(cur, FileKind::Dir)?;
        Ok((cur, name))
    }

    // ---- namespace operations -----------------------------------------------------------------

    /// Creates an empty regular file. Fails with [`Error::Exists`] if the name is taken.
    pub fn create(&mut self, path: &str) -> Result<Ino> {
        self.txn(|fs| fs.create_in_txn(path))
    }

    fn create_in_txn(&mut self, path: &str) -> Result<Ino> {
        let (dir, name) = self.resolve_parent(path)?;
        if self.dir_lookup(dir, name)?.is_some() {
            return Err(Error::Exists);
        }
        let ino = self.alloc_inode(Inode {
            kind: Some(FileKind::File),
            nlink: 1,
            ..Inode::FREE
        })?;
        self.dir_add(dir, name, ino)?;
        Ok(ino)
    }

    /// Creates a directory.
    pub fn mkdir(&mut self, path: &str) -> Result<Ino> {
        self.txn(|fs| {
            let (dir, name) = fs.resolve_parent(path)?;
            if fs.dir_lookup(dir, name)?.is_some() {
                return Err(Error::Exists);
            }
            let mut pi = fs.get_inode(dir)?;
            pi.nlink = pi.nlink.checked_add(1).ok_or(Error::TooManyLinks)?;
            let ino = fs.alloc_inode(Inode {
                kind: Some(FileKind::Dir),
                nlink: 2,
                parent: dir,
                ..Inode::FREE
            })?;
            fs.put_inode(dir, &pi)?;
            fs.dir_add(dir, name, ino)?;
            Ok(ino)
        })
    }

    /// Removes a name for a regular file. The data is freed when the last link is gone and the last
    /// handle closed.
    pub fn unlink(&mut self, path: &str) -> Result<()> {
        self.txn(|fs| {
            let (dir, name) = fs.resolve_parent(path)?;
            let ino = fs.dir_lookup(dir, name)?.ok_or(Error::NotFound)?;
            if fs.get_inode(ino)?.kind == Some(FileKind::Dir) {
                return Err(Error::IsDir);
            }
            fs.dir_remove(dir, name)?;
            fs.drop_link(ino)
        })
    }

    /// Removes an empty directory.
    pub fn rmdir(&mut self, path: &str) -> Result<()> {
        self.txn(|fs| {
            let (dir, name) = fs.resolve_parent(path)?;
            let ino = fs.dir_lookup(dir, name)?.ok_or(Error::NotFound)?;
            fs.get_kind(ino, FileKind::Dir)?;
            if !fs.dir_entries(ino)?.is_empty() {
                return Err(Error::NotEmpty);
            }
            fs.dir_remove(dir, name)?;
            fs.release(ino)?;
            fs.adjust_nlink(dir, -1)
        })
    }

    fn adjust_nlink(&mut self, ino: u32, delta: i32) -> Result<()> {
        let mut i = self.get_inode(ino)?;
        let n = i32::from(i.nlink) + delta;
        i.nlink = u16::try_from(n).map_err(|_| {
            if n < 0 {
                Error::Corrupt("link count underflow")
            } else {
                Error::TooManyLinks
            }
        })?;
        self.put_inode(ino, &i)
    }

    /// Adds a second name `new` for the regular file `existing`.
    pub fn link(&mut self, existing: &str, new: &str) -> Result<()> {
        self.txn(|fs| {
            let ino = fs.resolve(existing)?;
            if fs.get_inode(ino)?.kind != Some(FileKind::File) {
                return Err(Error::IsDir);
            }
            let (dir, name) = fs.resolve_parent(new)?;
            if fs.dir_lookup(dir, name)?.is_some() {
                return Err(Error::Exists);
            }
            fs.adjust_nlink(ino, 1)?;
            fs.dir_add(dir, name, ino)
        })
    }

    /// Atomically renames `from` to `to`, replacing `to` if it is a file (or an empty directory
    /// when `from` is a directory). After a crash the old or the new name exists, never neither or
    /// both. Renaming onto itself is a no-op.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.txn(|fs| {
            let (sp, sname) = fs.resolve_parent(from)?;
            let (dp, dname) = fs.resolve_parent(to)?;
            let src = fs.dir_lookup(sp, sname)?.ok_or(Error::NotFound)?;
            let dst = fs.dir_lookup(dp, dname)?;
            if dst == Some(src) {
                return Ok(());
            }
            let skind = fs
                .get_inode(src)?
                .kind
                .ok_or(Error::Corrupt("entry refers to a free inode"))?;
            if skind == FileKind::Dir {
                // dp must not be src or below it: walk up from dp.
                let mut cur = dp;
                for _ in 0..=fs.layout.inode_count {
                    if cur == src {
                        return Err(Error::RenameIntoSelf);
                    }
                    if cur == ROOT_INO {
                        break;
                    }
                    cur = fs.get_kind(cur, FileKind::Dir)?.parent;
                }
                if cur != ROOT_INO {
                    return Err(Error::Corrupt(
                        "directory parent chain does not reach the root",
                    ));
                }
            }
            if let Some(victim) = dst {
                let vkind = fs
                    .get_inode(victim)?
                    .kind
                    .ok_or(Error::Corrupt("entry refers to a free inode"))?;
                match (skind, vkind) {
                    (FileKind::File, FileKind::Dir) => return Err(Error::IsDir),
                    (FileKind::Dir, FileKind::File) => return Err(Error::NotDir),
                    (FileKind::Dir, FileKind::Dir) => {
                        if !fs.dir_entries(victim)?.is_empty() {
                            return Err(Error::NotEmpty);
                        }
                        fs.dir_remove(dp, dname)?;
                        fs.release(victim)?;
                        fs.adjust_nlink(dp, -1)?;
                    }
                    (FileKind::File, FileKind::File) => {
                        fs.dir_remove(dp, dname)?;
                        fs.drop_link(victim)?;
                    }
                }
            }
            fs.dir_remove(sp, sname)?;
            fs.dir_add(dp, dname, src)?;
            if skind == FileKind::Dir {
                let mut si = fs.get_inode(src)?;
                si.parent = dp;
                fs.put_inode(src, &si)?;
                if sp != dp {
                    fs.adjust_nlink(sp, -1)?;
                    fs.adjust_nlink(dp, 1)?;
                }
            }
            Ok(())
        })
    }

    /// Lists a directory (in on-disk slot order, without `.` and `..`).
    pub fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        self.live()?;
        let dir = self.resolve(path)?;
        let ents = self.dir_entries(dir)?;
        ents.into_iter()
            .map(|e| {
                let kind = self
                    .get_inode(e.ino)?
                    .kind
                    .ok_or(Error::Corrupt("entry refers to a free inode"))?;
                Ok(DirEntry {
                    name: e.name,
                    ino: e.ino,
                    kind,
                })
            })
            .collect()
    }

    /// Metadata of `path`.
    pub fn stat(&mut self, path: &str) -> Result<Stat> {
        self.live()?;
        let ino = self.resolve(path)?;
        self.stat_ino(ino)
    }

    fn stat_ino(&mut self, ino: u32) -> Result<Stat> {
        let i = self.get_inode(ino)?;
        let kind = i.kind.ok_or(Error::Corrupt("stat of a free inode"))?;
        let mut blocks = u32::from(i.indirect != 0);
        for idx in 0..MAX_FILE_BLOCKS {
            if self.bmap(&i, idx)? != 0 {
                blocks += 1;
            }
        }
        Ok(Stat {
            ino,
            kind,
            size: i.size,
            nlink: i.nlink,
            blocks,
        })
    }

    // ---- file operations ----------------------------------------------------------------------

    /// Opens a regular file. The file's data survives `unlink` until the handle is closed.
    pub fn open(&mut self, path: &str) -> Result<Handle> {
        self.live()?;
        let ino = self.resolve(path)?;
        self.get_kind(ino, FileKind::File)?;
        let id = self.next_handle;
        self.next_handle += 1;
        self.open.insert(id, ino);
        Ok(Handle { id, ino })
    }

    /// Closes a handle; frees the file if it was unlinked and this was the last handle.
    pub fn close(&mut self, h: Handle) -> Result<()> {
        self.ino_of(&h)?;
        self.open.remove(&h.id);
        let ino = h.ino;
        if self.is_open(ino) {
            return Ok(());
        }
        self.txn(|fs| {
            if fs.get_inode(ino)?.nlink == 0 {
                fs.release(ino)?;
            }
            Ok(())
        })
    }

    fn ino_of(&self, h: &Handle) -> Result<u32> {
        self.live()?;
        match self.open.get(&h.id) {
            Some(&ino) if ino == h.ino => Ok(ino),
            _ => Err(Error::BadHandle),
        }
    }

    /// Metadata of an open file (works after the last name was unlinked: `nlink` is then 0).
    pub fn fstat(&mut self, h: &Handle) -> Result<Stat> {
        let ino = self.ino_of(h)?;
        self.stat_ino(ino)
    }

    /// Reads up to `buf.len()` bytes at `off`; returns the count (0 at or past end of file). Holes
    /// read as zeros. Any damaged block is an error, never zeros.
    pub fn read(&mut self, h: &Handle, off: u64, buf: &mut [u8]) -> Result<usize> {
        let ino = self.ino_of(h)?;
        self.read_ino(ino, off, buf)
    }

    fn read_ino(&mut self, ino: u32, off: u64, buf: &mut [u8]) -> Result<usize> {
        let inode = self.get_kind(ino, FileKind::File)?;
        if off >= inode.size {
            return Ok(0);
        }
        let n = core::cmp::min(buf.len() as u64, inode.size - off) as usize;
        let mut done = 0;
        while done < n {
            let pos = off + done as u64;
            let idx = (pos / PAYLOAD as u64) as usize;
            let within = (pos % PAYLOAD as u64) as usize;
            let take = core::cmp::min(n - done, PAYLOAD - within);
            let b = self.bmap(&inode, idx)?;
            if b == 0 {
                buf[done..done + take].fill(0);
            } else {
                let p = self.rd(b)?;
                buf[done..done + take].copy_from_slice(&p[within..within + take]);
            }
            done += take;
        }
        Ok(n)
    }

    /// Whole contents of the file at `path`.
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        self.live()?;
        let ino = self.resolve(path)?;
        let size = self.get_kind(ino, FileKind::File)?.size;
        let mut v = alloc::vec![0u8; usize::try_from(size).map_err(|_| Error::FileTooBig)?];
        let n = self.read_ino(ino, 0, &mut v)?;
        debug_assert_eq!(n, v.len());
        Ok(v)
    }

    /// Writes `data` at `off` (extending the file, leaving a hole if `off` is past the end).
    /// Atomic: every touched block is copied to a fresh block, so after a crash the write is
    /// entirely there or entirely absent. Needs free space for the copies.
    pub fn write(&mut self, h: &Handle, off: u64, data: &[u8]) -> Result<()> {
        let ino = self.ino_of(h)?;
        self.txn(|fs| fs.write_in_txn(ino, off, data))
    }

    fn write_in_txn(&mut self, ino: u32, off: u64, data: &[u8]) -> Result<()> {
        let end = off
            .checked_add(data.len() as u64)
            .ok_or(Error::FileTooBig)?;
        if end > MAX_FILE_SIZE {
            return Err(Error::FileTooBig);
        }
        let mut inode = self.get_kind(ino, FileKind::File)?;
        if data.is_empty() {
            return Ok(());
        }
        let p = PAYLOAD as u64;
        for idx in (off / p) as usize..=((end - 1) / p) as usize {
            let bstart = idx as u64 * p;
            let lo = (core::cmp::max(off, bstart) - bstart) as usize;
            let hi = (core::cmp::min(end, bstart + p) - bstart) as usize;
            let old = self.bmap(&inode, idx)?;
            let mut buf = if (lo, hi) == (0, PAYLOAD) || old == 0 {
                zero_payload()
            } else {
                self.rd(old)?
            };
            let src = (bstart + lo as u64 - off) as usize;
            buf[lo..hi].copy_from_slice(&data[src..src + (hi - lo)]);
            let nb = self.alloc_block()?;
            self.write_data(nb, &buf)?;
            self.set_ptr(&mut inode, idx, nb)?;
            if old != 0 {
                self.free_block(old)?;
            }
        }
        inode.size = core::cmp::max(inode.size, end);
        self.put_inode(ino, &inode)
    }

    /// Sets the file size. Shrinking frees blocks; growing adds a hole that reads as zeros.
    pub fn truncate(&mut self, h: &Handle, size: u64) -> Result<()> {
        let ino = self.ino_of(h)?;
        self.txn(|fs| {
            if size > MAX_FILE_SIZE {
                return Err(Error::FileTooBig);
            }
            let mut inode = fs.get_kind(ino, FileKind::File)?;
            if size < inode.size {
                let p = PAYLOAD as u64;
                let keep = size.div_ceil(p) as usize;
                fs.free_from(&mut inode, keep)?;
                if !size.is_multiple_of(p) {
                    // Zero the tail of the new last block (copy-on-write) so regrowing never
                    // resurrects old bytes.
                    let old = fs.bmap(&inode, keep - 1)?;
                    if old != 0 {
                        let mut buf = fs.rd(old)?;
                        buf[(size % p) as usize..].fill(0);
                        let nb = fs.alloc_block()?;
                        fs.write_data(nb, &buf)?;
                        fs.set_ptr(&mut inode, keep - 1, nb)?;
                        fs.free_block(old)?;
                    }
                }
            }
            inode.size = size;
            fs.put_inode(ino, &inode)
        })
    }

    /// Creates `path` if needed and atomically replaces its whole contents with `data`: after a
    /// crash the file (and its existence) is entirely old or entirely new.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.txn(|fs| {
            if data.len() as u64 > MAX_FILE_SIZE {
                return Err(Error::FileTooBig);
            }
            let ino = match fs.resolve(path) {
                Ok(ino) => ino,
                Err(Error::NotFound) => fs.create_in_txn(path)?,
                Err(e) => return Err(e),
            };
            let mut inode = fs.get_kind(ino, FileKind::File)?;
            fs.free_from(&mut inode, 0)?;
            for (idx, chunk) in data.chunks(PAYLOAD).enumerate() {
                let mut buf = zero_payload();
                buf[..chunk.len()].copy_from_slice(chunk);
                let nb = fs.alloc_block()?;
                fs.write_data(nb, &buf)?;
                fs.set_ptr(&mut inode, idx, nb)?;
            }
            inode.size = data.len() as u64;
            fs.put_inode(ino, &inode)
        })
    }
}

const _: () = assert!(BLOCK_SIZE == PAYLOAD + 4);
const _: () = assert!(DIRENTS_PER_BLOCK * 64 <= PAYLOAD);
