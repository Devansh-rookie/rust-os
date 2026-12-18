//! Where the tree under test keeps its files. These test files are compiled twice: on their own
//! with the tree in memory, and as modules of `on_disk.rs` with the files on an ffs volume.
#![allow(dead_code)]
use ffs::{BLOCK_SIZE, Block, BlockDevice, IoError};
use std::collections::BTreeMap;

pub fn on_disk() -> bool {
    env!("CARGO_CRATE_NAME") == "on_disk"
}

/// A blank disk that only takes memory for the blocks that are written.
struct Sparse(BTreeMap<u64, Box<Block>>);

impl BlockDevice for Sparse {
    fn block_count(&self) -> u64 {
        8192
    }
    fn read_block(&mut self, block: u64, buf: &mut Block) -> Result<(), IoError> {
        match self.0.get(&block) {
            Some(b) => buf.copy_from_slice(&b[..]),
            None => buf.fill(0),
        }
        Ok(())
    }
    fn write_block(&mut self, block: u64, buf: &Block) -> Result<(), IoError> {
        let mut b = Box::new([0; BLOCK_SIZE]);
        b.copy_from_slice(buf);
        self.0.insert(block, b);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

fn on_a_disk(capacity: usize) -> vfs::Vfs {
    // contents are charged to the byte, as in memory, so the tests' numbers hold for both
    let options = persist::Options {
        capacity: Some((capacity, capacity)),
        charge_unit: 1,
        ..persist::Options::default()
    };
    persist::open(Sparse(BTreeMap::new()), options).unwrap().vfs
}

/// An empty tree with room for `capacity` bytes of contents and as much of names and inodes.
pub fn limited(capacity: usize) -> vfs::Vfs {
    if on_disk() {
        return on_a_disk(capacity);
    }
    let root = vfs::Node {
        kind: vfs::Kind::Dir {
            entries: Default::default(),
            parent: 0,
        },
        mode: 0o755,
        uid: 0,
        gid: 0,
        mtime: 0,
        ctime: 0,
        nlink: 2,
    };
    vfs::Vfs::restore(vec![Some(root)], Vec::new(), capacity, 0).unwrap()
}

/// An empty tree, as [vfs::Vfs::new] makes it.
pub fn vfs() -> vfs::Vfs {
    if on_disk() {
        on_a_disk(32 * 1024 * 1024)
    } else {
        vfs::Vfs::new()
    }
}
