//! Encoding of pointers, superblocks and inode records. Parsers are strict.
use crate::crc::Crc32c;
use crate::{BLOCK_SIZE, Block, Error, MAX_SIZE, crc32c};

/// Pointers in one indirect block.
pub(crate) const FANOUT: u64 = 512;
pub(crate) const INODE_SIZE: usize = 64;
pub(crate) const INODES_PER_BLOCK: usize = BLOCK_SIZE / INODE_SIZE;
/// Most inodes a volume can have.
pub(crate) const MAX_INODES: usize = 1 << 20;

/// CRC32C of a block as it is stored in a pointer: over the block's number, then its bytes.
pub fn block_crc(block: u32, data: &Block) -> u32 {
    let mut c = Crc32c::new();
    c.update(&block.to_le_bytes());
    c.update(data);
    c.finish()
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}

/// Where a block is and what is in it. The default is the null pointer, a hole.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ptr {
    pub block: u32,
    pub crc: u32,
}

impl Ptr {
    pub const NULL: Ptr = Ptr { block: 0, crc: 0 };

    pub fn is_null(self) -> bool {
        self.block == 0
    }

    pub(crate) fn get(b: &[u8], at: usize) -> Ptr {
        Ptr {
            block: u32_at(b, at),
            crc: u32_at(b, at + 4),
        }
    }

    pub(crate) fn put(self, b: &mut [u8], at: usize) {
        b[at..at + 4].copy_from_slice(&self.block.to_le_bytes());
        b[at + 4..at + 8].copy_from_slice(&self.crc.to_le_bytes());
    }
}

/// A sequence of bytes on the disk: its length and the root of its block tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stream {
    pub size: u64,
    pub root: Ptr,
}

impl Stream {
    fn get(b: &[u8], at: usize) -> Result<Stream, Error> {
        let s = Stream {
            size: u64_at(b, at),
            root: Ptr::get(b, at + 8),
        };
        if s.size > MAX_SIZE {
            return Err(Error::Corrupt("stream is longer than the format allows"));
        }
        if s.root.is_null() && s.root.crc != 0 {
            return Err(Error::Corrupt("null pointer with a checksum"));
        }
        if s.size == 0 && !s.root.is_null() {
            return Err(Error::Corrupt("empty stream with blocks"));
        }
        Ok(s)
    }

    fn put(self, b: &mut [u8], at: usize) {
        b[at..at + 8].copy_from_slice(&self.size.to_le_bytes());
        self.root.put(b, at + 8);
    }
}

/// Leaves needed for `size` bytes.
pub(crate) fn leaves_for(size: u64) -> u64 {
    size.div_ceil(BLOCK_SIZE as u64)
}

/// Height of the tree of a stream of `size` bytes.
pub(crate) fn height_for(size: u64) -> u8 {
    let leaves = leaves_for(size);
    let (mut h, mut reach) = (0u8, 1u64);
    while leaves > reach {
        reach *= FANOUT;
        h += 1;
    }
    h
}

/// Leaves below one pointer of height `h`.
pub(crate) fn span(h: u8) -> u64 {
    FANOUT.pow(u32::from(h))
}

const MAGIC: &[u8; 8] = b"FERRITE2";
pub(crate) const VERSION: u32 = 2;
pub(crate) const STATE_IN_USE: u32 = 0;
pub(crate) const STATE_FORMATTING: u32 = 1;

/// The contents of a superblock slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Super {
    pub state: u32,
    pub total_blocks: u64,
    pub generation: u64,
    pub clock: u64,
    pub itable: Stream,
    pub meta: Stream,
}

impl Super {
    pub(crate) fn encode(&self) -> Block {
        let mut b = [0u8; BLOCK_SIZE];
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&VERSION.to_le_bytes());
        b[12..16].copy_from_slice(&self.state.to_le_bytes());
        b[16..20].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        b[24..32].copy_from_slice(&self.total_blocks.to_le_bytes());
        b[32..40].copy_from_slice(&self.generation.to_le_bytes());
        b[40..48].copy_from_slice(&self.clock.to_le_bytes());
        self.itable.put(&mut b, 48);
        self.meta.put(&mut b, 64);
        let crc = crc32c(&b[..508]);
        b[508..512].copy_from_slice(&crc.to_le_bytes());
        b
    }

    /// Parses a superblock slot.
    pub fn decode(b: &Block) -> Result<Super, Error> {
        if &b[..8] != MAGIC {
            return Err(Error::Corrupt("no superblock magic"));
        }
        if crc32c(&b[..508]) != u32_at(b, 508) {
            return Err(Error::Corrupt("superblock checksum mismatch"));
        }
        if u32_at(b, 8) != VERSION {
            return Err(Error::Corrupt("superblock of another format version"));
        }
        if u32_at(b, 16) != BLOCK_SIZE as u32 {
            return Err(Error::Corrupt("superblock with another block size"));
        }
        if b[20..24]
            .iter()
            .chain(&b[80..508])
            .chain(&b[512..])
            .any(|&x| x != 0)
        {
            return Err(Error::Corrupt("superblock with reserved bytes set"));
        }
        let s = Super {
            state: u32_at(b, 12),
            total_blocks: u64_at(b, 24),
            generation: u64_at(b, 32),
            clock: u64_at(b, 40),
            itable: Stream::get(b, 48)?,
            meta: Stream::get(b, 64)?,
        };
        if s.state > STATE_FORMATTING {
            return Err(Error::Corrupt("superblock in an unknown state"));
        }
        if s.total_blocks < 8 || s.total_blocks > u64::from(u32::MAX) {
            return Err(Error::Corrupt("superblock with an impossible block count"));
        }
        if s.itable.size % BLOCK_SIZE as u64 != 0
            || s.itable.size > (MAX_INODES * INODE_SIZE) as u64
        {
            return Err(Error::Corrupt("inode table of an impossible size"));
        }
        Ok(s)
    }
}

/// What an inode is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
}

/// An inode record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Inode {
    /// None for a free slot.
    pub kind: Option<Kind>,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u64,
    pub ctime: u64,
    pub data: Stream,
}

impl Inode {
    pub(crate) fn encode(&self, b: &mut [u8]) {
        b[..INODE_SIZE].fill(0);
        let kind = match self.kind {
            None => return,
            Some(Kind::File) => 1,
            Some(Kind::Dir) => 2,
            Some(Kind::Symlink) => 3,
        };
        b[0] = kind;
        b[2..4].copy_from_slice(&self.mode.to_le_bytes());
        b[4..8].copy_from_slice(&self.uid.to_le_bytes());
        b[8..12].copy_from_slice(&self.gid.to_le_bytes());
        b[12..16].copy_from_slice(&self.nlink.to_le_bytes());
        self.data.put(b, 16);
        b[32..40].copy_from_slice(&self.mtime.to_le_bytes());
        b[40..48].copy_from_slice(&self.ctime.to_le_bytes());
    }

    pub(crate) fn decode(b: &[u8]) -> Result<Inode, Error> {
        let b = &b[..INODE_SIZE];
        let kind = match b[0] {
            0 => {
                if b.iter().any(|&x| x != 0) {
                    return Err(Error::Corrupt("free inode record with bytes set"));
                }
                return Ok(Inode::default());
            }
            1 => Kind::File,
            2 => Kind::Dir,
            3 => Kind::Symlink,
            _ => return Err(Error::Corrupt("inode of an unknown kind")),
        };
        if b[1] != 0 || b[48..].iter().any(|&x| x != 0) {
            return Err(Error::Corrupt("inode record with reserved bytes set"));
        }
        Ok(Inode {
            kind: Some(kind),
            mode: u16_at(b, 2),
            uid: u32_at(b, 4),
            gid: u32_at(b, 8),
            nlink: u32_at(b, 12),
            data: Stream::get(b, 16)?,
            mtime: u64_at(b, 32),
            ctime: u64_at(b, 40),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heights() {
        let k = BLOCK_SIZE as u64;
        for (size, h) in [
            (0, 0),
            (1, 0),
            (k, 0),
            (k + 1, 1),
            (512 * k, 1),
            (512 * k + 1, 2),
            (512 * 512 * k, 2),
            (512 * 512 * k + 1, 3),
            (512 << 30, 3),
            ((512 << 30) + 1, 4),
            (MAX_SIZE, 4),
        ] {
            assert_eq!(height_for(size), h, "{size}");
        }
    }

    #[test]
    fn superblocks_round_trip_and_every_flipped_bit_is_noticed() {
        let s = Super {
            state: STATE_IN_USE,
            total_blocks: 2048,
            generation: 41,
            clock: 7,
            itable: Stream {
                size: 8192,
                root: Ptr { block: 9, crc: 5 },
            },
            meta: Stream::default(),
        };
        let good = s.encode();
        assert_eq!(Super::decode(&good), Ok(s));
        for bit in 0..BLOCK_SIZE * 8 {
            let mut bad = good;
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(Super::decode(&bad).is_err(), "bit {bit}");
        }
    }

    #[test]
    fn inode_records_are_strict() {
        let i = Inode {
            kind: Some(Kind::Symlink),
            mode: 0o777,
            uid: 1000,
            gid: 100,
            nlink: 2,
            mtime: 3,
            ctime: 4,
            data: Stream {
                size: 11,
                root: Ptr { block: 77, crc: 1 },
            },
        };
        let mut b = [0u8; INODE_SIZE];
        i.encode(&mut b);
        assert_eq!(Inode::decode(&b), Ok(i));
        for at in (48..64).chain([1]) {
            let mut bad = b;
            bad[at] = 1;
            assert!(Inode::decode(&bad).is_err(), "byte {at}");
        }
        let mut bad = b;
        bad[0] = 4;
        assert!(Inode::decode(&bad).is_err());
        let mut free = [0u8; INODE_SIZE];
        assert_eq!(Inode::decode(&free), Ok(Inode::default()));
        free[30] = 1;
        assert!(Inode::decode(&free).is_err());
    }
}
