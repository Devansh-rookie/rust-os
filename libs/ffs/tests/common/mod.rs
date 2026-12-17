#![allow(dead_code)]
//! RamDisk with fault injection plus helpers shared by the ffs tests.

use ffs::{BLOCK_SIZE, BlockDevice, Error, IoError, Kind, Volume};
use std::collections::BTreeMap;

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Clone, Copy, Debug)]
pub enum PowerLoss {
    /// Every write that reached the device cache survives, in order.
    KeepAll,
    /// Every write since the last flush is lost.
    DropAll,
    /// A random subset of the unflushed writes survives, in random order (a reordering cache).
    Random(u64),
}

/// In-memory disk with a volatile write cache (writes reach `persisted` only on flush) and
/// injectable faults.
#[derive(Clone)]
pub struct RamDisk {
    persisted: Vec<u8>,
    pending: Vec<(u64, Vec<u8>)>,
    pub writes: u64,
    pub reads: u64,
    pub flushes: u64,
    /// Index of a write that reports success and never lands.
    pub lose: Option<u64>,
    /// The blocks written, in order.
    pub log: Vec<u64>,
    /// (index of the write that crashes the machine, bytes of it that still land: None = none).
    pub crash_at: Option<(u64, Option<usize>)>,
    crashed: bool,
    /// Flushes return Ok but do nothing.
    pub drop_flushes: bool,
    /// (block a write is aimed at, block it lands on instead); fires once.
    pub misdirect: Option<(u64, u64)>,
}

impl RamDisk {
    pub fn new(blocks: u64) -> Self {
        RamDisk {
            persisted: vec![0; blocks as usize * BLOCK_SIZE],
            pending: Vec::new(),
            writes: 0,
            reads: 0,
            flushes: 0,
            lose: None,
            log: Vec::new(),
            crash_at: None,
            crashed: false,
            drop_flushes: false,
            misdirect: None,
        }
    }

    fn apply(&mut self, b: u64, data: &[u8]) {
        let o = b as usize * BLOCK_SIZE;
        self.persisted[o..o + BLOCK_SIZE].copy_from_slice(data);
    }

    /// Makes all cached writes durable (test setup helper, not a fault).
    pub fn settle(&mut self) {
        for (b, d) in std::mem::take(&mut self.pending) {
            self.apply(b, &d);
        }
    }

    pub fn reset_counters(&mut self) {
        self.writes = 0;
        self.reads = 0;
        self.flushes = 0;
        self.log.clear();
    }

    /// The disk as found after the power came back.
    pub fn power_loss(&self, mode: PowerLoss) -> RamDisk {
        let mut d = RamDisk::new(self.persisted.len() as u64 / BLOCK_SIZE as u64);
        d.persisted = self.persisted.clone();
        let mut pending = self.pending.clone();
        match mode {
            PowerLoss::KeepAll => {}
            PowerLoss::DropAll => pending.clear(),
            PowerLoss::Random(seed) => {
                let mut r = Rng(seed | 1);
                pending.retain(|_| r.below(2) == 0);
                for i in (1..pending.len()).rev() {
                    pending.swap(i, r.below(i as u64 + 1) as usize);
                }
            }
        }
        for (b, data) in pending {
            d.apply(b, &data);
        }
        d
    }

    pub fn raw(&self, b: u64) -> &[u8] {
        &self.persisted[b as usize * BLOCK_SIZE..(b as usize + 1) * BLOCK_SIZE]
    }
    pub fn raw_mut(&mut self, b: u64) -> &mut [u8] {
        &mut self.persisted[b as usize * BLOCK_SIZE..(b as usize + 1) * BLOCK_SIZE]
    }
    pub fn flip_bit(&mut self, b: u64, bit: usize) {
        self.settle();
        self.raw_mut(b)[bit / 8] ^= 1 << (bit % 8);
    }
    pub fn copy_block(&mut self, from: u64, to: u64) {
        self.settle();
        let src = self.raw(from).to_vec();
        self.raw_mut(to).copy_from_slice(&src);
    }
}

impl BlockDevice for RamDisk {
    fn block_count(&self) -> u64 {
        (self.persisted.len() / BLOCK_SIZE) as u64
    }
    fn read_block(&mut self, block: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), IoError> {
        if self.crashed {
            return Err(IoError::Device);
        }
        if block >= self.block_count() {
            return Err(IoError::OutOfRange);
        }
        self.reads += 1;
        match self.pending.iter().rev().find(|(b, _)| *b == block) {
            Some((_, d)) => buf.copy_from_slice(d),
            None => buf.copy_from_slice(self.raw(block)),
        }
        Ok(())
    }
    fn write_block(&mut self, block: u64, buf: &[u8; BLOCK_SIZE]) -> Result<(), IoError> {
        if self.crashed {
            return Err(IoError::Device);
        }
        if block >= self.block_count() {
            return Err(IoError::OutOfRange);
        }
        let idx = self.writes;
        self.writes += 1;
        if let Some((n, torn)) = self.crash_at
            && idx == n
        {
            self.crashed = true;
            if let Some(k) = torn {
                let mut img = match self.pending.iter().rev().find(|(b, _)| *b == block) {
                    Some((_, d)) => d.clone(),
                    None => self.raw(block).to_vec(),
                };
                img[..k].copy_from_slice(&buf[..k]);
                self.pending.push((block, img));
            }
            return Err(IoError::Device);
        }
        self.log.push(block);
        if self.lose == Some(idx) {
            return Ok(());
        }
        let mut target = block;
        if let Some((from, to)) = self.misdirect
            && from == block
        {
            target = to;
            self.misdirect = None;
        }
        self.pending.push((target, buf.to_vec()));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        if self.crashed {
            return Err(IoError::Device);
        }
        self.flushes += 1;
        if !self.drop_flushes {
            self.settle();
        }
        Ok(())
    }
}

pub const CACHE: usize = 64;

pub fn fresh(blocks: u64) -> RamDisk {
    let mut d = RamDisk::new(blocks);
    ffs::format(&mut d).unwrap();
    d.reset_counters();
    d
}

pub fn mount(d: RamDisk) -> Volume<RamDisk> {
    Volume::mount(d, false, CACHE).unwrap()
}

pub fn pat(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            seed.wrapping_mul(31)
                .wrapping_add((i % 251) as u8)
                .wrapping_add((i / 251) as u8)
        })
        .collect()
}

/// Makes inode `ino` a file with one link.
pub fn create<D: BlockDevice>(v: &mut Volume<D>, ino: u32) {
    v.set_inode(ino, Kind::File, 0o644, 0, 0, 1, 0, 0).unwrap();
}

pub fn read_all<D: BlockDevice>(v: &mut Volume<D>, ino: u32) -> Result<Vec<u8>, Error> {
    let mut out = vec![0; v.size(ino)? as usize];
    v.read(ino, 0, &mut out)?;
    Ok(out)
}

/// Every inode in use and its contents.
pub type Snapshot = BTreeMap<u32, (u32, Vec<u8>)>;

pub fn snapshot<D: BlockDevice>(v: &mut Volume<D>) -> Result<Snapshot, Error> {
    let mut out = Snapshot::new();
    let inodes = v.inodes().to_vec();
    for (n, i) in inodes.iter().enumerate() {
        if i.kind.is_some() {
            out.insert(n as u32, (i.nlink, read_all(v, n as u32)?));
        }
    }
    Ok(out)
}

pub type Op = Box<dyn Fn(&mut Volume<RamDisk>) -> Result<(), Error>>;

fn op<F: Fn(&mut Volume<RamDisk>) -> Result<(), Error> + 'static>(f: F) -> Op {
    Box::new(f)
}

fn new_file(v: &mut Volume<RamDisk>, ino: u32) -> Result<(), Error> {
    v.set_inode(ino, Kind::File, 0o644, 0, 0, 1, 0, 0)
}

/// A mixed workload touching every operation; each element is one transaction.
pub fn workload() -> Vec<Op> {
    vec![
        op(|v| {
            new_file(v, 1)?;
            v.write(1, 0, &pat(1, 5000))
        }),
        op(|v| {
            new_file(v, 2)?;
            v.write(2, 0, &pat(2, 100))
        }),
        op(|v| v.replace(1, &pat(3, 60000))),
        op(|v| v.write(1, 4090, b"across a block boundary")),
        op(|v| {
            // two inodes in one transaction: one takes over the other's contents
            v.transfer(1, 2)?;
            v.remove(1)
        }),
        op(|v| v.set_len(2, 10000)),
        op(|v| v.write(2, 6000, b"xyz")),
        op(|v| v.set_len(2, 30000)),
        // an inode in a second block of the inode table
        op(|v| {
            new_file(v, 70)?;
            v.write(70, 0, &pat(5, 9000))
        }),
        op(|v| v.write_meta(&pat(6, 700))),
        op(|v| v.remove(2)),
        op(|v| {
            // a file tall enough for two levels of indirect blocks
            new_file(v, 3)?;
            v.write(3, 512 * 4096 - 10, &pat(7, 9000))
        }),
        op(|v| v.set_len(3, 5000)),
        op(|v| v.write_meta(b"shorter")),
        op(|v| v.remove(70)),
        op(|v| v.remove(3)),
    ]
}
