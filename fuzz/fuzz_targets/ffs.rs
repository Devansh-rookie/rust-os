//! Mounts a damaged or hostile disk and uses whatever comes up: superblocks, pointer trees, the inode
//! table, directory blocks and symlink targets are all parsed from the input. Nothing here may panic,
//! loop or ask for memory out of proportion to the disk.
//!
//! The input is a list of 4-byte patches to a small valid volume. Unless the first byte says
//! otherwise the checksums are recomputed afterwards, so the patches reach the parsers behind them.
#![no_main]
use ffs::{BLOCK_SIZE, Block, BlockDevice, IoError, block_crc, crc32c};
use libfuzzer_sys::fuzz_target;
use persist::{Options, open};
use std::sync::OnceLock;
use vfs::{Kind, Vfs};

const BLOCKS: usize = 96;

struct Disk(Vec<u8>);

impl BlockDevice for Disk {
    fn block_count(&self) -> u64 {
        (self.0.len() / BLOCK_SIZE) as u64
    }
    fn read_block(&mut self, b: u64, buf: &mut Block) -> Result<(), IoError> {
        let o = b as usize * BLOCK_SIZE;
        buf.copy_from_slice(self.0.get(o..o + BLOCK_SIZE).ok_or(IoError::OutOfRange)?);
        Ok(())
    }
    fn write_block(&mut self, b: u64, buf: &Block) -> Result<(), IoError> {
        let o = b as usize * BLOCK_SIZE;
        self.0
            .get_mut(o..o + BLOCK_SIZE)
            .ok_or(IoError::OutOfRange)?
            .copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// A disk that leaves its contents behind when the tree that owns it is dropped.
struct Keep(std::rc::Rc<std::cell::RefCell<Disk>>);

impl BlockDevice for Keep {
    fn block_count(&self) -> u64 {
        self.0.borrow().block_count()
    }
    fn read_block(&mut self, b: u64, buf: &mut Block) -> Result<(), IoError> {
        self.0.borrow_mut().read_block(b, buf)
    }
    fn write_block(&mut self, b: u64, buf: &Block) -> Result<(), IoError> {
        self.0.borrow_mut().write_block(b, buf)
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// A valid volume with a directory, a file of several blocks, a symlink and a hard link.
fn base() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let disk = std::rc::Rc::new(std::cell::RefCell::new(Disk(vec![0; BLOCKS * BLOCK_SIZE])));
        let mut v = open(Keep(disk.clone()), Options::default()).unwrap().vfs;
        v.mkdir("/", "/d", 0o755).unwrap();
        v.write_file("/", "/d/small", b"hello", false).unwrap();
        v.write_file("/", "/d/large", &[7; 5 * BLOCK_SIZE + 9], false)
            .unwrap();
        v.symlink("d/small", "/", "/link").unwrap();
        v.link("/", "/d/small", "/again").unwrap();
        v.commit().unwrap();
        drop(v);
        disk.borrow().0.clone()
    })
}

fn u32_at(img: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(img[at..at + 4].try_into().unwrap())
}

fn u64_at(img: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(img[at..at + 8].try_into().unwrap())
}

/// Recomputes the checksums of the stream whose `size, pointer` pair is at byte `at`, bottom up.
fn reseal(img: &mut [u8], at: usize, budget: &mut u32) {
    let leaves = u64_at(img, at).div_ceil(BLOCK_SIZE as u64);
    let mut height = 0;
    let mut span = 1u64;
    while span < leaves && height < 6 {
        span = span.saturating_mul(512);
        height += 1;
    }
    reseal_ptr(img, at + 8, height, budget);
}

fn reseal_ptr(img: &mut [u8], at: usize, height: u32, budget: &mut u32) {
    let block = u32_at(img, at);
    if block == 0 || block as usize >= BLOCKS || *budget == 0 {
        return;
    }
    *budget -= 1;
    let start = block as usize * BLOCK_SIZE;
    if height > 0 {
        for child in 0..512 {
            reseal_ptr(img, start + child * 8, height - 1, budget);
        }
    }
    let data: Block = img[start..start + BLOCK_SIZE].try_into().unwrap();
    img[at + 4..at + 8].copy_from_slice(&block_crc(block, &data).to_le_bytes());
}

fn reseal_all(img: &mut [u8]) {
    for slot in 0..2 {
        let sb = slot * BLOCK_SIZE;
        let mut budget = 4096;
        // the files first: their pointers live in the inode table, whose own checksum comes after
        let table = u32_at(img, sb + 56);
        if table != 0 && (table as usize) < BLOCKS && u64_at(img, sb + 48) <= BLOCK_SIZE as u64 {
            for record in 0..BLOCK_SIZE / 64 {
                let at = table as usize * BLOCK_SIZE + record * 64;
                if img[at] != 0 {
                    reseal(img, at + 16, &mut budget);
                }
            }
        }
        reseal(img, sb + 48, &mut budget);
        reseal(img, sb + 64, &mut budget);
        let crc = crc32c(&img[sb..sb + 508]);
        img[sb + 508..sb + 512].copy_from_slice(&crc.to_le_bytes());
    }
}

fn walk(v: &Vfs) {
    let mut todo = vec![0];
    let mut buf = vec![0u8; 3 * BLOCK_SIZE];
    let mut left = 512;
    while let Some(ino) = todo.pop() {
        if left == 0 {
            return;
        }
        left -= 1;
        let Ok(node) = v.node(ino) else { continue };
        match &node.kind {
            Kind::Dir { .. } => {
                for (name, child) in v.readdir(ino).unwrap_or_default() {
                    if name != "." && name != ".." {
                        todo.push(child);
                    }
                }
            }
            Kind::Symlink(target) => assert!(target.len() <= BLOCK_SIZE),
            Kind::File(_) | Kind::Stored(_) => {
                let size = v.stat_ino(ino).map_or(0, |s| s.size);
                let _ = v.read_at(ino, 0, &mut buf);
                let _ = v.read_at(ino, size.saturating_sub(100), &mut buf);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, patches)) = data.split_first() else {
        return;
    };
    let mut img = base().to_vec();
    for p in patches.chunks_exact(4) {
        let at = usize::from(p[0]) % 16 * BLOCK_SIZE
            + (usize::from(p[1]) | usize::from(p[2]) << 8) % BLOCK_SIZE;
        img[at] = p[3];
    }
    if mode & 1 == 0 {
        reseal_all(&mut img);
    }
    let options = Options {
        read_only: mode & 2 != 0,
        cache_blocks: 16,
        ..Options::default()
    };
    let Ok(opened) = open(Disk(img), options) else {
        return;
    };
    let mut v = opened.vfs;
    walk(&v);
    let _ = v.write_file("/", "/fresh", &[3; 2 * BLOCK_SIZE], false);
    let _ = v.unlink("/", "/d/large");
    let _ = v.commit();
    walk(&v);
});
