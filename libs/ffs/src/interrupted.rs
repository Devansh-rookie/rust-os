//! Recognising a disk whose format was cut short by a power failure.
//!
//! [`Fs::format`](crate::Fs::format) puts a marker in block 0, and makes it durable, before it
//! writes anything else; the superblock replaces the marker as the last step. So until the format
//! is complete block 0 is one of: the marker, the start of the marker over zeros (the marker write
//! itself was torn) or the start of the superblock over the marker (the superblock write was torn).

use crate::disk::{Layout, encode_superblock, sealed};
use crate::{BLOCK_SIZE, Block, BlockDevice, Error};

/// What block 0 holds while a format is in progress. No byte of it is zero, and it does not start
/// like a superblock.
pub(crate) fn marker() -> Block {
    let text = b"ffs: format in progress. ";
    let mut b = [0u8; BLOCK_SIZE];
    for (dst, src) in b.iter_mut().zip(text.iter().cycle()) {
        *dst = *src;
    }
    b
}

/// How many leading bytes of `a` and `b` are the same.
fn common_prefix(a: &Block, b: &Block) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

fn all_zero<D: BlockDevice>(dev: &mut D, from: u64) -> Result<bool, Error> {
    let mut b = [0u8; BLOCK_SIZE];
    for blk in from..dev.block_count() {
        dev.read_block(blk, &mut b)?;
        if b.iter().any(|&x| x != 0) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether `dev` is what a `Fs::format(dev, inode_count)` of a blank device leaves behind when
/// it is interrupted: block 0 is in one of the states such a format goes through, and nothing is
/// stored where a filesystem keeps data. Formatting such a device again destroys nothing.
///
/// Only reads. A device that is entirely zero is blank, not interrupted, and gives false, as does
/// a completely formatted one.
pub fn interrupted_format<D: BlockDevice>(dev: &mut D, inode_count: u32) -> Result<bool, Error> {
    let Ok(l) = Layout::compute(dev.block_count(), inode_count) else {
        return Ok(false);
    };
    let mut b0 = [0u8; BLOCK_SIZE];
    dev.read_block(0, &mut b0)?;
    let marker = marker();
    let written = common_prefix(&b0, &marker);
    if written > 0 && written < BLOCK_SIZE && b0[written..].iter().all(|&x| x == 0) {
        // the marker was still being written: nothing else can have been
        return all_zero(dev, 1);
    }
    let sb = sealed(0, &encode_superblock(&l));
    let new = common_prefix(&b0, &sb);
    let torn_superblock = new < BLOCK_SIZE && b0[new..] == marker[new..];
    if written == BLOCK_SIZE || torn_superblock {
        // the journal, bitmap and inode table may hold anything; a format writes no data blocks
        return all_zero(dev, u64::from(l.data_start));
    }
    Ok(false)
}
