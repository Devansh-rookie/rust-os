//! Deciding what a disk is, by reading it, and formatting a blank one.
use crate::format::{Inode, Kind, Ptr, STATE_FORMATTING, STATE_IN_USE, Stream, Super, block_crc};
use crate::{BLOCK_SIZE, Block, BlockDevice, Error};
use alloc::vec;

/// What a disk holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Every block is zero: a new disk, safe to format.
    Blank,
    /// The power went out while a blank disk was being formatted: nothing is stored on it, so it
    /// is formatted again.
    Interrupted,
    /// At least one superblock slot holds a valid superblock of a volume in use. Whether the
    /// volume is sound is for [crate::Volume::mount] to say.
    Volume,
    /// A volume in the old, journaled format (version 1), which is not read any more.
    Version1,
    /// The superblock slots are zero but this block is not: a disk that holds data or is damaged.
    NotBlank { block: u64 },
    /// Something else, or a volume of this format with both superblocks damaged.
    Unknown,
}

/// The one block a fresh volume uses besides its superblocks: the first of the inode table.
const FIRST_ITABLE_BLOCK: u32 = 2;
/// Fewest blocks a volume can have.
const MIN_BLOCKS: u64 = 16;
/// Blocks read per request while looking for anything that is not zero.
const SCAN: usize = 16;

/// The first block at or after `from` that is not all zero.
fn first_non_zero<D: BlockDevice>(dev: &mut D, from: u64) -> Result<Option<u64>, Error> {
    let mut buf = vec![0u8; SCAN * BLOCK_SIZE];
    let total = dev.block_count();
    let mut at = from;
    while at < total {
        let n = (total - at).min(SCAN as u64) as usize;
        let buf = &mut buf[..n * BLOCK_SIZE];
        dev.read_blocks(at, buf)?;
        if let Some(i) = buf.iter().position(|&x| x != 0) {
            return Ok(Some(at + (i / BLOCK_SIZE) as u64));
        }
        at += n as u64;
    }
    Ok(None)
}

/// Says what `dev` holds. Only reads; reads all of a disk whose first two blocks are zero.
pub fn probe<D: BlockDevice>(dev: &mut D) -> Result<Probe, Error> {
    let mut slot = [[0u8; BLOCK_SIZE]; 2];
    let present = dev.block_count().min(2);
    for (i, b) in slot.iter_mut().enumerate().take(present as usize) {
        dev.read_block(i as u64, b)?;
    }
    let decoded = slot.each_ref().map(|b| Super::decode(b).ok());
    if decoded.iter().flatten().any(|s| s.state == STATE_IN_USE) {
        return Ok(Probe::Volume);
    }
    if slot[0].starts_with(b"FERRITEF") && slot[0][8..12] == 1u32.to_le_bytes() {
        return Ok(Probe::Version1);
    }
    let zero = |b: &Block| b.iter().all(|&x| x == 0);
    if decoded[0].is_some_and(|s| s.state == STATE_FORMATTING) {
        // the marker is flushed before anything else is written, and what a format writes behind
        // it is one block and the other slot: anything beyond that means this disk has been used
        return Ok(
            match first_non_zero(dev, u64::from(FIRST_ITABLE_BLOCK) + 1)? {
                None => Probe::Interrupted,
                Some(_) => Probe::Unknown,
            },
        );
    }
    if slot.iter().all(zero) {
        return Ok(match first_non_zero(dev, 2)? {
            None => Probe::Blank,
            Some(block) => Probe::NotBlank { block },
        });
    }
    Ok(Probe::Unknown)
}

/// Writes an empty volume (a root directory and nothing else) over `dev`, which the caller has
/// found [Probe::Blank] or [Probe::Interrupted]. Safe to cut at any point: the next probe says
/// blank, interrupted or a volume.
pub fn format<D: BlockDevice>(dev: &mut D) -> Result<(), Error> {
    let total = dev.block_count().min(u64::from(u32::MAX));
    if total < MIN_BLOCKS {
        return Err(Error::NoSpace);
    }
    let marker = Super {
        state: STATE_FORMATTING,
        total_blocks: total,
        generation: 0,
        clock: 0,
        itable: Stream::default(),
        meta: Stream::default(),
    };
    dev.write_block(0, &marker.encode())?;
    dev.flush()?;
    let mut table = [0u8; BLOCK_SIZE];
    Inode {
        kind: Some(Kind::Dir),
        mode: 0o755,
        nlink: 2,
        ..Inode::default()
    }
    .encode(&mut table);
    dev.write_block(u64::from(FIRST_ITABLE_BLOCK), &table)?;
    dev.flush()?;
    let first = Super {
        state: STATE_IN_USE,
        total_blocks: total,
        generation: 1,
        clock: 0,
        itable: Stream {
            size: BLOCK_SIZE as u64,
            root: Ptr {
                block: FIRST_ITABLE_BLOCK,
                crc: block_crc(FIRST_ITABLE_BLOCK, &table),
            },
        },
        meta: Stream::default(),
    };
    dev.write_block(1, &first.encode())?;
    dev.flush()?;
    Ok(())
}
