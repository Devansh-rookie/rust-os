//! Ferrite filesystem (ffs): a small, checksummed, journaled filesystem over a block device.
//!
//! * Every block carries a CRC32C that also covers the block's own address, so bit rot, torn writes
//!   and misdirected writes are reported as [`Error::Checksum`] instead of returning wrong data.
//! * Metadata changes go through a write-ahead journal (ordered mode, see the `journal` module); file
//!   data is copy-on-write into fresh blocks, so every operation is atomic: after a crash an
//!   operation is either entirely done or not at all, including `rename` and whole-file rewrites.
//! * [`check`] is an offline consistency checker (fsck) that verifies every invariant.
//!
//! Usable-bytes-per-block is 4092 (4096 minus the checksum). Limits: names up to [`NAME_MAX`] bytes,
//! paths up to [`PATH_MAX`] bytes, files up to [`MAX_FILE_SIZE`] bytes.
//!
//! Not yet covered (tracked in docs/ROADMAP.md): lost-write detection (a dropped write leaves an old
//! but valid block), permissions/owners/timestamps, symlinks, concurrent access (one `Fs` owns the
//! device), operations touching more than 62 distinct metadata blocks (reported as
//! [`Error::TxnTooLarge`] with nothing changed).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod check;
mod crc;
mod disk;
mod error;
mod fs;
mod interrupted;
mod journal;

pub use check::{Issue, Report, check};
pub use crc::{Crc32c, crc32c};
pub use disk::{Block, FileKind, Layout, Payload, seal, verify};
pub use error::{Error, IoError};
pub use fs::{DirEntry, Fs, Handle, Stat};
pub use interrupted::interrupted_format;

/// Size of a device block in bytes.
pub const BLOCK_SIZE: usize = 4096;
/// Longest file or directory name in bytes.
pub const NAME_MAX: usize = 59;
/// Longest path in bytes.
pub const PATH_MAX: usize = 1024;
/// Largest file in bytes (10 direct blocks plus one indirect block of 1023 pointers, 4092 bytes each).
pub const MAX_FILE_SIZE: u64 = (disk::MAX_FILE_BLOCKS * disk::PAYLOAD) as u64;
/// Inode number.
pub type Ino = u32;

/// A device of fixed-size blocks. Writes may be cached by the device until [`BlockDevice::flush`]
/// returns; the filesystem relies on flush as its only ordering barrier.
pub trait BlockDevice {
    /// Number of blocks on the device.
    fn block_count(&self) -> u64;
    /// Reads block `block` into `buf`.
    fn read_block(&mut self, block: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), IoError>;
    /// Writes block `block` from `buf` (may be cached).
    fn write_block(&mut self, block: u64, buf: &[u8; BLOCK_SIZE]) -> Result<(), IoError>;
    /// Makes every previously completed write durable before returning.
    fn flush(&mut self) -> Result<(), IoError>;
}
