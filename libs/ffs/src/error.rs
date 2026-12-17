//! Errors.

/// A failure reported by the block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    /// The device reported an error.
    Device,
    /// The request was outside the device or not a whole number of blocks.
    OutOfRange,
}

/// A failure of the filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Io(IoError),
    /// The block does not have the contents the pointer to it says it has: bit rot, or a write
    /// that was lost or went elsewhere.
    Checksum {
        block: u32,
    },
    /// A structure on the disk is not valid.
    Corrupt(&'static str),
    /// Not enough free blocks. Nothing was changed.
    NoSpace,
    /// The size or inode number is beyond what the format holds. Nothing was changed.
    TooLarge,
    /// The volume is mounted read-only. Nothing was changed.
    ReadOnly,
    /// An earlier commit failed: what is in memory no longer says what is on the disk.
    Poisoned,
    /// Memory for the filesystem's tables could not be allocated.
    OutOfMemory,
}

impl From<IoError> for Error {
    fn from(e: IoError) -> Self {
        Error::Io(e)
    }
}
