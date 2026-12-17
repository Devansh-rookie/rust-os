//! The disk policy: what to do with the device, and committing the tree to it.
use crate::snap::{self, DecodeError};
use alloc::vec::Vec;
use ffs::{BLOCK_SIZE, BlockDevice, Error, Fs, IoError, Issue};
use vfs::Vfs;

/// Where the snapshot lives inside the volume.
pub const SNAPSHOT_PATH: &str = "/vfs.snap";
/// Inodes of a freshly formatted volume: the snapshot is the only file.
const INODES: u32 = 64;

/// What the first block (and, if it is empty, the rest) says about the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Every block of the device is zero: a new disk, safe to format.
    Blank,
    /// The power went out while a blank disk was being formatted: nothing is stored on it, so the
    /// format is done again.
    Interrupted,
    /// Block 0 holds something: it must be a valid ffs volume, whatever its state.
    InUse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    Io(IoError),
    /// Block 0 is zero but another block is not: a disk that holds data or is damaged, not a new
    /// one. It is not formatted.
    NotBlank {
        block: u64,
    },
    /// Mounting, or reading the snapshot, failed (bad superblock, checksum, corruption, device).
    Fs(Error),
    /// The offline checker found problems after the journal was replayed.
    Fsck {
        issues: usize,
        first: Issue,
    },
    /// The snapshot file is damaged or inconsistent.
    Snapshot(DecodeError),
}

impl From<IoError> for OpenError {
    fn from(e: IoError) -> Self {
        OpenError::Io(e)
    }
}
impl From<Error> for OpenError {
    fn from(e: Error) -> Self {
        OpenError::Fs(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitError {
    Fs(Error),
    /// The encoded tree does not fit in one ffs file.
    TooLarge(usize),
    /// The generation counter would wrap.
    Generation,
}

impl From<Error> for CommitError {
    fn from(e: Error) -> Self {
        CommitError::Fs(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The disk was blank and has been formatted now.
    Formatted,
    /// An existing volume was mounted (its journal replayed if a commit was pending).
    Mounted,
}

pub struct Opened<D: BlockDevice> {
    pub store: Store<D>,
    pub vfs: Vfs,
    pub origin: Origin,
    /// Whether a snapshot was found (false on a volume that was formatted but never committed to).
    pub found_snapshot: bool,
}

pub struct Store<D: BlockDevice> {
    fs: Fs<D>,
    generation: u64,
    /// [Vfs::changes] of the tree when it was loaded or last committed.
    saved: u64,
}

fn is_zero(b: &[u8; BLOCK_SIZE]) -> bool {
    b.iter().all(|&x| x == 0)
}

/// Decides, by reading, whether `dev` is blank. Reads every block when block 0 is zero (a disk
/// with a zero first block but data elsewhere is damaged or foreign, never new).
pub fn probe<D: BlockDevice>(dev: &mut D) -> Result<Probe, OpenError> {
    let mut b = [0u8; BLOCK_SIZE];
    dev.read_block(0, &mut b)?;
    if !is_zero(&b) {
        return Ok(if ffs::interrupted_format(dev, INODES)? {
            Probe::Interrupted
        } else {
            Probe::InUse
        });
    }
    for blk in 1..dev.block_count() {
        dev.read_block(blk, &mut b)?;
        if !is_zero(&b) {
            return Err(OpenError::NotBlank { block: blk });
        }
    }
    Ok(Probe::Blank)
}

impl<D: BlockDevice> Store<D> {
    /// Formats a blank disk or mounts a valid one, checks it, and loads the tree (an empty one,
    /// with room for `capacity` bytes, when there is no snapshot yet). See the crate docs for the
    /// policy: nothing that fails verification is ever formatted.
    pub fn open(mut dev: D, capacity: usize) -> Result<Opened<D>, OpenError> {
        let origin = match probe(&mut dev)? {
            Probe::Blank | Probe::Interrupted => {
                Fs::format(&mut dev, INODES)?;
                Origin::Formatted
            }
            Probe::InUse => Origin::Mounted,
        };
        let fs = Fs::mount(dev)?;
        let mut dev = fs.into_device();
        let report = ffs::check(&mut dev)?;
        if let Some(first) = report.issues.first() {
            return Err(OpenError::Fsck {
                issues: report.issues.len(),
                first: first.clone(),
            });
        }
        let mut fs = Fs::mount(dev)?;
        let (vfs, generation, found) = match fs.read_file(SNAPSHOT_PATH) {
            Ok(bytes) => {
                let (v, g) = snap::decode(&bytes, capacity).map_err(OpenError::Snapshot)?;
                (v, g, true)
            }
            Err(Error::NotFound) => {
                let mut v = Vfs::new();
                v.capacity = capacity;
                v.metadata_capacity = capacity;
                (v, 0, false)
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Opened {
            store: Store {
                fs,
                generation,
                saved: vfs.changes(),
            },
            vfs,
            origin,
            found_snapshot: found,
        })
    }

    /// Number of the snapshot on disk (0 before the first commit).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Makes `vfs` the saved state. When this returns Ok the new snapshot is on the device (ffs
    /// flushes around its journal commit); when it fails the old one is still what a mount finds,
    /// but this `Store` must not be used again (ffs reports `Poisoned`): the caller stops.
    pub fn commit(&mut self, vfs: &Vfs) -> Result<u64, CommitError> {
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(CommitError::Generation)?;
        let bytes: Vec<u8> = snap::encode(vfs, generation);
        if bytes.len() as u64 > ffs::MAX_FILE_SIZE {
            return Err(CommitError::TooLarge(bytes.len()));
        }
        self.fs.write_file(SNAPSHOT_PATH, &bytes)?;
        self.generation = generation;
        self.saved = vfs.changes();
        Ok(generation)
    }

    /// [Store::commit], unless nothing in `vfs` has changed since it was loaded or last committed
    /// (a request that was refused, say): then the disk is not touched and this returns None.
    /// `vfs` must be the tree this store loaded ([Opened::vfs]).
    pub fn commit_if_changed(&mut self, vfs: &Vfs) -> Result<Option<u64>, CommitError> {
        if vfs.changes() == self.saved {
            return Ok(None);
        }
        self.commit(vfs).map(Some)
    }

    /// Asks the device to make everything written so far durable.
    pub fn flush(&mut self) -> Result<(), Error> {
        self.fs.device_mut().flush().map_err(Error::Io)
    }

    pub fn into_device(self) -> D {
        self.fs.into_device()
    }
}
