//! Where the contents of a [crate::Vfs]'s files live when they are not in memory.
//!
//! The tree itself (names, owners, modes, links, quotas, permissions, confinement) is always the
//! [crate::Vfs]'s, in memory. A backend holds the bytes of files, keyed by inode number, and makes
//! the tree durable: the [crate::Vfs] records which nodes and which names changed, and
//! [Backend::commit] is given exactly those.
use crate::{Ino, Node, Res};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;

/// Size and activity of the storage behind a tree (see [crate::Vfs::fs_stats]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsStats {
    pub block_size: u64,
    pub total_blocks: u64,
    pub free_blocks: u64,
    /// Block reads served from the cache.
    pub cache_hits: u64,
    /// Blocks read from the device since the filesystem was opened.
    pub device_reads: u64,
    /// Blocks written to the device since the filesystem was opened.
    pub device_writes: u64,
    /// Number of the last committed transaction.
    pub generation: u64,
}

/// What has changed in a tree since the last [Backend::commit].
pub struct Changes<'a> {
    /// The node table, slot by slot (inode number = index).
    pub nodes: &'a [Option<Node>],
    /// Slots whose node was created, changed or freed.
    pub dirty: &'a BTreeSet<Ino>,
    /// Per directory, the names that may have been added, removed or pointed elsewhere.
    pub names: &'a BTreeMap<Ino, BTreeSet<String>>,
    /// The tree's clock.
    pub now: u64,
    /// The paths protected beside [crate::SYSTEM_PATHS], if the list has changed.
    pub protected: Option<&'a [String]>,
}

/// Storage for a tree. Every change a backend is told about belongs to the running transaction:
/// none of it is durable before [Backend::commit] has returned Ok, and then all of it is.
pub trait Backend {
    /// What a file of `len` bytes is charged against capacities and quotas.
    fn charge_for(&self, len: usize) -> usize;
    /// Whether nothing may be changed.
    fn read_only(&self) -> bool;
    /// Asks for room for one more node or name. NoSpace when the storage could not commit it.
    fn reserve(&mut self) -> Res<()>;
    /// Fills `buf` with the bytes of file `ino` from `offset`. The range lies inside the file.
    fn read(&mut self, ino: Ino, offset: u64, buf: &mut [u8]) -> Res<()>;
    /// Writes `data` at `offset`, growing the file to `offset + data.len()` if it is shorter.
    /// NoSpace is reported before anything has changed.
    fn write(&mut self, ino: Ino, offset: u64, data: &[u8]) -> Res<()>;
    /// Sets the length of a file; new bytes read as zero.
    fn set_len(&mut self, ino: Ino, len: u64) -> Res<()>;
    /// Makes `data` the whole contents of the file, or fails and leaves the old contents.
    fn replace(&mut self, ino: Ino, data: &[u8]) -> Res<()>;
    /// File `to` gets the contents of file `from`, which becomes empty. Nothing is copied.
    fn transfer(&mut self, from: Ino, to: Ino) -> Res<()>;
    /// The node in slot `ino` has been freed: whatever is stored for it is given up.
    fn remove(&mut self, ino: Ino);
    /// Makes the running transaction durable. After an error the backend must not be used again.
    fn commit(&mut self, changes: &Changes<'_>) -> Result<(), String>;
    /// Does a bounded amount of work that was put off (freeing the blocks of large removed
    /// files). Returns whether more is waiting.
    fn idle(&mut self) -> bool;
    fn stats(&self) -> FsStats;
}
