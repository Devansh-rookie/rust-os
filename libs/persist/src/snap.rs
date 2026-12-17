//! The snapshot format: a saved [Vfs] as bytes, and the strict parser that reads it back.
//!
//! Layout (all integers little-endian):
//! ```text
//! magic[8] = "FSNAP\0\0\x01"   (the last byte is the format version)
//! generation u64, clock u64, slots u32, protected u32
//! protected paths: (len u16, bytes)*
//! slots: tag u8 (0 free, 1 file, 2 directory, 3 symlink), then for a used slot
//!   mode u16, uid u32, gid u32, mtime u64, ctime u64, nlink u32, and
//!   file: len u32, bytes | directory: parent u32, count u32, (name len u16, name, ino u32)* |
//!   symlink: len u32, target
//! crc32c u32 of everything before it
//! ```
//! A parser that finds anything else (a bad magic or version, a checksum mismatch, truncated or
//! trailing bytes, an unknown tag, a string that is not UTF-8, a table that is not a consistent
//! tree) returns an error; nothing is repaired or guessed.
use alloc::string::String;
use alloc::vec::Vec;
use vfs::{Kind, Node, RestoreError, Vfs};

pub const MAGIC: [u8; 8] = *b"FSNAP\0\0\x01";
/// Most node slots a snapshot may declare (the parser also needs a byte per slot, so a short
/// input cannot make it allocate a long table).
pub const MAX_SLOTS: u32 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    TooShort,
    BadMagic,
    BadChecksum,
    Truncated,
    Trailing,
    BadTag(u8),
    BadString,
    TooManySlots,
    /// The node table the snapshot declares does not fit in memory.
    OutOfMemory,
    Tree(RestoreError),
}

/// Most node slots believed for a tree of `capacity` bytes: far more than fit its quota for nodes,
/// few enough that the count in a damaged or crafted snapshot cannot ask for a huge table.
fn max_slots(capacity: usize) -> u32 {
    (capacity / 16).clamp(4096, MAX_SLOTS as usize) as u32
}

/// Encodes `vfs` as snapshot number `generation`.
pub fn encode(vfs: &Vfs, generation: u64) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&MAGIC);
    o.extend_from_slice(&generation.to_le_bytes());
    o.extend_from_slice(&vfs.clock().to_le_bytes());
    o.extend_from_slice(&(vfs.slot_count() as u32).to_le_bytes());
    let prot = vfs.extra_protected();
    o.extend_from_slice(&(prot.len() as u32).to_le_bytes());
    for p in prot {
        o.extend_from_slice(&(p.len() as u16).to_le_bytes());
        o.extend_from_slice(p.as_bytes());
    }
    for slot in vfs.slots() {
        let Some(n) = slot else {
            o.push(0);
            continue;
        };
        o.push(match n.kind {
            Kind::File(_) => 1,
            Kind::Dir { .. } => 2,
            Kind::Symlink(_) => 3,
        });
        o.extend_from_slice(&n.mode.to_le_bytes());
        o.extend_from_slice(&n.uid.to_le_bytes());
        o.extend_from_slice(&n.gid.to_le_bytes());
        o.extend_from_slice(&n.mtime.to_le_bytes());
        o.extend_from_slice(&n.ctime.to_le_bytes());
        o.extend_from_slice(&n.nlink.to_le_bytes());
        match &n.kind {
            Kind::File(d) => {
                o.extend_from_slice(&(d.len() as u32).to_le_bytes());
                o.extend_from_slice(d);
            }
            Kind::Dir { entries, parent } => {
                o.extend_from_slice(&(*parent as u32).to_le_bytes());
                o.extend_from_slice(&(entries.len() as u32).to_le_bytes());
                for (name, ino) in entries {
                    o.extend_from_slice(&(name.len() as u16).to_le_bytes());
                    o.extend_from_slice(name.as_bytes());
                    o.extend_from_slice(&(*ino as u32).to_le_bytes());
                }
            }
            Kind::Symlink(t) => {
                o.extend_from_slice(&(t.len() as u32).to_le_bytes());
                o.extend_from_slice(t.as_bytes());
            }
        }
    }
    let crc = ffs::crc32c(&o);
    o.extend_from_slice(&crc.to_le_bytes());
    o
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        let s = self.b.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().unwrap_or([0; 2]),
        ))
    }
    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().unwrap_or([0; 4]),
        ))
    }
    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().unwrap_or([0; 8]),
        ))
    }
    fn string(&mut self, n: usize) -> Result<String, DecodeError> {
        let s = core::str::from_utf8(self.take(n)?).map_err(|_| DecodeError::BadString)?;
        Ok(String::from(s))
    }
    fn left(&self) -> usize {
        self.b.len() - self.pos
    }
}

/// Parses a snapshot into a tree with room for `capacity` bytes of contents; also returns the
/// generation number it carries.
pub fn decode(data: &[u8], capacity: usize) -> Result<(Vfs, u64), DecodeError> {
    if data.len() < MAGIC.len() + 4 {
        return Err(DecodeError::TooShort);
    }
    if data[..MAGIC.len()] != MAGIC {
        return Err(DecodeError::BadMagic);
    }
    let (body, tail) = data.split_at(data.len() - 4);
    if ffs::crc32c(body).to_le_bytes() != tail {
        return Err(DecodeError::BadChecksum);
    }
    let mut r = Reader {
        b: body,
        pos: MAGIC.len(),
    };
    let generation = r.u64()?;
    let clock = r.u64()?;
    let slots = r.u32()?;
    let nprot = r.u32()?;
    if slots > max_slots(capacity) || slots as usize > r.left() {
        return Err(DecodeError::TooManySlots);
    }
    let mut prot = Vec::new();
    for _ in 0..nprot {
        let n = r.u16()? as usize;
        prot.push(r.string(n)?);
    }
    // the count comes from the disk: an allocation it asks for may fail
    let mut nodes: Vec<Option<Node>> = Vec::new();
    nodes
        .try_reserve_exact(slots as usize)
        .map_err(|_| DecodeError::OutOfMemory)?;
    for _ in 0..slots {
        let tag = r.u8()?;
        if tag == 0 {
            nodes.push(None);
            continue;
        }
        let mode = r.u16()?;
        let uid = r.u32()?;
        let gid = r.u32()?;
        let mtime = r.u64()?;
        let ctime = r.u64()?;
        let nlink = r.u32()?;
        let kind = match tag {
            1 => {
                let n = r.u32()? as usize;
                Kind::File(r.take(n)?.to_vec())
            }
            2 => {
                let parent = r.u32()? as usize;
                let count = r.u32()?;
                let mut entries = alloc::collections::BTreeMap::new();
                for _ in 0..count {
                    let n = r.u16()? as usize;
                    let name = r.string(n)?;
                    let ino = r.u32()? as usize;
                    // a repeated name would silently drop an entry
                    if entries.insert(name, ino).is_some() {
                        return Err(DecodeError::Tree(RestoreError {
                            ino: nodes.len(),
                            why: "duplicate entry name",
                        }));
                    }
                }
                Kind::Dir { entries, parent }
            }
            3 => {
                let n = r.u32()? as usize;
                Kind::Symlink(r.string(n)?)
            }
            t => return Err(DecodeError::BadTag(t)),
        };
        nodes.push(Some(Node {
            kind,
            mode,
            uid,
            gid,
            mtime,
            ctime,
            nlink,
        }));
    }
    if r.left() != 0 {
        return Err(DecodeError::Trailing);
    }
    let vfs = Vfs::restore(nodes, prot, capacity, clock).map_err(DecodeError::Tree)?;
    Ok((vfs, generation))
}
