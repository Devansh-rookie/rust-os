//! Directory contents on the disk: blocks of entries.
//!
//! A block is `count u16` followed by `count` entries of `inode u32, name length u8, name`, and
//! zeros to its end. An entry never crosses a block. Which block a name is in is remembered while
//! the volume is mounted, so adding or removing one name rewrites one block, however large the
//! directory is.
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use ffs::{BLOCK_SIZE, Block};

const HEADER: usize = 2;
const ENTRY_HEADER: usize = 5;

fn entry_len(name: &str) -> usize {
    ENTRY_HEADER + name.len()
}

#[derive(Default)]
struct Slot {
    names: BTreeSet<String>,
    bytes: usize,
}

/// Which block each name of one directory is stored in.
#[derive(Default)]
pub(crate) struct Layout {
    blocks: Vec<Slot>,
    at: BTreeMap<String, u32>,
}

impl Layout {
    /// Parses the contents of a directory, strictly.
    pub fn parse(data: &[u8]) -> Result<(Layout, BTreeMap<String, usize>), &'static str> {
        let (blocks, rest) = data.as_chunks::<BLOCK_SIZE>();
        if !rest.is_empty() {
            return Err("directory is not a whole number of blocks");
        }
        let mut layout = Layout::default();
        let mut entries = BTreeMap::new();
        for (n, b) in blocks.iter().enumerate() {
            let mut slot = Slot::default();
            let count = u16::from_le_bytes([b[0], b[1]]);
            let mut p = HEADER;
            for _ in 0..count {
                let head = b
                    .get(p..p + ENTRY_HEADER)
                    .ok_or("directory entry crosses its block")?;
                let ino = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
                let len = usize::from(head[4]);
                let raw = b
                    .get(p + ENTRY_HEADER..p + ENTRY_HEADER + len)
                    .ok_or("directory entry crosses its block")?;
                let name = core::str::from_utf8(raw).map_err(|_| "name is not UTF-8")?;
                if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
                    return Err("name is not allowed");
                }
                if entries.insert(name.to_string(), ino as usize).is_some() {
                    return Err("name appears twice");
                }
                layout.at.insert(name.to_string(), n as u32);
                slot.names.insert(name.to_string());
                slot.bytes += entry_len(name);
                p += ENTRY_HEADER + len;
            }
            if b[p..].iter().any(|&x| x != 0) {
                return Err("bytes behind the last entry of a block");
            }
            layout.blocks.push(slot);
        }
        Ok((layout, entries))
    }

    /// Takes note that `names` may have changed and returns the blocks that have to be written.
    /// `entries` is the directory as it is now.
    pub fn update(
        &mut self,
        names: &BTreeSet<String>,
        entries: &BTreeMap<String, usize>,
    ) -> Result<BTreeSet<u32>, &'static str> {
        let mut touched = BTreeSet::new();
        // removals first: their room can take the additions
        for name in names {
            if !entries.contains_key(name)
                && let Some(n) = self.at.remove(name)
            {
                let slot = &mut self.blocks[n as usize];
                slot.names.remove(name);
                slot.bytes -= entry_len(name);
                touched.insert(n);
            }
        }
        for name in names {
            if !entries.contains_key(name) {
                continue;
            }
            if let Some(&n) = self.at.get(name) {
                touched.insert(n); // the inode it names may be another one
                continue;
            }
            if name.len() > usize::from(u8::MAX) {
                return Err("name is too long for a directory entry");
            }
            let need = entry_len(name);
            let fits = |s: &Slot| HEADER + s.bytes + need <= BLOCK_SIZE;
            let n = match self.blocks.iter().position(fits) {
                Some(n) => n,
                None => {
                    self.blocks.push(Slot::default());
                    self.blocks.len() - 1
                }
            };
            let slot = &mut self.blocks[n];
            slot.names.insert(name.clone());
            slot.bytes += need;
            self.at.insert(name.clone(), n as u32);
            touched.insert(n as u32);
        }
        while self.blocks.last().is_some_and(|s| s.names.is_empty()) {
            self.blocks.pop();
        }
        touched.retain(|&n| (n as usize) < self.blocks.len());
        Ok(touched)
    }

    /// Bytes the directory takes.
    pub fn size(&self) -> u64 {
        (self.blocks.len() * BLOCK_SIZE) as u64
    }

    pub fn encode(&self, n: u32, entries: &BTreeMap<String, usize>) -> Result<Block, &'static str> {
        let slot = &self.blocks[n as usize];
        let mut b = [0u8; BLOCK_SIZE];
        b[..2].copy_from_slice(&(slot.names.len() as u16).to_le_bytes());
        let mut p = HEADER;
        for name in &slot.names {
            let ino = *entries.get(name).ok_or("name without an entry")?;
            let ino = u32::try_from(ino).map_err(|_| "inode number does not fit")?;
            b[p..p + 4].copy_from_slice(&ino.to_le_bytes());
            b[p + 4] = name.len() as u8;
            b[p + 5..p + 5 + name.len()].copy_from_slice(name.as_bytes());
            p += entry_len(name);
        }
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn names(of: &[&str]) -> BTreeSet<String> {
        of.iter().map(|s| s.to_string()).collect()
    }

    fn contents(l: &Layout, entries: &BTreeMap<String, usize>) -> Vec<u8> {
        (0..l.blocks.len() as u32)
            .flat_map(|n| l.encode(n, entries).unwrap())
            .collect()
    }

    #[test]
    fn what_is_encoded_parses_back() {
        let mut entries = BTreeMap::new();
        for i in 0..900 {
            entries.insert(format!("file-number-{i}"), i + 1);
        }
        let mut l = Layout::default();
        let touched = l
            .update(&entries.keys().cloned().collect(), &entries)
            .unwrap();
        assert!(touched.len() > 3);
        let (back, got) = Layout::parse(&contents(&l, &entries)).unwrap();
        assert_eq!(got, entries);
        assert_eq!(back.at, l.at);
    }

    #[test]
    fn one_name_touches_one_block() {
        let mut entries = BTreeMap::new();
        for i in 0..2000 {
            entries.insert(format!("file-number-{i}"), i + 1);
        }
        let mut l = Layout::default();
        l.update(&entries.keys().cloned().collect(), &entries)
            .unwrap();
        entries.remove("file-number-77");
        assert_eq!(
            l.update(&names(&["file-number-77"]), &entries)
                .unwrap()
                .len(),
            1
        );
        entries.insert("new".into(), 5000);
        assert_eq!(l.update(&names(&["new"]), &entries).unwrap().len(), 1);
    }

    #[test]
    fn a_directory_that_empties_takes_no_blocks() {
        let mut entries = BTreeMap::from([("a".to_string(), 1)]);
        let mut l = Layout::default();
        l.update(&names(&["a"]), &entries).unwrap();
        assert_eq!(l.size(), BLOCK_SIZE as u64);
        entries.clear();
        assert!(l.update(&names(&["a"]), &entries).unwrap().is_empty());
        assert_eq!(l.size(), 0);
    }

    #[test]
    fn the_parser_is_strict() {
        let good = {
            let entries = BTreeMap::from([("ab".to_string(), 7)]);
            let mut l = Layout::default();
            l.update(&names(&["ab"]), &entries).unwrap();
            contents(&l, &entries)
        };
        assert!(Layout::parse(&good).is_ok());
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = good.clone();
            f(&mut b);
            Layout::parse(&b).err()
        };
        assert!(with(&|b| b.truncate(4000)).is_some());
        assert!(with(&|b| b[0] = 2).is_some(), "an entry that is not there");
        assert!(with(&|b| b[4000] = 1).is_some(), "bytes behind the entries");
        assert!(with(&|b| b[7] = b'/').is_some(), "a slash in a name");
        assert!(with(&|b| b[7] = 0xff).is_some(), "a name that is not UTF-8");
        assert!(with(&|b| b[6] = 0).is_some(), "an empty name");
        assert!(
            with(&|b| {
                let twice = b.clone();
                b.extend(twice);
            })
            .is_some(),
            "the same name in two blocks"
        );
    }
}
