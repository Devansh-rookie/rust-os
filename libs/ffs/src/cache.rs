//! The page cache: blocks that are on the disk, kept in memory and evicted second-chance.
//!
//! An entry remembers the checksum its contents had when they were verified or written. A lookup
//! names the checksum the caller's pointer holds, so an entry for a block that has since been
//! reused for something else can never be returned.
use crate::Block;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

struct Slot {
    block: u32,
    crc: u32,
    used: bool,
    data: Box<Block>,
}

pub(crate) struct Cache {
    capacity: usize,
    slots: Vec<Slot>,
    index: BTreeMap<u32, usize>,
    hand: usize,
}

impl Cache {
    pub fn new(capacity: usize) -> Cache {
        Cache {
            capacity,
            slots: Vec::new(),
            index: BTreeMap::new(),
            hand: 0,
        }
    }

    pub fn get(&mut self, block: u32, crc: u32) -> Option<&Block> {
        let slot = &mut self.slots[*self.index.get(&block)?];
        if slot.crc != crc {
            return None;
        }
        slot.used = true;
        Some(&slot.data)
    }

    pub fn contains(&self, block: u32, crc: u32) -> bool {
        self.index
            .get(&block)
            .is_some_and(|&i| self.slots[i].crc == crc)
    }

    pub fn put(&mut self, block: u32, crc: u32, data: &Block) {
        if self.capacity == 0 {
            return;
        }
        let at = if let Some(&i) = self.index.get(&block) {
            i
        } else if self.slots.len() < self.capacity {
            self.slots.push(Slot {
                block,
                crc,
                used: false,
                data: Box::new([0; crate::BLOCK_SIZE]),
            });
            self.index.insert(block, self.slots.len() - 1);
            self.slots.len() - 1
        } else {
            let i = loop {
                let i = self.hand;
                self.hand = (self.hand + 1) % self.slots.len();
                if self.slots[i].used {
                    self.slots[i].used = false;
                } else {
                    break i;
                }
            };
            self.index.remove(&self.slots[i].block);
            self.index.insert(block, i);
            i
        };
        let slot = &mut self.slots[at];
        slot.block = block;
        slot.crc = crc;
        // a block earns its second chance by being read again, so one long read or write does
        // not push out everything else
        slot.used = false;
        slot.data.copy_from_slice(data);
    }
}
