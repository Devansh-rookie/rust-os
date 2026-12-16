//! The queue against a device played by the tests, in ordinary memory that records every access.
use super::*;
use std::cell::RefCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Read(usize),
    Write(usize),
    Release,
    Acquire,
}

struct Mem {
    bytes: Vec<u8>,
    log: RefCell<Vec<Op>>,
}

impl Mem {
    fn filled(b: u8) -> Mem {
        Mem {
            bytes: vec![b; RING_BYTES],
            log: RefCell::new(Vec::new()),
        }
    }

    fn get<const S: usize>(&self, off: usize) -> [u8; S] {
        assert_eq!(off % S, 0, "unaligned access at {off}");
        self.log.borrow_mut().push(Op::Read(off));
        self.bytes[off..off + S].try_into().unwrap()
    }

    fn put<const S: usize>(&mut self, off: usize, v: [u8; S]) {
        assert_eq!(off % S, 0, "unaligned access at {off}");
        self.log.borrow_mut().push(Op::Write(off));
        self.bytes[off..off + S].copy_from_slice(&v);
    }
}

impl RingMemory for Mem {
    fn read16(&self, off: usize) -> u16 {
        u16::from_le_bytes(self.get(off))
    }
    fn read32(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.get(off))
    }
    fn write16(&mut self, off: usize, v: u16) {
        self.put(off, v.to_le_bytes());
    }
    fn write32(&mut self, off: usize, v: u32) {
        self.put(off, v.to_le_bytes());
    }
    fn write64(&mut self, off: usize, v: u64) {
        self.put(off, v.to_le_bytes());
    }
    fn release(&self) {
        self.log.borrow_mut().push(Op::Release);
    }
    fn acquire(&self) {
        self.log.borrow_mut().push(Op::Acquire);
    }
}

/// A queue plus what a device would keep: how far it has read the available ring and how far it
/// has written the used ring.
struct Rig<const N: usize> {
    q: Virtqueue<Mem, N>,
    seen: u16,
    used: u16,
}

impl<const N: usize> Rig<N> {
    fn new() -> Self {
        Rig {
            q: Virtqueue::new(Mem::filled(0)),
            seen: 0,
            used: 0,
        }
    }

    fn u16_at(&self, off: usize) -> u16 {
        u16::from_le_bytes(self.q.mem.bytes[off..off + 2].try_into().unwrap())
    }

    /// The device takes the next available chain: its head and its buffers.
    fn take(&mut self) -> Option<(u16, Vec<Buf>)> {
        let avail = N * 16;
        if self.u16_at(avail + 2) == self.seen {
            return None;
        }
        let head = self.u16_at(avail + 4 + usize::from(self.seen) % N * 2);
        self.seen = self.seen.wrapping_add(1);
        let mut bufs = Vec::new();
        let mut i = usize::from(head);
        loop {
            assert!(i < N && bufs.len() < N, "broken chain");
            let d = &self.q.mem.bytes[i * 16..i * 16 + 16];
            let flags = u16::from_le_bytes(d[12..14].try_into().unwrap());
            bufs.push(Buf {
                addr: u64::from_le_bytes(d[..8].try_into().unwrap()),
                len: u32::from_le_bytes(d[8..12].try_into().unwrap()),
                device_writes: flags & 2 != 0,
            });
            if flags & 1 == 0 {
                return Some((head, bufs));
            }
            i = usize::from(u16::from_le_bytes(d[14..16].try_into().unwrap()));
        }
    }

    /// The device writes a used element and advances the used index.
    fn give(&mut self, id: u32, len: u32) {
        let e = USED_OFFSET + 4 + usize::from(self.used) % N * 8;
        self.q.mem.bytes[e..e + 4].copy_from_slice(&id.to_le_bytes());
        self.q.mem.bytes[e + 4..e + 8].copy_from_slice(&len.to_le_bytes());
        self.used = self.used.wrapping_add(1);
        self.set_used_idx(self.used);
    }

    fn set_used_idx(&mut self, idx: u16) {
        self.q.mem.bytes[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&idx.to_le_bytes());
    }

    fn ops(&self) -> Vec<Op> {
        self.q.mem.log.take()
    }
}

fn r(n: u64) -> Buf {
    Buf::readable(0x1000 * n, 16)
}

fn w(n: u64, len: u32) -> Buf {
    Buf::writable(0x1000 * n, len)
}

fn token(u: Result<Option<Used>, Fault>) -> u16 {
    u.unwrap().expect("a completion").token
}

#[test]
fn a_chain_reaches_the_device_as_it_was_given() {
    let mut t = Rig::<8>::new();
    let bufs = [r(1), Buf::writable(0x1_2345_6000, 4096), w(3, 1)];
    t.q.add(7, &bufs).unwrap();
    let (head, seen) = t.take().unwrap();
    assert_eq!(seen, bufs);
    assert!(t.take().is_none());
    t.give(u32::from(head), 4097);
    assert_eq!(
        t.q.pop(),
        Ok(Some(Used {
            token: 7,
            len: 4097,
            capacity: 4097
        }))
    );
    assert_eq!(t.q.pop(), Ok(None));
    assert_eq!(t.q.outstanding(), 0);
}

#[test]
fn a_new_queue_clears_both_indices() {
    let q: Virtqueue<Mem, 8> = Virtqueue::new(Mem::filled(0xaa));
    let b = &q.memory().bytes;
    assert_eq!(b[128..132], [0; 4]);
    assert_eq!(b[USED_OFFSET..USED_OFFSET + 4], [0; 4]);
}

#[test]
fn the_index_is_published_last_and_after_a_release() {
    let mut t = Rig::<8>::new();
    t.ops();
    t.q.add(0, &[r(1), w(2, 512), w(3, 1)]).unwrap();
    let ops = t.ops();
    let avail = 128;
    assert_eq!(ops[ops.len() - 2..], [Op::Release, Op::Write(avail + 2)]);
    assert_eq!(
        ops.iter().filter(|o| **o == Op::Write(avail + 2)).count(),
        1
    );
    let before = &ops[..ops.len() - 2];
    for desc in 0..3 {
        for field in [0, 8, 12, 14] {
            assert!(before.contains(&Op::Write(desc * 16 + field)));
        }
    }
    assert!(before.contains(&Op::Write(avail + 4)));
}

#[test]
fn a_used_element_is_read_after_the_index_and_an_acquire() {
    let mut t = Rig::<8>::new();
    t.q.add(0, &[w(1, 8)]).unwrap();
    t.give(0, 8);
    t.ops();
    t.q.pop().unwrap().unwrap();
    assert_eq!(
        t.ops(),
        [
            Op::Read(USED_OFFSET + 2),
            Op::Acquire,
            Op::Read(USED_OFFSET + 4),
            Op::Read(USED_OFFSET + 8),
        ]
    );
}

#[test]
fn polling_an_empty_queue_reads_only_the_index() {
    let mut t = Rig::<8>::new();
    t.ops();
    assert_eq!(t.q.pop(), Ok(None));
    assert_eq!(t.ops(), [Op::Read(USED_OFFSET + 2)]);
}

#[test]
fn nothing_is_read_back_from_the_descriptor_table_or_the_available_ring() {
    let mut t = Rig::<4>::new();
    t.ops();
    t.q.add(0, &[r(1), w(2, 8)]).unwrap();
    t.give(0, 8);
    t.q.pop().unwrap().unwrap();
    assert!(
        t.ops()
            .iter()
            .all(|o| !matches!(o, Op::Read(off) if *off < USED_OFFSET))
    );
}

#[test]
#[cfg_attr(
    miri,
    ignore = "goes round the 16-bit indices: half an hour when interpreted"
)]
fn the_indices_wrap_with_one_descriptor() {
    let mut t = Rig::<1>::new();
    for i in 0..70_000u32 {
        t.q.add(i as u16, &[w(1, 32)]).unwrap();
        let (head, _) = t.take().unwrap();
        t.give(u32::from(head), 32);
        assert_eq!(token(t.q.pop()), i as u16);
    }
    assert_eq!(t.seen, 70_000u32 as u16);
    assert_eq!(t.q.fault(), None);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "goes round the 16-bit indices: half an hour when interpreted"
)]
fn the_indices_wrap_with_chains_in_flight() {
    let mut t = Rig::<8>::new();
    for i in 0..30_000u32 {
        let a = (i * 3) as u16;
        let b = a.wrapping_add(1);
        let c = a.wrapping_add(2);
        t.q.add(a, &[r(1), w(2, 512), w(3, 1)]).unwrap();
        t.q.add(b, &[r(4), w(5, 1)]).unwrap();
        t.q.add(c, &[w(6, 8)]).unwrap();
        let heads: Vec<u16> = (0..3).map(|_| t.take().unwrap().0).collect();
        // out of order, as a device may
        for k in [1, 2, 0] {
            t.give(u32::from(heads[k]), 1);
        }
        assert_eq!(token(t.q.pop()), b);
        assert_eq!(token(t.q.pop()), c);
        assert_eq!(token(t.q.pop()), a);
        assert_eq!(t.q.pop(), Ok(None));
    }
    assert_eq!(t.q.outstanding(), 0);
    assert_eq!(t.q.fault(), None);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "goes round the 16-bit indices: half an hour when interpreted"
)]
fn a_full_batch_across_the_wrap_is_not_mistaken_for_an_empty_ring() {
    let mut t = Rig::<64>::new();
    for i in 0..65_530u32 {
        t.q.add(i as u16, &[w(1, 8)]).unwrap();
        let (head, _) = t.take().unwrap();
        t.give(u32::from(head), 8);
        t.q.pop().unwrap().unwrap();
    }
    for i in 0..64 {
        t.q.add(i, &[w(1, 8)]).unwrap();
    }
    let heads: Vec<u16> = (0..64).map(|_| t.take().unwrap().0).collect();
    for h in heads {
        t.give(u32::from(h), 8);
    }
    assert!(t.used < 64);
    for i in 0..64 {
        assert_eq!(token(t.q.pop()), i);
    }
    assert_eq!(t.q.pop(), Ok(None));
}

#[test]
fn a_full_ring_refuses_a_chain_without_writing_anything() {
    let mut t = Rig::<4>::new();
    for i in 0..4 {
        t.q.add(i, &[w(1, 8)]).unwrap();
    }
    t.ops();
    assert_eq!(t.q.add(9, &[w(2, 8)]), Err(AddError::Full));
    assert!(!t.ops().iter().any(|o| matches!(o, Op::Write(_))));
    assert_eq!(t.q.outstanding(), 4);
    t.give(2, 8);
    assert_eq!(token(t.q.pop()), 2);
    t.q.add(9, &[w(2, 8)]).unwrap();
}

#[test]
fn a_chain_that_only_partly_fits_is_not_started() {
    let mut t = Rig::<4>::new();
    t.q.add(0, &[r(1), w(2, 1)]).unwrap();
    t.ops();
    assert_eq!(t.q.add(1, &[r(3), w(4, 8), w(5, 1)]), Err(AddError::Full));
    assert!(!t.ops().iter().any(|o| matches!(o, Op::Write(_))));
    t.q.add(2, &[r(3), w(5, 1)]).unwrap();
}

#[test]
fn malformed_chains_are_refused() {
    let mut t = Rig::<2>::new();
    assert_eq!(t.q.add(0, &[]), Err(AddError::BadChain));
    assert_eq!(t.q.add(0, &[w(1, 1), r(2)]), Err(AddError::BadChain));
    assert_eq!(t.q.add(0, &[r(1), r(2), w(3, 1)]), Err(AddError::BadChain));
    assert_eq!(t.q.outstanding(), 0);
    assert_eq!(t.q.fault(), None);
}

#[test]
fn a_used_id_out_of_range_faults_the_queue() {
    // 8, 9 and 0x1_0000 would all name a real descriptor if the id were masked or truncated
    for id in [8, 9, 0x1_0000, u32::MAX] {
        let mut t = Rig::<8>::new();
        t.q.add(0, &[w(1, 8)]).unwrap();
        t.q.add(1, &[w(2, 8)]).unwrap();
        t.give(id, 8);
        assert_eq!(t.q.pop(), Err(Fault::UsedId(id)));
        assert_eq!(t.q.fault(), Some(Fault::UsedId(id)));
    }
}

#[test]
fn a_used_id_nothing_was_queued_at_faults_the_queue() {
    let mut t = Rig::<8>::new();
    t.q.add(0, &[w(1, 8)]).unwrap();
    t.give(5, 8);
    assert_eq!(t.q.pop(), Err(Fault::UsedId(5)));
}

#[test]
fn a_used_id_from_the_middle_of_a_chain_faults_the_queue() {
    let mut t = Rig::<8>::new();
    t.q.add(0, &[r(1), w(2, 512), w(3, 1)]).unwrap();
    t.give(1, 512);
    assert_eq!(t.q.pop(), Err(Fault::UsedId(1)));
}

#[test]
fn a_duplicate_used_id_faults_the_queue() {
    let mut t = Rig::<8>::new();
    t.q.add(10, &[w(1, 8)]).unwrap();
    t.q.add(11, &[w(2, 8)]).unwrap();
    t.give(0, 8);
    t.give(0, 8);
    assert_eq!(token(t.q.pop()), 10);
    assert_eq!(t.q.pop(), Err(Fault::UsedId(0)));
}

#[test]
fn an_index_past_the_chains_with_the_device_faults_the_queue() {
    for idx in [2, 9, u16::MAX] {
        let mut t = Rig::<8>::new();
        t.q.add(0, &[w(1, 8)]).unwrap();
        t.set_used_idx(idx);
        assert_eq!(t.q.pop(), Err(Fault::UsedIndex));
    }
}

#[test]
fn a_completion_for_nothing_is_not_taken_for_the_next_request() {
    let mut t = Rig::<8>::new();
    t.q.add(0, &[w(1, 8)]).unwrap();
    t.give(0, 8);
    t.q.pop().unwrap().unwrap();
    // the device reports the same request done a second time, while the queue is idle
    t.give(0, 8);
    t.ops();
    assert_eq!(
        t.q.add(1, &[w(1, 8)]),
        Err(AddError::Fault(Fault::UsedIndex))
    );
    assert!(!t.ops().iter().any(|o| matches!(o, Op::Write(_))));
    assert_eq!(t.q.pop(), Err(Fault::UsedIndex));
}

#[test]
fn a_fault_is_permanent() {
    let mut t = Rig::<8>::new();
    t.q.add(0, &[w(1, 8)]).unwrap();
    t.give(7, 8);
    let f = Fault::UsedId(7);
    assert_eq!(t.q.pop(), Err(f));
    // not even a well-formed completion afterwards is believed
    t.used = 0;
    t.give(0, 8);
    assert_eq!(t.q.pop(), Err(f));
    assert_eq!(t.q.add(1, &[w(2, 8)]), Err(AddError::Fault(f)));
    assert_eq!(t.q.outstanding(), 1);
}

#[test]
fn a_used_length_larger_than_the_buffer_is_reported_and_limited() {
    let mut t = Rig::<8>::new();
    t.q.add(0, &[r(1), w(2, 32)]).unwrap();
    t.give(0, u32::MAX);
    let u = t.q.pop().unwrap().unwrap();
    assert_eq!((u.len, u.capacity, u.written()), (u32::MAX, 32, 32));
    // the length alone is no reason to stop using the queue
    assert_eq!(t.q.fault(), None);
    t.q.add(1, &[w(2, 32)]).unwrap();
    t.give(0, 5);
    assert_eq!(t.q.pop().unwrap().unwrap().written(), 5);
}

#[test]
fn readable_buffers_do_not_count_towards_the_capacity() {
    let mut t = Rig::<8>::new();
    t.q.add(0, &[r(1), r(2)]).unwrap();
    t.give(0, 3);
    assert_eq!(t.q.pop().unwrap().unwrap().written(), 0);
}

#[test]
fn a_completion_after_a_timeout_returns_the_old_chain() {
    let mut t = Rig::<4>::new();
    t.q.add(1, &[r(1), w(2, 512), w(3, 1)]).unwrap();
    let (old, _) = t.take().unwrap();
    // the driver polls until its deadline and gives up
    for _ in 0..1000 {
        assert_eq!(t.q.pop(), Ok(None));
    }
    assert_eq!(t.q.outstanding(), 1);
    // the descriptors are still the device's: only the fourth can be handed out
    assert_eq!(t.q.add(2, &[r(4), w(5, 1)]), Err(AddError::Full));
    t.q.add(2, &[w(6, 8)]).unwrap();
    let (new, bufs) = t.take().unwrap();
    assert_eq!((new, bufs), (3, vec![w(6, 8)]));
    // the late answer is the old request's, and only that
    t.give(u32::from(old), 513);
    assert_eq!(token(t.q.pop()), 1);
    assert_eq!(t.q.pop(), Ok(None));
    assert_eq!(t.q.outstanding(), 1);
    t.give(u32::from(new), 8);
    assert_eq!(token(t.q.pop()), 2);
    t.q.add(3, &[r(7), w(8, 512), w(9, 1)]).unwrap();
}

#[test]
fn descriptors_freed_out_of_order_form_a_valid_chain() {
    let mut t = Rig::<8>::new();
    for i in 0..8 {
        t.q.add(i, &[w(u64::from(i), 8)]).unwrap();
        t.take().unwrap();
    }
    for id in [6, 1, 4] {
        t.give(id, 8);
        assert_eq!(token(t.q.pop()), id as u16);
    }
    let bufs = [r(20), w(21, 512), w(22, 1)];
    t.q.add(99, &bufs).unwrap();
    assert_eq!(t.take().unwrap(), (1, bufs.to_vec()));
    t.give(1, 513);
    assert_eq!(token(t.q.pop()), 99);
}
