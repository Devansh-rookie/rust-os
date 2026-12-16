//! virtio-net driver (polled): one receive queue, one transmit queue, no offloads.
//!
//! Placement: this driver is in the kernel, like virtio-blk, virtio-gpu and virtio-input. EL0 has no
//! way to map device registers or to obtain DMA-able physical memory, and without an IOMMU a
//! process that could program a DMA engine could read and write all of RAM anyway, so moving it to
//! EL0 would add IPC without adding isolation. Everything that can be decided without hardware
//! (framing, validation of device-reported lengths, the whole protocol stack) lives in the
//! host-tested, `forbid(unsafe_code)` `net` crate; this file only moves buffers across the rings.
//! A user-space network server is future work (docs/ROADMAP.md, M12).
use crate::mm::{frame, phys_to_virt, virt_to_phys};
use crate::virtio::{self, Transport};
use core::sync::atomic::{Ordering, fence};
use net::{Error as NetError, Mac, eth, virtio_net as framing};

const DEVICE_ID: u32 = 1;
const F_MAC: u32 = 1 << 5;
const RX_QUEUE: u32 = 0;
const TX_QUEUE: u32 = 1;
/// Descriptors per queue (and receive buffers).
const QN: usize = 16;
/// One receive buffer: virtio header + a full Ethernet frame, rounded up.
const BUF: usize = 2048;
const DESC_WRITE: u16 = 2;
const TX_POLL_LIMIT: u32 = 20_000_000;

#[derive(Debug, PartialEq, Eq)]
pub enum InitError {
    /// No virtio-mmio slot holds a network device.
    NoDevice,
    /// The device rejected our feature set.
    Negotiation,
    /// The device does not offer a MAC address (VIRTIO_NET_F_MAC); this driver does not invent one.
    NoMac,
    NoMemory,
    /// The device does not offer a queue large enough for us.
    Queue,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NicError {
    /// The device misbehaved (bad descriptor id, transmit never completed); it is not used again.
    Broken,
    /// A received buffer failed validation; the frame was dropped, the device is still fine.
    BadFrame(NetError),
    /// Frame to send is larger than an Ethernet frame or smaller than its header.
    BadLength,
}

/// One virtqueue's driver-side state. `ring` is the kernel virtual address of its two pages:
/// descriptors, then the available ring, with the used ring at +4096.
struct Queue {
    ring: usize,
    avail_idx: u16,
    last_used: u16,
}

impl Queue {
    fn set_desc(&self, i: usize, pa: usize, len: usize, flags: u16) {
        let d = self.ring + i * 16;
        // SAFETY: i < QN, so the descriptor lies inside the queue's descriptor table, which this
        // driver owns; the device only reads it after the avail index is published.
        unsafe {
            (d as *mut u64).write_volatile(pa as u64);
            ((d + 8) as *mut u32).write_volatile(len as u32);
            ((d + 12) as *mut u16).write_volatile(flags);
            ((d + 14) as *mut u16).write_volatile(0);
        }
    }

    fn push_avail(&mut self, head: u16) {
        let avail = self.ring + QN * 16;
        // SAFETY: the slot index is masked into the QN-entry available ring owned by the driver.
        unsafe {
            ((avail + 4 + (self.avail_idx as usize % QN) * 2) as *mut u16).write_volatile(head);
        }
        self.avail_idx = self.avail_idx.wrapping_add(1);
        fence(Ordering::SeqCst);
        // SAFETY: the avail index field is part of the same driver-owned ring.
        unsafe { ((avail + 2) as *mut u16).write_volatile(self.avail_idx) };
    }

    fn used_idx(&self) -> u16 {
        fence(Ordering::SeqCst);
        // SAFETY: reads the used ring's index, which the device updates inside our queue memory.
        unsafe { ((self.ring + 4096 + 2) as *const u16).read_volatile() }
    }

    /// Takes the next used element: (descriptor id, bytes written). Both are device input.
    fn pop_used(&mut self) -> Option<(u32, u32)> {
        if self.used_idx() == self.last_used {
            return None;
        }
        // the entry must not be read before the index that announces it
        fence(Ordering::Acquire);
        let e = self.ring + 4096 + 4 + (self.last_used as usize % QN) * 8;
        // SAFETY: the slot index is masked into the QN-entry used ring; the device wrote the entry
        // before it advanced the index we observed above.
        let r = unsafe {
            (
                (e as *const u32).read_volatile(),
                ((e + 4) as *const u32).read_volatile(),
            )
        };
        self.last_used = self.last_used.wrapping_add(1);
        Some(r)
    }
}

pub struct Nic {
    t: Transport,
    mac: Mac,
    modern: bool,
    rx: Queue,
    tx: Queue,
    rx_bufs: usize,
    tx_buf: usize,
    /// Bit i set: receive descriptor i is owned by the device.
    posted: u32,
    broken: bool,
}

impl Nic {
    /// Probes the virtio-mmio slots for the first network device and brings it up.
    pub fn init() -> Result<Nic, InitError> {
        let base = *virtio::find(DEVICE_ID).first().ok_or(InitError::NoDevice)?;
        let (t, _offered, accepted) =
            Transport::begin_with(base, F_MAC).ok_or(InitError::Negotiation)?;
        if accepted & F_MAC == 0 {
            return Err(InitError::NoMac);
        }
        // config space: mac[6] at 0x100; static, so no generation check is needed
        let lo = virtio::rd(base, 0x100).to_le_bytes();
        let hi = virtio::rd(base, 0x104).to_le_bytes();
        let mac = [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]];
        let rx_pa = frame::alloc_contig(2).ok_or(InitError::NoMemory)?;
        let tx_pa = frame::alloc_contig(2).ok_or(InitError::NoMemory)?;
        let bufs_pa = frame::alloc_contig(QN * BUF / 4096 + 1).ok_or(InitError::NoMemory)?;
        if !t.setup_queue(RX_QUEUE, QN, rx_pa) || !t.setup_queue(TX_QUEUE, QN, tx_pa) {
            return Err(InitError::Queue);
        }
        let rx_bufs = phys_to_virt(bufs_pa);
        let mut nic = Nic {
            t,
            mac,
            modern: t.version == 2,
            rx: Queue {
                ring: phys_to_virt(rx_pa),
                avail_idx: 0,
                last_used: 0,
            },
            tx: Queue {
                ring: phys_to_virt(tx_pa),
                avail_idx: 0,
                last_used: 0,
            },
            rx_bufs,
            tx_buf: rx_bufs + QN * BUF,
            posted: 0,
            broken: false,
        };
        for i in 0..QN {
            nic.post_rx(i);
        }
        t.driver_ok();
        t.notify(RX_QUEUE);
        Ok(nic)
    }

    pub fn mac(&self) -> Mac {
        self.mac
    }

    fn post_rx(&mut self, i: usize) {
        let buf = self.rx_bufs + i * BUF;
        self.rx.set_desc(i, virt_to_phys(buf), BUF, DESC_WRITE);
        self.rx.push_avail(i as u16);
        self.posted |= 1 << i;
    }

    /// Copies the next received frame into `out` and returns its length, or `None` when nothing
    /// has arrived. A frame that fails validation is an error but leaves the driver usable.
    pub fn recv_into(&mut self, out: &mut [u8; eth::MAX_FRAME]) -> Result<Option<usize>, NicError> {
        if self.broken {
            return Err(NicError::Broken);
        }
        let Some((id, len)) = self.rx.pop_used() else {
            return Ok(None);
        };
        self.t.ack_interrupts();
        // the id is device input: it must be a buffer we posted and have not yet got back
        if id as usize >= QN || self.posted & (1 << id) == 0 {
            self.broken = true;
            return Err(NicError::Broken);
        }
        let i = id as usize;
        self.posted &= !(1 << i);
        // SAFETY: buffer i is BUF bytes inside the driver's receive memory, and the device returned
        // it through the used ring, so it no longer writes to it until it is posted again below.
        let buf =
            unsafe { core::slice::from_raw_parts((self.rx_bufs + i * BUF) as *const u8, BUF) };
        let res = framing::rx_frame(buf, len, self.modern).map(|f| {
            out[..f.len()].copy_from_slice(f);
            f.len()
        });
        self.post_rx(i);
        self.t.notify(RX_QUEUE);
        match res {
            Ok(n) => Ok(Some(n)),
            Err(e) => Err(NicError::BadFrame(e)),
        }
    }

    /// Transmits one Ethernet frame and waits (bounded) for the device to take it.
    pub fn send(&mut self, frame: &[u8]) -> Result<(), NicError> {
        if self.broken {
            return Err(NicError::Broken);
        }
        if frame.len() < eth::HEADER_LEN || frame.len() > eth::MAX_FRAME {
            return Err(NicError::BadLength);
        }
        let hl = framing::header_len(self.modern);
        let hdr = framing::tx_header(self.modern);
        // SAFETY: the transmit buffer is a private page; hl + frame.len() <= 12 + 1514 < 4096. No
        // request is in flight (each send waits for completion), so the device is not reading it.
        unsafe {
            core::ptr::copy_nonoverlapping(hdr.as_ptr(), self.tx_buf as *mut u8, hl);
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                (self.tx_buf + hl) as *mut u8,
                frame.len(),
            );
        }
        self.tx
            .set_desc(0, virt_to_phys(self.tx_buf), hl + frame.len(), 0);
        self.tx.push_avail(0);
        self.t.notify(TX_QUEUE);
        for _ in 0..TX_POLL_LIMIT {
            if let Some((id, _)) = self.tx.pop_used() {
                self.t.ack_interrupts();
                if id != 0 {
                    self.broken = true;
                    return Err(NicError::Broken);
                }
                return Ok(());
            }
            core::hint::spin_loop();
        }
        // the device may still read the buffer: never reuse it
        self.broken = true;
        Err(NicError::Broken)
    }
}
