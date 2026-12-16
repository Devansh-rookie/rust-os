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
use crate::virtio::{self, Queue, QueueError, Transport};
use net::{Error as NetError, Mac, eth, virtio_net as framing};
use virtq::Buf;

const DEVICE_ID: u32 = 1;
const F_MAC: u32 = 1 << 5;
const RX_QUEUE: u32 = 0;
const TX_QUEUE: u32 = 1;
/// Descriptors per queue (and receive buffers).
const QN: usize = 16;
/// One receive buffer: virtio header + a full Ethernet frame, rounded up.
const BUF: usize = 2048;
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

pub struct Nic {
    t: Transport,
    mac: Mac,
    modern: bool,
    /// A receive chain's token is the number of its buffer.
    rx: Queue<QN>,
    tx: Queue<QN>,
    rx_bufs: usize,
    tx_buf: usize,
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
        let bufs_pa = frame::alloc_contig(QN * BUF / 4096 + 1).ok_or(InitError::NoMemory)?;
        let queue = |idx| {
            t.queue::<QN>(idx).map_err(|e| match e {
                QueueError::NoMemory => InitError::NoMemory,
                QueueError::Unsupported => InitError::Queue,
            })
        };
        let (rx, tx) = (queue(RX_QUEUE)?, queue(TX_QUEUE)?);
        let rx_bufs = phys_to_virt(bufs_pa);
        let mut nic = Nic {
            t,
            mac,
            modern: t.version == 2,
            rx,
            tx,
            rx_bufs,
            tx_buf: rx_bufs + QN * BUF,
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
        let buf = Buf::writable(virt_to_phys(self.rx_bufs + i * BUF) as u64, BUF as u32);
        if self.rx.add(i as u16, &[buf]).is_err() {
            self.broken = true;
        }
    }

    /// Copies the next received frame into `out` and returns its length, or `None` when nothing
    /// has arrived. A frame that fails validation is an error but leaves the driver usable.
    pub fn recv_into(&mut self, out: &mut [u8; eth::MAX_FRAME]) -> Result<Option<usize>, NicError> {
        if self.broken {
            return Err(NicError::Broken);
        }
        // the queue only returns a buffer we posted and have not yet got back
        let used = match self.rx.pop() {
            Ok(None) => return Ok(None),
            Ok(Some(used)) => used,
            Err(_) => {
                self.t.ack_interrupts();
                self.broken = true;
                return Err(NicError::Broken);
            }
        };
        self.t.ack_interrupts();
        let i = usize::from(used.token);
        // SAFETY: buffer i is BUF bytes inside the driver's receive memory, and the device returned
        // it through the used ring, so it no longer writes to it until it is posted again below.
        let buf =
            unsafe { core::slice::from_raw_parts((self.rx_bufs + i * BUF) as *const u8, BUF) };
        let res = framing::rx_frame(buf, used.len, self.modern).map(|f| {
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
        let buf = Buf::readable(virt_to_phys(self.tx_buf) as u64, (hl + frame.len()) as u32);
        if self.tx.add(0, &[buf]).is_err() {
            self.broken = true;
            return Err(NicError::Broken);
        }
        self.t.notify(TX_QUEUE);
        for _ in 0..TX_POLL_LIMIT {
            match self.tx.pop() {
                Ok(Some(_)) => {
                    self.t.ack_interrupts();
                    return Ok(());
                }
                Ok(None) => core::hint::spin_loop(),
                Err(_) => {
                    self.t.ack_interrupts();
                    break;
                }
            }
        }
        // the device may still read the buffer: never reuse it
        self.broken = true;
        Err(NicError::Broken)
    }
}
