//! virtio-gpu (2D) driver: lets the host window drive the guest resolution (resize / fullscreen).
use crate::mm::{frame, phys_to_virt, virt_to_phys};
use crate::virtio::{self, Queue, Transport};
use virtq::Buf;

const QN: usize = 8;
const OK_NODATA: u32 = 0x1100;
const OK_DISPLAY_INFO: u32 = 0x1101;
const FORMAT_B8G8R8X8: u32 = 2; // memory bytes B,G,R,X = u32 0x00RRGGBB on little endian

pub struct Gpu {
    t: Transport,
    q: Queue<QN>,
    cmd: usize,
    /// The resource the scanout shows (0 before the first successful mode set).
    res: u32,
    /// Id for the next resource. Ids are not reused, also not after a failed mode set.
    next_res: u32,
    /// Size of the mode `res` was set with.
    dims: (u32, u32),
    /// The resource of a mode set that timed out, or 0. The device may still carry out the request,
    /// so before anything else is sent the scanout is put back on `res` and this one destroyed.
    orphan: u32,
    /// The queue fault has been reported.
    said_fault: bool,
}

impl Gpu {
    pub fn init() -> Option<Gpu> {
        let base = *virtio::find(16).first()?;
        let t = Transport::begin(base)?;
        let cmd = phys_to_virt(frame::alloc_contig(1)?);
        let q = t.queue::<QN>(0).ok()?;
        t.driver_ok();
        Some(Gpu {
            t,
            q,
            cmd,
            res: 0,
            next_res: 1,
            dims: (0, 0),
            orphan: 0,
            said_fault: false,
        })
    }

    fn put32(&self, off: usize, v: u32) {
        // SAFETY: cmd is a private page owned by this driver.
        unsafe { ((self.cmd + off) as *mut u32).write_volatile(v) };
    }
    fn get32(&self, off: usize) -> u32 {
        // SAFETY: cmd is a private page owned by this driver.
        unsafe { ((self.cmd + off) as *const u32).read_volatile() }
    }

    /// True when the device has answered every request sent so far. A request that timed out
    /// still owns the command page, and its late answer must not pass for the answer to a newer one:
    /// it is taken off the queue here and dropped.
    fn idle(&mut self) -> bool {
        if let Some(f) = self.q.fault() {
            if !self.said_fault {
                self.said_fault = true;
                crate::println!(
                    "virtio-gpu: {f:?} from the device; the display is not updated any more"
                );
            }
            return false;
        }
        if self.q.outstanding() != 0 {
            let Ok(Some(_)) = self.q.pop() else {
                return false;
            };
            self.t.ack_interrupts();
        }
        self.q.fault().is_none() && self.q.outstanding() == 0
    }

    /// Sends the request currently built in the command page and waits for the response type.
    fn submit(&mut self, req_len: usize, resp_len: usize) -> Option<u32> {
        let resp = self.cmd + 2048;
        // SAFETY: the command page is private to this driver, and the device has answered every
        // earlier request (header), so it is not writing here.
        unsafe { core::ptr::write_bytes(resp as *mut u8, 0, resp_len) };
        let chain = [
            Buf::readable(virt_to_phys(self.cmd) as u64, req_len as u32),
            Buf::writable(virt_to_phys(resp) as u64, resp_len as u32),
        ];
        self.q.add(0, &chain).ok()?;
        self.t.notify(0);
        for _ in 0..50_000_000u32 {
            match self.q.pop() {
                Ok(Some(_)) => {
                    self.t.ack_interrupts();
                    return Some(self.get32(2048));
                }
                Ok(None) => core::hint::spin_loop(),
                Err(_) => {
                    self.t.ack_interrupts();
                    break;
                }
            }
        }
        None
    }

    /// Starts building a request in the command page. None while an earlier request is unanswered.
    fn header(&mut self, req_len: usize, ty: u32) -> Option<()> {
        if !self.idle() {
            return None;
        }
        if self.orphan != 0 {
            let r = core::mem::take(&mut self.orphan);
            if !self.drop_orphan(r) {
                return None;
            }
        }
        // SAFETY: zeroing the private command page region before building a request.
        unsafe { core::ptr::write_bytes(self.cmd as *mut u8, 0, req_len) };
        self.put32(0, ty);
        Some(())
    }

    /// Sends a request whose only answer is success or failure.
    fn command(&mut self, req_len: usize) -> Option<()> {
        (self.submit(req_len, 24)? == OK_NODATA).then_some(())
    }

    /// Preferred size of scanout 0 as reported by the host window.
    pub fn display_size(&mut self) -> Option<(u32, u32)> {
        self.header(24, 0x100)?;
        if self.submit(24, 24 + 16 * 24)? != OK_DISPLAY_INFO {
            return None;
        }
        let (w, h, enabled) = (
            self.get32(2048 + 24 + 8),
            self.get32(2048 + 24 + 12),
            self.get32(2048 + 24 + 16),
        );
        (enabled != 0 && w >= 320 && h >= 200).then_some((w, h))
    }

    /// Creates a w*h resource backed by memory at physical address `backing` and makes it the scanout.
    /// On failure the previous mode, if any, stays in place.
    pub fn set_mode(&mut self, w: u32, h: u32, backing: usize) -> bool {
        let r = self.next_res;
        self.next_res += 1;
        if self.scanout_new(r, w, h, backing).is_none() {
            if self.q.outstanding() != 0 {
                self.orphan = r;
            } else {
                self.unref(r);
            }
            return false;
        }
        self.dims = (w, h);
        let old = core::mem::replace(&mut self.res, r);
        if old != 0 {
            self.unref(old);
        }
        true
    }

    fn scanout_new(&mut self, r: u32, w: u32, h: u32, backing: usize) -> Option<()> {
        self.header(40, 0x101)?;
        self.put32(24, r);
        self.put32(28, FORMAT_B8G8R8X8);
        self.put32(32, w);
        self.put32(36, h);
        self.command(40)?;
        self.header(48, 0x106)?;
        self.put32(24, r);
        self.put32(28, 1);
        self.put32(32, backing as u32);
        self.put32(36, (backing as u64 >> 32) as u32);
        self.put32(40, w * h * 4);
        self.command(48)?;
        self.header(48, 0x103)?;
        self.put32(32, w);
        self.put32(36, h);
        self.put32(44, r);
        self.command(48)
    }

    /// Undoes what a timed-out mode set may have done after all. False while that has to wait for
    /// the device again.
    fn drop_orphan(&mut self, r: u32) -> bool {
        if self.header(48, 0x103).is_none() {
            self.orphan = r;
            return false;
        }
        let (w, h) = self.dims;
        self.put32(32, w);
        self.put32(36, h);
        self.put32(44, self.res);
        self.command(48);
        if self.q.outstanding() != 0 {
            self.orphan = r;
            return false;
        }
        self.unref(r);
        self.q.outstanding() == 0
    }

    fn unref(&mut self, r: u32) {
        if self.header(32, 0x102).is_some() {
            self.put32(24, r);
            self.submit(32, 24);
        }
    }

    /// Copies the rectangle (x, y, w, h) of the framebuffer, whose rows are `pitch` pixels long, to
    /// the host's copy of the scanout and then flushes the whole scanout (`scan_w` x `scan_h`).
    /// Only the damaged rectangle is transferred (cheap), but the host is told that everything may
    /// have changed: a host display that scales the window (QEMU's cocoa with zoom-to-fit) draws
    /// each flushed rectangle as its own scaled crop, which at a non-integer zoom puts the pixels
    /// around a small update, such as the pointer's, a fraction of a pixel off from the rest and
    /// makes the text there look morphed. The caller keeps the rectangle inside the scanout.
    pub fn flush_rect(&mut self, x: u32, y: u32, w: u32, h: u32, pitch: u32, scan_h: u32) {
        if self.header(56, 0x105).is_none() {
            return;
        }
        self.put32(24, x);
        self.put32(28, y);
        self.put32(32, w);
        self.put32(36, h);
        let off = (y as u64 * pitch as u64 + x as u64) * 4;
        self.put32(40, off as u32);
        self.put32(44, (off >> 32) as u32);
        self.put32(48, self.res);
        self.submit(56, 24);
        if self.header(48, 0x104).is_none() {
            return;
        }
        self.put32(24, 0);
        self.put32(28, 0);
        self.put32(32, pitch);
        self.put32(36, scan_h);
        self.put32(40, self.res);
        self.submit(48, 24);
    }

    /// True when the host reported a display change (window resized, fullscreen toggled).
    pub fn take_display_event(&mut self) -> bool {
        let ev = virtio::rd(self.t.base, 0x100);
        if ev & 1 != 0 {
            virtio::wr(self.t.base, 0x104, ev);
            return true;
        }
        false
    }
}
