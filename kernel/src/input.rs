//! virtio-input (keyboard / tablet / mouse), polled.
use crate::mm::{frame, phys_to_virt};
use crate::virtio::{self, Transport};
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

const QN: usize = 64; // QEMU virtio-input allows at most 64

#[derive(Clone, Copy)]
pub struct Event {
    pub kind: u16,
    pub code: u16,
    pub value: u32,
}

pub struct Dev {
    t: Transport,
    q: usize,
    last_used: u16,
    avail_idx: u16,
}

pub fn init() -> Vec<Dev> {
    let devs: Vec<Dev> = virtio::find(18).into_iter().filter_map(setup).collect();
    crate::println!("input: {} virtio-input device(s)", devs.len());
    devs
}

fn setup(base: usize) -> Option<Dev> {
    let t = Transport::begin(base)?;
    let q_pa = frame::alloc_contig(3)?; // rings (2 pages) + event buffers
    let q = phys_to_virt(q_pa);
    let avail = q + QN * 16;
    if !t.setup_queue(0, QN, q_pa) {
        return None;
    }
    // SAFETY: q..q+12288 was just allocated for exclusive use by this queue.
    unsafe {
        for i in 0..QN {
            let d = (q + i * 16) as *mut u64;
            d.write((q_pa + 8192 + i * 8) as u64); // device-visible (physical) address of event buffer i
            ((d as usize + 8) as *mut u32).write(8);
            ((d as usize + 12) as *mut u16).write(2); // VRING_DESC_F_WRITE
            ((avail + 4 + i * 2) as *mut u16).write(i as u16);
        }
        ((avail + 2) as *mut u16).write(QN as u16);
    }
    t.driver_ok();
    t.notify(0);
    Some(Dev {
        t,
        q,
        last_used: 0,
        avail_idx: QN as u16,
    })
}

impl Dev {
    pub fn poll(&mut self, mut f: impl FnMut(Event)) {
        let used = self.q + 4096;
        let avail = self.q + QN * 16;
        let mut requeued = false;
        loop {
            fence(Ordering::SeqCst);
            // SAFETY: reading the used ring the device writes into our queue memory.
            let idx = unsafe { ((used + 2) as *const u16).read_volatile() };
            if idx == self.last_used {
                break;
            }
            // the entry and the event it points at may only be read after the index
            fence(Ordering::Acquire);
            // SAFETY: indices are masked into the QN-entry rings allocated in setup().
            unsafe {
                let slot = self.last_used as usize % QN;
                let id = ((used + 4 + slot * 8) as *const u32).read_volatile() as usize % QN;
                let b = self.q + 8192 + id * 8;
                f(Event {
                    kind: (b as *const u16).read_volatile(),
                    code: ((b + 2) as *const u16).read_volatile(),
                    value: ((b + 4) as *const u32).read_volatile(),
                });
                ((avail + 4 + (self.avail_idx as usize % QN) * 2) as *mut u16)
                    .write_volatile(id as u16);
            }
            self.avail_idx = self.avail_idx.wrapping_add(1);
            self.last_used = self.last_used.wrapping_add(1);
            requeued = true;
            fence(Ordering::SeqCst);
            // SAFETY: publishes the new avail index to the device.
            unsafe { ((avail + 2) as *mut u16).write_volatile(self.avail_idx) };
        }
        if requeued {
            self.t.notify(0);
        }
        self.t.ack_interrupts();
    }
}

/// Linux evdev key code to ASCII (US layout).
pub fn key_char(code: u16, shift: bool) -> Option<char> {
    let (n, s): (char, char) = match code {
        2..=10 => (
            (b'1' + (code - 2) as u8) as char,
            b"!@#$%^&*(".get((code - 2) as usize).copied()? as char,
        ),
        11 => ('0', ')'),
        12 => ('-', '_'),
        13 => ('=', '+'),
        16..=25 => {
            let c = b"qwertyuiop"[(code - 16) as usize] as char;
            (c, c.to_ascii_uppercase())
        }
        30..=38 => {
            let c = b"asdfghjkl"[(code - 30) as usize] as char;
            (c, c.to_ascii_uppercase())
        }
        44..=50 => {
            let c = b"zxcvbnm"[(code - 44) as usize] as char;
            (c, c.to_ascii_uppercase())
        }
        39 => (';', ':'),
        40 => ('\'', '"'),
        51 => (',', '<'),
        52 => ('.', '>'),
        53 => ('/', '?'),
        26 => ('[', '{'),
        27 => (']', '}'),
        41 => ('\u{60}', '~'),
        43 => ('\\', '|'),
        57 => (' ', ' '),
        _ => return None,
    };
    Some(if shift { s } else { n })
}
