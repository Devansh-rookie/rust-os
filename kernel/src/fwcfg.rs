//! QEMU fw_cfg (MMIO) access and the ramfb framebuffer device.
const BASE: usize = crate::mm::mmio(0x0902_0000);

fn select(sel: u16) {
    // SAFETY: fixed MMIO register of the QEMU virt machine (device memory mapping).
    unsafe { ((BASE + 8) as *mut u16).write_volatile(sel.to_be()) };
}
fn read8() -> u8 {
    // SAFETY: fixed MMIO data register.
    unsafe { (BASE as *const u8).read_volatile() }
}
fn read_be16() -> u16 {
    u16::from_be_bytes([read8(), read8()])
}
fn read_be32() -> u32 {
    u32::from_be_bytes([read8(), read8(), read8(), read8()])
}

/// Looks a file up in the fw_cfg directory and returns its selector.
pub fn find_file(name: &str) -> Option<u16> {
    find_entry(name).map(|(sel, _)| sel)
}

/// Selector and size of a fw_cfg file.
fn find_entry(name: &str) -> Option<(u16, u32)> {
    select(0x19);
    let count = read_be32();
    for _ in 0..count.min(256) {
        let size = read_be32();
        let sel = read_be16();
        let _reserved = read_be16();
        let mut n = [0u8; 56];
        for b in n.iter_mut() {
            *b = read8();
        }
        let len = n.iter().position(|&c| c == 0).unwrap_or(56);
        if &n[..len] == name.as_bytes() {
            return Some((sel, size));
        }
    }
    None
}

#[repr(C)]
struct Dma {
    control: u32,
    length: u32,
    address: u64,
}

/// Writes data to the fw_cfg file sel. Returns false when the device reports an error.
fn dma_write(sel: u16, data: &[u8]) -> bool {
    let d = Dma {
        control: (((sel as u32) << 16) | 0x8 | 0x10).to_be(),
        length: (data.len() as u32).to_be(),
        address: (crate::mm::virt_to_phys(data.as_ptr() as usize) as u64).to_be(),
    };
    let mut d = core::hint::black_box(d);
    core::hint::black_box(data);
    let p = crate::mm::virt_to_phys(&raw mut d as usize) as u64; // the device DMAs to a physical address
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    // SAFETY: MMIO DMA registers; d lives on the stack until the device clears control.
    unsafe {
        ((BASE + 0x10) as *mut u32).write_volatile(((p >> 32) as u32).to_be());
        ((BASE + 0x14) as *mut u32).write_volatile((p as u32).to_be());
        loop {
            // the device clears control when it is done, or leaves only the error bit (bit 0) set
            match u32::from_be((&raw const d.control).read_volatile()) {
                0 => return true,
                1 => return false,
                _ => core::hint::spin_loop(),
            }
        }
    }
}

/// Configures ramfb to scan out xrgb8888 from the framebuffer at physical address fb_pa. Returns
/// false when the device is absent.
pub fn ramfb_init(fb_pa: u64, w: u32, h: u32) -> bool {
    let Some(sel) = find_file("etc/ramfb") else {
        return false;
    };
    let mut cfg = [0u8; 28];
    cfg[0..8].copy_from_slice(&fb_pa.to_be_bytes());
    cfg[8..12].copy_from_slice(&0x3432_5258u32.to_be_bytes()); // 'XR24'
    cfg[12..16].copy_from_slice(&0u32.to_be_bytes());
    cfg[16..20].copy_from_slice(&w.to_be_bytes());
    cfg[20..24].copy_from_slice(&h.to_be_bytes());
    cfg[24..28].copy_from_slice(&(w * 4).to_be_bytes());
    if !dma_write(sel, &cfg) {
        crate::println!("fw_cfg: the device refused the ramfb configuration (DMA error)");
        return false;
    }
    true
}

#[cfg(feature = "selftest")]
/// Reads a fw_cfg file (for example one given with `-fw_cfg name=opt/...,string=...`) into `out`.
/// Returns its length, or None when the file does not exist or does not fit.
pub fn read_file(name: &str, out: &mut [u8]) -> Option<usize> {
    let (sel, size) = find_entry(name)?;
    let size = size as usize;
    if size > out.len() {
        return None;
    }
    select(sel);
    for b in out[..size].iter_mut() {
        *b = read8();
    }
    Some(size)
}
