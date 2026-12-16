//! Display abstraction: virtio-gpu (resizable, preferred) or ramfb (fixed size fallback).
//! The UI is laid out in logical pixels and rendered at the device resolution: on large screens
//! (scale 2) fonts and shapes are drawn natively at 2x, not enlarged.
use crate::{fwcfg, gfx::Canvas, gpu::Gpu, mm::frame};

pub const MAX_W: u32 = 3840;
pub const MAX_H: u32 = 2160;
pub const MIN_W: u32 = 640;
pub const MIN_H: u32 = 400;

#[allow(clippy::large_enum_variant)] // there is one of these, in a static
enum Backend {
    Gpu(Gpu),
    Ramfb,
}

pub struct Display {
    backend: Backend,
    fb: *mut u32,
    /// Physical address of the framebuffer (what the devices scan out from).
    fb_pa: usize,
    pub w: u32, // physical size
    pub h: u32,
    pub scale: u32,
}

/// Integer UI scale for a physical size (2x on 4K/Retina-sized screens).
pub fn scale_for(w: u32, h: u32) -> u32 {
    if w >= 2560 && h >= 1400 { 2 } else { 1 }
}

impl Display {
    pub fn init() -> Option<Display> {
        let frames = (MAX_W as usize * MAX_H as usize * 4).div_ceil(4096);
        let backing = frame::alloc_contig(frames)?;
        let fb = crate::mm::phys_to_virt(backing) as *mut u32;
        if let Some(mut g) = Gpu::init() {
            let (w, h) = g.display_size().unwrap_or_else(|| {
                // the host has no enabled scanout yet (e.g. window not shown); we pick the mode ourselves
                crate::println!(
                    "display: host reported no usable size, creating a 1280x800 scanout"
                );
                (1280, 800)
            });
            let (w, h) = (w.clamp(MIN_W, MAX_W), h.clamp(MIN_H, MAX_H));
            let scale = scale_for(w, h);
            let (w, h) = (w / scale * scale, h / scale * scale);
            if g.set_mode(w, h, backing) {
                crate::println!(
                    "display: virtio-gpu {w}x{h} (ui scale {scale}x, follows host window)"
                );
                return Some(Display {
                    backend: Backend::Gpu(g),
                    fb,
                    fb_pa: backing,
                    w,
                    h,
                    scale,
                });
            }
        }
        if fwcfg::ramfb_init(backing as u64, 1280, 800) {
            crate::println!("display: ramfb 1280x800 (fixed size)");
            return Some(Display {
                backend: Backend::Ramfb,
                fb,
                fb_pa: backing,
                w: 1280,
                h: 800,
                scale: 1,
            });
        }
        None
    }

    pub fn logical(&self) -> (i32, i32) {
        ((self.w / self.scale) as i32, (self.h / self.scale) as i32)
    }

    /// Returns the new logical size if the host changed the display size.
    pub fn poll_resize(&mut self) -> Option<(i32, i32)> {
        let Backend::Gpu(g) = &mut self.backend else {
            return None;
        };
        if !g.take_display_event() {
            return None;
        }
        let (w, h) = g.display_size()?;
        let (w, h) = (w.clamp(MIN_W, MAX_W), h.clamp(MIN_H, MAX_H));
        let scale = scale_for(w, h);
        let (w, h) = (w / scale * scale, h / scale * scale);
        if (w, h) == (self.w, self.h) {
            return None;
        }
        if !g.set_mode(w, h, self.fb_pa) {
            return None;
        }
        crate::println!("display: resized to {w}x{h} (ui scale {scale}x)");
        (self.w, self.h, self.scale) = (w, h, scale);
        Some(self.logical())
    }

    /// Copies the damaged rectangles (in device pixels) of the canvas, which is exactly as large as
    /// the screen, to the framebuffer and tells the host to refresh their bounding box. Rectangles
    /// are clipped to the canvas. The desktop renders at the device resolution (2x screens get 2x
    /// fonts and shapes), so this is a plain copy.
    pub fn present(&mut self, c: &Canvas, rects: &[deskui::Rect]) {
        assert!(
            c.w as u32 == self.w && c.h as u32 == self.h,
            "canvas {}x{} does not match the {}x{} screen",
            c.w,
            c.h,
            self.w,
            self.h
        );
        let (pw, cw, ch) = (self.w as usize, c.w as usize, c.h as usize);
        let mut bounds: Option<(usize, usize, usize, usize)> = None; // x0, y0, x1, y1
        for r in rects {
            let x0 = r.x.max(0) as usize;
            let y0 = r.y.max(0) as usize;
            let x1 = ((r.x as i64 + r.w as i64).clamp(0, cw as i64)) as usize;
            let y1 = ((r.y as i64 + r.h as i64).clamp(0, ch as i64)) as usize;
            if x0 >= x1 || y0 >= y1 {
                continue;
            }
            for y in y0..y1 {
                let src = &c.px[y * cw + x0..y * cw + x1];
                // SAFETY: fb has MAX_W*MAX_H pixels; the canvas equals the screen (asserted above,
                // w <= MAX_W and h <= MAX_H), so the row written here, y*pw + x0 .. y*pw + x1,
                // lies inside the w*h pixels the screen uses, and src does not overlap the
                // framebuffer (it is a separate heap allocation).
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src.as_ptr(),
                        self.fb.add(y * pw + x0),
                        src.len(),
                    );
                }
            }
            bounds = Some(match bounds {
                None => (x0, y0, x1, y1),
                Some((a, b, c2, d)) => (a.min(x0), b.min(y0), c2.max(x1), d.max(y1)),
            });
        }
        if let (Some((x0, y0, x1, y1)), Backend::Gpu(g)) = (bounds, &mut self.backend) {
            g.flush_rect(
                x0 as u32,
                y0 as u32,
                (x1 - x0) as u32,
                (y1 - y0) as u32,
                self.w,
                self.h,
            );
        }
    }
}
