//! Geometry of the top bar, the quick-settings and user popups, the login card and the window
//! switcher. One function per element: painting, damage and hit-testing all use these, so the
//! rectangles cannot drift apart. Everything is in logical pixels.
use crate::desk::{Desk, Mode};
use crate::theme::*;
use alloc::vec::Vec;
use gfx::Font;

/// A rectangle as (x, y, w, h).
pub type R = (i32, i32, i32, i32);

pub(crate) fn contains(r: R, x: i32, y: i32) -> bool {
    x >= r.0 && x < r.0 + r.2 && y >= r.1 && y < r.1 + r.3
}

pub(crate) fn union(a: R, b: R) -> R {
    let (x0, y0) = (a.0.min(b.0), a.1.min(b.1));
    let (x1, y1) = ((a.0 + a.2).max(b.0 + b.2), (a.1 + a.3).max(b.1 + b.3));
    (x0, y0, x1 - x0, y1 - y0)
}

pub(crate) fn grow(r: R, m: i32) -> R {
    (r.0 - m, r.1 - m, r.2 + 2 * m, r.3 + 2 * m)
}

/// Where the top bar's right-hand elements are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarLayout {
    /// The user button (absent when nobody is signed in).
    pub user: Option<R>,
    /// The pill holding the status icons; clicking it opens quick settings.
    pub tray: R,
    pub net: R,
    pub vol: R,
    pub power: R,
    /// The date and time text: its right edge and its box.
    pub clock_right: i32,
    pub clock: R,
    /// Everything on the right of the bar, for damage.
    pub right: R,
}

pub const PILL_H: i32 = 24;
pub const PILL_Y: i32 = (TOP_BAR - PILL_H) / 2;
pub const ICON_W: i32 = 20;
pub const QUICK_W: i32 = 320;
pub const MENU_W: i32 = 224;
pub const MENU_ITEM_H: i32 = 32;
pub const CARD_W: i32 = 380;
pub const CARD_H: i32 = 320;
pub const FIELD_H: i32 = 36;

/// The items of the user menu.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UserItem {
    Lock,
    Logout,
    Shutdown,
    Restart,
}

impl UserItem {
    pub const ALL: [UserItem; 4] = [
        UserItem::Lock,
        UserItem::Logout,
        UserItem::Shutdown,
        UserItem::Restart,
    ];

    pub fn label(self) -> &'static str {
        match self {
            UserItem::Lock => "Lock screen",
            UserItem::Logout => "Log out",
            UserItem::Shutdown => "Shut down",
            UserItem::Restart => "Restart",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickLayout {
    pub panel: R,
    pub title: R,
    pub net: R,
    pub power: R,
    pub clock: R,
    pub vol_row: R,
    pub slider: R,
    pub mute: R,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuLayout {
    pub panel: R,
    pub header: R,
    pub items: Vec<(UserItem, R)>,
}

/// The question asked before unsaved text is thrown away.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmLayout {
    pub panel: R,
    pub title: R,
    pub lines: [R; 2],
    pub cancel: R,
    pub proceed: R,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginLayout {
    pub card: R,
    /// Centre and radius of the avatar disc.
    pub avatar: (i32, i32, i32),
    /// The account buttons (index into `Login::users`); empty when locked.
    pub chips: Vec<(usize, R)>,
    /// The user name field (a plain label row when locked).
    pub name: R,
    pub pass: R,
    pub button: R,
    /// Locked only: the "Log out" button.
    pub logout: R,
    pub notice: R,
    pub shutdown: R,
    pub restart: R,
    /// Where the big clock goes, if the screen is tall enough: (centre x, time y, date y).
    pub clock: Option<(i32, i32, i32)>,
}

impl Desk {
    /// Width of `t` in logical pixels.
    pub(crate) fn tw(&self, f: &Font<'_>, t: &str) -> i32 {
        (f.measure(t) + self.scale - 1) / self.scale
    }

    pub fn bar_layout(&self) -> BarLayout {
        let f = &self.fonts.ui;
        let mut right = self.w - PAD;
        let user = match (self.mode(), self.user()) {
            (Mode::Desktop, Some(u)) => {
                let w = self.tw(&self.fonts.ui_bold, &u.name) + 2 * 12 + 14;
                right -= w;
                let r = (right, PILL_Y, w, PILL_H);
                right -= 8;
                Some(r)
            }
            _ => None,
        };
        let power_w = match self.power.battery {
            Some(b) => 26 + 4 + self.tw(f, &alloc::format!("{}%", b.percent())),
            None => self.tw(f, "AC"),
        };
        let tray_w = 12 + ICON_W + 12 + ICON_W + 12 + power_w + 12;
        right -= tray_w;
        let tray = (right, PILL_Y, tray_w, PILL_H);
        let net = (right + 12, PILL_Y, ICON_W, PILL_H);
        let vol = (net.0 + ICON_W + 12, PILL_Y, ICON_W, PILL_H);
        let power = (vol.0 + ICON_W + 12, PILL_Y, power_w, PILL_H);
        right -= 12;
        let cw = self.tw(f, &self.wall.bar_text());
        let clock = (right - cw, 0, cw, TOP_BAR);
        let left = clock.0 - 8;
        BarLayout {
            user,
            tray,
            net,
            vol,
            power,
            clock_right: right,
            clock,
            right: (left, 0, self.w - left, TOP_BAR),
        }
    }

    pub fn quick_layout(&self) -> QuickLayout {
        let w = QUICK_W.min(self.w - 16);
        let x = self.w - PAD - w;
        let y = TOP_BAR + 6;
        let (ix, iw) = (x + PAD, w - 2 * PAD);
        let row = |i: i32| (ix, y + PAD + 28 + i * 28, iw, 28);
        let vol_row = (ix, y + PAD + 28 + 3 * 28, iw, 28);
        let slider_y = vol_row.1 + 28;
        let mute = (ix + iw - 56, slider_y, 56, 28);
        let slider = (ix, slider_y, iw - 56 - 12, 28);
        let h = PAD + 28 + 3 * 28 + 28 + 28 + PAD;
        QuickLayout {
            panel: (x, y, w, h),
            title: (ix, y + PAD, iw, 28),
            net: row(0),
            power: row(1),
            clock: row(2),
            vol_row,
            slider,
            mute,
        }
    }

    pub fn menu_layout(&self) -> MenuLayout {
        let w = MENU_W;
        let x = self
            .bar_layout()
            .user
            .map(|u| u.0 + u.2 - w)
            .unwrap_or(self.w - PAD - w)
            .max(8);
        let y = TOP_BAR + 6;
        let header = (x, y, w, 56);
        let mut items = Vec::new();
        let mut iy = y + 56;
        for (n, it) in UserItem::ALL.into_iter().enumerate() {
            if n == 2 {
                iy += 9; // separator between session and power items
            }
            items.push((it, (x + 8, iy, w - 16, MENU_ITEM_H)));
            iy += MENU_ITEM_H;
        }
        MenuLayout {
            panel: (x, y, w, iy + 8 - y),
            header,
            items,
        }
    }

    pub fn confirm_layout(&self) -> ConfirmLayout {
        let w = 420.min(self.w - 16);
        let h = 160;
        let (x, y) = ((self.w - w) / 2, ((self.h - h) / 2).max(0));
        let (ix, iw) = (x + PAD, w - 2 * PAD);
        let bw = (iw - 12) / 2;
        let by = y + h - PAD - FIELD_H;
        ConfirmLayout {
            panel: (x, y, w, h),
            title: (ix, y + PAD, iw, 28),
            lines: [(ix, y + PAD + 36, iw, 20), (ix, y + PAD + 58, iw, 20)],
            cancel: (ix, by, bw, FIELD_H),
            proceed: (ix + bw + 12, by, bw, FIELD_H),
        }
    }

    pub fn login_layout(&self) -> LoginLayout {
        let locked = self.mode() == Mode::Locked;
        let cw = CARD_W.min(self.w - 16);
        let cx = (self.w - cw) / 2;
        let cy = ((self.h - CARD_H) / 2).max(TOP_BAR + 8);
        let (ix, iw) = (cx + 24, cw - 48);
        let mut chips = Vec::new();
        if !locked {
            let f = &self.fonts.ui;
            let names = &self.login.users;
            let widths: Vec<i32> = names.iter().map(|n| self.tw(f, n) + 24).collect();
            // as many as fit on one row, centred
            let mut fit = 0;
            let mut total = 0;
            for w in &widths {
                let t = total + w + if fit > 0 { 8 } else { 0 };
                if t > iw {
                    break;
                }
                total = t;
                fit += 1;
            }
            let mut x = cx + (cw - total) / 2;
            for (i, w) in widths.iter().take(fit).enumerate() {
                chips.push((i, (x, cy + 104, *w, 28)));
                x += w + 8;
            }
        }
        let name = (
            ix,
            cy + 104 + if locked { 0 } else { 40 },
            iw,
            if locked { 28 } else { FIELD_H },
        );
        let pass = (ix, cy + 188 - if locked { 44 } else { 0 }, iw, FIELD_H);
        let button = (ix, pass.1 + FIELD_H + 12, iw, FIELD_H);
        let logout = (ix, button.1 + FIELD_H + 8, iw, 32);
        let notice = (ix, cy + 280, iw, 24);
        let bw = 132;
        let by = self.h - 72;
        let shutdown = (self.w / 2 - bw - 8, by, bw, FIELD_H);
        let restart = (self.w / 2 + 8, by, bw, FIELD_H);
        let clock = (cy >= 120).then_some((self.w / 2, cy - 92, cy - 48));
        LoginLayout {
            card: (cx, cy, cw, CARD_H),
            avatar: (cx + cw / 2, cy + 24 + 32, 32),
            chips,
            name,
            pass,
            button,
            logout,
            notice,
            shutdown,
            restart,
            clock,
        }
    }

    /// The Alt-Tab panel: one cell per window.
    pub fn switcher_layout(&self) -> (R, Vec<R>) {
        let n = self.wins.len().max(1) as i32;
        let cell_w = 148;
        let w = (n * cell_w + (n + 1) * 8).min(self.w - 16);
        let cw = ((w - (n + 1) * 8) / n).max(40);
        let h = 72;
        let x = (self.w - w) / 2;
        let y = (self.h - h) / 2;
        let cells = (0..n)
            .map(|i| (x + 8 + i * (cw + 8), y + 8, cw, h - 16))
            .collect();
        ((x, y, w, h), cells)
    }
}
