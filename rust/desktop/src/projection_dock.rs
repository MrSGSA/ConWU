//! A WebView cutout can expose the page underneath the video, but cannot
//! blend with it. Keep a small per-pixel-alpha sibling over the player.
//! Only the bounds change while sliding. The bitmap is reused until a
//! colour, DPI, hover state or direction changes.
use super::{
    CAPTURED, INPUT_BLOCKED, PENDING_DOCK, set_flag, viewer, viewer_ready, wide, window_shown,
};
use serde::Deserialize;
use std::{mem::size_of, ptr};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, SIZE, WPARAM},
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::*,
};

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
pub(super) struct Tab {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    open: bool,
    light: bool,
}

#[derive(Default)]
pub(super) struct Dock {
    hwnd: isize,
    painted: Option<(Tab, bool)>,
}

// The JS poll is deliberately low frequency. Re-check native capture in the
// click handler so a mouse-down immediately after capture is never consumed.
fn available(host: HWND) -> bool {
    unsafe {
        let child = viewer(host);
        viewer_ready(child)
            && window_shown(host)
            && GetPropW(host, wide(INPUT_BLOCKED).unwrap().as_ptr()).is_null()
            && GetPropW(child, wide(CAPTURED).unwrap().as_ptr()).is_null()
    }
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        let host = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
        match msg {
            WM_NCHITTEST if host.is_null() || !available(host) => HTTRANSPARENT as LRESULT,
            WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
            WM_LBUTTONDOWN => {
                if !host.is_null() && available(host) {
                    set_flag(host, PENDING_DOCK, true);
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }
}

impl Dock {
    pub(super) fn create(parent: HWND, host: HWND) -> Self {
        let name = wide("ConWU.Projection.Dock").unwrap();
        unsafe {
            let module = GetModuleHandleW(ptr::null());
            let class = WNDCLASSW {
                hInstance: module,
                lpfnWndProc: Some(proc),
                lpszClassName: name.as_ptr(),
                hCursor: LoadCursorW(ptr::null_mut(), IDC_HAND),
                ..Default::default()
            };
            RegisterClassW(&class);
            // Child windows have the lifetime and clipping of the application
            // window. Never create a topmost popup over another application.
            let hwnd = CreateWindowExW(
                WS_EX_LAYERED | WS_EX_NOACTIVATE,
                name.as_ptr(),
                ptr::null(),
                WS_CHILD | WS_CLIPSIBLINGS,
                0,
                0,
                1,
                1,
                parent,
                ptr::null_mut(),
                module,
                ptr::null(),
            );
            if !hwnd.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, host as isize);
            }
            Dock {
                hwnd: hwnd as isize,
                painted: None,
            }
        }
    }

    pub(super) fn place(&mut self, host: HWND, tab: Option<Tab>, raise: bool) -> bool {
        let hwnd = self.hwnd as HWND;
        if hwnd.is_null() {
            return false;
        }
        let Some(tab) = tab.filter(|t| {
            (8..=128).contains(&t.width)
                && (20..=384).contains(&t.height)
                && (-128..=32768).contains(&t.x)
                && (0..=32768).contains(&t.y)
                && available(host)
        }) else {
            if window_shown(hwnd) {
                unsafe {
                    ShowWindow(hwnd, SW_HIDE);
                }
            }
            return false;
        };
        unsafe {
            let mut p = POINT::default();
            let hover = GetCursorPos(&mut p) != 0
                && ScreenToClient(GetParent(hwnd), &mut p) != 0
                && (tab.x..tab.x + tab.width).contains(&p.x)
                && (tab.y..tab.y + tab.height).contains(&p.y);
            if self.painted == Some((tab, hover)) && window_shown(hwnd) && !raise {
                return true;
            }
            let reuse = self.painted.is_some_and(|(old, hot)| {
                hot == hover
                    && Tab {
                        x: tab.x,
                        y: tab.y,
                        ..old
                    } == tab
            });
            if (!reuse && !tab.paint(hwnd, hover))
                || SetWindowPos(
                    hwnd,
                    HWND_TOP,
                    tab.x,
                    tab.y,
                    tab.width,
                    tab.height,
                    SWP_NOACTIVATE | SWP_SHOWWINDOW,
                ) == 0
            {
                ShowWindow(hwnd, SW_HIDE);
                self.painted = None;
                return false;
            }
            self.painted = Some((tab, hover));
        }
        true
    }
}

impl Tab {
    // Return pre-multiplied BGRA, with subpixel coverage on the arch and chevron.
    fn pixel(self, col: i32, row: i32, hover: bool) -> u32 {
        let scale = self.height as f32 / 46.0;
        let width = self.width as f32 / scale;
        let x = (col as f32 + 0.5) / scale;
        let y = ((row as f32 + 0.5) / scale - 23.0).abs();
        let dx = x - (width - 10.0);
        let dy = y - 13.0;
        let d = dx.max(0.).hypot(dy.max(0.)) + dx.max(dy).min(0.) - 10.0;
        let coverage = (0.5 - d * scale).clamp(0., 1.);
        let edge = (0.5 + (d + 1.) * scale).clamp(0., 1.);
        let (fill, line, ink) = if !self.open {
            (0x121a30, 0x43536c, 0xeef4ff)
        } else if self.light {
            (0xf0f2f8, 0xd9deec, 0x506487)
        } else {
            (0x1a1b26, 0x343950, 0xa0add2)
        };
        let x = (x - width * 0.5) * if self.open { -1. } else { 1. };
        let t = ((2. - x + y) / 8.).clamp(0., 1.);
        let distance = (x - 2. + t * 4.).hypot(y - t * 4.);
        let arrow = ((0.85 - distance) * scale + 0.5).clamp(0., 1.);
        let ink = if !hover {
            ink
        } else if self.light && self.open {
            0x17695e
        } else {
            0xb6fff3
        };
        let alpha = coverage * if self.open || hover { 1. } else { 0.34 };
        let channel = |shift: u32| {
            let component = |rgb: u32| ((rgb >> shift) & 255) as f32;
            let base = component(fill) * (1. - edge) + component(line) * edge;
            ((base * (1. - arrow) + component(ink) * arrow) * alpha).round() as u32
        };
        (((255. * alpha).round() as u32) << 24)
            | (channel(16) << 16)
            | (channel(8) << 8)
            | channel(0)
    }

    fn paint(self, hwnd: HWND, hover: bool) -> bool {
        unsafe {
            let dc = CreateCompatibleDC(ptr::null_mut());
            if dc.is_null() {
                return false;
            }
            let mut bits = ptr::null_mut();
            let info = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: self.width,
                    biHeight: -self.height,
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    ..Default::default()
                },
                ..Default::default()
            };
            let bitmap = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0);
            if bitmap.is_null() {
                DeleteDC(dc);
                return false;
            }
            let old = SelectObject(dc, bitmap);
            let pixels = std::slice::from_raw_parts_mut(
                bits.cast::<u32>(),
                (self.width * self.height) as usize,
            );
            for (row, line) in pixels.chunks_exact_mut(self.width as usize).enumerate() {
                for (col, p) in line.iter_mut().enumerate() {
                    *p = self.pixel(col as i32, row as i32, hover);
                }
            }
            let size = SIZE {
                cx: self.width,
                cy: self.height,
            };
            let blend = BLENDFUNCTION {
                BlendOp: AC_SRC_OVER as u8,
                BlendFlags: 0,
                SourceConstantAlpha: 255,
                AlphaFormat: AC_SRC_ALPHA as u8,
            };
            let ok = UpdateLayeredWindow(
                hwnd,
                ptr::null_mut(),
                ptr::null(),
                &size,
                dc,
                &POINT::default(),
                0,
                &blend,
                ULW_ALPHA,
            );
            SelectObject(dc, old);
            DeleteObject(bitmap);
            DeleteDC(dc);
            ok != 0
        }
    }
}

#[test]
fn layered_child_is_clickable_only_with_local_input() {
    unsafe {
        let class = wide("STATIC").unwrap();
        let create = |parent, style| {
            CreateWindowExW(
                0,
                class.as_ptr(),
                ptr::null(),
                style,
                0,
                0,
                300,
                200,
                parent,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        // Keep the top-level window hidden for the duration of the test.
        let parent = create(ptr::null_mut(), WS_POPUP);
        let host = create(parent, WS_CHILD | WS_VISIBLE);
        let player = create(host, WS_CHILD | WS_VISIBLE);
        assert!(!parent.is_null() && !host.is_null() && !player.is_null());
        set_flag(player, super::MOONLIGHT, true);
        let mut dock = Dock::create(parent, host);
        let child = dock.hwnd as HWND;
        assert!(!child.is_null());
        let mut tab = Tab {
            x: 0,
            y: 75,
            width: 17,
            height: 46,
            open: false,
            light: false,
        };
        let toggle = wide(PENDING_DOCK).unwrap();
        for open in [false, true] {
            tab.open = open;
            tab.x = if open { 220 } else { 0 };
            assert!(dock.place(host, Some(tab), false));
            assert!(window_shown(child) && IsWindowVisible(child) == 0);
            assert_ne!(GetWindowLongW(child, GWL_EXSTYLE) as u32 & WS_EX_LAYERED, 0);
            SendMessageW(child, WM_LBUTTONDOWN, 0, 0);
            assert!(!RemovePropW(host, toggle.as_ptr()).is_null());
            for (target, key) in [
                (player, CAPTURED),
                (host, INPUT_BLOCKED),
                (player, super::WAIT_FOR_FRAME),
            ] {
                set_flag(target, key, true);
                assert_eq!(
                    SendMessageW(child, WM_NCHITTEST, 0, 0),
                    HTTRANSPARENT as LRESULT
                );
                SendMessageW(child, WM_LBUTTONDOWN, 0, 0);
                assert!(RemovePropW(host, toggle.as_ptr()).is_null());
                assert!(!dock.place(host, Some(tab), false) && !window_shown(child));
                set_flag(target, key, false);
                assert!(dock.place(host, Some(tab), true));
            }
        }
        DestroyWindow(parent);
        assert_eq!(IsWindow(child), 0);
    }
}

#[test]
fn transparent_corners_and_join_at_multiple_dpi() {
    for factor in [1, 2, 3] {
        let mut t = Tab {
            x: 0,
            y: 0,
            width: 18 * factor,
            height: 46 * factor,
            open: false,
            light: false,
        };
        for y in [0, t.height - 1] {
            assert_eq!(t.pixel(t.width - 1, y, false), 0);
        }
        assert_eq!(t.pixel(0, 20 * factor, false) >> 24, 87);
        assert_eq!(t.pixel(0, 20 * factor, true) >> 24, 255);
        t.open = true;
        assert_eq!(t.pixel(0, 20 * factor, false), 0xff1a1b26);
        assert_eq!(t.pixel(t.width - 1, 20 * factor, false), 0xff343950);
        t.light = true;
        assert_eq!(t.pixel(0, 20 * factor, false), 0xfff0f2f8);
    }
}
