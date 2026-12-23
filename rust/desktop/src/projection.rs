use std::{io, ptr, sync::Mutex};

use serde::{Deserialize, Serialize};
use tauri::{State, WebviewWindow};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
    Graphics::Gdi::{CombineRgn, CreateRectRgn, CreateRoundRectRgn, DeleteObject, RGN_DIFF, SetWindowRgn},
    System::LibraryLoader::GetModuleHandleW,
    UI::{Input::KeyboardAndMouse::{EnableWindow, IsWindowEnabled}, WindowsAndMessaging::*},
};

use crate::window_lease::wide;
#[path = "projection_dock.rs"]
mod dock;

const SURFACE_CLASS: &str = "ConWU.Projection.Surface";
const VIEWER_CLASS: &str = "ConWUProjectionWindow";
const SESSION_ENDED: &str = "ConWU.Projection.SessionEnded";
const STOPPING: &str = "ConWU.Projection.Stopping";
const MOONLIGHT: &str = "ConWU.Projection.Moonlight";
const WAIT_FOR_FRAME: &str = "ConWU.Projection.WaitForFrame";
const INPUT_BLOCKED: &str = "ConWU.Projection.InputBlocked";
const VIDEO_WIDTH: &str = "ConWU.Projection.VideoWidth";
const VIDEO_HEIGHT: &str = "ConWU.Projection.VideoHeight";
const FULLSCREEN: &str = "ConWU.Projection.Fullscreen";
const PENDING_FULLSCREEN: &str = "ConWU.Projection.PendingFullscreen";
const SYNC_SURFACE: u32 = WM_APP + 85;
const SYNC_VIEWER: u32 = WM_APP + 86;
const TOGGLE_FULLSCREEN: u32 = WM_APP + 87;
const SYNC_INPUT: u32 = WM_APP + 88;
const TOGGLE_STATS: u32 = WM_APP + 89;

const CAPTURED: &str = "ConWU.Projection.Captured";
const FILES: &str = "ConWU.Projection.Files";
const STATS_FONT: &str = "ConWU.Projection.StatsFontPx";
const SHOW_STATS: &str = "ConWU.Projection.ShowStats";
const PENDING_DOCK: &str = "ConWU.Projection.PendingDock";
const SHORTCUTS: [&str; 5] = [
    "ConWU.Projection.KeyCapture", "ConWU.Projection.KeyDock", "ConWU.Projection.KeyFullscreen",
    "ConWU.Projection.KeyStop", "ConWU.Projection.KeyStats",
];
const TOGGLE_DOCK: u32 = WM_APP + 90;
const CAPTURE_INPUT: u32 = WM_APP + 91;
const ENDING_JPEG: usize = 0x43574631;

// Only one desktop surface per process. Do not put private display pixels on
// disk, in the global status payload, or in a clipboard. The frozen viewer
// sends one bounded thumbnail before it sets SessionEnded.
static LAST_FRAME: Mutex<Option<(usize, usize, String)>> = Mutex::new(None);

#[path = "../../projection_shortcuts.rs"]
mod shortcuts;
use shortcuts::{default_hotkeys, valid_hotkeys};

unsafe fn receive_frame(hwnd: HWND, child: HWND, data: LPARAM) -> bool {
    use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
    unsafe {
        if data == 0 || GetParent(child) != hwnd || !is_moonlight(child)
            || GetPropW(child, wide(STOPPING).unwrap().as_ptr()).is_null() {
            return false;
        }
        // Windows marshals WM_COPYDATA for the lifetime of the call.
        let packet = &*(data as *const COPYDATASTRUCT);
        if packet.dwData != ENDING_JPEG || packet.lpData.is_null() || !(8..=196_608).contains(&packet.cbData) {
            return false;
        }
        let bytes = std::slice::from_raw_parts(packet.lpData.cast::<u8>(), packet.cbData as usize);
        if !bytes.starts_with(b"/9j/") || !bytes.len().is_multiple_of(4)
            || !bytes.iter().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b)) {
            return false;
        }
        let Ok(frame) = std::str::from_utf8(bytes) else { return false; };
        *LAST_FRAME.lock().unwrap() = Some((hwnd as usize, child as usize, frame.to_owned()));
        true
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
struct Cutout { left: i32, top: i32, right: i32, bottom: i32 }

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Placement {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    #[serde(default)]
    radius: i32,
    #[serde(default)]
    cutouts: Vec<Cutout>,
    #[serde(default)]
    dock_tab: Option<dock::Tab>,
    #[serde(default = "default_visible")]
    show_viewer: bool,
    #[serde(default = "default_visible")]
    accept_input: bool,
    #[serde(default)]
    capture: bool,
    #[serde(default)]
    show_stats: bool,
    #[serde(default)]
    stats_font_px: u8,
    #[serde(default)]
    files: bool,
    #[serde(default = "default_hotkeys")]
    hotkeys: [u16; 5],
}
fn default_visible() -> bool { true }

fn clip_dialogs(hwnd: HWND, p: &Placement) -> Result<(), String> {
    unsafe {
        let radius = p.radius.clamp(0, p.width.min(p.height) / 2);
        if p.cutouts.is_empty() && radius == 0 {
            if SetWindowRgn(hwnd, ptr::null_mut(), 1) == 0 { return Err("无法恢复播放区".into()); }
            return Ok(());
        }
        let region = if radius == 0 {
            CreateRectRgn(0, 0, p.width, p.height)
        } else {
            CreateRoundRectRgn(0, 0, p.width, p.height, radius * 2, radius * 2)
        };
        if region.is_null() { return Err("无法创建播放区".into()); }
        for c in &p.cutouts {
            let (left, top, right, bottom) = (c.left.max(0), c.top.max(0), c.right.min(p.width), c.bottom.min(p.height));
            if left >= right || top >= bottom { continue; }
            let hole = CreateRectRgn(left, top, right, bottom);
            if hole.is_null() || CombineRgn(region, region, hole, RGN_DIFF) == 0 {
                if !hole.is_null() { DeleteObject(hole); }
                DeleteObject(region);
                return Err("无法调整弹窗遮挡区域".into());
            }
            DeleteObject(hole);
        }
        if SetWindowRgn(hwnd, region, 1) == 0 {
            DeleteObject(region);
            return Err("无法设置播放区".into());
        }
        // Windows owns the region after a successful SetWindowRgn call.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Graphics::Gdi::{GetWindowRgn, PtInRegion};

    #[test]
    fn dialogs_only_cover_their_overlap_with_the_player() {
        unsafe {
            let hwnd = CreateWindowExW(0, wide("STATIC").unwrap().as_ptr(), ptr::null(), WS_POPUP,
                0, 0, 200, 100, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null());
            assert!(!hwnd.is_null());
            let mut p = Placement { x:0, y:0, width:200, height:100, radius:0, show_viewer:true, accept_input:true, capture:false, files:false, show_stats:false, stats_font_px:15, dock_tab:None, hotkeys:default_hotkeys(), cutouts:vec![
                Cutout {left:40, top:-20, right:90, bottom:80}, Cutout {left:220, top:0, right:245, bottom:100},
            ] };
            clip_dialogs(hwnd, &p).unwrap();
            let r = CreateRectRgn(0, 0, 0, 0);
            assert!(GetWindowRgn(hwnd, r) > 0);
            assert_eq!(PtInRegion(r, 50, 50), 0);
            assert_ne!(PtInRegion(r, 30, 50), 0);
            assert_ne!(PtInRegion(r, 198, 50), 0);
            p.cutouts.clear();
            p.radius = 12;
            clip_dialogs(hwnd, &p).unwrap();
            assert!(GetWindowRgn(hwnd, r) > 0);
            assert_eq!(PtInRegion(r, 0, 0), 0);
            assert_ne!(PtInRegion(r, 30, 0), 0);
            p.radius = 0;
            clip_dialogs(hwnd, &p).unwrap();
            assert_eq!(GetWindowRgn(hwnd, r), 0);
            DeleteObject(r);
            DestroyWindow(hwnd);
        }
    }

    #[test]
    fn live_frame_remains_selected_until_the_replacement_is_ready() {
        unsafe {
            let class = wide("STATIC").unwrap();
            let create = |parent, style| CreateWindowExW(
                0, class.as_ptr(), ptr::null(), style, 0, 0, 200, 100,
                parent, ptr::null_mut(), ptr::null_mut(), ptr::null(),
            );
            let parent = create(ptr::null_mut(), WS_POPUP);
            let host = create(parent, WS_CHILD);
            assert!(!parent.is_null() && !host.is_null());
            let live = create(host, WS_CHILD | WS_VISIBLE);
            let frozen = create(host, WS_CHILD | WS_VISIBLE);
            assert!(!live.is_null() && !frozen.is_null());
            set_flag(live, MOONLIGHT, true);
            set_flag(frozen, MOONLIGHT, true);
            set_flag(frozen, WAIT_FOR_FRAME, true);
            SetWindowPos(frozen, HWND_TOP, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE);
            assert_eq!(viewer(host), live);
            SetPropW(frozen, wide(VIDEO_WIDTH).unwrap().as_ptr(), 1920 as _);
            SetPropW(frozen, wide(VIDEO_HEIGHT).unwrap().as_ptr(), 1080 as _);
            assert!(viewer_size(frozen).is_none());
            set_flag(frozen, WAIT_FOR_FRAME, false);
            assert_eq!(viewer(host), frozen);
            assert_eq!(viewer_size(frozen), Some([1920, 1080]));
            use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
            let mut image = *b"/9j/AA==";
            let mut packet = COPYDATASTRUCT {
                dwData: ENDING_JPEG, cbData: image.len() as u32, lpData: image.as_mut_ptr().cast(),
            };
            let lp = (&raw mut packet) as LPARAM;
            assert!(!receive_frame(host, frozen, lp));
            set_flag(frozen, STOPPING, true);
            assert!(!receive_frame(parent, frozen, lp));
            packet.cbData = 196_609;
            assert!(!receive_frame(host, frozen, (&raw mut packet) as LPARAM));
            packet.cbData = image.len() as u32;
            image[0] = b'!';
            assert!(!receive_frame(host, frozen, (&raw mut packet) as LPARAM));
            image[0] = b'/';
            packet.lpData = image.as_mut_ptr().cast();
            assert_eq!(surface_proc(host, WM_COPYDATA, frozen as WPARAM, (&raw mut packet) as LPARAM), 1);
            assert_eq!(LAST_FRAME.lock().unwrap().take(), Some((host as usize, frozen as usize, "/9j/AA==".into())));
            set_flag(frozen, SESSION_ENDED, true);
            SetWindowLongPtrW(host, GWLP_USERDATA, 1);
            surface_proc(host, SYNC_SURFACE, 0, 0);
            assert!(window_shown(host));
            SetWindowLongPtrW(host, GWLP_USERDATA, 0);
            surface_proc(host, SYNC_SURFACE, 0, 0);
            assert!(!window_shown(host));
            DestroyWindow(parent);
        }
    }
}

#[derive(Serialize)]
pub struct ViewerState {
    attached: bool,
    ended: bool,
    stopping: bool,
    fullscreen: bool,
    video: Option<[u32; 2]>,
    captured: bool,
    stats: bool,
    dock: bool,
    #[serde(rename = "nativeDock")]
    native_dock: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    frame: Option<String>,
}

#[derive(Default)]
struct PlacementState {
    tab: dock::Dock,
    bounds: Option<Placement>,
    fullscreen: bool,
    interactive: bool,
}

pub struct Surface {
    origin: String,
    hwnd: isize,
    placement: Mutex<PlacementState>,
}

fn viewer(host: HWND) -> HWND {
    let class = wide(VIEWER_CLASS).unwrap();
    unsafe {
        let mut child = ptr::null_mut();
        let mut waiting: HWND = ptr::null_mut();
        loop {
            child = FindWindowExW(host, child, ptr::null(), ptr::null());
            if child.is_null() {
                break;
            }
            if is_moonlight(child) {
                if viewer_ready(child) && window_shown(child) {
                    return child;
                }
                if waiting.is_null() {
                    waiting = child;
                }
            }
        }
        if waiting.is_null() {
            FindWindowExW(host, ptr::null_mut(), class.as_ptr(), ptr::null())
        } else {
            waiting
        }
    }
}

fn is_moonlight(child: HWND) -> bool {
    !child.is_null() && unsafe { !GetPropW(child, wide(MOONLIGHT).unwrap().as_ptr()).is_null() }
}

fn viewer_ready(child: HWND) -> bool {
    !child.is_null() && unsafe { GetPropW(child, wide(WAIT_FOR_FRAME).unwrap().as_ptr()).is_null() }
}

fn window_shown(hwnd: HWND) -> bool {
    unsafe { GetWindowLongW(hwnd, GWL_STYLE) as u32 & WS_VISIBLE != 0 }
}

fn release_player_input(host: HWND) {
    unsafe {
        let mut child = ptr::null_mut();
        loop {
            child = FindWindowExW(host, child, ptr::null(), ptr::null());
            if child.is_null() { break; }
            PostMessageW(child, WM_CANCELMODE, 0, 0);
        }
    }
}

fn viewer_size(child: HWND) -> Option<[u32; 2]> {
    if !viewer_ready(child) {
        return None;
    }
    let [width, height] = [VIDEO_WIDTH, VIDEO_HEIGHT].map(|key| unsafe {
        GetPropW(child, wide(key).unwrap().as_ptr()) as usize
    });
    if (1..=16384).contains(&width) && (1..=16384).contains(&height) {
        Some([width as u32, height as u32])
    } else {
        None
    }
}

unsafe fn set_flag(hwnd: HWND, property: &str, on: bool) {
    let property = wide(property).unwrap();
    unsafe {
        if on {
            SetPropW(hwnd, property.as_ptr(), 1 as _);
        } else {
            RemovePropW(hwnd, property.as_ptr());
        }
    }
}

unsafe extern "system" fn surface_proc(
    hwnd: HWND,
    message: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    unsafe {
        match message {
            SYNC_SURFACE => {
                let child = viewer(hwnd);
                // Keep the frozen view until WebView2 has painted its idle UI.
                let visible = viewer_ready(child) && GetWindowLongPtrW(hwnd, GWLP_USERDATA) != 0;
                let enabled = visible && GetPropW(hwnd, wide(INPUT_BLOCKED).unwrap().as_ptr()).is_null();
                if enabled != (IsWindowEnabled(hwnd) != 0) {
                    if !enabled { release_player_input(hwnd); }
                    EnableWindow(hwnd, enabled as i32);
                }
                let shown = window_shown(hwnd);
                if visible != shown {
                    // Already on the owner thread. Apply the latest intent now;
                    // a queued SW_SHOWNA can otherwise run after a page switch.
                    SetWindowPos(hwnd, if visible { HWND_TOP } else { HWND_BOTTOM }, 0, 0, 0, 0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE |
                        if visible { SWP_SHOWWINDOW } else { SWP_HIDEWINDOW });
                }
                if is_moonlight(child) {
                    // Resize and release capture on the thread owning the player.
                    // SetWindowPos can otherwise wait on the cross-process child.
                    PostMessageW(child, SYNC_INPUT, 0, 0);
                } else if !child.is_null() {
                    PostMessageW(child, SYNC_VIEWER, visible as WPARAM, 0);
                }
                return 0;
            }
            WM_NCHITTEST if GetWindowLongPtrW(hwnd, GWLP_USERDATA) == 0 || IsWindowEnabled(hwnd) == 0
                || !viewer_ready(viewer(hwnd)) => {
                return HTTRANSPARENT as LRESULT;
            }
            WM_COPYDATA => return receive_frame(hwnd, wp as HWND, lp) as LRESULT,
            TOGGLE_FULLSCREEN | TOGGLE_DOCK | TOGGLE_STATS => {
                let child = wp as HWND;
                if GetParent(child) == hwnd && is_moonlight(child) && IsWindowVisible(hwnd) != 0 {
                    let flag = match message {
                        TOGGLE_DOCK => PENDING_DOCK,
                        TOGGLE_STATS => SHOW_STATS,
                        _ => PENDING_FULLSCREEN,
                    };
                    let pending = GetPropW(hwnd, wide(flag).unwrap().as_ptr()).is_null();
                    set_flag(hwnd, flag, pending);
                    if message == TOGGLE_STATS { PostMessageW(child, SYNC_INPUT, 0, 0); }
                }
                return 0;
            }
            WM_PARENTNOTIFY if matches!(wp as u32 & 0xffff, WM_DESTROY | WM_CREATE) => {
                PostMessageW(hwnd, SYNC_SURFACE, 0, 0);
            }
            WM_NCDESTROY => {
                let child = viewer(hwnd);
                if !child.is_null() {
                    PostMessageW(child, WM_CANCELMODE, 0, 0);
                    PostMessageW(child, WM_CLOSE, 0, 0);
                }
                LAST_FRAME.lock().unwrap().take();
                for key in SHORTCUTS { set_flag(hwnd, key, false); }
                set_flag(hwnd, PENDING_DOCK, false);
                set_flag(hwnd, FILES, false);
                set_flag(hwnd, SHOW_STATS, false);
                set_flag(hwnd, STATS_FONT, false);
                set_flag(hwnd, PENDING_FULLSCREEN, false);
                set_flag(hwnd, FULLSCREEN, false);
                set_flag(hwnd, INPUT_BLOCKED, false);
            }
            _ => {}
        }
        DefWindowProcW(hwnd, message, wp, lp)
    }
}

impl Surface {
    pub fn new(window: &WebviewWindow, origin: String) -> Result<Self, Box<dyn std::error::Error>> {
        let class_name = wide(SURFACE_CLASS)?;
        let parent = window.hwnd()?.0 as HWND;
        unsafe {
            let instance = GetModuleHandleW(ptr::null());
            let class = WNDCLASSW {
                lpfnWndProc: Some(surface_proc),
                hInstance: instance,
                lpszClassName: class_name.as_ptr(),
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                return Err(io::Error::last_os_error().into());
            }
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                ptr::null(),
                WS_CHILD | WS_DISABLED | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
                0,
                0,
                1,
                1,
                parent,
                ptr::null_mut(),
                instance,
                ptr::null(),
            );
            if hwnd.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            set_flag(hwnd, INPUT_BLOCKED, true);
            Ok(Self {
                origin,
                hwnd: hwnd as isize,
                placement: Mutex::new(PlacementState { tab: dock::Dock::create(parent, hwnd), ..Default::default() }),
            })
        }
    }

    pub fn close(&self) -> bool {
        let child = viewer(self.hwnd as HWND);
        if !child.is_null() {
            unsafe {
                PostMessageW(child, WM_CANCELMODE, 0, 0);
                PostMessageW(child, WM_CLOSE, 0, 0);
            }
        }
        !child.is_null()
    }

    pub fn focus_changed(&self, focused: bool) {
        unsafe {
            let hwnd = self.hwnd as HWND;
            if !focused && GetForegroundWindow() != GetAncestor(hwnd, GA_ROOT) {
                release_player_input(hwnd);
            }
            PostMessageW(hwnd, SYNC_SURFACE, 0, 0);
        }
    }

    fn place(
        &self,
        window: &WebviewWindow,
        parent: HWND,
        placement: Option<Placement>,
        close_ended: bool,
        fullscreen: Option<bool>,
    ) -> Result<ViewerState, String> {
        let hwnd = self.hwnd as HWND;
        unsafe {
            let mut bounds = RECT::default();
            if GetClientRect(parent, &mut bounds) == 0 || GetParent(hwnd) != parent {
                return Err("Projection 播放区已关闭".into());
            }
            let child = viewer(hwnd);
            let attached = !child.is_null();
            let mut last = self.placement.lock().unwrap();
            let ready = viewer_ready(child);
            let ended = attached && !GetPropW(child, wide(SESSION_ENDED).unwrap().as_ptr()).is_null();
            let stopping = attached && !GetPropW(child, wide(STOPPING).unwrap().as_ptr()).is_null();
            let visible = placement.as_ref().is_some_and(|p| p.show_viewer) && !(close_ended && ended);
            if placement.as_ref().is_some_and(|p| !valid_hotkeys(&p.hotkeys)) {
                return Err("Projection 快捷键无效或重复".into());
            }
            let interactive = ready && !stopping && !ended && visible
                && placement.as_ref().is_some_and(|p| p.accept_input);
            let input_changed = interactive != last.interactive;
            if input_changed || placement != last.bounds {
                set_flag(hwnd, FILES, interactive && placement.as_ref().is_some_and(|p| p.files));
            }
            if input_changed {
                set_flag(hwnd, INPUT_BLOCKED, !interactive);
                last.interactive = interactive;
            }
            if !interactive && (input_changed || !visible && window_shown(hwnd)) {
                release_player_input(hwnd);
            }
            if !visible || !ready {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                if window_shown(hwnd) { PostMessageW(hwnd, SYNC_SURFACE, 0, 0); }
            }

            let toggle = !RemovePropW(hwnd, wide(PENDING_FULLSCREEN).unwrap().as_ptr()).is_null();
            let dock = !RemovePropW(hwnd, wide(PENDING_DOCK).unwrap().as_ptr()).is_null();
            let fullscreen = visible && !ended
                && is_moonlight(child) && ready
                && fullscreen.unwrap_or(last.fullscreen ^ toggle);
            let mode_changed = fullscreen != last.fullscreen;
            if mode_changed {
                window.set_fullscreen(fullscreen).map_err(|error| error.to_string())?;
                last.fullscreen = fullscreen;
                set_flag(hwnd, FULLSCREEN, fullscreen);
            }
            // The WebView fits the same video rectangle to both windowed and
            // full-screen bounds. Never expand it into the themed margins.
            let changed = last.bounds != placement;
            let capture = placement.as_ref().is_some_and(|p| p.capture);
            if changed {
                if let Some(ref p) = placement {
                    if !(1..=32768).contains(&p.width) || !(1..=32768).contains(&p.height)
                        || p.x >= bounds.right || p.y >= bounds.bottom || p.x.saturating_add(p.width) <= 0
                        || p.y.saturating_add(p.height) <= 0 || p.cutouts.len() > 32
                    {
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                        ShowWindow(hwnd, SW_HIDE);
                        last.tab.place(hwnd, None, false);
                        last.bounds = None;
                        return Err("Projection 播放区已超出窗口".into());
                    }
                    if last.bounds.as_ref().is_none_or(|old| old.show_stats != p.show_stats) {
                        set_flag(hwnd, SHOW_STATS, p.show_stats);
                    }
                    if last.bounds.as_ref().is_none_or(|old| old.stats_font_px != p.stats_font_px) {
                        let px = if (9..=72).contains(&p.stats_font_px) { p.stats_font_px } else { 15 };
                        if SetPropW(hwnd, wide(STATS_FONT).unwrap().as_ptr(), px as usize as _) == 0 {
                            return Err("无法调整性能统计大小".into());
                        }
                    }
                    if last.bounds.as_ref().is_none_or(|old| old.hotkeys != p.hotkeys) {
                        for (name, key) in SHORTCUTS.iter().zip(p.hotkeys) {
                            if SetPropW(hwnd, wide(name).unwrap().as_ptr(), key as usize as _) == 0 {
                                return Err("无法应用 Projection 快捷键".into());
                            }
                        }
                    }
                    clip_dialogs(hwnd, p)?;
                    if SetWindowPos(hwnd, if visible && ready { HWND_TOP } else { HWND_BOTTOM },
                        p.x, p.y, p.width, p.height, SWP_NOACTIVATE)
                        == 0
                    {
                        return Err("无法调整 Projection 播放区".into());
                    }
                }
                last.bounds = placement;
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, visible as isize);
            if close_ended && ended && PostMessageW(child, WM_CLOSE, 0, 0) == 0 {
                return Err("无法关闭已结束的 Projection 会话".into());
            }
            if changed || mode_changed || input_changed || window_shown(hwnd) != (ready && visible) {
                PostMessageW(hwnd, SYNC_SURFACE, 0, 0);
            }
            if capture && interactive && is_moonlight(child) {
                PostMessageW(child, CAPTURE_INPUT, 0, 0);
            }
            let captured = interactive && !GetPropW(child, wide(CAPTURED).unwrap().as_ptr()).is_null();
            let tab = last.bounds.as_ref().and_then(|p| p.dock_tab).filter(|_| interactive && !captured);
            let native_dock = last.tab.place(hwnd, tab, changed || mode_changed || input_changed);
            let stats = !GetPropW(hwnd, wide(SHOW_STATS).unwrap().as_ptr()).is_null();
            let frame = if ended && visible {
                LAST_FRAME.lock().unwrap().as_ref()
                    .filter(|(host, window, _)| (*host, *window) == (hwnd as usize, child as usize))
                    .map(|(_, _, image)| image.clone())
            } else {
                if close_ended || !visible { LAST_FRAME.lock().unwrap().take(); }
                None
            };
            Ok(ViewerState { attached, ended, stopping, fullscreen, video: viewer_size(child), captured, stats, dock, native_dock, frame })
        }
    }
}

#[tauri::command]
pub fn projection_surface(
    window: WebviewWindow,
    surface: State<'_, Surface>,
    placement: Option<Placement>,
    close_ended: Option<bool>,
    fullscreen: Option<bool>,
) -> Result<ViewerState, String> {
    let url = window.url().map_err(|error| error.to_string())?;
    if window.label() != "conwu"
        || url.origin().ascii_serialization() != surface.origin
        || url.path() != "/"
    {
        return Err("非法 Projection 播放区来源".into());
    }
    let hwnd = window.hwnd().map_err(|error| error.to_string())?;
    surface.place(&window, hwnd.0 as HWND, placement, close_ended.unwrap_or(false), fullscreen)
}
