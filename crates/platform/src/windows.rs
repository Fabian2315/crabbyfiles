//! Windows backend: direct Win32 FFI (user32 / gdi32 / kernel32 / shell32).
//!
//! No external crates. Mirrors the X11 backend's contract:
//! - a window with a unified [`Event`] queue (mouse, wheel, keys, committed
//!   text, focus, resize, close, clipboard paste, file drops),
//! - `present` blits an ARGB8888 framebuffer (top-down DIB; in memory on
//!   little-endian Windows that is BGRA, exactly the 32bpp `BI_RGB` layout),
//! - the last presented frame is kept so `WM_PAINT` can repaint without
//!   involving the app.
//!
//! HiDPI: the process opts into Per-Monitor-V2 DPI awareness
//! (`SetProcessDpiAwarenessContext`, loaded dynamically so older
//! Windows still starts), the window is sized in device pixels,
//! `WM_DPICHANGED` adopts the suggested rect and reports the new
//! scale, and all events are converted to logical pixels.
//!
//! IME: IMM32 composition (`WM_IME_COMPOSITION` with
//! `GCS_COMPSTR`/`GCS_RESULTSTR`/cursor/attributes, candidate list
//! via `ImmGetCandidateListW`). The system composition window is
//! hidden (`WM_IME_SETCONTEXT`) because the app draws the preedit
//! underlined in the field and renders candidates itself; the
//! composition/candidate windows are positioned at the field via
//! `ImmSetCompositionWindow`/`ImmSetCandidateWindow`. Modern TSF
//! text services reach non-TSF apps through the CUAS bridge as
//! these same IMM messages. Dead keys arrive as `WM_DEADCHAR` and
//! show as accent preedit until `WM_CHAR` commits the composed
//! character.
//!
//! Drag-out is OLE: `OleInitialize` on the window thread at
//! creation, then a modal `DoDragDrop` with the `IDropSource` /
//! `IDataObject` from [`super::windows_drag`] (copy only,
//! `CF_HDROP` + `FileGroupDescriptorW`/`FileContents`). Drag-in
//! stays `DragAcceptFiles`/`WM_DROPFILES`.
//!
//! Window state lives in a heap box whose pointer travels through
//! `CREATESTRUCTW.lpCreateParams` into `GWLP_USERDATA` on `WM_NCCREATE`, so
//! the window procedure can reach the event queue. The box is reclaimed in
//! `Drop` after `DestroyWindow`.

use crate::ime::{imm_target_clause, parse_candidate_list, utf16_to_byte, DeadKey};
use crate::windows_mouse::mouse_button_message;
use crate::{
    Composition, CursorShape, Event, GetObjectHandler, Key, Modifiers, PlatformError, Window,
    WindowConfig,
};
use foundation::ScaleFactor;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Win32 types
// ---------------------------------------------------------------------------

type HWND = *mut c_void;
type HINSTANCE = *mut c_void;
type HDC = *mut c_void;
type HCURSOR = *mut c_void;
type HICON = *mut c_void;
type HBRUSH = *mut c_void;
type HMENU = *mut c_void;
type HGLOBAL = *mut c_void;
type HDROP = *mut c_void;
type WPARAM = usize;
type LPARAM = isize;
type LRESULT = isize;
type UINT = u32;
type DWORD = u32;
type WORD = u16;
type LONG = i32;
type BOOL = i32;
type ATOM = u16;

const TRUE: BOOL = 1;
const FALSE: BOOL = 0;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: LONG,
    y: LONG,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: LONG,
    top: LONG,
    right: LONG,
    bottom: LONG,
}

type WndProc = unsafe extern "system" fn(HWND, UINT, WPARAM, LPARAM) -> LRESULT;

#[repr(C)]
struct WndClassExW {
    cb_size: UINT,
    style: UINT,
    lpfn_wnd_proc: Option<WndProc>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: HINSTANCE,
    h_icon: HICON,
    h_cursor: HCURSOR,
    hbr_background: HBRUSH,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: HICON,
}

#[repr(C)]
struct CreateStructW {
    lp_create_params: *mut c_void,
    h_instance: HINSTANCE,
    h_menu: HMENU,
    hwnd_parent: HWND,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: LONG,
    lpsz_name: *const u16,
    lpsz_class: *const u16,
    dw_ex_style: DWORD,
}

#[repr(C)]
#[derive(Default)]
struct Msg {
    hwnd: HWND,
    message: UINT,
    w_param: WPARAM,
    l_param: LPARAM,
    time: DWORD,
    pt: Point,
    l_private: DWORD,
}

#[repr(C)]
struct PaintStruct {
    hdc: HDC,
    f_erase: BOOL,
    rc_paint: Rect,
    f_restore: BOOL,
    f_inc_update: BOOL,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct BitmapInfoHeader {
    bi_size: DWORD,
    bi_width: LONG,
    bi_height: LONG,
    bi_planes: WORD,
    bi_bit_count: WORD,
    bi_compression: DWORD,
    bi_size_image: DWORD,
    bi_x_pels_per_meter: LONG,
    bi_y_pels_per_meter: LONG,
    bi_clr_used: DWORD,
    bi_clr_important: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RgbQuad {
    blue: u8,
    green: u8,
    red: u8,
    reserved: u8,
}

#[repr(C)]
struct BitmapInfo {
    header: BitmapInfoHeader,
    colors: [RgbQuad; 1],
}

// Messages
const WM_DESTROY: UINT = 0x0002;
const WM_SIZE: UINT = 0x0005;
const WM_SETFOCUS: UINT = 0x0007;
const WM_KILLFOCUS: UINT = 0x0008;
const WM_PAINT: UINT = 0x000F;
const WM_CLOSE: UINT = 0x0010;
const WM_QUIT: UINT = 0x0012;
const WM_ERASEBKGND: UINT = 0x0014;
const WM_SETCURSOR: UINT = 0x0020;
const WM_NCCREATE: UINT = 0x0081;
const WM_NCDESTROY: UINT = 0x0082;
const WM_KEYDOWN: UINT = 0x0100;
const WM_KEYUP: UINT = 0x0101;
const WM_CHAR: UINT = 0x0102;
const WM_SYSKEYDOWN: UINT = 0x0104;
const WM_SYSKEYUP: UINT = 0x0105;
const WM_MOUSEMOVE: UINT = 0x0200;
// WM_*BUTTONDOWN/UP/DBLCLK constants live in `windows_mouse`,
// next to the pure decoder the window procedure dispatches
// through (compiled and tested on every OS).
const WM_MOUSEWHEEL: UINT = 0x020A;
const WM_MOUSEHWHEEL: UINT = 0x020E;
const WM_DROPFILES: UINT = 0x0233;
const WM_GETOBJECT: UINT = 0x003D;
const WM_DPICHANGED: UINT = 0x02E0;
const WM_DEADCHAR: UINT = 0x0103;
const WM_IME_SETCONTEXT: UINT = 0x0281;
const WM_IME_NOTIFY: UINT = 0x0282;
const WM_IME_CHAR: UINT = 0x0286;
const WM_IME_STARTCOMPOSITION: UINT = 0x010D;
const WM_IME_ENDCOMPOSITION: UINT = 0x010E;
const WM_IME_COMPOSITION: UINT = 0x010F;
// IMM composition-string flags (GCS_*).
const GCS_COMPSTR: isize = 0x0008;
const GCS_COMPATTR: isize = 0x0010;
const GCS_CURSORPOS: isize = 0x0080;
const GCS_RESULTSTR: isize = 0x0800;
// WM_IME_NOTIFY codes.
const IMN_CLOSECANDIDATE: usize = 0x0004;
const IMN_OPENCANDIDATE: usize = 0x0005;
const IMN_CHANGECANDIDATE: usize = 0x0003;
// WM_IME_SETCONTEXT show-UI flags we clear (we draw our own).
const ISC_SHOWUICOMPOSITIONWINDOW: isize = 0x8000_0000u32 as i32 as isize;
const ISC_SHOWUIALLCANDIDATEWINDOW: isize = 0x0000_000F;
const VK_PROCESSKEY: usize = 0xE5;

// Styles / flags
const CS_VREDRAW: UINT = 0x0001;
const CS_HREDRAW: UINT = 0x0002;
const CS_DBLCLKS: UINT = 0x0008;
const WS_OVERLAPPEDWINDOW: DWORD = 0x00CF_0000;
const WS_VISIBLE: DWORD = 0x1000_0000;
const CW_USEDEFAULT: i32 = i32::MIN;
const SW_SHOW: i32 = 5;
const SW_RESTORE: i32 = 9;
const GWLP_USERDATA: i32 = -21;
const PM_REMOVE: UINT = 0x0001;
const QS_ALLINPUT: DWORD = 0x04FF;
const WAIT_TIMEOUT: DWORD = 0x0000_0102;
const HTCLIENT: usize = 1;
const MK_SHIFT: usize = 0x0004;
const MK_CONTROL: usize = 0x0008;
const DIB_RGB_COLORS: UINT = 0;
const SRCCOPY: DWORD = 0x00CC_0020;
const HALFTONE: i32 = 4;
const CF_UNICODETEXT: UINT = 13;
const CF_DIB: UINT = 8;
const CF_HDROP: UINT = 15;
const GMEM_MOVEABLE: UINT = 0x0002;
const ERROR_CLASS_ALREADY_EXISTS: DWORD = 1410;

// Virtual keys
const VK_BACK: usize = 0x08;
const VK_TAB: usize = 0x09;
const VK_RETURN: usize = 0x0D;
const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: i32 = 0x11;
const VK_MENU: i32 = 0x12;
const VK_ESCAPE: usize = 0x1B;
const VK_SPACE: usize = 0x20;
const VK_PRIOR: usize = 0x21;
const VK_NEXT: usize = 0x22;
const VK_END: usize = 0x23;
const VK_HOME: usize = 0x24;
const VK_LEFT: usize = 0x25;
const VK_UP: usize = 0x26;
const VK_RIGHT: usize = 0x27;
const VK_DOWN: usize = 0x28;
const VK_DELETE: usize = 0x2E;
const VK_LWIN: i32 = 0x5B;
const VK_RWIN: i32 = 0x5C;
const VK_LSHIFT: usize = 0xA0;
const VK_RSHIFT: usize = 0xA1;
const VK_LCONTROL: usize = 0xA2;
const VK_RCONTROL: usize = 0xA3;
const VK_LMENU: usize = 0xA4;
const VK_RMENU: usize = 0xA5;

// System cursor resource ids (MAKEINTRESOURCE)
const IDC_ARROW: usize = 32512;
const IDC_IBEAM: usize = 32513;
const IDC_WAIT: usize = 32514;
const IDC_CROSS: usize = 32515;
const IDC_SIZENWSE: usize = 32642;
const IDC_SIZEWE: usize = 32644;
const IDC_SIZENS: usize = 32645;
const IDC_SIZEALL: usize = 32646;
const IDC_NO: usize = 32648;
const IDC_HAND: usize = 32649;

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExW(wnd_class: *const WndClassExW) -> ATOM;
    fn CreateWindowExW(
        ex_style: DWORD,
        class_name: *const u16,
        window_name: *const u16,
        style: DWORD,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: HWND,
        menu: HMENU,
        instance: HINSTANCE,
        param: *mut c_void,
    ) -> HWND;
    fn DefWindowProcW(hwnd: HWND, msg: UINT, w_param: WPARAM, l_param: LPARAM) -> LRESULT;
    fn DestroyWindow(hwnd: HWND) -> BOOL;
    fn ShowWindow(hwnd: HWND, cmd_show: i32) -> BOOL;
    fn UpdateWindow(hwnd: HWND) -> BOOL;
    fn IsIconic(hwnd: HWND) -> BOOL;
    fn BringWindowToTop(hwnd: HWND) -> BOOL;
    fn SetForegroundWindow(hwnd: HWND) -> BOOL;
    fn SetWindowTextW(hwnd: HWND, text: *const u16) -> BOOL;
    fn GetClientRect(hwnd: HWND, rect: *mut Rect) -> BOOL;
    fn AdjustWindowRectEx(rect: *mut Rect, style: DWORD, menu: BOOL, ex_style: DWORD) -> BOOL;
    fn PeekMessageW(msg: *mut Msg, hwnd: HWND, min: UINT, max: UINT, remove: UINT) -> BOOL;
    fn TranslateMessage(msg: *const Msg) -> BOOL;
    fn DispatchMessageW(msg: *const Msg) -> LRESULT;
    fn MsgWaitForMultipleObjects(
        count: DWORD,
        handles: *const c_void,
        wait_all: BOOL,
        milliseconds: DWORD,
        wake_mask: DWORD,
    ) -> DWORD;
    fn BeginPaint(hwnd: HWND, paint: *mut PaintStruct) -> HDC;
    fn EndPaint(hwnd: HWND, paint: *const PaintStruct) -> BOOL;
    fn GetDC(hwnd: HWND) -> HDC;
    fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
    fn LoadCursorW(instance: HINSTANCE, cursor_name: *const u16) -> HCURSOR;
    fn SetCursor(cursor: HCURSOR) -> HCURSOR;
    fn SetWindowLongPtrW(hwnd: HWND, index: i32, new_long: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: HWND, index: i32) -> isize;
    fn GetKeyState(vk: i32) -> i16;
    fn ScreenToClient(hwnd: HWND, point: *mut Point) -> BOOL;
    fn SetCapture(hwnd: HWND) -> HWND;
    fn ReleaseCapture() -> BOOL;
    fn OpenClipboard(hwnd: HWND) -> BOOL;
    fn CloseClipboard() -> BOOL;
    fn EmptyClipboard() -> BOOL;
    fn SetClipboardData(format: UINT, mem: HGLOBAL) -> HGLOBAL;
    fn GetClipboardData(format: UINT) -> HGLOBAL;
    fn IsClipboardFormatAvailable(format: UINT) -> BOOL;
    fn SetWindowPos(
        hwnd: HWND,
        insert_after: HWND,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: UINT,
    ) -> BOOL;
    fn SetProcessDPIAware() -> BOOL;
    fn RegisterClipboardFormatW(name: *const u16) -> UINT;
    fn GetAsyncKeyState(vk: i32) -> i16;
}

#[link(name = "ole32")]
extern "system" {
    fn OleInitialize(reserved: *mut c_void) -> i32;
    fn OleUninitialize();
    fn DoDragDrop(
        data_object: *mut c_void,
        drop_source: *mut c_void,
        allowed_effects: DWORD,
        effect: *mut DWORD,
    ) -> i32;
}

const VK_LBUTTON: i32 = 0x01;

#[link(name = "gdi32")]
extern "system" {
    fn SetDIBitsToDevice(
        hdc: HDC,
        x_dest: i32,
        y_dest: i32,
        width: DWORD,
        height: DWORD,
        x_src: i32,
        y_src: i32,
        start_scan: UINT,
        scan_lines: UINT,
        bits: *const c_void,
        bmi: *const BitmapInfo,
        color_use: UINT,
    ) -> i32;
    fn StretchDIBits(
        hdc: HDC,
        x_dest: i32,
        y_dest: i32,
        dest_width: i32,
        dest_height: i32,
        x_src: i32,
        y_src: i32,
        src_width: i32,
        src_height: i32,
        bits: *const c_void,
        bmi: *const BitmapInfo,
        color_use: UINT,
        rop: DWORD,
    ) -> i32;
    fn SetStretchBltMode(hdc: HDC, mode: i32) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(module_name: *const u16) -> HINSTANCE;
    fn GetLastError() -> DWORD;
    fn GlobalAlloc(flags: UINT, bytes: usize) -> HGLOBAL;
    fn GlobalLock(mem: HGLOBAL) -> *mut c_void;
    fn GlobalUnlock(mem: HGLOBAL) -> BOOL;
    fn GlobalFree(mem: HGLOBAL) -> HGLOBAL;
    fn GlobalSize(mem: HGLOBAL) -> usize;
    fn LoadLibraryW(name: *const u16) -> HINSTANCE;
    fn GetProcAddress(module: HINSTANCE, name: *const u8) -> *mut c_void;
}

type Himc = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CompositionForm {
    style: DWORD,
    current_pos: Point,
    area: Rect,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CandidateForm {
    index: DWORD,
    style: DWORD,
    current_pos: Point,
    area: Rect,
}

const CFS_POINT: DWORD = 0x0002;
const CFS_CANDIDATEPOS: DWORD = 0x0040;
const SWP_NOZORDER: UINT = 0x0004;
const SWP_NOACTIVATE: UINT = 0x0010;

#[link(name = "imm32")]
extern "system" {
    fn ImmGetContext(hwnd: HWND) -> Himc;
    fn ImmReleaseContext(hwnd: HWND, himc: Himc) -> BOOL;
    fn ImmGetCompositionStringW(himc: Himc, index: DWORD, buf: *mut c_void, len: DWORD) -> i32;
    fn ImmGetCandidateListW(himc: Himc, index: DWORD, list: *mut c_void, len: DWORD) -> DWORD;
    fn ImmSetCompositionWindow(himc: Himc, form: *const CompositionForm) -> BOOL;
    fn ImmSetCandidateWindow(himc: Himc, form: *const CandidateForm) -> BOOL;
    fn ImmNotifyIME(himc: Himc, action: DWORD, index: DWORD, value: DWORD) -> BOOL;
}

const NI_COMPOSITIONSTR: DWORD = 0x0015;
const CPS_CANCEL: DWORD = 0x0004;

#[link(name = "shell32")]
extern "system" {
    fn DragAcceptFiles(hwnd: HWND, accept: BOOL);
    fn DragQueryFileW(drop: HDROP, index: UINT, file: *mut u16, chars: UINT) -> UINT;
    fn DragQueryPoint(drop: HDROP, point: *mut Point) -> BOOL;
    fn DragFinish(drop: HDROP);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Dynamically-loaded DPI functions (Windows 10 1607+ for
/// per-monitor-v2; absent on older systems, where we fall back to
/// system-DPI awareness). Loading dynamically keeps the exe
/// starting on old Windows instead of failing to import.
struct DpiFns {
    set_context: Option<unsafe extern "system" fn(isize) -> BOOL>,
    /// `SetThreadDpiAwarenessContext` returns the previous context
    /// (null on failure), unlike the process variant's BOOL.
    set_thread_context: Option<unsafe extern "system" fn(isize) -> isize>,
    get_thread_context: Option<unsafe extern "system" fn() -> isize>,
    contexts_equal: Option<unsafe extern "system" fn(isize, isize) -> BOOL>,
    get_dpi_for_window: Option<unsafe extern "system" fn(HWND) -> UINT>,
    get_dpi_for_system: Option<unsafe extern "system" fn() -> UINT>,
    adjust_rect_for_dpi:
        Option<unsafe extern "system" fn(*mut Rect, DWORD, BOOL, DWORD, UINT) -> BOOL>,
}

fn dpi_fns() -> &'static DpiFns {
    static FNS: std::sync::OnceLock<DpiFns> = std::sync::OnceLock::new();
    FNS.get_or_init(|| unsafe {
        let user32 = LoadLibraryW(wide("user32.dll").as_ptr());
        let proc = |name: &str| -> *mut c_void {
            if user32.is_null() {
                return ptr::null_mut();
            }
            let c = std::ffi::CString::new(name).unwrap();
            GetProcAddress(user32, c.as_ptr() as *const u8)
        };
        let set_context = proc("SetProcessDpiAwarenessContext");
        let set_thread_context = proc("SetThreadDpiAwarenessContext");
        let get_thread_context = proc("GetThreadDpiAwarenessContext");
        let contexts_equal = proc("AreDpiAwarenessContextsEqual");
        let get_window = proc("GetDpiForWindow");
        let get_system = proc("GetDpiForSystem");
        let adjust = proc("AdjustWindowRectExForDpi");
        DpiFns {
            set_context: if set_context.is_null() {
                None
            } else {
                Some(std::mem::transmute(set_context))
            },
            set_thread_context: if set_thread_context.is_null() {
                None
            } else {
                Some(std::mem::transmute(set_thread_context))
            },
            get_thread_context: if get_thread_context.is_null() {
                None
            } else {
                Some(std::mem::transmute(get_thread_context))
            },
            contexts_equal: if contexts_equal.is_null() {
                None
            } else {
                Some(std::mem::transmute(contexts_equal))
            },
            get_dpi_for_window: if get_window.is_null() {
                None
            } else {
                Some(std::mem::transmute(get_window))
            },
            get_dpi_for_system: if get_system.is_null() {
                None
            } else {
                Some(std::mem::transmute(get_system))
            },
            adjust_rect_for_dpi: if adjust.is_null() {
                None
            } else {
                Some(std::mem::transmute(adjust))
            },
        }
    })
}

/// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2.
const DPI_CONTEXT_PER_MONITOR_V2: isize = -4;

/// Whether this thread's DPI awareness context is already
/// Per-Monitor-V2 (e.g. set by an application manifest, or by an
/// earlier call). `None` when the verification APIs are absent
/// (pre-Windows-10-1607).
fn thread_is_per_monitor_v2() -> Option<bool> {
    let fns = dpi_fns();
    match (fns.get_thread_context, fns.contexts_equal) {
        (Some(get), Some(equal)) => {
            Some(unsafe { equal(get(), DPI_CONTEXT_PER_MONITOR_V2) != FALSE })
        }
        _ => None,
    }
}

/// Opt into Per-Monitor-V2 DPI awareness. Call as the very first
/// thing in `main`, before creating any window (or doing anything
/// that might create one): the process context can only be set
/// once, before the first window, and setting it late (e.g. only
/// inside `WinWindow::new`, after other startup work) risks the
/// process being locked into unaware/system awareness and Windows
/// bitmap-scaling the window. Idempotent; `WinWindow::new` calls
/// it again as a safety net. Falls back to system-DPI awareness
/// on old Windows. Failures are logged to stderr.
pub fn enable_dpi_awareness() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        // Already Per-Monitor-V2 (manifest): setting the process
        // context again would fail with ERROR_ACCESS_DENIED, which
        // is not an error worth logging.
        if thread_is_per_monitor_v2() == Some(true) {
            return;
        }
        let fns = dpi_fns();
        let mut process_ok = false;
        if let Some(set_context) = fns.set_context {
            if set_context(DPI_CONTEXT_PER_MONITOR_V2) != FALSE {
                process_ok = true;
            } else {
                eprintln!(
                    "crabbyfiles: SetProcessDpiAwarenessContext(Per-Monitor-V2) \
                     failed (error {}); trying thread context",
                    GetLastError()
                );
            }
        }
        // Also set the thread context explicitly: this is the
        // thread that creates the window, and the thread context
        // is what determines the window's DPI behavior even if the
        // process-level call was rejected.
        if let Some(set_thread_context) = fns.set_thread_context {
            if set_thread_context(DPI_CONTEXT_PER_MONITOR_V2) == 0 {
                eprintln!(
                    "crabbyfiles: SetThreadDpiAwarenessContext(Per-Monitor-V2) \
                     failed (error {})",
                    GetLastError()
                );
            }
        }
        match thread_is_per_monitor_v2() {
            Some(true) => {}
            Some(false) => {
                eprintln!(
                    "crabbyfiles: DPI awareness is not Per-Monitor-V2; \
                     Windows may bitmap-scale the window"
                );
                if !process_ok && SetProcessDPIAware() == FALSE {
                    eprintln!(
                        "crabbyfiles: SetProcessDPIAware fallback also failed (error {})",
                        GetLastError()
                    );
                }
            }
            // Verification APIs absent: pre-1607 Windows. Best
            // effort is system-DPI awareness.
            None => {
                if !process_ok && SetProcessDPIAware() == FALSE {
                    eprintln!(
                        "crabbyfiles: SetProcessDPIAware failed (error {})",
                        GetLastError()
                    );
                }
            }
        }
    });
}

fn system_dpi() -> u32 {
    unsafe {
        match dpi_fns().get_dpi_for_system {
            Some(get) => {
                let dpi = get();
                if dpi == 0 {
                    96
                } else {
                    dpi
                }
            }
            None => 96,
        }
    }
}

fn window_dpi(hwnd: HWND) -> u32 {
    unsafe {
        match dpi_fns().get_dpi_for_window {
            Some(get) => {
                let dpi = get(hwnd);
                if dpi == 0 {
                    system_dpi()
                } else {
                    dpi
                }
            }
            None => system_dpi(),
        }
    }
}

fn lo_word(v: isize) -> i32 {
    (v & 0xFFFF) as i16 as i32
}
fn hi_word(v: isize) -> i32 {
    ((v >> 16) & 0xFFFF) as i16 as i32
}

fn key_down(vk: i32) -> bool {
    // High bit of GetKeyState = key currently down.
    unsafe { GetKeyState(vk) < 0 }
}

fn current_modifiers() -> Modifiers {
    Modifiers {
        shift: key_down(VK_SHIFT),
        ctrl: key_down(VK_CONTROL),
        alt: key_down(VK_MENU),
        meta: key_down(VK_LWIN) || key_down(VK_RWIN),
    }
}

/// Modifiers from `GetKeyState` merged with the modifier state
/// tracked from `WM_KEYDOWN`/`WM_KEYUP` in the window procedure.
/// The tracked half matters for synthetic input: a posted
/// `WM_KEYDOWN` (automation, `PostMessage`) does not update the
/// key state `GetKeyState` reads, so Ctrl+T posted that way would
/// otherwise arrive with no ctrl modifier and never match a
/// shortcut.
fn modifiers(state: &WindowState) -> Modifiers {
    let mut m = current_modifiers();
    m.shift |= state.shift_down;
    m.ctrl |= state.ctrl_down;
    m.alt |= state.alt_down;
    m
}

fn modifiers_from_mouse_wparam(state: &WindowState, w_param: WPARAM) -> Modifiers {
    let mut m = modifiers(state);
    m.shift |= w_param & MK_SHIFT != 0;
    m.ctrl |= w_param & MK_CONTROL != 0;
    m
}

fn key_from_vk(vk: usize) -> Key {
    match vk {
        VK_RETURN => Key::Enter,
        VK_ESCAPE => Key::Escape,
        VK_BACK => Key::Backspace,
        VK_DELETE => Key::Delete,
        VK_TAB => Key::Tab,
        VK_SPACE => Key::Space,
        VK_LEFT => Key::Left,
        VK_RIGHT => Key::Right,
        VK_UP => Key::Up,
        VK_DOWN => Key::Down,
        VK_HOME => Key::Home,
        VK_END => Key::End,
        VK_PRIOR => Key::PageUp,
        VK_NEXT => Key::PageDown,
        // F1..F24
        0x70..=0x87 => Key::F((vk - 0x70 + 1) as u8),
        // Letters: report lowercase; case/shift arrives via modifiers and
        // the committed character via WM_CHAR -> Event::Text.
        0x41..=0x5A => Key::Char((vk as u8 - b'A' + b'a') as char),
        0x30..=0x39 => Key::Char(vk as u8 as char),
        // Numpad digits
        0x60..=0x69 => Key::Char((vk as u8 - 0x60 + b'0') as char),
        other => Key::Unknown(other as u32),
    }
}

fn cursor_resource(shape: CursorShape) -> usize {
    match shape {
        CursorShape::Default => IDC_ARROW,
        CursorShape::Pointer => IDC_HAND,
        CursorShape::Text => IDC_IBEAM,
        CursorShape::Move => IDC_SIZEALL,
        CursorShape::ResizeHorizontal => IDC_SIZEWE,
        CursorShape::ResizeVertical => IDC_SIZENS,
        CursorShape::ResizeDiagonal => IDC_SIZENWSE,
        CursorShape::NotAllowed => IDC_NO,
        CursorShape::Wait => IDC_WAIT,
        CursorShape::Crosshair => IDC_CROSS,
    }
}

unsafe fn apply_cursor(shape: CursorShape) {
    let cursor = LoadCursorW(ptr::null_mut(), cursor_resource(shape) as *const u16);
    if !cursor.is_null() {
        SetCursor(cursor);
    }
}

/// Blit an ARGB8888 frame into `hdc`, stretching to the client size when the
/// frame and client sizes differ (e.g. mid-resize).
unsafe fn blit(hdc: HDC, frame: &[u32], width: u32, height: u32, client_w: u32, client_h: u32) {
    if width == 0 || height == 0 || frame.len() < (width as usize) * (height as usize) {
        return;
    }
    let bmi = BitmapInfo {
        header: BitmapInfoHeader {
            bi_size: std::mem::size_of::<BitmapInfoHeader>() as DWORD,
            bi_width: width as LONG,
            bi_height: -(height as LONG), // top-down
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0, // BI_RGB
            ..Default::default()
        },
        colors: [RgbQuad::default()],
    };
    let bits = frame.as_ptr() as *const c_void;
    if width == client_w && height == client_h {
        SetDIBitsToDevice(
            hdc,
            0,
            0,
            width,
            height,
            0,
            0,
            0,
            height,
            bits,
            &bmi,
            DIB_RGB_COLORS,
        );
    } else if client_w > 0 && client_h > 0 {
        SetStretchBltMode(hdc, HALFTONE);
        StretchDIBits(
            hdc,
            0,
            0,
            client_w as i32,
            client_h as i32,
            0,
            0,
            width as i32,
            height as i32,
            bits,
            &bmi,
            DIB_RGB_COLORS,
            SRCCOPY,
        );
    }
}

// ---------------------------------------------------------------------------
// Window state + procedure
// ---------------------------------------------------------------------------

struct WindowState {
    queue: VecDeque<Event>,
    /// Logical size (layout units).
    width: u32,
    height: u32,
    /// Device-pixel client size.
    phys_width: u32,
    phys_height: u32,
    scale: ScaleFactor,
    /// IME composition in progress (preedit shown by the app).
    composing: bool,
    text_input_rect: Option<(f32, f32, f32, f32)>,
    cursor: CursorShape,
    /// Last presented frame, repainted on WM_PAINT.
    frame: Vec<u32>,
    frame_width: u32,
    frame_height: u32,
    /// Pending high surrogate from WM_CHAR (UTF-16 code units).
    pending_surrogate: Option<u16>,
    /// Modifier keys tracked from WM_KEYDOWN/WM_KEYUP. Posted
    /// (synthetic) key messages don't update the state
    /// `GetKeyState` reads, so without this a posted Ctrl+T looks
    /// like a plain "t". Merged into every event's modifiers;
    /// cleared on focus loss so a key released while another
    /// window had focus can't stick.
    ctrl_down: bool,
    shift_down: bool,
    alt_down: bool,
    /// WM_GETOBJECT handler (UIA root provider), registered by
    /// the app; `None` leaves the message to DefWindowProcW.
    get_object_handler: Option<GetObjectHandler>,
}

impl WindowState {
    fn new(width: u32, height: u32) -> Self {
        Self {
            queue: VecDeque::new(),
            width,
            height,
            phys_width: width,
            phys_height: height,
            scale: ScaleFactor::ONE,
            composing: false,
            text_input_rect: None,
            cursor: CursorShape::Default,
            frame: Vec::new(),
            frame_width: 0,
            frame_height: 0,
            pending_surrogate: None,
            ctrl_down: false,
            shift_down: false,
            alt_down: false,
            get_object_handler: None,
        }
    }
}

impl WindowState {
    fn logical(&self, x: i32, y: i32) -> (i32, i32) {
        self.scale.point_to_logical_i32(x, y)
    }
}

/// Read an IMM composition string (UTF-16) for `index` (GCS_*).
unsafe fn imm_composition_string(himc: Himc, index: DWORD) -> Option<String> {
    let bytes = ImmGetCompositionStringW(himc, index, ptr::null_mut(), 0);
    if bytes <= 0 || bytes as usize > crate::ime::MAX_COMMIT_BYTES * 2 {
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
    let written =
        ImmGetCompositionStringW(himc, index, buf.as_mut_ptr() as *mut c_void, bytes as DWORD);
    if written <= 0 {
        return None;
    }
    if written as usize > bytes as usize {
        return None;
    }
    buf.truncate((written as usize) / 2);
    Some(String::from_utf16_lossy(&buf))
}

/// Read the current candidate list, if any.
unsafe fn imm_candidates(himc: Himc) -> Option<crate::Candidates> {
    let bytes = ImmGetCandidateListW(himc, 0, ptr::null_mut(), 0);
    if bytes == 0 || bytes as usize > 4 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; bytes as usize];
    let written = ImmGetCandidateListW(himc, 0, buf.as_mut_ptr() as *mut c_void, bytes);
    if written == 0 || written > bytes {
        return None;
    }
    buf.truncate(written as usize);
    parse_candidate_list(&buf)
}

/// Position the IME composition/candidate windows at the focused
/// field (device pixels), so the candidate popup appears under it.
unsafe fn imm_position(hwnd: HWND, state: &WindowState) {
    let Some((x, y, w, h)) = state.text_input_rect else {
        return;
    };
    let himc = ImmGetContext(hwnd);
    if himc.is_null() {
        return;
    }
    let k = state.scale.get();
    let pos = Point {
        x: (x * k) as i32,
        y: ((y + h) * k) as i32,
    };
    let area = Rect {
        left: (x * k) as i32,
        top: (y * k) as i32,
        right: ((x + w) * k) as i32,
        bottom: ((y + h) * k) as i32,
    };
    let comp = CompositionForm {
        style: CFS_POINT,
        current_pos: pos,
        area,
    };
    ImmSetCompositionWindow(himc, &comp);
    let cand = CandidateForm {
        index: 0,
        style: CFS_CANDIDATEPOS,
        current_pos: pos,
        area,
    };
    ImmSetCandidateWindow(himc, &cand);
    ImmReleaseContext(hwnd, himc);
}

unsafe fn state_from_hwnd(hwnd: HWND) -> Option<&'static mut WindowState> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowState;
    if ptr.is_null() {
        None
    } else {
        Some(&mut *ptr)
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: UINT,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let create = &*(l_param as *const CreateStructW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lp_create_params as isize);
        // Must still run the default procedure: it is what copies
        // the window title out of CREATESTRUCTW (and does the rest
        // of non-client setup). Returning TRUE directly left the
        // title bar blank.
        return DefWindowProcW(hwnd, msg, w_param, l_param);
    }
    let Some(state) = state_from_hwnd(hwnd) else {
        return DefWindowProcW(hwnd, msg, w_param, l_param);
    };
    match msg {
        WM_GETOBJECT => {
            // UI Automation asks for the root provider here
            // (l_param == UiaRootObjectId); other object ids
            // (MSAA) fall through to the default procedure.
            match &state.get_object_handler {
                Some(handler) => match handler(hwnd as isize, w_param, l_param) {
                    Some(result) => result,
                    None => DefWindowProcW(hwnd, msg, w_param, l_param),
                },
                None => DefWindowProcW(hwnd, msg, w_param, l_param),
            }
        }
        WM_SIZE => {
            let (pw, ph) = (
                lo_word(l_param).max(0) as u32,
                hi_word(l_param).max(0) as u32,
            );
            if pw > 0 && ph > 0 {
                state.phys_width = pw;
                state.phys_height = ph;
                let (w, h) = state.scale.logical_size(pw, ph);
                if (w, h) != (state.width, state.height) {
                    state.width = w;
                    state.height = h;
                    crate::push_bounded(
                        &mut state.queue,
                        Event::Resize {
                            width: w,
                            height: h,
                        },
                    );
                }
            }
            0
        }
        WM_DPICHANGED => {
            // Moved to a monitor with a different scale (or the
            // scale setting changed): adopt the suggested window
            // rect, report the new scale. WM_SIZE follows with the
            // new device size.
            let dpi = lo_word(w_param as isize).max(0) as u32;
            if dpi > 0 {
                let scale = ScaleFactor::from_dpi(dpi as f32);
                if (scale.get() - state.scale.get()).abs() > 0.001 {
                    state.scale = scale;
                    crate::push_bounded(
                        &mut state.queue,
                        Event::ScaleChanged { scale: scale.get() },
                    );
                }
            }
            if l_param != 0 {
                let suggested = &*(l_param as *const Rect);
                SetWindowPos(
                    hwnd,
                    ptr::null_mut(),
                    suggested.left,
                    suggested.top,
                    suggested.right.saturating_sub(suggested.left),
                    suggested.bottom.saturating_sub(suggested.top),
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            0
        }
        WM_PAINT => {
            let mut paint = PaintStruct {
                hdc: ptr::null_mut(),
                f_erase: FALSE,
                rc_paint: Rect::default(),
                f_restore: FALSE,
                f_inc_update: FALSE,
                rgb_reserved: [0; 32],
            };
            let hdc = BeginPaint(hwnd, &mut paint);
            if !hdc.is_null() {
                blit(
                    hdc,
                    &state.frame,
                    state.frame_width,
                    state.frame_height,
                    state.phys_width,
                    state.phys_height,
                );
                EndPaint(hwnd, &paint);
            }
            0
        }
        WM_ERASEBKGND => TRUE as LRESULT, // we paint every pixel; avoid flicker
        WM_CLOSE => {
            // Don't destroy: the app decides (unsaved work, confirm dialogs).
            crate::push_bounded(&mut state.queue, Event::Close);
            0
        }
        WM_DESTROY => 0,
        WM_NCDESTROY => {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DefWindowProcW(hwnd, msg, w_param, l_param)
        }
        WM_SETFOCUS => {
            crate::push_bounded(&mut state.queue, Event::Focus(true));
            0
        }
        WM_KILLFOCUS => {
            // A modifier released while another window has focus
            // never delivers its WM_KEYUP here; don't let the
            // tracked state stick.
            state.ctrl_down = false;
            state.shift_down = false;
            state.alt_down = false;
            crate::push_bounded(&mut state.queue, Event::Focus(false));
            0
        }
        WM_SETCURSOR => {
            if (l_param as usize & 0xFFFF) == HTCLIENT {
                apply_cursor(state.cursor);
                TRUE as LRESULT
            } else {
                DefWindowProcW(hwnd, msg, w_param, l_param)
            }
        }
        WM_MOUSEMOVE => {
            let (x, y) = state.logical(lo_word(l_param), hi_word(l_param));
            let modifiers = modifiers_from_mouse_wparam(state, w_param);
            crate::push_bounded(&mut state.queue, Event::MouseMove { x, y, modifiers });
            0
        }
        // Every mouse-button message, decoded by the pure
        // `windows_mouse` mapping. Crucially this includes
        // WM_*BUTTONDBLCLK: the class style has CS_DBLCLKS, so
        // Windows sends DBLCLK *instead of* the second DOWN of a
        // double-click. When DBLCLK fell through to DefWindowProc
        // the app saw press 1, then press 3 as its second down —
        // three clicks to open a folder. DBLCLK decodes to an
        // ordinary MouseDown, matching X11/Wayland/macOS, which
        // deliver every press.
        _ if mouse_button_message(msg, w_param).is_some() => {
            let (button, pressed) = mouse_button_message(msg, w_param).unwrap();
            if pressed {
                SetCapture(hwnd);
            } else {
                ReleaseCapture();
            }
            let (x, y) = state.logical(lo_word(l_param), hi_word(l_param));
            let modifiers = modifiers_from_mouse_wparam(state, w_param);
            crate::push_bounded(
                &mut state.queue,
                if pressed {
                    Event::MouseDown {
                        x,
                        y,
                        button,
                        modifiers,
                    }
                } else {
                    Event::MouseUp {
                        x,
                        y,
                        button,
                        modifiers,
                    }
                },
            );
            TRUE as LRESULT // required for XBUTTON messages
        }
        WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
            // Wheel coords are screen-relative; delta is in 120ths of a
            // notch, positive = wheel away from user / tilt right.
            let mut pt = Point {
                x: lo_word(l_param),
                y: hi_word(l_param),
            };
            ScreenToClient(hwnd, &mut pt);
            let notches = ((w_param >> 16) & 0xFFFF) as i16 as f32 / 120.0;
            let lines = notches * 3.0; // standard Windows lines-per-notch
            let (delta_x, delta_y) = if msg == WM_MOUSEWHEEL {
                (0.0, -lines) // Event: positive dy = scroll down
            } else {
                (lines, 0.0)
            };
            let (x, y) = state.logical(pt.x, pt.y);
            let modifiers = modifiers_from_mouse_wparam(state, w_param & 0xFFFF);
            crate::push_bounded(
                &mut state.queue,
                Event::Wheel {
                    x,
                    y,
                    delta_x,
                    delta_y,
                    modifiers,
                },
            );
            0
        }
        WM_KEYDOWN | WM_SYSKEYDOWN | WM_KEYUP | WM_SYSKEYUP => {
            if w_param == VK_PROCESSKEY {
                // The IME is processing this key; composition
                // messages carry the result. Don't fire shortcuts.
                return DefWindowProcW(hwnd, msg, w_param, l_param);
            }
            let pressed = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
            // Track modifiers from the messages themselves (before
            // computing this event's modifiers, so Ctrl's own
            // keydown reports ctrl and its keyup doesn't). Posted
            // key messages don't update GetKeyState, so this is
            // the only way a synthetic Ctrl+T carries ctrl.
            match w_param {
                v if v == VK_CONTROL as usize || v == VK_LCONTROL || v == VK_RCONTROL => {
                    state.ctrl_down = pressed;
                }
                v if v == VK_SHIFT as usize || v == VK_LSHIFT || v == VK_RSHIFT => {
                    state.shift_down = pressed;
                }
                v if v == VK_MENU as usize || v == VK_LMENU || v == VK_RMENU => {
                    state.alt_down = pressed;
                }
                _ => {}
            }
            // Let Alt+F4 etc. reach DefWindowProc so WM_CLOSE still fires,
            // but report the key first.
            let modifiers = modifiers(state);
            crate::push_bounded(
                &mut state.queue,
                Event::Key {
                    key: key_from_vk(w_param),
                    pressed,
                    modifiers,
                },
            );
            if msg == WM_SYSKEYDOWN || msg == WM_SYSKEYUP {
                DefWindowProcW(hwnd, msg, w_param, l_param)
            } else {
                0
            }
        }
        WM_CHAR => {
            // Ctrl+letter arrives as a control character
            // (Ctrl+A=0x01 .. Ctrl+Z=0x1A). For real input the
            // shortcut already fired from WM_KEYDOWN (GetKeyState
            // shows ctrl down, and/or the tracked state does), so
            // emitting here too would double-fire. But synthetic
            // input that posts only WM_CHAR (or whose posted
            // WM_KEYDOWNs carried no key state) never fired it:
            // when neither GetKeyState nor the tracked state shows
            // ctrl, this WM_CHAR is the only evidence of the
            // chord, so emit the shortcut from here. Backspace /
            // Tab / Enter (0x08/0x09/0x0D, also Ctrl+H/I/M) are
            // excluded: they are editing keys, handled via their
            // virtual keys, not letter shortcuts. Shift can't be
            // recovered from the control character itself
            // (Ctrl+Shift+F is also 0x06); it is taken from
            // GetKeyState/tracked state when available.
            if (0x01..=0x1A).contains(&w_param) && !matches!(w_param, 0x08 | 0x09 | 0x0D) {
                if !key_down(VK_CONTROL) && !state.ctrl_down {
                    let mut mods = modifiers(state);
                    mods.ctrl = true;
                    crate::push_bounded(
                        &mut state.queue,
                        Event::Key {
                            key: Key::Char((b'a' + (w_param as u8 - 1)) as char),
                            pressed: true,
                            modifiers: mods,
                        },
                    );
                }
                return 0;
            }
            // wParam is a UTF-16 code unit; assemble surrogate pairs.
            let unit = w_param as u16;
            let text = if (0xD800..0xDC00).contains(&unit) {
                state.pending_surrogate = Some(unit);
                None
            } else if let Some(high) = state.pending_surrogate.take() {
                char::decode_utf16([high, unit]).next().and_then(|r| r.ok())
            } else {
                char::from_u32(unit as u32)
            };
            if let Some(c) = text {
                if !c.is_control() {
                    if state.composing {
                        // Dead-key composition committed.
                        state.composing = false;
                        crate::push_bounded(&mut state.queue, Event::Preedit(None));
                    }
                    crate::push_bounded(&mut state.queue, Event::Text(c.to_string()));
                }
            }
            0
        }
        WM_DEADCHAR => {
            // Dead key: show the accent as preedit; the following
            // WM_CHAR carries the composed character.
            if let Some(c) = char::from_u32(w_param as u32) {
                if let Some(dead) = DeadKey::from_dead_char(c) {
                    state.composing = true;
                    crate::push_bounded(
                        &mut state.queue,
                        Event::Preedit(Some(Composition::new(
                            dead.accent().to_string(),
                            dead.accent().len_utf8(),
                        ))),
                    );
                }
            }
            0
        }
        WM_IME_SETCONTEXT => {
            // Hide the system composition + candidate windows: the
            // app draws preedit underlined in the field and renders
            // candidates itself.
            let l = l_param & !ISC_SHOWUICOMPOSITIONWINDOW & !ISC_SHOWUIALLCANDIDATEWINDOW;
            DefWindowProcW(hwnd, msg, w_param, l)
        }
        WM_IME_STARTCOMPOSITION => {
            state.composing = true;
            imm_position(hwnd, state);
            0
        }
        WM_IME_ENDCOMPOSITION => {
            state.composing = false;
            crate::push_bounded(&mut state.queue, Event::Preedit(None));
            crate::push_bounded(&mut state.queue, Event::Candidates(None));
            0
        }
        WM_IME_COMPOSITION => {
            let himc = ImmGetContext(hwnd);
            if !himc.is_null() {
                if l_param & GCS_RESULTSTR != 0 {
                    if let Some(text) = imm_composition_string(himc, GCS_RESULTSTR as DWORD) {
                        if !text.is_empty() {
                            crate::push_bounded(&mut state.queue, Event::Preedit(None));
                            crate::push_bounded(&mut state.queue, Event::Text(text));
                        }
                    }
                }
                if l_param & GCS_COMPSTR != 0 {
                    let comp =
                        imm_composition_string(himc, GCS_COMPSTR as DWORD).unwrap_or_default();
                    if comp.is_empty() {
                        crate::push_bounded(&mut state.queue, Event::Preedit(None));
                    } else {
                        // Cursor position is in UTF-16 code units.
                        let cursor_units = if l_param & GCS_CURSORPOS != 0 {
                            let pos = ImmGetCompositionStringW(
                                himc,
                                GCS_CURSORPOS as DWORD,
                                ptr::null_mut(),
                                0,
                            );
                            if pos < 0 {
                                comp.encode_utf16().count()
                            } else {
                                pos as usize
                            }
                        } else {
                            comp.encode_utf16().count()
                        };
                        let mut composition =
                            Composition::new(comp.clone(), utf16_to_byte(&comp, cursor_units));
                        if l_param & GCS_COMPATTR != 0 {
                            let attr_bytes = ImmGetCompositionStringW(
                                himc,
                                GCS_COMPATTR as DWORD,
                                ptr::null_mut(),
                                0,
                            );
                            if attr_bytes > 0
                                && attr_bytes as usize <= crate::ime::MAX_COMPOSITION_BYTES
                            {
                                let mut attrs = vec![0u8; attr_bytes as usize];
                                let written = ImmGetCompositionStringW(
                                    himc,
                                    GCS_COMPATTR as DWORD,
                                    attrs.as_mut_ptr() as *mut c_void,
                                    attr_bytes as DWORD,
                                );
                                if written > 0 && written <= attr_bytes {
                                    attrs.truncate(written as usize);
                                    composition.selection = imm_target_clause(&comp, &attrs);
                                }
                            }
                        }
                        crate::push_bounded(&mut state.queue, Event::Preedit(Some(composition)));
                    }
                }
                ImmReleaseContext(hwnd, himc);
            }
            // Handled: not calling DefWindowProcW prevents a
            // duplicate WM_IME_CHAR/WM_CHAR for the result string.
            0
        }
        WM_IME_CHAR => {
            // Committed character from an IME that bypassed
            // WM_IME_COMPOSITION handling.
            if let Some(c) = char::from_u32(w_param as u32) {
                if !c.is_control() {
                    crate::push_bounded(&mut state.queue, Event::Text(c.to_string()));
                }
            }
            0
        }
        WM_IME_NOTIFY => match w_param {
            IMN_OPENCANDIDATE | IMN_CHANGECANDIDATE => {
                let himc = ImmGetContext(hwnd);
                if !himc.is_null() {
                    imm_position(hwnd, state);
                    if let Some(candidates) = imm_candidates(himc) {
                        crate::push_bounded(&mut state.queue, Event::Candidates(Some(candidates)));
                    }
                    ImmReleaseContext(hwnd, himc);
                }
                0
            }
            IMN_CLOSECANDIDATE => {
                crate::push_bounded(&mut state.queue, Event::Candidates(None));
                0
            }
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        },
        WM_DROPFILES => {
            let drop = w_param as HDROP;
            let count = DragQueryFileW(drop, 0xFFFF_FFFF, ptr::null_mut(), 0)
                .min(crate::dnd::MAX_DROP_PATHS as UINT);
            let mut paths = Vec::new();
            for i in 0..count {
                let len = DragQueryFileW(drop, i, ptr::null_mut(), 0);
                if len == 0 || len as usize > 32768 {
                    continue;
                }
                let mut buf = vec![0u16; len as usize + 1];
                let copied = DragQueryFileW(drop, i, buf.as_mut_ptr(), buf.len() as UINT);
                if copied > 0 && (copied as usize) <= len as usize {
                    buf.truncate(copied as usize);
                    paths.push(std::path::PathBuf::from(String::from_utf16_lossy(&buf)));
                }
            }
            let mut pt = Point::default();
            DragQueryPoint(drop, &mut pt);
            DragFinish(drop);
            if !paths.is_empty() {
                let (x, y) = state.logical(pt.x, pt.y);
                crate::push_bounded(
                    &mut state.queue,
                    Event::DropFiles {
                        paths,
                        x,
                        y,
                        // WM_DROPFILES carries no negotiated
                        // action: the shell drop is a copy.
                        action: Some(crate::dnd::DropAction::Copy),
                        source_deletes: false,
                    },
                );
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, w_param, l_param),
    }
}

// ---------------------------------------------------------------------------
// WinWindow
// ---------------------------------------------------------------------------

pub struct WinWindow {
    hwnd: HWND,
    state: *mut WindowState,
    /// `OleInitialize` succeeded on this thread (S_OK/S_FALSE), so
    /// OLE drag-out can run; balanced by `OleUninitialize` in Drop.
    ole_ready: bool,
}

impl WinWindow {
    pub fn new(config: &WindowConfig) -> Result<Self, PlatformError> {
        enable_dpi_awareness();
        // OLE drag-and-drop needs an STA thread. S_FALSE (already
        // initialised) is fine; a failure such as
        // RPC_E_CHANGED_MODE (thread already MTA) leaves ole_ready
        // false and drag-out reports unsupported honestly instead
        // of failing inside DoDragDrop.
        let ole_hr = unsafe { OleInitialize(ptr::null_mut()) };
        let ole_ready = ole_hr >= 0;
        unsafe {
            let instance = GetModuleHandleW(ptr::null());
            let class_name = wide("CrabbyFilesWindow");
            let class = WndClassExW {
                cb_size: std::mem::size_of::<WndClassExW>() as UINT,
                // CS_DBLCLKS: second press of a double-click arrives
                // as WM_*BUTTONDBLCLK instead of WM_*BUTTONDOWN;
                // `windows_mouse::mouse_button_message` decodes both
                // to MouseDown so no press is lost.
                style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
                lpfn_wnd_proc: Some(wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: instance,
                h_icon: ptr::null_mut(),
                h_cursor: LoadCursorW(ptr::null_mut(), IDC_ARROW as *const u16),
                hbr_background: ptr::null_mut(),
                lpsz_menu_name: ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
                h_icon_sm: ptr::null_mut(),
            };
            if RegisterClassExW(&class) == 0 {
                let err = GetLastError();
                if err != ERROR_CLASS_ALREADY_EXISTS {
                    if ole_ready {
                        OleUninitialize();
                    }
                    return Err(PlatformError::NoDisplay(format!(
                        "RegisterClassExW failed (error {err})"
                    )));
                }
            }

            // Size the window so the *client* area matches the
            // config's logical size at the system DPI; the real
            // per-window DPI is read back after creation.
            let dpi = system_dpi();
            let scale = foundation::env_scale_override()
                .unwrap_or_else(|| ScaleFactor::from_dpi(dpi as f32));
            let (phys_w, phys_h) = scale.physical_size(config.width, config.height);
            let mut rect = Rect {
                left: 0,
                top: 0,
                right: phys_w as LONG,
                bottom: phys_h as LONG,
            };
            match dpi_fns().adjust_rect_for_dpi {
                Some(adjust) => {
                    adjust(&mut rect, WS_OVERLAPPEDWINDOW, FALSE, 0, dpi);
                }
                None => {
                    AdjustWindowRectEx(&mut rect, WS_OVERLAPPEDWINDOW, FALSE, 0);
                }
            }

            let mut initial = WindowState::new(config.width, config.height);
            initial.scale = scale;
            initial.phys_width = phys_w;
            initial.phys_height = phys_h;
            let state = Box::into_raw(Box::new(initial));
            let title = wide(&config.title);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                rect.right - rect.left,
                rect.bottom - rect.top,
                ptr::null_mut(),
                ptr::null_mut(),
                instance,
                state as *mut c_void,
            );
            if hwnd.is_null() {
                let err = GetLastError();
                drop(Box::from_raw(state));
                if ole_ready {
                    OleUninitialize();
                }
                return Err(PlatformError::NoDisplay(format!(
                    "CreateWindowExW failed (error {err})"
                )));
            }
            // Belt and braces: WM_NCCREATE now defers to
            // DefWindowProcW, which sets the title from
            // CREATESTRUCTW, but set it explicitly too so the
            // title bar can never come up blank.
            SetWindowTextW(hwnd, title.as_ptr());
            DragAcceptFiles(hwnd, TRUE);
            // Record the real client size and per-window DPI (the
            // window may have opened on a non-primary monitor).
            let dpi = window_dpi(hwnd);
            if foundation::env_scale_override().is_none() {
                (*state).scale = ScaleFactor::from_dpi(dpi as f32);
            }
            let mut client = Rect::default();
            if GetClientRect(hwnd, &mut client) != FALSE {
                let (pw, ph) = (
                    (client.right - client.left).max(0) as u32,
                    (client.bottom - client.top).max(0) as u32,
                );
                if pw > 0 && ph > 0 {
                    (*state).phys_width = pw;
                    (*state).phys_height = ph;
                    let (w, h) = (*state).scale.logical_size(pw, ph);
                    (*state).width = w;
                    (*state).height = h;
                }
            }
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            Ok(Self {
                hwnd,
                state,
                ole_ready,
            })
        }
    }

    fn state(&mut self) -> &mut WindowState {
        // SAFETY: state box outlives the HWND; freed only in Drop after
        // DestroyWindow, and the window procedure runs on this thread.
        unsafe { &mut *self.state }
    }
}

impl Window for WinWindow {
    fn set_get_object_handler(&mut self, handler: Option<GetObjectHandler>) {
        self.state().get_object_handler = handler;
    }
    fn native_handle(&self) -> Option<crate::NativeHandle> {
        Some(crate::NativeHandle::Win32 {
            hwnd: self.hwnd,
            hinstance: unsafe { GetModuleHandleW(ptr::null()) },
        })
    }

    fn next_event(&mut self, timeout: Duration) -> Option<Event> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(event) = self.state().queue.pop_front() {
                return Some(event);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            unsafe {
                let ms = remaining.as_millis().min(DWORD::MAX as u128) as DWORD;
                let result = MsgWaitForMultipleObjects(0, ptr::null(), FALSE, ms, QS_ALLINPUT);
                if result == WAIT_TIMEOUT {
                    return self.state().queue.pop_front();
                }
                // Drain everything queued; dispatch runs wnd_proc, which
                // fills the event queue. TranslateMessage turns key-downs
                // into WM_CHAR for text input.
                let mut msg = Msg::default();
                while PeekMessageW(&mut msg, ptr::null_mut(), 0, 0, PM_REMOVE) != FALSE {
                    if msg.message == WM_QUIT {
                        crate::push_bounded(&mut self.state().queue, Event::Close);
                        continue;
                    }
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        }
    }

    fn present(&mut self, framebuffer: &[u32], width: u32, height: u32) {
        self.present_region(framebuffer, width, height, (0, 0, width, height));
    }

    fn present_region(
        &mut self,
        framebuffer: &[u32],
        width: u32,
        height: u32,
        region: (u32, u32, u32, u32),
    ) {
        let Some(pixels) = crate::framebuffer_pixels(width, height, framebuffer.len()) else {
            return;
        };
        let (client_w, client_h) = {
            let state = self.state();
            // Identical-frame skip: hover repaints often produce
            // the exact frame already on screen. Comparing is a
            // fast memcmp; the retained-frame copy plus a
            // full-window SetDIBitsToDevice blit it replaces are
            // not. WM_PAINT still repaints from the retained
            // frame after exposure, and a size/client mismatch
            // always presents.
            if state.frame_width == width
                && state.frame_height == height
                && state.phys_width == width
                && state.phys_height == height
                && state.frame.len() == pixels
                && state.frame[..] == framebuffer[..pixels]
            {
                return;
            }
            // Retained frame stays complete for WM_PAINT repaints.
            state.frame.clear();
            state.frame.extend_from_slice(&framebuffer[..pixels]);
            state.frame_width = width;
            state.frame_height = height;
            (state.phys_width, state.phys_height)
        };
        unsafe {
            let hdc = GetDC(self.hwnd);
            if !hdc.is_null() {
                // Full blit: SetDIBitsToDevice sub-rectangle origin
                // semantics differ for top-down DIBs and this path is
                // not yet runtime-verified on Windows.
                let _ = region;
                blit(hdc, framebuffer, width, height, client_w, client_h);
                ReleaseDC(self.hwnd, hdc);
            }
        }
    }

    fn set_title(&mut self, title: &str) {
        let title = wide(&crate::sanitize_window_title(title));
        unsafe {
            SetWindowTextW(self.hwnd, title.as_ptr());
        }
    }

    fn focus(&mut self) {
        unsafe {
            if IsIconic(self.hwnd) != FALSE {
                ShowWindow(self.hwnd, SW_RESTORE);
            }
            BringWindowToTop(self.hwnd);
            // May be refused by foreground-lock rules; the
            // secondary launch calls AllowSetForegroundWindow
            // before forwarding, which is what normally lets
            // this succeed. Worst case the taskbar button
            // flashes, which still signals the user.
            SetForegroundWindow(self.hwnd);
        }
    }

    fn size(&self) -> (u32, u32) {
        let state = unsafe { &*self.state };
        (state.width, state.height)
    }

    fn scale_factor(&self) -> f32 {
        let state = unsafe { &*self.state };
        state.scale.get()
    }

    fn set_text_input_rect(&mut self, rect: Option<(f32, f32, f32, f32)>) {
        let hwnd = self.hwnd;
        let state = self.state();
        if rect == state.text_input_rect {
            return;
        }
        state.text_input_rect = rect;
        unsafe {
            match rect {
                Some(_) => imm_position(hwnd, state),
                None => {
                    // Field lost focus: cancel any composition.
                    if state.composing {
                        let himc = ImmGetContext(hwnd);
                        if !himc.is_null() {
                            ImmNotifyIME(himc, NI_COMPOSITIONSTR, CPS_CANCEL, 0);
                            ImmReleaseContext(hwnd, himc);
                        }
                        state.composing = false;
                        crate::push_bounded(&mut state.queue, Event::Preedit(None));
                        crate::push_bounded(&mut state.queue, Event::Candidates(None));
                    }
                }
            }
        }
    }

    fn set_cursor(&mut self, shape: CursorShape) {
        self.state().cursor = shape;
        unsafe { apply_cursor(shape) };
    }

    fn set_clipboard_text(&mut self, text: String) {
        if text.len() > crate::clipboard::MAX_CLIPBOARD_BYTES {
            return;
        }
        let units = wide(&text);
        unsafe {
            if OpenClipboard(self.hwnd) == FALSE {
                return;
            }
            EmptyClipboard();
            let bytes = units.len() * std::mem::size_of::<u16>();
            let mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if !mem.is_null() {
                let dst = GlobalLock(mem) as *mut u16;
                if !dst.is_null() {
                    ptr::copy_nonoverlapping(units.as_ptr(), dst, units.len());
                    GlobalUnlock(mem);
                    if SetClipboardData(CF_UNICODETEXT, mem).is_null() {
                        GlobalFree(mem);
                    }
                    // On success the system owns the memory.
                } else {
                    GlobalFree(mem);
                }
            }
            CloseClipboard();
        }
    }

    fn set_clipboard_files(&mut self, paths: &[std::path::PathBuf], cut: bool) {
        if paths.is_empty() {
            return;
        }
        // Multi-format ownership: CF_HDROP for Explorer, the
        // registered Preferred DropEffect carrying cut/copy, and
        // CF_UNICODETEXT plain paths for text targets.
        let effect_name = wide("Preferred DropEffect");
        let effect_format = unsafe { RegisterClipboardFormatW(effect_name.as_ptr()) };
        unsafe {
            if OpenClipboard(self.hwnd) == FALSE {
                return;
            }
            EmptyClipboard();
            let set_bytes = |format: UINT, bytes: &[u8]| {
                if format == 0 || bytes.is_empty() {
                    return;
                }
                let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
                if mem.is_null() {
                    return;
                }
                let dst = GlobalLock(mem) as *mut u8;
                if dst.is_null() {
                    GlobalFree(mem);
                    return;
                }
                ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
                GlobalUnlock(mem);
                if SetClipboardData(format, mem).is_null() {
                    GlobalFree(mem);
                }
            };
            set_bytes(CF_HDROP, &crate::clipboard::encode_cf_hdrop(paths));
            let effect: u32 = if cut { 2 } else { 1 }; // DROPEFFECT_MOVE / COPY
            set_bytes(effect_format, &effect.to_le_bytes());
            let plain = paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join("\r\n");
            let units = wide(&plain);
            let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
            set_bytes(CF_UNICODETEXT, &bytes);
            CloseClipboard();
        }
    }

    fn request_clipboard_files(&mut self) {
        // CF_HDROP + Preferred DropEffect decode to marker text
        // (cut preserved); anything else falls back to text.
        let effect_name = wide("Preferred DropEffect");
        let effect_format = unsafe { RegisterClipboardFormatW(effect_name.as_ptr()) };
        let marker = unsafe {
            if IsClipboardFormatAvailable(CF_HDROP) == FALSE || OpenClipboard(self.hwnd) == FALSE {
                None
            } else {
                let read_format = |format: UINT| -> Option<Vec<u8>> {
                    if format == 0 || IsClipboardFormatAvailable(format) == FALSE {
                        return None;
                    }
                    let mem = GetClipboardData(format);
                    if mem.is_null() {
                        return None;
                    }
                    let size = GlobalSize(mem);
                    if size == 0 || size > crate::clipboard::MAX_CLIPBOARD_BYTES {
                        return None;
                    }
                    let src = GlobalLock(mem) as *const u8;
                    if src.is_null() {
                        return None;
                    }
                    let bytes = std::slice::from_raw_parts(src, size).to_vec();
                    GlobalUnlock(mem);
                    Some(bytes)
                };
                let paths = read_format(CF_HDROP)
                    .map(|bytes| crate::clipboard::decode_cf_hdrop_paths(&bytes))
                    .unwrap_or_default();
                let cut = read_format(effect_format)
                    .and_then(|bytes| {
                        bytes
                            .get(..4)
                            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
                    })
                    .is_some_and(|effect| effect & 2 != 0);
                CloseClipboard();
                if paths.is_empty() {
                    None
                } else {
                    Some(crate::clipboard::encode_marker(&paths, cut))
                }
            }
        };
        match marker {
            Some(text) => {
                crate::push_bounded(&mut self.state().queue, Event::PasteText(text));
            }
            None => self.request_clipboard_text(),
        }
    }

    fn request_clipboard_text(&mut self) {
        // The Win32 clipboard is synchronous (unlike X11 selections), so the
        // text can be read now and queued as the same PasteText event.
        let text = unsafe {
            if IsClipboardFormatAvailable(CF_UNICODETEXT) == FALSE
                || OpenClipboard(self.hwnd) == FALSE
            {
                None
            } else {
                let mem = GetClipboardData(CF_UNICODETEXT);
                let text = if mem.is_null() {
                    None
                } else {
                    let src = GlobalLock(mem) as *const u16;
                    if src.is_null() {
                        None
                    } else {
                        let max_units = (GlobalSize(mem) / std::mem::size_of::<u16>())
                            .min(crate::clipboard::MAX_CLIPBOARD_BYTES / 2);
                        let mut len = 0usize;
                        while len < max_units && *src.add(len) != 0 {
                            len += 1;
                        }
                        let slice = std::slice::from_raw_parts(src, len);
                        let text = String::from_utf16_lossy(slice).to_string();
                        GlobalUnlock(mem);
                        Some(text)
                    }
                };
                CloseClipboard();
                text
            }
        };
        if let Some(text) = text {
            crate::push_bounded(&mut self.state().queue, Event::PasteText(text));
        }
    }

    fn request_clipboard_image(&mut self) {
        // CF_DIB is a BITMAPINFOHEADER + pixels; wrap it in a
        // BITMAPFILEHEADER so the app can write a .bmp directly.
        let bytes = unsafe {
            if IsClipboardFormatAvailable(CF_DIB) == FALSE || OpenClipboard(self.hwnd) == FALSE {
                None
            } else {
                let mem = GetClipboardData(CF_DIB);
                let out = if mem.is_null() {
                    None
                } else {
                    let size = GlobalSize(mem);
                    let src = GlobalLock(mem) as *const u8;
                    if src.is_null() || size < 40 || size > crate::clipboard::MAX_CLIPBOARD_BYTES {
                        None
                    } else {
                        let dib = std::slice::from_raw_parts(src, size).to_vec();
                        GlobalUnlock(mem);
                        let header_size = u32::from_le_bytes(dib[0..4].try_into().unwrap());
                        let dib_width = i32::from_le_bytes(dib[4..8].try_into().unwrap());
                        let dib_height = i32::from_le_bytes(dib[8..12].try_into().unwrap());
                        let bit_count = u16::from_le_bytes(dib[14..16].try_into().unwrap());
                        let colors_used = u32::from_le_bytes(dib[32..36].try_into().unwrap());
                        let colors = if bit_count <= 8 {
                            if colors_used == 0 {
                                1u32 << bit_count
                            } else {
                                colors_used
                            }
                        } else {
                            0
                        };
                        let offset = 14u32
                            .checked_add(header_size)
                            .and_then(|v| v.checked_add(colors.checked_mul(4)?));
                        let valid = header_size >= 40
                            && (header_size as usize) <= dib.len()
                            && dib_width > 0
                            && dib_width <= 16384
                            && dib_height != 0
                            && dib_height.unsigned_abs() <= 16384
                            && matches!(bit_count, 1 | 4 | 8 | 16 | 24 | 32)
                            && colors <= 256
                            && offset.is_some_and(|o| (o as usize) <= 14 + dib.len());
                        if !valid {
                            None
                        } else {
                            let offset = offset.unwrap();
                            let mut bmp = Vec::with_capacity(14 + dib.len());
                            bmp.extend_from_slice(b"BM");
                            bmp.extend_from_slice(&((14 + dib.len()) as u32).to_le_bytes());
                            bmp.extend_from_slice(&[0, 0, 0, 0]);
                            bmp.extend_from_slice(&offset.to_le_bytes());
                            bmp.extend_from_slice(&dib);
                            Some(bmp)
                        }
                    }
                };
                CloseClipboard();
                out
            }
        };
        crate::push_bounded(
            &mut self.state().queue,
            Event::PasteImage {
                mime: "image/bmp".into(),
                bytes: bytes.unwrap_or_default(),
            },
        );
    }

    fn file_drag_support(&self) -> crate::dnd::DragOutSupport {
        if self.ole_ready {
            crate::dnd::DragOutSupport::Supported {
                protocol: crate::dnd::DragProtocol::OleDoDragDrop,
                actions: &crate::dnd::OFFERED_ACTIONS,
            }
        } else {
            crate::dnd::DragOutSupport::Unsupported {
                reason: "OLE could not be initialised on this thread",
            }
        }
    }

    fn start_file_drag(&mut self, paths: &[std::path::PathBuf]) -> crate::dnd::DragStartOutcome {
        use crate::dnd::DragStartOutcome;
        use crate::windows_drag;
        if paths.is_empty() {
            return DragStartOutcome::Rejected {
                reason: "nothing to drag",
            };
        }
        if !self.ole_ready {
            return DragStartOutcome::Unsupported {
                reason: "OLE could not be initialised on this thread",
            };
        }
        unsafe {
            // DoDragDrop tracks the physical button; if it is
            // already up the drag would cancel instantly, which
            // is a rejected attempt, not a cancelled drop.
            if GetAsyncKeyState(VK_LBUTTON) >= 0 {
                return DragStartOutcome::Rejected {
                    reason: "pointer button already released",
                };
            }
            let mut registered = [0u16; 5];
            for (slot, name) in registered.iter_mut().zip(windows_drag::OleFormatIds::NAMES) {
                let name_wide = wide(name);
                *slot = RegisterClipboardFormatW(name_wide.as_ptr()) as u16;
            }
            let Some(format_ids) = windows_drag::OleFormatIds::from_registered(registered) else {
                return DragStartOutcome::Rejected {
                    reason: "could not register OLE clipboard formats",
                };
            };
            let data = windows_drag::OleDragData::from_paths(paths, format_ids);
            let data_object = windows_drag::create_data_object(data);
            let drop_source = windows_drag::create_drop_source();
            // OLE must own mouse tracking during the modal loop;
            // our own capture would starve it.
            ReleaseCapture();
            let mut effect = windows_drag::DROPEFFECT_NONE;
            let hr = DoDragDrop(
                data_object,
                drop_source,
                windows_drag::allowed_effects(&crate::dnd::OFFERED_ACTIONS),
                &mut effect,
            );
            // Release our references (vtable slot 2 of IUnknown).
            for object in [data_object, drop_source] {
                let vtbl = *(object as *const *const crate::windows_com::IUnknownVtbl);
                ((*vtbl).release)(object);
            }
            // Modal like X11: completion is already known, queue
            // it before returning Started. A DoDragDrop error
            // (not drop/cancel) counts as not accepted.
            crate::push_bounded(
                &mut self.state().queue,
                Event::DragFinished {
                    accepted: windows_drag::drop_accepted(hr, effect),
                },
            );
            DragStartOutcome::Started {
                protocol: crate::dnd::DragProtocol::OleDoDragDrop,
            }
        }
    }
}

impl Drop for WinWindow {
    fn drop(&mut self) {
        unsafe {
            if !self.hwnd.is_null() {
                DestroyWindow(self.hwnd);
            }
            if self.ole_ready {
                OleUninitialize();
            }
            // Reclaim the state box now that no more messages can arrive.
            drop(Box::from_raw(self.state));
        }
    }
}
