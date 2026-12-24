//! Platform layer: unified windowing/input events over the OS.
//!
//! No external crates. Linux defaults to direct libX11 FFI, with a native
//! Wayland client ([`wayland_client`], selected by `CRABBY_BACKEND=wayland`)
//! speaking the wire protocol from [`wayland`]; Windows uses direct
//! Win32 FFI (`cfg(windows)`).

// Several modules declare the Win32 functions they use locally
// (windows.rs with pointer handles, windows_com.rs with isize
// handles for the COM surface); the declarations are ABI-identical.
#![allow(clashing_extern_declarations)]

use std::fmt;
use std::time::Duration;

pub use ime::{Candidates, Composition};

pub mod clipboard;
pub mod dbus;
#[cfg(unix)]
pub mod dbus_client;
pub mod dnd;
pub mod ime;
pub mod layer_shell;
// Windows process controls (suspend/resume, priority class, I/O
// counters): pure model compiled everywhere, Win32/NT FFI only
// under cfg(windows), honest refusal elsewhere.
pub mod process_control;
// Windows process sampler (NtQuerySystemInformation snapshot):
// pure bounds-checked parser compiled/tested everywhere, FFI
// only under cfg(windows), honest refusal elsewhere.
pub mod process_sampler;
// Windows system I/O counters (GetIfTable2 network octets,
// IOCTL_DISK_PERFORMANCE disk bytes): same pure-parser /
// cfg(windows)-FFI / honest-refusal split.
pub mod shell;
pub mod single_instance;
pub mod system_io;
pub mod wayland;
// COM handler logic is compiled on every OS (only the HBITMAP /
// registry FFI inside is `cfg(windows)`) so vtables, refcounting
// and stream reading are unit-tested on Linux CI-less dev too.
pub mod windows_com;
// OLE drag-out source (IDropSource/IDataObject, CF_HDROP +
// FileGroupDescriptorW): model + COM objects compiled everywhere
// and unit-tested off Windows; only HGLOBAL allocation and the
// DoDragDrop driver are cfg(windows).
pub mod windows_drag;
// Win32 mouse-message decoding is likewise pure and compiled on
// every OS, so the CS_DBLCLKS double-click sequence is
// unit-tested off Windows too.
pub mod windows_mouse;

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "linux")]
pub mod wayland_client;
#[cfg(windows)]
pub mod windows;
#[cfg(target_os = "linux")]
pub mod x11;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Modifiers {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub meta: bool,
}

impl Modifiers {
    pub const NONE: Self = Self {
        shift: false,
        ctrl: false,
        alt: false,
        meta: false,
    };
    /// Primary shortcut modifier: Ctrl on Windows/Linux.
    pub fn primary(self) -> bool {
        self.ctrl || self.meta
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    Other(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Char(char),
    Enter,
    Escape,
    Backspace,
    Delete,
    Tab,
    Space,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    F(u8),
    Unknown(u32),
}

/// Unified window/input events. All coordinates and sizes are in
/// *logical* pixels; only framebuffers handed to
/// [`Window::present`] are in device pixels
/// (`logical * `[`Window::scale_factor`]`).
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Resize {
        width: u32,
        height: u32,
    },
    MouseMove {
        x: i32,
        y: i32,
        modifiers: Modifiers,
    },
    MouseDown {
        x: i32,
        y: i32,
        button: MouseButton,
        modifiers: Modifiers,
    },
    MouseUp {
        x: i32,
        y: i32,
        button: MouseButton,
        modifiers: Modifiers,
    },
    /// Positive dy = scroll down (content moves up), in lines.
    Wheel {
        x: i32,
        y: i32,
        delta_x: f32,
        delta_y: f32,
        modifiers: Modifiers,
    },
    Key {
        key: Key,
        pressed: bool,
        modifiers: Modifiers,
    },
    /// Committed text input (after IME/keymap translation).
    Text(String),
    /// IME composition (preedit/marked text) changed. `Some` is
    /// shown underlined at the focused field's cursor; `None`
    /// clears it (committed, cancelled, or focus lost). The commit
    /// itself arrives separately as [`Event::Text`].
    Preedit(Option<Composition>),
    /// IME candidate list changed (conversion choices). Backends
    /// whose IME draws its own candidate window never send this;
    /// the app draws a popup when it arrives.
    Candidates(Option<Candidates>),
    /// The IME asks to delete text around the cursor (Wayland
    /// `delete_surrounding_text`), in bytes before/after.
    DeleteSurrounding {
        before: u32,
        after: u32,
    },
    /// Display scale factor changed (moved to another monitor,
    /// fractional-scale update, DPI change). The app re-renders at
    /// the new device-pixel size; a `Resize` with the (possibly
    /// unchanged) logical size follows.
    ScaleChanged {
        scale: f32,
    },
    Focus(bool),
    Close,
    /// Clipboard text delivered after `request_clipboard_text`.
    PasteText(String),
    /// Clipboard image delivered after `request_clipboard_image`.
    /// Empty `bytes` means the clipboard holds no image.
    PasteImage {
        mime: String,
        bytes: Vec<u8>,
    },
    /// Drag entered/hovering with file payload available.
    /// `action` is the negotiated drop action so far (XDND
    /// suggested action, Wayland offer action, NSDragOperation),
    /// or `None` where the protocol has not negotiated one yet.
    DragOver {
        x: i32,
        y: i32,
        action: Option<dnd::DropAction>,
    },
    DragLeave,
    /// Files dropped on the window. `action` is the negotiated
    /// performed action (`None` = protocol carries none, treat as
    /// copy); `source_deletes` is true under XDND/Wayland Move,
    /// where the source removes the originals after a successful
    /// drop and the destination must execute a copy, not a move.
    DropFiles {
        paths: Vec<std::path::PathBuf>,
        x: i32,
        y: i32,
        action: Option<dnd::DropAction>,
        source_deletes: bool,
    },
    /// Pointer left the window surface. During an internal drag this is
    /// the cue to hand off to an external drag (`start_file_drag`).
    PointerLeave,
    /// An external drag started with `start_file_drag` finished;
    /// `accepted` is whether a target took the drop.
    DragFinished {
        accepted: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CursorShape {
    Default,
    Pointer,
    Text,
    Move,
    ResizeHorizontal,
    ResizeVertical,
    ResizeDiagonal,
    NotAllowed,
    Wait,
    Crosshair,
}

impl CursorShape {
    /// X11 font-cursor glyph id (cursorfont.h).
    pub fn x11_font_cursor(self) -> u32 {
        match self {
            CursorShape::Default => 68,           // left_ptr
            CursorShape::Pointer => 60,           // hand2
            CursorShape::Text => 152,             // xterm
            CursorShape::Move => 52,              // fleur
            CursorShape::ResizeHorizontal => 108, // sb_h_double_arrow
            CursorShape::ResizeVertical => 116,   // sb_v_double_arrow
            CursorShape::ResizeDiagonal => 12,    // bottom_right_corner-ish (based_arrow_down alt)
            CursorShape::NotAllowed => 0,         // X_cursor fallback
            CursorShape::Wait => 150,             // watch
            CursorShape::Crosshair => 34,         // crosshair
        }
    }
}

/// Largest logical window dimension any backend will attempt.
/// Compositor/WM-reported sizes beyond this are treated as hostile
/// or corrupt rather than allocation instructions.
pub const MAX_WINDOW_DIMENSION: u32 = 16_384;
/// Largest framebuffer (device pixels) a backend will allocate/copy.
pub const MAX_FRAMEBUFFER_PIXELS: usize = 100_000_000;
/// Largest window title retained (chars); titles are display text,
/// never a data channel.
pub const MAX_WINDOW_TITLE_CHARS: usize = 512;
/// Bounded event-queue depth shared by backends. A hostile peer
/// (or a stuck key-repeat / motion flood) must not grow memory
/// without bound while the UI is busy; oldest motion-like events
/// are expendable, terminal events are not (see `push_bounded`).
pub const MAX_QUEUED_EVENTS: usize = 4096;

/// Checked framebuffer pixel count: `Some(w*h)` only when the
/// dimensions are plausible and the caller's buffer actually
/// holds that many pixels. Every backend `present` gates on this
/// so `width * height` can never overflow or over-read.
pub fn framebuffer_pixels(width: u32, height: u32, available: usize) -> Option<usize> {
    if width == 0
        || height == 0
        || width > MAX_WINDOW_DIMENSION * 2
        || height > MAX_WINDOW_DIMENSION * 2
    {
        return None;
    }
    let pixels = (width as usize).checked_mul(height as usize)?;
    if pixels > MAX_FRAMEBUFFER_PIXELS || available < pixels {
        return None;
    }
    Some(pixels)
}

/// A scale factor is only believable in a generous physical range;
/// NaN/inf/zero/huge values from a compositor or env var are
/// rejected instead of poisoning every size computation.
pub fn valid_scale_factor(scale: f32) -> Option<f32> {
    (scale.is_finite() && (0.25..=8.0).contains(&scale)).then_some(scale)
}

/// Strip control characters (incl. NUL, which truncates C strings
/// in every native backend) and cap title length.
pub fn sanitize_window_title(title: &str) -> String {
    title
        .chars()
        .filter(|c| !c.is_control() && !crate::dnd::is_format_char(*c))
        .take(MAX_WINDOW_TITLE_CHARS)
        .collect()
}

/// Push onto a bounded event queue, coalescing consecutive
/// mouse-move/resize/scale/drag-over events to the latest and
/// summing consecutive wheel deltas (see below). When full, the oldest
/// expendable event (motion/wheel/drag-over/resize/scale) is
/// dropped to make room; if none is expendable the incoming
/// event is dropped unless it is terminal (`Close`), which
/// always lands. Returns whether `event` was queued.
pub fn push_bounded(queue: &mut std::collections::VecDeque<Event>, event: Event) -> bool {
    // Coalesce consecutive state-like events: while the app
    // was busy drawing a frame, the OS may have queued dozens
    // of mouse moves (one per report from a high-rate mouse).
    // Apps that redraw per event then replay the whole backlog
    // frame by frame and trail the pointer badly — the
    // classic "sluggish" feel. Only the latest position/size
    // matters, and wheel deltas sum, so merge into the queued
    // tail event instead of appending. Ordering relative to
    // clicks/keys is preserved: merging only happens when the
    // tail is the same kind, so a click between moves still
    // separates them.
    if let Some(tail) = queue.back_mut() {
        match (&mut *tail, &event) {
            (Event::MouseMove { modifiers: m1, .. }, Event::MouseMove { modifiers: m2, .. })
                if m1 == m2 =>
            {
                *tail = event;
                return true;
            }
            (Event::Resize { .. }, Event::Resize { .. })
            | (Event::ScaleChanged { .. }, Event::ScaleChanged { .. })
            | (Event::DragOver { .. }, Event::DragOver { .. }) => {
                *tail = event;
                return true;
            }
            (
                Event::Wheel {
                    delta_x: dx1,
                    delta_y: dy1,
                    modifiers: m1,
                    ..
                },
                Event::Wheel {
                    delta_x: dx2,
                    delta_y: dy2,
                    modifiers: m2,
                    ..
                },
            ) if m1 == m2 => {
                *dx1 += dx2;
                *dy1 += dy2;
                return true;
            }
            _ => {}
        }
    }
    if queue.len() < MAX_QUEUED_EVENTS {
        queue.push_back(event);
        return true;
    }
    let expendable = |e: &Event| {
        matches!(
            e,
            Event::MouseMove { .. }
                | Event::Wheel { .. }
                | Event::DragOver { .. }
                | Event::Resize { .. }
                | Event::ScaleChanged { .. }
        )
    };
    if let Some(pos) = queue.iter().position(expendable) {
        queue.remove(pos);
        queue.push_back(event);
        return true;
    }
    if matches!(event, Event::Close) {
        queue.pop_front();
        queue.push_back(event);
        return true;
    }
    false
}

#[derive(Clone, Debug)]
pub struct WindowConfig {
    pub title: String,
    pub width: u32,
    pub height: u32,
}

impl WindowConfig {
    /// Reject configs no backend can honour (zero/absurd sizes)
    /// instead of letting each backend clamp differently or
    /// overflow. Title content is sanitized, not rejected.
    pub fn validate(&self) -> Result<(), String> {
        if self.width == 0 || self.height == 0 {
            return Err("window size must be non-zero".into());
        }
        if self.width > MAX_WINDOW_DIMENSION || self.height > MAX_WINDOW_DIMENSION {
            return Err(format!(
                "window size {}x{} exceeds {MAX_WINDOW_DIMENSION} per axis",
                self.width, self.height
            ));
        }
        if (self.width as usize) * (self.height as usize) > MAX_FRAMEBUFFER_PIXELS {
            return Err("window area is implausibly large".into());
        }
        Ok(())
    }
    /// Copy with a sanitized title, for backends to store.
    pub fn sanitized(&self) -> WindowConfig {
        WindowConfig {
            title: sanitize_window_title(&self.title),
            width: self.width,
            height: self.height,
        }
    }
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            title: "CrabbyFiles".into(),
            width: 1180,
            height: 760,
        }
    }
}

#[derive(Debug)]
pub enum PlatformError {
    NoDisplay(String),
    Unsupported(&'static str),
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoDisplay(m) => write!(f, "no display: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
        }
    }
}
impl std::error::Error for PlatformError {}

/// Native handles for GPU surface creation (Vulkan). Borrowed: the
/// window must outlive any presenter built from them.
#[derive(Clone, Copy, Debug)]
pub enum NativeHandle {
    /// X11 `Display*` + `Window` XID.
    Xlib {
        display: *mut std::ffi::c_void,
        window: u64,
    },
    /// libwayland `wl_display*` + `wl_surface*`. The raw-protocol
    /// Wayland backend cannot provide these and returns `None`.
    Wayland {
        display: *mut std::ffi::c_void,
        surface: *mut std::ffi::c_void,
    },
    /// Win32 `HWND` + `HINSTANCE`.
    Win32 {
        hwnd: *mut std::ffi::c_void,
        hinstance: *mut std::ffi::c_void,
    },
    /// Cocoa `NSWindow*` + content `NSView*` (accessibility
    /// bridge installs its element tree on the view).
    Cocoa {
        ns_window: *mut std::ffi::c_void,
        ns_view: *mut std::ffi::c_void,
    },
}

/// `WM_GETOBJECT` handler (Windows UI Automation): called with
/// `(hwnd, w_param, l_param)`; return `Some(result)` to answer
/// the message, `None` to fall through to `DefWindowProcW`
/// (e.g. MSAA object ids). The platform layer stays
/// accessibility-agnostic; the app registers the UIA bridge.
pub type GetObjectHandler =
    std::sync::Arc<dyn Fn(isize, usize, isize) -> Option<isize> + Send + Sync>;

pub trait Window {
    /// Native handles for GPU presentation, when the backend can
    /// provide them. `None` means CPU presentation only.
    fn native_handle(&self) -> Option<NativeHandle> {
        None
    }
    /// Wait up to `timeout` for the next event; `None` on timeout.
    fn next_event(&mut self, timeout: Duration) -> Option<Event>;
    /// Present a `width*height` ARGB8888 framebuffer in *device*
    /// pixels (`size() * scale_factor()`).
    fn present(&mut self, framebuffer: &[u32], width: u32, height: u32);
    /// Present only the damaged sub-rectangle `(x, y, w, h)` of the
    /// framebuffer; the rest of the window is assumed to already show
    /// the previous frame. Backends that cannot do partial presents
    /// fall back to a full present.
    fn present_region(
        &mut self,
        framebuffer: &[u32],
        width: u32,
        height: u32,
        _region: (u32, u32, u32, u32),
    ) {
        self.present(framebuffer, width, height);
    }
    fn set_title(&mut self, title: &str);
    /// Register a `WM_GETOBJECT` handler (Windows UIA provider).
    /// No-op on backends without that message.
    fn set_get_object_handler(&mut self, _handler: Option<GetObjectHandler>) {}
    /// Raise the window and give it focus (un-minimizing if
    /// needed), e.g. when a second launch forwards to this
    /// instance. Best effort: window managers may refuse or
    /// only mark the window urgent (Wayland cannot self-focus
    /// at all without an activation token, so it is a no-op
    /// there; the forwarded tab still opens).
    fn focus(&mut self) {}
    /// Logical window size (layout units).
    fn size(&self) -> (u32, u32);
    /// Device pixels per logical pixel for this window right now.
    /// Changes arrive as [`Event::ScaleChanged`].
    fn scale_factor(&self) -> f32 {
        1.0
    }
    /// Tell the IME where text is being edited: the focused field's
    /// rect in logical pixels, or `None` when no text field is
    /// focused (disables the text-input protocol / unsets XIM focus
    /// so shortcuts are not intercepted). Called every frame by the
    /// app; backends deduplicate.
    fn set_text_input_rect(&mut self, _rect: Option<(f32, f32, f32, f32)>) {}
    fn set_cursor(&mut self, _shape: CursorShape) {}
    /// Own the clipboard with `text` (served until another app takes it).
    fn set_clipboard_text(&mut self, _text: String) {}
    /// Own the clipboard with a file copy/cut under every target
    /// the platform offers (X11/Wayland GNOME copied-files +
    /// uri-list + plain paths, Windows CF_HDROP + Preferred
    /// DropEffect + unicode text, macOS NSFilenames/file-URL +
    /// string), so other file managers paste files with the cut
    /// effect where the platform carries one. The default falls
    /// back to marker text (our own paste still works; other
    /// apps see text) for backends without multi-target support.
    fn set_clipboard_files(&mut self, paths: &[std::path::PathBuf], cut: bool) {
        self.set_clipboard_text(clipboard::encode_marker(paths, cut));
    }
    /// Ask for clipboard text; delivered as `Event::PasteText`.
    fn request_clipboard_text(&mut self) {}
    /// Ask for clipboard *files*; delivered as `Event::PasteText`
    /// carrying the best file payload the owner offers (GNOME
    /// copied-files with cut, uri-list, CF_HDROP decoded to
    /// marker text, Finder file URLs as paths), falling back to
    /// plain text. File-manager paste uses this; text fields use
    /// `request_clipboard_text` so copied files paste as paths.
    fn request_clipboard_files(&mut self) {
        self.request_clipboard_text();
    }
    /// Ask for a clipboard image; delivered as `Event::PasteImage`
    /// (empty bytes when none). Backends without image support fall
    /// back to requesting text.
    fn request_clipboard_image(&mut self) {
        self.request_clipboard_text();
    }
    /// Own the primary selection with `text` (X11 PRIMARY / Wayland
    /// primary-selection protocol). No-op where unsupported.
    fn set_primary_text(&mut self, _text: String) {}
    /// Ask for primary-selection text; delivered as `Event::PasteText`.
    fn request_primary_text(&mut self) {}
    /// Whether this backend/session can drag files out at all.
    /// Default: no drag source on this backend -- reported
    /// honestly as unsupported, never as a started drag.
    fn file_drag_support(&self) -> dnd::DragOutSupport {
        dnd::DragOutSupport::Unsupported {
            reason: "no drag-out source on this platform/backend",
        }
    }
    /// Start dragging `paths` out to other applications (XDND on X11,
    /// `wl_data_device.start_drag` on Wayland, OLE `DoDragDrop` on
    /// Windows, `NSDraggingSession` on macOS). Call while the pointer
    /// button is still held, typically as the pointer leaves the window
    /// during an internal drag. The outcome distinguishes started /
    /// protocol unavailable / this attempt rejected; completion of a
    /// started drag arrives as `Event::DragFinished`. The X11 and
    /// Windows backends run the drag modally and only return after
    /// the drop/cancel (their `DragFinished` is already queued);
    /// Wayland returns immediately.
    /// Confirm an external drop the app just processed
    /// (`Event::DropFiles`): `accepted` is whether the drop plan
    /// was legal and executed. XDND/Wayland backends hold
    /// XdndFinished / wl_data_offer.finish until this arrives,
    /// because reporting a performed Move makes the source
    /// delete the originals — a rejected drop must report
    /// failure so the source keeps its files. Backends whose
    /// protocol already answered (OLE shell drop, NSDragging)
    /// ignore it. Apps that never confirm get an automatic
    /// accept after a short grace period (legacy behavior).
    fn confirm_external_drop(&mut self, _accepted: bool) {}
    fn start_file_drag(&mut self, _paths: &[std::path::PathBuf]) -> dnd::DragStartOutcome {
        dnd::DragStartOutcome::Unsupported {
            reason: "no drag-out source on this platform/backend",
        }
    }

    // ---- Layer-shell (shell surfaces: taskbar/panel/banners) ----
    // Default: unsupported. Only the native Wayland backend
    // overrides these, and only when the compositor advertises
    // `zwlr_layer_shell_v1`; callers (the shell binary) must
    // treat `None`/`Err` as "fall back to an ordinary window
    // and say so", never as a layer surface that silently is
    // not one. This trait surface is what lets shell code drive
    // layer surfaces without naming a concrete backend type.

    /// Bound `zwlr_layer_shell_v1` version, if this backend +
    /// compositor support layer surfaces at all.
    fn layer_shell_version(&self) -> Option<u32> {
        None
    }
    /// Create + configure a layer surface; returns its id for
    /// presentation/events. The first configured size arrives
    /// as a layer `Event::Resize`.
    fn create_layer_surface(
        &mut self,
        _config: layer_shell::LayerSurfaceConfig,
    ) -> Result<u32, String> {
        Err("layer-shell is not available on this backend/compositor".into())
    }
    /// Re-send size/anchor/exclusive-zone/margin/keyboard (and
    /// layer, when the bound version allows) for a live layer
    /// surface, e.g. after a taskbar-height change. Namespace
    /// is immutable and must match the created surface.
    fn reconfigure_layer_surface(
        &mut self,
        _layer_surface: u32,
        _config: layer_shell::LayerSurfaceConfig,
    ) -> Result<(), String> {
        Err("layer-shell is not available on this backend/compositor".into())
    }
    /// Present a device-pixel ARGB8888 framebuffer to a layer
    /// surface. Size must match the configured logical size at
    /// the surface's scale; mismatches error, never stretch.
    fn present_layer_surface(
        &mut self,
        _layer_surface: u32,
        _framebuffer: &[u32],
        _width: u32,
        _height: u32,
    ) -> Result<layer_shell::LayerPresentOutcome, String> {
        Err("layer-shell is not available on this backend/compositor".into())
    }
    /// Drain one queued layer-surface event without waiting.
    /// Layer input is never delivered through `next_event`.
    fn next_layer_event(&mut self) -> Option<layer_shell::LayerSurfaceEvent> {
        None
    }
    /// Per-surface scale factor once known (render layer frames
    /// at configured logical size x this).
    fn layer_surface_scale(&self, _layer_surface: u32) -> Option<f32> {
        None
    }
    /// Destroy a layer surface. `false` = unknown id / no-op.
    fn destroy_layer_surface(&mut self, _layer_surface: u32) -> bool {
        false
    }
}

/// Opt into Per-Monitor-V2 DPI awareness on Windows. Call as the
/// very first thing in `main`, before any window (or anything that
/// might create one) exists; the process DPI context can only be
/// set once and only before the first window. No-op on other
/// platforms, where per-window scale is reported through
/// [`Event::ScaleChanged`] / [`Window::scale_factor`] instead.
pub fn enable_dpi_awareness() {
    #[cfg(windows)]
    windows::enable_dpi_awareness();
}

pub fn create_window(config: &WindowConfig) -> Result<Box<dyn Window>, PlatformError> {
    config
        .validate()
        .map_err(|m| PlatformError::NoDisplay(format!("invalid window configuration: {m}")))?;
    let config = &config.sanitized();
    #[cfg(target_os = "linux")]
    {
        // X11 stays the default (XWayland covers Wayland desktops); the
        // native Wayland client is opt-in while it matures.
        // Case/whitespace-tolerant; the raw value is never echoed
        // back (env values can carry anything, incl. secrets a
        // user pasted into the wrong variable).
        let backend = std::env::var("CRABBY_BACKEND")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        match backend.as_str() {
            "" | "x11" => Ok(Box::new(x11::X11Window::new(config)?)),
            "wayland" => Ok(Box::new(wayland_client::WaylandWindow::new(config)?)),
            _ => Err(PlatformError::NoDisplay(
                "unknown CRABBY_BACKEND (expected \"x11\" or \"wayland\")".into(),
            )),
        }
    }
    #[cfg(windows)]
    {
        Ok(Box::new(windows::WinWindow::new(config)?))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacWindow::new(config)?))
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = config;
        Err(PlatformError::Unsupported("no window backend for this OS"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modifiers_primary() {
        assert!(Modifiers {
            ctrl: true,
            ..Default::default()
        }
        .primary());
        assert!(!Modifiers::NONE.primary());
    }

    #[test]
    fn default_config() {
        let c = WindowConfig::default();
        assert_eq!((c.width, c.height), (1180, 760));
        assert!(c.validate().is_ok());
    }

    #[test]
    fn config_validation_and_title_sanitize() {
        for (w, h) in [
            (0, 10),
            (10, 0),
            (MAX_WINDOW_DIMENSION + 1, 10),
            (16384, 16384),
        ] {
            let c = WindowConfig {
                title: "x".into(),
                width: w,
                height: h,
            };
            assert!(c.validate().is_err(), "{w}x{h}");
        }
        let c = WindowConfig {
            title: format!("a\0b\nc{}", "x".repeat(2000)),
            width: 10,
            height: 10,
        };
        let s = c.sanitized();
        assert!(!s.title.contains(['\0', '\n']));
        assert_eq!(s.title.chars().count(), MAX_WINDOW_TITLE_CHARS);
    }

    #[test]
    fn framebuffer_and_scale_bounds() {
        assert_eq!(framebuffer_pixels(4, 3, 12), Some(12));
        assert_eq!(framebuffer_pixels(4, 3, 11), None);
        assert_eq!(framebuffer_pixels(u32::MAX, u32::MAX, usize::MAX), None);
        assert_eq!(framebuffer_pixels(0, 3, 12), None);
        assert_eq!(framebuffer_pixels(20000, 20000, usize::MAX), None);
        assert_eq!(valid_scale_factor(1.5), Some(1.5));
        for bad in [0.0, -1.0, f32::NAN, f32::INFINITY, 100.0] {
            assert_eq!(valid_scale_factor(bad), None);
        }
    }

    #[test]
    fn push_bounded_coalesces_motion_bursts() {
        let mut q = std::collections::VecDeque::new();
        // A burst of moves queued while drawing collapses to
        // the latest position: one redraw, not one per report.
        for i in 0..100 {
            push_bounded(
                &mut q,
                Event::MouseMove {
                    x: i,
                    y: i * 2,
                    modifiers: Modifiers::NONE,
                },
            );
        }
        assert_eq!(q.len(), 1);
        assert!(matches!(
            q.back(),
            Some(Event::MouseMove { x: 99, y: 198, .. })
        ));
        // A click separates moves; wheel deltas sum.
        push_bounded(
            &mut q,
            Event::MouseDown {
                x: 99,
                y: 198,
                button: MouseButton::Left,
                modifiers: Modifiers::NONE,
            },
        );
        for _ in 0..3 {
            push_bounded(
                &mut q,
                Event::Wheel {
                    x: 1,
                    y: 1,
                    delta_x: 0.0,
                    delta_y: 1.5,
                    modifiers: Modifiers::NONE,
                },
            );
        }
        assert_eq!(q.len(), 3);
        assert!(matches!(
            q.back(),
            Some(Event::Wheel { delta_y, .. }) if *delta_y == 4.5
        ));
        // Resize bursts collapse to the final size.
        for i in 0..10 {
            push_bounded(
                &mut q,
                Event::Resize {
                    width: 800 + i,
                    height: 600,
                },
            );
        }
        assert_eq!(q.len(), 4);
        assert!(matches!(q.back(), Some(Event::Resize { width: 809, .. })));
    }

    #[test]
    fn bounded_queue_drops_expendable_not_terminal() {
        let mut q = std::collections::VecDeque::new();
        for i in 0..MAX_QUEUED_EVENTS {
            // Alternating modifiers defeat move coalescing so
            // the queue really fills.
            assert!(push_bounded(
                &mut q,
                Event::MouseMove {
                    x: 0,
                    y: 0,
                    modifiers: Modifiers {
                        ctrl: i % 2 == 0,
                        ..Default::default()
                    }
                }
            ));
        }
        assert!(push_bounded(&mut q, Event::Close));
        assert_eq!(q.len(), MAX_QUEUED_EVENTS);
        assert!(matches!(q.back(), Some(Event::Close)));
        // Queue of only non-expendable events: incoming motion is
        // dropped, Close still lands.
        let mut q = std::collections::VecDeque::new();
        for _ in 0..MAX_QUEUED_EVENTS {
            push_bounded(&mut q, Event::Focus(true));
        }
        assert!(!push_bounded(
            &mut q,
            Event::MouseMove {
                x: 1,
                y: 1,
                modifiers: Modifiers::NONE
            }
        ));
        assert!(push_bounded(&mut q, Event::Close));
    }
}

#[cfg(test)]
mod proof104_tests {
    use super::*;
    #[test]
    fn proof104_window_title_format_chars_stripped() {
        assert_eq!(sanitize_window_title("a\u{034f}b\u{202e}c"), "abc");
    }
}
