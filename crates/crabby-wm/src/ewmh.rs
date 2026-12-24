//! X11/EWMH **read-only** window listing: the first real
//! compositor channel for the WM model.
//!
//! On Linux this opens the X display (direct libX11 FFI, the
//! same approach as the platform crate; no new dependencies,
//! no C code of ours) and reads the EWMH root properties a
//! window manager publishes: `_NET_CLIENT_LIST` (falling back
//! to `_NET_CLIENT_LIST_STACKING` order when present),
//! `_NET_ACTIVE_WINDOW`, `_NET_CURRENT_DESKTOP`,
//! `_NET_NUMBER_OF_DESKTOPS`, `_NET_DESKTOP_NAMES`,
//! `_NET_WORKAREA`, `_NET_SUPPORTED` and
//! `_NET_SUPPORTING_WM_CHECK`, plus per-window `_NET_WM_NAME`
//! (fallback `WM_NAME`), `WM_CLASS`, `_NET_WM_DESKTOP`,
//! `_NET_WM_STATE`, `_NET_WM_PID`, `WM_STATE` and geometry.
//!
//! It never writes a property, never sends a client message
//! and never moves/closes/focuses anything: listing only.
//! Control (`_NET_MOVERESIZE_WINDOW`, `_NET_CLOSE_WINDOW`, …)
//! stays model-only until a later, separately gated step.
//! On a bare X server with no EWMH window manager (e.g. Xvfb)
//! the snapshot honestly reports `supported: false` and an
//! empty window list instead of inventing windows. On
//! non-Linux hosts [`list_windows`] returns an error naming
//! the platform path (Win32 / macOS Accessibility), it does
//! not pretend.
//!
//! Wayland has no equivalent generic list by design; see
//! `docs/WINDOW_MANAGEMENT.md` for the
//! `wlr-foreign-toplevel-management` / `ext-workspace` path.

use crate::model::{Geo, Wm};

/// One real window as published by the X11 window manager.
#[derive(Clone, Debug, PartialEq)]
pub struct EwmhWindow {
    /// X window id (also the model id after [`sync_into`]).
    pub id: u64,
    pub title: String,
    /// `WM_CLASS` class part (fallback: instance, else empty).
    pub app: String,
    /// Desktop index, `None` = sticky / all desktops
    /// (`_NET_WM_DESKTOP == 0xFFFFFFFF` or property absent).
    pub desktop: Option<usize>,
    pub pid: Option<u32>,
    /// Absolute geometry on the root window, when readable.
    pub rect: Option<Geo>,
    pub minimized: bool,
    pub maximized: bool,
    pub fullscreen: bool,
    pub always_on_top: bool,
    /// `_NET_WM_STATE_DEMANDS_ATTENTION`.
    pub urgent: bool,
    /// Raw `_NET_WM_STATE` atom names, for honest display.
    pub state_atoms: Vec<String>,
}

/// A point-in-time EWMH readout of one X screen.
#[derive(Clone, Debug, PartialEq)]
pub struct EwmhSnapshot {
    pub display: String,
    /// True when an EWMH WM answered (`_NET_SUPPORTED` or a
    /// client list present). False on a bare X server.
    pub supported: bool,
    /// `_NET_WM_NAME` of the `_NET_SUPPORTING_WM_CHECK` window.
    pub wm_name: Option<String>,
    pub active_window: Option<u64>,
    pub current_desktop: Option<usize>,
    pub desktop_count: usize,
    pub desktop_names: Vec<String>,
    /// One work area per desktop (`_NET_WORKAREA` quads).
    pub workareas: Vec<Geo>,
    /// Bottom-to-top stacking order when the WM publishes it.
    pub windows: Vec<EwmhWindow>,
}

impl EwmhSnapshot {
    /// One-line honest summary for status bars / CLI headers.
    pub fn summary(&self) -> String {
        // Display and WM name are client-controlled text:
        // sanitise before they reach a terminal/status line.
        let display = crate::shell::sanitize_display_text(&self.display, 64);
        if !self.supported {
            return format!("X11 {display}: no EWMH window manager answered (model only)");
        }
        format!(
            "X11 {}: {} window(s), {} desktop(s), current {}, WM {}",
            display,
            self.windows.len(),
            self.desktop_count,
            self.current_desktop
                .filter(|d| *d < self.desktop_count)
                .map(|d| (d + 1).to_string())
                .unwrap_or_else(|| "?".into()),
            crate::shell::sanitize_display_text(self.wm_name.as_deref().unwrap_or("unknown"), 64),
        )
    }
}

// ---------- pure property parsers (unit-tested) ----------

/// `_NET_CLIENT_LIST` WINDOW[] -> ids, zeroes dropped,
/// duplicates removed keeping first (stacking) occurrence.
pub fn parse_client_list(values: &[u32]) -> Vec<u64> {
    // Hash-set dedupe: the property is WM/client-controlled
    // and can hold ~10^5 ids; a linear `contains` scan per
    // id was quadratic on hostile data.
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<u64> = Vec::new();
    for v in values {
        let id = u64::from(*v);
        if id != 0 && seen.insert(id) {
            out.push(id);
        }
    }
    out
}

/// `_NET_WM_DESKTOP`: 0xFFFFFFFF = sticky/all desktops.
/// Outer `None` = value out of range for `count` desktops.
pub fn desktop_of(value: u32, count: usize) -> Option<Option<usize>> {
    match value {
        0xFFFF_FFFF => Some(None),
        // A zero count fabricates no desktop (proof149).
        v if count > 0 && (v as usize) < count => Some(Some(v as usize)),
        _ => None,
    }
}

/// Resolve a window's desktop for display: sticky only for
/// the real sticky value (or an absent property, `None`
/// input); an out-of-range desktop is corrupt and must not
/// be conflated with sticky (visible on every desktop) —
/// it lands on the current desktop instead.
pub fn desktop_or_current(
    value: Option<u32>,
    count: usize,
    current: Option<usize>,
) -> Option<usize> {
    match value {
        None => None,
        Some(v) => match desktop_of(v, count) {
            Some(d) => d,
            None if count == 0 => None,
            None => Some(current.unwrap_or(0).min(count - 1)),
        },
    }
}

/// `_NET_DESKTOP_NAMES`: NUL-separated UTF-8, trailing NUL
/// optional. Invalid UTF-8 is lossy, never a panic.
fn clean_prop_text(part: &[u8], max_chars: usize) -> String {
    // Hostile WM/app strings: strip control + format/bidi/tag
    // characters and cap length before they reach the model.
    String::from_utf8_lossy(part)
        .chars()
        // Canonical extended set (proof105): the narrower list
        // missed Hangul/Khmer fillers, Mongolian separators,
        // deprecated formats, braille blank and shorthand/
        // musical format controls in desktop/WM_CLASS names.
        .filter(|c| !c.is_control() && !crate::rules::is_format_char(*c))
        .take(max_chars)
        .collect()
}

pub fn parse_desktop_names(bytes: &[u8]) -> Vec<String> {
    // Bounded scan/count/length, and an interior empty name
    // ends the list: names after a hole would shift desktops.
    // Count cap is the model's workspace cap; per-name cap
    // and format-char stripping are clean_prop_text's.
    let mut names: Vec<String> = Vec::new();
    let capped: Vec<u8> = bytes.iter().take(64 * 65).copied().collect();
    for part in capped.split(|b| *b == 0) {
        if part.is_empty() || names.len() >= crate::model::MAX_WORKSPACES {
            break;
        }
        names.push(clean_prop_text(part, 64));
    }
    // A name that cleans to empty (all format chars) is a
    // hole too: drop it and everything after it would have
    // shifted, so truncate at the first empty cleaned name.
    if let Some(pos) = names.iter().position(|n| n.is_empty()) {
        names.truncate(pos);
    }
    names
}

/// `WM_CLASS`: "instance\0class\0". Returns (instance, class).
pub fn parse_wm_class(bytes: &[u8]) -> (String, String) {
    // Exactly instance\0class\0 (trailing NUL optional in
    // practice, a third segment is not WM_CLASS shape).
    let parts: Vec<&[u8]> = bytes.split(|b| *b == 0).collect();
    let shape_ok = parts.len() == 2 || (parts.len() == 3 && parts[2].is_empty());
    if !shape_ok {
        return (String::new(), String::new());
    }
    (
        clean_prop_text(parts[0], 128),
        clean_prop_text(parts[1], 128),
    )
}

/// `_NET_WORKAREA`: (x, y, width, height) cardinal quads.
/// A trailing partial quad is dropped, not guessed.
pub fn parse_workareas(values: &[u32]) -> Vec<Geo> {
    // Positional data: an invalid quad refuses the whole
    // property. Dropping it shifted every later desktop's
    // workarea into the previous desktop's slot.
    // A trailing partial quad is dropped (it shifts
    // nothing); an invalid complete quad refuses all.
    let mut out = Vec::new();
    for q in values.chunks_exact(4) {
        let (Ok(x), Ok(y), Ok(w), Ok(h)) = (
            i32::try_from(q[0]),
            i32::try_from(q[1]),
            i32::try_from(q[2]),
            i32::try_from(q[3]),
        ) else {
            return Vec::new();
        };
        if w <= 0 || h <= 0 || w > 65_536 || h > 65_536 {
            return Vec::new();
        }
        out.push(Geo::new(x, y, w, h));
    }
    out
}

/// Decode a format-32 property payload as cardinals. Xlib
/// returns format-32 data as `c_ulong` array regardless of
/// the wire size, so callers pass already-widened values.
pub fn cardinals(values: &[u64]) -> Vec<u32> {
    // Never truncate, and never compact: a value above u32
    // would alias another id, and dropping it shifts every
    // later positional value into the wrong slot. The whole
    // property refuses.
    values
        .iter()
        .map(|v| u32::try_from(*v).ok())
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
}

// ---------- model sync ----------

/// Replace the model's window/workspace view with a real
/// EWMH snapshot. This is the single-source bridge the shell
/// uses: real windows keep their X ids as model ids, sticky
/// windows stay sticky, minimized/maximized/fullscreen/
/// always-on-top/urgent map onto the model state machine,
/// and focus follows `_NET_ACTIVE_WINDOW`.
///
/// Workspaces only ever grow/rename here (a shrinking desktop
/// count never deletes a model workspace that might hold
/// state); windows absent from the snapshot are removed,
/// because the snapshot is the WM's own truth. Placement is
/// Floating: we did not tile these windows, the host WM did
/// whatever it did, and the model must not claim otherwise.
pub fn sync_into(wm: &mut Wm, snap: &EwmhSnapshot) {
    // No EWMH WM answered: the snapshot establishes nothing,
    // so it must not import windows or grow workspaces
    // (proof13). The model stays exactly as it was.
    if !snap.supported {
        return;
    }
    // Duplicate or zero window ids are ambiguous identity
    // evidence (proof16): refuse the whole sync rather
    // than letting the last copy win and take focus.
    {
        let mut ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
        for w in &snap.windows {
            if w.id == 0 || !ids.insert(w.id) {
                return;
            }
        }
    }
    let want = snap.desktop_count.clamp(1, crate::model::MAX_WORKSPACES);
    while wm.workspaces.len() < want {
        let n = wm.workspaces.len() + 1;
        if wm.create_workspace(&n.to_string()).is_err() {
            break;
        }
    }
    for (i, name) in snap.desktop_names.iter().enumerate() {
        if let Some(ws) = wm.workspaces.get(i) {
            let id = ws.id;
            if !name.trim().is_empty() {
                let _ = wm.rename_workspace(id, name);
            }
        }
    }
    let monitor = wm.primary_monitor().map(|m| m.id).unwrap_or(0);
    if let Some(area) = snap
        .current_desktop
        .and_then(|d| snap.workareas.get(d))
        .or_else(|| snap.workareas.first())
    {
        if let Some(m) = wm.monitors.iter_mut().find(|m| m.id == monitor) {
            if area.w > 0 && area.h > 0 {
                m.work_area = *area;
            }
        }
    }
    let current = snap.current_desktop.unwrap_or(0).min(want - 1);
    let current_id = wm.workspaces[current].id;
    let _ = wm.switch_workspace(monitor, current_id);

    let live: Vec<u64> = snap.windows.iter().map(|w| w.id).collect();
    let live_set: std::collections::HashSet<u64> = live.iter().copied().collect();
    let stale: Vec<u64> = wm
        .windows
        .iter()
        .map(|w| w.id)
        .filter(|id| !live_set.contains(id))
        .collect();
    for id in stale {
        let _ = wm.close_window(id);
    }
    for win in &snap.windows {
        // Out-of-range desktop is corrupt: land on current,
        // never clamp to the last workspace (proof18).
        let ws_index = match win.desktop {
            Some(d) if d < want => d,
            _ => current,
        };
        let ws_id = wm.workspaces[ws_index].id;
        // A record upsert would refuse whole must not retain
        // the stale existing window as synced/focused
        // (proof20): quarantine it like an absent window.
        let state_flags = [win.minimized, win.maximized, win.fullscreen]
            .iter()
            .filter(|f| **f)
            .count();
        if state_flags > 1
            || wm.workspaces.iter().any(|w| w.id == win.id)
            || wm.monitors.iter().any(|m| m.id == win.id)
        {
            let _ = wm.close_window(win.id);
            continue;
        }
        wm.upsert_external_window(crate::model::ExternalWindow {
            id: win.id,
            title: if win.title.is_empty() {
                "(untitled)".to_string()
            } else {
                win.title.clone()
            },
            app: win.app.clone(),
            workspace: ws_id,
            monitor,
            rect: win.rect,
            sticky: win.desktop.is_none(),
            urgent: win.urgent,
            minimized: win.minimized,
            maximized: win.maximized,
            fullscreen: win.fullscreen,
            always_on_top: win.always_on_top,
        });
    }
    // Windows refused by upsert (contradictory flags, id
    // collisions) must leave no dangling z/mru/focus
    // entries (proof18): stacking/focus use only windows
    // that actually landed in the model.
    let live: Vec<u64> = live
        .into_iter()
        .filter(|id| wm.window(*id).is_some())
        .collect();
    let live_set: std::collections::HashSet<u64> = live.iter().copied().collect();
    // Stacking: snapshot order is bottom-to-top.
    wm.z_order.retain(|id| live_set.contains(id));
    for id in &live {
        if !wm.z_order.contains(id) {
            wm.z_order.push(*id);
        }
    }
    wm.z_order
        .sort_by_key(|id| live.iter().position(|l| l == id).unwrap_or(usize::MAX));
    // MRU: active first, then reverse stacking.
    let mut mru: Vec<u64> = Vec::new();
    let mut mru_set: std::collections::HashSet<u64> = std::collections::HashSet::new();
    if let Some(active) = snap.active_window.filter(|a| live_set.contains(a)) {
        mru_set.insert(active);
        mru.push(active);
    }
    for id in live.iter().rev() {
        if !mru_set.contains(id) {
            mru_set.insert(*id);
            mru.push(*id);
        }
    }
    wm.mru = mru;
    // Focus only a visible, non-minimized active window
    // (proof22): diagnose flags focused-minimized, and a
    // hidden-desktop active window is not foreground here.
    let focusable_active = snap.active_window.filter(|a| {
        live_set.contains(a)
            && wm.window(*a).is_some_and(|w| {
                w.state != crate::model::WindowState::Minimized
                    && (w.sticky || w.workspace == current_id)
            })
    });
    match focusable_active {
        Some(active) => {
            wm.focused = Some(active);
            if let Some(w) = wm.window_mut(active) {
                w.urgent = false;
            }
        }
        None => {
            // No active window published: keep a live focus
            // if we have one, else fall back to the most
            // recent non-minimized window (never dangling).
            if wm.focused.is_none_or(|f| {
                !live_set.contains(&f)
                    || wm.window(f).is_some_and(|w| {
                        w.state == crate::model::WindowState::Minimized
                            || (!w.sticky && w.workspace != current_id)
                    })
            }) {
                wm.focused = wm.mru.iter().copied().find(|id| {
                    wm.window(*id).is_some_and(|w| {
                        w.state != crate::model::WindowState::Minimized
                            && (w.sticky || w.workspace == current_id)
                    })
                });
            }
        }
    }
}

// ---------- platform entry ----------

/// List real windows from the X11/EWMH window manager.
/// `display` overrides `$DISPLAY`. Read-only; see module docs.
#[cfg(target_os = "linux")]
pub fn list_windows(display: Option<&str>) -> Result<EwmhSnapshot, String> {
    linux::list_windows(display)
}

/// Non-Linux: no EWMH; say so instead of faking a list.
#[cfg(not(target_os = "linux"))]
pub fn list_windows(_display: Option<&str>) -> Result<EwmhSnapshot, String> {
    Err("EWMH listing is X11/Linux only; this host needs the Win32 \
         EnumWindows or macOS Accessibility path (not wired, model only)"
        .into())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::{c_char, c_int, c_long, c_uchar, c_ulong, c_void, CString};

    type Display = c_void;
    type Xid = c_ulong;
    type Atom = c_ulong;

    const XA_WM_NAME: Atom = 39;
    const XA_WM_CLASS: Atom = 67;
    const ANY_PROPERTY_TYPE: Atom = 0;
    const SUCCESS: c_int = 0;
    /// Cap one property read; a hostile/buggy WM must not make
    /// us allocate unbounded memory.
    const MAX_PROP_BYTES: usize = 1 << 20;

    #[repr(C)]
    struct XErrorEvent {
        ty: c_int,
        display: *mut Display,
        resourceid: Xid,
        serial: c_ulong,
        error_code: c_uchar,
        request_code: c_uchar,
        minor_code: c_uchar,
    }

    #[repr(C)]
    struct XWindowAttributes {
        x: c_int,
        y: c_int,
        width: c_int,
        height: c_int,
        border_width: c_int,
        depth: c_int,
        visual: *mut c_void,
        root: Xid,
        class: c_int,
        bit_gravity: c_int,
        win_gravity: c_int,
        backing_store: c_int,
        backing_planes: c_ulong,
        backing_pixel: c_ulong,
        save_under: c_int,
        colormap: Xid,
        map_installed: c_int,
        map_state: c_int,
        all_event_masks: c_long,
        your_event_mask: c_long,
        do_not_propagate_mask: c_long,
        override_redirect: c_int,
        screen: *mut c_void,
    }

    type ErrorHandler = Option<unsafe extern "C" fn(*mut Display, *mut XErrorEvent) -> c_int>;

    #[link(name = "X11")]
    extern "C" {
        fn XOpenDisplay(name: *const c_char) -> *mut Display;
        fn XCloseDisplay(dpy: *mut Display) -> c_int;
        fn XDefaultScreen(dpy: *mut Display) -> c_int;
        fn XRootWindow(dpy: *mut Display, screen: c_int) -> Xid;
        fn XInternAtom(dpy: *mut Display, name: *const c_char, only_if_exists: c_int) -> Atom;
        fn XGetAtomName(dpy: *mut Display, atom: Atom) -> *mut c_char;
        fn XGetWindowProperty(
            dpy: *mut Display,
            w: Xid,
            property: Atom,
            offset: c_long,
            length: c_long,
            delete: c_int,
            req_type: Atom,
            actual_type: *mut Atom,
            actual_format: *mut c_int,
            nitems: *mut c_ulong,
            bytes_after: *mut c_ulong,
            prop: *mut *mut u8,
        ) -> c_int;
        fn XGetWindowAttributes(dpy: *mut Display, w: Xid, attrs: *mut XWindowAttributes) -> c_int;
        fn XTranslateCoordinates(
            dpy: *mut Display,
            src: Xid,
            dest: Xid,
            src_x: c_int,
            src_y: c_int,
            dest_x: *mut c_int,
            dest_y: *mut c_int,
            child: *mut Xid,
        ) -> c_int;
        fn XSetErrorHandler(handler: ErrorHandler) -> ErrorHandler;
        fn XSync(dpy: *mut Display, discard: c_int) -> c_int;
        fn XFree(data: *mut c_void) -> c_int;
    }

    /// Windows can vanish between the client list and the
    /// per-window reads; the default X error handler would
    /// kill the process on BadWindow. Swallow errors for the
    /// duration of the listing, then restore the old handler.
    unsafe extern "C" fn ignore_errors(_dpy: *mut Display, _ev: *mut XErrorEvent) -> c_int {
        0
    }

    struct Conn {
        dpy: *mut Display,
        root: Xid,
        previous_handler: ErrorHandler,
    }

    impl Drop for Conn {
        fn drop(&mut self) {
            unsafe {
                XSync(self.dpy, 0);
                XSetErrorHandler(self.previous_handler);
                XCloseDisplay(self.dpy);
            }
        }
    }

    impl Conn {
        fn atom(&self, name: &str) -> Atom {
            let Ok(c) = CString::new(name) else { return 0 };
            unsafe { XInternAtom(self.dpy, c.as_ptr(), 1) }
        }

        /// Raw property payload: (format, bytes for format 8,
        /// widened values for format 16/32).
        fn prop(&self, win: Xid, atom: Atom) -> Option<(c_int, Vec<u8>, Vec<u64>)> {
            if atom == 0 || win == 0 {
                return None;
            }
            let mut offset: c_long = 0;
            let mut bytes: Vec<u8> = Vec::new();
            let mut values: Vec<u64> = Vec::new();
            let mut format_out: c_int;
            loop {
                let mut actual_type: Atom = 0;
                let mut actual_format: c_int = 0;
                let mut nitems: c_ulong = 0;
                let mut bytes_after: c_ulong = 0;
                let mut prop: *mut u8 = std::ptr::null_mut();
                // length is in 32-bit units.
                let rc = unsafe {
                    XGetWindowProperty(
                        self.dpy,
                        win,
                        atom,
                        offset,
                        16_384,
                        0,
                        ANY_PROPERTY_TYPE,
                        &mut actual_type,
                        &mut actual_format,
                        &mut nitems,
                        &mut bytes_after,
                        &mut prop,
                    )
                };
                if rc != SUCCESS || actual_type == 0 {
                    if !prop.is_null() {
                        unsafe { XFree(prop.cast()) };
                    }
                    return None;
                }
                format_out = actual_format;
                let n = nitems as usize;
                if !prop.is_null() && n > 0 {
                    unsafe {
                        match actual_format {
                            8 => bytes.extend_from_slice(std::slice::from_raw_parts(prop, n)),
                            16 => {
                                let p = prop.cast::<u16>();
                                values.extend((0..n).map(|i| u64::from(*p.add(i))));
                            }
                            32 => {
                                let p = prop.cast::<c_ulong>();
                                values.extend((0..n).map(|i| *p.add(i) as u64));
                            }
                            _ => {}
                        }
                        XFree(prop.cast());
                    }
                }
                let got = match actual_format {
                    8 => n,
                    16 => n * 2,
                    32 => n * 4,
                    _ => 0,
                };
                if bytes_after == 0 || got == 0 || bytes.len() + values.len() * 8 > MAX_PROP_BYTES {
                    break;
                }
                offset += (got / 4).max(1) as c_long;
            }
            Some((format_out, bytes, values))
        }

        fn cardinals_prop(&self, win: Xid, name: &str) -> Option<Vec<u32>> {
            // Format must be exactly 32: a format-8/16 reply
            // decoded as cardinals invents ids/desktops.
            let (format, _, values) = self.prop(win, self.atom(name))?;
            (format == 32).then(|| cardinals(&values))
        }

        fn text_prop(&self, win: Xid, name: &str) -> Option<String> {
            let (format, bytes, _) = self.prop(win, self.atom(name))?;
            if format != 8 {
                return None;
            }
            let s = String::from_utf8_lossy(&bytes)
                .trim_end_matches('\0')
                .to_string();
            (!s.is_empty()).then_some(s)
        }

        fn atom_name(&self, atom: Atom) -> Option<String> {
            if atom == 0 {
                return None;
            }
            unsafe {
                let p = XGetAtomName(self.dpy, atom);
                if p.is_null() {
                    return None;
                }
                let s = std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned();
                XFree(p.cast());
                Some(s)
            }
        }

        fn geometry(&self, win: Xid) -> Option<Geo> {
            let mut attrs: XWindowAttributes = unsafe { std::mem::zeroed() };
            let rc = unsafe { XGetWindowAttributes(self.dpy, win, &mut attrs) };
            if rc == 0 || attrs.width <= 0 || attrs.height <= 0 {
                return None;
            }
            let (mut ax, mut ay) = (attrs.x, attrs.y);
            let mut child: Xid = 0;
            let ok = unsafe {
                XTranslateCoordinates(self.dpy, win, self.root, 0, 0, &mut ax, &mut ay, &mut child)
            };
            if ok == 0 {
                ax = attrs.x;
                ay = attrs.y;
            }
            Some(Geo::new(ax, ay, attrs.width, attrs.height))
        }
    }

    pub fn list_windows(display: Option<&str>) -> Result<EwmhSnapshot, String> {
        let display_name = display
            .map(str::to_string)
            .or_else(|| std::env::var("DISPLAY").ok())
            .filter(|d| !d.is_empty())
            .ok_or("no X11 display: $DISPLAY is unset (model only)")?;
        let c_name = CString::new(display_name.clone())
            .map_err(|_| "display name contains a NUL byte".to_string())?;
        let dpy = unsafe { XOpenDisplay(c_name.as_ptr()) };
        if dpy.is_null() {
            return Err(format!(
                "cannot open X11 display {display_name:?} (model only)"
            ));
        }
        let previous_handler = unsafe { XSetErrorHandler(Some(ignore_errors)) };
        let root = unsafe {
            let screen = XDefaultScreen(dpy);
            XRootWindow(dpy, screen)
        };
        let conn = Conn {
            dpy,
            root,
            previous_handler,
        };

        let supported_atoms = conn
            .prop(root, conn.atom("_NET_SUPPORTED"))
            .map(|(_, _, v)| v)
            .unwrap_or_default();
        let stacking = conn.cardinals_prop(root, "_NET_CLIENT_LIST_STACKING");
        let plain = conn.cardinals_prop(root, "_NET_CLIENT_LIST");
        let client_ids = parse_client_list(stacking.as_deref().or(plain.as_deref()).unwrap_or(&[]));
        let supported = !supported_atoms.is_empty() || plain.is_some() || stacking.is_some();

        let desktop_count = conn
            .cardinals_prop(root, "_NET_NUMBER_OF_DESKTOPS")
            .and_then(|v| v.first().copied())
            .map(|n| (n as usize).clamp(1, 64))
            .unwrap_or(1);
        let current_desktop = conn
            .cardinals_prop(root, "_NET_CURRENT_DESKTOP")
            .and_then(|v| v.first().copied())
            .map(|n| n as usize)
            .filter(|n| *n < desktop_count);
        let desktop_names = conn
            .prop(root, conn.atom("_NET_DESKTOP_NAMES"))
            .map(|(_, bytes, _)| parse_desktop_names(&bytes))
            .unwrap_or_default();
        let workareas = conn
            .cardinals_prop(root, "_NET_WORKAREA")
            .map(|v| parse_workareas(&v))
            .unwrap_or_default();
        let active_window = conn
            .cardinals_prop(root, "_NET_ACTIVE_WINDOW")
            .and_then(|v| v.first().copied())
            .map(u64::from)
            .filter(|id| *id != 0);
        let wm_name = conn
            .cardinals_prop(root, "_NET_SUPPORTING_WM_CHECK")
            .and_then(|v| v.first().copied())
            .map(u64::from)
            .filter(|id| *id != 0)
            .and_then(|check| conn.text_prop(check as Xid, "_NET_WM_NAME"));

        let state_atom = |name: &str| conn.atom(name);
        let hidden = state_atom("_NET_WM_STATE_HIDDEN");
        let max_v = state_atom("_NET_WM_STATE_MAXIMIZED_VERT");
        let max_h = state_atom("_NET_WM_STATE_MAXIMIZED_HORZ");
        let fullscreen = state_atom("_NET_WM_STATE_FULLSCREEN");
        let above = state_atom("_NET_WM_STATE_ABOVE");
        let demands = state_atom("_NET_WM_STATE_DEMANDS_ATTENTION");
        let wm_state_atom = state_atom("WM_STATE");

        let mut windows = Vec::new();
        for id in client_ids {
            let win = id as Xid;
            let title = conn
                .text_prop(win, "_NET_WM_NAME")
                .or_else(|| {
                    conn.prop(win, XA_WM_NAME).map(|(_, bytes, _)| {
                        String::from_utf8_lossy(&bytes)
                            .trim_end_matches('\0')
                            .to_string()
                    })
                })
                .unwrap_or_default();
            let app = conn
                .prop(win, XA_WM_CLASS)
                .map(|(_, bytes, _)| {
                    let (instance, class) = parse_wm_class(&bytes);
                    if class.is_empty() {
                        instance
                    } else {
                        class
                    }
                })
                .unwrap_or_default();
            let desktop = desktop_or_current(
                conn.cardinals_prop(win, "_NET_WM_DESKTOP")
                    .and_then(|v| v.first().copied()),
                desktop_count,
                current_desktop,
            );
            let pid = conn
                .cardinals_prop(win, "_NET_WM_PID")
                .and_then(|v| v.first().copied())
                .filter(|p| *p != 0);
            let state_values = conn
                .prop(win, conn.atom("_NET_WM_STATE"))
                .map(|(_, _, v)| v)
                .unwrap_or_default();
            let has = |a: Atom| a != 0 && state_values.contains(&(a as u64));
            // ICCCM WM_STATE: 3 = IconicState (minimized).
            let iconic = conn
                .prop(win, wm_state_atom)
                .and_then(|(_, _, v)| v.first().copied())
                .is_some_and(|s| s == 3);
            let state_atoms = state_values
                .iter()
                .filter_map(|a| conn.atom_name(*a as Atom))
                .collect();
            windows.push(EwmhWindow {
                id,
                title,
                app,
                desktop,
                pid,
                rect: conn.geometry(win),
                minimized: has(hidden) || iconic,
                maximized: has(max_v) && has(max_h),
                fullscreen: has(fullscreen),
                always_on_top: has(above),
                urgent: has(demands),
                state_atoms,
            });
        }

        Ok(EwmhSnapshot {
            display: display_name,
            supported,
            wm_name,
            active_window,
            current_desktop,
            desktop_count,
            desktop_names,
            workareas,
            windows,
        })
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_summary_sanitizes_and_never_overflows() {
        let mut s = snap();
        s.wm_name = Some("x\nFAKE\u{202e}\u{1b}[2J".into());
        s.display = ":99\nforged".into();
        let out = s.summary();
        assert!(
            !out.contains('\n') && !out.contains('\u{202e}') && !out.contains('\u{1b}'),
            "{out:?}"
        );
        s.current_desktop = Some(usize::MAX);
        assert!(
            s.summary().contains("current ?")
                || s.summary().contains("current 18446744073709551616")
        );
    }
    use super::*;

    fn snap() -> EwmhSnapshot {
        EwmhSnapshot {
            display: ":99".into(),
            supported: true,
            wm_name: Some("Openbox".into()),
            active_window: Some(0x200),
            current_desktop: Some(1),
            desktop_count: 3,
            desktop_names: vec!["Code".into(), "Web".into(), "Chat".into()],
            workareas: vec![Geo::new(0, 0, 1920, 1040); 3],
            windows: vec![
                EwmhWindow {
                    id: 0x100,
                    title: "Files".into(),
                    app: "CrabbyFiles".into(),
                    desktop: Some(0),
                    pid: Some(42),
                    rect: Some(Geo::new(10, 10, 800, 600)),
                    minimized: false,
                    maximized: false,
                    fullscreen: false,
                    always_on_top: false,
                    urgent: true,
                    state_atoms: vec!["_NET_WM_STATE_DEMANDS_ATTENTION".into()],
                },
                EwmhWindow {
                    id: 0x200,
                    title: "Browser".into(),
                    app: "Firefox".into(),
                    desktop: Some(1),
                    pid: None,
                    rect: Some(Geo::new(0, 0, 1920, 1040)),
                    minimized: false,
                    maximized: true,
                    fullscreen: false,
                    always_on_top: false,
                    urgent: false,
                    state_atoms: vec![],
                },
                EwmhWindow {
                    id: 0x300,
                    title: String::new(),
                    app: String::new(),
                    desktop: None,
                    pid: None,
                    rect: None,
                    minimized: true,
                    maximized: false,
                    fullscreen: false,
                    always_on_top: true,
                    urgent: false,
                    state_atoms: vec![],
                },
            ],
        }
    }

    #[test]
    fn parsers_are_exact() {
        assert_eq!(parse_client_list(&[10, 0, 20, 10]), vec![10, 20]);
        assert_eq!(desktop_of(0xFFFF_FFFF, 4), Some(None));
        assert_eq!(desktop_of(2, 4), Some(Some(2)));
        assert_eq!(desktop_of(7, 4), None);
        assert_eq!(
            parse_desktop_names(b"Code\0Web\0"),
            vec!["Code".to_string(), "Web".to_string()]
        );
        assert!(parse_desktop_names(b"").is_empty());
        assert_eq!(
            parse_wm_class(b"firefox\0Firefox\0"),
            ("firefox".to_string(), "Firefox".to_string())
        );
        assert_eq!(parse_wm_class(b"only\0"), ("only".into(), String::new()));
        assert_eq!(
            parse_workareas(&[0, 0, 1920, 1040, 5]),
            vec![Geo::new(0, 0, 1920, 1040)]
        );
        assert_eq!(cardinals(&[1, 0xFFFF_FFFF]), vec![1, 0xFFFF_FFFF]);
    }

    #[test]
    fn sync_into_model_is_single_source() {
        let mut wm = crate::model::demo_wm();
        sync_into(&mut wm, &snap());
        // Demo windows are gone; exactly the real ones remain.
        assert_eq!(wm.windows.len(), 3);
        assert_eq!(wm.workspaces.len(), 4, "grow-only: demo had 4");
        assert_eq!(wm.workspaces[1].name, "Web");
        assert_eq!(wm.focused, Some(0x200));
        assert_eq!(wm.mru.first(), Some(&0x200));
        let sticky = wm.window(0x300).unwrap();
        assert!(sticky.sticky);
        assert_eq!(sticky.title, "(untitled)");
        assert_eq!(sticky.state, crate::model::WindowState::Minimized);
        assert!(sticky.always_on_top);
        assert!(wm.window(0x100).unwrap().urgent);
        assert_eq!(
            wm.window(0x200).unwrap().state,
            crate::model::WindowState::Maximized
        );
        // Current desktop is index 1 on the primary monitor.
        let mon = wm.primary_monitor().unwrap();
        assert_eq!(mon.workspace, wm.workspaces[1].id);
        // Re-sync with a window closed: it disappears, focus
        // repairs to a survivor instead of dangling.
        let mut next = snap();
        next.windows.retain(|w| w.id != 0x200);
        next.active_window = None;
        sync_into(&mut wm, &next);
        assert_eq!(wm.windows.len(), 2);
        // Survivors are hidden-desktop and minimized-sticky:
        // focus repairs to none, never to an invisible or
        // minimized window (proof22).
        assert_eq!(wm.focused, None);
    }

    #[test]
    fn unsupported_snapshot_says_model_only() {
        let mut s = snap();
        s.supported = false;
        s.windows.clear();
        assert!(s.summary().contains("model only"));
        assert!(snap().summary().contains("Openbox"));
    }

    /// Live check, opt-in: point CRABBY_WM_EWMH_DISPLAY at an
    /// X server (Xvfb is enough for the unsupported path) and
    /// this asserts the reader opens it without panicking.
    #[test]
    fn live_display_when_requested() {
        let Ok(display) = std::env::var("CRABBY_WM_EWMH_DISPLAY") else {
            return;
        };
        let snap = list_windows(Some(&display)).expect("open test display");
        assert_eq!(snap.display, display);
        assert!(snap.desktop_count >= 1);
    }
    #[test]
    fn proof62_cardinals_workareas_names_fail_closed() {
        // >u32 must not truncate into a different window id.
        assert!(cardinals(&[0x1_0000_0001, 7]).is_empty());
        // Workarea dims/origins beyond i32 must not wrap negative.
        assert!(parse_workareas(&[0, 0, 0xFFFF_FFFF, 100]).is_empty());
        assert!(parse_workareas(&[0x8000_0000, 0, 100, 100]).is_empty());
        assert!(parse_workareas(&[0, 0, 0, 100]).is_empty());
        // Format/bidi chars stripped; oversized name lists capped.
        assert_eq!(
            parse_desktop_names("A\u{202e}B\0".as_bytes()),
            vec!["AB".to_string()]
        );
        assert!(parse_desktop_names(&vec![b'a'; 100_000])
            .iter()
            .all(|n| n.chars().count() <= 64));
        // Format chars stripped from a well-shaped pair; a
        // third segment is not WM_CLASS shape and refuses whole.
        assert_eq!(
            parse_wm_class("a\u{200b}b\0C\u{feff}d\0".as_bytes()),
            ("ab".into(), "Cd".into())
        );
        assert_eq!(
            parse_wm_class("a\u{200b}b\0C\u{feff}d\0extra\0".as_bytes()),
            (String::new(), String::new())
        );
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn invalid_desktop_is_not_sticky() {
        assert_eq!(desktop_or_current(Some(0xFFFF_FFFF), 4, Some(1)), None);
        assert_eq!(desktop_or_current(None, 4, Some(1)), None);
        assert_eq!(desktop_or_current(Some(2), 4, Some(1)), Some(2));
        // Out of range: current desktop, never sticky.
        assert_eq!(desktop_or_current(Some(7), 4, Some(1)), Some(1));
        assert_eq!(desktop_or_current(Some(7), 4, None), Some(0));
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;
    #[test]
    fn proof10_cardinals_no_truncation_alias() {
        assert_eq!(cardinals(&[1, 0xFFFF_FFFF]), vec![1, 0xFFFF_FFFF]);
        // A value above u32 must not wrap into another window id.
        assert_eq!(cardinals(&[0x1_0000_0001]), Vec::<u32>::new());
        assert!(
            cardinals(&[7, 0x1_0000_0000, 9]).is_empty(),
            "positional shift"
        );
    }
    #[test]
    fn proof10_workareas_and_names_bounded() {
        // Width/height that wrap negative as i32 are not a workarea.
        assert!(parse_workareas(&[0, 0, 0xFFFF_FFFF, 1040]).is_empty());
        assert!(parse_workareas(&[0x8000_0000, 0, 1920, 1040]).is_empty());
        assert_eq!(parse_workareas(&[0, 0, 1920, 1040]).len(), 1);
        // Interior empty desktop names and unbounded floods.
        assert_eq!(
            parse_desktop_names(b"Code\0\0Web\0"),
            vec!["Code".to_string()]
        );
        let flood = vec![b'x'; 100_000];
        let names = parse_desktop_names(&flood);
        assert!(names.iter().all(|n| n.len() <= 256), "unbounded name kept");
        // WM_CLASS with a third segment is not instance/class.
        assert_eq!(
            parse_wm_class(b"a\0B\0evil\0"),
            (String::new(), String::new())
        );
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_positional_properties_never_shift() {
        assert!(
            cardinals(&[4_294_967_296, 2]).is_empty(),
            "invalid cardinal shifted later values"
        );
        assert_eq!(cardinals(&[7, 9]), vec![7, 9]);
        assert!(
            parse_workareas(&[0, 0, 0, 1040, 1920, 0, 1920, 1040]).is_empty(),
            "invalid quad shifted desktop 1 into slot 0"
        );
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_unsupported_snapshot_never_syncs() {
        let mut wm = Wm::new();
        let snap = EwmhSnapshot {
            display: ":99".into(),
            supported: false,
            wm_name: None,
            active_window: Some(0x200),
            current_desktop: Some(3),
            desktop_count: 4,
            desktop_names: vec![],
            workareas: vec![],
            windows: vec![EwmhWindow {
                id: 0x200,
                title: "Forged".into(),
                app: "Firefox".into(),
                desktop: Some(99),
                pid: None,
                rect: None,
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: vec![],
            }],
        };
        sync_into(&mut wm, &snap);
        assert!(
            wm.windows.is_empty(),
            "unsupported snapshot imported windows"
        );
        assert_eq!(
            wm.workspaces.len(),
            1,
            "unsupported snapshot grew workspaces"
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_sync_duplicate_window_ids_refused_whole() {
        let mut wm = Wm::default();
        let before_windows = wm.windows.len();
        let before_workspaces = wm.workspaces.len();
        let win = |title: &str| EwmhWindow {
            id: 0x100,
            title: title.into(),
            app: "App".into(),
            desktop: Some(0),
            pid: None,
            rect: None,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
            urgent: false,
            state_atoms: vec![],
        };
        let snap = EwmhSnapshot {
            display: ":99".into(),
            supported: true,
            wm_name: Some("Openbox".into()),
            active_window: Some(0x100),
            current_desktop: Some(0),
            desktop_count: 3,
            desktop_names: vec!["Code".into()],
            workareas: vec![],
            windows: vec![win("First"), win("Second")],
        };
        sync_into(&mut wm, &snap);
        assert_eq!(
            wm.windows.len(),
            before_windows,
            "duplicate-id sync mutated model"
        );
        assert_eq!(
            wm.workspaces.len(),
            before_workspaces,
            "duplicate-id sync grew workspaces"
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    fn win(id: u64, desktop: Option<usize>) -> EwmhWindow {
        EwmhWindow {
            id,
            title: format!("w{id}"),
            app: "app".into(),
            desktop,
            pid: None,
            rect: None,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
            urgent: false,
            state_atoms: Vec::new(),
        }
    }

    fn snap(windows: Vec<EwmhWindow>) -> EwmhSnapshot {
        EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: None,
            current_desktop: Some(0),
            desktop_count: 2,
            desktop_names: vec!["one".into(), "two".into()],
            workareas: Vec::new(),
            windows,
        }
    }

    #[test]
    fn proof18_sync_refused_window_leaves_no_dangling_focus_mru_z() {
        let mut bad = win(101, Some(0));
        bad.minimized = true;
        bad.maximized = true;
        bad.fullscreen = true;
        let mut s = snap(vec![bad, win(102, Some(0))]);
        s.active_window = Some(101);
        let mut wm = Wm::new();
        sync_into(&mut wm, &s);
        assert!(wm.window(101).is_none(), "contradictory window imported");
        assert_ne!(wm.focused, Some(101), "dangling focus on refused window");
        assert!(!wm.mru.contains(&101), "dangling mru: {:?}", wm.mru);
        assert!(!wm.z_order.contains(&101), "dangling z: {:?}", wm.z_order);
    }

    #[test]
    fn proof18_sync_out_of_range_desktop_lands_on_current_not_last() {
        let s = snap(vec![win(101, Some(99))]);
        let mut wm = Wm::new();
        sync_into(&mut wm, &s);
        let w = wm.window(101).expect("window imported");
        assert_eq!(
            w.workspace, wm.workspaces[0].id,
            "out-of-range desktop clamped to last workspace"
        );
    }

    #[test]
    fn proof18_desktop_names_control_only_name_does_not_shift() {
        let names = parse_desktop_names(b"one\0\x01\x02\0three\0");
        assert_eq!(names, vec!["one".to_string()], "{names:?}");
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_sync_refused_existing_window_not_retained_focused() {
        fn win(id: u64) -> EwmhWindow {
            EwmhWindow {
                id,
                title: format!("w{id}"),
                app: "app".into(),
                desktop: Some(0),
                pid: None,
                rect: None,
                minimized: false,
                maximized: true,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: Vec::new(),
            }
        }
        fn snap(windows: Vec<EwmhWindow>) -> EwmhSnapshot {
            EwmhSnapshot {
                display: ":0".into(),
                supported: true,
                wm_name: None,
                active_window: Some(0x200),
                current_desktop: Some(0),
                desktop_count: 1,
                desktop_names: vec!["one".into()],
                workareas: Vec::new(),
                windows,
            }
        }
        let mut wm = Wm::new();
        sync_into(&mut wm, &snap(vec![win(0x200)]));
        assert_eq!(wm.focused, Some(0x200));
        let mut bad = win(0x200);
        bad.minimized = true;
        bad.title = "New".into();
        sync_into(&mut wm, &snap(vec![bad]));
        assert!(
            wm.window(0x200).is_none(),
            "refused record retained stale window"
        );
        assert_ne!(wm.focused, Some(0x200));
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_sync_minimized_active_window_not_focused() {
        let mut wm = crate::model::demo_wm();
        let snap = EwmhSnapshot {
            display: ":0".into(),
            supported: true,
            wm_name: None,
            active_window: Some(42),
            current_desktop: Some(0),
            desktop_count: 1,
            desktop_names: vec![],
            workareas: vec![],
            windows: vec![EwmhWindow {
                id: 42,
                title: "t".into(),
                app: "App".into(),
                desktop: Some(0),
                pid: None,
                rect: Some(Geo::new(0, 0, 800, 600)),
                minimized: true,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: vec![],
            }],
        };
        sync_into(&mut wm, &snap);
        assert_ne!(wm.focused, Some(42), "focused minimized window");
    }
}

#[cfg(test)]
mod proof105_tests {
    use super::*;
    #[test]
    fn proof105_clean_prop_text_canonical_set() {
        // Narrower list missed Hangul/Khmer fillers, Mongolian
        // separators, deprecated formats, braille blank and
        // shorthand/musical format controls.
        let raw =
            "Wo\u{115f}rk\u{17b4}\u{180b}\u{206a}\u{2800}\u{3164}\u{ffa0}\u{1bca0}\u{1d173}\0";
        assert_eq!(
            parse_desktop_names(raw.as_bytes()),
            vec!["Work".to_string()]
        );
        let (inst, class) = parse_wm_class("fi\u{180f}re\0Fire\u{1bca1}fox\0".as_bytes());
        assert_eq!((inst.as_str(), class.as_str()), ("fire", "Firefox"));
    }
}

#[cfg(test)]
mod proof149_tests {
    use super::*;
    #[test]
    fn proof149_desktop_count_zero_fabricates_nothing() {
        // Pins: sticky and in-range desktops with a real count.
        assert_eq!(desktop_of(0xFFFF_FFFF, 4), Some(None));
        assert_eq!(desktop_of(0, 4), Some(Some(0)));
        // A zero desktop count is corrupt/absent, not a
        // one-desktop session: desktop 0 must not be minted,
        // and the current-desktop fallback must not invent it.
        assert_eq!(desktop_of(0, 0), None);
        assert_eq!(desktop_or_current(Some(0), 0, None), None);
        assert_eq!(desktop_or_current(Some(7), 0, Some(0)), None);
        // Sticky stays sticky even with no count.
        assert_eq!(desktop_of(0xFFFF_FFFF, 0), Some(None));
        assert_eq!(desktop_or_current(Some(0xFFFF_FFFF), 0, None), None);
    }
}
