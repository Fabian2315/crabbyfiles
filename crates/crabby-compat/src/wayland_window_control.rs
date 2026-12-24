//! Native Wayland window control (Leap 8): apply host
//! focus/close requests to guest windows directly, the
//! in-guest counterpart of the window-control seam and the
//! Wayland sibling of [`crate::x11_window_control`].
//!
//! Until now the seam only recorded validated host requests
//! to a file for a sync script to apply with external tools
//! (`swaymsg`, `hyprctl`). This module speaks the Wayland
//! wire protocol directly over the compositor socket — pure
//! std, no spawn, no libwayland — and sends the
//! `zwlr_foreign_toplevel_handle_v1` requests a wlroots-style
//! compositor acts on: `activate` (with a `wl_seat`) to
//! focus, `close` to close.
//!
//! Why requests match by title, not by id:
//! `zwlr_foreign_toplevel_handle_v1` object ids are
//! connection-local. The id the windows feed reported for a
//! window ([`crate::wayland_enum`]) names a handle object on
//! the *enumerator's* connection; on this module's fresh
//! connection the same window carries a different,
//! server-allocated id, so the feed id cannot be acted on
//! directly. Instead the caller passes the exact title the
//! feed reported for that id, this module re-enumerates the
//! handles on its own connection, and it acts only when
//! exactly one live handle's sanitized title equals the
//! requested title byte for byte.
//!
//! Honesty rules:
//! - The socket is `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`
//!   (default `wayland-0`), resolved by
//!   [`crate::wayland_enum::resolve_wayland_socket`] with the
//!   enumerator's identical refusal rules.
//! - A compositor that does not offer
//!   `zwlr_foreign_toplevel_manager_v1` (GNOME/KDE today) is
//!   an error naming the gap, not a silent no-op. `wl_seat`
//!   is required only when a focus request is in the batch
//!   (`activate` takes a seat); a close-only batch works
//!   without one, and the seat is not even bound then.
//! - A title matching zero live handles (window gone,
//!   retitled, closed, or minimized since the feed announced
//!   it) or more than one (two windows share the title, so
//!   picking either could focus or close the wrong one) is
//!   refused and counted in `refused_unknown`; nothing is
//!   sent for it, never a guess. Closed and minimized handles
//!   never match: the feed does not announce them, so they
//!   are not the announced window. Untitled handles never
//!   match either.
//! - Sending is best-effort: the compositor may ignore a
//!   request (focus policy, a window that vanished
//!   mid-apply). `applied` counts requests sent and
//!   confirmed error-free by a `wl_display.sync` barrier
//!   before returning, not windows proven focused or closed;
//!   the host confirms outcomes via the window announcements
//!   it already receives. Duplicate requests in one batch
//!   are applied as asked (the CLI/sync layer dedupes
//!   upstream); if the same handle was already closed
//!   earlier in the batch the later request is still sent,
//!   best-effort, and counted the same way.
//! - Every read is bounded and timed exactly as in the
//!   enumerator; a hostile or broken compositor can refuse
//!   or stall the apply, never hang it or grow it without
//!   limit. Protocol errors from `wl_display` surface as
//!   errors, never as applied requests. The request batch
//!   itself is capped at [`MAX_WINDOW_CONTROL_REQUESTS`],
//!   and a bad batch (zero id, empty or control-bearing
//!   title, over the cap) is refused before connecting.
//! - Evidence so far is fixture-only: the tests drive a
//!   scripted compositor over a Unix socket. No real
//!   compositor has confirmed focus/close through this path
//!   yet, and none is claimed.

use crate::wayland_enum::{resolve_wayland_socket, DEFAULT_WAYLAND_TIMEOUT};
use crate::window_feed::sanitize_title;
use crate::x11_window_control::{
    WindowControlAction, WindowControlReport, MAX_WINDOW_CONTROL_REQUESTS,
};
#[cfg(unix)]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

const MANAGER_INTERFACE: &str = "zwlr_foreign_toplevel_manager_v1";
const SEAT_INTERFACE: &str = "wl_seat";
/// Highest manager version this client binds (v3 adds handle
/// destroy; the requests used here exist since v1).
const MANAGER_MAX_VERSION: u32 = 3;
/// The seat object id is only passed to `activate`; no seat
/// events are read, so the oldest version suffices.
const SEAT_MAX_VERSION: u32 = 1;
const MAX_MESSAGE_BYTES: usize = 256 * 1024;
const MAX_MESSAGES: usize = 16384;
const MAX_HANDLES: usize = 1024;
/// Server-allocated Wayland object ids start here; a handle
/// id below it is in the client-allocated range and would
/// collide with this client's own objects (display/registry/
/// manager/seat/callbacks) — acting on it could send
/// activate/close to the wrong object, so it is refused.
const SERVER_ID_MIN: u32 = 0xff00_0000;

// Object ids allocated by this client. Server-allocated
// handle ids start at 0xff000000 in the Wayland protocol,
// so these small ids cannot collide with a handle id.
const ID_DISPLAY: u32 = 1;
const ID_REGISTRY: u32 = 2;
const ID_SYNC1: u32 = 3;
const ID_MANAGER: u32 = 4;
const ID_SEAT: u32 = 5;
const ID_SYNC2: u32 = 6;
const ID_SYNC3: u32 = 7;

// zwlr_foreign_toplevel_handle_v1 state enum.
const STATE_MINIMIZED: u32 = 1;

// zwlr_foreign_toplevel_handle_v1 request opcodes.
const HANDLE_ACTIVATE: u16 = 4;
const HANDLE_CLOSE: u16 = 5;

/// One window-control request: ask the compositor to focus
/// or close the window the feed announced as `id` with
/// exactly this `title`. The `id` is the feed's
/// connection-local handle id, carried for correlation and
/// validation only — matching on this connection is by
/// exact unique title, as the module docs explain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaylandWindowControlRequest {
    pub action: WindowControlAction,
    pub id: u32,
    pub title: String,
}

/// Fail fast on a batch that can never be sent as asked —
/// over the request ceiling, a zero window id, or a title
/// that cannot be a feed title (empty/whitespace-only, or
/// carrying control characters the feed sanitizer would
/// have removed) — before connecting, so a bad batch never
/// touches the compositor.
fn validate_requests(requests: &[WaylandWindowControlRequest]) -> Result<(), String> {
    if requests.len() > MAX_WINDOW_CONTROL_REQUESTS {
        return Err(format!(
            "{} window-control requests, over the {MAX_WINDOW_CONTROL_REQUESTS} cap",
            requests.len()
        ));
    }
    for request in requests {
        if request.id == 0 {
            return Err(format!(
                "window-control {} request for window id 0",
                request.action.label()
            ));
        }
        if request.title.trim().is_empty() {
            return Err(format!(
                "window-control {} request for window id {} has an empty title; \
                 Wayland control matches by exact title",
                request.action.label(),
                request.id
            ));
        }
        if request.title.chars().any(char::is_control) {
            return Err(format!(
                "window-control {} request for window id {} has a title with \
                 control characters; feed titles are sanitized, so it can \
                 never match",
                request.action.label(),
                request.id
            ));
        }
    }
    Ok(())
}

/// Apply focus/close `requests` on the compositor named by
/// `display` (`None` = `$WAYLAND_DISPLAY` or `wayland-0`),
/// locating the socket under `$XDG_RUNTIME_DIR`. An empty
/// batch is a no-op success and does not connect.
pub fn apply_wayland_window_control(
    display: Option<&str>,
    requests: &[WaylandWindowControlRequest],
) -> Result<WindowControlReport, String> {
    validate_requests(requests)?;
    if requests.is_empty() {
        return Ok(WindowControlReport::default());
    }
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let env_display;
    let display = match display {
        Some(d) => Some(d),
        None => {
            env_display = std::env::var("WAYLAND_DISPLAY").ok();
            env_display.as_deref()
        }
    };
    let socket = resolve_wayland_socket(display, runtime.as_deref())?;
    apply_wayland_window_control_at(&socket, DEFAULT_WAYLAND_TIMEOUT, requests)
}

#[cfg(not(unix))]
pub fn apply_wayland_window_control_at(
    _socket: &Path,
    _timeout: Duration,
    requests: &[WaylandWindowControlRequest],
) -> Result<WindowControlReport, String> {
    validate_requests(requests)?;
    if requests.is_empty() {
        return Ok(WindowControlReport::default());
    }
    Err("Wayland window control needs a Unix socket; unsupported on this platform".into())
}

/// Apply focus/close `requests` over the compositor
/// listening on `socket`. Split from
/// [`apply_wayland_window_control`] so tests can drive a
/// fixture compositor. An empty batch is a no-op success
/// and does not connect.
#[cfg(unix)]
pub fn apply_wayland_window_control_at(
    socket: &Path,
    timeout: Duration,
    requests: &[WaylandWindowControlRequest],
) -> Result<WindowControlReport, String> {
    validate_requests(requests)?;
    if requests.is_empty() {
        return Ok(WindowControlReport::default());
    }
    let stream = UnixStream::connect(socket)
        .map_err(|e| format!("cannot connect to Wayland socket {}: {e}", socket.display()))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| format!("cannot set Wayland socket timeouts: {e}"))?;
    let mut conn = Conn {
        stream,
        buf: Vec::new(),
        messages: 0,
    };
    conn.apply(requests)
}

#[cfg(unix)]
struct Conn {
    stream: UnixStream,
    buf: Vec<u8>,
    messages: usize,
}

#[cfg(unix)]
#[derive(Default)]
struct Toplevel {
    title: Option<String>,
    minimized: bool,
    closed: bool,
}

#[cfg(unix)]
impl Conn {
    fn apply(
        &mut self,
        requests: &[WaylandWindowControlRequest],
    ) -> Result<WindowControlReport, String> {
        let needs_seat = requests
            .iter()
            .any(|r| r.action == WindowControlAction::Focus);
        // wl_display.get_registry(2), wl_display.sync(3).
        self.send(ID_DISPLAY, 1, &ID_REGISTRY.to_ne_bytes())?;
        self.send(ID_DISPLAY, 0, &ID_SYNC1.to_ne_bytes())?;
        let mut manager: Option<(u32, u32)> = None; // (name, version)
        let mut seat: Option<(u32, u32)> = None;
        self.read_until_callback(ID_SYNC1, &mut |id, opcode, body| {
            if id == ID_REGISTRY && opcode == 0 {
                let mut cur = Cursor::new(body);
                let name = cur.u32()?;
                let interface = cur.string()?;
                let version = cur.u32()?;
                match interface.as_str() {
                    MANAGER_INTERFACE => manager = Some((name, version)),
                    SEAT_INTERFACE => seat = Some((name, version)),
                    _ => {}
                }
            }
            Ok(())
        })?;
        let (name, version) = manager.ok_or_else(|| {
            format!(
                "compositor does not offer {MANAGER_INTERFACE}; \
                 native window control is unavailable on this compositor \
                 (apply requests with swaymsg/hyprctl instead)"
            )
        })?;
        // wl_registry.bind(name, interface, version, new_id).
        self.bind(
            name,
            MANAGER_INTERFACE,
            version.min(MANAGER_MAX_VERSION),
            ID_MANAGER,
        )?;
        if needs_seat {
            let (name, version) = seat.ok_or_else(|| {
                format!(
                    "compositor does not offer {SEAT_INTERFACE}; \
                     cannot activate (focus) windows on this compositor"
                )
            })?;
            self.bind(name, SEAT_INTERFACE, version.min(SEAT_MAX_VERSION), ID_SEAT)?;
        }
        self.send(ID_DISPLAY, 0, &ID_SYNC2.to_ne_bytes())?;
        let mut handles: BTreeMap<u32, Toplevel> = BTreeMap::new();
        self.read_until_callback(ID_SYNC2, &mut |id, opcode, body| {
            if id == ID_MANAGER && opcode == 0 {
                // toplevel event: new handle id.
                let mut cur = Cursor::new(body);
                let handle = cur.u32()?;
                if handle < SERVER_ID_MIN {
                    return Err(format!(
                        "compositor sent handle id {handle} outside the \
                         server-allocated range (>= {SERVER_ID_MIN:#x}); refusing"
                    ));
                }
                if handles.contains_key(&handle) {
                    return Err(format!("compositor sent duplicate handle id {handle}"));
                }
                if handles.len() >= MAX_HANDLES {
                    return Err(format!(
                        "compositor lists over {MAX_HANDLES} toplevels; refusing"
                    ));
                }
                handles.insert(handle, Toplevel::default());
                return Ok(());
            }
            if let Some(top) = handles.get_mut(&id) {
                let mut cur = Cursor::new(body);
                match opcode {
                    0 => top.title = Some(cur.string()?),
                    1 => {
                        let _app_id = cur.string()?;
                    }
                    4 => {
                        let states = cur.array_u32()?;
                        top.minimized = states.contains(&STATE_MINIMIZED);
                    }
                    6 => top.closed = true,
                    // output_enter/leave, done, parent: no
                    // control-relevant state.
                    _ => {}
                }
            }
            Ok(())
        })?;

        let mut report = WindowControlReport::default();
        for request in requests {
            // Exactly one live handle whose sanitized title
            // is the requested title, or the request is
            // refused unsent: zero matches means the window
            // is gone or retitled, several means acting
            // could hit the wrong window.
            let mut matched: Option<u32> = None;
            let mut ambiguous = false;
            for (handle, top) in &handles {
                if top.closed || top.minimized {
                    continue;
                }
                let Some(title) = top.title.as_deref().and_then(sanitize_title) else {
                    continue;
                };
                if title == request.title {
                    if matched.is_some() {
                        ambiguous = true;
                        break;
                    }
                    matched = Some(*handle);
                }
            }
            let Some(handle) = matched.filter(|_| !ambiguous) else {
                report.refused_unknown += 1;
                continue;
            };
            match request.action {
                WindowControlAction::Focus => {
                    self.send(handle, HANDLE_ACTIVATE, &ID_SEAT.to_ne_bytes())?;
                }
                WindowControlAction::Close => {
                    self.send(handle, HANDLE_CLOSE, &[])?;
                }
            }
            report.applied += 1;
        }

        if report.applied > 0 {
            // Sync barrier: activate/close have no reply, so
            // a queued wl_display error (e.g. for a handle
            // that vanished mid-apply) would otherwise
            // surface on some later read or never. A sync
            // round-trip flushes it here; if it errors, no
            // applied count is claimed.
            self.send(ID_DISPLAY, 0, &ID_SYNC3.to_ne_bytes())?;
            self.read_until_callback(ID_SYNC3, &mut |_, _, _| Ok(()))?;
        }
        Ok(report)
    }

    /// wl_registry.bind(name, interface, version, new_id).
    fn bind(
        &mut self,
        name: u32,
        interface: &str,
        version: u32,
        new_id: u32,
    ) -> Result<(), String> {
        let mut body = Vec::new();
        body.extend_from_slice(&name.to_ne_bytes());
        push_string(&mut body, interface);
        body.extend_from_slice(&version.to_ne_bytes());
        body.extend_from_slice(&new_id.to_ne_bytes());
        self.send(ID_REGISTRY, 0, &body)
    }

    fn send(&mut self, id: u32, opcode: u16, body: &[u8]) -> Result<(), String> {
        let size = 8 + body.len();
        let mut msg = Vec::with_capacity(size);
        msg.extend_from_slice(&id.to_ne_bytes());
        msg.extend_from_slice(&(((size as u32) << 16) | opcode as u32).to_ne_bytes());
        msg.extend_from_slice(body);
        self.stream
            .write_all(&msg)
            .map_err(|e| format!("writing to Wayland socket failed: {e}"))
    }

    /// Read events until `wl_callback.done` for `callback`,
    /// dispatching every other event to `on_event`.
    fn read_until_callback(
        &mut self,
        callback: u32,
        on_event: &mut dyn FnMut(u32, u16, &[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        loop {
            let (id, opcode, body) = self.next_message()?;
            if id == ID_DISPLAY && opcode == 0 {
                let mut cur = Cursor::new(&body);
                let object = cur.u32().unwrap_or(0);
                let code = cur.u32().unwrap_or(0);
                let message = cur.string().unwrap_or_default();
                return Err(format!(
                    "compositor protocol error on object {object} (code {code}): {message}"
                ));
            }
            if id == callback && opcode == 0 {
                return Ok(());
            }
            on_event(id, opcode, &body)?;
        }
    }

    fn next_message(&mut self) -> Result<(u32, u16, Vec<u8>), String> {
        loop {
            if self.buf.len() >= 8 {
                let id = u32::from_ne_bytes(self.buf[0..4].try_into().unwrap());
                let word = u32::from_ne_bytes(self.buf[4..8].try_into().unwrap());
                let size = (word >> 16) as usize;
                let opcode = (word & 0xffff) as u16;
                if size < 8 || size > MAX_MESSAGE_BYTES {
                    return Err(format!(
                        "compositor sent a message with implausible size {size}"
                    ));
                }
                if self.buf.len() >= size {
                    let body = self.buf[8..size].to_vec();
                    self.buf.drain(..size);
                    self.messages += 1;
                    if self.messages > MAX_MESSAGES {
                        return Err(format!(
                            "compositor sent over {MAX_MESSAGES} messages; refusing"
                        ));
                    }
                    return Ok((id, opcode, body));
                }
            }
            let mut chunk = [0u8; 8192];
            let n = self
                .stream
                .read(&mut chunk)
                .map_err(|e| format!("reading from Wayland socket failed: {e}"))?;
            if n == 0 {
                return Err("compositor closed the connection mid-apply".into());
            }
            self.buf.extend_from_slice(&chunk[..n]);
            if self.buf.len() > MAX_MESSAGE_BYTES + 8192 {
                return Err("compositor sent an oversized message stream".into());
            }
        }
    }
}

#[cfg(unix)]
fn push_string(body: &mut Vec<u8>, s: &str) {
    let len = s.len() + 1; // NUL-terminated on the wire.
    body.extend_from_slice(&(len as u32).to_ne_bytes());
    body.extend_from_slice(s.as_bytes());
    body.push(0);
    while body.len() % 4 != 0 {
        body.push(0);
    }
}

#[cfg(unix)]
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

#[cfg(unix)]
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn u32(&mut self) -> Result<u32, String> {
        let end = self.pos + 4;
        let raw = self
            .bytes
            .get(self.pos..end)
            .ok_or("truncated Wayland message")?;
        self.pos = end;
        Ok(u32::from_ne_bytes(raw.try_into().unwrap()))
    }

    fn string(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        if len == 0 {
            return Ok(String::new());
        }
        let end = self.pos + len;
        let raw = self
            .bytes
            .get(self.pos..end)
            .ok_or("truncated Wayland string")?;
        // Wire strings are NUL-terminated; the length counts
        // the terminator.
        let text = raw.strip_suffix(&[0]).unwrap_or(raw);
        let text = String::from_utf8_lossy(text).into_owned();
        self.pos = end + (4 - len % 4) % 4;
        Ok(text)
    }

    fn array_u32(&mut self) -> Result<Vec<u32>, String> {
        let len = self.u32()? as usize;
        if len % 4 != 0 || len > 4096 {
            return Err(format!("implausible Wayland array length {len}"));
        }
        let mut out = Vec::with_capacity(len / 4);
        for _ in 0..len / 4 {
            out.push(self.u32()?);
        }
        Ok(out)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// One scripted toplevel for the fixture compositor.
    struct HandleSpec {
        id: u32,
        title: Option<&'static str>,
        states: &'static [u32],
        closed: bool,
    }

    fn handle(id: u32, title: &'static str) -> HandleSpec {
        HandleSpec {
            // Fixture handles are server-allocated ids.
            id: SERVER_ID_MIN + id,
            title: Some(title),
            states: &[],
            closed: false,
        }
    }

    /// Fixture compositor in the `wayland_enum` test style,
    /// but message-framed so it can assert the client's exact
    /// requests: it answers each `wl_display.sync` with the
    /// burst that phase expects (globals, then toplevels,
    /// then a bare callback) and records every client message
    /// as `(object id, opcode, body)` for the test.
    struct Fixture {
        globals: Vec<(u32, &'static str, u32)>,
        handles: Vec<HandleSpec>,
        /// Send a wl_display error instead of the globals.
        protocol_error: bool,
    }

    fn msg(id: u32, opcode: u16, body: &[u8]) -> Vec<u8> {
        let size = 8 + body.len();
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_ne_bytes());
        out.extend_from_slice(&(((size as u32) << 16) | opcode as u32).to_ne_bytes());
        out.extend_from_slice(body);
        out
    }

    fn global(name: u32, interface: &str, version: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&name.to_ne_bytes());
        push_string(&mut body, interface);
        body.extend_from_slice(&version.to_ne_bytes());
        msg(ID_REGISTRY, 0, &body)
    }

    fn string_event(id: u32, opcode: u16, s: &str) -> Vec<u8> {
        let mut body = Vec::new();
        push_string(&mut body, s);
        msg(id, opcode, &body)
    }

    fn state_event(id: u32, states: &[u32]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&((states.len() * 4) as u32).to_ne_bytes());
        for s in states {
            body.extend_from_slice(&s.to_ne_bytes());
        }
        msg(id, 4, &body)
    }

    fn spawn_fixture(
        name: &str,
        fixture: Fixture,
    ) -> (
        PathBuf,
        std::thread::JoinHandle<Vec<(u32, u16, Vec<u8>)>>,
        PathBuf,
    ) {
        // Short dir name + counter, not a nanosecond stamp:
        // macOS caps socket paths at 104 bytes (SUN_LEN) and
        // its temp prefix alone is ~49, so long fixture names
        // fail to bind there.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cb-wlwc-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("wayland-test");
        let listener = UnixListener::bind(&socket).unwrap();
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut received: Vec<(u32, u16, Vec<u8>)> = Vec::new();
            loop {
                let mut head = [0u8; 8];
                if stream.read_exact(&mut head).is_err() {
                    break; // client hung up: apply finished.
                }
                let id = u32::from_ne_bytes(head[0..4].try_into().unwrap());
                let word = u32::from_ne_bytes(head[4..8].try_into().unwrap());
                let size = (word >> 16) as usize;
                let opcode = (word & 0xffff) as u16;
                assert!(size >= 8, "client sent implausible size {size}");
                let mut body = vec![0u8; size - 8];
                stream.read_exact(&mut body).unwrap();
                received.push((id, opcode, body.clone()));
                if id == ID_DISPLAY && opcode == 0 {
                    // wl_display.sync(callback): answer the
                    // phase the callback id names.
                    let callback = u32::from_ne_bytes(body[0..4].try_into().unwrap());
                    let mut out = Vec::new();
                    match callback {
                        ID_SYNC1 if fixture.protocol_error => {
                            let mut body = Vec::new();
                            body.extend_from_slice(&ID_REGISTRY.to_ne_bytes());
                            body.extend_from_slice(&1u32.to_ne_bytes());
                            push_string(&mut body, "fixture protocol boom");
                            out.extend(msg(ID_DISPLAY, 0, &body));
                        }
                        ID_SYNC1 => {
                            for (name, interface, version) in &fixture.globals {
                                out.extend(global(*name, interface, *version));
                            }
                            out.extend(msg(ID_SYNC1, 0, &0u32.to_ne_bytes()));
                        }
                        ID_SYNC2 => {
                            for spec in &fixture.handles {
                                out.extend(msg(ID_MANAGER, 0, &spec.id.to_ne_bytes()));
                            }
                            for spec in &fixture.handles {
                                if let Some(title) = spec.title {
                                    out.extend(string_event(spec.id, 0, title));
                                }
                                out.extend(string_event(spec.id, 1, "fixture-app"));
                                out.extend(state_event(spec.id, spec.states));
                                if spec.closed {
                                    out.extend(msg(spec.id, 6, &[]));
                                }
                                out.extend(msg(spec.id, 5, &[])); // done
                            }
                            out.extend(msg(ID_SYNC2, 0, &0u32.to_ne_bytes()));
                        }
                        ID_SYNC3 => {
                            out.extend(msg(ID_SYNC3, 0, &0u32.to_ne_bytes()));
                        }
                        other => panic!("unexpected sync callback {other}"),
                    }
                    if stream.write_all(&out).is_err() {
                        break;
                    }
                }
            }
            received
        });
        (socket, thread, dir)
    }

    /// Manager + seat globals; advertised versions exceed the
    /// client's bind ceilings so the clamp is observable.
    fn full_globals() -> Vec<(u32, &'static str, u32)> {
        vec![
            (1, "wl_compositor", 4),
            (7, MANAGER_INTERFACE, 5),
            (9, SEAT_INTERFACE, 7),
        ]
    }

    fn request(action: WindowControlAction, id: u32, title: &str) -> WaylandWindowControlRequest {
        WaylandWindowControlRequest {
            action,
            id,
            title: title.to_string(),
        }
    }

    fn apply(
        socket: &Path,
        requests: &[WaylandWindowControlRequest],
    ) -> Result<WindowControlReport, String> {
        apply_wayland_window_control_at(socket, Duration::from_secs(5), requests)
    }

    /// Parse a wl_registry.bind body: (name, interface,
    /// version, new_id).
    fn parse_bind(body: &[u8]) -> (u32, String, u32, u32) {
        let mut cur = Cursor::new(body);
        let name = cur.u32().unwrap();
        let interface = cur.string().unwrap();
        let version = cur.u32().unwrap();
        let new_id = cur.u32().unwrap();
        (name, interface, version, new_id)
    }

    fn binds(received: &[(u32, u16, Vec<u8>)]) -> Vec<(u32, String, u32, u32)> {
        received
            .iter()
            .filter(|(id, opcode, _)| *id == ID_REGISTRY && *opcode == 0)
            .map(|(_, _, body)| parse_bind(body))
            .collect()
    }

    /// Requests addressed to toplevel handles (anything not
    /// display/registry traffic).
    fn handle_requests(received: &[(u32, u16, Vec<u8>)]) -> Vec<(u32, u16, Vec<u8>)> {
        received
            .iter()
            .filter(|(id, _, _)| *id != ID_DISPLAY && *id != ID_REGISTRY)
            .cloned()
            .collect()
    }

    #[test]
    fn focus_and_close_send_exact_handle_requests() {
        let (socket, server, dir) = spawn_fixture(
            "happy",
            Fixture {
                globals: full_globals(),
                handles: vec![handle(10, "Editor — notes.txt"), handle(11, "Terminal")],
                protocol_error: false,
            },
        );
        // Feed ids (4242, 4243) deliberately differ from this
        // connection's handle ids (server range +10/+11):
        // matching is by
        // exact title, never by the connection-local id.
        let report = apply(
            &socket,
            &[
                request(WindowControlAction::Focus, 4242, "Editor — notes.txt"),
                request(WindowControlAction::Close, 4243, "Terminal"),
            ],
        )
        .unwrap();
        assert_eq!(
            report,
            WindowControlReport {
                applied: 2,
                refused_unknown: 0
            }
        );
        let received = server.join().unwrap();
        assert_eq!(
            binds(&received),
            vec![
                (
                    7,
                    MANAGER_INTERFACE.to_string(),
                    MANAGER_MAX_VERSION,
                    ID_MANAGER
                ),
                (9, SEAT_INTERFACE.to_string(), SEAT_MAX_VERSION, ID_SEAT),
            ],
            "manager and seat bound at clamped versions"
        );
        assert_eq!(
            handle_requests(&received),
            vec![
                // activate(handle +10, seat ID_SEAT)
                (
                    SERVER_ID_MIN + 10,
                    HANDLE_ACTIVATE,
                    ID_SEAT.to_ne_bytes().to_vec(),
                ),
                // close(handle +11), no args
                (SERVER_ID_MIN + 11, HANDLE_CLOSE, Vec::new()),
            ]
        );
        // The sync barrier ran after the handle requests.
        assert_eq!(
            received.last().map(|(id, opcode, body)| (
                *id,
                *opcode,
                u32::from_ne_bytes(body[0..4].try_into().unwrap())
            )),
            Some((ID_DISPLAY, 0, ID_SYNC3))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_titles_are_refused_and_nothing_sent() {
        let (socket, server, dir) = spawn_fixture(
            "dup",
            Fixture {
                globals: full_globals(),
                handles: vec![handle(10, "Editor"), handle(11, "Editor")],
                protocol_error: false,
            },
        );
        let report = apply(
            &socket,
            &[request(WindowControlAction::Close, 4242, "Editor")],
        )
        .unwrap();
        assert_eq!(
            report,
            WindowControlReport {
                applied: 0,
                refused_unknown: 1
            }
        );
        let received = server.join().unwrap();
        assert!(
            handle_requests(&received).is_empty(),
            "ambiguous title must send nothing: {received:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_title_is_refused_and_nothing_sent() {
        let (socket, server, dir) = spawn_fixture(
            "unknown",
            Fixture {
                globals: full_globals(),
                handles: vec![handle(10, "Editor")],
                protocol_error: false,
            },
        );
        let report = apply(
            &socket,
            &[
                request(WindowControlAction::Focus, 4242, "Vanished window"),
                request(WindowControlAction::Close, 4243, "Editor"),
            ],
        )
        .unwrap();
        assert_eq!(
            report,
            WindowControlReport {
                applied: 1,
                refused_unknown: 1
            }
        );
        let received = server.join().unwrap();
        assert_eq!(
            handle_requests(&received),
            vec![(SERVER_ID_MIN + 10, HANDLE_CLOSE, Vec::new())],
            "only the uniquely matched window is sent"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_manager_is_an_honest_error() {
        let (socket, server, dir) = spawn_fixture(
            "nomanager",
            Fixture {
                globals: vec![(1, "wl_compositor", 4), (9, SEAT_INTERFACE, 7)],
                handles: vec![],
                protocol_error: false,
            },
        );
        let err = apply(
            &socket,
            &[request(WindowControlAction::Close, 4242, "Editor")],
        )
        .unwrap_err();
        assert!(err.contains(MANAGER_INTERFACE), "{err}");
        let received = server.join().unwrap();
        assert!(binds(&received).is_empty(), "nothing bound: {received:?}");
        assert!(handle_requests(&received).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn focus_without_seat_errors_but_close_only_works() {
        let seatless = || Fixture {
            globals: vec![(1, "wl_compositor", 4), (7, MANAGER_INTERFACE, 3)],
            handles: vec![handle(10, "Editor")],
            protocol_error: false,
        };
        let (socket, server, dir) = spawn_fixture("noseatfocus", seatless());
        let err = apply(
            &socket,
            &[request(WindowControlAction::Focus, 4242, "Editor")],
        )
        .unwrap_err();
        assert!(err.contains(SEAT_INTERFACE), "{err}");
        let received = server.join().unwrap();
        assert!(
            handle_requests(&received).is_empty(),
            "no activate without a seat: {received:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);

        let (socket, server, dir) = spawn_fixture("noseatclose", seatless());
        let report = apply(
            &socket,
            &[request(WindowControlAction::Close, 4242, "Editor")],
        )
        .unwrap();
        assert_eq!(report.applied, 1);
        let received = server.join().unwrap();
        assert_eq!(
            binds(&received),
            vec![(7, MANAGER_INTERFACE.to_string(), 3, ID_MANAGER)],
            "close-only batch binds no seat"
        );
        assert_eq!(
            handle_requests(&received),
            vec![(SERVER_ID_MIN + 10, HANDLE_CLOSE, Vec::new())]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validation_refuses_before_connecting() {
        // A socket path that does not exist: any connect
        // attempt would fail naming it, so these results
        // prove validation (and the empty no-op) happen
        // first.
        let missing = Path::new("/nonexistent/crabby-wayland-wc/wayland-0");
        assert_eq!(
            apply(missing, &[]).unwrap(),
            WindowControlReport::default(),
            "empty batch is a no-op success without connecting"
        );
        let err = apply(missing, &[request(WindowControlAction::Focus, 0, "Editor")]).unwrap_err();
        assert!(err.contains("window id 0"), "{err}");
        for title in ["", "   "] {
            let err =
                apply(missing, &[request(WindowControlAction::Close, 4242, title)]).unwrap_err();
            assert!(err.contains("empty title"), "{title:?}: {err}");
        }
        for title in ["Edi\ttor", "Edi\ntor", "Editor\u{7}"] {
            let err =
                apply(missing, &[request(WindowControlAction::Close, 4242, title)]).unwrap_err();
            assert!(err.contains("control characters"), "{title:?}: {err}");
        }
        let too_many: Vec<_> = (0..=MAX_WINDOW_CONTROL_REQUESTS)
            .map(|i| request(WindowControlAction::Close, 4242 + i as u32, "Editor"))
            .collect();
        let err = apply(missing, &too_many).unwrap_err();
        assert!(err.contains("64"), "{err}");
    }

    #[test]
    fn closed_and_minimized_handles_do_not_match() {
        let mut closed = handle(10, "Editor");
        closed.closed = true;
        let mut minimized = handle(12, "Terminal");
        minimized.states = &[STATE_MINIMIZED];
        let (socket, server, dir) = spawn_fixture(
            "closedmin",
            Fixture {
                globals: full_globals(),
                // The closed "Editor" must not make the live
                // one ambiguous; the minimized "Terminal"
                // must not match at all.
                handles: vec![closed, handle(11, "Editor"), minimized],
                protocol_error: false,
            },
        );
        let report = apply(
            &socket,
            &[
                request(WindowControlAction::Focus, 4242, "Editor"),
                request(WindowControlAction::Close, 4243, "Terminal"),
            ],
        )
        .unwrap();
        assert_eq!(
            report,
            WindowControlReport {
                applied: 1,
                refused_unknown: 1
            }
        );
        let received = server.join().unwrap();
        assert_eq!(
            handle_requests(&received),
            vec![(
                SERVER_ID_MIN + 11,
                HANDLE_ACTIVATE,
                ID_SEAT.to_ne_bytes().to_vec()
            )],
            "only the live Editor is activated"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn protocol_error_surfaces_as_error() {
        let (socket, server, dir) = spawn_fixture(
            "protoerr",
            Fixture {
                globals: full_globals(),
                handles: vec![],
                protocol_error: true,
            },
        );
        let err = apply(
            &socket,
            &[request(WindowControlAction::Close, 4242, "Editor")],
        )
        .unwrap_err();
        assert!(err.contains("protocol error"), "{err}");
        assert!(err.contains("fixture protocol boom"), "{err}");
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_range_handle_id_is_refused() {
        // Raw spec bypassing the handle() helper: id 10 is in
        // the client-allocated range and must refuse before
        // any activate/close could be addressed to it.
        let (socket, server, dir) = spawn_fixture(
            "clientrange",
            Fixture {
                globals: full_globals(),
                handles: vec![HandleSpec {
                    id: 10,
                    title: Some("Editor"),
                    states: &[],
                    closed: false,
                }],
                protocol_error: false,
            },
        );
        let err = apply(
            &socket,
            &[request(WindowControlAction::Close, 4242, "Editor")],
        )
        .unwrap_err();
        assert!(err.contains("server-allocated range"), "{err}");
        let received = server.join().unwrap();
        assert!(
            handle_requests(&received).is_empty(),
            "nothing sent to a client-range handle: {received:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_handle_id_is_an_error() {
        let (socket, server, dir) = spawn_fixture(
            "duphandle",
            Fixture {
                globals: full_globals(),
                handles: vec![handle(10, "Editor"), handle(10, "Terminal")],
                protocol_error: false,
            },
        );
        let err = apply(
            &socket,
            &[request(WindowControlAction::Close, 4242, "Editor")],
        )
        .unwrap_err();
        assert!(
            err.contains(&format!("duplicate handle id {}", SERVER_ID_MIN + 10)),
            "{err}"
        );
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
