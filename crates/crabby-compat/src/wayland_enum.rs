//! Native Wayland window enumerator (Leap 8): the in-guest
//! display-protocol enumerator for wlroots-style compositors.
//!
//! Until now the windows feed on a Wayland guest was produced
//! by piping `swaymsg`/`hyprctl` output through
//! [`crate::window_feed`]. This module speaks the Wayland wire
//! protocol directly over the compositor socket — pure std,
//! no spawn, no libwayland — and reads the
//! `zwlr_foreign_toplevel_manager_v1` global (Sway, Hyprland,
//! labwc, Wayfire, river, …): one handle per toplevel with
//! title, app_id, and state (activated = focused, minimized
//! skipped, matching the X11 enumerator).
//!
//! Honesty rules:
//! - The socket is `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`
//!   (default `wayland-0`). A relative display name with a
//!   path separator, and an absolute display outside the
//!   runtime dir, are refused rather than dialled.
//! - A compositor that does not offer
//!   `zwlr_foreign_toplevel_manager_v1` (GNOME/KDE today) is
//!   an error naming the gap, not an empty desktop.
//! - Every read is bounded and timed; a hostile or broken
//!   compositor can refuse or stall the enumeration, never
//!   hang it or grow it without limit. Protocol errors from
//!   `wl_display` surface as errors, never as windows.
//! - Untitled windows are skipped (the protocol requires a
//!   title); titles are sanitized exactly like the piped
//!   producers. At most one window is reported focused.

use crate::guest_agent::MAX_WINDOWS;
use crate::guest_agent_daemon::GuestWindow;
use crate::window_feed::{sanitize_title, validate_windows};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// Default per-read timeout for the compositor connection.
pub const DEFAULT_WAYLAND_TIMEOUT: Duration = Duration::from_secs(5);

const MANAGER_INTERFACE: &str = "zwlr_foreign_toplevel_manager_v1";
/// Highest manager version this client binds (v3 adds handle
/// destroy; events used here exist since v1).
const MANAGER_MAX_VERSION: u32 = 3;
const MAX_MESSAGE_BYTES: usize = 256 * 1024;
const MAX_MESSAGES: usize = 16384;
const MAX_HANDLES: usize = 1024;
/// Server-allocated Wayland object ids start here; a handle
/// id below it is in the client-allocated range and would
/// collide with this client's own objects (display/registry/
/// manager/callbacks), so it is refused, never tracked.
const SERVER_ID_MIN: u32 = 0xff00_0000;

// Object ids allocated by this client.
const ID_DISPLAY: u32 = 1;
const ID_REGISTRY: u32 = 2;
const ID_SYNC1: u32 = 3;
const ID_MANAGER: u32 = 4;
const ID_SYNC2: u32 = 5;

// zwlr_foreign_toplevel_handle_v1 state enum.
const STATE_MINIMIZED: u32 = 1;
const STATE_ACTIVATED: u32 = 2;

/// Resolve the compositor socket path from a display name
/// (`$WAYLAND_DISPLAY` value, `None` for the `wayland-0`
/// default) and the runtime dir (`$XDG_RUNTIME_DIR`).
pub fn resolve_wayland_socket(
    display: Option<&str>,
    runtime_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let display = display.map(str::trim).filter(|d| !d.is_empty());
    let display = display.unwrap_or("wayland-0");
    let path = Path::new(display);
    if path.is_absolute() {
        let runtime = runtime_dir.ok_or_else(|| {
            format!(
                "WAYLAND_DISPLAY {display:?} is absolute but XDG_RUNTIME_DIR \
                 is unset; refusing to dial outside a known runtime dir"
            )
        })?;
        if !path.starts_with(runtime) || path == runtime {
            return Err(format!(
                "WAYLAND_DISPLAY {display:?} is outside XDG_RUNTIME_DIR {}; \
                 refusing to dial it",
                runtime.display()
            ));
        }
        return Ok(path.to_path_buf());
    }
    if display.contains('/') || display == "." || display == ".." {
        return Err(format!(
            "WAYLAND_DISPLAY {display:?} is not a plain socket name"
        ));
    }
    let runtime = runtime_dir
        .ok_or_else(|| "XDG_RUNTIME_DIR is unset; cannot locate the Wayland socket".to_string())?;
    Ok(runtime.join(display))
}

/// Enumerate windows from the compositor named by `display`
/// (`None` = `$WAYLAND_DISPLAY` or `wayland-0`), locating the
/// socket under `$XDG_RUNTIME_DIR`.
pub fn enumerate_wayland_windows(display: Option<&str>) -> Result<Vec<GuestWindow>, String> {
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
    enumerate_wayland_windows_at(&socket, DEFAULT_WAYLAND_TIMEOUT)
}

#[cfg(not(unix))]
pub fn enumerate_wayland_windows_at(
    _socket: &Path,
    _timeout: Duration,
) -> Result<Vec<GuestWindow>, String> {
    Err("Wayland enumeration needs a Unix socket; unsupported on this platform".into())
}

/// Enumerate windows from the compositor listening on
/// `socket`. Split from [`enumerate_wayland_windows`] so
/// tests can drive a fixture compositor.
#[cfg(unix)]
pub fn enumerate_wayland_windows_at(
    socket: &Path,
    timeout: Duration,
) -> Result<Vec<GuestWindow>, String> {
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
    conn.enumerate()
}

#[cfg(unix)]
struct Conn {
    stream: UnixStream,
    buf: Vec<u8>,
    messages: usize,
}

#[derive(Default)]
struct Toplevel {
    title: Option<String>,
    minimized: bool,
    activated: bool,
    closed: bool,
}

#[cfg(unix)]
impl Conn {
    fn enumerate(&mut self) -> Result<Vec<GuestWindow>, String> {
        // wl_display.get_registry(2), wl_display.sync(3).
        self.send(ID_DISPLAY, 1, &ID_REGISTRY.to_ne_bytes())?;
        self.send(ID_DISPLAY, 0, &ID_SYNC1.to_ne_bytes())?;
        let mut manager: Option<(u32, u32)> = None; // (name, version)
        self.read_until_callback(ID_SYNC1, &mut |id, opcode, body| {
            if id == ID_REGISTRY && opcode == 0 {
                let mut cur = Cursor::new(body);
                let name = cur.u32()?;
                let interface = cur.string()?;
                let version = cur.u32()?;
                if interface == MANAGER_INTERFACE {
                    manager = Some((name, version));
                }
            }
            Ok(())
        })?;
        let (name, version) = manager.ok_or_else(|| {
            format!(
                "compositor does not offer {MANAGER_INTERFACE}; \
                 native enumeration is unavailable on this compositor \
                 (pipe swaymsg/hyprctl output instead)"
            )
        })?;
        // wl_registry.bind(name, interface, version, new_id).
        let mut body = Vec::new();
        body.extend_from_slice(&name.to_ne_bytes());
        push_string(&mut body, MANAGER_INTERFACE);
        body.extend_from_slice(&version.min(MANAGER_MAX_VERSION).to_ne_bytes());
        body.extend_from_slice(&ID_MANAGER.to_ne_bytes());
        self.send(ID_REGISTRY, 0, &body)?;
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
                        top.activated = states.contains(&STATE_ACTIVATED);
                    }
                    6 => top.closed = true,
                    // output_enter/leave, done, parent: no
                    // feed-relevant state.
                    _ => {}
                }
            }
            Ok(())
        })?;
        let mut windows = Vec::new();
        let mut focused_seen = false;
        for (id, top) in handles {
            if top.closed || top.minimized {
                continue;
            }
            let Some(title) = top.title.as_deref().and_then(sanitize_title) else {
                continue;
            };
            // At most one focused window in the feed; a
            // compositor reporting several activated handles
            // keeps the first, the rest are plain windows.
            let focused = top.activated && !focused_seen;
            focused_seen |= focused;
            windows.push(GuestWindow { id, title, focused });
            if windows.len() > MAX_WINDOWS {
                break;
            }
        }
        validate_windows(windows)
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
                return Err("compositor closed the connection mid-enumeration".into());
            }
            self.buf.extend_from_slice(&chunk[..n]);
            if self.buf.len() > MAX_MESSAGE_BYTES + 8192 {
                return Err("compositor sent an oversized message stream".into());
            }
        }
    }
}

fn push_string(body: &mut Vec<u8>, s: &str) {
    let len = s.len() + 1; // NUL-terminated on the wire.
    body.extend_from_slice(&(len as u32).to_ne_bytes());
    body.extend_from_slice(s.as_bytes());
    body.push(0);
    while body.len() % 4 != 0 {
        body.push(0);
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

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

    /// Fixture compositor: answers registry/sync, then (when
    /// `offer_manager`) bind + a fixed toplevel burst.
    fn fixture(
        offer_manager: bool,
        first_handle: u32,
    ) -> (PathBuf, std::thread::JoinHandle<Vec<u8>>) {
        // Short dir name + counter, not a nanosecond stamp:
        // macOS caps socket paths at 104 bytes (SUN_LEN) and
        // its temp prefix alone is ~49, so long fixture names
        // fail to bind there.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cb-wl-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("wayland-test");
        let listener = UnixListener::bind(&socket).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut received = Vec::new();
            let mut buf = [0u8; 4096];
            // Phase 1: read get_registry + sync, reply globals
            // + callback done.
            let mut phase = 0;
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
                if phase == 0 && received.len() >= 24 {
                    phase = 1;
                    let mut out = global(1, "wl_compositor", 4);
                    if offer_manager {
                        out.extend(global(7, MANAGER_INTERFACE, 3));
                    }
                    out.extend(msg(ID_SYNC1, 0, &0u32.to_ne_bytes()));
                    stream.write_all(&out).unwrap();
                    if !offer_manager {
                        break;
                    }
                }
                // bind (60 bytes) + sync (12) may arrive in the
                // same read as the first requests; key the
                // burst off total bytes, not read boundaries.
                if phase == 1 && received.len() >= 96 {
                    // bind + sync arrived; send the burst.
                    phase = 2;
                    let mut out = Vec::new();
                    let handles = [
                        first_handle,
                        first_handle + 1,
                        first_handle + 2,
                        first_handle + 3,
                    ];
                    for handle in handles {
                        out.extend(msg(ID_MANAGER, 0, &handle.to_ne_bytes()));
                    }
                    out.extend(string_event(handles[0], 0, "Editor — notes.txt"));
                    out.extend(string_event(handles[0], 1, "crabby-text-editor"));
                    out.extend(state_event(handles[0], &[STATE_ACTIVATED]));
                    out.extend(msg(handles[0], 5, &[]));
                    out.extend(string_event(handles[1], 0, "Minimized thing"));
                    out.extend(state_event(handles[1], &[STATE_MINIMIZED]));
                    out.extend(msg(handles[1], 5, &[]));
                    out.extend(string_event(handles[2], 0, "Terminal"));
                    out.extend(state_event(handles[2], &[]));
                    out.extend(msg(handles[2], 5, &[]));
                    // handles[3]: untitled, skipped.
                    out.extend(state_event(handles[3], &[]));
                    out.extend(msg(handles[3], 5, &[]));
                    out.extend(msg(ID_SYNC2, 0, &0u32.to_ne_bytes()));
                    stream.write_all(&out).unwrap();
                    break;
                }
            }
            received
        });
        (socket, handle)
    }

    #[test]
    fn enumerates_toplevels_with_focus_and_skips() {
        let (socket, server) = fixture(true, SERVER_ID_MIN + 10);
        let windows = enumerate_wayland_windows_at(&socket, Duration::from_secs(5)).unwrap();
        let received = server.join().unwrap();
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].id, SERVER_ID_MIN + 10);
        assert_eq!(windows[0].title, "Editor — notes.txt");
        assert!(windows[0].focused);
        assert_eq!(windows[1].title, "Terminal");
        assert!(!windows[1].focused);
        // The bind request named the manager interface.
        assert!(received
            .windows(MANAGER_INTERFACE.len())
            .any(|w| w == MANAGER_INTERFACE.as_bytes()));
        let _ = std::fs::remove_dir_all(socket.parent().unwrap());
    }

    #[test]
    fn missing_manager_is_an_honest_error() {
        let (socket, server) = fixture(false, SERVER_ID_MIN + 10);
        let err = enumerate_wayland_windows_at(&socket, Duration::from_secs(5)).unwrap_err();
        let _ = server.join();
        assert!(err.contains(MANAGER_INTERFACE), "{err}");
        let _ = std::fs::remove_dir_all(socket.parent().unwrap());
    }

    #[test]
    fn client_range_handle_id_is_refused() {
        // A handle id in the client-allocated range (here 10,
        // and just below the server floor) could alias this
        // client's own objects; it must refuse, not enumerate.
        for first in [10u32, SERVER_ID_MIN - 4] {
            let (socket, server) = fixture(true, first);
            let err = enumerate_wayland_windows_at(&socket, Duration::from_secs(5)).unwrap_err();
            let _ = server.join();
            assert!(err.contains("server-allocated range"), "{err}");
            let _ = std::fs::remove_dir_all(socket.parent().unwrap());
        }
    }

    #[test]
    fn socket_resolution_rules() {
        let runtime = Path::new("/run/user/1000");
        assert_eq!(
            resolve_wayland_socket(None, Some(runtime)).unwrap(),
            runtime.join("wayland-0")
        );
        assert_eq!(
            resolve_wayland_socket(Some("wayland-1"), Some(runtime)).unwrap(),
            runtime.join("wayland-1")
        );
        assert_eq!(
            resolve_wayland_socket(Some("/run/user/1000/wayland-2"), Some(runtime)).unwrap(),
            PathBuf::from("/run/user/1000/wayland-2")
        );
        assert!(resolve_wayland_socket(Some("../escape"), Some(runtime)).is_err());
        assert!(resolve_wayland_socket(Some("/tmp/evil"), Some(runtime)).is_err());
        assert!(resolve_wayland_socket(Some("wayland-0"), None).is_err());
        assert!(resolve_wayland_socket(Some("/run/user/1000/w"), None).is_err());
    }
}
