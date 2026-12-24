//! Wayland foreground-app producer: a toplevel's `app_id`
//! via `zwlr_foreign_toplevel_manager_v1`, falling back to
//! `ext_foreign_toplevel_list_v1` where only the latter is
//! offered.
//!
//! The X11 producer ([`crate::foreground`]) reads the EWMH
//! active window's `WM_CLASS` class. On a Wayland session
//! there is no EWMH window manager to ask (an XWayland
//! `DISPLAY` only ever sees X11 windows, so reporting its
//! active window while a native app is focused would publish
//! a wrong identity, not an unknown). wlroots-style
//! compositors (Sway, Hyprland, labwc, Wayfire, river, …)
//! instead advertise `zwlr_foreign_toplevel_manager_v1`: one
//! handle per toplevel carrying `app_id` and a state array
//! whose `activated` bit is focus. Other compositors may
//! offer only the standardized, read-only
//! `ext_foreign_toplevel_list_v1`: one handle per mapped
//! toplevel carrying `app_id` — but no state at all, so no
//! activated/minimized bit exists to read. The zwlr manager
//! is therefore always preferred when both are advertised;
//! the ext list is bound only when zwlr is absent (or
//! advertised at the unusable version 0), and there an
//! identity is established only by a sole mapped toplevel
//! (see below). This module speaks both wire protocols
//! directly over the compositor socket — pure
//! std, no spawn, no libwayland, no new dependency (the same
//! approach and socket/framing guards as
//! `crates/crabby-compat/src/wayland_enum.rs`, whose crate
//! `crabby-wm` must not depend on; the protocol subset is
//! re-implemented here for `app_id` only).
//!
//! Identity rules are the seam's, unchanged: the qualifying
//! toplevel's `app_id` (never its title — title events are
//! not even parsed, let alone stored, so content cannot
//! claim another app's identity by titling itself; the ext
//! handle's stable `identifier` is likewise never read),
//! passed through [`normalize_identity`]. On zwlr,
//! everything short of exactly one activated, non-minimized
//! toplevel with a valid `app_id` is the explicit `none`.
//! On the ext list there is no focus state to consult, so
//! everything short of exactly one mapped toplevel in total
//! with a valid `app_id` is `none`: zero toplevels prove
//! nothing is foregrounded, and two or more are ambiguous —
//! never guess which one holds focus. Either way `none`
//! also covers: neither global offered (GNOME/Mutter
//! today), no/several activated toplevels, a minimized
//! activated toplevel, a missing/invalid `app_id` (empty,
//! reserved `none`, control characters, over the seam's
//! byte bound, non-UTF-8), or any connection/protocol
//! error. Unsupported and error cases
//! additionally surface an error string so the CLI can exit
//! 1 one-shot, exactly like a failed EWMH snapshot, while
//! still publishing `none` first.
//!
//! Handle changes are staged and committed on the handle's
//! `done` event, as the protocol's atomicity rule requires,
//! so a half-arrived activation (state before `app_id`, or
//! the reverse) never publishes a transient identity. The
//! one exception is the initial burst: the `wl_display.sync`
//! callback after binding is its atomic boundary, so staged
//! state commits there even if a compositor omitted a
//! `done` (the compat enumerator reads the burst the same
//! way). `closed` commits immediately — it is a handle's
//! final event and no `done` follows it.
//!
//! Honest limits: `app_id` is app-asserted, like `WM_CLASS`;
//! the identity is only as trustworthy as the session/account
//! boundary. Compositors offering neither global get `none`,
//! never a fallback guess. The ext-list sole-toplevel rule
//! is weaker than zwlr's activated bit: the protocol cannot
//! say whether that one mapped toplevel actually holds
//! keyboard focus (focus could in principle sit on the
//! desktop/another surface class), only that no second
//! mapped toplevel competes for the identity — which is
//! exactly why two or more publish `none` rather than a
//! guess, and why zwlr wins whenever it is offered. The connect itself is a
//! plain blocking Unix-socket connect (local sockets refuse
//! or accept immediately in practice); every read after it
//! is deadline-bounded and every count/size is capped, so a
//! broken or hostile compositor can refuse or stall a
//! reading, never hang or grow it without limit. There is
//! no live compositor on the build VM: this is proven
//! against fixture byte streams and a fixture socket server
//! in the tests below, not against Sway/Hyprland.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::time::Instant;

use crate::foreground::normalize_identity;

/// The zwlr manager global, preferred when offered: it
/// carries the activated/minimized state the ext list lacks.
pub const MANAGER_INTERFACE: &str = "zwlr_foreign_toplevel_manager_v1";
/// The ext list global, bound only when the zwlr manager
/// is absent: mapped toplevels with `app_id`, no state.
pub const EXT_LIST_INTERFACE: &str = "ext_foreign_toplevel_list_v1";
/// Highest zwlr manager version bound (v3 adds handle
/// destroy; every event used here exists since v1).
const MANAGER_MAX_VERSION: u32 = 3;
/// Highest ext list version bound (v1 is the only version;
/// every event used here exists since v1).
const EXT_LIST_MAX_VERSION: u32 = 1;

/// Which foreign-toplevel protocol a connection bound (or
/// a bind decision selected).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToplevelProtocol {
    /// `zwlr_foreign_toplevel_manager_v1`: activated state.
    ZwlrManager,
    /// `ext_foreign_toplevel_list_v1`: sole-toplevel rule.
    ExtList,
}

impl ToplevelProtocol {
    /// The registry interface name for this protocol.
    pub fn interface(self) -> &'static str {
        match self {
            ToplevelProtocol::ZwlrManager => MANAGER_INTERFACE,
            ToplevelProtocol::ExtList => EXT_LIST_INTERFACE,
        }
    }

    /// Highest version of this protocol the producer binds.
    fn max_version(self) -> u32 {
        match self {
            ToplevelProtocol::ZwlrManager => MANAGER_MAX_VERSION,
            ToplevelProtocol::ExtList => EXT_LIST_MAX_VERSION,
        }
    }
}
/// Overall budget for the connect handshake (registry,
/// bind, initial toplevel burst).
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_MESSAGE_BYTES: usize = 256 * 1024;
/// Cap on messages in one handshake, and on messages one
/// live poll processes before returning to its caller (a
/// flooding compositor gets sliced, not obeyed forever).
#[cfg(unix)]
const MAX_MESSAGES_PER_PHASE: usize = 16384;
#[cfg(unix)]
const MAX_MESSAGES_PER_POLL: usize = 4096;
const MAX_HANDLES: usize = 1024;
/// An `app_id` longer than this cannot normalize into the
/// seam identity anyway; store nothing rather than a large
/// app-chosen string.
const MAX_STORED_APP_ID_BYTES: usize = 4096;
/// Server-allocated Wayland object ids start here; a handle
/// id below it is in the client-allocated range and would
/// collide with this client's own objects, so it is refused.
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

/// Which readout `--publish-foreground-app` uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForegroundSource {
    /// EWMH active window on the X display.
    X11,
    /// Activated toplevel `app_id` from the compositor.
    Wayland,
}

/// Pure source selection. An explicit `--display` pins the
/// X11 readout (the operator named an X display; honour it
/// even inside a Wayland session). Otherwise a Wayland
/// session — `WAYLAND_DISPLAY` set, or
/// `XDG_SESSION_TYPE=wayland` — uses the compositor, and an
/// XWayland `DISPLAY` must not mask it: its active window
/// says nothing about the native app in focus. Anything
/// else is the historical X11 path.
pub fn select_source(
    explicit_display: Option<&str>,
    wayland_display: Option<&str>,
    session_type: Option<&str>,
) -> ForegroundSource {
    if explicit_display.is_some() {
        return ForegroundSource::X11;
    }
    let wayland_named = wayland_display.is_some_and(|d| {
        !d.is_empty()
            && d.trim() == d
            && !d.chars().any(|c| {
                c.is_control() || crate::rules::is_format_char(c) || (c.is_whitespace() && c != ' ')
            })
    });
    let wayland_session = session_type == Some("wayland");
    if wayland_named || wayland_session {
        ForegroundSource::Wayland
    } else {
        ForegroundSource::X11
    }
}

/// Resolve the compositor socket path from a display name
/// (`$WAYLAND_DISPLAY` value, `None` for the `wayland-0`
/// default) and the runtime dir (`$XDG_RUNTIME_DIR`). Same
/// refusals as the compat enumerator: a relative name with
/// a path separator, and an absolute path outside the
/// runtime dir, are refused rather than dialled.
pub fn resolve_socket(
    display: Option<&str>,
    runtime_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    // Exact display name (proof170): a set-but-empty/padded/
    // NBSP-bearing value is refused, not trimmed or defaulted.
    if let Some(d) = display {
        if d.is_empty()
            || d.trim() != d
            || d.chars().any(|c| {
                c.is_control() || crate::rules::is_format_char(c) || (c.is_whitespace() && c != ' ')
            })
        {
            return Err(format!("WAYLAND_DISPLAY {d:?} is not an exact socket name"));
        }
    }
    let display = display.unwrap_or("wayland-0");
    // An empty or relative runtime dir is not a trust
    // boundary: "" is a lexical prefix of every absolute
    // path, and a relative dir resolves against cwd.
    let runtime_dir = runtime_dir.filter(|r| r.is_absolute());
    let path = Path::new(display);
    // Rooted, not is_absolute: a Wayland socket path is a Unix
    // path (/run/user/...) even when this code is compiled for
    // a host where that spelling has no drive letter.
    if path.has_root() {
        let runtime = runtime_dir.ok_or_else(|| {
            format!(
                "WAYLAND_DISPLAY {display:?} is absolute but XDG_RUNTIME_DIR \
                 is unset; refusing to dial outside a known runtime dir"
            )
        })?;
        if !path.starts_with(runtime)
            || path == runtime
            || path
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(format!(
                "WAYLAND_DISPLAY {display:?} is outside XDG_RUNTIME_DIR {}; \
                 refusing to dial it",
                runtime.display()
            ));
        }
        return Ok(path.to_path_buf());
    }
    if display.contains(['/', '\\', ' ']) || display == "." || display == ".." {
        return Err(format!(
            "WAYLAND_DISPLAY {display:?} is not a plain socket name"
        ));
    }
    let runtime = runtime_dir
        .ok_or_else(|| "XDG_RUNTIME_DIR is unset; cannot locate the Wayland socket".to_string())?;
    Ok(runtime.join(display))
}

/// The compositor socket named by the environment.
pub fn socket_from_env() -> Result<PathBuf, String> {
    let display = std::env::var("WAYLAND_DISPLAY").ok();
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    resolve_socket(display.as_deref(), runtime.as_deref())
}

#[derive(Clone, Default)]
struct ToplevelState {
    app_id: Option<String>,
    activated: bool,
    minimized: bool,
}

struct Toplevel {
    committed: ToplevelState,
    pending: ToplevelState,
}

/// What feeding one message asks the connection to do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Feed {
    /// Nothing; keep reading.
    Continue,
    /// Registry phase finished and a usable global is
    /// advertised: bind it (protocol, name, advertised
    /// version), then sync again for the initial toplevel
    /// burst. Zwlr is selected over ext when both are
    /// offered, because only zwlr reports activation.
    Bind {
        protocol: ToplevelProtocol,
        name: u32,
        version: u32,
    },
    /// Initial burst finished; [`ForegroundTracker::identity`]
    /// is established and live events follow.
    Ready,
    /// A live change committed; the identity may differ.
    Updated,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Registry,
    Initial,
    Live,
}

/// Pure protocol state machine: registry globals, manager
/// bind decision, toplevel tracking. Feed it framed
/// messages (`id`, `opcode`, body without the 8-byte
/// header); it never touches a socket, so fixture byte
/// streams drive it directly in tests.
pub struct ForegroundTracker {
    phase: Phase,
    zwlr: Option<(u32, u32)>, // (global name, version)
    ext: Option<(u32, u32)>,  // (global name, version)
    bound: Option<ToplevelProtocol>,
    bound_name: Option<u32>,
    handles: BTreeMap<u32, Toplevel>,
}

impl Default for ForegroundTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ForegroundTracker {
    pub fn new() -> Self {
        ForegroundTracker {
            phase: Phase::Registry,
            zwlr: None,
            ext: None,
            bound: None,
            bound_name: None,
            handles: BTreeMap::new(),
        }
    }

    /// The protocol this tracker bound, once the registry
    /// phase selected one; `None` before that.
    pub fn protocol(&self) -> Option<ToplevelProtocol> {
        self.bound
    }

    /// The foreground identity the committed state
    /// establishes, or `None` (publish explicit `none`).
    /// Zwlr: exactly one activated, non-minimized toplevel
    /// with a valid `app_id`, and nothing else qualifies.
    /// Ext list (no activation state exists): exactly one
    /// mapped toplevel in total with a valid `app_id` —
    /// zero proves nothing foregrounded, two or more are
    /// ambiguous. Titles (and ext identifiers) are never
    /// stored, so they cannot qualify either.
    pub fn identity(&self) -> Option<String> {
        if self.bound == Some(ToplevelProtocol::ExtList) {
            if self.handles.len() != 1 {
                return None;
            }
            let only = &self.handles.values().next()?.committed;
            return only.app_id.as_deref().and_then(normalize_identity);
        }
        let mut activated = self
            .handles
            .values()
            .map(|t| &t.committed)
            .filter(|s| s.activated);
        let only = activated.next()?;
        if activated.next().is_some() || only.minimized {
            return None;
        }
        only.app_id.as_deref().and_then(normalize_identity)
    }

    /// Feed one framed message. Errors are protocol
    /// violations or an unsupported/finished manager; the
    /// caller publishes `none` and drops the connection.
    pub fn feed(&mut self, id: u32, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        if id == ID_DISPLAY {
            return match opcode {
                // wl_display.error(object, code, message).
                0 => {
                    let mut cur = Cursor::new(body);
                    let object = cur.u32().unwrap_or(0);
                    let code = cur.u32().unwrap_or(0);
                    let message = cur.string().unwrap_or_default();
                    Err(format!(
                        "compositor protocol error on object {object} (code {code}): {message}"
                    ))
                }
                // delete_id and anything future: no state.
                _ => Ok(Feed::Continue),
            };
        }
        if id == ID_SYNC1 && opcode == 0 && self.phase == Phase::Registry {
            // Prefer zwlr (it reports activation); fall back
            // to the ext list only when zwlr is absent or
            // advertised at the unusable version 0. A
            // version-0 advertisement of the only protocol
            // on offer is an error, not an empty desktop.
            let usable = |g: Option<(u32, u32)>| g.filter(|(_, v)| *v > 0);
            let (protocol, name, version) = if let Some((name, version)) = usable(self.zwlr) {
                (ToplevelProtocol::ZwlrManager, name, version)
            } else if let Some((name, version)) = usable(self.ext) {
                (ToplevelProtocol::ExtList, name, version)
            } else if self.zwlr.is_some() {
                return Err(format!(
                    "compositor advertised {MANAGER_INTERFACE} version 0; refusing"
                ));
            } else if self.ext.is_some() {
                return Err(format!(
                    "compositor advertised {EXT_LIST_INTERFACE} version 0; refusing"
                ));
            } else {
                return Err(format!(
                    "compositor offers neither {MANAGER_INTERFACE} nor \
                         {EXT_LIST_INTERFACE}; Wayland foreground readout is \
                         unavailable on this compositor (publishing explicit none)"
                ));
            };
            self.bound = Some(protocol);
            self.bound_name = Some(name);
            self.phase = Phase::Initial;
            return Ok(Feed::Bind {
                protocol,
                name,
                version,
            });
        }
        if id == ID_SYNC2 && opcode == 0 && self.phase == Phase::Initial {
            // The sync callback is the initial burst's atomic
            // boundary: commit staged state even where a
            // compositor omitted a handle's `done`.
            for top in self.handles.values_mut() {
                top.committed = top.pending.clone();
            }
            self.phase = Phase::Live;
            return Ok(Feed::Ready);
        }
        if id == ID_REGISTRY {
            return self.feed_registry(opcode, body);
        }
        if id == ID_MANAGER {
            return self.feed_manager(opcode, body);
        }
        if self.handles.contains_key(&id) {
            return self.feed_handle(id, opcode, body);
        }
        // Unknown object (a global we never bound, a handle
        // already closed): no identity state, ignore.
        Ok(Feed::Continue)
    }

    fn feed_registry(&mut self, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        let mut cur = Cursor::new(body);
        match opcode {
            // global(name, interface, version)
            0 => {
                let name = cur.u32()?;
                let interface = cur.string()?;
                let version = cur.u32()?;
                if self.phase == Phase::Registry {
                    if interface == MANAGER_INTERFACE {
                        self.zwlr = Some((name, version));
                    } else if interface == EXT_LIST_INTERFACE {
                        self.ext = Some((name, version));
                    }
                }
                Ok(Feed::Continue)
            }
            // global_remove(name)
            1 => {
                let name = cur.u32()?;
                if self.phase == Phase::Registry {
                    // Withdrawn before selection: that
                    // protocol is simply not on offer; the
                    // other may still be selected.
                    if self.zwlr.is_some_and(|(n, _)| n == name) {
                        self.zwlr = None;
                    }
                    if self.ext.is_some_and(|(n, _)| n == name) {
                        self.ext = None;
                    }
                    return Ok(Feed::Continue);
                }
                // After binding, only removal of the bound
                // global ends the readout; removal of the
                // unbound alternative changes nothing.
                if self.bound_name == Some(name) {
                    let interface = self
                        .bound
                        .map(ToplevelProtocol::interface)
                        .unwrap_or(MANAGER_INTERFACE);
                    return Err(format!(
                        "compositor removed the {interface} global; \
                         foreground readout is gone (publishing explicit none)"
                    ));
                }
                Ok(Feed::Continue)
            }
            _ => Ok(Feed::Continue),
        }
    }

    /// Events on the bound manager/list object. Both
    /// protocols use the same opcodes here: `toplevel`
    /// (0, new handle id) and `finished` (1).
    fn feed_manager(&mut self, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        match opcode {
            // toplevel(new handle id)
            0 => {
                let mut cur = Cursor::new(body);
                let handle = cur.u32()?;
                if handle < SERVER_ID_MIN {
                    return Err(format!(
                        "compositor sent handle id {handle} outside the \
                         server-allocated range (>= {SERVER_ID_MIN:#x}); refusing"
                    ));
                }
                if self.handles.contains_key(&handle) {
                    return Err(format!("compositor sent duplicate handle id {handle}"));
                }
                if self.handles.len() >= MAX_HANDLES {
                    return Err(format!(
                        "compositor lists over {MAX_HANDLES} toplevels; refusing"
                    ));
                }
                self.handles.insert(
                    handle,
                    Toplevel {
                        committed: ToplevelState::default(),
                        pending: ToplevelState::default(),
                    },
                );
                Ok(Feed::Continue)
            }
            // finished: the manager/list will send no more
            // events.
            1 => Err(format!(
                "compositor finished {}; \
                 foreground readout is gone (publishing explicit none)",
                self.bound
                    .map(ToplevelProtocol::interface)
                    .unwrap_or(MANAGER_INTERFACE)
            )),
            _ => Ok(Feed::Continue),
        }
    }

    fn feed_handle(&mut self, id: u32, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        if self.bound == Some(ToplevelProtocol::ExtList) {
            return self.feed_ext_handle(id, opcode, body);
        }
        // closed: final event, commits at once (no `done`
        // follows it).
        if opcode == 6 {
            self.handles.remove(&id);
            return Ok(if self.phase == Phase::Live {
                Feed::Updated
            } else {
                Feed::Continue
            });
        }
        let top = self.handles.get_mut(&id).expect("checked by caller");
        match opcode {
            // title: deliberately not parsed or stored. A
            // title is arbitrary app-chosen text; identity
            // comes from app_id only.
            0 => Ok(Feed::Continue),
            // app_id(string). Null, non-UTF-8, or oversized
            // stages an invalid identity (publish `none`),
            // overwriting any previous valid one on commit;
            // a truncated/malformed string is a protocol
            // error instead.
            1 => {
                let mut cur = Cursor::new(body);
                top.pending.app_id = cur.app_id()?.filter(|s| s.len() <= MAX_STORED_APP_ID_BYTES);
                Ok(Feed::Continue)
            }
            // state(array of u32)
            4 => {
                let mut cur = Cursor::new(body);
                let states = cur.array_u32()?;
                top.pending.minimized = states.contains(&STATE_MINIMIZED);
                top.pending.activated = states.contains(&STATE_ACTIVATED);
                Ok(Feed::Continue)
            }
            // done: commit the staged change atomically.
            5 => {
                top.committed = top.pending.clone();
                Ok(if self.phase == Phase::Live {
                    Feed::Updated
                } else {
                    Feed::Continue
                })
            }
            // output_enter/leave, parent, future events: no
            // identity state.
            _ => Ok(Feed::Continue),
        }
    }
}

impl ForegroundTracker {
    /// `ext_foreign_toplevel_handle_v1` events: closed (0),
    /// done (1), title (2), app_id (3), identifier (4).
    /// There is no state event — no activated/minimized bit
    /// exists in this protocol — so identity rests on the
    /// sole-mapped-toplevel rule in
    /// [`ForegroundTracker::identity`]. Title and identifier
    /// are deliberately not parsed or stored.
    fn feed_ext_handle(&mut self, id: u32, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        // closed: final event, commits at once (no `done`
        // follows it). Removing a handle can restore a sole
        // toplevel, so it is an identity change in Live.
        if opcode == 0 {
            self.handles.remove(&id);
            return Ok(if self.phase == Phase::Live {
                Feed::Updated
            } else {
                Feed::Continue
            });
        }
        let top = self.handles.get_mut(&id).expect("checked by caller");
        match opcode {
            // done: commit the staged change atomically.
            1 => {
                top.committed = top.pending.clone();
                Ok(if self.phase == Phase::Live {
                    Feed::Updated
                } else {
                    Feed::Continue
                })
            }
            // title: deliberately not parsed or stored.
            2 => Ok(Feed::Continue),
            // app_id(string): same staging rules as zwlr —
            // null/non-UTF-8/oversized stages an invalid
            // identity overwriting any previous valid one;
            // truncated/malformed is a protocol error.
            3 => {
                let mut cur = Cursor::new(body);
                top.pending.app_id = cur.app_id()?.filter(|s| s.len() <= MAX_STORED_APP_ID_BYTES);
                Ok(Feed::Continue)
            }
            // identifier: a stable per-toplevel id, never
            // read — identity is app_id only, and storing a
            // tracking id would buy nothing.
            4 => Ok(Feed::Continue),
            // Future events: no identity state.
            _ => Ok(Feed::Continue),
        }
    }
}

#[cfg(any(unix, test))]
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

    /// Raw wire string bytes (terminator stripped), `None`
    /// for a null string. The length counts the terminator,
    /// which must be present: a string without it is
    /// malformed, not a value to repair.
    fn raw_string(&mut self) -> Result<Option<&'a [u8]>, String> {
        let len = self.u32()? as usize;
        if len == 0 {
            return Ok(None);
        }
        let end = self.pos + len;
        let raw = self
            .bytes
            .get(self.pos..end)
            .ok_or("truncated Wayland string")?;
        let text = raw
            .strip_suffix(&[0])
            .ok_or("Wayland string is not NUL-terminated")?;
        self.pos = end + (4 - len % 4) % 4;
        Ok(Some(text))
    }

    fn string(&mut self) -> Result<String, String> {
        match self.raw_string()? {
            Some(bytes) => String::from_utf8(bytes.to_vec())
                .map_err(|_| "Wayland string is not valid UTF-8".to_string()),
            None => Ok(String::new()),
        }
    }

    /// An `app_id`: strict UTF-8, because a lossy repair
    /// would invent an identity the app never claimed.
    /// Invalid UTF-8 stages `None` (explicit unknown), it
    /// is not a protocol error.
    fn app_id(&mut self) -> Result<Option<String>, String> {
        match self.raw_string()? {
            Some(bytes) => Ok(String::from_utf8(bytes.to_vec()).ok()),
            None => Ok(None),
        }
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

/// A live connection to the compositor, handshake complete:
/// the identity is established and [`Self::poll`] waits for
/// activation changes.
#[cfg(unix)]
pub struct WaylandForeground {
    stream: UnixStream,
    buf: Vec<u8>,
    tracker: ForegroundTracker,
}

#[cfg(unix)]
impl WaylandForeground {
    /// Connect to the compositor socket named by the
    /// environment and run the handshake.
    pub fn connect_env(timeout: Duration) -> Result<Self, String> {
        Self::connect(&socket_from_env()?, timeout)
    }

    /// Connect to `socket` and run the handshake within
    /// `timeout` overall: registry, manager bind, initial
    /// toplevel burst. Split from [`Self::connect_env`] so
    /// tests can drive a fixture compositor.
    pub fn connect(socket: &Path, timeout: Duration) -> Result<Self, String> {
        let stream = UnixStream::connect(socket)
            .map_err(|e| format!("cannot connect to Wayland socket {}: {e}", socket.display()))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| format!("cannot set Wayland socket timeouts: {e}"))?;
        let mut conn = WaylandForeground {
            stream,
            buf: Vec::new(),
            tracker: ForegroundTracker::new(),
        };
        // wl_display.get_registry(2), wl_display.sync(3).
        conn.send(ID_DISPLAY, 1, &ID_REGISTRY.to_ne_bytes())?;
        conn.send(ID_DISPLAY, 0, &ID_SYNC1.to_ne_bytes())?;
        let deadline = Instant::now() + timeout;
        let mut messages = 0usize;
        loop {
            let (id, opcode, body) = conn
                .next_message(deadline)?
                .ok_or("timed out waiting for the compositor's initial toplevels")?;
            messages += 1;
            if messages > MAX_MESSAGES_PER_PHASE {
                return Err(format!(
                    "compositor sent over {MAX_MESSAGES_PER_PHASE} messages \
                     during the handshake; refusing"
                ));
            }
            match conn.tracker.feed(id, opcode, &body)? {
                Feed::Bind {
                    protocol,
                    name,
                    version,
                } => {
                    // wl_registry.bind(name, interface, version, new_id),
                    // then sync for the initial burst.
                    let mut bind = Vec::new();
                    bind.extend_from_slice(&name.to_ne_bytes());
                    push_string(&mut bind, protocol.interface());
                    bind.extend_from_slice(&version.min(protocol.max_version()).to_ne_bytes());
                    bind.extend_from_slice(&ID_MANAGER.to_ne_bytes());
                    conn.send(ID_REGISTRY, 0, &bind)?;
                    conn.send(ID_DISPLAY, 0, &ID_SYNC2.to_ne_bytes())?;
                }
                Feed::Ready => break,
                Feed::Continue | Feed::Updated => {}
            }
        }
        // Events that arrived in the same chunk after the
        // sync callback are already established state; fold
        // them in before the first identity is read.
        while let Some((id, opcode, body)) = conn.buffered_message()? {
            conn.tracker.feed(id, opcode, &body)?;
        }
        Ok(conn)
    }

    /// The current foreground identity, or `None` for the
    /// explicit `none`.
    pub fn identity(&self) -> Option<String> {
        self.tracker.identity()
    }

    /// Which foreign-toplevel protocol this connection
    /// bound (zwlr preferred, ext list as fallback).
    pub fn protocol(&self) -> Option<ToplevelProtocol> {
        self.tracker.protocol()
    }

    /// Wait up to `timeout` for compositor events, folding
    /// in every change that commits. Returns whether the
    /// identity differs from when the call started; a
    /// timeout with no change is `Ok(false)`, never an
    /// error. A disconnect or protocol error is `Err` —
    /// the caller publishes `none` and reconnects on its
    /// watch cadence rather than trusting the last identity.
    pub fn poll(&mut self, timeout: Duration) -> Result<bool, String> {
        let before = self.tracker.identity();
        let deadline = Instant::now() + timeout;
        let mut messages = 0usize;
        loop {
            let Some((id, opcode, body)) = self.next_message(deadline)? else {
                return Ok(self.tracker.identity() != before);
            };
            messages += 1;
            self.tracker.feed(id, opcode, &body)?;
            if messages >= MAX_MESSAGES_PER_POLL {
                return Ok(self.tracker.identity() != before);
            }
            // Return promptly on a change, but first fold in
            // anything already buffered so one burst (focus
            // leaving A, arriving at B) publishes B, not a
            // transient `none` between the two.
            if self.tracker.identity() != before && !self.has_buffered_message()? {
                return Ok(true);
            }
        }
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

    /// Whether a complete message is already buffered.
    fn has_buffered_message(&self) -> Result<bool, String> {
        match self.buffered_size()? {
            Some(size) => Ok(self.buf.len() >= size),
            None => Ok(false),
        }
    }

    /// Pop one complete buffered message, if present.
    fn buffered_message(&mut self) -> Result<Option<(u32, u16, Vec<u8>)>, String> {
        let Some(size) = self.buffered_size()? else {
            return Ok(None);
        };
        if self.buf.len() < size {
            return Ok(None);
        }
        let id = u32::from_ne_bytes(self.buf[0..4].try_into().unwrap());
        let word = u32::from_ne_bytes(self.buf[4..8].try_into().unwrap());
        let opcode = (word & 0xffff) as u16;
        if id == 0 {
            return Err("compositor sent a message for object 0".into());
        }
        let body = self.buf[8..size].to_vec();
        self.buf.drain(..size);
        Ok(Some((id, opcode, body)))
    }

    /// Validated size of the buffered message, once its
    /// header has arrived.
    fn buffered_size(&self) -> Result<Option<usize>, String> {
        if self.buf.len() < 8 {
            return Ok(None);
        }
        let word = u32::from_ne_bytes(self.buf[4..8].try_into().unwrap());
        let size = (word >> 16) as usize;
        if size < 8 || size > MAX_MESSAGE_BYTES || size % 4 != 0 {
            return Err(format!(
                "compositor sent a message with implausible size {size}"
            ));
        }
        Ok(Some(size))
    }

    /// Next message before `deadline`; `Ok(None)` on
    /// timeout, with any partial message kept buffered for
    /// the next call.
    fn next_message(&mut self, deadline: Instant) -> Result<Option<(u32, u16, Vec<u8>)>, String> {
        loop {
            if let Some(msg) = self.buffered_message()? {
                return Ok(Some(msg));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            // >=1ms: zero timeval is EINVAL on macOS.
            self.stream
                .set_read_timeout(Some(remaining.max(Duration::from_millis(1))))
                .map_err(|e| format!("cannot set Wayland socket timeouts: {e}"))?;
            let mut chunk = [0u8; 8192];
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err("compositor closed the connection".into()),
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    if self.buf.len() > MAX_MESSAGE_BYTES + 8192 {
                        return Err("compositor sent an oversized message stream".into());
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Ok(None);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(format!("reading from Wayland socket failed: {e}"));
                }
            }
        }
    }
}

/// Non-Unix stub with the same surface: Wayland is a Unix
/// socket protocol, so connecting honestly errors and the
/// caller publishes `none`.
#[cfg(not(unix))]
pub struct WaylandForeground {
    tracker: ForegroundTracker,
}

#[cfg(not(unix))]
impl WaylandForeground {
    pub fn connect_env(_timeout: Duration) -> Result<Self, String> {
        Err("Wayland foreground readout needs a Unix socket; unsupported on this platform".into())
    }

    pub fn connect(_socket: &Path, _timeout: Duration) -> Result<Self, String> {
        Err("Wayland foreground readout needs a Unix socket; unsupported on this platform".into())
    }

    pub fn identity(&self) -> Option<String> {
        self.tracker.identity()
    }

    pub fn protocol(&self) -> Option<ToplevelProtocol> {
        self.tracker.protocol()
    }

    pub fn poll(&mut self, _timeout: Duration) -> Result<bool, String> {
        Err("Wayland foreground readout needs a Unix socket; unsupported on this platform".into())
    }
}

/// One-shot reading from the environment's compositor:
/// `Ok(Some(app))` for an established identity, `Ok(None)`
/// for a supported compositor with nothing qualifying
/// focused, `Err` for unsupported/unreachable/broken —
/// every non-`Some` publishes explicit `none`.
pub fn read_identity_once() -> Result<Option<String>, String> {
    let conn = WaylandForeground::connect_env(DEFAULT_HANDSHAKE_TIMEOUT)?;
    Ok(conn.identity())
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_socket_escape_via_empty_or_dotdot_runtime_refused() {
        assert!(resolve_socket(Some("/etc/evil"), Some(Path::new(""))).is_err());
        assert!(resolve_socket(
            Some("/run/user/1000/../evil/wayland-0"),
            Some(Path::new("/run/user/1000"))
        )
        .is_err());
        assert!(resolve_socket(Some("wayland-1"), Some(Path::new(""))).is_err());
        assert!(resolve_socket(Some("wayland-1"), Some(Path::new("relative/run"))).is_err());
        assert_eq!(
            resolve_socket(
                Some("/run/user/1000/wayland-1"),
                Some(Path::new("/run/user/1000"))
            )
            .unwrap(),
            PathBuf::from("/run/user/1000/wayland-1")
        );
    }
    use super::*;

    const H1: u32 = SERVER_ID_MIN + 10;
    const H2: u32 = SERVER_ID_MIN + 11;

    fn msg(id: u32, opcode: u16, body: &[u8]) -> (u32, u16, Vec<u8>) {
        (id, opcode, body.to_vec())
    }

    fn global(name: u32, interface: &str, version: u32) -> (u32, u16, Vec<u8>) {
        let mut body = Vec::new();
        body.extend_from_slice(&name.to_ne_bytes());
        push_string(&mut body, interface);
        body.extend_from_slice(&version.to_ne_bytes());
        msg(ID_REGISTRY, 0, &body)
    }

    fn string_event(id: u32, opcode: u16, s: &str) -> (u32, u16, Vec<u8>) {
        let mut body = Vec::new();
        push_string(&mut body, s);
        msg(id, opcode, &body)
    }

    fn raw_string_event(id: u32, opcode: u16, bytes: &[u8]) -> (u32, u16, Vec<u8>) {
        let mut body = Vec::new();
        body.extend_from_slice(&((bytes.len() + 1) as u32).to_ne_bytes());
        body.extend_from_slice(bytes);
        body.push(0);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        msg(id, opcode, &body)
    }

    fn state_event(id: u32, states: &[u32]) -> (u32, u16, Vec<u8>) {
        let mut body = Vec::new();
        body.extend_from_slice(&((states.len() * 4) as u32).to_ne_bytes());
        for s in states {
            body.extend_from_slice(&s.to_ne_bytes());
        }
        msg(id, 4, &body)
    }

    fn feed(tracker: &mut ForegroundTracker, m: (u32, u16, Vec<u8>)) -> Result<Feed, String> {
        tracker.feed(m.0, m.1, &m.2)
    }

    /// Drive a tracker through registry + bind decision;
    /// returns it in the initial-burst phase.
    fn bound_tracker() -> ForegroundTracker {
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(1, "wl_compositor", 4)).unwrap();
        feed(&mut tracker, global(7, MANAGER_INTERFACE, 3)).unwrap();
        let bind = feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap();
        assert_eq!(
            bind,
            Feed::Bind {
                protocol: ToplevelProtocol::ZwlrManager,
                name: 7,
                version: 3
            }
        );
        tracker
    }

    /// A live tracker whose initial burst is `burst`
    /// (manager toplevel events and handle events).
    fn live_tracker(burst: Vec<(u32, u16, Vec<u8>)>) -> ForegroundTracker {
        let mut tracker = bound_tracker();
        for m in burst {
            feed(&mut tracker, m).unwrap();
        }
        let ready = feed(&mut tracker, msg(ID_SYNC2, 0, &0u32.to_ne_bytes())).unwrap();
        assert_eq!(ready, Feed::Ready);
        tracker
    }

    fn toplevel(handle: u32) -> (u32, u16, Vec<u8>) {
        msg(ID_MANAGER, 0, &handle.to_ne_bytes())
    }

    fn done(handle: u32) -> (u32, u16, Vec<u8>) {
        msg(handle, 5, &[])
    }

    // ext_foreign_toplevel_handle_v1 opcodes: closed 0,
    // done 1, title 2, app_id 3, identifier 4.
    fn ext_done(handle: u32) -> (u32, u16, Vec<u8>) {
        msg(handle, 1, &[])
    }

    fn ext_app_id(handle: u32, app: &str) -> (u32, u16, Vec<u8>) {
        string_event(handle, 3, app)
    }

    /// Drive a tracker through an ext-only registry + bind
    /// decision; returns it in the initial-burst phase.
    fn bound_ext_tracker() -> ForegroundTracker {
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(1, "wl_compositor", 4)).unwrap();
        feed(&mut tracker, global(9, EXT_LIST_INTERFACE, 1)).unwrap();
        let bind = feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap();
        assert_eq!(
            bind,
            Feed::Bind {
                protocol: ToplevelProtocol::ExtList,
                name: 9,
                version: 1
            }
        );
        assert_eq!(tracker.protocol(), Some(ToplevelProtocol::ExtList));
        tracker
    }

    /// A live ext tracker whose initial burst is `burst`.
    fn live_ext_tracker(burst: Vec<(u32, u16, Vec<u8>)>) -> ForegroundTracker {
        let mut tracker = bound_ext_tracker();
        for m in burst {
            feed(&mut tracker, m).unwrap();
        }
        let ready = feed(&mut tracker, msg(ID_SYNC2, 0, &0u32.to_ne_bytes())).unwrap();
        assert_eq!(ready, Feed::Ready);
        tracker
    }

    #[test]
    fn activated_app_id_chosen_never_title() {
        // Both titles name an allowed-looking app that is
        // not the focused one; identity is app_id only.
        let tracker = live_tracker(vec![
            toplevel(H1),
            toplevel(H2),
            string_event(H1, 0, "Firefox"),
            string_event(H1, 1, "crabby-paint"),
            state_event(H1, &[]),
            done(H1),
            string_event(H2, 0, "Firefox — definitely the browser"),
            string_event(H2, 1, "org.example.Reader"),
            state_event(H2, &[STATE_ACTIVATED]),
            done(H2),
        ]);
        assert_eq!(tracker.identity().as_deref(), Some("org.example.Reader"));
    }

    #[test]
    fn initial_burst_commits_at_sync_without_done() {
        let tracker = live_tracker(vec![
            toplevel(H1),
            string_event(H1, 1, "crabby-paint"),
            state_event(H1, &[STATE_ACTIVATED]),
            // No done: the sync callback is the boundary.
        ]);
        assert_eq!(tracker.identity().as_deref(), Some("crabby-paint"));
    }

    #[test]
    fn deactivation_and_close_publish_none() {
        let mut tracker = live_tracker(vec![
            toplevel(H1),
            string_event(H1, 1, "crabby-paint"),
            state_event(H1, &[STATE_ACTIVATED]),
            done(H1),
        ]);
        assert_eq!(tracker.identity().as_deref(), Some("crabby-paint"));
        // Focus leaves: state without activated, committed.
        feed(&mut tracker, state_event(H1, &[])).unwrap();
        assert_eq!(feed(&mut tracker, done(H1)).unwrap(), Feed::Updated);
        assert_eq!(tracker.identity(), None);
        // Focus returns, then the toplevel closes: closed
        // commits immediately, no done needed.
        feed(&mut tracker, state_event(H1, &[STATE_ACTIVATED])).unwrap();
        feed(&mut tracker, done(H1)).unwrap();
        assert_eq!(tracker.identity().as_deref(), Some("crabby-paint"));
        assert_eq!(feed(&mut tracker, msg(H1, 6, &[])).unwrap(), Feed::Updated);
        assert_eq!(tracker.identity(), None);
    }

    #[test]
    fn live_changes_are_atomic_until_done() {
        let mut tracker = live_tracker(vec![
            toplevel(H1),
            toplevel(H2),
            string_event(H1, 1, "crabby-paint"),
            state_event(H1, &[STATE_ACTIVATED]),
            done(H1),
            string_event(H2, 1, "org.example.Reader"),
            state_event(H2, &[]),
            done(H2),
        ]);
        // Focus move staged on both handles, neither done:
        // the old identity still stands, no transient none.
        feed(&mut tracker, state_event(H1, &[])).unwrap();
        feed(&mut tracker, state_event(H2, &[STATE_ACTIVATED])).unwrap();
        assert_eq!(tracker.identity().as_deref(), Some("crabby-paint"));
        feed(&mut tracker, done(H1)).unwrap();
        assert_eq!(tracker.identity(), None);
        feed(&mut tracker, done(H2)).unwrap();
        assert_eq!(tracker.identity().as_deref(), Some("org.example.Reader"));
        // An app_id change on the focused handle likewise
        // waits for done.
        feed(&mut tracker, string_event(H2, 1, "org.example.Other")).unwrap();
        assert_eq!(tracker.identity().as_deref(), Some("org.example.Reader"));
        feed(&mut tracker, done(H2)).unwrap();
        assert_eq!(tracker.identity().as_deref(), Some("org.example.Other"));
    }

    #[test]
    fn invalid_app_id_publishes_none_not_title_or_neighbour() {
        for bad in [
            "", "   ", "none", "a\tb", "a\nb", "a\rb", "a\u{7}b", "a\u{7f}b",
        ] {
            let tracker = live_tracker(vec![
                toplevel(H1),
                toplevel(H2),
                string_event(H1, 1, "crabby-paint"),
                state_event(H1, &[]),
                done(H1),
                string_event(H2, 0, "crabby-paint"),
                string_event(H2, 1, bad),
                state_event(H2, &[STATE_ACTIVATED]),
                done(H2),
            ]);
            assert_eq!(tracker.identity(), None, "{bad:?}");
        }
        // Over the seam's 96-byte bound.
        let long = "P".repeat(97);
        let tracker = live_tracker(vec![
            toplevel(H1),
            string_event(H1, 1, &long),
            state_event(H1, &[STATE_ACTIVATED]),
            done(H1),
        ]);
        assert_eq!(tracker.identity(), None);
        // Non-UTF-8 app_id: explicit unknown, not a lossy
        // repair and not a protocol error.
        let tracker = live_tracker(vec![
            toplevel(H1),
            raw_string_event(H1, 1, b"paint\xff"),
            state_event(H1, &[STATE_ACTIVATED]),
            done(H1),
        ]);
        assert_eq!(tracker.identity(), None);
        // No app_id at all on the activated handle.
        let tracker = live_tracker(vec![
            toplevel(H1),
            string_event(H1, 0, "crabby-paint"),
            state_event(H1, &[STATE_ACTIVATED]),
            done(H1),
        ]);
        assert_eq!(tracker.identity(), None);
        // A valid app_id replaced by an invalid one: the
        // invalid one wins, the stale valid one is not kept.
        let mut tracker = live_tracker(vec![
            toplevel(H1),
            string_event(H1, 1, "crabby-paint"),
            state_event(H1, &[STATE_ACTIVATED]),
            done(H1),
        ]);
        feed(&mut tracker, string_event(H1, 1, "bad\tid")).unwrap();
        feed(&mut tracker, done(H1)).unwrap();
        assert_eq!(tracker.identity(), None);
    }

    #[test]
    fn ambiguous_or_minimized_activation_publishes_none() {
        // Two activated toplevels: never guess which.
        let tracker = live_tracker(vec![
            toplevel(H1),
            toplevel(H2),
            string_event(H1, 1, "crabby-paint"),
            state_event(H1, &[STATE_ACTIVATED]),
            done(H1),
            string_event(H2, 1, "org.example.Reader"),
            state_event(H2, &[STATE_ACTIVATED]),
            done(H2),
        ]);
        assert_eq!(tracker.identity(), None);
        // Activated but minimized, mirroring the X11 rule.
        let tracker = live_tracker(vec![
            toplevel(H1),
            string_event(H1, 1, "crabby-paint"),
            state_event(H1, &[STATE_ACTIVATED, STATE_MINIMIZED]),
            done(H1),
        ]);
        assert_eq!(tracker.identity(), None);
        // Nothing activated.
        let tracker = live_tracker(vec![
            toplevel(H1),
            string_event(H1, 1, "crabby-paint"),
            state_event(H1, &[]),
            done(H1),
        ]);
        assert_eq!(tracker.identity(), None);
        // No toplevels at all is a supported empty desktop.
        let tracker = live_tracker(vec![]);
        assert_eq!(tracker.identity(), None);
    }

    #[test]
    fn unsupported_manager_is_an_error_not_an_empty_desktop() {
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(1, "wl_compositor", 4)).unwrap();
        let err = feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap_err();
        assert!(err.contains(MANAGER_INTERFACE), "{err}");
        assert_eq!(tracker.identity(), None);
        // Advertised then removed before the sync: still
        // unsupported.
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(7, MANAGER_INTERFACE, 3)).unwrap();
        feed(&mut tracker, msg(ID_REGISTRY, 1, &7u32.to_ne_bytes())).unwrap();
        assert!(feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).is_err());
        // Removed after binding, and manager finished: the
        // readout is gone, an error the caller turns into
        // explicit none + reconnect.
        let mut tracker = live_tracker(vec![]);
        let err = feed(&mut tracker, msg(ID_REGISTRY, 1, &7u32.to_ne_bytes())).unwrap_err();
        assert!(err.contains("removed"), "{err}");
        let mut tracker = live_tracker(vec![]);
        let err = feed(&mut tracker, msg(ID_MANAGER, 1, &[])).unwrap_err();
        assert!(err.contains("finished"), "{err}");
    }

    #[test]
    fn protocol_violations_are_errors() {
        // Handle id in the client-allocated range.
        let mut tracker = bound_tracker();
        let err = feed(&mut tracker, toplevel(10)).unwrap_err();
        assert!(err.contains("server-allocated range"), "{err}");
        // Duplicate handle id.
        let mut tracker = bound_tracker();
        feed(&mut tracker, toplevel(H1)).unwrap();
        assert!(feed(&mut tracker, toplevel(H1)).is_err());
        // wl_display.error surfaces, never becomes identity.
        let mut tracker = live_tracker(vec![
            toplevel(H1),
            string_event(H1, 1, "crabby-paint"),
            state_event(H1, &[STATE_ACTIVATED]),
            done(H1),
        ]);
        let mut body = Vec::new();
        body.extend_from_slice(&ID_MANAGER.to_ne_bytes());
        body.extend_from_slice(&1u32.to_ne_bytes());
        push_string(&mut body, "invalid object");
        let err = feed(&mut tracker, msg(ID_DISPLAY, 0, &body)).unwrap_err();
        assert!(err.contains("protocol error"), "{err}");
        // Truncated app_id string and implausible state
        // array are protocol errors, not identities.
        let mut tracker = bound_tracker();
        feed(&mut tracker, toplevel(H1)).unwrap();
        let truncated = msg(H1, 1, &64u32.to_ne_bytes());
        assert!(feed(&mut tracker, truncated).is_err());
        let mut bad_array = Vec::new();
        bad_array.extend_from_slice(&6u32.to_ne_bytes());
        bad_array.extend_from_slice(&[0u8; 8]);
        assert!(feed(&mut tracker, msg(H1, 4, &bad_array)).is_err());
    }

    #[test]
    fn ext_sole_toplevel_app_id_chosen_never_title_or_identifier() {
        // Title and identifier both name another app;
        // identity is the sole toplevel's app_id only.
        let tracker = live_ext_tracker(vec![
            toplevel(H1),
            string_event(H1, 4, "firefox-stable-id"),
            string_event(H1, 2, "Firefox"),
            ext_app_id(H1, "org.example.Reader"),
            ext_done(H1),
        ]);
        assert_eq!(tracker.identity().as_deref(), Some("org.example.Reader"));
        // Initial burst commits at the sync boundary even
        // without a done, exactly like zwlr.
        let tracker = live_ext_tracker(vec![toplevel(H1), ext_app_id(H1, "crabby-paint")]);
        assert_eq!(tracker.identity().as_deref(), Some("crabby-paint"));
    }

    #[test]
    fn ext_zero_or_multiple_toplevels_publish_none() {
        // No toplevels: supported empty desktop, explicit
        // none (not an error).
        let tracker = live_ext_tracker(vec![]);
        assert_eq!(tracker.identity(), None);
        // Two mapped toplevels: no activation state exists
        // to say which is foregrounded — ambiguous, none,
        // never a guess at either app_id.
        let mut tracker = live_ext_tracker(vec![
            toplevel(H1),
            ext_app_id(H1, "crabby-paint"),
            ext_done(H1),
            toplevel(H2),
            ext_app_id(H2, "org.example.Reader"),
            ext_done(H2),
        ]);
        assert_eq!(tracker.identity(), None);
        // One closes (final event, commits at once): the
        // sole survivor's identity is established.
        assert_eq!(feed(&mut tracker, msg(H2, 0, &[])).unwrap(), Feed::Updated);
        assert_eq!(tracker.identity().as_deref(), Some("crabby-paint"));
        // A second toplevel appearing live makes it
        // ambiguous again immediately, before its app_id
        // or done arrive.
        feed(&mut tracker, toplevel(H2)).unwrap();
        assert_eq!(tracker.identity(), None);
        feed(&mut tracker, ext_app_id(H2, "org.example.Reader")).unwrap();
        feed(&mut tracker, ext_done(H2)).unwrap();
        assert_eq!(tracker.identity(), None);
        // Both close: back to explicit none.
        feed(&mut tracker, msg(H1, 0, &[])).unwrap();
        assert_eq!(tracker.identity().as_deref(), Some("org.example.Reader"));
        feed(&mut tracker, msg(H2, 0, &[])).unwrap();
        assert_eq!(tracker.identity(), None);
    }

    #[test]
    fn ext_app_id_change_is_atomic_until_done() {
        let mut tracker = live_ext_tracker(vec![
            toplevel(H1),
            ext_app_id(H1, "crabby-paint"),
            ext_done(H1),
        ]);
        feed(&mut tracker, ext_app_id(H1, "org.example.Other")).unwrap();
        assert_eq!(tracker.identity().as_deref(), Some("crabby-paint"));
        assert_eq!(feed(&mut tracker, ext_done(H1)).unwrap(), Feed::Updated);
        assert_eq!(tracker.identity().as_deref(), Some("org.example.Other"));
    }

    #[test]
    fn ext_invalid_app_id_publishes_none_not_title() {
        for bad in ["", "   ", "none", "a\tb", "a\nb", "a\u{7}b"] {
            let tracker = live_ext_tracker(vec![
                toplevel(H1),
                string_event(H1, 2, "crabby-paint"),
                ext_app_id(H1, bad),
                ext_done(H1),
            ]);
            assert_eq!(tracker.identity(), None, "{bad:?}");
        }
        // Over the seam's 96-byte bound.
        let tracker = live_ext_tracker(vec![
            toplevel(H1),
            ext_app_id(H1, &"P".repeat(97)),
            ext_done(H1),
        ]);
        assert_eq!(tracker.identity(), None);
        // Non-UTF-8 app_id: explicit unknown, not a lossy
        // repair and not a protocol error.
        let tracker = live_ext_tracker(vec![
            toplevel(H1),
            raw_string_event(H1, 3, b"paint\xff"),
            ext_done(H1),
        ]);
        assert_eq!(tracker.identity(), None);
        // No app_id at all on the sole handle.
        let tracker = live_ext_tracker(vec![
            toplevel(H1),
            string_event(H1, 2, "crabby-paint"),
            string_event(H1, 4, "crabby-paint-id"),
            ext_done(H1),
        ]);
        assert_eq!(tracker.identity(), None);
        // A valid app_id replaced by an invalid one: the
        // invalid one wins on commit.
        let mut tracker = live_ext_tracker(vec![
            toplevel(H1),
            ext_app_id(H1, "crabby-paint"),
            ext_done(H1),
        ]);
        feed(&mut tracker, ext_app_id(H1, "bad\tid")).unwrap();
        feed(&mut tracker, ext_done(H1)).unwrap();
        assert_eq!(tracker.identity(), None);
    }

    #[test]
    fn protocol_selection_prefers_zwlr_and_falls_back_to_ext() {
        // Both offered: zwlr wins (only it reports
        // activation), whichever order they arrive in.
        for globals in [
            vec![
                global(7, MANAGER_INTERFACE, 3),
                global(9, EXT_LIST_INTERFACE, 1),
            ],
            vec![
                global(9, EXT_LIST_INTERFACE, 1),
                global(7, MANAGER_INTERFACE, 3),
            ],
        ] {
            let mut tracker = ForegroundTracker::new();
            for g in globals {
                feed(&mut tracker, g).unwrap();
            }
            assert_eq!(
                feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap(),
                Feed::Bind {
                    protocol: ToplevelProtocol::ZwlrManager,
                    name: 7,
                    version: 3
                }
            );
        }
        // Zwlr advertised at unusable version 0, ext
        // usable: fall back to ext rather than failing.
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(7, MANAGER_INTERFACE, 0)).unwrap();
        feed(&mut tracker, global(9, EXT_LIST_INTERFACE, 1)).unwrap();
        assert_eq!(
            feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap(),
            Feed::Bind {
                protocol: ToplevelProtocol::ExtList,
                name: 9,
                version: 1
            }
        );
        // Ext withdrawn before the sync, zwlr present:
        // zwlr is selected. And the reverse withdrawal
        // leaves ext.
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(7, MANAGER_INTERFACE, 3)).unwrap();
        feed(&mut tracker, global(9, EXT_LIST_INTERFACE, 1)).unwrap();
        feed(&mut tracker, msg(ID_REGISTRY, 1, &9u32.to_ne_bytes())).unwrap();
        assert!(matches!(
            feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap(),
            Feed::Bind {
                protocol: ToplevelProtocol::ZwlrManager,
                ..
            }
        ));
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(7, MANAGER_INTERFACE, 3)).unwrap();
        feed(&mut tracker, global(9, EXT_LIST_INTERFACE, 1)).unwrap();
        feed(&mut tracker, msg(ID_REGISTRY, 1, &7u32.to_ne_bytes())).unwrap();
        assert!(matches!(
            feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap(),
            Feed::Bind {
                protocol: ToplevelProtocol::ExtList,
                ..
            }
        ));
        // Version 0 is the only offer: an error naming that
        // interface, for either protocol.
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(9, EXT_LIST_INTERFACE, 0)).unwrap();
        let err = feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap_err();
        assert!(err.contains(EXT_LIST_INTERFACE), "{err}");
        assert_eq!(tracker.identity(), None);
        // Neither offered: error naming both.
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(1, "wl_compositor", 4)).unwrap();
        let err = feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap_err();
        assert!(err.contains(MANAGER_INTERFACE), "{err}");
        assert!(err.contains(EXT_LIST_INTERFACE), "{err}");
    }

    #[test]
    fn ext_finished_and_bound_global_removal_are_errors() {
        // Ext list finished after binding.
        let mut tracker = live_ext_tracker(vec![]);
        let err = feed(&mut tracker, msg(ID_MANAGER, 1, &[])).unwrap_err();
        assert!(err.contains("finished"), "{err}");
        assert!(err.contains(EXT_LIST_INTERFACE), "{err}");
        // Bound ext global removed after binding.
        let mut tracker = live_ext_tracker(vec![]);
        let err = feed(&mut tracker, msg(ID_REGISTRY, 1, &9u32.to_ne_bytes())).unwrap_err();
        assert!(err.contains("removed"), "{err}");
        assert!(err.contains(EXT_LIST_INTERFACE), "{err}");
        // Removal of the unbound alternative while zwlr is
        // bound changes nothing.
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(7, MANAGER_INTERFACE, 3)).unwrap();
        feed(&mut tracker, global(9, EXT_LIST_INTERFACE, 1)).unwrap();
        feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap();
        feed(&mut tracker, msg(ID_SYNC2, 0, &0u32.to_ne_bytes())).unwrap();
        assert_eq!(
            feed(&mut tracker, msg(ID_REGISTRY, 1, &9u32.to_ne_bytes())).unwrap(),
            Feed::Continue
        );
        // Ext advertised then removed before the sync, with
        // nothing else offered: unsupported.
        let mut tracker = ForegroundTracker::new();
        feed(&mut tracker, global(9, EXT_LIST_INTERFACE, 1)).unwrap();
        feed(&mut tracker, msg(ID_REGISTRY, 1, &9u32.to_ne_bytes())).unwrap();
        assert!(feed(&mut tracker, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).is_err());
    }

    #[test]
    fn ext_protocol_violations_are_errors() {
        // Handle id in the client-allocated range.
        let mut tracker = bound_ext_tracker();
        let err = feed(&mut tracker, toplevel(10)).unwrap_err();
        assert!(err.contains("server-allocated range"), "{err}");
        // Duplicate handle id.
        let mut tracker = bound_ext_tracker();
        feed(&mut tracker, toplevel(H1)).unwrap();
        assert!(feed(&mut tracker, toplevel(H1)).is_err());
        // Truncated app_id string is a protocol error.
        let mut tracker = bound_ext_tracker();
        feed(&mut tracker, toplevel(H1)).unwrap();
        let truncated = msg(H1, 3, &64u32.to_ne_bytes());
        assert!(feed(&mut tracker, truncated).is_err());
    }

    #[test]
    fn source_selection_matrix() {
        // Explicit --display pins X11 even in a Wayland
        // session.
        assert_eq!(
            select_source(Some(":0"), Some("wayland-1"), Some("wayland")),
            ForegroundSource::X11
        );
        // Wayland session: compositor wins over XWayland.
        assert_eq!(
            select_source(None, Some("wayland-1"), None),
            ForegroundSource::Wayland
        );
        assert_eq!(
            select_source(None, None, Some("wayland")),
            ForegroundSource::Wayland
        );
        // Case-variant session type is not exact (proof170).
        assert_eq!(
            select_source(None, Some(""), Some("Wayland")),
            ForegroundSource::X11
        );
        // Plain X11 / headless: historical path.
        assert_eq!(
            select_source(None, None, Some("x11")),
            ForegroundSource::X11
        );
        assert_eq!(select_source(None, None, None), ForegroundSource::X11);
        assert_eq!(
            select_source(None, Some("  "), Some("tty")),
            ForegroundSource::X11
        );
    }

    #[test]
    fn socket_resolution_rules() {
        let runtime = Path::new("/run/user/1000");
        assert_eq!(
            resolve_socket(None, Some(runtime)).unwrap(),
            runtime.join("wayland-0")
        );
        assert_eq!(
            resolve_socket(Some("wayland-1"), Some(runtime)).unwrap(),
            runtime.join("wayland-1")
        );
        assert_eq!(
            resolve_socket(Some("/run/user/1000/wayland-2"), Some(runtime)).unwrap(),
            PathBuf::from("/run/user/1000/wayland-2")
        );
        assert!(resolve_socket(Some("../escape"), Some(runtime)).is_err());
        assert!(resolve_socket(Some("sub/wayland-0"), Some(runtime)).is_err());
        assert!(resolve_socket(Some("/tmp/evil"), Some(runtime)).is_err());
        assert!(resolve_socket(Some("wayland-0"), None).is_err());
        assert!(resolve_socket(Some("/run/user/1000/w"), None).is_err());
    }

    #[cfg(unix)]
    mod socket_fixture {
        use super::*;
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc;

        fn wire(m: &(u32, u16, Vec<u8>)) -> Vec<u8> {
            let size = 8 + m.2.len();
            let mut out = Vec::new();
            out.extend_from_slice(&m.0.to_ne_bytes());
            out.extend_from_slice(&(((size as u32) << 16) | m.1 as u32).to_ne_bytes());
            out.extend_from_slice(&m.2);
            out
        }

        fn temp_socket(tag: &str) -> (PathBuf, UnixListener) {
            // Short name + counter: macOS SUN_LEN is 104 and
            // its temp prefix is ~49 bytes (see wayland_enum).
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "cb-wmwl-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let socket = dir.join("wayland-test");
            let listener = UnixListener::bind(&socket).unwrap();
            (socket, listener)
        }

        /// Fixture compositor over a real Unix socket:
        /// registry + sync, then (when the manager is
        /// offered) bind + an activated toplevel burst, then
        /// — once the test signals — a deactivation, so the
        /// client's live `poll` is what observes it.
        #[test]
        fn live_socket_handshake_then_poll_sees_deactivation() {
            let (socket, listener) = temp_socket("live");
            let (signal_tx, signal_rx) = mpsc::channel::<()>();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut received = Vec::new();
                let mut buf = [0u8; 4096];
                let mut phase = 0;
                loop {
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&buf[..n]);
                    if phase == 0 && received.len() >= 24 {
                        phase = 1;
                        let mut out = wire(&global(1, "wl_compositor", 4));
                        out.extend(wire(&global(7, MANAGER_INTERFACE, 3)));
                        out.extend(wire(&msg(ID_SYNC1, 0, &0u32.to_ne_bytes())));
                        stream.write_all(&out).unwrap();
                    }
                    if phase == 1 && received.len() >= 96 {
                        let mut out = Vec::new();
                        for m in [
                            toplevel(H1),
                            string_event(H1, 0, "Firefox"),
                            string_event(H1, 1, "crabby-paint"),
                            state_event(H1, &[STATE_ACTIVATED]),
                            done(H1),
                            msg(ID_SYNC2, 0, &0u32.to_ne_bytes()),
                        ] {
                            out.extend(wire(&m));
                        }
                        stream.write_all(&out).unwrap();
                        // Hold the deactivation until the test
                        // has read the initial identity.
                        let _ = signal_rx.recv_timeout(Duration::from_secs(5));
                        let mut out = wire(&state_event(H1, &[]));
                        out.extend(wire(&done(H1)));
                        stream.write_all(&out).unwrap();
                        break;
                    }
                }
                received
            });
            let mut conn = WaylandForeground::connect(&socket, Duration::from_secs(5)).unwrap();
            assert_eq!(conn.identity().as_deref(), Some("crabby-paint"));
            // A quiet poll times out cleanly, identity held.
            assert!(!conn.poll(Duration::from_millis(50)).unwrap());
            assert_eq!(conn.identity().as_deref(), Some("crabby-paint"));
            signal_tx.send(()).unwrap();
            assert!(conn.poll(Duration::from_secs(5)).unwrap());
            assert_eq!(conn.identity(), None);
            let received = server.join().unwrap();
            // The bind request named the manager interface.
            assert!(received
                .windows(MANAGER_INTERFACE.len())
                .any(|w| w == MANAGER_INTERFACE.as_bytes()));
            drop(conn);
            let _ = std::fs::remove_dir_all(socket.parent().unwrap());
        }

        #[test]
        fn live_socket_without_manager_is_unsupported() {
            let (socket, listener) = temp_socket("unsupported");
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let mut out = wire(&global(1, "wl_compositor", 4));
                out.extend(wire(&msg(ID_SYNC1, 0, &0u32.to_ne_bytes())));
                stream.write_all(&out).unwrap();
            });
            let err = WaylandForeground::connect(&socket, Duration::from_secs(5))
                .err()
                .expect("unsupported compositor must error");
            assert!(err.contains(MANAGER_INTERFACE), "{err}");
            assert!(err.contains(EXT_LIST_INTERFACE), "{err}");
            server.join().unwrap();
            let _ = std::fs::remove_dir_all(socket.parent().unwrap());
        }

        /// Fixture compositor offering only the ext list:
        /// handshake binds it (never zwlr), the sole
        /// toplevel's app_id is the identity, a second
        /// toplevel makes it ambiguous `none` via live
        /// `poll`, and its close restores the sole identity.
        #[test]
        fn live_socket_ext_only_handshake_then_poll_sees_ambiguity() {
            let (socket, listener) = temp_socket("ext-live");
            let (signal_tx, signal_rx) = mpsc::channel::<()>();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut received = Vec::new();
                let mut buf = [0u8; 4096];
                let mut phase = 0;
                loop {
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&buf[..n]);
                    if phase == 0 && received.len() >= 24 {
                        phase = 1;
                        let mut out = wire(&global(1, "wl_compositor", 4));
                        out.extend(wire(&global(9, EXT_LIST_INTERFACE, 1)));
                        out.extend(wire(&msg(ID_SYNC1, 0, &0u32.to_ne_bytes())));
                        stream.write_all(&out).unwrap();
                    }
                    // Bind (ext interface name) + sync: 24
                    // initial + 56 bind + 12 sync = 92 bytes.
                    if phase == 1 && received.len() >= 92 {
                        let mut out = Vec::new();
                        for m in [
                            toplevel(H1),
                            string_event(H1, 4, "firefox-stable-id"),
                            string_event(H1, 2, "Firefox"),
                            ext_app_id(H1, "crabby-paint"),
                            ext_done(H1),
                            msg(ID_SYNC2, 0, &0u32.to_ne_bytes()),
                        ] {
                            out.extend(wire(&m));
                        }
                        stream.write_all(&out).unwrap();
                        // Second toplevel: ambiguous.
                        let _ = signal_rx.recv_timeout(Duration::from_secs(5));
                        let mut out = Vec::new();
                        for m in [
                            toplevel(H2),
                            ext_app_id(H2, "org.example.Reader"),
                            ext_done(H2),
                        ] {
                            out.extend(wire(&m));
                        }
                        stream.write_all(&out).unwrap();
                        // It closes: sole identity restored.
                        let _ = signal_rx.recv_timeout(Duration::from_secs(5));
                        stream.write_all(&wire(&msg(H2, 0, &[]))).unwrap();
                        break;
                    }
                }
                received
            });
            let mut conn = WaylandForeground::connect(&socket, Duration::from_secs(5)).unwrap();
            assert_eq!(conn.protocol(), Some(ToplevelProtocol::ExtList));
            assert_eq!(conn.identity().as_deref(), Some("crabby-paint"));
            assert!(!conn.poll(Duration::from_millis(50)).unwrap());
            signal_tx.send(()).unwrap();
            assert!(conn.poll(Duration::from_secs(5)).unwrap());
            assert_eq!(conn.identity(), None);
            signal_tx.send(()).unwrap();
            assert!(conn.poll(Duration::from_secs(5)).unwrap());
            assert_eq!(conn.identity().as_deref(), Some("crabby-paint"));
            let received = server.join().unwrap();
            // The bind named the ext list, never zwlr.
            assert!(received
                .windows(EXT_LIST_INTERFACE.len())
                .any(|w| w == EXT_LIST_INTERFACE.as_bytes()));
            assert!(!received
                .windows(MANAGER_INTERFACE.len())
                .any(|w| w == MANAGER_INTERFACE.as_bytes()));
            drop(conn);
            let _ = std::fs::remove_dir_all(socket.parent().unwrap());
        }
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_session_and_socket_exact() {
        assert_eq!(
            select_source(None, None, Some("Wayland")),
            ForegroundSource::X11
        );
        assert_eq!(
            select_source(None, None, Some(" wayland")),
            ForegroundSource::X11
        );
        assert_eq!(
            select_source(None, Some(" wayland-1 "), None),
            ForegroundSource::X11
        );
        assert_eq!(
            select_source(None, Some("wayland-1"), None),
            ForegroundSource::Wayland
        );
        let runtime = Path::new("/run/user/1000");
        for bad in [
            " wayland-1",
            "wayland-1 ",
            "",
            "\u{a0}wayland-1",
            "wayland\u{a0}1",
        ] {
            assert!(resolve_socket(Some(bad), Some(runtime)).is_err(), "{bad:?}");
        }
    }
}
