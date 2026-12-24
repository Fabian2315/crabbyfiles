//! Wayland window management: real toplevel enumeration and
//! control via `zwlr_foreign_toplevel_manager_v1`, plus the
//! `ext-workspace-v1` workspace client subset.
//!
//! [`crate::foreground_wayland`] only reads the activated
//! toplevel's `app_id` for the foreground-app seam. This
//! module is the window-management side: enumerate every
//! toplevel (app_id, title, maximized/minimized/activated/
//! fullscreen state, outputs entered), sync them into
//! [`crate::model::Wm`], and — behind a deny-by-default gate
//! mirroring [`crate::ewmh_control::ControlGate`] — ask the
//! compositor to activate / close / maximize / minimize /
//! fullscreen a toplevel. Workspaces come from
//! `ext_workspace_manager_v1` when offered: groups and
//! workspaces (id, name, coordinates, active/urgent/hidden,
//! capabilities) with gated activate/deactivate/assign/
//! remove/create requests, each followed by the manager's
//! `commit` request as the protocol requires.
//!
//! Wire protocol is spoken directly over the compositor
//! socket — pure std, no libwayland, no new dependency —
//! with the same guards as `foreground_wayland`:
//! deadline-bounded reads, capped message/handle/output/
//! workspace counts and string/array sizes, server-range
//! handle ids only, staged state committed on the handle's
//! `done` (toplevels) or the manager's `done` (workspaces),
//! `closed`/`removed` immediate. A broken or hostile
//! compositor can refuse or stall a reading, never hang or
//! grow it without limit. Titles and names are capped and
//! sanitised for display; app_ids are strict UTF-8 or empty
//! (a lossy repair would invent a selector identity).
//!
//! Gating mirrors EWMH control: every capability starts off,
//! the CLI fills the gate only from
//! `CRABBY_WM_WAYLAND_CONTROL` (`focus,state,workspace,
//! close`; `all` deliberately excludes `close`), close and
//! workspace-remove additionally need per-call confirmation,
//! and there is no kill/force-close anywhere — `close` is
//! the polite request the app may ignore or answer with a
//! save dialog. The protocol has no move/resize request, so
//! there is no `move` capability to grant.
//!
//! Honest limits: wlroots-style compositors (Sway, Hyprland,
//! labwc, Wayfire, river, …) offer the zwlr manager;
//! `ext-workspace-v1` is offered by a smaller set (KWin,
//! recent wlroots-based compositors, …). GNOME/Mutter offers
//! neither global to arbitrary clients, so both readouts
//! honestly error `Unsupported`-style there instead of
//! inventing windows. There is no live compositor on the
//! build VM: this is proven against fixture byte streams and
//! a fixture socket server in the tests below, not against
//! Sway/Hyprland/KWin.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::time::Instant;

use crate::model::{ExternalWindow, Wm};
use crate::shell::sanitize_display_text;

/// Toplevel manager global (wlroots-style compositors).
pub const TOPLEVEL_MANAGER_INTERFACE: &str = "zwlr_foreign_toplevel_manager_v1";
/// Workspace manager global (`ext-workspace-v1`).
pub const WORKSPACE_MANAGER_INTERFACE: &str = "ext_workspace_manager_v1";
pub const SEAT_INTERFACE: &str = "wl_seat";
pub const OUTPUT_INTERFACE: &str = "wl_output";

const MANAGER_MAX_VERSION: u32 = 3;
const WORKSPACE_MANAGER_MAX_VERSION: u32 = 1;
const SEAT_MAX_VERSION: u32 = 7;
const OUTPUT_MAX_VERSION: u32 = 4;

/// Overall budget for the connect handshake.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

const MAX_MESSAGE_BYTES: usize = 256 * 1024;
#[cfg(unix)]
const MAX_MESSAGES_PER_PHASE: usize = 16384;
#[cfg(unix)]
const MAX_MESSAGES_PER_POLL: usize = 4096;
const MAX_TOPLEVELS: usize = 1024;
const MAX_WORKSPACES: usize = 256;
const MAX_GROUPS: usize = 64;
const MAX_OUTPUTS: usize = 64;
const MAX_COORDINATES: usize = 8;
const SERVER_ID_MIN: u32 = 0xff00_0000;

const ID_DISPLAY: u32 = 1;
const ID_REGISTRY: u32 = 2;
const ID_SYNC1: u32 = 3;
// Bound-object ids are allocated from here in bind order;
// roundtrip sync ids from ROUNDTRIP_ID_MIN up, clear of both.
const FIRST_BIND_ID: u32 = 4;
const ROUNDTRIP_ID_MIN: u32 = 10_000;

// zwlr_foreign_toplevel_handle_v1 state enum.
const STATE_MAXIMIZED: u32 = 0;
const STATE_MINIMIZED: u32 = 1;
const STATE_ACTIVATED: u32 = 2;
const STATE_FULLSCREEN: u32 = 3;

// ext_workspace_handle_v1 state / capability enums.
const WS_STATE_ACTIVE: u32 = 0;
const WS_STATE_URGENT: u32 = 1;
const WS_STATE_HIDDEN: u32 = 2;
const WS_CAP_ACTIVATE: u32 = 0;
const WS_CAP_DEACTIVATE: u32 = 1;
const WS_CAP_REMOVE: u32 = 2;
const WS_CAP_ASSIGN: u32 = 3;
const GROUP_CAP_CREATE_WORKSPACE: u32 = 0;

// ---------- public snapshot types ----------

/// One real toplevel as published by the compositor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaylandToplevel {
    /// Compositor handle object id (also the model id after
    /// [`sync_into`]). Only valid on its connection; use the
    /// enumeration index or app_id as a durable selector.
    pub handle: u32,
    /// Strict-UTF-8 `app_id`, capped/sanitised; empty when
    /// absent or invalid.
    pub app_id: String,
    /// Title, capped/sanitised for display.
    pub title: String,
    pub maximized: bool,
    pub minimized: bool,
    pub activated: bool,
    pub fullscreen: bool,
    /// Bound `wl_output` object ids this toplevel is on.
    pub outputs: Vec<u32>,
}

/// One bound `wl_output`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaylandOutput {
    pub id: u32,
    /// `wl_output.name` (v4+), capped/sanitised, when sent.
    pub name: Option<String>,
}

/// Point-in-time toplevel readout of one connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToplevelSnapshot {
    pub toplevels: Vec<WaylandToplevel>,
    pub outputs: Vec<WaylandOutput>,
    /// Bound `wl_seat` object id, needed for `activate`.
    pub seat: Option<u32>,
}

impl ToplevelSnapshot {
    pub fn summary(&self) -> String {
        // Bounded even for a forged snapshot with many/huge
        // app_ids: at most 8 activated, each sanitised/capped.
        let mut active: Vec<String> = self
            .toplevels
            .iter()
            .filter(|t| t.activated)
            .take(8)
            .map(|t| {
                if t.app_id.is_empty() {
                    "(no app_id)".to_string()
                } else {
                    sanitize_display_text(&t.app_id, 64)
                }
            })
            .collect();
        let activated = self.toplevels.iter().filter(|t| t.activated).count();
        if activated > active.len() {
            active.push(format!("+{} more", activated - active.len()));
        }
        let active = active.join(", ");
        format!(
            "Wayland ({TOPLEVEL_MANAGER_INTERFACE}): {} toplevel(s), {} output(s), \
             seat {}, activated: {}",
            self.toplevels.len(),
            self.outputs.len(),
            if self.seat.is_some() { "bound" } else { "none" },
            if active.is_empty() { "none" } else { &active },
        )
    }
}

/// One `ext-workspace-v1` workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaylandWorkspace {
    pub handle: u32,
    /// Stable protocol id string, when sent.
    pub id: Option<String>,
    pub name: String,
    pub coordinates: Vec<u32>,
    pub active: bool,
    pub urgent: bool,
    pub hidden: bool,
    /// Advertised capabilities; `None` = never advertised
    /// (requests are attempted, the compositor decides).
    pub capabilities: Option<Vec<u32>>,
    /// Group handle this workspace belongs to, when known.
    pub group: Option<u32>,
}

impl WaylandWorkspace {
    fn can(&self, cap: u32) -> bool {
        self.capabilities
            .as_ref()
            .is_none_or(|caps| caps.contains(&cap))
    }
}

/// One `ext-workspace-v1` workspace group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaylandWorkspaceGroup {
    pub handle: u32,
    pub capabilities: Option<Vec<u32>>,
    /// Bound `wl_output` object ids in this group.
    pub outputs: Vec<u32>,
    /// Workspace handles in this group.
    pub workspaces: Vec<u32>,
}

/// Point-in-time workspace readout of one connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSnapshot {
    pub groups: Vec<WaylandWorkspaceGroup>,
    pub workspaces: Vec<WaylandWorkspace>,
}

impl WorkspaceSnapshot {
    pub fn summary(&self) -> String {
        format!(
            "Wayland ({WORKSPACE_MANAGER_INTERFACE}): {} workspace(s) in {} group(s)",
            self.workspaces.len(),
            self.groups.len()
        )
    }
}

// ---------- gate ----------

/// Capabilities, all off by default; mirrors
/// [`crate::ewmh_control::ControlGate`] semantics (no
/// `move`: the protocol has no move/resize request).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaylandGate {
    pub focus: bool,
    pub state: bool,
    pub workspace: bool,
    pub close: bool,
}

impl WaylandGate {
    /// Parse `CRABBY_WM_WAYLAND_CONTROL`-style lists. Unknown
    /// tokens are an error; `all` = focus+state+workspace,
    /// never close.
    pub fn parse(spec: &str) -> Result<WaylandGate, String> {
        if spec.len() > 256 {
            return Err("Wayland control spec is implausibly long".into());
        }
        let mut gate = WaylandGate::default();
        if spec.is_empty() {
            return Ok(gate);
        }
        // Exact tokens only (proof170): empty/duplicate/padded/
        // case-folded/alias tokens poison the whole gate spec.
        for token in spec.split(',') {
            let slot = match token {
                "focus" => &mut gate.focus,
                "state" => &mut gate.state,
                "workspace" => &mut gate.workspace,
                "close" => &mut gate.close,
                "all" => {
                    if gate.focus || gate.state || gate.workspace {
                        return Err("duplicate Wayland control capability \"all\"".into());
                    }
                    gate.focus = true;
                    gate.state = true;
                    gate.workspace = true;
                    continue;
                }
                "move" => {
                    return Err("Wayland foreign-toplevel has no move/resize request; \
                         there is no move capability to grant"
                        .into())
                }
                other => {
                    let other: String = other.chars().take(32).collect();
                    return Err(format!(
                        "unknown Wayland control capability {other:?} \
                         (focus|state|workspace|close|all)"
                    ));
                }
            };
            if *slot {
                return Err(format!("duplicate Wayland control capability {token:?}"));
            }
            *slot = true;
        }
        Ok(gate)
    }

    pub fn from_env() -> Result<WaylandGate, String> {
        match std::env::var("CRABBY_WM_WAYLAND_CONTROL") {
            Ok(spec) => WaylandGate::parse(&spec),
            Err(_) => Ok(WaylandGate::default()),
        }
    }

    /// Refuse a capability that was not opted in.
    pub fn require(&self, capability: &'static str) -> Result<(), String> {
        let allowed = match capability {
            "focus" => self.focus,
            "state" => self.state,
            "workspace" => self.workspace,
            "close" => self.close,
            _ => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(format!(
                "Wayland control denied: capability {capability:?} is not enabled \
                 (set CRABBY_WM_WAYLAND_CONTROL={capability} to opt in)"
            ))
        }
    }
}

// ---------- control requests ----------

/// Which toplevel a request targets: enumeration index
/// (as `--wayland-list-windows` prints) or exact app_id
/// (must match exactly one toplevel).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToplevelSelector {
    Index(usize),
    AppId(String),
}

impl ToplevelSelector {
    fn resolve<'a>(&self, snap: &'a ToplevelSnapshot) -> Result<&'a WaylandToplevel, String> {
        match self {
            ToplevelSelector::Index(i) => snap.toplevels.get(*i).ok_or_else(|| {
                format!(
                    "toplevel index {i} out of range ({} toplevel(s))",
                    snap.toplevels.len()
                )
            }),
            ToplevelSelector::AppId(app) => {
                if app.is_empty() || !clean_snapshot_text(app, 128) {
                    return Err("app_id selector is empty or unclean".into());
                }
                let mut hits = snap.toplevels.iter().filter(|t| &t.app_id == app);
                let first = hits
                    .next()
                    .ok_or_else(|| format!("no toplevel with app_id {app:?}"))?;
                if hits.next().is_some() {
                    return Err(format!(
                        "app_id {app:?} matches several toplevels; select by index instead"
                    ));
                }
                Ok(first)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaylandControlRequest {
    Activate(ToplevelSelector),
    /// Polite close request; never a kill.
    Close(ToplevelSelector),
    SetMaximized {
        selector: ToplevelSelector,
        on: bool,
    },
    SetMinimized {
        selector: ToplevelSelector,
        on: bool,
    },
    /// `output`: index into the snapshot's outputs, or
    /// `None` for the compositor's choice (null output).
    SetFullscreen {
        selector: ToplevelSelector,
        on: bool,
        output: Option<usize>,
    },
}

impl WaylandControlRequest {
    fn capability(&self) -> &'static str {
        match self {
            WaylandControlRequest::Activate(_) => "focus",
            // Minimize/maximize/fullscreen are window-state
            // changes; the focus gate alone must not grant them.
            WaylandControlRequest::SetMinimized { .. }
            | WaylandControlRequest::SetMaximized { .. }
            | WaylandControlRequest::SetFullscreen { .. } => "state",
            WaylandControlRequest::Close(_) => "close",
        }
    }
}

/// One validated handle request, ready to send or log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedWaylandRequest {
    pub handle: u32,
    pub opcode: u16,
    /// Single object argument (seat/output), when any.
    pub arg: Option<u32>,
    pub description: String,
}

impl PlannedWaylandRequest {
    /// Wire body (without the 8-byte header).
    pub fn body(&self) -> Vec<u8> {
        self.arg
            .map(|a| a.to_ne_bytes().to_vec())
            .unwrap_or_default()
    }
}

fn valid_server_handle(handle: u32) -> bool {
    handle >= SERVER_ID_MIN
}

/// A snapshot identity/display string must already be clean
/// and bounded; a forged snapshot must not smuggle control/
/// bidi payload into descriptions/logs or selector matching.
fn clean_snapshot_text(text: &str, max: usize) -> bool {
    text.chars().count() <= max && sanitize_display_text(text, max) == text
}

fn valid_client_object(id: u32) -> bool {
    // Bound objects are client-allocated: nonzero, below the
    // server range, and not wl_display/wl_registry/sync ids.
    id >= FIRST_BIND_ID && id < SERVER_ID_MIN
}

/// Gate + confirmation pre-check, before any connection:
/// a denied capability or an unconfirmed close is refused
/// without touching the compositor.
pub fn check_control_gate(
    req: &WaylandControlRequest,
    gate: &WaylandGate,
    confirmed: bool,
) -> Result<(), String> {
    gate.require(req.capability())?;
    if matches!(req, WaylandControlRequest::Close(_)) && !confirmed {
        return Err(
            "Wayland close denied: needs explicit per-call confirmation (--confirm)".into(),
        );
    }
    Ok(())
}

/// Validate + encode one toplevel request against a fresh
/// snapshot. Pure; sends nothing. Gate first, then the
/// close-confirmation rule, then selector resolution —
/// exactly the EWMH plan order.
pub fn plan_control(
    req: &WaylandControlRequest,
    gate: &WaylandGate,
    confirmed: bool,
    snap: &ToplevelSnapshot,
) -> Result<PlannedWaylandRequest, String> {
    check_control_gate(req, gate, confirmed)?;
    // A snapshot is plain data: never aim a toplevel opcode at
    // a forged handle (wl_display, a bound object, ...), and
    // never resolve an ambiguous duplicate-handle snapshot.
    {
        let mut seen = std::collections::BTreeSet::new();
        for top in &snap.toplevels {
            if !valid_server_handle(top.handle) || !seen.insert(top.handle) {
                return Err(format!(
                    "snapshot contains an invalid or duplicate toplevel handle {}",
                    top.handle
                ));
            }
            if !clean_snapshot_text(&top.app_id, 128) || !clean_snapshot_text(&top.title, 256) {
                return Err("snapshot contains an unclean app_id/title".into());
            }
            let mut outs = std::collections::BTreeSet::new();
            for output in &top.outputs {
                if !valid_client_object(*output) || !outs.insert(*output) {
                    return Err("snapshot contains an invalid/duplicate output reference".into());
                }
            }
        }
        if snap.toplevels.len() > MAX_TOPLEVELS || snap.outputs.len() > MAX_OUTPUTS {
            return Err("snapshot exceeds toplevel/output caps".into());
        }
        if let Some(seat) = snap.seat {
            if !valid_client_object(seat) {
                return Err("snapshot contains an invalid seat object id".into());
            }
        }
        let mut output_ids = std::collections::BTreeSet::new();
        for output in &snap.outputs {
            if !valid_client_object(output.id)
                || !output_ids.insert(output.id)
                || snap.seat == Some(output.id)
            {
                return Err("snapshot contains an invalid or duplicate output object id".into());
            }
            if let Some(name) = &output.name {
                if !clean_snapshot_text(name, 128) {
                    return Err("snapshot contains an unclean output name".into());
                }
            }
        }
        // Toplevel output references must name a snapshot output.
        for top in &snap.toplevels {
            if top.outputs.iter().any(|o| !output_ids.contains(o)) {
                return Err("snapshot toplevel references an unknown output".into());
            }
        }
    }
    let selector = match req {
        WaylandControlRequest::Activate(s)
        | WaylandControlRequest::Close(s)
        | WaylandControlRequest::SetMaximized { selector: s, .. }
        | WaylandControlRequest::SetMinimized { selector: s, .. }
        | WaylandControlRequest::SetFullscreen { selector: s, .. } => s,
    };
    let top = selector.resolve(snap)?;
    let label = if top.app_id.is_empty() {
        format!("toplevel handle {}", top.handle)
    } else {
        format!("{} (handle {})", top.app_id, top.handle)
    };
    // zwlr_foreign_toplevel_handle_v1 request opcodes:
    // set_maximized 0, unset_maximized 1, set_minimized 2,
    // unset_minimized 3, activate(seat) 4, close 5,
    // set_rectangle 6, destroy 7, set_fullscreen(output) 8,
    // unset_fullscreen 9.
    let planned = match req {
        WaylandControlRequest::Activate(_) => {
            let seat = snap
                .seat
                .ok_or("compositor offered no wl_seat; activate needs a seat object")?;
            PlannedWaylandRequest {
                handle: top.handle,
                opcode: 4,
                arg: Some(seat),
                description: format!("activate {label}"),
            }
        }
        WaylandControlRequest::Close(_) => PlannedWaylandRequest {
            handle: top.handle,
            opcode: 5,
            arg: None,
            description: format!("request close of {label} (polite, not a kill)"),
        },
        WaylandControlRequest::SetMaximized { on, .. } => PlannedWaylandRequest {
            handle: top.handle,
            opcode: if *on { 0 } else { 1 },
            arg: None,
            description: format!("{} {label}", if *on { "maximize" } else { "unmaximize" }),
        },
        WaylandControlRequest::SetMinimized { on, .. } => PlannedWaylandRequest {
            handle: top.handle,
            opcode: if *on { 2 } else { 3 },
            arg: None,
            description: format!("{} {label}", if *on { "minimize" } else { "unminimize" }),
        },
        WaylandControlRequest::SetFullscreen { on, output, .. } => {
            let arg = if *on {
                match output {
                    Some(i) => Some(
                        snap.outputs
                            .get(*i)
                            .ok_or_else(|| {
                                format!(
                                    "output index {i} out of range ({} output(s))",
                                    snap.outputs.len()
                                )
                            })?
                            .id,
                    ),
                    None => Some(0), // null output: compositor chooses
                }
            } else {
                if output.is_some() {
                    return Err("unfullscreen takes no output".into());
                }
                None
            };
            PlannedWaylandRequest {
                handle: top.handle,
                opcode: if *on { 8 } else { 9 },
                arg,
                description: format!(
                    "{} {label}",
                    if *on { "fullscreen" } else { "unfullscreen" }
                ),
            }
        }
    };
    Ok(planned)
}

/// Parse the CLI spec: `activate:0`, `activate:app:org.x.y`,
/// `close:1`, `maximize:0` / `unmaximize:0`, `minimize:0` /
/// `unminimize:0`, `fullscreen:0` / `fullscreen:0:output:1` /
/// `unfullscreen:0` (selector = index or `app:<app_id>`).
pub fn parse_cli_spec(spec: &str) -> Result<WaylandControlRequest, String> {
    let shown: String = spec.chars().take(80).collect();
    let err = || {
        format!(
            "bad wayland control spec {shown:?} (activate:SEL | close:SEL | \
             maximize:SEL | unmaximize:SEL | minimize:SEL | unminimize:SEL | \
             fullscreen:SEL[:output:N] | unfullscreen:SEL; \
             SEL = index or app:<app_id>)"
        )
    };
    if spec.len() > 512 {
        return Err(err());
    }
    let (action, rest) = spec.split_once(':').ok_or_else(err)?;
    // Split a trailing :output:N off fullscreen specs; an
    // app_id selector may itself contain no ':' beyond the
    // app: prefix, so this stays unambiguous.
    let action_lc = action;
    let (selector_spec, output) = match rest.rsplit_once(":output:") {
        Some((sel, n)) => {
            if n.is_empty()
                || !n.bytes().all(|b| b.is_ascii_digit())
                || (n.len() > 1 && n.starts_with('0'))
            {
                return Err(err());
            }
            let n: usize = n.parse().map_err(|_| err())?;
            (sel, Some(n))
        }
        None => (rest, None),
    };
    let selector = if let Some(app) = selector_spec.strip_prefix("app:") {
        if app.is_empty()
            || app.len() > 256
            || app.contains(':')
            || app.chars().any(|c| {
                // Canonical extended set (proof105): a narrower
                // list let filler/tag-spoofed app ids through.
                c.is_control() || c.is_whitespace() || crate::rules::is_format_char(c)
            })
        {
            return Err(err());
        }
        ToplevelSelector::AppId(app.to_string())
    } else {
        if selector_spec.is_empty()
            || !selector_spec.bytes().all(|b| b.is_ascii_digit())
            || (selector_spec.len() > 1 && selector_spec.starts_with('0'))
        {
            return Err(err());
        }
        let index: usize = selector_spec.parse().map_err(|_| err())?;
        ToplevelSelector::Index(index)
    };
    if output.is_some() && action_lc != "fullscreen" {
        return Err(err());
    }
    match action_lc {
        "activate" => Ok(WaylandControlRequest::Activate(selector)),
        "close" => Ok(WaylandControlRequest::Close(selector)),
        "maximize" => Ok(WaylandControlRequest::SetMaximized { selector, on: true }),
        "unmaximize" => Ok(WaylandControlRequest::SetMaximized {
            selector,
            on: false,
        }),
        "minimize" => Ok(WaylandControlRequest::SetMinimized { selector, on: true }),
        "unminimize" => Ok(WaylandControlRequest::SetMinimized {
            selector,
            on: false,
        }),
        "fullscreen" => Ok(WaylandControlRequest::SetFullscreen {
            selector,
            on: true,
            output,
        }),
        "unfullscreen" => Ok(WaylandControlRequest::SetFullscreen {
            selector,
            on: false,
            output: None,
        }),
        _ => Err(err()),
    }
}

// ---------- workspace control ----------

/// Which workspace: enumeration index, or exact name/id
/// (must match exactly one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkspaceSelector {
    Index(usize),
    Name(String),
}

impl WorkspaceSelector {
    pub fn parse(spec: &str) -> Result<WorkspaceSelector, String> {
        // No silent trim: " work" is not the workspace "work",
        // and signed/leading-zero numbers are not indices (nor
        // names that could shadow one).
        let bad = |s: &str| {
            let shown: String = s.chars().take(80).collect();
            format!("bad workspace selector {shown:?} (index or name/id)")
        };
        if spec.is_empty()
            || spec.len() > 256
            || spec.trim() != spec
            || spec
                .chars()
                .any(|c| c.is_control() || crate::rules::is_format_char(c))
        {
            return Err(bad(spec));
        }
        if spec.bytes().all(|b| b.is_ascii_digit()) {
            if spec.len() > 1 && spec.starts_with('0') {
                return Err(bad(spec));
            }
            let index: usize = spec.parse().map_err(|_| bad(spec))?;
            return Ok(WorkspaceSelector::Index(index));
        }
        if spec.starts_with('+') || spec.starts_with('-') {
            return Err(bad(spec));
        }
        Ok(WorkspaceSelector::Name(spec.to_string()))
    }

    fn resolve<'a>(&self, snap: &'a WorkspaceSnapshot) -> Result<&'a WaylandWorkspace, String> {
        match self {
            WorkspaceSelector::Index(i) => snap.workspaces.get(*i).ok_or_else(|| {
                format!(
                    "workspace index {i} out of range ({} workspace(s))",
                    snap.workspaces.len()
                )
            }),
            WorkspaceSelector::Name(name) => {
                let mut hits = snap
                    .workspaces
                    .iter()
                    .filter(|w| &w.name == name || w.id.as_deref() == Some(name.as_str()));
                let first = hits
                    .next()
                    .ok_or_else(|| format!("no workspace named {name:?}"))?;
                if hits.next().is_some() {
                    return Err(format!(
                        "workspace {name:?} matches several workspaces; select by index"
                    ));
                }
                Ok(first)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaylandWorkspaceRequest {
    Activate(WorkspaceSelector),
    Deactivate(WorkspaceSelector),
    /// Move a workspace to the group at this index.
    Assign {
        selector: WorkspaceSelector,
        group: usize,
    },
    /// Remove a workspace (destructive: needs confirmation).
    Remove(WorkspaceSelector),
    /// Create a workspace in the group at this index.
    Create {
        group: usize,
        name: String,
    },
}

/// One validated workspace request. `commit` is always sent
/// after it (ext-workspace requests are staged until the
/// manager's `commit`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedWorkspaceRequest {
    pub handle: u32,
    pub opcode: u16,
    pub arg: Option<u32>,
    pub name: Option<String>,
    pub description: String,
}

impl PlannedWorkspaceRequest {
    pub fn body(&self) -> Vec<u8> {
        let mut body = Vec::new();
        if let Some(arg) = self.arg {
            body.extend_from_slice(&arg.to_ne_bytes());
        }
        if let Some(name) = &self.name {
            push_string(&mut body, name);
        }
        body
    }
}

/// Validate + encode one workspace request. Pure. All
/// workspace requests need the `workspace` capability;
/// `Remove` additionally needs per-call confirmation, and
/// advertised capabilities are honoured (a workspace that
/// does not advertise `activate` is refused, not poked).
pub fn plan_workspace(
    req: &WaylandWorkspaceRequest,
    gate: &WaylandGate,
    confirmed: bool,
    snap: &WorkspaceSnapshot,
) -> Result<PlannedWorkspaceRequest, String> {
    gate.require("workspace")?;
    {
        if snap.workspaces.len() > MAX_WORKSPACES || snap.groups.len() > MAX_GROUPS {
            return Err("snapshot exceeds workspace/group caps".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for ws in &snap.workspaces {
            if !valid_server_handle(ws.handle) || !seen.insert(ws.handle) {
                return Err("snapshot contains an invalid or duplicate workspace handle".into());
            }
            if !clean_snapshot_text(&ws.name, 128)
                || ws
                    .id
                    .as_deref()
                    .is_some_and(|id| id.is_empty() || !clean_snapshot_text(id, 128))
                || ws.coordinates.len() > MAX_COORDINATES
                || ws.capabilities.as_ref().is_some_and(|caps| caps.len() > 8)
            {
                return Err("snapshot contains an unclean/oversized workspace".into());
            }
        }
        for group in &snap.groups {
            if !valid_server_handle(group.handle) || !seen.insert(group.handle) {
                return Err("snapshot contains an invalid or duplicate group handle".into());
            }
            // Group references must name snapshot workspaces /
            // valid bound outputs, without duplicates.
            let mut refs = std::collections::BTreeSet::new();
            for ws in &group.workspaces {
                if !snap.workspaces.iter().any(|w| w.handle == *ws) || !refs.insert(*ws) {
                    return Err("snapshot group references an unknown workspace".into());
                }
            }
            let mut outs = std::collections::BTreeSet::new();
            for output in &group.outputs {
                if !valid_client_object(*output) || !outs.insert(*output) {
                    return Err("snapshot group has an invalid output reference".into());
                }
            }
            if group
                .capabilities
                .as_ref()
                .is_some_and(|caps| caps.len() > 8)
            {
                return Err("snapshot group capabilities are oversized".into());
            }
        }
        // A workspace in two groups is ambiguous state.
        {
            let mut membership = std::collections::BTreeSet::new();
            for group in &snap.groups {
                for ws in &group.workspaces {
                    if !membership.insert(*ws) {
                        return Err("snapshot workspace belongs to several groups".into());
                    }
                }
            }
        }
    }
    if matches!(req, WaylandWorkspaceRequest::Remove(_)) && !confirmed {
        return Err("Wayland workspace remove denied: needs explicit per-call confirmation".into());
    }
    let group_at = |i: usize| -> Result<&WaylandWorkspaceGroup, String> {
        snap.groups.get(i).ok_or_else(|| {
            format!(
                "workspace group index {i} out of range ({} group(s))",
                snap.groups.len()
            )
        })
    };
    // ext_workspace_handle_v1 requests: destroy 0,
    // activate 1, deactivate 2, assign(group) 3, remove 4.
    // ext_workspace_group_handle_v1: destroy 0,
    // create_workspace(name) 1.
    let planned = match req {
        WaylandWorkspaceRequest::Activate(sel) => {
            let ws = sel.resolve(snap)?;
            if !ws.can(WS_CAP_ACTIVATE) {
                return Err(format!(
                    "workspace {:?} does not advertise the activate capability",
                    ws.name
                ));
            }
            PlannedWorkspaceRequest {
                handle: ws.handle,
                opcode: 1,
                arg: None,
                name: None,
                description: format!("activate workspace {:?}", ws.name),
            }
        }
        WaylandWorkspaceRequest::Deactivate(sel) => {
            let ws = sel.resolve(snap)?;
            if !ws.can(WS_CAP_DEACTIVATE) {
                return Err(format!(
                    "workspace {:?} does not advertise the deactivate capability",
                    ws.name
                ));
            }
            PlannedWorkspaceRequest {
                handle: ws.handle,
                opcode: 2,
                arg: None,
                name: None,
                description: format!("deactivate workspace {:?}", ws.name),
            }
        }
        WaylandWorkspaceRequest::Assign { selector, group } => {
            let ws = selector.resolve(snap)?;
            if !ws.can(WS_CAP_ASSIGN) {
                return Err(format!(
                    "workspace {:?} does not advertise the assign capability",
                    ws.name
                ));
            }
            let group = group_at(*group)?;
            PlannedWorkspaceRequest {
                handle: ws.handle,
                opcode: 3,
                arg: Some(group.handle),
                name: None,
                description: format!(
                    "assign workspace {:?} to group handle {}",
                    ws.name, group.handle
                ),
            }
        }
        WaylandWorkspaceRequest::Remove(sel) => {
            let ws = sel.resolve(snap)?;
            if !ws.can(WS_CAP_REMOVE) {
                return Err(format!(
                    "workspace {:?} does not advertise the remove capability",
                    ws.name
                ));
            }
            PlannedWorkspaceRequest {
                handle: ws.handle,
                opcode: 4,
                arg: None,
                name: None,
                description: format!("remove workspace {:?}", ws.name),
            }
        }
        WaylandWorkspaceRequest::Create { group, name } => {
            let group = group_at(*group)?;
            if group
                .capabilities
                .as_ref()
                .is_some_and(|caps| !caps.contains(&GROUP_CAP_CREATE_WORKSPACE))
            {
                return Err(
                    "workspace group does not advertise the create_workspace capability".into(),
                );
            }
            let name = sanitize_display_text(name, 128);
            if name.is_empty() {
                return Err("workspace name is empty after sanitising".into());
            }
            if snap
                .workspaces
                .iter()
                .any(|w| w.name == name || w.id.as_deref() == Some(name.as_str()))
            {
                return Err(format!(
                    "workspace {name:?} already exists; refusing a duplicate selector"
                ));
            }
            PlannedWorkspaceRequest {
                handle: group.handle,
                opcode: 1,
                arg: None,
                name: Some(name.clone()),
                description: format!("create workspace {name:?}"),
            }
        }
    };
    Ok(planned)
}

// ---------- protocol state machine ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindKind {
    ToplevelManager,
    Seat,
    Output,
    WorkspaceManager,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindRequest {
    pub kind: BindKind,
    pub interface: &'static str,
    pub name: u32,
    pub version: u32,
    pub new_id: u32,
}

/// What feeding one message asks the connection to do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Feed {
    Continue,
    /// Registry phase finished: bind these globals, then
    /// sync again for the initial burst.
    Bind(Vec<BindRequest>),
    /// Initial burst finished; snapshots are established.
    Ready,
    /// A live change committed.
    Updated,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Registry,
    Initial,
    Live,
}

#[derive(Clone, Default)]
struct ToplevelState {
    app_id: String,
    title: String,
    maximized: bool,
    minimized: bool,
    activated: bool,
    fullscreen: bool,
    outputs: BTreeSet<u32>,
}

struct ToplevelEntry {
    committed: ToplevelState,
    pending: ToplevelState,
}

#[derive(Clone, Default)]
struct WorkspaceState {
    id: Option<String>,
    name: String,
    coordinates: Vec<u32>,
    active: bool,
    urgent: bool,
    hidden: bool,
    capabilities: Option<Vec<u32>>,
}

struct WorkspaceEntry {
    committed: WorkspaceState,
    pending: WorkspaceState,
}

#[derive(Clone, Default)]
struct GroupState {
    capabilities: Option<Vec<u32>>,
    outputs: BTreeSet<u32>,
    workspaces: BTreeSet<u32>,
}

struct GroupEntry {
    committed: GroupState,
    pending: GroupState,
}

/// Pure protocol state machine: registry globals, bind
/// decisions, toplevel/workspace tracking. Feed it framed
/// messages (`id`, `opcode`, body without the 8-byte
/// header); it never touches a socket, so fixture byte
/// streams drive it directly in tests.
pub struct WaylandTracker {
    phase: Phase,
    /// Set when the compositor finished a manager or removed a
    /// bound global: the readout is dead and must not keep
    /// serving stale state as live.
    dead: Option<String>,
    // Advertised globals (name, version), registry phase.
    manager_global: Option<(u32, u32)>,
    seat_global: Option<(u32, u32)>,
    output_globals: Vec<(u32, u32)>,
    workspace_global: Option<(u32, u32)>,
    // Bound object ids.
    manager_id: Option<u32>,
    seat_id: Option<u32>,
    workspace_manager_id: Option<u32>,
    outputs: BTreeMap<u32, Option<String>>,
    bound_names: Vec<(u32, &'static str)>,
    toplevels: BTreeMap<u32, ToplevelEntry>,
    toplevel_order: Vec<u32>,
    workspaces: BTreeMap<u32, WorkspaceEntry>,
    workspace_order: Vec<u32>,
    groups: BTreeMap<u32, GroupEntry>,
    group_order: Vec<u32>,
}

impl Default for WaylandTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl WaylandTracker {
    pub fn new() -> Self {
        WaylandTracker {
            phase: Phase::Registry,
            dead: None,
            manager_global: None,
            seat_global: None,
            output_globals: Vec::new(),
            workspace_global: None,
            manager_id: None,
            seat_id: None,
            workspace_manager_id: None,
            outputs: BTreeMap::new(),
            bound_names: Vec::new(),
            toplevels: BTreeMap::new(),
            toplevel_order: Vec::new(),
            workspaces: BTreeMap::new(),
            workspace_order: Vec::new(),
            groups: BTreeMap::new(),
            group_order: Vec::new(),
        }
    }

    pub fn has_toplevel_manager(&self) -> bool {
        self.manager_id.is_some()
    }

    pub fn has_workspace_manager(&self) -> bool {
        self.workspace_manager_id.is_some()
    }

    /// Committed toplevel readout, or an honest unsupported
    /// error when the compositor offered no zwlr manager
    /// (GNOME/Mutter today).
    pub fn toplevel_snapshot(&self) -> Result<ToplevelSnapshot, String> {
        if let Some(dead) = &self.dead {
            return Err(dead.clone());
        }
        if self.phase != Phase::Live {
            // Before the initial burst commits, an empty/partial
            // list is not a readout of the compositor.
            return Err("Wayland toplevel readout is not ready yet".into());
        }
        if self.manager_id.is_none() {
            return Err(format!(
                "compositor does not offer {TOPLEVEL_MANAGER_INTERFACE}; \
                 Wayland window listing/control is unavailable on this \
                 compositor (GNOME/Mutter exposes no foreign-toplevel global)"
            ));
        }
        Ok(ToplevelSnapshot {
            toplevels: self
                .toplevel_order
                .iter()
                .filter_map(|h| self.toplevels.get(h).map(|e| (h, &e.committed)))
                .map(|(handle, s)| WaylandToplevel {
                    handle: *handle,
                    app_id: s.app_id.clone(),
                    title: s.title.clone(),
                    maximized: s.maximized,
                    minimized: s.minimized,
                    activated: s.activated,
                    fullscreen: s.fullscreen,
                    outputs: s.outputs.iter().copied().collect(),
                })
                .collect(),
            outputs: self
                .outputs
                .iter()
                .map(|(id, name)| WaylandOutput {
                    id: *id,
                    name: name.clone(),
                })
                .collect(),
            seat: self.seat_id,
        })
    }

    /// Committed workspace readout, or an honest unsupported
    /// error when `ext-workspace-v1` is not offered.
    pub fn workspace_snapshot(&self) -> Result<WorkspaceSnapshot, String> {
        if let Some(dead) = &self.dead {
            return Err(dead.clone());
        }
        if self.phase != Phase::Live {
            return Err("Wayland workspace readout is not ready yet".into());
        }
        if self.workspace_manager_id.is_none() {
            return Err(format!(
                "compositor does not offer {WORKSPACE_MANAGER_INTERFACE}; \
                 Wayland workspace listing/control is unavailable on this compositor"
            ));
        }
        let groups: Vec<WaylandWorkspaceGroup> = self
            .group_order
            .iter()
            .filter_map(|h| self.groups.get(h).map(|e| (h, &e.committed)))
            .map(|(handle, s)| WaylandWorkspaceGroup {
                handle: *handle,
                capabilities: s.capabilities.clone(),
                outputs: s.outputs.iter().copied().collect(),
                workspaces: s.workspaces.iter().copied().collect(),
            })
            .collect();
        let workspaces = self
            .workspace_order
            .iter()
            .filter_map(|h| self.workspaces.get(h).map(|e| (h, &e.committed)))
            .map(|(handle, s)| WaylandWorkspace {
                handle: *handle,
                id: s.id.clone(),
                name: s.name.clone(),
                coordinates: s.coordinates.clone(),
                active: s.active,
                urgent: s.urgent,
                hidden: s.hidden,
                capabilities: s.capabilities.clone(),
                group: groups
                    .iter()
                    .find(|g| g.workspaces.contains(handle))
                    .map(|g| g.handle),
            })
            .collect();
        Ok(WorkspaceSnapshot { groups, workspaces })
    }

    pub fn feed(&mut self, id: u32, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        if let Some(dead) = &self.dead {
            return Err(dead.clone());
        }
        if body.len() > MAX_MESSAGE_BYTES {
            return Err("Wayland message body exceeds the size cap".into());
        }
        if id == ID_DISPLAY {
            return match opcode {
                0 => {
                    let mut cur = Cursor::new(body);
                    let object = cur.u32().unwrap_or(0);
                    let code = cur.u32().unwrap_or(0);
                    let message = cur.string().unwrap_or_default();
                    let message = sanitize_display_text(&message, 160);
                    Err(format!(
                        "compositor protocol error on object {object} (code {code}): {message}"
                    ))
                }
                // delete_id: the compositor retired a client
                // object. A bound manager/seat/output vanishing
                // must not leave a stale "bound" claim behind.
                1 => {
                    let mut cur = Cursor::new(body);
                    let deleted = cur.u32()?;
                    cur.finish()?;
                    if Some(deleted) == self.manager_id
                        || Some(deleted) == self.workspace_manager_id
                    {
                        let msg = "compositor deleted a bound manager object; readout is gone"
                            .to_string();
                        self.dead = Some(msg.clone());
                        return Err(msg);
                    }
                    if Some(deleted) == self.seat_id {
                        self.seat_id = None;
                    }
                    if self.outputs.remove(&deleted).is_some() {
                        for top in self.toplevels.values_mut() {
                            top.pending.outputs.remove(&deleted);
                            top.committed.outputs.remove(&deleted);
                        }
                        for group in self.groups.values_mut() {
                            group.pending.outputs.remove(&deleted);
                            group.committed.outputs.remove(&deleted);
                        }
                    }
                    Ok(Feed::Continue)
                }
                _ => Ok(Feed::Continue),
            };
        }
        if id == ID_SYNC1 && opcode == 0 && self.phase == Phase::Registry {
            if body.len() != 4 {
                return Err("malformed wl_callback.done body".into());
            }
            return self.decide_binds();
        }
        if id == ID_SYNC2 && opcode == 0 && self.phase == Phase::Initial {
            if body.len() != 4 {
                return Err("malformed wl_callback.done body".into());
            }
            // The sync callback is the initial burst's atomic
            // boundary: commit staged state even where a
            // compositor omitted a `done`.
            self.commit_all();
            self.phase = Phase::Live;
            return Ok(Feed::Ready);
        }
        if id == ID_REGISTRY {
            return self.feed_registry(opcode, body);
        }
        if Some(id) == self.manager_id {
            return self.feed_manager(opcode, body);
        }
        if Some(id) == self.workspace_manager_id {
            return self.feed_workspace_manager(opcode, body);
        }
        if self.toplevels.contains_key(&id) {
            return self.feed_toplevel(id, opcode, body);
        }
        if self.workspaces.contains_key(&id) {
            return self.feed_workspace(id, opcode, body);
        }
        if self.groups.contains_key(&id) {
            return self.feed_group(id, opcode, body);
        }
        if self.outputs.contains_key(&id) {
            // wl_output events: geometry 0, mode 1, done 2,
            // scale 3, name 4, description 5. Only the name
            // is kept (capped/sanitised).
            if opcode == 4 {
                let mut cur = Cursor::new(body);
                let name = cur.string()?;
                cur.finish()?;
                let name = sanitize_display_text(&name, 128);
                if let Some(slot) = self.outputs.get_mut(&id) {
                    *slot = if name.is_empty() { None } else { Some(name) };
                }
            }
            return Ok(Feed::Continue);
        }
        // Seat events and unknown objects: no state we keep.
        Ok(Feed::Continue)
    }

    fn commit_all(&mut self) {
        for e in self.toplevels.values_mut() {
            e.committed = e.pending.clone();
        }
        for e in self.workspaces.values_mut() {
            e.committed = e.pending.clone();
        }
        for e in self.groups.values_mut() {
            e.committed = e.pending.clone();
        }
    }

    fn decide_binds(&mut self) -> Result<Feed, String> {
        let usable = |g: Option<(u32, u32)>| g.filter(|(_, v)| *v > 0);
        let manager = usable(self.manager_global);
        let workspace = usable(self.workspace_global);
        if manager.is_none() && workspace.is_none() {
            let mut notes = Vec::new();
            if self.manager_global.is_some() {
                notes.push(format!(
                    "{TOPLEVEL_MANAGER_INTERFACE} advertised at version 0"
                ));
            }
            if self.workspace_global.is_some() {
                notes.push(format!(
                    "{WORKSPACE_MANAGER_INTERFACE} advertised at version 0"
                ));
            }
            let detail = if notes.is_empty() {
                String::new()
            } else {
                format!(" ({})", notes.join(", "))
            };
            return Err(format!(
                "compositor offers neither {TOPLEVEL_MANAGER_INTERFACE} nor \
                 {WORKSPACE_MANAGER_INTERFACE}{detail}; Wayland window \
                 management is unavailable on this compositor \
                 (GNOME/Mutter exposes neither global)"
            ));
        }
        let mut binds = Vec::new();
        let mut next_id = FIRST_BIND_ID;
        let mut alloc = || {
            let id = next_id;
            next_id += 1;
            id
        };
        if let Some((name, version)) = manager {
            let new_id = alloc();
            self.manager_id = Some(new_id);
            self.bound_names.push((name, TOPLEVEL_MANAGER_INTERFACE));
            binds.push(BindRequest {
                kind: BindKind::ToplevelManager,
                interface: TOPLEVEL_MANAGER_INTERFACE,
                name,
                version: version.min(MANAGER_MAX_VERSION),
                new_id,
            });
            // A seat is only needed to activate toplevels.
            if let Some((name, version)) = usable(self.seat_global) {
                let new_id = alloc();
                self.seat_id = Some(new_id);
                self.bound_names.push((name, SEAT_INTERFACE));
                binds.push(BindRequest {
                    kind: BindKind::Seat,
                    interface: SEAT_INTERFACE,
                    name,
                    version: version.min(SEAT_MAX_VERSION),
                    new_id,
                });
            }
        }
        for (name, version) in self.output_globals.clone() {
            if version == 0 {
                continue;
            }
            let new_id = alloc();
            self.outputs.insert(new_id, None);
            self.bound_names.push((name, OUTPUT_INTERFACE));
            binds.push(BindRequest {
                kind: BindKind::Output,
                interface: OUTPUT_INTERFACE,
                name,
                version: version.min(OUTPUT_MAX_VERSION),
                new_id,
            });
        }
        if let Some((name, version)) = workspace {
            let new_id = alloc();
            self.workspace_manager_id = Some(new_id);
            self.bound_names.push((name, WORKSPACE_MANAGER_INTERFACE));
            binds.push(BindRequest {
                kind: BindKind::WorkspaceManager,
                interface: WORKSPACE_MANAGER_INTERFACE,
                name,
                version: version.min(WORKSPACE_MANAGER_MAX_VERSION),
                new_id,
            });
        }
        self.phase = Phase::Initial;
        Ok(Feed::Bind(binds))
    }

    fn feed_registry(&mut self, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        let mut cur = Cursor::new(body);
        match opcode {
            // global(name, interface, version)
            0 => {
                let name = cur.u32()?;
                let interface = cur.string()?;
                let version = cur.u32()?;
                cur.finish()?;
                if self.phase == Phase::Registry {
                    match interface.as_str() {
                        // First advertisement wins (as for the
                        // seat): a later duplicate must not
                        // silently replace the bound global.
                        TOPLEVEL_MANAGER_INTERFACE => {
                            if self.manager_global.is_none() {
                                self.manager_global = Some((name, version));
                            }
                        }
                        WORKSPACE_MANAGER_INTERFACE => {
                            if self.workspace_global.is_none() {
                                self.workspace_global = Some((name, version));
                            }
                        }
                        SEAT_INTERFACE => {
                            if self.seat_global.is_none() {
                                self.seat_global = Some((name, version));
                            }
                        }
                        OUTPUT_INTERFACE => {
                            if self.output_globals.len() < MAX_OUTPUTS
                                && !self.output_globals.iter().any(|(n, _)| *n == name)
                            {
                                self.output_globals.push((name, version));
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Feed::Continue)
            }
            // global_remove(name)
            1 => {
                let name = cur.u32()?;
                cur.finish()?;
                if self.phase == Phase::Registry {
                    if self.manager_global.is_some_and(|(n, _)| n == name) {
                        self.manager_global = None;
                    }
                    if self.workspace_global.is_some_and(|(n, _)| n == name) {
                        self.workspace_global = None;
                    }
                    if self.seat_global.is_some_and(|(n, _)| n == name) {
                        self.seat_global = None;
                    }
                    self.output_globals.retain(|(n, _)| *n != name);
                    return Ok(Feed::Continue);
                }
                if let Some((_, interface)) = self.bound_names.iter().find(|(n, _)| *n == name) {
                    let msg = format!(
                        "compositor removed the {interface} global; \
                         Wayland window readout is gone"
                    );
                    self.dead = Some(msg.clone());
                    return Err(msg);
                }
                Ok(Feed::Continue)
            }
            _ => Ok(Feed::Continue),
        }
    }

    fn check_new_handle(&self, handle: u32, what: &str) -> Result<(), String> {
        if handle < SERVER_ID_MIN {
            return Err(format!(
                "compositor sent {what} handle id {handle} outside the \
                 server-allocated range (>= {SERVER_ID_MIN:#x}); refusing"
            ));
        }
        if self.toplevels.contains_key(&handle)
            || self.workspaces.contains_key(&handle)
            || self.groups.contains_key(&handle)
        {
            return Err(format!("compositor sent duplicate handle id {handle}"));
        }
        Ok(())
    }

    fn feed_manager(&mut self, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        match opcode {
            // toplevel(new handle id)
            0 => {
                let mut cur = Cursor::new(body);
                let handle = cur.u32()?;
                cur.finish()?;
                self.check_new_handle(handle, "toplevel")?;
                if self.toplevels.len() >= MAX_TOPLEVELS {
                    return Err(format!(
                        "compositor lists over {MAX_TOPLEVELS} toplevels; refusing"
                    ));
                }
                self.toplevels.insert(
                    handle,
                    ToplevelEntry {
                        committed: ToplevelState::default(),
                        pending: ToplevelState::default(),
                    },
                );
                self.toplevel_order.push(handle);
                Ok(Feed::Continue)
            }
            // finished
            1 => {
                if !body.is_empty() {
                    return Err("malformed finished event body".into());
                }
                let msg = format!(
                    "compositor finished {TOPLEVEL_MANAGER_INTERFACE}; \
                     Wayland window readout is gone"
                );
                self.dead = Some(msg.clone());
                Err(msg)
            }
            _ => Ok(Feed::Continue),
        }
    }

    fn feed_toplevel(&mut self, id: u32, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        // closed: final event, commits at once (no `done`
        // follows it).
        if opcode == 6 {
            if !body.is_empty() {
                return Err("malformed closed event body".into());
            }
            self.toplevels.remove(&id);
            self.toplevel_order.retain(|h| *h != id);
            return Ok(self.updated());
        }
        // Output enter/leave name a bound output object;
        // unknown output ids are ignored, never recorded.
        if opcode == 2 || opcode == 3 {
            let mut cur = Cursor::new(body);
            let output = cur.u32()?;
            cur.finish()?;
            if self.outputs.contains_key(&output) {
                let top = self.toplevels.get_mut(&id).expect("checked by caller");
                if opcode == 2 {
                    top.pending.outputs.insert(output);
                } else {
                    top.pending.outputs.remove(&output);
                }
            }
            return Ok(Feed::Continue);
        }
        let top = self.toplevels.get_mut(&id).expect("checked by caller");
        match opcode {
            // title(string): display only, capped/sanitised.
            0 => {
                let mut cur = Cursor::new(body);
                let title = cur.string_lossy()?;
                cur.finish()?;
                top.pending.title = sanitize_display_text(&title, 256);
                Ok(Feed::Continue)
            }
            // app_id(string): strict UTF-8 or empty.
            1 => {
                let mut cur = Cursor::new(body);
                // Identity is never truncated into a collision:
                // over-long or spoofing app_ids stage as empty.
                let app_id = cur.app_id()?;
                cur.finish()?;
                top.pending.app_id = app_id
                    .filter(|s| s.chars().count() <= 128)
                    .filter(|s| sanitize_display_text(s, 128) == *s)
                    .unwrap_or_default();
                Ok(Feed::Continue)
            }
            // state(array of u32)
            4 => {
                let mut cur = Cursor::new(body);
                let states = cur.array_u32()?;
                cur.finish()?;
                top.pending.maximized = states.contains(&STATE_MAXIMIZED);
                top.pending.minimized = states.contains(&STATE_MINIMIZED);
                top.pending.activated = states.contains(&STATE_ACTIVATED);
                top.pending.fullscreen = states.contains(&STATE_FULLSCREEN);
                Ok(Feed::Continue)
            }
            // done: commit the staged change atomically.
            5 => {
                if !body.is_empty() {
                    return Err("malformed done event body".into());
                }
                top.committed = top.pending.clone();
                Ok(self.updated())
            }
            // parent and future events: no state we keep.
            _ => Ok(Feed::Continue),
        }
    }

    fn feed_workspace_manager(&mut self, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        match opcode {
            // workspace_group(new handle id)
            0 => {
                let mut cur = Cursor::new(body);
                let handle = cur.u32()?;
                cur.finish()?;
                self.check_new_handle(handle, "workspace group")?;
                if self.groups.len() >= MAX_GROUPS {
                    return Err(format!(
                        "compositor lists over {MAX_GROUPS} workspace groups; refusing"
                    ));
                }
                self.groups.insert(
                    handle,
                    GroupEntry {
                        committed: GroupState::default(),
                        pending: GroupState::default(),
                    },
                );
                self.group_order.push(handle);
                Ok(Feed::Continue)
            }
            // workspace(new handle id)
            1 => {
                let mut cur = Cursor::new(body);
                let handle = cur.u32()?;
                cur.finish()?;
                self.check_new_handle(handle, "workspace")?;
                if self.workspaces.len() >= MAX_WORKSPACES {
                    return Err(format!(
                        "compositor lists over {MAX_WORKSPACES} workspaces; refusing"
                    ));
                }
                self.workspaces.insert(
                    handle,
                    WorkspaceEntry {
                        committed: WorkspaceState::default(),
                        pending: WorkspaceState::default(),
                    },
                );
                self.workspace_order.push(handle);
                Ok(Feed::Continue)
            }
            // done: staged workspace/group changes commit.
            2 => {
                if !body.is_empty() {
                    return Err("malformed workspace done event body".into());
                }
                for e in self.workspaces.values_mut() {
                    e.committed = e.pending.clone();
                }
                for e in self.groups.values_mut() {
                    e.committed = e.pending.clone();
                }
                Ok(self.updated())
            }
            // finished
            3 => {
                if !body.is_empty() {
                    return Err("malformed finished event body".into());
                }
                let msg = format!(
                    "compositor finished {WORKSPACE_MANAGER_INTERFACE}; \
                     Wayland workspace readout is gone"
                );
                self.dead = Some(msg.clone());
                Err(msg)
            }
            _ => Ok(Feed::Continue),
        }
    }

    fn feed_workspace(&mut self, id: u32, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        // removed: final event, immediate.
        if opcode == 5 {
            if !body.is_empty() {
                return Err("malformed removed event body".into());
            }
            self.workspaces.remove(&id);
            self.workspace_order.retain(|h| *h != id);
            for g in self.groups.values_mut() {
                g.pending.workspaces.remove(&id);
                g.committed.workspaces.remove(&id);
            }
            return Ok(self.updated());
        }
        let ws = self.workspaces.get_mut(&id).expect("checked by caller");
        let mut cur = Cursor::new(body);
        match opcode {
            // id(string)
            0 => {
                let id = cur.app_id()?;
                cur.finish()?;
                ws.pending.id = id
                    .filter(|s| s.chars().count() <= 128)
                    .filter(|s| sanitize_display_text(s, 128) == *s)
                    .filter(|s| !s.is_empty());
                Ok(Feed::Continue)
            }
            // name(string)
            1 => {
                let name = cur.string_lossy()?;
                cur.finish()?;
                ws.pending.name = sanitize_display_text(&name, 128);
                Ok(Feed::Continue)
            }
            // coordinates(array of u32)
            2 => {
                let coords = cur.array_u32()?;
                cur.finish()?;
                if coords.len() > MAX_COORDINATES {
                    return Err(format!(
                        "compositor sent {} workspace coordinates; refusing",
                        coords.len()
                    ));
                }
                ws.pending.coordinates = coords;
                Ok(Feed::Continue)
            }
            // state(array of u32)
            3 => {
                let states = cur.array_u32()?;
                cur.finish()?;
                ws.pending.active = states.contains(&WS_STATE_ACTIVE);
                ws.pending.urgent = states.contains(&WS_STATE_URGENT);
                ws.pending.hidden = states.contains(&WS_STATE_HIDDEN);
                Ok(Feed::Continue)
            }
            // capabilities(array of u32)
            4 => {
                let caps = cur.array_u32()?;
                cur.finish()?;
                ws.pending.capabilities = Some(normalize_caps(caps));
                Ok(Feed::Continue)
            }
            _ => Ok(Feed::Continue),
        }
    }

    fn feed_group(&mut self, id: u32, opcode: u16, body: &[u8]) -> Result<Feed, String> {
        // removed: final event, immediate.
        if opcode == 5 {
            if !body.is_empty() {
                return Err("malformed removed event body".into());
            }
            self.groups.remove(&id);
            self.group_order.retain(|h| *h != id);
            return Ok(self.updated());
        }
        let mut cur = Cursor::new(body);
        match opcode {
            // capabilities(array of u32)
            0 => {
                let caps = cur.array_u32()?;
                cur.finish()?;
                self.groups
                    .get_mut(&id)
                    .expect("checked by caller")
                    .pending
                    .capabilities = Some(normalize_caps(caps));
                Ok(Feed::Continue)
            }
            // output_enter / output_leave(object): only
            // bound outputs are recorded.
            1 | 2 => {
                let output = cur.u32()?;
                cur.finish()?;
                if self.outputs.contains_key(&output) {
                    let group = self.groups.get_mut(&id).expect("checked by caller");
                    if opcode == 1 {
                        group.pending.outputs.insert(output);
                    } else {
                        group.pending.outputs.remove(&output);
                    }
                }
                Ok(Feed::Continue)
            }
            // workspace_enter / workspace_leave(object):
            // only known workspace handles are recorded.
            3 | 4 => {
                let workspace = cur.u32()?;
                cur.finish()?;
                if self.workspaces.contains_key(&workspace) {
                    if opcode == 3 {
                        // A workspace belongs to one group: entering
                        // this group stages leaving every other.
                        for (gid, group) in self.groups.iter_mut() {
                            if *gid == id {
                                group.pending.workspaces.insert(workspace);
                            } else {
                                group.pending.workspaces.remove(&workspace);
                            }
                        }
                    } else if let Some(group) = self.groups.get_mut(&id) {
                        group.pending.workspaces.remove(&workspace);
                    }
                }
                Ok(Feed::Continue)
            }
            _ => Ok(Feed::Continue),
        }
    }

    fn updated(&self) -> Feed {
        if self.phase == Phase::Live {
            Feed::Updated
        } else {
            Feed::Continue
        }
    }
}

const ID_SYNC2: u32 = ROUNDTRIP_ID_MIN - 1;

/// Capability arrays are tiny enums; store them sorted,
/// deduplicated and capped so a hostile array cannot bloat
/// every snapshot clone.
fn normalize_caps(mut caps: Vec<u32>) -> Vec<u32> {
    caps.sort_unstable();
    caps.dedup();
    caps.truncate(8);
    caps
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

    fn raw_string(&mut self) -> Result<Option<&'a [u8]>, String> {
        let len = self.u32()? as usize;
        if len == 0 {
            return Ok(None);
        }
        if len > MAX_MESSAGE_BYTES {
            return Err(format!("implausible Wayland string length {len}"));
        }
        let end = self.pos + len;
        let raw = self
            .bytes
            .get(self.pos..end)
            .ok_or("truncated Wayland string")?;
        let text = raw
            .strip_suffix(&[0])
            .ok_or("Wayland string is not NUL-terminated")?;
        if text.contains(&0) {
            return Err("Wayland string contains an interior NUL".into());
        }
        let padded = end + (4 - len % 4) % 4;
        if padded > self.bytes.len() {
            return Err("Wayland string padding is truncated".into());
        }
        self.pos = padded;
        Ok(Some(text))
    }

    fn string(&mut self) -> Result<String, String> {
        match self.raw_string()? {
            Some(bytes) => String::from_utf8(bytes.to_vec())
                .map_err(|_| "Wayland string is not valid UTF-8".to_string()),
            None => Ok(String::new()),
        }
    }

    /// Display text: lossy is fine, it is sanitised and
    /// capped by the caller and never used as identity.
    fn string_lossy(&mut self) -> Result<String, String> {
        match self.raw_string()? {
            Some(bytes) => Ok(String::from_utf8_lossy(bytes).into_owned()),
            None => Ok(String::new()),
        }
    }

    /// An identity string (app_id / workspace id): strict
    /// UTF-8, invalid stages `None`, never a lossy guess.
    fn app_id(&mut self) -> Result<Option<String>, String> {
        match self.raw_string()? {
            Some(bytes) => Ok(String::from_utf8(bytes.to_vec()).ok()),
            None => Ok(None),
        }
    }

    /// Known events must consume their body exactly: trailing
    /// bytes are a desynchronised/hostile stream, not padding
    /// to ignore.
    fn finish(&self) -> Result<(), String> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err("Wayland message has trailing bytes".into())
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

// ---------- model sync ----------

/// Replace the model's windows with a real toplevel
/// snapshot (the Wayland counterpart of
/// [`crate::ewmh::sync_into`]). The protocol carries no
/// workspace assignment or geometry, so workspace
/// assignment is preserved by matching the previous model
/// windows on app_id+title, then app_id alone (each old
/// window matched at most once); unmatched toplevels land
/// on the primary monitor's current workspace. Placement
/// is Floating — the compositor placed these windows, the
/// model must not claim it tiled them — and focus follows
/// the activated toplevel.
pub fn sync_into(wm: &mut Wm, snap: &ToplevelSnapshot) {
    let monitor = wm.primary_monitor().map(|m| m.id).unwrap_or(0);
    let current_ws = wm
        .primary_monitor()
        .map(|m| m.workspace)
        .or_else(|| wm.workspaces.first().map(|w| w.id))
        .unwrap_or(0);
    // Previous assignments, consumed as they match.
    let mut previous: Vec<(String, String, u64, u64)> = wm
        .windows
        .iter()
        .map(|w| (w.app.clone(), w.title.clone(), w.workspace, w.monitor))
        .collect();
    // Bound the snapshot like plan_control does: a forged
    // oversized list must not make sync quadratic/unbounded.
    let toplevels = &snap.toplevels[..snap.toplevels.len().min(MAX_TOPLEVELS)];
    let mut live: Vec<u64> = Vec::new();
    for top in toplevels {
        let id = u64::from(top.handle);
        if !live.contains(&id) {
            live.push(id);
        }
    }
    let stale: Vec<u64> = wm
        .windows
        .iter()
        .map(|w| w.id)
        .filter(|id| !live.contains(id))
        .collect();
    for id in stale {
        let _ = wm.close_window(id);
    }
    let mut seen_handles = std::collections::BTreeSet::new();
    for top in toplevels.iter().filter(|t| seen_handles.insert(t.handle)) {
        let title = if top.title.is_empty() {
            if top.app_id.is_empty() {
                "(untitled)".to_string()
            } else {
                top.app_id.clone()
            }
        } else {
            top.title.clone()
        };
        let matched = previous
            .iter()
            .position(|(app, old_title, _, _)| {
                !top.app_id.is_empty() && app == &top.app_id && old_title == &title
            })
            .or_else(|| {
                previous
                    .iter()
                    .position(|(app, _, _, _)| !top.app_id.is_empty() && app == &top.app_id)
            })
            .map(|i| previous.remove(i));
        let (workspace, mon) = matched
            .map(|(_, _, ws, mon)| (ws, mon))
            .unwrap_or((current_ws, monitor));
        wm.upsert_external_window(ExternalWindow {
            id: u64::from(top.handle),
            title,
            app: top.app_id.clone(),
            workspace,
            monitor: mon,
            rect: None,
            sticky: false,
            urgent: false,
            minimized: top.minimized,
            maximized: top.maximized,
            fullscreen: top.fullscreen,
            always_on_top: false,
        });
    }
    // Quarantine refused records (proof21, mirroring EWMH
    // sync): a toplevel upsert refused (contradictory flags,
    // zero/colliding handle, unknown workspace/monitor) never
    // landed, so it must not enter z-order/MRU/focus.
    live.retain(|id| wm.window(*id).is_some());
    // No stacking order in the protocol: enumeration order.
    wm.z_order.retain(|id| live.contains(id));
    for id in &live {
        if !wm.z_order.contains(id) {
            wm.z_order.push(*id);
        }
    }
    wm.z_order
        .sort_by_key(|id| live.iter().position(|l| l == id).unwrap_or(usize::MAX));
    // A minimized toplevel cannot hold focus, and with
    // several activated flags the first non-minimized wins
    // deterministically.
    let activated = toplevels
        .iter()
        .find(|t| t.activated && !t.minimized)
        .map(|t| u64::from(t.handle))
        .filter(|id| live.contains(id));
    let mut mru: Vec<u64> = Vec::new();
    if let Some(active) = activated {
        mru.push(active);
    }
    for id in &live {
        if !mru.contains(id) {
            mru.push(*id);
        }
    }
    wm.mru = mru;
    match activated {
        Some(active) => wm.focused = Some(active),
        None => {
            if wm.focused.is_none_or(|f| !live.contains(&f)) {
                wm.focused = wm
                    .mru
                    .iter()
                    .copied()
                    .find(|id| {
                        wm.window(*id)
                            .is_some_and(|w| w.state != crate::model::WindowState::Minimized)
                    })
                    .or_else(|| wm.mru.first().copied());
            }
        }
    }
}

/// Grow/rename model workspaces to match an ext-workspace
/// snapshot and show the first active workspace on the
/// primary monitor. Workspaces only ever grow/rename (a
/// shrinking compositor list never deletes model state),
/// capped at the model's workspace limit.
pub fn sync_workspaces_into(wm: &mut Wm, snap: &WorkspaceSnapshot) {
    if snap.workspaces.is_empty() {
        return; // an empty readout creates/renames nothing
    }
    let want = snap.workspaces.len().clamp(1, crate::model::MAX_WORKSPACES);
    while wm.workspaces.len() < want {
        let n = wm.workspaces.len() + 1;
        if wm.create_workspace(&n.to_string()).is_err() {
            break;
        }
    }
    for (i, ws) in snap.workspaces.iter().enumerate() {
        if let Some(model_ws) = wm.workspaces.get(i) {
            let id = model_ws.id;
            if !ws.name.trim().is_empty() {
                let _ = wm.rename_workspace(id, &ws.name);
            }
        }
    }
    if let Some(active) = snap.workspaces.iter().position(|w| w.active && !w.hidden) {
        // An active index past the model cap names a workspace
        // that cannot exist here; aliasing it to the last one
        // switches to a workspace the compositor did not show
        // (proof21). Only an in-cap active index switches.
        if active >= wm.workspaces.len() {
            return;
        }
        let index = active;
        if let (Some(monitor), Some(ws)) = (
            wm.primary_monitor().map(|m| m.id),
            wm.workspaces.get(index).map(|w| w.id),
        ) {
            let _ = wm.switch_workspace(monitor, ws);
        }
    }
}

// ---------- live connection ----------

/// A live connection to the compositor, handshake complete.
#[cfg(unix)]
pub struct WaylandWm {
    stream: UnixStream,
    buf: Vec<u8>,
    tracker: WaylandTracker,
    timeout: Duration,
    next_roundtrip_id: u32,
}

#[cfg(unix)]
impl WaylandWm {
    pub fn connect_env(timeout: Duration) -> Result<Self, String> {
        Self::connect(&crate::foreground_wayland::socket_from_env()?, timeout)
    }

    /// Connect and run the handshake within `timeout`
    /// overall: registry, binds (toplevel manager + seat +
    /// outputs + workspace manager, whichever are offered),
    /// initial burst. Errors when neither manager global is
    /// offered; a single offered manager is enough, and the
    /// other readout then errors honestly per call.
    pub fn connect(socket: &Path, timeout: Duration) -> Result<Self, String> {
        let stream = UnixStream::connect(socket)
            .map_err(|e| format!("cannot connect to Wayland socket {}: {e}", socket.display()))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| format!("cannot set Wayland socket timeouts: {e}"))?;
        let mut conn = WaylandWm {
            stream,
            buf: Vec::new(),
            tracker: WaylandTracker::new(),
            timeout,
            next_roundtrip_id: ROUNDTRIP_ID_MIN,
        };
        conn.send(ID_DISPLAY, 1, &ID_REGISTRY.to_ne_bytes())?;
        conn.send(ID_DISPLAY, 0, &ID_SYNC1.to_ne_bytes())?;
        let deadline = Instant::now()
            .checked_add(timeout.min(Duration::from_secs(3600)))
            .ok_or("Wayland timeout is implausibly large")?;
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
                Feed::Bind(binds) => {
                    for bind in &binds {
                        let mut body = Vec::new();
                        body.extend_from_slice(&bind.name.to_ne_bytes());
                        push_string(&mut body, bind.interface);
                        body.extend_from_slice(&bind.version.to_ne_bytes());
                        body.extend_from_slice(&bind.new_id.to_ne_bytes());
                        conn.send(ID_REGISTRY, 0, &body)?;
                    }
                    conn.send(ID_DISPLAY, 0, &ID_SYNC2.to_ne_bytes())?;
                }
                Feed::Ready => break,
                Feed::Continue | Feed::Updated => {}
            }
        }
        while let Some((id, opcode, body)) = conn.buffered_message()? {
            conn.tracker.feed(id, opcode, &body)?;
        }
        Ok(conn)
    }

    pub fn has_toplevel_manager(&self) -> bool {
        self.tracker.has_toplevel_manager()
    }

    pub fn has_workspace_manager(&self) -> bool {
        self.tracker.has_workspace_manager()
    }

    pub fn toplevels(&self) -> Result<ToplevelSnapshot, String> {
        self.tracker.toplevel_snapshot()
    }

    pub fn workspaces(&self) -> Result<WorkspaceSnapshot, String> {
        self.tracker.workspace_snapshot()
    }

    /// Wait up to `timeout` for compositor events. Returns
    /// whether any change committed; a quiet timeout is
    /// `Ok(false)`, a disconnect/protocol error is `Err`.
    pub fn poll(&mut self, timeout: Duration) -> Result<bool, String> {
        let deadline = Instant::now()
            .checked_add(timeout.min(Duration::from_secs(3600)))
            .ok_or("Wayland timeout is implausibly large")?;
        let mut changed = false;
        let mut messages = 0usize;
        loop {
            let Some((id, opcode, body)) = self.next_message(deadline)? else {
                return Ok(changed);
            };
            messages += 1;
            if self.tracker.feed(id, opcode, &body)? == Feed::Updated {
                changed = true;
            }
            if messages >= MAX_MESSAGES_PER_POLL {
                return Ok(changed);
            }
            if changed && !self.has_buffered_message()? {
                return Ok(true);
            }
        }
    }

    /// Send one gated toplevel request, then roundtrip a
    /// `wl_display.sync` so a protocol error surfaces here
    /// instead of at the next read. The compositor may
    /// still ignore the request — verify by re-listing.
    pub fn control(
        &mut self,
        req: &WaylandControlRequest,
        gate: &WaylandGate,
        confirmed: bool,
    ) -> Result<String, String> {
        let snap = self.toplevels()?;
        let planned = plan_control(req, gate, confirmed, &snap)?;
        self.send(planned.handle, planned.opcode, &planned.body())?;
        self.roundtrip()?;
        Ok(planned.description)
    }

    /// Send one gated workspace request plus the manager
    /// `commit` the protocol stages it behind, then
    /// roundtrip as in [`Self::control`].
    pub fn workspace_control(
        &mut self,
        req: &WaylandWorkspaceRequest,
        gate: &WaylandGate,
        confirmed: bool,
    ) -> Result<String, String> {
        let snap = self.workspaces()?;
        let planned = plan_workspace(req, gate, confirmed, &snap)?;
        let manager = self
            .tracker
            .workspace_manager_id
            .ok_or("no ext-workspace manager bound")?;
        self.send(planned.handle, planned.opcode, &planned.body())?;
        // ext_workspace_manager_v1.commit = opcode 0.
        self.send(manager, 0, &[])?;
        self.roundtrip()?;
        Ok(planned.description)
    }

    fn roundtrip(&mut self) -> Result<(), String> {
        let sync_id = self.next_roundtrip_id;
        self.next_roundtrip_id = self.next_roundtrip_id.wrapping_add(1);
        if self.next_roundtrip_id >= SERVER_ID_MIN {
            self.next_roundtrip_id = ROUNDTRIP_ID_MIN;
        }
        self.send(ID_DISPLAY, 0, &sync_id.to_ne_bytes())?;
        let deadline = Instant::now()
            .checked_add(self.timeout.min(Duration::from_secs(3600)))
            .ok_or("Wayland timeout is implausibly large")?;
        let mut messages = 0usize;
        loop {
            let (id, opcode, body) = self
                .next_message(deadline)?
                .ok_or("timed out waiting for the compositor to acknowledge the request")?;
            messages += 1;
            if messages > MAX_MESSAGES_PER_PHASE {
                return Err("compositor flooded the connection after a request; refusing".into());
            }
            if id == sync_id && opcode == 0 {
                return Ok(());
            }
            self.tracker.feed(id, opcode, &body)?;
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

    fn has_buffered_message(&self) -> Result<bool, String> {
        match self.buffered_size()? {
            Some(size) => Ok(self.buf.len() >= size),
            None => Ok(false),
        }
    }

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
/// socket protocol, so connecting honestly errors.
#[cfg(not(unix))]
pub struct WaylandWm {
    tracker: WaylandTracker,
}

#[cfg(not(unix))]
impl WaylandWm {
    pub fn connect_env(_timeout: Duration) -> Result<Self, String> {
        Err("Wayland window management needs a Unix socket; unsupported on this platform".into())
    }

    pub fn connect(_socket: &Path, _timeout: Duration) -> Result<Self, String> {
        Err("Wayland window management needs a Unix socket; unsupported on this platform".into())
    }

    pub fn has_toplevel_manager(&self) -> bool {
        self.tracker.has_toplevel_manager()
    }

    pub fn has_workspace_manager(&self) -> bool {
        self.tracker.has_workspace_manager()
    }

    pub fn toplevels(&self) -> Result<ToplevelSnapshot, String> {
        self.tracker.toplevel_snapshot()
    }

    pub fn workspaces(&self) -> Result<WorkspaceSnapshot, String> {
        self.tracker.workspace_snapshot()
    }

    pub fn poll(&mut self, _timeout: Duration) -> Result<bool, String> {
        Err("Wayland window management needs a Unix socket; unsupported on this platform".into())
    }

    pub fn control(
        &mut self,
        _req: &WaylandControlRequest,
        _gate: &WaylandGate,
        _confirmed: bool,
    ) -> Result<String, String> {
        Err("Wayland window management needs a Unix socket; unsupported on this platform".into())
    }

    pub fn workspace_control(
        &mut self,
        _req: &WaylandWorkspaceRequest,
        _gate: &WaylandGate,
        _confirmed: bool,
    ) -> Result<String, String> {
        Err("Wayland window management needs a Unix socket; unsupported on this platform".into())
    }
}

/// One-shot toplevel listing from the environment's
/// compositor.
pub fn list_toplevels() -> Result<ToplevelSnapshot, String> {
    WaylandWm::connect_env(DEFAULT_TIMEOUT)?.toplevels()
}

/// One-shot workspace listing from the environment's
/// compositor.
pub fn list_workspaces() -> Result<WorkspaceSnapshot, String> {
    WaylandWm::connect_env(DEFAULT_TIMEOUT)?.workspaces()
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: u32 = SERVER_ID_MIN + 10;
    const H2: u32 = SERVER_ID_MIN + 11;
    const G1: u32 = SERVER_ID_MIN + 20;
    const W1: u32 = SERVER_ID_MIN + 21;
    const W2: u32 = SERVER_ID_MIN + 22;

    type Msg = (u32, u16, Vec<u8>);

    fn msg(id: u32, opcode: u16, body: &[u8]) -> Msg {
        (id, opcode, body.to_vec())
    }

    fn global(name: u32, interface: &str, version: u32) -> Msg {
        let mut body = Vec::new();
        body.extend_from_slice(&name.to_ne_bytes());
        push_string(&mut body, interface);
        body.extend_from_slice(&version.to_ne_bytes());
        msg(ID_REGISTRY, 0, &body)
    }

    fn string_event(id: u32, opcode: u16, s: &str) -> Msg {
        let mut body = Vec::new();
        push_string(&mut body, s);
        msg(id, opcode, &body)
    }

    fn array_event(id: u32, opcode: u16, values: &[u32]) -> Msg {
        let mut body = Vec::new();
        body.extend_from_slice(&((values.len() * 4) as u32).to_ne_bytes());
        for v in values {
            body.extend_from_slice(&v.to_ne_bytes());
        }
        msg(id, opcode, &body)
    }

    fn feed(t: &mut WaylandTracker, m: Msg) -> Result<Feed, String> {
        t.feed(m.0, m.1, &m.2)
    }

    /// Registry with manager+seat+one output+workspaces;
    /// returns tracker in Initial phase and the binds.
    /// Bind order/ids: manager 4, seat 5, output 6, ws 7.
    fn bound_tracker() -> (WaylandTracker, Vec<BindRequest>) {
        let mut t = WaylandTracker::new();
        feed(&mut t, global(1, "wl_compositor", 4)).unwrap();
        feed(&mut t, global(7, TOPLEVEL_MANAGER_INTERFACE, 3)).unwrap();
        feed(&mut t, global(2, SEAT_INTERFACE, 7)).unwrap();
        feed(&mut t, global(3, OUTPUT_INTERFACE, 4)).unwrap();
        feed(&mut t, global(9, WORKSPACE_MANAGER_INTERFACE, 1)).unwrap();
        let binds = match feed(&mut t, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap() {
            Feed::Bind(binds) => binds,
            other => panic!("expected Bind, got {other:?}"),
        };
        (t, binds)
    }

    fn live_tracker(burst: Vec<Msg>) -> WaylandTracker {
        let (mut t, _) = bound_tracker();
        for m in burst {
            feed(&mut t, m).unwrap();
        }
        assert_eq!(
            feed(&mut t, msg(ID_SYNC2, 0, &0u32.to_ne_bytes())).unwrap(),
            Feed::Ready
        );
        t
    }

    fn toplevel_burst() -> Vec<Msg> {
        vec![
            msg(4, 0, &H1.to_ne_bytes()),
            string_event(H1, 0, "Files — Home"),
            string_event(H1, 1, "org.crabby.Files"),
            msg(H1, 2, &6u32.to_ne_bytes()), // output_enter
            array_event(H1, 4, &[STATE_ACTIVATED, STATE_MAXIMIZED]),
            msg(H1, 5, &[]), // done
            msg(4, 0, &H2.to_ne_bytes()),
            string_event(H2, 1, "org.crabby.Terminal"),
            array_event(H2, 4, &[STATE_MINIMIZED]),
            msg(H2, 5, &[]),
            string_event(6, 4, "DP-1"), // wl_output.name
        ]
    }

    #[test]
    fn binds_all_globals_with_capped_versions() {
        let (_, binds) = bound_tracker();
        let kinds: Vec<(BindKind, u32, u32)> = binds
            .iter()
            .map(|b| (b.kind, b.new_id, b.version))
            .collect();
        assert_eq!(
            kinds,
            vec![
                (BindKind::ToplevelManager, 4, 3),
                (BindKind::Seat, 5, 7),
                (BindKind::Output, 6, 4),
                (BindKind::WorkspaceManager, 7, 1),
            ]
        );
    }

    #[test]
    fn enumerates_toplevels_with_state_and_outputs() {
        let t = live_tracker(toplevel_burst());
        let snap = t.toplevel_snapshot().unwrap();
        assert_eq!(snap.seat, Some(5));
        assert_eq!(snap.outputs[0].name.as_deref(), Some("DP-1"));
        assert_eq!(snap.toplevels.len(), 2);
        let first = &snap.toplevels[0];
        assert_eq!(first.app_id, "org.crabby.Files");
        assert_eq!(first.title, "Files — Home");
        assert!(first.activated && first.maximized);
        assert!(!first.minimized && !first.fullscreen);
        assert_eq!(first.outputs, vec![6]);
        assert!(snap.toplevels[1].minimized);
        assert!(snap.summary().contains("org.crabby.Files"));
    }

    #[test]
    fn staged_changes_commit_on_done_and_closed_is_immediate() {
        let mut t = live_tracker(toplevel_burst());
        // Title change without done: not yet visible.
        feed(&mut t, string_event(H1, 0, "Renamed")).unwrap();
        assert_eq!(
            t.toplevel_snapshot().unwrap().toplevels[0].title,
            "Files — Home"
        );
        let f = feed(&mut t, msg(H1, 5, &[])).unwrap();
        assert_eq!(f, Feed::Updated);
        assert_eq!(t.toplevel_snapshot().unwrap().toplevels[0].title, "Renamed");
        // Output leave staged the same way.
        feed(&mut t, msg(H1, 3, &6u32.to_ne_bytes())).unwrap();
        feed(&mut t, msg(H1, 5, &[])).unwrap();
        assert!(t.toplevel_snapshot().unwrap().toplevels[0]
            .outputs
            .is_empty());
        // Closed removes at once, no done follows.
        feed(&mut t, msg(H2, 6, &[])).unwrap();
        assert_eq!(t.toplevel_snapshot().unwrap().toplevels.len(), 1);
    }

    #[test]
    fn neither_global_is_honest_unsupported() {
        let mut t = WaylandTracker::new();
        feed(&mut t, global(1, "wl_compositor", 4)).unwrap();
        let err = feed(&mut t, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap_err();
        assert!(err.contains("neither") && err.contains("GNOME"), "{err}");
    }

    #[test]
    fn workspace_only_compositor_still_connects() {
        let mut t = WaylandTracker::new();
        feed(&mut t, global(9, WORKSPACE_MANAGER_INTERFACE, 1)).unwrap();
        match feed(&mut t, msg(ID_SYNC1, 0, &0u32.to_ne_bytes())).unwrap() {
            Feed::Bind(binds) => assert_eq!(binds.len(), 1),
            other => panic!("{other:?}"),
        }
        feed(&mut t, msg(ID_SYNC2, 0, &0u32.to_ne_bytes())).unwrap();
        assert!(t
            .toplevel_snapshot()
            .unwrap_err()
            .contains("does not offer"));
        assert_eq!(t.workspace_snapshot().unwrap().workspaces.len(), 0);
    }

    #[test]
    fn gate_is_deny_by_default_and_all_excludes_close() {
        let snap = live_tracker(toplevel_burst()).toplevel_snapshot().unwrap();
        let req = WaylandControlRequest::Activate(ToplevelSelector::Index(0));
        let err = plan_control(&req, &WaylandGate::default(), false, &snap).unwrap_err();
        assert!(err.contains("CRABBY_WM_WAYLAND_CONTROL=focus"), "{err}");
        let all = WaylandGate::parse("all").unwrap();
        assert!(all.focus && all.state && all.workspace && !all.close);
        assert!(WaylandGate::parse("bogus").is_err());
        assert!(WaylandGate::parse("move").unwrap_err().contains("no move"));
        // Close: gate alone is not enough, confirmation too.
        let close = WaylandControlRequest::Close(ToplevelSelector::Index(0));
        assert!(plan_control(&close, &all, true, &snap).is_err());
        let gate = WaylandGate::parse("close").unwrap();
        assert!(plan_control(&close, &gate, false, &snap)
            .unwrap_err()
            .contains("confirmation"));
        let planned = plan_control(&close, &gate, true, &snap).unwrap();
        assert_eq!((planned.handle, planned.opcode), (H1, 5));
    }

    #[test]
    fn control_encoding_and_selectors() {
        let snap = live_tracker(toplevel_burst()).toplevel_snapshot().unwrap();
        let gate = WaylandGate::parse("all,close").unwrap();
        let cases = [
            ("activate:0", H1, 4, Some(5)),
            ("activate:app:org.crabby.Terminal", H2, 4, Some(5)),
            ("maximize:1", H2, 0, None),
            ("unmaximize:0", H1, 1, None),
            ("minimize:0", H1, 2, None),
            ("unminimize:1", H2, 3, None),
            ("fullscreen:0", H1, 8, Some(0)),
            ("fullscreen:0:output:0", H1, 8, Some(6)),
            ("unfullscreen:0", H1, 9, None),
            ("close:1", H2, 5, None),
        ];
        for (spec, handle, opcode, arg) in cases {
            let req = parse_cli_spec(spec).unwrap();
            let planned = plan_control(&req, &gate, true, &snap).unwrap();
            assert_eq!(
                (planned.handle, planned.opcode, planned.arg),
                (handle, opcode, arg),
                "{spec}"
            );
            assert_eq!(planned.body().len(), if arg.is_some() { 4 } else { 0 });
        }
        // Selector failures are refusals, not guesses.
        for spec in [
            "activate:9",
            "activate:app:org.nope",
            "fullscreen:0:output:9",
        ] {
            let req = parse_cli_spec(spec).unwrap();
            assert!(plan_control(&req, &gate, true, &snap).is_err(), "{spec}");
        }
        for bad in [
            "",
            "activate",
            "activate:",
            "activate:app:",
            "bogus:0",
            "maximize:0:output:0",
            "activate:-1",
            "activate:0:extra",
        ] {
            assert!(parse_cli_spec(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ambiguous_app_id_selector_refused() {
        let mut burst = toplevel_burst();
        burst.push(string_event(H2, 1, "org.crabby.Files"));
        burst.push(msg(H2, 5, &[]));
        let snap = live_tracker(burst).toplevel_snapshot().unwrap();
        let gate = WaylandGate::parse("focus").unwrap();
        let req = parse_cli_spec("activate:app:org.crabby.Files").unwrap();
        assert!(plan_control(&req, &gate, false, &snap)
            .unwrap_err()
            .contains("several"));
    }

    #[test]
    fn activate_without_seat_refused() {
        let mut snap = live_tracker(toplevel_burst()).toplevel_snapshot().unwrap();
        snap.seat = None;
        let gate = WaylandGate::parse("focus").unwrap();
        let req = WaylandControlRequest::Activate(ToplevelSelector::Index(0));
        assert!(plan_control(&req, &gate, false, &snap)
            .unwrap_err()
            .contains("wl_seat"));
    }

    fn workspace_burst() -> Vec<Msg> {
        vec![
            msg(7, 0, &G1.to_ne_bytes()), // workspace_group
            array_event(G1, 0, &[GROUP_CAP_CREATE_WORKSPACE]),
            msg(G1, 1, &6u32.to_ne_bytes()), // output_enter
            msg(7, 1, &W1.to_ne_bytes()),    // workspace
            string_event(W1, 0, "ws-1"),
            string_event(W1, 1, "Code"),
            array_event(W1, 2, &[0]),
            array_event(W1, 3, &[WS_STATE_ACTIVE]),
            array_event(W1, 4, &[WS_CAP_ACTIVATE, WS_CAP_DEACTIVATE, WS_CAP_ASSIGN]),
            msg(G1, 3, &W1.to_ne_bytes()), // workspace_enter
            msg(7, 1, &W2.to_ne_bytes()),
            string_event(W2, 1, "Chat"),
            array_event(W2, 2, &[1]),
            array_event(W2, 3, &[WS_STATE_URGENT, WS_STATE_HIDDEN]),
            array_event(W2, 4, &[WS_CAP_ACTIVATE]),
            msg(G1, 3, &W2.to_ne_bytes()),
            msg(7, 2, &[]), // manager done commits
        ]
    }

    #[test]
    fn enumerates_workspaces_and_groups() {
        let t = live_tracker(workspace_burst());
        let snap = t.workspace_snapshot().unwrap();
        assert_eq!(snap.groups.len(), 1);
        assert_eq!(snap.groups[0].outputs, vec![6]);
        assert_eq!(snap.groups[0].workspaces, vec![W1, W2]);
        let code = &snap.workspaces[0];
        assert_eq!(code.id.as_deref(), Some("ws-1"));
        assert_eq!(code.name, "Code");
        assert_eq!(code.coordinates, vec![0]);
        assert!(code.active && !code.urgent && !code.hidden);
        assert_eq!(code.group, Some(G1));
        assert!(snap.workspaces[1].urgent && snap.workspaces[1].hidden);
    }

    #[test]
    fn workspace_changes_stage_until_manager_done() {
        let mut t = live_tracker(workspace_burst());
        feed(&mut t, array_event(W1, 3, &[])).unwrap();
        feed(&mut t, array_event(W2, 3, &[WS_STATE_ACTIVE])).unwrap();
        // Not committed yet.
        assert!(t.workspace_snapshot().unwrap().workspaces[0].active);
        assert_eq!(feed(&mut t, msg(7, 2, &[])).unwrap(), Feed::Updated);
        let snap = t.workspace_snapshot().unwrap();
        assert!(!snap.workspaces[0].active && snap.workspaces[1].active);
        // Removed is immediate.
        feed(&mut t, msg(W2, 5, &[])).unwrap();
        assert_eq!(t.workspace_snapshot().unwrap().workspaces.len(), 1);
    }

    #[test]
    fn workspace_control_gated_and_capability_checked() {
        let snap = live_tracker(workspace_burst())
            .workspace_snapshot()
            .unwrap();
        let activate = WaylandWorkspaceRequest::Activate(WorkspaceSelector::Name("Chat".into()));
        assert!(
            plan_workspace(&activate, &WaylandGate::default(), false, &snap)
                .unwrap_err()
                .contains("CRABBY_WM_WAYLAND_CONTROL=workspace")
        );
        let gate = WaylandGate::parse("workspace").unwrap();
        let planned = plan_workspace(&activate, &gate, false, &snap).unwrap();
        assert_eq!((planned.handle, planned.opcode), (W2, 1));
        // By id and by index resolve too.
        for sel in [
            WorkspaceSelector::Name("ws-1".into()),
            WorkspaceSelector::Index(0),
        ] {
            let req = WaylandWorkspaceRequest::Deactivate(sel);
            assert_eq!(plan_workspace(&req, &gate, false, &snap).unwrap().opcode, 2);
        }
        // W2 does not advertise deactivate/assign/remove.
        for req in [
            WaylandWorkspaceRequest::Deactivate(WorkspaceSelector::Index(1)),
            WaylandWorkspaceRequest::Assign {
                selector: WorkspaceSelector::Index(1),
                group: 0,
            },
        ] {
            assert!(plan_workspace(&req, &gate, true, &snap)
                .unwrap_err()
                .contains("does not advertise"));
        }
        // Remove needs confirmation on top of the gate.
        let remove = WaylandWorkspaceRequest::Remove(WorkspaceSelector::Index(0));
        assert!(plan_workspace(&remove, &gate, false, &snap).is_err());
        // Create encodes the name string.
        let create = WaylandWorkspaceRequest::Create {
            group: 0,
            name: "Web".into(),
        };
        let planned = plan_workspace(&create, &gate, false, &snap).unwrap();
        assert_eq!((planned.handle, planned.opcode), (G1, 1));
        assert_eq!(planned.body()[0..4], 4u32.to_ne_bytes()); // "Web\0"
        assert!(WorkspaceSelector::parse("").is_err());
        assert_eq!(
            WorkspaceSelector::parse("2").unwrap(),
            WorkspaceSelector::Index(2)
        );
    }

    #[test]
    fn sync_into_preserves_workspace_by_app_and_title() {
        let mut wm = crate::model::demo_wm();
        let ws2 = wm.workspaces[1].id;
        // A previous model window for the Files toplevel,
        // parked on workspace 2.
        let demo = wm.windows[0].id;
        wm.window_mut(demo).unwrap().app = "org.crabby.Files".into();
        wm.window_mut(demo).unwrap().title = "Files — Home".into();
        wm.window_mut(demo).unwrap().workspace = ws2;

        let snap = live_tracker(toplevel_burst()).toplevel_snapshot().unwrap();
        sync_into(&mut wm, &snap);
        assert_eq!(wm.windows.len(), 2);
        let files = wm.window(u64::from(H1)).unwrap();
        assert_eq!(files.workspace, ws2, "assignment preserved by app+title");
        assert_eq!(files.state, crate::model::WindowState::Maximized);
        assert_eq!(wm.focused, Some(u64::from(H1)));
        assert_eq!(
            wm.window(u64::from(H2)).unwrap().state,
            crate::model::WindowState::Minimized
        );
        // Re-sync after close removes the window.
        let mut t = live_tracker(toplevel_burst());
        feed(&mut t, msg(H2, 6, &[])).unwrap();
        sync_into(&mut wm, &t.toplevel_snapshot().unwrap());
        assert_eq!(wm.windows.len(), 1);
    }

    #[test]
    fn sync_workspaces_into_grows_renames_and_activates() {
        let mut wm = crate::model::Wm::new();
        let snap = live_tracker(workspace_burst())
            .workspace_snapshot()
            .unwrap();
        sync_workspaces_into(&mut wm, &snap);
        assert_eq!(wm.workspaces.len(), 2);
        assert_eq!(wm.workspaces[0].name, "Code");
        assert_eq!(wm.workspaces[1].name, "Chat");
        assert_eq!(
            wm.primary_monitor().unwrap().workspace,
            wm.workspaces[0].id,
            "active workspace shown"
        );
    }

    #[test]
    fn hostile_compositor_caps() {
        // Handle id in the client range.
        let (mut t, _) = bound_tracker();
        assert!(feed(&mut t, msg(4, 0, &42u32.to_ne_bytes())).is_err());
        // Duplicate handle.
        let (mut t, _) = bound_tracker();
        feed(&mut t, msg(4, 0, &H1.to_ne_bytes())).unwrap();
        assert!(feed(&mut t, msg(4, 0, &H1.to_ne_bytes())).is_err());
        // Oversized state array.
        let mut body = Vec::new();
        body.extend_from_slice(&8192u32.to_ne_bytes());
        assert!(feed(&mut t, msg(H1, 4, &body)).is_err());
        // Too many coordinates.
        let (mut t, _) = bound_tracker();
        feed(&mut t, msg(7, 1, &W1.to_ne_bytes())).unwrap();
        assert!(feed(&mut t, array_event(W1, 2, &[0; 9])).is_err());
        // Title/app_id capped and control characters stripped.
        let (mut t, _) = bound_tracker();
        feed(&mut t, msg(4, 0, &H1.to_ne_bytes())).unwrap();
        feed(
            &mut t,
            string_event(H1, 0, &format!("a\u{202e}{}", "x".repeat(5000))),
        )
        .unwrap();
        feed(&mut t, msg(H1, 5, &[])).unwrap();
        feed(&mut t, msg(ID_SYNC2, 0, &0u32.to_ne_bytes())).unwrap();
        let title = t.toplevel_snapshot().unwrap().toplevels[0].title.clone();
        assert!(title.chars().count() <= 256 && !title.contains('\u{202e}'));
        // Unknown output enter is ignored, not recorded.
        let mut t = live_tracker(toplevel_burst());
        feed(&mut t, msg(H1, 2, &(SERVER_ID_MIN + 99).to_ne_bytes())).unwrap();
        feed(&mut t, msg(H1, 5, &[])).unwrap();
        assert_eq!(t.toplevel_snapshot().unwrap().toplevels[0].outputs, vec![6]);
        // Manager finished / global removed end the readout.
        assert!(feed(&mut t, msg(4, 1, &[])).is_err());
        let mut t = live_tracker(toplevel_burst());
        assert!(feed(&mut t, msg(ID_REGISTRY, 1, &7u32.to_ne_bytes())).is_err());
    }

    #[test]
    fn toplevel_count_cap() {
        let (mut t, _) = bound_tracker();
        for i in 0..MAX_TOPLEVELS {
            feed(&mut t, msg(4, 0, &(SERVER_ID_MIN + i as u32).to_ne_bytes())).unwrap();
        }
        assert!(feed(
            &mut t,
            msg(4, 0, &(SERVER_ID_MIN + MAX_TOPLEVELS as u32).to_ne_bytes())
        )
        .is_err());
    }

    #[cfg(unix)]
    mod socket_fixture {
        use super::*;
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::path::PathBuf;

        fn temp_socket(tag: &str) -> (PathBuf, UnixListener) {
            let dir = std::env::temp_dir().join(format!("cb-wmt-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let socket = dir.join("wayland-0");
            let listener = UnixListener::bind(&socket).unwrap();
            (socket, listener)
        }

        fn write_msg(stream: &mut UnixStream, id: u32, opcode: u16, body: &[u8]) {
            let size = 8 + body.len();
            let mut out = Vec::new();
            out.extend_from_slice(&id.to_ne_bytes());
            out.extend_from_slice(&(((size as u32) << 16) | opcode as u32).to_ne_bytes());
            out.extend_from_slice(body);
            stream.write_all(&out).unwrap();
        }

        fn read_msg(stream: &mut UnixStream, buf: &mut Vec<u8>) -> (u32, u16, Vec<u8>) {
            loop {
                if buf.len() >= 8 {
                    let word = u32::from_ne_bytes(buf[4..8].try_into().unwrap());
                    let size = (word >> 16) as usize;
                    if buf.len() >= size {
                        let id = u32::from_ne_bytes(buf[0..4].try_into().unwrap());
                        let body = buf[8..size].to_vec();
                        buf.drain(..size);
                        return (id, (word & 0xffff) as u16, body);
                    }
                }
                let mut chunk = [0u8; 4096];
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "client closed early");
                buf.extend_from_slice(&chunk[..n]);
            }
        }

        fn global_body(name: u32, interface: &str, version: u32) -> Vec<u8> {
            let mut body = Vec::new();
            body.extend_from_slice(&name.to_ne_bytes());
            push_string(&mut body, interface);
            body.extend_from_slice(&version.to_ne_bytes());
            body
        }

        #[test]
        fn fixture_compositor_enumerate_and_control() {
            let (socket, listener) = temp_socket("full");
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buf = Vec::new();
                // get_registry + sync
                assert_eq!(read_msg(&mut stream, &mut buf).1, 1);
                let (_, _, sync_body) = read_msg(&mut stream, &mut buf);
                let sync_id = u32::from_ne_bytes(sync_body[0..4].try_into().unwrap());
                for (name, interface, version) in [
                    (7, TOPLEVEL_MANAGER_INTERFACE, 3),
                    (2, SEAT_INTERFACE, 7),
                    (3, OUTPUT_INTERFACE, 4),
                    (9, WORKSPACE_MANAGER_INTERFACE, 1),
                ] {
                    write_msg(
                        &mut stream,
                        ID_REGISTRY,
                        0,
                        &global_body(name, interface, version),
                    );
                }
                write_msg(&mut stream, sync_id, 0, &0u32.to_ne_bytes());
                // Four binds + sync; capture the sync id.
                let mut sync2 = 0;
                for _ in 0..5 {
                    let (id, opcode, body) = read_msg(&mut stream, &mut buf);
                    if id == ID_DISPLAY && opcode == 0 {
                        sync2 = u32::from_ne_bytes(body[0..4].try_into().unwrap());
                    }
                }
                // Initial burst: one activated toplevel, one workspace.
                write_msg(&mut stream, 4, 0, &H1.to_ne_bytes());
                let mut body = Vec::new();
                push_string(&mut body, "org.crabby.Files");
                write_msg(&mut stream, H1, 1, &body);
                let mut body = Vec::new();
                body.extend_from_slice(&4u32.to_ne_bytes());
                body.extend_from_slice(&STATE_ACTIVATED.to_ne_bytes());
                write_msg(&mut stream, H1, 4, &body);
                write_msg(&mut stream, H1, 5, &[]);
                write_msg(&mut stream, 7, 1, &W1.to_ne_bytes());
                let mut body = Vec::new();
                push_string(&mut body, "Code");
                write_msg(&mut stream, W1, 1, &body);
                write_msg(&mut stream, 7, 2, &[]);
                write_msg(&mut stream, sync2, 0, &0u32.to_ne_bytes());
                // Control: activate(H1, seat 5), then sync.
                let (id, opcode, body) = read_msg(&mut stream, &mut buf);
                assert_eq!((id, opcode), (H1, 4));
                assert_eq!(u32::from_ne_bytes(body[0..4].try_into().unwrap()), 5);
                let (id, opcode, body) = read_msg(&mut stream, &mut buf);
                assert_eq!((id, opcode), (ID_DISPLAY, 0));
                let sync_id = u32::from_ne_bytes(body[0..4].try_into().unwrap());
                write_msg(&mut stream, sync_id, 0, &0u32.to_ne_bytes());
                // Workspace activate: handle request, commit, sync.
                let (id, opcode, _) = read_msg(&mut stream, &mut buf);
                assert_eq!((id, opcode), (W1, 1));
                let (id, opcode, _) = read_msg(&mut stream, &mut buf);
                assert_eq!((id, opcode), (7, 0), "manager commit follows");
                let (id, opcode, body) = read_msg(&mut stream, &mut buf);
                assert_eq!((id, opcode), (ID_DISPLAY, 0));
                let sync_id = u32::from_ne_bytes(body[0..4].try_into().unwrap());
                write_msg(&mut stream, sync_id, 0, &0u32.to_ne_bytes());
            });

            let mut conn = WaylandWm::connect(&socket, Duration::from_secs(5)).unwrap();
            assert!(conn.has_toplevel_manager() && conn.has_workspace_manager());
            let snap = conn.toplevels().unwrap();
            assert_eq!(snap.toplevels.len(), 1);
            assert_eq!(snap.toplevels[0].app_id, "org.crabby.Files");
            assert!(snap.toplevels[0].activated);
            assert_eq!(conn.workspaces().unwrap().workspaces[0].name, "Code");

            let gate = WaylandGate::parse("focus,workspace").unwrap();
            let req = parse_cli_spec("activate:0").unwrap();
            assert!(conn
                .control(&req, &gate, false)
                .unwrap()
                .contains("activate"));
            let req = WaylandWorkspaceRequest::Activate(WorkspaceSelector::Index(0));
            assert!(conn
                .workspace_control(&req, &gate, false)
                .unwrap()
                .contains("Code"));
            drop(conn);
            server.join().unwrap();
        }

        #[test]
        fn fixture_compositor_without_globals_errors() {
            let (socket, listener) = temp_socket("bare");
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buf = Vec::new();
                read_msg(&mut stream, &mut buf);
                let (_, _, sync_body) = read_msg(&mut stream, &mut buf);
                let sync_id = u32::from_ne_bytes(sync_body[0..4].try_into().unwrap());
                write_msg(
                    &mut stream,
                    ID_REGISTRY,
                    0,
                    &global_body(1, "wl_compositor", 4),
                );
                write_msg(&mut stream, sync_id, 0, &0u32.to_ne_bytes());
            });
            let err = WaylandWm::connect(&socket, Duration::from_secs(5))
                .err()
                .expect("connect must fail");
            assert!(err.contains("neither"), "{err}");
            server.join().unwrap();
        }
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    fn snap_with(handle: u32) -> ToplevelSnapshot {
        ToplevelSnapshot {
            toplevels: vec![WaylandToplevel {
                handle,
                app_id: "org.example.App".into(),
                title: "App".into(),
                maximized: false,
                minimized: false,
                activated: true,
                fullscreen: false,
                outputs: vec![],
            }],
            outputs: vec![WaylandOutput {
                id: 6,
                name: Some("DP-1".into()),
            }],
            seat: Some(5),
        }
    }

    #[test]
    fn minimize_is_state_not_focus() {
        let snap = snap_with(SERVER_ID_MIN + 10);
        let focus_only = WaylandGate::parse("focus").unwrap();
        let req = WaylandControlRequest::SetMinimized {
            selector: ToplevelSelector::Index(0),
            on: true,
        };
        assert!(
            plan_control(&req, &focus_only, false, &snap).is_err(),
            "focus gate must not authorize minimize (a state change)"
        );
        let state = WaylandGate::parse("state").unwrap();
        assert!(plan_control(&req, &state, false, &snap).is_ok());
        // Activate remains focus.
        let act = WaylandControlRequest::Activate(ToplevelSelector::Index(0));
        assert!(plan_control(&act, &state, false, &snap).is_err());
        assert!(plan_control(&act, &focus_only, false, &snap).is_ok());
    }

    #[test]
    fn plan_rejects_forged_handles_and_seat() {
        let gate = WaylandGate::parse("focus,state,close").unwrap();
        // Handle in client range (e.g. wl_display=1) must never
        // receive a toplevel opcode.
        for handle in [0, 1, 2, 5, SERVER_ID_MIN - 1] {
            let snap = snap_with(handle);
            let req = WaylandControlRequest::Close(ToplevelSelector::Index(0));
            assert!(
                plan_control(&req, &gate, true, &snap).is_err(),
                "handle {handle} must be refused"
            );
        }
        // Forged seat / output ids.
        let mut snap = snap_with(SERVER_ID_MIN + 10);
        snap.seat = Some(1);
        let act = WaylandControlRequest::Activate(ToplevelSelector::Index(0));
        assert!(plan_control(&act, &gate, false, &snap).is_err());
        snap.seat = Some(SERVER_ID_MIN + 1);
        assert!(plan_control(&act, &gate, false, &snap).is_err());
        let mut snap = snap_with(SERVER_ID_MIN + 10);
        snap.outputs[0].id = 0;
        let fs = WaylandControlRequest::SetFullscreen {
            selector: ToplevelSelector::Index(0),
            on: true,
            output: Some(0),
        };
        assert!(plan_control(&fs, &gate, false, &snap).is_err());
        // Duplicate handles in a snapshot are ambiguous.
        let mut snap = snap_with(SERVER_ID_MIN + 10);
        snap.toplevels.push(snap.toplevels[0].clone());
        assert!(plan_control(&act, &gate, false, &snap).is_err());
    }

    #[test]
    fn plan_workspace_rejects_forged_handles() {
        let gate = WaylandGate::parse("workspace").unwrap();
        let snap = WorkspaceSnapshot {
            groups: vec![WaylandWorkspaceGroup {
                handle: SERVER_ID_MIN + 20,
                capabilities: None,
                outputs: vec![],
                workspaces: vec![SERVER_ID_MIN + 21],
            }],
            workspaces: vec![WaylandWorkspace {
                handle: 1,
                id: None,
                name: "Code".into(),
                coordinates: vec![0],
                active: true,
                urgent: false,
                hidden: false,
                capabilities: None,
                group: Some(SERVER_ID_MIN + 20),
            }],
        };
        let req = WaylandWorkspaceRequest::Remove(WorkspaceSelector::Index(0));
        assert!(plan_workspace(&req, &gate, true, &snap).is_err());
        let create = WaylandWorkspaceRequest::Create {
            group: 0,
            name: "Web".into(),
        };
        // A forged handle anywhere in the snapshot poisons it.
        assert!(plan_workspace(&create, &gate, false, &snap).is_err());
        let mut snap_ok = snap.clone();
        snap_ok.workspaces[0].handle = SERVER_ID_MIN + 21;
        assert!(plan_workspace(&create, &gate, false, &snap_ok).is_ok());
        let mut snap2 = snap.clone();
        snap2.groups[0].handle = 2;
        snap2.workspaces[0].handle = SERVER_ID_MIN + 21;
        assert!(plan_workspace(&create, &gate, false, &snap2).is_err());
    }

    #[test]
    fn specs_are_bounded_and_case_consistent() {
        // Exact action grammar (proof170): case variants refused.
        assert!(parse_cli_spec("FULLSCREEN:0:output:1").is_err());
        assert_eq!(
            parse_cli_spec("fullscreen:0:output:1").unwrap(),
            WaylandControlRequest::SetFullscreen {
                selector: ToplevelSelector::Index(0),
                on: true,
                output: Some(1),
            }
        );
        let huge = format!("activate:app:{}", "x".repeat(100_000));
        let err = parse_cli_spec(&huge).unwrap_err();
        assert!(err.len() < 1000, "error echoes {} bytes", err.len());
        let huge_gate = "x".repeat(100_000);
        let err = WaylandGate::parse(&huge_gate).unwrap_err();
        assert!(err.len() < 1000);
        assert!(WorkspaceSelector::parse(&"n".repeat(100_000)).is_err());
        // Signed / padded indices are not enumeration indices.
        assert!(parse_cli_spec("activate:+1").is_err());
        assert!(parse_cli_spec("activate: 1").is_err());
        assert!(parse_cli_spec("activate:01").is_err()); // proof170 canonical index
    }

    #[test]
    fn cursor_rejects_interior_nul_and_caps_error_text() {
        // Registry global whose interface string contains an
        // interior NUL must not be treated as that interface.
        let mut t = WaylandTracker::new();
        let mut body = Vec::new();
        body.extend_from_slice(&7u32.to_ne_bytes());
        // "zwlr_foreign_toplevel_manager_v1\0evil" + NUL
        let raw = b"zwlr_foreign_toplevel_manager_v1\0evil\0";
        body.extend_from_slice(&(raw.len() as u32).to_ne_bytes());
        body.extend_from_slice(raw);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        body.extend_from_slice(&3u32.to_ne_bytes());
        assert!(
            t.feed(ID_REGISTRY, 0, &body).is_err(),
            "interior NUL in a Wayland string is a protocol violation"
        );
        // Display error with a huge message is capped in the Err.
        let mut body = Vec::new();
        body.extend_from_slice(&9u32.to_ne_bytes());
        body.extend_from_slice(&1u32.to_ne_bytes());
        push_string(&mut body, &"e".repeat(200_000));
        let err = t.feed(ID_DISPLAY, 0, &body).unwrap_err();
        assert!(err.len() < 1000, "error text {} bytes", err.len());
    }

    #[test]
    fn duplicate_manager_global_first_wins() {
        let mut t = WaylandTracker::new();
        let global = |name: u32, iface: &str, version: u32| {
            let mut body = Vec::new();
            body.extend_from_slice(&name.to_ne_bytes());
            push_string(&mut body, iface);
            body.extend_from_slice(&version.to_ne_bytes());
            body
        };
        t.feed(ID_REGISTRY, 0, &global(7, TOPLEVEL_MANAGER_INTERFACE, 3))
            .unwrap();
        // A second advertisement must not silently replace the
        // first (seat already behaves first-wins).
        t.feed(ID_REGISTRY, 0, &global(99, TOPLEVEL_MANAGER_INTERFACE, 3))
            .unwrap();
        match t.feed(ID_SYNC1, 0, &0u32.to_ne_bytes()).unwrap() {
            Feed::Bind(binds) => {
                assert_eq!(binds[0].name, 7, "first manager global wins");
            }
            other => panic!("expected Bind, got {other:?}"),
        }
    }

    #[test]
    fn long_app_id_is_not_truncated_into_collision() {
        // Two app_ids differing only after 128 chars must not
        // become the same selector identity.
        let mut t = WaylandTracker::new();
        let global = |name: u32, iface: &str, version: u32| {
            let mut body = Vec::new();
            body.extend_from_slice(&name.to_ne_bytes());
            push_string(&mut body, iface);
            body.extend_from_slice(&version.to_ne_bytes());
            body
        };
        t.feed(ID_REGISTRY, 0, &global(7, TOPLEVEL_MANAGER_INTERFACE, 3))
            .unwrap();
        t.feed(ID_SYNC1, 0, &0u32.to_ne_bytes()).unwrap();
        let manager = t.manager_id.unwrap();
        for (i, suffix) in ["A", "B"].iter().enumerate() {
            let handle = SERVER_ID_MIN + 10 + i as u32;
            t.feed(manager, 0, &handle.to_ne_bytes()).unwrap();
            let mut body = Vec::new();
            push_string(
                &mut body,
                &format!("org.example.{}{suffix}", "x".repeat(200)),
            );
            t.feed(handle, 1, &body).unwrap();
            t.feed(handle, 5, &[]).unwrap();
        }
        t.feed(ID_SYNC2, 0, &0u32.to_ne_bytes()).unwrap();
        let snap = t.toplevel_snapshot().unwrap();
        assert_eq!(snap.toplevels.len(), 2);
        assert!(
            snap.toplevels.iter().all(|t| t.app_id.is_empty()),
            "over-long identity should be dropped, not truncated"
        );
    }

    #[test]
    fn capabilities_deduped_and_capped() {
        let mut t = WaylandTracker::new();
        let global = |name: u32, iface: &str, version: u32| {
            let mut body = Vec::new();
            body.extend_from_slice(&name.to_ne_bytes());
            push_string(&mut body, iface);
            body.extend_from_slice(&version.to_ne_bytes());
            body
        };
        t.feed(ID_REGISTRY, 0, &global(9, WORKSPACE_MANAGER_INTERFACE, 1))
            .unwrap();
        t.feed(ID_SYNC1, 0, &0u32.to_ne_bytes()).unwrap();
        let manager = t.workspace_manager_id.unwrap();
        let ws = SERVER_ID_MIN + 21;
        t.feed(manager, 1, &ws.to_ne_bytes()).unwrap();
        // 1024 capability entries, mostly duplicates/unknown.
        let mut body = Vec::new();
        let caps: Vec<u32> = (0..1024).map(|i| i % 7).collect();
        body.extend_from_slice(&((caps.len() * 4) as u32).to_ne_bytes());
        for c in &caps {
            body.extend_from_slice(&c.to_ne_bytes());
        }
        t.feed(ws, 4, &body).unwrap();
        t.feed(manager, 2, &[]).unwrap();
        t.feed(ID_SYNC2, 0, &0u32.to_ne_bytes()).unwrap();
        let snap = t.workspace_snapshot().unwrap();
        let stored = snap.workspaces[0].capabilities.as_ref().unwrap();
        assert!(stored.len() <= 8, "stored {} caps", stored.len());
        let mut dedup = stored.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(&dedup, stored, "caps sorted+deduped");
    }

    #[test]
    fn finished_manager_kills_readout() {
        let mut t = WaylandTracker::new();
        let mut body = Vec::new();
        body.extend_from_slice(&7u32.to_ne_bytes());
        push_string(&mut body, TOPLEVEL_MANAGER_INTERFACE);
        body.extend_from_slice(&3u32.to_ne_bytes());
        t.feed(ID_REGISTRY, 0, &body).unwrap();
        t.feed(ID_SYNC1, 0, &0u32.to_ne_bytes()).unwrap();
        let manager = t.manager_id.unwrap();
        assert!(t.feed(manager, 1, &[]).is_err(), "finished");
        // After finished, the snapshot must not keep serving
        // stale state as if live.
        assert!(t.toplevel_snapshot().is_err());
        let handle = SERVER_ID_MIN + 10;
        assert!(t.feed(manager, 0, &handle.to_ne_bytes()).is_err());
    }

    #[test]
    fn seeded_tracker_corpus_never_panics() {
        let mut s = 0x5eed_9a11u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for round in 0..200 {
            let mut t = WaylandTracker::new();
            for _ in 0..60 {
                let r = next();
                let id = match r % 6 {
                    0 => ID_DISPLAY,
                    1 => ID_REGISTRY,
                    2 => ID_SYNC1,
                    3 => SERVER_ID_MIN + (r % 40) as u32,
                    4 => (r % 20) as u32,
                    _ => ID_SYNC2,
                };
                let opcode = ((r >> 16) % 10) as u16;
                let body_len = ((r >> 24) % 64) as usize;
                let mut body = vec![0u8; body_len];
                for b in body.iter_mut() {
                    *b = (next() % 256) as u8;
                }
                let _ = t.feed(id, opcode, &body);
                if let Ok(snap) = t.toplevel_snapshot() {
                    assert!(snap.toplevels.len() <= MAX_TOPLEVELS);
                    for top in &snap.toplevels {
                        assert!(top.handle >= SERVER_ID_MIN);
                        assert!(top.app_id.chars().count() <= 128);
                        assert!(top.title.chars().count() <= 256);
                    }
                }
                if let Ok(snap) = t.workspace_snapshot() {
                    assert!(snap.workspaces.len() <= MAX_WORKSPACES);
                    assert!(snap.groups.len() <= MAX_GROUPS);
                }
            }
            let _ = round;
        }
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;

    fn top(handle: u32, app_id: &str) -> WaylandToplevel {
        WaylandToplevel {
            handle,
            app_id: app_id.into(),
            title: "App".into(),
            maximized: false,
            minimized: false,
            activated: true,
            fullscreen: false,
            outputs: vec![],
        }
    }

    fn snap() -> ToplevelSnapshot {
        ToplevelSnapshot {
            toplevels: vec![top(SERVER_ID_MIN + 10, "org.example.App")],
            outputs: vec![WaylandOutput {
                id: 6,
                name: Some("DP-1".into()),
            }],
            seat: Some(5),
        }
    }

    #[test]
    fn plan_rejects_unclean_snapshot_and_empty_selector() {
        let gate = WaylandGate::parse("focus,close,state").unwrap();
        let act = WaylandControlRequest::Activate(ToplevelSelector::Index(0));
        let mut s = snap();
        s.toplevels[0].app_id = "org.example.App\u{202e}".into();
        assert!(plan_control(&act, &gate, false, &s).is_err());
        let mut s = snap();
        s.outputs.push(WaylandOutput { id: 6, name: None });
        assert!(
            plan_control(&act, &gate, false, &s).is_err(),
            "duplicate output"
        );
        let mut s = snap();
        s.toplevels[0].outputs = vec![99];
        assert!(
            plan_control(&act, &gate, false, &s).is_err(),
            "unknown output ref"
        );
        let empty = WaylandControlRequest::Activate(ToplevelSelector::AppId(String::new()));
        assert!(plan_control(&empty, &gate, false, &snap()).is_err());
    }

    #[test]
    fn plan_workspace_rejects_bad_refs_and_duplicate_create() {
        let gate = WaylandGate::parse("workspace").unwrap();
        let ws = WaylandWorkspace {
            handle: SERVER_ID_MIN + 21,
            id: None,
            name: "Code".into(),
            coordinates: vec![0],
            active: true,
            urgent: false,
            hidden: false,
            capabilities: None,
            group: Some(SERVER_ID_MIN + 20),
        };
        let mut s = WorkspaceSnapshot {
            groups: vec![WaylandWorkspaceGroup {
                handle: SERVER_ID_MIN + 20,
                capabilities: None,
                outputs: vec![],
                workspaces: vec![SERVER_ID_MIN + 99],
            }],
            workspaces: vec![ws.clone()],
        };
        let create = WaylandWorkspaceRequest::Create {
            group: 0,
            name: "Web".into(),
        };
        assert!(
            plan_workspace(&create, &gate, false, &s).is_err(),
            "unknown ws ref"
        );
        s.groups[0].workspaces = vec![SERVER_ID_MIN + 21];
        let dup = WaylandWorkspaceRequest::Create {
            group: 0,
            name: "Code".into(),
        };
        assert!(
            plan_workspace(&dup, &gate, false, &s).is_err(),
            "duplicate name"
        );
        assert!(plan_workspace(&create, &gate, false, &s).is_ok());
    }

    #[test]
    fn summary_bounded_for_forged_snapshot() {
        let mut s = snap();
        s.toplevels = (0..100)
            .map(|i| top(SERVER_ID_MIN + i, &"x".repeat(500)))
            .collect();
        let summary = s.summary();
        assert!(summary.len() < 800, "summary {} chars", summary.len());
        assert!(summary.contains("+92 more"));
    }

    #[test]
    fn tracker_not_ready_and_strict_bodies() {
        let mut t = WaylandTracker::new();
        assert!(t.toplevel_snapshot().is_err(), "not ready before handshake");
        // Registry global with trailing bytes is malformed.
        let mut body = Vec::new();
        body.extend_from_slice(&7u32.to_ne_bytes());
        push_string(&mut body, TOPLEVEL_MANAGER_INTERFACE);
        body.extend_from_slice(&3u32.to_ne_bytes());
        body.extend_from_slice(&[0, 0, 0, 0]);
        assert!(t.feed(ID_REGISTRY, 0, &body).is_err());
        // String with truncated padding is malformed.
        let mut body = Vec::new();
        body.extend_from_slice(&7u32.to_ne_bytes());
        body.extend_from_slice(&3u32.to_ne_bytes());
        body.extend_from_slice(b"ab\0");
        assert!(t.feed(ID_REGISTRY, 0, &body).is_err());
    }

    #[test]
    fn delete_id_retires_bound_objects() {
        // Build a live tracker via the fixture helpers in the
        // sibling test module is not possible; drive the
        // protocol directly.
        let mut t = WaylandTracker::new();
        let global = |name: u32, iface: &str, version: u32| {
            let mut body = Vec::new();
            body.extend_from_slice(&name.to_ne_bytes());
            push_string(&mut body, iface);
            body.extend_from_slice(&version.to_ne_bytes());
            body
        };
        t.feed(ID_REGISTRY, 0, &global(7, TOPLEVEL_MANAGER_INTERFACE, 3))
            .unwrap();
        t.feed(ID_REGISTRY, 0, &global(2, SEAT_INTERFACE, 7))
            .unwrap();
        t.feed(ID_REGISTRY, 0, &global(3, OUTPUT_INTERFACE, 4))
            .unwrap();
        match t.feed(ID_SYNC1, 0, &0u32.to_ne_bytes()).unwrap() {
            Feed::Bind(_) => {}
            other => panic!("expected Bind, got {other:?}"),
        }
        // manager 4, seat 5, output 6.
        t.feed(ID_SYNC2, 0, &0u32.to_ne_bytes()).unwrap();
        assert_eq!(t.toplevel_snapshot().unwrap().seat, Some(5));
        // Seat deleted: activate loses its seat, readout lives.
        t.feed(ID_DISPLAY, 1, &5u32.to_ne_bytes()).unwrap();
        assert_eq!(t.toplevel_snapshot().unwrap().seat, None);
        // Output deleted: gone from the snapshot.
        t.feed(ID_DISPLAY, 1, &6u32.to_ne_bytes()).unwrap();
        assert!(t.toplevel_snapshot().unwrap().outputs.is_empty());
        // Manager deleted: readout is dead.
        assert!(t.feed(ID_DISPLAY, 1, &4u32.to_ne_bytes()).is_err());
        assert!(t.toplevel_snapshot().is_err());
    }

    #[test]
    fn sync_focus_skips_minimized_activated() {
        let mut wm = Wm::new();
        let mut s = snap();
        s.toplevels[0].minimized = true;
        let mut second = top(SERVER_ID_MIN + 11, "org.example.Other");
        second.activated = false;
        s.toplevels.push(second);
        sync_into(&mut wm, &s);
        assert_eq!(
            wm.focused,
            Some(u64::from(SERVER_ID_MIN + 11)),
            "minimized activated window must not hold focus"
        );
        // Empty workspace snapshot creates nothing.
        let before = wm.workspaces.len();
        sync_workspaces_into(
            &mut wm,
            &WorkspaceSnapshot {
                groups: vec![],
                workspaces: vec![],
            },
        );
        assert_eq!(wm.workspaces.len(), before);
    }
    #[test]
    fn proof62_selectors_canonical_and_format_free() {
        for bad in [
            "activate:+1",
            "activate:app:org\u{202e}.x",
            "activate:app:org x",
            "fullscreen:0:output:+1",
        ] {
            assert!(parse_cli_spec(bad).is_err(), "{bad:?}");
        }
        assert!(WorkspaceSelector::parse("+1").is_err());
        assert!(WorkspaceSelector::parse(" work").is_err());
        assert!(WorkspaceSelector::parse("wo\u{202e}rk").is_err());
        assert_eq!(
            WorkspaceSelector::parse("0").unwrap(),
            WorkspaceSelector::Index(0)
        );
    }
}

#[cfg(test)]
mod proof105_tests {
    use super::*;
    #[test]
    fn proof105_selector_format_spoof_refused() {
        for bad in [
            "activate:app:org\u{115f}x",
            "activate:app:org\u{180b}x",
            "close:app:a\u{e0041}b",
        ] {
            assert!(parse_cli_spec(bad).is_err(), "{bad:?}");
        }
        assert!(WorkspaceSelector::parse("wo\u{1d173}rk").is_err());
        assert!(WorkspaceSelector::parse("wo\u{2800}rk").is_err());
        assert!(parse_cli_spec("activate:app:org.example.App").is_ok());
        assert!(WorkspaceSelector::parse("work").is_ok());
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_wayland_gate_cli_selector_exact() {
        for bad in [
            " focus",
            "FOCUS",
            "desktop",
            "focus,,close",
            "focus,focus",
            "all,focus",
            "focus,all",
            ",focus",
            "focus,",
            "focus, close",
        ] {
            assert!(WaylandGate::parse(bad).is_err(), "{bad:?}");
        }
        assert!(WaylandGate::parse("all,close").is_ok());
        for bad in [
            "FULLSCREEN:0",
            "focus:0",
            "restore:0",
            "activate:01",
            "fullscreen:0:output:01",
        ] {
            assert!(parse_cli_spec(bad).is_err(), "{bad:?}");
        }
        for bad in ["01", "00"] {
            assert!(WorkspaceSelector::parse(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_wayland_gate_canonical_tokens_only() {
        for spec in [
            " CLOSE ",
            "close,,close",
            "desktop",
            "all, CLOSE",
            "close,close",
            "focus,,state",
        ] {
            assert!(
                WaylandGate::parse(spec).is_err(),
                "{spec:?} repaired into a grant: {:?}",
                WaylandGate::parse(spec)
            );
        }
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_workspace_selector_canonical_index_only() {
        // Signed/leading-zero spellings are ambiguous with a
        // workspace actually named that; they must not be
        // silently adopted as an enumeration index.
        for spec in ["+1", "01", "00"] {
            assert!(
                WorkspaceSelector::parse(spec).is_err(),
                "{spec:?} adopted as index"
            );
        }
        assert_eq!(
            WorkspaceSelector::parse("1").unwrap(),
            WorkspaceSelector::Index(1)
        );
        assert_eq!(
            WorkspaceSelector::parse("0").unwrap(),
            WorkspaceSelector::Index(0)
        );
        assert_eq!(
            WorkspaceSelector::parse("Code").unwrap(),
            WorkspaceSelector::Name("Code".into())
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_sync_refused_toplevel_leaves_no_dangling_focus() {
        let mut wm = crate::model::demo_wm();
        let snap = ToplevelSnapshot {
            toplevels: vec![WaylandToplevel {
                handle: 0xff00_0001,
                app_id: "x".into(),
                title: "X".into(),
                maximized: true,
                minimized: false,
                activated: true,
                fullscreen: true,
                outputs: vec![],
            }],
            outputs: vec![],
            seat: None,
        };
        sync_into(&mut wm, &snap);
        assert!(wm.window(0xff00_0001).is_none());
        assert_ne!(
            wm.focused,
            Some(0xff00_0001),
            "dangling focus on refused toplevel"
        );
        assert!(!wm.mru.contains(&0xff00_0001), "refused toplevel in MRU");
        assert!(
            !wm.z_order.contains(&0xff00_0001),
            "refused toplevel in z-order"
        );
    }
    #[test]
    fn proof21_sync_workspaces_active_past_cap_not_aliased_to_last() {
        let mut wm = crate::model::demo_wm();
        let before = wm.primary_monitor().unwrap().workspace;
        let workspaces = (0..20)
            .map(|i| WaylandWorkspace {
                handle: i as u32 + 1,
                id: None,
                name: format!("ws{i}"),
                coordinates: vec![i as u32],
                active: i == 19,
                hidden: false,
                urgent: false,
                capabilities: None,
                group: None,
            })
            .collect();
        sync_workspaces_into(
            &mut wm,
            &WorkspaceSnapshot {
                groups: vec![],
                workspaces,
            },
        );
        assert_eq!(wm.workspaces.len(), crate::model::MAX_WORKSPACES);
        assert_eq!(
            wm.primary_monitor().unwrap().workspace,
            before,
            "active index past cap aliased to last workspace"
        );
    }
}
