//! X11/EWMH **control** requests, gated deny-by-default.
//!
//! [`crate::ewmh`] is read-only listing. This module is the write
//! side the docs always said must be a separate, gated step:
//! client messages to the root window asking the *host* window
//! manager to focus / move-resize / restate / move between
//! desktops / politely close a real window. Crabby never moves
//! windows itself and there is still no kill: `_NET_CLOSE_WINDOW`
//! is a request the app may ignore or answer with a save dialog.
//!
//! Gating, three layers, all required before a byte is sent:
//! 1. [`ControlGate`] — every capability starts `false`. The CLI
//!    fills it only from `CRABBY_WM_EWMH_CONTROL` (comma list of
//!    `focus,move,state,workspace,close`; `all` deliberately does
//!    **not** include `close`). Library callers construct it
//!    explicitly; there is no "allow everything" constructor.
//! 2. Close additionally needs a per-call `confirmed: true`
//!    (the UI confirm dialog / CLI `--yes`), mirroring the agent
//!    API's triple-gated close.
//! 3. [`execute`] re-reads a fresh EWMH snapshot and plans against
//!    it, so a stale window id, an unsupported (bare X) server, or
//!    an out-of-range desktop is refused instead of messaged.
//!
//! [`plan`] is pure: request + gate + optional snapshot ->
//! [`PlannedMessage`] (message-type atom name, target, five
//! format-32 longs, human description for audit logs). Encoding
//! follows the EWMH spec's client-message layouts; source
//! indication is 2 (pager/taskbar) because the shell is one.
//! Timestamps are 0 (CurrentTime); some WMs use them for focus
//! stealing prevention, and 0 is the honest "no user-time known".

use crate::ewmh::EwmhSnapshot;
use crate::model::Geo;

/// Capabilities, all off by default. See module docs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ControlGate {
    pub focus: bool,
    pub move_resize: bool,
    pub state: bool,
    pub workspace: bool,
    pub close: bool,
}

impl ControlGate {
    /// Parse `CRABBY_WM_EWMH_CONTROL`-style lists. Unknown tokens
    /// are an error (a typo must not silently widen or narrow the
    /// gate). `all` = focus+move+state+workspace, never close.
    pub fn parse(spec: &str) -> Result<ControlGate, String> {
        let mut gate = ControlGate::default();
        if spec.is_empty() {
            return Ok(gate);
        }
        for token in spec.split(',') {
            // Empty/duplicate tokens are malformed gate specs,
            // not silently normalised away.
            // Exact tokens only (proof170): no trim, case-fold
            // or alias repair on a capability gate.
            let slot = match token {
                "focus" => &mut gate.focus,
                "move" => &mut gate.move_resize,
                "state" => &mut gate.state,
                "workspace" => &mut gate.workspace,
                "close" => &mut gate.close,
                "all" => {
                    if gate.focus || gate.move_resize || gate.state || gate.workspace {
                        return Err("duplicate EWMH control capability \"all\"".into());
                    }
                    gate.focus = true;
                    gate.move_resize = true;
                    gate.state = true;
                    gate.workspace = true;
                    continue;
                }
                other => {
                    return Err(format!(
                        "unknown EWMH control capability {other:?} \
                         (focus|move|state|workspace|close|all)"
                    ))
                }
            };
            if *slot {
                return Err(format!("duplicate EWMH control capability {token:?}"));
            }
            *slot = true;
        }
        Ok(gate)
    }

    pub fn from_env() -> Result<ControlGate, String> {
        match std::env::var("CRABBY_WM_EWMH_CONTROL") {
            Ok(spec) => ControlGate::parse(&spec),
            Err(_) => Ok(ControlGate::default()),
        }
    }

    fn allows(&self, req: &ControlRequest) -> bool {
        match req {
            ControlRequest::Activate { .. } => self.focus,
            // Minimize is a window-state change, not focus
            // (the Wayland side already gates it as state).
            ControlRequest::Minimize { .. } => self.state,
            ControlRequest::MoveResize { .. } => self.move_resize,
            ControlRequest::SetState { .. } => self.state,
            ControlRequest::MoveToDesktop { .. } | ControlRequest::SwitchDesktop { .. } => {
                self.workspace
            }
            ControlRequest::Close { .. } => self.close,
        }
    }

    fn capability_name(req: &ControlRequest) -> &'static str {
        match req {
            ControlRequest::Activate { .. } => "focus",
            ControlRequest::Minimize { .. } => "state",
            ControlRequest::MoveResize { .. } => "move",
            ControlRequest::SetState { .. } => "state",
            ControlRequest::MoveToDesktop { .. } | ControlRequest::SwitchDesktop { .. } => {
                "workspace"
            }
            ControlRequest::Close { .. } => "close",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateAction {
    Remove,
    Add,
    Toggle,
}

impl StateAction {
    pub fn wire(self) -> i64 {
        match self {
            StateAction::Remove => 0,
            StateAction::Add => 1,
            StateAction::Toggle => 2,
        }
    }
    pub fn parse(s: &str) -> Option<StateAction> {
        match s {
            "remove" => Some(StateAction::Remove),
            "add" => Some(StateAction::Add),
            "toggle" => Some(StateAction::Toggle),
            _ => None,
        }
    }
}

/// `_NET_WM_STATE_*` values a pager may request. `Maximized`
/// expands to the vert+horz atom pair in one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WmState {
    Maximized,
    Fullscreen,
    Above,
    Below,
    Sticky,
    DemandsAttention,
}

impl WmState {
    pub fn atom_names(self) -> [Option<&'static str>; 2] {
        match self {
            WmState::Maximized => [
                Some("_NET_WM_STATE_MAXIMIZED_VERT"),
                Some("_NET_WM_STATE_MAXIMIZED_HORZ"),
            ],
            WmState::Fullscreen => [Some("_NET_WM_STATE_FULLSCREEN"), None],
            WmState::Above => [Some("_NET_WM_STATE_ABOVE"), None],
            WmState::Below => [Some("_NET_WM_STATE_BELOW"), None],
            WmState::Sticky => [Some("_NET_WM_STATE_STICKY"), None],
            WmState::DemandsAttention => [Some("_NET_WM_STATE_DEMANDS_ATTENTION"), None],
        }
    }
    pub fn parse(s: &str) -> Option<WmState> {
        match s {
            "maximized" => Some(WmState::Maximized),
            "fullscreen" => Some(WmState::Fullscreen),
            "above" => Some(WmState::Above),
            "below" => Some(WmState::Below),
            "sticky" => Some(WmState::Sticky),
            "demands-attention" => Some(WmState::DemandsAttention),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            WmState::Maximized => "maximized",
            WmState::Fullscreen => "fullscreen",
            WmState::Above => "above",
            WmState::Below => "below",
            WmState::Sticky => "sticky",
            WmState::DemandsAttention => "demands-attention",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ControlRequest {
    Activate {
        window: u64,
    },
    /// ICCCM `WM_CHANGE_STATE` to IconicState.
    Minimize {
        window: u64,
    },
    MoveResize {
        window: u64,
        rect: Geo,
    },
    SetState {
        window: u64,
        action: StateAction,
        state: WmState,
    },
    /// `desktop: None` = sticky / all desktops.
    MoveToDesktop {
        window: u64,
        desktop: Option<usize>,
    },
    SwitchDesktop {
        desktop: usize,
    },
    /// Polite close request; never a kill.
    Close {
        window: u64,
    },
}

impl ControlRequest {
    pub fn window(&self) -> Option<u64> {
        match self {
            ControlRequest::Activate { window }
            | ControlRequest::Minimize { window }
            | ControlRequest::MoveResize { window, .. }
            | ControlRequest::SetState { window, .. }
            | ControlRequest::MoveToDesktop { window, .. }
            | ControlRequest::Close { window } => Some(*window),
            ControlRequest::SwitchDesktop { .. } => None,
        }
    }
}

/// One validated client message, ready to send or to log as a
/// dry run. `data` holds the five format-32 longs; state-atom
/// slots are named in `state_atoms` and resolved at send time
/// (atom ids are per-display), leaving zeroes in `data[1..3]`.
#[derive(Clone, Debug, PartialEq)]
pub struct PlannedMessage {
    pub message_type: &'static str,
    /// Window the message is about; `None` = the root window.
    pub target_window: Option<u64>,
    pub data: [i64; 5],
    pub state_atoms: [Option<&'static str>; 2],
    pub description: String,
}

const SOURCE_PAGER: i64 = 2;

/// Validate + encode one request. Pure; sends nothing.
pub fn plan(
    req: &ControlRequest,
    gate: &ControlGate,
    confirmed: bool,
    snapshot: Option<&EwmhSnapshot>,
) -> Result<PlannedMessage, String> {
    if !gate.allows(req) {
        return Err(format!(
            "EWMH control denied: capability {:?} is not enabled \
             (set CRABBY_WM_EWMH_CONTROL={} to opt in)",
            ControlGate::capability_name(req),
            ControlGate::capability_name(req)
        ));
    }
    if matches!(req, ControlRequest::Close { .. }) && !confirmed {
        return Err(
            "EWMH close denied: needs explicit per-call confirmation (UI dialog / --yes)".into(),
        );
    }
    if let Some(window) = req.window() {
        if window == 0 {
            return Err("window id 0 is not a window".into());
        }
        if window > u64::from(u32::MAX) {
            return Err(format!(
                "window id 0x{window:x} exceeds the X11 32-bit id space"
            ));
        }
    }
    // Desktop indices are bounded well below overflow: a
    // library caller passing usize::MAX must get an error,
    // not a panic in `d + 1` description formatting.
    let req_desktop = match req {
        ControlRequest::MoveToDesktop { desktop, .. } => *desktop,
        ControlRequest::SwitchDesktop { desktop } => Some(*desktop),
        _ => None,
    };
    if req_desktop.is_some_and(|d| d >= 1024) {
        return Err("desktop index implausibly large".into());
    }
    // Desktop bound holds even without a snapshot: an
    // extreme index overflowed `d + 1` in descriptions and
    // cast to a negative planned desktop.
    let requested_desktop = match req {
        ControlRequest::MoveToDesktop { desktop, .. } => *desktop,
        ControlRequest::SwitchDesktop { desktop } => Some(*desktop),
        _ => None,
    };
    if let Some(d) = requested_desktop {
        if d >= 1024 {
            return Err(format!("desktop {} out of range", d.saturating_add(1)));
        }
    }
    if let Some(snap) = snapshot {
        if !snap.supported {
            return Err(format!(
                "no EWMH window manager on {} (bare X server); refusing to send control messages",
                snap.display
            ));
        }
        if let Some(window) = req.window() {
            if !snap.windows.iter().any(|w| w.id == window) {
                return Err(format!(
                    "window 0x{window:x} is not in the current EWMH client list; refusing"
                ));
            }
        }
        let desktop = match req {
            ControlRequest::MoveToDesktop { desktop, .. } => *desktop,
            ControlRequest::SwitchDesktop { desktop } => Some(*desktop),
            _ => None,
        };
        if let Some(d) = desktop {
            if d >= snap.desktop_count.max(1) {
                return Err(format!(
                    "desktop {} out of range ({} desktop(s))",
                    d.saturating_add(1),
                    snap.desktop_count
                ));
            }
        }
    }

    let planned = match *req {
        ControlRequest::Activate { window } => PlannedMessage {
            message_type: "_NET_ACTIVE_WINDOW",
            target_window: Some(window),
            data: [SOURCE_PAGER, 0, 0, 0, 0],
            state_atoms: [None, None],
            description: format!("activate window 0x{window:x}"),
        },
        ControlRequest::Minimize { window } => PlannedMessage {
            message_type: "WM_CHANGE_STATE",
            target_window: Some(window),
            // ICCCM IconicState = 3.
            data: [3, 0, 0, 0, 0],
            state_atoms: [None, None],
            description: format!("minimize window 0x{window:x}"),
        },
        ControlRequest::MoveResize { window, rect } => {
            if rect.w < 1 || rect.h < 1 || rect.w > 16384 || rect.h > 16384 {
                return Err(format!(
                    "move/resize size {}x{} is implausible",
                    rect.w, rect.h
                ));
            }
            // unsigned_abs: rect comes from caller/CLI i32s, and
            // i32::MIN.abs() panics in debug / wraps in release.
            if rect.x.unsigned_abs() > 32768 || rect.y.unsigned_abs() > 32768 {
                return Err(format!(
                    "move/resize origin {},{} is implausible",
                    rect.x, rect.y
                ));
            }
            // data[0]: gravity (1 = NorthWest) | x/y/w/h present
            // flags in bits 8..12 | source in bits 12..16.
            let flags: i64 = 1 | (0b1111 << 8) | (SOURCE_PAGER << 12);
            PlannedMessage {
                message_type: "_NET_MOVERESIZE_WINDOW",
                target_window: Some(window),
                data: [
                    flags,
                    rect.x as i64,
                    rect.y as i64,
                    rect.w as i64,
                    rect.h as i64,
                ],
                state_atoms: [None, None],
                description: format!(
                    "move/resize window 0x{window:x} to {}x{}+{}+{}",
                    rect.w, rect.h, rect.x, rect.y
                ),
            }
        }
        ControlRequest::SetState {
            window,
            action,
            state,
        } => PlannedMessage {
            message_type: "_NET_WM_STATE",
            target_window: Some(window),
            data: [action.wire(), 0, 0, SOURCE_PAGER, 0],
            state_atoms: state.atom_names(),
            description: format!("{:?} {} on window 0x{window:x}", action, state.label())
                .to_lowercase(),
        },
        ControlRequest::MoveToDesktop { window, desktop } => PlannedMessage {
            message_type: "_NET_WM_DESKTOP",
            target_window: Some(window),
            data: [
                desktop.map(|d| d as i64).unwrap_or(0xFFFF_FFFF),
                SOURCE_PAGER,
                0,
                0,
                0,
            ],
            state_atoms: [None, None],
            description: match desktop {
                Some(d) => format!(
                    "move window 0x{window:x} to desktop {}",
                    d.saturating_add(1)
                ),
                None => format!("make window 0x{window:x} sticky (all desktops)"),
            },
        },
        ControlRequest::SwitchDesktop { desktop } => PlannedMessage {
            message_type: "_NET_CURRENT_DESKTOP",
            target_window: None,
            data: [desktop as i64, 0, 0, 0, 0],
            state_atoms: [None, None],
            description: format!("switch to desktop {}", desktop.saturating_add(1)),
        },
        ControlRequest::Close { window } => PlannedMessage {
            message_type: "_NET_CLOSE_WINDOW",
            target_window: Some(window),
            data: [0, SOURCE_PAGER, 0, 0, 0],
            state_atoms: [None, None],
            description: format!("request close of window 0x{window:x} (polite, not a kill)"),
        },
    };
    Ok(planned)
}

fn parse_window_id(s: &str) -> Result<u64, String> {
    // Canonical only: no sign, leading zeros, whitespace, zero,
    // or ids outside the X11 32-bit space.
    let bad = || format!("bad window id {s:?} (decimal or 0xHEX)");
    let parsed = if let Some(hex) = s.strip_prefix("0x") {
        if hex.is_empty()
            || hex.len() > 8
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            || (hex.len() > 1 && hex.starts_with('0'))
        {
            return Err(bad());
        }
        u64::from_str_radix(hex, 16).map_err(|_| bad())?
    } else {
        if s.is_empty()
            || s.len() > 10
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return Err(bad());
        }
        s.parse::<u64>().map_err(|_| bad())?
    };
    if parsed == 0 || parsed > u64::from(u32::MAX) {
        return Err(bad());
    }
    Ok(parsed)
}

fn parse_canon_i32(s: &str) -> Option<i32> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

/// Parse the CLI spec (desktops are 1-based here, as users see
/// them): `activate:0x200`, `minimize:0x200`, `close:0x200`,
/// `moveresize:0x200:10,10,800,600`, `state:0x200:add:fullscreen`,
/// `desktop:0x200:2`, `desktop:0x200:sticky`, `switch:2`.
pub fn parse_cli_spec(spec: &str) -> Result<ControlRequest, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    let desktop_1based = |s: &str| -> Result<usize, String> {
        if s.is_empty()
            || s.len() > 4
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return Err(format!("bad desktop {s:?} (1-based number)"));
        }
        let n: usize = s
            .parse()
            .map_err(|_| format!("bad desktop {s:?} (1-based number)"))?;
        if n > 1024 {
            return Err(format!("bad desktop {s:?} (1-based number)"));
        }
        n.checked_sub(1)
            .ok_or_else(|| "desktops are 1-based; 0 is invalid".to_string())
    };
    match parts.as_slice() {
        ["activate", id] => Ok(ControlRequest::Activate {
            window: parse_window_id(id)?,
        }),
        ["minimize", id] => Ok(ControlRequest::Minimize {
            window: parse_window_id(id)?,
        }),
        ["close", id] => Ok(ControlRequest::Close {
            window: parse_window_id(id)?,
        }),
        ["switch", d] => Ok(ControlRequest::SwitchDesktop {
            desktop: desktop_1based(d)?,
        }),
        ["desktop", id, d] => Ok(ControlRequest::MoveToDesktop {
            window: parse_window_id(id)?,
            desktop: if *d == "sticky" {
                None
            } else {
                Some(desktop_1based(d)?)
            },
        }),
        ["state", id, action, state] => Ok(ControlRequest::SetState {
            window: parse_window_id(id)?,
            action: StateAction::parse(action)
                .ok_or_else(|| format!("bad state action {action:?} (add|remove|toggle)"))?,
            state: WmState::parse(state).ok_or_else(|| {
                format!("bad state {state:?} (maximized|fullscreen|above|below|sticky|demands-attention)")
            })?,
        }),
        ["moveresize", id, rect] => {
            let nums: Vec<i32> = rect
                .split(',')
                .map(parse_canon_i32)
                .collect::<Option<_>>()
                .ok_or_else(|| format!("bad rect {rect:?} (x,y,w,h)"))?;
            match nums.as_slice() {
                // Positive and bounded (proof11): a moveresize
                // size no display reports is refused at parse.
                [x, y, w, h] if *w >= 1 && *h >= 1 && *w <= 32768 && *h <= 32768 => {
                    Ok(ControlRequest::MoveResize {
                        window: parse_window_id(id)?,
                        rect: Geo::new(*x, *y, *w, *h),
                    })
                }
                _ => Err(format!("bad rect {rect:?} (x,y,w,h)")),
            }
        }
        _ => Err(format!(
            "bad control spec {spec:?} (activate:ID | minimize:ID | close:ID | \
             moveresize:ID:x,y,w,h | state:ID:add|remove|toggle:STATE | \
             desktop:ID:N|sticky | switch:N)"
        )),
    }
}

/// Send one request for real: fresh snapshot, plan against it,
/// then one `XSendEvent` client message to the root window.
/// Returns the audit description of what was sent. The WM may
/// still ignore or adjust the request — that is EWMH semantics,
/// and callers verify by re-listing, never by assuming.
#[cfg(target_os = "linux")]
pub fn execute(
    display: Option<&str>,
    req: &ControlRequest,
    gate: &ControlGate,
    confirmed: bool,
) -> Result<String, String> {
    let snap = crate::ewmh::list_windows(display)?;
    let planned = plan(req, gate, confirmed, Some(&snap))?;
    linux::send(display, &planned)?;
    Ok(planned.description)
}

#[cfg(not(target_os = "linux"))]
pub fn execute(
    _display: Option<&str>,
    _req: &ControlRequest,
    _gate: &ControlGate,
    _confirmed: bool,
) -> Result<String, String> {
    Err(
        "EWMH control is X11/Linux only; this host needs the Win32 or \
         macOS Accessibility path (not wired)"
            .into(),
    )
}

#[cfg(target_os = "linux")]
mod linux {
    use super::PlannedMessage;
    use std::ffi::{c_char, c_int, c_long, c_ulong, c_void, CString};

    type Display = c_void;
    type Xid = c_ulong;

    const CLIENT_MESSAGE: c_int = 33;
    const SUBSTRUCTURE_NOTIFY_MASK: c_long = 1 << 19;
    const SUBSTRUCTURE_REDIRECT_MASK: c_long = 1 << 20;

    /// XClientMessageEvent layout (Xlib.h). The union is the
    /// 20-byte format-32 payload we use.
    #[repr(C)]
    struct XClientMessageEvent {
        ty: c_int,
        serial: c_ulong,
        send_event: c_int,
        display: *mut Display,
        window: Xid,
        message_type: Xid,
        format: c_int,
        data: [c_long; 5],
    }

    #[link(name = "X11")]
    extern "C" {
        fn XOpenDisplay(name: *const c_char) -> *mut Display;
        fn XCloseDisplay(dpy: *mut Display) -> c_int;
        fn XDefaultScreen(dpy: *mut Display) -> c_int;
        fn XRootWindow(dpy: *mut Display, screen: c_int) -> Xid;
        fn XInternAtom(dpy: *mut Display, name: *const c_char, only_if_exists: c_int) -> Xid;
        fn XSendEvent(
            dpy: *mut Display,
            w: Xid,
            propagate: c_int,
            event_mask: c_long,
            event: *mut XClientMessageEvent,
        ) -> c_int;
        fn XSync(dpy: *mut Display, discard: c_int) -> c_int;
    }

    pub fn send(display: Option<&str>, planned: &PlannedMessage) -> Result<(), String> {
        let display_name = display
            .map(str::to_string)
            .or_else(|| std::env::var("DISPLAY").ok())
            .filter(|d| !d.is_empty())
            .ok_or("no X11 display: $DISPLAY is unset")?;
        let c_name = CString::new(display_name.clone()).map_err(|_| "display name contains NUL")?;
        unsafe {
            let dpy = XOpenDisplay(c_name.as_ptr());
            if dpy.is_null() {
                return Err(format!("cannot open X11 display {display_name:?}"));
            }
            let result = (|| -> Result<(), String> {
                let root = XRootWindow(dpy, XDefaultScreen(dpy));
                let intern = |name: &str| -> Result<Xid, String> {
                    let c = CString::new(name).map_err(|_| "atom name contains NUL")?;
                    // only_if_exists=0: the message type must exist
                    // for the WM to recognise it; creating the atom
                    // is harmless when no WM is listening (execute
                    // already refused that case via the snapshot).
                    let atom = XInternAtom(dpy, c.as_ptr(), 0);
                    if atom == 0 {
                        Err(format!("XInternAtom({name}) failed"))
                    } else {
                        Ok(atom)
                    }
                };
                let mut data: [c_long; 5] = planned.data.map(|v| v as c_long);
                for (slot, name) in planned.state_atoms.iter().enumerate() {
                    if let Some(name) = name {
                        data[1 + slot] = intern(name)? as c_long;
                    }
                }
                let mut event = XClientMessageEvent {
                    ty: CLIENT_MESSAGE,
                    serial: 0,
                    send_event: 1,
                    display: dpy,
                    window: planned.target_window.map(|w| w as Xid).unwrap_or(root),
                    message_type: intern(planned.message_type)?,
                    format: 32,
                    data,
                };
                // EWMH: client messages go to the root window with
                // SubstructureRedirect|SubstructureNotify so the WM
                // (which selected redirect on root) receives them.
                let ok = XSendEvent(
                    dpy,
                    root,
                    0,
                    SUBSTRUCTURE_REDIRECT_MASK | SUBSTRUCTURE_NOTIFY_MASK,
                    &mut event,
                );
                XSync(dpy, 0);
                if ok == 0 {
                    return Err("XSendEvent failed".into());
                }
                Ok(())
            })();
            XCloseDisplay(dpy);
            result
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_minimize_is_state_not_focus() {
        let req = ControlRequest::Minimize { window: 0x200 };
        assert!(plan(
            &req,
            &ControlGate::parse("focus").unwrap(),
            false,
            Some(&snap())
        )
        .is_err());
        assert!(plan(
            &req,
            &ControlGate::parse("state").unwrap(),
            false,
            Some(&snap())
        )
        .is_ok());
    }
    use super::*;
    use crate::ewmh::EwmhWindow;

    fn snap() -> EwmhSnapshot {
        EwmhSnapshot {
            display: ":99".into(),
            supported: true,
            wm_name: Some("Openbox".into()),
            active_window: Some(0x200),
            current_desktop: Some(0),
            desktop_count: 2,
            desktop_names: vec!["One".into(), "Two".into()],
            workareas: vec![Geo::new(0, 0, 1920, 1040); 2],
            windows: vec![EwmhWindow {
                id: 0x200,
                title: "Files".into(),
                app: "CrabbyFiles".into(),
                desktop: Some(0),
                pid: Some(42),
                rect: Some(Geo::new(10, 10, 800, 600)),
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
                urgent: false,
                state_atoms: vec![],
            }],
        }
    }

    fn full_gate() -> ControlGate {
        ControlGate::parse("all,close").unwrap()
    }

    #[test]
    fn gate_is_deny_by_default_and_all_excludes_close() {
        let req = ControlRequest::Activate { window: 0x200 };
        let err = plan(&req, &ControlGate::default(), false, Some(&snap())).unwrap_err();
        assert!(err.contains("denied") && err.contains("CRABBY_WM_EWMH_CONTROL=focus"));
        let all = ControlGate::parse("all").unwrap();
        assert!(all.focus && all.move_resize && all.state && all.workspace);
        assert!(!all.close, "all must never imply close");
        assert!(ControlGate::parse("focus, bogus").is_err());
        assert_eq!(ControlGate::parse("").unwrap(), ControlGate::default());
    }

    #[test]
    fn close_needs_gate_and_confirmation() {
        let req = ControlRequest::Close { window: 0x200 };
        assert!(plan(
            &req,
            &ControlGate::parse("all").unwrap(),
            true,
            Some(&snap())
        )
        .is_err());
        assert!(plan(&req, &full_gate(), false, Some(&snap()))
            .unwrap_err()
            .contains("confirmation"));
        let planned = plan(&req, &full_gate(), true, Some(&snap())).unwrap();
        assert_eq!(planned.message_type, "_NET_CLOSE_WINDOW");
        assert_eq!(planned.data, [0, 2, 0, 0, 0]);
        assert!(planned.description.contains("not a kill"));
    }

    #[test]
    fn encodings_match_ewmh_layouts() {
        let g = full_gate();
        let s = snap();
        let p = plan(
            &ControlRequest::Activate { window: 0x200 },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!(
            (p.message_type, p.data),
            ("_NET_ACTIVE_WINDOW", [2, 0, 0, 0, 0])
        );
        let p = plan(
            &ControlRequest::MoveResize {
                window: 0x200,
                rect: Geo::new(10, 20, 800, 600),
            },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!(p.message_type, "_NET_MOVERESIZE_WINDOW");
        assert_eq!(p.data, [1 | (0b1111 << 8) | (2 << 12), 10, 20, 800, 600]);
        let p = plan(
            &ControlRequest::SetState {
                window: 0x200,
                action: StateAction::Toggle,
                state: WmState::Maximized,
            },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!(p.data, [2, 0, 0, 2, 0]);
        assert_eq!(
            p.state_atoms,
            [
                Some("_NET_WM_STATE_MAXIMIZED_VERT"),
                Some("_NET_WM_STATE_MAXIMIZED_HORZ")
            ]
        );
        let p = plan(
            &ControlRequest::MoveToDesktop {
                window: 0x200,
                desktop: None,
            },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!(p.data[0], 0xFFFF_FFFF, "sticky sentinel");
        let p = plan(
            &ControlRequest::SwitchDesktop { desktop: 1 },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!(
            (p.message_type, p.target_window, p.data[0]),
            ("_NET_CURRENT_DESKTOP", None, 1)
        );
        let p = plan(
            &ControlRequest::Minimize { window: 0x200 },
            &g,
            false,
            Some(&s),
        )
        .unwrap();
        assert_eq!((p.message_type, p.data[0]), ("WM_CHANGE_STATE", 3));
    }

    #[test]
    fn snapshot_validation_refuses_stale_targets() {
        let g = full_gate();
        let s = snap();
        assert!(plan(
            &ControlRequest::Activate { window: 0x999 },
            &g,
            false,
            Some(&s)
        )
        .unwrap_err()
        .contains("not in the current EWMH client list"));
        assert!(plan(
            &ControlRequest::SwitchDesktop { desktop: 5 },
            &g,
            false,
            Some(&s)
        )
        .unwrap_err()
        .contains("out of range"));
        let mut bare = snap();
        bare.supported = false;
        assert!(plan(
            &ControlRequest::Activate { window: 0x200 },
            &g,
            false,
            Some(&bare)
        )
        .unwrap_err()
        .contains("bare X"));
        // No snapshot = pure encoding still gate-checked (dry runs
        // against a model), but geometry sanity always applies.
        assert!(plan(
            &ControlRequest::MoveResize {
                window: 1,
                rect: Geo::new(0, 0, 0, 600)
            },
            &g,
            false,
            None
        )
        .is_err());
        // i32::MIN origin must refuse, not panic/wrap past.
        for rect in [
            Geo::new(i32::MIN, 0, 800, 600),
            Geo::new(0, i32::MIN, 800, 600),
        ] {
            assert!(plan(
                &ControlRequest::MoveResize { window: 1, rect },
                &g,
                false,
                None
            )
            .is_err());
        }
    }

    #[test]
    fn cli_spec_parsing() {
        assert_eq!(
            parse_cli_spec("activate:0x200").unwrap(),
            ControlRequest::Activate { window: 0x200 }
        );
        assert_eq!(
            parse_cli_spec("switch:2").unwrap(),
            ControlRequest::SwitchDesktop { desktop: 1 },
            "CLI desktops are 1-based"
        );
        assert_eq!(
            parse_cli_spec("desktop:512:sticky").unwrap(),
            ControlRequest::MoveToDesktop {
                window: 512,
                desktop: None
            }
        );
        assert_eq!(
            parse_cli_spec("state:0x200:add:fullscreen").unwrap(),
            ControlRequest::SetState {
                window: 0x200,
                action: StateAction::Add,
                state: WmState::Fullscreen
            }
        );
        assert_eq!(
            parse_cli_spec("moveresize:0x200:10,20,800,600").unwrap(),
            ControlRequest::MoveResize {
                window: 0x200,
                rect: Geo::new(10, 20, 800, 600)
            }
        );
        assert!(parse_cli_spec("kill:0x200").is_err(), "no kill verb exists");
        assert!(parse_cli_spec("switch:0").is_err());
        assert!(parse_cli_spec("activate:xyz").is_err());
    }
    #[test]
    fn proof62_control_canonical_ids_and_no_overflow() {
        for bad in [
            "activate:0",
            "activate:+512",
            "activate:0512",
            "activate:0x0200",
            "activate:0x+200",
            "activate:4294967296",
            "switch:+2",
            "switch:02",
            "switch:999999999",
            "desktop:0x200:999999999",
            "moveresize:0x200:+10,10,800,600",
            "moveresize:0x200:010,10,800,600",
            "moveresize:0x200:10,10,0,600",
        ] {
            assert!(parse_cli_spec(bad).is_err(), "{bad}");
        }
        // Library-constructed huge desktop must error, not overflow-panic.
        let g = full_gate();
        assert!(plan(
            &ControlRequest::SwitchDesktop {
                desktop: usize::MAX
            },
            &g,
            false,
            None
        )
        .is_err());
        assert!(plan(
            &ControlRequest::MoveToDesktop {
                window: 0x200,
                desktop: Some(usize::MAX)
            },
            &g,
            false,
            None
        )
        .is_err());
        assert!(plan(
            &ControlRequest::Activate {
                window: 0x1_0000_0000
            },
            &g,
            false,
            None
        )
        .is_err());
        assert!(ControlGate::parse("focus,,close").is_err());
        assert!(ControlGate::parse("focus,focus").is_err());
        assert!(ControlGate::parse(",focus").is_err());
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_ewmh_gate_state_and_cli_exact_grammar() {
        for bad in [
            " focus",
            "focus ",
            "FOCUS",
            "move_resize",
            "moveresize",
            "desktop",
            "focus,all",
            "all,focus",
            "focus,\u{a0}close",
            "focus, close",
        ] {
            assert!(ControlGate::parse(bad).is_err(), "{bad:?}");
        }
        assert!(ControlGate::parse("focus,move,state,workspace,close").is_ok());
        assert!(ControlGate::parse("all,close").is_ok());
        for bad in ["on", "off", "Add", "ADD", " add"] {
            assert_eq!(StateAction::parse(bad), None, "{bad:?}");
        }
        for bad in [
            "maximize",
            "always-on-top",
            "urgent",
            "Fullscreen",
            "demands_attention",
        ] {
            assert_eq!(WmState::parse(bad), None, "{bad:?}");
        }
        assert_eq!(
            WmState::parse("demands-attention"),
            Some(WmState::DemandsAttention)
        );
        for bad in [
            "desktop:512:all",
            "desktop:512:STICKY",
            "state:512:on:fullscreen",
            "state:512:add:urgent",
        ] {
            assert!(parse_cli_spec(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_desktop_extreme_refused_without_snapshot() {
        let gate = ControlGate {
            workspace: true,
            ..Default::default()
        };
        assert!(plan(
            &ControlRequest::SwitchDesktop {
                desktop: usize::MAX
            },
            &gate,
            true,
            None
        )
        .is_err());
        assert!(plan(
            &ControlRequest::MoveToDesktop {
                window: 1,
                desktop: Some(usize::MAX)
            },
            &gate,
            true,
            None
        )
        .is_err());
        assert!(plan(
            &ControlRequest::SwitchDesktop { desktop: 3 },
            &gate,
            true,
            None
        )
        .is_ok());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_cli_spec_canonical_bounded_ids() {
        assert!(parse_cli_spec("activate:0x200").is_ok());
        assert!(parse_cli_spec("switch:2").is_ok());
        for bad in [
            "activate:0",
            "activate:+512",
            "activate:0512",
            "activate:0x000200",
            "activate:4294967296",
            "switch:+2",
            "switch:02",
            "switch:999999999",
            "moveresize:0x200:10,10,0,600",
            "moveresize:0x200:10,10,-5,600",
            "moveresize:0x200:+10,10,800,600",
        ] {
            assert!(parse_cli_spec(bad).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_control_gate_canonical_tokens_only() {
        assert!(ControlGate::parse("focus,close").unwrap().close);
        for bad in [
            "CLOSE",
            " close ",
            "focus,,close",
            "focus,close,",
            "move_resize",
            "desktop",
            "\u{a0}close\u{a0}",
            "focus,focus",
        ] {
            assert!(
                ControlGate::parse(bad).is_err(),
                "{bad:?} granted a capability"
            );
        }
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_plan_refuses_window_id_that_truncates_on_wire() {
        let gate = ControlGate::parse("focus").unwrap();
        let req = ControlRequest::Activate {
            window: 0x1_0000_0001,
        };
        assert!(
            plan(&req, &gate, false, None).is_err(),
            "wide window id planned; wire cast truncates to 0x1"
        );
    }
}
