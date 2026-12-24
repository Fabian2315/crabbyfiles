//! XTWINOPS window manipulation / reporting planner
//! (Leap-8): `CSI Ps ; Ps ; Ps t`.
//!
//! `vt.rs` classifies `CSI … t` as a window operation and
//! `capabilities.rs` can name the feature, but nothing could
//! say what a given request asks for or whether honouring it
//! is safe. That matters because XTWINOPS is two protocols
//! wearing one final byte:
//!
//! - **Reports** (`CSI 14 t` text-area size in pixels,
//!   `CSI 18 t` size in cells, `CSI 11 t` iconified state…)
//!   are how programs size images and layouts. Refusing them
//!   breaks layout; answering them leaks only geometry.
//! - **Manipulations** (`CSI 2 t` iconify, `CSI 3 ; x ; y t`
//!   move, `CSI 8 ; rows ; cols t` resize, raise/lower,
//!   maximise/fullscreen toggles) let any program that can
//!   print — including a `cat`ed log file — rearrange the
//!   user's desktop. xterm's default (`allowWindowOps` off)
//!   exists for exactly this reason.
//! - **Title reports** (`CSI 20 t` / `CSI 21 t`) echo the
//!   icon label / window title back on the *input* stream,
//!   where a shell will execute it if it contains newlines —
//!   the classic title-report injection. They are denied by
//!   default here regardless of the manipulation setting.
//!
//! This module is the pure planner: strict bounded parsing,
//! a [`WindowPolicy`], geometry clamping for the
//! manipulations a policy does allow, exact reply bytes for
//! reports, and the bounded title stack (`CSI 22 t` push /
//! `CSI 23 t` pop) with sanitised titles. The window layer
//! executes an allowed plan; it never re-decides policy.
//! Honest limits: pixel geometry is whatever the caller
//! supplies (this module does not query the OS), and
//! maximise/fullscreen are modelled as flags, not WM calls.

/// Largest parameter value accepted in an XTWINOPS
/// sequence. Coordinates/sizes past this are corrupt.
pub const MAX_PARAM: u32 = 100_000;
/// Most parameters in one sequence (`Ps ; Ps ; Ps`).
pub const MAX_PARAMS: usize = 4;
/// Title-stack depth retained. Programs that push in a loop
/// cannot grow this without bound; pushes past the cap are
/// refused (and reported), never silently evicting a title
/// the user might pop back to.
pub const MAX_TITLE_STACK: usize = 16;
/// Characters kept in a stacked title/label.
pub const MAX_TITLE_CHARS: usize = 256;

/// One parsed XTWINOPS request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowOp {
    /// `CSI 1 t`
    Deiconify,
    /// `CSI 2 t`
    Iconify,
    /// `CSI 3 ; x ; y t` — move window origin (pixels).
    Move { x: u32, y: u32 },
    /// `CSI 4 ; height ; width t` — resize text area
    /// (pixels; 0 = keep current on that axis).
    ResizePixels { height: u32, width: u32 },
    /// `CSI 5 t`
    Raise,
    /// `CSI 6 t`
    Lower,
    /// `CSI 7 t`
    Refresh,
    /// `CSI 8 ; rows ; cols t` — resize text area (cells;
    /// 0 = keep current on that axis).
    ResizeCells { rows: u32, cols: u32 },
    /// `CSI 9 ; 0/1 t` — restore / maximise.
    Maximise { on: bool },
    /// `CSI 10 ; 0/1/2 t` — fullscreen off / on / toggle.
    Fullscreen { mode: FullscreenMode },
    /// `CSI 11 t` — report iconified state.
    ReportState,
    /// `CSI 13 t` (also `13;2` = text-area origin).
    ReportPosition,
    /// `CSI 14 t` (`14;2` = whole window incl. decoration).
    ReportTextAreaPixels,
    /// `CSI 15 t`
    ReportScreenPixels,
    /// `CSI 16 t`
    ReportCellPixels,
    /// `CSI 18 t`
    ReportTextAreaCells,
    /// `CSI 19 t`
    ReportScreenCells,
    /// `CSI 20 t` — report icon label (injection risk).
    ReportIconLabel,
    /// `CSI 21 t` — report window title (injection risk).
    ReportTitle,
    /// `CSI 22 ; which t` — push title/label (0 both,
    /// 1 icon label, 2 window title).
    PushTitle { which: TitleWhich },
    /// `CSI 23 ; which t` — pop title/label.
    PopTitle { which: TitleWhich },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FullscreenMode {
    Off,
    On,
    Toggle,
}

/// Which title a push/pop/report concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TitleWhich {
    Both,
    IconLabel,
    WindowTitle,
}

impl WindowOp {
    /// Coarse risk class for policy UI / diagnostics.
    pub fn kind(self) -> OpKind {
        match self {
            Self::ReportState
            | Self::ReportPosition
            | Self::ReportTextAreaPixels
            | Self::ReportScreenPixels
            | Self::ReportCellPixels
            | Self::ReportTextAreaCells
            | Self::ReportScreenCells => OpKind::GeometryReport,
            Self::ReportIconLabel | Self::ReportTitle => OpKind::TitleReport,
            Self::PushTitle { .. } | Self::PopTitle { .. } => OpKind::TitleStack,
            _ => OpKind::Manipulation,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Deiconify => "deiconify",
            Self::Iconify => "iconify",
            Self::Move { .. } => "move window",
            Self::ResizePixels { .. } => "resize (pixels)",
            Self::Raise => "raise window",
            Self::Lower => "lower window",
            Self::Refresh => "refresh window",
            Self::ResizeCells { .. } => "resize (cells)",
            Self::Maximise { .. } => "maximise/restore",
            Self::Fullscreen { .. } => "fullscreen",
            Self::ReportState => "report window state",
            Self::ReportPosition => "report window position",
            Self::ReportTextAreaPixels => "report text-area pixels",
            Self::ReportScreenPixels => "report screen pixels",
            Self::ReportCellPixels => "report cell pixels",
            Self::ReportTextAreaCells => "report text-area cells",
            Self::ReportScreenCells => "report screen cells",
            Self::ReportIconLabel => "report icon label",
            Self::ReportTitle => "report window title",
            Self::PushTitle { .. } => "push title",
            Self::PopTitle { .. } => "pop title",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpKind {
    GeometryReport,
    TitleReport,
    TitleStack,
    Manipulation,
}

/// Strictly parse one XTWINOPS sequence. Accepts the full
/// `ESC [ … t` form or a bare `… t` body. Unknown operation
/// numbers and wrong arities are refused (`None`), never
/// guessed: `CSI 8 t` (resize with no size) is a bug in the
/// sender, not a request to resize to 0.
pub fn parse(input: &[u8]) -> Option<WindowOp> {
    if input.is_empty() || input.len() > 64 {
        return None;
    }
    let text = std::str::from_utf8(input).ok()?;
    let body = text
        .strip_prefix("\x1b[")
        .or_else(|| text.strip_prefix('\u{9b}'))
        .unwrap_or(text);
    let body = body.strip_suffix('t')?;
    if body.is_empty() || body.starts_with('?') || body.starts_with('>') {
        return None;
    }
    let mut params = Vec::new();
    for part in body.split(';') {
        if part.is_empty() || part.len() > 6 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let value: u32 = part.parse().ok()?;
        if value > MAX_PARAM {
            return None;
        }
        params.push(value);
        if params.len() > MAX_PARAMS {
            return None;
        }
    }
    let p = |i: usize| params.get(i).copied();
    Some(match (params[0], params.len()) {
        (1, 1) => WindowOp::Deiconify,
        (2, 1) => WindowOp::Iconify,
        (3, 3) => WindowOp::Move { x: p(1)?, y: p(2)? },
        (4, 3) => WindowOp::ResizePixels {
            height: p(1)?,
            width: p(2)?,
        },
        (5, 1) => WindowOp::Raise,
        (6, 1) => WindowOp::Lower,
        (7, 1) => WindowOp::Refresh,
        (8, 3) => WindowOp::ResizeCells {
            rows: p(1)?,
            cols: p(2)?,
        },
        (9, 2) => WindowOp::Maximise {
            on: match p(1)? {
                0 => false,
                1 => true,
                _ => return None,
            },
        },
        (10, 2) => WindowOp::Fullscreen {
            mode: match p(1)? {
                0 => FullscreenMode::Off,
                1 => FullscreenMode::On,
                2 => FullscreenMode::Toggle,
                _ => return None,
            },
        },
        (11, 1) => WindowOp::ReportState,
        // `CSI 13;2t` is the position report; other second
        // parameters are not. `CSI 14;2t` asks for *window*
        // pixels (decorations included), which this model does
        // not know — refuse rather than answer text-area size.
        (13, 1) => WindowOp::ReportPosition,
        (13, 2) if p(1) == Some(2) => WindowOp::ReportPosition,
        (14, 1) => WindowOp::ReportTextAreaPixels,
        (15, 1) => WindowOp::ReportScreenPixels,
        (16, 1) => WindowOp::ReportCellPixels,
        (18, 1) => WindowOp::ReportTextAreaCells,
        (19, 1) => WindowOp::ReportScreenCells,
        (20, 1) => WindowOp::ReportIconLabel,
        (21, 1) => WindowOp::ReportTitle,
        (22, 1) => WindowOp::PushTitle {
            which: TitleWhich::Both,
        },
        (22, 2) => WindowOp::PushTitle {
            which: title_which(p(1)?)?,
        },
        (23, 1) => WindowOp::PopTitle {
            which: TitleWhich::Both,
        },
        (23, 2) => WindowOp::PopTitle {
            which: title_which(p(1)?)?,
        },
        _ => return None,
    })
}

fn title_which(value: u32) -> Option<TitleWhich> {
    Some(match value {
        0 => TitleWhich::Both,
        1 => TitleWhich::IconLabel,
        2 => TitleWhich::WindowTitle,
        _ => return None,
    })
}

/// Geometry + titles the planner reasons about. Supplied by
/// the window layer; this module never queries the OS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowGeometry {
    pub x: u32,
    pub y: u32,
    pub width_px: u32,
    pub height_px: u32,
    pub cell_width_px: u32,
    pub cell_height_px: u32,
    pub cols: u32,
    pub rows: u32,
    pub screen_width_px: u32,
    pub screen_height_px: u32,
    pub screen_cols: u32,
    pub screen_rows: u32,
    pub iconified: bool,
    pub maximised: bool,
    pub fullscreen: bool,
    pub title: String,
    pub icon_label: String,
}

impl Default for WindowGeometry {
    fn default() -> Self {
        Self {
            x: 0,
            y: 0,
            width_px: 800,
            height_px: 480,
            cell_width_px: 10,
            cell_height_px: 20,
            cols: 80,
            rows: 24,
            screen_width_px: 1920,
            screen_height_px: 1080,
            screen_cols: 192,
            screen_rows: 54,
            iconified: false,
            maximised: false,
            fullscreen: false,
            title: String::new(),
            icon_label: String::new(),
        }
    }
}

/// What the user allows programs to do to the window.
/// Defaults mirror xterm's safe posture: geometry reports
/// on (layout needs them), manipulation and title reports
/// off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowPolicy {
    pub allow_manipulation: bool,
    pub allow_geometry_reports: bool,
    pub allow_title_reports: bool,
    pub allow_title_stack: bool,
    /// Clamps for allowed resizes/moves.
    pub max_cols: u32,
    pub max_rows: u32,
    pub min_cols: u32,
    pub min_rows: u32,
    pub max_width_px: u32,
    pub max_height_px: u32,
}

impl Default for WindowPolicy {
    fn default() -> Self {
        Self {
            allow_manipulation: false,
            allow_geometry_reports: true,
            allow_title_reports: false,
            allow_title_stack: true,
            max_cols: 512,
            max_rows: 256,
            min_cols: 10,
            min_rows: 3,
            max_width_px: 16_384,
            max_height_px: 16_384,
        }
    }
}

/// The planner's verdict for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// Manipulation allowed; apply this geometry (already
    /// clamped; `clamped` says a request was trimmed).
    Apply {
        geometry: WindowGeometry,
        clamped: bool,
    },
    /// Report allowed; write these reply bytes to the PTY
    /// input side.
    Reply(Vec<u8>),
    /// Title-stack op allowed; the caller applies it to its
    /// [`TitleStack`] (kept separate so planning stays pure).
    TitleStack(TitleWhich),
    /// Refresh is always harmless and needs no geometry.
    Refresh,
    /// Refused by policy, with the reason for diagnostics.
    Denied(&'static str),
}

impl Plan {
    pub fn is_denied(&self) -> bool {
        matches!(self, Self::Denied(_))
    }
    pub fn summary(&self) -> String {
        match self {
            Self::Apply { clamped, .. } => {
                if *clamped {
                    "apply (clamped to policy limits)".into()
                } else {
                    "apply".into()
                }
            }
            Self::Reply(bytes) => format!("reply {} byte(s)", bytes.len()),
            Self::TitleStack(_) => "title stack".into(),
            Self::Refresh => "refresh".into(),
            Self::Denied(reason) => format!("denied: {reason}"),
        }
    }
}

/// Plan one request against geometry + policy.
pub fn plan(op: WindowOp, geometry: &WindowGeometry, policy: &WindowPolicy) -> Plan {
    match op.kind() {
        OpKind::GeometryReport => {
            if !policy.allow_geometry_reports {
                return Plan::Denied("geometry reports disabled by policy");
            }
            // A forged geometry record is not reported as
            // fact (proof15): the reply lands on the PTY
            // input side, and echoing u32::MAX cells or a
            // 0x0 window is a false-ready answer. Bounds
            // mirror apply_manipulation's whole-record
            // validation; refuse, never clamp-and-lie.
            if policy.max_cols == 0
                || policy.max_rows == 0
                || policy.max_width_px == 0
                || policy.max_height_px == 0
                || geometry.cols == 0
                || geometry.cols > policy.max_cols
                || geometry.rows == 0
                || geometry.rows > policy.max_rows
                || geometry.width_px == 0
                || geometry.width_px > policy.max_width_px
                || geometry.height_px == 0
                || geometry.height_px > policy.max_height_px
                || geometry.x > policy.max_width_px
                || geometry.y > policy.max_height_px
                || geometry.cell_width_px == 0
                || geometry.cell_width_px > 4096
                || geometry.cell_height_px == 0
                || geometry.cell_height_px > 4096
                || geometry.screen_width_px > 1_000_000
                || geometry.screen_height_px > 1_000_000
                || geometry.screen_cols > 10_000
                || geometry.screen_rows > 10_000
            {
                return Plan::Denied("geometry outside policy bounds");
            }
            Plan::Reply(report_reply(op, geometry))
        }
        OpKind::TitleReport => {
            if !policy.allow_title_reports {
                // The reply would land on the shell's input
                // stream; a crafted title executes. Deny
                // unless the user explicitly opted in.
                return Plan::Denied("title reports disabled (input-injection risk)");
            }
            Plan::Reply(title_reply(op, geometry))
        }
        OpKind::TitleStack => {
            if !policy.allow_title_stack {
                return Plan::Denied("title stack disabled by policy");
            }
            match op {
                WindowOp::PushTitle { which } | WindowOp::PopTitle { which } => {
                    Plan::TitleStack(which)
                }
                _ => Plan::Denied("not a title-stack operation"),
            }
        }
        OpKind::Manipulation => {
            if op == WindowOp::Refresh {
                return Plan::Refresh;
            }
            if !policy.allow_manipulation {
                return Plan::Denied("window manipulation disabled by policy");
            }
            apply_manipulation(op, geometry, policy)
        }
    }
}

fn apply_manipulation(op: WindowOp, geometry: &WindowGeometry, policy: &WindowPolicy) -> Plan {
    // A zero cap is a contradictory policy, not a request to
    // manufacture 0x0 geometry (proof14 late audit).
    if policy.max_cols == 0
        || policy.max_rows == 0
        || policy.max_width_px == 0
        || policy.max_height_px == 0
    {
        return Plan::Denied("invalid window policy caps");
    }
    let mut next = geometry.clone();
    let mut clamped = false;
    let title = sanitize_title(&next.title);
    if title != next.title {
        clamped = true;
        next.title = title;
    }
    let icon_label = sanitize_title(&next.icon_label);
    if icon_label != next.icon_label {
        clamped = true;
        next.icon_label = icon_label;
    }
    let mut clamp = |value: u32, lo: u32, hi: u32| -> u32 {
        // The cap wins over a contradictory minimum: a policy
        // with min > max must not apply geometry past its cap.
        let out = value.clamp(lo.min(hi), hi);
        if out != value {
            clamped = true;
        }
        out
    };
    // Apply must never carry forged geometry past policy caps
    // in fields the operation did not touch (proof14 late
    // audit): validate the whole record up front.
    next.cols = clamp(next.cols, policy.min_cols, policy.max_cols);
    next.rows = clamp(next.rows, policy.min_rows, policy.max_rows);
    next.width_px = clamp(next.width_px, 1, policy.max_width_px);
    next.height_px = clamp(next.height_px, 1, policy.max_height_px);
    next.x = clamp(next.x, 0, policy.max_width_px);
    next.y = clamp(next.y, 0, policy.max_height_px);
    next.cell_width_px = clamp(next.cell_width_px, 1, 4096);
    next.cell_height_px = clamp(next.cell_height_px, 1, 4096);
    next.screen_width_px = clamp(next.screen_width_px, 0, 1_000_000);
    next.screen_height_px = clamp(next.screen_height_px, 0, 1_000_000);
    next.screen_cols = clamp(next.screen_cols, 0, 10_000);
    next.screen_rows = clamp(next.screen_rows, 0, 10_000);
    match op {
        // A zero-size resize applies nothing; claiming Apply
        // would tell the program a resize happened.
        WindowOp::ResizeCells { rows: 0, cols: 0 }
        | WindowOp::ResizePixels {
            height: 0,
            width: 0,
        } => return Plan::Denied("zero-size resize"),
        WindowOp::Deiconify => next.iconified = false,
        WindowOp::Iconify => next.iconified = true,
        WindowOp::Raise | WindowOp::Lower => {}
        WindowOp::Move { x, y } => {
            next.x = clamp(x, 0, policy.max_width_px);
            next.y = clamp(y, 0, policy.max_height_px);
        }
        WindowOp::ResizePixels { height, width } => {
            if height > 0 {
                next.height_px = clamp(height, 1, policy.max_height_px);
                if next.cell_height_px > 0 {
                    next.rows = clamp(
                        next.height_px / next.cell_height_px,
                        policy.min_rows,
                        policy.max_rows,
                    );
                }
            }
            if width > 0 {
                next.width_px = clamp(width, 1, policy.max_width_px);
                if next.cell_width_px > 0 {
                    next.cols = clamp(
                        next.width_px / next.cell_width_px,
                        policy.min_cols,
                        policy.max_cols,
                    );
                }
            }
        }
        WindowOp::ResizeCells { rows, cols } => {
            if rows > 0 {
                next.rows = clamp(rows, policy.min_rows, policy.max_rows);
                // Derived pixels obey the pixel caps too: a
                // forged huge cell size must not smuggle
                // geometry past them (proof round 10).
                let height = next.rows.saturating_mul(next.cell_height_px);
                next.height_px = clamp(height, 0, policy.max_height_px);
            }
            if cols > 0 {
                next.cols = clamp(cols, policy.min_cols, policy.max_cols);
                let width = next.cols.saturating_mul(next.cell_width_px);
                next.width_px = clamp(width, 0, policy.max_width_px);
            }
        }
        WindowOp::Maximise { on } => next.maximised = on,
        WindowOp::Fullscreen { mode } => {
            next.fullscreen = match mode {
                FullscreenMode::Off => false,
                FullscreenMode::On => true,
                FullscreenMode::Toggle => !next.fullscreen,
            };
        }
        _ => return Plan::Denied("not a manipulation"),
    }
    Plan::Apply {
        geometry: next,
        clamped,
    }
}

/// Exact reply bytes for a geometry report.
pub(crate) fn report_reply(op: WindowOp, g: &WindowGeometry) -> Vec<u8> {
    match op {
        WindowOp::ReportState => {
            if g.iconified {
                b"\x1b[2t".to_vec()
            } else {
                b"\x1b[1t".to_vec()
            }
        }
        WindowOp::ReportPosition => format!("\x1b[3;{};{}t", g.x, g.y).into_bytes(),
        WindowOp::ReportTextAreaPixels => {
            format!("\x1b[4;{};{}t", g.height_px, g.width_px).into_bytes()
        }
        WindowOp::ReportScreenPixels => {
            format!("\x1b[5;{};{}t", g.screen_height_px, g.screen_width_px).into_bytes()
        }
        WindowOp::ReportCellPixels => {
            format!("\x1b[6;{};{}t", g.cell_height_px, g.cell_width_px).into_bytes()
        }
        WindowOp::ReportTextAreaCells => format!("\x1b[8;{};{}t", g.rows, g.cols).into_bytes(),
        WindowOp::ReportScreenCells => {
            format!("\x1b[9;{};{}t", g.screen_rows, g.screen_cols).into_bytes()
        }
        _ => Vec::new(),
    }
}

/// Reply bytes for a title report (only reached when policy
/// allows it). Titles are sanitised first: even an opted-in
/// user must not have control characters injected into the
/// input stream.
pub(crate) fn title_reply(op: WindowOp, g: &WindowGeometry) -> Vec<u8> {
    match op {
        WindowOp::ReportIconLabel => {
            format!("\x1b]L{}\x1b\\", sanitize_title(&g.icon_label)).into_bytes()
        }
        WindowOp::ReportTitle => format!("\x1b]l{}\x1b\\", sanitize_title(&g.title)).into_bytes(),
        _ => Vec::new(),
    }
}

/// Strip controls / bidi overrides / zero-width marks from a
/// title and cap its length, so a title reads the way it
/// renders and can never smuggle an escape or a newline.
pub fn sanitize_title(title: &str) -> String {
    let mut out = String::new();
    // Bounded examined input: a megabyte of hidden chars
    // before the first visible one is not scanned whole.
    for c in title.chars().take(4096) {
        if out.chars().count() >= MAX_TITLE_CHARS {
            break;
        }
        let hidden = c.is_control() || crate::proof3::is_spoof_format(c);
        if !hidden {
            out.push(c);
        }
    }
    out.trim().to_string()
}

/// Bounded title/label stack for `CSI 22/23 t`. Title and
/// icon label are separate stacks (as in xterm): popping
/// one side must not destroy the saved other side, so
/// `CSI 23;2 t` followed by `CSI 23;1 t` restores both
/// (proof24; paired entries discarded the unpopped side).
#[derive(Clone, Debug, Default)]
pub struct TitleStack {
    titles: Vec<String>,
    labels: Vec<String>,
}

impl TitleStack {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn depth(&self) -> usize {
        self.titles.len().max(self.labels.len())
    }
    pub fn is_full(&self) -> bool {
        self.titles.len() >= MAX_TITLE_STACK || self.labels.len() >= MAX_TITLE_STACK
    }

    /// Push current title/label. `Err` when full — the
    /// caller keeps its current title rather than losing
    /// the bottom of the stack silently.
    pub fn push(&mut self, title: &str, icon_label: &str) -> Result<(), &'static str> {
        if self.is_full() {
            return Err("title stack full");
        }
        self.titles.push(sanitize_title(title));
        self.labels.push(sanitize_title(icon_label));
        Ok(())
    }

    /// Pop and return `(title, icon_label)` to restore,
    /// honouring `which`: the side not popped keeps the
    /// caller's current value (passed in) and stays saved.
    /// `None` only when every requested side is empty.
    pub fn pop(
        &mut self,
        which: TitleWhich,
        current_title: &str,
        current_label: &str,
    ) -> Option<(String, String)> {
        let title = match which {
            TitleWhich::Both | TitleWhich::WindowTitle => self.titles.pop(),
            TitleWhich::IconLabel => None,
        };
        let label = match which {
            TitleWhich::Both | TitleWhich::IconLabel => self.labels.pop(),
            TitleWhich::WindowTitle => None,
        };
        if title.is_none() && label.is_none() {
            return None;
        }
        Some((
            title.unwrap_or_else(|| sanitize_title(current_title)),
            label.unwrap_or_else(|| sanitize_title(current_label)),
        ))
    }

    pub fn clear(&mut self) {
        self.titles.clear();
        self.labels.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_manipulations() {
        assert_eq!(parse(b"\x1b[1t"), Some(WindowOp::Deiconify));
        assert_eq!(parse(b"\x1b[2t"), Some(WindowOp::Iconify));
        assert_eq!(
            parse(b"\x1b[3;100;200t"),
            Some(WindowOp::Move { x: 100, y: 200 })
        );
        assert_eq!(
            parse(b"\x1b[4;600;900t"),
            Some(WindowOp::ResizePixels {
                height: 600,
                width: 900
            })
        );
        assert_eq!(
            parse(b"\x1b[8;40;120t"),
            Some(WindowOp::ResizeCells {
                rows: 40,
                cols: 120
            })
        );
        assert_eq!(parse(b"\x1b[9;1t"), Some(WindowOp::Maximise { on: true }));
        assert_eq!(
            parse(b"\x1b[10;2t"),
            Some(WindowOp::Fullscreen {
                mode: FullscreenMode::Toggle
            })
        );
    }

    #[test]
    fn parse_reports_and_title_ops() {
        assert_eq!(parse(b"\x1b[11t"), Some(WindowOp::ReportState));
        assert_eq!(parse(b"\x1b[14t"), Some(WindowOp::ReportTextAreaPixels));
        // 14;2 is window pixels, not text-area pixels: refused
        // rather than answered with the wrong size (proof10).
        assert_eq!(parse(b"\x1b[14;2t"), None);
        assert_eq!(parse(b"\x1b[18t"), Some(WindowOp::ReportTextAreaCells));
        assert_eq!(parse(b"\x1b[20t"), Some(WindowOp::ReportIconLabel));
        assert_eq!(parse(b"\x1b[21t"), Some(WindowOp::ReportTitle));
        assert_eq!(
            parse(b"\x1b[22t"),
            Some(WindowOp::PushTitle {
                which: TitleWhich::Both
            })
        );
        assert_eq!(
            parse(b"\x1b[23;2t"),
            Some(WindowOp::PopTitle {
                which: TitleWhich::WindowTitle
            })
        );
        // Bare body form.
        assert_eq!(parse(b"18t"), Some(WindowOp::ReportTextAreaCells));
    }

    #[test]
    fn parse_refuses_malformed() {
        for bad in [
            &b""[..],
            b"\x1b[t",          // no operation
            b"\x1b[8t",         // resize without size
            b"\x1b[8;40t",      // resize missing a dimension
            b"\x1b[3;1;2;3;4t", // too many params
            b"\x1b[99t",        // unknown operation
            b"\x1b[9;7t",       // maximise value out of range
            b"\x1b[22;9t",      // title which out of range
            b"\x1b[?18t",       // private form does not exist
            b"\x1b[18;999999t", // param past cap
            b"\x1b[-1t",        // sign
            b"\x1b[18 t",       // space
            b"\x1b[18x",        // wrong final byte
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn default_policy_denies_manipulation_and_title_reports() {
        let g = WindowGeometry::default();
        let policy = WindowPolicy::default();
        assert!(plan(WindowOp::Iconify, &g, &policy).is_denied());
        assert!(plan(
            WindowOp::ResizeCells {
                rows: 40,
                cols: 120
            },
            &g,
            &policy
        )
        .is_denied());
        // Title reports denied even though geometry is fine:
        // the reply lands on the shell input stream.
        assert!(plan(WindowOp::ReportTitle, &g, &policy).is_denied());
        assert!(plan(WindowOp::ReportIconLabel, &g, &policy).is_denied());
        // Refresh is harmless under any policy.
        assert_eq!(plan(WindowOp::Refresh, &g, &policy), Plan::Refresh);
    }

    #[test]
    fn geometry_reports_reply_exactly() {
        let g = WindowGeometry::default();
        let policy = WindowPolicy::default();
        assert_eq!(
            plan(WindowOp::ReportTextAreaCells, &g, &policy),
            Plan::Reply(b"\x1b[8;24;80t".to_vec())
        );
        assert_eq!(
            plan(WindowOp::ReportTextAreaPixels, &g, &policy),
            Plan::Reply(b"\x1b[4;480;800t".to_vec())
        );
        assert_eq!(
            plan(WindowOp::ReportCellPixels, &g, &policy),
            Plan::Reply(b"\x1b[6;20;10t".to_vec())
        );
        assert_eq!(
            plan(WindowOp::ReportState, &g, &policy),
            Plan::Reply(b"\x1b[1t".to_vec())
        );
        let iconified = WindowGeometry {
            iconified: true,
            ..g.clone()
        };
        assert_eq!(
            plan(WindowOp::ReportState, &iconified, &policy),
            Plan::Reply(b"\x1b[2t".to_vec())
        );
        assert_eq!(
            plan(WindowOp::ReportPosition, &g, &policy),
            Plan::Reply(b"\x1b[3;0;0t".to_vec())
        );
        assert_eq!(
            plan(WindowOp::ReportScreenCells, &g, &policy),
            Plan::Reply(b"\x1b[9;54;192t".to_vec())
        );
        // Policy can turn geometry reports off too.
        let quiet = WindowPolicy {
            allow_geometry_reports: false,
            ..policy
        };
        assert!(plan(WindowOp::ReportTextAreaCells, &g, &quiet).is_denied());
    }

    #[test]
    fn allowed_manipulation_applies_and_clamps() {
        let g = WindowGeometry::default();
        let policy = WindowPolicy {
            allow_manipulation: true,
            ..WindowPolicy::default()
        };
        match plan(
            WindowOp::ResizeCells {
                rows: 40,
                cols: 120,
            },
            &g,
            &policy,
        ) {
            Plan::Apply { geometry, clamped } => {
                assert_eq!((geometry.rows, geometry.cols), (40, 120));
                assert_eq!((geometry.height_px, geometry.width_px), (800, 1200));
                assert!(!clamped);
            }
            other => panic!("{other:?}"),
        }
        // Absurd resize clamps to policy, and says so.
        match plan(
            WindowOp::ResizeCells {
                rows: 10_000,
                cols: 10_000,
            },
            &g,
            &policy,
        ) {
            Plan::Apply { geometry, clamped } => {
                assert_eq!(geometry.cols, policy.max_cols);
                assert_eq!(geometry.rows, policy.max_rows);
                assert!(clamped);
            }
            other => panic!("{other:?}"),
        }
        // Zero dimension = keep current.
        match plan(WindowOp::ResizeCells { rows: 0, cols: 100 }, &g, &policy) {
            Plan::Apply { geometry, .. } => {
                assert_eq!(geometry.rows, g.rows);
                assert_eq!(geometry.cols, 100);
            }
            other => panic!("{other:?}"),
        }
        // Tiny resize clamps up to the minimum usable grid.
        match plan(WindowOp::ResizeCells { rows: 1, cols: 1 }, &g, &policy) {
            Plan::Apply { geometry, clamped } => {
                assert_eq!(geometry.cols, policy.min_cols);
                assert_eq!(geometry.rows, policy.min_rows);
                assert!(clamped);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn pixel_resize_derives_cells() {
        let g = WindowGeometry::default();
        let policy = WindowPolicy {
            allow_manipulation: true,
            ..WindowPolicy::default()
        };
        match plan(
            WindowOp::ResizePixels {
                height: 600,
                width: 1000,
            },
            &g,
            &policy,
        ) {
            Plan::Apply { geometry, .. } => {
                assert_eq!((geometry.rows, geometry.cols), (30, 100));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn fullscreen_toggle_and_maximise() {
        let g = WindowGeometry::default();
        let policy = WindowPolicy {
            allow_manipulation: true,
            ..WindowPolicy::default()
        };
        let on = match plan(
            WindowOp::Fullscreen {
                mode: FullscreenMode::Toggle,
            },
            &g,
            &policy,
        ) {
            Plan::Apply { geometry, .. } => geometry,
            other => panic!("{other:?}"),
        };
        assert!(on.fullscreen);
        match plan(
            WindowOp::Fullscreen {
                mode: FullscreenMode::Toggle,
            },
            &on,
            &policy,
        ) {
            Plan::Apply { geometry, .. } => assert!(!geometry.fullscreen),
            other => panic!("{other:?}"),
        }
        match plan(WindowOp::Maximise { on: true }, &g, &policy) {
            Plan::Apply { geometry, .. } => assert!(geometry.maximised),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn title_report_opt_in_still_sanitises() {
        let g = WindowGeometry {
            title: "evil\nrm -rf\x1b[31m".into(),
            icon_label: "label".into(),
            ..WindowGeometry::default()
        };
        let policy = WindowPolicy {
            allow_title_reports: true,
            ..WindowPolicy::default()
        };
        match plan(WindowOp::ReportTitle, &g, &policy) {
            Plan::Reply(bytes) => {
                let text = String::from_utf8(bytes).unwrap();
                assert!(!text.contains('\n'), "{text:?}");
                assert_eq!(text.matches('\x1b').count(), 2, "only OSC + ST: {text:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn sanitize_title_strips_hidden_and_caps() {
        assert_eq!(sanitize_title("  hello\u{202e}world\x07  "), "helloworld");
        let long = "x".repeat(1000);
        assert_eq!(sanitize_title(&long).chars().count(), MAX_TITLE_CHARS);
    }

    #[test]
    fn title_stack_push_pop_which() {
        let mut stack = TitleStack::new();
        assert_eq!(stack.pop(TitleWhich::Both, "t", "l"), None);
        stack.push("title1", "label1").unwrap();
        stack.push("title2", "label2").unwrap();
        assert_eq!(stack.depth(), 2);
        // Pop window title only: label keeps current value.
        assert_eq!(
            stack.pop(TitleWhich::WindowTitle, "cur-t", "cur-l"),
            Some(("title2".into(), "cur-l".into()))
        );
        // Separate stacks since proof24: Both pops the top
        // of each, so label2 (not destroyed by the title
        // pop) pairs with title1, and label1 remains.
        assert_eq!(
            stack.pop(TitleWhich::Both, "cur-t", "cur-l"),
            Some(("title1".into(), "label2".into()))
        );
        assert_eq!(
            stack.pop(TitleWhich::IconLabel, "cur-t", "cur-l"),
            Some(("cur-t".into(), "label1".into()))
        );
        assert_eq!(stack.depth(), 0);
    }

    #[test]
    fn title_stack_is_bounded() {
        let mut stack = TitleStack::new();
        for i in 0..MAX_TITLE_STACK {
            stack.push(&format!("t{i}"), "").unwrap();
        }
        assert!(stack.is_full());
        assert!(stack.push("one too many", "").is_err());
        assert_eq!(stack.depth(), MAX_TITLE_STACK);
        stack.clear();
        assert_eq!(stack.depth(), 0);
    }

    #[test]
    fn kinds_and_labels_cover_every_op() {
        let ops = [
            WindowOp::Deiconify,
            WindowOp::Iconify,
            WindowOp::Move { x: 0, y: 0 },
            WindowOp::Raise,
            WindowOp::ReportTitle,
            WindowOp::ReportTextAreaCells,
            WindowOp::PushTitle {
                which: TitleWhich::Both,
            },
        ];
        for op in ops {
            assert!(!op.label().is_empty());
        }
        assert_eq!(WindowOp::ReportTitle.kind(), OpKind::TitleReport);
        assert_eq!(WindowOp::Iconify.kind(), OpKind::Manipulation);
        assert_eq!(WindowOp::ReportCellPixels.kind(), OpKind::GeometryReport);
    }
}
