//! Shell-depth model for window management: an accessibility /
//! focus-order tree over workspaces, monitors, windows and the
//! Alt-Tab task switcher, display-text sanitisation for names
//! that come from apps or persisted state, and validation
//! diagnostics over the whole WM model.
//!
//! Window titles, app names, workspace names and monitor names
//! are all externally influenced: an app chooses its own title,
//! EWMH desktop names come from the host window manager, and a
//! restored session file can contain anything. Those strings
//! must never carry terminal escapes, bidi overrides or
//! unbounded length into the shell UI, a screen reader, or the
//! agent snapshot, so every externally-sourced label passes
//! through [`sanitize_display_text`] before it is stored or
//! announced.
//!
//! PRIVACY: the tree describes only what the shell itself
//! shows — sanitised, length-capped window titles and app
//! names (as in the task switcher / workspace overview),
//! workspace and monitor names, and window state. It never
//! includes window contents, document paths beyond what a
//! title already shows, or any per-window data the overview
//! would not display. Node ids are positions, never raw
//! window ids or titles, so the ids themselves leak nothing.
//! The tree is a read-only description; it offers no focus,
//! move, switch or close action to anyone.

use crate::model::{AltTabSession, Geo, WindowState, Wm, MAX_WORKSPACES};

/// Longest label announced for any single WM element.
pub const MAX_LABEL_CHARS: usize = 80;
/// Longest stored window title (announcements cap further).
pub const MAX_TITLE_CHARS: usize = 256;
/// Longest stored app name.
pub const MAX_APP_CHARS: usize = 128;
/// Longest stored workspace name.
pub const MAX_WORKSPACE_NAME_CHARS: usize = 64;
/// Longest stored monitor name.
pub const MAX_MONITOR_NAME_CHARS: usize = 128;
/// Bound on accessibility-tree size, so a hostile restored
/// session with tens of thousands of windows cannot make a
/// screen reader (or an agent) ingest an unbounded tree. The
/// tree reports truncation instead of silently dropping nodes.
pub const MAX_ACCESS_NODES: usize = 256;
/// Largest plausible logical-pixel coordinate or dimension.
/// Geometry beyond this is treated as corrupt/hostile input
/// and clamped by [`Geo::sanitized`].
pub const MAX_COORDINATE: i32 = 1_000_000;

/// Strip control characters, bidi overrides/isolates and
/// zero-width characters, collapse whitespace runs to one
/// space, and cap the result at `max_chars` characters
/// (with an ellipsis when truncated). Pure and total: any
/// input, however hostile, yields a safe single-line label.
pub fn sanitize_display_text(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut chars = 0usize;
    let mut pending_space = false;
    // Bounded scan: a megabyte of hostile/space characters
    // past the cap is not walked to find printable text.
    for c in text
        .chars()
        .take(max_chars.saturating_mul(32).saturating_add(1024))
    {
        let hostile = c.is_control()
            || matches!(
                c,
                // Bidi embedding/override/isolate controls and
                // directional marks: classic name-spoofing kit.
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}' | '\u{200F}' | '\u{061C}'
                    // Zero-width space/joiners, word joiner,
                    // soft hyphen, Mongolian vowel separator, BOM.
                    | '\u{200B}'..='\u{200D}'
                    | '\u{2060}'..='\u{2065}' | '\u{00AD}' | '\u{034F}'
                    | '\u{180E}' | '\u{FEFF}'
                    // Variation selectors, interlinear anchors,
                    // object replacement, Hangul fillers and
                    // Unicode tag characters (invisible payload).
                    | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}'
                    | '\u{FFF9}'..='\u{FFFB}' | '\u{FFFC}'
                    | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}'
                    | '\u{17B4}' | '\u{17B5}'
                    // Deprecated format controls, Mongolian
                    // free variation selectors, shorthand /
                    // musical / Egyptian format controls and
                    // interlinear annotation anchors.
                    | '\u{206A}'..='\u{206F}' | '\u{180B}'..='\u{180D}'
                    | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D182}'
                    | '\u{13430}'..='\u{1343F}' | '\u{FFF0}'..='\u{FFF8}'
                    | '\u{E0000}'..='\u{E00FF}'
            );
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if hostile {
            continue;
        }
        if pending_space {
            if chars >= max_chars {
                // More printable text past the cap: mark the
                // truncation instead of looking complete
                // (proof22).
                if max_chars > 0 {
                    out.pop();
                    out.push('…');
                }
                return out;
            }
            out.push(' ');
            chars += 1;
            pending_space = false;
        }
        if chars >= max_chars {
            // Truncated: mark it, but stay within the cap.
            if max_chars > 0 {
                out.pop();
                out.push('…');
            }
            return out;
        }
        out.push(c);
        chars += 1;
    }
    out
}

/// True when `text` is already a safe single-line label of at
/// most `max_chars` characters (diagnostics use this to flag
/// names that had to be sanitised).
pub fn is_clean_label(text: &str, max_chars: usize) -> bool {
    text.chars().count() <= max_chars && sanitize_display_text(text, max_chars) == text
}

impl Geo {
    /// Clamp hostile geometry into the plausible range:
    /// origins within ±[`MAX_COORDINATE`], dimensions within
    /// `1..=MAX_COORDINATE`. Applied to geometry arriving from
    /// apps (EWMH) or a restored session file so later layout
    /// arithmetic can never overflow or produce empty rects.
    pub fn sanitized(self) -> Geo {
        Geo::new(
            self.x.clamp(-MAX_COORDINATE, MAX_COORDINATE),
            self.y.clamp(-MAX_COORDINATE, MAX_COORDINATE),
            self.w.clamp(1, MAX_COORDINATE),
            self.h.clamp(1, MAX_COORDINATE),
        )
    }

    /// True when this rect is already inside the plausible
    /// range [`Geo::sanitized`] enforces.
    pub fn is_plausible(&self) -> bool {
        *self == self.sanitized()
    }
}

// ---------- accessibility / focus-order tree ----------

/// Role of a WM element, mirroring the semantics a screen
/// reader would announce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessRole {
    Status,
    WorkspaceTab,
    Monitor,
    Window,
}

impl AccessRole {
    pub fn label(self) -> &'static str {
        match self {
            AccessRole::Status => "status",
            AccessRole::WorkspaceTab => "workspace tab",
            AccessRole::Monitor => "monitor",
            AccessRole::Window => "window",
        }
    }
}

/// One node of the WM accessibility tree, in focus order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessNode {
    /// Stable id ("workspace:0", "window:2", ...). Positions,
    /// never window ids or titles, so ids leak nothing.
    pub id: String,
    pub role: AccessRole,
    pub label: String,
    pub value: String,
    pub detail: String,
    pub enabled: bool,
    /// Status/monitor text is announced but does not take focus.
    pub focusable: bool,
    /// Shown workspace, or the task-switcher cursor.
    pub selected: bool,
    /// The window holding keyboard focus, if this is it.
    pub focused: bool,
}

impl AccessNode {
    /// Full announcement a screen reader would speak.
    pub fn announcement(&self) -> String {
        let mut out = format!("{}, {}, {}", self.label, self.role.label(), self.value);
        if !self.detail.is_empty() {
            out.push_str(". ");
            out.push_str(&self.detail);
        }
        if !self.enabled {
            out.push_str(". Unavailable");
        }
        out
    }
}

#[allow(clippy::too_many_arguments)]
fn node(
    id: String,
    role: AccessRole,
    label: String,
    value: String,
    detail: String,
    enabled: bool,
    focusable: bool,
    selected: bool,
    focused: bool,
) -> AccessNode {
    AccessNode {
        id,
        role,
        label: sanitize_display_text(&label, MAX_LABEL_CHARS),
        value: sanitize_display_text(&value, MAX_LABEL_CHARS),
        detail: sanitize_display_text(&detail, MAX_LABEL_CHARS * 2),
        enabled,
        focusable,
        selected,
        focused,
    }
}

fn window_label(title: &str) -> String {
    let clean = sanitize_display_text(title, MAX_LABEL_CHARS);
    if clean.is_empty() {
        "Untitled window".into()
    } else {
        clean
    }
}

fn workspace_label(wm: &Wm, index: usize, name: &str) -> String {
    let clean = sanitize_display_text(name, MAX_LABEL_CHARS);
    if clean.is_empty() {
        let _ = wm;
        format!("Workspace {}", index + 1)
    } else {
        clean
    }
}

/// Accessibility tree for the WM surfaces in focus order:
/// status, workspace tabs, monitor status, then windows in
/// MRU (task-switcher) order — the same order Alt-Tab walks.
/// Windows on hidden workspaces and minimized windows stay in
/// the tree (the switcher shows them; focusing one restores /
/// switches to it), but only with the sanitised title/app the
/// switcher itself displays. The tree is capped at
/// [`MAX_ACCESS_NODES`]; overflow is reported by a final
/// truncation status node rather than dropped silently.
pub fn accessibility_tree(wm: &Wm) -> Vec<AccessNode> {
    let shown: Vec<String> = wm
        .monitors
        .iter()
        .filter_map(|m| wm.workspace(m.workspace))
        .enumerate()
        .map(|(i, ws)| workspace_label(wm, i, &ws.name))
        .collect();
    let mut nodes = vec![node(
        "status:wm".into(),
        AccessRole::Status,
        "Window manager".into(),
        format!(
            "{} workspace(s), {} window(s), {} monitor(s)",
            wm.workspaces.len(),
            wm.windows.len(),
            wm.monitors.len()
        ),
        if shown.is_empty() {
            String::new()
        } else {
            format!("Showing {}", shown.join(", "))
        },
        true,
        false,
        false,
        false,
    )];
    // The cap bounds every node kind, not just windows:
    // forged workspaces/monitors are pub state too. Reserve
    // the final slot for the truncation status node.
    let mut truncated = false;
    for (i, ws) in wm.workspaces.iter().enumerate() {
        if nodes.len() + 1 >= MAX_ACCESS_NODES {
            truncated = true;
            break;
        }
        let wins = wm.windows_on(ws.id);
        let urgent = wins.iter().filter(|w| w.urgent).count();
        let is_shown = wm.monitors.iter().any(|m| m.workspace == ws.id);
        nodes.push(node(
            format!("workspace:{i}"),
            AccessRole::WorkspaceTab,
            workspace_label(wm, i, &ws.name),
            if is_shown { "shown" } else { "hidden" }.into(),
            format!(
                "{} layout, {} window(s){}",
                ws.layout.label(),
                wins.len(),
                if urgent > 0 {
                    format!(", {urgent} demanding attention")
                } else {
                    String::new()
                }
            ),
            true,
            true,
            is_shown,
            false,
        ));
    }
    for (i, m) in wm.monitors.iter().enumerate() {
        if nodes.len() + 1 >= MAX_ACCESS_NODES {
            truncated = true;
            break;
        }
        let ws_name = wm
            .workspaces
            .iter()
            .position(|ws| ws.id == m.workspace)
            .map(|pos| workspace_label(wm, pos, &wm.workspaces[pos].name))
            .unwrap_or_else(|| "unknown workspace".into());
        nodes.push(node(
            format!("monitor:{i}"),
            AccessRole::Monitor,
            {
                let clean = sanitize_display_text(&m.name, MAX_LABEL_CHARS);
                if clean.is_empty() {
                    format!("Monitor {}", i + 1)
                } else {
                    clean
                }
            },
            if m.primary {
                "primary".into()
            } else {
                "secondary".into()
            },
            format!(
                "showing {}, {} by {}",
                ws_name,
                m.rect.w.clamp(0, MAX_COORDINATE),
                m.rect.h.clamp(0, MAX_COORDINATE)
            ),
            true,
            false,
            m.primary,
            false,
        ));
    }
    // Windows in MRU order, then any window the MRU forgot
    // (corrupt state) in model order, each at most once.
    let mut order: Vec<u64> = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    for id in wm.mru.iter().chain(wm.windows.iter().map(|w| &w.id)) {
        if seen_ids.insert(*id) {
            order.push(*id);
        }
    }
    let total_windows = order.iter().filter(|id| wm.window(**id).is_some()).count();
    let mut emitted = 0usize;
    for id in &order {
        let Some(w) = wm.window(*id) else { continue };
        // Reserve the last slot for a truncation node when
        // more windows remain than fit.
        if nodes.len() >= MAX_ACCESS_NODES
            || (nodes.len() + 1 >= MAX_ACCESS_NODES && emitted + 1 < total_windows)
        {
            break;
        }
        let focused = wm.focused == Some(w.id);
        let value = if focused {
            "focused".to_string()
        } else if w.urgent {
            "demanding attention".to_string()
        } else {
            w.state.label().to_lowercase()
        };
        let ws_name = wm
            .workspaces
            .iter()
            .position(|ws| ws.id == w.workspace)
            .map(|pos| workspace_label(wm, pos, &wm.workspaces[pos].name))
            .unwrap_or_else(|| "unknown workspace".into());
        let app = sanitize_display_text(&w.app, MAX_LABEL_CHARS);
        nodes.push(node(
            format!("window:{emitted}"),
            AccessRole::Window,
            window_label(&w.title),
            value,
            format!(
                "{}{}workspace {}, {}{}{}",
                app,
                if app.is_empty() { "" } else { ", " },
                ws_name,
                w.placement.label().to_lowercase(),
                if w.always_on_top {
                    ", always on top"
                } else {
                    ""
                },
                if w.sticky { ", on all workspaces" } else { "" }
            ),
            true,
            true,
            focused,
            focused,
        ));
        emitted += 1;
    }
    if emitted < total_windows || truncated {
        nodes.push(node(
            "status:truncated".into(),
            AccessRole::Status,
            "Window list truncated".into(),
            format!("{} of {} window(s) shown", emitted, total_windows),
            "Tree size is bounded; use the workspace overview for the rest".into(),
            true,
            false,
            false,
            false,
        ));
    }
    nodes
}

/// Accessibility tree for an in-progress Alt-Tab task
/// switcher: the frozen MRU order with the cursor marked.
/// Entries whose window has closed since the session began
/// are omitted and counted in the status detail; a cursor
/// index outside the order selects nothing rather than
/// panicking or wrapping silently.
pub fn task_switcher_tree(wm: &Wm, session: &AltTabSession) -> Vec<AccessNode> {
    let mut nodes = Vec::new();
    let mut missing = 0usize;
    let mut emitted = 0usize;
    for (i, id) in session.order.iter().enumerate() {
        let Some(w) = wm.window(*id) else {
            missing += 1;
            continue;
        };
        if emitted + 1 >= MAX_ACCESS_NODES {
            break;
        }
        let selected = i == session.index;
        let app = sanitize_display_text(&w.app, MAX_LABEL_CHARS);
        nodes.push(node(
            format!("switcher:{emitted}"),
            AccessRole::Window,
            window_label(&w.title),
            if selected {
                "selected".into()
            } else {
                "not selected".into()
            },
            format!(
                "{}{}{}",
                app,
                if app.is_empty() { "" } else { ", " },
                w.state.label().to_lowercase()
            ),
            true,
            true,
            selected,
            wm.focused == Some(w.id),
        ));
        emitted += 1;
    }
    let truncated = session.order.len() - missing > emitted;
    nodes.insert(
        0,
        node(
            "status:switcher".into(),
            AccessRole::Status,
            "Task switcher".into(),
            format!("{} window(s)", session.order.len() - missing),
            format!(
                "{}{}",
                if missing > 0 {
                    format!("{missing} closed window(s) omitted. ")
                } else {
                    String::new()
                },
                if truncated {
                    "List truncated at the tree size bound"
                } else {
                    ""
                }
            ),
            true,
            false,
            false,
            false,
        ),
    );
    nodes
}

/// Where keyboard focus should land when a WM surface appears
/// or its state changes under the user: the focused window
/// (so focus is never silently moved), else the task-switcher
/// cursor, else a shown workspace tab, else the first
/// focusable node. An urgent window is deliberately *not*
/// preferred — demanding attention must not steal focus.
pub fn initial_focus(nodes: &[AccessNode]) -> Option<String> {
    // Selected window first: in the task switcher that is the
    // cursor (which differs from the still-focused window);
    // in the main tree the selected window *is* the focused
    // one, so this also covers the no-focus-move rule.
    if let Some(n) = nodes
        .iter()
        .find(|n| n.focusable && n.enabled && n.selected && n.role == AccessRole::Window)
    {
        return Some(n.id.clone());
    }
    if let Some(n) = nodes.iter().find(|n| n.focusable && n.enabled && n.focused) {
        return Some(n.id.clone());
    }
    if let Some(n) = nodes
        .iter()
        .find(|n| n.focusable && n.enabled && n.selected && n.role == AccessRole::WorkspaceTab)
    {
        return Some(n.id.clone());
    }
    nodes
        .iter()
        .find(|n| n.focusable && n.enabled)
        .map(|n| n.id.clone())
}

/// Next focusable node id after `current`, wrapping at both
/// ends. An unknown or non-focusable `current` starts from the
/// first (or last, moving backwards) focusable node. `None`
/// when nothing is focusable.
pub fn next_focus(nodes: &[AccessNode], current: Option<&str>, forward: bool) -> Option<String> {
    // Disabled nodes never take focus (proof21): a forged/
    // restored list must not park screen-reader focus on a
    // dead control announcement() calls "Unavailable".
    let focusable: Vec<&AccessNode> = nodes.iter().filter(|n| n.focusable && n.enabled).collect();
    if focusable.is_empty() {
        return None;
    }
    let pos = current.and_then(|id| focusable.iter().position(|n| n.id == id));
    let idx = match (pos, forward) {
        (Some(i), true) => (i + 1) % focusable.len(),
        (Some(0), false) => focusable.len() - 1,
        (Some(i), false) => i - 1,
        (None, true) => 0,
        (None, false) => focusable.len() - 1,
    };
    Some(focusable[idx].id.clone())
}

// ---------- validation diagnostics ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

impl DiagnosticSeverity {
    pub fn label(self) -> &'static str {
        match self {
            DiagnosticSeverity::Error => "error",
            DiagnosticSeverity::Warning => "warning",
            DiagnosticSeverity::Info => "info",
        }
    }
}

/// One validation finding. `code` is stable for tests/agents;
/// `message` is human text with counts only — never window
/// titles, app names, workspace names or raw ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: &'static str,
    pub message: String,
}

fn diag(severity: DiagnosticSeverity, code: &'static str, message: String) -> Diagnostic {
    Diagnostic {
        severity,
        code,
        message,
    }
}

fn duplicate_count(ids: &[u64]) -> usize {
    // Hash set: forged/restored models can carry tens of
    // thousands of ids, and a linear scan per id made the
    // health check quadratic on exactly the hostile state
    // it exists to inspect.
    let mut seen = std::collections::HashSet::with_capacity(ids.len());
    ids.iter().filter(|id| !seen.insert(**id)).count()
}

/// Validate WM state the way a shell health check would:
/// duplicate ids (within and across kinds, since ids share one
/// allocation space), orphan windows/monitors, focus pointing
/// at a closed/minimized/hidden window, MRU and z-order
/// integrity, implausible geometry, layout-config bounds and
/// unsanitised names. Read-only; never mutates the model.
pub fn diagnose(wm: &Wm) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if wm.workspaces.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-workspaces",
            "No workspaces exist".into(),
        ));
    }
    if wm.workspaces.len() > MAX_WORKSPACES {
        out.push(diag(
            DiagnosticSeverity::Error,
            "too-many-workspaces",
            format!(
                "{} workspaces exceed the limit of {MAX_WORKSPACES}",
                wm.workspaces.len()
            ),
        ));
    }
    if wm.monitors.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-monitors",
            "No monitors exist".into(),
        ));
    }
    if wm.windows.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Info,
            "no-windows",
            "No windows are open".into(),
        ));
    }

    let win_ids: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
    let ws_ids: Vec<u64> = wm.workspaces.iter().map(|w| w.id).collect();
    let mon_ids: Vec<u64> = wm.monitors.iter().map(|m| m.id).collect();
    for (ids, code, what) in [
        (&win_ids, "duplicate-window-id", "window"),
        (&ws_ids, "duplicate-workspace-id", "workspace"),
        (&mon_ids, "duplicate-monitor-id", "monitor"),
    ] {
        let dupes = duplicate_count(ids);
        if dupes > 0 {
            out.push(diag(
                DiagnosticSeverity::Error,
                code,
                format!("{dupes} duplicate {what} id(s)"),
            ));
        }
    }
    let all_ids: Vec<u64> = win_ids
        .iter()
        .chain(ws_ids.iter())
        .chain(mon_ids.iter())
        .copied()
        .collect();
    let cross = duplicate_count(&all_ids)
        - duplicate_count(&win_ids)
        - duplicate_count(&ws_ids)
        - duplicate_count(&mon_ids);
    if cross > 0 {
        out.push(diag(
            DiagnosticSeverity::Error,
            "duplicate-id-across-kinds",
            format!("{cross} id(s) shared between windows, workspaces or monitors"),
        ));
    }

    let orphan_ws = wm
        .windows
        .iter()
        .filter(|w| !ws_ids.contains(&w.workspace))
        .count();
    if orphan_ws > 0 {
        out.push(diag(
            DiagnosticSeverity::Error,
            "orphan-window-workspace",
            format!("{orphan_ws} window(s) reference a missing workspace"),
        ));
    }
    let orphan_mon = wm
        .windows
        .iter()
        .filter(|w| !mon_ids.contains(&w.monitor))
        .count();
    if orphan_mon > 0 {
        out.push(diag(
            DiagnosticSeverity::Error,
            "orphan-window-monitor",
            format!("{orphan_mon} window(s) reference a missing monitor"),
        ));
    }
    let mon_missing_ws = wm
        .monitors
        .iter()
        .filter(|m| !ws_ids.contains(&m.workspace))
        .count();
    if mon_missing_ws > 0 {
        out.push(diag(
            DiagnosticSeverity::Error,
            "monitor-workspace-missing",
            format!("{mon_missing_ws} monitor(s) show a missing workspace"),
        ));
    }
    let shown: Vec<u64> = wm.monitors.iter().map(|m| m.workspace).collect();
    if duplicate_count(&shown) > 0 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "workspace-shown-on-multiple-monitors",
            "A workspace is shown on more than one monitor".into(),
        ));
    }
    let primaries = wm.monitors.iter().filter(|m| m.primary).count();
    if !wm.monitors.is_empty() && primaries == 0 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "no-primary-monitor",
            "No monitor is marked primary".into(),
        ));
    }
    if primaries > 1 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "multiple-primary-monitors",
            format!("{primaries} monitors are marked primary"),
        ));
    }

    match wm.focused {
        Some(id) => match wm.window(id) {
            None => out.push(diag(
                DiagnosticSeverity::Error,
                "focused-window-missing",
                "Focus points at a window that does not exist".into(),
            )),
            Some(w) => {
                if w.state == WindowState::Minimized {
                    out.push(diag(
                        DiagnosticSeverity::Warning,
                        "focused-window-minimized",
                        "The focused window is minimized".into(),
                    ));
                } else if !wm.is_visible(w) {
                    out.push(diag(
                        DiagnosticSeverity::Warning,
                        "focused-window-not-visible",
                        "The focused window is not on a shown workspace".into(),
                    ));
                }
                if w.urgent {
                    out.push(diag(
                        DiagnosticSeverity::Warning,
                        "urgent-focused-window",
                        "The focused window is still marked as demanding attention".into(),
                    ));
                }
            }
        },
        None => {
            if wm.windows.iter().any(|w| wm.is_visible(w)) {
                out.push(diag(
                    DiagnosticSeverity::Info,
                    "no-focused-window",
                    "Visible windows exist but none holds focus".into(),
                ));
            }
        }
    }

    for (list, dangling_code, dupe_code, missing_code, what) in [
        (
            &wm.mru,
            "mru-dangling-ref",
            "mru-duplicate-ref",
            "mru-missing-window",
            "MRU list",
        ),
        (
            &wm.z_order,
            "z-order-dangling-ref",
            "z-order-duplicate-ref",
            "z-order-missing-window",
            "z-order",
        ),
    ] {
        let win_set: std::collections::HashSet<u64> = win_ids.iter().copied().collect();
        let list_set: std::collections::HashSet<u64> = list.iter().copied().collect();
        let dangling = list.iter().filter(|id| !win_set.contains(id)).count();
        if dangling > 0 {
            out.push(diag(
                DiagnosticSeverity::Warning,
                dangling_code,
                format!("{what} references {dangling} missing window(s)"),
            ));
        }
        let dupes = duplicate_count(list);
        if dupes > 0 {
            out.push(diag(
                DiagnosticSeverity::Warning,
                dupe_code,
                format!("{what} contains {dupes} duplicate entr(ies)"),
            ));
        }
        let missing = win_ids.iter().filter(|id| !list_set.contains(id)).count();
        if missing > 0 {
            out.push(diag(
                DiagnosticSeverity::Warning,
                missing_code,
                format!("{missing} window(s) are missing from the {what}"),
            ));
        }
    }

    let bad_window_geo = wm
        .windows
        .iter()
        .filter(|w| !w.rect.is_plausible() || !w.restore_rect.is_plausible())
        .count();
    if bad_window_geo > 0 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-window-geometry",
            format!("{bad_window_geo} window(s) have implausible geometry"),
        ));
    }
    let bad_min = wm
        .windows
        .iter()
        .filter(|w| {
            w.min_w < 0 || w.min_h < 0 || w.min_w > MAX_COORDINATE || w.min_h > MAX_COORDINATE
        })
        .count();
    if bad_min > 0 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-window-min-size",
            format!("{bad_min} window(s) have an implausible minimum size"),
        ));
    }
    let bad_monitor_geo = wm
        .monitors
        .iter()
        .filter(|m| !m.rect.is_plausible() || !m.work_area.is_plausible())
        .count();
    if bad_monitor_geo > 0 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-monitor-geometry",
            format!("{bad_monitor_geo} monitor(s) have implausible geometry"),
        ));
    }
    let work_outside = wm
        .monitors
        .iter()
        .filter(|m| {
            m.rect.is_plausible()
                && m.work_area.is_plausible()
                && (m.work_area.x < m.rect.x
                    || m.work_area.y < m.rect.y
                    || m.work_area.right() > m.rect.right()
                    || m.work_area.bottom() > m.rect.bottom())
        })
        .count();
    if work_outside > 0 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "work-area-outside-monitor",
            format!("{work_outside} monitor work area(s) extend outside the monitor"),
        ));
    }
    let bad_scale = wm
        .monitors
        .iter()
        .filter(|m| !(250..=4000).contains(&m.scale_milli))
        .count();
    if bad_scale > 0 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-monitor-scale",
            format!("{bad_scale} monitor(s) have an implausible scale factor"),
        ));
    }
    let cfg = wm.layout_cfg;
    if !(0..=256).contains(&cfg.gap)
        || !(0..=256).contains(&cfg.outer_gap)
        || !(100..=900).contains(&cfg.master_ratio_milli)
        || !(1..=8).contains(&cfg.master_count)
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-layout-config",
            "Layout gaps, master ratio or master count are out of range and will be clamped".into(),
        ));
    }
    let bad_prev = wm
        .windows
        .iter()
        .filter(|w| w.prev_state == WindowState::Minimized)
        .count();
    if bad_prev > 0 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-prev-state",
            format!("{bad_prev} window(s) would restore into the minimized state"),
        ));
    }

    if wm
        .workspaces
        .iter()
        .any(|ws| sanitize_display_text(&ws.name, MAX_WORKSPACE_NAME_CHARS).is_empty())
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "empty-workspace-name",
            "A workspace has an empty or invisible name".into(),
        ));
    }
    let unsanitised = wm.windows.iter().any(|w| {
        !is_clean_label(&w.title, MAX_TITLE_CHARS) || !is_clean_label(&w.app, MAX_APP_CHARS)
    }) || wm
        .workspaces
        .iter()
        .any(|ws| !is_clean_label(&ws.name, MAX_WORKSPACE_NAME_CHARS))
        || wm
            .monitors
            .iter()
            .any(|m| !is_clean_label(&m.name, MAX_MONITOR_NAME_CHARS));
    if unsanitised {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "unsanitised-label",
            "A window, workspace or monitor label needed sanitising before display".into(),
        ));
    }
    let untitled = wm
        .windows
        .iter()
        .filter(|w| sanitize_display_text(&w.title, MAX_TITLE_CHARS).is_empty())
        .count();
    if untitled > 0 {
        out.push(diag(
            DiagnosticSeverity::Info,
            "untitled-windows",
            format!("{untitled} window(s) have no title"),
        ));
    }
    let urgent = wm.windows.iter().filter(|w| w.urgent).count();
    if urgent > 0 {
        out.push(diag(
            DiagnosticSeverity::Info,
            "urgent-windows",
            format!("{urgent} window(s) demand attention"),
        ));
    }
    out
}

/// True when no error-severity diagnostic is present.
pub fn is_healthy(diagnostics: &[Diagnostic]) -> bool {
    !diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_diagnose_forged_counts_stay_linear() {
        let mut wm = crate::model::demo_wm();
        let base = wm.windows[0].clone();
        wm.windows.clear();
        wm.mru.clear();
        wm.z_order.clear();
        for i in 0..30_000u64 {
            let mut w = base.clone();
            w.id = 1_000_000 + i;
            wm.windows.push(w);
            wm.mru.push(1_000_000 + i);
            wm.z_order.push(1_000_000 + i);
        }
        let started = std::time::Instant::now();
        let diags = diagnose(&wm);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "diagnose took {:?}",
            started.elapsed()
        );
        assert!(!diags.iter().any(|d| d.code.contains("duplicate")));
    }

    #[test]
    fn proof8_sanitiser_covers_deprecated_format_blocks() {
        assert_eq!(
            sanitize_display_text(
                "a\u{206a}b\u{180b}c\u{1bca0}d\u{1d173}e\u{13430}f\u{fff0}g",
                80
            ),
            "abcdefg"
        );
        assert!(!is_clean_label("Fire\u{206a}fox", 80));
    }
    use super::*;
    use crate::model::{demo_wm, LayoutKind};

    #[test]
    fn sanitize_strips_hostile_label_characters() {
        assert_eq!(
            sanitize_display_text("  Documents\t—\nFiles  ", 80),
            "Documents — Files"
        );
        assert_eq!(
            sanitize_display_text("a\u{202E}b\u{200B}c\u{1B}[31m", 80),
            "abc[31m"
        );
        assert_eq!(sanitize_display_text("\u{FEFF}\u{2066}x\u{2069}", 80), "x");
        assert_eq!(sanitize_display_text("a\u{E0041}b\u{00AD}c", 80), "abc");
        let long = "x".repeat(500);
        let capped = sanitize_display_text(&long, 10);
        assert_eq!(capped.chars().count(), 10);
        assert!(capped.ends_with('…'));
        // Multi-byte characters cap on char boundaries.
        let emoji = "🦀".repeat(50);
        assert_eq!(sanitize_display_text(&emoji, 5).chars().count(), 5);
        assert_eq!(sanitize_display_text("anything", 0), "");
        assert!(is_clean_label("1 · Code", 80));
        assert!(!is_clean_label("a\u{202E}b", 80));
        assert!(!is_clean_label("two  spaces", 80));
    }

    #[test]
    fn geo_sanitized_clamps_hostile_values() {
        let g = Geo::new(i32::MIN, i32::MAX, -5, i32::MAX).sanitized();
        assert_eq!(
            g,
            Geo::new(-MAX_COORDINATE, MAX_COORDINATE, 1, MAX_COORDINATE)
        );
        assert!(g.is_plausible());
        assert!(!Geo::new(0, 0, 0, 10).is_plausible());
        assert!(Geo::new(-1920, 0, 1920, 1080).is_plausible());
    }

    #[test]
    fn tree_order_focus_and_title_privacy() {
        let mut wm = demo_wm();
        // A hostile title must be announced sanitised and capped.
        let first = wm.windows[0].id;
        wm.window_mut(first).unwrap().title = format!("evil\u{202E}\u{1B}[31m {}", "x".repeat(300));
        let nodes = accessibility_tree(&wm);
        assert_eq!(nodes[0].id, "status:wm");
        assert!(!nodes[0].focusable);
        assert!(nodes.iter().any(|n| n.role == AccessRole::WorkspaceTab));
        assert!(nodes
            .iter()
            .any(|n| n.role == AccessRole::Monitor && !n.focusable));
        let windows: Vec<&AccessNode> = nodes
            .iter()
            .filter(|n| n.role == AccessRole::Window)
            .collect();
        assert_eq!(windows.len(), wm.windows.len());
        for n in &windows {
            assert!(n.label.chars().count() <= MAX_LABEL_CHARS);
            assert!(!n.label.contains('\u{202E}'));
            assert!(!n.announcement().contains('\u{1B}'));
        }
        // Exactly one focused node, and it is the safe default.
        let focused: Vec<&&AccessNode> = windows.iter().filter(|n| n.focused).collect();
        assert_eq!(focused.len(), 1);
        assert_eq!(
            initial_focus(&nodes).as_deref(),
            Some(focused[0].id.as_str())
        );
        // Focus walks focusable nodes only and wraps.
        let first_focusable = next_focus(&nodes, None, true).unwrap();
        assert_eq!(first_focusable, "workspace:0");
        let last = next_focus(&nodes, Some(&first_focusable), false).unwrap();
        assert_eq!(
            next_focus(&nodes, Some(&last), true).unwrap(),
            first_focusable
        );
        assert_eq!(next_focus(&[], None, true), None);
        // Node ids carry no titles.
        assert!(nodes.iter().all(|n| !n.id.contains("evil")));
    }

    #[test]
    fn tree_is_bounded_and_reports_truncation() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        wm.set_layout(ws, LayoutKind::Floating).unwrap();
        for i in 0..(MAX_ACCESS_NODES + 40) {
            wm.add_window(&format!("Window {i}"), "App", ws, mon)
                .unwrap();
        }
        let nodes = accessibility_tree(&wm);
        assert!(nodes.len() <= MAX_ACCESS_NODES, "{}", nodes.len());
        assert_eq!(nodes.last().unwrap().id, "status:truncated");
    }

    #[test]
    fn switcher_tree_marks_cursor_and_skips_closed() {
        let mut wm = demo_wm();
        let mut session = wm.alt_tab_begin(false);
        let cursor = session.selected().unwrap();
        // Close a non-cursor entry: it is omitted, not announced.
        let victim = *session.order.last().unwrap();
        if victim != cursor {
            wm.close_window(victim).unwrap();
        }
        let nodes = task_switcher_tree(&wm, &session);
        assert_eq!(nodes[0].id, "status:switcher");
        let selected: Vec<&AccessNode> = nodes.iter().filter(|n| n.selected).collect();
        assert_eq!(selected.len(), 1);
        assert_eq!(
            initial_focus(&nodes).as_deref(),
            Some(selected[0].id.as_str())
        );
        // A corrupt cursor index selects nothing, never panics.
        session.index = usize::MAX;
        let nodes = task_switcher_tree(&wm, &session);
        assert!(nodes.iter().all(|n| !n.selected));
    }

    #[test]
    fn diagnostics_healthy_demo_and_broken_state() {
        let wm = demo_wm();
        let diags = diagnose(&wm);
        assert!(is_healthy(&diags), "{diags:?}");

        let mut wm = demo_wm();
        wm.focused = Some(999_999);
        wm.mru.push(888_888);
        wm.z_order.remove(0);
        wm.windows[0].workspace = 777_777;
        wm.windows[1].rect = Geo::new(i32::MAX, 0, -10, 0);
        wm.windows[2].title = "bad\u{202E}title".into();
        wm.workspaces[0].name = "\u{200B}".into();
        wm.monitors[1].workspace = wm.monitors[0].workspace;
        wm.monitors[1].primary = true;
        wm.layout_cfg.gap = -5;
        let diags = diagnose(&wm);
        assert!(!is_healthy(&diags));
        for code in [
            "focused-window-missing",
            "mru-dangling-ref",
            "z-order-missing-window",
            "orphan-window-workspace",
            "invalid-window-geometry",
            "unsanitised-label",
            "empty-workspace-name",
            "workspace-shown-on-multiple-monitors",
            "multiple-primary-monitors",
            "invalid-layout-config",
        ] {
            assert!(
                diags.iter().any(|d| d.code == code),
                "missing {code}: {diags:?}"
            );
        }
        // Messages carry counts/codes only, never titles or names.
        let text = format!("{diags:?}");
        assert!(!text.contains("bad"));
        assert!(!text.contains("999999"));
    }

    #[test]
    fn diagnostics_duplicate_and_cross_kind_ids() {
        let mut wm = demo_wm();
        let dupe = wm.windows[0].clone();
        wm.windows.push(dupe);
        wm.workspaces[0].id = wm.windows[1].id;
        let diags = diagnose(&wm);
        assert!(diags.iter().any(|d| d.code == "duplicate-window-id"));
        assert!(diags.iter().any(|d| d.code == "duplicate-id-across-kinds"));
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_accessibility_tree_cap_bounds_forged_workspaces() {
        let mut wm = Wm::new();
        let base = wm.workspaces[0].clone();
        for i in 0..10_000u64 {
            let mut ws = base.clone();
            ws.id = 100_000 + i;
            wm.workspaces.push(ws);
        }
        let nodes = accessibility_tree(&wm);
        assert!(nodes.len() <= MAX_ACCESS_NODES + 1, "{} nodes", nodes.len());
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    fn node(id: &str, role: AccessRole, enabled: bool, selected: bool) -> AccessNode {
        AccessNode {
            id: id.into(),
            role,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled,
            focusable: true,
            selected,
            focused: false,
        }
    }
    #[test]
    fn proof21_a11y_focus_never_lands_on_disabled_node() {
        let nodes = vec![
            node("window:0", AccessRole::Window, false, true),
            node("workspace:0", AccessRole::WorkspaceTab, true, true),
        ];
        assert_eq!(initial_focus(&nodes).as_deref(), Some("workspace:0"));
        assert_eq!(
            next_focus(&nodes, Some("workspace:0"), true).as_deref(),
            Some("workspace:0")
        );
        assert_eq!(
            next_focus(&nodes, None, false).as_deref(),
            Some("workspace:0")
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_sanitise_hostile_prefix_does_not_erase_text() {
        let s = sanitize_display_text(&format!("{}Secret", "\u{200b}".repeat(400)), 80);
        assert_eq!(s, "Secret");
        let t = sanitize_display_text(&format!("{} y", "x".repeat(80)), 80);
        assert!(t.ends_with('…'), "truncation unmarked: {t:?}");
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_sanitise_tag_and_format_holes() {
        assert_eq!(sanitize_display_text("a\u{2065}b\u{e0080}c", 80), "abc");
    }
}
