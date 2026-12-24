//! Multitasking / window settings model: snap layouts, Alt-Tab,
//! workspaces (virtual desktops), tiling, titlebar shake, per-desktop
//! backgrounds, and agent window-action permissions with audit config.
//!
//! Pure std, no dependencies, no I/O: this is the model a settings
//! page renders and a compositor/shell backend consumes. Persistence
//! is a plain `key=value` text form ([`MultitaskingSettings::to_text`]
//! / [`MultitaskingSettings::parse`]) the caller stores wherever it
//! keeps shell config; unknown keys are ignored and invalid values
//! fall back or clamp, so a hand-edited file can never produce an
//! unsafe or unusable configuration.
//!
//! Safety invariants enforced by [`MultitaskingSettings::sanitized`]
//! and reported by [`MultitaskingSettings::validate`]:
//! - an agent's `close window` / `change settings` permission is
//!   capped at `Ask` (never silently `Allow`);
//! - the agent default permission is capped at `Ask`;
//! - audit logging is forced on while any agent action is `Allow`;
//! - window titles are excluded from audit entries unless opted in.

// ------------------------------------------------------------------
// Geometry
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            x,
            y,
            w: w.max(0),
            h: h.max(0),
        }
    }
    pub fn right(self) -> i32 {
        self.x.saturating_add(self.w)
    }
    pub fn bottom(self) -> i32 {
        self.y.saturating_add(self.h)
    }
    /// Shrink by `px` on every side (never below zero size).
    pub fn inset(self, px: i32) -> Rect {
        let px = px.max(0);
        Rect::new(
            self.x.saturating_add(px),
            self.y.saturating_add(px),
            self.w.saturating_sub(px.saturating_mul(2)),
            self.h.saturating_sub(px.saturating_mul(2)),
        )
    }
    pub fn overlaps(self, other: Rect) -> bool {
        self.x < other.right()
            && other.x < self.right()
            && self.y < other.bottom()
            && other.y < self.bottom()
    }
    pub fn contains(self, other: Rect) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.right() <= self.right()
            && other.bottom() <= self.bottom()
    }
}

// ------------------------------------------------------------------
// Snap layouts
// ------------------------------------------------------------------

/// One zone of a snap layout, in permille (0..=1000) of the work area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneFrac {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

const fn zone(x: u16, y: u16, w: u16, h: u16) -> ZoneFrac {
    ZoneFrac { x, y, w, h }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapLayout {
    pub id: &'static str,
    pub label: &'static str,
    pub zones: &'static [ZoneFrac],
}

pub const SNAP_LAYOUTS: &[SnapLayout] = &[
    SnapLayout {
        id: "halves",
        label: "Halves",
        zones: &[zone(0, 0, 500, 1000), zone(500, 0, 500, 1000)],
    },
    SnapLayout {
        id: "thirds",
        label: "Thirds",
        zones: &[
            zone(0, 0, 334, 1000),
            zone(334, 0, 333, 1000),
            zone(667, 0, 333, 1000),
        ],
    },
    SnapLayout {
        id: "quarters",
        label: "Quarters",
        zones: &[
            zone(0, 0, 500, 500),
            zone(500, 0, 500, 500),
            zone(0, 500, 500, 500),
            zone(500, 500, 500, 500),
        ],
    },
    SnapLayout {
        id: "main-left",
        label: "Main + side",
        zones: &[zone(0, 0, 667, 1000), zone(667, 0, 333, 1000)],
    },
    SnapLayout {
        id: "main-right",
        label: "Side + main",
        zones: &[zone(0, 0, 333, 1000), zone(333, 0, 667, 1000)],
    },
    SnapLayout {
        id: "six-grid",
        label: "Six grid",
        zones: &[
            zone(0, 0, 334, 500),
            zone(334, 0, 333, 500),
            zone(667, 0, 333, 500),
            zone(0, 500, 334, 500),
            zone(334, 500, 333, 500),
            zone(667, 500, 333, 500),
        ],
    },
    SnapLayout {
        id: "stacked",
        label: "Stacked",
        zones: &[zone(0, 0, 1000, 500), zone(0, 500, 1000, 500)],
    },
];

pub fn snap_layout(id: &str) -> Option<&'static SnapLayout> {
    SNAP_LAYOUTS.iter().find(|l| l.id == id)
}

/// A layout is well-formed when every zone is inside the work area,
/// non-empty, and no two zones overlap.
pub fn layout_is_valid(layout: &SnapLayout) -> bool {
    if layout.zones.is_empty() {
        return false;
    }
    for (i, z) in layout.zones.iter().enumerate() {
        if z.w == 0 || z.h == 0 || z.x as u32 + z.w as u32 > 1000 || z.y as u32 + z.h as u32 > 1000
        {
            return false;
        }
        for o in &layout.zones[i + 1..] {
            let overlap = u32::from(z.x) < u32::from(o.x) + u32::from(o.w)
                && u32::from(o.x) < u32::from(z.x) + u32::from(z.w)
                && u32::from(z.y) < u32::from(o.y) + u32::from(o.h)
                && u32::from(o.y) < u32::from(z.y) + u32::from(z.h);
            if overlap {
                return false;
            }
        }
    }
    true
}

/// `origin + size * num / den` in i64, clamped to i32: a forged
/// work area (x near i32::MAX, w = i32::MAX) must saturate, never
/// panic on multiply/add overflow.
fn scaled_edge(origin: i32, size: i32, num: i64, den: i64) -> i32 {
    let v = i64::from(origin) + i64::from(size.max(0)) * num / den;
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// Pixel rects for a layout inside `work_area`, with `gap_px` between
/// neighbouring zones (each zone insets by half the gap).
pub fn snap_rects(layout_id: &str, work_area: Rect, gap_px: i32) -> Vec<Rect> {
    let Some(layout) = snap_layout(layout_id) else {
        return Vec::new();
    };
    let half = gap_px.clamp(0, 64) / 2;
    layout
        .zones
        .iter()
        .map(|z| {
            let x = scaled_edge(work_area.x, work_area.w, i64::from(z.x), 1000);
            let y = scaled_edge(work_area.y, work_area.h, i64::from(z.y), 1000);
            let r = scaled_edge(
                work_area.x,
                work_area.w,
                i64::from(z.x) + i64::from(z.w),
                1000,
            );
            let b = scaled_edge(
                work_area.y,
                work_area.h,
                i64::from(z.y) + i64::from(z.h),
                1000,
            );
            Rect::new(x, y, r.saturating_sub(x), b.saturating_sub(y)).inset(half)
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq)]
pub struct SnapSettings {
    pub enabled: bool,
    /// After snapping one window, suggest windows for the free zones.
    pub snap_assist: bool,
    /// Show the layout picker when hovering the maximize button.
    pub show_layouts_on_hover: bool,
    pub hover_delay_ms: u32,
    pub drag_to_edge: bool,
    pub drag_to_corner: bool,
    pub keyboard_shortcuts: bool,
    pub gap_px: i32,
    /// Restore the pre-snap size when a snapped window is dragged away.
    pub remember_pre_snap_size: bool,
    /// Enabled layout ids, in picker order.
    pub layouts: Vec<String>,
}

impl Default for SnapSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            snap_assist: true,
            show_layouts_on_hover: true,
            hover_delay_ms: 400,
            drag_to_edge: true,
            drag_to_corner: true,
            keyboard_shortcuts: true,
            gap_px: 0,
            remember_pre_snap_size: true,
            layouts: ["halves", "thirds", "quarters", "main-left"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }
}

// ------------------------------------------------------------------
// Alt-Tab
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AltTabScope {
    CurrentDesktop,
    AllDesktops,
    CurrentApp,
}

impl AltTabScope {
    pub const ALL: [AltTabScope; 3] = [
        AltTabScope::CurrentDesktop,
        AltTabScope::AllDesktops,
        AltTabScope::CurrentApp,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AltTabScope::CurrentDesktop => "Current desktop",
            AltTabScope::AllDesktops => "All desktops",
            AltTabScope::CurrentApp => "Current app",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            AltTabScope::CurrentDesktop => "current-desktop",
            AltTabScope::AllDesktops => "all-desktops",
            AltTabScope::CurrentApp => "current-app",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AltTabOrder {
    /// Most recently used first (classic Alt-Tab).
    Mru,
    Alphabetical,
    /// Oldest window first.
    Creation,
}

impl AltTabOrder {
    pub const ALL: [AltTabOrder; 3] = [
        AltTabOrder::Mru,
        AltTabOrder::Alphabetical,
        AltTabOrder::Creation,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AltTabOrder::Mru => "Most recent",
            AltTabOrder::Alphabetical => "Alphabetical",
            AltTabOrder::Creation => "Oldest first",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            AltTabOrder::Mru => "mru",
            AltTabOrder::Alphabetical => "alphabetical",
            AltTabOrder::Creation => "creation",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AltTabSettings {
    pub enabled: bool,
    pub scope: AltTabScope,
    pub order: AltTabOrder,
    pub show_thumbnails: bool,
    pub thumbnail_width_px: u32,
    /// Delay before the switcher appears (quick tap = previous window).
    pub delay_ms: u32,
    pub wrap_around: bool,
    pub include_minimized: bool,
    /// Only windows on the monitor where the switcher opened.
    pub per_monitor: bool,
}

impl Default for AltTabSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            scope: AltTabScope::AllDesktops,
            order: AltTabOrder::Mru,
            show_thumbnails: true,
            thumbnail_width_px: 220,
            delay_ms: 0,
            wrap_around: true,
            include_minimized: true,
            per_monitor: false,
        }
    }
}

/// Minimal window description the switcher ordering needs.
#[derive(Clone, Debug, PartialEq)]
pub struct WindowRef {
    pub id: u64,
    pub title: String,
    pub app: String,
    pub desktop: usize,
    pub minimized: bool,
    pub last_used_ms: i64,
    pub created_ms: i64,
}

/// Window ids in switcher order for the given settings/context.
pub fn order_windows(
    windows: &[WindowRef],
    s: &AltTabSettings,
    current_desktop: usize,
    current_app: Option<&str>,
) -> Vec<u64> {
    if !s.enabled {
        return Vec::new();
    }
    let mut picked: Vec<&WindowRef> = windows
        .iter()
        .filter(|w| s.include_minimized || !w.minimized)
        .filter(|w| match s.scope {
            AltTabScope::AllDesktops => true,
            AltTabScope::CurrentDesktop => w.desktop == current_desktop,
            AltTabScope::CurrentApp => current_app.is_some_and(|a| a == w.app),
        })
        .collect();
    match s.order {
        AltTabOrder::Mru => {
            picked.sort_by(|a, b| b.last_used_ms.cmp(&a.last_used_ms).then(a.id.cmp(&b.id)))
        }
        AltTabOrder::Creation => {
            picked.sort_by(|a, b| a.created_ms.cmp(&b.created_ms).then(a.id.cmp(&b.id)))
        }
        AltTabOrder::Alphabetical => picked.sort_by(|a, b| {
            a.app
                .to_lowercase()
                .cmp(&b.app.to_lowercase())
                .then(a.title.to_lowercase().cmp(&b.title.to_lowercase()))
                .then(a.id.cmp(&b.id))
        }),
    }
    picked.iter().map(|w| w.id).collect()
}

/// Next selection index in the switcher; `None` when there is nothing
/// to select or movement would leave the list without wrapping.
pub fn alt_tab_step(current: usize, delta: i32, len: usize, wrap: bool) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let next = current as i64 + delta as i64;
    if wrap {
        Some(next.rem_euclid(len as i64) as usize)
    } else if (0..len as i64).contains(&next) {
        Some(next as usize)
    } else {
        None
    }
}

// ------------------------------------------------------------------
// Workspaces / virtual desktops
// ------------------------------------------------------------------

pub const MAX_DESKTOPS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceMode {
    /// Desktops are created/removed on demand.
    Dynamic,
    Fixed,
}

impl WorkspaceMode {
    pub const ALL: [WorkspaceMode; 2] = [WorkspaceMode::Dynamic, WorkspaceMode::Fixed];
    pub fn label(self) -> &'static str {
        match self {
            WorkspaceMode::Dynamic => "Dynamic",
            WorkspaceMode::Fixed => "Fixed number",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            WorkspaceMode::Dynamic => "dynamic",
            WorkspaceMode::Fixed => "fixed",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskbarScope {
    CurrentDesktop,
    AllDesktops,
}

impl TaskbarScope {
    pub const ALL: [TaskbarScope; 2] = [TaskbarScope::CurrentDesktop, TaskbarScope::AllDesktops];
    pub fn label(self) -> &'static str {
        match self {
            TaskbarScope::CurrentDesktop => "Current desktop only",
            TaskbarScope::AllDesktops => "All desktops",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            TaskbarScope::CurrentDesktop => "current-desktop",
            TaskbarScope::AllDesktops => "all-desktops",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct WorkspaceSettings {
    pub mode: WorkspaceMode,
    /// Desktop count in fixed mode; upper bound in dynamic mode.
    pub count: usize,
    /// Optional names by index; missing entries fall back to
    /// "Desktop N".
    pub names: Vec<String>,
    pub wrap_navigation: bool,
    /// Each monitor has its own desktop set (vs one shared set).
    pub per_monitor: bool,
    pub switch_animation: bool,
    pub taskbar_scope: TaskbarScope,
    /// Pinned taskbar apps appear on every desktop.
    pub pinned_on_all_desktops: bool,
    /// Dynamic mode: drop a desktop when its last window closes
    /// (never the last remaining desktop).
    pub auto_remove_empty: bool,
    /// Remember and restore the last active desktop per monitor.
    pub remember_last_active: bool,
}

impl Default for WorkspaceSettings {
    fn default() -> Self {
        Self {
            mode: WorkspaceMode::Dynamic,
            count: 4,
            names: Vec::new(),
            wrap_navigation: true,
            per_monitor: false,
            switch_animation: true,
            taskbar_scope: TaskbarScope::CurrentDesktop,
            pinned_on_all_desktops: true,
            auto_remove_empty: true,
            remember_last_active: true,
        }
    }
}

impl WorkspaceSettings {
    pub fn name_for(&self, index: usize) -> String {
        match self.names.get(index) {
            Some(n) if !n.trim().is_empty() => n.clone(),
            _ => format!("Desktop {}", index + 1),
        }
    }
    /// Desktop reached by moving `delta` from `current`, honouring
    /// wrap; `None` when the move would leave the range.
    pub fn switch_target(&self, current: usize, delta: i32, live_count: usize) -> Option<usize> {
        let n = live_count.clamp(1, MAX_DESKTOPS);
        let next = current as i64 + delta as i64;
        if self.wrap_navigation {
            Some(next.rem_euclid(n as i64) as usize)
        } else if (0..n as i64).contains(&next) {
            Some(next as usize)
        } else {
            None
        }
    }
}

// ------------------------------------------------------------------
// Tiling
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TilingMode {
    Floating,
    Tiling,
    /// Tile by default; dialogs and opted-out windows float.
    Hybrid,
}

impl TilingMode {
    pub const ALL: [TilingMode; 3] = [TilingMode::Floating, TilingMode::Tiling, TilingMode::Hybrid];
    pub fn label(self) -> &'static str {
        match self {
            TilingMode::Floating => "Floating",
            TilingMode::Tiling => "Tiling",
            TilingMode::Hybrid => "Hybrid",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            TilingMode::Floating => "floating",
            TilingMode::Tiling => "tiling",
            TilingMode::Hybrid => "hybrid",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TilingAlgorithm {
    MasterStack,
    Columns,
    Grid,
    Bsp,
    Monocle,
}

impl TilingAlgorithm {
    pub const ALL: [TilingAlgorithm; 5] = [
        TilingAlgorithm::MasterStack,
        TilingAlgorithm::Columns,
        TilingAlgorithm::Grid,
        TilingAlgorithm::Bsp,
        TilingAlgorithm::Monocle,
    ];
    pub fn label(self) -> &'static str {
        match self {
            TilingAlgorithm::MasterStack => "Master + stack",
            TilingAlgorithm::Columns => "Columns",
            TilingAlgorithm::Grid => "Grid",
            TilingAlgorithm::Bsp => "Binary split",
            TilingAlgorithm::Monocle => "Monocle (full)",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            TilingAlgorithm::MasterStack => "master-stack",
            TilingAlgorithm::Columns => "columns",
            TilingAlgorithm::Grid => "grid",
            TilingAlgorithm::Bsp => "bsp",
            TilingAlgorithm::Monocle => "monocle",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewWindowPlacement {
    Master,
    StackEnd,
    AfterFocused,
}

impl NewWindowPlacement {
    pub const ALL: [NewWindowPlacement; 3] = [
        NewWindowPlacement::Master,
        NewWindowPlacement::StackEnd,
        NewWindowPlacement::AfterFocused,
    ];
    pub fn label(self) -> &'static str {
        match self {
            NewWindowPlacement::Master => "As master",
            NewWindowPlacement::StackEnd => "End of stack",
            NewWindowPlacement::AfterFocused => "After focused",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            NewWindowPlacement::Master => "master",
            NewWindowPlacement::StackEnd => "stack-end",
            NewWindowPlacement::AfterFocused => "after-focused",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TilingSettings {
    /// Mirrors `mode != Floating` after sanitizing/applying.
    pub enabled: bool,
    pub mode: TilingMode,
    pub algorithm: TilingAlgorithm,
    pub inner_gap_px: i32,
    pub outer_gap_px: i32,
    /// Master area share of the width, percent.
    pub master_ratio_pct: u8,
    pub master_count: usize,
    pub border_width_px: i32,
    pub focus_follows_mouse: bool,
    pub focus_delay_ms: u32,
    pub new_window: NewWindowPlacement,
    /// No outer gap when a single window is tiled.
    pub smart_gaps: bool,
    /// Dialogs/popups float even in tiling mode.
    pub float_dialogs: bool,
}

impl Default for TilingSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: TilingMode::Floating,
            algorithm: TilingAlgorithm::MasterStack,
            inner_gap_px: 8,
            outer_gap_px: 8,
            master_ratio_pct: 55,
            master_count: 1,
            border_width_px: 2,
            focus_follows_mouse: false,
            focus_delay_ms: 0,
            new_window: NewWindowPlacement::StackEnd,
            smart_gaps: true,
            float_dialogs: true,
        }
    }
}

fn split_columns(area: Rect, n: usize) -> Vec<Rect> {
    (0..n)
        .map(|i| {
            let x = scaled_edge(area.x, area.w, i as i64, n as i64);
            let r = scaled_edge(area.x, area.w, (i + 1) as i64, n as i64);
            Rect::new(x, area.y, r.saturating_sub(x), area.h)
        })
        .collect()
}

fn split_rows(area: Rect, n: usize) -> Vec<Rect> {
    (0..n)
        .map(|i| {
            let y = scaled_edge(area.y, area.h, i as i64, n as i64);
            let b = scaled_edge(area.y, area.h, (i + 1) as i64, n as i64);
            Rect::new(area.x, y, area.w, b.saturating_sub(y))
        })
        .collect()
}

fn bsp(area: Rect, n: usize, depth: usize, out: &mut Vec<Rect>) {
    if n == 0 {
        return;
    }
    if n == 1 {
        out.push(area);
        return;
    }
    // Split the longer side (ties alternate by depth) in half; the
    // first half takes the ceiling share of windows.
    let first = (n + 1) / 2;
    let vertical = area.w > area.h || (area.w == area.h && depth % 2 == 0);
    if vertical {
        let w = area.w / 2;
        bsp(Rect::new(area.x, area.y, w, area.h), first, depth + 1, out);
        bsp(
            Rect::new(area.x.saturating_add(w), area.y, area.w - w, area.h),
            n - first,
            depth + 1,
            out,
        );
    } else {
        let h = area.h / 2;
        bsp(Rect::new(area.x, area.y, area.w, h), first, depth + 1, out);
        bsp(
            Rect::new(area.x, area.y.saturating_add(h), area.w, area.h - h),
            n - first,
            depth + 1,
            out,
        );
    }
}

/// Tile rects for `n` windows in `work_area`. Monocle returns `n`
/// full-area rects (they intentionally overlap); every other
/// algorithm returns non-overlapping rects inside the work area.
pub fn tiling_rects(s: &TilingSettings, work_area: Rect, n: usize) -> Vec<Rect> {
    if n == 0 {
        return Vec::new();
    }
    let outer = if s.smart_gaps && n == 1 {
        0
    } else {
        s.outer_gap_px.clamp(0, 64)
    };
    let area = work_area.inset(outer);
    let cells: Vec<Rect> = match s.algorithm {
        TilingAlgorithm::Monocle => vec![area; n],
        TilingAlgorithm::Columns => split_columns(area, n),
        TilingAlgorithm::Grid => {
            let cols = (n as f64).sqrt().ceil() as usize;
            let rows = n.div_ceil(cols);
            let mut v = Vec::with_capacity(n);
            for (r, row) in split_rows(area, rows).into_iter().enumerate() {
                let in_row = if r + 1 == rows { n - cols * r } else { cols };
                v.extend(split_columns(row, in_row));
            }
            v
        }
        TilingAlgorithm::Bsp => {
            let mut v = Vec::with_capacity(n);
            bsp(area, n, 0, &mut v);
            v
        }
        TilingAlgorithm::MasterStack => {
            let masters = s.master_count.clamp(1, 4).min(n);
            if masters == n {
                split_columns(area, n)
            } else {
                let mw = (i64::from(area.w.max(0)) * i64::from(s.master_ratio_pct.clamp(20, 80))
                    / 100) as i32;
                let mut v = split_rows(Rect::new(area.x, area.y, mw, area.h), masters);
                v.extend(split_rows(
                    Rect::new(area.x.saturating_add(mw), area.y, area.w - mw, area.h),
                    n - masters,
                ));
                v
            }
        }
    };
    if s.algorithm == TilingAlgorithm::Monocle {
        return cells;
    }
    let half = s.inner_gap_px.clamp(0, 64) / 2;
    cells.iter().map(|c| c.inset(half)).collect()
}

// ------------------------------------------------------------------
// Titlebar shake
// ------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct ShakeSettings {
    pub enabled: bool,
    /// Minimum horizontal travel (px) for a movement to count as one
    /// leg of the shake.
    pub threshold_px: i32,
    /// Direction reversals required to trigger.
    pub required_reversals: u32,
    /// All reversals must happen inside this window.
    pub window_ms: u32,
    /// Minimize every other window on the desktop when triggered.
    pub minimize_others: bool,
    /// Shaking again restores the minimized windows.
    pub restore_on_second_shake: bool,
    pub exclude_always_on_top: bool,
    pub exclude_pinned: bool,
}

impl Default for ShakeSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold_px: 40,
            required_reversals: 3,
            window_ms: 800,
            minimize_others: true,
            restore_on_second_shake: true,
            exclude_always_on_top: true,
            exclude_pinned: true,
        }
    }
}

/// Pure shake-gesture detector: feed titlebar x positions with
/// timestamps while dragging; returns true once per detected shake.
#[derive(Clone, Debug, Default)]
pub struct ShakeDetector {
    anchor_x: Option<i32>,
    last_dir: i32,
    reversals: u32,
    first_ms: i64,
}

impl ShakeDetector {
    pub fn reset(&mut self) {
        *self = ShakeDetector::default();
    }
    pub fn feed(&mut self, x: i32, now_ms: i64, s: &ShakeSettings) -> bool {
        if !s.enabled {
            self.reset();
            return false;
        }
        let Some(anchor) = self.anchor_x else {
            self.anchor_x = Some(x);
            self.first_ms = now_ms;
            return false;
        };
        let dx = x - anchor;
        if dx.abs() < s.threshold_px.max(1) {
            return false;
        }
        let dir = dx.signum();
        // A stale partial shake restarts the count from this leg.
        if now_ms - self.first_ms > s.window_ms as i64 {
            self.reversals = 0;
            self.last_dir = 0;
            self.first_ms = now_ms;
        }
        if self.last_dir != 0 && dir != self.last_dir {
            self.reversals += 1;
            if self.reversals == 1 {
                self.first_ms = now_ms;
            }
        }
        self.last_dir = dir;
        self.anchor_x = Some(x);
        if self.reversals >= s.required_reversals.max(1) {
            self.reset();
            return true;
        }
        false
    }
}

// ------------------------------------------------------------------
// Virtual-desktop backgrounds
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundMode {
    SameEverywhere,
    PerDesktop,
    Slideshow,
}

impl BackgroundMode {
    pub const ALL: [BackgroundMode; 3] = [
        BackgroundMode::SameEverywhere,
        BackgroundMode::PerDesktop,
        BackgroundMode::Slideshow,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BackgroundMode::SameEverywhere => "Same on all desktops",
            BackgroundMode::PerDesktop => "Different per desktop",
            BackgroundMode::Slideshow => "Slideshow",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            BackgroundMode::SameEverywhere => "same",
            BackgroundMode::PerDesktop => "per-desktop",
            BackgroundMode::Slideshow => "slideshow",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundFit {
    Fill,
    Fit,
    Stretch,
    Center,
    Tile,
}

impl BackgroundFit {
    pub const ALL: [BackgroundFit; 5] = [
        BackgroundFit::Fill,
        BackgroundFit::Fit,
        BackgroundFit::Stretch,
        BackgroundFit::Center,
        BackgroundFit::Tile,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BackgroundFit::Fill => "Fill",
            BackgroundFit::Fit => "Fit",
            BackgroundFit::Stretch => "Stretch",
            BackgroundFit::Center => "Center",
            BackgroundFit::Tile => "Tile",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            BackgroundFit::Fill => "fill",
            BackgroundFit::Fit => "fit",
            BackgroundFit::Stretch => "stretch",
            BackgroundFit::Center => "center",
            BackgroundFit::Tile => "tile",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundTransition {
    None,
    Fade,
    Slide,
}

impl BackgroundTransition {
    pub const ALL: [BackgroundTransition; 3] = [
        BackgroundTransition::None,
        BackgroundTransition::Fade,
        BackgroundTransition::Slide,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BackgroundTransition::None => "None",
            BackgroundTransition::Fade => "Fade",
            BackgroundTransition::Slide => "Slide",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            BackgroundTransition::None => "none",
            BackgroundTransition::Fade => "fade",
            BackgroundTransition::Slide => "slide",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

/// Wallpaper for one desktop. `wallpaper` is a built-in id (e.g.
/// "deep-sea") or a local path; it may not contain `;`, `|` or
/// whitespace so the text form stays unambiguous.
#[derive(Clone, Debug, PartialEq)]
pub struct DesktopBackground {
    pub desktop: usize,
    pub wallpaper: String,
    pub fit: BackgroundFit,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BackgroundSettings {
    pub mode: BackgroundMode,
    pub default_wallpaper: String,
    pub fit: BackgroundFit,
    pub transition: BackgroundTransition,
    pub slideshow_interval_min: u32,
    pub slideshow_shuffle: bool,
    pub per_desktop: Vec<DesktopBackground>,
}

impl Default for BackgroundSettings {
    fn default() -> Self {
        Self {
            mode: BackgroundMode::SameEverywhere,
            default_wallpaper: "deep-sea".into(),
            fit: BackgroundFit::Fill,
            transition: BackgroundTransition::Fade,
            slideshow_interval_min: 30,
            slideshow_shuffle: false,
            per_desktop: Vec::new(),
        }
    }
}

impl BackgroundSettings {
    /// (wallpaper, fit) for a desktop, falling back to the default
    /// unless per-desktop mode has an entry for it.
    pub fn for_desktop(&self, desktop: usize) -> (String, BackgroundFit) {
        if self.mode == BackgroundMode::PerDesktop {
            if let Some(e) = self.per_desktop.iter().find(|e| e.desktop == desktop) {
                return (e.wallpaper.clone(), e.fit);
            }
        }
        (self.default_wallpaper.clone(), self.fit)
    }
    pub fn set_for_desktop(&mut self, desktop: usize, wallpaper: &str, fit: BackgroundFit) {
        match self.per_desktop.iter_mut().find(|e| e.desktop == desktop) {
            Some(e) => {
                e.wallpaper = wallpaper.to_string();
                e.fit = fit;
            }
            None => self.per_desktop.push(DesktopBackground {
                desktop,
                wallpaper: wallpaper.to_string(),
                fit,
            }),
        }
        self.per_desktop.sort_by_key(|e| e.desktop);
    }
}

fn valid_wallpaper(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c == ';' || c == '|' || c == '=')
}

// ------------------------------------------------------------------
// Agent actions, permissions, audit
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    FocusWindow,
    MoveWindow,
    ResizeWindow,
    SnapWindow,
    SwitchDesktop,
    MoveWindowToDesktop,
    MinimizeWindow,
    CloseWindow,
    LaunchApp,
    ChangeSettings,
    ReadWindowTitles,
    ScreenshotDesktop,
}

impl AgentAction {
    pub const ALL: [AgentAction; 12] = [
        AgentAction::FocusWindow,
        AgentAction::MoveWindow,
        AgentAction::ResizeWindow,
        AgentAction::SnapWindow,
        AgentAction::SwitchDesktop,
        AgentAction::MoveWindowToDesktop,
        AgentAction::MinimizeWindow,
        AgentAction::CloseWindow,
        AgentAction::LaunchApp,
        AgentAction::ChangeSettings,
        AgentAction::ReadWindowTitles,
        AgentAction::ScreenshotDesktop,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AgentAction::FocusWindow => "Focus window",
            AgentAction::MoveWindow => "Move window",
            AgentAction::ResizeWindow => "Resize window",
            AgentAction::SnapWindow => "Snap window",
            AgentAction::SwitchDesktop => "Switch desktop",
            AgentAction::MoveWindowToDesktop => "Move window to desktop",
            AgentAction::MinimizeWindow => "Minimize window",
            AgentAction::CloseWindow => "Close window",
            AgentAction::LaunchApp => "Launch app",
            AgentAction::ChangeSettings => "Change settings",
            AgentAction::ReadWindowTitles => "Read window titles",
            AgentAction::ScreenshotDesktop => "Screenshot desktop",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            AgentAction::FocusWindow => "focus-window",
            AgentAction::MoveWindow => "move-window",
            AgentAction::ResizeWindow => "resize-window",
            AgentAction::SnapWindow => "snap-window",
            AgentAction::SwitchDesktop => "switch-desktop",
            AgentAction::MoveWindowToDesktop => "move-window-to-desktop",
            AgentAction::MinimizeWindow => "minimize-window",
            AgentAction::CloseWindow => "close-window",
            AgentAction::LaunchApp => "launch-app",
            AgentAction::ChangeSettings => "change-settings",
            AgentAction::ReadWindowTitles => "read-window-titles",
            AgentAction::ScreenshotDesktop => "screenshot-desktop",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
    /// Destructive / policy-changing actions may never be silently
    /// allowed; they cap at `Ask`.
    pub fn capped_at_ask(self) -> bool {
        matches!(self, AgentAction::CloseWindow | AgentAction::ChangeSettings)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Permission {
    Deny,
    Ask,
    Allow,
}

impl Permission {
    pub const ALL: [Permission; 3] = [Permission::Deny, Permission::Ask, Permission::Allow];
    pub fn label(self) -> &'static str {
        match self {
            Permission::Deny => "Deny",
            Permission::Ask => "Ask first",
            Permission::Allow => "Allow",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Deny => "deny",
            Permission::Ask => "ask",
            Permission::Allow => "allow",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
    fn capped(self, cap: Permission) -> Permission {
        self.min(cap)
    }
}

/// How far an agent's window actions may reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentScope {
    /// Only windows the agent itself launched.
    OwnWindows,
    CurrentDesktop,
    AllDesktops,
}

impl AgentScope {
    pub const ALL: [AgentScope; 3] = [
        AgentScope::OwnWindows,
        AgentScope::CurrentDesktop,
        AgentScope::AllDesktops,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AgentScope::OwnWindows => "Its own windows",
            AgentScope::CurrentDesktop => "Current desktop",
            AgentScope::AllDesktops => "All desktops",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            AgentScope::OwnWindows => "own-windows",
            AgentScope::CurrentDesktop => "current-desktop",
            AgentScope::AllDesktops => "all-desktops",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Ask => "ask",
            Decision::Deny => "deny",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgentSettings {
    /// Master switch: no agent window actions at all when off.
    pub enabled: bool,
    pub scope: AgentScope,
    /// Permission for actions without an explicit entry (capped at Ask).
    pub default_permission: Permission,
    pub per_action: Vec<(AgentAction, Permission)>,
    /// Extra confirmation before closing even when granted in-session.
    pub confirm_close: bool,
    /// How long an "allow for this session" answer lasts; 0 = ask
    /// every time.
    pub session_grant_minutes: u32,
    /// Agent may act while its own window is not focused.
    pub allow_in_background: bool,
}

impl Default for AgentSettings {
    fn default() -> Self {
        use AgentAction as A;
        use Permission as P;
        Self {
            enabled: false,
            scope: AgentScope::CurrentDesktop,
            default_permission: P::Ask,
            per_action: vec![
                (A::FocusWindow, P::Ask),
                (A::MoveWindow, P::Ask),
                (A::ResizeWindow, P::Ask),
                (A::SnapWindow, P::Ask),
                (A::SwitchDesktop, P::Ask),
                (A::MoveWindowToDesktop, P::Ask),
                (A::MinimizeWindow, P::Ask),
                (A::CloseWindow, P::Ask),
                (A::LaunchApp, P::Ask),
                (A::ChangeSettings, P::Deny),
                (A::ReadWindowTitles, P::Ask),
                (A::ScreenshotDesktop, P::Deny),
            ],
            confirm_close: true,
            session_grant_minutes: 30,
            allow_in_background: false,
        }
    }
}

impl AgentSettings {
    pub fn permission_for(&self, action: AgentAction) -> Permission {
        self.per_action
            .iter()
            .find(|(a, _)| *a == action)
            .map(|(_, p)| *p)
            .unwrap_or(self.default_permission)
    }
    pub fn set_permission(&mut self, action: AgentAction, permission: Permission) {
        match self.per_action.iter_mut().find(|(a, _)| *a == action) {
            Some(e) => e.1 = permission,
            None => self.per_action.push((action, permission)),
        }
        self.per_action.sort_by_key(|(a, _)| *a);
    }
    pub fn any_allow(&self) -> bool {
        self.enabled
            && AgentAction::ALL
                .iter()
                .any(|a| self.permission_for(*a) == Permission::Allow)
    }
    /// Decide one attempted action. `target` is the scope the target
    /// window sits in relative to the agent; reaching beyond the
    /// configured scope is denied outright, and capped actions never
    /// resolve to a silent allow.
    pub fn decide(&self, action: AgentAction, target: AgentScope) -> Decision {
        if !self.enabled || target > self.scope {
            return Decision::Deny;
        }
        let mut p = self.permission_for(action);
        if action.capped_at_ask() {
            p = p.capped(Permission::Ask);
        }
        if action == AgentAction::CloseWindow && self.confirm_close {
            p = p.capped(Permission::Ask);
        }
        match p {
            Permission::Allow => Decision::Allow,
            Permission::Ask => Decision::Ask,
            Permission::Deny => Decision::Deny,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditExportFormat {
    Text,
    JsonLines,
}

impl AuditExportFormat {
    pub const ALL: [AuditExportFormat; 2] = [AuditExportFormat::Text, AuditExportFormat::JsonLines];
    pub fn label(self) -> &'static str {
        match self {
            AuditExportFormat::Text => "Text",
            AuditExportFormat::JsonLines => "JSON lines",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            AuditExportFormat::Text => "text",
            AuditExportFormat::JsonLines => "json-lines",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditSettings {
    pub enabled: bool,
    pub retention_days: u32,
    pub max_entries: usize,
    pub log_allowed: bool,
    pub log_asked: bool,
    pub log_denied: bool,
    /// Opt-in: window titles can contain document names, so they are
    /// excluded from audit entries by default.
    pub include_window_titles: bool,
    /// Replace filesystem paths in entry details with `[path]`.
    pub redact_paths: bool,
    pub export_format: AuditExportFormat,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 30,
            max_entries: 10_000,
            log_allowed: true,
            log_asked: true,
            log_denied: true,
            include_window_titles: false,
            redact_paths: true,
            export_format: AuditExportFormat::Text,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub timestamp_ms: i64,
    pub agent_id: String,
    pub action: AgentAction,
    pub decision: Decision,
    pub window_title: Option<String>,
    pub detail: String,
}

/// Replace path-like tokens (`/home/...`, `~/...`) with `[path]`.
pub fn redact_paths(text: &str) -> String {
    text.split_whitespace()
        .map(|tok| {
            let core = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ','));
            if (core.starts_with('/') && core.len() > 1) || core.starts_with("~/") {
                "[path]"
            } else {
                tok
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Clone, Debug, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    /// Record one decision per the audit config (redaction, which
    /// decisions are logged, retention + size caps). Returns whether
    /// an entry was stored.
    pub fn record(
        &mut self,
        s: &AuditSettings,
        timestamp_ms: i64,
        agent_id: &str,
        action: AgentAction,
        decision: Decision,
        window_title: Option<&str>,
        detail: &str,
    ) -> bool {
        if !s.enabled {
            return false;
        }
        let wanted = match decision {
            Decision::Allow => s.log_allowed,
            Decision::Ask => s.log_asked,
            Decision::Deny => s.log_denied,
        };
        if !wanted {
            return false;
        }
        self.entries.push(AuditEntry {
            timestamp_ms,
            agent_id: agent_id.chars().take(64).collect(),
            action,
            decision,
            window_title: if s.include_window_titles {
                window_title.map(|t| t.chars().take(200).collect())
            } else {
                None
            },
            detail: if s.redact_paths {
                redact_paths(detail)
            } else {
                detail.to_string()
            },
        });
        self.prune(s, timestamp_ms);
        true
    }
    pub fn prune(&mut self, s: &AuditSettings, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(s.retention_days as i64 * 86_400_000);
        self.entries.retain(|e| e.timestamp_ms >= cutoff);
        let max = s.max_entries.max(1);
        if self.entries.len() > max {
            self.entries.drain(..self.entries.len() - max);
        }
    }
    /// One line per entry in the configured export format. Fields are
    /// escaped so a title/detail can never forge extra entries.
    pub fn export(&self, s: &AuditSettings) -> String {
        let esc = |v: &str| {
            v.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        };
        let mut out = String::new();
        for e in &self.entries {
            match s.export_format {
                AuditExportFormat::Text => out.push_str(&format!(
                    "{} {} {} {} {}\n",
                    e.timestamp_ms,
                    esc(&e.agent_id),
                    e.action.as_str(),
                    e.decision.as_str(),
                    esc(&e.detail)
                )),
                AuditExportFormat::JsonLines => out.push_str(&format!(
                    "{{\"ts\":{},\"agent\":\"{}\",\"action\":\"{}\",\"decision\":\"{}\",\"title\":{},\"detail\":\"{}\"}}\n",
                    e.timestamp_ms,
                    esc(&e.agent_id),
                    e.action.as_str(),
                    e.decision.as_str(),
                    match &e.window_title {
                        Some(t) => format!("\"{}\"", esc(t)),
                        None => "null".to_string(),
                    },
                    esc(&e.detail)
                )),
            }
        }
        out
    }
}

// ------------------------------------------------------------------
// Whole settings, validation, text form
// ------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MultitaskingSettings {
    pub snap: SnapSettings,
    pub alt_tab: AltTabSettings,
    pub workspaces: WorkspaceSettings,
    pub tiling: TilingSettings,
    pub shake: ShakeSettings,
    pub backgrounds: BackgroundSettings,
    pub agent: AgentSettings,
    pub audit: AuditSettings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ValidationIssue {
    pub field: &'static str,
    pub severity: Severity,
    pub message: String,
}

impl MultitaskingSettings {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut v: Vec<ValidationIssue> = Vec::new();
        macro_rules! err {
            ($field:expr, $message:expr $(,)?) => {
                v.push(ValidationIssue {
                    field: $field,
                    severity: Severity::Error,
                    message: $message,
                })
            };
        }
        macro_rules! warn {
            ($field:expr, $message:expr $(,)?) => {
                v.push(ValidationIssue {
                    field: $field,
                    severity: Severity::Warning,
                    message: $message,
                })
            };
        }

        // Snap
        if self.snap.hover_delay_ms > 2000 {
            err!("snap.hover_delay_ms", "hover delay above 2000 ms".into());
        }
        if !(0..=32).contains(&self.snap.gap_px) {
            err!("snap.gap_px", "snap gap must be 0..=32 px".into());
        }
        if self.snap.enabled && self.snap.layouts.is_empty() {
            err!("snap.layouts", "snap is on but no layout is enabled".into());
        }
        for (i, id) in self.snap.layouts.iter().enumerate() {
            if snap_layout(id).is_none() {
                err!("snap.layouts", format!("unknown snap layout '{id}'"));
            }
            if self.snap.layouts[..i].contains(id) {
                err!("snap.layouts", format!("duplicate snap layout '{id}'"));
            }
        }

        // Alt-Tab
        if self.alt_tab.delay_ms > 1000 {
            err!("alt_tab.delay_ms", "switcher delay above 1000 ms".into());
        }
        if !(96..=480).contains(&self.alt_tab.thumbnail_width_px) {
            err!(
                "alt_tab.thumbnail_width_px",
                "thumbnail width must be 96..=480 px".into(),
            );
        }

        // Workspaces
        if self.workspaces.count == 0 || self.workspaces.count > MAX_DESKTOPS {
            err!(
                "workspaces.count",
                format!("desktop count must be 1..={MAX_DESKTOPS}"),
            );
        }
        if self.workspaces.names.len() > MAX_DESKTOPS {
            err!("workspaces.names", "too many desktop names".into());
        }
        for (i, name) in self.workspaces.names.iter().enumerate() {
            if name.trim().is_empty() || name.chars().count() > 32 {
                err!(
                    "workspaces.names",
                    format!("desktop {} name is empty or over 32 chars", i + 1),
                );
            }
            if name.contains([',', ';', '=', '\n']) {
                err!(
                    "workspaces.names",
                    format!("desktop {} name contains a reserved character", i + 1),
                );
            }
            if self.workspaces.names[..i]
                .iter()
                .any(|n| n.eq_ignore_ascii_case(name))
            {
                err!(
                    "workspaces.names",
                    format!("duplicate desktop name '{name}'"),
                );
            }
        }

        // Tiling
        if self.tiling.enabled != (self.tiling.mode != TilingMode::Floating) {
            err!(
                "tiling.mode",
                "tiling enabled flag disagrees with tiling mode".into(),
            );
        }
        if !(0..=64).contains(&self.tiling.inner_gap_px)
            || !(0..=64).contains(&self.tiling.outer_gap_px)
        {
            err!("tiling.gaps", "tiling gaps must be 0..=64 px".into());
        }
        if !(20..=80).contains(&self.tiling.master_ratio_pct) {
            err!(
                "tiling.master_ratio_pct",
                "master ratio must be 20..=80%".into(),
            );
        }
        if !(1..=4).contains(&self.tiling.master_count) {
            err!("tiling.master_count", "master count must be 1..=4".into());
        }
        if !(0..=8).contains(&self.tiling.border_width_px) {
            err!("tiling.border_width_px", "border must be 0..=8 px".into());
        }
        if self.tiling.focus_delay_ms > 2000 {
            err!("tiling.focus_delay_ms", "focus delay above 2000 ms".into());
        }

        // Shake
        if !(8..=200).contains(&self.shake.threshold_px) {
            err!(
                "shake.threshold_px",
                "shake threshold must be 8..=200 px".into(),
            );
        }
        if !(2..=8).contains(&self.shake.required_reversals) {
            err!(
                "shake.required_reversals",
                "shake reversals must be 2..=8".into(),
            );
        }
        if !(300..=3000).contains(&self.shake.window_ms) {
            err!(
                "shake.window_ms",
                "shake window must be 300..=3000 ms".into(),
            );
        }
        if self.shake.enabled && !self.shake.minimize_others {
            warn!(
                "shake.minimize_others",
                "shake is on but does not minimize other windows".into(),
            );
        }

        // Backgrounds
        if !valid_wallpaper(&self.backgrounds.default_wallpaper) {
            err!(
                "backgrounds.default_wallpaper",
                "default wallpaper id/path is invalid".into(),
            );
        }
        if self.backgrounds.mode == BackgroundMode::Slideshow
            && !(1..=1440).contains(&self.backgrounds.slideshow_interval_min)
        {
            err!(
                "backgrounds.slideshow_interval_min",
                "slideshow interval must be 1..=1440 minutes".into(),
            );
        }
        if self.backgrounds.mode == BackgroundMode::PerDesktop
            && self.backgrounds.per_desktop.is_empty()
        {
            warn!(
                "backgrounds.per_desktop",
                "per-desktop backgrounds on but none set; default is used".into(),
            );
        }
        for (i, e) in self.backgrounds.per_desktop.iter().enumerate() {
            if e.desktop >= MAX_DESKTOPS {
                err!(
                    "backgrounds.per_desktop",
                    format!(
                        "background for desktop {} exceeds the maximum",
                        e.desktop + 1
                    ),
                );
            }
            if !valid_wallpaper(&e.wallpaper) {
                err!(
                    "backgrounds.per_desktop",
                    format!("wallpaper for desktop {} is invalid", e.desktop + 1),
                );
            }
            if self.backgrounds.per_desktop[..i]
                .iter()
                .any(|o| o.desktop == e.desktop)
            {
                err!(
                    "backgrounds.per_desktop",
                    format!("duplicate background for desktop {}", e.desktop + 1),
                );
            }
        }

        // Agent + audit
        if self.agent.default_permission == Permission::Allow {
            err!(
                "agent.default_permission",
                "agent default permission may not be Allow".into(),
            );
        }
        for action in AgentAction::ALL {
            if action.capped_at_ask() && self.agent.permission_for(action) == Permission::Allow {
                err!(
                    "agent.per_action",
                    format!("'{}' may not be silently allowed", action.label()),
                );
            }
        }
        if self.agent.session_grant_minutes > 480 {
            err!(
                "agent.session_grant_minutes",
                "session grant above 480 minutes".into(),
            );
        }
        if self.agent.any_allow() && !self.audit.enabled {
            err!(
                "audit.enabled",
                "audit must stay on while an agent action is allowed".into(),
            );
        }
        if !(1..=365).contains(&self.audit.retention_days) {
            err!(
                "audit.retention_days",
                "retention must be 1..=365 days".into(),
            );
        }
        if !(100..=100_000).contains(&self.audit.max_entries) {
            err!(
                "audit.max_entries",
                "audit cap must be 100..=100000 entries".into(),
            );
        }
        if self.audit.enabled
            && !self.audit.log_allowed
            && !self.audit.log_asked
            && !self.audit.log_denied
        {
            warn!("audit.enabled", "audit is on but logs no decisions".into());
        }
        v
    }

    pub fn is_valid(&self) -> bool {
        !self
            .validate()
            .iter()
            .any(|i| i.severity == Severity::Error)
    }

    /// Clamp/drop/cap everything into a safe, usable configuration.
    /// Idempotent; the result always validates without errors.
    pub fn sanitized(mut self) -> Self {
        self.snap.hover_delay_ms = self.snap.hover_delay_ms.min(2000);
        self.snap.gap_px = self.snap.gap_px.clamp(0, 32);
        let mut layouts: Vec<String> = Vec::new();
        for id in self.snap.layouts.drain(..) {
            if snap_layout(&id).is_some() && !layouts.contains(&id) {
                layouts.push(id);
            }
        }
        if self.snap.enabled && layouts.is_empty() {
            layouts.push("halves".into());
        }
        self.snap.layouts = layouts;

        self.alt_tab.delay_ms = self.alt_tab.delay_ms.min(1000);
        self.alt_tab.thumbnail_width_px = self.alt_tab.thumbnail_width_px.clamp(96, 480);

        self.workspaces.count = self.workspaces.count.clamp(1, MAX_DESKTOPS);
        let mut names: Vec<String> = Vec::new();
        for name in self.workspaces.names.drain(..).take(MAX_DESKTOPS) {
            let name: String = name
                .trim()
                .chars()
                .filter(|c| !matches!(c, ',' | ';' | '=' | '\n'))
                .take(32)
                .collect();
            if !name.is_empty() && !names.iter().any(|n: &String| n.eq_ignore_ascii_case(&name)) {
                names.push(name);
            }
        }
        self.workspaces.names = names;

        self.tiling.enabled = self.tiling.mode != TilingMode::Floating;
        self.tiling.inner_gap_px = self.tiling.inner_gap_px.clamp(0, 64);
        self.tiling.outer_gap_px = self.tiling.outer_gap_px.clamp(0, 64);
        self.tiling.master_ratio_pct = self.tiling.master_ratio_pct.clamp(20, 80);
        self.tiling.master_count = self.tiling.master_count.clamp(1, 4);
        self.tiling.border_width_px = self.tiling.border_width_px.clamp(0, 8);
        self.tiling.focus_delay_ms = self.tiling.focus_delay_ms.min(2000);

        self.shake.threshold_px = self.shake.threshold_px.clamp(8, 200);
        self.shake.required_reversals = self.shake.required_reversals.clamp(2, 8);
        self.shake.window_ms = self.shake.window_ms.clamp(300, 3000);

        if !valid_wallpaper(&self.backgrounds.default_wallpaper) {
            self.backgrounds.default_wallpaper = BackgroundSettings::default().default_wallpaper;
        }
        self.backgrounds.slideshow_interval_min =
            self.backgrounds.slideshow_interval_min.clamp(1, 1440);
        let mut per_desktop: Vec<DesktopBackground> = Vec::new();
        for e in self.backgrounds.per_desktop.drain(..) {
            if e.desktop < MAX_DESKTOPS
                && valid_wallpaper(&e.wallpaper)
                && !per_desktop.iter().any(|o| o.desktop == e.desktop)
            {
                per_desktop.push(e);
            }
        }
        per_desktop.sort_by_key(|e| e.desktop);
        self.backgrounds.per_desktop = per_desktop;

        self.agent.default_permission = self.agent.default_permission.capped(Permission::Ask);
        let mut per_action: Vec<(AgentAction, Permission)> = Vec::new();
        for (action, mut perm) in self.agent.per_action.drain(..) {
            if action.capped_at_ask() {
                perm = perm.capped(Permission::Ask);
            }
            match per_action.iter_mut().find(|(a, _)| *a == action) {
                Some(e) => e.1 = perm,
                None => per_action.push((action, perm)),
            }
        }
        per_action.sort_by_key(|(a, _)| *a);
        self.agent.per_action = per_action;
        self.agent.session_grant_minutes = self.agent.session_grant_minutes.min(480);

        self.audit.retention_days = self.audit.retention_days.clamp(1, 365);
        self.audit.max_entries = self.audit.max_entries.clamp(100, 100_000);
        if self.agent.any_allow() {
            self.audit.enabled = true;
        }
        self
    }

    pub fn to_text(&self) -> String {
        let s = self;
        let mut out = String::from("# Crabby multitasking / window settings\n");
        let mut kv = |k: &str, v: String| out.push_str(&format!("{k}={v}\n"));
        kv("snap.enabled", s.snap.enabled.to_string());
        kv("snap.snap_assist", s.snap.snap_assist.to_string());
        kv(
            "snap.show_layouts_on_hover",
            s.snap.show_layouts_on_hover.to_string(),
        );
        kv("snap.hover_delay_ms", s.snap.hover_delay_ms.to_string());
        kv("snap.drag_to_edge", s.snap.drag_to_edge.to_string());
        kv("snap.drag_to_corner", s.snap.drag_to_corner.to_string());
        kv(
            "snap.keyboard_shortcuts",
            s.snap.keyboard_shortcuts.to_string(),
        );
        kv("snap.gap_px", s.snap.gap_px.to_string());
        kv(
            "snap.remember_pre_snap_size",
            s.snap.remember_pre_snap_size.to_string(),
        );
        kv("snap.layouts", s.snap.layouts.join(","));
        kv("alt_tab.enabled", s.alt_tab.enabled.to_string());
        kv("alt_tab.scope", s.alt_tab.scope.as_str().into());
        kv("alt_tab.order", s.alt_tab.order.as_str().into());
        kv(
            "alt_tab.show_thumbnails",
            s.alt_tab.show_thumbnails.to_string(),
        );
        kv(
            "alt_tab.thumbnail_width_px",
            s.alt_tab.thumbnail_width_px.to_string(),
        );
        kv("alt_tab.delay_ms", s.alt_tab.delay_ms.to_string());
        kv("alt_tab.wrap_around", s.alt_tab.wrap_around.to_string());
        kv(
            "alt_tab.include_minimized",
            s.alt_tab.include_minimized.to_string(),
        );
        kv("alt_tab.per_monitor", s.alt_tab.per_monitor.to_string());
        kv("workspaces.mode", s.workspaces.mode.as_str().into());
        kv("workspaces.count", s.workspaces.count.to_string());
        kv("workspaces.names", s.workspaces.names.join(","));
        kv(
            "workspaces.wrap_navigation",
            s.workspaces.wrap_navigation.to_string(),
        );
        kv(
            "workspaces.per_monitor",
            s.workspaces.per_monitor.to_string(),
        );
        kv(
            "workspaces.switch_animation",
            s.workspaces.switch_animation.to_string(),
        );
        kv(
            "workspaces.taskbar_scope",
            s.workspaces.taskbar_scope.as_str().into(),
        );
        kv(
            "workspaces.pinned_on_all_desktops",
            s.workspaces.pinned_on_all_desktops.to_string(),
        );
        kv(
            "workspaces.auto_remove_empty",
            s.workspaces.auto_remove_empty.to_string(),
        );
        kv(
            "workspaces.remember_last_active",
            s.workspaces.remember_last_active.to_string(),
        );
        kv("tiling.mode", s.tiling.mode.as_str().into());
        kv("tiling.algorithm", s.tiling.algorithm.as_str().into());
        kv("tiling.inner_gap_px", s.tiling.inner_gap_px.to_string());
        kv("tiling.outer_gap_px", s.tiling.outer_gap_px.to_string());
        kv(
            "tiling.master_ratio_pct",
            s.tiling.master_ratio_pct.to_string(),
        );
        kv("tiling.master_count", s.tiling.master_count.to_string());
        kv(
            "tiling.border_width_px",
            s.tiling.border_width_px.to_string(),
        );
        kv(
            "tiling.focus_follows_mouse",
            s.tiling.focus_follows_mouse.to_string(),
        );
        kv("tiling.focus_delay_ms", s.tiling.focus_delay_ms.to_string());
        kv("tiling.new_window", s.tiling.new_window.as_str().into());
        kv("tiling.smart_gaps", s.tiling.smart_gaps.to_string());
        kv("tiling.float_dialogs", s.tiling.float_dialogs.to_string());
        kv("shake.enabled", s.shake.enabled.to_string());
        kv("shake.threshold_px", s.shake.threshold_px.to_string());
        kv(
            "shake.required_reversals",
            s.shake.required_reversals.to_string(),
        );
        kv("shake.window_ms", s.shake.window_ms.to_string());
        kv("shake.minimize_others", s.shake.minimize_others.to_string());
        kv(
            "shake.restore_on_second_shake",
            s.shake.restore_on_second_shake.to_string(),
        );
        kv(
            "shake.exclude_always_on_top",
            s.shake.exclude_always_on_top.to_string(),
        );
        kv("shake.exclude_pinned", s.shake.exclude_pinned.to_string());
        kv("backgrounds.mode", s.backgrounds.mode.as_str().into());
        kv(
            "backgrounds.default_wallpaper",
            s.backgrounds.default_wallpaper.clone(),
        );
        kv("backgrounds.fit", s.backgrounds.fit.as_str().into());
        kv(
            "backgrounds.transition",
            s.backgrounds.transition.as_str().into(),
        );
        kv(
            "backgrounds.slideshow_interval_min",
            s.backgrounds.slideshow_interval_min.to_string(),
        );
        kv(
            "backgrounds.slideshow_shuffle",
            s.backgrounds.slideshow_shuffle.to_string(),
        );
        kv(
            "backgrounds.per_desktop",
            s.backgrounds
                .per_desktop
                .iter()
                .map(|e| format!("{}|{}|{}", e.desktop, e.wallpaper, e.fit.as_str()))
                .collect::<Vec<_>>()
                .join(";"),
        );
        kv("agent.enabled", s.agent.enabled.to_string());
        kv("agent.scope", s.agent.scope.as_str().into());
        kv(
            "agent.default_permission",
            s.agent.default_permission.as_str().into(),
        );
        kv(
            "agent.per_action",
            s.agent
                .per_action
                .iter()
                .map(|(a, p)| format!("{}:{}", a.as_str(), p.as_str()))
                .collect::<Vec<_>>()
                .join(","),
        );
        kv("agent.confirm_close", s.agent.confirm_close.to_string());
        kv(
            "agent.session_grant_minutes",
            s.agent.session_grant_minutes.to_string(),
        );
        kv(
            "agent.allow_in_background",
            s.agent.allow_in_background.to_string(),
        );
        kv("audit.enabled", s.audit.enabled.to_string());
        kv("audit.retention_days", s.audit.retention_days.to_string());
        kv("audit.max_entries", s.audit.max_entries.to_string());
        kv("audit.log_allowed", s.audit.log_allowed.to_string());
        kv("audit.log_asked", s.audit.log_asked.to_string());
        kv("audit.log_denied", s.audit.log_denied.to_string());
        kv(
            "audit.include_window_titles",
            s.audit.include_window_titles.to_string(),
        );
        kv("audit.redact_paths", s.audit.redact_paths.to_string());
        kv("audit.export_format", s.audit.export_format.as_str().into());
        out
    }

    /// Parse the text form over the defaults, then sanitize. Unknown
    /// keys and unparseable values are ignored.
    pub fn parse(text: &str) -> Self {
        let mut s = MultitaskingSettings::default();
        let bool_of = |v: &str| match v {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "snap.enabled" => {
                    if let Some(b) = bool_of(v) {
                        s.snap.enabled = b
                    }
                }
                "snap.snap_assist" => {
                    if let Some(b) = bool_of(v) {
                        s.snap.snap_assist = b
                    }
                }
                "snap.show_layouts_on_hover" => {
                    if let Some(b) = bool_of(v) {
                        s.snap.show_layouts_on_hover = b
                    }
                }
                "snap.hover_delay_ms" => {
                    if let Ok(n) = v.parse() {
                        s.snap.hover_delay_ms = n
                    }
                }
                "snap.drag_to_edge" => {
                    if let Some(b) = bool_of(v) {
                        s.snap.drag_to_edge = b
                    }
                }
                "snap.drag_to_corner" => {
                    if let Some(b) = bool_of(v) {
                        s.snap.drag_to_corner = b
                    }
                }
                "snap.keyboard_shortcuts" => {
                    if let Some(b) = bool_of(v) {
                        s.snap.keyboard_shortcuts = b
                    }
                }
                "snap.gap_px" => {
                    if let Ok(n) = v.parse() {
                        s.snap.gap_px = n
                    }
                }
                "snap.remember_pre_snap_size" => {
                    if let Some(b) = bool_of(v) {
                        s.snap.remember_pre_snap_size = b
                    }
                }
                "snap.layouts" => {
                    s.snap.layouts = v
                        .split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(str::to_string)
                        .collect()
                }
                "alt_tab.enabled" => {
                    if let Some(b) = bool_of(v) {
                        s.alt_tab.enabled = b
                    }
                }
                "alt_tab.scope" => {
                    if let Some(x) = AltTabScope::from_str(v) {
                        s.alt_tab.scope = x
                    }
                }
                "alt_tab.order" => {
                    if let Some(x) = AltTabOrder::from_str(v) {
                        s.alt_tab.order = x
                    }
                }
                "alt_tab.show_thumbnails" => {
                    if let Some(b) = bool_of(v) {
                        s.alt_tab.show_thumbnails = b
                    }
                }
                "alt_tab.thumbnail_width_px" => {
                    if let Ok(n) = v.parse() {
                        s.alt_tab.thumbnail_width_px = n
                    }
                }
                "alt_tab.delay_ms" => {
                    if let Ok(n) = v.parse() {
                        s.alt_tab.delay_ms = n
                    }
                }
                "alt_tab.wrap_around" => {
                    if let Some(b) = bool_of(v) {
                        s.alt_tab.wrap_around = b
                    }
                }
                "alt_tab.include_minimized" => {
                    if let Some(b) = bool_of(v) {
                        s.alt_tab.include_minimized = b
                    }
                }
                "alt_tab.per_monitor" => {
                    if let Some(b) = bool_of(v) {
                        s.alt_tab.per_monitor = b
                    }
                }
                "workspaces.mode" => {
                    if let Some(x) = WorkspaceMode::from_str(v) {
                        s.workspaces.mode = x
                    }
                }
                "workspaces.count" => {
                    if let Ok(n) = v.parse() {
                        s.workspaces.count = n
                    }
                }
                "workspaces.names" => {
                    s.workspaces.names = v
                        .split(',')
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(str::to_string)
                        .collect()
                }
                "workspaces.wrap_navigation" => {
                    if let Some(b) = bool_of(v) {
                        s.workspaces.wrap_navigation = b
                    }
                }
                "workspaces.per_monitor" => {
                    if let Some(b) = bool_of(v) {
                        s.workspaces.per_monitor = b
                    }
                }
                "workspaces.switch_animation" => {
                    if let Some(b) = bool_of(v) {
                        s.workspaces.switch_animation = b
                    }
                }
                "workspaces.taskbar_scope" => {
                    if let Some(x) = TaskbarScope::from_str(v) {
                        s.workspaces.taskbar_scope = x
                    }
                }
                "workspaces.pinned_on_all_desktops" => {
                    if let Some(b) = bool_of(v) {
                        s.workspaces.pinned_on_all_desktops = b
                    }
                }
                "workspaces.auto_remove_empty" => {
                    if let Some(b) = bool_of(v) {
                        s.workspaces.auto_remove_empty = b
                    }
                }
                "workspaces.remember_last_active" => {
                    if let Some(b) = bool_of(v) {
                        s.workspaces.remember_last_active = b
                    }
                }
                "tiling.mode" => {
                    if let Some(x) = TilingMode::from_str(v) {
                        s.tiling.mode = x
                    }
                }
                "tiling.algorithm" => {
                    if let Some(x) = TilingAlgorithm::from_str(v) {
                        s.tiling.algorithm = x
                    }
                }
                "tiling.inner_gap_px" => {
                    if let Ok(n) = v.parse() {
                        s.tiling.inner_gap_px = n
                    }
                }
                "tiling.outer_gap_px" => {
                    if let Ok(n) = v.parse() {
                        s.tiling.outer_gap_px = n
                    }
                }
                "tiling.master_ratio_pct" => {
                    if let Ok(n) = v.parse() {
                        s.tiling.master_ratio_pct = n
                    }
                }
                "tiling.master_count" => {
                    if let Ok(n) = v.parse() {
                        s.tiling.master_count = n
                    }
                }
                "tiling.border_width_px" => {
                    if let Ok(n) = v.parse() {
                        s.tiling.border_width_px = n
                    }
                }
                "tiling.focus_follows_mouse" => {
                    if let Some(b) = bool_of(v) {
                        s.tiling.focus_follows_mouse = b
                    }
                }
                "tiling.focus_delay_ms" => {
                    if let Ok(n) = v.parse() {
                        s.tiling.focus_delay_ms = n
                    }
                }
                "tiling.new_window" => {
                    if let Some(x) = NewWindowPlacement::from_str(v) {
                        s.tiling.new_window = x
                    }
                }
                "tiling.smart_gaps" => {
                    if let Some(b) = bool_of(v) {
                        s.tiling.smart_gaps = b
                    }
                }
                "tiling.float_dialogs" => {
                    if let Some(b) = bool_of(v) {
                        s.tiling.float_dialogs = b
                    }
                }
                "shake.enabled" => {
                    if let Some(b) = bool_of(v) {
                        s.shake.enabled = b
                    }
                }
                "shake.threshold_px" => {
                    if let Ok(n) = v.parse() {
                        s.shake.threshold_px = n
                    }
                }
                "shake.required_reversals" => {
                    if let Ok(n) = v.parse() {
                        s.shake.required_reversals = n
                    }
                }
                "shake.window_ms" => {
                    if let Ok(n) = v.parse() {
                        s.shake.window_ms = n
                    }
                }
                "shake.minimize_others" => {
                    if let Some(b) = bool_of(v) {
                        s.shake.minimize_others = b
                    }
                }
                "shake.restore_on_second_shake" => {
                    if let Some(b) = bool_of(v) {
                        s.shake.restore_on_second_shake = b
                    }
                }
                "shake.exclude_always_on_top" => {
                    if let Some(b) = bool_of(v) {
                        s.shake.exclude_always_on_top = b
                    }
                }
                "shake.exclude_pinned" => {
                    if let Some(b) = bool_of(v) {
                        s.shake.exclude_pinned = b
                    }
                }
                "backgrounds.mode" => {
                    if let Some(x) = BackgroundMode::from_str(v) {
                        s.backgrounds.mode = x
                    }
                }
                "backgrounds.default_wallpaper" => {
                    if valid_wallpaper(v) {
                        s.backgrounds.default_wallpaper = v.to_string()
                    }
                }
                "backgrounds.fit" => {
                    if let Some(x) = BackgroundFit::from_str(v) {
                        s.backgrounds.fit = x
                    }
                }
                "backgrounds.transition" => {
                    if let Some(x) = BackgroundTransition::from_str(v) {
                        s.backgrounds.transition = x
                    }
                }
                "backgrounds.slideshow_interval_min" => {
                    if let Ok(n) = v.parse() {
                        s.backgrounds.slideshow_interval_min = n
                    }
                }
                "backgrounds.slideshow_shuffle" => {
                    if let Some(b) = bool_of(v) {
                        s.backgrounds.slideshow_shuffle = b
                    }
                }
                "backgrounds.per_desktop" => {
                    s.backgrounds.per_desktop = v
                        .split(';')
                        .filter_map(|item| {
                            let mut parts = item.split('|');
                            let desktop: usize = parts.next()?.trim().parse().ok()?;
                            let wallpaper = parts.next()?.trim().to_string();
                            let fit = BackgroundFit::from_str(parts.next()?)
                                .unwrap_or(BackgroundFit::Fill);
                            Some(DesktopBackground {
                                desktop,
                                wallpaper,
                                fit,
                            })
                        })
                        .collect()
                }
                "agent.enabled" => {
                    if let Some(b) = bool_of(v) {
                        s.agent.enabled = b
                    }
                }
                "agent.scope" => {
                    if let Some(x) = AgentScope::from_str(v) {
                        s.agent.scope = x
                    }
                }
                "agent.default_permission" => {
                    if let Some(x) = Permission::from_str(v) {
                        s.agent.default_permission = x
                    }
                }
                "agent.per_action" => {
                    let parsed: Vec<(AgentAction, Permission)> = v
                        .split(',')
                        .filter_map(|item| {
                            let (a, p) = item.split_once(':')?;
                            Some((AgentAction::from_str(a)?, Permission::from_str(p)?))
                        })
                        .collect();
                    if !parsed.is_empty() {
                        s.agent.per_action = parsed;
                    }
                }
                "agent.confirm_close" => {
                    if let Some(b) = bool_of(v) {
                        s.agent.confirm_close = b
                    }
                }
                "agent.session_grant_minutes" => {
                    if let Ok(n) = v.parse() {
                        s.agent.session_grant_minutes = n
                    }
                }
                "agent.allow_in_background" => {
                    if let Some(b) = bool_of(v) {
                        s.agent.allow_in_background = b
                    }
                }
                "audit.enabled" => {
                    if let Some(b) = bool_of(v) {
                        s.audit.enabled = b
                    }
                }
                "audit.retention_days" => {
                    if let Ok(n) = v.parse() {
                        s.audit.retention_days = n
                    }
                }
                "audit.max_entries" => {
                    if let Ok(n) = v.parse() {
                        s.audit.max_entries = n
                    }
                }
                "audit.log_allowed" => {
                    if let Some(b) = bool_of(v) {
                        s.audit.log_allowed = b
                    }
                }
                "audit.log_asked" => {
                    if let Some(b) = bool_of(v) {
                        s.audit.log_asked = b
                    }
                }
                "audit.log_denied" => {
                    if let Some(b) = bool_of(v) {
                        s.audit.log_denied = b
                    }
                }
                "audit.include_window_titles" => {
                    if let Some(b) = bool_of(v) {
                        s.audit.include_window_titles = b
                    }
                }
                "audit.redact_paths" => {
                    if let Some(b) = bool_of(v) {
                        s.audit.redact_paths = b
                    }
                }
                "audit.export_format" => {
                    if let Some(x) = AuditExportFormat::from_str(v) {
                        s.audit.export_format = x
                    }
                }
                _ => {}
            }
        }
        s.sanitized()
    }
}

// ------------------------------------------------------------------
// Settings-page row model
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Snap,
    AltTab,
    Workspaces,
    Tiling,
    Shake,
    Backgrounds,
    Agent,
    Audit,
}

impl Section {
    pub const ALL: [Section; 8] = [
        Section::Snap,
        Section::AltTab,
        Section::Workspaces,
        Section::Tiling,
        Section::Shake,
        Section::Backgrounds,
        Section::Agent,
        Section::Audit,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Section::Snap => "Snap layouts",
            Section::AltTab => "Alt-Tab",
            Section::Workspaces => "Workspaces",
            Section::Tiling => "Tiling",
            Section::Shake => "Titlebar shake",
            Section::Backgrounds => "Desktop backgrounds",
            Section::Agent => "Agent actions",
            Section::Audit => "Agent audit log",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    Stepper {
        label: String,
        frac: f32,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub id: String,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
}

fn toggle(id: &str, label: &str, desc: &str, on: bool) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Toggle { on, locked: false },
    }
}

fn choice<T: Copy>(
    id: &str,
    label: &str,
    desc: &str,
    all: &[T],
    label_of: impl Fn(T) -> &'static str,
    current: T,
    eq: impl Fn(T, T) -> bool,
) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Choice {
            options: all.iter().map(|v| label_of(*v).to_string()).collect(),
            selected: all.iter().position(|v| eq(*v, current)).unwrap_or(0),
        },
    }
}

fn stepper(id: &str, label: &str, desc: &str, value_label: String, frac: f32) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Stepper {
            label: value_label,
            frac: frac.clamp(0.0, 1.0),
        },
    }
}

fn info(id: &str, label: &str, desc: &str, value: String) -> Row {
    Row {
        id: id.into(),
        label: label.into(),
        desc: desc.into(),
        kind: RowKind::Info(value),
    }
}

const STORED: &str = "Stored preference; applied by the shell/compositor";

pub fn rows(section: Section, s: &MultitaskingSettings) -> Vec<Row> {
    match section {
        Section::Snap => vec![
            toggle("snap.enabled", "Snap windows", STORED, s.snap.enabled),
            toggle(
                "snap.snap_assist",
                "Snap assist",
                "Suggest windows for the remaining zones",
                s.snap.snap_assist,
            ),
            toggle(
                "snap.show_layouts_on_hover",
                "Layouts on maximize hover",
                "Show the layout picker over the maximize button",
                s.snap.show_layouts_on_hover,
            ),
            stepper(
                "snap.hover_delay_ms",
                "Hover delay",
                "Before the layout picker appears",
                format!("{} ms", s.snap.hover_delay_ms),
                s.snap.hover_delay_ms as f32 / 2000.0,
            ),
            toggle(
                "snap.drag_to_edge",
                "Drag to screen edge",
                "Snap when a window is dragged to an edge",
                s.snap.drag_to_edge,
            ),
            toggle(
                "snap.drag_to_corner",
                "Drag to corner",
                "Quarter-snap from screen corners",
                s.snap.drag_to_corner,
            ),
            toggle(
                "snap.keyboard_shortcuts",
                "Keyboard snapping",
                "Super+arrow keys snap the focused window",
                s.snap.keyboard_shortcuts,
            ),
            stepper(
                "snap.gap_px",
                "Gap between snapped windows",
                STORED,
                format!("{} px", s.snap.gap_px),
                s.snap.gap_px as f32 / 32.0,
            ),
            toggle(
                "snap.remember_pre_snap_size",
                "Restore size after unsnap",
                "Dragging a snapped window away restores its old size",
                s.snap.remember_pre_snap_size,
            ),
            info(
                "snap.layouts",
                "Enabled layouts",
                "Layout picker contents, in order",
                s.snap
                    .layouts
                    .iter()
                    .filter_map(|id| snap_layout(id).map(|l| l.label))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        ],
        Section::AltTab => vec![
            toggle(
                "alt_tab.enabled",
                "Alt-Tab switcher",
                STORED,
                s.alt_tab.enabled,
            ),
            choice(
                "alt_tab.scope",
                "Show windows from",
                STORED,
                &AltTabScope::ALL,
                |v| v.label(),
                s.alt_tab.scope,
                |a, b| a == b,
            ),
            choice(
                "alt_tab.order",
                "Order",
                STORED,
                &AltTabOrder::ALL,
                |v| v.label(),
                s.alt_tab.order,
                |a, b| a == b,
            ),
            toggle(
                "alt_tab.show_thumbnails",
                "Window thumbnails",
                "Off shows icons and titles only",
                s.alt_tab.show_thumbnails,
            ),
            stepper(
                "alt_tab.thumbnail_width_px",
                "Thumbnail width",
                STORED,
                format!("{} px", s.alt_tab.thumbnail_width_px),
                (s.alt_tab.thumbnail_width_px - 96) as f32 / 384.0,
            ),
            stepper(
                "alt_tab.delay_ms",
                "Switcher delay",
                "Quick tap switches to the previous window",
                format!("{} ms", s.alt_tab.delay_ms),
                s.alt_tab.delay_ms as f32 / 1000.0,
            ),
            toggle(
                "alt_tab.wrap_around",
                "Wrap around",
                "Selection wraps at both ends of the list",
                s.alt_tab.wrap_around,
            ),
            toggle(
                "alt_tab.include_minimized",
                "Include minimized",
                STORED,
                s.alt_tab.include_minimized,
            ),
            toggle(
                "alt_tab.per_monitor",
                "Current monitor only",
                STORED,
                s.alt_tab.per_monitor,
            ),
        ],
        Section::Workspaces => vec![
            choice(
                "workspaces.mode",
                "Desktop mode",
                "Dynamic creates and removes desktops on demand",
                &WorkspaceMode::ALL,
                |v| v.label(),
                s.workspaces.mode,
                |a, b| a == b,
            ),
            stepper(
                "workspaces.count",
                "Number of desktops",
                "Fixed count, or the dynamic maximum",
                format!("{}", s.workspaces.count),
                s.workspaces.count as f32 / MAX_DESKTOPS as f32,
            ),
            info(
                "workspaces.names",
                "Desktop names",
                "Unnamed desktops show as Desktop N",
                (0..s.workspaces.count)
                    .map(|i| s.workspaces.name_for(i))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            toggle(
                "workspaces.wrap_navigation",
                "Wrap navigation",
                "Moving past the last desktop wraps to the first",
                s.workspaces.wrap_navigation,
            ),
            toggle(
                "workspaces.per_monitor",
                "Separate desktops per monitor",
                "Off shares one desktop set across monitors",
                s.workspaces.per_monitor,
            ),
            toggle(
                "workspaces.switch_animation",
                "Switch animation",
                STORED,
                s.workspaces.switch_animation,
            ),
            choice(
                "workspaces.taskbar_scope",
                "Taskbar shows",
                STORED,
                &TaskbarScope::ALL,
                |v| v.label(),
                s.workspaces.taskbar_scope,
                |a, b| a == b,
            ),
            toggle(
                "workspaces.pinned_on_all_desktops",
                "Pinned apps on all desktops",
                STORED,
                s.workspaces.pinned_on_all_desktops,
            ),
            toggle(
                "workspaces.auto_remove_empty",
                "Remove empty desktops",
                "Dynamic mode only; one desktop always remains",
                s.workspaces.auto_remove_empty,
            ),
            toggle(
                "workspaces.remember_last_active",
                "Remember last desktop",
                "Restore it on the next session",
                s.workspaces.remember_last_active,
            ),
        ],
        Section::Tiling => vec![
            choice(
                "tiling.mode",
                "Window mode",
                STORED,
                &TilingMode::ALL,
                |v| v.label(),
                s.tiling.mode,
                |a, b| a == b,
            ),
            choice(
                "tiling.algorithm",
                "Layout",
                STORED,
                &TilingAlgorithm::ALL,
                |v| v.label(),
                s.tiling.algorithm,
                |a, b| a == b,
            ),
            stepper(
                "tiling.inner_gap_px",
                "Gap between windows",
                STORED,
                format!("{} px", s.tiling.inner_gap_px),
                s.tiling.inner_gap_px as f32 / 64.0,
            ),
            stepper(
                "tiling.outer_gap_px",
                "Gap at screen edges",
                STORED,
                format!("{} px", s.tiling.outer_gap_px),
                s.tiling.outer_gap_px as f32 / 64.0,
            ),
            stepper(
                "tiling.master_ratio_pct",
                "Master area width",
                "Master + stack layout",
                format!("{}%", s.tiling.master_ratio_pct),
                (s.tiling.master_ratio_pct - 20) as f32 / 60.0,
            ),
            stepper(
                "tiling.master_count",
                "Master windows",
                "Master + stack layout",
                format!("{}", s.tiling.master_count),
                s.tiling.master_count as f32 / 4.0,
            ),
            stepper(
                "tiling.border_width_px",
                "Window border",
                STORED,
                format!("{} px", s.tiling.border_width_px),
                s.tiling.border_width_px as f32 / 8.0,
            ),
            toggle(
                "tiling.focus_follows_mouse",
                "Focus follows mouse",
                STORED,
                s.tiling.focus_follows_mouse,
            ),
            stepper(
                "tiling.focus_delay_ms",
                "Focus delay",
                "With focus-follows-mouse",
                format!("{} ms", s.tiling.focus_delay_ms),
                s.tiling.focus_delay_ms as f32 / 2000.0,
            ),
            choice(
                "tiling.new_window",
                "New windows go",
                STORED,
                &NewWindowPlacement::ALL,
                |v| v.label(),
                s.tiling.new_window,
                |a, b| a == b,
            ),
            toggle(
                "tiling.smart_gaps",
                "Smart gaps",
                "No edge gap for a single tiled window",
                s.tiling.smart_gaps,
            ),
            toggle(
                "tiling.float_dialogs",
                "Dialogs float",
                "Dialogs and popups are not tiled",
                s.tiling.float_dialogs,
            ),
        ],
        Section::Shake => vec![
            toggle(
                "shake.enabled",
                "Shake titlebar",
                "Shake a titlebar side to side",
                s.shake.enabled,
            ),
            toggle(
                "shake.minimize_others",
                "Minimize other windows",
                "What a shake does to the rest of the desktop",
                s.shake.minimize_others,
            ),
            toggle(
                "shake.restore_on_second_shake",
                "Shake again to restore",
                STORED,
                s.shake.restore_on_second_shake,
            ),
            stepper(
                "shake.threshold_px",
                "Shake sensitivity",
                "Travel needed per shake leg; lower is more sensitive",
                format!("{} px", s.shake.threshold_px),
                (s.shake.threshold_px - 8) as f32 / 192.0,
            ),
            stepper(
                "shake.required_reversals",
                "Direction changes",
                "Reversals needed to trigger",
                format!("{}", s.shake.required_reversals),
                s.shake.required_reversals as f32 / 8.0,
            ),
            stepper(
                "shake.window_ms",
                "Shake time window",
                "All direction changes must fit inside it",
                format!("{} ms", s.shake.window_ms),
                (s.shake.window_ms - 300) as f32 / 2700.0,
            ),
            toggle(
                "shake.exclude_always_on_top",
                "Keep always-on-top windows",
                "They are not minimized by a shake",
                s.shake.exclude_always_on_top,
            ),
            toggle(
                "shake.exclude_pinned",
                "Keep pinned windows",
                "Windows pinned to all desktops stay",
                s.shake.exclude_pinned,
            ),
        ],
        Section::Backgrounds => {
            let mut v = vec![
                choice(
                    "backgrounds.mode",
                    "Backgrounds",
                    STORED,
                    &BackgroundMode::ALL,
                    |v| v.label(),
                    s.backgrounds.mode,
                    |a, b| a == b,
                ),
                info(
                    "backgrounds.default_wallpaper",
                    "Default wallpaper",
                    "Used wherever no per-desktop wallpaper is set",
                    s.backgrounds.default_wallpaper.clone(),
                ),
                choice(
                    "backgrounds.fit",
                    "Fit",
                    STORED,
                    &BackgroundFit::ALL,
                    |v| v.label(),
                    s.backgrounds.fit,
                    |a, b| a == b,
                ),
                choice(
                    "backgrounds.transition",
                    "Transition",
                    "When switching desktops or slides",
                    &BackgroundTransition::ALL,
                    |v| v.label(),
                    s.backgrounds.transition,
                    |a, b| a == b,
                ),
                stepper(
                    "backgrounds.slideshow_interval_min",
                    "Slideshow interval",
                    STORED,
                    format!("{} min", s.backgrounds.slideshow_interval_min),
                    s.backgrounds.slideshow_interval_min as f32 / 1440.0,
                ),
                toggle(
                    "backgrounds.slideshow_shuffle",
                    "Shuffle slideshow",
                    STORED,
                    s.backgrounds.slideshow_shuffle,
                ),
            ];
            for i in 0..s.workspaces.count {
                let (wallpaper, fit) = s.backgrounds.for_desktop(i);
                v.push(info(
                    &format!("backgrounds.desktop.{i}"),
                    &s.workspaces.name_for(i),
                    "Wallpaper on this desktop",
                    format!("{wallpaper} ({})", fit.label()),
                ));
            }
            v
        }
        Section::Agent => {
            let mut v = vec![
                toggle(
                    "agent.enabled",
                    "Allow agent window actions",
                    "Master switch for agents moving/focusing windows",
                    s.agent.enabled,
                ),
                choice(
                    "agent.scope",
                    "Agents may reach",
                    STORED,
                    &AgentScope::ALL,
                    |v| v.label(),
                    s.agent.scope,
                    |a, b| a == b,
                ),
                choice(
                    "agent.default_permission",
                    "Default permission",
                    "For actions without their own setting; never Allow",
                    &Permission::ALL[..2],
                    |v| v.label(),
                    s.agent.default_permission.capped(Permission::Ask),
                    |a, b| a == b,
                ),
                toggle(
                    "agent.confirm_close",
                    "Confirm before closing",
                    "Even when a session grant exists",
                    s.agent.confirm_close,
                ),
                stepper(
                    "agent.session_grant_minutes",
                    "Session grant length",
                    "0 asks every time",
                    format!("{} min", s.agent.session_grant_minutes),
                    s.agent.session_grant_minutes as f32 / 480.0,
                ),
                toggle(
                    "agent.allow_in_background",
                    "Act in background",
                    "While the agent window is not focused",
                    s.agent.allow_in_background,
                ),
            ];
            for action in AgentAction::ALL {
                let options: &[Permission] = if action.capped_at_ask() {
                    &Permission::ALL[..2]
                } else {
                    &Permission::ALL
                };
                v.push(choice(
                    &format!("agent.action.{}", action.as_str()),
                    action.label(),
                    if action.capped_at_ask() {
                        "Always asks; cannot be silently allowed"
                    } else {
                        STORED
                    },
                    options,
                    |v| v.label(),
                    s.agent.permission_for(action),
                    |a, b| a == b,
                ));
            }
            v
        }
        Section::Audit => {
            let locked = s.agent.any_allow();
            vec![
                Row {
                    id: "audit.enabled".into(),
                    label: "Audit agent actions".into(),
                    desc: if locked {
                        "Locked on while an agent action is allowed".into()
                    } else {
                        "Local log only, never uploaded".into()
                    },
                    kind: RowKind::Toggle {
                        on: s.audit.enabled,
                        locked,
                    },
                },
                stepper(
                    "audit.retention_days",
                    "Keep entries for",
                    STORED,
                    format!("{} days", s.audit.retention_days),
                    s.audit.retention_days as f32 / 365.0,
                ),
                stepper(
                    "audit.max_entries",
                    "Maximum entries",
                    "Oldest entries are dropped first",
                    format!("{}", s.audit.max_entries),
                    s.audit.max_entries as f32 / 100_000.0,
                ),
                toggle(
                    "audit.log_allowed",
                    "Log allowed actions",
                    STORED,
                    s.audit.log_allowed,
                ),
                toggle(
                    "audit.log_asked",
                    "Log permission prompts",
                    STORED,
                    s.audit.log_asked,
                ),
                toggle(
                    "audit.log_denied",
                    "Log denied actions",
                    STORED,
                    s.audit.log_denied,
                ),
                toggle(
                    "audit.include_window_titles",
                    "Include window titles",
                    "Titles can contain document names; off by default",
                    s.audit.include_window_titles,
                ),
                toggle(
                    "audit.redact_paths",
                    "Redact file paths",
                    "Paths in entry details become [path]",
                    s.audit.redact_paths,
                ),
                choice(
                    "audit.export_format",
                    "Export format",
                    STORED,
                    &AuditExportFormat::ALL,
                    |v| v.label(),
                    s.audit.export_format,
                    |a, b| a == b,
                ),
            ]
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    Toggle,
    Choice(usize),
    Step(i32),
}

/// What the shell must refresh after [`apply`], beyond persisting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    Snap,
    AltTab,
    Workspaces,
    Tiling,
    Shake,
    Backgrounds,
    AgentPolicy,
    Audit,
}

fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

/// Apply one settings-page interaction. The result is re-sanitized,
/// so no interaction can leave an unsafe configuration behind.
/// Unknown/info rows are no-ops with an empty status.
pub fn apply(s: &mut MultitaskingSettings, id: &str, action: Action) -> (Effect, String) {
    // Per-agent-action permission rows have dynamic ids.
    if let Some(slug) = id.strip_prefix("agent.action.") {
        if let (Some(agent_action), Action::Choice(i)) = (AgentAction::from_str(slug), action) {
            let options: &[Permission] = if agent_action.capped_at_ask() {
                &Permission::ALL[..2]
            } else {
                &Permission::ALL
            };
            if let Some(p) = options.get(i) {
                s.agent.set_permission(agent_action, *p);
            }
            *s = s.clone().sanitized();
            return (
                Effect::AgentPolicy,
                format!(
                    "{}: {}",
                    agent_action.label(),
                    s.agent.permission_for(agent_action).label()
                ),
            );
        }
        return (Effect::None, String::new());
    }

    macro_rules! flip {
        ($field:expr, $effect:expr, $label:expr) => {
            if action == Action::Toggle {
                $field = !$field;
                let status = format!("{} {}", $label, on_off($field));
                *s = s.clone().sanitized();
                return ($effect, status);
            }
        };
    }
    macro_rules! pick {
        ($field:expr, $all:expr, $effect:expr, $label:expr) => {
            if let Action::Choice(i) = action {
                if let Some(v) = $all.get(i) {
                    $field = *v;
                }
                let status = format!("{}: {}", $label, $field.label());
                *s = s.clone().sanitized();
                return ($effect, status);
            }
        };
    }
    macro_rules! step {
        ($field:expr, $by:expr, $lo:expr, $hi:expr, $effect:expr, $fmt:expr) => {
            if let Action::Step(d) = action {
                $field = ($field as i64 + d as i64 * $by as i64).clamp($lo as i64, $hi as i64) as _;
                let status = format!($fmt, $field);
                *s = s.clone().sanitized();
                return ($effect, status);
            }
        };
    }

    match id {
        "snap.enabled" => flip!(s.snap.enabled, Effect::Snap, "Snap windows"),
        "snap.snap_assist" => flip!(s.snap.snap_assist, Effect::Snap, "Snap assist"),
        "snap.show_layouts_on_hover" => {
            flip!(
                s.snap.show_layouts_on_hover,
                Effect::Snap,
                "Layouts on hover"
            )
        }
        "snap.hover_delay_ms" => step!(
            s.snap.hover_delay_ms,
            100,
            0,
            2000,
            Effect::Snap,
            "Hover delay {} ms"
        ),
        "snap.drag_to_edge" => flip!(s.snap.drag_to_edge, Effect::Snap, "Drag to edge"),
        "snap.drag_to_corner" => flip!(s.snap.drag_to_corner, Effect::Snap, "Drag to corner"),
        "snap.keyboard_shortcuts" => {
            flip!(s.snap.keyboard_shortcuts, Effect::Snap, "Keyboard snapping")
        }
        "snap.gap_px" => step!(s.snap.gap_px, 2, 0, 32, Effect::Snap, "Snap gap {} px"),
        "snap.remember_pre_snap_size" => flip!(
            s.snap.remember_pre_snap_size,
            Effect::Snap,
            "Restore size after unsnap"
        ),
        "alt_tab.enabled" => flip!(s.alt_tab.enabled, Effect::AltTab, "Alt-Tab switcher"),
        "alt_tab.scope" => pick!(
            s.alt_tab.scope,
            AltTabScope::ALL,
            Effect::AltTab,
            "Show windows from"
        ),
        "alt_tab.order" => pick!(s.alt_tab.order, AltTabOrder::ALL, Effect::AltTab, "Order"),
        "alt_tab.show_thumbnails" => {
            flip!(
                s.alt_tab.show_thumbnails,
                Effect::AltTab,
                "Window thumbnails"
            )
        }
        "alt_tab.thumbnail_width_px" => step!(
            s.alt_tab.thumbnail_width_px,
            20,
            96,
            480,
            Effect::AltTab,
            "Thumbnail width {} px"
        ),
        "alt_tab.delay_ms" => step!(
            s.alt_tab.delay_ms,
            50,
            0,
            1000,
            Effect::AltTab,
            "Switcher delay {} ms"
        ),
        "alt_tab.wrap_around" => flip!(s.alt_tab.wrap_around, Effect::AltTab, "Wrap around"),
        "alt_tab.include_minimized" => {
            flip!(
                s.alt_tab.include_minimized,
                Effect::AltTab,
                "Include minimized"
            )
        }
        "alt_tab.per_monitor" => {
            flip!(
                s.alt_tab.per_monitor,
                Effect::AltTab,
                "Current monitor only"
            )
        }
        "workspaces.mode" => pick!(
            s.workspaces.mode,
            WorkspaceMode::ALL,
            Effect::Workspaces,
            "Desktop mode"
        ),
        "workspaces.count" => step!(
            s.workspaces.count,
            1,
            1,
            MAX_DESKTOPS,
            Effect::Workspaces,
            "{} desktops"
        ),
        "workspaces.wrap_navigation" => {
            flip!(
                s.workspaces.wrap_navigation,
                Effect::Workspaces,
                "Wrap navigation"
            )
        }
        "workspaces.per_monitor" => flip!(
            s.workspaces.per_monitor,
            Effect::Workspaces,
            "Separate desktops per monitor"
        ),
        "workspaces.switch_animation" => {
            flip!(
                s.workspaces.switch_animation,
                Effect::Workspaces,
                "Switch animation"
            )
        }
        "workspaces.taskbar_scope" => pick!(
            s.workspaces.taskbar_scope,
            TaskbarScope::ALL,
            Effect::Workspaces,
            "Taskbar shows"
        ),
        "workspaces.pinned_on_all_desktops" => flip!(
            s.workspaces.pinned_on_all_desktops,
            Effect::Workspaces,
            "Pinned apps on all desktops"
        ),
        "workspaces.auto_remove_empty" => flip!(
            s.workspaces.auto_remove_empty,
            Effect::Workspaces,
            "Remove empty desktops"
        ),
        "workspaces.remember_last_active" => flip!(
            s.workspaces.remember_last_active,
            Effect::Workspaces,
            "Remember last desktop"
        ),
        "tiling.mode" => pick!(
            s.tiling.mode,
            TilingMode::ALL,
            Effect::Tiling,
            "Window mode"
        ),
        "tiling.algorithm" => pick!(
            s.tiling.algorithm,
            TilingAlgorithm::ALL,
            Effect::Tiling,
            "Layout"
        ),
        "tiling.inner_gap_px" => step!(
            s.tiling.inner_gap_px,
            2,
            0,
            64,
            Effect::Tiling,
            "Gap between windows {} px"
        ),
        "tiling.outer_gap_px" => step!(
            s.tiling.outer_gap_px,
            2,
            0,
            64,
            Effect::Tiling,
            "Edge gap {} px"
        ),
        "tiling.master_ratio_pct" => step!(
            s.tiling.master_ratio_pct,
            5,
            20,
            80,
            Effect::Tiling,
            "Master area {}%"
        ),
        "tiling.master_count" => step!(
            s.tiling.master_count,
            1,
            1,
            4,
            Effect::Tiling,
            "{} master windows"
        ),
        "tiling.border_width_px" => step!(
            s.tiling.border_width_px,
            1,
            0,
            8,
            Effect::Tiling,
            "Window border {} px"
        ),
        "tiling.focus_follows_mouse" => {
            flip!(
                s.tiling.focus_follows_mouse,
                Effect::Tiling,
                "Focus follows mouse"
            )
        }
        "tiling.focus_delay_ms" => step!(
            s.tiling.focus_delay_ms,
            100,
            0,
            2000,
            Effect::Tiling,
            "Focus delay {} ms"
        ),
        "tiling.new_window" => pick!(
            s.tiling.new_window,
            NewWindowPlacement::ALL,
            Effect::Tiling,
            "New windows go"
        ),
        "tiling.smart_gaps" => flip!(s.tiling.smart_gaps, Effect::Tiling, "Smart gaps"),
        "tiling.float_dialogs" => flip!(s.tiling.float_dialogs, Effect::Tiling, "Dialogs float"),
        "shake.enabled" => flip!(s.shake.enabled, Effect::Shake, "Shake titlebar"),
        "shake.minimize_others" => {
            flip!(
                s.shake.minimize_others,
                Effect::Shake,
                "Minimize other windows"
            )
        }
        "shake.restore_on_second_shake" => flip!(
            s.shake.restore_on_second_shake,
            Effect::Shake,
            "Shake again to restore"
        ),
        "shake.threshold_px" => step!(
            s.shake.threshold_px,
            5,
            8,
            200,
            Effect::Shake,
            "Shake travel {} px"
        ),
        "shake.required_reversals" => step!(
            s.shake.required_reversals,
            1,
            2,
            8,
            Effect::Shake,
            "{} direction changes"
        ),
        "shake.window_ms" => step!(
            s.shake.window_ms,
            100,
            300,
            3000,
            Effect::Shake,
            "Shake window {} ms"
        ),
        "shake.exclude_always_on_top" => flip!(
            s.shake.exclude_always_on_top,
            Effect::Shake,
            "Keep always-on-top windows"
        ),
        "shake.exclude_pinned" => {
            flip!(s.shake.exclude_pinned, Effect::Shake, "Keep pinned windows")
        }
        "backgrounds.mode" => pick!(
            s.backgrounds.mode,
            BackgroundMode::ALL,
            Effect::Backgrounds,
            "Backgrounds"
        ),
        "backgrounds.fit" => pick!(
            s.backgrounds.fit,
            BackgroundFit::ALL,
            Effect::Backgrounds,
            "Fit"
        ),
        "backgrounds.transition" => pick!(
            s.backgrounds.transition,
            BackgroundTransition::ALL,
            Effect::Backgrounds,
            "Transition"
        ),
        "backgrounds.slideshow_interval_min" => step!(
            s.backgrounds.slideshow_interval_min,
            5,
            1,
            1440,
            Effect::Backgrounds,
            "Slideshow every {} min"
        ),
        "backgrounds.slideshow_shuffle" => flip!(
            s.backgrounds.slideshow_shuffle,
            Effect::Backgrounds,
            "Shuffle slideshow"
        ),
        "agent.enabled" => flip!(s.agent.enabled, Effect::AgentPolicy, "Agent window actions"),
        "agent.scope" => pick!(
            s.agent.scope,
            AgentScope::ALL,
            Effect::AgentPolicy,
            "Agents may reach"
        ),
        "agent.default_permission" => {
            if let Action::Choice(i) = action {
                if let Some(p) = Permission::ALL[..2].get(i) {
                    s.agent.default_permission = *p;
                }
                let status = format!("Default permission: {}", s.agent.default_permission.label());
                *s = s.clone().sanitized();
                return (Effect::AgentPolicy, status);
            }
        }
        "agent.confirm_close" => flip!(
            s.agent.confirm_close,
            Effect::AgentPolicy,
            "Confirm before closing"
        ),
        "agent.session_grant_minutes" => step!(
            s.agent.session_grant_minutes,
            5,
            0,
            480,
            Effect::AgentPolicy,
            "Session grant {} min"
        ),
        "agent.allow_in_background" => flip!(
            s.agent.allow_in_background,
            Effect::AgentPolicy,
            "Act in background"
        ),
        "audit.enabled" => {
            if action == Action::Toggle {
                if s.agent.any_allow() {
                    return (
                        Effect::None,
                        "Audit stays on while an agent action is allowed".into(),
                    );
                }
                s.audit.enabled = !s.audit.enabled;
                let status = format!("Audit log {}", on_off(s.audit.enabled));
                *s = s.clone().sanitized();
                return (Effect::Audit, status);
            }
        }
        "audit.retention_days" => step!(
            s.audit.retention_days,
            5,
            1,
            365,
            Effect::Audit,
            "Keep entries {} days"
        ),
        "audit.max_entries" => step!(
            s.audit.max_entries,
            1000,
            100,
            100_000,
            Effect::Audit,
            "Maximum {} entries"
        ),
        "audit.log_allowed" => flip!(s.audit.log_allowed, Effect::Audit, "Log allowed actions"),
        "audit.log_asked" => flip!(s.audit.log_asked, Effect::Audit, "Log permission prompts"),
        "audit.log_denied" => flip!(s.audit.log_denied, Effect::Audit, "Log denied actions"),
        "audit.include_window_titles" => flip!(
            s.audit.include_window_titles,
            Effect::Audit,
            "Include window titles"
        ),
        "audit.redact_paths" => flip!(s.audit.redact_paths, Effect::Audit, "Redact file paths"),
        "audit.export_format" => pick!(
            s.audit.export_format,
            AuditExportFormat::ALL,
            Effect::Audit,
            "Export format"
        ),
        _ => {}
    }
    (Effect::None, String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_overlap(rects: &[Rect]) -> bool {
        rects.iter().enumerate().all(|(i, a)| {
            rects[i + 1..]
                .iter()
                .all(|b| !a.overlaps(*b) || a.w == 0 || b.w == 0)
        })
    }

    #[test]
    fn defaults_are_valid_and_round_trip() {
        let s = MultitaskingSettings::default();
        assert!(s.is_valid(), "{:?}", s.validate());
        assert_eq!(MultitaskingSettings::parse(&s.to_text()), s);
        assert_eq!(s.clone().sanitized(), s);
    }

    #[test]
    fn parse_clamps_caps_and_ignores_garbage() {
        let s = MultitaskingSettings::parse(
            "# comment\n\
             snap.gap_px=999\nsnap.layouts=halves,bogus,halves\n\
             workspaces.count=99\nworkspaces.names=Work,work,Play\n\
             tiling.mode=hybrid\ntiling.master_ratio_pct=5\n\
             agent.enabled=true\nagent.default_permission=allow\n\
             agent.per_action=close-window:allow,focus-window:allow,change-settings:allow\n\
             audit.enabled=false\naudit.retention_days=0\n\
             backgrounds.per_desktop=0|sunset|fit;0|forest|fill;99|mono|fill;1|bad wallpaper|fill\n\
             bogus.key=1\nnot a line\nshake.threshold_px=abc\n",
        );
        assert_eq!(s.snap.gap_px, 32);
        assert_eq!(s.snap.layouts, ["halves"]);
        assert_eq!(s.workspaces.count, MAX_DESKTOPS);
        assert_eq!(s.workspaces.names, ["Work", "Play"]);
        assert!(s.tiling.enabled);
        assert_eq!(s.tiling.master_ratio_pct, 20);
        // Safety caps: default and destructive actions never Allow,
        // and audit is forced back on because focus-window is Allow.
        assert_eq!(s.agent.default_permission, Permission::Ask);
        assert_eq!(
            s.agent.permission_for(AgentAction::CloseWindow),
            Permission::Ask
        );
        assert_eq!(
            s.agent.permission_for(AgentAction::ChangeSettings),
            Permission::Ask
        );
        assert!(s.audit.enabled);
        assert_eq!(s.audit.retention_days, 1);
        assert_eq!(s.backgrounds.per_desktop.len(), 1);
        assert_eq!(s.backgrounds.per_desktop[0].wallpaper, "sunset");
        assert_eq!(s.shake.threshold_px, ShakeSettings::default().threshold_px);
        assert!(s.is_valid(), "{:?}", s.validate());
        // Sanitizing is idempotent and text round-trips.
        assert_eq!(s.clone().sanitized(), s);
        assert_eq!(MultitaskingSettings::parse(&s.to_text()), s);
    }

    #[test]
    fn validate_reports_cross_field_errors() {
        let mut s = MultitaskingSettings::default();
        s.agent.enabled = true;
        s.agent
            .set_permission(AgentAction::CloseWindow, Permission::Allow);
        s.audit.enabled = false;
        s.snap.layouts = vec!["nope".into(), "nope".into()];
        s.workspaces.count = 0;
        let issues = s.validate();
        let fields: Vec<&str> = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .map(|i| i.field)
            .collect();
        assert!(fields.contains(&"agent.per_action"), "{fields:?}");
        assert!(fields.contains(&"audit.enabled"), "{fields:?}");
        assert!(fields.contains(&"snap.layouts"), "{fields:?}");
        assert!(fields.contains(&"workspaces.count"), "{fields:?}");
        assert!(!s.is_valid());
        assert!(s.sanitized().is_valid());
    }

    #[test]
    fn snap_layouts_geometry() {
        for layout in SNAP_LAYOUTS {
            assert!(layout_is_valid(layout), "{}", layout.id);
        }
        let area = Rect::new(0, 0, 1920, 1080);
        let halves = snap_rects("halves", area, 0);
        assert_eq!(
            halves,
            [Rect::new(0, 0, 960, 1080), Rect::new(960, 0, 960, 1080)]
        );
        let gapped = snap_rects("halves", area, 10);
        assert_eq!(gapped[0], Rect::new(5, 5, 950, 1070));
        assert!(no_overlap(&gapped));
        for layout in SNAP_LAYOUTS {
            let rects = snap_rects(layout.id, area, 8);
            assert_eq!(rects.len(), layout.zones.len());
            assert!(rects.iter().all(|r| area.contains(*r)), "{}", layout.id);
            assert!(no_overlap(&rects), "{}", layout.id);
        }
        assert!(snap_rects("missing", area, 0).is_empty());
    }

    #[test]
    fn tiling_algorithms_cover_without_overlap() {
        let area = Rect::new(0, 0, 1600, 900);
        for algorithm in TilingAlgorithm::ALL {
            let s = TilingSettings {
                algorithm,
                ..Default::default()
            };
            for n in 1..=7 {
                let rects = tiling_rects(&s, area, n);
                assert_eq!(rects.len(), n, "{algorithm:?} n={n}");
                assert!(
                    rects
                        .iter()
                        .all(|r| area.contains(*r) && r.w > 0 && r.h > 0),
                    "{algorithm:?} n={n}: {rects:?}"
                );
                if algorithm != TilingAlgorithm::Monocle {
                    assert!(no_overlap(&rects), "{algorithm:?} n={n}: {rects:?}");
                }
            }
        }
        assert!(tiling_rects(&TilingSettings::default(), area, 0).is_empty());
        // Smart gaps: a lone window gets the whole area.
        let s = TilingSettings::default();
        assert_eq!(tiling_rects(&s, area, 1)[0], area.inset(4));
        let no_smart = TilingSettings {
            smart_gaps: false,
            ..Default::default()
        };
        assert_eq!(tiling_rects(&no_smart, area, 1)[0], area.inset(12));
        // Master ratio is honoured (55% of the inner area, less gaps).
        let rects = tiling_rects(&s, area, 3);
        assert!(rects[0].w > rects[1].w);
        assert_eq!(rects[1].x, rects[2].x);
    }

    #[test]
    fn alt_tab_ordering_filtering_and_step() {
        let win = |id, app: &str, desktop, minimized, used, created| WindowRef {
            id,
            title: format!("t{id}"),
            app: app.into(),
            desktop,
            minimized,
            last_used_ms: used,
            created_ms: created,
        };
        let windows = vec![
            win(1, "Files", 0, false, 100, 10),
            win(2, "Terminal", 0, true, 300, 20),
            win(3, "Files", 1, false, 200, 30),
        ];
        let mut s = AltTabSettings::default();
        assert_eq!(order_windows(&windows, &s, 0, None), [2, 3, 1]);
        s.scope = AltTabScope::CurrentDesktop;
        assert_eq!(order_windows(&windows, &s, 0, None), [2, 1]);
        s.include_minimized = false;
        assert_eq!(order_windows(&windows, &s, 0, None), [1]);
        s.scope = AltTabScope::CurrentApp;
        s.include_minimized = true;
        assert_eq!(order_windows(&windows, &s, 0, Some("Files")), [3, 1]);
        s.order = AltTabOrder::Alphabetical;
        s.scope = AltTabScope::AllDesktops;
        assert_eq!(order_windows(&windows, &s, 0, None), [1, 3, 2]);
        s.enabled = false;
        assert!(order_windows(&windows, &s, 0, None).is_empty());

        assert_eq!(alt_tab_step(0, -1, 3, true), Some(2));
        assert_eq!(alt_tab_step(2, 1, 3, true), Some(0));
        assert_eq!(alt_tab_step(2, 1, 3, false), None);
        assert_eq!(alt_tab_step(0, 1, 0, true), None);
    }

    #[test]
    fn workspace_navigation_and_names() {
        let mut w = WorkspaceSettings {
            names: vec!["Work".into()],
            ..Default::default()
        };
        assert_eq!(w.name_for(0), "Work");
        assert_eq!(w.name_for(2), "Desktop 3");
        assert_eq!(w.switch_target(3, 1, 4), Some(0));
        assert_eq!(w.switch_target(0, -1, 4), Some(3));
        w.wrap_navigation = false;
        assert_eq!(w.switch_target(3, 1, 4), None);
        assert_eq!(w.switch_target(1, 1, 4), Some(2));
        assert_eq!(w.switch_target(0, 1, 0), None); // live count clamps to 1
    }

    #[test]
    fn shake_detector_triggers_only_on_real_shake() {
        let s = ShakeSettings::default(); // 40px, 3 reversals, 800ms
        let mut d = ShakeDetector::default();
        // Right, left, right, left inside the window -> trigger on
        // the third reversal.
        let feed = |d: &mut ShakeDetector, x, t| d.feed(x, t, &s);
        assert!(!feed(&mut d, 0, 0));
        assert!(!feed(&mut d, 60, 100));
        assert!(!feed(&mut d, 0, 200));
        assert!(!feed(&mut d, 60, 300));
        assert!(feed(&mut d, 0, 400));
        // Small jitter never counts as a leg.
        let mut d = ShakeDetector::default();
        for i in 0..20 {
            assert!(!d.feed(if i % 2 == 0 { 0 } else { 20 }, i * 50, &s));
        }
        // Slow reversals fall outside the window and restart.
        let mut d = ShakeDetector::default();
        assert!(!d.feed(0, 0, &s));
        assert!(!d.feed(60, 100, &s));
        assert!(!d.feed(0, 200, &s));
        assert!(!d.feed(60, 5000, &s));
        assert!(!d.feed(0, 5100, &s));
        // Disabled never triggers.
        let off = ShakeSettings {
            enabled: false,
            ..s.clone()
        };
        let mut d = ShakeDetector::default();
        for (x, t) in [(0, 0), (60, 100), (0, 200), (60, 300), (0, 400)] {
            assert!(!d.feed(x, t, &off));
        }
    }

    #[test]
    fn per_desktop_backgrounds_fall_back() {
        let mut b = BackgroundSettings::default();
        assert_eq!(b.for_desktop(1).0, "deep-sea");
        b.set_for_desktop(1, "sunset", BackgroundFit::Fit);
        // Still same-everywhere mode: entry is stored but not used.
        assert_eq!(b.for_desktop(1).0, "deep-sea");
        b.mode = BackgroundMode::PerDesktop;
        assert_eq!(b.for_desktop(1), ("sunset".into(), BackgroundFit::Fit));
        assert_eq!(b.for_desktop(0).0, "deep-sea");
        b.set_for_desktop(1, "forest", BackgroundFit::Fill);
        assert_eq!(b.per_desktop.len(), 1);
        assert_eq!(b.for_desktop(1).0, "forest");
    }

    #[test]
    fn agent_decisions_respect_scope_and_caps() {
        let mut a = AgentSettings::default();
        // Master switch off denies everything.
        assert_eq!(
            a.decide(AgentAction::FocusWindow, AgentScope::OwnWindows),
            Decision::Deny
        );
        a.enabled = true;
        a.set_permission(AgentAction::FocusWindow, Permission::Allow);
        a.set_permission(AgentAction::CloseWindow, Permission::Allow);
        assert_eq!(
            a.decide(AgentAction::FocusWindow, AgentScope::CurrentDesktop),
            Decision::Allow
        );
        // Beyond the configured scope: denied even when allowed.
        assert_eq!(
            a.decide(AgentAction::FocusWindow, AgentScope::AllDesktops),
            Decision::Deny
        );
        // Close is capped at Ask (and confirm_close keeps it there).
        assert_eq!(
            a.decide(AgentAction::CloseWindow, AgentScope::OwnWindows),
            Decision::Ask
        );
        assert_eq!(
            a.decide(AgentAction::ScreenshotDesktop, AgentScope::OwnWindows),
            Decision::Deny
        );
        assert!(a.any_allow());
    }

    #[test]
    fn audit_log_redacts_filters_prunes_and_exports() {
        let s = AuditSettings {
            max_entries: 3,
            ..Default::default()
        };
        let mut log = AuditLog::default();
        assert!(log.record(
            &s,
            1_000,
            "agent-1",
            AgentAction::MoveWindow,
            Decision::Allow,
            Some("Secret document.txt"),
            "moved /home/roshan/secret.txt to /tmp/x",
        ));
        let e = &log.entries()[0];
        assert_eq!(e.window_title, None); // titles off by default
        assert_eq!(e.detail, "moved [path] to [path]");
        assert_eq!(redact_paths("open ~/notes.md now"), "open [path] now");

        // Decision filter + disabled log store nothing.
        let no_denied = AuditSettings {
            log_denied: false,
            ..s.clone()
        };
        assert!(!log.record(
            &no_denied,
            2_000,
            "a",
            AgentAction::CloseWindow,
            Decision::Deny,
            None,
            "",
        ));
        let off = AuditSettings {
            enabled: false,
            ..s.clone()
        };
        assert!(!log.record(
            &off,
            2_000,
            "a",
            AgentAction::FocusWindow,
            Decision::Allow,
            None,
            "",
        ));
        assert_eq!(log.entries().len(), 1);

        // Size cap keeps the newest; retention drops the old.
        for i in 0..5 {
            log.record(
                &s,
                3_000 + i,
                "a",
                AgentAction::FocusWindow,
                Decision::Ask,
                None,
                &format!("n{i}"),
            );
        }
        assert_eq!(log.entries().len(), 3);
        assert_eq!(log.entries()[2].detail, "n4");
        log.prune(&s, 3_000 + 31 * 86_400_000);
        assert!(log.entries().is_empty());

        // Export escapes forged lines.
        let json = AuditSettings {
            export_format: AuditExportFormat::JsonLines,
            include_window_titles: true,
            ..s.clone()
        };
        log.record(
            &json,
            5_000,
            "a\"b",
            AgentAction::FocusWindow,
            Decision::Allow,
            Some("x\"\n{\"forged\":1}"),
            "hi",
        );
        let out = log.export(&json);
        assert_eq!(out.lines().count(), 1);
        assert!(out.contains("\\\"") && out.contains("\\n"));
    }

    #[test]
    fn every_section_has_rows_and_every_row_applies() {
        let mut s = MultitaskingSettings::default();
        s.agent.enabled = true;
        s.agent
            .set_permission(AgentAction::FocusWindow, Permission::Allow);
        s = s.sanitized();
        for section in Section::ALL {
            let section_rows = rows(section, &s);
            assert!(section_rows.len() >= 6, "{}", section.label());
            for row in &section_rows {
                let action = match &row.kind {
                    RowKind::Toggle { .. } => Action::Toggle,
                    RowKind::Choice { selected, .. } => Action::Choice(*selected),
                    RowKind::Stepper { .. } => Action::Step(1),
                    RowKind::Info(_) => continue,
                };
                let mut trial = s.clone();
                let (_, status) = apply(&mut trial, &row.id, action);
                assert!(!status.is_empty(), "row {} gave no status", row.id);
                assert!(trial.is_valid(), "row {} broke validity", row.id);
            }
        }
        // Audit row is locked while an agent action is allowed.
        let audit_rows = rows(Section::Audit, &s);
        assert!(matches!(
            audit_rows[0].kind,
            RowKind::Toggle {
                on: true,
                locked: true
            }
        ));
        let before = s.clone();
        let (_, status) = apply(&mut s, "audit.enabled", Action::Toggle);
        assert_eq!(s, before);
        assert!(status.contains("stays on"));
        // Unknown rows are harmless no-ops.
        assert_eq!(
            apply(&mut s, "nope.nope", Action::Toggle),
            (Effect::None, String::new())
        );
    }

    #[test]
    fn apply_choices_steppers_and_agent_rows() {
        let mut s = MultitaskingSettings::default();
        let (fx, _) = apply(&mut s, "tiling.mode", Action::Choice(2));
        assert_eq!(fx, Effect::Tiling);
        assert_eq!(s.tiling.mode, TilingMode::Hybrid);
        assert!(s.tiling.enabled);
        apply(&mut s, "tiling.mode", Action::Choice(99)); // ignored
        assert_eq!(s.tiling.mode, TilingMode::Hybrid);
        apply(&mut s, "workspaces.count", Action::Step(-99));
        assert_eq!(s.workspaces.count, 1);
        apply(&mut s, "snap.gap_px", Action::Step(99));
        assert_eq!(s.snap.gap_px, 32);
        // Capped agent actions expose no Allow choice; index 2 is a
        // no-op, and even a direct set is sanitized back to Ask.
        let agent_rows = rows(Section::Agent, &s);
        let close = agent_rows
            .iter()
            .find(|r| r.id == "agent.action.close-window")
            .unwrap();
        assert!(matches!(&close.kind, RowKind::Choice { options, .. } if options.len() == 2));
        apply(&mut s, "agent.action.close-window", Action::Choice(2));
        assert_eq!(
            s.agent.permission_for(AgentAction::CloseWindow),
            Permission::Ask
        );
        apply(&mut s, "agent.action.focus-window", Action::Choice(2));
        assert_eq!(
            s.agent.permission_for(AgentAction::FocusWindow),
            Permission::Allow
        );
        // Granting an Allow while the agent is on forces audit on.
        s.audit.enabled = false;
        apply(&mut s, "agent.enabled", Action::Toggle);
        assert!(s.agent.enabled && s.audit.enabled);
        assert!(s.is_valid());
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply multitasking settings to the host
// ---------------------------------------------------------------------
//
// Linux: GNOME mutter/wm/shell gsettings with read-back (edge
// tiling, dynamic/fixed workspaces, names, focus mode, switcher
// scope). Windows: HKCU Explorer snap/shake values that Explorer
// actually reads. macOS: Sequoia WindowManager tiling defaults +
// Dock spaces behaviour. Tiling algorithms, gaps, shake tuning and
// per-desktop backgrounds are Crabby-compositor features with no
// host equivalent: refused by name.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_multitasking_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &MultitaskingSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            a.gsettings_bool(
                runner,
                "edge tiling (snap)",
                "org.gnome.mutter",
                "edge-tiling",
                s.snap.enabled && s.snap.drag_to_edge,
            );
            a.gsettings_bool(
                runner,
                "dynamic workspaces",
                "org.gnome.mutter",
                "dynamic-workspaces",
                s.workspaces.mode == WorkspaceMode::Dynamic,
            );
            if s.workspaces.mode == WorkspaceMode::Fixed {
                a.gsettings(
                    runner,
                    "workspace count",
                    "org.gnome.desktop.wm.preferences",
                    "num-workspaces",
                    &s.workspaces.count.clamp(1, 36).to_string(),
                );
            } else {
                a.leg_refused(
                    "workspace count",
                    "GNOME dynamic workspaces ignore a fixed count",
                );
            }
            let names: Vec<&str> = s
                .workspaces
                .names
                .iter()
                .map(|n| n.as_str())
                .filter(|n| {
                    !n.is_empty()
                        && n.len() <= 64
                        && !n.chars().any(|c| c.is_control() || c == '\'' || c == '"')
                })
                .collect();
            if names.len() == s.workspaces.names.len() && !names.is_empty() {
                let value = format!(
                    "[{}]",
                    names
                        .iter()
                        .map(|n| format!("'{n}'"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                a.gsettings(
                    runner,
                    "workspace names",
                    "org.gnome.desktop.wm.preferences",
                    "workspace-names",
                    &value,
                );
            } else if !s.workspaces.names.is_empty() {
                a.leg_refused(
                    "workspace names",
                    "a name is empty/unsafe for GVariant text",
                );
            }
            a.gsettings(
                runner,
                "focus mode",
                "org.gnome.desktop.wm.preferences",
                "focus-mode",
                if s.tiling.focus_follows_mouse {
                    "sloppy"
                } else {
                    "click"
                },
            );
            a.gsettings_bool(
                runner,
                "app switcher current workspace",
                "org.gnome.shell.app-switcher",
                "current-workspace-only",
                s.alt_tab.scope == AltTabScope::CurrentDesktop,
            );
            a.gsettings_bool(
                runner,
                "window switcher current workspace",
                "org.gnome.shell.window-switcher",
                "current-workspace-only",
                s.alt_tab.scope == AltTabScope::CurrentDesktop,
            );
            a.gsettings_bool(
                runner,
                "workspaces on all monitors",
                "org.gnome.mutter",
                "workspaces-only-on-primary",
                !s.workspaces.per_monitor,
            );
            a.leg_refused(
                "snap layouts / assist",
                "GNOME has no snap-layout picker setting; Crabby compositor feature",
            );
            a.leg_refused(
                "tiling algorithm / gaps",
                "GNOME is not a tiling WM; Crabby compositor feature",
            );
            a.leg_refused(
                "shake to minimize",
                "no GNOME equivalent; Crabby compositor feature",
            );
        }
        OsKind::Windows => {
            let adv = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
            a.reg_dword(
                runner,
                "snap windows",
                adv,
                "SnapAssist",
                u32::from(s.snap.enabled),
            );
            a.reg_dword(
                runner,
                "snap assist flyout",
                adv,
                "EnableSnapAssistFlyout",
                u32::from(s.snap.snap_assist),
            );
            a.reg_dword(
                runner,
                "snap layout hover",
                adv,
                "EnableSnapBar",
                u32::from(s.snap.show_layouts_on_hover),
            );
            a.reg_dword(
                runner,
                "shake to minimize",
                adv,
                "DisallowShaking",
                u32::from(!s.shake.enabled),
            );
            a.reg_dword(
                runner,
                "taskbar on all desktops",
                adv,
                "MMTaskbarEnabled",
                u32::from(s.workspaces.pinned_on_all_desktops),
            );
            a.leg_refused(
                "virtual desktop count/names",
                "Windows virtual desktops have no stock count/name command",
            );
            a.leg_refused(
                "alt-tab scope",
                "AltTabSettings bitfield is undocumented; not rewritten blind",
            );
            a.leg_refused(
                "tiling algorithm / gaps",
                "Windows snap has no tiling algorithm/gap setting; Crabby feature",
            );
        }
        OsKind::MacOs => {
            let wm = "com.apple.WindowManager";
            a.defaults_bool(
                runner,
                "tile by edge drag",
                wm,
                "EnableTilingByEdgeDrag",
                s.snap.enabled && s.snap.drag_to_edge,
            );
            a.defaults_bool(
                runner,
                "tile by top edge drag",
                wm,
                "EnableTopTilingByEdgeDrag",
                s.snap.enabled,
            );
            a.defaults_bool(
                runner,
                "tiling option accelerator",
                wm,
                "EnableTilingOptionAccelerator",
                s.snap.keyboard_shortcuts,
            );
            // mru-spaces = auto-rearrange Spaces by recent use;
            // wrap navigation has no macOS equivalent, so this leg
            // maps the closest real behaviour and says so in label.
            a.defaults_bool(
                runner,
                "spaces auto-rearrange (closest to wrap)",
                "com.apple.dock",
                "mru-spaces",
                s.workspaces.wrap_navigation,
            );
            a.defaults_bool(
                runner,
                "group windows by app in Expose",
                "com.apple.dock",
                "expose-group-apps",
                s.alt_tab.scope == AltTabScope::CurrentApp,
            );
            a.leg_refused(
                "workspace count/names",
                "macOS Spaces count/names have no defaults key",
            );
            a.leg_refused("shake to minimize", "no macOS equivalent");
            a.leg_refused(
                "tiling algorithm / gaps",
                "macOS tiling has no algorithm/gap defaults key; Crabby feature",
            );
        }
        OsKind::Other => {
            a.leg_refused("multitasking", "no host backend known for this OS");
        }
    }
    if os != OsKind::Other {
        a.leg_refused(
            "per-desktop backgrounds",
            "host wallpaper is applied by Personalization settings, not duplicated here",
        );
    }
    a.finish("Multitasking")
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_multitasking_legs() {
        let mut s = MultitaskingSettings::default();
        s.workspaces.mode = WorkspaceMode::Fixed;
        s.workspaces.count = 4;
        s.workspaces.names = vec!["Code".into(), "Chat".into()];
        let probe = apply_multitasking_with(&MockRunner::new(), OsKind::Linux, &s);
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_multitasking_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 8, "{}", out.message);
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"['Code', 'Chat']".to_string())));
    }

    #[test]
    fn windows_mac_multitasking_and_unsafe_names() {
        let s = MultitaskingSettings::default();
        let out = apply_multitasking_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("virtual desktop"), "{}", out.message);
        let out = apply_multitasking_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("shake"), "{}", out.message);

        let mut s = MultitaskingSettings::default();
        s.workspaces.names = vec!["it's".into()];
        let out = apply_multitasking_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(out.message.contains("workspace names"), "{}", out.message);
        assert!(out
            .attempted
            .iter()
            .all(|a| !a.iter().any(|x| x.contains("it's"))));

        let out = apply_multitasking_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_snap_rects_forged_work_area_does_not_overflow() {
        let rects = snap_rects("halves", Rect::new(i32::MAX - 10, 0, i32::MAX, 100), 0);
        assert_eq!(rects.len(), 2);
        assert!(rects.iter().all(|r| r.w >= 0 && r.h >= 0));
    }
}
