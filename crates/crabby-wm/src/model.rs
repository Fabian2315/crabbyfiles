//! Window-management model: integer geometry, tiling layouts
//! (BSP / grid / master-stack / floating), snap zones and named
//! snap layouts, workspaces (virtual desktops), multi-monitor
//! placement, the minimize/maximize/fullscreen state machine,
//! focus policies, MRU order and the Alt-Tab switcher session,
//! and directional focus.
//!
//! This is a *model*: it computes where windows should go and
//! tracks their state. It does not talk to a compositor. On a
//! real desktop the placements computed here would be applied
//! through the platform paths documented in `probe` and
//! `docs/WINDOW_MANAGEMENT.md` (X11/EWMH, Wayland foreign-
//! toplevel, Win32, macOS Accessibility); until one of those
//! control channels is wired, every window here is a model
//! window and the UI labels it as such.
//!
//! All geometry is integer logical pixels. Ratios are per-mille
//! integers so layouts are exact and testable.

use std::collections::HashMap;

use crate::shell::{
    sanitize_display_text, MAX_APP_CHARS, MAX_MONITOR_NAME_CHARS, MAX_TITLE_CHARS,
    MAX_WORKSPACE_NAME_CHARS,
};

// ---------- geometry ----------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Geo {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Geo {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }
    pub fn right(&self) -> i32 {
        self.x.saturating_add(self.w)
    }
    pub fn bottom(&self) -> i32 {
        self.y.saturating_add(self.h)
    }
    pub fn area(&self) -> i64 {
        (self.w.max(0) as i64) * (self.h.max(0) as i64)
    }
    pub fn center(&self) -> (i32, i32) {
        (
            self.x.saturating_add(self.w / 2),
            self.y.saturating_add(self.h / 2),
        )
    }
    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.right() && py >= self.y && py < self.bottom()
    }
    pub fn intersects(&self, other: &Geo) -> bool {
        self.x < other.right()
            && other.x < self.right()
            && self.y < other.bottom()
            && other.y < self.bottom()
    }
    /// Shrink by `n` on every side (never below 1x1, and
    /// never escaping the rect: an oversized inset on a
    /// tiny area used to land wholly outside it, proof20).
    pub fn inset(&self, n: i32) -> Geo {
        let n = n.max(0).min(((self.w.min(self.h).max(1) - 1) / 2).max(0));
        Geo::new(
            self.x.saturating_add(n),
            self.y.saturating_add(n),
            self.w.saturating_sub(n.saturating_mul(2)).max(1),
            self.h.saturating_sub(n.saturating_mul(2)).max(1),
        )
    }
    /// Clamp this rect fully inside `bounds`, shrinking if needed.
    pub fn clamped_inside(&self, bounds: Geo) -> Geo {
        // Degenerate bounds (zero/negative size, from hostile
        // restored state) must not invert the clamp range:
        // `i32::clamp` panics when min > max.
        let w = self.w.min(bounds.w).max(1);
        let h = self.h.min(bounds.h).max(1);
        let max_x = bounds.right().saturating_sub(w).max(bounds.x);
        let max_y = bounds.bottom().saturating_sub(h).max(bounds.y);
        let x = self.x.clamp(bounds.x, max_x);
        let y = self.y.clamp(bounds.y, max_y);
        Geo::new(x, y, w, h)
    }
    /// Split vertically: left gets `ratio_milli`/1000 of the width,
    /// minus half the gap on each side of the seam.
    pub fn split_vertical(&self, ratio_milli: u32, gap: i32) -> (Geo, Geo) {
        let gap = gap.clamp(0, 4096);
        let left_w = ((self.w.max(0) as i64 * ratio_milli.min(1000) as i64) / 1000) as i32;
        let left = Geo::new(self.x, self.y, (left_w - gap / 2).max(1), self.h.max(1));
        let right_x = self.x.saturating_add(left_w).saturating_add(gap - gap / 2);
        let right = Geo::new(
            right_x,
            self.y,
            self.right().saturating_sub(right_x).max(1),
            self.h.max(1),
        );
        (left, right)
    }
    pub fn split_horizontal(&self, ratio_milli: u32, gap: i32) -> (Geo, Geo) {
        let gap = gap.clamp(0, 4096);
        let top_h = ((self.h.max(0) as i64 * ratio_milli.min(1000) as i64) / 1000) as i32;
        let top = Geo::new(self.x, self.y, self.w.max(1), (top_h - gap / 2).max(1));
        let bot_y = self.y.saturating_add(top_h).saturating_add(gap - gap / 2);
        let bottom = Geo::new(
            self.x,
            bot_y,
            self.w.max(1),
            self.bottom().saturating_sub(bot_y).max(1),
        );
        (top, bottom)
    }
}

/// Proportionally remap a rect from one work area to another
/// (moving a window between monitors of different sizes).
pub fn remap_rect(rect: Geo, from: Geo, to: Geo) -> Geo {
    if from.w <= 0 || from.h <= 0 {
        return rect.clamped_inside(to);
    }
    // i64 throughout, clamped back to i32: hostile rects at
    // i32 extremes previously overflowed the subtraction (and
    // truncated the scaled result) before clamping could run.
    let clamp_i32 = |v: i64| v.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    let fx = (rect.x as i64 - from.x as i64) * to.w as i64 / from.w as i64;
    let fy = (rect.y as i64 - from.y as i64) * to.h as i64 / from.h as i64;
    let fw = clamp_i32((rect.w as i64 * to.w as i64 / from.w as i64).max(1));
    let fh = clamp_i32((rect.h as i64 * to.h as i64 / from.h as i64).max(1));
    Geo::new(
        clamp_i32(to.x as i64 + fx),
        clamp_i32(to.y as i64 + fy),
        fw,
        fh,
    )
    .clamped_inside(to)
}

// ---------- layouts ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutKind {
    Bsp,
    Grid,
    MasterStack,
    Floating,
}

impl LayoutKind {
    pub fn label(self) -> &'static str {
        match self {
            LayoutKind::Bsp => "BSP",
            LayoutKind::Grid => "Grid",
            LayoutKind::MasterStack => "Master-stack",
            LayoutKind::Floating => "Floating",
        }
    }
    pub const ALL: [LayoutKind; 4] = [
        LayoutKind::Bsp,
        LayoutKind::Grid,
        LayoutKind::MasterStack,
        LayoutKind::Floating,
    ];
    pub fn from_label(s: &str) -> Option<LayoutKind> {
        LayoutKind::ALL.iter().find(|l| l.label() == s).copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutConfig {
    /// Gap between tiled windows.
    pub gap: i32,
    /// Gap between the work-area edge and the outermost windows.
    pub outer_gap: i32,
    /// Master column share, per-mille (550 = 55%).
    pub master_ratio_milli: u32,
    /// Windows in the master column.
    pub master_count: usize,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            gap: 10,
            outer_gap: 10,
            master_ratio_milli: 550,
            master_count: 1,
        }
    }
}

impl LayoutConfig {
    /// Clamp a config that may have come from persisted or
    /// agent-supplied state into the supported range, so gap
    /// arithmetic in the layout functions cannot overflow.
    pub fn sanitized(self) -> LayoutConfig {
        LayoutConfig {
            gap: self.gap.clamp(0, 256),
            outer_gap: self.outer_gap.clamp(0, 256),
            master_ratio_milli: self.master_ratio_milli.clamp(100, 900),
            master_count: self.master_count.clamp(1, 8),
        }
    }
}

/// Most tiles one layout pass will compute. Real desktops
/// never approach this; the bound keeps a hostile window
/// count from forcing an unbounded allocation/recursion.
pub const MAX_TILES: usize = 512;

/// Compute `n` tile rects inside `area`. Floating returns empty:
/// floating windows keep their own rects (see `cascade_rect`).
pub fn layout_rects(kind: LayoutKind, area: Geo, n: usize, cfg: &LayoutConfig) -> Vec<Geo> {
    if n == 0 || kind == LayoutKind::Floating {
        return Vec::new();
    }
    let n = n.min(MAX_TILES);
    let cfg = &cfg.sanitized();
    let area = area.sanitized();
    let inner = area.inset(cfg.outer_gap);
    let rects = match kind {
        LayoutKind::Bsp => {
            let mut out = Vec::with_capacity(n);
            bsp(inner, n, cfg.gap, &mut out);
            out
        }
        LayoutKind::Grid => grid(inner, n, cfg.gap),
        LayoutKind::MasterStack => master_stack(inner, n, cfg),
        LayoutKind::Floating => unreachable!(),
    };
    // Containment is the promise (proof20): max gaps on a
    // tiny area must not push tiles outside it.
    rects.into_iter().map(|r| r.clamped_inside(area)).collect()
}

fn bsp(area: Geo, n: usize, gap: i32, out: &mut Vec<Geo>) {
    if n == 1 {
        out.push(area);
        return;
    }
    // Split the longer axis; the first half takes ceil(n/2) so
    // the tree stays balanced and earlier windows get more room.
    let first = n.div_ceil(2);
    if area.w >= area.h {
        let (a, b) = area.split_vertical(500, gap);
        bsp(a, first, gap, out);
        bsp(b, n - first, gap, out);
    } else {
        let (a, b) = area.split_horizontal(500, gap);
        bsp(a, first, gap, out);
        bsp(b, n - first, gap, out);
    }
}

fn grid(area: Geo, n: usize, gap: i32) -> Vec<Geo> {
    // Columns chosen for near-square cells given the aspect.
    let aspect = area.w.max(1) as f64 / area.h.max(1) as f64;
    let cols = ((n as f64 * aspect).sqrt().ceil() as usize).clamp(1, n);
    let rows = n.div_ceil(cols);
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let (col, row) = (i % cols, i / cols);
        // Last row with fewer items stretches its cells evenly.
        let in_row = if row == rows - 1 {
            n - row * cols
        } else {
            cols
        };
        let cell_w = ((area.w as i64 - gap as i64 * (in_row as i64 - 1)) / in_row as i64) as i32;
        let cell_h = ((area.h as i64 - gap as i64 * (rows as i64 - 1)) / rows as i64) as i32;
        let x = area
            .x
            .saturating_add((col as i64 * (cell_w as i64 + gap as i64)) as i32);
        let y = area
            .y
            .saturating_add((row as i64 * (cell_h as i64 + gap as i64)) as i32);
        // Last column/row absorbs rounding remainder.
        let w = if col == in_row - 1 {
            area.right().saturating_sub(x)
        } else {
            cell_w
        };
        let h = if row == rows - 1 {
            area.bottom().saturating_sub(y)
        } else {
            cell_h
        };
        out.push(Geo::new(x, y, w.max(1), h.max(1)));
    }
    out
}

fn master_stack(area: Geo, n: usize, cfg: &LayoutConfig) -> Vec<Geo> {
    let masters = cfg.master_count.clamp(1, n);
    if n == masters {
        // Everything is master: one column split evenly.
        return split_column(area, n, cfg.gap);
    }
    let (master_area, stack_area) = area.split_vertical(cfg.master_ratio_milli, cfg.gap);
    let mut out = split_column(master_area, masters, cfg.gap);
    out.extend(split_column(stack_area, n - masters, cfg.gap));
    out
}

fn split_column(area: Geo, n: usize, gap: i32) -> Vec<Geo> {
    let cell_h = ((area.h as i64 - gap as i64 * (n as i64 - 1)) / n as i64) as i32;
    (0..n)
        .map(|i| {
            let y = area
                .y
                .saturating_add((i as i64 * (cell_h as i64 + gap as i64)) as i32);
            let h = if i == n - 1 {
                area.bottom().saturating_sub(y)
            } else {
                cell_h
            };
            Geo::new(area.x, y, area.w.max(1), h.max(1))
        })
        .collect()
}

/// Default floating placement: centred-ish cascade by index.
pub fn cascade_rect(area: Geo, index: usize, w: i32, h: i32) -> Geo {
    let step = 36i64;
    let w = w.max(1);
    let h = h.max(1);
    let span_x = area.w.saturating_sub(w).max(0);
    let span_y = area.h.saturating_sub(h).max(0);
    // i64: `index as i32 * step` overflowed for large indexes.
    let off =
        ((index as i64).saturating_mul(step) % (span_x.min(span_y).max(1) as i64 + step)) as i32;
    Geo::new(
        area.x.saturating_add((span_x / 4 + off).min(span_x)),
        area.y.saturating_add((span_y / 5 + off).min(span_y)),
        w.min(area.w).max(1),
        h.min(area.h).max(1),
    )
}

// ---------- snap ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapZone {
    LeftHalf,
    RightHalf,
    TopHalf,
    BottomHalf,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
    LeftThird,
    CenterThird,
    RightThird,
    LeftTwoThirds,
    RightTwoThirds,
    Center,
    Maximize,
}

impl SnapZone {
    pub fn label(self) -> &'static str {
        match self {
            SnapZone::LeftHalf => "Left half",
            SnapZone::RightHalf => "Right half",
            SnapZone::TopHalf => "Top half",
            SnapZone::BottomHalf => "Bottom half",
            SnapZone::TopLeft => "Top-left quarter",
            SnapZone::TopRight => "Top-right quarter",
            SnapZone::BottomLeft => "Bottom-left quarter",
            SnapZone::BottomRight => "Bottom-right quarter",
            SnapZone::LeftThird => "Left third",
            SnapZone::CenterThird => "Centre third",
            SnapZone::RightThird => "Right third",
            SnapZone::LeftTwoThirds => "Left two-thirds",
            SnapZone::RightTwoThirds => "Right two-thirds",
            SnapZone::Center => "Centre",
            SnapZone::Maximize => "Maximize",
        }
    }
    pub const ALL: [SnapZone; 15] = [
        SnapZone::LeftHalf,
        SnapZone::RightHalf,
        SnapZone::TopHalf,
        SnapZone::BottomHalf,
        SnapZone::TopLeft,
        SnapZone::TopRight,
        SnapZone::BottomLeft,
        SnapZone::BottomRight,
        SnapZone::LeftThird,
        SnapZone::CenterThird,
        SnapZone::RightThird,
        SnapZone::LeftTwoThirds,
        SnapZone::RightTwoThirds,
        SnapZone::Center,
        SnapZone::Maximize,
    ];
}

pub fn snap_rect(zone: SnapZone, area: Geo, gap: i32) -> Geo {
    let gap = gap.clamp(0, 256);
    let area = area.sanitized();
    let a = area.inset(gap);
    let half_w = (a.w - gap) / 2;
    let half_h = (a.h - gap) / 2;
    let third_w = (a.w - 2 * gap) / 3;
    let (x, y, w, h) = match zone {
        SnapZone::LeftHalf => (a.x, a.y, half_w, a.h),
        SnapZone::RightHalf => (a.right() - half_w, a.y, half_w, a.h),
        SnapZone::TopHalf => (a.x, a.y, a.w, half_h),
        SnapZone::BottomHalf => (a.x, a.bottom() - half_h, a.w, half_h),
        SnapZone::TopLeft => (a.x, a.y, half_w, half_h),
        SnapZone::TopRight => (a.right() - half_w, a.y, half_w, half_h),
        SnapZone::BottomLeft => (a.x, a.bottom() - half_h, half_w, half_h),
        SnapZone::BottomRight => (a.right() - half_w, a.bottom() - half_h, half_w, half_h),
        SnapZone::LeftThird => (a.x, a.y, third_w, a.h),
        SnapZone::CenterThird => (a.x + third_w + gap, a.y, third_w, a.h),
        SnapZone::RightThird => (a.right() - third_w, a.y, third_w, a.h),
        SnapZone::LeftTwoThirds => (a.x, a.y, a.w - third_w - gap, a.h),
        SnapZone::RightTwoThirds => (a.x + third_w + gap, a.y, a.w - third_w - gap, a.h),
        SnapZone::Center => {
            let w = (a.w as i64 * 2 / 3) as i32;
            let h = (a.h as i64 * 2 / 3) as i32;
            (a.x + (a.w - w) / 2, a.y + (a.h - h) / 2, w, h)
        }
        SnapZone::Maximize => (area.x, area.y, area.w, area.h),
    };
    Geo::new(x, y, w.max(1), h.max(1)).clamped_inside(area)
}

/// Drag-to-edge detection: which zone a pointer at (px, py)
/// triggers. Corners beat edges; top edge alone maximizes
/// (Windows convention). `edge` is the trigger band in pixels.
pub fn snap_zone_at(px: i32, py: i32, area: Geo, edge: i32) -> Option<SnapZone> {
    if !area.contains(px, py) {
        return None;
    }
    let edge = edge.clamp(0, 4096) as i64;
    let left = (px as i64 - area.x as i64) < edge;
    let right = (area.right() as i64 - 1 - px as i64) < edge;
    let top = (py as i64 - area.y as i64) < edge;
    let bottom = (area.bottom() as i64 - 1 - py as i64) < edge;
    match (left, right, top, bottom) {
        (true, _, true, _) => Some(SnapZone::TopLeft),
        (_, true, true, _) => Some(SnapZone::TopRight),
        (true, _, _, true) => Some(SnapZone::BottomLeft),
        (_, true, _, true) => Some(SnapZone::BottomRight),
        (true, _, _, _) => Some(SnapZone::LeftHalf),
        (_, true, _, _) => Some(SnapZone::RightHalf),
        (_, _, true, _) => Some(SnapZone::Maximize),
        (_, _, _, true) => Some(SnapZone::BottomHalf),
        _ => None,
    }
}

/// Named multi-window snap layouts (Windows 11 Snap Layouts
/// style): pick a layout, windows fill its zones in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapLayout {
    TwoColumns,
    ThreeColumns,
    MainAndSide,
    Quad,
    MainAndStack,
}

impl SnapLayout {
    pub fn label(self) -> &'static str {
        match self {
            SnapLayout::TwoColumns => "Two columns",
            SnapLayout::ThreeColumns => "Three columns",
            SnapLayout::MainAndSide => "Main + side",
            SnapLayout::Quad => "Quad",
            SnapLayout::MainAndStack => "Main + stack",
        }
    }
    pub const ALL: [SnapLayout; 5] = [
        SnapLayout::TwoColumns,
        SnapLayout::ThreeColumns,
        SnapLayout::MainAndSide,
        SnapLayout::Quad,
        SnapLayout::MainAndStack,
    ];
    pub fn zones(self) -> &'static [SnapZone] {
        match self {
            SnapLayout::TwoColumns => &[SnapZone::LeftHalf, SnapZone::RightHalf],
            SnapLayout::ThreeColumns => &[
                SnapZone::LeftThird,
                SnapZone::CenterThird,
                SnapZone::RightThird,
            ],
            SnapLayout::MainAndSide => &[SnapZone::LeftTwoThirds, SnapZone::RightThird],
            SnapLayout::Quad => &[
                SnapZone::TopLeft,
                SnapZone::TopRight,
                SnapZone::BottomLeft,
                SnapZone::BottomRight,
            ],
            SnapLayout::MainAndStack => &[
                SnapZone::LeftHalf,
                SnapZone::TopRight,
                SnapZone::BottomRight,
            ],
        }
    }
    pub fn rects(self, area: Geo, gap: i32) -> Vec<Geo> {
        self.zones()
            .iter()
            .map(|z| snap_rect(*z, area, gap))
            .collect()
    }
}

// ---------- windows, workspaces, monitors ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowState {
    Normal,
    Minimized,
    Maximized,
    Fullscreen,
}

impl WindowState {
    pub fn label(self) -> &'static str {
        match self {
            WindowState::Normal => "Normal",
            WindowState::Minimized => "Minimized",
            WindowState::Maximized => "Maximized",
            WindowState::Fullscreen => "Fullscreen",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    Tiled,
    Floating,
    Snapped(SnapZone),
}

impl Placement {
    pub fn label(self) -> String {
        match self {
            Placement::Tiled => "Tiled".into(),
            Placement::Floating => "Floating".into(),
            Placement::Snapped(z) => format!("Snapped: {}", z.label()),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Window {
    pub id: u64,
    pub title: String,
    pub app: String,
    pub workspace: u64,
    pub monitor: u64,
    pub state: WindowState,
    /// State to return to from Minimized/Fullscreen.
    pub prev_state: WindowState,
    pub placement: Placement,
    pub rect: Geo,
    /// Rect before maximize/fullscreen/snap, for restore.
    pub restore_rect: Geo,
    pub min_w: i32,
    pub min_h: i32,
    pub always_on_top: bool,
    /// Visible on every workspace of its monitor.
    pub sticky: bool,
    /// Demands attention (EWMH `_NET_WM_STATE_DEMANDS_ATTENTION`
    /// / shell urgency). Cleared when the window is focused.
    pub urgent: bool,
}

/// A real window owned by the host compositor/WM, imported
/// into the model (EWMH listing today). The external id is
/// kept as the model id so shell/Alt-Tab references stay
/// stable across re-syncs.
#[derive(Clone, Debug, PartialEq)]
pub struct ExternalWindow {
    pub id: u64,
    pub title: String,
    pub app: String,
    pub workspace: u64,
    pub monitor: u64,
    pub rect: Option<Geo>,
    pub sticky: bool,
    pub urgent: bool,
    pub minimized: bool,
    pub maximized: bool,
    pub fullscreen: bool,
    pub always_on_top: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Workspace {
    pub id: u64,
    pub name: String,
    pub layout: LayoutKind,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Monitor {
    pub id: u64,
    pub name: String,
    pub rect: Geo,
    /// Rect minus panels/taskbar.
    pub work_area: Geo,
    /// Scale per-mille (1000 = 100%).
    pub scale_milli: u32,
    pub primary: bool,
    /// Workspace currently shown on this monitor.
    pub workspace: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusPolicy {
    ClickToFocus,
    FollowsMouse,
    /// Follows mouse, but keeps focus over empty desktop.
    Sloppy,
    /// Follows mouse after a dwell delay.
    FollowsMouseDelayed,
}

impl FocusPolicy {
    pub fn label(self) -> &'static str {
        match self {
            FocusPolicy::ClickToFocus => "Click to focus",
            FocusPolicy::FollowsMouse => "Focus follows mouse",
            FocusPolicy::Sloppy => "Sloppy focus",
            FocusPolicy::FollowsMouseDelayed => "Focus follows (delayed)",
        }
    }
    pub const ALL: [FocusPolicy; 4] = [
        FocusPolicy::ClickToFocus,
        FocusPolicy::FollowsMouse,
        FocusPolicy::Sloppy,
        FocusPolicy::FollowsMouseDelayed,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Left,
    Right,
    Up,
    Down,
}

/// An in-progress Alt-Tab: MRU order frozen at begin, a cursor,
/// commit focuses the cursor, cancel changes nothing.
#[derive(Clone, Debug, PartialEq)]
pub struct AltTabSession {
    pub order: Vec<u64>,
    pub index: usize,
}

impl AltTabSession {
    pub fn selected(&self) -> Option<u64> {
        self.order.get(self.index).copied()
    }
    pub fn cycle(&mut self, forward: bool) {
        if self.order.is_empty() {
            return;
        }
        let n = self.order.len();
        // Normalise first: a corrupt/restored cursor at
        // usize::MAX previously overflowed the addition.
        let cur = self.index % n;
        self.index = if forward {
            (cur + 1) % n
        } else {
            (cur + n - 1) % n
        };
    }
}

pub const MAX_WORKSPACES: usize = 12;

#[derive(Clone, Debug)]
pub struct Wm {
    pub windows: Vec<Window>,
    pub workspaces: Vec<Workspace>,
    pub monitors: Vec<Monitor>,
    pub focused: Option<u64>,
    /// Most-recently-used window ids, front = most recent.
    pub mru: Vec<u64>,
    /// Stacking order, back = topmost.
    pub z_order: Vec<u64>,
    pub focus_policy: FocusPolicy,
    pub layout_cfg: LayoutConfig,
    next_id: u64,
    pending_focus: Option<(u64, i64)>,
}

impl Default for Wm {
    fn default() -> Self {
        Self::new()
    }
}

impl Wm {
    pub fn new() -> Self {
        let mut wm = Self {
            windows: Vec::new(),
            workspaces: Vec::new(),
            monitors: Vec::new(),
            focused: None,
            mru: Vec::new(),
            z_order: Vec::new(),
            focus_policy: FocusPolicy::ClickToFocus,
            layout_cfg: LayoutConfig::default(),
            next_id: 1,
            pending_focus: None,
        };
        let ws = wm.create_workspace("1").expect("first workspace");
        wm.add_monitor(
            "Primary display (model)",
            Geo::new(0, 0, 1920, 1080),
            Geo::new(0, 0, 1920, 1040),
            1000,
            true,
            ws,
        );
        wm
    }

    fn alloc_id(&mut self) -> u64 {
        // Never reissue a live id (proof13): a restored id at
        // u64::MAX used to saturate the counter and hand MAX
        // out again. Wrap past the top (0 is never an id) and
        // scan for the first unused id; the live set is
        // finite, so this terminates.
        let mut candidate = self.next_id;
        loop {
            if candidate != 0
                && !self.windows.iter().any(|w| w.id == candidate)
                && !self.workspaces.iter().any(|w| w.id == candidate)
                && !self.monitors.iter().any(|m| m.id == candidate)
            {
                break;
            }
            candidate = candidate.wrapping_add(1);
        }
        self.next_id = candidate.wrapping_add(1);
        candidate
    }

    /// After session restore: guarantee future allocations
    /// cannot collide with restored ids.
    pub fn ensure_next_id_above(&mut self, max_existing: u64) {
        if self.next_id <= max_existing {
            // Wrapping: above u64::MAX there is no id, so the
            // counter wraps and alloc_id scans for an unused
            // one instead of saturating onto MAX itself.
            self.next_id = max_existing.wrapping_add(1);
        }
    }

    // ----- lookups -----
    pub fn window(&self, id: u64) -> Option<&Window> {
        self.windows.iter().find(|w| w.id == id)
    }
    pub fn window_mut(&mut self, id: u64) -> Option<&mut Window> {
        self.windows.iter_mut().find(|w| w.id == id)
    }
    pub fn workspace(&self, id: u64) -> Option<&Workspace> {
        self.workspaces.iter().find(|w| w.id == id)
    }
    pub fn monitor(&self, id: u64) -> Option<&Monitor> {
        self.monitors.iter().find(|m| m.id == id)
    }
    pub fn primary_monitor(&self) -> Option<&Monitor> {
        self.monitors
            .iter()
            .find(|m| m.primary)
            .or_else(|| self.monitors.first())
    }
    pub fn monitor_at(&self, px: i32, py: i32) -> Option<&Monitor> {
        self.monitors.iter().find(|m| m.rect.contains(px, py))
    }
    pub fn windows_on(&self, workspace: u64) -> Vec<&Window> {
        self.windows
            .iter()
            .filter(|w| w.workspace == workspace)
            .collect()
    }
    /// Visible = on the workspace its monitor shows (or sticky)
    /// and not minimized.
    pub fn is_visible(&self, w: &Window) -> bool {
        if w.state == WindowState::Minimized {
            return false;
        }
        match self.monitor(w.monitor) {
            Some(m) => w.sticky || m.workspace == w.workspace,
            None => false,
        }
    }
    pub fn visible_windows(&self) -> Vec<&Window> {
        self.z_order
            .iter()
            .filter_map(|id| self.window(*id))
            .filter(|w| self.is_visible(w))
            .collect()
    }

    // ----- monitors -----
    pub fn add_monitor(
        &mut self,
        name: &str,
        rect: Geo,
        work_area: Geo,
        scale_milli: u32,
        primary: bool,
        workspace: u64,
    ) -> u64 {
        let id = self.alloc_id();
        if primary {
            for m in &mut self.monitors {
                m.primary = false;
            }
        }
        let name = sanitize_display_text(name, MAX_MONITOR_NAME_CHARS);
        // A monitor must show a real workspace: a forged or
        // stale workspace id would make every window on it
        // invisible with no switch target. Fall back to the
        // first workspace (diagnose() still flags a model
        // with no workspaces at all).
        let workspace = if self.workspace(workspace).is_some() {
            workspace
        } else {
            self.workspaces.first().map(|w| w.id).unwrap_or(workspace)
        };
        self.monitors.push(Monitor {
            id,
            name: if name.is_empty() {
                "Display".into()
            } else {
                name
            },
            rect: rect.sanitized(),
            work_area: work_area.sanitized(),
            scale_milli: scale_milli.clamp(250, 4000),
            primary,
            workspace,
        });
        id
    }

    /// Remove a monitor: its windows migrate to the primary
    /// monitor (rects remapped), never destroyed. Refuses to
    /// remove the last monitor.
    pub fn remove_monitor(&mut self, id: u64) -> Result<(), String> {
        if self.monitors.len() <= 1 {
            return Err("cannot remove the only monitor".into());
        }
        let Some(pos) = self.monitors.iter().position(|m| m.id == id) else {
            return Err(format!("no monitor {id}"));
        };
        let gone = self.monitors.remove(pos);
        if gone.primary {
            if let Some(first) = self.monitors.first_mut() {
                first.primary = true;
            }
        }
        let target = self.primary_monitor().expect("a monitor remains").clone();
        for w in &mut self.windows {
            if w.monitor == id {
                w.monitor = target.id;
                w.rect = remap_rect(w.rect, gone.work_area, target.work_area);
                w.restore_rect = remap_rect(w.restore_rect, gone.work_area, target.work_area);
            }
        }
        self.retile_all();
        self.repair_focus_if_invisible();
        Ok(())
    }

    // ----- workspaces -----
    pub fn create_workspace(&mut self, name: &str) -> Result<u64, String> {
        if self.workspaces.len() >= MAX_WORKSPACES {
            return Err(format!("workspace limit ({MAX_WORKSPACES}) reached"));
        }
        let id = self.alloc_id();
        let name = sanitize_display_text(name, MAX_WORKSPACE_NAME_CHARS);
        self.workspaces.push(Workspace {
            id,
            name: if name.is_empty() {
                format!("{}", self.workspaces.len() + 1)
            } else {
                name
            },
            layout: LayoutKind::Bsp,
        });
        Ok(id)
    }

    pub fn rename_workspace(&mut self, id: u64, name: &str) -> Result<(), String> {
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.id == id)
            .ok_or_else(|| format!("no workspace {id}"))?;
        // Sanitise first: a name of only bidi/zero-width
        // characters is empty for every practical purpose and
        // was previously accepted as an invisible label.
        let name = sanitize_display_text(name, MAX_WORKSPACE_NAME_CHARS);
        if name.is_empty() {
            return Err("workspace name must not be empty".into());
        }
        ws.name = name;
        Ok(())
    }

    /// Delete a non-last workspace. Workspaces holding
    /// non-sticky windows are refused, so a delete can never
    /// strand or destroy a window; sticky windows (visible
    /// everywhere, the workspace field is only their home)
    /// are re-homed to the fallback instead of blocking.
    /// Monitors showing the deleted workspace move to a
    /// workspace no other monitor shows when one exists, so
    /// the delete never creates a duplicate-shown workspace.
    pub fn delete_workspace(&mut self, id: u64) -> Result<(), String> {
        if self.workspaces.len() <= 1 {
            return Err("cannot delete the only workspace".into());
        }
        if self.windows.iter().any(|w| w.workspace == id && !w.sticky) {
            return Err("workspace still holds windows; move them first".into());
        }
        let pos = self
            .workspaces
            .iter()
            .position(|w| w.id == id)
            .ok_or_else(|| format!("no workspace {id}"))?;
        self.workspaces.remove(pos);
        let shown_elsewhere: Vec<u64> = self
            .monitors
            .iter()
            .filter(|m| m.workspace != id)
            .map(|m| m.workspace)
            .collect();
        let fallback = self
            .workspaces
            .iter()
            .find(|w| !shown_elsewhere.contains(&w.id))
            .unwrap_or(&self.workspaces[0])
            .id;
        for w in &mut self.windows {
            if w.workspace == id {
                w.workspace = fallback;
            }
        }
        // Each monitor showing the deleted workspace gets a
        // distinct unshown workspace when enough exist; the
        // fallback is only shared when duplicates are
        // unavoidable (fewer workspaces than monitors).
        let mut unshown: Vec<u64> = self
            .workspaces
            .iter()
            .map(|w| w.id)
            .filter(|id| !shown_elsewhere.contains(id))
            .collect();
        for m in &mut self.monitors {
            if m.workspace == id {
                m.workspace = if unshown.is_empty() {
                    fallback
                } else {
                    unshown.remove(0)
                };
            }
        }
        self.repair_focus_if_invisible();
        Ok(())
    }

    /// Show `workspace` on `monitor`. If another monitor already
    /// shows it, the two monitors swap (the usual tiling-WM rule,
    /// so a workspace is never shown twice).
    pub fn switch_workspace(&mut self, monitor: u64, workspace: u64) -> Result<(), String> {
        if self.workspace(workspace).is_none() {
            return Err(format!("no workspace {workspace}"));
        }
        let Some(mon) = self.monitors.iter().find(|m| m.id == monitor) else {
            return Err(format!("no monitor {monitor}"));
        };
        let previous = mon.workspace;
        if previous == workspace {
            return Ok(());
        }
        // Swap with the first other monitor showing the
        // target. Extra monitors showing it too (a hostile or
        // partially restored snapshot) must not all swap to
        // `previous` or all keep the target: each extra moves
        // to a workspace nobody shows when one exists, else
        // to `previous` (duplicate then unavoidable: fewer
        // workspaces than monitors).
        let shown: Vec<u64> = self.monitors.iter().map(|m| m.workspace).collect();
        let mut free: Vec<u64> = self
            .workspaces
            .iter()
            .map(|w| w.id)
            .filter(|id| !shown.contains(id))
            .collect();
        let mut swapped = false;
        for m in &mut self.monitors {
            if m.id == monitor {
                m.workspace = workspace;
            } else if m.workspace == workspace {
                if !swapped {
                    m.workspace = previous;
                    swapped = true;
                } else if free.is_empty() {
                    m.workspace = previous;
                } else {
                    m.workspace = free.remove(0);
                }
            }
        }
        // Focus follows the workspace: most recent visible window.
        let next_focus = self
            .mru
            .iter()
            .copied()
            .find(|id| self.window(*id).is_some_and(|w| self.is_visible(w)));
        match next_focus {
            Some(id) => {
                self.focus(id);
            }
            None => self.focused = None,
        }
        Ok(())
    }

    pub fn set_layout(&mut self, workspace: u64, layout: LayoutKind) -> Result<(), String> {
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.id == workspace)
            .ok_or_else(|| format!("no workspace {workspace}"))?;
        ws.layout = layout;
        self.retile(workspace);
        Ok(())
    }

    // ----- windows -----
    pub fn add_window(
        &mut self,
        title: &str,
        app: &str,
        workspace: u64,
        monitor: u64,
    ) -> Result<u64, String> {
        if self.workspace(workspace).is_none() {
            return Err(format!("no workspace {workspace}"));
        }
        let Some(mon) = self.monitor(monitor).cloned() else {
            return Err(format!("no monitor {monitor}"));
        };
        let id = self.alloc_id();
        let layout = self
            .workspace(workspace)
            .map(|w| w.layout)
            .unwrap_or(LayoutKind::Floating);
        let floating_count = self
            .windows
            .iter()
            .filter(|w| w.workspace == workspace && w.placement == Placement::Floating)
            .count();
        let rect = cascade_rect(mon.work_area, floating_count, 880, 560);
        self.windows.push(Window {
            id,
            title: sanitize_display_text(title, MAX_TITLE_CHARS),
            app: sanitize_display_text(app, MAX_APP_CHARS),
            workspace,
            monitor,
            state: WindowState::Normal,
            prev_state: WindowState::Normal,
            placement: if layout == LayoutKind::Floating {
                Placement::Floating
            } else {
                Placement::Tiled
            },
            rect,
            restore_rect: rect,
            min_w: 320,
            min_h: 200,
            always_on_top: false,
            sticky: false,
            urgent: false,
        });
        self.z_order.push(id);
        self.retile(workspace);
        // Focus refuses a window on a workspace its monitor is
        // not showing; the window still belongs in the MRU
        // (least-recent end) so Alt-Tab/persist see it.
        if !self.focus(id) && !self.mru.contains(&id) {
            self.mru.push(id);
        }
        Ok(id)
    }

    /// Insert or update a host-owned window, preserving its
    /// external id. State flags map onto the state machine
    /// directly (no focus repair: the host WM owns focus, the
    /// sync layer sets it from the active window). Placement
    /// is Floating because we did not tile this window.
    pub fn upsert_external_window(&mut self, ext: ExternalWindow) {
        // Refuse hostile records whole (no partial update):
        // id 0 is the missing sentinel; an unknown workspace
        // or monitor cannot be placed; more than one of
        // minimized/maximized/fullscreen is a contradictory
        // state the single-state machine cannot represent
        // (priority-guessing would silently pick one); and
        // ids share one allocation space, so an id colliding
        // with a workspace or monitor is not a window id.
        let state_flags = [ext.minimized, ext.maximized, ext.fullscreen]
            .iter()
            .filter(|f| **f)
            .count();
        if ext.id == 0
            || self.workspace(ext.workspace).is_none()
            || self.monitor(ext.monitor).is_none()
            || state_flags > 1
            || self.workspaces.iter().any(|w| w.id == ext.id)
            || self.monitors.iter().any(|m| m.id == ext.id)
        {
            return;
        }
        // Keep model-allocated ids clear of external ids.
        if ext.id >= self.next_id {
            self.next_id = ext.id.wrapping_add(1);
        }
        let state = if ext.minimized {
            WindowState::Minimized
        } else if ext.fullscreen {
            WindowState::Fullscreen
        } else if ext.maximized {
            WindowState::Maximized
        } else {
            WindowState::Normal
        };
        let is_focused = self.focused == Some(ext.id);
        let title = sanitize_display_text(&ext.title, MAX_TITLE_CHARS);
        let app = sanitize_display_text(&ext.app, MAX_APP_CHARS);
        if let Some(w) = self.window_mut(ext.id) {
            w.title = title;
            w.app = app;
            w.workspace = ext.workspace;
            w.monitor = ext.monitor;
            if let Some(rect) = ext.rect {
                w.rect = rect.sanitized();
                w.restore_rect = rect.sanitized();
            }
            w.sticky = ext.sticky;
            w.urgent = ext.urgent && !is_focused;
            w.always_on_top = ext.always_on_top;
            if state == WindowState::Minimized && w.state != WindowState::Minimized {
                w.prev_state = w.state;
            }
            w.state = state;
            w.placement = Placement::Floating;
            // An external update must not strand focus on a
            // now-minimized/hidden window (proof23), matching
            // move/set_state repair.
            if is_focused && !self.window(ext.id).is_some_and(|w| self.is_visible(w)) {
                self.focused = None;
            }
            return;
        }
        let rect = ext.rect.map(|r| r.sanitized()).unwrap_or_else(|| {
            self.monitor(ext.monitor)
                .map(|m| cascade_rect(m.work_area, self.windows.len(), 880, 560))
                .unwrap_or(Geo::new(0, 0, 880, 560))
        });
        self.windows.push(Window {
            id: ext.id,
            title,
            app,
            workspace: ext.workspace,
            monitor: ext.monitor,
            state,
            prev_state: WindowState::Normal,
            placement: Placement::Floating,
            rect,
            restore_rect: rect,
            min_w: 320,
            min_h: 200,
            always_on_top: ext.always_on_top,
            sticky: ext.sticky,
            urgent: ext.urgent,
        });
        self.z_order.push(ext.id);
        if !self.mru.contains(&ext.id) {
            self.mru.push(ext.id);
        }
    }

    /// Mark a window urgent (demands attention). The focused
    /// window never becomes urgent; focusing clears urgency.
    pub fn set_urgent(&mut self, id: u64, urgent: bool) {
        if urgent && self.focused == Some(id) {
            return;
        }
        if let Some(w) = self.window_mut(id) {
            w.urgent = urgent;
        }
    }

    /// Remove a window from the model. The agent API and the UI
    /// both gate this behind explicit confirmation; the model
    /// itself just removes and repairs focus/MRU/z-order.
    pub fn close_window(&mut self, id: u64) -> Result<Window, String> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or_else(|| format!("no window {id}"))?;
        let gone = self.windows.remove(pos);
        self.mru.retain(|x| *x != id);
        self.z_order.retain(|x| *x != id);
        if self.focused == Some(id) {
            self.focused = None;
            if let Some(next) = self
                .mru
                .iter()
                .copied()
                .find(|x| self.window(*x).is_some_and(|w| self.is_visible(w)))
            {
                self.focus(next);
            }
        }
        self.retile(gone.workspace);
        Ok(gone)
    }

    pub fn move_window_to_workspace(&mut self, id: u64, workspace: u64) -> Result<(), String> {
        if self.workspace(workspace).is_none() {
            return Err(format!("no workspace {workspace}"));
        }
        let old = {
            let w = self
                .window_mut(id)
                .ok_or_else(|| format!("no window {id}"))?;
            let old = w.workspace;
            w.workspace = workspace;
            if w.placement == Placement::Snapped(SnapZone::Maximize) {
                w.placement = Placement::Tiled;
            }
            old
        };
        self.retile(old);
        self.retile(workspace);
        // Moving the focused window to a hidden workspace
        // does not follow it (the user stays): focus repairs
        // to the most recent visible window instead of
        // staying on an invisible one. Sticky windows stay
        // visible and keep focus.
        self.repair_focus_if_invisible();
        // Focus must not stay on a window the move just hid.
        if self.focused == Some(id) && !self.window(id).is_some_and(|w| self.is_visible(w)) {
            self.focused = None;
            if let Some(next) = self
                .mru
                .iter()
                .copied()
                .find(|x| self.window(*x).is_some_and(|w| self.is_visible(w)))
            {
                self.focus(next);
            }
        }
        Ok(())
    }

    pub fn move_window_to_monitor(&mut self, id: u64, monitor: u64) -> Result<(), String> {
        let target = self
            .monitor(monitor)
            .cloned()
            .ok_or_else(|| format!("no monitor {monitor}"))?;
        let (old_ws, from_area) = {
            let w = self.window(id).ok_or_else(|| format!("no window {id}"))?;
            let from = self
                .monitor(w.monitor)
                .map(|m| m.work_area)
                .unwrap_or(target.work_area);
            (w.workspace, from)
        };
        {
            let w = self.window_mut(id).expect("checked above");
            w.monitor = monitor;
            w.rect = remap_rect(w.rect, from_area, target.work_area);
            w.restore_rect = remap_rect(w.restore_rect, from_area, target.work_area);
            // Land on the workspace that monitor is showing.
            w.workspace = target.workspace;
        }
        self.retile(old_ws);
        self.retile(target.workspace);
        self.repair_focus_if_invisible();
        Ok(())
    }

    /// Recompute tiled rects for one workspace (per monitor: a
    /// workspace's tiled windows tile in their own monitor's
    /// work area). Floating/snapped/maximized/fullscreen and
    /// minimized windows are left alone.
    pub fn retile(&mut self, workspace: u64) {
        let Some(layout) = self.workspace(workspace).map(|w| w.layout) else {
            return;
        };
        if layout == LayoutKind::Floating {
            return;
        }
        let mut by_monitor: HashMap<u64, Vec<u64>> = HashMap::new();
        for w in &self.windows {
            if w.workspace == workspace
                && w.placement == Placement::Tiled
                && w.state == WindowState::Normal
            {
                by_monitor.entry(w.monitor).or_default().push(w.id);
            }
        }
        let cfg = self.layout_cfg;
        for (monitor, ids) in by_monitor {
            let Some(area) = self.monitor(monitor).map(|m| m.work_area) else {
                continue;
            };
            let rects = layout_rects(layout, area, ids.len(), &cfg);
            for (id, rect) in ids.iter().zip(rects) {
                if let Some(w) = self.window_mut(*id) {
                    w.rect = rect;
                }
            }
        }
    }

    pub fn retile_all(&mut self) {
        let ids: Vec<u64> = self.workspaces.iter().map(|w| w.id).collect();
        for id in ids {
            self.retile(id);
        }
    }

    pub fn set_floating(&mut self, id: u64, floating: bool) -> Result<(), String> {
        let ws = {
            let w = self
                .window_mut(id)
                .ok_or_else(|| format!("no window {id}"))?;
            if floating {
                if w.placement == Placement::Tiled {
                    // Pop out at a sensible size, centred on tile.
                    let (cx, cy) = w.rect.center();
                    w.rect = Geo::new(cx.saturating_sub(440), cy.saturating_sub(280), 880, 560);
                }
                w.placement = Placement::Floating;
                if w.state == WindowState::Maximized {
                    w.state = WindowState::Normal;
                }
            } else {
                w.placement = Placement::Tiled;
            }
            w.workspace
        };
        if floating {
            let area = self
                .window(id)
                .and_then(|w| self.monitor(w.monitor))
                .map(|m| m.work_area);
            if let (Some(area), Some(w)) = (area, self.window_mut(id)) {
                w.rect = w.rect.clamped_inside(area);
            }
        }
        self.retile(ws);
        Ok(())
    }

    pub fn snap(&mut self, id: u64, zone: SnapZone) -> Result<(), String> {
        let area = {
            let w = self.window(id).ok_or_else(|| format!("no window {id}"))?;
            // Snap must not silently un-minimize or exit
            // fullscreen: that made a minimized window visible
            // without focus repair and stranded restore_rect
            // (set_state(Normal) then no-ops). Restore first.
            if matches!(w.state, WindowState::Minimized | WindowState::Fullscreen) {
                return Err(format!(
                    "window {id} is {:?}; restore it before snapping",
                    w.state
                ));
            }
            self.monitor(w.monitor)
                .map(|m| m.work_area)
                .ok_or("window has no monitor")?
        };
        let gap = self.layout_cfg.gap;
        let ws = {
            let w = self.window_mut(id).expect("checked above");
            if w.placement != Placement::Snapped(zone) && w.state == WindowState::Normal {
                w.restore_rect = w.rect;
            }
            w.placement = Placement::Snapped(zone);
            w.state = if zone == SnapZone::Maximize {
                WindowState::Maximized
            } else {
                WindowState::Normal
            };
            w.rect = snap_rect(zone, area, gap);
            w.workspace
        };
        self.retile(ws);
        Ok(())
    }

    /// Apply a named snap layout to the first N windows of a
    /// workspace in MRU order, so the focused window takes
    /// the main zone. Floating windows opted out of tiling
    /// and are skipped; extra windows keep their placement.
    pub fn apply_snap_layout(
        &mut self,
        workspace: u64,
        layout: SnapLayout,
    ) -> Result<usize, String> {
        if self.workspace(workspace).is_none() {
            return Err(format!("no workspace {workspace}"));
        }
        // A forged MRU repeating one id is one window, not
        // a full layout (proof22): dedupe before counting —
        // and before taking zone slots, or the duplicate
        // crowds a distinct window out (proof23).
        let mut seen = std::collections::HashSet::new();
        let ids: Vec<u64> = self
            .mru
            .iter()
            .copied()
            .filter(|id| seen.insert(*id))
            .filter(|id| {
                self.window(*id).is_some_and(|w| {
                    w.workspace == workspace
                        && w.state != WindowState::Minimized
                        && w.placement != Placement::Floating
                })
            })
            .take(layout.zones().len())
            .collect();
        // Prevalidate every target (proof14): a fullscreen
        // window later in MRU errored after earlier windows
        // were already snapped — partial apply + Err.
        for id in &ids {
            let w = self.window(*id).ok_or_else(|| format!("no window {id}"))?;
            if matches!(w.state, WindowState::Minimized | WindowState::Fullscreen) {
                return Err(format!(
                    "window {id} is {:?}; restore it before snapping",
                    w.state
                ));
            }
            if self.monitor(w.monitor).is_none() {
                return Err("window has no monitor".into());
            }
        }
        for (id, zone) in ids.iter().zip(layout.zones()) {
            self.snap(*id, *zone)?;
        }
        Ok(ids.len())
    }

    // ----- state machine -----
    /// Minimize / maximize / fullscreen / restore transitions.
    /// Rules: fullscreen must be exited before minimize;
    /// restore returns to `prev_state`; maximizing a maximized
    /// window restores it (toggle).
    pub fn set_state(&mut self, id: u64, target: WindowState) -> Result<(), String> {
        let gap = self.layout_cfg.gap;
        let (ws, area, full) = {
            let w = self.window(id).ok_or_else(|| format!("no window {id}"))?;
            let mon = self.monitor(w.monitor).ok_or("window has no monitor")?;
            (w.workspace, mon.work_area, mon.rect)
        };
        {
            let w = self.window_mut(id).expect("checked above");
            match (w.state, target) {
                // Same-state is not a no-op success on forged
                // state (proof24): repair geometry here and
                // focus below, then retile.
                (cur, t) if cur == t => match t {
                    WindowState::Maximized => w.rect = area,
                    WindowState::Fullscreen => w.rect = full,
                    _ => {}
                },
                (WindowState::Fullscreen, WindowState::Minimized) => {
                    return Err("exit fullscreen before minimizing".into());
                }
                (_, WindowState::Minimized) => {
                    w.prev_state = w.state;
                    w.state = WindowState::Minimized;
                }
                (WindowState::Minimized, WindowState::Normal) => {
                    w.state = if w.prev_state == WindowState::Minimized {
                        WindowState::Normal
                    } else {
                        w.prev_state
                    };
                    match w.state {
                        WindowState::Normal => {
                            // A snapped window returns to its snap
                            // geometry, not the pre-snap rect it
                            // keeps for unsnap.
                            w.rect = match w.placement {
                                Placement::Snapped(zone) if zone != SnapZone::Maximize => {
                                    snap_rect(zone, area, gap)
                                }
                                _ => w.restore_rect,
                            };
                        }
                        // Restoring into Maximized/Fullscreen must
                        // apply that state's geometry, not keep
                        // whatever (possibly forged/restored)
                        // small rect the minimized window carried.
                        WindowState::Maximized => w.rect = area,
                        WindowState::Fullscreen => w.rect = full,
                        WindowState::Minimized => {}
                    }
                }
                (_, WindowState::Normal) => {
                    // From Maximized/Fullscreen (or prev-state return).
                    w.state = WindowState::Normal;
                    w.rect = w.restore_rect;
                    if w.placement == Placement::Snapped(SnapZone::Maximize) {
                        w.placement = Placement::Floating;
                    }
                }
                (_, WindowState::Maximized) => {
                    if w.state == WindowState::Normal {
                        w.restore_rect = w.rect;
                    }
                    w.prev_state = WindowState::Normal;
                    w.state = WindowState::Maximized;
                    w.rect = area;
                }
                (_, WindowState::Fullscreen) => {
                    if w.state == WindowState::Normal {
                        w.restore_rect = w.rect;
                    }
                    w.prev_state = w.state;
                    w.state = WindowState::Fullscreen;
                    w.rect = full;
                }
            }
        }
        if target == WindowState::Minimized && self.focused == Some(id) {
            self.focused = None;
            if let Some(next) = self
                .mru
                .iter()
                .copied()
                .find(|x| *x != id && self.window(*x).is_some_and(|w| self.is_visible(w)))
            {
                self.focus(next);
            }
        }
        self.retile(ws);
        Ok(())
    }

    pub fn toggle_maximize(&mut self, id: u64) -> Result<(), String> {
        let cur = self
            .window(id)
            .ok_or_else(|| format!("no window {id}"))?
            .state;
        self.set_state(
            id,
            if cur == WindowState::Maximized {
                WindowState::Normal
            } else {
                WindowState::Maximized
            },
        )
    }

    // ----- focus -----
    pub fn focus(&mut self, id: u64) -> bool {
        let Some(w) = self.window(id) else {
            return false;
        };
        // Refuse a window on a workspace its monitor is not
        // showing (sticky excepted, unknown monitor included):
        // keyboard focus must not rest on an invisible window.
        // Checked before any mutation, so state — including a
        // minimized hidden window's state — is untouched.
        // Callers that mean "go there" switch workspace first
        // (Alt-Tab commit, shell adapter focus). A minimized
        // window on the shown workspace still restores below.
        let shown = self
            .monitor(w.monitor)
            .is_some_and(|m| w.sticky || m.workspace == w.workspace);
        if !shown {
            return false;
        }
        if w.state == WindowState::Minimized {
            // Focusing a minimized window restores it (taskbar /
            // Alt-Tab convention).
            let _ = self.set_state(id, WindowState::Normal);
        }
        if let Some(w) = self.window_mut(id) {
            w.urgent = false;
        }
        self.focused = Some(id);
        self.mru.retain(|x| *x != id);
        self.mru.insert(0, id);
        self.z_order.retain(|x| *x != id);
        // Always-on-top windows stay above the newly focused one.
        let insert_at = self
            .z_order
            .iter()
            .rposition(|x| !self.window(*x).is_some_and(|w| w.always_on_top))
            .map(|i| i + 1)
            .unwrap_or(0);
        let on_top = self.window(id).is_some_and(|w| w.always_on_top);
        if on_top {
            self.z_order.push(id);
        } else {
            self.z_order.insert(insert_at, id);
        }
        true
    }

    /// Topmost visible window at a point, if any.
    pub fn window_at(&self, px: i32, py: i32) -> Option<u64> {
        self.z_order.iter().rev().copied().find(|id| {
            self.window(*id)
                .is_some_and(|w| self.is_visible(w) && w.rect.contains(px, py))
        })
    }

    /// Pointer moved. Behaviour depends on the focus policy;
    /// `now_ms` drives the delayed policy (call `tick` to apply).
    pub fn pointer_moved(&mut self, px: i32, py: i32, now_ms: i64) {
        match self.focus_policy {
            FocusPolicy::ClickToFocus => {}
            FocusPolicy::FollowsMouse => match self.window_at(px, py) {
                Some(id) => {
                    self.focus(id);
                }
                None => self.focused = None,
            },
            FocusPolicy::Sloppy => {
                if let Some(id) = self.window_at(px, py) {
                    self.focus(id);
                }
            }
            FocusPolicy::FollowsMouseDelayed => match self.window_at(px, py) {
                Some(id) if Some(id) != self.focused => {
                    if self.pending_focus.map(|(p, _)| p) != Some(id) {
                        self.pending_focus = Some((id, now_ms));
                    }
                }
                _ => self.pending_focus = None,
            },
        }
    }

    /// Apply a matured delayed-focus. Returns true if focus moved.
    pub fn tick(&mut self, now_ms: i64, delay_ms: i64) -> bool {
        if let Some((id, since)) = self.pending_focus {
            if now_ms.saturating_sub(since) >= delay_ms.max(0) {
                self.pending_focus = None;
                return self.focus(id);
            }
        }
        false
    }

    /// Directional focus (Super+H/J/K/L): nearest visible window
    /// centre in that direction from the focused window.
    pub fn focus_direction(&mut self, dir: Direction) -> Option<u64> {
        let cur = self.focused.and_then(|id| self.window(id))?;
        let (cx, cy) = cur.rect.center();
        let mut best: Option<(i64, u64)> = None;
        for w in self.visible_windows() {
            if w.id == cur.id {
                continue;
            }
            let (x, y) = w.rect.center();
            // i64: centres at opposite i32 extremes overflowed i32.
            let (dx, dy) = (x as i64 - cx as i64, y as i64 - cy as i64);
            let primary = match dir {
                Direction::Left => -dx,
                Direction::Right => dx,
                Direction::Up => -dy,
                Direction::Down => dy,
            };
            if primary <= 0 {
                continue;
            }
            let secondary = match dir {
                Direction::Left | Direction::Right => dy.abs(),
                Direction::Up | Direction::Down => dx.abs(),
            };
            // Prefer aligned windows: penalise off-axis distance.
            let score = primary.saturating_add(2i64.saturating_mul(secondary));
            if best.is_none_or(|(s, _)| score < s) {
                best = Some((score, w.id));
            }
        }
        let (_, id) = best?;
        self.focus(id);
        Some(id)
    }

    /// If focus points at a closed or hidden (non-minimized)
    /// window, move it to the most recent visible window
    /// (MRU order, duplicates/closed ids skipped) or clear
    /// it. Used after migrations that can hide the focused
    /// window; never steals focus from a visible one.
    pub fn repair_focus_if_invisible(&mut self) {
        let Some(id) = self.focused else { return };
        // A minimized focused window may be host-owned focus
        // (EWMH active window); migrations do not steal it.
        if self
            .window(id)
            .is_some_and(|w| w.state == WindowState::Minimized || self.is_visible(w))
        {
            return;
        }
        self.focused = None;
        let mut seen: Vec<u64> = Vec::new();
        let next = self.mru.iter().copied().find(|cand| {
            if seen.contains(cand) {
                return false;
            }
            seen.push(*cand);
            *cand != id && self.window(*cand).is_some_and(|w| self.is_visible(w))
        });
        if let Some(next) = next {
            self.focus(next);
        }
    }

    // ----- Alt-Tab -----
    /// Begin a switcher session over MRU order. With
    /// `current_workspace_only`, windows on hidden workspaces are
    /// excluded. Cursor starts on the previous window (index 1)
    /// so a quick Alt-Tab toggles, like every desktop.
    pub fn alt_tab_begin(&self, current_workspace_only: bool) -> AltTabSession {
        // Hostile snapshot rules: duplicate MRU ids collapse
        // to first occurrence, closed ids drop, duplicate
        // window records are one window (first wins, matching
        // `window()`), and live windows missing from the MRU
        // (restored/forged model) append in snapshot order
        // instead of being unreachable by Alt-Tab. Minimized
        // windows stay in the order (commit restores them).
        let in_scope = |w: &Window| {
            !current_workspace_only
                || w.sticky
                || self
                    .monitor(w.monitor)
                    .is_some_and(|m| m.workspace == w.workspace)
        };
        let mut order: Vec<u64> = Vec::new();
        for id in &self.mru {
            if !order.contains(id) {
                if let Some(w) = self.window(*id) {
                    if in_scope(w) {
                        order.push(*id);
                    }
                }
            }
        }
        for w in &self.windows {
            if !order.contains(&w.id) && in_scope(w) {
                // Skip a duplicate record whose first record
                // was out of scope: one id, one verdict.
                if self.window(w.id).is_some_and(|first| in_scope(first)) {
                    order.push(w.id);
                }
            }
        }
        AltTabSession {
            index: if order.len() > 1 { 1 } else { 0 },
            order,
        }
    }

    /// Commit: focus the selected window, switching its monitor
    /// to its workspace first if needed. Returns the window id.
    pub fn alt_tab_commit(&mut self, session: &AltTabSession) -> Option<u64> {
        let id = session.selected()?;
        let (monitor, workspace, sticky) = {
            let w = self.window(id)?;
            (w.monitor, w.workspace, w.sticky)
        };
        // An orphan window (missing monitor, or non-sticky on
        // a missing workspace) has nowhere to be shown:
        // refuse instead of focusing an invisible window and
        // reporting success. Sticky windows only need their
        // monitor.
        if self.monitor(monitor).is_none() || (!sticky && self.workspace(workspace).is_none()) {
            return None;
        }
        if !sticky {
            self.switch_workspace(monitor, workspace).ok()?;
        }
        if self.focus(id) {
            Some(id)
        } else {
            None
        }
    }
}

/// Seeded demo desktop: two monitors, four workspaces, a mix of
/// tiled/floating/snapped/minimized windows. Labelled demo data;
/// nothing here is read from a real compositor.
pub fn demo_wm() -> Wm {
    let mut wm = Wm::new();
    let ws1 = wm.workspaces[0].id;
    wm.rename_workspace(ws1, "1 · Code").ok();
    let ws2 = wm.create_workspace("2 · Web").expect("ws2");
    let ws3 = wm.create_workspace("3 · Chat").expect("ws3");
    let ws4 = wm.create_workspace("4 · Media").expect("ws4");
    let primary = wm.primary_monitor().expect("primary").id;
    let second = wm.add_monitor(
        "Second display (model)",
        Geo::new(1920, 0, 1920, 1080),
        Geo::new(1920, 0, 1920, 1040),
        1250,
        false,
        ws2,
    );
    wm.set_layout(ws1, LayoutKind::MasterStack).ok();
    wm.set_layout(ws2, LayoutKind::Bsp).ok();
    wm.set_layout(ws3, LayoutKind::Grid).ok();
    wm.set_layout(ws4, LayoutKind::Floating).ok();

    let editor = wm
        .add_window(
            "main.rs — Crabby Text Editor",
            "Crabby Text Editor",
            ws1,
            primary,
        )
        .unwrap();
    let _term = wm
        .add_window(
            "cargo test — Crabby Terminal",
            "Crabby Terminal",
            ws1,
            primary,
        )
        .unwrap();
    let _files = wm
        .add_window("Documents — CrabbyFiles", "CrabbyFiles", ws1, primary)
        .unwrap();
    let notes = wm
        .add_window("Release notes — Crabby Notes", "Crabby Notes", ws1, primary)
        .unwrap();
    wm.set_floating(notes, true).ok();
    if let Some(w) = wm.window_mut(notes) {
        w.rect = Geo::new(1180, 560, 620, 400);
        w.always_on_top = true;
    }
    let _browser = wm
        .add_window(
            "crabbyfiles.com — Crabby Browser",
            "Crabby Browser",
            ws2,
            second,
        )
        .unwrap();
    let _mail = wm
        .add_window("Inbox — Crabby Mail", "Crabby Mail", ws2, second)
        .unwrap();
    let _chat = wm
        .add_window("Discord — #dev-log", "Discord", ws3, primary)
        .unwrap();
    let _music = wm
        .add_window("Playlist — Crabby Media", "Crabby Media", ws3, primary)
        .unwrap();
    let _paint = wm
        .add_window("poster.png — Crabby Paint", "Crabby Paint", ws3, primary)
        .unwrap();
    let _cal = wm
        .add_window(
            "December — Crabby Calendar",
            "Crabby Calendar",
            ws3,
            primary,
        )
        .unwrap();
    let video = wm
        .add_window("Demo reel — Crabby Media", "Crabby Media", ws4, primary)
        .unwrap();
    wm.snap(video, SnapZone::RightHalf).ok();
    let calc = wm
        .add_window("Crabby Calculator", "Crabby Calculator", ws1, primary)
        .unwrap();
    wm.set_state(calc, WindowState::Minimized).ok();
    wm.focus(editor);
    wm
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_snap_geometry_survives_minimize_restore() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.snap(id, SnapZone::LeftHalf).unwrap();
        let snapped = wm.window(id).unwrap().rect;
        wm.set_state(id, WindowState::Minimized).unwrap();
        wm.set_state(id, WindowState::Normal).unwrap();
        let w = wm.window(id).unwrap();
        assert_eq!(w.placement, Placement::Snapped(SnapZone::LeftHalf));
        assert_eq!(w.rect, snapped);
    }

    #[test]
    fn proof8_move_to_hidden_workspace_repairs_focus() {
        let mut wm = demo_wm();
        let editor = wm.windows[0].id;
        wm.focus(editor);
        let ws2 = wm.workspaces[1].id;
        wm.move_window_to_workspace(editor, ws2).unwrap();
        assert!(
            wm.focused != Some(editor) || wm.window(editor).is_some_and(|w| wm.is_visible(w)),
            "focus left on invisible window"
        );
    }
    use super::*;

    fn area() -> Geo {
        Geo::new(0, 0, 1920, 1040)
    }

    fn overlaps(rects: &[Geo]) -> bool {
        for i in 0..rects.len() {
            for j in i + 1..rects.len() {
                if rects[i].intersects(&rects[j]) {
                    return true;
                }
            }
        }
        false
    }

    #[test]
    fn bsp_tiles_without_overlap_and_fills_area() {
        let cfg = LayoutConfig::default();
        for n in 1..=9 {
            let rects = layout_rects(LayoutKind::Bsp, area(), n, &cfg);
            assert_eq!(rects.len(), n);
            assert!(!overlaps(&rects), "bsp n={n} overlaps: {rects:?}");
            for r in &rects {
                assert!(r.x >= cfg.outer_gap && r.right() <= 1920 - cfg.outer_gap + 1);
                assert!(r.w > 50 && r.h > 50, "bsp n={n} tiny tile {r:?}");
            }
        }
        let one = layout_rects(LayoutKind::Bsp, area(), 1, &cfg);
        assert_eq!(one[0], area().inset(cfg.outer_gap));
    }

    #[test]
    fn grid_and_master_stack_tile_cleanly() {
        let cfg = LayoutConfig::default();
        for kind in [LayoutKind::Grid, LayoutKind::MasterStack] {
            for n in 1..=8 {
                let rects = layout_rects(kind, area(), n, &cfg);
                assert_eq!(rects.len(), n, "{kind:?} n={n}");
                assert!(!overlaps(&rects), "{kind:?} n={n} overlaps");
            }
        }
        // Master is wider than the stack at 55%.
        let rects = layout_rects(LayoutKind::MasterStack, area(), 3, &cfg);
        assert!(rects[0].w > rects[1].w);
        assert_eq!(rects[0].h, area().h - 2 * cfg.outer_gap);
        assert_eq!(rects[1].x, rects[2].x);
        // Grid last row stretches to the right edge.
        let rects = layout_rects(LayoutKind::Grid, area(), 5, &cfg);
        assert_eq!(rects[4].right(), 1920 - cfg.outer_gap);
        assert!(layout_rects(LayoutKind::Floating, area(), 4, &cfg).is_empty());
        assert!(layout_rects(LayoutKind::Bsp, area(), 0, &cfg).is_empty());
    }

    #[test]
    fn snap_zones_and_edge_detection() {
        let left = snap_rect(SnapZone::LeftHalf, area(), 10);
        let right = snap_rect(SnapZone::RightHalf, area(), 10);
        assert!(!left.intersects(&right));
        assert_eq!(left.w, right.w);
        assert_eq!(snap_rect(SnapZone::Maximize, area(), 10), area());
        let quad = SnapLayout::Quad.rects(area(), 10);
        assert_eq!(quad.len(), 4);
        assert!(!overlaps(&quad));
        assert_eq!(snap_zone_at(2, 500, area(), 8), Some(SnapZone::LeftHalf));
        assert_eq!(snap_zone_at(1918, 2, area(), 8), Some(SnapZone::TopRight));
        assert_eq!(snap_zone_at(960, 2, area(), 8), Some(SnapZone::Maximize));
        assert_eq!(snap_zone_at(960, 500, area(), 8), None);
        assert_eq!(snap_zone_at(-5, 500, area(), 8), None);
        // Thirds partition the width.
        let thirds = SnapLayout::ThreeColumns.rects(area(), 10);
        assert!(!overlaps(&thirds));
        assert_eq!(thirds[2].right(), 1920 - 10);
    }

    #[test]
    fn snap_layout_previews_tile_without_overlap() {
        // Snap Assist thumbnails draw these rects: every layout
        // must partition the work area, never overlap, and stay
        // inside it, at desktop and small-laptop sizes alike.
        for area in [Geo::new(0, 0, 1920, 1040), Geo::new(0, 0, 1280, 720)] {
            for layout in SnapLayout::ALL {
                let rects = layout.rects(area, 12);
                assert_eq!(rects.len(), layout.zones().len(), "{}", layout.label());
                assert!(!overlaps(&rects), "{} overlaps", layout.label());
                for r in &rects {
                    assert!(r.x >= area.x && r.y >= area.y, "{} escapes", layout.label());
                    assert!(r.right() <= area.right() && r.bottom() <= area.bottom());
                    assert!(r.w > 100 && r.h > 100, "{} zone too small", layout.label());
                }
            }
        }
        // Main + side is asymmetric: main zone wider than side.
        let rects = SnapLayout::MainAndSide.rects(area(), 10);
        assert!(rects[0].w > rects[1].w * 3 / 2);
    }

    #[test]
    fn state_machine_transitions_and_restore() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        let id = wm.add_window("A", "App", ws, mon).unwrap();
        let normal_rect = wm.window(id).unwrap().rect;
        wm.set_state(id, WindowState::Maximized).unwrap();
        assert_eq!(
            wm.window(id).unwrap().rect,
            wm.primary_monitor().unwrap().work_area
        );
        wm.toggle_maximize(id).unwrap();
        assert_eq!(wm.window(id).unwrap().state, WindowState::Normal);
        assert_eq!(wm.window(id).unwrap().rect, normal_rect);
        wm.set_state(id, WindowState::Fullscreen).unwrap();
        assert_eq!(
            wm.window(id).unwrap().rect,
            wm.primary_monitor().unwrap().rect
        );
        assert!(wm.set_state(id, WindowState::Minimized).is_err());
        wm.set_state(id, WindowState::Normal).unwrap();
        wm.set_state(id, WindowState::Minimized).unwrap();
        assert!(!wm.is_visible(wm.window(id).unwrap()));
        // Focusing a minimized window restores it.
        assert!(wm.focus(id));
        assert_eq!(wm.window(id).unwrap().state, WindowState::Normal);
        assert!(wm.set_state(9999, WindowState::Normal).is_err());
    }

    #[test]
    fn workspaces_switch_move_and_delete_rules() {
        let mut wm = demo_wm();
        let (ws1, ws2) = (wm.workspaces[0].id, wm.workspaces[1].id);
        let primary = wm.primary_monitor().unwrap().id;
        let second = wm.monitors[1].id;
        // ws2 is shown on the second monitor; switching primary
        // to ws2 swaps the monitors instead of duplicating.
        wm.switch_workspace(primary, ws2).unwrap();
        assert_eq!(wm.monitor(primary).unwrap().workspace, ws2);
        assert_eq!(wm.monitor(second).unwrap().workspace, ws1);
        // Move a window across workspaces; counts follow.
        let before = wm.windows_on(ws2).len();
        let some = wm.windows_on(ws1)[0].id;
        wm.move_window_to_workspace(some, ws2).unwrap();
        assert_eq!(wm.windows_on(ws2).len(), before + 1);
        // Delete rules: non-empty and last workspace refused.
        assert!(wm.delete_workspace(ws2).is_err());
        let empty = wm.create_workspace("scratch").unwrap();
        wm.delete_workspace(empty).unwrap();
        assert!(wm.create_workspace("").is_ok());
        assert!(wm.rename_workspace(ws1, "  ").is_err());
    }

    #[test]
    fn mru_alt_tab_cycle_commit_cancel() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        let a = wm.add_window("A", "App", ws, mon).unwrap();
        let b = wm.add_window("B", "App", ws, mon).unwrap();
        let c = wm.add_window("C", "App", ws, mon).unwrap();
        wm.focus(a);
        wm.focus(b);
        assert_eq!(wm.mru, vec![b, a, c]);
        let mut session = wm.alt_tab_begin(false);
        assert_eq!(session.selected(), Some(a)); // quick toggle target
        session.cycle(true);
        assert_eq!(session.selected(), Some(c));
        session.cycle(true);
        assert_eq!(session.selected(), Some(b)); // wraps
        session.cycle(false);
        assert_eq!(session.selected(), Some(c));
        // Cancel = drop the session; focus unchanged.
        assert_eq!(wm.focused, Some(b));
        assert_eq!(wm.alt_tab_commit(&session), Some(c));
        assert_eq!(wm.focused, Some(c));
        assert_eq!(wm.mru[0], c);
    }

    #[test]
    fn focus_policies() {
        let mut wm = demo_wm();
        let editor = wm.focused.unwrap();
        // Click policy: pointer movement never refocuses.
        let other = wm
            .visible_windows()
            .iter()
            .find(|w| w.id != editor && w.placement == Placement::Tiled)
            .map(|w| (w.id, w.rect.center()))
            .unwrap();
        wm.pointer_moved(other.1 .0, other.1 .1, 0);
        assert_eq!(wm.focused, Some(editor));
        // Follows-mouse focuses under pointer, clears over empty.
        wm.focus_policy = FocusPolicy::FollowsMouse;
        wm.pointer_moved(other.1 .0, other.1 .1, 0);
        assert_eq!(wm.focused, Some(other.0));
        // Sloppy keeps focus over empty desktop.
        wm.focus_policy = FocusPolicy::Sloppy;
        wm.pointer_moved(5, 1035, 0);
        assert_eq!(wm.focused, Some(other.0));
        // Delayed: only after the dwell.
        wm.focus_policy = FocusPolicy::FollowsMouseDelayed;
        let (ex, ey) = wm.window(editor).unwrap().rect.center();
        wm.pointer_moved(ex, ey, 1000);
        assert!(!wm.tick(1100, 250));
        assert_eq!(wm.focused, Some(other.0));
        assert!(wm.tick(1300, 250));
        assert_eq!(wm.focused, Some(editor));
    }

    #[test]
    fn multi_monitor_move_remap_and_removal_migration() {
        let mut wm = demo_wm();
        let browser = wm
            .windows
            .iter()
            .find(|w| w.app == "Crabby Browser")
            .map(|w| w.id)
            .unwrap();
        let primary = wm.primary_monitor().unwrap().id;
        wm.move_window_to_monitor(browser, primary).unwrap();
        let w = wm.window(browser).unwrap();
        assert_eq!(w.monitor, primary);
        assert!(w.rect.x < 1920, "remapped into primary: {:?}", w.rect);
        // Removing the second monitor migrates, never destroys.
        let second = wm.monitors[1].id;
        let count = wm.windows.len();
        wm.remove_monitor(second).unwrap();
        assert_eq!(wm.windows.len(), count);
        assert!(wm.windows.iter().all(|w| w.monitor == primary));
        assert!(wm.remove_monitor(primary).is_err()); // last monitor
                                                      // Remap is proportional and clamped.
        let r = remap_rect(
            Geo::new(960, 520, 960, 520),
            Geo::new(0, 0, 1920, 1040),
            Geo::new(0, 0, 1280, 720),
        );
        assert_eq!(r, Geo::new(640, 360, 640, 360));
    }

    #[test]
    fn directional_focus_and_close_repairs_focus() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        wm.set_layout(ws, LayoutKind::MasterStack).unwrap();
        let master = wm.add_window("Master", "App", ws, mon).unwrap();
        let stack = wm.add_window("Stack", "App", ws, mon).unwrap();
        wm.focus(master);
        assert_eq!(wm.focus_direction(Direction::Right), Some(stack));
        assert_eq!(wm.focus_direction(Direction::Left), Some(master));
        assert_eq!(wm.focus_direction(Direction::Left), None);
        // Closing the focused window focuses the MRU survivor.
        wm.focus(stack);
        wm.close_window(stack).unwrap();
        assert_eq!(wm.focused, Some(master));
        assert!(!wm.mru.contains(&stack));
        assert!(wm.close_window(stack).is_err());
    }

    #[test]
    fn hostile_geometry_never_panics() {
        // Degenerate bounds used to invert the clamp range and panic.
        let g = Geo::new(10, 10, 100, 100).clamped_inside(Geo::new(0, 0, 0, -5));
        assert!(g.w >= 1 && g.h >= 1);
        let extreme = Geo::new(i32::MAX, i32::MIN, i32::MAX, i32::MAX);
        assert_eq!(extreme.right(), i32::MAX);
        let _ = extreme.center();
        let _ = extreme.inset(i32::MAX);
        let _ = extreme.split_vertical(1000, i32::MAX);
        let _ = extreme.split_horizontal(0, i32::MIN);
        let _ = remap_rect(extreme, Geo::new(i32::MIN, 0, 1, 1), area());
        let _ = cascade_rect(area(), usize::MAX, -10, i32::MAX);
        for zone in SnapZone::ALL {
            let r = snap_rect(zone, extreme, i32::MAX);
            assert!(r.w >= 1 && r.h >= 1, "{zone:?} {r:?}");
        }
        assert_eq!(snap_zone_at(i32::MAX, 0, area(), i32::MAX), None);
        // Hostile layout config and window count are bounded.
        let cfg = LayoutConfig {
            gap: i32::MAX,
            outer_gap: -100,
            master_ratio_milli: u32::MAX,
            master_count: usize::MAX,
        };
        for kind in LayoutKind::ALL {
            let rects = layout_rects(kind, area(), usize::MAX, &cfg);
            assert!(rects.len() <= MAX_TILES);
            assert!(rects.iter().all(|r| r.w >= 1 && r.h >= 1));
        }
        // Corrupt Alt-Tab cursor normalises instead of overflowing.
        let mut session = AltTabSession {
            order: vec![1, 2, 3],
            index: usize::MAX,
        };
        session.cycle(true);
        assert!(session.index < 3);
        session.index = usize::MAX;
        session.cycle(false);
        assert!(session.index < 3);
    }

    #[test]
    fn hostile_names_are_sanitised_at_entry() {
        let mut wm = Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.primary_monitor().unwrap().id;
        // Invisible-only workspace names are rejected, not stored.
        assert!(wm.rename_workspace(ws, "\u{202E}\u{200B}").is_err());
        wm.rename_workspace(ws, "  Code\u{202E}  Room  ").unwrap();
        assert_eq!(wm.workspace(ws).unwrap().name, "Code Room");
        let created = wm.create_workspace("\u{FEFF}").unwrap();
        assert!(!wm.workspace(created).unwrap().name.is_empty());
        let id = wm
            .add_window(
                &format!("title\u{1B}[31m {}", "x".repeat(1000)),
                "app\u{200B}name",
                ws,
                mon,
            )
            .unwrap();
        let w = wm.window(id).unwrap();
        assert!(w.title.chars().count() <= crate::shell::MAX_TITLE_CHARS);
        assert!(!w.title.contains('\u{1B}'));
        assert_eq!(w.app, "appname");
        // External (host) windows get the same treatment.
        wm.upsert_external_window(ExternalWindow {
            id: 4242,
            title: "host\u{202E}title".into(),
            app: "host".into(),
            workspace: ws,
            monitor: mon,
            rect: Some(Geo::new(i32::MAX, i32::MIN, -1, i32::MAX)),
            sticky: false,
            urgent: false,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
        });
        let w = wm.window(4242).unwrap();
        assert_eq!(w.title, "hosttitle");
        assert!(w.rect.is_plausible());
    }

    #[test]
    fn demo_desktop_is_coherent() {
        let wm = demo_wm();
        assert_eq!(wm.workspaces.len(), 4);
        assert_eq!(wm.monitors.len(), 2);
        assert!(wm.windows.len() >= 10);
        assert!(wm.focused.is_some());
        // Every window's monitor and workspace exist.
        for w in &wm.windows {
            assert!(wm.monitor(w.monitor).is_some());
            assert!(wm.workspace(w.workspace).is_some());
        }
        // Tiled windows on the visible workspace don't overlap.
        let ws1 = wm.workspaces[0].id;
        let tiled: Vec<Geo> = wm
            .windows_on(ws1)
            .iter()
            .filter(|w| w.placement == Placement::Tiled && w.state == WindowState::Normal)
            .map(|w| w.rect)
            .collect();
        assert!(!overlaps(&tiled), "demo tiles overlap: {tiled:?}");
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_snap_refuses_minimized_and_fullscreen() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.set_state(id, WindowState::Fullscreen).unwrap();
        let rect = wm.window(id).unwrap().rect;
        assert!(wm.snap(id, SnapZone::LeftHalf).is_err());
        assert_eq!(wm.window(id).unwrap().state, WindowState::Fullscreen);
        assert_eq!(wm.window(id).unwrap().rect, rect);
        // Restore path still coherent after the refused snap.
        wm.set_state(id, WindowState::Normal).unwrap();
        wm.set_state(id, WindowState::Minimized).unwrap();
        assert!(wm.snap(id, SnapZone::RightHalf).is_err());
        assert_eq!(wm.window(id).unwrap().state, WindowState::Minimized);
    }
    #[test]
    fn proof9_restore_to_fullscreen_applies_full_geometry() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        // Forged/restored: minimized with prev_state Fullscreen
        // but a small rect.
        {
            let w = wm.window_mut(id).unwrap();
            w.state = WindowState::Minimized;
            w.prev_state = WindowState::Fullscreen;
            w.rect = Geo::new(10, 10, 200, 100);
        }
        wm.set_state(id, WindowState::Normal).unwrap();
        let w = wm.window(id).unwrap();
        assert_eq!(w.state, WindowState::Fullscreen);
        let mon = wm.monitor(w.monitor).unwrap();
        assert_eq!(w.rect, mon.rect);
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_allocator_never_reissues_max_id() {
        let mut wm = Wm::new();
        wm.ensure_next_id_above(u64::MAX);
        let (ws, mon) = (wm.workspaces[0].id, wm.monitors[0].id);
        let a = wm.add_window("A", "a", ws, mon).unwrap();
        let b = wm.add_window("B", "b", ws, mon).unwrap();
        assert_ne!(a, b, "allocator reissued id {a}");
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_snap_layout_error_leaves_model_unchanged() {
        let mut wm = demo_wm();
        let ws = wm.workspaces[0].id;
        let ids: Vec<u64> = wm
            .mru
            .iter()
            .copied()
            .filter(|id| wm.window(*id).is_some_and(|w| w.workspace == ws))
            .collect();
        assert!(ids.len() >= 2, "demo ws1 windows: {ids:?}");
        let (first, second) = (ids[0], ids[1]);
        wm.set_state(second, WindowState::Fullscreen).unwrap();
        let before: Vec<(u64, Geo, Placement, WindowState)> = wm
            .windows
            .iter()
            .map(|w| (w.id, w.rect, w.placement, w.state))
            .collect();
        let result = wm.apply_snap_layout(ws, SnapLayout::MainAndStack);
        let after: Vec<(u64, Geo, Placement, WindowState)> = wm
            .windows
            .iter()
            .map(|w| (w.id, w.rect, w.placement, w.state))
            .collect();
        assert!(
            result.is_err() && before == after,
            "partial snap: result={result:?} first={first}"
        );
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_layout_label_exact() {
        for bad in [
            "grid",
            "MasterStack",
            "master-stack",
            " Grid",
            "Bsp",
            "floating",
        ] {
            assert_eq!(LayoutKind::from_label(bad), None, "{bad:?}");
        }
        for l in LayoutKind::ALL {
            assert_eq!(LayoutKind::from_label(l.label()), Some(l));
        }
    }

    #[test]
    fn lane5_alt_tab_hostile_mru_and_orphan_commit() {
        let mut wm = Wm::new();
        let ws1 = wm.workspaces[0].id;
        let ws2 = wm.create_workspace("2").unwrap();
        let mon = wm.primary_monitor().unwrap().id;
        let a = wm.add_window("A", "files", ws1, mon).unwrap();
        let b = wm.add_window("B", "mail", ws1, mon).unwrap();
        let c = wm.add_window("C", "term", ws2, mon).unwrap();
        wm.focus(a);
        // Hostile MRU: duplicates, a closed id, c missing.
        wm.mru = vec![a, a, 999_999, b, b];
        let session = wm.alt_tab_begin(false);
        assert_eq!(session.order, vec![a, b, c], "dedupe/drop/append missing");
        assert_eq!(session.selected(), Some(b));
        // Current-workspace scope excludes c (hidden) but keeps
        // minimized windows; commit restores a minimized target.
        wm.set_state(b, WindowState::Minimized).unwrap();
        let scoped = wm.alt_tab_begin(true);
        assert_eq!(scoped.order, vec![a, b]);
        let mut commit = scoped.clone();
        commit.index = 1;
        assert_eq!(wm.alt_tab_commit(&commit), Some(b));
        assert_eq!(wm.window(b).unwrap().state, WindowState::Normal);
        // Orphan workspace/monitor: commit refuses, focus stays.
        wm.window_mut(c).unwrap().workspace = 888_888;
        let orphan = AltTabSession {
            order: vec![c],
            index: 0,
        };
        assert_eq!(wm.alt_tab_commit(&orphan), None);
        assert_eq!(wm.focused, Some(b));
        wm.window_mut(c).unwrap().workspace = ws2;
        wm.window_mut(c).unwrap().monitor = 777_777;
        assert_eq!(wm.alt_tab_commit(&orphan), None);
        assert_eq!(wm.focused, Some(b));
    }

    #[test]
    fn lane5_virtual_desktop_migration_focus_rules() {
        let mut wm = Wm::new();
        let ws1 = wm.workspaces[0].id;
        let ws2 = wm.create_workspace("2").unwrap();
        let ws3 = wm.create_workspace("3").unwrap();
        let mon = wm.primary_monitor().unwrap().id;
        let a = wm.add_window("A", "files", ws1, mon).unwrap();
        let b = wm.add_window("B", "mail", ws1, mon).unwrap();
        wm.focus(b);
        wm.focus(a);
        // Moving focused a to a hidden workspace: user stays,
        // focus repairs to b instead of following invisibly.
        wm.move_window_to_workspace(a, ws2).unwrap();
        assert_eq!(wm.focused, Some(b));
        // Sticky focused window keeps focus when re-homed.
        wm.window_mut(b).unwrap().sticky = true;
        wm.move_window_to_workspace(b, ws3).unwrap();
        assert_eq!(wm.focused, Some(b));
        // Deleting a workspace holding only a sticky window
        // re-homes it instead of refusing/stranding it.
        wm.delete_workspace(ws3).unwrap();
        assert!(wm.workspace(wm.window(b).unwrap().workspace).is_some());
        assert_eq!(wm.focused, Some(b));
        // Non-sticky windows still block deletion.
        assert!(wm.delete_workspace(ws2).is_err());
    }

    #[test]
    fn lane5_duplicate_shown_workspace_and_monitor_fallbacks() {
        let mut wm = Wm::new();
        let ws1 = wm.workspaces[0].id;
        let ws2 = wm.create_workspace("2").unwrap();
        let ws3 = wm.create_workspace("3").unwrap();
        let mon1 = wm.primary_monitor().unwrap().id;
        // Monitor with a forged workspace falls back to a real one.
        let mon2 = wm.add_monitor(
            "M2",
            Geo::new(1920, 0, 1920, 1080),
            Geo::new(1920, 0, 1920, 1040),
            1000,
            false,
            999_999,
        );
        assert_eq!(wm.monitor(mon2).unwrap().workspace, ws1);
        let mon3 = wm.add_monitor(
            "M3",
            Geo::new(3840, 0, 1920, 1080),
            Geo::new(3840, 0, 1920, 1040),
            1000,
            false,
            ws2,
        );
        // Hostile: mon2 and mon3 both show ws2; switching mon1
        // to ws2 swaps one and moves the extra to unshown ws3,
        // never leaving a duplicate-shown workspace.
        wm.monitors
            .iter_mut()
            .find(|m| m.id == mon2)
            .unwrap()
            .workspace = ws2;
        wm.switch_workspace(mon1, ws2).unwrap();
        let mut shown: Vec<u64> = wm.monitors.iter().map(|m| m.workspace).collect();
        shown.sort_unstable();
        assert_eq!(shown, vec![ws1, ws2, ws3]);
        assert_eq!(wm.monitor(mon3).unwrap().workspace, ws3);
        // Deleting ws3 (shown on mon3, empty) picks an unshown
        // fallback rather than duplicating a shown workspace.
        let ws4 = wm.create_workspace("4").unwrap();
        wm.delete_workspace(ws3).unwrap();
        assert_eq!(wm.monitor(mon3).unwrap().workspace, ws4);
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_focus_hidden_workspace_window_refused() {
        // Discord sits on a workspace its monitor is not
        // showing; focusing it would put keyboard focus on an
        // invisible window. Focus must refuse and leave the
        // current focus untouched.
        let mut wm = demo_wm();
        let discord = wm
            .windows
            .iter()
            .find(|w| w.app == "Discord")
            .expect("demo Discord window")
            .id;
        assert!(
            !wm.is_visible(wm.window(discord).unwrap()),
            "fixture: Discord should start hidden"
        );
        let before = wm.focused;
        assert!(!wm.focus(discord), "hidden-workspace window focused");
        assert_eq!(wm.focused, before, "focus moved to hidden window");
    }

    #[test]
    fn proof17_upsert_external_window_hostile_refused() {
        fn ext(workspace: u64, monitor: u64) -> ExternalWindow {
            ExternalWindow {
                id: 4242,
                title: "Host window".into(),
                app: "host".into(),
                workspace,
                monitor,
                rect: None,
                sticky: false,
                urgent: false,
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
            }
        }
        // Positive control: a well-formed external window lands.
        let mut wm = Wm::new();
        let (ws, mon) = (wm.workspaces[0].id, wm.primary_monitor().unwrap().id);
        wm.upsert_external_window(ext(ws, mon));
        assert!(wm.window(4242).is_some(), "valid external window refused");
        // Hostile records are refused whole: the model must
        // not gain a window it cannot place or identify.
        for case in 0..5 {
            let mut wm = Wm::new();
            let (ws, mon) = (wm.workspaces[0].id, wm.primary_monitor().unwrap().id);
            let mut e = ext(ws, mon);
            match case {
                0 => e.id = 0,
                1 => e.workspace = 999,
                2 => e.monitor = 999,
                3 => {
                    e.minimized = true;
                    e.maximized = true;
                    e.fullscreen = true;
                }
                _ => e.id = ws,
            }
            let id = e.id;
            wm.upsert_external_window(e);
            assert!(
                wm.windows.is_empty() && wm.window(id).is_none(),
                "hostile external window case {case} added: {:?}",
                wm.windows.iter().map(|w| w.id).collect::<Vec<_>>()
            );
        }
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_tiny_area_max_gap_rects_stay_inside() {
        let area = Geo::new(0, 0, 10, 10);
        let inside = |r: Geo| r.x >= 0 && r.y >= 0 && r.right() <= 10 && r.bottom() <= 10;
        for zone in SnapZone::ALL {
            assert!(inside(snap_rect(zone, area, 256)), "{zone:?} escaped");
        }
        let cfg = LayoutConfig {
            gap: 256,
            outer_gap: 256,
            ..Default::default()
        };
        for kind in LayoutKind::ALL {
            for r in layout_rects(kind, area, 4, &cfg) {
                assert!(inside(r), "{kind:?} tile {r:?} escaped");
            }
        }
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_remove_monitor_repairs_hidden_focus() {
        let mut wm = demo_wm();
        let browser = wm
            .windows
            .iter()
            .find(|w| w.app == "Crabby Browser")
            .unwrap()
            .id;
        let second = wm.window(browser).unwrap().monitor;
        assert!(wm.focus(browser));
        wm.remove_monitor(second).unwrap();
        assert_ne!(wm.focused, Some(browser), "focus stranded on hidden window");
        assert!(wm
            .focused
            .is_none_or(|f| wm.window(f).is_some_and(|w| wm.is_visible(w))));
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_alt_tab_commit_reports_refused_focus() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.windows[0].workspace = 999_999;
        wm.focused = None;
        let session = AltTabSession {
            order: vec![id],
            index: 0,
        };
        assert_eq!(wm.alt_tab_commit(&session), None);
        assert_ne!(wm.focused, Some(id));
    }
    #[test]
    fn proof22_snap_layout_dedupes_forged_mru() {
        let mut wm = demo_wm();
        let ws = wm.workspaces[0].id;
        let id = wm
            .windows
            .iter()
            .find(|w| {
                w.workspace == ws
                    && w.state == WindowState::Normal
                    && w.placement != Placement::Floating
            })
            .unwrap()
            .id;
        wm.mru = vec![id, id, id, id];
        assert_eq!(wm.apply_snap_layout(ws, SnapLayout::Quad).unwrap(), 1);
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_snap_layout_dedupes_before_taking_zones() {
        let mut wm = demo_wm();
        let ws = wm.workspaces[0].id;
        let primary = wm.primary_monitor().unwrap().id;
        wm.add_window("Extra", "Extra", ws, primary).unwrap();
        let ids: Vec<u64> = wm
            .windows
            .iter()
            .filter(|w| {
                w.workspace == ws
                    && w.state != WindowState::Minimized
                    && w.placement != Placement::Floating
            })
            .map(|w| w.id)
            .collect();
        assert!(ids.len() >= 4, "fixture needs 4 eligible windows: {ids:?}");
        wm.mru = vec![ids[0], ids[0], ids[1], ids[2], ids[3]];
        let n = wm.apply_snap_layout(ws, SnapLayout::Quad).unwrap();
        assert_eq!(n, 4, "duplicate MRU entry crowded out a distinct window");
    }
    #[test]
    fn proof23_upsert_external_minimized_repairs_focus() {
        let mut wm = demo_wm();
        let w = wm.windows[0].clone();
        wm.focus(w.id);
        assert_eq!(wm.focused, Some(w.id));
        wm.upsert_external_window(ExternalWindow {
            id: w.id,
            title: w.title.clone(),
            app: w.app.clone(),
            workspace: w.workspace,
            monitor: w.monitor,
            rect: None,
            sticky: false,
            urgent: false,
            minimized: true,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
        });
        assert_ne!(wm.focused, Some(w.id), "focus stranded on minimized window");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_alt_tab_begin_dedupes_forged_mru() {
        let mut wm = demo_wm();
        let a = wm.windows[0].id;
        let b = wm.windows[1].id;
        wm.mru = vec![a, a, b];
        let session = wm.alt_tab_begin(false);
        // Main also appends live windows missing from the MRU
        // after the MRU prefix; the proof24 invariant is that
        // the duplicate collapses and quick Alt-Tab picks b.
        assert_eq!(
            &session.order[..2],
            &[a, b],
            "duplicate MRU in alt-tab order"
        );
        let mut deduped = session.order.clone();
        deduped.sort_unstable();
        deduped.dedup();
        assert_eq!(deduped.len(), session.order.len(), "duplicate id in order");
        assert_eq!(session.selected(), Some(b));
    }
    #[test]
    fn proof24_set_state_same_state_repairs_focus_and_geometry() {
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        wm.window_mut(id).unwrap().state = WindowState::Minimized;
        wm.focused = Some(id);
        wm.set_state(id, WindowState::Minimized).unwrap();
        assert_ne!(wm.focused, Some(id), "focus stranded on minimized window");
        let mut wm = demo_wm();
        let id = wm.windows[0].id;
        let area = wm
            .monitor(wm.window(id).unwrap().monitor)
            .unwrap()
            .work_area;
        {
            let w = wm.window_mut(id).unwrap();
            w.state = WindowState::Maximized;
            w.rect = Geo {
                x: 0,
                y: 0,
                w: 10,
                h: 10,
            };
        }
        wm.set_state(id, WindowState::Maximized).unwrap();
        assert_eq!(
            wm.window(id).unwrap().rect,
            area,
            "maximized geometry not repaired"
        );
    }
}
