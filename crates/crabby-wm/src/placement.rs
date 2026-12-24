//! Placement depth: reserved-edge struts (panels/docks),
//! new-window placement strategies with overlap scoring,
//! stacking layers with a restack planner, and the
//! focus-stealing-prevention decision every real WM makes
//! when a background app asks for attention.
//!
//! All of it is planner-style pure Rust over [`Geo`] and the
//! model types: functions take the current desktop as data
//! and return rects / orders / decisions. Nothing here talks
//! to a compositor; applying a plan to real windows goes
//! through the control paths documented in `probe`.
//!
//! Honest limits: smart placement is a bounded candidate
//! search (edge-aligned positions from existing windows plus
//! a coarse grid), not a global optimum; overlap scoring is
//! area-based and does not model which windows are actually
//! visible under others. Struts follow the EWMH
//! `_NET_WM_STRUT_PARTIAL` shape (edge thickness plus the
//! span it covers) but no X property is read here.

use crate::model::{cascade_rect, Geo, Window, WindowState, Wm};

// ---------- struts / work area ----------

/// Which screen edge a panel/dock reserves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    Left,
    Right,
    Top,
    Bottom,
}

impl Edge {
    pub fn label(self) -> &'static str {
        match self {
            Edge::Left => "left",
            Edge::Right => "right",
            Edge::Top => "top",
            Edge::Bottom => "bottom",
        }
    }
    pub const ALL: [Edge; 4] = [Edge::Left, Edge::Right, Edge::Top, Edge::Bottom];
}

/// A reserved strip along one edge of a monitor, optionally
/// covering only part of the edge (EWMH strut-partial):
/// `span_start..=span_end` are coordinates along the edge
/// (y for left/right, x for top/bottom) in the same space as
/// the monitor rect. `None` span = the whole edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Strut {
    pub edge: Edge,
    pub thickness: i32,
    pub span: Option<(i32, i32)>,
}

impl Strut {
    pub fn full(edge: Edge, thickness: i32) -> Strut {
        Strut {
            edge,
            thickness,
            span: None,
        }
    }
    pub fn partial(edge: Edge, thickness: i32, span_start: i32, span_end: i32) -> Strut {
        Strut {
            edge,
            thickness,
            span: Some((span_start.min(span_end), span_start.max(span_end))),
        }
    }
    fn sanitized(self, monitor: Geo) -> Strut {
        // A strut thicker than half the monitor is a bug or
        // hostile state; clamp so a work area always remains.
        let limit = match self.edge {
            Edge::Left | Edge::Right => monitor.w / 2,
            Edge::Top | Edge::Bottom => monitor.h / 2,
        };
        Strut {
            thickness: self.thickness.clamp(0, limit.max(0)),
            ..self
        }
    }
    /// Does this strut's span cover the given along-edge
    /// coordinate range (a candidate window's extent)?
    fn covers(&self, lo: i32, hi: i32) -> bool {
        match self.span {
            None => true,
            Some((s, e)) => lo <= e && s <= hi,
        }
    }
}

/// Compute the usable work area of `monitor` after reserving
/// every full-edge strut. Partial struts are *not* subtracted
/// here (a partial dock only blocks its span); use
/// [`rect_avoids_struts`] / [`push_out_of_struts`] for those.
/// This mirrors EWMH: `_NET_WORKAREA` is a single rect, so
/// only full reservations shrink it.
pub fn work_area_with_struts(monitor: Geo, struts: &[Strut]) -> Geo {
    let m = monitor.sanitized();
    let (mut x, mut y, mut r, mut b) = (m.x, m.y, m.right(), m.bottom());
    for s in struts.iter().map(|s| s.sanitized(m)) {
        if s.span.is_some() {
            continue;
        }
        match s.edge {
            Edge::Left => x = x.max(m.x.saturating_add(s.thickness)),
            Edge::Right => r = r.min(m.right().saturating_sub(s.thickness)),
            Edge::Top => y = y.max(m.y.saturating_add(s.thickness)),
            Edge::Bottom => b = b.min(m.bottom().saturating_sub(s.thickness)),
        }
    }
    Geo::new(x, y, (r - x).max(1), (b - y).max(1))
}

/// True when `rect` does not intrude into any strut
/// (full or partial) of `monitor`.
pub fn rect_avoids_struts(rect: Geo, monitor: Geo, struts: &[Strut]) -> bool {
    let m = monitor.sanitized();
    for s in struts.iter().map(|s| s.sanitized(m)) {
        if s.thickness == 0 {
            continue;
        }
        let intrudes = match s.edge {
            Edge::Left => {
                rect.x < m.x.saturating_add(s.thickness)
                    && s.covers(rect.y, rect.bottom().saturating_sub(1))
            }
            Edge::Right => {
                rect.right() > m.right().saturating_sub(s.thickness)
                    && s.covers(rect.y, rect.bottom().saturating_sub(1))
            }
            Edge::Top => {
                rect.y < m.y.saturating_add(s.thickness)
                    && s.covers(rect.x, rect.right().saturating_sub(1))
            }
            Edge::Bottom => {
                rect.bottom() > m.bottom().saturating_sub(s.thickness)
                    && s.covers(rect.x, rect.right().saturating_sub(1))
            }
        };
        if intrudes {
            return false;
        }
    }
    true
}

/// Move (never resize, unless the rect cannot fit at all)
/// `rect` the shortest way out of every strut it intrudes
/// into, then clamp inside the full-strut work area.
/// Iterates a bounded number of times because pushing out of
/// one partial strut can push into another on the same edge.
pub fn push_out_of_struts(rect: Geo, monitor: Geo, struts: &[Strut]) -> Geo {
    let m = monitor.sanitized();
    let mut r = rect.sanitized();
    for _ in 0..8 {
        let mut moved = false;
        for s in struts.iter().map(|s| s.sanitized(m)) {
            if s.thickness == 0 {
                continue;
            }
            match s.edge {
                Edge::Left
                    if r.x < m.x.saturating_add(s.thickness)
                        && s.covers(r.y, r.bottom().saturating_sub(1)) =>
                {
                    r.x = m.x.saturating_add(s.thickness);
                    moved = true;
                }
                Edge::Right
                    if r.right() > m.right().saturating_sub(s.thickness)
                        && s.covers(r.y, r.bottom().saturating_sub(1)) =>
                {
                    r.x = m.right().saturating_sub(s.thickness).saturating_sub(r.w);
                    moved = true;
                }
                Edge::Top
                    if r.y < m.y.saturating_add(s.thickness)
                        && s.covers(r.x, r.right().saturating_sub(1)) =>
                {
                    r.y = m.y.saturating_add(s.thickness);
                    moved = true;
                }
                Edge::Bottom
                    if r.bottom() > m.bottom().saturating_sub(s.thickness)
                        && s.covers(r.x, r.right().saturating_sub(1)) =>
                {
                    r.y = m.bottom().saturating_sub(s.thickness).saturating_sub(r.h);
                    moved = true;
                }
                _ => {}
            }
        }
        if !moved {
            break;
        }
    }
    r.clamped_inside(work_area_with_struts(m, struts))
}

// ---------- overlap scoring & placement strategies ----------

/// Intersection area of two rects (0 when disjoint).
pub fn overlap_area(a: Geo, b: Geo) -> i64 {
    let w = (a.right().min(b.right()) as i64 - a.x.max(b.x) as i64).max(0);
    let h = (a.bottom().min(b.bottom()) as i64 - a.y.max(b.y) as i64).max(0);
    w * h
}

/// Total overlap of `candidate` with `existing`, counting
/// each existing window separately (stacked overlaps count
/// repeatedly, which correctly penalises burying the new
/// window under a pile).
pub fn total_overlap(candidate: Geo, existing: &[Geo]) -> i64 {
    existing
        .iter()
        .map(|e| overlap_area(candidate, *e))
        .fold(0i64, i64::saturating_add)
}

/// How a new floating window chooses its starting rect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementStrategy {
    /// Centre of the work area.
    Center,
    /// Diagonal cascade from the top-left (classic).
    Cascade,
    /// Least-overlap position from a bounded candidate set
    /// (X11 "smart placement" tradition).
    Smart,
    /// Centred on the pointer, clamped into the work area.
    UnderPointer,
    /// Top-left of the work area with a small margin.
    TopLeft,
    /// Wherever the app asked, clamped into the work area.
    AppRequested,
}

impl PlacementStrategy {
    pub fn label(self) -> &'static str {
        match self {
            PlacementStrategy::Center => "Centre",
            PlacementStrategy::Cascade => "Cascade",
            PlacementStrategy::Smart => "Smart (least overlap)",
            PlacementStrategy::UnderPointer => "Under pointer",
            PlacementStrategy::TopLeft => "Top-left",
            PlacementStrategy::AppRequested => "App requested",
        }
    }
    pub const ALL: [PlacementStrategy; 6] = [
        PlacementStrategy::Center,
        PlacementStrategy::Cascade,
        PlacementStrategy::Smart,
        PlacementStrategy::UnderPointer,
        PlacementStrategy::TopLeft,
        PlacementStrategy::AppRequested,
    ];
}

/// Inputs for one placement decision.
#[derive(Clone, Debug)]
pub struct PlacementRequest {
    pub strategy: PlacementStrategy,
    pub work_area: Geo,
    /// Desired size (already includes min-size floors).
    pub w: i32,
    pub h: i32,
    /// Rects already occupying the work area (visible,
    /// non-minimized windows on the target workspace).
    pub existing: Vec<Geo>,
    /// Cascade index (how many windows already cascaded).
    pub cascade_index: usize,
    pub pointer: Option<(i32, i32)>,
    /// Rect the app asked for, if any.
    pub requested: Option<Geo>,
    pub struts: Vec<Strut>,
    /// Monitor rect the struts belong to; defaults to the
    /// work area when the caller has no separate monitor.
    pub monitor: Option<Geo>,
}

/// Why the planner chose what it chose, for logging/UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementOutcome {
    pub rect: Geo,
    pub strategy: PlacementStrategy,
    /// Overlap area with existing windows at the chosen rect.
    pub overlap: i64,
    /// True when the chosen rect had to be pushed out of a
    /// strut or clamped (the raw strategy result was unusable
    /// as-is).
    pub adjusted: bool,
}

/// Place one new floating window. The result is always
/// inside the work area, at least 1x1, and pushed out of
/// struts when struts were supplied.
pub fn place_window(req: &PlacementRequest) -> PlacementOutcome {
    let area = req.work_area.sanitized();
    let w = req.w.clamp(1, area.w.max(1));
    let h = req.h.clamp(1, area.h.max(1));
    let raw = match req.strategy {
        PlacementStrategy::Center => Geo::new(
            area.x.saturating_add((area.w - w) / 2),
            area.y.saturating_add((area.h - h) / 2),
            w,
            h,
        ),
        PlacementStrategy::Cascade => cascade_rect(area, req.cascade_index, w, h),
        PlacementStrategy::Smart => smart_place(area, w, h, &req.existing),
        PlacementStrategy::UnderPointer => match req.pointer {
            Some((px, py)) => Geo::new(px.saturating_sub(w / 2), py.saturating_sub(h / 2), w, h),
            None => Geo::new(
                area.x.saturating_add((area.w - w) / 2),
                area.y.saturating_add((area.h - h) / 2),
                w,
                h,
            ),
        },
        PlacementStrategy::TopLeft => {
            Geo::new(area.x.saturating_add(16), area.y.saturating_add(16), w, h)
        }
        PlacementStrategy::AppRequested => match req.requested {
            Some(r) => Geo::new(r.x, r.y, w, h),
            None => Geo::new(
                area.x.saturating_add((area.w - w) / 2),
                area.y.saturating_add((area.h - h) / 2),
                w,
                h,
            ),
        },
    };
    let clamped = raw.clamped_inside(area);
    let pushed = if req.struts.is_empty() {
        clamped
    } else {
        push_out_of_struts(clamped, req.monitor.unwrap_or(area), &req.struts)
    };
    // The documented promise is "always inside the work
    // area": a monitor disjoint from the work area (forged
    // request) must not let strut-pushing place the window
    // on the other monitor.
    let rect = pushed.clamped_inside(area);
    PlacementOutcome {
        overlap: total_overlap(rect, &req.existing),
        adjusted: rect != raw,
        rect,
        strategy: req.strategy,
    }
}

/// Least-overlap placement. Candidates: work-area corners/
/// centre/edge-midpoints, positions flush against each
/// existing window's edges (the places a human would slide
/// a window to), and a coarse 4x4 grid. Bounded: at most
/// `9 + 8*existing + 16` candidates, existing capped.
/// Ties break toward the top-left-most candidate so results
/// are deterministic.
pub fn smart_place(area: Geo, w: i32, h: i32, existing: &[Geo]) -> Geo {
    let area = area.sanitized();
    // Sanitise and cap the existing set once: candidate
    // generation and scoring both use this bounded set, so
    // hostile rects (right() == i32::MAX) cannot overflow
    // candidate arithmetic and scoring stays bounded.
    // Score against every existing window (bounded scan):
    // capping at 64 let the 65th occupant be overlapped
    // as if absent (proof18). Candidate generation below
    // stays capped.
    let existing: Vec<Geo> = existing.iter().take(4096).map(|e| e.sanitized()).collect();
    let existing = &existing[..];
    let w = w.clamp(1, area.w.max(1));
    let h = h.clamp(1, area.h.max(1));
    let max_x = area.right() - w;
    let max_y = area.bottom() - h;
    let mut candidates: Vec<(i32, i32)> = Vec::new();
    let mut push = |x: i32, y: i32| {
        let c = (
            x.clamp(area.x, max_x.max(area.x)),
            y.clamp(area.y, max_y.max(area.y)),
        );
        if !candidates.contains(&c) {
            candidates.push(c);
        }
    };
    // Anchors.
    for &(x, y) in &[
        (area.x, area.y),
        (max_x, area.y),
        (area.x, max_y),
        (max_x, max_y),
        (area.x + (area.w - w) / 2, area.y + (area.h - h) / 2),
        (area.x + (area.w - w) / 2, area.y),
        (area.x, area.y + (area.h - h) / 2),
        (max_x, area.y + (area.h - h) / 2),
        (area.x + (area.w - w) / 2, max_y),
    ] {
        push(x, y);
    }
    // Flush against existing windows (with a 1px breathing
    // gap so borders do not merge visually).
    for e in existing.iter().take(64) {
        push(e.right().saturating_add(1), e.y);
        push(e.x.saturating_sub(w).saturating_sub(1), e.y);
        push(e.x, e.bottom().saturating_add(1));
        push(e.x, e.y.saturating_sub(h).saturating_sub(1));
        push(e.right().saturating_add(1), e.bottom().saturating_sub(h));
        push(
            e.x.saturating_sub(w).saturating_sub(1),
            e.bottom().saturating_sub(h),
        );
        push(e.right().saturating_sub(w), e.bottom().saturating_add(1));
        push(
            e.right().saturating_sub(w),
            e.y.saturating_sub(h).saturating_sub(1),
        );
    }
    // Coarse grid fallback for crowded desktops.
    for gy in 0..4 {
        for gx in 0..4 {
            push(
                area.x + (area.w - w) * gx / 3,
                area.y + (area.h - h) * gy / 3,
            );
        }
    }
    let mut best: Option<(i64, i32, i32)> = None; // (overlap, y, x)
    for (x, y) in candidates {
        let rect = Geo::new(x, y, w, h);
        let score = total_overlap(rect, existing);
        let key = (score, y, x);
        if best.is_none_or(|b| key < b) {
            best = Some(key);
            if score == 0 && x == area.x && y == area.y {
                break; // cannot do better than zero at origin
            }
        }
    }
    let (_, y, x) = best.unwrap_or((0, area.y, area.x));
    Geo::new(x, y, w, h)
}

/// Collect the occupying rects for a placement request from
/// the model: visible, non-minimized windows on `workspace`
/// (sticky windows included), excluding `exclude` (the
/// window being placed, when re-placing).
pub fn occupying_rects(wm: &Wm, workspace: u64, exclude: Option<u64>) -> Vec<Geo> {
    wm.windows
        .iter()
        .filter(|w| Some(w.id) != exclude)
        .filter(|w| w.workspace == workspace || w.sticky)
        .filter(|w| w.state != WindowState::Minimized)
        .map(|w| w.rect)
        .collect()
}

// ---------- stacking layers ----------

/// Stacking layer, bottom to top. Mirrors the EWMH window
/// type / state layering every desktop converged on:
/// desktop icons below, normal windows, always-on-top,
/// docks/panels, fullscreen above everything on its monitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StackLayer {
    Desktop = 0,
    Below = 1,
    Normal = 2,
    Above = 3,
    Dock = 4,
    Fullscreen = 5,
}

impl StackLayer {
    pub fn label(self) -> &'static str {
        match self {
            StackLayer::Desktop => "Desktop",
            StackLayer::Below => "Below",
            StackLayer::Normal => "Normal",
            StackLayer::Above => "Above (always on top)",
            StackLayer::Dock => "Dock / panel",
            StackLayer::Fullscreen => "Fullscreen",
        }
    }
    pub const ALL: [StackLayer; 6] = [
        StackLayer::Desktop,
        StackLayer::Below,
        StackLayer::Normal,
        StackLayer::Above,
        StackLayer::Dock,
        StackLayer::Fullscreen,
    ];
    pub fn from_label(s: &str) -> Option<StackLayer> {
        StackLayer::ALL.iter().find(|l| l.label() == s).copied()
    }
}

/// The layer a model window belongs in, derived from its
/// state/flags unless a rule pinned an explicit layer
/// (caller passes overrides to [`restack`]).
pub fn layer_of(window: &Window) -> StackLayer {
    if window.state == WindowState::Fullscreen {
        StackLayer::Fullscreen
    } else if window.always_on_top {
        StackLayer::Above
    } else {
        StackLayer::Normal
    }
}

/// Compute a full stacking order (bottom first, top last —
/// same convention as `Wm::z_order`) honouring layers while
/// preserving the current relative order inside each layer
/// (stable restack: raising one window must not shuffle its
/// neighbours). Windows missing from `current` (new) go on
/// top of their layer; ids in `current` that no longer exist
/// are dropped. `overrides` pin explicit layers by id.
pub fn restack(windows: &[Window], current: &[u64], overrides: &[(u64, StackLayer)]) -> Vec<u64> {
    // Index once: per-comparison linear searches over
    // overrides/current made forged 30k-window inputs
    // quadratic-plus. First occurrence wins for duplicates.
    let mut override_map: std::collections::HashMap<u64, StackLayer> =
        std::collections::HashMap::new();
    for (id, l) in overrides {
        override_map.entry(*id).or_insert(*l);
    }
    let mut rank_map: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for (i, id) in current.iter().enumerate() {
        rank_map.entry(*id).or_insert(i);
    }
    // Duplicate window ids appear once in the stacking order.
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut order: Vec<&Window> = windows.iter().filter(|w| seen.insert(w.id)).collect();
    order.sort_by_key(|w| {
        (
            override_map
                .get(&w.id)
                .copied()
                .unwrap_or_else(|| layer_of(w)),
            rank_map.get(&w.id).copied().unwrap_or(usize::MAX),
        )
    });
    order.iter().map(|w| w.id).collect()
}

/// Raise `id` to the top of its own layer (never above a
/// higher layer: an always-on-top window stays above a
/// raised normal window). Returns the new order.
pub fn raise_within_layer(
    windows: &[Window],
    current: &[u64],
    overrides: &[(u64, StackLayer)],
    id: u64,
) -> Vec<u64> {
    let mut order: Vec<u64> = current
        .iter()
        .copied()
        .filter(|c| *c != id && windows.iter().any(|w| w.id == *c))
        .collect();
    if windows.iter().any(|w| w.id == id) {
        order.push(id);
    }
    restack(windows, &order, overrides)
}

/// Lower `id` to the bottom of its own layer.
pub fn lower_within_layer(
    windows: &[Window],
    current: &[u64],
    overrides: &[(u64, StackLayer)],
    id: u64,
) -> Vec<u64> {
    let mut order: Vec<u64> = Vec::with_capacity(current.len());
    if windows.iter().any(|w| w.id == id) {
        order.push(id);
    }
    order.extend(
        current
            .iter()
            .copied()
            .filter(|c| *c != id && windows.iter().any(|w| w.id == *c)),
    );
    restack(windows, &order, overrides)
}

/// Is `id` the topmost window of its layer in `order`?
pub fn is_top_of_layer(
    windows: &[Window],
    order: &[u64],
    overrides: &[(u64, StackLayer)],
    id: u64,
) -> bool {
    let Some(w) = windows.iter().find(|w| w.id == id) else {
        return false;
    };
    let my_layer = overrides
        .iter()
        .find(|(oid, _)| *oid == id)
        .map(|(_, l)| *l)
        .unwrap_or_else(|| layer_of(w));
    // Walk top-down; the first window of my layer decides.
    for oid in order.iter().rev() {
        if let Some(other) = windows.iter().find(|w| w.id == *oid) {
            let l = overrides
                .iter()
                .find(|(x, _)| x == oid)
                .map(|(_, l)| *l)
                .unwrap_or_else(|| layer_of(other));
            if l == my_layer {
                return *oid == id;
            }
        }
    }
    false
}

// ---------- focus-stealing prevention ----------

/// Who is asking for focus, and how the request arrived.
/// The distinction is the whole of focus-stealing
/// prevention: user-initiated activation is honoured,
/// background apps get an urgency hint instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusRequestSource {
    /// The user clicked / Alt-Tabbed / launched it just now.
    UserAction,
    /// A new window opened from a user launch, but the user
    /// has since started typing in another window.
    NewWindowAfterTyping,
    /// A background app raised itself (timer, network event,
    /// finished download...).
    BackgroundApp,
    /// The currently focused window closed/minimized and
    /// focus must go somewhere.
    FocusFallback,
}

/// What the WM should do with a focus request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusDecision {
    /// Focus (and raise) the window.
    Focus,
    /// Do not focus; mark urgent / flash the taskbar entry.
    MarkUrgent,
    /// Do nothing at all (already focused, or minimized).
    Ignore,
}

/// Decide a focus request. `ms_since_user_input` is how long
/// ago the user last typed/clicked in the *currently focused*
/// window; `grace_ms` is the launch grace period during
/// which a new window may still take focus (desktops use
/// roughly 1-5s). Pure function of its inputs so the policy
/// is testable without a compositor clock.
pub fn focus_decision(
    source: FocusRequestSource,
    target_state: WindowState,
    already_focused: bool,
    ms_since_user_input: i64,
    grace_ms: i64,
) -> FocusDecision {
    if already_focused {
        return FocusDecision::Ignore;
    }
    match source {
        FocusRequestSource::UserAction | FocusRequestSource::FocusFallback => {
            // Even a user action does not un-minimize by
            // focus alone in this model; the caller restores
            // first, then focuses. Report urgent so the
            // taskbar entry flashes if it cannot focus.
            if target_state == WindowState::Minimized {
                FocusDecision::MarkUrgent
            } else {
                FocusDecision::Focus
            }
        }
        FocusRequestSource::NewWindowAfterTyping => {
            if target_state == WindowState::Minimized {
                FocusDecision::Ignore
            } else if ms_since_user_input >= grace_ms.max(0) {
                FocusDecision::Focus
            } else {
                FocusDecision::MarkUrgent
            }
        }
        FocusRequestSource::BackgroundApp => {
            if target_state == WindowState::Minimized {
                FocusDecision::Ignore
            } else {
                FocusDecision::MarkUrgent
            }
        }
    }
}

/// Pick the fallback focus target when the focused window
/// goes away: most-recently-used visible, non-minimized
/// window on the same workspace (sticky counts), else any
/// visible window, else none. `mru` is front = most recent,
/// matching `Wm::mru`.
pub fn focus_fallback(wm: &Wm, closing: u64) -> Option<u64> {
    let closing_ws = wm.window(closing).map(|w| w.workspace);
    let usable =
        |w: &Window| w.id != closing && w.state != WindowState::Minimized && wm.is_visible(w);
    // Same workspace first, in MRU order.
    for id in &wm.mru {
        if let Some(w) = wm.window(*id) {
            if usable(w) && (Some(w.workspace) == closing_ws || w.sticky) {
                return Some(w.id);
            }
        }
    }
    for id in &wm.mru {
        if let Some(w) = wm.window(*id) {
            if usable(w) {
                return Some(w.id);
            }
        }
    }
    wm.visible_windows()
        .into_iter()
        .find(|w| usable(w))
        .map(|w| w.id)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_under_pointer_extreme_pointer_no_overflow() {
        let mut r = request(PlacementStrategy::UnderPointer);
        r.pointer = Some((i32::MIN, i32::MIN));
        let out = place_window(&r);
        assert_eq!((out.rect.x, out.rect.y), (0, 0));
        r.pointer = Some((i32::MAX, i32::MAX));
        let out = place_window(&r);
        assert!(out.rect.right() <= 1920 && out.rect.bottom() <= 1080);
    }
    use super::*;
    use crate::model::demo_wm;

    fn area() -> Geo {
        Geo::new(0, 0, 1920, 1080)
    }

    #[test]
    fn full_struts_shrink_work_area() {
        let wa = work_area_with_struts(
            area(),
            &[
                Strut::full(Edge::Top, 32),
                Strut::full(Edge::Bottom, 48),
                Strut::full(Edge::Left, 64),
            ],
        );
        assert_eq!(wa, Geo::new(64, 32, 1920 - 64, 1080 - 32 - 48));
    }

    #[test]
    fn partial_strut_does_not_shrink_work_area_but_blocks_span() {
        let struts = [Strut::partial(Edge::Bottom, 48, 0, 400)];
        assert_eq!(work_area_with_struts(area(), &struts), area());
        // Window over the dock span intrudes; beside it does not.
        assert!(!rect_avoids_struts(
            Geo::new(0, 1000, 300, 80),
            area(),
            &struts
        ));
        assert!(rect_avoids_struts(
            Geo::new(500, 1000, 300, 80),
            area(),
            &struts
        ));
        let pushed = push_out_of_struts(Geo::new(0, 1000, 300, 80), area(), &struts);
        assert!(rect_avoids_struts(pushed, area(), &struts));
        assert_eq!(pushed.bottom(), 1080 - 48);
    }

    #[test]
    fn hostile_strut_is_clamped() {
        let wa = work_area_with_struts(area(), &[Strut::full(Edge::Left, 999_999)]);
        assert!(wa.w >= 960);
        let wa2 = work_area_with_struts(area(), &[Strut::full(Edge::Top, -50)]);
        assert_eq!(wa2, area());
    }

    #[test]
    fn overlap_math() {
        assert_eq!(
            overlap_area(Geo::new(0, 0, 100, 100), Geo::new(50, 50, 100, 100)),
            2500
        );
        assert_eq!(
            overlap_area(Geo::new(0, 0, 10, 10), Geo::new(20, 20, 10, 10)),
            0
        );
        assert_eq!(
            total_overlap(
                Geo::new(0, 0, 100, 100),
                &[Geo::new(0, 0, 100, 100), Geo::new(0, 0, 50, 50)]
            ),
            12_500
        );
    }

    fn request(strategy: PlacementStrategy) -> PlacementRequest {
        PlacementRequest {
            strategy,
            work_area: area(),
            w: 800,
            h: 600,
            existing: Vec::new(),
            cascade_index: 0,
            pointer: None,
            requested: None,
            struts: Vec::new(),
            monitor: None,
        }
    }

    #[test]
    fn center_and_topleft_and_pointer() {
        let c = place_window(&request(PlacementStrategy::Center));
        assert_eq!(c.rect, Geo::new(560, 240, 800, 600));
        assert!(!c.adjusted);
        let mut r = request(PlacementStrategy::UnderPointer);
        r.pointer = Some((10, 10));
        let p = place_window(&r);
        assert_eq!((p.rect.x, p.rect.y), (0, 0)); // clamped
        assert!(p.adjusted);
        let mut r2 = request(PlacementStrategy::AppRequested);
        r2.requested = Some(Geo::new(5000, 5000, 10, 10));
        let a = place_window(&r2);
        assert!(a.rect.right() <= 1920 && a.rect.bottom() <= 1080);
    }

    #[test]
    fn smart_avoids_existing() {
        let mut r = request(PlacementStrategy::Smart);
        r.existing = vec![Geo::new(0, 0, 960, 1080)];
        let out = place_window(&r);
        assert_eq!(out.overlap, 0);
        assert!(out.rect.x >= 960);
    }

    #[test]
    fn smart_crowded_still_inside_and_deterministic() {
        let existing: Vec<Geo> = (0..20)
            .map(|i| Geo::new((i % 5) * 380, (i / 5) * 260, 380, 260))
            .collect();
        let a = smart_place(area(), 800, 600, &existing);
        let b = smart_place(area(), 800, 600, &existing);
        assert_eq!(a, b);
        assert!(a.x >= 0 && a.right() <= 1920 && a.y >= 0 && a.bottom() <= 1080);
    }

    #[test]
    fn placement_respects_struts() {
        let mut r = request(PlacementStrategy::TopLeft);
        r.struts = vec![Strut::full(Edge::Top, 40)];
        r.monitor = Some(area());
        let out = place_window(&r);
        assert!(out.rect.y >= 40);
    }

    #[test]
    fn oversized_window_shrinks_to_area() {
        let mut r = request(PlacementStrategy::Center);
        r.w = 99999;
        r.h = 99999;
        let out = place_window(&r);
        assert_eq!((out.rect.w, out.rect.h), (1920, 1080));
    }

    #[test]
    fn restack_honours_layers_and_stability() {
        let mut wm = demo_wm();
        // Make window[0] always-on-top, window[1] fullscreen.
        let ids: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
        wm.windows[0].always_on_top = true;
        wm.windows[1].state = WindowState::Fullscreen;
        let order = restack(&wm.windows, &ids, &[]);
        assert_eq!(*order.last().unwrap(), ids[1], "fullscreen on top");
        let pos = |id: u64| order.iter().position(|o| *o == id).unwrap();
        assert!(pos(ids[0]) > pos(ids[2]), "above layer over normal");
        // Stability: normal-layer windows keep relative order
        // (demo desktop already has an always-on-top window).
        let normal_ids: Vec<u64> = wm
            .windows
            .iter()
            .filter(|w| layer_of(w) == StackLayer::Normal)
            .map(|w| w.id)
            .collect();
        let normals: Vec<u64> = order
            .iter()
            .copied()
            .filter(|id| normal_ids.contains(id))
            .collect();
        assert_eq!(normals, normal_ids);
    }

    #[test]
    fn raise_stays_within_layer() {
        let mut wm = demo_wm();
        let ids: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
        wm.windows[0].always_on_top = true;
        let order = raise_within_layer(&wm.windows, &ids, &[], ids[2]);
        // Raised normal window is top of Normal, still below Above.
        assert!(is_top_of_layer(&wm.windows, &order, &[], ids[2]));
        // Topmost overall is an Above-layer window, not the
        // raised normal one.
        let top = wm.window(*order.last().unwrap()).unwrap();
        assert_eq!(layer_of(top), StackLayer::Above);
        let lowered = lower_within_layer(&wm.windows, &order, &[], ids[2]);
        assert_eq!(lowered[0], ids[2]);
    }

    #[test]
    fn restack_drops_dead_and_appends_new() {
        let wm = demo_wm();
        let ids: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
        let mut current = vec![999_999];
        current.extend_from_slice(&ids[1..]);
        let order = restack(&wm.windows, &current, &[]);
        assert!(!order.contains(&999_999));
        assert_eq!(order.len(), ids.len());
        assert!(order.contains(&ids[0]));
    }

    #[test]
    fn focus_decision_matrix() {
        use FocusDecision::*;
        use FocusRequestSource::*;
        assert_eq!(
            focus_decision(UserAction, WindowState::Normal, false, 0, 1000),
            Focus
        );
        assert_eq!(
            focus_decision(UserAction, WindowState::Normal, true, 0, 1000),
            Ignore
        );
        assert_eq!(
            focus_decision(BackgroundApp, WindowState::Normal, false, 99999, 1000),
            MarkUrgent
        );
        assert_eq!(
            focus_decision(BackgroundApp, WindowState::Minimized, false, 0, 1000),
            Ignore
        );
        // Typing 100ms ago, grace 2000ms: do not steal.
        assert_eq!(
            focus_decision(NewWindowAfterTyping, WindowState::Normal, false, 100, 2000),
            MarkUrgent
        );
        // Idle past grace: focus is fine.
        assert_eq!(
            focus_decision(NewWindowAfterTyping, WindowState::Normal, false, 5000, 2000),
            Focus
        );
    }

    #[test]
    fn focus_fallback_prefers_mru_same_workspace() {
        let mut wm = demo_wm();
        let focused = wm.focused.expect("demo has focus");
        let fb = focus_fallback(&wm, focused).expect("fallback exists");
        assert_ne!(fb, focused);
        assert!(wm.is_visible(wm.window(fb).unwrap()));
        // Closing everything leaves none.
        let all: Vec<u64> = wm.windows.iter().map(|w| w.id).collect();
        for id in all {
            let _ = wm.close_window(id);
        }
        assert_eq!(focus_fallback(&wm, focused), None);
    }

    #[test]
    fn occupying_rects_excludes_minimized_and_self() {
        let mut wm = demo_wm();
        let ws = wm.windows[0].workspace;
        let before = occupying_rects(&wm, ws, None).len();
        let id = wm.windows[0].id;
        assert_eq!(occupying_rects(&wm, ws, Some(id)).len(), before - 1);
        wm.set_state(id, WindowState::Minimized).ok();
        assert_eq!(occupying_rects(&wm, ws, None).len(), before - 1);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn smart_place_hostile_existing_never_panics() {
        let area = Geo::new(0, 0, 1920, 1080);
        let existing = vec![Geo::new(i32::MAX - 10, i32::MIN + 10, 100, 100); 5000];
        let out = smart_place(area, 800, 600, &existing);
        assert!(out.x >= 0 && out.y >= 0 && out.right() <= 1920 && out.bottom() <= 1080);
        assert_eq!(
            total_overlap(area, &[Geo::new(0, 0, i32::MAX, i32::MAX); 4]),
            4 * 1920 * 1080
        );
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_place_window_stays_inside_work_area_with_disjoint_monitor() {
        let req = PlacementRequest {
            work_area: Geo::new(0, 0, 100, 100),
            w: 50,
            h: 50,
            strategy: PlacementStrategy::Center,
            existing: Vec::new(),
            cascade_index: 0,
            pointer: None,
            requested: None,
            struts: vec![Strut::full(Edge::Left, 10)],
            monitor: Some(Geo::new(1000, 0, 100, 100)),
        };
        let out = place_window(&req);
        assert!(
            out.rect.x >= 0
                && out.rect.right() <= 100
                && out.rect.y >= 0
                && out.rect.bottom() <= 100,
            "placed outside work area: {:?}",
            out.rect
        );
    }
    #[test]
    fn proof9_restack_dedupes_window_ids() {
        let wm = crate::model::demo_wm();
        let w = wm.windows[0].clone();
        let order = restack(&[w.clone(), w.clone()], &[w.id, w.id], &[]);
        assert_eq!(order, vec![w.id]);
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_smart_place_65th_existing_window_not_ignored() {
        let area = Geo::new(0, 0, 400, 400);
        let mut existing: Vec<Geo> = (0..64).map(|_| Geo::new(390, 390, 10, 10)).collect();
        // The real occupant of the top-left 200x200.
        existing.push(Geo::new(0, 0, 200, 200));
        let placed = smart_place(area, 100, 100, &existing);
        let overlap = total_overlap(placed, &existing);
        assert_eq!(overlap, 0, "placed {placed:?} overlaps existing");
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_stack_layer_label_exact() {
        for bad in ["above", "Above", "fullscreen", "Desktop ", "Dock "] {
            assert_eq!(StackLayer::from_label(bad), None, "{bad:?}");
        }
        for l in StackLayer::ALL {
            assert_eq!(StackLayer::from_label(l.label()), Some(l));
        }
    }
}
