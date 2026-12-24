//! Interactive move/resize geometry: resize-handle hit
//! testing, size constraints (min/max, aspect ratio, resize
//! increments), drag sessions with a movement threshold,
//! edge resistance and magnetic snapping to work-area and
//! neighbour-window edges/centres, snap-preview detection
//! while dragging, keyboard move/resize steps, titlebar
//! reachability across monitors, and off-screen rescue.
//!
//! Everything is a pure planner over integer logical pixels:
//! a session is fed pointer positions and returns the rect
//! the window *would* have, plus which magnetic guides (if
//! any) engaged, so the shell can draw alignment guides.
//! Nothing here grabs a real pointer or moves a real window;
//! that still needs the platform control paths in `probe`.
//!
//! Honest limits: resistance is modelled as a capture band
//! (the window sticks until the pointer pushes a configurable
//! distance past the edge), not a physics simulation; there
//! is no velocity/fling. Aspect lock adjusts the dependent
//! dimension only. Multi-monitor drags clamp by titlebar
//! reachability against the union of work areas, which is
//! the rule real desktops apply, not full containment.

use crate::model::{snap_zone_at, Geo, SnapZone};

// ---------- size constraints ----------

/// Constraints a window places on its own size, mirroring
/// ICCCM `WM_NORMAL_HINTS` / Wayland xdg-toplevel min/max.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizeConstraints {
    pub min_w: i32,
    pub min_h: i32,
    /// 0 = unbounded.
    pub max_w: i32,
    pub max_h: i32,
    /// Aspect ratio w/h per-mille (1778 = 16:9); 0 = free.
    pub aspect_milli: u32,
    /// Resize increments (terminal cell size); 1 = free.
    /// Sizes snap to `base + k*increment` like X11 hints.
    pub inc_w: i32,
    pub inc_h: i32,
    pub base_w: i32,
    pub base_h: i32,
}

impl Default for SizeConstraints {
    fn default() -> Self {
        SizeConstraints {
            min_w: 1,
            min_h: 1,
            max_w: 0,
            max_h: 0,
            aspect_milli: 0,
            inc_w: 1,
            inc_h: 1,
            base_w: 0,
            base_h: 0,
        }
    }
}

impl SizeConstraints {
    pub fn sanitized(self) -> SizeConstraints {
        let min_w = self.min_w.clamp(1, 16384);
        let min_h = self.min_h.clamp(1, 16384);
        SizeConstraints {
            min_w,
            min_h,
            // A max below the min is contradictory; min wins
            // (the window must be usable) and max is raised.
            max_w: if self.max_w == 0 {
                0
            } else {
                self.max_w.clamp(min_w, 65536)
            },
            max_h: if self.max_h == 0 {
                0
            } else {
                self.max_h.clamp(min_h, 65536)
            },
            aspect_milli: if self.aspect_milli == 0 {
                0
            } else {
                self.aspect_milli.clamp(100, 10000)
            },
            inc_w: self.inc_w.clamp(1, 512),
            inc_h: self.inc_h.clamp(1, 512),
            base_w: self.base_w.clamp(0, 16384),
            base_h: self.base_h.clamp(0, 16384),
        }
    }

    /// Clamp a proposed size into the constraints. Order:
    /// increments, then min/max, then aspect (adjusting
    /// height from width, re-clamped; if that breaks min/max
    /// height, width is re-derived from the clamped height).
    pub fn apply(&self, w: i32, h: i32) -> (i32, i32) {
        let c = self.sanitized();
        let mut w = snap_increment(w, c.base_w, c.inc_w);
        let mut h = snap_increment(h, c.base_h, c.inc_h);
        w = clamp_size(w, c.min_w, c.max_w);
        h = clamp_size(h, c.min_h, c.max_h);
        if c.aspect_milli > 0 {
            // Saturate, never wrap through i32 (proof22).
            let want_h = ((w as i64 * 1000) / c.aspect_milli as i64)
                .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
            let clamped_h = clamp_size(want_h, c.min_h, c.max_h);
            if clamped_h == want_h.max(1) || want_h >= c.min_h {
                h = clamped_h.max(1);
            } else {
                // Height floor forces a wider window.
                h = c.min_h;
                w = clamp_size(
                    ((h as i64 * c.aspect_milli as i64) / 1000)
                        .clamp(i32::MIN as i64, i32::MAX as i64) as i32,
                    c.min_w,
                    c.max_w,
                );
            }
        }
        (w.max(1), h.max(1))
    }

    pub fn is_fixed_size(&self) -> bool {
        let c = self.sanitized();
        c.max_w != 0 && c.max_w == c.min_w && c.max_h != 0 && c.max_h == c.min_h
    }
}

fn clamp_size(v: i32, min: i32, max: i32) -> i32 {
    let v = v.max(min);
    if max > 0 {
        v.min(max)
    } else {
        v
    }
}

fn snap_increment(v: i32, base: i32, inc: i32) -> i32 {
    if inc <= 1 {
        return v;
    }
    // Nearest base + k*inc, k >= 0.
    let rel = (v as i64 - base as i64).max(0);
    let k = (rel + (inc as i64) / 2) / inc as i64;
    (base as i64 + k * inc as i64).clamp(1, i32::MAX as i64) as i32
}

// ---------- resize handles ----------

/// Which part of a window frame the pointer is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResizeHandle {
    North,
    South,
    East,
    West,
    NorthEast,
    NorthWest,
    SouthEast,
    SouthWest,
    /// Titlebar / drag region (move, not resize).
    Move,
    /// Client area: no WM action.
    None,
}

impl ResizeHandle {
    pub fn is_resize(self) -> bool {
        !matches!(self, ResizeHandle::Move | ResizeHandle::None)
    }
    pub fn affects_left(self) -> bool {
        matches!(
            self,
            ResizeHandle::West | ResizeHandle::NorthWest | ResizeHandle::SouthWest
        )
    }
    pub fn affects_right(self) -> bool {
        matches!(
            self,
            ResizeHandle::East | ResizeHandle::NorthEast | ResizeHandle::SouthEast
        )
    }
    pub fn affects_top(self) -> bool {
        matches!(
            self,
            ResizeHandle::North | ResizeHandle::NorthEast | ResizeHandle::NorthWest
        )
    }
    pub fn affects_bottom(self) -> bool {
        matches!(
            self,
            ResizeHandle::South | ResizeHandle::SouthEast | ResizeHandle::SouthWest
        )
    }
    /// Cursor name a shell should show (CSS cursor vocabulary,
    /// which every platform toolkit understands).
    pub fn cursor(self) -> &'static str {
        match self {
            ResizeHandle::North | ResizeHandle::South => "ns-resize",
            ResizeHandle::East | ResizeHandle::West => "ew-resize",
            ResizeHandle::NorthEast | ResizeHandle::SouthWest => "nesw-resize",
            ResizeHandle::NorthWest | ResizeHandle::SouthEast => "nwse-resize",
            ResizeHandle::Move => "move",
            ResizeHandle::None => "default",
        }
    }
}

/// Hit-test a point against a window frame. `border` is the
/// resize grab band inside the rect; `titlebar_h` is the
/// move region at the top. Corners win over edges. Points
/// outside the rect (but within `border` of it, for the
/// outside-grab every desktop allows) still hit edges.
pub fn hit_test(rect: Geo, px: i32, py: i32, border: i32, titlebar_h: i32) -> ResizeHandle {
    let r = rect.sanitized();
    let border = border.clamp(1, 64);
    // Outside-grab zone.
    if px < r.x - border
        || px >= r.right() + border
        || py < r.y - border
        || py >= r.bottom() + border
    {
        return ResizeHandle::None;
    }
    let left = px < r.x + border;
    let right = px >= r.right() - border;
    let top = py < r.y + border;
    let bottom = py >= r.bottom() - border;
    match (left, right, top, bottom) {
        (true, _, true, _) => ResizeHandle::NorthWest,
        (_, true, true, _) => ResizeHandle::NorthEast,
        (true, _, _, true) => ResizeHandle::SouthWest,
        (_, true, _, true) => ResizeHandle::SouthEast,
        (true, _, _, _) => ResizeHandle::West,
        (_, true, _, _) => ResizeHandle::East,
        (_, _, true, _) => ResizeHandle::North,
        (_, _, _, true) => ResizeHandle::South,
        _ => {
            if py < r.y + titlebar_h.clamp(0, r.h) && r.contains(px, py) {
                ResizeHandle::Move
            } else {
                ResizeHandle::None
            }
        }
    }
}

// ---------- magnetic snapping & edge resistance ----------

/// A magnetic alignment guide that engaged during a drag,
/// for the shell to draw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guide {
    /// Vertical line at x (left/right/centre alignment).
    Vertical(i32),
    /// Horizontal line at y.
    Horizontal(i32),
}

/// Tunables for interactive drags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DragConfig {
    /// Pointer must move this far before a drag starts
    /// (click vs drag disambiguation).
    pub threshold_px: i32,
    /// Magnetic capture distance to edges/centres.
    pub snap_distance: i32,
    /// Extra push needed to break away from a work-area edge
    /// once snapped to it (edge resistance).
    pub resistance_px: i32,
    /// Snap to neighbour windows, not just the work area.
    pub snap_to_windows: bool,
    /// Snap centres as well as edges.
    pub snap_to_centers: bool,
    /// Keep the titlebar reachable inside some work area.
    pub keep_titlebar_visible: bool,
    pub titlebar_h: i32,
}

impl Default for DragConfig {
    fn default() -> Self {
        DragConfig {
            threshold_px: 4,
            snap_distance: 12,
            resistance_px: 24,
            snap_to_windows: true,
            snap_to_centers: true,
            keep_titlebar_visible: true,
            titlebar_h: 32,
        }
    }
}

impl DragConfig {
    pub fn sanitized(self) -> DragConfig {
        DragConfig {
            threshold_px: self.threshold_px.clamp(0, 64),
            snap_distance: self.snap_distance.clamp(0, 128),
            resistance_px: self.resistance_px.clamp(0, 256),
            titlebar_h: self.titlebar_h.clamp(8, 128),
            ..self
        }
    }
}

/// Result of one pointer-move step in a drag/resize session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DragStep {
    pub rect: Geo,
    /// False until the threshold is crossed; the shell should
    /// not move the window (or change focus) before that.
    pub active: bool,
    pub guides: Vec<Guide>,
    /// Snap zone the pointer is currently over, for the
    /// translucent snap preview (move drags only).
    pub snap_preview: Option<SnapZone>,
}

/// An interactive move drag.
#[derive(Clone, Debug)]
pub struct MoveDrag {
    start_rect: Geo,
    grab_dx: i32,
    grab_dy: i32,
    press: (i32, i32),
    active: bool,
    /// Edge the window is currently stuck to by resistance,
    /// as (is_x_axis, stuck_coordinate).
    stuck_x: Option<i32>,
    stuck_y: Option<i32>,
    pub config: DragConfig,
}

impl MoveDrag {
    pub fn begin(rect: Geo, px: i32, py: i32, config: DragConfig) -> MoveDrag {
        let rect = rect.sanitized();
        MoveDrag {
            grab_dx: px.saturating_sub(rect.x),
            grab_dy: py.saturating_sub(rect.y),
            start_rect: rect,
            press: (px, py),
            active: false,
            stuck_x: None,
            stuck_y: None,
            config: config.sanitized(),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
    pub fn start_rect(&self) -> Geo {
        self.start_rect
    }
    /// Cancel returns the original rect (Esc during drag).
    pub fn cancel(&self) -> Geo {
        self.start_rect
    }

    /// Feed a pointer position. `work_areas` are all monitors'
    /// work areas (the one under the pointer drives snap
    /// preview); `neighbours` are other windows' rects.
    pub fn update(&mut self, px: i32, py: i32, work_areas: &[Geo], neighbours: &[Geo]) -> DragStep {
        if !self.active {
            let dx = (px as i64 - self.press.0 as i64).abs();
            let dy = (py as i64 - self.press.1 as i64).abs();
            if dx.max(dy) < self.config.threshold_px as i64 {
                return DragStep {
                    rect: self.start_rect,
                    active: false,
                    guides: Vec::new(),
                    snap_preview: None,
                };
            }
            self.active = true;
        }
        let mut rect = Geo::new(
            px.saturating_sub(self.grab_dx),
            py.saturating_sub(self.grab_dy),
            self.start_rect.w,
            self.start_rect.h,
        );
        let mut guides = Vec::new();
        // Magnetic snapping + resistance per axis.
        rect.x = self.snap_axis(rect.x, rect.w, true, work_areas, neighbours, &mut guides);
        rect.y = self.snap_axis(rect.y, rect.h, false, work_areas, neighbours, &mut guides);
        if self.config.keep_titlebar_visible && !work_areas.is_empty() {
            rect = clamp_titlebar_visible(rect, work_areas, self.config.titlebar_h);
        }
        let preview = work_areas
            .iter()
            .find(|a| a.contains(px, py))
            .and_then(|a| snap_zone_at(px, py, *a, 4));
        DragStep {
            rect,
            active: true,
            guides,
            snap_preview: preview,
        }
    }

    fn snap_axis(
        &mut self,
        pos: i32,
        size: i32,
        x_axis: bool,
        work_areas: &[Geo],
        neighbours: &[Geo],
        guides: &mut Vec<Guide>,
    ) -> i32 {
        let cfg = self.config;
        if cfg.snap_distance == 0 {
            return pos;
        }
        // Candidate stop positions for the window's origin:
        // flush with work-area edges, centred in work area,
        // flush/aligned with neighbours.
        let mut stops: Vec<i32> = Vec::new();
        for a in work_areas {
            let (lo, hi) = if x_axis {
                (a.x, a.right())
            } else {
                (a.y, a.bottom())
            };
            stops.push(lo);
            stops.push(hi.saturating_sub(size));
            if cfg.snap_to_centers {
                stops.push(lo.saturating_add((hi.saturating_sub(lo).saturating_sub(size)) / 2));
            }
        }
        if cfg.snap_to_windows {
            for n in neighbours.iter().take(128) {
                let (lo, hi) = if x_axis {
                    (n.x, n.right())
                } else {
                    (n.y, n.bottom())
                };
                stops.push(lo); // align near edges
                stops.push(hi.saturating_sub(size)); // align far edges
                stops.push(hi.saturating_add(1)); // abut neighbour
                stops.push(lo.saturating_sub(size).saturating_sub(1)); // abut on other side
                if cfg.snap_to_centers {
                    stops.push(lo.saturating_add((hi.saturating_sub(lo).saturating_sub(size)) / 2));
                }
            }
        }
        let stuck = if x_axis { self.stuck_x } else { self.stuck_y };
        // Edge resistance: while stuck, the pointer must push
        // `resistance_px` past the stuck position to break free.
        if let Some(stuck_pos) = stuck {
            if (pos as i64 - stuck_pos as i64).abs() <= cfg.resistance_px as i64 {
                guides.push(if x_axis {
                    Guide::Vertical(stuck_pos)
                } else {
                    Guide::Horizontal(stuck_pos)
                });
                return stuck_pos;
            }
            if x_axis {
                self.stuck_x = None;
            } else {
                self.stuck_y = None;
            }
        }
        // Nearest stop within capture distance wins.
        let mut best: Option<(i64, i32)> = None;
        for stop in stops {
            let d = (pos as i64 - stop as i64).abs();
            if d <= cfg.snap_distance as i64 && best.is_none_or(|(bd, _)| d < bd) {
                best = Some((d, stop));
            }
        }
        match best {
            Some((_, stop)) => {
                if x_axis {
                    self.stuck_x = Some(stop);
                    guides.push(Guide::Vertical(stop));
                } else {
                    self.stuck_y = Some(stop);
                    guides.push(Guide::Horizontal(stop));
                }
                stop
            }
            None => pos,
        }
    }
}

/// An interactive resize drag from one handle.
#[derive(Clone, Debug)]
pub struct ResizeDrag {
    start_rect: Geo,
    handle: ResizeHandle,
    press: (i32, i32),
    active: bool,
    pub constraints: SizeConstraints,
    pub config: DragConfig,
    /// Shift held: lock aspect to the starting rect's ratio
    /// even when the window has no aspect constraint.
    pub lock_aspect: bool,
    /// Alt held: resize symmetrically about the centre.
    pub from_center: bool,
}

impl ResizeDrag {
    pub fn begin(
        rect: Geo,
        handle: ResizeHandle,
        px: i32,
        py: i32,
        constraints: SizeConstraints,
        config: DragConfig,
    ) -> ResizeDrag {
        ResizeDrag {
            start_rect: rect.sanitized(),
            handle,
            press: (px, py),
            active: false,
            constraints: constraints.sanitized(),
            config: config.sanitized(),
            lock_aspect: false,
            from_center: false,
        }
    }
    pub fn is_active(&self) -> bool {
        self.active
    }
    pub fn cancel(&self) -> Geo {
        self.start_rect
    }

    pub fn update(&mut self, px: i32, py: i32, work_areas: &[Geo]) -> DragStep {
        if !self.handle.is_resize() {
            return DragStep {
                rect: self.start_rect,
                active: false,
                guides: Vec::new(),
                snap_preview: None,
            };
        }
        if !self.active {
            let dx = (px as i64 - self.press.0 as i64).abs();
            let dy = (py as i64 - self.press.1 as i64).abs();
            if dx.max(dy) < self.config.threshold_px as i64 {
                return DragStep {
                    rect: self.start_rect,
                    active: false,
                    guides: Vec::new(),
                    snap_preview: None,
                };
            }
            self.active = true;
        }
        let s = self.start_rect;
        let dx = px.saturating_sub(self.press.0);
        let dy = py.saturating_sub(self.press.1);
        let (mut x, mut y, mut w, mut h) = (s.x, s.y, s.w, s.h);
        if self.handle.affects_right() {
            w = s.w.saturating_add(if self.from_center {
                dx.saturating_mul(2)
            } else {
                dx
            });
        }
        if self.handle.affects_left() {
            w = s.w.saturating_sub(if self.from_center {
                dx.saturating_mul(2)
            } else {
                dx
            });
        }
        if self.handle.affects_bottom() {
            h = s.h.saturating_add(if self.from_center {
                dy.saturating_mul(2)
            } else {
                dy
            });
        }
        if self.handle.affects_top() {
            h = s.h.saturating_sub(if self.from_center {
                dy.saturating_mul(2)
            } else {
                dy
            });
        }
        // Aspect: explicit constraint wins; Shift-lock derives
        // one from the starting rect for this drag only.
        let mut constraints = self.constraints;
        if self.lock_aspect && constraints.aspect_milli == 0 && s.h > 0 {
            constraints.aspect_milli = ((s.w as i64 * 1000) / s.h as i64) as u32;
        }
        let (w2, h2) = constraints.apply(w, h);
        // Anchor the edge opposite the handle (or the centre).
        if self.from_center {
            x = s.x + (s.w - w2) / 2;
            y = s.y + (s.h - h2) / 2;
        } else {
            if self.handle.affects_left() {
                x = s.right() - w2;
            }
            if self.handle.affects_top() {
                y = s.bottom() - h2;
            }
        }
        let mut rect = Geo::new(x, y, w2, h2);
        // Magnetic snap of the moving edge to work-area edges.
        let mut guides = Vec::new();
        if self.config.snap_distance > 0 {
            for a in work_areas {
                if self.handle.affects_right()
                    && (rect.right() as i64 - a.right() as i64).abs()
                        <= self.config.snap_distance as i64
                {
                    rect.w = (a.right() - rect.x).max(1);
                    guides.push(Guide::Vertical(a.right()));
                }
                if self.handle.affects_bottom()
                    && (rect.bottom() as i64 - a.bottom() as i64).abs()
                        <= self.config.snap_distance as i64
                {
                    rect.h = (a.bottom() - rect.y).max(1);
                    guides.push(Guide::Horizontal(a.bottom()));
                }
                if self.handle.affects_left()
                    && (rect.x as i64 - a.x as i64).abs() <= self.config.snap_distance as i64
                {
                    let right = rect.right();
                    rect.x = a.x;
                    rect.w = (right - a.x).max(1);
                    guides.push(Guide::Vertical(a.x));
                }
                if self.handle.affects_top()
                    && (rect.y as i64 - a.y as i64).abs() <= self.config.snap_distance as i64
                {
                    let bottom = rect.bottom();
                    rect.y = a.y;
                    rect.h = (bottom - a.y).max(1);
                    guides.push(Guide::Horizontal(a.y));
                }
            }
            // Re-apply constraints after magnetic adjustment so
            // a snap can never violate min/max size; keep the
            // anchored edge fixed.
            let (cw, ch) = self.constraints.apply(rect.w, rect.h);
            if self.handle.affects_left() && !self.from_center {
                rect.x = rect.right() - cw;
            }
            if self.handle.affects_top() && !self.from_center {
                rect.y = rect.bottom() - ch;
            }
            rect.w = cw;
            rect.h = ch;
        }
        DragStep {
            rect,
            active: true,
            guides,
            snap_preview: None,
        }
    }
}

/// Keep at least `min_visible` px of the titlebar strip
/// inside *some* work area (the multi-monitor rule: a window
/// may hang off one monitor, but its titlebar must remain
/// grabbable somewhere). Moves the rect the minimum amount.
pub fn clamp_titlebar_visible(rect: Geo, work_areas: &[Geo], titlebar_h: i32) -> Geo {
    if work_areas.is_empty() {
        return rect;
    }
    let min_visible = 64.min(rect.w.max(1));
    let tb_h = titlebar_h.clamp(8, 128).min(rect.h.max(1));
    // Already grabbable somewhere?
    for a in work_areas {
        let vis_w = rect
            .right()
            .min(a.right())
            .saturating_sub(rect.x.max(a.x))
            .max(0);
        let titlebar = Geo::new(rect.x, rect.y, rect.w, tb_h);
        let vis_h = titlebar
            .bottom()
            .min(a.bottom())
            .saturating_sub(titlebar.y.max(a.y))
            .max(0);
        if vis_w >= min_visible && vis_h >= tb_h.min(16) {
            return rect;
        }
    }
    // Pull into the nearest work area (by centre distance).
    let (cx, cy) = rect.center();
    let nearest = work_areas
        .iter()
        .min_by_key(|a| {
            let (ax, ay) = a.center();
            (cx as i64 - ax as i64).abs() + (cy as i64 - ay as i64).abs()
        })
        .copied()
        .unwrap_or(work_areas[0]);
    // Tiny/hostile work areas can invert the clamp range
    // (area narrower than min_visible): order the bounds
    // and saturate, never panic in i32::clamp.
    let (x_lo, x_hi) = (
        nearest.x.saturating_sub(rect.w).saturating_add(min_visible),
        nearest.right().saturating_sub(min_visible),
    );
    let x = rect.x.clamp(x_lo.min(x_hi), x_lo.max(x_hi));
    let (y_lo, y_hi) = (nearest.y, nearest.bottom().saturating_sub(tb_h));
    let y = rect.y.clamp(y_lo.min(y_hi), y_lo.max(y_hi));
    Geo::new(x, y, rect.w, rect.h)
}

/// Is this rect effectively lost (titlebar not grabbable on
/// any work area)? Drives the "rescue off-screen windows"
/// sweep after a monitor is unplugged.
pub fn is_offscreen(rect: Geo, work_areas: &[Geo], titlebar_h: i32) -> bool {
    // Titlebar grabbability is the criterion: a window hung
    // above the screen with its body visible but titlebar
    // hidden is still lost to the user.
    !work_areas.is_empty() && clamp_titlebar_visible(rect, work_areas, titlebar_h) != rect
}

/// Rescue plan for windows stranded off-screen: each lost
/// window is centred in the primary work area, cascaded so
/// rescued windows do not stack exactly. Returns
/// (window id, new rect) for windows that need moving;
/// windows already visible are omitted.
pub fn rescue_offscreen(
    windows: &[(u64, Geo)],
    work_areas: &[Geo],
    primary: Geo,
    titlebar_h: i32,
) -> Vec<(u64, Geo)> {
    let mut out = Vec::new();
    let mut n = 0usize;
    for (id, rect) in windows {
        if is_offscreen(*rect, work_areas, titlebar_h) {
            let w = rect.w.min(primary.w).max(1);
            let h = rect.h.min(primary.h).max(1);
            let step = 28i32;
            let off = (n as i32 % 8) * step;
            let rescued = Geo::new(
                primary.x + (primary.w - w) / 2 + off,
                primary.y + (primary.h - h) / 2 + off,
                w,
                h,
            )
            .clamped_inside(primary);
            out.push((*id, rescued));
            n += 1;
        }
    }
    out
}

// ---------- keyboard move/resize ----------

/// One keyboard nudge. `big` is the Shift-modified step.
/// Move keeps the titlebar visible; resize honours
/// constraints and anchors the top-left (keyboard resize
/// convention: grow/shrink from the bottom-right).
pub fn keyboard_move(rect: Geo, dx_steps: i32, dy_steps: i32, big: bool, areas: &[Geo]) -> Geo {
    let step = if big { 50 } else { 10 };
    let moved = Geo::new(
        rect.x.saturating_add(dx_steps.saturating_mul(step)),
        rect.y.saturating_add(dy_steps.saturating_mul(step)),
        rect.w,
        rect.h,
    );
    if areas.is_empty() {
        moved
    } else {
        clamp_titlebar_visible(moved, areas, 32)
    }
}

pub fn keyboard_resize(
    rect: Geo,
    dw_steps: i32,
    dh_steps: i32,
    big: bool,
    constraints: &SizeConstraints,
) -> Geo {
    let step = if big { 50 } else { 10 };
    let (w, h) = constraints.apply(
        rect.w.saturating_add(dw_steps.saturating_mul(step)),
        rect.h.saturating_add(dh_steps.saturating_mul(step)),
    );
    Geo::new(rect.x, rect.y, w, h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area() -> Geo {
        Geo::new(0, 0, 1920, 1080)
    }

    #[test]
    fn constraints_min_max_increment_aspect() {
        let c = SizeConstraints {
            min_w: 200,
            min_h: 100,
            max_w: 1000,
            max_h: 0,
            ..Default::default()
        };
        assert_eq!(c.apply(50, 50), (200, 100));
        assert_eq!(c.apply(5000, 500), (1000, 500));
        // Terminal-style increments: base 8, cell 9x18.
        let term = SizeConstraints {
            min_w: 100,
            min_h: 60,
            inc_w: 9,
            inc_h: 18,
            base_w: 8,
            base_h: 4,
            ..Default::default()
        };
        let (w, h) = term.apply(800, 600);
        assert_eq!((w - 8) % 9, 0);
        assert_eq!((h - 4) % 18, 0);
        // 16:9 aspect.
        let video = SizeConstraints {
            aspect_milli: 1778,
            ..Default::default()
        };
        let (w, h) = video.apply(1280, 9999);
        assert_eq!(w, 1280);
        assert!((h - 720).abs() <= 1, "h={h}");
        // Contradictory max < min: min wins.
        let bad = SizeConstraints {
            min_w: 500,
            max_w: 100,
            ..Default::default()
        };
        assert_eq!(bad.apply(300, 300).0, 500);
        assert!(SizeConstraints {
            min_w: 400,
            max_w: 400,
            min_h: 300,
            max_h: 300,
            ..Default::default()
        }
        .is_fixed_size());
    }

    #[test]
    fn hit_test_corners_edges_titlebar_outside() {
        let r = Geo::new(100, 100, 800, 600);
        assert_eq!(hit_test(r, 102, 102, 8, 32), ResizeHandle::NorthWest);
        assert_eq!(hit_test(r, 898, 698, 8, 32), ResizeHandle::SouthEast);
        assert_eq!(hit_test(r, 500, 103, 8, 32), ResizeHandle::North);
        assert_eq!(hit_test(r, 103, 400, 8, 32), ResizeHandle::West);
        assert_eq!(hit_test(r, 500, 120, 8, 32), ResizeHandle::Move);
        assert_eq!(hit_test(r, 500, 400, 8, 32), ResizeHandle::None);
        // Outside grab within border.
        assert_eq!(hit_test(r, 95, 400, 8, 32), ResizeHandle::West);
        assert_eq!(hit_test(r, 50, 400, 8, 32), ResizeHandle::None);
        assert_eq!(ResizeHandle::NorthEast.cursor(), "nesw-resize");
    }

    #[test]
    fn move_drag_threshold_then_follow() {
        let mut drag = MoveDrag::begin(
            Geo::new(100, 100, 800, 600),
            200,
            120,
            DragConfig::default(),
        );
        let step = drag.update(202, 121, &[area()], &[]);
        assert!(!step.active);
        assert_eq!(step.rect, Geo::new(100, 100, 800, 600));
        let step = drag.update(400, 300, &[area()], &[]);
        assert!(step.active);
        assert_eq!((step.rect.x, step.rect.y), (300, 280));
        assert_eq!(drag.cancel(), Geo::new(100, 100, 800, 600));
    }

    #[test]
    fn move_drag_magnetic_snap_and_resistance() {
        let cfg = DragConfig::default();
        let mut drag = MoveDrag::begin(Geo::new(100, 100, 800, 600), 100, 100, cfg);
        // Drag near left edge: captures to x=0 with a guide.
        let step = drag.update(8, 100, &[area()], &[]);
        assert_eq!(step.rect.x, 0);
        assert!(step.guides.contains(&Guide::Vertical(0)));
        // Small push away: resistance keeps it stuck.
        let step = drag.update(15, 100, &[area()], &[]);
        assert_eq!(step.rect.x, 0);
        // Push past resistance: breaks free.
        let step = drag.update(60, 100, &[area()], &[]);
        assert_eq!(step.rect.x, 60);
    }

    #[test]
    fn move_drag_snaps_to_neighbour_and_center() {
        let cfg = DragConfig {
            resistance_px: 0,
            ..Default::default()
        };
        let neighbour = Geo::new(0, 0, 960, 1080);
        let mut drag = MoveDrag::begin(Geo::new(1200, 100, 600, 400), 1200, 100, cfg);
        // Aim just right of the neighbour: abuts at 961.
        let step = drag.update(968, 100, &[area()], &[neighbour]);
        assert_eq!(step.rect.x, 961);
        // Centre snap: (1920-600)/2 = 660.
        let mut drag2 = MoveDrag::begin(Geo::new(100, 100, 600, 400), 100, 100, cfg);
        let step2 = drag2.update(655, 100, &[area()], &[]);
        assert_eq!(step2.rect.x, 660);
    }

    #[test]
    fn move_drag_snap_preview_at_edge() {
        let mut drag = MoveDrag::begin(
            Geo::new(100, 100, 800, 600),
            500,
            120,
            DragConfig::default(),
        );
        let step = drag.update(1, 500, &[area()], &[]);
        assert_eq!(step.snap_preview, Some(SnapZone::LeftHalf));
        let step = drag.update(960, 1, &[area()], &[]);
        assert_eq!(step.snap_preview, Some(SnapZone::Maximize));
    }

    #[test]
    fn titlebar_stays_grabbable() {
        let areas = [area(), Geo::new(1920, 0, 1920, 1080)];
        // Mostly off the left, titlebar still partly visible.
        let r = clamp_titlebar_visible(Geo::new(-700, 100, 800, 600), &areas, 32);
        assert!(r.right() >= 64);
        // Above the top: pulled down to y=0.
        let r2 = clamp_titlebar_visible(Geo::new(100, -500, 800, 600), &areas, 32);
        assert_eq!(r2.y, 0);
        // On the second monitor: untouched.
        let ok = Geo::new(2000, 100, 800, 600);
        assert_eq!(clamp_titlebar_visible(ok, &areas, 32), ok);
    }

    #[test]
    fn resize_anchors_opposite_edge_and_clamps_min() {
        let cfg = DragConfig {
            snap_distance: 0,
            ..Default::default()
        };
        let constraints = SizeConstraints {
            min_w: 200,
            min_h: 150,
            ..Default::default()
        };
        // Drag west edge rightwards past min width.
        let mut drag = ResizeDrag::begin(
            Geo::new(100, 100, 800, 600),
            ResizeHandle::West,
            100,
            400,
            constraints,
            cfg,
        );
        let step = drag.update(850, 400, &[area()]);
        assert_eq!(step.rect.w, 200);
        assert_eq!(step.rect.right(), 900, "east edge anchored");
        // South-east grow.
        let mut drag2 = ResizeDrag::begin(
            Geo::new(100, 100, 800, 600),
            ResizeHandle::SouthEast,
            900,
            700,
            constraints,
            cfg,
        );
        let step2 = drag2.update(1000, 800, &[area()]);
        assert_eq!(step2.rect, Geo::new(100, 100, 900, 700));
    }

    #[test]
    fn resize_aspect_lock_and_from_center() {
        let cfg = DragConfig {
            snap_distance: 0,
            ..Default::default()
        };
        let mut drag = ResizeDrag::begin(
            Geo::new(0, 0, 800, 400),
            ResizeHandle::East,
            800,
            200,
            SizeConstraints::default(),
            cfg,
        );
        drag.lock_aspect = true;
        let step = drag.update(1000, 200, &[area()]);
        assert_eq!(step.rect.w, 1000);
        assert_eq!(step.rect.h, 500);
        let mut drag2 = ResizeDrag::begin(
            Geo::new(100, 100, 800, 600),
            ResizeHandle::East,
            900,
            400,
            SizeConstraints::default(),
            cfg,
        );
        drag2.from_center = true;
        let step2 = drag2.update(950, 400, &[area()]);
        assert_eq!(step2.rect.w, 900);
        assert_eq!(step2.rect.center().0, 500, "centre fixed");
    }

    #[test]
    fn resize_magnetic_to_work_area_edge() {
        let mut drag = ResizeDrag::begin(
            Geo::new(100, 100, 800, 600),
            ResizeHandle::East,
            900,
            400,
            SizeConstraints::default(),
            DragConfig::default(),
        );
        // Right edge at 1912, within 12 of 1920: snaps flush.
        let step = drag.update(1912, 400, &[area()]);
        assert_eq!(step.rect.right(), 1920);
        assert!(step.guides.contains(&Guide::Vertical(1920)));
    }

    #[test]
    fn offscreen_rescue() {
        let areas = [area()];
        let windows = vec![
            (1, Geo::new(100, 100, 800, 600)),
            (2, Geo::new(5000, 100, 800, 600)),
            (3, Geo::new(-3000, -2000, 640, 480)),
        ];
        assert!(!is_offscreen(windows[0].1, &areas, 32));
        assert!(is_offscreen(windows[1].1, &areas, 32));
        let plan = rescue_offscreen(&windows, &areas, area(), 32);
        assert_eq!(plan.len(), 2);
        for (_, r) in &plan {
            assert!(r.x >= 0 && r.right() <= 1920 && r.y >= 0 && r.bottom() <= 1080);
        }
        assert_ne!(plan[0].1, plan[1].1, "cascaded, not stacked");
    }

    #[test]
    fn keyboard_move_resize() {
        let r = Geo::new(100, 100, 800, 600);
        assert_eq!(keyboard_move(r, 1, 0, false, &[area()]).x, 110);
        assert_eq!(keyboard_move(r, 1, 0, true, &[area()]).x, 150);
        // Cannot keyboard-move the titlebar off-screen.
        let far = keyboard_move(r, -100, 0, true, &[area()]);
        assert!(far.right() >= 64);
        let c = SizeConstraints {
            min_w: 200,
            ..Default::default()
        };
        assert_eq!(keyboard_resize(r, -100, 0, true, &c).w, 200);
        assert_eq!(
            keyboard_resize(r, 1, 1, false, &c),
            Geo::new(100, 100, 810, 610)
        );
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn clamp_titlebar_tiny_work_area_never_panics() {
        let out = clamp_titlebar_visible(Geo::new(500, 500, 64, 32), &[Geo::new(0, 0, 10, 10)], 32);
        assert_eq!((out.w, out.h), (64, 32));
        let out = clamp_titlebar_visible(
            Geo::new(i32::MAX - 10, i32::MIN + 10, 800, 600),
            &[Geo::new(0, 0, 1920, 1080)],
            32,
        );
        assert!(out.x < 1920 && out.y < 1080);
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_clamp_titlebar_opposite_extremes_no_overflow() {
        let out = clamp_titlebar_visible(
            Geo::new(0, 0, 800, 600),
            &[Geo::new(i32::MIN, 0, 0, 1080)],
            32,
        );
        let _ = out;
    }
    #[test]
    fn proof7_titlebar_hidden_body_visible_is_offscreen() {
        assert!(is_offscreen(
            Geo::new(100, -100, 800, 600),
            &[Geo::new(0, 0, 1920, 1080)],
            32
        ));
        assert!(!is_offscreen(
            Geo::new(100, 100, 800, 600),
            &[Geo::new(0, 0, 1920, 1080)],
            32
        ));
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_aspect_height_saturates_not_wraps() {
        let c = SizeConstraints {
            aspect_milli: 100,
            ..Default::default()
        };
        let (_, h) = c.apply(2_000_000_000, 10);
        assert!(h > 1_000_000, "aspect height wrapped to {h}");
        let (_, h2) = c.apply(500_000_000, 10);
        assert_eq!(h2, i32::MAX);
    }
}
