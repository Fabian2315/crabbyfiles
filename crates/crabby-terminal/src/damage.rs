//! Render-damage planning: dirty-region coalescing and scroll
//! optimisation (Leap-12).
//!
//! The grid knows which cells changed; the renderer needs to
//! know what to repaint. Repainting the whole window every
//! frame is the simple answer and the expensive one (a 4K
//! terminal at 60fps), while repainting every changed cell as
//! its own rect drowns the compositor in draw calls. Every
//! mature terminal has this layer — Alacritty's damage tracker,
//! kitty's `screen_dirty`, WezTerm's `CellDamage` — and
//! CrabbyFiles did not: `main.rs` has a single `dirty: bool`.
//!
//! [`DamageTracker`] is the pure model underneath:
//!
//! - **Span damage**: mark cells/rows/rects dirty; the planner
//!   coalesces per-row spans (merging spans separated by a small
//!   gap when repainting the gap is cheaper than another rect),
//!   merges vertically-aligned spans into rects, and caps the
//!   rect count — past the cap it merges the cheapest pair
//!   repeatedly, and past a coverage threshold it honestly
//!   reports [`FramePlan::Full`] instead of pretending 400 rects
//!   are a saving.
//! - **Scroll optimisation**: when output scrolls a region by N
//!   lines, most of the region is *moved*, not changed. The
//!   tracker records scrolls and the plan carries a
//!   [`ScrollOp`] (copy rect + repaint only the exposed strip)
//!   when that is cheaper than repainting the region — the
//!   single biggest saving for `cat`/build-log output.
//! - **Cursor damage**: cursor movement dirties exactly the old
//!   and new cursor cells (plus a blink toggle), not the row.
//! - **Resize / alt-screen / theme change** invalidate
//!   everything, explicitly.
//!
//! All geometry is checked/saturating: hostile or buggy callers
//! marking rects outside the grid, zero-size grids, and
//! `usize::MAX` coordinates clamp instead of panicking. Costs
//! are in cells; the model is renderer-agnostic.

/// Largest grid dimension tracked (cells).
pub const MAX_GRID_CELLS: usize = 4096;
/// Most rects a frame plan will carry before merging harder.
pub const DEFAULT_MAX_RECTS: usize = 64;
/// Coverage (permille of grid) past which a full repaint is
/// reported instead of rects.
pub const DEFAULT_FULL_THRESHOLD_PERMILLE: u32 = 600;
/// Gap (cells) across which two spans on a row still merge:
/// repainting ≤8 clean cells beats a second draw call.
pub const DEFAULT_GAP_MERGE: usize = 8;
/// Hard ceiling on coalesced rects: past this many disjoint
/// rects a frame is reported [`FramePlan::Full`] instead of
/// merging. Without it, a maximal grid scattered with dirty
/// cells coalesces to ~500k rects and any pairwise merging is
/// cubic — a hang, not a plan. 8k rects is already far past
/// the point where rects beat one full repaint.
pub const MAX_PLAN_RECTS: usize = 8192;
/// Most dirty cells [`estimate_plan`] will scatter through a
/// tracker; past this the estimate is `full` directly (that
/// many scattered cells coalesce past [`MAX_PLAN_RECTS`] or
/// the coverage threshold on any grid that can hold them,
/// and simulating them cell-by-cell is the expensive part).
pub const MAX_ESTIMATE_CELLS: usize = 262_144;

/// An axis-aligned cell rectangle, half-open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct DamageRect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl DamageRect {
    pub fn new(x: usize, y: usize, w: usize, h: usize) -> Self {
        DamageRect { x, y, w, h }
    }
    pub fn area(&self) -> u64 {
        (self.w as u64).saturating_mul(self.h as u64)
    }
    pub fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }
    pub fn right(&self) -> usize {
        self.x.saturating_add(self.w)
    }
    pub fn bottom(&self) -> usize {
        self.y.saturating_add(self.h)
    }
    /// Smallest rect containing both.
    pub fn union(&self, other: DamageRect) -> DamageRect {
        // Empty rects are the identity, wherever their
        // origin sits; otherwise a distant empty rect
        // inflates the repaint region.
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return *self;
        }
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        DamageRect {
            x,
            y,
            w: self.right().max(other.right()).saturating_sub(x),
            h: self.bottom().max(other.bottom()).saturating_sub(y),
        }
    }
    fn clamped(&self, cols: usize, rows: usize) -> Option<DamageRect> {
        if self.x >= cols || self.y >= rows || self.is_empty() {
            return None;
        }
        Some(DamageRect {
            x: self.x,
            y: self.y,
            w: self.w.min(cols - self.x),
            h: self.h.min(rows - self.y),
        })
    }
}

/// A region scroll the renderer can do as a copy: move
/// `region` content by `dy` lines (negative = up), then
/// repaint only `exposed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrollOp {
    pub region: DamageRect,
    pub dy: i32,
    pub exposed: DamageRect,
}

impl ScrollOp {
    /// Cells saved versus repainting the whole region.
    /// A forged op whose `exposed` is not exactly the
    /// strip `region` + `dy` implies (disjoint, wrong
    /// side, dy 0, |dy| past the region, region past the
    /// grid cap) saves nothing: the metric must not
    /// claim a near-total saving for a copy that cannot
    /// happen (proof15).
    pub fn saving(&self) -> u64 {
        let region = self.region;
        if region.is_empty()
            || region.x > MAX_GRID_CELLS
            || region.y > MAX_GRID_CELLS
            || region.w > MAX_GRID_CELLS
            || region.h > MAX_GRID_CELLS
            // x/w (and y/h) each in range is not enough:
            // the region must fit a possible grid whole
            // (proof22).
            || region.x.saturating_add(region.w) > MAX_GRID_CELLS
            || region.y.saturating_add(region.h) > MAX_GRID_CELLS
            || self.dy == 0
            || self.dy.unsigned_abs() as usize >= region.h
        {
            return 0;
        }
        let n = self.dy.unsigned_abs() as usize;
        let expected = if self.dy < 0 {
            DamageRect::new(region.x, region.bottom() - n, region.w, n)
        } else {
            DamageRect::new(region.x, region.y, region.w, n)
        };
        if self.exposed != expected {
            return 0;
        }
        region.area().saturating_sub(self.exposed.area())
    }
}

/// What the renderer should do for one frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FramePlan {
    /// Nothing changed.
    Clean,
    /// Repaint these rects (sorted by y, then x).
    Rects(Vec<DamageRect>),
    /// Scroll-copy, then repaint these rects (includes the
    /// exposed strip and any other damage).
    ScrollThenRects {
        scroll: ScrollOp,
        rects: Vec<DamageRect>,
    },
    /// Repaint everything; rects would not save enough.
    Full,
}

impl FramePlan {
    /// Cells the plan repaints (grid area for `Full`).
    pub fn repaint_cells(&self, cols: usize, rows: usize) -> u64 {
        match self {
            FramePlan::Clean => 0,
            // Clip each rect to the grid and cap the total
            // at the grid area: forged/overlapping rects
            // cannot repaint more cells than exist
            // (proof15).
            FramePlan::Rects(rects) | FramePlan::ScrollThenRects { rects, .. } => {
                rects.iter().fold(0u64, |acc, r| {
                    let clipped = r.clamped(cols, rows).map(|c| c.area()).unwrap_or(0);
                    acc.saturating_add(clipped)
                        .min((cols as u64).saturating_mul(rows as u64))
                })
            }
            FramePlan::Full => (cols as u64).saturating_mul(rows as u64),
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            FramePlan::Clean => "clean",
            FramePlan::Rects(_) => "rects",
            FramePlan::ScrollThenRects { .. } => "scroll+rects",
            FramePlan::Full => "full",
        }
    }
}

/// Planner tuning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DamageConfig {
    pub max_rects: usize,
    pub full_threshold_permille: u32,
    pub gap_merge: usize,
}

impl Default for DamageConfig {
    fn default() -> Self {
        DamageConfig {
            max_rects: DEFAULT_MAX_RECTS,
            full_threshold_permille: DEFAULT_FULL_THRESHOLD_PERMILLE,
            gap_merge: DEFAULT_GAP_MERGE,
        }
    }
}

/// Per-grid damage accumulator. Feed it changes during a frame,
/// take a [`FramePlan`] at frame end (which clears it).
pub struct DamageTracker {
    cols: usize,
    rows: usize,
    config: DamageConfig,
    /// Per-row dirty spans (start, end), unsorted until plan.
    spans: Vec<Vec<(usize, usize)>>,
    full: bool,
    scroll: Option<ScrollOp>,
    cursor: Option<(usize, usize)>,
    pub frames_planned: u64,
    pub full_frames: u64,
    pub scroll_frames: u64,
    pub cells_saved_by_scroll: u64,
}

impl DamageTracker {
    pub fn new(cols: usize, rows: usize) -> Self {
        Self::with_config(cols, rows, DamageConfig::default())
    }

    pub fn with_config(cols: usize, rows: usize, config: DamageConfig) -> Self {
        let cols = cols.min(MAX_GRID_CELLS);
        let rows = rows.min(MAX_GRID_CELLS);
        DamageTracker {
            cols,
            rows,
            config: DamageConfig {
                max_rects: config.max_rects.clamp(1, 4096),
                full_threshold_permille: config.full_threshold_permille.min(1000),
                gap_merge: config.gap_merge.min(1024),
            },
            spans: vec![Vec::new(); rows],
            full: true, // first frame paints everything
            scroll: None,
            cursor: None,
            frames_planned: 0,
            full_frames: 0,
            scroll_frames: 0,
            cells_saved_by_scroll: 0,
        }
    }

    /// Total recorded damage spans awaiting the next frame
    /// (host memory gauge; bounded per row by the tracker).
    pub fn pending_spans(&self) -> usize {
        self.spans.iter().map(Vec::len).sum()
    }

    pub fn cols(&self) -> usize {
        self.cols
    }
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Resize invalidates everything (cell positions all move).
    pub fn resize(&mut self, cols: usize, rows: usize) {
        self.cols = cols.min(MAX_GRID_CELLS);
        self.rows = rows.min(MAX_GRID_CELLS);
        self.spans = vec![Vec::new(); self.rows];
        self.full = true;
        self.scroll = None;
        self.cursor = None;
    }

    /// Theme/font/alt-screen switch: full repaint.
    pub fn invalidate_all(&mut self) {
        self.full = true;
        self.scroll = None;
    }

    pub fn mark_cell(&mut self, x: usize, y: usize) {
        self.mark_rect(DamageRect::new(x, y, 1, 1));
    }

    pub fn mark_row(&mut self, y: usize) {
        self.mark_rect(DamageRect::new(0, y, self.cols, 1));
    }

    pub fn mark_rect(&mut self, rect: DamageRect) {
        if self.full {
            return;
        }
        if let Some(rect) = rect.clamped(self.cols, self.rows) {
            for row in rect.y..rect.bottom() {
                if let Some(spans) = self.spans.get_mut(row) {
                    // Bound span growth: a row already fully
                    // covered needs no more spans.
                    if spans.len() < 256 {
                        spans.push((rect.x, rect.right()));
                    } else {
                        // Collapse, don't keep 256 spans plus a
                        // full-row span for scrolls to split.
                        spans.clear();
                        spans.push((0, self.cols));
                    }
                }
            }
        }
    }

    /// Cursor moved (or blinked): dirty old + new cells only.
    pub fn mark_cursor(&mut self, x: usize, y: usize) {
        if let Some((ox, oy)) = self.cursor {
            self.mark_cell(ox, oy);
        }
        self.mark_cell(x, y);
        self.cursor = Some((
            x.min(self.cols.saturating_sub(1)),
            y.min(self.rows.saturating_sub(1)),
        ));
    }

    /// Record a region scroll. `dy < 0` scrolls content up
    /// (new lines at the bottom — the output case); `dy > 0`
    /// scrolls down. Repeated scrolls of the same region in
    /// one frame accumulate (multi-line output is the common
    /// case; proof round 4: they used to plan as one scroll,
    /// leaving a stale row). A scroll of a *different* region
    /// degrades to marking the union dirty (still correct,
    /// just repainted). Damage already marked *inside* the
    /// region is moved with the content where it stays in
    /// bounds.
    pub fn mark_scroll(&mut self, region: DamageRect, dy: i32) {
        if self.full || dy == 0 {
            return;
        }
        let Some(region) = region.clamped(self.cols, self.rows) else {
            return;
        };
        if dy.unsigned_abs() as usize >= region.h {
            // Everything is new; no copy saving exists.
            self.mark_rect(region);
            return;
        }
        let exposed = if dy < 0 {
            let n = dy.unsigned_abs() as usize;
            DamageRect::new(region.x, region.bottom() - n, region.w, n)
        } else {
            DamageRect::new(region.x, region.y, region.w, dy as usize)
        };
        let op = ScrollOp {
            region,
            dy,
            exposed,
        };
        match self.scroll {
            None => {
                self.shift_spans(region, dy);
                self.scroll = Some(op);
                self.mark_rect(exposed);
            }
            Some(existing) if existing.region == region => {
                // Same region again: accumulate. The exposed
                // strip grows with the total displacement;
                // spans shift once more with the content.
                let total = existing.dy.saturating_add(dy);
                if total == 0 {
                    // Scrolled there and back: no copy, but
                    // the strips exposed on the way are dirty.
                    self.scroll = None;
                    self.shift_spans(region, dy);
                    self.mark_rect(exposed);
                    self.mark_rect(existing.exposed);
                } else if total.unsigned_abs() as usize >= region.h {
                    self.scroll = None;
                    self.mark_rect(region);
                } else {
                    self.shift_spans(region, dy);
                    let n = total.unsigned_abs() as usize;
                    let exposed_total = if total < 0 {
                        DamageRect::new(region.x, region.bottom() - n, region.w, n)
                    } else {
                        DamageRect::new(region.x, region.y, region.w, n)
                    };
                    self.scroll = Some(ScrollOp {
                        region,
                        dy: total,
                        exposed: exposed_total,
                    });
                    self.mark_rect(exposed_total);
                }
            }
            Some(existing) => {
                // Conflicting scrolls: repaint the union.
                let union = existing.region.union(region);
                self.scroll = None;
                self.mark_rect(union);
            }
        }
    }

    /// Move recorded spans inside `region` by `dy`, dropping
    /// those that scroll out.
    fn shift_spans(&mut self, region: DamageRect, dy: i32) {
        let mut moved: Vec<(usize, usize, usize)> = Vec::new(); // (row, x0, x1)
        for row in region.y..region.bottom() {
            if let Some(spans) = self.spans.get_mut(row) {
                let mut kept: Vec<(usize, usize)> = Vec::new();
                for (x0, x1) in spans.drain(..) {
                    // Only spans intersecting the region move;
                    // the x-range is clamped to the region.
                    let ix0 = x0.max(region.x);
                    let ix1 = x1.min(region.right());
                    if ix0 >= ix1 {
                        kept.push((x0, x1));
                        continue;
                    }
                    let new_row = row as i64 + i64::from(dy);
                    if new_row >= region.y as i64 && new_row < region.bottom() as i64 {
                        moved.push((new_row as usize, ix0, ix1));
                    }
                    // Parts outside the region stay dirty —
                    // both sides (proof round 4: a span
                    // straddling the whole region kept only
                    // its left part).
                    if x0 < region.x {
                        kept.push((x0, region.x));
                    }
                    if x1 > region.right() {
                        kept.push((region.right(), x1));
                    }
                }
                *spans = kept;
            }
        }
        for (row, x0, x1) in moved {
            if let Some(spans) = self.spans.get_mut(row) {
                spans.push((x0, x1));
            }
        }
        // Scroll-splitting must obey the same per-row cap as
        // mark_rect: alternating mark/scroll otherwise grew
        // spans without bound within one frame (proof 12).
        for spans in &mut self.spans {
            if spans.len() > 256 {
                spans.clear();
                spans.push((0, self.cols));
            }
        }
    }

    /// Coalesce accumulated damage into a frame plan and clear.
    pub fn plan_frame(&mut self) -> FramePlan {
        self.frames_planned = self.frames_planned.saturating_add(1);
        if self.full || self.cols == 0 || self.rows == 0 {
            self.full = false;
            self.scroll = None;
            for spans in &mut self.spans {
                spans.clear();
            }
            if self.cols == 0 || self.rows == 0 {
                return FramePlan::Clean;
            }
            self.full_frames = self.full_frames.saturating_add(1);
            return FramePlan::Full;
        }
        let mut rects = self.coalesce();
        let scroll = self.scroll.take();
        for spans in &mut self.spans {
            spans.clear();
        }
        if rects.is_empty() && scroll.is_none() {
            return FramePlan::Clean;
        }
        // Rect-count ceiling: past this, merging is both
        // pointless (a full repaint is cheaper than thousands
        // of draw calls) and — done pairwise — cubic. Report
        // Full before any merging work happens.
        if rects.len() > MAX_PLAN_RECTS {
            self.full_frames = self.full_frames.saturating_add(1);
            return FramePlan::Full;
        }
        // Coverage test: rects covering most of the grid are a
        // full repaint wearing a costume.
        let grid_area = (self.cols as u64).saturating_mul(self.rows as u64);
        let covered: u64 = rects.iter().map(|r| r.area()).sum();
        if grid_area > 0
            && covered.saturating_mul(1000)
                >= grid_area.saturating_mul(u64::from(self.config.full_threshold_permille))
        {
            self.full_frames = self.full_frames.saturating_add(1);
            return FramePlan::Full;
        }
        rects = cap_rects(rects, self.config.max_rects);
        // Cap-merging can union distant cells into a
        // grid-sized rect (proof23): re-check coverage on
        // the merged rects, or a full repaint reports as
        // rects (and scroll saving is credited for cells
        // the rects repaint anyway).
        let covered: u64 = rects.iter().map(|r| r.area()).sum();
        if grid_area > 0
            && covered.saturating_mul(1000)
                >= grid_area.saturating_mul(u64::from(self.config.full_threshold_permille))
        {
            self.full_frames = self.full_frames.saturating_add(1);
            return FramePlan::Full;
        }
        match scroll {
            Some(op) if op.saving() > 0 => {
                self.scroll_frames = self.scroll_frames.saturating_add(1);
                self.cells_saved_by_scroll = self.cells_saved_by_scroll.saturating_add(op.saving());
                FramePlan::ScrollThenRects { scroll: op, rects }
            }
            _ => FramePlan::Rects(rects),
        }
    }

    /// Per-row span merge (with gap tolerance), then vertical
    /// merge of identical x-ranges on consecutive rows.
    fn coalesce(&self) -> Vec<DamageRect> {
        let mut rects: Vec<DamageRect> = Vec::new();
        // Rects ending on the previous row, keyed by x-range:
        // only those can extend vertically. (Scanning every
        // rect so far per span is O(R^2) — ~500k rects on a
        // maximal scattered grid made that a hang too.)
        // Sorted by x-range (merged spans come out sorted), so
        // lookup is a binary search, no hashing per span.
        let mut prev_row: Vec<((usize, usize), usize)> = Vec::new();
        for (y, spans) in self.spans.iter().enumerate() {
            if spans.is_empty() {
                prev_row.clear();
                continue;
            }
            let mut sorted = spans.clone();
            sorted.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for (x0, x1) in sorted {
                match merged.last_mut() {
                    Some(last) if x0 <= last.1.saturating_add(self.config.gap_merge) => {
                        last.1 = last.1.max(x1);
                    }
                    _ => merged.push((x0, x1)),
                }
            }
            let mut this_row: Vec<((usize, usize), usize)> = Vec::with_capacity(merged.len());
            for (x0, x1) in merged {
                // Extend a rect from the row above with the
                // same x-range.
                let found = prev_row
                    .binary_search_by_key(&(x0, x1), |(range, _)| *range)
                    .ok()
                    .map(|pos| prev_row[pos].1)
                    .filter(|&index| rects[index].bottom() == y);
                let index = match found {
                    Some(index) => {
                        rects[index].h += 1;
                        index
                    }
                    None => {
                        rects.push(DamageRect::new(x0, y, x1 - x0, 1));
                        rects.len() - 1
                    }
                };
                this_row.push(((x0, x1), index));
            }
            prev_row = this_row;
        }
        rects.sort_by_key(|r| (r.y, r.x));
        rects
    }
}

/// Merge pairs until within budget. Cheapest-pair merging
/// (least extra area) is O(R^2) per merge, O(R^3) overall, so
/// it only runs once the count is small; above that, sorted
/// adjacent pairs merge in halving passes (O(R log R) total).
/// Callers additionally ceiling the input (see
/// [`MAX_PLAN_RECTS`]), so this never sees a maximal grid's
/// worth of rects from `plan_frame`.
fn cap_rects(mut rects: Vec<DamageRect>, max: usize) -> Vec<DamageRect> {
    while rects.len() > max && rects.len() > 1 {
        if rects.len() > 256.max(max) {
            rects.sort_by_key(|r| (r.y, r.x));
            let mut merged = Vec::with_capacity(rects.len().div_ceil(2));
            let mut chunks = rects.chunks_exact(2);
            for pair in &mut chunks {
                merged.push(pair[0].union(pair[1]));
            }
            if let Some(&last) = chunks.remainder().first() {
                merged.push(last);
            }
            rects = merged;
            continue;
        }
        let mut best: Option<(u64, usize, usize)> = None;
        for i in 0..rects.len() {
            for j in i + 1..rects.len() {
                let extra = rects[i]
                    .union(rects[j])
                    .area()
                    .saturating_sub(rects[i].area() + rects[j].area());
                if best.is_none_or(|(b, _, _)| extra < b) {
                    best = Some((extra, i, j));
                }
            }
        }
        let Some((_, i, j)) = best else { break };
        let merged = rects[i].union(rects[j]);
        rects.remove(j);
        rects[i] = merged;
    }
    rects.sort_by_key(|r| (r.y, r.x));
    rects
}

/// Estimate a frame plan for `dirty_cells` scattered over a
/// `cols`×`rows` grid without a tracker — the agent/planner
/// surface. Deterministic scatter (golden-ratio hashing) so the
/// estimate is stable; returns (plan name, repaint cells,
/// rect count).
pub fn estimate_plan(cols: usize, rows: usize, dirty_cells: usize) -> (String, u64, usize) {
    let cols = cols.min(MAX_GRID_CELLS);
    let rows = rows.min(MAX_GRID_CELLS);
    let mut tracker = DamageTracker::new(cols, rows);
    let _ = tracker.plan_frame(); // consume initial full
    let total = cols.saturating_mul(rows);
    let n = dirty_cells.min(total);
    if n > MAX_ESTIMATE_CELLS {
        // See MAX_ESTIMATE_CELLS: simulating the scatter is
        // the hang; the plan at this density is Full.
        return ("full".to_string(), total as u64, 0);
    }
    for i in 0..n {
        // Deterministic pseudo-scatter.
        let hash = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        let index = if total == 0 {
            0
        } else {
            (hash as usize) % total
        };
        if cols > 0 {
            tracker.mark_cell(index % cols, index / cols);
        }
    }
    let plan = tracker.plan_frame();
    let rect_count = match &plan {
        FramePlan::Rects(r) | FramePlan::ScrollThenRects { rects: r, .. } => r.len(),
        _ => 0,
    };
    (
        plan.name().to_string(),
        plan.repaint_cells(cols, rows),
        rect_count,
    )
}

/// Counts-only summary of tracker lifetime stats.
pub fn summary(tracker: &DamageTracker) -> String {
    format!(
        "damage: {}x{} grid, {} frame(s) planned, {} full, {} scroll-optimised, \
         {} cell(s) saved by scroll copies",
        tracker.cols(),
        tracker.rows(),
        tracker.frames_planned,
        tracker.full_frames,
        tracker.scroll_frames,
        tracker.cells_saved_by_scroll,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracker() -> DamageTracker {
        let mut t = DamageTracker::new(80, 24);
        assert_eq!(t.plan_frame(), FramePlan::Full); // first frame
        t
    }

    #[test]
    fn clean_and_single_cell() {
        let mut t = tracker();
        assert_eq!(t.plan_frame(), FramePlan::Clean);
        t.mark_cell(5, 3);
        assert_eq!(
            t.plan_frame(),
            FramePlan::Rects(vec![DamageRect::new(5, 3, 1, 1)])
        );
    }

    #[test]
    fn spans_merge_across_small_gaps_and_vertically() {
        let mut t = tracker();
        t.mark_rect(DamageRect::new(0, 0, 10, 1));
        t.mark_rect(DamageRect::new(15, 0, 10, 1)); // gap 5 ≤ 8
        t.mark_rect(DamageRect::new(0, 1, 25, 1));
        t.mark_rect(DamageRect::new(0, 2, 25, 1));
        match t.plan_frame() {
            FramePlan::Rects(rects) => {
                assert_eq!(rects, vec![DamageRect::new(0, 0, 25, 3)]);
            }
            other => panic!("{other:?}"),
        }
        // A wide gap stays two rects.
        let mut t = tracker();
        t.mark_cell(0, 0);
        t.mark_cell(79, 0);
        match t.plan_frame() {
            FramePlan::Rects(rects) => assert_eq!(rects.len(), 2),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn scroll_up_repaints_only_exposed_strip() {
        let mut t = tracker();
        t.mark_scroll(DamageRect::new(0, 0, 80, 24), -3);
        match t.plan_frame() {
            FramePlan::ScrollThenRects { scroll, rects } => {
                assert_eq!(scroll.dy, -3);
                assert_eq!(scroll.exposed, DamageRect::new(0, 21, 80, 3));
                assert_eq!(rects, vec![DamageRect::new(0, 21, 80, 3)]);
                assert_eq!(scroll.saving(), 80 * 21);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(t.scroll_frames, 1);
    }

    #[test]
    fn damage_inside_scroll_moves_with_content() {
        let mut t = tracker();
        t.mark_cell(10, 10);
        t.mark_scroll(DamageRect::new(0, 0, 80, 24), -2);
        match t.plan_frame() {
            FramePlan::ScrollThenRects { rects, .. } => {
                assert!(rects.contains(&DamageRect::new(10, 8, 1, 1)), "{rects:?}");
                assert!(rects.contains(&DamageRect::new(0, 22, 80, 2)), "{rects:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn conflicting_scrolls_degrade_to_repaint() {
        let mut t = tracker();
        t.mark_scroll(DamageRect::new(0, 0, 80, 12), -1);
        t.mark_scroll(DamageRect::new(0, 12, 80, 12), -1);
        // Union is the whole grid → full repaint, still correct.
        assert_eq!(t.plan_frame(), FramePlan::Full);
    }

    #[test]
    fn coverage_threshold_reports_full() {
        let mut t = tracker();
        for y in 0..20 {
            t.mark_row(y);
        }
        assert_eq!(t.plan_frame(), FramePlan::Full);
    }

    #[test]
    fn rect_cap_merges_cheapest() {
        let mut t = DamageTracker::with_config(
            200,
            50,
            DamageConfig {
                max_rects: 4,
                ..Default::default()
            },
        );
        let _ = t.plan_frame();
        for i in 0..20 {
            t.mark_cell(i * 10, i * 2);
        }
        match t.plan_frame() {
            FramePlan::Rects(rects) => assert!(rects.len() <= 4),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cursor_damage_is_two_cells() {
        let mut t = tracker();
        t.mark_cursor(5, 5);
        let _ = t.plan_frame();
        t.mark_cursor(6, 5);
        match t.plan_frame() {
            FramePlan::Rects(rects) => {
                // Adjacent cells merge into one 2-wide rect.
                assert_eq!(rects, vec![DamageRect::new(5, 5, 2, 1)]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn hostile_geometry_clamps() {
        let mut t = tracker();
        t.mark_rect(DamageRect::new(
            usize::MAX,
            usize::MAX,
            usize::MAX,
            usize::MAX,
        ));
        t.mark_cell(10_000, 10_000);
        t.mark_scroll(DamageRect::new(0, 0, 80, 24), i32::MIN);
        t.mark_cursor(usize::MAX, usize::MAX);
        let _ = t.plan_frame(); // must not panic
        let mut empty = DamageTracker::new(0, 0);
        assert_eq!(empty.plan_frame(), FramePlan::Clean);
        empty.mark_cell(0, 0);
        assert_eq!(empty.plan_frame(), FramePlan::Clean);
    }

    #[test]
    fn scattered_maximal_grid_falls_back_to_full_fast() {
        // Regression (Glint review): estimate_damage(4096,
        // 4096, 524288) coalesced to ~524k rects and pairwise
        // cap merging was cubic. Both entry points must now
        // report Full without the merging work.
        assert_eq!(estimate_plan(4096, 4096, 524_288).0, "full");
        let mut t = DamageTracker::new(4096, 4096);
        let _ = t.plan_frame();
        // 128 isolated cells per row (gap 31 > gap_merge),
        // x offset alternating by row so nothing merges
        // vertically: ~524k disjoint rects if uncapped.
        for y in 0..4096 {
            let offset = (y % 2) * 16;
            for i in 0..128 {
                t.mark_cell(i * 32 + offset, y);
            }
        }
        assert_eq!(t.plan_frame(), FramePlan::Full);
    }

    #[test]
    fn cap_rects_bounds_large_inputs() {
        // Direct cap check: 20k rects down to budget via the
        // halving passes, no cubic cheapest-pair scan.
        let rects: Vec<DamageRect> = (0..20_000)
            .map(|i| DamageRect::new((i % 200) * 10, (i / 200) * 10, 1, 1))
            .collect();
        assert!(cap_rects(rects, 64).len() <= 64);
    }

    #[test]
    fn estimate_is_deterministic() {
        let a = estimate_plan(80, 24, 10);
        let b = estimate_plan(80, 24, 10);
        assert_eq!(a, b);
        assert_eq!(estimate_plan(80, 24, 0).0, "clean");
        assert_eq!(estimate_plan(80, 24, 80 * 24).0, "full");
    }
}
