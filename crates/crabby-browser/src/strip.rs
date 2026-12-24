//! Browser Leap-16: tab-strip layout, drag-to-group, and RTL
//! mirroring -- the pure model behind the shell strip.
//!
//! Three owed surfaces from GAPS.md close here as one bundle:
//!
//! - **Narrow windows**: [`plan_strip`] shrinks tabs and group
//!   chips in stages (full -> compact chips -> compact tabs ->
//!   count-only chips -> icon-only tabs) so the strip, the
//!   new-tab button, and (when it fits) the caption always fit
//!   the window instead of pushing controls off-window. The
//!   caption is the first thing dropped, never a tab.
//! - **Drag-to-group**: [`TabDrag`] is the pointer state
//!   machine (press, threshold, hover target, drop/cancel).
//!   Dropping on a group chip -- or the middle of a grouped
//!   tab -- joins that group; dropping on a tab edge reorders;
//!   dropping on the new-tab button moves the tab to the end
//!   and out of its group. Pinned tabs never drag and never
//!   accept a drop in front of them. [`apply_drop`] performs
//!   the outcome on a [`Session`]; dragging a grouped tab out
//!   of its group's range ungroups it, dragging inside the
//!   range keeps membership. [`move_tab_keyboard`] is the
//!   non-pointer equivalent (Ctrl+Shift+Left/Right in the
//!   shell) with the same pinned/group rules.
//! - **Multi-select, whole-group drag, tear-off (Leap-17)**:
//!   [`TabSelection`] (Ctrl/Cmd toggle, Shift range over the
//!   visible strip, pinned tabs excluded), dragging the whole
//!   selection as one block, dragging a whole group by its
//!   chip (reorders the block, never nests into another
//!   group), and dragging below the strip to tear tabs off
//!   into a new window ([`TearOffPlan`]: bounded escaped
//!   handoff format, spawn-then-remove in the shell so a
//!   failed spawn changes nothing).
//! - **RTL chrome**: [`mirror_x`] / [`StripRect::mirrored`]
//!   map logical (leading-edge) geometry to physical pixels.
//!   The shell lays the tab strip, toolbar, bookmarks bar,
//!   menu, omnibox and status bar out logically and mirrors
//!   them for RTL locales, so Arabic chrome reads
//!   right-to-left instead of only reversing Tab order.
//!   Page content is never mirrored.
//!
//! No rendering or platform types here: geometry is plain
//! `f32` rects the shell converts, so every rule is unit
//! tested offline.

use crate::session::{GroupColor, NavEntry, Session};
use crate::url::InternalPage;

/// Pointer travel (px) before a tab press becomes a drag, so
/// a plain click still just activates the tab.
pub const DRAG_THRESHOLD_PX: f32 = 6.0;
/// Widest a tab grows when the strip has room to spare.
pub const TAB_MAX_W: f32 = 228.0;
/// Narrowest tab before the planner starts squeezing harder
/// (icon-only tabs can go below this only under overflow).
pub const TAB_MIN_W: f32 = 56.0;
/// Pinned tabs are icon-only squares.
pub const PINNED_W: f32 = 46.0;
/// Widest group chip (label truncated inside it).
pub const CHIP_MAX_W: f32 = 196.0;
/// Count-only chip: member count plus the edit zone.
pub const CHIP_COUNT_W: f32 = 64.0;
/// Gap between strip cells.
pub const CELL_GAP: f32 = 6.0;
/// Leading reserve for the crab mark.
pub const LEADING_W: f32 = 52.0;
/// Reserve for the new-tab button plus its gap.
pub const NEW_TAB_W: f32 = 42.0;
/// Reserve for the "Crabby Browser - N tabs" caption when shown.
pub const CAPTION_W: f32 = 248.0;
/// Pointer travel below the strip's bottom edge (or above
/// the window top) that turns a drag into a tear-off: release
/// there and the payload opens in a new window instead of
/// reordering. Deliberately past the toolbar, so ordinary
/// drags that dip into the chrome still reorder.
pub const TEAR_OFF_DY: f32 = 72.0;
/// Bounds for the tear-off handoff file: a hostile or corrupt
/// file can never allocate unbounded tabs/strings in the
/// receiving window.
pub const MAX_TEAROFF_BYTES: usize = 256 * 1024;
pub const MAX_TEAROFF_TABS: usize = 200;
pub const MAX_TORN_URL_CHARS: usize = 8192;
pub const MAX_TORN_TITLE_CHARS: usize = 512;

/// How much of a group chip's label the strip can afford.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChipMode {
    /// Full label (truncated only by the chip cap).
    Full,
    /// Shortened label; edit zone still present.
    Compact,
    /// Member count only; the name lives in the a11y label,
    /// the editor, and the status line.
    CountOnly,
}

/// How much of a tab the strip can afford.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabMode {
    /// Favicon, title, close button.
    Full,
    /// Favicon, short title, close button.
    Compact,
    /// Favicon and close button only; title in a11y/status.
    IconOnly,
}

/// One strip cell the planner sizes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum StripCellInput {
    Pinned,
    Tab,
    Chip {
        /// Measured label width at the chip font size.
        label_w: f32,
        members: usize,
    },
}

impl StripCellInput {
    fn desired_w(self) -> f32 {
        match self {
            StripCellInput::Pinned => PINNED_W,
            StripCellInput::Tab => TAB_MAX_W,
            StripCellInput::Chip { label_w, .. } => {
                let label = if label_w.is_finite() {
                    label_w.clamp(0.0, 140.0)
                } else {
                    0.0
                };
                (label + 56.0).clamp(72.0, CHIP_MAX_W)
            }
        }
    }
}

/// The planner's answer: one width per input cell, in order.
#[derive(Clone, Debug, PartialEq)]
pub struct StripPlan {
    pub widths: Vec<f32>,
    pub chip_mode: ChipMode,
    pub tab_mode: TabMode,
    /// False when the window is too narrow for the caption;
    /// the shell hides it rather than squeezing tabs for it.
    pub caption_visible: bool,
    /// True only when even minimum cells cannot fit and the
    /// planner squeezed below the usual floors. The strip
    /// still fits; cells are just very small.
    pub overflow: bool,
}

impl StripPlan {
    /// Total strip width: leading mark, cells, gaps, new-tab
    /// button, and the caption reserve when visible.
    pub fn total_w(&self) -> f32 {
        LEADING_W
            + self.widths.iter().sum::<f32>()
            + CELL_GAP * self.widths.len() as f32
            + NEW_TAB_W
            + if self.caption_visible {
                CAPTION_W
            } else {
                12.0
            }
    }
}

/// Shrink every cell matching `pick` proportionally toward
/// `floor` until `total` fits `avail` or all are at the floor.
/// Returns the new total.
fn shrink_toward(
    widths: &mut [f32],
    cells: &[StripCellInput],
    avail: f32,
    floor: f32,
    pick: fn(&StripCellInput) -> bool,
) -> f32 {
    let mut total: f32 = widths.iter().sum();
    if total <= avail {
        return total;
    }
    let room: f32 = widths
        .iter()
        .zip(cells)
        .filter(|(_, c)| pick(c))
        .map(|(w, _)| (w - floor).max(0.0))
        .sum();
    if room <= 0.0 {
        return total;
    }
    let cut = (total - avail).min(room);
    for (w, c) in widths.iter_mut().zip(cells) {
        if pick(c) && *w > floor {
            let share = cut * (*w - floor) / room;
            *w = (*w - share).max(floor);
        }
    }
    total = widths.iter().sum();
    total
}

fn is_tab(c: &StripCellInput) -> bool {
    matches!(c, StripCellInput::Tab)
}
fn is_chip(c: &StripCellInput) -> bool {
    matches!(c, StripCellInput::Chip { .. })
}
fn is_pinned(c: &StripCellInput) -> bool {
    matches!(c, StripCellInput::Pinned)
}

/// Plan strip cell widths for a window `window_w` px wide.
///
/// Shrink order is deliberate: tabs give up title room first,
/// then chips shorten, then tabs go compact, chips go
/// count-only, and only then do tabs become icon-only -- a
/// group name is worth more than a long tab title, and a tab
/// title is worth more than the caption (dropped below
/// 980px). The result always fits the window: under extreme
/// pressure cells squeeze below their floors and `overflow`
/// is set, rather than the new-tab button leaving the window.
pub fn plan_strip(window_w: f32, cells: &[StripCellInput]) -> StripPlan {
    let window_w = if window_w.is_finite() {
        window_w.clamp(320.0, 10_000.0)
    } else {
        1280.0
    };
    let caption_visible = window_w >= 980.0;
    let reserve = LEADING_W
        + NEW_TAB_W
        + CELL_GAP * cells.len() as f32
        + if caption_visible { CAPTION_W } else { 12.0 };
    let avail = (window_w - reserve).max(0.0);
    let mut widths: Vec<f32> = cells.iter().map(|c| c.desired_w()).collect();
    let total: f32 = widths.iter().sum();
    if total <= avail {
        // Room to spare: tabs already at their cap, nothing
        // stretches past it (matches the pre-Leap-16 strip).
        return StripPlan {
            widths,
            chip_mode: ChipMode::Full,
            tab_mode: TabMode::Full,
            caption_visible,
            overflow: false,
        };
    }
    // Stage 1: tabs down to a still-readable 132px.
    shrink_toward(&mut widths, cells, avail, 132.0, is_tab);
    // Stage 2: chips compact (label truncates, edit zone stays).
    shrink_toward(&mut widths, cells, avail, 112.0, is_chip);
    // Stage 3: tabs compact (short title + close).
    shrink_toward(&mut widths, cells, avail, 84.0, is_tab);
    // Stage 4: chips count-only.
    shrink_toward(&mut widths, cells, avail, CHIP_COUNT_W, is_chip);
    // Stage 5: tabs icon-only.
    shrink_toward(&mut widths, cells, avail, TAB_MIN_W, is_tab);
    // Stage 6: pinned squares squeeze a little.
    shrink_toward(&mut widths, cells, avail, 40.0, is_pinned);
    let mut overflow = false;
    if widths.iter().sum::<f32>() > avail {
        // Extreme pressure (very narrow window, many cells):
        // squeeze everything proportionally to fit. Cells stay
        // clickable; the shell hides titles/close at this size.
        overflow = true;
        let total: f32 = widths.iter().sum();
        if total > 0.0 {
            let scale = (avail / total).clamp(0.0, 1.0);
            for w in &mut widths {
                *w = (*w * scale).max(24.0);
            }
        }
        // The 24px floor can still overshoot on a tiny window;
        // take the remainder off the widest cells.
        let mut excess = widths.iter().sum::<f32>() - avail;
        while excess > 0.5 {
            let Some((i, _)) = widths
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
            else {
                break;
            };
            if widths[i] <= 18.0 {
                break;
            }
            let cut = excess.min(widths[i] - 18.0);
            widths[i] -= cut;
            excess -= cut;
        }
    }
    let chip_mode = {
        let mut mode = ChipMode::Full;
        for (w, c) in widths.iter().zip(cells) {
            if is_chip(c) {
                if *w <= CHIP_COUNT_W + 4.0 {
                    mode = ChipMode::CountOnly;
                } else if *w < c.desired_w() - 1.0 && mode == ChipMode::Full {
                    mode = ChipMode::Compact;
                }
            }
        }
        mode
    };
    let tab_mode = {
        let min_tab = widths
            .iter()
            .zip(cells)
            .filter(|(_, c)| is_tab(c))
            .map(|(w, _)| *w)
            .fold(f32::INFINITY, f32::min);
        if min_tab >= 110.0 {
            TabMode::Full
        } else if min_tab >= 72.0 {
            TabMode::Compact
        } else {
            TabMode::IconOnly
        }
    };
    StripPlan {
        widths,
        chip_mode,
        tab_mode,
        caption_visible,
        overflow,
    }
}

/// Mirror a logical x (measured from the leading edge) to a
/// physical x for an RTL window `window_w` wide.
pub fn mirror_x(x: f32, width: f32, window_w: f32) -> f32 {
    window_w - x - width
}

/// Plain rectangle for strip geometry (shell converts to its
/// painter rect type).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StripRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl StripRect {
    pub fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    pub fn right(&self) -> f32 {
        self.x + self.w
    }
    pub fn center_x(&self) -> f32 {
        self.x + self.w / 2.0
    }
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px < self.right() && py >= self.y && py < self.y + self.h
    }
    /// The same rect mirrored for RTL, or itself for LTR.
    pub fn mirrored(&self, window_w: f32, rtl: bool) -> StripRect {
        if rtl {
            StripRect::new(mirror_x(self.x, self.w, window_w), self.y, self.w, self.h)
        } else {
            *self
        }
    }
}

/// A strip cell a dragged tab can be dropped on, with its
/// physical (already mirrored) rect from the last paint.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum DropCell {
    Chip {
        group_id: u64,
        /// Index of the group's first member tab, so a
        /// whole-group drag can reorder against the chip.
        first_index: usize,
        rect: StripRect,
    },
    Tab {
        index: usize,
        id: u64,
        group_id: Option<u64>,
        pinned: bool,
        rect: StripRect,
    },
    NewTab {
        rect: StripRect,
    },
}

impl DropCell {
    fn rect(&self) -> StripRect {
        match self {
            DropCell::Chip { rect, .. }
            | DropCell::Tab { rect, .. }
            | DropCell::NewTab { rect } => *rect,
        }
    }
}

/// Where a drop would land, resolved from the pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropTarget {
    /// Join this group (chip, or middle of a grouped tab).
    Group(u64),
    /// Reorder next to this tab index (before/after it).
    Reorder { target: usize, before: bool },
    /// Move to the end of the strip, leaving any group.
    UngroupToEnd,
    /// Released below/above the strip: tear the payload off
    /// into a new window (Leap-17).
    TearOff,
    /// No valid drop here; releasing changes nothing.
    None,
}

/// Resolve the drop target under a physical point.
///
/// `dragged` is the dragged tab's index and its current group;
/// `first_unpinned` is the first index a reorder may land on
/// (pinned tabs stay left, even in RTL where "left" is the
/// physical right -- indices, not pixels, carry the rule).
/// `rtl` flips the before/after reading of a tab's halves:
/// in RTL the leading half of a tab is its physical right.
pub fn resolve_drop(
    px: f32,
    py: f32,
    dragged: usize,
    dragged_group: Option<u64>,
    first_unpinned: usize,
    rtl: bool,
    cells: &[DropCell],
) -> DropTarget {
    for cell in cells {
        let rect = cell.rect();
        if !rect.contains(px, py) {
            continue;
        }
        return match *cell {
            DropCell::Chip { group_id, .. } => {
                if dragged_group == Some(group_id) {
                    DropTarget::None
                } else {
                    DropTarget::Group(group_id)
                }
            }
            DropCell::NewTab { .. } => DropTarget::UngroupToEnd,
            DropCell::Tab {
                index,
                group_id,
                pinned,
                rect,
                ..
            } => {
                if index == dragged || pinned {
                    return DropTarget::None;
                }
                // Middle third of a grouped tab joins its group;
                // the edges reorder, like Chrome's strip.
                let third = rect.w / 3.0;
                let in_middle = px >= rect.x + third && px < rect.right() - third;
                if in_middle {
                    if let Some(gid) = group_id {
                        if dragged_group != Some(gid) {
                            return DropTarget::Group(gid);
                        }
                    }
                }
                let leading_half = if rtl {
                    px >= rect.center_x()
                } else {
                    px < rect.center_x()
                };
                if leading_half && index < first_unpinned {
                    return DropTarget::None;
                }
                DropTarget::Reorder {
                    target: index,
                    before: leading_half,
                }
            }
        };
    }
    DropTarget::None
}

/// Final index for a reorder drop: `target`/`before` from
/// [`resolve_drop`], adjusted for removing the dragged tab
/// first and clamped past the pinned block.
pub fn reorder_destination(
    from: usize,
    target: usize,
    before: bool,
    len: usize,
    first_unpinned: usize,
) -> usize {
    if len == 0 {
        return 0;
    }
    let mut dest = if before { target } else { target + 1 };
    if from < dest {
        dest -= 1;
    }
    dest.clamp(first_unpinned.min(len - 1), len - 1)
}

/// What a finished drag did, for the shell's status line.
#[derive(Clone, Debug, PartialEq)]
pub enum DragEffect {
    /// Pointer never crossed the threshold: it was a click.
    Click,
    /// Dropped nowhere valid, or cancelled: nothing changed.
    NoChange,
    /// Joined (or created membership in) this group.
    Grouped(u64),
    /// Moved to this final index (membership kept if the move
    /// stayed inside the tab's own group).
    Reordered(usize),
    /// Left its group and moved to the end.
    UngroupedToEnd,
    /// A multi-tab block moved: `count` tabs now start at
    /// strip index `at` (Leap-17).
    MovedBlock { count: usize, at: usize },
    /// A whole group moved as a block, membership kept;
    /// its first member now sits at `at` (Leap-17).
    GroupMoved { at: usize },
    /// Tear-off requested: the plan is ready but the session
    /// is NOT yet mutated. The shell spawns the new window
    /// first and only then removes the payload tabs, so a
    /// failed spawn leaves this window untouched.
    TearOff(TearOffPlan),
}

/// In-progress tab drag. The shell feeds pointer positions and
/// the last painted drop cells; the machine owns threshold,
/// target tracking, and the outcome. Leap-17 payloads: one
/// tab, a multi-selection block, or a whole group dragged by
/// its chip (`group_drag`).
#[derive(Clone, Debug, PartialEq)]
pub struct TabDrag {
    pub tab_index: usize,
    pub tab_id: u64,
    /// Every tab id in the payload, strip order. Single-tab
    /// drags carry exactly `[tab_id]`.
    pub payload_ids: Vec<u64>,
    /// Set when the whole group is being dragged by its chip.
    pub group_drag: Option<u64>,
    /// Physical y of the strip's bottom edge, for tear-off
    /// detection. The shell sets it from the painted strip;
    /// the default matches the 100%-density strip height.
    pub strip_bottom: f32,
    pub start: (f32, f32),
    pub current: (f32, f32),
    pub active: bool,
    pub target: DropTarget,
    cancelled: bool,
}

impl TabDrag {
    /// Begin a potential drag. Pinned tabs refuse (returns
    /// None): they keep their click behavior only.
    pub fn begin(tab_index: usize, tab_id: u64, pinned: bool, x: f32, y: f32) -> Option<Self> {
        if pinned {
            return None;
        }
        Some(Self {
            tab_index,
            tab_id,
            payload_ids: vec![tab_id],
            group_drag: None,
            strip_bottom: 44.0,
            start: (x, y),
            current: (x, y),
            active: false,
            target: DropTarget::None,
            cancelled: false,
        })
    }

    /// Begin dragging a multi-selection as one block. The
    /// pressed tab must be in the payload; duplicates are
    /// dropped. A payload of one degrades to a plain drag.
    pub fn begin_multi(
        tab_index: usize,
        tab_id: u64,
        payload_ids: &[u64],
        x: f32,
        y: f32,
    ) -> Option<Self> {
        let mut ids: Vec<u64> = Vec::new();
        for id in payload_ids {
            if !ids.contains(id) {
                ids.push(*id);
            }
        }
        if !ids.contains(&tab_id) {
            return None;
        }
        let mut drag = Self::begin(tab_index, tab_id, false, x, y)?;
        drag.payload_ids = ids;
        Some(drag)
    }

    /// Begin dragging a whole group by its chip. `member_ids`
    /// is the group's membership in strip order (the shell
    /// reads it from the session; [`apply_drop`] re-reads it,
    /// so a membership change mid-drag cannot move stale
    /// tabs). Empty groups refuse.
    pub fn begin_group(
        group_id: u64,
        first_index: usize,
        member_ids: &[u64],
        x: f32,
        y: f32,
    ) -> Option<Self> {
        let first = *member_ids.first()?;
        let mut drag = Self::begin(first_index, first, false, x, y)?;
        drag.payload_ids = member_ids.to_vec();
        drag.group_drag = Some(group_id);
        Some(drag)
    }

    pub fn is_group_drag(&self) -> bool {
        self.group_drag.is_some()
    }

    pub fn is_multi(&self) -> bool {
        self.payload_ids.len() > 1
    }

    /// Pointer moved. Returns true once the drag is active
    /// (threshold crossed); the hover target updates live so
    /// the shell can highlight the chip/tab under the pointer.
    /// Dragging past [`TEAR_OFF_DY`] below the strip (or above
    /// the window) resolves to [`DropTarget::TearOff`].
    pub fn move_to(
        &mut self,
        x: f32,
        y: f32,
        dragged_group: Option<u64>,
        first_unpinned: usize,
        rtl: bool,
        cells: &[DropCell],
    ) -> bool {
        self.current = (x, y);
        if !self.active {
            let dx = x - self.start.0;
            let dy = y - self.start.1;
            if (dx * dx + dy * dy).sqrt() < DRAG_THRESHOLD_PX {
                return false;
            }
            self.active = true;
        }
        self.target = if y > self.strip_bottom + TEAR_OFF_DY || y < -TEAR_OFF_DY {
            DropTarget::TearOff
        } else if self.group_drag.is_some() || self.payload_ids.len() > 1 {
            resolve_block_drop(x, y, self, first_unpinned, rtl, cells)
        } else {
            resolve_drop(
                x,
                y,
                self.tab_index,
                dragged_group,
                first_unpinned,
                rtl,
                cells,
            )
        };
        true
    }

    /// Esc during a drag: releasing after this changes nothing.
    pub fn cancel(&mut self) {
        self.cancelled = true;
        self.target = DropTarget::None;
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }
}

/// Drop resolution for block payloads (multi-select or whole
/// group). Differences from the single-tab rules: hovering a
/// payload tab is never a target; a whole group never joins
/// another group (chip/middle hovers reorder against that
/// group instead, like Chrome); a multi-selection joins a
/// group only when it is not already entirely inside it.
fn resolve_block_drop(
    px: f32,
    py: f32,
    drag: &TabDrag,
    first_unpinned: usize,
    rtl: bool,
    cells: &[DropCell],
) -> DropTarget {
    for cell in cells {
        let rect = cell.rect();
        if !rect.contains(px, py) {
            continue;
        }
        let leading_half = if rtl {
            px >= rect.center_x()
        } else {
            px < rect.center_x()
        };
        return match *cell {
            DropCell::Chip {
                group_id,
                first_index,
                ..
            } => {
                if drag.group_drag == Some(group_id) {
                    DropTarget::None
                } else if drag.group_drag.is_some() {
                    // Whole group against another chip: reorder
                    // the block before/after that group.
                    DropTarget::Reorder {
                        target: first_index,
                        before: leading_half,
                    }
                } else {
                    DropTarget::Group(group_id)
                }
            }
            DropCell::NewTab { .. } => DropTarget::UngroupToEnd,
            DropCell::Tab {
                index,
                id,
                group_id,
                pinned,
                rect,
            } => {
                if pinned || drag.payload_ids.contains(&id) {
                    return DropTarget::None;
                }
                // A whole group dropped on another group's
                // member reorders against that whole group,
                // never splitting it in two.
                if drag.group_drag.is_some() {
                    if let Some(gid) = group_id {
                        let member_indices: Vec<usize> = cells
                            .iter()
                            .filter_map(|c| match c {
                                DropCell::Tab {
                                    index,
                                    group_id: Some(g),
                                    ..
                                } if *g == gid => Some(*index),
                                _ => None,
                            })
                            .collect();
                        if let (Some(first), Some(last)) =
                            (member_indices.first(), member_indices.last())
                        {
                            return if leading_half {
                                DropTarget::Reorder {
                                    target: *first,
                                    before: true,
                                }
                            } else {
                                DropTarget::Reorder {
                                    target: *last,
                                    before: false,
                                }
                            };
                        }
                    }
                }
                let third = rect.w / 3.0;
                let in_middle = px >= rect.x + third && px < rect.right() - third;
                if in_middle && drag.group_drag.is_none() {
                    if let Some(gid) = group_id {
                        return DropTarget::Group(gid);
                    }
                }
                if leading_half && index < first_unpinned {
                    return DropTarget::None;
                }
                DropTarget::Reorder {
                    target: index,
                    before: leading_half,
                }
            }
        };
    }
    DropTarget::None
}

/// Payload ids that still exist and may move (unpinned), in
/// strip order. For a group drag the membership is re-read
/// from the session, never trusted from drag start.
fn live_payload(session: &Session, drag: &TabDrag) -> Vec<u64> {
    session
        .tabs()
        .iter()
        .filter(|t| {
            !t.pinned
                && match drag.group_drag {
                    Some(gid) => t.group_id == Some(gid),
                    None => drag.payload_ids.contains(&t.id),
                }
        })
        .map(|t| t.id)
        .collect()
}

/// Membership rule for a block reorder, applied before the
/// move. `insert_at` is in remaining-strip coordinates (the
/// payload already removed). A whole-group block keeps its
/// group; a block that is exactly one whole group (selected
/// tab by tab) also keeps it; a subset of one group keeps
/// membership only when it lands back inside that group's
/// remaining range; anything mixed ungroups, because one
/// contiguous block cannot sit inside two groups.
fn settle_block_membership(
    session: &mut Session,
    payload: &[u64],
    group_drag: Option<u64>,
    insert_at: usize,
) {
    if group_drag.is_some() {
        return;
    }
    let mut groups: Vec<Option<u64>> = Vec::new();
    for tab in session.tabs() {
        if payload.contains(&tab.id) && !groups.contains(&tab.group_id) {
            groups.push(tab.group_id);
        }
    }
    let keep = match groups.as_slice() {
        [Some(gid)] => {
            let members = session.group_members(*gid);
            if members.len() == payload.len() {
                true // the whole group, selected tab by tab
            } else {
                // Remaining member range once the payload is out.
                let remaining: Vec<usize> = session
                    .tabs()
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| t.group_id == Some(*gid) && !payload.contains(&t.id))
                    .map(|(i, _)| {
                        i - session.tabs()[..i]
                            .iter()
                            .filter(|t| payload.contains(&t.id))
                            .count()
                    })
                    .collect();
                remaining
                    .first()
                    .zip(remaining.last())
                    .is_some_and(|(first, last)| insert_at >= *first && insert_at <= last + 1)
            }
        }
        _ => false,
    };
    if !keep {
        for id in payload {
            if let Some(i) = session.tabs().iter().position(|t| t.id == *id) {
                session.remove_tab_from_group(i);
            }
        }
    }
}

/// Perform a finished drag on the session. Payload tabs are
/// found by id, so a strip that changed mid-drag (a tab
/// closed under it) moves only the survivors instead of the
/// wrong tabs. A tear-off drop mutates nothing: it returns
/// the [`TearOffPlan`] for the shell to spawn first.
pub fn apply_drop(session: &mut Session, drag: &TabDrag) -> DragEffect {
    if !drag.active {
        return DragEffect::Click;
    }
    if drag.cancelled || drag.target == DropTarget::None {
        return DragEffect::NoChange;
    }
    let payload = live_payload(session, drag);
    if payload.is_empty() {
        return DragEffect::NoChange;
    }
    let first_unpinned = session.tabs().iter().take_while(|t| t.pinned).count();
    match drag.target {
        DropTarget::TearOff => match plan_tear_off(session, &payload, drag.group_drag) {
            Some(plan) => DragEffect::TearOff(plan),
            None => DragEffect::NoChange,
        },
        DropTarget::Group(gid) => {
            if drag.group_drag.is_some() || session.group(gid).is_none() {
                return DragEffect::NoChange;
            }
            // Already entirely inside: nothing to do.
            if payload.iter().all(|id| {
                session
                    .tabs()
                    .iter()
                    .find(|t| t.id == *id)
                    .is_some_and(|t| t.group_id == Some(gid))
            }) {
                return DragEffect::NoChange;
            }
            let mut joined = false;
            for id in &payload {
                if let Some(i) = session.tabs().iter().position(|t| t.id == *id) {
                    joined |= session.add_tab_to_group(i, gid);
                }
            }
            if joined {
                DragEffect::Grouped(gid)
            } else {
                DragEffect::NoChange
            }
        }
        DropTarget::UngroupToEnd => {
            let was_grouped = payload.iter().any(|id| {
                session
                    .tabs()
                    .iter()
                    .find(|t| t.id == *id)
                    .is_some_and(|t| t.group_id.is_some())
            });
            if drag.group_drag.is_none() {
                for id in &payload {
                    if let Some(i) = session.tabs().iter().position(|t| t.id == *id) {
                        session.remove_tab_from_group(i);
                    }
                }
            }
            let end = session.tabs().len() - payload.len();
            match session.move_block(&payload, end) {
                Some(at) if drag.group_drag.is_some() => DragEffect::GroupMoved { at },
                Some(at) if payload.len() > 1 => DragEffect::MovedBlock {
                    count: payload.len(),
                    at,
                },
                Some(at) if was_grouped => {
                    let _ = at;
                    DragEffect::UngroupedToEnd
                }
                Some(at) => DragEffect::Reordered(at),
                None => DragEffect::NoChange,
            }
        }
        DropTarget::Reorder { target, before } => {
            if target >= session.tabs().len() || payload.contains(&session.tabs()[target].id) {
                return DragEffect::NoChange;
            }
            // Convert the target edge to remaining-strip
            // coordinates (payload removed).
            let edge = if before { target } else { target + 1 };
            let removed_before = session.tabs()[..edge.min(session.tabs().len())]
                .iter()
                .filter(|t| payload.contains(&t.id))
                .count();
            let insert_at = edge
                .saturating_sub(removed_before)
                .clamp(first_unpinned, session.tabs().len() - payload.len());
            // Dropping the block exactly where it already sits
            // (contiguous, same start) changes nothing -- but
            // only when membership would also survive, which
            // the settle step decides; a no-op position with
            // mixed groups still ungroups, matching a drag
            // out-and-back in Chrome.
            let current_start = session
                .tabs()
                .iter()
                .position(|t| payload.contains(&t.id))
                .unwrap_or(0);
            let contiguous = session.tabs()[current_start..current_start + payload.len()]
                .iter()
                .all(|t| payload.contains(&t.id));
            settle_block_membership(session, &payload, drag.group_drag, insert_at);
            match session.move_block(&payload, insert_at) {
                Some(at) if drag.group_drag.is_some() => {
                    if contiguous && at == current_start {
                        DragEffect::NoChange
                    } else {
                        DragEffect::GroupMoved { at }
                    }
                }
                Some(at) if payload.len() > 1 => DragEffect::MovedBlock {
                    count: payload.len(),
                    at,
                },
                Some(at) => {
                    if at == current_start {
                        DragEffect::NoChange
                    } else {
                        DragEffect::Reordered(at)
                    }
                }
                None => DragEffect::NoChange,
            }
        }
        DropTarget::None => DragEffect::NoChange,
    }
}

/// Keyboard equivalent of a drag reorder: move the tab at
/// `index` by `delta` positions (shell: Ctrl+Shift+Left/Right,
/// with the sign already flipped for RTL so the tab follows
/// the arrow key visually). Pinned tabs do not move, nothing
/// moves into the pinned block, and stepping out of a group's
/// range ungroups -- the same rules as [`apply_drop`].
/// Returns the new index, or None when nothing moved.
pub fn move_tab_keyboard(session: &mut Session, index: usize, delta: isize) -> Option<usize> {
    let tab = session.tabs().get(index)?;
    if tab.pinned || delta == 0 {
        return None;
    }
    let first_unpinned = session.tabs().iter().take_while(|t| t.pinned).count();
    let len = session.tabs().len();
    let dest = (index as isize + delta).clamp(first_unpinned as isize, len as isize - 1) as usize;
    if dest == index {
        return None;
    }
    if let Some(gid) = session.tabs()[index].group_id {
        let members = session.group_members(gid);
        let inside = members
            .first()
            .zip(members.last())
            .is_some_and(|(first, last)| dest >= *first && dest <= *last);
        if !inside {
            session.remove_tab_from_group(index);
        }
    }
    session.move_tab(index, dest);
    Some(dest)
}

/// Leap-17 keyboard block move: Ctrl+Shift+Left/Right with a
/// multi-selection (or a whole group selected) moves the
/// block one step, gathering it if it was scattered. Same
/// pinned/membership rules as a block drag. Returns the
/// block's first index after the move.
pub fn move_block_keyboard(
    session: &mut Session,
    payload_ids: &[u64],
    group_drag: Option<u64>,
    delta: isize,
) -> Option<usize> {
    if delta == 0 {
        return None;
    }
    let payload: Vec<u64> = session
        .tabs()
        .iter()
        .filter(|t| {
            !t.pinned
                && match group_drag {
                    Some(gid) => t.group_id == Some(gid),
                    None => payload_ids.contains(&t.id),
                }
        })
        .map(|t| t.id)
        .collect();
    if payload.is_empty() {
        return None;
    }
    let indices: Vec<usize> = session
        .tabs()
        .iter()
        .enumerate()
        .filter(|(_, t)| payload.contains(&t.id))
        .map(|(i, _)| i)
        .collect();
    let first_unpinned = session.tabs().iter().take_while(|t| t.pinned).count();
    let remaining_len = session.tabs().len() - payload.len();
    let insert_at = if delta < 0 {
        indices[0].saturating_sub(1)
    } else {
        // One step past the tab after the block's last member,
        // in remaining-strip coordinates.
        let after = (*indices.last().unwrap() + 2).min(session.tabs().len());
        after - payload.len()
    }
    .clamp(first_unpinned, remaining_len);
    settle_block_membership(session, &payload, group_drag, insert_at);
    session.move_block(&payload, insert_at)
}

// ---------- multi-select (Leap-17) ----------

/// Tab multi-selection: Ctrl/Cmd-click toggles, Shift-click
/// extends a range from the anchor over the *visible* strip
/// (collapsed-group members stay out, like Chrome), plain
/// click collapses to one. Pinned tabs are never selected --
/// they cannot drag, group, or tear off, so selecting them
/// would promise actions that cannot run. Ids, not indices,
/// so reorders/closes cannot silently retarget the set;
/// [`TabSelection::prune`] drops stale ids after any session
/// mutation the shell did not initiate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TabSelection {
    ids: Vec<u64>,
    anchor: Option<u64>,
}

impl TabSelection {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.ids.clear();
        self.anchor = None;
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn contains(&self, id: u64) -> bool {
        self.ids.contains(&id)
    }

    pub fn anchor(&self) -> Option<u64> {
        self.anchor
    }

    /// Selected ids in strip order (the drag payload order).
    pub fn ordered_ids(&self, session: &Session) -> Vec<u64> {
        session
            .tabs()
            .iter()
            .filter(|t| !t.pinned && self.ids.contains(&t.id))
            .map(|t| t.id)
            .collect()
    }

    /// Plain click: selection becomes just this tab (the
    /// shell only paints selection chrome above one tab).
    pub fn select_single(&mut self, session: &Session, id: u64) {
        self.clear();
        if session.tabs().iter().any(|t| t.id == id && !t.pinned) {
            self.ids.push(id);
            self.anchor = Some(id);
        }
    }

    /// Ctrl/Cmd-click: toggle one tab, anchor moves to it.
    /// Returns whether it is selected now; pinned/missing
    /// tabs refuse and return false.
    pub fn toggle(&mut self, session: &Session, id: u64) -> bool {
        if !session.tabs().iter().any(|t| t.id == id && !t.pinned) {
            return false;
        }
        self.anchor = Some(id);
        if let Some(pos) = self.ids.iter().position(|x| *x == id) {
            self.ids.remove(pos);
            false
        } else {
            self.ids.push(id);
            true
        }
    }

    /// Shift-click: select the visible range from the anchor
    /// (or the active tab when there is no anchor) to `id`,
    /// replacing the selection. The anchor does not move, so
    /// repeated Shift-clicks re-extend from the same origin.
    /// Returns the new selection size.
    pub fn select_range(&mut self, session: &Session, id: u64) -> usize {
        let visible = session.visible_tab_indices();
        let pos_of = |tab_id: u64| visible.iter().position(|i| session.tabs()[*i].id == tab_id);
        let Some(to) = pos_of(id) else {
            return self.ids.len();
        };
        let anchor_id = self
            .anchor
            .filter(|a| pos_of(*a).is_some())
            .unwrap_or_else(|| session.active().id);
        let from = pos_of(anchor_id).unwrap_or(to);
        let (lo, hi) = if from <= to { (from, to) } else { (to, from) };
        self.ids = visible[lo..=hi]
            .iter()
            .map(|i| &session.tabs()[*i])
            .filter(|t| !t.pinned)
            .map(|t| t.id)
            .collect();
        self.anchor = Some(anchor_id);
        self.ids.len()
    }

    /// Select every unpinned tab (menu/keyboard bulk actions).
    pub fn select_all(&mut self, session: &Session) -> usize {
        self.ids = session
            .tabs()
            .iter()
            .filter(|t| !t.pinned)
            .map(|t| t.id)
            .collect();
        if self.anchor.is_none() {
            self.anchor = self.ids.first().copied();
        }
        self.ids.len()
    }

    /// Drop ids that no longer exist or became pinned.
    pub fn prune(&mut self, session: &Session) {
        self.ids
            .retain(|id| session.tabs().iter().any(|t| t.id == *id && !t.pinned));
        if self.anchor.is_some_and(|a| !self.ids.contains(&a)) {
            self.anchor = self.ids.first().copied();
        }
    }
}

// ---------- tear-off (Leap-17) ----------

/// One tab in a tear-off handoff: current entry plus its
/// back/forward stacks, zoom and scroll, so the new window
/// continues the tab instead of restarting it.
#[derive(Clone, Debug, PartialEq)]
pub struct TornTab {
    pub url: String,
    pub title: String,
    pub active: bool,
    pub zoom: f32,
    pub scroll: f32,
    pub back: Vec<(String, String)>,
    pub forward: Vec<(String, String)>,
}

/// The group a torn-off block carries with it, when the
/// payload is exactly one whole group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TornGroup {
    pub name: String,
    pub color: GroupColor,
    pub collapsed: bool,
}

/// A bounded, serializable tear-off: what the new window
/// opens. Produced by [`plan_tear_off`], written by the
/// shell to a temp handoff file, read once (and deleted) by
/// the child window via [`TearOffPlan::decode`] +
/// [`import_tear_off`].
#[derive(Clone, Debug, PartialEq)]
pub struct TearOffPlan {
    pub tabs: Vec<TornTab>,
    pub group: Option<TornGroup>,
}

fn torn_url_ok(url: &str) -> bool {
    if url.is_empty()
        || url.chars().count() > MAX_TORN_URL_CHARS
        || url.chars().any(|c| c.is_control() || c == ' ')
    {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    [
        "https://",
        "http://",
        "file://",
        "crabby://",
        "data:text/html",
        "data:text/plain",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

fn clean_torn_title(title: &str) -> String {
    title
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TORN_TITLE_CHARS)
        .collect()
}

/// Plan a tear-off of `payload_ids` (strip order is taken
/// from the session). Tabs whose URL cannot safely reopen
/// (script schemes, oversized, control characters) arrive as
/// a start tab rather than being dropped silently; pinned
/// tabs never tear off. The group rides along only when the
/// payload is exactly one whole group (or a group drag);
/// subsets and mixed selections arrive ungrouped.
pub fn plan_tear_off(
    session: &Session,
    payload_ids: &[u64],
    group_drag: Option<u64>,
) -> Option<TearOffPlan> {
    let payload: Vec<u64> = session
        .tabs()
        .iter()
        .filter(|t| {
            !t.pinned
                && match group_drag {
                    Some(gid) => t.group_id == Some(gid),
                    None => payload_ids.contains(&t.id),
                }
        })
        .map(|t| t.id)
        .collect();
    if payload.is_empty() || payload.len() > MAX_TEAROFF_TABS {
        return None;
    }
    let group = {
        let gid = group_drag.or_else(|| {
            let mut found: Option<Option<u64>> = None;
            for tab in session.tabs() {
                if payload.contains(&tab.id) {
                    match found {
                        None => found = Some(tab.group_id),
                        Some(prev) if prev != tab.group_id => return None,
                        _ => {}
                    }
                }
            }
            found.flatten()
        });
        gid.and_then(|gid| {
            let members = session.group_members(gid);
            if members.len() != payload.len() {
                return None;
            }
            session.group(gid).map(|g| TornGroup {
                name: g.name.clone(),
                color: g.color,
                collapsed: g.collapsed,
            })
        })
    };
    let clean_stack = |stack: &[NavEntry]| -> Vec<(String, String)> {
        stack
            .iter()
            .filter(|e| torn_url_ok(&e.url))
            .take(crate::session::MAX_TAB_STACK)
            .map(|e| (e.url.clone(), clean_torn_title(&e.title)))
            .collect()
    };
    let active_id = session.active().id;
    let tabs = session
        .tabs()
        .iter()
        .filter(|t| payload.contains(&t.id))
        .map(|t| {
            let (url, title) = if torn_url_ok(&t.current.url) {
                (t.current.url.clone(), clean_torn_title(&t.current.title))
            } else {
                (
                    InternalPage::Start.url().to_string(),
                    InternalPage::Start.title().to_string(),
                )
            };
            TornTab {
                url,
                title,
                active: t.id == active_id,
                zoom: if t.zoom.is_finite() {
                    t.zoom.clamp(0.25, 5.0)
                } else {
                    1.0
                },
                scroll: if t.scroll.is_finite() {
                    t.scroll.max(0.0)
                } else {
                    0.0
                },
                back: clean_stack(&t.back),
                forward: clean_stack(&t.forward),
            }
        })
        .collect();
    Some(TearOffPlan { tabs, group })
}

fn esc_field(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

fn unesc_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

impl TearOffPlan {
    /// Line format, same escaping discipline as the session
    /// format: header, optional group, then per tab a `tab`
    /// line followed by its `back`/`forward` lines.
    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-tearoff\t1\n");
        if let Some(group) = &self.group {
            out.push_str(&format!(
                "group\t{}\t{}\t{}\n",
                group.color.name(),
                u8::from(group.collapsed),
                esc_field(&group.name)
            ));
        }
        for tab in &self.tabs {
            out.push_str(&format!(
                "tab\t{}\t{:.2}\t{:.0}\t{}\t{}\n",
                u8::from(tab.active),
                tab.zoom,
                tab.scroll,
                esc_field(&tab.url),
                esc_field(&tab.title)
            ));
            for (url, title) in &tab.back {
                out.push_str(&format!("back\t{}\t{}\n", esc_field(url), esc_field(title)));
            }
            for (url, title) in &tab.forward {
                out.push_str(&format!(
                    "forward\t{}\t{}\n",
                    esc_field(url),
                    esc_field(title)
                ));
            }
        }
        out
    }

    /// Strict bounded decode: wrong header, oversized input,
    /// or no surviving tab is None; hostile lines (script
    /// URLs, unknown records, excess tabs/stack entries) are
    /// skipped, never trusted.
    pub fn decode(text: &str) -> Option<TearOffPlan> {
        if text.len() > MAX_TEAROFF_BYTES {
            return None;
        }
        let mut lines = text.lines();
        if lines.next()? != "crabby-tearoff\t1" {
            return None;
        }
        let mut plan = TearOffPlan {
            tabs: Vec::new(),
            group: None,
        };
        for line in lines {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["group", color, collapsed, name] => {
                    if plan.group.is_none() && plan.tabs.is_empty() {
                        if let Some(color) = GroupColor::from_name(color) {
                            plan.group = Some(TornGroup {
                                name: crate::session::sanitize_group_name(&unesc_field(name)),
                                color,
                                collapsed: *collapsed == "1",
                            });
                        }
                    }
                }
                ["tab", active, zoom, scroll, url, title] => {
                    if plan.tabs.len() >= MAX_TEAROFF_TABS {
                        continue;
                    }
                    let url = unesc_field(url);
                    if !torn_url_ok(&url) {
                        continue;
                    }
                    plan.tabs.push(TornTab {
                        url,
                        title: clean_torn_title(&unesc_field(title)),
                        active: *active == "1",
                        zoom: zoom
                            .parse::<f32>()
                            .ok()
                            .filter(|z| z.is_finite())
                            .map(|z| z.clamp(0.25, 5.0))
                            .unwrap_or(1.0),
                        scroll: scroll
                            .parse::<f32>()
                            .ok()
                            .filter(|v| v.is_finite())
                            .map(|v| v.max(0.0))
                            .unwrap_or(0.0),
                        back: Vec::new(),
                        forward: Vec::new(),
                    });
                }
                ["back", url, title] | ["forward", url, title] => {
                    let url = unesc_field(url);
                    if !torn_url_ok(&url) {
                        continue;
                    }
                    if let Some(tab) = plan.tabs.last_mut() {
                        let stack = if fields[0] == "back" {
                            &mut tab.back
                        } else {
                            &mut tab.forward
                        };
                        if stack.len() < crate::session::MAX_TAB_STACK {
                            stack.push((url, clean_torn_title(&unesc_field(title))));
                        }
                    }
                }
                _ => {}
            }
        }
        if plan.tabs.is_empty() {
            None
        } else {
            Some(plan)
        }
    }
}

/// Remove torn-off tabs from the source window after the new
/// window spawned successfully. Not recently-closed: the
/// tabs live on next door. Returns how many left.
pub fn remove_torn_tabs(session: &mut Session, payload_ids: &[u64]) -> usize {
    session.take_tabs(payload_ids).len()
}

/// Open a decoded tear-off in this (new) window: tabs append
/// in order with stacks/zoom/scroll restored, the group is
/// recreated when the plan carries one, and the torn active
/// tab (else the first) becomes active. A lone fresh start
/// tab is replaced rather than left beside the arrivals.
/// Returns how many tabs arrived.
pub fn import_tear_off(session: &mut Session, plan: &TearOffPlan) -> usize {
    if plan.tabs.is_empty() {
        return 0;
    }
    let replace_start = if session.tabs().len() == 1
        && session.tabs()[0].current.url == InternalPage::Start.url()
        && !session.tabs()[0].pinned
    {
        Some(session.tabs()[0].id)
    } else {
        None
    };
    let mut indices: Vec<usize> = Vec::new();
    for torn in &plan.tabs {
        let last = session.tabs().len() - 1;
        session.activate(last);
        let idx = session.open_tab(NavEntry::new(&torn.url, &torn.title), false);
        session.restore_tab_state(
            idx,
            torn.zoom,
            torn.scroll,
            torn.back.clone(),
            torn.forward.clone(),
        );
        indices.push(idx);
    }
    if let Some(group) = &plan.group {
        if let Some(gid) = session.create_group(&indices, &group.name, group.color) {
            session.set_group_collapsed(gid, group.collapsed);
            // create_group gathered the arrivals; re-find the
            // active one by URL order below via first index.
            indices = session.group_members(gid);
        }
    }
    let active_pos = plan
        .tabs
        .iter()
        .position(|t| t.active)
        .unwrap_or(0)
        .min(indices.len().saturating_sub(1));
    if let Some(idx) = indices.get(active_pos) {
        session.activate(*idx);
    }
    if let Some(start_id) = replace_start {
        session.take_tabs(&[start_id]);
    }
    plan.tabs.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{GroupColor, NavEntry};

    fn cells(n_tabs: usize, chips: usize) -> Vec<StripCellInput> {
        let mut out = Vec::new();
        for _ in 0..chips {
            out.push(StripCellInput::Chip {
                label_w: 90.0,
                members: 3,
            });
        }
        for _ in 0..n_tabs {
            out.push(StripCellInput::Tab);
        }
        out
    }

    #[test]
    fn leap16_wide_strip_keeps_full_cells_and_caption() {
        let plan = plan_strip(1280.0, &cells(3, 1));
        assert!(plan.caption_visible);
        assert_eq!(plan.chip_mode, ChipMode::Full);
        assert_eq!(plan.tab_mode, TabMode::Full);
        assert!(!plan.overflow);
        assert!(plan.total_w() <= 1280.0, "{}", plan.total_w());
        assert_eq!(plan.widths[0], 146.0);
    }

    #[test]
    fn leap16_narrow_strip_shrinks_chips_and_tabs_to_fit() {
        // 760px, two groups, six tabs: the pre-Leap-16 strip
        // pushed the new-tab button off-window here.
        let plan = plan_strip(760.0, &cells(6, 2));
        assert!(!plan.caption_visible, "caption drops first");
        assert!(plan.total_w() <= 760.0, "total {}", plan.total_w());
        assert_ne!(plan.chip_mode, ChipMode::Full);
        assert_ne!(plan.tab_mode, TabMode::Full);
        // Every cell stays a usable click target.
        assert!(plan.widths.iter().all(|w| *w >= 40.0), "{:?}", plan.widths);
    }

    #[test]
    fn leap16_extreme_narrow_still_fits_with_overflow_flag() {
        let plan = plan_strip(480.0, &cells(10, 3));
        assert!(plan.total_w() <= 480.0 + 0.5, "total {}", plan.total_w());
        assert!(plan.overflow);
        assert_eq!(plan.chip_mode, ChipMode::CountOnly);
        assert_eq!(plan.tab_mode, TabMode::IconOnly);
        // Hostile widths never panic or produce NaN cells.
        for w in [f32::NAN, f32::INFINITY, -50.0, 0.0] {
            let plan = plan_strip(w, &cells(4, 1));
            assert!(plan.widths.iter().all(|x| x.is_finite() && *x > 0.0));
        }
        let plan = plan_strip(
            800.0,
            &[StripCellInput::Chip {
                label_w: f32::NAN,
                members: 2,
            }],
        );
        assert!(plan.widths[0].is_finite());
    }

    #[test]
    fn leap16_pinned_cells_keep_their_square_until_last() {
        let mut input = vec![StripCellInput::Pinned, StripCellInput::Pinned];
        input.extend(cells(5, 1));
        let plan = plan_strip(900.0, &input);
        assert_eq!(plan.widths[0], PINNED_W);
        assert_eq!(plan.widths[1], PINNED_W);
        assert!(plan.total_w() <= 900.0);
    }

    fn session_with_tabs(n: usize) -> Session {
        let mut s = Session::new();
        for i in 0..n {
            let last = s.tabs().len() - 1;
            s.activate(last);
            s.open_tab(
                NavEntry::new(format!("https://t{i}.example/"), format!("Tab {i}")),
                false,
            );
        }
        s
    }

    fn drop_cells(s: &Session) -> Vec<DropCell> {
        // Synthetic strip: chip at x=52 w=120, tabs 160px each
        // from x=180, new-tab button after the last tab.
        let mut out = Vec::new();
        if let Some(g) = s.groups().first() {
            out.push(DropCell::Chip {
                group_id: g.id,
                first_index: s.group_members(g.id).first().copied().unwrap_or(0),
                rect: StripRect::new(52.0, 10.0, 120.0, 30.0),
            });
        }
        for (i, tab) in s.tabs().iter().enumerate() {
            out.push(DropCell::Tab {
                index: i,
                id: tab.id,
                group_id: tab.group_id,
                pinned: tab.pinned,
                rect: StripRect::new(180.0 + i as f32 * 166.0, 7.0, 160.0, 37.0),
            });
        }
        let x = 180.0 + s.tabs().len() as f32 * 166.0;
        out.push(DropCell::NewTab {
            rect: StripRect::new(x, 9.0, 34.0, 30.0),
        });
        out
    }

    #[test]
    fn leap16_drag_onto_chip_joins_group_click_does_not() {
        let mut s = session_with_tabs(4);
        let gid = s.create_group(&[1, 2], "Work", GroupColor::Blue).unwrap();
        let cells = drop_cells(&s);
        // A press without travel is a click, not a drop.
        let dragged = s.tabs()[4].id;
        let mut drag = TabDrag::begin(4, dragged, false, 900.0, 20.0).unwrap();
        assert!(!drag.move_to(902.0, 21.0, None, 0, false, &cells));
        assert_eq!(apply_drop(&mut s, &drag), DragEffect::Click);
        assert!(s.tabs()[4].group_id.is_none());
        // Drag onto the chip joins the group and gathers.
        let mut drag = TabDrag::begin(4, dragged, false, 900.0, 20.0).unwrap();
        assert!(drag.move_to(100.0, 20.0, None, 0, false, &cells));
        assert_eq!(drag.target, DropTarget::Group(gid));
        assert_eq!(apply_drop(&mut s, &drag), DragEffect::Grouped(gid));
        assert_eq!(s.group_members(gid).len(), 3);
        // Dropping a member back on its own chip is a no-op.
        let member = s.group_members(gid)[0];
        let mut drag = TabDrag::begin(member, s.tabs()[member].id, false, 300.0, 20.0).unwrap();
        drag.move_to(100.0, 20.0, Some(gid), 0, false, &cells);
        assert_eq!(drag.target, DropTarget::None);
        assert_eq!(apply_drop(&mut s, &drag), DragEffect::NoChange);
    }

    #[test]
    fn leap16_drag_reorders_ungroups_and_cancels() {
        let mut s = session_with_tabs(4);
        let gid = s.create_group(&[1, 2], "Work", GroupColor::Blue).unwrap();
        let cells = drop_cells(&s);
        // Middle of a grouped tab joins its group.
        let free = 4;
        let mut drag = TabDrag::begin(free, s.tabs()[free].id, false, 900.0, 20.0).unwrap();
        // Tab 1 rect center: 180+166+80.
        drag.move_to(426.0, 20.0, None, 0, false, &cells);
        assert_eq!(drag.target, DropTarget::Group(gid));
        // Edge of a tab reorders instead.
        let mut drag = TabDrag::begin(free, s.tabs()[free].id, false, 900.0, 20.0).unwrap();
        drag.move_to(185.0, 20.0, None, 0, false, &cells);
        assert_eq!(
            drag.target,
            DropTarget::Reorder {
                target: 0,
                before: true
            }
        );
        assert_eq!(apply_drop(&mut s, &drag), DragEffect::Reordered(0));
        // Dragging a grouped tab to the new-tab button ungroups
        // it and moves it to the end.
        let cells = drop_cells(&s);
        let member = s.group_members(gid)[0];
        let new_tab_x = 180.0 + s.tabs().len() as f32 * 166.0 + 10.0;
        let mut drag = TabDrag::begin(member, s.tabs()[member].id, false, 400.0, 20.0).unwrap();
        drag.move_to(new_tab_x, 20.0, Some(gid), 0, false, &cells);
        assert_eq!(drag.target, DropTarget::UngroupToEnd);
        assert_eq!(apply_drop(&mut s, &drag), DragEffect::UngroupedToEnd);
        assert!(s.tabs().last().unwrap().group_id.is_none());
        // Esc cancels even over a valid target.
        let cells = drop_cells(&s);
        let mut drag = TabDrag::begin(0, s.tabs()[0].id, false, 200.0, 20.0).unwrap();
        drag.move_to(100.0, 20.0, None, 0, false, &cells);
        drag.cancel();
        assert_eq!(apply_drop(&mut s, &drag), DragEffect::NoChange);
        // Pinned tabs never start a drag.
        assert!(TabDrag::begin(0, 1, true, 0.0, 0.0).is_none());
    }

    #[test]
    fn leap16_drag_out_of_group_range_ungroups_inside_keeps() {
        let mut s = session_with_tabs(5);
        let gid = s
            .create_group(&[1, 2, 3], "Work", GroupColor::Blue)
            .unwrap();
        // Reorder within the group keeps membership.
        let cells = drop_cells(&s);
        let mut drag = TabDrag::begin(1, s.tabs()[1].id, false, 400.0, 20.0).unwrap();
        // Right edge of tab 3 (rect 678..838): after it, still
        // inside the member range once adjusted.
        drag.move_to(830.0, 20.0, Some(gid), 0, false, &cells);
        assert_eq!(apply_drop(&mut s, &drag), DragEffect::Reordered(3));
        assert_eq!(s.group_members(gid).len(), 3);
        // Reorder to the very front leaves the group.
        let cells = drop_cells(&s);
        let member = s.group_members(gid)[0];
        let mut drag = TabDrag::begin(member, s.tabs()[member].id, false, 400.0, 20.0).unwrap();
        drag.move_to(185.0, 20.0, Some(gid), 0, false, &cells);
        assert!(matches!(
            apply_drop(&mut s, &drag),
            DragEffect::Reordered(0)
        ));
        assert!(s.tabs()[0].group_id.is_none());
        assert_eq!(s.group_members(gid).len(), 2);
    }

    #[test]
    fn leap16_keyboard_move_respects_pinned_and_group() {
        let mut s = session_with_tabs(4);
        s.toggle_pin(0);
        // Nothing moves into the pinned block.
        assert_eq!(move_tab_keyboard(&mut s, 1, -1), None);
        assert_eq!(move_tab_keyboard(&mut s, 0, 1), None, "pinned stays");
        assert_eq!(move_tab_keyboard(&mut s, 1, 1), Some(2));
        let gid = s.create_group(&[2, 3], "Work", GroupColor::Blue).unwrap();
        // Stepping left out of the group ungroups.
        let member = s.group_members(gid)[0];
        let moved = move_tab_keyboard(&mut s, member, -1).unwrap();
        assert!(s.tabs()[moved].group_id.is_none());
    }

    #[test]
    fn leap16_rtl_mirror_and_drop_halves_flip() {
        assert_eq!(mirror_x(52.0, 160.0, 1280.0), 1068.0);
        let rect = StripRect::new(52.0, 10.0, 160.0, 30.0);
        assert_eq!(rect.mirrored(1280.0, true).x, 1068.0);
        assert_eq!(rect.mirrored(1280.0, false), rect);
        // In RTL the physical right half of a tab is "before".
        let cells = vec![DropCell::Tab {
            index: 2,
            id: 99,
            group_id: None,
            pinned: false,
            rect: StripRect::new(400.0, 7.0, 160.0, 37.0),
        }];
        assert_eq!(
            resolve_drop(540.0, 20.0, 0, None, 0, true, &cells),
            DropTarget::Reorder {
                target: 2,
                before: true
            }
        );
        assert_eq!(
            resolve_drop(540.0, 20.0, 0, None, 0, false, &cells),
            DropTarget::Reorder {
                target: 2,
                before: false
            }
        );
        assert_eq!(reorder_destination(0, 2, false, 5, 0), 2);
        assert_eq!(reorder_destination(4, 1, true, 5, 0), 1);
        assert_eq!(reorder_destination(3, 0, true, 5, 2), 2, "pinned clamp");
    }
    // ---- Leap-17: multi-select / group drag / tear-off ----

    fn ids_at(s: &Session, indices: &[usize]) -> Vec<u64> {
        indices.iter().map(|i| s.tabs()[*i].id).collect()
    }

    fn titles(s: &Session) -> Vec<String> {
        s.tabs().iter().map(|t| t.title().to_string()).collect()
    }

    #[test]
    fn leap17_selection_toggle_range_prune_pinned() {
        let mut s = session_with_tabs(5); // start + Tab 0..4 = 6 tabs
        s.toggle_pin(0);
        let mut sel = TabSelection::new();
        // Pinned refuses.
        assert!(!sel.toggle(&s, s.tabs()[0].id));
        assert!(sel.is_empty());
        // Ctrl-click toggles, anchor follows.
        assert!(sel.toggle(&s, s.tabs()[2].id));
        assert!(sel.toggle(&s, s.tabs()[4].id));
        assert_eq!(sel.len(), 2);
        assert_eq!(sel.ordered_ids(&s), ids_at(&s, &[2, 4]));
        assert!(!sel.toggle(&s, s.tabs()[4].id), "toggle off");
        // Shift-click ranges from the anchor over visible tabs.
        sel.select_single(&s, s.tabs()[1].id);
        assert_eq!(sel.select_range(&s, s.tabs()[4].id), 4);
        assert_eq!(sel.ordered_ids(&s), ids_at(&s, &[1, 2, 3, 4]));
        // Re-extend backwards from the same anchor.
        assert_eq!(sel.select_range(&s, s.tabs()[3].id), 3);
        // Collapsed-group members are outside the visible range.
        let gid = s.create_group(&[2, 3], "Work", GroupColor::Blue).unwrap();
        s.set_group_collapsed(gid, true);
        s.activate(5);
        let mut sel2 = TabSelection::new();
        sel2.select_single(&s, s.tabs()[1].id);
        sel2.select_range(&s, s.tabs()[5].id);
        assert!(
            !sel2.contains(s.tabs()[2].id) && !sel2.contains(s.tabs()[3].id),
            "hidden members not swept into a shift range"
        );
        // Prune drops closed/pinned ids and fixes the anchor.
        let mut sel3 = TabSelection::new();
        sel3.select_all(&s);
        let closed = s.tabs()[1].id;
        s.close_tab(1);
        sel3.prune(&s);
        assert!(!sel3.contains(closed));
        assert!(sel3.anchor().is_some_and(|a| sel3.contains(a)));
    }

    #[test]
    fn leap17_multi_drag_joins_group_and_reorders_block() {
        let mut s = session_with_tabs(5);
        let gid = s.create_group(&[1, 2], "Work", GroupColor::Blue).unwrap();
        let cells = drop_cells(&s);
        // Drag tabs 4+5 onto the chip: both join, order kept.
        let payload = ids_at(&s, &[4, 5]);
        let mut drag = TabDrag::begin_multi(4, payload[0], &payload, 900.0, 20.0).unwrap();
        drag.move_to(100.0, 20.0, None, 0, false, &cells);
        assert_eq!(drag.target, DropTarget::Group(gid));
        assert_eq!(apply_drop(&mut s, &drag), DragEffect::Grouped(gid));
        assert_eq!(s.group_members(gid).len(), 4);
        // Hovering a payload tab is never a target.
        let cells = drop_cells(&s);
        let payload = ids_at(&s, &[0, 5]);
        let mut drag = TabDrag::begin_multi(0, payload[0], &payload, 200.0, 20.0).unwrap();
        // Tab 5 rect: 180+5*166=1010..1170.
        drag.move_to(1020.0, 20.0, None, 0, false, &cells);
        assert_eq!(drag.target, DropTarget::None);
        // Reorder a scattered block to the front as one block.
        let mut drag = TabDrag::begin_multi(0, payload[0], &payload, 200.0, 20.0).unwrap();
        drag.target = DropTarget::Reorder {
            target: 3,
            before: true,
        };
        drag.active = true;
        let effect = apply_drop(&mut s, &drag);
        assert!(matches!(effect, DragEffect::MovedBlock { count: 2, .. }));
        let moved = ids_at(&s, &[2, 3]);
        assert_eq!(moved, payload, "block gathered in strip order");
        // Mixed-group block reorder ungroups the grouped member.
        assert!(s.tabs()[3].group_id.is_none());
    }

    #[test]
    fn leap17_multi_drag_to_end_ungroups_and_subset_rules() {
        let mut s = session_with_tabs(5);
        let gid = s
            .create_group(&[1, 2, 3], "Work", GroupColor::Blue)
            .unwrap();
        // Subset of a group reordered inside its range keeps
        // membership; dragged to the end it ungroups.
        let payload = ids_at(&s, &[1, 2]);
        let mut drag = TabDrag::begin_multi(1, payload[0], &payload, 400.0, 20.0).unwrap();
        drag.active = true;
        drag.target = DropTarget::Reorder {
            target: 3,
            before: false,
        };
        apply_drop(&mut s, &drag);
        assert_eq!(s.group_members(gid).len(), 3, "inside range keeps");
        let payload = ids_at(&s, &[2, 3]);
        let mut drag = TabDrag::begin_multi(2, payload[0], &payload, 400.0, 20.0).unwrap();
        drag.active = true;
        drag.target = DropTarget::UngroupToEnd;
        assert!(matches!(
            apply_drop(&mut s, &drag),
            DragEffect::MovedBlock { count: 2, .. }
        ));
        assert!(s.tabs().last().unwrap().group_id.is_none());
        assert_eq!(s.group_members(gid).len(), 1);
    }

    #[test]
    fn leap17_whole_group_drag_reorders_never_nests() {
        let mut s = session_with_tabs(6);
        let work = s.create_group(&[1, 2], "Work", GroupColor::Blue).unwrap();
        let news = s.create_group(&[4, 5], "News", GroupColor::Green).unwrap();
        let cells = drop_cells(&s);
        let members = ids_at(&s, &s.group_members(work));
        let mut drag = TabDrag::begin_group(work, 1, &members, 100.0, 20.0).unwrap();
        // Over the other group's member middle: reorder, no nest.
        // Tab 4 rect center: 180+4*166+80 = 924.
        drag.move_to(924.0, 20.0, Some(work), 0, false, &cells);
        assert!(matches!(drag.target, DropTarget::Reorder { .. }));
        let effect = apply_drop(&mut s, &drag);
        assert!(matches!(effect, DragEffect::GroupMoved { .. }));
        assert_eq!(s.group_members(work).len(), 2, "membership kept");
        assert_eq!(s.group_members(news).len(), 2, "not nested/merged");
        // Group drag to the new-tab button: block to end, kept.
        let members = ids_at(&s, &s.group_members(work));
        let first = s.group_members(work)[0];
        let mut drag = TabDrag::begin_group(work, first, &members, 100.0, 20.0).unwrap();
        drag.active = true;
        drag.target = DropTarget::UngroupToEnd;
        assert!(matches!(
            apply_drop(&mut s, &drag),
            DragEffect::GroupMoved { .. }
        ));
        assert_eq!(s.group_members(work), vec![5, 6], "group block at end");
        // Keyboard block move gathers and steps.
        let at = move_block_keyboard(&mut s, &members, Some(work), -1).unwrap();
        assert_eq!(at, 4);
        assert_eq!(s.group_members(work), vec![4, 5]);
    }

    #[test]
    fn leap17_tear_off_zone_plan_and_roundtrip() {
        let mut s = session_with_tabs(4);
        let gid = s
            .create_group(&[1, 2], "Work\tTabs", GroupColor::Purple)
            .unwrap();
        s.set_group_collapsed(gid, true);
        // Give a member history + zoom/scroll to carry over.
        s.activate(2);
        let cells = drop_cells(&s);
        let members = ids_at(&s, &s.group_members(gid));
        let mut drag = TabDrag::begin_group(gid, 1, &members, 100.0, 20.0).unwrap();
        drag.strip_bottom = 44.0;
        // A dip into the toolbar still reorders; well below
        // the strip is tear-off.
        drag.move_to(400.0, 80.0, Some(gid), 0, false, &cells);
        assert_ne!(drag.target, DropTarget::TearOff);
        drag.move_to(
            400.0,
            44.0 + TEAR_OFF_DY + 30.0,
            Some(gid),
            0,
            false,
            &cells,
        );
        assert_eq!(drag.target, DropTarget::TearOff);
        let before = titles(&s);
        let effect = apply_drop(&mut s, &drag);
        let DragEffect::TearOff(plan) = effect else {
            panic!("expected tear-off plan, got {effect:?}");
        };
        assert_eq!(titles(&s), before, "plan alone mutates nothing");
        assert_eq!(plan.tabs.len(), 2);
        assert!(plan.tabs.iter().any(|t| t.active));
        let group = plan.group.clone().expect("whole group rides along");
        assert_eq!(group.color, GroupColor::Purple);
        assert!(group.collapsed);
        // Encode/decode roundtrip (tab in the group name and
        // all), then import into a fresh window.
        let decoded = TearOffPlan::decode(&plan.encode()).expect("roundtrip");
        assert_eq!(decoded.tabs.len(), 2);
        assert_eq!(decoded.group.as_ref().unwrap().name, "WorkTabs");
        let mut child = Session::new();
        assert_eq!(import_tear_off(&mut child, &decoded), 2);
        assert_eq!(child.tabs().len(), 2, "start tab replaced");
        assert_eq!(child.groups().len(), 1);
        assert!(child.groups()[0].collapsed);
        // Source removal after spawn: not recently-closed.
        assert_eq!(remove_torn_tabs(&mut s, &members), 2);
        assert!(s.groups().is_empty());
        assert_eq!(s.recently_closed().len(), 0);
    }

    #[test]
    fn leap17_tear_off_hostile_and_all_tabs() {
        // Hostile handoff: script URLs and junk lines dropped.
        let text = "crabby-tearoff\t1\n\
                    tab\t1\t99\t-5\tjavascript:alert(1)\tEvil\n\
                    tab\t0\t1.5\t120\thttps://ok.example/\tOK\n\
                    back\tjavascript:x\tEvil\n\
                    back\thttps://ok.example/prev\tPrev\n\
                    nonsense line\n";
        let plan = TearOffPlan::decode(text).expect("one tab survives");
        assert_eq!(plan.tabs.len(), 1);
        assert_eq!(plan.tabs[0].zoom, 1.5);
        assert_eq!(plan.tabs[0].back.len(), 1);
        assert!(TearOffPlan::decode("nope").is_none());
        assert!(TearOffPlan::decode(&"x".repeat(MAX_TEAROFF_BYTES + 1)).is_none());
        // Tearing off every tab leaves a fresh start tab.
        let mut s = session_with_tabs(2);
        let all = ids_at(&s, &[0, 1, 2]);
        let plan = plan_tear_off(&s, &all, None).unwrap();
        assert_eq!(plan.tabs.len(), 3);
        assert_eq!(remove_torn_tabs(&mut s, &all), 3);
        assert_eq!(s.tabs().len(), 1);
        assert!(s.tabs()[0].current.url.starts_with("crabby://"));
        // A subset of a group arrives ungrouped; pinned never tears.
        let mut s = session_with_tabs(3);
        let gid = s.create_group(&[1, 2], "Work", GroupColor::Blue).unwrap();
        let subset = ids_at(&s, &[1]);
        assert!(plan_tear_off(&s, &subset, None).unwrap().group.is_none());
        let pinned = ids_at(&s, &[3]);
        s.toggle_pin(3);
        assert!(plan_tear_off(&s, &pinned, None).is_none());
        let _ = gid;
    }
}
