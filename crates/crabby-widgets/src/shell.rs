//! Shell-facing board depth: the pure logic a shell desktop,
//! launcher card or keyboard user needs on top of the raw
//! board model — reading/focus order, spatial (arrow-key)
//! navigation over the packed grid, accessibility descriptors
//! for every card, layout diagnostics (holes, utilisation,
//! viewport overflow), a compaction suggestion when reordering
//! would save rows, and a board-health summary.
//!
//! Everything here is deterministic and clock-free: the same
//! board always yields the same order, descriptors and
//! diagnostics, so the GUI, the agent API, tests and frozen
//! screenshots agree. No rendering and no I/O live here.

use crate::model::{Board, Placement, WidgetKind, BOARD_COLUMNS, MAX_WIDGETS};

/// Direction of a focus move. `Next`/`Previous` walk the
/// reading order (wrapping); the arrow directions move
/// spatially over the packed grid and stop at the edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusDirection {
    Next,
    Previous,
    Left,
    Right,
    Up,
    Down,
}

/// Widget ids in reading order: top row first, left to right
/// within a row. This is the order Tab / screen-reader
/// traversal should follow, which is *not* always board order
/// once first-fit packing backfills a hole with a later widget.
pub fn focus_order(board: &Board, columns: usize) -> Vec<u64> {
    let mut placements = board.layout(columns);
    placements.sort_by_key(|p| (p.row, p.col, p.id));
    placements.iter().map(|p| p.id).collect()
}

fn centre(p: &Placement) -> (f64, f64) {
    (
        p.col as f64 + p.col_span as f64 / 2.0,
        p.row as f64 + p.row_span as f64 / 2.0,
    )
}

/// Move focus from `current` in `direction`.
///
/// - No current selection (or a stale id that left the board):
///   `Next`/arrows land on the first widget in reading order,
///   `Previous` on the last. Empty board: `None`.
/// - `Next`/`Previous` wrap around the reading order.
/// - Arrows pick the nearest card whose centre lies strictly
///   in that direction, preferring alignment on the cross axis
///   (score = primary distance + 2 * cross-axis distance), and
///   return `current` unchanged at the grid edge instead of
///   wrapping somewhere surprising.
pub fn move_focus(
    board: &Board,
    columns: usize,
    current: Option<u64>,
    direction: FocusDirection,
) -> Option<u64> {
    let order = focus_order(board, columns);
    let first = *order.first()?;
    let Some(current) = current.filter(|id| order.contains(id)) else {
        return Some(match direction {
            FocusDirection::Previous => *order.last().unwrap_or(&first),
            _ => first,
        });
    };
    match direction {
        FocusDirection::Next | FocusDirection::Previous => {
            let pos = order.iter().position(|id| *id == current)?;
            let next = if direction == FocusDirection::Next {
                (pos + 1) % order.len()
            } else {
                (pos + order.len() - 1) % order.len()
            };
            Some(order[next])
        }
        FocusDirection::Left
        | FocusDirection::Right
        | FocusDirection::Up
        | FocusDirection::Down => {
            let placements = board.layout(columns);
            let here = placements.iter().find(|p| p.id == current)?;
            let (hx, hy) = centre(here);
            let mut best: Option<(f64, u64)> = None;
            for p in &placements {
                if p.id == current {
                    continue;
                }
                let (x, y) = centre(p);
                let (primary, cross) = match direction {
                    FocusDirection::Right => (x - hx, (y - hy).abs()),
                    FocusDirection::Left => (hx - x, (y - hy).abs()),
                    FocusDirection::Down => (y - hy, (x - hx).abs()),
                    FocusDirection::Up => (hy - y, (x - hx).abs()),
                    _ => unreachable!(),
                };
                if primary <= 0.0 {
                    continue;
                }
                let score = primary + 2.0 * cross;
                if best.map(|(s, _)| score < s).unwrap_or(true) {
                    best = Some((score, p.id));
                }
            }
            Some(best.map(|(_, id)| id).unwrap_or(current))
        }
    }
}

/// Keep a selection valid after the board changes: keep it if
/// the widget still exists, otherwise fall back to the first
/// widget in reading order (`None` on an empty board). The GUI
/// previously open-coded variants of this after remove/load.
pub fn repair_selection(board: &Board, selected: Option<u64>) -> Option<u64> {
    match selected {
        Some(id) if board.get(id).is_some() => Some(id),
        _ => focus_order(board, BOARD_COLUMNS).first().copied(),
    }
}

/// One card's accessibility descriptor: everything a screen
/// reader or agent needs to name the card without seeing it.
#[derive(Clone, Debug, PartialEq)]
pub struct WidgetAccess {
    pub id: u64,
    /// ARIA-style role for the card container.
    pub role: &'static str,
    /// Spoken label: display title plus kind when they differ,
    /// so two renamed clocks stay distinguishable by kind.
    pub label: String,
    /// Longer description: kind description + data source.
    pub description: String,
    /// 1-based position in reading order.
    pub position: usize,
    /// Total widgets on the board (position-in-set size).
    pub set_size: usize,
    /// 1-based grid cell of the card's top-left corner.
    pub grid_col: usize,
    pub grid_row: usize,
    pub col_span: usize,
    pub row_span: usize,
    pub size_label: &'static str,
    pub data_source: &'static str,
    /// Honest refresh wording ("refreshes every 5s" /
    /// "no live source connected").
    pub refresh_label: String,
}

pub fn access_descriptors(board: &Board, columns: usize) -> Vec<WidgetAccess> {
    let placements = board.layout(columns);
    let order = focus_order(board, columns);
    // set_size is the number of descriptors actually
    // emitted (layout caps placements), not the forged
    // board length.
    let set_size = order
        .iter()
        .filter(|id| board.get(**id).is_some() && placements.iter().any(|p| p.id == **id))
        .count();
    order
        .iter()
        .enumerate()
        .filter_map(|(i, id)| {
            let w = board.get(*id)?;
            let p = placements.iter().find(|p| p.id == *id)?;
            // Sanitise like every other agent/screen-reader
            // label: forged pub titles carried controls, bidi
            // spoofing and unbounded length into descriptors.
            let title = crate::model::sanitise_title(w.display_title());
            let label = if title.is_empty() || title == w.kind.title() {
                w.kind.title().to_string()
            } else {
                format!("{title} ({})", w.kind.title())
            };
            let refresh_label = match w.kind.refresh_interval_secs() {
                Some(1) => "refreshes every second".to_string(),
                Some(secs) if secs >= 120 && secs % 60 == 0 => {
                    format!("refreshes every {} minutes", secs / 60)
                }
                Some(secs) => format!("refreshes every {secs} seconds"),
                None => "no live source connected".to_string(),
            };
            Some(WidgetAccess {
                id: w.id,
                role: "group",
                label,
                description: format!(
                    "{}. Source: {}.",
                    w.kind.description(),
                    w.kind.data_source()
                ),
                position: i + 1,
                set_size,
                grid_col: p.col + 1,
                grid_row: p.row + 1,
                col_span: p.col_span,
                row_span: p.row_span,
                size_label: w.size.label(),
                data_source: w.kind.data_source(),
                refresh_label,
            })
        })
        .collect()
}

/// Layout diagnostics for one packing.
#[derive(Clone, Debug, PartialEq)]
pub struct LayoutReport {
    pub columns: usize,
    pub rows: usize,
    pub widget_count: usize,
    pub occupied_cells: usize,
    pub total_cells: usize,
    /// Empty cells inside the bounding grid, (col, row),
    /// reading order — the holes a smaller widget could fill.
    pub holes: Vec<(usize, usize)>,
    /// Rows beyond the viewport, when a viewport height in
    /// rows was supplied (0 = everything visible / no viewport).
    pub overflow_rows: usize,
}

impl LayoutReport {
    pub fn utilisation_percent(&self) -> u32 {
        if self.total_cells == 0 {
            return 0;
        }
        // Forged report: occupied > total is incoherent;
        // saturate at 100 without overflowing (proof18).
        let pct = (self.occupied_cells as u128 * 100) / self.total_cells as u128;
        pct.min(100) as u32
    }
    pub fn is_compact(&self) -> bool {
        self.holes.is_empty()
    }
}

pub fn layout_report(board: &Board, columns: usize, viewport_rows: Option<usize>) -> LayoutReport {
    let columns = columns.clamp(1, crate::model::MAX_BOARD_COLUMNS);
    let placements = board.layout(columns);
    let rows = placements
        .iter()
        .map(|p| p.row + p.row_span)
        .max()
        .unwrap_or(0);
    let mut occupied = vec![vec![false; columns]; rows];
    let mut occupied_cells = 0usize;
    for p in &placements {
        for r in p.row..p.row + p.row_span {
            for c in p.col..p.col + p.col_span {
                if !occupied[r][c] {
                    occupied[r][c] = true;
                    occupied_cells += 1;
                }
            }
        }
    }
    let mut holes = Vec::new();
    for (r, row) in occupied.iter().enumerate() {
        for (c, cell) in row.iter().enumerate() {
            if !cell {
                holes.push((c, r));
            }
        }
    }
    LayoutReport {
        columns,
        rows,
        widget_count: board.widgets.len(),
        occupied_cells,
        total_cells: rows * columns,
        holes,
        overflow_rows: viewport_rows.map(|v| rows.saturating_sub(v)).unwrap_or(0),
    }
}

/// Validate placements from any source (a future free-form
/// layout, an agent proposal, a hand-edited file) before
/// trusting them: zero spans, out-of-bounds cells, duplicate
/// ids and overlaps are each reported, never panicked on.
pub fn validate_placements(placements: &[Placement], columns: usize) -> Vec<String> {
    // Hostile counts: cap considered placements and reported
    // problems (overlap pairs are quadratic in count).
    const MAX_VALIDATED: usize = 256;
    const MAX_PROBLEMS: usize = 256;
    let mut problems = Vec::new();
    if placements.len() > MAX_VALIDATED {
        problems.push(format!(
            "too many placements ({}); only the first {MAX_VALIDATED} validated, rest truncated",
            placements.len()
        ));
    }
    let placements = &placements[..placements.len().min(MAX_VALIDATED)];
    let mut seen = std::collections::HashSet::new();
    for p in placements {
        if problems.len() >= MAX_PROBLEMS {
            break;
        }
        if !seen.insert(p.id) {
            problems.push(format!("widget {} placed more than once", p.id));
        }
        if p.col_span == 0 || p.row_span == 0 {
            problems.push(format!("widget {} has a zero span", p.id));
        }
        if p.col.saturating_add(p.col_span) > columns {
            problems.push(format!("widget {} extends past column {columns}", p.id));
        }
    }
    'overlaps: for (i, a) in placements.iter().enumerate() {
        for b in &placements[i + 1..] {
            if problems.len() >= MAX_PROBLEMS {
                problems.push("further problems truncated".to_string());
                break 'overlaps;
            }
            let overlap = a.col < b.col.saturating_add(b.col_span)
                && b.col < a.col.saturating_add(a.col_span)
                && a.row < b.row.saturating_add(b.row_span)
                && b.row < a.row.saturating_add(a.row_span);
            if overlap {
                problems.push(format!("widgets {} and {} overlap", a.id, b.id));
            }
        }
    }
    problems
}

/// If reordering the board would pack into fewer rows, return
/// a suggested board order (widget ids) that does so; `None`
/// when the current order is already as compact as the
/// strategies tried. Pure suggestion — applying it (via
/// move operations) stays the caller's explicit choice.
///
/// Strategies: largest-area-first and tallest-first, both
/// stable so equal widgets keep their relative order. First-fit
/// packing is order-sensitive, so this is a heuristic, not an
/// optimiser; it never suggests a worse layout.
pub fn compaction_suggestion(board: &Board, columns: usize) -> Option<Vec<u64>> {
    let current_rows = board.layout_rows(columns);
    if current_rows <= 1 || board.widgets.len() < 2 {
        return None;
    }
    let mut best: Option<(usize, Vec<u64>)> = None;
    for key in 0..2 {
        let mut widgets = board.widgets.clone();
        // Stable sort, descending by the strategy key.
        widgets.sort_by_key(|w| {
            let (cs, rs) = w.size.span();
            let rank = if key == 0 { cs * rs } else { rs * 10 + cs };
            std::cmp::Reverse(rank)
        });
        let candidate = Board {
            widgets,
            next_id: board.next_id,
        };
        let rows = candidate.layout_rows(columns);
        if rows < current_rows && best.as_ref().map(|(r, _)| rows < *r).unwrap_or(true) {
            best = Some((rows, candidate.widgets.iter().map(|w| w.id).collect()));
        }
    }
    best.map(|(_, order)| order)
}

/// Board-level health summary for status lines and agents.
#[derive(Clone, Debug, PartialEq)]
pub struct BoardHealth {
    pub widget_count: usize,
    pub capacity: usize,
    pub is_full: bool,
    /// Widgets with no live provider (none of the shipped
    /// kinds today; weather is Open-Meteo, media is MPRIS) —
    /// named so a status line never implies they are live.
    pub providerless_ids: Vec<u64>,
    /// Notes widgets with neither a note nor any to-do.
    pub empty_notes_ids: Vec<u64>,
    /// Display titles used by more than one widget (sorted,
    /// each once) — indistinguishable cards in lists/audit.
    pub duplicate_titles: Vec<String>,
    pub kinds_present: Vec<WidgetKind>,
    pub kinds_missing: Vec<WidgetKind>,
    /// (done, total) across every notes widget's to-do list.
    pub todo_progress: (usize, usize),
}

pub fn board_health(board: &Board) -> BoardHealth {
    let mut titles: Vec<String> = board
        .widgets
        .iter()
        .map(|w| w.display_title().to_string())
        .collect();
    titles.sort();
    let mut duplicate_titles: Vec<String> = Vec::new();
    for pair in titles.windows(2) {
        if pair[0] == pair[1] && duplicate_titles.last() != Some(&pair[0]) {
            duplicate_titles.push(pair[0].clone());
        }
    }
    let (mut done, mut total) = (0usize, 0usize);
    for w in &board.widgets {
        for t in &w.config.todos {
            total += 1;
            if t.done {
                done += 1;
            }
        }
    }
    BoardHealth {
        widget_count: board.widgets.len(),
        capacity: MAX_WIDGETS,
        is_full: board.widgets.len() >= MAX_WIDGETS,
        providerless_ids: board
            .widgets
            .iter()
            .filter(|w| w.kind.refresh_interval_secs().is_none())
            .map(|w| w.id)
            .collect(),
        empty_notes_ids: board
            .widgets
            .iter()
            .filter(|w| {
                w.kind == WidgetKind::Notes
                    && w.config.note.trim().is_empty()
                    && w.config.todos.is_empty()
            })
            .map(|w| w.id)
            .collect(),
        duplicate_titles,
        kinds_present: WidgetKind::ALL
            .iter()
            .copied()
            .filter(|k| board.count_kind(*k) > 0)
            .collect(),
        kinds_missing: WidgetKind::ALL
            .iter()
            .copied()
            .filter(|k| board.count_kind(*k) == 0)
            .collect(),
        todo_progress: (done, total),
    }
}

/// Scroll offset (pixels) that brings grid row `row` (spanning
/// `row_span` rows of `row_h` with `gap` between) into a
/// viewport of `viewport_h`, moving as little as possible from
/// `current_scroll` and never scrolling past the content end.
/// Keyboard focus following uses this so arrowing to an
/// off-screen card scrolls exactly enough, not to the top.
pub fn scroll_offset_for_row(
    row: usize,
    row_span: usize,
    total_rows: usize,
    row_h: f32,
    gap: f32,
    viewport_h: f32,
    current_scroll: f32,
) -> f32 {
    if row_h <= 0.0 || viewport_h <= 0.0 || total_rows == 0 {
        return 0.0;
    }
    let pitch = row_h + gap.max(0.0);
    let top = row as f32 * pitch;
    let bottom = top + row_span.max(1) as f32 * row_h + (row_span.max(1) - 1) as f32 * gap.max(0.0);
    let content_h = total_rows as f32 * row_h + (total_rows - 1) as f32 * gap.max(0.0);
    let max_scroll = (content_h - viewport_h).max(0.0);
    let mut scroll = current_scroll.clamp(0.0, max_scroll);
    if top < scroll {
        scroll = top;
    } else if bottom > scroll + viewport_h {
        // Card taller than the viewport: align its top.
        scroll = if bottom - top > viewport_h {
            top
        } else {
            bottom - viewport_h
        };
    }
    scroll.clamp(0.0, max_scroll)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{TodoItem, WidgetConfig, WidgetSize};

    #[test]
    fn focus_order_is_reading_order_not_board_order() {
        // Wide first, then two smalls backfilled beside a large:
        // board order and reading order diverge after packing.
        let mut board = Board::new();
        let a = board.add(WidgetKind::Battery).unwrap(); // small 1x1
        let b = board.add(WidgetKind::Clock).unwrap(); // large 2x2
        let c = board.add(WidgetKind::Network).unwrap(); // small, backfills
        board.resize(a, WidgetSize::Small).unwrap();
        let order = focus_order(&board, BOARD_COLUMNS);
        assert_eq!(order.len(), 3);
        // Row 0 left-to-right, then row 1.
        let placements = board.layout(BOARD_COLUMNS);
        let mut expect = placements.clone();
        expect.sort_by_key(|p| (p.row, p.col));
        assert_eq!(order, expect.iter().map(|p| p.id).collect::<Vec<_>>());
        assert!(order.contains(&a) && order.contains(&b) && order.contains(&c));
        // Starter board: clock anchors reading order.
        let starter = Board::starter();
        assert_eq!(focus_order(&starter, 4)[0], starter.widgets[0].id);
        assert!(focus_order(&Board::new(), 4).is_empty());
    }

    #[test]
    fn next_previous_wrap_and_stale_selection_recovers() {
        let board = Board::starter();
        let order = focus_order(&board, 4);
        assert_eq!(
            move_focus(&board, 4, Some(order[0]), FocusDirection::Next),
            Some(order[1])
        );
        assert_eq!(
            move_focus(
                &board,
                4,
                Some(*order.last().unwrap()),
                FocusDirection::Next
            ),
            Some(order[0]),
            "next wraps"
        );
        assert_eq!(
            move_focus(&board, 4, Some(order[0]), FocusDirection::Previous),
            Some(*order.last().unwrap()),
            "previous wraps"
        );
        assert_eq!(
            move_focus(&board, 4, None, FocusDirection::Next),
            Some(order[0])
        );
        assert_eq!(
            move_focus(&board, 4, Some(999_999), FocusDirection::Previous),
            Some(*order.last().unwrap())
        );
        assert_eq!(
            move_focus(&Board::new(), 4, None, FocusDirection::Next),
            None
        );
        assert_eq!(repair_selection(&board, Some(order[2])), Some(order[2]));
        assert_eq!(repair_selection(&board, Some(999_999)), Some(order[0]));
        assert_eq!(repair_selection(&Board::new(), Some(1)), None);
    }

    #[test]
    fn arrow_navigation_is_spatial_and_stops_at_edges() {
        // 2x2 grid of small widgets: ids in reading order.
        let mut board = Board::new();
        let mut ids = Vec::new();
        for _ in 0..4 {
            let id = board.add(WidgetKind::Battery).unwrap();
            board.resize(id, WidgetSize::Small).unwrap();
            ids.push(id);
        }
        // columns=2: [0,1] / [2,3]
        assert_eq!(
            move_focus(&board, 2, Some(ids[0]), FocusDirection::Right),
            Some(ids[1])
        );
        assert_eq!(
            move_focus(&board, 2, Some(ids[0]), FocusDirection::Down),
            Some(ids[2])
        );
        assert_eq!(
            move_focus(&board, 2, Some(ids[3]), FocusDirection::Up),
            Some(ids[1])
        );
        assert_eq!(
            move_focus(&board, 2, Some(ids[3]), FocusDirection::Left),
            Some(ids[2])
        );
        // Edges: stay put, never wrap.
        assert_eq!(
            move_focus(&board, 2, Some(ids[0]), FocusDirection::Left),
            Some(ids[0])
        );
        assert_eq!(
            move_focus(&board, 2, Some(ids[0]), FocusDirection::Up),
            Some(ids[0])
        );
        assert_eq!(
            move_focus(&board, 2, Some(ids[3]), FocusDirection::Down),
            Some(ids[3])
        );
        // Round trip right-then-left returns home on the starter board.
        let starter = Board::starter();
        let start = focus_order(&starter, 4)[0];
        let right = move_focus(&starter, 4, Some(start), FocusDirection::Right).unwrap();
        assert_ne!(right, start);
        assert_eq!(
            move_focus(&starter, 4, Some(right), FocusDirection::Left),
            Some(start)
        );
    }

    #[test]
    fn access_descriptors_name_every_card_honestly() {
        let mut board = Board::starter();
        board.widgets[0].config.title = "Studio".into();
        let desc = access_descriptors(&board, 4);
        assert_eq!(desc.len(), 8);
        assert_eq!(desc[0].label, "Studio (Clock)");
        assert_eq!(desc[0].position, 1);
        assert_eq!(desc[0].set_size, 8);
        assert_eq!((desc[0].grid_col, desc[0].grid_row), (1, 1));
        assert_eq!((desc[0].col_span, desc[0].row_span), (2, 2));
        assert!(desc[0].refresh_label.contains("second"));
        // Weather/media name their real cadence.
        for d in &desc {
            let w = board.get(d.id).unwrap();
            match w.kind {
                WidgetKind::Weather => {
                    assert_eq!(d.refresh_label, "refreshes every 30 minutes")
                }
                WidgetKind::Media => {
                    assert_eq!(d.refresh_label, "refreshes every 2 seconds")
                }
                _ => {}
            }
            assert!(!d.description.is_empty() && !d.data_source.is_empty());
            assert_eq!(d.role, "group");
        }
        // Positions are a permutation of 1..=8.
        let mut positions: Vec<usize> = desc.iter().map(|d| d.position).collect();
        positions.sort_unstable();
        assert_eq!(positions, (1..=8).collect::<Vec<_>>());
        assert!(access_descriptors(&Board::new(), 4).is_empty());
    }

    #[test]
    fn layout_report_counts_holes_and_overflow() {
        let starter = Board::starter();
        let report = layout_report(&starter, 4, Some(3));
        assert_eq!(report.rows, 4);
        assert_eq!(report.overflow_rows, 1);
        assert_eq!(report.widget_count, 8);
        assert_eq!(
            report.occupied_cells + report.holes.len(),
            report.total_cells
        );
        assert!(report.utilisation_percent() <= 100);
        // A single small widget: 1 row, 3 holes, 25% used.
        let mut board = Board::new();
        let id = board.add(WidgetKind::Battery).unwrap();
        board.resize(id, WidgetSize::Small).unwrap();
        let report = layout_report(&board, 4, None);
        assert_eq!(
            (report.rows, report.holes.len(), report.overflow_rows),
            (1, 3, 0)
        );
        assert_eq!(report.utilisation_percent(), 25);
        assert!(!report.is_compact());
        // Empty board and hostile column counts stay sane.
        let report = layout_report(&Board::new(), usize::MAX, Some(2));
        assert_eq!(
            (
                report.rows,
                report.total_cells,
                report.utilisation_percent()
            ),
            (0, 0, 0)
        );
        assert!(report.columns <= crate::model::MAX_BOARD_COLUMNS);
    }

    #[test]
    fn validate_placements_reports_every_problem_kind() {
        let good = Board::starter().layout(4);
        assert!(validate_placements(&good, 4).is_empty());
        let bad = vec![
            Placement {
                id: 1,
                col: 0,
                row: 0,
                col_span: 2,
                row_span: 2,
            },
            Placement {
                id: 1,
                col: 3,
                row: 0,
                col_span: 2,
                row_span: 1,
            }, // dup + overflow
            Placement {
                id: 2,
                col: 1,
                row: 1,
                col_span: 1,
                row_span: 1,
            }, // overlaps 1
            Placement {
                id: 3,
                col: 0,
                row: 5,
                col_span: 0,
                row_span: 1,
            }, // zero span
        ];
        let problems = validate_placements(&bad, 4);
        assert!(
            problems.iter().any(|p| p.contains("more than once")),
            "{problems:?}"
        );
        assert!(
            problems.iter().any(|p| p.contains("extends past")),
            "{problems:?}"
        );
        assert!(
            problems.iter().any(|p| p.contains("overlap")),
            "{problems:?}"
        );
        assert!(
            problems.iter().any(|p| p.contains("zero span")),
            "{problems:?}"
        );
    }

    #[test]
    fn compaction_suggestion_only_when_it_saves_rows() {
        // Small, large, medium, small fragments the grid into
        // 3 rows; largest-first packs the same widgets in 2.
        let mut board = Board::new();
        let a = board.add(WidgetKind::Battery).unwrap();
        board.resize(a, WidgetSize::Small).unwrap();
        let b = board.add(WidgetKind::Clock).unwrap();
        board.resize(b, WidgetSize::Large).unwrap();
        let c = board.add(WidgetKind::System).unwrap();
        board.resize(c, WidgetSize::Medium).unwrap();
        let d = board.add(WidgetKind::Network).unwrap();
        board.resize(d, WidgetSize::Small).unwrap();
        assert_eq!(board.layout_rows(4), 3);
        let before = board.layout_rows(4);
        let suggestion = compaction_suggestion(&board, 4).expect("suggestion");
        assert_eq!(suggestion.len(), 4);
        // Applying the suggestion really saves rows and keeps ids.
        let mut reordered = board.clone();
        reordered
            .widgets
            .sort_by_key(|w| suggestion.iter().position(|id| *id == w.id).unwrap());
        assert!(reordered.layout_rows(4) < before);
        // Already-compact and trivial boards suggest nothing.
        assert_eq!(compaction_suggestion(&Board::starter(), 4), None);
        assert_eq!(compaction_suggestion(&Board::new(), 4), None);
    }

    #[test]
    fn board_health_names_empty_and_duplicates() {
        let mut board = Board::starter();
        let health = board_health(&board);
        assert_eq!(health.widget_count, 8);
        assert!(!health.is_full);
        assert!(health.providerless_ids.is_empty(), "all kinds have sources");
        assert_eq!(health.empty_notes_ids.len(), 1);
        assert!(health.duplicate_titles.is_empty());
        assert_eq!(health.kinds_present.len(), 8);
        assert!(health.kinds_missing.is_empty());
        assert_eq!(health.todo_progress, (0, 0));
        // Duplicate a clock (title gains " copy"), then rename
        // both the same and add to-dos.
        let clock = board.widgets[0].id;
        let copy = board.duplicate(clock).unwrap();
        board.get_mut(clock).unwrap().config.title = "Twin".into();
        board.get_mut(copy).unwrap().config.title = "Twin".into();
        let notes = board
            .widgets
            .iter()
            .find(|w| w.kind == WidgetKind::Notes)
            .unwrap()
            .id;
        board
            .configure(
                notes,
                WidgetConfig {
                    note: "hi".into(),
                    todos: vec![
                        TodoItem {
                            text: "a".into(),
                            done: true,
                        },
                        TodoItem {
                            text: "b".into(),
                            done: false,
                        },
                    ],
                    ..WidgetConfig::default()
                },
            )
            .unwrap();
        let health = board_health(&board);
        assert_eq!(health.duplicate_titles, ["Twin"]);
        assert!(health.empty_notes_ids.is_empty());
        assert_eq!(health.todo_progress, (1, 2));
        let empty = board_health(&Board::new());
        assert_eq!(empty.kinds_missing.len(), 8);
        assert_eq!(empty.capacity, MAX_WIDGETS);
    }

    #[test]
    fn scroll_offset_moves_minimally_and_clamps() {
        // 10 rows of 100px, no gap, 300px viewport.
        assert_eq!(scroll_offset_for_row(0, 1, 10, 100.0, 0.0, 300.0, 0.0), 0.0);
        assert_eq!(
            scroll_offset_for_row(2, 1, 10, 100.0, 0.0, 300.0, 0.0),
            0.0,
            "already visible"
        );
        assert_eq!(
            scroll_offset_for_row(3, 1, 10, 100.0, 0.0, 300.0, 0.0),
            100.0
        );
        assert_eq!(
            scroll_offset_for_row(9, 1, 10, 100.0, 0.0, 300.0, 0.0),
            700.0,
            "clamped to end"
        );
        assert_eq!(
            scroll_offset_for_row(0, 1, 10, 100.0, 0.0, 300.0, 700.0),
            0.0,
            "scrolls up"
        );
        // Card taller than viewport aligns its top.
        assert_eq!(
            scroll_offset_for_row(5, 4, 10, 100.0, 0.0, 300.0, 0.0),
            500.0
        );
        // Degenerate geometry never panics or goes negative.
        assert_eq!(scroll_offset_for_row(3, 1, 0, 100.0, 0.0, 300.0, 50.0), 0.0);
        assert_eq!(scroll_offset_for_row(3, 1, 10, 0.0, 0.0, 300.0, 50.0), 0.0);
        assert_eq!(
            scroll_offset_for_row(3, 1, 10, 100.0, 10.0, 300.0, -50.0),
            130.0
        );
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn validate_placements_hostile_coordinates_no_panic() {
        let problems = validate_placements(
            &[
                Placement {
                    id: 1,
                    col: 0,
                    row: 0,
                    col_span: 1,
                    row_span: 1,
                },
                Placement {
                    id: 2,
                    col: usize::MAX,
                    row: usize::MAX,
                    col_span: 1,
                    row_span: 1,
                },
            ],
            4,
        );
        assert!(!problems.is_empty());
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_access_descriptors_sanitise_forged_titles_and_set_size() {
        let mut board = Board::starter();
        board.widgets[0].config.title = format!("evil\n\u{1b}[31m\u{202e}{}", "x".repeat(500));
        let extra = board.widgets[0].clone();
        for i in 0..500u64 {
            let mut w = extra.clone();
            w.id = 100_000 + i;
            board.widgets.push(w);
        }
        let descriptors = access_descriptors(&board, 4);
        assert!(!descriptors.is_empty());
        assert!(descriptors.iter().all(|d| d.set_size == descriptors.len()));
        let label = &descriptors[0].label;
        assert!(
            !label.contains('\n') && !label.contains('\u{1b}') && !label.contains('\u{202e}'),
            "{label:?}"
        );
        assert!(
            label.chars().count() <= 200,
            "label {} chars",
            label.chars().count()
        );
    }
    #[test]
    fn proof7_validate_placements_bounded_on_hostile_count() {
        let placements: Vec<Placement> = (0..5_000u64)
            .map(|id| Placement {
                id,
                col: 0,
                row: 0,
                col_span: 1,
                row_span: 1,
            })
            .collect();
        let problems = validate_placements(&placements, 4);
        assert!(problems.len() <= 300, "{} problems", problems.len());
        assert!(
            problems
                .iter()
                .any(|p| p.contains("truncated") || p.contains("too many")),
            "{problems:?}"
        );
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_utilisation_forged_report_never_over_100_or_overflows() {
        let report = LayoutReport {
            columns: 1,
            rows: 1,
            widget_count: 1,
            occupied_cells: usize::MAX / 2,
            total_cells: 10,
            holes: Vec::new(),
            overflow_rows: 0,
        };
        assert!(report.utilisation_percent() <= 100);
        assert!(!report.is_compact() || report.holes.is_empty());
    }
}
