//! Breadcrumbs + sticky-scroll models (Leap-6).
//!
//! The outline (`outline.rs`) lists symbols and folding
//! (`folding.rs`) knows block ranges, but the two navigation
//! surfaces built on top of them were missing:
//!
//! - [`breadcrumb_trail`]: the `mod › impl › fn` path shown
//!   above the editor for the caret line, derived from outline
//!   depth. Also [`symbol_range`], [`children_of`],
//!   [`siblings_of`] and [`next_sibling`] / [`prev_sibling`]
//!   for breadcrumb dropdowns and "go to next symbol at this
//!   level" commands.
//! - [`sticky_lines`]: VS Code's sticky scroll — the enclosing
//!   block-opening lines pinned to the top of the viewport so
//!   you always see which function/branch you are inside.
//!   Computed from fold ranges: every fold that starts above
//!   the viewport top and ends at or below it contributes its
//!   start line, outermost first, capped so the pinned stack
//!   never eats the viewport.
//!
//! Both are pure functions over the already-computed outline /
//! fold vectors, so they cost nothing per frame beyond a scan
//! of capped inputs. Hostile-input rules: unsorted or
//! depth-inconsistent outline items (a host bug, or a future
//! outline source) degrade to a sane trail instead of panicking
//! or looping; every output is capped.

use crate::folding::FoldRange;
use crate::outline::OutlineItem;

/// Cap on breadcrumb trail length.
pub const MAX_TRAIL: usize = 16;
/// Cap on sticky lines pinned at once.
pub const MAX_STICKY: usize = 8;
/// Cap on children/siblings returned.
pub const MAX_RELATIVES: usize = 500;

/// One breadcrumb: an outline item on the caret's path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crumb {
    /// Index into the outline slice it came from.
    pub index: usize,
    pub name: String,
    pub badge: &'static str,
    pub line: usize,
    pub depth: usize,
}

/// The symbol path governing `line`: the last outline item at
/// or above it, plus its ancestors (nearest preceding items of
/// strictly smaller depth). Outermost first. Empty when the
/// line precedes every symbol.
pub fn breadcrumb_trail(items: &[OutlineItem], line: usize) -> Vec<Crumb> {
    let Some(mut at) = items.iter().rposition(|it| it.line <= line) else {
        return Vec::new();
    };
    let mut trail = vec![crumb(items, at)];
    let mut depth = items[at].depth;
    while depth > 0 && trail.len() < MAX_TRAIL {
        // Nearest preceding item with strictly smaller depth.
        let mut found = None;
        while at > 0 {
            at -= 1;
            // An ancestor must govern this line: in an
            // unsorted outline a preceding item can start
            // after the caret and is not on its path.
            if items[at].depth < depth && items[at].line <= line {
                found = Some(at);
                break;
            }
        }
        let Some(parent) = found else { break };
        depth = items[parent].depth;
        trail.push(crumb(items, parent));
        at = parent;
    }
    trail.reverse();
    trail
}

fn crumb(items: &[OutlineItem], index: usize) -> Crumb {
    let item = &items[index];
    Crumb {
        index,
        // Cap forged names at the outline's own cap instead
        // of cloning them whole (proof18).
        name: item
            .name
            .chars()
            .take(crate::outline::MAX_SYMBOL_NAME_CHARS)
            .collect(),
        badge: item.kind.badge(),
        line: item.line,
        depth: item.depth,
    }
}

/// Render a trail as `a › b › c` for the status/breadcrumb bar.
/// Names are already sanitised by the outline; the result is
/// capped so a deep trail cannot flood the bar.
pub fn trail_label(trail: &[Crumb]) -> String {
    // Bound the work by the 200-char cap itself: a forged
    // crumb name can be arbitrarily long, so never copy or
    // count past the remaining budget.
    let mut out = String::new();
    let mut used = 0usize;
    for (i, crumb) in trail.iter().enumerate() {
        if i > 0 {
            if used + 3 >= 200 {
                break;
            }
            out.push_str(" › ");
            used += 3;
        }
        let part: String = crumb.name.chars().take(200 - used).collect();
        used += part.chars().count();
        out.push_str(&part);
        if used >= 200 {
            break;
        }
    }
    out
}

/// (start, end) lines a symbol governs: from its line to just
/// before the next item of depth <= its own, or `total_lines`
/// (exclusive) when it runs to the document end. `None` for an
/// out-of-range index.
pub fn symbol_range(
    items: &[OutlineItem],
    index: usize,
    total_lines: usize,
) -> Option<(usize, usize)> {
    let item = items.get(index)?;
    let end = items[index + 1..]
        .iter()
        .find(|next| next.depth <= item.depth)
        .map(|next| next.line)
        .unwrap_or(total_lines);
    // Clamp to the document: a next symbol past EOF (stale
    // outline) must not extend the range past total_lines.
    Some((
        item.line,
        end.min(total_lines.max(item.line)).max(item.line),
    ))
}

/// Direct children of a symbol: following items one depth
/// deeper, up to the end of its range. Capped.
pub fn children_of(items: &[OutlineItem], index: usize) -> Vec<Crumb> {
    let Some(item) = items.get(index) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, next) in items.iter().enumerate().skip(index + 1) {
        if next.depth <= item.depth {
            break;
        }
        if next.depth == item.depth.saturating_add(1) {
            out.push(crumb(items, i));
            if out.len() >= MAX_RELATIVES {
                break;
            }
        }
    }
    out
}

/// Siblings of a symbol (same depth, same parent span),
/// including itself, in document order. Capped.
pub fn siblings_of(items: &[OutlineItem], index: usize) -> Vec<Crumb> {
    let Some(item) = items.get(index) else {
        return Vec::new();
    };
    // Parent span: nearest preceding shallower item bounds the
    // search on the left; the next shallower item bounds right.
    let left_bound = (0..index)
        .rev()
        .find(|&i| items[i].depth < item.depth)
        .map(|i| i + 1)
        .unwrap_or(0);
    let mut out = Vec::new();
    for i in left_bound..items.len() {
        if items[i].depth < item.depth {
            break;
        }
        if items[i].depth == item.depth {
            out.push(crumb(items, i));
            if out.len() >= MAX_RELATIVES {
                break;
            }
        }
    }
    out
}

/// Index of the next symbol at the same depth within the same
/// parent (for "next method" navigation), if any.
pub fn next_sibling(items: &[OutlineItem], index: usize) -> Option<usize> {
    let item = items.get(index)?;
    for (i, next) in items.iter().enumerate().skip(index + 1) {
        if next.depth < item.depth {
            return None;
        }
        if next.depth == item.depth {
            return Some(i);
        }
    }
    None
}

/// Index of the previous sibling, if any.
pub fn prev_sibling(items: &[OutlineItem], index: usize) -> Option<usize> {
    let item = items.get(index)?;
    let mut i = index;
    while i > 0 {
        i -= 1;
        if items[i].depth < item.depth {
            return None;
        }
        if items[i].depth == item.depth {
            return Some(i);
        }
    }
    None
}

/// One pinned sticky-scroll line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StickyLine {
    pub line: usize,
    pub level: usize,
    /// Lines the block spans (for the "… N lines" hint).
    pub span: usize,
}

/// Sticky-scroll lines for a viewport whose first visible line
/// is `top_line`: start lines of folds that open above the
/// viewport and close at or below it, outermost first. The
/// viewport's own first line is not pinned (it is already
/// visible). At most `max_sticky` lines (clamped to
/// [`MAX_STICKY`]); when deeper nesting exceeds the cap the
/// *innermost* lines win, since they name the immediate block.
pub fn sticky_lines(folds: &[FoldRange], top_line: usize, max_sticky: usize) -> Vec<StickyLine> {
    let cap = max_sticky.min(MAX_STICKY);
    if cap == 0 || top_line == 0 {
        return Vec::new();
    }
    let mut enclosing: Vec<StickyLine> = folds
        .iter()
        .filter(|f| f.start_line < top_line && f.end_line >= top_line)
        .map(|f| StickyLine {
            line: f.start_line,
            level: f.level,
            span: f.end_line.saturating_sub(f.start_line).saturating_add(1),
        })
        .collect();
    // Outermost first: by start line, then level. Duplicate
    // start lines (a brace fold and an indent fold on the same
    // line) collapse to the shallowest.
    enclosing.sort_by_key(|s| (s.line, s.level));
    enclosing.dedup_by_key(|s| s.line);
    if enclosing.len() > cap {
        enclosing.drain(..enclosing.len() - cap);
    }
    enclosing
}

/// How many viewport rows sticky lines will occupy, never more
/// than a third of the viewport (VS Code's rule), so a short
/// window is not all pinned headers.
pub fn sticky_budget(viewport_rows: usize, max_sticky: usize) -> usize {
    max_sticky.min(MAX_STICKY).min(viewport_rows / 3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folding::FoldKind;
    use crate::outline::SymbolKind;

    fn item(name: &str, line: usize, depth: usize) -> OutlineItem {
        OutlineItem {
            name: name.to_string(),
            kind: SymbolKind::Function,
            line,
            depth,
        }
    }

    fn sample() -> Vec<OutlineItem> {
        vec![
            item("mod app", 0, 0),
            item("struct Editor", 2, 1),
            item("impl Editor", 6, 1),
            item("fn open", 7, 2),
            item("fn close", 20, 2),
            item("fn main", 30, 0),
        ]
    }

    #[test]
    fn trail_walks_ancestors() {
        let items = sample();
        let trail = breadcrumb_trail(&items, 25);
        let names: Vec<&str> = trail.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["mod app", "impl Editor", "fn close"]);
        assert_eq!(trail_label(&trail), "mod app › impl Editor › fn close");
        // Before the first symbol: empty. On a symbol: itself.
        assert!(breadcrumb_trail(&items, 0).len() == 1);
        let items = vec![item("later", 10, 0)];
        assert!(breadcrumb_trail(&items, 3).is_empty());
    }

    #[test]
    fn trail_survives_depth_gaps() {
        // Depth jumps 0 -> 3 (hostile/inconsistent outline):
        // trail still terminates with the shallow ancestor.
        let items = vec![item("a", 0, 0), item("deep", 5, 3)];
        let trail = breadcrumb_trail(&items, 9);
        assert_eq!(trail.len(), 2);
        assert_eq!(trail[0].name, "a");
    }

    #[test]
    fn symbol_ranges_and_relatives() {
        let items = sample();
        assert_eq!(symbol_range(&items, 2, 40), Some((6, 30))); // impl
        assert_eq!(symbol_range(&items, 3, 40), Some((7, 20))); // fn open
        assert_eq!(symbol_range(&items, 5, 40), Some((30, 40))); // fn main
        assert_eq!(symbol_range(&items, 99, 40), None);

        let children = children_of(&items, 2);
        assert_eq!(children.len(), 2);
        assert_eq!(children[0].name, "fn open");
        assert!(children_of(&items, 3).is_empty());

        let siblings = siblings_of(&items, 3);
        assert_eq!(siblings.len(), 2);
        assert_eq!(next_sibling(&items, 3), Some(4));
        assert_eq!(next_sibling(&items, 4), None);
        assert_eq!(prev_sibling(&items, 4), Some(3));
        assert_eq!(prev_sibling(&items, 3), None);
        // Top-level siblings span the whole document.
        assert_eq!(siblings_of(&items, 0).len(), 2);
    }

    fn fold(start: usize, end: usize, level: usize) -> FoldRange {
        FoldRange {
            start_line: start,
            end_line: end,
            level,
            kind: FoldKind::Brace,
            fingerprint: 1,
        }
    }

    #[test]
    fn sticky_lines_pin_enclosing_blocks() {
        let folds = vec![
            fold(0, 50, 0),
            fold(5, 40, 1),
            fold(10, 20, 2),
            fold(60, 70, 0),
        ];
        let sticky = sticky_lines(&folds, 15, 8);
        let lines: Vec<usize> = sticky.iter().map(|s| s.line).collect();
        assert_eq!(lines, vec![0, 5, 10]);
        assert_eq!(sticky[2].span, 11);
        // Viewport at a block start does not pin that block.
        let sticky = sticky_lines(&folds, 10, 8);
        let lines: Vec<usize> = sticky.iter().map(|s| s.line).collect();
        assert_eq!(lines, vec![0, 5]);
        // Past every fold: nothing pinned.
        assert!(sticky_lines(&folds, 100, 8).is_empty());
        assert!(sticky_lines(&folds, 0, 8).is_empty());
    }

    #[test]
    fn sticky_cap_keeps_innermost_and_dedupes() {
        let folds: Vec<FoldRange> = (0..12).map(|i| fold(i, 100 - i, i)).collect();
        let sticky = sticky_lines(&folds, 50, 3);
        let lines: Vec<usize> = sticky.iter().map(|s| s.line).collect();
        assert_eq!(lines, vec![9, 10, 11]);
        // Duplicate start lines collapse.
        let folds = vec![fold(0, 50, 0), fold(0, 50, 1)];
        assert_eq!(sticky_lines(&folds, 10, 8).len(), 1);
        assert_eq!(sticky_budget(30, 8), 8);
        assert_eq!(sticky_budget(9, 8), 3);
        assert_eq!(sticky_budget(2, 8), 0);
    }

    #[test]
    fn proof5_children_of_max_depth_does_not_overflow() {
        // Hostile outline depth at usize::MAX: no children,
        // no overflow (saturating child-depth check).
        let items = vec![item("a", 0, usize::MAX), item("b", 1, usize::MAX)];
        assert!(children_of(&items, 0).is_empty());
        // Huge names must not make the label quadratic / unbounded.
        let trail: Vec<Crumb> = (0..MAX_TRAIL)
            .map(|i| Crumb {
                index: i,
                name: "x".repeat(200_000),
                badge: "fn",
                line: i,
                depth: i,
            })
            .collect();
        assert!(trail_label(&trail).chars().count() <= 200);
    }
    #[test]
    fn proof12_trail_skips_future_ancestor() {
        let items = vec![
            item("mod", 0, 0),
            item("fn later", 10, 1),
            item("inner", 5, 2),
        ];
        let names: Vec<String> = breadcrumb_trail(&items, 6)
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(names, vec!["mod".to_string(), "inner".to_string()]);
    }
    #[test]
    fn proof12_symbol_range_clamped_to_total_lines() {
        let items = vec![item("a", 0, 0), item("b", 100, 0)];
        assert_eq!(symbol_range(&items, 0, 5), Some((0, 5)));
    }
}
