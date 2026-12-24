//! Flex layout: row/column, gap, padding, flex-grow, fixed/intrinsic sizes.
//! Two passes: `measure` (bottom-up intrinsic size) and `arrange`
//! (top-down rect assignment).

use foundation::{Rect, Size};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Row,
    Column,
}

/// Cross-axis placement of children inside the container.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Align {
    /// Fill the cross axis (historical behaviour).
    #[default]
    Stretch,
    Start,
    Center,
    End,
}

/// Main-axis distribution of leftover space when no child grows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Justify {
    #[default]
    Start,
    Center,
    End,
    /// Equal extra space between children (not at the edges).
    SpaceBetween,
    /// Equal extra space around every child.
    SpaceAround,
}

fn sane(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1_000_000.0)
    } else {
        0.0
    }
}
fn sane_coord(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(-1_000_000.0, 1_000_000.0)
    } else {
        0.0
    }
}
/// Recursion bound: layout trees come from app code, but a
/// pathological/generated tree must not stack-overflow measure.
const MAX_LAYOUT_DEPTH: usize = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Edges {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl Edges {
    pub fn all(v: f32) -> Self {
        Self {
            left: v,
            top: v,
            right: v,
            bottom: v,
        }
    }
    pub fn horizontal(&self) -> f32 {
        sane(self.left) + sane(self.right)
    }
    pub fn vertical(&self) -> f32 {
        sane(self.top) + sane(self.bottom)
    }
}

/// A layout node. Leaves carry an intrinsic size; containers lay out children.
#[derive(Clone, Debug)]
pub struct LayoutNode {
    pub direction: Direction,
    pub gap: f32,
    pub padding: Edges,
    /// Share of leftover main-axis space; 0 = intrinsic/fixed size.
    pub flex_grow: f32,
    /// Explicit main/cross size overrides (None = auto).
    pub width: Option<f32>,
    pub height: Option<f32>,
    pub intrinsic: Size,
    pub children: Vec<LayoutNode>,
    pub align: Align,
    pub justify: Justify,
    /// Assigned by `arrange`.
    pub rect: Rect,
}

impl LayoutNode {
    pub fn leaf(intrinsic: Size) -> Self {
        Self {
            direction: Direction::Row,
            gap: 0.0,
            padding: Edges::default(),
            flex_grow: 0.0,
            width: None,
            height: None,
            intrinsic,
            children: Vec::new(),
            align: Align::Stretch,
            justify: Justify::Start,
            rect: Rect::ZERO,
        }
    }

    pub fn container(direction: Direction, children: Vec<LayoutNode>) -> Self {
        Self {
            direction,
            children,
            ..Self::leaf(Size::ZERO)
        }
    }

    pub fn with_gap(mut self, gap: f32) -> Self {
        self.gap = gap;
        self
    }
    pub fn with_padding(mut self, padding: Edges) -> Self {
        self.padding = padding;
        self
    }
    pub fn with_flex(mut self, grow: f32) -> Self {
        self.flex_grow = grow;
        self
    }
    pub fn with_size(mut self, width: f32, height: f32) -> Self {
        self.width = Some(sane(width));
        self.height = Some(sane(height));
        self
    }
    pub fn with_align(mut self, align: Align) -> Self {
        self.align = align;
        self
    }
    pub fn with_justify(mut self, justify: Justify) -> Self {
        self.justify = justify;
        self
    }
    /// Total node count (iterative, depth-capped).
    pub fn node_count(&self) -> usize {
        let mut count = 0usize;
        let mut stack = vec![(self, 0usize)];
        while let Some((node, depth)) = stack.pop() {
            count += 1;
            if depth < MAX_LAYOUT_DEPTH {
                stack.extend(node.children.iter().map(|c| (c, depth + 1)));
            }
        }
        count
    }

    fn is_row(&self) -> bool {
        self.direction == Direction::Row
    }

    /// Intrinsic size given available space (used for flex children sizing).
    pub fn measure(&self) -> Size {
        self.measure_at(0)
    }

    fn measure_at(&self, depth: usize) -> Size {
        if self.children.is_empty() || depth >= MAX_LAYOUT_DEPTH {
            return Size::new(
                sane(self.width.unwrap_or(self.intrinsic.width)),
                sane(self.height.unwrap_or(self.intrinsic.height)),
            );
        }
        let gap = sane(self.gap);
        let mut main = 0.0f32;
        let mut cross = 0.0f32;
        for (i, child) in self.children.iter().enumerate() {
            let s = child.measure_at(depth + 1);
            let (cm, cc) = if self.is_row() {
                (s.width, s.height)
            } else {
                (s.height, s.width)
            };
            main += cm;
            if i > 0 {
                main += gap;
            }
            cross = cross.max(cc);
        }
        let size = if self.is_row() {
            Size::new(
                main + sane(self.padding.horizontal()),
                cross + sane(self.padding.vertical()),
            )
        } else {
            Size::new(
                cross + sane(self.padding.horizontal()),
                main + sane(self.padding.vertical()),
            )
        };
        Size::new(
            sane(self.width.unwrap_or(size.width)),
            sane(self.height.unwrap_or(size.height)),
        )
    }

    /// Assign rects to this node and descendants inside `rect`.
    pub fn arrange(&mut self, rect: Rect) {
        self.arrange_at(rect, 0);
    }

    fn arrange_at(&mut self, rect: Rect, depth: usize) {
        let rect = Rect::new(
            sane_coord(rect.x()),
            sane_coord(rect.y()),
            sane(rect.width()),
            sane(rect.height()),
        );
        self.rect = rect;
        if self.children.is_empty() || depth >= MAX_LAYOUT_DEPTH {
            return;
        }
        let pad = Edges {
            left: sane(self.padding.left),
            top: sane(self.padding.top),
            right: sane(self.padding.right),
            bottom: sane(self.padding.bottom),
        };
        let gap = sane(self.gap);
        let inner = Rect::new(
            rect.x() + pad.left,
            rect.y() + pad.top,
            (rect.width() - pad.horizontal()).max(0.0),
            (rect.height() - pad.vertical()).max(0.0),
        );
        let row = self.is_row();
        let inner_main = if row { inner.width() } else { inner.height() };
        let inner_cross = if row { inner.height() } else { inner.width() };
        let gaps = gap * (self.children.len().saturating_sub(1)) as f32;
        let measured: Vec<Size> = self
            .children
            .iter()
            .map(|c| c.measure_at(depth + 1))
            .collect();
        let grow_of = |c: &LayoutNode| {
            if c.flex_grow.is_finite() {
                c.flex_grow.clamp(0.0, 1000.0)
            } else {
                0.0
            }
        };
        let fixed_main: f32 = self
            .children
            .iter()
            .zip(&measured)
            .filter(|(c, _)| grow_of(c) <= 0.0)
            .map(|(_, s)| if row { s.width } else { s.height })
            .sum();
        let total_grow: f32 = self.children.iter().map(grow_of).sum();
        let leftover = (inner_main - gaps - fixed_main).max(0.0);
        // Justify distributes leftover only when nothing grows
        // (grow already consumes it all).
        let (lead, extra_gap) = if total_grow > 0.0 {
            (0.0, 0.0)
        } else {
            match self.justify {
                Justify::Start => (0.0, 0.0),
                Justify::Center => (leftover / 2.0, 0.0),
                Justify::End => (leftover, 0.0),
                Justify::SpaceBetween => (
                    0.0,
                    if self.children.len() > 1 {
                        leftover / (self.children.len() - 1) as f32
                    } else {
                        0.0
                    },
                ),
                Justify::SpaceAround => {
                    let unit = leftover / self.children.len() as f32;
                    (unit / 2.0, unit)
                }
            }
        };
        let align = self.align;
        let mut cursor = (if row { inner.x() } else { inner.y() }) + lead;
        for (child, size) in self.children.iter_mut().zip(&measured) {
            let grow = grow_of(child);
            let main = if grow > 0.0 && total_grow > 0.0 {
                leftover * grow / total_grow
            } else if row {
                size.width
            } else {
                size.height
            };
            let explicit_cross = if row { child.height } else { child.width };
            let natural_cross = if row { size.height } else { size.width };
            let cross = match align {
                Align::Stretch => sane(explicit_cross.unwrap_or(inner_cross)),
                _ => sane(explicit_cross.unwrap_or(natural_cross)).min(inner_cross),
            };
            let cross_off = match align {
                Align::Stretch | Align::Start => 0.0,
                Align::Center => ((inner_cross - cross) / 2.0).max(0.0),
                Align::End => (inner_cross - cross).max(0.0),
            };
            let child_rect = if row {
                Rect::new(cursor, inner.y() + cross_off, main, cross)
            } else {
                Rect::new(inner.x() + cross_off, cursor, cross, main)
            };
            child.arrange_at(child_rect, depth + 1);
            cursor += main + gap + extra_gap;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_gap_padding_flex() {
        let mut root = LayoutNode::container(
            Direction::Row,
            vec![
                LayoutNode::leaf(Size::new(100.0, 20.0)),
                LayoutNode::leaf(Size::new(50.0, 20.0)).with_flex(1.0),
                LayoutNode::leaf(Size::new(50.0, 20.0)).with_flex(1.0),
            ],
        )
        .with_gap(10.0)
        .with_padding(Edges::all(5.0));
        root.arrange(Rect::new(0.0, 0.0, 330.0, 40.0));
        // inner main = 320, gaps 20, fixed 100, leftover 200 -> 100 each
        assert_eq!(root.children[0].rect, Rect::new(5.0, 5.0, 100.0, 30.0));
        assert_eq!(root.children[1].rect.x(), 115.0);
        assert_eq!(root.children[1].rect.width(), 100.0);
        assert_eq!(root.children[2].rect.x(), 225.0);
    }

    #[test]
    fn column_measure_and_arrange() {
        let mut root = LayoutNode::container(
            Direction::Column,
            vec![
                LayoutNode::leaf(Size::new(80.0, 30.0)),
                LayoutNode::leaf(Size::new(60.0, 10.0)),
            ],
        )
        .with_gap(4.0);
        assert_eq!(root.measure(), Size::new(80.0, 44.0));
        root.arrange(Rect::new(0.0, 0.0, 200.0, 100.0));
        assert_eq!(root.children[1].rect.y(), 34.0);
        assert_eq!(root.children[1].rect.width(), 200.0); // cross stretches
    }

    #[test]
    fn nested() {
        let mut root = LayoutNode::container(
            Direction::Column,
            vec![
                LayoutNode::leaf(Size::new(0.0, 40.0)),
                LayoutNode::container(
                    Direction::Row,
                    vec![
                        LayoutNode::leaf(Size::new(200.0, 0.0)),
                        LayoutNode::leaf(Size::ZERO).with_flex(1.0),
                    ],
                )
                .with_flex(1.0),
            ],
        );
        root.arrange(Rect::new(0.0, 0.0, 1000.0, 600.0));
        let body = &root.children[1];
        assert_eq!(body.rect.height(), 560.0);
        assert_eq!(body.children[1].rect.width(), 800.0);
    }
    #[test]
    fn align_and_justify_distribute_space() {
        let leaf = |w: f32, h: f32| LayoutNode::leaf(Size::new(w, h));
        let mut root =
            LayoutNode::container(Direction::Row, vec![leaf(50.0, 20.0), leaf(50.0, 10.0)])
                .with_align(Align::Center)
                .with_justify(Justify::SpaceBetween);
        root.arrange(Rect::new(0.0, 0.0, 300.0, 100.0));
        assert_eq!(root.children[0].rect, Rect::new(0.0, 40.0, 50.0, 20.0));
        assert_eq!(root.children[1].rect, Rect::new(250.0, 45.0, 50.0, 10.0));
        let mut root = LayoutNode::container(Direction::Column, vec![leaf(50.0, 20.0)])
            .with_align(Align::End)
            .with_justify(Justify::Center);
        root.arrange(Rect::new(0.0, 0.0, 200.0, 100.0));
        assert_eq!(root.children[0].rect, Rect::new(150.0, 40.0, 50.0, 20.0));
        // Grow consumes leftover; justify must not double-count.
        let mut root = LayoutNode::container(Direction::Row, vec![leaf(50.0, 20.0).with_flex(1.0)])
            .with_justify(Justify::End);
        root.arrange(Rect::new(0.0, 0.0, 300.0, 100.0));
        assert_eq!(root.children[0].rect.x(), 0.0);
        assert_eq!(root.children[0].rect.width(), 300.0);
    }

    #[test]
    fn hostile_layout_values_are_sanitized() {
        let mut root = LayoutNode::container(
            Direction::Row,
            vec![
                LayoutNode::leaf(Size::new(f32::NAN, -5.0)),
                LayoutNode::leaf(Size::new(50.0, 20.0)).with_flex(f32::INFINITY),
            ],
        )
        .with_gap(f32::NAN)
        .with_padding(Edges::all(-10.0));
        let m = root.measure();
        assert!(m.width.is_finite() && m.height.is_finite());
        root.arrange(Rect::new(f32::NAN, 0.0, f32::INFINITY, 100.0));
        for child in &root.children {
            assert!(child.rect.x().is_finite() && child.rect.width().is_finite());
            assert!(child.rect.width() >= 0.0);
        }
        assert_eq!(root.node_count(), 3);
    }

    #[test]
    fn deep_layout_tree_does_not_overflow() {
        let mut node = LayoutNode::leaf(Size::new(10.0, 10.0));
        for _ in 0..500 {
            node = LayoutNode::container(Direction::Column, vec![node]);
        }
        let _ = node.measure();
        node.arrange(Rect::new(0.0, 0.0, 100.0, 100.0));
        assert!(node.node_count() <= 129);
        // Avoid recursive drop of a 500-deep tree in the test.
        std::mem::forget(node);
    }
    #[test]
    fn proof85_edges_never_report_non_finite() {
        let e = Edges {
            left: f32::INFINITY,
            top: f32::NAN,
            right: 5.0,
            bottom: -3.0,
        };
        assert_eq!(e.horizontal(), 5.0);
        assert_eq!(e.vertical(), 0.0);
        let kids: Vec<_> = (0..3000)
            .map(|_| LayoutNode::leaf(Size::new(1_000_000.0, 10.0)))
            .collect();
        let root = LayoutNode::container(Direction::Row, kids).with_gap(1_000_000.0);
        let m = root.measure();
        assert!(m.width.is_finite() && m.width > 0.0, "{m:?}");
    }
}
