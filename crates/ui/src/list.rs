//! Virtualized list math: only visible rows are materialized/rendered.

use std::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VirtualList {
    pub item_count: usize,
    pub row_height: f32,
    pub viewport_height: f32,
    pub scroll_offset: f32,
    /// Extra rows rendered above/below the viewport.
    pub overscan: usize,
}

fn sane_dim(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1_000_000.0)
    } else {
        0.0
    }
}

impl VirtualList {
    pub fn new(item_count: usize, row_height: f32, viewport_height: f32) -> Self {
        Self {
            item_count,
            row_height: sane_dim(row_height),
            viewport_height: sane_dim(viewport_height),
            scroll_offset: 0.0,
            overscan: 2,
        }
    }

    /// Repair public-field corruption (NaN/inf/negative geometry,
    /// runaway overscan) in place. Called by every accessor that
    /// does arithmetic, via `sanitized` copies where `&self`.
    pub fn sanitize(&mut self) {
        self.row_height = sane_dim(self.row_height);
        self.viewport_height = sane_dim(self.viewport_height);
        self.overscan = self.overscan.min(1024);
        if !self.scroll_offset.is_finite() {
            self.scroll_offset = 0.0;
        }
        self.clamp_scroll();
    }

    fn sanitized(&self) -> Self {
        let mut copy = *self;
        copy.sanitize();
        copy
    }

    /// Rows that fit in the viewport (at least 1 when rows exist).
    pub fn page_size(&self) -> usize {
        let l = self.sanitized();
        if l.row_height <= 0.0 {
            return 0;
        }
        // Tiny row heights must not saturate to a usize page.
        let fit = (f64::from(l.viewport_height) / f64::from(l.row_height)).floor();
        let cap = l.item_count.max(1) as f64;
        (fit.min(cap) as usize).max(1)
    }

    pub fn page_down(&mut self) {
        let page = self.page_size() as f32 * sane_dim(self.row_height);
        self.scroll_by(page);
    }
    pub fn page_up(&mut self) {
        let page = self.page_size() as f32 * sane_dim(self.row_height);
        self.scroll_by(-page);
    }
    pub fn scroll_to_top(&mut self) {
        self.scroll_offset = 0.0;
    }
    pub fn scroll_to_bottom(&mut self) {
        self.sanitize();
        self.scroll_offset = self.max_scroll();
    }
    /// Scrollbar thumb (start_frac, len_frac) in 0..=1, or None
    /// when everything fits (no scrollbar needed).
    pub fn scrollbar_thumb(&self) -> Option<(f32, f32)> {
        let l = self.sanitized();
        let total = l.total_height();
        if total <= l.viewport_height || total <= 0.0 {
            return None;
        }
        let len = (l.viewport_height / total).clamp(0.02, 1.0);
        let start = (l.scroll_offset / total).clamp(0.0, 1.0 - len);
        Some((start, len))
    }
    /// Inverse: scroll so the thumb starts at `start_frac`
    /// (scrollbar drag). Non-finite input is ignored.
    pub fn scroll_to_thumb_start(&mut self, start_frac: f32) {
        if !start_frac.is_finite() {
            return;
        }
        self.sanitize();
        self.scroll_offset = start_frac.clamp(0.0, 1.0) * self.total_height();
        self.clamp_scroll();
    }

    pub fn total_height(&self) -> f32 {
        // f64 intermediate: item_count can exceed f32 precision.
        ((self.item_count as f64 * f64::from(sane_dim(self.row_height))).min(1.0e18)) as f32
    }

    pub fn max_scroll(&self) -> f32 {
        (self.total_height() - sane_dim(self.viewport_height)).max(0.0)
    }

    pub fn clamp_scroll(&mut self) {
        if !self.scroll_offset.is_finite() {
            self.scroll_offset = 0.0;
        }
        self.scroll_offset = self.scroll_offset.clamp(0.0, self.max_scroll());
    }

    pub fn scroll_by(&mut self, delta: f32) {
        if delta.is_finite() {
            self.scroll_offset += delta;
        }
        self.clamp_scroll();
    }

    /// Range of item indices to render for the current scroll position.
    pub fn visible_range(&self) -> Range<usize> {
        let l = self.sanitized();
        if l.item_count == 0 || l.row_height <= 0.0 {
            return 0..0;
        }
        let first = ((l.scroll_offset / l.row_height).floor() as usize).min(l.item_count);
        let visible = ((l.viewport_height / l.row_height).ceil() as usize).saturating_add(1);
        let start = first.saturating_sub(l.overscan).min(l.item_count);
        let end = first
            .saturating_add(visible)
            .saturating_add(l.overscan)
            .min(l.item_count);
        start..end.max(start)
    }

    /// Y position (viewport space) of an item's top edge.
    pub fn item_y(&self, index: usize) -> f32 {
        let l = self.sanitized();
        ((index as f64 * f64::from(l.row_height) - f64::from(l.scroll_offset))
            .clamp(-1.0e18, 1.0e18)) as f32
    }

    /// Scroll the minimum amount so `index` is fully visible.
    pub fn ensure_visible(&mut self, index: usize) {
        self.sanitize();
        if self.item_count == 0 || self.row_height <= 0.0 {
            return;
        }
        let index = index.min(self.item_count - 1);
        let top = index as f32 * self.row_height;
        let bottom = top + self.row_height;
        if top < self.scroll_offset {
            self.scroll_offset = top;
        } else if bottom > self.scroll_offset + self.viewport_height {
            self.scroll_offset = bottom - self.viewport_height;
        }
        self.clamp_scroll();
    }

    /// Item index at viewport y, if any.
    pub fn index_at(&self, y: f32) -> Option<usize> {
        let l = self.sanitized();
        if !y.is_finite() || y < 0.0 || l.row_height <= 0.0 {
            return None;
        }
        let idx = ((y + l.scroll_offset) / l.row_height).floor() as usize;
        (idx < l.item_count).then_some(idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visible_range_with_overscan() {
        let mut l = VirtualList::new(100_000, 36.0, 720.0);
        assert_eq!(l.visible_range(), 0..23);
        l.scroll_offset = 36.0 * 1000.0;
        assert_eq!(l.visible_range(), 998..1023);
        l.scroll_offset = l.max_scroll();
        let r = l.visible_range();
        assert_eq!(r.end, 100_000);
        assert!(r.start < r.end);
    }

    #[test]
    fn ensure_visible_and_index_at() {
        let mut l = VirtualList::new(100, 20.0, 200.0);
        l.ensure_visible(50);
        assert_eq!(l.scroll_offset, 51.0 * 20.0 - 200.0);
        assert_eq!(l.index_at(0.0), Some(41));
        l.ensure_visible(0);
        assert_eq!(l.scroll_offset, 0.0);
        assert_eq!(l.index_at(10_000.0), None);
    }

    #[test]
    fn empty_list() {
        let l = VirtualList::new(0, 36.0, 720.0);
        assert_eq!(l.visible_range(), 0..0);
        assert_eq!(l.max_scroll(), 0.0);
    }
    #[test]
    fn hostile_geometry_is_sanitized() {
        for (row, view) in [
            (f32::NAN, 720.0),
            (-5.0, 720.0),
            (36.0, f32::INFINITY),
            (1e30, 1e30),
        ] {
            let mut l = VirtualList::new(100, row, view);
            l.scroll_offset = f32::NAN;
            l.overscan = usize::MAX;
            let r = l.visible_range();
            assert!(r.start <= r.end && r.end <= 100);
            assert!(l.max_scroll().is_finite());
            l.scroll_by(f32::INFINITY);
            assert!(l.scroll_offset.is_finite());
            l.ensure_visible(usize::MAX);
            assert!(l.scroll_offset.is_finite());
            assert_eq!(l.index_at(f32::NAN), None);
            assert!(l.item_y(usize::MAX).is_finite() || l.row_height == 0.0);
        }
    }

    #[test]
    fn paging_and_scrollbar_thumb_round_trip() {
        let mut l = VirtualList::new(1000, 20.0, 200.0);
        assert_eq!(l.page_size(), 10);
        l.page_down();
        assert_eq!(l.scroll_offset, 200.0);
        l.page_up();
        assert_eq!(l.scroll_offset, 0.0);
        l.page_up();
        assert_eq!(l.scroll_offset, 0.0);
        let (start, len) = l.scrollbar_thumb().unwrap();
        assert_eq!(start, 0.0);
        assert!((len - 0.01).abs() < 0.02);
        l.scroll_to_bottom();
        let (start, len) = l.scrollbar_thumb().unwrap();
        assert!((start + len - 1.0).abs() < 0.001);
        l.scroll_to_thumb_start(0.5);
        assert!((l.scroll_offset - 10_000.0).abs() < 1.0);
        l.scroll_to_thumb_start(f32::NAN);
        assert!((l.scroll_offset - 10_000.0).abs() < 1.0);
        l.scroll_to_top();
        assert_eq!(l.scroll_offset, 0.0);
        // Everything fits: no thumb.
        assert_eq!(VirtualList::new(5, 20.0, 200.0).scrollbar_thumb(), None);
    }
    #[test]
    fn proof85_extreme_counts_stay_finite() {
        let mut l = VirtualList::new(usize::MAX, 1_000_000.0, 720.0);
        assert!(l.total_height().is_finite());
        assert!(l.max_scroll().is_finite());
        l.scroll_to_bottom();
        assert!(l.scroll_offset.is_finite());
        assert!(l.item_y(usize::MAX).is_finite());
        let tiny = VirtualList::new(10, 1e-30, 1_000_000.0);
        assert!(tiny.page_size() <= 10);
    }
}
