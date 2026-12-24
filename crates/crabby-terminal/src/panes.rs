//! Split-pane layout model: one primary session plus one secondary
//! session, side by side or stacked, with a draggable divider.
//!
//! Pure geometry + focus rules so the behaviour is unit-tested
//! headlessly; the window owns the two PTY sessions and rendering.
//! Honest scope: exactly two panes (Windows Terminal-style first
//! split). Nested/arbitrary pane trees are not claimed.

use foundation::{Point, Rect};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitOrientation {
    /// Secondary pane to the right of the primary.
    SideBySide,
    /// Secondary pane below the primary.
    Stacked,
}

impl SplitOrientation {
    pub fn label(self) -> &'static str {
        match self {
            SplitOrientation::SideBySide => "Split right",
            SplitOrientation::Stacked => "Split down",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaneFocus {
    Primary,
    Secondary,
}

impl PaneFocus {
    pub fn toggled(self) -> Self {
        match self {
            PaneFocus::Primary => PaneFocus::Secondary,
            PaneFocus::Secondary => PaneFocus::Primary,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PaneFocus::Primary => "pane 1",
            PaneFocus::Secondary => "pane 2",
        }
    }
}

/// Directional pane-focus movement (Alt+arrows). Movement only
/// happens along the split axis: Left/Right in a side-by-side
/// split, Up/Down in a stacked split. Moving past the edge, or
/// perpendicular to the axis, is a no-op — it never wraps to the
/// other pane the way a plain toggle would.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaneDirection {
    Left,
    Right,
    Up,
    Down,
}

/// Divider thickness in logical pixels (generous drag target).
pub const DIVIDER: f32 = 7.0;
/// A pane never shrinks below this share of the split axis, so both
/// shells stay usable and the divider stays grabbable.
pub const MIN_RATIO: f32 = 0.20;
pub const MAX_RATIO: f32 = 0.80;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SplitLayout {
    pub orientation: SplitOrientation,
    /// Primary pane's share of the split axis, MIN_RATIO..=MAX_RATIO.
    pub ratio: f32,
    pub focus: PaneFocus,
}

impl SplitLayout {
    pub fn new(orientation: SplitOrientation) -> Self {
        Self {
            orientation,
            ratio: 0.5,
            focus: PaneFocus::Secondary,
        }
    }

    /// Sanitised ratio: a non-finite stored value (corrupt session
    /// file, NaN resize delta) reads as an even split instead of
    /// poisoning the geometry, and finite values clamp to range.
    pub fn ratio(&self) -> f32 {
        if self.ratio.is_finite() {
            self.ratio.clamp(MIN_RATIO, MAX_RATIO)
        } else {
            0.5
        }
    }

    /// Set the ratio, sanitising non-finite input to an even split.
    pub fn set_ratio(&mut self, ratio: f32) {
        self.ratio = if ratio.is_nan() {
            0.5
        } else {
            // Infinities clamp to the ends (proof 20).
            ratio.clamp(MIN_RATIO, MAX_RATIO)
        };
    }

    /// Move focus in `direction` along the split axis. Returns
    /// true when focus changed; edge/perpendicular moves no-op.
    pub fn focus_direction(&mut self, direction: PaneDirection) -> bool {
        let target = match (self.orientation, direction) {
            (SplitOrientation::SideBySide, PaneDirection::Left)
            | (SplitOrientation::Stacked, PaneDirection::Up) => PaneFocus::Primary,
            (SplitOrientation::SideBySide, PaneDirection::Right)
            | (SplitOrientation::Stacked, PaneDirection::Down) => PaneFocus::Secondary,
            _ => return false,
        };
        let changed = self.focus != target;
        self.focus = target;
        changed
    }

    /// Swap the two panes' positions: the divider mirrors and
    /// focus follows the session that had it (so the focused
    /// shell stays focused, now on the other side). The caller
    /// swaps the session objects to match.
    pub fn swap_sides(&mut self) {
        self.ratio = 1.0 - self.ratio();
        self.focus = self.focus.toggled();
    }

    /// (primary rect, secondary rect, divider rect) inside `area`.
    /// All three tile within a finite non-negative area —
    /// the divider shrinks in tiny areas instead of escaping
    /// them; an invalid area yields empty rects
    /// (proof14 late audit).
    pub fn rects(&self, area: Rect) -> (Rect, Rect, Rect) {
        if !area.x().is_finite()
            || !area.y().is_finite()
            || !area.width().is_finite()
            || !area.height().is_finite()
            || area.width() < 0.0
            || area.height() < 0.0
            // Finite-but-huge areas overflowed to infinite
            // rects (proof22). Logical-pixel geometry past
            // this bound is invalid, like NaN. Chief-call.
            || area.x().abs() > 10_000_000.0
            || area.y().abs() > 10_000_000.0
            || area.width() > 10_000_000.0
            || area.height() > 10_000_000.0
        {
            let empty = Rect::new(0.0, 0.0, 0.0, 0.0);
            return (empty, empty, empty);
        }
        match self.orientation {
            SplitOrientation::SideBySide => {
                let divider_t = DIVIDER.min(area.width());
                let avail = (area.width() - divider_t).max(0.0);
                let pw = (avail * self.ratio()).round().clamp(0.0, avail);
                let primary = Rect::new(area.x(), area.y(), pw, area.height());
                let divider = Rect::new(area.x() + pw, area.y(), divider_t, area.height());
                let secondary = Rect::new(
                    divider.right(),
                    area.y(),
                    (area.right() - divider.right()).max(0.0),
                    area.height(),
                );
                (primary, secondary, divider)
            }
            SplitOrientation::Stacked => {
                let divider_t = DIVIDER.min(area.height());
                let avail = (area.height() - divider_t).max(0.0);
                let ph = (avail * self.ratio()).round().clamp(0.0, avail);
                let primary = Rect::new(area.x(), area.y(), area.width(), ph);
                let divider = Rect::new(area.x(), area.y() + ph, area.width(), divider_t);
                let secondary = Rect::new(
                    area.x(),
                    divider.bottom(),
                    area.width(),
                    (area.bottom() - divider.bottom()).max(0.0),
                );
                (primary, secondary, divider)
            }
        }
    }

    /// Which pane contains `pt` (divider counts as neither).
    pub fn pane_at(&self, area: Rect, pt: Point) -> Option<PaneFocus> {
        let (primary, secondary, _) = self.rects(area);
        if primary.contains(pt) {
            Some(PaneFocus::Primary)
        } else if secondary.contains(pt) {
            Some(PaneFocus::Secondary)
        } else {
            None
        }
    }

    pub fn divider_contains(&self, area: Rect, pt: Point) -> bool {
        if !pt.x.is_finite() || !pt.y.is_finite() {
            return false;
        }
        // Never claim hits outside the area, however wide
        // the hit target is widened.
        if pt.x < area.x() || pt.x >= area.right() || pt.y < area.y() || pt.y >= area.bottom() {
            return false;
        }
        let (_, _, d) = self.rects(area);
        let hit = match self.orientation {
            SplitOrientation::SideBySide => {
                Rect::new(d.x() - 3.0, d.y(), d.width() + 6.0, d.height())
            }
            SplitOrientation::Stacked => Rect::new(d.x(), d.y() - 3.0, d.width(), d.height() + 6.0),
        };
        hit.contains(pt)
    }

    /// Drag the divider to `pt`; ratio clamps so neither pane
    /// vanishes. An invalid (non-finite) drag is a no-op
    /// preserving the ratio, not a silent reset to 0.5.
    pub fn drag_to(&mut self, area: Rect, pt: Point) {
        if !pt.x.is_finite()
            || !pt.y.is_finite()
            || !area.x().is_finite()
            || !area.y().is_finite()
            || !area.width().is_finite()
            || !area.height().is_finite()
        {
            return;
        }
        let frac = match self.orientation {
            SplitOrientation::SideBySide => {
                if area.width() <= DIVIDER {
                    return;
                }
                (pt.x - area.x() - DIVIDER / 2.0) / (area.width() - DIVIDER)
            }
            SplitOrientation::Stacked => {
                if area.height() <= DIVIDER {
                    return;
                }
                (pt.y - area.y() - DIVIDER / 2.0) / (area.height() - DIVIDER)
            }
        };
        if frac.is_finite() {
            self.set_ratio(frac);
        }
    }

    /// Keyboard resize: move the divider by a fraction of the axis.
    pub fn resize_by(&mut self, delta: f32) {
        // NaN preserves the ratio (like drag_to); infinities
        // clamp to the ends. set_ratio's non-finite -> 0.5
        // reset silently undid the user's split (proof 20).
        if delta.is_nan() {
            return;
        }
        self.set_ratio(self.ratio() + delta);
    }

    pub fn reset_ratio(&mut self) {
        self.ratio = 0.5;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area() -> Rect {
        Rect::new(0.0, 46.0, 1280.0, 700.0)
    }

    #[test]
    fn side_by_side_rects_tile_the_area() {
        let l = SplitLayout::new(SplitOrientation::SideBySide);
        let (p, s, d) = l.rects(area());
        assert_eq!(p.x(), 0.0);
        assert_eq!(d.x(), p.right());
        assert_eq!(s.x(), d.right());
        assert_eq!(s.right(), 1280.0);
        assert!((p.width() - s.width()).abs() <= 1.0);
        assert_eq!(p.height(), 700.0);
    }

    #[test]
    fn stacked_rects_tile_the_area() {
        let l = SplitLayout::new(SplitOrientation::Stacked);
        let (p, s, d) = l.rects(area());
        assert_eq!(d.y(), p.bottom());
        assert_eq!(s.y(), d.bottom());
        assert_eq!(s.bottom(), 746.0);
        assert_eq!(p.width(), 1280.0);
    }

    #[test]
    fn drag_clamps_ratio_and_focus_toggles() {
        let mut l = SplitLayout::new(SplitOrientation::SideBySide);
        assert_eq!(l.focus, PaneFocus::Secondary);
        l.focus = l.focus.toggled();
        assert_eq!(l.focus, PaneFocus::Primary);
        l.drag_to(area(), Point::new(-500.0, 100.0));
        assert_eq!(l.ratio, MIN_RATIO);
        l.drag_to(area(), Point::new(5000.0, 100.0));
        assert_eq!(l.ratio, MAX_RATIO);
        l.resize_by(-10.0);
        assert_eq!(l.ratio, MIN_RATIO);
        l.reset_ratio();
        assert_eq!(l.ratio, 0.5);
    }

    #[test]
    fn directional_focus_moves_only_along_axis() {
        let mut l = SplitLayout::new(SplitOrientation::SideBySide);
        assert_eq!(l.focus, PaneFocus::Secondary);
        // Right at the right edge and perpendicular moves no-op.
        assert!(!l.focus_direction(PaneDirection::Right));
        assert!(!l.focus_direction(PaneDirection::Up));
        assert!(!l.focus_direction(PaneDirection::Down));
        assert_eq!(l.focus, PaneFocus::Secondary);
        assert!(l.focus_direction(PaneDirection::Left));
        assert_eq!(l.focus, PaneFocus::Primary);
        assert!(!l.focus_direction(PaneDirection::Left));
        assert!(l.focus_direction(PaneDirection::Right));

        let mut s = SplitLayout::new(SplitOrientation::Stacked);
        assert!(!s.focus_direction(PaneDirection::Left));
        assert!(s.focus_direction(PaneDirection::Up));
        assert_eq!(s.focus, PaneFocus::Primary);
        assert!(s.focus_direction(PaneDirection::Down));
        assert_eq!(s.focus, PaneFocus::Secondary);
    }

    #[test]
    fn swap_sides_mirrors_ratio_and_focus_follows_session() {
        let mut l = SplitLayout::new(SplitOrientation::SideBySide);
        l.set_ratio(0.3);
        l.focus = PaneFocus::Primary;
        l.swap_sides();
        assert!((l.ratio() - 0.7).abs() < 1e-6);
        assert_eq!(l.focus, PaneFocus::Secondary);
        l.swap_sides();
        assert!((l.ratio() - 0.3).abs() < 1e-6);
        assert_eq!(l.focus, PaneFocus::Primary);
    }

    #[test]
    fn non_finite_ratio_sanitises_instead_of_poisoning_geometry() {
        let mut l = SplitLayout::new(SplitOrientation::SideBySide);
        l.set_ratio(f32::NAN);
        assert_eq!(l.ratio(), 0.5);
        // Infinities clamp to the ends and a NaN resize
        // preserves the ratio (proof 20 supersedes the
        // reset-to-0.5 pin).
        l.set_ratio(f32::INFINITY);
        assert_eq!(l.ratio(), MAX_RATIO);
        l.resize_by(f32::NAN);
        assert_eq!(l.ratio(), MAX_RATIO);
        // Even a directly-written corrupt field reads sanitised.
        l.ratio = f32::NAN;
        let (p, s, _) = l.rects(area());
        assert!(p.width().is_finite() && s.width().is_finite());
        assert!((p.width() - s.width()).abs() <= 1.0);
        l.ratio = 5.0;
        assert_eq!(l.ratio(), MAX_RATIO);
    }

    #[test]
    fn tiny_area_rects_stay_finite_and_non_negative() {
        let l = SplitLayout::new(SplitOrientation::Stacked);
        let (p, s, _) = l.rects(Rect::new(0.0, 0.0, 10.0, 5.0));
        assert!(p.height() >= 0.0 && s.height() >= 0.0);
        assert!(p.width().is_finite() && s.width().is_finite());
    }

    #[test]
    fn pane_at_and_divider_hit() {
        let l = SplitLayout::new(SplitOrientation::SideBySide);
        assert_eq!(
            l.pane_at(area(), Point::new(100.0, 100.0)),
            Some(PaneFocus::Primary)
        );
        assert_eq!(
            l.pane_at(area(), Point::new(1200.0, 100.0)),
            Some(PaneFocus::Secondary)
        );
        let (_, _, d) = l.rects(area());
        assert!(l.divider_contains(area(), d.center()));
        assert_eq!(l.pane_at(area(), d.center()), None);
    }
}
