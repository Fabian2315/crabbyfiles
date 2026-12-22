//! 2D geometry primitives in logical (device-independent) pixels.
//!
//! Coordinates are `f32`; the origin is the top-left corner and the y axis
//! points down, matching every windowing system we target.

use std::ops::{Add, Sub};

/// A 2D point.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Point {
    pub x: f32,
    pub y: f32,
}

impl Point {
    pub const ZERO: Point = Point { x: 0.0, y: 0.0 };

    pub fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }

    /// Euclidean distance to another point.
    pub fn distance(self, other: Point) -> f32 {
        // hypot avoids overflow to infinity for large coordinates.
        (self.x - other.x).hypot(self.y - other.y)
    }
    pub fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite()
    }
    /// Replace non-finite coordinates with 0 (hostile layout input).
    pub fn sanitized(self) -> Point {
        Point::new(
            if self.x.is_finite() { self.x } else { 0.0 },
            if self.y.is_finite() { self.y } else { 0.0 },
        )
    }
    pub fn lerp(self, other: Point, t: f32) -> Point {
        let t = if t.is_finite() { t } else { 0.0 };
        if t == 0.0 {
            return self;
        }
        if t == 1.0 {
            return other;
        }
        // f64 intermediate: the f32 difference of opposite
        // extremes overflows to infinity (midpoint of +-3e38
        // came out infinite instead of zero).
        let mix =
            |a: f32, b: f32| (f64::from(a) + (f64::from(b) - f64::from(a)) * f64::from(t)) as f32;
        Point::new(mix(self.x, other.x), mix(self.y, other.y))
    }
    pub fn midpoint(self, other: Point) -> Point {
        self.lerp(other, 0.5)
    }
    pub fn manhattan(self, other: Point) -> f32 {
        (self.x - other.x).abs() + (self.y - other.y).abs()
    }
    /// Round/floor/ceil to whole logical pixels.
    pub fn rounded(self) -> Point {
        Point::new(self.x.round(), self.y.round())
    }
    pub fn floored(self) -> Point {
        Point::new(self.x.floor(), self.y.floor())
    }
    pub fn ceiled(self) -> Point {
        Point::new(self.x.ceil(), self.y.ceil())
    }
    pub fn scale(self, sx: f32, sy: f32) -> Point {
        Point::new(self.x * sx, self.y * sy)
    }
    /// Component-wise clamp; inverted/non-finite bounds never panic.
    pub fn clamp(self, min: Point, max: Point) -> Point {
        fn c(v: f32, lo: f32, hi: f32) -> f32 {
            if !v.is_finite() {
                return if lo.is_finite() {
                    lo
                } else if hi.is_finite() {
                    hi
                } else {
                    0.0
                };
            }
            // A NaN bound is unbounded on that side; it must not
            // disable clamping to the finite bound.
            let lo = if lo.is_nan() { f32::NEG_INFINITY } else { lo };
            let hi = if hi.is_nan() { f32::INFINITY } else { hi };
            let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
            v.clamp(lo, hi)
        }
        Point::new(c(self.x, min.x, max.x), c(self.y, min.y, max.y))
    }
}

impl Add for Point {
    type Output = Point;
    fn add(self, rhs: Point) -> Point {
        Point::new(self.x + rhs.x, self.y + rhs.y)
    }
}

impl Sub for Point {
    type Output = Point;
    fn sub(self, rhs: Point) -> Point {
        Point::new(self.x - rhs.x, self.y - rhs.y)
    }
}

impl Add<Size> for Point {
    type Output = Point;
    fn add(self, rhs: Size) -> Point {
        Point::new(self.x + rhs.width, self.y + rhs.height)
    }
}

/// A 2D size.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Size {
    pub width: f32,
    pub height: f32,
}

impl Size {
    pub const ZERO: Size = Size {
        width: 0.0,
        height: 0.0,
    };

    pub fn new(width: f32, height: f32) -> Self {
        Self { width, height }
    }

    pub fn is_empty(self) -> bool {
        // NaN dimensions compared false against <= 0 and read
        // as a usable size; non-finite is empty, as sanitized().
        !self.is_finite() || self.width <= 0.0 || self.height <= 0.0
    }

    pub fn area(self) -> f32 {
        self.width.max(0.0) * self.height.max(0.0)
    }
    pub fn is_finite(self) -> bool {
        self.width.is_finite() && self.height.is_finite()
    }
    /// Non-negative, finite size (negative/NaN dimensions become 0).
    pub fn sanitized(self) -> Size {
        Size::new(
            if self.width.is_finite() {
                self.width.max(0.0)
            } else {
                0.0
            },
            if self.height.is_finite() {
                self.height.max(0.0)
            } else {
                0.0
            },
        )
    }
    pub fn perimeter(self) -> f32 {
        2.0 * (self.width.max(0.0) + self.height.max(0.0))
    }
    pub fn aspect_ratio(self) -> Option<f32> {
        (self.is_finite() && self.height > 0.0 && self.width >= 0.0)
            .then(|| self.width / self.height)
    }
    pub fn scale(self, sx: f32, sy: f32) -> Size {
        Size::new(self.width * sx, self.height * sy)
    }
    pub fn expanded(self, dw: f32, dh: f32) -> Size {
        // A non-finite delta is ignored; NaN used to collapse
        // the dimension to 0 via f32::max.
        let dw = if dw.is_finite() { dw } else { 0.0 };
        let dh = if dh.is_finite() { dh } else { 0.0 };
        Size::new((self.width + dw).max(0.0), (self.height + dh).max(0.0))
    }
    /// Largest size with this aspect ratio fitting inside `bounds`.
    pub fn fit_within(self, bounds: Size) -> Size {
        let (s, b) = (self.sanitized(), bounds.sanitized());
        if s.is_empty() || b.is_empty() {
            return Size::ZERO;
        }
        // f64 ratio/product: f32 overflowed to inf (or
        // underflowed to 0) for extreme-but-finite sizes.
        let k = (f64::from(b.width) / f64::from(s.width))
            .min(f64::from(b.height) / f64::from(s.height));
        Size::new(
            (f64::from(s.width) * k) as f32,
            (f64::from(s.height) * k) as f32,
        )
    }
    /// Smallest size with this aspect ratio covering `bounds`.
    pub fn fill_bounds(self, bounds: Size) -> Size {
        let (s, b) = (self.sanitized(), bounds.sanitized());
        if s.is_empty() || b.is_empty() {
            return Size::ZERO;
        }
        let k = (f64::from(b.width) / f64::from(s.width))
            .max(f64::from(b.height) / f64::from(s.height));
        Size::new(
            (f64::from(s.width) * k) as f32,
            (f64::from(s.height) * k) as f32,
        )
    }
    pub fn max(self, other: Size) -> Size {
        Size::new(self.width.max(other.width), self.height.max(other.height))
    }
    pub fn min(self, other: Size) -> Size {
        Size::new(self.width.min(other.width), self.height.min(other.height))
    }
}

/// An axis-aligned rectangle: origin (top-left) plus size.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Rect {
    pub origin: Point,
    pub size: Size,
}

impl Rect {
    pub const ZERO: Rect = Rect {
        origin: Point::ZERO,
        size: Size::ZERO,
    };

    pub fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            origin: Point::new(x, y),
            size: Size::new(width, height),
        }
    }

    pub fn from_origin_size(origin: Point, size: Size) -> Self {
        Self { origin, size }
    }

    /// Rectangle spanning two corner points (order does not matter).
    pub fn from_corners(a: Point, b: Point) -> Self {
        let x = a.x.min(b.x);
        let y = a.y.min(b.y);
        Self::new(x, y, (a.x - b.x).abs(), (a.y - b.y).abs())
    }

    pub fn x(&self) -> f32 {
        self.origin.x
    }

    pub fn y(&self) -> f32 {
        self.origin.y
    }

    pub fn width(&self) -> f32 {
        self.size.width
    }

    pub fn height(&self) -> f32 {
        self.size.height
    }

    pub fn left(&self) -> f32 {
        self.origin.x
    }

    pub fn top(&self) -> f32 {
        self.origin.y
    }

    pub fn right(&self) -> f32 {
        self.origin.x + self.size.width
    }

    pub fn bottom(&self) -> f32 {
        self.origin.y + self.size.height
    }

    pub fn center(&self) -> Point {
        Point::new(
            self.origin.x + self.size.width / 2.0,
            self.origin.y + self.size.height / 2.0,
        )
    }

    pub fn is_empty(&self) -> bool {
        self.size.is_empty()
    }

    /// True if the point lies inside the rectangle. Left/top edges are
    /// inclusive, right/bottom edges exclusive (pixel-grid convention).
    pub fn contains(&self, point: Point) -> bool {
        point.x >= self.left()
            && point.x < self.right()
            && point.y >= self.top()
            && point.y < self.bottom()
    }

    /// True if the two rectangles overlap with positive area.
    pub fn intersects(&self, other: Rect) -> bool {
        self.left() < other.right()
            && other.left() < self.right()
            && self.top() < other.bottom()
            && other.top() < self.bottom()
    }

    /// The overlapping region, or `None` if the rectangles do not overlap.
    pub fn intersect(&self, other: Rect) -> Option<Rect> {
        let x = self.left().max(other.left());
        let y = self.top().max(other.top());
        let right = self.right().min(other.right());
        let bottom = self.bottom().min(other.bottom());
        if right <= x || bottom <= y {
            None
        } else {
            Some(Rect::new(x, y, right - x, bottom - y))
        }
    }

    /// Smallest rectangle containing both rectangles.
    pub fn union(&self, other: Rect) -> Rect {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return *self;
        }
        Rect::from_corners(
            Point::new(self.left().min(other.left()), self.top().min(other.top())),
            Point::new(
                self.right().max(other.right()),
                self.bottom().max(other.bottom()),
            ),
        )
    }

    /// Grow (positive) or shrink (negative) by `amount` on every side.
    pub fn inflate(&self, amount: f32) -> Rect {
        Rect::new(
            self.origin.x - amount,
            self.origin.y - amount,
            (self.size.width + amount * 2.0).max(0.0),
            (self.size.height + amount * 2.0).max(0.0),
        )
    }

    /// Shrink by per-side insets (left, top, right, bottom).
    pub fn inset(&self, left: f32, top: f32, right: f32, bottom: f32) -> Rect {
        Rect::new(
            self.origin.x + left,
            self.origin.y + top,
            (self.size.width - left - right).max(0.0),
            (self.size.height - top - bottom).max(0.0),
        )
    }

    pub fn translate(&self, dx: f32, dy: f32) -> Rect {
        Rect::new(
            self.origin.x + dx,
            self.origin.y + dy,
            self.width(),
            self.height(),
        )
    }

    /// Clamp a point into the rectangle (inclusive of the far edges).
    pub fn clamp_point(&self, point: Point) -> Point {
        // Negative-size / NaN rects must not panic (f32::clamp panics
        // on inverted bounds): normalize first, sanitize the point.
        let r = self.normalized();
        point.sanitized().clamp(
            Point::new(r.left(), r.top()),
            Point::new(r.right(), r.bottom()),
        )
    }
    pub fn is_finite(&self) -> bool {
        self.origin.is_finite() && self.size.is_finite()
    }
    /// Rect with non-negative size spanning the same edges (a rect
    /// built with negative width/height flips around its origin).
    pub fn normalized(&self) -> Rect {
        let r = Rect::from_corners(self.origin, Point::new(self.right(), self.bottom()));
        if r.is_finite() {
            r
        } else {
            Rect::new(
                r.origin.sanitized().x,
                r.origin.sanitized().y,
                if r.width().is_finite() {
                    r.width()
                } else {
                    0.0
                },
                if r.height().is_finite() {
                    r.height()
                } else {
                    0.0
                },
            )
        }
    }
    pub fn area(&self) -> f32 {
        self.size.area()
    }
    pub fn perimeter(&self) -> f32 {
        self.size.perimeter()
    }
    /// Corners: top-left, top-right, bottom-right, bottom-left.
    pub fn corners(&self) -> [Point; 4] {
        [
            Point::new(self.left(), self.top()),
            Point::new(self.right(), self.top()),
            Point::new(self.right(), self.bottom()),
            Point::new(self.left(), self.bottom()),
        ]
    }
    /// True when `other` lies entirely inside (edges may touch).
    pub fn contains_rect(&self, other: Rect) -> bool {
        !other.is_empty()
            && other.left() >= self.left()
            && other.right() <= self.right()
            && other.top() >= self.top()
            && other.bottom() <= self.bottom()
    }
    pub fn intersection_area(&self, other: Rect) -> f32 {
        self.intersect(other).map_or(0.0, |r| r.area())
    }
    /// Grow to include a point (empty rect becomes a point rect at it
    /// expanded to zero size there; union semantics for real rects).
    pub fn expand_to_include(&self, point: Point) -> Rect {
        let point = point.sanitized();
        if self.is_empty() {
            return Rect::new(point.x, point.y, 0.0, 0.0);
        }
        let r = self.normalized();
        Rect::from_corners(
            Point::new(r.left().min(point.x), r.top().min(point.y)),
            Point::new(r.right().max(point.x), r.bottom().max(point.y)),
        )
    }
    /// Split into left part of width `w` (clamped) and the remainder.
    pub fn split_vertical(&self, w: f32) -> (Rect, Rect) {
        let w = if w.is_finite() {
            w.clamp(0.0, self.width().max(0.0))
        } else {
            0.0
        };
        (
            Rect::new(self.x(), self.y(), w, self.height()),
            Rect::new(
                self.x() + w,
                self.y(),
                (self.width() - w).max(0.0),
                self.height(),
            ),
        )
    }
    /// Split into top part of height `h` (clamped) and the remainder.
    pub fn split_horizontal(&self, h: f32) -> (Rect, Rect) {
        let h = if h.is_finite() {
            h.clamp(0.0, self.height().max(0.0))
        } else {
            0.0
        };
        (
            Rect::new(self.x(), self.y(), self.width(), h),
            Rect::new(
                self.x(),
                self.y() + h,
                self.width(),
                (self.height() - h).max(0.0),
            ),
        )
    }
    /// Center a size inside this rect (may overflow symmetrically).
    pub fn centered(&self, size: Size) -> Rect {
        Rect::new(
            self.x() + (self.width() - size.width) / 2.0,
            self.y() + (self.height() - size.height) / 2.0,
            size.width,
            size.height,
        )
    }
    /// Distance from a point to the rect (0 when inside/on edge).
    pub fn distance_to_point(&self, point: Point) -> f32 {
        let r = self.normalized();
        let point = point.sanitized();
        let dx = (r.left() - point.x).max(point.x - r.right()).max(0.0);
        let dy = (r.top() - point.y).max(point.y - r.bottom()).max(0.0);
        dx.hypot(dy)
    }
    /// Snap edges outward to whole pixels (paint damage rects).
    pub fn snapped_outward(&self) -> Rect {
        let x0 = self.left().floor();
        let y0 = self.top().floor();
        Rect::new(x0, y0, self.right().ceil() - x0, self.bottom().ceil() - y0)
    }
    /// Snap edges inward to whole pixels.
    pub fn snapped_inward(&self) -> Rect {
        let x0 = self.left().ceil();
        let y0 = self.top().ceil();
        Rect::new(
            x0,
            y0,
            (self.right().floor() - x0).max(0.0),
            (self.bottom().floor() - y0).max(0.0),
        )
    }
    pub fn lerp(&self, other: Rect, t: f32) -> Rect {
        // Reuse Point::lerp for the size too: same endpoint and
        // f64-intermediate semantics as the origin.
        let size = Point::new(self.width(), self.height())
            .lerp(Point::new(other.width(), other.height()), t);
        Rect::from_origin_size(self.origin.lerp(other.origin, t), Size::new(size.x, size.y))
    }
    /// Scale around the origin (top-left stays put).
    pub fn scale(&self, sx: f32, sy: f32) -> Rect {
        Rect::new(self.x(), self.y(), self.width() * sx, self.height() * sy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn point_arithmetic_and_distance() {
        let a = Point::new(1.0, 2.0);
        let b = Point::new(4.0, 6.0);
        assert_eq!(a + b, Point::new(5.0, 8.0));
        assert_eq!(b - a, Point::new(3.0, 4.0));
        assert_eq!(a.distance(b), 5.0);
        assert_eq!(a + Size::new(10.0, 20.0), Point::new(11.0, 22.0));
    }

    #[test]
    fn rect_edges_and_center() {
        let r = Rect::new(10.0, 20.0, 100.0, 50.0);
        assert_eq!(r.left(), 10.0);
        assert_eq!(r.top(), 20.0);
        assert_eq!(r.right(), 110.0);
        assert_eq!(r.bottom(), 70.0);
        assert_eq!(r.center(), Point::new(60.0, 45.0));
        assert!(!r.is_empty());
        assert!(Rect::new(0.0, 0.0, 0.0, 10.0).is_empty());
    }

    #[test]
    fn rect_contains() {
        let r = Rect::new(10.0, 10.0, 20.0, 20.0);
        assert!(r.contains(Point::new(10.0, 10.0))); // top-left inclusive
        assert!(r.contains(Point::new(29.9, 29.9)));
        assert!(!r.contains(Point::new(30.0, 15.0))); // right exclusive
        assert!(!r.contains(Point::new(15.0, 30.0))); // bottom exclusive
        assert!(!r.contains(Point::new(9.9, 15.0)));
    }

    #[test]
    fn rect_intersect_and_intersects() {
        let a = Rect::new(0.0, 0.0, 100.0, 100.0);
        let b = Rect::new(50.0, 60.0, 100.0, 100.0);
        assert!(a.intersects(b));
        assert_eq!(a.intersect(b), Some(Rect::new(50.0, 60.0, 50.0, 40.0)));

        let disjoint = Rect::new(200.0, 0.0, 10.0, 10.0);
        assert!(!a.intersects(disjoint));
        assert_eq!(a.intersect(disjoint), None);

        // Touching edges do not overlap.
        let touching = Rect::new(100.0, 0.0, 50.0, 50.0);
        assert!(!a.intersects(touching));
        assert_eq!(a.intersect(touching), None);

        // Fully contained.
        let inner = Rect::new(10.0, 10.0, 5.0, 5.0);
        assert_eq!(a.intersect(inner), Some(inner));
    }

    #[test]
    fn rect_union_inflate_inset_translate() {
        let a = Rect::new(0.0, 0.0, 10.0, 10.0);
        let b = Rect::new(20.0, 5.0, 10.0, 20.0);
        assert_eq!(a.union(b), Rect::new(0.0, 0.0, 30.0, 25.0));
        assert_eq!(Rect::ZERO.union(b), b);
        assert_eq!(a.inflate(2.0), Rect::new(-2.0, -2.0, 14.0, 14.0));
        assert_eq!(a.inflate(-6.0), Rect::new(6.0, 6.0, 0.0, 0.0));
        assert_eq!(
            Rect::new(0.0, 0.0, 100.0, 80.0).inset(10.0, 5.0, 10.0, 5.0),
            Rect::new(10.0, 5.0, 80.0, 70.0)
        );
        assert_eq!(a.translate(3.0, -2.0), Rect::new(3.0, -2.0, 10.0, 10.0));
    }

    #[test]
    fn rect_from_corners_and_clamp() {
        assert_eq!(
            Rect::from_corners(Point::new(30.0, 40.0), Point::new(10.0, 5.0)),
            Rect::new(10.0, 5.0, 20.0, 35.0)
        );
        let r = Rect::new(0.0, 0.0, 10.0, 10.0);
        assert_eq!(r.clamp_point(Point::new(-5.0, 15.0)), Point::new(0.0, 10.0));
        assert_eq!(r.clamp_point(Point::new(5.0, 5.0)), Point::new(5.0, 5.0));
    }
    #[test]
    fn hostile_geometry_never_panics() {
        // Negative-size rect: clamp used to panic on inverted bounds.
        let r = Rect::new(10.0, 10.0, -20.0, -5.0);
        assert_eq!(r.normalized(), Rect::new(-10.0, 5.0, 20.0, 5.0));
        assert_eq!(
            r.clamp_point(Point::new(100.0, -100.0)),
            Point::new(10.0, 5.0)
        );
        let nan = Rect::new(f32::NAN, 0.0, f32::INFINITY, 10.0);
        let _ = nan.clamp_point(Point::new(f32::NAN, f32::INFINITY));
        assert!(!nan.normalized().is_finite() || nan.normalized().width() == 0.0);
        assert_eq!(Point::new(3e38, 0.0).distance(Point::ZERO), 3e38);
        assert!(Point::new(1e30, 1e30).distance(Point::ZERO).is_finite());
    }

    #[test]
    fn rect_depth_helpers() {
        let r = Rect::new(0.0, 0.0, 100.0, 50.0);
        assert!(r.contains_rect(Rect::new(10.0, 10.0, 10.0, 10.0)));
        assert!(!r.contains_rect(Rect::new(90.0, 10.0, 20.0, 10.0)));
        assert_eq!(
            r.intersection_area(Rect::new(50.0, 25.0, 100.0, 100.0)),
            1250.0
        );
        let (a, b) = r.split_vertical(30.0);
        assert_eq!((a.width(), b.x(), b.width()), (30.0, 30.0, 70.0));
        let (a, b) = r.split_horizontal(999.0);
        assert_eq!((a.height(), b.height()), (50.0, 0.0));
        assert_eq!(
            r.centered(Size::new(20.0, 10.0)),
            Rect::new(40.0, 20.0, 20.0, 10.0)
        );
        assert_eq!(r.distance_to_point(Point::new(50.0, 25.0)), 0.0);
        assert_eq!(r.distance_to_point(Point::new(103.0, 54.0)), 5.0);
        assert_eq!(
            Rect::new(0.2, 0.7, 10.5, 9.1).snapped_outward(),
            Rect::new(0.0, 0.0, 11.0, 10.0)
        );
        assert_eq!(
            r.expand_to_include(Point::new(120.0, -5.0)),
            Rect::new(0.0, -5.0, 120.0, 55.0)
        );
        assert_eq!(
            Size::new(200.0, 100.0).fit_within(Size::new(50.0, 50.0)),
            Size::new(50.0, 25.0)
        );
        assert_eq!(
            Size::new(200.0, 100.0).fill_bounds(Size::new(50.0, 50.0)),
            Size::new(100.0, 50.0)
        );
        assert_eq!(Size::new(f32::NAN, -3.0).sanitized(), Size::ZERO);
    }
}
