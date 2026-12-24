//! Iso-contours and polygon offsetting (Paint Leap-12).
//!
//! `segment` traces binary boundaries and `vector_path` fills
//! and strokes paths, but two geometry primitives were
//! missing:
//!
//! - **Marching squares** ([`marching_squares`]): iso-lines
//!   of a scalar field (canvas luma, a height field from
//!   `surface_maps`, a distance transform) as chained
//!   polylines, with the asymptotic decider for saddle cells
//!   so topology stays consistent. This is topographic-map
//!   contours, threshold previews and vectorisation input.
//! - **Polygon offsetting** ([`polygon_offset`]): expand or
//!   shrink a polygon by a distance with miter/bevel/round
//!   joins — stroke outlines, selection grow/shrink as
//!   geometry, print bleed/trap planning. (Self-intersections
//!   from large inward offsets are not resolved; that needs
//!   a full polygon clipper and is documented as such.)
//! - **Contour analysis** ([`contour_report`]): closed/open
//!   counts, total length, enclosed area and nesting depth
//!   (how many closed contours contain each contour — the
//!   even-odd fill structure of a thresholded shape).
//!
//! Hostile-input rules: field dimensions checked against the
//! buffer, cell/point counts capped, non-finite samples
//! treated as below-iso, no panics.

use std::collections::HashMap;

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Most field samples one contour pass processes.
pub const MAX_CONTOUR_SAMPLES: usize = 16_777_216;
/// Most segments one contour pass emits.
pub const MAX_CONTOUR_SEGMENTS: usize = 1_048_576;
/// Most vertices in a polygon handed to [`polygon_offset`].
pub const MAX_OFFSET_POINTS: usize = 4_096;
/// Largest offset distance accepted.
pub const MAX_OFFSET_DISTANCE: f32 = 4_096.0;

/// One chained iso-line.
#[derive(Clone, Debug, PartialEq)]
pub struct Contour {
    /// Polyline vertices in field coordinates (sample grid:
    /// sample `(x, y)` sits at `(x, y)`).
    pub points: Vec<(f32, f32)>,
    /// True when the line loops back to its start.
    pub closed: bool,
}

impl Contour {
    /// Polyline length (closing segment included when closed).
    pub fn length(&self) -> f32 {
        // f64 accumulation (proof25): huge finite points
        // overflowed f32 segment differences to inf. A
        // length past f32, or any non-finite point, is NaN
        // rather than an infinite/partial length.
        if self
            .points
            .iter()
            .any(|p| !p.0.is_finite() || !p.1.is_finite())
        {
            return f32::NAN;
        }
        let mut total = 0.0f64;
        for pair in self.points.windows(2) {
            total += dist(pair[0], pair[1]) as f64;
        }
        if self.closed && self.points.len() > 2 {
            total += dist(self.points[self.points.len() - 1], self.points[0]) as f64;
        }
        if total > f32::MAX as f64 {
            f32::NAN
        } else {
            total as f32
        }
    }

    /// Signed enclosed area (shoelace); 0 for open contours.
    /// Positive is counter-clockwise in y-up coordinates.
    pub fn signed_area(&self) -> f32 {
        if !self.closed {
            return 0.0;
        }
        polygon_signed_area(&self.points)
    }

    /// Vertex centroid (mean of points), if any.
    pub fn centroid(&self) -> Option<(f32, f32)> {
        if self.points.is_empty()
            || self
                .points
                .iter()
                .any(|p| !p.0.is_finite() || !p.1.is_finite())
        {
            return None;
        }
        // f64 sums: two points at 3e38 overflowed the f32
        // sum to an infinite centroid (proof25).
        let n = self.points.len() as f64;
        Some((
            (self.points.iter().map(|p| p.0 as f64).sum::<f64>() / n) as f32,
            (self.points.iter().map(|p| p.1 as f64).sum::<f64>() / n) as f32,
        ))
    }
}

fn dist(a: (f32, f32), b: (f32, f32)) -> f32 {
    ((a.0 as f64 - b.0 as f64).hypot(a.1 as f64 - b.1 as f64)) as f32
}

/// Shoelace signed area of a polygon.
pub fn polygon_signed_area(points: &[(f32, f32)]) -> f32 {
    // A non-finite vertex voids the polygon (proof25):
    // skipping its edges reported the area of a different
    // polygon. An area past f32 is NaN, not inf.
    if points.iter().any(|p| !p.0.is_finite() || !p.1.is_finite()) {
        return f32::NAN;
    }
    let mut sum = 0.0f64;
    for i in 0..points.len() {
        let (x0, y0) = points[i];
        let (x1, y1) = points[(i + 1) % points.len()];
        sum += x0 as f64 * y1 as f64 - x1 as f64 * y0 as f64;
    }
    let area = sum * 0.5;
    if area.abs() > f32::MAX as f64 {
        f32::NAN
    } else {
        area as f32
    }
}

/// Even-odd point-in-polygon test (ray casting). Non-finite
/// input is outside.
pub fn point_in_polygon(point: (f32, f32), polygon: &[(f32, f32)]) -> bool {
    if !point.0.is_finite()
        || !point.1.is_finite()
        || polygon.len() < 3
        || polygon.iter().any(|p| !p.0.is_finite() || !p.1.is_finite())
    {
        return false;
    }
    let mut inside = false;
    let mut j = polygon.len() - 1;
    for i in 0..polygon.len() {
        let (xi, yi) = polygon[i];
        let (xj, yj) = polygon[j];
        if (yi > point.1) != (yj > point.1) {
            let x_cross = xi as f64
                + (point.1 as f64 - yi as f64) / (yj as f64 - yi as f64) * (xj as f64 - xi as f64);
            if (point.0 as f64) < x_cross {
                inside = !inside;
            }
        }
        j = i;
    }
    inside
}

type Segment = ((f32, f32), (f32, f32));

/// Raw marching-squares segments for a field. Exposed for
/// callers that want to render or clip segments themselves;
/// most callers want the chained [`marching_squares`].
pub fn marching_squares_segments(
    field: &[f32],
    width: usize,
    height: usize,
    iso: f32,
) -> Option<Vec<Segment>> {
    if width < 2
        || height < 2
        || width.checked_mul(height)? != field.len()
        || field.len() > MAX_CONTOUR_SAMPLES
        || !iso.is_finite()
    {
        return None;
    }
    let sample = |x: usize, y: usize| -> f32 {
        let v = field[y * width + x];
        if v.is_finite() {
            v
        } else {
            f32::NEG_INFINITY
        }
    };
    // Linear interpolation factor along an edge; the caller
    // guarantees the endpoints straddle the iso value.
    let t = |a: f32, b: f32| -> f32 {
        let denom = b - a;
        if denom == 0.0 || !denom.is_finite() {
            0.5
        } else {
            // Keep crossings strictly inside the edge: an iso
            // value exactly at a sample would otherwise put
            // several segment endpoints on one grid point and
            // make chaining ambiguous.
            ((iso - a) / denom).clamp(0.001, 0.999)
        }
    };
    let mut segments: Vec<Segment> = Vec::new();
    for y in 0..height - 1 {
        for x in 0..width - 1 {
            // Corners: a top-left, b top-right, c bottom-right,
            // d bottom-left.
            let va = sample(x, y);
            let vb = sample(x + 1, y);
            let vc = sample(x + 1, y + 1);
            let vd = sample(x, y + 1);
            let mut case = 0u8;
            if va >= iso {
                case |= 1;
            }
            if vb >= iso {
                case |= 2;
            }
            if vc >= iso {
                case |= 4;
            }
            if vd >= iso {
                case |= 8;
            }
            if case == 0 || case == 15 {
                continue;
            }
            let (fx, fy) = (x as f32, y as f32);
            // Edge crossing points: top, right, bottom, left.
            let top = (fx + t(va, vb), fy);
            let right = (fx + 1.0, fy + t(vb, vc));
            let bottom = (fx + t(vd, vc), fy + 1.0);
            let left = (fx, fy + t(va, vd));
            // Segment table over (top, right, bottom, left).
            // Saddle cases 5 and 10 use the asymptotic decider:
            // the cell centre average decides which diagonal
            // pairing keeps the topology consistent.
            let centre_inside = (va + vb + vc + vd) * 0.25 >= iso;
            let pairs: &[(usize, usize)] = match case {
                1 | 14 => &[(3, 0)],
                2 | 13 => &[(0, 1)],
                3 | 12 => &[(3, 1)],
                4 | 11 => &[(1, 2)],
                5 => {
                    if centre_inside {
                        &[(3, 2), (0, 1)]
                    } else {
                        &[(3, 0), (1, 2)]
                    }
                }
                6 | 9 => &[(0, 2)],
                7 | 8 => &[(3, 2)],
                10 => {
                    if centre_inside {
                        &[(3, 0), (1, 2)]
                    } else {
                        &[(0, 1), (3, 2)]
                    }
                }
                _ => &[],
            };
            let edges = [top, right, bottom, left];
            for &(p, q) in pairs {
                segments.push((edges[p], edges[q]));
                if segments.len() > MAX_CONTOUR_SEGMENTS {
                    return None;
                }
            }
        }
    }
    Some(segments)
}

/// Chain segments into polylines by matching quantised
/// endpoints (adjacent cells compute the shared crossing
/// identically, so exact matching works; quantisation only
/// guards float noise).
fn chain_segments(segments: &[Segment]) -> Vec<Contour> {
    fn key(p: (f32, f32)) -> (i64, i64) {
        (
            (p.0 as f64 * 4096.0).round() as i64,
            (p.1 as f64 * 4096.0).round() as i64,
        )
    }
    let mut by_endpoint: HashMap<(i64, i64), Vec<usize>> = HashMap::new();
    for (i, (a, b)) in segments.iter().enumerate() {
        by_endpoint.entry(key(*a)).or_default().push(i);
        by_endpoint.entry(key(*b)).or_default().push(i);
    }
    let mut used = vec![false; segments.len()];
    let mut contours = Vec::new();
    for start in 0..segments.len() {
        if used[start] {
            continue;
        }
        used[start] = true;
        let mut points = vec![segments[start].0, segments[start].1];
        // Grow from the tail, then from the head, until no
        // unused segment touches either end. Head growth
        // collects into a side vec reversed once at the
        // end: insert(0) per point was quadratic memmove
        // near the segment cap (proof round 7).
        let mut head: Vec<(f32, f32)> = Vec::new();
        for grow_tail in [true, false] {
            loop {
                let end = if grow_tail {
                    *points.last().unwrap()
                } else {
                    *head.last().unwrap_or(&points[0])
                };
                let next = by_endpoint
                    .get(&key(end))
                    .and_then(|candidates| candidates.iter().copied().find(|&i| !used[i]));
                let Some(i) = next else { break };
                used[i] = true;
                let (a, b) = segments[i];
                let far = if key(a) == key(end) { b } else { a };
                if grow_tail {
                    points.push(far);
                } else {
                    head.push(far);
                }
            }
        }
        if !head.is_empty() {
            head.reverse();
            head.extend(points);
            points = head;
        }
        let closed = points.len() > 2 && key(points[0]) == key(*points.last().unwrap());
        if closed {
            points.pop(); // closing point duplicates the start
        }
        contours.push(Contour { points, closed });
    }
    contours
}

/// Iso-contours of a scalar field at `iso`, chained into
/// polylines. Samples at or above `iso` are "inside".
pub fn marching_squares(
    field: &[f32],
    width: usize,
    height: usize,
    iso: f32,
) -> Option<Vec<Contour>> {
    let segments = marching_squares_segments(field, width, height, iso)?;
    Some(chain_segments(&segments))
}

/// Normalised luma field of a canvas (`0.0..=1.0`), the usual
/// marching-squares input for threshold previews.
pub fn luma_field(canvas: &Canvas) -> Option<Vec<f32>> {
    if !is_consistent_canvas(canvas) || canvas.pixels.len() > MAX_CONTOUR_SAMPLES {
        return None;
    }
    Some(
        canvas
            .pixels
            .iter()
            .map(|px| {
                // Alpha-weighted: invisible stored RGB draws
                // no contour.
                let a = ((px >> 24) & 0xff) as f32 / 255.0;
                let r = ((px >> 16) & 0xff) as f32;
                let g = ((px >> 8) & 0xff) as f32;
                let b = (px & 0xff) as f32;
                (0.299 * r + 0.587 * g + 0.114 * b) / 255.0 * a
            })
            .collect(),
    )
}

/// Iso-contours of a canvas's luma at `iso` (`0.0..=1.0`).
pub fn canvas_contours(canvas: &Canvas, iso: f32) -> Option<Vec<Contour>> {
    if !(0.0..=1.0).contains(&iso) {
        return None;
    }
    let field = luma_field(canvas)?;
    marching_squares(&field, canvas.width as usize, canvas.height as usize, iso)
}

/// Summary of a contour set, for reports and agent verbs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ContourReport {
    pub total: usize,
    pub closed: usize,
    pub open: usize,
    /// Sum of all contour lengths.
    pub total_length: f32,
    /// Largest enclosed area among closed contours.
    pub largest_area: f32,
    /// Deepest nesting (a closed contour inside a closed
    /// contour inside ...). 0 when nothing is nested.
    pub max_nesting: usize,
}

/// Analyse a contour set, including nesting depth by
/// point-in-polygon tests between closed contours (capped:
/// sets with more than 512 closed contours report nesting 0
/// rather than running a quadratic pass).
pub fn contour_report(contours: &[Contour]) -> ContourReport {
    let closed: Vec<&Contour> = contours.iter().filter(|c| c.closed).collect();
    let mut max_nesting = 0usize;
    if closed.len() <= 512 {
        for (i, inner) in closed.iter().enumerate() {
            if inner.points.is_empty() {
                continue;
            }
            let probe = inner.points[0];
            let depth = closed
                .iter()
                .enumerate()
                .filter(|(j, outer)| *j != i && point_in_polygon(probe, &outer.points))
                .count();
            max_nesting = max_nesting.max(depth);
        }
    }
    ContourReport {
        total: contours.len(),
        closed: closed.len(),
        open: contours.len() - closed.len(),
        total_length: contours.iter().map(|c| c.length()).sum(),
        largest_area: closed
            .iter()
            .map(|c| c.signed_area().abs())
            .fold(0.0f32, f32::max),
        max_nesting,
    }
}

/// Join style at convex vertices of an offset polygon.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum JoinStyle {
    /// Extend offset edges to their intersection, falling
    /// back to bevel past `miter_limit` (ratio of miter
    /// length to offset distance; `1.0..=10.0`).
    Miter(f32),
    /// Cut the corner with a straight segment.
    Bevel,
    /// Arc around the vertex (segment count from the turn
    /// angle, capped).
    Round,
}

/// Offset a simple polygon by `distance` (positive expands,
/// negative shrinks), returning a new polygon in
/// counter-clockwise (y-up) order regardless of input order.
/// Concave vertices use the offset-line intersection; convex
/// vertices use `join`. Large inward offsets can
/// self-intersect — resolving that needs a polygon clipper
/// and is out of scope. `None` for degenerate/hostile input
/// (fewer than 3 finite points, zero area, oversized).
pub fn polygon_offset(
    polygon: &[(f32, f32)],
    distance: f32,
    join: JoinStyle,
) -> Option<Vec<(f32, f32)>> {
    if polygon.len() < 3
        || polygon.len() > MAX_OFFSET_POINTS
        || !distance.is_finite()
        || distance.abs() > MAX_OFFSET_DISTANCE
        || polygon.iter().any(|p| !p.0.is_finite() || !p.1.is_finite())
        || matches!(join, JoinStyle::Miter(limit) if !(1.0..=10.0).contains(&limit))
    {
        return None;
    }
    // Normalise to CCW (positive signed area, y-up) so the
    // outward normal of edge (dx, dy) is (dy, -dx).
    // Validation runs before the distance-0 shortcut:
    // degenerate polygons returned Some verbatim (proof16).
    // Area in f64: f32 shoelace overflowed to inf/NaN at
    // huge finite coordinates and passed the check.
    let mut pts: Vec<(f32, f32)> = polygon.to_vec();
    let area: f64 = (0..pts.len())
        .map(|i| {
            let (x0, y0) = pts[i];
            let (x1, y1) = pts[(i + 1) % pts.len()];
            x0 as f64 * y1 as f64 - x1 as f64 * y0 as f64
        })
        .sum::<f64>()
        * 0.5;
    if !area.is_finite() || area.abs() < 1e-9 {
        return None;
    }
    if area < 0.0 {
        pts.reverse();
    }
    if distance == 0.0 {
        return Some(pts);
    }
    let n = pts.len();
    // Edge directions and outward normals.
    let mut dirs = Vec::with_capacity(n);
    let mut normals = Vec::with_capacity(n);
    for i in 0..n {
        let a = pts[i];
        let b = pts[(i + 1) % n];
        // Edge diffs in f64: f32 subtraction overflowed at
        // +-3e38 coordinates, yielding NaN directions and
        // a Some(NaN polygon) (proof16).
        let (dx, dy) = (b.0 as f64 - a.0 as f64, b.1 as f64 - a.1 as f64);
        let len = dx.hypot(dy);
        if !(len >= 1e-9) || !len.is_finite() {
            return None; // duplicate consecutive points
        }
        dirs.push(((dx / len) as f32, (dy / len) as f32));
        normals.push(((dy / len) as f32, (-dx / len) as f32));
    }
    let miter_limit = match join {
        JoinStyle::Miter(limit) => limit,
        _ => 4.0,
    };
    let mut out: Vec<(f32, f32)> = Vec::with_capacity(n * 2);
    for i in 0..n {
        let v = pts[i];
        let prev = (i + n - 1) % n;
        let (e1, n1) = (dirs[prev], normals[prev]);
        let (e2, n2) = (dirs[i], normals[i]);
        let p1 = (v.0 + n1.0 * distance, v.1 + n1.1 * distance);
        let p2 = (v.0 + n2.0 * distance, v.1 + n2.1 * distance);
        // Cross product of edge directions: positive is a
        // left (convex, for CCW) turn. Expanding a convex
        // vertex needs a join; shrinking it (or expanding a
        // concave vertex) the offset lines cross and the
        // intersection is the answer.
        let cross = e1.0 * e2.1 - e1.1 * e2.0;
        let needs_join = cross * distance > 1e-9;
        if !needs_join {
            // Intersect lines p1 + t*e1 and p2 + s*e2.
            let denom = e1.0 * e2.1 - e1.1 * e2.0;
            if denom.abs() < 1e-9 {
                out.push(p1); // collinear edges
            } else {
                let t = ((p2.0 - p1.0) * e2.1 - (p2.1 - p1.1) * e2.0) / denom;
                out.push((p1.0 + t * e1.0, p1.1 + t * e1.1));
            }
            continue;
        }
        match join {
            JoinStyle::Bevel => {
                out.push(p1);
                out.push(p2);
            }
            JoinStyle::Miter(_) => {
                // Miter point: v + (n1 + n2) * d / (1 + n1.n2).
                let dot = n1.0 * n2.0 + n1.1 * n2.1;
                let denom = 1.0 + dot;
                if denom < 1e-6 {
                    out.push(p1);
                    out.push(p2);
                } else {
                    let miter = (
                        v.0 + (n1.0 + n2.0) * distance / denom,
                        v.1 + (n1.1 + n2.1) * distance / denom,
                    );
                    if dist(miter, v) > miter_limit * distance.abs() {
                        out.push(p1);
                        out.push(p2);
                    } else {
                        out.push(miter);
                    }
                }
            }
            JoinStyle::Round => {
                let a1 = n1.1.atan2(n1.0);
                let mut sweep = n2.1.atan2(n2.0) - a1;
                // Sweep the short way that follows the turn
                // direction (sign of cross * distance).
                while sweep > std::f32::consts::PI {
                    sweep -= 2.0 * std::f32::consts::PI;
                }
                while sweep < -std::f32::consts::PI {
                    sweep += 2.0 * std::f32::consts::PI;
                }
                let steps =
                    ((sweep.abs() / (std::f32::consts::PI / 12.0)).ceil() as usize).clamp(1, 24);
                for s in 0..=steps {
                    let angle = a1 + sweep * (s as f32 / steps as f32);
                    out.push((v.0 + angle.cos() * distance, v.1 + angle.sin() * distance));
                }
            }
        }
        if out.len() > MAX_OFFSET_POINTS * 8 {
            return None;
        }
    }
    if out.iter().any(|p| !p.0.is_finite() || !p.1.is_finite()) {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disc_field(w: usize, h: usize, cx: f32, cy: f32, r: f32) -> Vec<f32> {
        let mut field = vec![0.0; w * h];
        for y in 0..h {
            for x in 0..w {
                let d = (x as f32 - cx).hypot(y as f32 - cy);
                field[y * w + x] = 1.0 - d / r; // iso 0 at radius r
            }
        }
        field
    }

    #[test]
    fn marching_squares_disc_is_one_closed_loop() {
        let field = disc_field(41, 41, 20.0, 20.0, 12.0);
        let contours = marching_squares(&field, 41, 41, 0.0).unwrap();
        assert_eq!(contours.len(), 1);
        let c = &contours[0];
        assert!(c.closed);
        // Circumference 2*pi*12 ~ 75.4, area pi*144 ~ 452.
        assert!((c.length() - 75.4).abs() < 3.0, "length {}", c.length());
        assert!(
            (c.signed_area().abs() - 452.0).abs() < 25.0,
            "area {}",
            c.signed_area()
        );
        let (cx, cy) = c.centroid().unwrap();
        assert!((cx - 20.0).abs() < 1.0 && (cy - 20.0).abs() < 1.0);
    }

    #[test]
    fn marching_squares_open_line_and_nesting() {
        // Ramp field: iso-line runs edge to edge, open.
        let mut field = vec![0.0; 20 * 10];
        for y in 0..10 {
            for x in 0..20 {
                field[y * 20 + x] = x as f32 / 19.0;
            }
        }
        let contours = marching_squares(&field, 20, 10, 0.5).unwrap();
        assert_eq!(contours.len(), 1);
        assert!(!contours[0].closed);
        // Two nested discs (donut): outer + inner loops.
        let mut donut = disc_field(41, 41, 20.0, 20.0, 16.0);
        let inner = disc_field(41, 41, 20.0, 20.0, 7.0);
        for (d, i) in donut.iter_mut().zip(&inner) {
            *d = d.min(-i); // inside outer AND outside inner
        }
        let contours = marching_squares(&donut, 41, 41, 0.0).unwrap();
        let report = contour_report(&contours);
        assert_eq!(report.closed, 2, "{report:?}");
        assert_eq!(report.max_nesting, 1);
        assert!(report.largest_area > 700.0);
    }

    #[test]
    fn marching_squares_hostile_input() {
        assert!(marching_squares(&[0.0; 10], 3, 3, 0.5).is_none()); // size mismatch
        assert!(marching_squares(&[0.0; 9], 3, 3, f32::NAN).is_none());
        // NaN samples count as below iso, no panic.
        let field = vec![f32::NAN; 25];
        assert_eq!(marching_squares(&field, 5, 5, 0.5).unwrap().len(), 0);
        let canvas = Canvas::new(16, 16, 0xff00_0000);
        assert_eq!(canvas_contours(&canvas, 0.5).unwrap().len(), 0);
    }

    #[test]
    fn polygon_offset_square_all_joins() {
        let square = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        // Miter expansion by 2: 14x14 square, area 196.
        let grown = polygon_offset(&square, 2.0, JoinStyle::Miter(4.0)).unwrap();
        assert_eq!(grown.len(), 4);
        assert!((polygon_signed_area(&grown) - 196.0).abs() < 0.01);
        // Bevel: 8 points, area 196 - 4 corner triangles (2x2/2).
        let bevelled = polygon_offset(&square, 2.0, JoinStyle::Bevel).unwrap();
        assert_eq!(bevelled.len(), 8);
        assert!((polygon_signed_area(&bevelled) - 188.0).abs() < 0.01);
        // Round: area between bevel and miter.
        let rounded = polygon_offset(&square, 2.0, JoinStyle::Round).unwrap();
        let area = polygon_signed_area(&rounded);
        assert!(area > 188.0 && area < 196.0, "round area {area}");
        // Shrink by 2: 6x6, area 36, joins not needed.
        let shrunk = polygon_offset(&square, -2.0, JoinStyle::Bevel).unwrap();
        assert!((polygon_signed_area(&shrunk) - 36.0).abs() < 0.01);
        // Input order does not matter.
        let mut reversed = square;
        reversed.reverse();
        let grown2 = polygon_offset(&reversed, 2.0, JoinStyle::Miter(4.0)).unwrap();
        assert!((polygon_signed_area(&grown2) - 196.0).abs() < 0.01);
    }

    #[test]
    fn polygon_offset_concave_and_miter_limit() {
        // L-shape: the concave vertex must use intersection,
        // not a join, when expanding.
        let l_shape = [
            (0.0, 0.0),
            (10.0, 0.0),
            (10.0, 5.0),
            (5.0, 5.0),
            (5.0, 10.0),
            (0.0, 10.0),
        ];
        let grown = polygon_offset(&l_shape, 1.0, JoinStyle::Bevel).unwrap();
        assert!(polygon_signed_area(&grown) > polygon_signed_area(&l_shape));
        assert!(point_in_polygon((2.5, 2.5), &grown));
        // Very sharp spike: miter would be enormous, limit
        // forces bevel (more points than miter-unlimited).
        let spike = [(0.0, 0.0), (10.0, 2.68), (0.0, 5.36)];
        let limited = polygon_offset(&spike, 1.0, JoinStyle::Miter(2.0)).unwrap();
        let unlimited = polygon_offset(&spike, 1.0, JoinStyle::Miter(10.0)).unwrap();
        assert!(limited.len() > unlimited.len());
        // Hostile inputs.
        assert!(polygon_offset(&[(0.0, 0.0), (1.0, 1.0)], 1.0, JoinStyle::Bevel).is_none());
        assert!(polygon_offset(&spike, f32::NAN, JoinStyle::Bevel).is_none());
        assert!(
            polygon_offset(&[(0.0, 0.0), (1.0, 0.0), (2.0, 0.0)], 1.0, JoinStyle::Bevel).is_none()
        );
    }
}
