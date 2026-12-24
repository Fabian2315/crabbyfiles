//! Delaunay triangulation, Voronoi cells and gradient meshes
//! (Paint Leap-12).
//!
//! `procedural` has Worley cells as a noise field and
//! `register` finds Harris corners, but there was no actual
//! computational geometry over point sets — the thing you
//! need to turn corners/anchors into a mesh, build a
//! gradient mesh (the vector-illustration colour tool), or
//! partition a canvas by nearest seed:
//!
//! - **[`delaunay`]**: Bowyer–Watson triangulation with a
//!   super-triangle, duplicate/collinear handling, and
//!   triangle quality statistics. Every triangle's
//!   circumcircle is empty of other points (the Delaunay
//!   property), which maximises the minimum angle.
//! - **[`voronoi_cells`]**: each site's cell as the bounds
//!   rectangle clipped by perpendicular-bisector half-planes
//!   against its Delaunay neighbours — exact cells with
//!   areas, for stippling, territory maps and seed-based
//!   segmentation.
//! - **[`render_gradient_mesh`]**: barycentric colour
//!   interpolation over the triangulation (gradient mesh),
//!   plus [`sample_barycentric`] for single-point queries
//!   and [`sample_idw`] inverse-distance weighting for
//!   scattered-data interpolation without a mesh.
//!
//! Hostile-input rules: point counts capped, non-finite
//! points refused, coordinates clamped to a sane range so
//! circumcircle arithmetic in `f64` cannot overflow, canvas
//! work capped, no panics.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Most points in one triangulation.
pub const MAX_TRIANGULATION_POINTS: usize = 4_096;
/// Coordinates are clamped to this magnitude.
pub const MAX_POINT_COORD: f32 = 1.0e6;
/// Most pixels one gradient-mesh render touches.
pub const MAX_MESH_PIXELS: usize = 16_777_216;

/// One Delaunay triangle, by point index. Vertices are
/// counter-clockwise (y-up).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Triangle {
    pub a: usize,
    pub b: usize,
    pub c: usize,
}

/// A triangulation plus the sanitised point set it indexes.
#[derive(Clone, Debug, PartialEq)]
pub struct Triangulation {
    /// De-duplicated, finite, clamped input points.
    pub points: Vec<(f32, f32)>,
    pub triangles: Vec<Triangle>,
}

impl Triangulation {
    /// Triangles a hand-built struct may smuggle in with
    /// out-of-range or repeated indices are ignored by every
    /// query below, never indexed blindly.
    fn valid_triangles(&self) -> impl Iterator<Item = &Triangle> {
        let n = self.points.len();
        let points = &self.points;
        self.triangles.iter().filter(move |t| {
            t.a < n
                && t.b < n
                && t.c < n
                && t.a != t.b
                && t.b != t.c
                && t.a != t.c
                && [points[t.a], points[t.b], points[t.c]]
                    .iter()
                    .all(|p| p.0.is_finite() && p.1.is_finite())
        })
    }

    /// Unique undirected edges, sorted.
    pub fn edges(&self) -> Vec<(usize, usize)> {
        let mut edges: Vec<(usize, usize)> = Vec::new();
        for t in self.valid_triangles() {
            for (a, b) in [(t.a, t.b), (t.b, t.c), (t.c, t.a)] {
                edges.push((a.min(b), a.max(b)));
            }
        }
        edges.sort_unstable();
        edges.dedup();
        edges
    }

    /// Boundary (convex hull) edges: those used by exactly
    /// one triangle.
    pub fn hull_edges(&self) -> Vec<(usize, usize)> {
        let mut all: Vec<(usize, usize)> = Vec::new();
        for t in self.valid_triangles() {
            for (a, b) in [(t.a, t.b), (t.b, t.c), (t.c, t.a)] {
                all.push((a.min(b), a.max(b)));
            }
        }
        all.sort_unstable();
        let mut hull = Vec::new();
        let mut i = 0;
        while i < all.len() {
            let mut j = i + 1;
            while j < all.len() && all[j] == all[i] {
                j += 1;
            }
            if j - i == 1 {
                hull.push(all[i]);
            }
            i = j;
        }
        hull
    }

    /// Delaunay neighbours of point `index` (points sharing
    /// an edge), sorted. Empty for an out-of-range index.
    pub fn neighbours(&self, index: usize) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::new();
        for (a, b) in self.edges() {
            if a == index {
                out.push(b);
            } else if b == index {
                out.push(a);
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Smallest interior angle over all triangles, in
    /// degrees — the mesh-quality number Delaunay maximises.
    /// `None` when there are no triangles.
    pub fn min_angle_degrees(&self) -> Option<f32> {
        let mut min = f32::INFINITY;
        for t in self.valid_triangles() {
            let pts = [self.points[t.a], self.points[t.b], self.points[t.c]];
            for i in 0..3 {
                let p = pts[i];
                let q = pts[(i + 1) % 3];
                let r = pts[(i + 2) % 3];
                let v1 = (q.0 - p.0, q.1 - p.1);
                let v2 = (r.0 - p.0, r.1 - p.1);
                let cross = v1.0 * v2.1 - v1.1 * v2.0;
                let dot = v1.0 * v2.0 + v1.1 * v2.1;
                min = min.min(cross.abs().atan2(dot).to_degrees());
            }
        }
        if min.is_finite() {
            Some(min)
        } else {
            None
        }
    }

    /// Total area covered by the triangles (the convex hull
    /// area, for a valid triangulation).
    pub fn total_area(&self) -> f32 {
        self.valid_triangles()
            .map(|t| {
                let (ax, ay) = self.points[t.a];
                let (bx, by) = self.points[t.b];
                let (cx, cy) = self.points[t.c];
                ((bx - ax) * (cy - ay) - (cx - ax) * (by - ay)).abs() * 0.5
            })
            .sum()
    }
}

fn sanitize_points(raw: &[(f32, f32)]) -> Option<Vec<(f32, f32)>> {
    if raw.len() > MAX_TRIANGULATION_POINTS {
        return None;
    }
    let mut points: Vec<(f32, f32)> = Vec::with_capacity(raw.len());
    for &(x, y) in raw {
        // Past the coordinate cap refuses the set instead
        // of clamping into a different point set (proof25).
        if !x.is_finite()
            || !y.is_finite()
            || x.abs() > MAX_POINT_COORD
            || y.abs() > MAX_POINT_COORD
        {
            return None;
        }
        let p = (x, y);
        // Drop exact/near duplicates: Bowyer-Watson degenerates
        // on coincident points.
        if !points
            .iter()
            .any(|q| (q.0 - p.0).abs() < 1e-6 && (q.1 - p.1).abs() < 1e-6)
        {
            points.push(p);
        }
    }
    Some(points)
}

/// Circumcircle test in f64: is `p` strictly inside the
/// circumcircle of CCW triangle (a, b, c)? Uses the
/// incircle determinant sign, no explicit centre needed.
fn in_circumcircle(a: (f64, f64), b: (f64, f64), c: (f64, f64), p: (f64, f64)) -> bool {
    let ax = a.0 - p.0;
    let ay = a.1 - p.1;
    let bx = b.0 - p.0;
    let by = b.1 - p.1;
    let cx = c.0 - p.0;
    let cy = c.1 - p.1;
    let det = (ax * ax + ay * ay) * (bx * cy - cx * by) - (bx * bx + by * by) * (ax * cy - cx * ay)
        + (cx * cx + cy * cy) * (ax * by - bx * ay);
    det > 0.0
}

fn orient(a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> f64 {
    (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
}

/// Delaunay-triangulate a point set (Bowyer–Watson).
/// Returns `None` for hostile input (too many/non-finite
/// points); fewer than 3 distinct points, or an all-collinear
/// set, yields a triangulation with no triangles rather than
/// an error — callers can still use the point set.
pub fn delaunay(raw: &[(f32, f32)]) -> Option<Triangulation> {
    let points = sanitize_points(raw)?;
    if points.len() < 3 {
        return Some(Triangulation {
            points,
            triangles: Vec::new(),
        });
    }
    let pts: Vec<(f64, f64)> = points.iter().map(|p| (p.0 as f64, p.1 as f64)).collect();
    // Super-triangle comfortably containing the bounding box.
    let (mut min_x, mut min_y) = (f64::INFINITY, f64::INFINITY);
    let (mut max_x, mut max_y) = (f64::NEG_INFINITY, f64::NEG_INFINITY);
    for &(x, y) in &pts {
        min_x = min_x.min(x);
        min_y = min_y.min(y);
        max_x = max_x.max(x);
        max_y = max_y.max(y);
    }
    let d = ((max_x - min_x).max(max_y - min_y)).max(1.0) * 100.0;
    let (mx, my) = ((min_x + max_x) / 2.0, (min_y + max_y) / 2.0);
    let mut work = pts.clone();
    let super_start = work.len();
    work.push((mx - d, my - d));
    work.push((mx + d, my - d));
    work.push((mx, my + d));
    // Working triangles as index triples into `work`, CCW.
    let mut triangles: Vec<(usize, usize, usize)> =
        vec![(super_start, super_start + 1, super_start + 2)];
    for p in 0..pts.len() {
        // Cavity: triangles whose circumcircle contains p.
        let mut cavity: Vec<usize> = Vec::new();
        for (i, &(a, b, c)) in triangles.iter().enumerate() {
            if in_circumcircle(work[a], work[b], work[c], work[p]) {
                cavity.push(i);
            }
        }
        if cavity.is_empty() {
            continue;
        }
        // Cavity boundary: edges used by exactly one cavity
        // triangle, kept in their original (CCW) direction.
        let mut boundary: Vec<(usize, usize)> = Vec::new();
        for &i in &cavity {
            let (a, b, c) = triangles[i];
            for edge in [(a, b), (b, c), (c, a)] {
                if let Some(pos) = boundary.iter().position(|&e| e == (edge.1, edge.0)) {
                    boundary.remove(pos);
                } else {
                    boundary.push(edge);
                }
            }
        }
        let cavity_set: std::collections::HashSet<usize> = cavity.into_iter().collect();
        triangles = triangles
            .into_iter()
            .enumerate()
            .filter(|(i, _)| !cavity_set.contains(i))
            .map(|(_, t)| t)
            .collect();
        for (a, b) in boundary {
            // Fan triangle (a, b, p); skip degenerate slivers
            // (p collinear with the boundary edge).
            if orient(work[a], work[b], work[p]).abs() > 1e-12 {
                if orient(work[a], work[b], work[p]) > 0.0 {
                    triangles.push((a, b, p));
                } else {
                    triangles.push((b, a, p));
                }
            }
        }
    }
    // Drop triangles touching super-triangle vertices.
    let triangles: Vec<Triangle> = triangles
        .into_iter()
        .filter(|(a, b, c)| *a < super_start && *b < super_start && *c < super_start)
        .map(|(a, b, c)| Triangle { a, b, c })
        .collect();
    Some(Triangulation { points, triangles })
}

/// One Voronoi cell: the region of the bounds rectangle
/// closer to `site` than to any other site.
#[derive(Clone, Debug, PartialEq)]
pub struct VoronoiCell {
    pub site: usize,
    /// Cell polygon (CCW, y-up), clipped to the bounds.
    pub polygon: Vec<(f32, f32)>,
    /// Cell area; cells tile the bounds, so areas sum to the
    /// bounds area (within float error).
    pub area: f32,
}

/// Voronoi cells for a triangulation's points, clipped to
/// `bounds` = `(min_x, min_y, max_x, max_y)`. Each cell is
/// the bounds rectangle clipped by the bisector half-planes
/// of the site's Delaunay neighbours (non-neighbours cannot
/// bound the cell). Sites with no neighbours (degenerate
/// sets) fall back to clipping against every other site.
pub fn voronoi_cells(tri: &Triangulation, bounds: (f32, f32, f32, f32)) -> Vec<VoronoiCell> {
    let (min_x, min_y, max_x, max_y) = bounds;
    if ![min_x, min_y, max_x, max_y].iter().all(|v| v.is_finite())
        || max_x <= min_x
        || max_y <= min_y
    {
        return Vec::new();
    }
    if tri.points.len() > MAX_TRIANGULATION_POINTS {
        return Vec::new();
    }
    // Forged sites/bounds refuse whole (proof25):
    // duplicate sites each claimed the full bounds cell,
    // and bounds far past the coordinate cap overflowed
    // the clipping/area arithmetic.
    if [min_x, min_y, max_x, max_y]
        .iter()
        .any(|v| v.abs() > MAX_POINT_COORD)
        || tri.points.iter().any(|&(x, y)| {
            !x.is_finite()
                || !y.is_finite()
                || x.abs() > MAX_POINT_COORD
                || y.abs() > MAX_POINT_COORD
        })
        || tri.points.iter().enumerate().any(|(i, p)| {
            tri.points[i + 1..]
                .iter()
                .any(|q| (q.0 - p.0).abs() < 1e-6 && (q.1 - p.1).abs() < 1e-6)
        })
    {
        return Vec::new();
    }
    // Build adjacency once: neighbours(site) rebuilt and
    // sorted the full edge list per site (billions of
    // comparisons at the point cap, proof round 7).
    let mut adjacency: Vec<Vec<usize>> = vec![Vec::new(); tri.points.len()];
    for (a, b) in tri.edges() {
        adjacency[a].push(b);
        adjacency[b].push(a);
    }
    let mut cells = Vec::with_capacity(tri.points.len());
    for (site, &sp) in tri.points.iter().enumerate() {
        if !sp.0.is_finite() || !sp.1.is_finite() {
            cells.push(VoronoiCell {
                site,
                polygon: Vec::new(),
                area: 0.0,
            });
            continue;
        }
        let mut polygon = vec![
            (min_x, min_y),
            (max_x, min_y),
            (max_x, max_y),
            (min_x, max_y),
        ];
        let mut rivals = adjacency[site].clone();
        if rivals.is_empty() {
            rivals = (0..tri.points.len()).filter(|&i| i != site).collect();
        }
        for rival in rivals {
            let Some(&rp) = tri.points.get(rival) else {
                continue;
            };
            if !rp.0.is_finite() || !rp.1.is_finite() {
                continue;
            }
            // Keep the half-plane of points closer to sp than
            // rp: (p - midpoint) . (rp - sp) <= 0.
            let mid = ((sp.0 + rp.0) / 2.0, (sp.1 + rp.1) / 2.0);
            let dir = (rp.0 - sp.0, rp.1 - sp.1);
            let mut clipped: Vec<(f32, f32)> = Vec::with_capacity(polygon.len() + 1);
            for i in 0..polygon.len() {
                let cur = polygon[i];
                let next = polygon[(i + 1) % polygon.len()];
                let d_cur = (cur.0 - mid.0) * dir.0 + (cur.1 - mid.1) * dir.1;
                let d_next = (next.0 - mid.0) * dir.0 + (next.1 - mid.1) * dir.1;
                if d_cur <= 0.0 {
                    clipped.push(cur);
                }
                if (d_cur < 0.0) != (d_next < 0.0) {
                    let t = d_cur / (d_cur - d_next);
                    clipped.push((cur.0 + (next.0 - cur.0) * t, cur.1 + (next.1 - cur.1) * t));
                }
            }
            polygon = clipped;
            if polygon.is_empty() {
                break;
            }
        }
        let area = crate::contour::polygon_signed_area(&polygon).abs();
        cells.push(VoronoiCell {
            site,
            polygon,
            area,
        });
    }
    cells
}

/// Barycentric weights of `p` in triangle (a, b, c), or
/// `None` for a degenerate triangle. Weights outside
/// `0.0..=1.0` mean `p` is outside.
pub fn barycentric(p: (f32, f32), a: (f32, f32), b: (f32, f32), c: (f32, f32)) -> Option<[f32; 3]> {
    if ![p, a, b, c]
        .iter()
        .all(|q| q.0.is_finite() && q.1.is_finite())
    {
        return None;
    }
    // f64 throughout (proof round 8): finite f32
    // coordinates near 1e38 overflowed the products to
    // inf, and inf/inf returned Some([NaN, NaN, NaN]).
    let (px, py) = (p.0 as f64, p.1 as f64);
    let (ax, ay) = (a.0 as f64, a.1 as f64);
    let (bx, by) = (b.0 as f64, b.1 as f64);
    let (cx, cy) = (c.0 as f64, c.1 as f64);
    let denom = (by - cy) * (ax - cx) + (cx - bx) * (ay - cy);
    if !denom.is_finite() || denom.abs() < 1e-12 {
        return None;
    }
    let w0 = ((by - cy) * (px - cx) + (cx - bx) * (py - cy)) / denom;
    let w1 = ((cy - ay) * (px - cx) + (ax - cx) * (py - cy)) / denom;
    let weights = [w0 as f32, w1 as f32, (1.0 - w0 - w1) as f32];
    if weights.iter().all(|w| w.is_finite()) {
        Some(weights)
    } else {
        None
    }
}

/// Interpolate per-point scalar `values` at `p` over the
/// triangulation. `None` when `p` is outside the convex hull
/// or the value count mismatches.
pub fn sample_barycentric(tri: &Triangulation, values: &[f32], p: (f32, f32)) -> Option<f32> {
    if values.len() != tri.points.len() {
        return None;
    }
    for t in tri.valid_triangles() {
        if let Some(w) = barycentric(p, tri.points[t.a], tri.points[t.b], tri.points[t.c]) {
            if w.iter().all(|v| *v >= -1e-6) {
                let v = w[0] * values[t.a] + w[1] * values[t.b] + w[2] * values[t.c];
                return if v.is_finite() { Some(v) } else { None };
            }
        }
    }
    None
}

/// Inverse-distance-weighted interpolation of scattered
/// samples (Shepard's method). `power` must be in
/// `0.5..=8.0` and every sample finite — out-of-range
/// power or an invalid sample refuses whole rather than
/// clamping/dropping. An exact hit returns that value.
pub fn sample_idw(points: &[(f32, f32)], values: &[f32], p: (f32, f32), power: f32) -> Option<f32> {
    if points.is_empty()
        || points.len() != values.len()
        || points.len() > MAX_TRIANGULATION_POINTS
        || !p.0.is_finite()
        || !p.1.is_finite()
    {
        return None;
    }
    if !(0.5..=8.0).contains(&power)
        || points
            .iter()
            .zip(values)
            .any(|(q, v)| !q.0.is_finite() || !q.1.is_finite() || !v.is_finite())
    {
        return None;
    }
    let mut weighted = 0.0f64;
    let mut weights = 0.0f64;
    for (q, v) in points.iter().zip(values) {
        let d2 = ((p.0 - q.0) as f64).powi(2) + ((p.1 - q.1) as f64).powi(2);
        if d2 < 1e-12 {
            return Some(*v);
        }
        let w = 1.0 / d2.powf(power as f64 / 2.0);
        weighted += w * *v as f64;
        weights += w;
    }
    if weights > 0.0 {
        Some((weighted / weights) as f32)
    } else {
        None
    }
}

/// Index of the nearest point to `p` (ties: lowest index).
/// Any non-finite sample refuses whole rather than being
/// silently dropped.
pub fn nearest_point(points: &[(f32, f32)], p: (f32, f32)) -> Option<usize> {
    if !p.0.is_finite()
        || !p.1.is_finite()
        || points.iter().any(|q| !q.0.is_finite() || !q.1.is_finite())
    {
        return None;
    }
    let mut best: Option<(usize, f64)> = None;
    for (i, q) in points.iter().enumerate() {
        let d2 = ((p.0 - q.0) as f64).powi(2) + ((p.1 - q.1) as f64).powi(2);
        if best.is_none_or(|(_, bd)| d2 < bd) {
            best = Some((i, d2));
        }
    }
    best.map(|(i, _)| i)
}

/// Render a gradient mesh: triangulate `points`, then fill
/// each triangle with barycentric interpolation of the
/// per-point ARGB `colors` (alpha interpolated too). Pixels
/// outside the convex hull keep the canvas's existing
/// colour. Returns pixels written, or `None` on hostile
/// input.
pub fn render_gradient_mesh(
    canvas: &mut Canvas,
    points: &[(f32, f32)],
    colors: &[u32],
) -> Option<usize> {
    if !is_consistent_canvas(canvas)
        || canvas.pixels.len() > MAX_MESH_PIXELS
        || points.len() != colors.len()
    {
        return None;
    }
    let tri = delaunay(points)?;
    if tri.points.len() != points.len() {
        // Duplicates were dropped; colour indexing would be
        // ambiguous, so refuse rather than guess.
        return None;
    }
    let channels = |px: u32| -> [f32; 4] {
        // Alpha-0 stored RGB must not bleed into the mesh.
        let px = if px >> 24 == 0 { 0 } else { px };
        [
            ((px >> 24) & 0xff) as f32,
            ((px >> 16) & 0xff) as f32,
            ((px >> 8) & 0xff) as f32,
            (px & 0xff) as f32,
        ]
    };
    let mut written = 0usize;
    for t in &tri.triangles {
        let (a, b, c) = (tri.points[t.a], tri.points[t.b], tri.points[t.c]);
        let (ca, cb, cc) = (
            channels(colors[t.a]),
            channels(colors[t.b]),
            channels(colors[t.c]),
        );
        let min_x = a.0.min(b.0).min(c.0).floor().max(0.0) as i32;
        let max_x = a.0.max(b.0).max(c.0).ceil().min(canvas.width as f32 - 1.0) as i32;
        let min_y = a.1.min(b.1).min(c.1).floor().max(0.0) as i32;
        let max_y = a.1.max(b.1).max(c.1).ceil().min(canvas.height as f32 - 1.0) as i32;
        for y in min_y..=max_y {
            for x in min_x..=max_x {
                let p = (x as f32 + 0.5, y as f32 + 0.5);
                if let Some(w) = barycentric(p, a, b, c) {
                    if w.iter().all(|v| *v >= -1e-6) {
                        let mut out = 0u32;
                        for ch in 0..4 {
                            let v = w[0] * ca[ch] + w[1] * cb[ch] + w[2] * cc[ch];
                            out |= (v.round().clamp(0.0, 255.0) as u32) << (24 - 8 * ch);
                        }
                        canvas.pixels[(y as u32 * canvas.width + x as u32) as usize] = out;
                        written += 1;
                    }
                }
            }
        }
    }
    Some(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grid_points(n: usize, spacing: f32) -> Vec<(f32, f32)> {
        // Deterministic LCG jitter (decorrelated per axis;
        // simple modular hashes made near-collinear rows,
        // whose true Delaunay triangulation is legitimately
        // skinny along the hull).
        let mut state = 0x1234_5678u32;
        let mut next = move || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 16) as f32 / 65_536.0
        };
        let mut pts = Vec::new();
        for y in 0..n {
            for x in 0..n {
                pts.push((
                    x as f32 * spacing + next() * spacing * 0.4,
                    y as f32 * spacing + next() * spacing * 0.4,
                ));
            }
        }
        pts
    }

    #[test]
    fn delaunay_grid_satisfies_euler_and_area() {
        let pts = grid_points(6, 10.0);
        let tri = delaunay(&pts).unwrap();
        assert_eq!(tri.points.len(), 36);
        // Euler: T = 2n - 2 - h, h = hull points. Just check
        // a sane count and that triangles tile the hull area.
        assert!(tri.triangles.len() >= 40, "{}", tri.triangles.len());
        let hull_area = {
            // Hull polygon from boundary edges, area via
            // shoelace on ordered hull points is fiddly; use
            // bounding expectation: points span ~50x50.
            tri.total_area()
        };
        assert!(hull_area > 2_000.0 && hull_area < 3_400.0, "{hull_area}");
        // Delaunay property: no point inside any circumcircle
        // (checked with a small tolerance for cocircular sets).
        for t in &tri.triangles {
            let (a, b, c) = (tri.points[t.a], tri.points[t.b], tri.points[t.c]);
            // Circumcentre.
            let d = 2.0 * (a.0 * (b.1 - c.1) + b.0 * (c.1 - a.1) + c.0 * (a.1 - b.1));
            if d.abs() < 1e-9 {
                continue;
            }
            let ux = ((a.0 * a.0 + a.1 * a.1) * (b.1 - c.1)
                + (b.0 * b.0 + b.1 * b.1) * (c.1 - a.1)
                + (c.0 * c.0 + c.1 * c.1) * (a.1 - b.1))
                / d;
            let uy = ((a.0 * a.0 + a.1 * a.1) * (c.0 - b.0)
                + (b.0 * b.0 + b.1 * b.1) * (a.0 - c.0)
                + (c.0 * c.0 + c.1 * c.1) * (b.0 - a.0))
                / d;
            let radius = (a.0 - ux).hypot(a.1 - uy);
            for (i, p) in tri.points.iter().enumerate() {
                if i == t.a || i == t.b || i == t.c {
                    continue;
                }
                let dist = (p.0 - ux).hypot(p.1 - uy);
                assert!(dist >= radius - 0.05, "point {i} inside circumcircle");
            }
        }
        // Hull-strip triangles can be skinny when the top
        // row is near-collinear; the circumcircle property
        // above is the real Delaunay check.
        assert!(tri.min_angle_degrees().unwrap() > 0.1);
        assert!(!tri.hull_edges().is_empty());
        assert!(tri.neighbours(0).len() >= 2);
    }

    #[test]
    fn delaunay_degenerate_inputs() {
        assert_eq!(delaunay(&[]).unwrap().triangles.len(), 0);
        assert_eq!(
            delaunay(&[(0.0, 0.0), (1.0, 1.0)]).unwrap().triangles.len(),
            0
        );
        // Collinear: no triangles, no panic.
        let line = delaunay(&[(0.0, 0.0), (1.0, 0.0), (2.0, 0.0), (3.0, 0.0)]).unwrap();
        assert_eq!(line.triangles.len(), 0);
        // Duplicates dropped.
        let dup = delaunay(&[(0.0, 0.0), (0.0, 0.0), (10.0, 0.0), (0.0, 10.0)]).unwrap();
        assert_eq!(dup.points.len(), 3);
        assert_eq!(dup.triangles.len(), 1);
        // Hostile.
        assert!(delaunay(&[(f32::NAN, 0.0)]).is_none());
        assert!(delaunay(&vec![(0.0, 0.0); MAX_TRIANGULATION_POINTS + 1]).is_none());
    }

    #[test]
    fn voronoi_cells_tile_bounds() {
        let pts = grid_points(5, 20.0);
        let tri = delaunay(&pts).unwrap();
        let cells = voronoi_cells(&tri, (0.0, 0.0, 100.0, 100.0));
        assert_eq!(cells.len(), 25);
        let total: f32 = cells.iter().map(|c| c.area).sum();
        assert!((total - 10_000.0).abs() < 1.0, "total area {total}");
        // Each site lies inside its own cell.
        for cell in &cells {
            assert!(crate::contour::point_in_polygon(
                tri.points[cell.site],
                &cell.polygon
            ));
        }
        assert!(voronoi_cells(&tri, (0.0, 0.0, 0.0, 1.0)).is_empty());
    }

    #[test]
    fn barycentric_and_idw_sampling() {
        let pts = vec![(0.0, 0.0), (10.0, 0.0), (0.0, 10.0), (10.0, 10.0)];
        let values = vec![0.0, 10.0, 20.0, 30.0];
        let tri = delaunay(&pts).unwrap();
        // Centre: average of the field x + 2y at (5,5) = 15.
        let centre = sample_barycentric(&tri, &values, (5.0, 5.0)).unwrap();
        assert!((centre - 15.0).abs() < 0.01, "{centre}");
        assert!(sample_barycentric(&tri, &values, (50.0, 50.0)).is_none());
        assert_eq!(sample_idw(&pts, &values, (10.0, 0.0), 2.0), Some(10.0));
        let idw_centre = sample_idw(&pts, &values, (5.0, 5.0), 2.0).unwrap();
        assert!((idw_centre - 15.0).abs() < 0.01);
        assert_eq!(nearest_point(&pts, (9.0, 1.0)), Some(1));
    }

    #[test]
    fn gradient_mesh_renders_interpolated_colour() {
        let mut canvas = Canvas::new(21, 21, 0xff00_0000);
        let points = vec![(0.0, 0.0), (20.0, 0.0), (0.0, 20.0), (20.0, 20.0)];
        let colors = vec![0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xffff_ffff];
        let written = render_gradient_mesh(&mut canvas, &points, &colors).unwrap();
        assert!(written > 300);
        // Pixel at (5,5) sits inside one mesh triangle, a
        // blend of three corners: no channel near 0 or 255.
        // (The exact centre lies on the diagonal and blends
        // only two corners.)
        let centre = canvas.pixels[5 * 21 + 5];
        for shift in [16, 8, 0] {
            let v = (centre >> shift) & 0xff;
            assert!((40..=220).contains(&v), "channel {v} centre {centre:#010x}");
        }
        // Duplicate points refused (colour ambiguity).
        let dup_points = vec![(0.0, 0.0), (0.0, 0.0), (10.0, 0.0), (0.0, 10.0)];
        assert!(render_gradient_mesh(&mut canvas, &dup_points, &colors).is_none());
    }
}
