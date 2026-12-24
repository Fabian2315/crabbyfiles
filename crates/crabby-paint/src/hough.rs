//! Hough-transform geometry detection (Paint Leap-13).
//!
//! `register` finds corners, `contour` traces iso-lines and
//! `segment` labels regions, but nothing detected *global*
//! geometric primitives — the straight edges, circles,
//! vanishing point and symmetry axis of a scene. This module
//! adds:
//!
//! - **[`edge_points`]**: Sobel edges with gradient
//!   direction, the input to every voter below.
//! - **[`hough_lines`]**: classic (rho, theta) accumulator
//!   voting with non-maximum suppression, plus
//!   [`line_segments`] to turn an infinite line back into
//!   the finite segments that support it (projection +
//!   gap clustering).
//! - **[`hough_circles`]**: gradient-directed circle voting
//!   (centres lie along the gradient line at distance r),
//!   which keeps the 3D accumulator tractable.
//! - **[`vanishing_point`]**: least-squares line
//!   intersection, and [`vanishing_point_ransac`] for line
//!   sets with outliers (deterministic seeded sampling).
//! - **[`symmetry_axis`]**: best vertical/horizontal mirror
//!   axis by mirrored-difference search at half-pixel steps,
//!   with a normalised score.
//! - **[`dominant_orientations`]**: gradient-orientation
//!   histogram peaks (the perspective / deskew hint).
//!
//! Hostile-input rules: canvases must be consistent, pixel
//! and accumulator sizes capped, thresholds/radii clamped
//! or refused when non-finite, no panics.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Most pixels in one detection.
pub const MAX_HOUGH_PIXELS: usize = 4_194_304;
/// Most theta bins in the line accumulator.
pub const MAX_THETA_STEPS: usize = 720;
/// Most lines / circles returned.
pub const MAX_DETECTIONS: usize = 256;
/// Largest circle radius searched.
pub const MAX_CIRCLE_RADIUS: u32 = 512;
/// Most radius values in one circle search.
pub const MAX_RADIUS_STEPS: usize = 128;
/// Most edge x theta votes in one line search. Capping
/// edges and theta separately still allowed
/// 4M edges x 720 theta = ~3B votes.
pub const MAX_HOUGH_VOTES: usize = 268_435_456;
/// Most axis x pixel visits in one symmetry search. Each
/// candidate axis costs O(w*h) and there are ~1.6*(w+h) of
/// them, so a pixel cap alone allowed e.g. 8192x128 to
/// visit ~1e10 pixels.
pub const MAX_SYMMETRY_WORK: usize = 536_870_912;

/// A Sobel edge pixel with gradient direction.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EdgePoint {
    pub x: u32,
    pub y: u32,
    /// Gradient magnitude (luma units, roughly `0..=4`).
    pub magnitude: f32,
    /// Gradient direction in radians (direction of
    /// increasing luma, image coordinates, y down).
    pub angle: f32,
}

/// A detected infinite line: `x cos(theta) + y sin(theta)
/// = rho`, theta in `[0, pi)`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HoughLine {
    pub rho: f32,
    pub theta: f32,
    pub votes: u32,
}

impl HoughLine {
    /// Direction angle of the line itself, in `[0, pi)`.
    pub fn direction(&self) -> f32 {
        (self.theta + std::f32::consts::FRAC_PI_2).rem_euclid(std::f32::consts::PI)
    }

    /// Signed distance from a point to the line.
    pub fn distance(&self, x: f32, y: f32) -> f32 {
        x * self.theta.cos() + y * self.theta.sin() - self.rho
    }
}

/// A finite segment supporting a [`HoughLine`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LineSegment {
    pub x1: f32,
    pub y1: f32,
    pub x2: f32,
    pub y2: f32,
    pub length: f32,
    /// Edge points supporting this segment.
    pub support: usize,
}

/// A detected circle.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HoughCircle {
    pub cx: f32,
    pub cy: f32,
    pub radius: f32,
    pub votes: u32,
}

/// Mirror-symmetry result.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SymmetryReport {
    /// True for a vertical axis (left-right mirror).
    pub vertical: bool,
    /// Axis position in pixels (may be half-integer).
    pub axis: f32,
    /// Normalised mirrored mean absolute difference:
    /// 0 = perfect symmetry.
    pub score: f32,
}

/// Line-detection summary for agent/report use.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LineReport {
    pub lines: usize,
    pub strongest_votes: u32,
    /// Direction of the strongest line, degrees in
    /// `[0, 180)`.
    pub dominant_direction_deg: f32,
    /// Vanishing point of the detected lines, if it exists
    /// within a generous bound around the canvas.
    pub vanishing_point: Option<(f32, f32)>,
}

fn luma(canvas: &Canvas) -> Option<Vec<f32>> {
    if !is_consistent_canvas(canvas) || canvas.pixels.len() > MAX_HOUGH_PIXELS {
        return None;
    }
    Some(
        canvas
            .pixels
            .iter()
            .map(|&px| {
                // Alpha-weighted: invisible stored RGB votes
                // for no edge.
                let a = ((px >> 24) & 0xff) as f32 / 255.0;
                let r = ((px >> 16) & 0xff) as f32;
                let g = ((px >> 8) & 0xff) as f32;
                let b = (px & 0xff) as f32;
                (0.299 * r + 0.587 * g + 0.114 * b) / 255.0 * a
            })
            .collect(),
    )
}

/// Producer invariants for edge evidence (proof17):
/// `edge_points` emits at most one point per pixel, with
/// magnitude in `(0, 4*sqrt(2)]` and angle in `[-pi, pi]`.
/// Forged evidence outside that must not vote.
fn valid_edge(e: &EdgePoint) -> bool {
    e.magnitude.is_finite()
        && e.magnitude > 0.0
        && e.magnitude <= 4.0 * std::f32::consts::SQRT_2
        && e.angle.is_finite()
        && (-std::f32::consts::PI..=std::f32::consts::PI).contains(&e.angle)
}

fn valid_line(l: &HoughLine) -> bool {
    l.rho.is_finite()
        && l.theta.is_finite()
        && (0.0..std::f32::consts::PI).contains(&l.theta)
        && l.votes >= 1
        && (l.votes as usize) <= MAX_HOUGH_PIXELS
}

/// Dedupe by pixel, keeping the first report per pixel.
/// Exact duplicates dedupe (one pixel, one report);
/// conflicting reports for one pixel are forged evidence
/// and refuse the whole set (proof25) instead of keeping
/// whichever came first.
fn dedupe_edges(edges: &[EdgePoint]) -> Option<Vec<EdgePoint>> {
    let mut seen: std::collections::HashMap<(u32, u32), EdgePoint> =
        std::collections::HashMap::with_capacity(edges.len());
    let mut out = Vec::with_capacity(edges.len());
    for &e in edges {
        match seen.get(&(e.x, e.y)) {
            Some(&prev) if prev != e => return None,
            Some(_) => {}
            None => {
                seen.insert((e.x, e.y), e);
                out.push(e);
            }
        }
    }
    Some(out)
}

/// Sobel edge points with magnitude at least `threshold`
/// (luma gradient units; a hard black/white step gives
/// magnitude ~4, a soft edge ~0.5). Non-finite threshold
/// refused.
pub fn edge_points(canvas: &Canvas, threshold: f32) -> Option<Vec<EdgePoint>> {
    if !threshold.is_finite() || threshold < 0.0 {
        return None;
    }
    let field = luma(canvas)?;
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let at = |x: i32, y: i32| -> f32 {
        field[y.clamp(0, h as i32 - 1) as usize * w + x.clamp(0, w as i32 - 1) as usize]
    };
    let mut out = Vec::new();
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let gx = -at(x - 1, y - 1) - 2.0 * at(x - 1, y) - at(x - 1, y + 1)
                + at(x + 1, y - 1)
                + 2.0 * at(x + 1, y)
                + at(x + 1, y + 1);
            let gy = -at(x - 1, y - 1) - 2.0 * at(x, y - 1) - at(x + 1, y - 1)
                + at(x - 1, y + 1)
                + 2.0 * at(x, y + 1)
                + at(x + 1, y + 1);
            let magnitude = gx.hypot(gy);
            if magnitude >= threshold && magnitude > 0.0 {
                out.push(EdgePoint {
                    x: x as u32,
                    y: y as u32,
                    magnitude,
                    angle: gy.atan2(gx),
                });
            }
        }
    }
    Some(out)
}

/// Hough line detection over precomputed edge points.
/// `theta_steps` bins cover `[0, pi)`; peaks with at least
/// `min_votes` survive non-maximum suppression (a peak must
/// beat its 8 accumulator neighbours, with rho wraparound
/// handled by theta mirroring). At most `max_lines`
/// strongest lines, sorted by votes. Forged/duplicated
/// edge evidence and out-of-range parameters refuse.
pub fn hough_lines_from_edges(
    edges: &[EdgePoint],
    width: u32,
    height: u32,
    theta_steps: usize,
    min_votes: u32,
    max_lines: usize,
) -> Option<Vec<HoughLine>> {
    if width == 0
        || height == 0
        || theta_steps == 0
        || theta_steps > MAX_THETA_STEPS
        || min_votes == 0
        || max_lines == 0
        || max_lines > MAX_DETECTIONS
    {
        return None;
    }
    if edges
        .iter()
        .any(|e| !valid_edge(e) || e.x >= width || e.y >= height)
    {
        return None;
    }
    let edges = dedupe_edges(edges)?;
    let edges = &edges[..];
    let diag = ((width as f64).powi(2) + (height as f64).powi(2)).sqrt();
    if diag > 8192.0 {
        return None;
    }
    let rho_bins = (2.0 * diag).ceil() as usize + 1;
    if theta_steps
        .checked_mul(rho_bins)
        .map_or(true, |n| n > 8_388_608)
    {
        return None;
    }
    if edges.len() > MAX_HOUGH_PIXELS {
        return None;
    }
    if edges
        .len()
        .checked_mul(theta_steps)
        .map_or(true, |votes| votes > MAX_HOUGH_VOTES)
    {
        return None;
    }
    let cos_sin: Vec<(f32, f32)> = (0..theta_steps)
        .map(|i| {
            let theta = i as f32 * std::f32::consts::PI / theta_steps as f32;
            (theta.cos(), theta.sin())
        })
        .collect();
    let mut acc = vec![0u32; theta_steps * rho_bins];
    for e in edges {
        for (ti, &(c, s)) in cos_sin.iter().enumerate() {
            let rho = e.x as f32 * c + e.y as f32 * s;
            let bin = (rho + diag as f32).round() as i32;
            if bin >= 0 && (bin as usize) < rho_bins {
                acc[ti * rho_bins + bin as usize] += 1;
            }
        }
    }
    // Peak picking with suppression radius in both axes.
    let mut peaks: Vec<HoughLine> = Vec::new();
    let suppress_theta = 2i32;
    let suppress_rho = 4i32;
    for ti in 0..theta_steps as i32 {
        for ri in 0..rho_bins as i32 {
            let votes = acc[ti as usize * rho_bins + ri as usize];
            if votes < min_votes {
                continue;
            }
            let mut is_peak = true;
            'outer: for dt in -suppress_theta..=suppress_theta {
                for dr in -suppress_rho..=suppress_rho {
                    if dt == 0 && dr == 0 {
                        continue;
                    }
                    // Theta wraps: theta+pi is the same line
                    // family with rho negated.
                    let (mut nt, mut nr) = (ti + dt, ri + dr);
                    if nt < 0 {
                        nt += theta_steps as i32;
                        nr = 2 * diag as i32 - nr;
                    } else if nt >= theta_steps as i32 {
                        nt -= theta_steps as i32;
                        nr = 2 * diag as i32 - nr;
                    }
                    if nr < 0 || nr >= rho_bins as i32 {
                        continue;
                    }
                    if acc[nt as usize * rho_bins + nr as usize] > votes {
                        is_peak = false;
                        break 'outer;
                    }
                }
            }
            if is_peak {
                peaks.push(HoughLine {
                    rho: ri as f32 - diag as f32,
                    theta: ti as f32 * std::f32::consts::PI / theta_steps as f32,
                    votes,
                });
            }
        }
    }
    peaks.sort_by(|a, b| b.votes.cmp(&a.votes));
    peaks.truncate(max_lines);
    Some(peaks)
}

/// Convenience: edges + [`hough_lines_from_edges`] on a
/// canvas. `edge_threshold` as in [`edge_points`].
pub fn hough_lines(
    canvas: &Canvas,
    edge_threshold: f32,
    theta_steps: usize,
    min_votes: u32,
    max_lines: usize,
) -> Option<Vec<HoughLine>> {
    let edges = edge_points(canvas, edge_threshold)?;
    hough_lines_from_edges(
        &edges,
        canvas.width,
        canvas.height,
        theta_steps,
        min_votes,
        max_lines,
    )
}

/// Finite segments supporting `line`: edge points within
/// `tolerance` pixels of the line are projected onto it,
/// sorted, and split where the gap exceeds `max_gap`;
/// runs shorter than `min_length` are dropped.
pub fn line_segments(
    edges: &[EdgePoint],
    line: &HoughLine,
    tolerance: f32,
    max_gap: f32,
    min_length: f32,
) -> Vec<LineSegment> {
    if edges.len() > MAX_HOUGH_PIXELS
        || !valid_line(line)
        || edges.iter().any(|e| !valid_edge(e))
        || !(0.0..=64.0).contains(&tolerance)
        || !(0.0..=4096.0).contains(&max_gap)
        || !(0.0..=8192.0).contains(&min_length)
    {
        return Vec::new();
    }
    let Some(edges) = dedupe_edges(edges) else {
        return Vec::new();
    };
    let edges = &edges[..];
    let (c, s) = (line.theta.cos(), line.theta.sin());
    // Direction along the line.
    let (dx, dy) = (-s, c);
    let mut projected: Vec<f32> = edges
        .iter()
        .filter(|e| line.distance(e.x as f32, e.y as f32).abs() <= tolerance)
        .map(|e| e.x as f32 * dx + e.y as f32 * dy)
        .collect();
    projected.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mut out = Vec::new();
    let mut start = 0usize;
    for i in 1..=projected.len() {
        if i == projected.len() || projected[i] - projected[i - 1] > max_gap {
            let (t0, t1) = (projected[start], projected[i - 1]);
            if t1 - t0 >= min_length {
                // Point on line closest to origin + t * dir.
                let (ox, oy) = (line.rho * c, line.rho * s);
                out.push(LineSegment {
                    x1: ox + t0 * dx,
                    y1: oy + t0 * dy,
                    x2: ox + t1 * dx,
                    y2: oy + t1 * dy,
                    length: t1 - t0,
                    support: i - start,
                });
            }
            start = i;
        }
    }
    out
}

/// Gradient-directed circle Hough: each edge point votes
/// for centres at distance `r` along ±gradient for every
/// radius in `[min_radius, max_radius]` step `radius_step`.
/// Peaks need `min_votes`; suppression keeps centres at
/// least `min_radius` apart (or radius difference large).
pub fn hough_circles(
    canvas: &Canvas,
    edge_threshold: f32,
    min_radius: u32,
    max_radius: u32,
    radius_step: u32,
    min_votes: u32,
    max_circles: usize,
) -> Option<Vec<HoughCircle>> {
    if !(2..=MAX_CIRCLE_RADIUS).contains(&min_radius)
        || max_radius < min_radius
        || max_radius > MAX_CIRCLE_RADIUS
        || radius_step == 0
        || min_votes == 0
        || max_circles == 0
        || max_circles > MAX_DETECTIONS
    {
        return None;
    }
    let edges = edge_points(canvas, edge_threshold)?;
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let radii: Vec<u32> = (min_radius..=max_radius)
        .step_by(radius_step as usize)
        .collect();
    if radii.len() > MAX_RADIUS_STEPS {
        return None;
    }
    let cells = w.checked_mul(h)?.checked_mul(radii.len())?;
    if cells > 67_108_864
        || edges
            .len()
            .checked_mul(radii.len())
            .map_or(true, |x| x > 268_435_456)
    {
        return None;
    }
    let mut acc = vec![0u32; cells];
    for e in &edges {
        let (gx, gy) = (e.angle.cos(), e.angle.sin());
        for (ri, &r) in radii.iter().enumerate() {
            for sign in [1.0f32, -1.0] {
                let cx = (e.x as f32 + sign * r as f32 * gx).round() as i32;
                let cy = (e.y as f32 + sign * r as f32 * gy).round() as i32;
                if cx >= 0 && cy >= 0 && (cx as usize) < w && (cy as usize) < h {
                    acc[(ri * h + cy as usize) * w + cx as usize] += 1;
                }
            }
        }
    }
    // Peak votes are 3x3 neighbourhood sums: gradient
    // direction quantisation spreads a true centre's votes
    // over its immediate neighbours, and summing recovers
    // the peak (standard accumulator smoothing).
    let smoothed = |ri: usize, x: usize, y: usize| -> u32 {
        let mut sum = 0u32;
        for dy in -1i32..=1 {
            for dx in -1i32..=1 {
                let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                if nx >= 0 && ny >= 0 && (nx as usize) < w && (ny as usize) < h {
                    sum += acc[(ri * h + ny as usize) * w + nx as usize];
                }
            }
        }
        sum
    };
    let mut candidates: Vec<HoughCircle> = Vec::new();
    for (ri, &r) in radii.iter().enumerate() {
        for y in 0..h {
            for x in 0..w {
                let votes = smoothed(ri, x, y);
                if votes >= min_votes {
                    candidates.push(HoughCircle {
                        cx: x as f32,
                        cy: y as f32,
                        radius: r as f32,
                        votes,
                    });
                }
            }
        }
    }
    candidates.sort_by(|a, b| b.votes.cmp(&a.votes));
    let mut out: Vec<HoughCircle> = Vec::new();
    for cand in candidates {
        let suppressed = out.iter().any(|kept: &HoughCircle| {
            let d = (cand.cx - kept.cx).hypot(cand.cy - kept.cy);
            d < (kept.radius * 0.5).max(4.0)
                && (cand.radius - kept.radius).abs() < kept.radius * 0.5
        });
        if !suppressed {
            out.push(cand);
            if out.len() >= max_circles {
                break;
            }
        }
    }
    Some(out)
}

/// Least-squares vanishing point: the point minimising
/// summed squared distances to all lines (weighted by
/// votes). `None` for fewer than 2 lines or a (near-)
/// parallel family.
pub fn vanishing_point(lines: &[HoughLine]) -> Option<(f32, f32)> {
    if lines.len() < 2 || lines.len() > 4096 || lines.iter().any(|l| !valid_line(l)) {
        return None;
    }
    // Normal equations for sum w (n.p - rho)^2.
    let (mut a, mut b, mut c, mut d, mut e) = (0.0f64, 0.0f64, 0.0f64, 0.0f64, 0.0f64);
    for line in lines {
        let wgt = line.votes as f64;
        let (nx, ny) = (line.theta.cos() as f64, line.theta.sin() as f64);
        a += wgt * nx * nx;
        b += wgt * nx * ny;
        c += wgt * ny * ny;
        d += wgt * nx * line.rho as f64;
        e += wgt * ny * line.rho as f64;
    }
    let det = a * c - b * b;
    if det.abs() < 1e-9 {
        return None;
    }
    let x = (d * c - e * b) / det;
    let y = (a * e - b * d) / det;
    if x.is_finite() && y.is_finite() && x.abs() < 1e6 && y.abs() < 1e6 {
        Some((x as f32, y as f32))
    } else {
        None
    }
}

/// RANSAC vanishing point: sample line pairs (deterministic
/// xorshift from `seed`), score by inliers within
/// `tolerance` pixels, refit on the best inlier set.
/// Returns the point and its inlier count.
pub fn vanishing_point_ransac(
    lines: &[HoughLine],
    tolerance: f32,
    iterations: u32,
    seed: u64,
) -> Option<((f32, f32), usize)> {
    if lines.len() < 2
        || lines.len() > 4096
        // Iterations refuse outside 1..=100_000 instead of
        // clamping to a different search (proof25).
        || !(1..=100_000).contains(&iterations)
        || !(0.0..=256.0).contains(&tolerance)
        || tolerance == 0.0
        || lines.iter().any(|l| !valid_line(l))
    {
        return None;
    }
    // Exact duplicates must not multiply inlier counts.
    let mut deduped: Vec<HoughLine> = Vec::with_capacity(lines.len());
    for &l in lines {
        if !deduped.contains(&l) {
            deduped.push(l);
        }
    }
    if deduped.len() < 2 {
        return None;
    }
    let lines = &deduped[..];
    // Charge iterations x lines (proof round 8): each
    // was capped separately (100k x 4096), and every
    // inlier scan recomputed cos/sin per line. Normals
    // are precomputed once and iterations clamp to the
    // product budget.
    const MAX_RANSAC_WORK: usize = 33_554_432;
    let iterations = iterations.min((MAX_RANSAC_WORK / lines.len()).max(1) as u32);
    let normals: Vec<(f32, f32)> = lines
        .iter()
        .map(|l| (l.theta.cos(), l.theta.sin()))
        .collect();
    let mut state = seed.max(1);
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let intersect = |i: usize, j: usize| -> Option<(f32, f32)> {
        let (l1, l2) = (&lines[i], &lines[j]);
        let (a1, b1) = normals[i];
        let (a2, b2) = normals[j];
        let det = a1 * b2 - a2 * b1;
        if det.abs() < 1e-6 {
            return None;
        }
        Some((
            (l1.rho * b2 - l2.rho * b1) / det,
            (a1 * l2.rho - a2 * l1.rho) / det,
        ))
    };
    let mut best: Option<((f32, f32), Vec<usize>)> = None;
    for _ in 0..iterations {
        let i = (next() % lines.len() as u64) as usize;
        let j = (next() % lines.len() as u64) as usize;
        if i == j {
            continue;
        }
        let Some(point) = intersect(i, j) else {
            continue;
        };
        if point.0.abs() > 1e6 || point.1.abs() > 1e6 {
            continue;
        }
        let inliers: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(idx, l)| {
                let (nx, ny) = normals[*idx];
                (point.0 * nx + point.1 * ny - l.rho).abs() <= tolerance
            })
            .map(|(idx, _)| idx)
            .collect();
        if best.as_ref().map_or(true, |(_, b)| inliers.len() > b.len()) {
            best = Some((point, inliers));
        }
    }
    let (_, inliers) = best?;
    if inliers.len() < 2 {
        return None;
    }
    let inlier_lines: Vec<HoughLine> = inliers.iter().map(|&i| lines[i]).collect();
    let point = vanishing_point(&inlier_lines)?;
    Some((point, inliers.len()))
}

/// Best mirror-symmetry axis: searches vertical and
/// horizontal axes at half-pixel steps across the middle
/// 80% of the canvas, scoring mirrored mean absolute luma
/// difference over the overlap. Work-capped; large canvases
/// are refused rather than silently downscaled.
pub fn symmetry_axis(canvas: &Canvas) -> Option<SymmetryReport> {
    let field = luma(canvas)?;
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    if w < 8 || h < 8 || w * h > 1_048_576 {
        return None;
    }
    // Candidate axes: half-pixel steps over the middle 80%
    // of each dimension, ~1.6*(w+h) axes, each scoring
    // O(w*h). Cap the product, not just the pixels — a
    // long thin canvas (8192x128 = 1M px) otherwise scores
    // ~13k axes over 1M pixels.
    let axes = (w + h).checked_mul(2).unwrap_or(usize::MAX);
    if axes
        .checked_mul(w * h)
        .map_or(true, |work| work > MAX_SYMMETRY_WORK)
    {
        return None;
    }
    let score_vertical = |axis2: i32| -> f32 {
        // axis2 = 2*axis; mirror of x is axis2 - x.
        let (mut sum, mut count) = (0.0f64, 0usize);
        for y in 0..h {
            for x in 0..w as i32 {
                let mx = axis2 - x;
                if mx < 0 || mx >= w as i32 || mx <= x {
                    continue;
                }
                sum += (field[y * w + x as usize] - field[y * w + mx as usize]).abs() as f64;
                count += 1;
            }
        }
        if count == 0 {
            f32::INFINITY
        } else {
            (sum / count as f64) as f32
        }
    };
    let score_horizontal = |axis2: i32| -> f32 {
        let (mut sum, mut count) = (0.0f64, 0usize);
        for y in 0..h as i32 {
            let my = axis2 - y;
            if my < 0 || my >= h as i32 || my <= y {
                continue;
            }
            for x in 0..w {
                sum += (field[y as usize * w + x] - field[my as usize * w + x]).abs() as f64;
                count += 1;
            }
        }
        if count == 0 {
            f32::INFINITY
        } else {
            (sum / count as f64) as f32
        }
    };
    let mut best = SymmetryReport {
        vertical: true,
        axis: w as f32 / 2.0,
        score: f32::INFINITY,
    };
    let lo = (w as f32 * 0.1 * 2.0) as i32;
    let hi = (w as f32 * 0.9 * 2.0) as i32;
    for axis2 in lo..=hi {
        let score = score_vertical(axis2);
        if score < best.score {
            best = SymmetryReport {
                vertical: true,
                axis: axis2 as f32 / 2.0,
                score,
            };
        }
    }
    let lo = (h as f32 * 0.1 * 2.0) as i32;
    let hi = (h as f32 * 0.9 * 2.0) as i32;
    for axis2 in lo..=hi {
        let score = score_horizontal(axis2);
        if score < best.score {
            best = SymmetryReport {
                vertical: false,
                axis: axis2 as f32 / 2.0,
                score,
            };
        }
    }
    Some(best)
}

/// Dominant gradient orientations: magnitude-weighted
/// histogram over `[0, pi)` with `bins` bins,
/// returning `(angle_radians, weight_fraction)` peaks
/// sorted by weight, at most `max_peaks`.
pub fn dominant_orientations(
    canvas: &Canvas,
    edge_threshold: f32,
    bins: usize,
    max_peaks: usize,
) -> Option<Vec<(f32, f32)>> {
    if !(4..=360).contains(&bins) || max_peaks == 0 || max_peaks > 64 {
        return None;
    }
    let edges = edge_points(canvas, edge_threshold)?;
    let mut hist = vec![0.0f64; bins];
    for e in &edges {
        // Edge direction is gradient + 90 degrees.
        let dir = (e.angle + std::f32::consts::FRAC_PI_2).rem_euclid(std::f32::consts::PI);
        let bin = ((dir / std::f32::consts::PI) * bins as f32) as usize;
        hist[bin.min(bins - 1)] += e.magnitude as f64;
    }
    let total: f64 = hist.iter().sum();
    if total <= 0.0 {
        return Some(Vec::new());
    }
    let mut peaks: Vec<(f32, f32)> = hist
        .iter()
        .enumerate()
        .filter(|&(i, &v)| v > 0.0 && v >= hist[(i + bins - 1) % bins] && v >= hist[(i + 1) % bins])
        .map(|(i, &v)| {
            (
                (i as f32 + 0.5) * std::f32::consts::PI / bins as f32,
                (v / total) as f32,
            )
        })
        .collect();
    peaks.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    peaks.truncate(max_peaks);
    Some(peaks)
}

/// One-call summary: strongest lines, dominant direction
/// and vanishing point of a canvas.
pub fn line_report(canvas: &Canvas, edge_threshold: f32, min_votes: u32) -> Option<LineReport> {
    let lines = hough_lines(canvas, edge_threshold, 180, min_votes, 32)?;
    let strongest = lines.first().copied();
    let vp = vanishing_point(&lines).filter(|&(x, y)| {
        x.abs() < canvas.width as f32 * 4.0 && y.abs() < canvas.height as f32 * 4.0
    });
    Some(LineReport {
        lines: lines.len(),
        strongest_votes: strongest.map_or(0, |l| l.votes),
        dominant_direction_deg: strongest.map_or(0.0, |l| l.direction().to_degrees()),
        vanishing_point: vp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canvas_with(w: u32, h: u32, draw: impl Fn(&mut Canvas)) -> Canvas {
        let mut c = Canvas::new(w, h, 0xff00_0000);
        draw(&mut c);
        c
    }

    fn set(c: &mut Canvas, x: i32, y: i32, px: u32) {
        if x >= 0 && y >= 0 && x < c.width as i32 && y < c.height as i32 {
            c.pixels[y as usize * c.width as usize + x as usize] = px;
        }
    }

    #[test]
    fn detects_diagonal_and_axis_lines() {
        // Bright diagonal band y = x + 10 on black.
        let c = canvas_with(96, 96, |c| {
            for x in 0..86 {
                for t in -1..=1 {
                    set(c, x, x + 10 + t, 0xffff_ffff);
                }
            }
        });
        let lines = hough_lines(&c, 0.5, 180, 40, 8).unwrap();
        assert!(!lines.is_empty());
        let best = lines[0];
        // Line direction 45 degrees.
        assert!(
            (best.direction().to_degrees() - 45.0).abs() < 3.0,
            "direction {}",
            best.direction().to_degrees()
        );
        // Segments along it are long.
        let edges = edge_points(&c, 0.5).unwrap();
        let segments = line_segments(&edges, &best, 2.0, 4.0, 30.0);
        assert!(
            segments.iter().any(|s| s.length > 60.0),
            "segments {segments:?}"
        );
        // Horizontal line: direction ~0 degrees.
        let c2 = canvas_with(96, 64, |c| {
            for x in 4..92 {
                for t in -1..=1 {
                    set(c, x, 30 + t, 0xffff_ffff);
                }
            }
        });
        let lines2 = hough_lines(&c2, 0.5, 180, 40, 4).unwrap();
        assert!(
            lines2[0].direction().to_degrees() < 3.0 || lines2[0].direction().to_degrees() > 177.0
        );
        // Blank canvas: no lines, empty report.
        let blank = Canvas::new(32, 32, 0xff00_0000);
        assert!(hough_lines(&blank, 0.5, 180, 10, 4).unwrap().is_empty());
        assert_eq!(line_report(&blank, 0.5, 10).unwrap().lines, 0);
    }

    #[test]
    fn detects_circle() {
        let c = canvas_with(96, 96, |c| {
            for step in 0..720 {
                let t = step as f32 * std::f32::consts::TAU / 720.0;
                for r in [19.0f32, 20.0, 21.0] {
                    set(
                        c,
                        (48.0 + r * t.cos()).round() as i32,
                        (44.0 + r * t.sin()).round() as i32,
                        0xffff_ffff,
                    );
                }
            }
        });
        let circles = hough_circles(&c, 0.5, 10, 32, 1, 30, 4).unwrap();
        assert!(!circles.is_empty(), "no circles");
        let best = circles[0];
        assert!((best.cx - 48.0).abs() <= 2.0, "cx {}", best.cx);
        assert!((best.cy - 44.0).abs() <= 2.0, "cy {}", best.cy);
        assert!((best.radius - 20.0).abs() <= 2.0, "r {}", best.radius);
    }

    #[test]
    fn vanishing_point_exact_and_ransac() {
        // Lines through (200, 50): normals at several angles.
        let through = |theta_deg: f32, votes: u32| {
            let theta = theta_deg.to_radians();
            HoughLine {
                rho: 200.0 * theta.cos() + 50.0 * theta.sin(),
                theta,
                votes,
            }
        };
        let lines: Vec<HoughLine> = [10.0, 40.0, 80.0, 120.0, 160.0]
            .iter()
            .map(|&t| through(t, 100))
            .collect();
        let (x, y) = vanishing_point(&lines).unwrap();
        assert!((x - 200.0).abs() < 0.5 && (y - 50.0).abs() < 0.5);
        // Add outliers; RANSAC still finds it.
        let mut noisy = lines.clone();
        noisy.push(HoughLine {
            rho: 0.0,
            theta: 0.3,
            votes: 90,
        });
        noisy.push(HoughLine {
            rho: 500.0,
            theta: 1.1,
            votes: 90,
        });
        noisy.push(HoughLine {
            rho: -80.0,
            theta: 2.2,
            votes: 90,
        });
        let ((x, y), inliers) = vanishing_point_ransac(&noisy, 2.0, 500, 42).unwrap();
        assert!(
            (x - 200.0).abs() < 2.0 && (y - 50.0).abs() < 2.0,
            "({x},{y})"
        );
        assert!(inliers >= 5);
        // Parallel lines have no vanishing point.
        let parallel = vec![
            HoughLine {
                rho: 10.0,
                theta: 0.0,
                votes: 5,
            },
            HoughLine {
                rho: 20.0,
                theta: 0.0,
                votes: 5,
            },
        ];
        assert!(vanishing_point(&parallel).is_none());
        assert!(vanishing_point(&lines[..1]).is_none());
    }

    #[test]
    fn symmetry_axis_found() {
        // Symmetric blobs about x = 40 in an 80-wide canvas.
        let c = canvas_with(80, 64, |c| {
            let mut state = 99u32;
            for _ in 0..300 {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                let x = 4 + (state % 32) as i32;
                let y = 4 + ((state >> 8) % 56) as i32;
                set(c, x, y, 0xffff_ffff);
                set(c, 80 - x, y, 0xffff_ffff);
            }
        });
        let report = symmetry_axis(&c).unwrap();
        assert!(report.vertical, "{report:?}");
        assert!((report.axis - 40.0).abs() <= 0.5, "axis {}", report.axis);
        assert!(report.score < 0.01, "score {}", report.score);
        // Random noise is far less symmetric.
        let noisy = canvas_with(80, 64, |c| {
            let mut state = 5u32;
            for px in c.pixels.iter_mut() {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                let g = (state >> 24) as u32;
                *px = 0xff00_0000 | (g << 16) | (g << 8) | g;
            }
        });
        assert!(symmetry_axis(&noisy).unwrap().score > 0.1);
    }

    #[test]
    fn dominant_orientation_of_stripes() {
        // Vertical stripes: edges run vertically (90 deg).
        let c = canvas_with(64, 64, |c| {
            for y in 0..64 {
                for x in 0..64 {
                    if (x / 4) % 2 == 0 {
                        set(c, x, y, 0xffff_ffff);
                    }
                }
            }
        });
        let peaks = dominant_orientations(&c, 0.5, 36, 4).unwrap();
        assert!(!peaks.is_empty());
        let deg = peaks[0].0.to_degrees();
        assert!((deg - 90.0).abs() < 10.0, "peak {deg}");
        assert!(peaks[0].1 > 0.5);
    }

    #[test]
    fn hostile_inputs_refused_not_panicking() {
        let a = Canvas::new(16, 16, 0xff80_8080);
        assert!(edge_points(&a, f32::NAN).is_none());
        assert!(hough_lines(&a, 0.5, 0, 10, 4).is_none());
        assert!(hough_lines(&a, f32::INFINITY, 180, 10, 4).is_none());
        assert!(hough_circles(&a, 0.5, 2, u32::MAX, 1, 10, 4).is_none()); // radius steps cap
        let mut broken = a.clone();
        broken.pixels.truncate(1);
        assert!(symmetry_axis(&broken).is_none());
        assert!(line_segments(
            &[],
            &HoughLine {
                rho: f32::NAN,
                theta: 0.0,
                votes: 1
            },
            1.0,
            1.0,
            1.0
        )
        .is_empty());
        assert!(vanishing_point_ransac(&[], 1.0, 10, 1).is_none());
    }

    #[test]
    fn product_work_caps_refuse() {
        // Regression (Glint Leap-13 review): caps must cover
        // the product terms, not each factor alone.
        // Symmetry: 8192x128 is exactly the 1M-pixel cap but
        // ~13k candidate axes x 1M pixels of scoring.
        let thin = Canvas::new(8192, 128, 0xff80_8080);
        assert!(symmetry_axis(&thin).is_none());
        let tall = Canvas::new(128, 8192, 0xff80_8080);
        assert!(symmetry_axis(&tall).is_none());
        // A modest canvas still scores.
        assert!(symmetry_axis(&Canvas::new(64, 64, 0xff80_8080)).is_some());
        // Hough votes: edges x theta beyond the cap is
        // refused before voting (400k x 720 > MAX_HOUGH_VOTES),
        // while the same edges at fewer theta steps run.
        let edges: Vec<EdgePoint> = (0..400_000u32)
            .map(|i| EdgePoint {
                x: i % 512,
                y: i / 512,
                magnitude: 1.0,
                angle: 0.0,
            })
            .collect();
        assert!(edges.len() * 720 > MAX_HOUGH_VOTES);
        assert!(hough_lines_from_edges(&edges, 512, 1024, 720, 10, 4).is_none());
        assert!(hough_lines_from_edges(&edges[..10_000], 512, 1024, 720, 10, 4).is_some());
    }
}
