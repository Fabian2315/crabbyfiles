//! Pro tools for Crabby Paint (Leap-6): the deeper, mostly
//! non-destructive-by-construction operations a mainstream
//! paint/photo app is expected to have that the earlier leaps
//! had not reached, as pure functions over a [`Canvas`] so they
//! are unit-testable without a window:
//!
//! - **Perspective warp**: a full homography solved from four
//!   point correspondences, used to rectify a quadrilateral
//!   region to a rectangle or warp the whole canvas into a
//!   destination quad, plus a radial lens distortion.
//! - **Path geometry**: Ramer-Douglas-Peucker simplification,
//!   Chaikin corner-cutting smoothing, Catmull-Rom splines,
//!   arc-length resampling / point-at-distance, polygon
//!   area/centroid/perimeter, point-in-polygon, and text-on-path
//!   glyph layout (positions and angles along a polyline).
//! - **Dithering depth**: ordered Bayer (2/4/8) and clustered-dot
//!   threshold dithering plus the Atkinson, Burkes,
//!   Jarvis-Judice-Ninke, Stucki and Sierra error-diffusion
//!   kernels (Floyd-Steinberg already lives in `palette`),
//!   with a read-only preview report.
//! - **Animation**: a bounded frame model with per-frame
//!   durations, once/loop/ping-pong playback timing, frame
//!   diffing and tinted onion-skin compositing.
//! - **Seamless tiling**: toroidal offset wrap, an edge-seam
//!   score, edge cross-blend seam removal and tile previews.
//! - **Content-aware fill**: diffusion (Laplace) inpainting of
//!   a masked region, seeded by a multi-source BFS from the
//!   known pixels so large holes start from their boundary
//!   colours instead of black.
//! - **Measurement**: physical units at a DPI, nice-step ruler
//!   ticks, point-to-point measurement, and a persistent,
//!   sorted, de-duplicated guide set with snapping.
//!
//! Honest limits: these are library + agent-API tools in this
//! leap, not yet GUI toolbar tools; perspective/lens warps are
//! single-pass bilinear (no mipmapped minification, so strong
//! shrinks alias like `Canvas::scaled` does), text-on-path is
//! layout only (the caller rasterizes glyphs at the returned
//! placements), inpainting is smooth diffusion (it does not
//! synthesize texture or structure the way a patch-match fill
//! would), onion skin ghosts are flat red/green tints, and
//! animation frames are full canvases (no delta encoding or
//! project-format persistence yet).
//!
//! Hostile-input safety: non-finite coordinates/parameters are
//! rejected or clamped, point/glyph/guide/frame lists are
//! capped before scanning, all dimension arithmetic is checked
//! against [`MAX_CANVAS_DIM`] and a per-operation pixel cap,
//! iteration counts are bounded by a total-work cap, and every
//! canvas entry point first verifies the canvas invariant
//! (public fields can present dimensions that disagree with
//! the pixel buffer).

use crate::canvas::{blend_over, clamp_or, Canvas, MAX_CANVAS_DIM};

/// Most pixels one pro-tool operation will process (16M, the
/// same order as `imaging::MAX_RESAMPLE_PIXELS`). A legal
/// 8192x8192 canvas is 67M pixels; refusing past this keeps
/// error buffers / float work planes bounded.
pub const MAX_PRO_PIXELS: u64 = 16_777_216;
/// Pixels x palette budget for dithering (nearest-colour
/// scans the whole palette per pixel).
const MAX_DITHER_WORK: u64 = 536_870_912;
/// Most points one path operation will read.
pub const MAX_PATH_POINTS: usize = 100_000;
/// Most points one path operation will emit.
pub const MAX_PATH_OUTPUT: usize = 200_000;
/// Most glyphs one text-on-path layout will place.
pub const MAX_PATH_GLYPHS: usize = 10_000;
/// Most frames one animation will hold.
pub const MAX_ANIM_FRAMES: usize = 512;
/// Most frame-pixels (frames x pixels per frame) one
/// animation may retain. Capping frames (512) and frame
/// size (16.7M px) separately still allowed 34 GiB of
/// retained canvases via `duplicate_frame` alone; this
/// aggregate cap (128 MiB of pixels) is the binding one
/// for large frames, while small frames still reach the
/// 512-frame cap.
pub const MAX_ANIM_TOTAL_PIXELS: u64 = 33_554_432;
/// Per-frame duration bounds in milliseconds.
pub const MIN_FRAME_MS: u32 = 1;
pub const MAX_FRAME_MS: u32 = 60_000;
/// Most guides held per axis in a [`GuideSet`].
pub const MAX_GUIDE_SET: usize = 1_024;
/// Most ruler ticks one call will emit.
pub const MAX_RULER_TICKS: usize = 4_096;
/// Total masked-pixel updates one inpaint call will perform.
pub const MAX_INPAINT_WORK: u64 = 268_435_456;
/// Coordinate magnitude cap for path/quad inputs: beyond this
/// f32 geometry stops meaning anything at canvas scale.
const MAX_COORD: f32 = 1_000_000.0;

/// The canvas invariant every pro tool relies on, plus the
/// per-operation pixel cap.
fn consistent(canvas: &Canvas) -> bool {
    canvas.width >= 1
        && canvas.height >= 1
        && canvas.width <= MAX_CANVAS_DIM
        && canvas.height <= MAX_CANVAS_DIM
        && canvas.pixels.len() as u64 == canvas.width as u64 * canvas.height as u64
        && canvas.pixels.len() as u64 <= MAX_PRO_PIXELS
}

fn sane_point(p: (f32, f32)) -> Option<(f32, f32)> {
    if p.0.is_finite() && p.1.is_finite() && p.0.abs() <= MAX_COORD && p.1.abs() <= MAX_COORD {
        Some(p)
    } else {
        None
    }
}

fn channels(px: u32) -> [f32; 4] {
    [
        ((px >> 24) & 0xff) as f32,
        ((px >> 16) & 0xff) as f32,
        ((px >> 8) & 0xff) as f32,
        (px & 0xff) as f32,
    ]
}

fn pack(c: [f32; 4]) -> u32 {
    let mut out = 0u32;
    for (i, shift) in [24u32, 16, 8, 0].iter().enumerate() {
        let v = if c[i].is_finite() {
            c[i].clamp(0.0, 255.0).round() as u32
        } else {
            0
        };
        out |= v << shift;
    }
    out
}

/// Bilinear sample at pixel-centre coordinates, premultiplied
/// so transparent pixels' stored RGB cannot bleed. `None`
/// outside the canvas rectangle.
fn sample_bilinear(canvas: &Canvas, x: f64, y: f64) -> Option<u32> {
    let (w, h) = (canvas.width as f64, canvas.height as f64);
    if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 || x > w - 1.0 || y > h - 1.0 {
        return None;
    }
    let x0 = x.floor() as u32;
    let y0 = y.floor() as u32;
    let x1 = (x0 + 1).min(canvas.width - 1);
    let y1 = (y0 + 1).min(canvas.height - 1);
    let fx = (x - x0 as f64) as f32;
    let fy = (y - y0 as f64) as f32;
    let mut acc = [0f32; 4]; // premultiplied r, g, b and alpha
    for (px, py, weight) in [
        (x0, y0, (1.0 - fx) * (1.0 - fy)),
        (x1, y0, fx * (1.0 - fy)),
        (x0, y1, (1.0 - fx) * fy),
        (x1, y1, fx * fy),
    ] {
        if weight == 0.0 {
            continue;
        }
        let c = channels(canvas.pixels[(py * canvas.width + px) as usize]);
        let a = c[0] / 255.0;
        acc[0] += c[1] * a * weight;
        acc[1] += c[2] * a * weight;
        acc[2] += c[3] * a * weight;
        acc[3] += c[0] * weight;
    }
    if acc[3] <= 0.5 {
        return Some(0);
    }
    let un = 255.0 / acc[3];
    Some(pack([acc[3], acc[0] * un, acc[1] * un, acc[2] * un]))
}

// ----------------------------------------------------------------
// Perspective warp (homography)
// ----------------------------------------------------------------

/// A 3x3 projective transform (row-major, `m[8]` normalised to
/// 1 at construction). Maps points with the perspective divide.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Homography {
    pub m: [f64; 9],
}

impl Homography {
    pub fn identity() -> Self {
        Self {
            m: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
        }
    }

    /// Solve the homography taking each `src[i]` to `dst[i]`
    /// (four correspondences, no three collinear). `None` for
    /// non-finite/oversized coordinates or a degenerate
    /// (singular) configuration.
    pub fn from_correspondences(src: [(f32, f32); 4], dst: [(f32, f32); 4]) -> Option<Self> {
        // 8x8 linear system in h0..h7 with h8 = 1.
        let mut a = [[0f64; 9]; 8]; // augmented rows
        for i in 0..4 {
            let (x, y) = sane_point(src[i])?;
            let (u, v) = sane_point(dst[i])?;
            let (x, y, u, v) = (x as f64, y as f64, u as f64, v as f64);
            a[2 * i] = [x, y, 1.0, 0.0, 0.0, 0.0, -u * x, -u * y, u];
            a[2 * i + 1] = [0.0, 0.0, 0.0, x, y, 1.0, -v * x, -v * y, v];
        }
        // Gaussian elimination with partial pivoting.
        for col in 0..8 {
            let mut pivot = col;
            for row in (col + 1)..8 {
                if a[row][col].abs() > a[pivot][col].abs() {
                    pivot = row;
                }
            }
            if a[pivot][col].abs() < 1e-12 {
                return None;
            }
            a.swap(col, pivot);
            let d = a[col][col];
            for row in 0..8 {
                if row == col {
                    continue;
                }
                let f = a[row][col] / d;
                if f != 0.0 {
                    for k in col..9 {
                        a[row][k] -= f * a[col][k];
                    }
                }
            }
        }
        let mut m = [0f64; 9];
        for i in 0..8 {
            m[i] = a[i][8] / a[i][i];
            if !m[i].is_finite() {
                return None;
            }
        }
        m[8] = 1.0;
        let h = Self { m };
        // Degenerate destination sets (three collinear /
        // duplicate) solve to a singular matrix that
        // does not map its own correspondences
        // (proof round 15).
        h.inverse()?;
        for i in 0..4 {
            let (u, v) = h.apply(src[i].0 as f64, src[i].1 as f64)?;
            let tol = 1e-6 * (1.0 + dst[i].0.abs().max(dst[i].1.abs()) as f64);
            if (u - dst[i].0 as f64).abs() > tol || (v - dst[i].1 as f64).abs() > tol {
                return None;
            }
        }
        Some(h)
    }

    /// Map a point; `None` on the horizon line (divide by ~0)
    /// or for non-finite input. Delegates to the leap14
    /// matrix so both homography types share the
    /// scale-relative horizon test (proof round 15).
    pub fn apply(&self, x: f64, y: f64) -> Option<(f64, f64)> {
        crate::leap14::HomographyMatrix { m: self.m }.apply(x, y)
    }

    /// The inverse transform, or `None` when singular.
    pub fn inverse(&self) -> Option<Self> {
        crate::leap14::HomographyMatrix { m: self.m }
            .inverse()
            .map(|h| Self { m: h.m })
    }
}

fn warp_with_inverse(canvas: &Canvas, inv: &Homography, out_w: u32, out_h: u32) -> Option<Canvas> {
    if out_w < 1
        || out_h < 1
        || out_w > MAX_CANVAS_DIM
        || out_h > MAX_CANVAS_DIM
        || out_w as u64 * out_h as u64 > MAX_PRO_PIXELS
    {
        return None;
    }
    let mut out = Canvas::new(out_w, out_h, 0);
    for y in 0..out_h {
        for x in 0..out_w {
            if let Some((sx, sy)) = inv.apply(x as f64, y as f64) {
                if let Some(px) = sample_bilinear(canvas, sx, sy) {
                    out.pixels[(y * out_w + x) as usize] = px;
                }
            }
        }
    }
    Some(out)
}

/// Rectify the quadrilateral `src_quad` (TL, TR, BR, BL in
/// canvas coordinates) into an `out_w` x `out_h` rectangle —
/// the "straighten a photographed page/screen" operation.
/// Bilinear, premultiplied; output pixels mapping outside the
/// source are transparent. `None` for a degenerate quad,
/// output under 2x2, or an inconsistent/oversized canvas.
pub fn perspective_rectify(
    canvas: &Canvas,
    src_quad: [(f32, f32); 4],
    out_w: u32,
    out_h: u32,
) -> Option<Canvas> {
    if !consistent(canvas) || out_w < 2 || out_h < 2 {
        return None;
    }
    let dst = [
        (0.0, 0.0),
        ((out_w - 1) as f32, 0.0),
        ((out_w - 1) as f32, (out_h - 1) as f32),
        (0.0, (out_h - 1) as f32),
    ];
    let h = Homography::from_correspondences(src_quad, dst)?;
    warp_with_inverse(canvas, &h.inverse()?, out_w, out_h)
}

/// Warp the whole canvas into `dst_quad` (TL, TR, BR, BL),
/// keeping the canvas size; pixels outside the quad are
/// transparent. The inverse of [`perspective_rectify`] for
/// mockups / placing artwork onto a photographed surface.
pub fn perspective_warp_to_quad(canvas: &Canvas, dst_quad: [(f32, f32); 4]) -> Option<Canvas> {
    if !consistent(canvas) || canvas.width < 2 || canvas.height < 2 {
        return None;
    }
    let src = [
        (0.0, 0.0),
        ((canvas.width - 1) as f32, 0.0),
        ((canvas.width - 1) as f32, (canvas.height - 1) as f32),
        (0.0, (canvas.height - 1) as f32),
    ];
    let h = Homography::from_correspondences(src, dst_quad)?;
    warp_with_inverse(canvas, &h.inverse()?, canvas.width, canvas.height)
}

/// Radial lens distortion about the canvas centre:
/// `r' = r * (1 + k * r^2)` in normalised radius. Positive
/// `k` bulges the centre outward (barrel), negative pinches
/// it (pincushion). `k` is clamped to -0.9..=2.0; non-finite
/// `k` is refused. Same size out, transparent where the
/// inverse map leaves the canvas.
pub fn lens_distort(canvas: &Canvas, k: f32) -> Option<Canvas> {
    if !consistent(canvas) || !(-0.9..=2.0).contains(&k) {
        return None;
    }
    let k = k as f64;
    let (w, h) = (canvas.width, canvas.height);
    let (cx, cy) = ((w - 1) as f64 / 2.0, (h - 1) as f64 / 2.0);
    let norm = cx.max(cy).max(1.0);
    let mut out = Canvas::new(w, h, 0);
    for y in 0..h {
        for x in 0..w {
            let (dx, dy) = ((x as f64 - cx) / norm, (y as f64 - cy) / norm);
            let r2 = dx * dx + dy * dy;
            // Inverse-map: sample where the distorted radius
            // points, so positive k magnifies the centre.
            let scale = 1.0 / (1.0 + k * r2).max(0.05);
            let sx = cx + dx * norm * scale;
            let sy = cy + dy * norm * scale;
            if let Some(px) = sample_bilinear(canvas, sx, sy) {
                out.pixels[(y * w + x) as usize] = px;
            }
        }
    }
    Some(out)
}

// ----------------------------------------------------------------
// Path geometry
// ----------------------------------------------------------------

/// The path exactly as given, or `None` when it is over
/// the point cap or any point is non-finite / past the
/// coordinate cap: dropping or truncating points joins
/// segments that were never in the path (proof22).
fn clean_path(points: &[(f32, f32)]) -> Option<Vec<(f32, f32)>> {
    if points.len() > MAX_PATH_POINTS {
        return None;
    }
    points.iter().map(|&p| sane_point(p)).collect()
}

fn dist(a: (f32, f32), b: (f32, f32)) -> f32 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    (dx * dx + dy * dy).sqrt()
}

/// Total polyline length; NaN for an invalid/over-cap path.
pub fn path_length(points: &[(f32, f32)]) -> f32 {
    let Some(pts) = clean_path(points) else {
        return f32::NAN;
    };
    pts.windows(2).map(|w| dist(w[0], w[1])).sum()
}

fn segment_distance(p: (f32, f32), a: (f32, f32), b: (f32, f32)) -> f32 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len2 = dx * dx + dy * dy;
    if len2 <= f32::EPSILON {
        return dist(p, a);
    }
    let t = (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / len2).clamp(0.0, 1.0);
    dist(p, (a.0 + dx * t, a.1 + dy * t))
}

/// Ramer-Douglas-Peucker simplification: drop points whose
/// deviation from the kept polyline is at most `epsilon`
/// pixels (epsilon 0..=10000; 0 keeps every distinct point).
/// Endpoints always survive. Iterative, so a 100k-point
/// hostile path cannot overflow the stack.
pub fn simplify_path(points: &[(f32, f32)], epsilon: f32) -> Vec<(f32, f32)> {
    if !(0.0..=10_000.0).contains(&epsilon) {
        return Vec::new();
    }
    let Some(pts) = clean_path(points) else {
        return Vec::new();
    };
    if pts.len() <= 2 {
        return pts;
    }
    let eps = epsilon;
    let mut keep = vec![false; pts.len()];
    keep[0] = true;
    keep[pts.len() - 1] = true;
    let mut stack = vec![(0usize, pts.len() - 1)];
    // RDP is quadratic in the worst case (a 100k zigzag at
    // epsilon 0 splits next to an endpoint repeatedly:
    // ~5B distance evals). Charge evals; when the budget
    // runs out, keep every point in the unsplit segment
    // instead of hanging or falsely simplifying it away
    // (proof round 8).
    let mut evals = 0u64;
    const MAX_SIMPLIFY_EVALS: u64 = 33_554_432;
    while let Some((lo, hi)) = stack.pop() {
        if hi <= lo + 1 {
            continue;
        }
        evals = evals.saturating_add((hi - lo - 1) as u64);
        if evals > MAX_SIMPLIFY_EVALS {
            for k in &mut keep[lo..=hi] {
                *k = true;
            }
            continue;
        }
        let (mut worst, mut worst_d) = (lo, -1f32);
        for i in (lo + 1)..hi {
            let d = segment_distance(pts[i], pts[lo], pts[hi]);
            if d > worst_d {
                worst_d = d;
                worst = i;
            }
        }
        if worst_d > eps {
            keep[worst] = true;
            stack.push((lo, worst));
            stack.push((worst, hi));
        }
    }
    pts.into_iter()
        .zip(keep)
        .filter_map(|(p, k)| k.then_some(p))
        .collect()
}

/// Chaikin corner-cutting smoothing. Each iteration replaces
/// every segment with points at `ratio` and `1 - ratio`
/// (ratio 0.01..=0.5, classic value 0.25). Open paths
/// keep their endpoints; closed paths wrap. At most 6
/// iterations; a result past [`MAX_PATH_OUTPUT`] points
/// refuses whole instead of truncating.
pub fn smooth_path(
    points: &[(f32, f32)],
    iterations: u32,
    ratio: f32,
    closed: bool,
) -> Vec<(f32, f32)> {
    if iterations > 6 || !(0.01..=0.5).contains(&ratio) {
        return Vec::new();
    }
    let Some(mut pts) = clean_path(points) else {
        return Vec::new();
    };
    for _ in 0..iterations {
        if pts.len() < 2 {
            break;
        }
        if pts.len().saturating_mul(2) > MAX_PATH_OUTPUT {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(pts.len() * 2);
        if !closed {
            out.push(pts[0]);
        }
        let segs = if closed { pts.len() } else { pts.len() - 1 };
        for i in 0..segs {
            let a = pts[i];
            let b = pts[(i + 1) % pts.len()];
            out.push((a.0 + (b.0 - a.0) * ratio, a.1 + (b.1 - a.1) * ratio));
            out.push((
                a.0 + (b.0 - a.0) * (1.0 - ratio),
                a.1 + (b.1 - a.1) * (1.0 - ratio),
            ));
        }
        if !closed {
            out.push(*pts.last().unwrap());
        }
        pts = out;
    }
    pts
}

/// Uniform Catmull-Rom spline through the control points,
/// `segments_per_span` samples per span (1..=64),
/// endpoints duplicated so the curve reaches them. Output
/// past [`MAX_PATH_OUTPUT`] refuses whole.
pub fn catmull_rom_points(points: &[(f32, f32)], segments_per_span: u32) -> Vec<(f32, f32)> {
    if !(1..=64).contains(&segments_per_span) {
        return Vec::new();
    }
    let Some(pts) = clean_path(points) else {
        return Vec::new();
    };
    if pts.len() < 2 {
        return pts;
    }
    // Output-cap overflow refuses whole, not a prefix.
    if (pts.len() - 1)
        .checked_mul(segments_per_span as usize)
        .is_none_or(|n| n + 1 > MAX_PATH_OUTPUT)
    {
        return Vec::new();
    }
    let segs = segments_per_span as usize;
    let mut out = Vec::new();
    let at = |i: i64| -> (f32, f32) { pts[i.clamp(0, pts.len() as i64 - 1) as usize] };
    for span in 0..pts.len() - 1 {
        let (p0, p1, p2, p3) = (
            at(span as i64 - 1),
            at(span as i64),
            at(span as i64 + 1),
            at(span as i64 + 2),
        );
        for s in 0..segs {
            let t = s as f32 / segs as f32;
            let (t2, t3) = (t * t, t * t * t);
            let axis = |a: f32, b: f32, c: f32, d: f32| -> f32 {
                0.5 * ((2.0 * b)
                    + (-a + c) * t
                    + (2.0 * a - 5.0 * b + 4.0 * c - d) * t2
                    + (-a + 3.0 * b - 3.0 * c + d) * t3)
            };
            out.push((axis(p0.0, p1.0, p2.0, p3.0), axis(p0.1, p1.1, p2.1, p3.1)));
        }
    }
    out.push(*pts.last().unwrap());
    out
}

/// Precomputed cumulative arc lengths over a cleaned path, so
/// repeated point-at-distance queries (resampling, glyph
/// layout) are binary searches instead of O(n) rescans each —
/// a 100k-point path with 10k glyphs must not be 10^9 work.
struct ArcTable {
    pts: Vec<(f32, f32)>,
    cumulative: Vec<f32>,
    total: f32,
}

impl ArcTable {
    fn new(points: &[(f32, f32)]) -> Option<Self> {
        let pts = clean_path(points)?;
        let mut cumulative = Vec::with_capacity(pts.len());
        let mut total = 0f32;
        for (i, p) in pts.iter().enumerate() {
            if i > 0 {
                total += dist(pts[i - 1], *p);
            }
            cumulative.push(total);
        }
        Some(Self {
            pts,
            cumulative,
            total,
        })
    }

    fn point_at(&self, d: f32) -> Option<((f32, f32), f32)> {
        if self.pts.len() < 2 || self.total <= 0.0 || !d.is_finite() {
            return None;
        }
        if d < 0.0 || d > self.total {
            return None;
        }
        let target = d;
        // First segment whose cumulative end reaches target.
        let seg = self
            .cumulative
            .partition_point(|&c| c < target)
            .clamp(1, self.pts.len() - 1);
        let (a, b) = (self.pts[seg - 1], self.pts[seg]);
        let seg_len = self.cumulative[seg] - self.cumulative[seg - 1];
        let t = if seg_len > 0.0 {
            (target - self.cumulative[seg - 1]) / seg_len
        } else {
            0.0
        };
        let p = (a.0 + (b.0 - a.0) * t, a.1 + (b.1 - a.1) * t);
        let angle = (b.1 - a.1).atan2(b.0 - a.0).to_degrees();
        Some((p, angle))
    }
}

/// Point and heading (degrees, atan2 convention) at arc
/// distance `d` along the path. `None` for an
/// empty/degenerate/invalid path or `d` outside the path.
pub fn point_at_distance(points: &[(f32, f32)], d: f32) -> Option<((f32, f32), f32)> {
    ArcTable::new(points)?.point_at(d)
}

/// Resample a path to (near-)uniform arc-length spacing:
/// the start point, then every `spacing` pixels
/// (0.01..=1_000_000), always ending at the exact endpoint.
/// Output past [`MAX_PATH_OUTPUT`] refuses whole.
pub fn resample_path(points: &[(f32, f32)], spacing: f32) -> Vec<(f32, f32)> {
    if !(0.01..=1_000_000.0).contains(&spacing) {
        return Vec::new();
    }
    let Some(table) = ArcTable::new(points) else {
        return Vec::new();
    };
    if table.pts.len() < 2 {
        return table.pts;
    }
    if table.total <= 0.0 {
        return vec![table.pts[0]];
    }
    let steps = (table.total / spacing).floor();
    if steps > (MAX_PATH_OUTPUT - 1) as f32 {
        return Vec::new();
    }
    let steps = steps as usize;
    let mut out = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        if let Some((p, _)) = table.point_at(i as f32 * spacing) {
            out.push(p);
        }
    }
    let last = *table.pts.last().unwrap();
    if out.last().map(|&p| dist(p, last) > 0.001).unwrap_or(true) {
        out.push(last);
    }
    out
}

/// Signed polygon area (shoelace); positive for
/// counter-clockwise winding in a y-up sense, i.e. clockwise
/// on screen where y grows downward. Fewer than 3 points
/// gives 0; an invalid/over-cap path gives NaN.
pub fn polygon_signed_area(points: &[(f32, f32)]) -> f32 {
    let Some(pts) = clean_path(points) else {
        return f32::NAN;
    };
    if pts.len() < 3 {
        return 0.0;
    }
    let mut sum = 0f64;
    for i in 0..pts.len() {
        let a = pts[i];
        let b = pts[(i + 1) % pts.len()];
        sum += a.0 as f64 * b.1 as f64 - b.0 as f64 * a.1 as f64;
    }
    (sum / 2.0) as f32
}

/// Polygon centroid (area-weighted); falls back to the vertex
/// average for degenerate (zero-area) input. `None` for an
/// empty or invalid/over-cap path.
pub fn polygon_centroid(points: &[(f32, f32)]) -> Option<(f32, f32)> {
    let pts = clean_path(points)?;
    if pts.is_empty() {
        return None;
    }
    let area = polygon_signed_area(&pts) as f64;
    if area.abs() < 1e-9 || pts.len() < 3 {
        let n = pts.len() as f32;
        return Some((
            pts.iter().map(|p| p.0).sum::<f32>() / n,
            pts.iter().map(|p| p.1).sum::<f32>() / n,
        ));
    }
    let (mut cx, mut cy) = (0f64, 0f64);
    for i in 0..pts.len() {
        let a = pts[i];
        let b = pts[(i + 1) % pts.len()];
        let cross = a.0 as f64 * b.1 as f64 - b.0 as f64 * a.1 as f64;
        cx += (a.0 as f64 + b.0 as f64) * cross;
        cy += (a.1 as f64 + b.1 as f64) * cross;
    }
    Some(((cx / (6.0 * area)) as f32, (cy / (6.0 * area)) as f32))
}

/// Closed perimeter of a polygon.
pub fn polygon_perimeter(points: &[(f32, f32)]) -> f32 {
    let Some(pts) = clean_path(points) else {
        return f32::NAN;
    };
    if pts.len() < 2 {
        return 0.0;
    }
    let mut total = path_length(&pts);
    total += dist(*pts.last().unwrap(), pts[0]);
    total
}

/// Even-odd point-in-polygon; points on an edge count as
/// inside. Non-finite query points are outside.
pub fn point_in_polygon(point: (f32, f32), polygon: &[(f32, f32)]) -> bool {
    let Some(p) = sane_point(point) else {
        return false;
    };
    let Some(pts) = clean_path(polygon) else {
        return false;
    };
    if pts.len() < 3 {
        return false;
    }
    let mut inside = false;
    for i in 0..pts.len() {
        let a = pts[i];
        let b = pts[(i + 1) % pts.len()];
        if segment_distance(p, a, b) < 1e-6 {
            return true;
        }
        if (a.1 > p.1) != (b.1 > p.1) {
            let x_cross = a.0 + (p.1 - a.1) / (b.1 - a.1) * (b.0 - a.0);
            if p.0 < x_cross {
                inside = !inside;
            }
        }
    }
    inside
}

/// One glyph's placement on a path: centre position, heading
/// in degrees, and whether the centre still lies on the path
/// (glyphs past the end are reported invisible at the end
/// point rather than dropped, so indices stay stable).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlyphPlacement {
    pub index: usize,
    pub x: f32,
    pub y: f32,
    pub angle_deg: f32,
    pub visible: bool,
}

/// Lay out glyphs of the given advance widths along a path,
/// starting at arc distance `start_offset`, with `tracking`
/// extra pixels between glyphs. Widths must be
/// 0..=10000 and at most [`MAX_PATH_GLYPHS`] glyphs are
/// placed; anything else refuses whole (empty). Layout
/// only: the
/// caller rasterizes each glyph centred at `(x, y)` rotated
/// by `angle_deg`.
pub fn layout_text_on_path(
    path: &[(f32, f32)],
    glyph_widths: &[f32],
    start_offset: f32,
    tracking: f32,
) -> Vec<GlyphPlacement> {
    if glyph_widths.len() > MAX_PATH_GLYPHS
        || glyph_widths.iter().any(|w| !(0.0..=10_000.0).contains(w))
        || !(-1_000_000.0..=1_000_000.0).contains(&start_offset)
        || !(-100.0..=10_000.0).contains(&tracking)
    {
        return Vec::new();
    }
    let Some(table) = ArcTable::new(path) else {
        return Vec::new();
    };
    let total = table.total;
    let mut cursor = start_offset;
    let mut out = Vec::new();
    for (index, &w) in glyph_widths.iter().enumerate() {
        let width = w;
        let centre = cursor + width / 2.0;
        let visible = total > 0.0 && centre >= 0.0 && centre <= total;
        let ((x, y), angle) = table
            .point_at(centre.clamp(0.0, total.max(0.0)))
            .unwrap_or(((0.0, 0.0), 0.0));
        out.push(GlyphPlacement {
            index,
            x,
            y,
            angle_deg: angle,
            visible,
        });
        cursor += width + tracking;
        if !cursor.is_finite() {
            break;
        }
    }
    out
}

/// Summary of a path for read-only reporting (agent verb).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PathStats {
    pub input_points: usize,
    pub simplified_points: usize,
    pub length_px: f32,
    pub bounds: Option<(f32, f32, f32, f32)>, // min_x, min_y, max_x, max_y
    pub closed_area_px2: f32,
    pub centroid: Option<(f32, f32)>,
}

/// [`PathStats`] at the given simplification epsilon.
pub fn path_stats(points: &[(f32, f32)], epsilon: f32) -> PathStats {
    // Invalid path/epsilon: honest input count, NaN/None
    // measurements, never stats of a repaired path.
    let Some(pts) = clean_path(points).filter(|_| (0.0..=10_000.0).contains(&epsilon)) else {
        return PathStats {
            input_points: points.len(),
            simplified_points: 0,
            length_px: f32::NAN,
            bounds: None,
            closed_area_px2: f32::NAN,
            centroid: None,
        };
    };
    let bounds = if pts.is_empty() {
        None
    } else {
        let mut b = (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
        for p in &pts {
            b.0 = b.0.min(p.0);
            b.1 = b.1.min(p.1);
            b.2 = b.2.max(p.0);
            b.3 = b.3.max(p.1);
        }
        Some(b)
    };
    PathStats {
        input_points: points.len(),
        simplified_points: simplify_path(&pts, epsilon).len(),
        length_px: path_length(&pts),
        bounds,
        closed_area_px2: polygon_signed_area(&pts).abs(),
        centroid: polygon_centroid(&pts),
    }
}

// ----------------------------------------------------------------
// Dithering depth
// ----------------------------------------------------------------

/// Dither kernels beyond the Floyd-Steinberg already in
/// `palette::Canvas::quantize_to_palette`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DitherMethod {
    /// Ordered Bayer threshold matrices.
    Bayer2,
    Bayer4,
    Bayer8,
    /// 4x4 clustered-dot (halftone) ordered matrix.
    ClusteredDot,
    /// Error diffusion; Atkinson diffuses only 6/8 of the
    /// error, which preserves contrast in highlights.
    Atkinson,
    Burkes,
    JarvisJudiceNinke,
    Stucki,
    Sierra,
    SierraLite,
}

impl DitherMethod {
    pub const ALL: [DitherMethod; 10] = [
        DitherMethod::Bayer2,
        DitherMethod::Bayer4,
        DitherMethod::Bayer8,
        DitherMethod::ClusteredDot,
        DitherMethod::Atkinson,
        DitherMethod::Burkes,
        DitherMethod::JarvisJudiceNinke,
        DitherMethod::Stucki,
        DitherMethod::Sierra,
        DitherMethod::SierraLite,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DitherMethod::Bayer2 => "Bayer 2x2",
            DitherMethod::Bayer4 => "Bayer 4x4",
            DitherMethod::Bayer8 => "Bayer 8x8",
            DitherMethod::ClusteredDot => "Clustered dot",
            DitherMethod::Atkinson => "Atkinson",
            DitherMethod::Burkes => "Burkes",
            DitherMethod::JarvisJudiceNinke => "Jarvis-Judice-Ninke",
            DitherMethod::Stucki => "Stucki",
            DitherMethod::Sierra => "Sierra",
            DitherMethod::SierraLite => "Sierra Lite",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let key: String = name
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        Self::ALL
            .into_iter()
            .find(|m| {
                m.label()
                    .to_ascii_lowercase()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .collect::<String>()
                    == key
            })
            .or(match key.as_str() {
                "bayer" => Some(DitherMethod::Bayer4),
                "jarvis" | "jjn" => Some(DitherMethod::JarvisJudiceNinke),
                "halftone" => Some(DitherMethod::ClusteredDot),
                _ => None,
            })
    }

    fn is_ordered(self) -> bool {
        matches!(
            self,
            DitherMethod::Bayer2
                | DitherMethod::Bayer4
                | DitherMethod::Bayer8
                | DitherMethod::ClusteredDot
        )
    }

    /// (dx, dy, numerator) taps and the divisor for the
    /// error-diffusion kernels.
    fn kernel(self) -> (&'static [(i32, i32, f32)], f32) {
        match self {
            DitherMethod::Atkinson => (
                &[
                    (1, 0, 1.0),
                    (2, 0, 1.0),
                    (-1, 1, 1.0),
                    (0, 1, 1.0),
                    (1, 1, 1.0),
                    (0, 2, 1.0),
                ],
                8.0,
            ),
            DitherMethod::Burkes => (
                &[
                    (1, 0, 8.0),
                    (2, 0, 4.0),
                    (-2, 1, 2.0),
                    (-1, 1, 4.0),
                    (0, 1, 8.0),
                    (1, 1, 4.0),
                    (2, 1, 2.0),
                ],
                32.0,
            ),
            DitherMethod::JarvisJudiceNinke => (
                &[
                    (1, 0, 7.0),
                    (2, 0, 5.0),
                    (-2, 1, 3.0),
                    (-1, 1, 5.0),
                    (0, 1, 7.0),
                    (1, 1, 5.0),
                    (2, 1, 3.0),
                    (-2, 2, 1.0),
                    (-1, 2, 3.0),
                    (0, 2, 5.0),
                    (1, 2, 3.0),
                    (2, 2, 1.0),
                ],
                48.0,
            ),
            DitherMethod::Stucki => (
                &[
                    (1, 0, 8.0),
                    (2, 0, 4.0),
                    (-2, 1, 2.0),
                    (-1, 1, 4.0),
                    (0, 1, 8.0),
                    (1, 1, 4.0),
                    (2, 1, 2.0),
                    (-2, 2, 1.0),
                    (-1, 2, 2.0),
                    (0, 2, 4.0),
                    (1, 2, 2.0),
                    (2, 2, 1.0),
                ],
                42.0,
            ),
            DitherMethod::Sierra => (
                &[
                    (1, 0, 5.0),
                    (2, 0, 3.0),
                    (-2, 1, 2.0),
                    (-1, 1, 4.0),
                    (0, 1, 5.0),
                    (1, 1, 4.0),
                    (2, 1, 2.0),
                    (-1, 2, 2.0),
                    (0, 2, 3.0),
                    (1, 2, 2.0),
                ],
                32.0,
            ),
            DitherMethod::SierraLite => (&[(1, 0, 2.0), (-1, 1, 1.0), (0, 1, 1.0)], 4.0),
            _ => (&[], 1.0),
        }
    }
}

/// Recursive Bayer matrix of order `n` (2, 4 or 8), values
/// normalised to -0.5..0.5.
fn bayer_matrix(n: usize) -> Vec<Vec<f32>> {
    if n <= 2 {
        return vec![vec![0.0, 2.0], vec![3.0, 1.0]]
            .into_iter()
            .map(|row| row.into_iter().map(|v| (v + 0.5) / 4.0 - 0.5).collect())
            .collect();
    }
    let half = bayer_matrix(n / 2);
    let mut raw = vec![vec![0f32; n]; n];
    for y in 0..n {
        for x in 0..n {
            // Un-normalise the half matrix back to ranks, then
            // apply the Bayer recursion offsets 0/2/3/1.
            let rank = (half[y % (n / 2)][x % (n / 2)] + 0.5) * ((n / 2) * (n / 2)) as f32 - 0.5;
            let offset = match (x >= n / 2, y >= n / 2) {
                (false, false) => 0.0,
                (true, false) => 2.0,
                (false, true) => 3.0,
                (true, true) => 1.0,
            };
            raw[y][x] = rank * 4.0 + offset;
        }
    }
    let cells = (n * n) as f32;
    raw.into_iter()
        .map(|row| row.into_iter().map(|v| (v + 0.5) / cells - 0.5).collect())
        .collect()
}

fn ordered_matrix(method: DitherMethod) -> Vec<Vec<f32>> {
    match method {
        DitherMethod::Bayer2 => bayer_matrix(2),
        DitherMethod::Bayer4 => bayer_matrix(4),
        DitherMethod::Bayer8 => bayer_matrix(8),
        _ => {
            // Classic 4x4 clustered-dot halftone ranks.
            let ranks = [
                [12.0, 5.0, 6.0, 13.0],
                [4.0, 0.0, 1.0, 7.0],
                [11.0, 3.0, 2.0, 8.0],
                [15.0, 10.0, 9.0, 14.0],
            ];
            ranks
                .iter()
                .map(|row| row.iter().map(|v| (v + 0.5) / 16.0 - 0.5).collect())
                .collect()
        }
    }
}

fn nearest_in(rgb: [f32; 3], palette: &[u32]) -> u32 {
    let mut best = palette[0];
    let mut best_d = f32::MAX;
    for &c in palette {
        let cc = channels(c);
        // Redmean-weighted distance, matching palette.rs.
        let rmean = (rgb[0] + cc[1]) / 2.0;
        let (dr, dg, db) = (rgb[0] - cc[1], rgb[1] - cc[2], rgb[2] - cc[3]);
        let d = (2.0 + rmean / 256.0) * dr * dr
            + 4.0 * dg * dg
            + (2.0 + (255.0 - rmean) / 256.0) * db * db;
        if d < best_d {
            best_d = d;
            best = c;
        }
    }
    best
}

/// Quantize to `palette` (at most 1024 colours; alpha of the
/// palette entries is ignored, canvas alpha is preserved and
/// fully transparent pixels are untouched) using `method`.
/// `strength` scales the ordered threshold spread (0..=1;
/// ignored by error diffusion, where 1 is the honest
/// kernel). `serpentine` scans alternate rows right-to-left
/// for error diffusion, which hides directional worms.
/// Returns pixels whose RGB changed; 0, unmutated, for an
/// empty/over-cap palette, out-of-range strength, or
/// inconsistent/oversized canvas.
pub fn quantize_dithered(
    canvas: &mut Canvas,
    palette: &[u32],
    method: DitherMethod,
    strength: f32,
    serpentine: bool,
) -> usize {
    if palette.is_empty()
        || palette.len() > 1024
        || !(0.0..=1.0).contains(&strength)
        || !consistent(canvas)
    {
        return 0;
    }
    // Pixels x palette product budget: nearest-colour
    // scans the whole palette per pixel (1.7e10 distance
    // evaluations at the separate caps, proof round 7).
    if (canvas.pixels.len() as u64).saturating_mul(palette.len() as u64) > MAX_DITHER_WORK {
        return 0;
    }
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let strength = strength;
    let mut changed = 0usize;
    if method.is_ordered() {
        let matrix = ordered_matrix(method);
        let n = matrix.len() as i32;
        for y in 0..h {
            for x in 0..w {
                let i = (y * w + x) as usize;
                let px = canvas.pixels[i];
                let a = (px >> 24) & 0xff;
                if a == 0 {
                    continue;
                }
                let offset = matrix[(y % n) as usize][(x % n) as usize] * 255.0 * strength;
                let c = channels(px);
                let nearest = nearest_in(
                    [
                        (c[1] + offset).clamp(0.0, 255.0),
                        (c[2] + offset).clamp(0.0, 255.0),
                        (c[3] + offset).clamp(0.0, 255.0),
                    ],
                    palette,
                );
                let out = (a << 24) | (nearest & 0x00ff_ffff);
                if out != px {
                    changed += 1;
                }
                canvas.pixels[i] = out;
            }
        }
        return changed;
    }
    let (taps, divisor) = method.kernel();
    let mut err = vec![[0f32; 3]; canvas.pixels.len()];
    for y in 0..h {
        let reverse = serpentine && y % 2 == 1;
        for xi in 0..w {
            let x = if reverse { w - 1 - xi } else { xi };
            let i = (y * w + x) as usize;
            let px = canvas.pixels[i];
            let a = (px >> 24) & 0xff;
            if a == 0 {
                continue;
            }
            let c = channels(px);
            let rgb = [c[1] + err[i][0], c[2] + err[i][1], c[3] + err[i][2]];
            let nearest = nearest_in(
                [
                    rgb[0].clamp(0.0, 255.0),
                    rgb[1].clamp(0.0, 255.0),
                    rgb[2].clamp(0.0, 255.0),
                ],
                palette,
            );
            let out = (a << 24) | (nearest & 0x00ff_ffff);
            if out != px {
                changed += 1;
            }
            canvas.pixels[i] = out;
            let nc = channels(nearest);
            // Scale the diffused residual by alpha: a nearly
            // transparent pixel must not push an opaque
            // neighbour across a palette boundary as if it
            // were opaque (alpha 0 is skipped entirely above).
            let k = a as f32 / 255.0;
            let residual = [
                (rgb[0] - nc[1]) * k,
                (rgb[1] - nc[2]) * k,
                (rgb[2] - nc[3]) * k,
            ];
            for &(dx, dy, weight) in taps {
                let nx = x + if reverse { -dx } else { dx };
                let ny = y + dy;
                if nx < 0 || ny < 0 || nx >= w || ny >= h {
                    continue;
                }
                let ni = (ny * w + nx) as usize;
                if (canvas.pixels[ni] >> 24) & 0xff == 0 {
                    continue;
                }
                for ch in 0..3 {
                    err[ni][ch] += residual[ch] * weight / divisor;
                }
            }
        }
    }
    changed
}

/// Ordered/error-diffusion dither to `levels` grey levels
/// (2..=256): the retro-palette / e-ink export path.
/// Returns pixels changed; 0, unmutated, out of range.
pub fn dither_grayscale(
    canvas: &mut Canvas,
    levels: u32,
    method: DitherMethod,
    strength: f32,
) -> usize {
    if !(2..=256).contains(&levels) {
        return 0;
    }
    let palette: Vec<u32> = (0..levels)
        .map(|i| {
            let v = (i * 255 / (levels - 1)) as u32;
            0xff00_0000 | (v << 16) | (v << 8) | v
        })
        .collect();
    quantize_dithered(canvas, &palette, method, strength, true)
}

/// Read-only dither report: what [`quantize_dithered`] would
/// do, without touching the canvas.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DitherPreview {
    pub changed: usize,
    pub opaque_pixels: usize,
    /// Mean absolute per-channel error the quantization
    /// introduces over opaque pixels (0 = already on-palette).
    pub mean_abs_error: f32,
}

pub fn dither_preview(
    canvas: &Canvas,
    palette: &[u32],
    method: DitherMethod,
    strength: f32,
) -> Option<DitherPreview> {
    if palette.is_empty() || !consistent(canvas) {
        return None;
    }
    // A palette past the cap would be truncated before
    // measuring, and an over-budget quantize refuses
    // whole — both reported a clean mean_abs_error of 0,
    // indistinguishable from already-on-palette
    // (proof round 11). Refuse instead of scoring work
    // that was not done against a different palette.
    if palette.len() > 1024
        || !(0.0..=1.0).contains(&strength)
        || (canvas.pixels.len() as u64).saturating_mul(palette.len() as u64) > MAX_DITHER_WORK
    {
        return None;
    }
    let mut copy = canvas.clone();
    let changed = quantize_dithered(&mut copy, palette, method, strength, true);
    let (mut opaque, mut err_sum) = (0usize, 0f64);
    for (before, after) in canvas.pixels.iter().zip(copy.pixels.iter()) {
        if (before >> 24) & 0xff == 0 {
            continue;
        }
        opaque += 1;
        let (b, a) = (channels(*before), channels(*after));
        err_sum += ((b[1] - a[1]).abs() + (b[2] - a[2]).abs() + (b[3] - a[3]).abs()) as f64 / 3.0;
    }
    Some(DitherPreview {
        changed,
        opaque_pixels: opaque,
        mean_abs_error: if opaque > 0 {
            (err_sum / opaque as f64) as f32
        } else {
            0.0
        },
    })
}

// ----------------------------------------------------------------
// Animation frames and onion skin
// ----------------------------------------------------------------

/// How playback behaves at the end of the frame sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopMode {
    Once,
    Loop,
    PingPong,
}

impl LoopMode {
    pub fn label(self) -> &'static str {
        match self {
            LoopMode::Once => "Once",
            LoopMode::Loop => "Loop",
            LoopMode::PingPong => "Ping-pong",
        }
    }
}

/// One animation frame: a full canvas plus its hold duration.
#[derive(Clone, Debug, PartialEq)]
pub struct AnimFrame {
    pub canvas: Canvas,
    pub duration_ms: u32,
}

impl AnimFrame {
    pub fn new(canvas: Canvas, duration_ms: u32) -> Self {
        // Stored as given: clamping here would hide an
        // out-of-range duration from Animation's refusal.
        Self {
            canvas,
            duration_ms,
        }
    }
}

/// A bounded frame animation. Fields are private so the
/// invariants (uniform frame size, frame cap, in-range
/// durations) cannot be broken by hand-editing; frames are
/// full canvases, not deltas.
#[derive(Clone, Debug, PartialEq)]
pub struct Animation {
    width: u32,
    height: u32,
    frames: Vec<AnimFrame>,
    pub loop_mode: LoopMode,
}

impl Animation {
    pub fn new(width: u32, height: u32) -> Option<Self> {
        if width < 1
            || height < 1
            || width > MAX_CANVAS_DIM
            || height > MAX_CANVAS_DIM
            || width as u64 * height as u64 > MAX_PRO_PIXELS
        {
            return None;
        }
        Some(Self {
            width,
            height,
            frames: Vec::new(),
            loop_mode: LoopMode::Loop,
        })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    pub fn frame(&self, index: usize) -> Option<&AnimFrame> {
        self.frames.get(index)
    }

    fn frame_fits(&self, frame: &AnimFrame) -> bool {
        frame.canvas.width == self.width
            && frame.canvas.height == self.height
            && consistent(&frame.canvas)
            && (MIN_FRAME_MS..=MAX_FRAME_MS).contains(&frame.duration_ms)
    }

    /// True when one more frame stays within the aggregate
    /// retained-pixel budget.
    fn has_room_for_frame(&self) -> bool {
        let frame_pixels = self.width as u64 * self.height as u64;
        (self.frames.len() as u64 + 1).saturating_mul(frame_pixels) <= MAX_ANIM_TOTAL_PIXELS
    }

    /// Append a frame; false when full, mis-sized,
    /// inconsistent, or the duration is out of range.
    pub fn add_frame(&mut self, canvas: Canvas, duration_ms: u32) -> bool {
        let frame = AnimFrame::new(canvas, duration_ms);
        if self.frames.len() >= MAX_ANIM_FRAMES
            || !self.frame_fits(&frame)
            || !self.has_room_for_frame()
        {
            return false;
        }
        self.frames.push(frame);
        true
    }

    pub fn insert_frame(&mut self, index: usize, canvas: Canvas, duration_ms: u32) -> bool {
        let frame = AnimFrame::new(canvas, duration_ms);
        if index > self.frames.len()
            || self.frames.len() >= MAX_ANIM_FRAMES
            || !self.frame_fits(&frame)
            || !self.has_room_for_frame()
        {
            return false;
        }
        self.frames.insert(index, frame);
        true
    }

    pub fn remove_frame(&mut self, index: usize) -> Option<AnimFrame> {
        if index < self.frames.len() {
            Some(self.frames.remove(index))
        } else {
            None
        }
    }

    /// Duplicate a frame in place (inserted right after it),
    /// the standard "hold this pose" edit.
    pub fn duplicate_frame(&mut self, index: usize) -> bool {
        if index >= self.frames.len()
            || self.frames.len() >= MAX_ANIM_FRAMES
            || !self.has_room_for_frame()
        {
            return false;
        }
        let copy = self.frames[index].clone();
        self.frames.insert(index + 1, copy);
        true
    }

    pub fn move_frame(&mut self, from: usize, to: usize) -> bool {
        if from >= self.frames.len() || to >= self.frames.len() {
            return false;
        }
        let frame = self.frames.remove(from);
        self.frames.insert(to, frame);
        true
    }

    pub fn set_duration(&mut self, index: usize, duration_ms: u32) -> bool {
        if !(MIN_FRAME_MS..=MAX_FRAME_MS).contains(&duration_ms) {
            return false;
        }
        match self.frames.get_mut(index) {
            Some(f) => {
                f.duration_ms = duration_ms;
                true
            }
            None => false,
        }
    }

    /// Set every frame to the hold for `fps` (1..=240);
    /// returns the per-frame milliseconds used, or 0,
    /// unmutated, for an out-of-range fps.
    pub fn retime_fps(&mut self, fps: u32) -> u32 {
        if !(1..=240).contains(&fps) {
            return 0;
        }
        let ms = 1000 / fps;
        for f in &mut self.frames {
            f.duration_ms = ms;
        }
        ms
    }

    pub fn total_duration_ms(&self) -> u64 {
        self.frames.iter().map(|f| f.duration_ms as u64).sum()
    }

    /// Frame indices in one full playback cycle: forward for
    /// Once/Loop; forward then back (without repeating the
    /// endpoints) for PingPong.
    pub fn playback_indices(&self) -> Vec<usize> {
        let n = self.frames.len();
        if n == 0 {
            return Vec::new();
        }
        let mut out: Vec<usize> = (0..n).collect();
        if self.loop_mode == LoopMode::PingPong && n > 2 {
            out.extend((1..n - 1).rev());
        }
        out
    }

    fn cycle_duration_ms(&self) -> u64 {
        match self.loop_mode {
            LoopMode::PingPong if self.frames.len() > 2 => {
                let total = self.total_duration_ms();
                total * 2
                    - self
                        .frames
                        .first()
                        .map(|f| f.duration_ms as u64)
                        .unwrap_or(0)
                    - self
                        .frames
                        .last()
                        .map(|f| f.duration_ms as u64)
                        .unwrap_or(0)
            }
            _ => self.total_duration_ms(),
        }
    }

    /// Which frame is showing `ms` after playback starts.
    /// `Once` returns `None` past the end; Loop/PingPong wrap
    /// (saturating arithmetic, so `u64::MAX` is safe).
    pub fn frame_at_time(&self, ms: u64) -> Option<usize> {
        if self.frames.is_empty() {
            return None;
        }
        let cycle = self.cycle_duration_ms();
        if cycle == 0 {
            return None;
        }
        let mut t = match self.loop_mode {
            LoopMode::Once => {
                if ms >= cycle {
                    return None;
                }
                ms
            }
            _ => ms % cycle,
        };
        for index in self.playback_indices() {
            let dur = self.frames[index].duration_ms as u64;
            if t < dur {
                return Some(index);
            }
            t -= dur;
        }
        self.frames.len().checked_sub(1)
    }

    /// Onion-skin composite around `index`: the current frame
    /// over red-tinted previous frames and green-tinted next
    /// frames (`before`/`after` counts at most 8 each),
    /// ghosts at `opacity` (0..=1) fading with distance.
    /// `None` for a bad index or out-of-range parameter.
    pub fn onion_skin(
        &self,
        index: usize,
        before: usize,
        after: usize,
        opacity: f32,
    ) -> Option<Canvas> {
        if before > 8 || after > 8 || !(0.0..=1.0).contains(&opacity) {
            return None;
        }
        let current = self.frames.get(index)?;
        let mut out = Canvas::new(self.width, self.height, 0);
        let ghost = |out: &mut Canvas, frame: &AnimFrame, tint: [f32; 3], alpha: f32| {
            for (dst, &src) in out.pixels.iter_mut().zip(frame.canvas.pixels.iter()) {
                let c = channels(src);
                if c[0] == 0.0 {
                    continue;
                }
                let ghost_px = pack([c[0] * alpha, c[1] * tint[0], c[2] * tint[1], c[3] * tint[2]]);
                *dst = blend_over(*dst, ghost_px);
            }
        };
        // Farthest ghosts first so nearer ones read stronger.
        for d in (1..=before).rev() {
            if let Some(f) = index.checked_sub(d).and_then(|i| self.frames.get(i)) {
                ghost(&mut out, f, [1.0, 0.25, 0.25], opacity / d as f32);
            }
        }
        for d in (1..=after).rev() {
            if let Some(f) = self.frames.get(index + d) {
                ghost(&mut out, f, [0.25, 1.0, 0.35], opacity / d as f32);
            }
        }
        for (dst, &src) in out.pixels.iter_mut().zip(current.canvas.pixels.iter()) {
            *dst = blend_over(*dst, src);
        }
        Some(out)
    }
}

/// Difference summary between two same-size frames.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FrameDiff {
    pub changed_pixels: usize,
    pub total_pixels: usize,
    /// (min_x, min_y, max_x, max_y) of changed pixels.
    pub bounds: Option<(u32, u32, u32, u32)>,
    pub mean_abs_delta: f32,
}

/// Pixel-diff two canvases (the "what moved between frames"
/// check). `None` for mismatched/inconsistent canvases.
pub fn frame_diff(a: &Canvas, b: &Canvas) -> Option<FrameDiff> {
    if !consistent(a) || !consistent(b) || a.width != b.width || a.height != b.height {
        return None;
    }
    let (mut changed, mut delta_sum) = (0usize, 0f64);
    let mut bounds: Option<(u32, u32, u32, u32)> = None;
    // Premultiplied comparison: different stored RGB under
    // alpha 0 is not a visible change.
    let premul = |px: u32| -> [f32; 4] {
        let c = channels(px);
        let k = c[0] / 255.0;
        [c[0], c[1] * k, c[2] * k, c[3] * k]
    };
    for (i, (pa, pb)) in a.pixels.iter().zip(b.pixels.iter()).enumerate() {
        let (ca, cb) = (premul(*pa), premul(*pb));
        if ca == cb {
            continue;
        }
        changed += 1;
        delta_sum += (0..4).map(|ch| (ca[ch] - cb[ch]).abs() as f64).sum::<f64>() / 4.0;
        let (x, y) = (i as u32 % a.width, i as u32 / a.width);
        bounds = Some(match bounds {
            None => (x, y, x, y),
            Some((x0, y0, x1, y1)) => (x0.min(x), y0.min(y), x1.max(x), y1.max(y)),
        });
    }
    Some(FrameDiff {
        changed_pixels: changed,
        total_pixels: a.pixels.len(),
        bounds,
        mean_abs_delta: if changed > 0 {
            (delta_sum / changed as f64) as f32
        } else {
            0.0
        },
    })
}

// ----------------------------------------------------------------
// Seamless tiling
// ----------------------------------------------------------------

/// How visible the tile edges would be: mean absolute
/// per-channel difference between opposite edges (0 = perfect
/// wrap). `vertical_seam` compares the left and right columns
/// (the seam seen tiling side by side), `horizontal_seam`
/// the top and bottom rows.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SeamScore {
    pub vertical_seam: f32,
    pub horizontal_seam: f32,
    pub overall: f32,
    pub max_edge_diff: f32,
}

fn edge_diff(a: u32, b: u32) -> f32 {
    let (ca, cb) = (channels(a), channels(b));
    // Premultiply RGB by alpha so a transparent edge with
    // garbage RGB does not score as a seam against black.
    let pa = [
        ca[0],
        ca[1] * ca[0] / 255.0,
        ca[2] * ca[0] / 255.0,
        ca[3] * ca[0] / 255.0,
    ];
    let pb = [
        cb[0],
        cb[1] * cb[0] / 255.0,
        cb[2] * cb[0] / 255.0,
        cb[3] * cb[0] / 255.0,
    ];
    (0..4).map(|ch| (pa[ch] - pb[ch]).abs()).sum::<f32>() / 4.0
}

/// [`SeamScore`] for a canvas; `None` when inconsistent.
pub fn seam_score(canvas: &Canvas) -> Option<SeamScore> {
    if !consistent(canvas) {
        return None;
    }
    let (w, h) = (canvas.width, canvas.height);
    let (mut vsum, mut hsum, mut maxd) = (0f64, 0f64, 0f32);
    for y in 0..h {
        let d = edge_diff(
            canvas.pixels[(y * w) as usize],
            canvas.pixels[(y * w + w - 1) as usize],
        );
        vsum += d as f64;
        maxd = maxd.max(d);
    }
    for x in 0..w {
        let d = edge_diff(
            canvas.pixels[x as usize],
            canvas.pixels[((h - 1) * w + x) as usize],
        );
        hsum += d as f64;
        maxd = maxd.max(d);
    }
    let vertical = (vsum / h as f64) as f32;
    let horizontal = (hsum / w as f64) as f32;
    Some(SeamScore {
        vertical_seam: vertical,
        horizontal_seam: horizontal,
        overall: (vertical + horizontal) / 2.0,
        max_edge_diff: maxd,
    })
}

/// True when both seams score at most `tolerance`
/// (0..=255; outside it, false rather than a clamped/
/// defaulted verdict, proof24).
pub fn is_seamless(canvas: &Canvas, tolerance: f32) -> bool {
    if !(0.0..=255.0).contains(&tolerance) {
        return false;
    }
    seam_score(canvas)
        .map(|s| s.vertical_seam <= tolerance && s.horizontal_seam <= tolerance)
        .unwrap_or(false)
}

/// Toroidal offset: shift by (`dx`, `dy`) with wrap-around —
/// the classic "offset so the seams move to the middle where
/// you can paint over them" step. Any i32 shift is reduced
/// modulo the dimensions.
pub fn offset_wrap(canvas: &Canvas, dx: i32, dy: i32) -> Option<Canvas> {
    if !consistent(canvas) {
        return None;
    }
    let (w, h) = (canvas.width as i64, canvas.height as i64);
    let sx = (dx as i64).rem_euclid(w) as u32;
    let sy = (dy as i64).rem_euclid(h) as u32;
    let mut out = Canvas::new(canvas.width, canvas.height, 0);
    for y in 0..canvas.height {
        for x in 0..canvas.width {
            let src_x = (x + canvas.width - sx) % canvas.width;
            let src_y = (y + canvas.height - sy) % canvas.height;
            out.pixels[(y * canvas.width + x) as usize] =
                canvas.pixels[(src_y * canvas.width + src_x) as usize];
        }
    }
    Some(out)
}

fn mix_px(a: u32, b: u32, t: f32) -> u32 {
    let (ca, cb) = (channels(a), channels(b));
    // Premultiplied mix, un-premultiplied on the way out.
    let pa = [
        ca[0],
        ca[1] * ca[0] / 255.0,
        ca[2] * ca[0] / 255.0,
        ca[3] * ca[0] / 255.0,
    ];
    let pb = [
        cb[0],
        cb[1] * cb[0] / 255.0,
        cb[2] * cb[0] / 255.0,
        cb[3] * cb[0] / 255.0,
    ];
    let m = [
        pa[0] + (pb[0] - pa[0]) * t,
        pa[1] + (pb[1] - pa[1]) * t,
        pa[2] + (pb[2] - pa[2]) * t,
        pa[3] + (pb[3] - pa[3]) * t,
    ];
    if m[0] <= 0.5 {
        return 0;
    }
    let un = 255.0 / m[0];
    pack([m[0], m[1] * un, m[2] * un, m[3] * un])
}

/// Make a canvas tile seamlessly by cross-blending opposite
/// edges over `blend` pixels (at most half the larger side,
/// per-axis; past it, false unmutated instead of clamped,
/// proof24). Blend 0 is a no-op that only reports success
/// when the canvas already tiles exactly. The outermost
/// columns/rows become
/// exact averages of each other, so the seam score drops to
/// ~0; interior detail further than `blend` from an edge is
/// untouched. Returns false for an inconsistent canvas.
pub fn make_seamless(canvas: &mut Canvas, blend: u32) -> bool {
    if !consistent(canvas) {
        return false;
    }
    let (w, h) = (canvas.width, canvas.height);
    if blend > w.max(h) / 2 {
        return false;
    }
    if blend == 0 {
        return is_seamless(canvas, 0.0);
    }
    // Per-axis blends: a 1xN canvas can still blend its rows
    // (and Nx1 its columns). A shared min() made blend 0 and
    // reported seamless without touching the seam.
    let blend_x = blend.min(w / 2);
    let blend_y = blend.min(h / 2);
    if blend_x == 0 && blend_y == 0 {
        // 1x1: the single pixel tiles against itself.
        return is_seamless(canvas, 0.0);
    }
    // Columns first, then rows on the result (corners get
    // both blends, which keeps all four edges consistent).
    let src = canvas.pixels.clone();
    for y in 0..h {
        for i in 0..blend_x {
            let t = 0.5 * (1.0 - i as f32 / blend_x as f32);
            let left = src[(y * w + i) as usize];
            let right = src[(y * w + (w - 1 - i)) as usize];
            canvas.pixels[(y * w + i) as usize] = mix_px(left, right, t);
            canvas.pixels[(y * w + (w - 1 - i)) as usize] = mix_px(right, left, t);
        }
    }
    let src = canvas.pixels.clone();
    for x in 0..w {
        for i in 0..blend_y {
            let t = 0.5 * (1.0 - i as f32 / blend_y as f32);
            let top = src[(i * w + x) as usize];
            let bottom = src[((h - 1 - i) * w + x) as usize];
            canvas.pixels[(i * w + x) as usize] = mix_px(top, bottom, t);
            canvas.pixels[((h - 1 - i) * w + x) as usize] = mix_px(bottom, top, t);
        }
    }
    true
}

/// A `cols` x `rows` tiling preview (each 1..=16, refused past it,
/// output still bounded by [`MAX_PRO_PIXELS`] and
/// [`MAX_CANVAS_DIM`]).
pub fn tile_preview(canvas: &Canvas, cols: u32, rows: u32) -> Option<Canvas> {
    if !consistent(canvas) {
        return None;
    }
    if cols == 0 || rows == 0 || cols > 16 || rows > 16 {
        return None;
    }
    let out_w = canvas.width.checked_mul(cols)?;
    let out_h = canvas.height.checked_mul(rows)?;
    if out_w > MAX_CANVAS_DIM
        || out_h > MAX_CANVAS_DIM
        || out_w as u64 * out_h as u64 > MAX_PRO_PIXELS
    {
        return None;
    }
    let mut out = Canvas::new(out_w, out_h, 0);
    for y in 0..out_h {
        for x in 0..out_w {
            out.pixels[(y * out_w + x) as usize] =
                canvas.pixels[((y % canvas.height) * canvas.width + (x % canvas.width)) as usize];
        }
    }
    Some(out)
}

// ----------------------------------------------------------------
// Content-aware fill (diffusion inpainting)
// ----------------------------------------------------------------

/// Fill the masked pixels (`mask.len()` must equal the pixel
/// count) by Laplace diffusion from the unmasked boundary:
/// a multi-source BFS first seeds every masked pixel from
/// its nearest known neighbours, then Jacobi iterations
/// relax the region to a smooth harmonic fill. Work is
/// premultiplied, so transparent boundary pixels do not
/// tint the fill with their stored RGB. `iterations` is
/// clamped so total masked updates stay under
/// [`MAX_INPAINT_WORK`]. Returns pixels filled; 0 when the
/// mask is empty, everything is masked (nothing to diffuse
/// from), or inputs are inconsistent.
pub fn inpaint(canvas: &mut Canvas, mask: &[bool], iterations: u32) -> usize {
    if !consistent(canvas) || mask.len() != canvas.pixels.len() {
        return 0;
    }
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let masked: Vec<usize> = (0..mask.len()).filter(|&i| mask[i]).collect();
    if masked.is_empty() || masked.len() == mask.len() {
        return 0;
    }
    // Iteration/work budget checked up front: requests
    // past it refuse whole instead of silently running
    // fewer iterations (proof22).
    if iterations > (MAX_INPAINT_WORK / masked.len() as u64).min(2_000) as u32 {
        return 0;
    }
    // Premultiplied float work plane: [a, r*a/255, g*a/255, b*a/255].
    let mut plane: Vec<[f32; 4]> = canvas
        .pixels
        .iter()
        .map(|&px| {
            let c = channels(px);
            [
                c[0],
                c[1] * c[0] / 255.0,
                c[2] * c[0] / 255.0,
                c[3] * c[0] / 255.0,
            ]
        })
        .collect();
    // BFS seeding: masked pixels touching known pixels take
    // their average, layer by layer inward.
    let mut seeded = vec![false; mask.len()];
    let mut frontier: Vec<usize> = Vec::new();
    for &i in &masked {
        let (x, y) = (i as i32 % w, i as i32 / w);
        let (mut sum, mut n) = ([0f32; 4], 0f32);
        for (nx, ny) in [(x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)] {
            if nx < 0 || ny < 0 || nx >= w || ny >= h {
                continue;
            }
            let ni = (ny * w + nx) as usize;
            if !mask[ni] {
                for ch in 0..4 {
                    sum[ch] += plane[ni][ch];
                }
                n += 1.0;
            }
        }
        if n > 0.0 {
            for ch in 0..4 {
                plane[i][ch] = sum[ch] / n;
            }
            seeded[i] = true;
            frontier.push(i);
        }
    }
    while let Some(i) = frontier.pop() {
        let (x, y) = (i as i32 % w, i as i32 / w);
        for (nx, ny) in [(x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)] {
            if nx < 0 || ny < 0 || nx >= w || ny >= h {
                continue;
            }
            let ni = (ny * w + nx) as usize;
            if mask[ni] && !seeded[ni] {
                plane[ni] = plane[i];
                seeded[ni] = true;
                frontier.push(ni);
            }
        }
    }
    // Jacobi relaxation of the masked region.
    let iters = iterations;
    let mut next = plane.clone();
    for _ in 0..iters {
        for &i in &masked {
            let (x, y) = (i as i32 % w, i as i32 / w);
            let (mut sum, mut n) = ([0f32; 4], 0f32);
            for (nx, ny) in [(x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)] {
                if nx < 0 || ny < 0 || nx >= w || ny >= h {
                    continue;
                }
                let ni = (ny * w + nx) as usize;
                for ch in 0..4 {
                    sum[ch] += plane[ni][ch];
                }
                n += 1.0;
            }
            if n > 0.0 {
                for ch in 0..4 {
                    next[i][ch] = sum[ch] / n;
                }
            }
        }
        std::mem::swap(&mut plane, &mut next);
    }
    for &i in &masked {
        let p = plane[i];
        canvas.pixels[i] = if p[0] <= 0.5 {
            0
        } else {
            let un = 255.0 / p[0];
            pack([p[0], p[1] * un, p[2] * un, p[3] * un])
        };
    }
    masked.len()
}

/// Inpaint every fully transparent pixel (heal holes left by
/// erase/cut). Returns pixels filled.
pub fn inpaint_transparent(canvas: &mut Canvas, iterations: u32) -> usize {
    if !consistent(canvas) {
        return 0;
    }
    let mask: Vec<bool> = canvas
        .pixels
        .iter()
        .map(|&px| (px >> 24) & 0xff == 0)
        .collect();
    inpaint(canvas, &mask, iterations)
}

/// Inpaint every pixel within `tolerance` (per-channel max
/// difference, alpha included) of `color` — remove a solid
/// object / watermark colour and diffuse the surroundings
/// over it. Returns pixels filled.
pub fn inpaint_color(canvas: &mut Canvas, color: u32, tolerance: u8, iterations: u32) -> usize {
    if !consistent(canvas) {
        return 0;
    }
    // Alpha-0 stored RGB is not a colour: canonicalise
    // both sides so transparent pixels match a transparent
    // target regardless of stored bits (proof22).
    let canon = |px: u32| if px >> 24 == 0 { 0 } else { px };
    let target = channels(canon(color));
    let mask: Vec<bool> = canvas
        .pixels
        .iter()
        .map(|&px| {
            let c = channels(canon(px));
            (0..4).all(|ch| (c[ch] - target[ch]).abs() <= tolerance as f32)
        })
        .collect();
    inpaint(canvas, &mask, iterations)
}

// ----------------------------------------------------------------
// Measurement, rulers and guides
// ----------------------------------------------------------------

/// Physical / typographic units for measurement and rulers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasureUnit {
    Pixels,
    Millimeters,
    Centimeters,
    Inches,
    Points,
    Picas,
}

impl MeasureUnit {
    pub const ALL: [MeasureUnit; 6] = [
        MeasureUnit::Pixels,
        MeasureUnit::Millimeters,
        MeasureUnit::Centimeters,
        MeasureUnit::Inches,
        MeasureUnit::Points,
        MeasureUnit::Picas,
    ];

    pub fn label(self) -> &'static str {
        match self {
            MeasureUnit::Pixels => "px",
            MeasureUnit::Millimeters => "mm",
            MeasureUnit::Centimeters => "cm",
            MeasureUnit::Inches => "in",
            MeasureUnit::Points => "pt",
            MeasureUnit::Picas => "pc",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "px" | "pixel" | "pixels" => Some(MeasureUnit::Pixels),
            "mm" | "millimeter" | "millimeters" | "millimetre" | "millimetres" => {
                Some(MeasureUnit::Millimeters)
            }
            "cm" | "centimeter" | "centimeters" | "centimetre" | "centimetres" => {
                Some(MeasureUnit::Centimeters)
            }
            "in" | "inch" | "inches" => Some(MeasureUnit::Inches),
            "pt" | "point" | "points" => Some(MeasureUnit::Points),
            "pc" | "pica" | "picas" => Some(MeasureUnit::Picas),
            _ => None,
        }
    }

    /// Pixels per unit at `dpi` (sanitised by [`sanitize_dpi`]).
    pub fn px_per_unit(self, dpi: f32) -> f32 {
        let dpi = sanitize_dpi(dpi);
        match self {
            MeasureUnit::Pixels => 1.0,
            MeasureUnit::Millimeters => dpi / 25.4,
            MeasureUnit::Centimeters => dpi / 2.54,
            MeasureUnit::Inches => dpi,
            MeasureUnit::Points => dpi / 72.0,
            MeasureUnit::Picas => dpi / 6.0,
        }
    }
}

fn valid_dpi(dpi: f32) -> bool {
    (1.0..=2400.0).contains(&dpi)
}

/// DPI clamp: 1..=2400, non-finite falls back to the screen
/// standard 96. Explicit repair opt-in; the measure/ruler/
/// convert consumers refuse an out-of-range DPI instead of
/// silently applying this (proof24).
pub fn sanitize_dpi(dpi: f32) -> f32 {
    clamp_or(dpi, 1.0, 2400.0, 96.0)
}

/// Convert a length between units at `dpi` (1..=2400;
/// outside it, NaN rather than a sanitised conversion,
/// proof24). Non-finite input converts to 0 rather than
/// propagating NaN into a UI label.
pub fn convert_length(value: f32, from: MeasureUnit, to: MeasureUnit, dpi: f32) -> f32 {
    if !valid_dpi(dpi) {
        return f32::NAN;
    }
    if !value.is_finite() {
        return 0.0;
    }
    value * from.px_per_unit(dpi) / to.px_per_unit(dpi)
}

/// Point-to-point measurement result.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Measurement {
    pub dx_px: f32,
    pub dy_px: f32,
    pub distance_px: f32,
    /// Heading in degrees (atan2 convention, y down).
    pub angle_deg: f32,
    pub distance: f32,
    pub unit: MeasureUnit,
}

/// Measure between two canvas points. `None` for non-finite
/// or oversized coordinates.
pub fn measure_points(
    a: (f32, f32),
    b: (f32, f32),
    dpi: f32,
    unit: MeasureUnit,
) -> Option<Measurement> {
    if !valid_dpi(dpi) {
        return None;
    }
    let a = sane_point(a)?;
    let b = sane_point(b)?;
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let distance_px = (dx * dx + dy * dy).sqrt();
    Some(Measurement {
        dx_px: dx,
        dy_px: dy,
        distance_px,
        angle_deg: dy.atan2(dx).to_degrees(),
        distance: distance_px / unit.px_per_unit(dpi),
        unit,
    })
}

/// One ruler tick: pixel position, value in the ruler unit,
/// a short label, and whether it is a major (labelled) tick.
#[derive(Clone, Debug, PartialEq)]
pub struct RulerTick {
    pub position_px: f32,
    pub value: f32,
    pub label: String,
    pub major: bool,
}

fn format_tick_value(v: f32) -> String {
    if (v - v.round()).abs() < 1e-6 {
        format!("{}", v.round() as i64)
    } else {
        let s = format!("{v:.3}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Ruler ticks along an axis of `length_px` pixels: minor
/// ticks at a nice 1/2/5 step in `unit` chosen so spacing is
/// at least `min_spacing_px` (4..=512), majors every
/// fifth tick. At most [`MAX_RULER_TICKS`] ticks; empty for
/// a length outside `0..=MAX_CANVAS_DIM`, a DPI outside
/// 1..=2400, or spacing outside 4..=512 (proof24: none of
/// these clamp/default into a different ruler).
pub fn ruler_ticks(
    length_px: f32,
    dpi: f32,
    unit: MeasureUnit,
    min_spacing_px: f32,
) -> Vec<RulerTick> {
    if !length_px.is_finite()
        || length_px <= 0.0
        || length_px > MAX_CANVAS_DIM as f32
        || !valid_dpi(dpi)
        || !(4.0..=512.0).contains(&min_spacing_px)
    {
        return Vec::new();
    }
    let min_spacing = min_spacing_px;
    let px_per_unit = unit.px_per_unit(dpi);
    // Smallest nice step (1/2/5 x 10^k units) whose pixel
    // spacing clears the minimum.
    let mut step = 1e-4f32;
    'search: for exp in -4..=7 {
        for mantissa in [1.0f32, 2.0, 5.0] {
            let candidate = mantissa * 10f32.powi(exp);
            if candidate * px_per_unit >= min_spacing {
                step = candidate;
                break 'search;
            }
        }
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    loop {
        let value = i as f32 * step;
        let position_px = value * px_per_unit;
        if position_px > length_px || out.len() >= MAX_RULER_TICKS {
            break;
        }
        let major = i % 5 == 0;
        out.push(RulerTick {
            position_px,
            value,
            label: if major {
                format_tick_value(value)
            } else {
                String::new()
            },
            major,
        });
        i += 1;
    }
    out
}

/// A persistent set of ruler guides: sorted, de-duplicated
/// (within 0.01px), capped per axis, with nearest-guide and
/// snap queries. Complements `studio::snap_point`, which
/// takes bare guide slices.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GuideSet {
    vertical: Vec<f32>,
    horizontal: Vec<f32>,
}

impl GuideSet {
    pub fn new() -> Self {
        Self::default()
    }

    fn add(list: &mut Vec<f32>, pos: f32) -> bool {
        if !pos.is_finite() || pos.abs() > MAX_COORD || list.len() >= MAX_GUIDE_SET {
            return false;
        }
        if list.iter().any(|&g| (g - pos).abs() < 0.01) {
            return false;
        }
        let at = list.partition_point(|&g| g < pos);
        list.insert(at, pos);
        true
    }

    /// Add a vertical guide at x = `pos`; false for a
    /// duplicate, non-finite position or a full set.
    pub fn add_vertical(&mut self, pos: f32) -> bool {
        Self::add(&mut self.vertical, pos)
    }

    pub fn add_horizontal(&mut self, pos: f32) -> bool {
        Self::add(&mut self.horizontal, pos)
    }

    fn remove_near(list: &mut Vec<f32>, pos: f32, tolerance: f32) -> Option<f32> {
        // Invalid tolerance refuses unmutated instead of
        // clamping/defaulting to a different search radius
        // (proof24).
        if !(0.0..=10_000.0).contains(&tolerance) {
            return None;
        }
        let tol = tolerance;
        let (index, _) = list
            .iter()
            .enumerate()
            .map(|(i, &g)| (i, (g - pos).abs()))
            .filter(|(_, d)| d.is_finite() && *d <= tol)
            .min_by(|a, b| a.1.total_cmp(&b.1))?;
        Some(list.remove(index))
    }

    /// Remove the vertical guide nearest `pos` within
    /// `tolerance`, returning its exact position.
    pub fn remove_vertical_near(&mut self, pos: f32, tolerance: f32) -> Option<f32> {
        Self::remove_near(&mut self.vertical, pos, tolerance)
    }

    pub fn remove_horizontal_near(&mut self, pos: f32, tolerance: f32) -> Option<f32> {
        Self::remove_near(&mut self.horizontal, pos, tolerance)
    }

    /// Move the guide nearest `from` (within `tolerance`) to
    /// `to`, keeping the set sorted/deduped. False when no
    /// guide is near `from` or `to` collides with another.
    pub fn move_vertical(&mut self, from: f32, to: f32, tolerance: f32) -> bool {
        match Self::remove_near(&mut self.vertical, from, tolerance) {
            Some(old) => {
                if Self::add(&mut self.vertical, to) {
                    true
                } else {
                    Self::add(&mut self.vertical, old);
                    false
                }
            }
            None => false,
        }
    }

    pub fn move_horizontal(&mut self, from: f32, to: f32, tolerance: f32) -> bool {
        match Self::remove_near(&mut self.horizontal, from, tolerance) {
            Some(old) => {
                if Self::add(&mut self.horizontal, to) {
                    true
                } else {
                    Self::add(&mut self.horizontal, old);
                    false
                }
            }
            None => false,
        }
    }

    pub fn vertical(&self) -> &[f32] {
        &self.vertical
    }

    pub fn horizontal(&self) -> &[f32] {
        &self.horizontal
    }

    pub fn clear(&mut self) {
        self.vertical.clear();
        self.horizontal.clear();
    }

    /// Snap a point to these guides and/or a grid, delegating
    /// to `studio::snap_point` so behaviour matches the
    /// existing snap tool exactly.
    pub fn snap(
        &self,
        x: f32,
        y: f32,
        grid_spacing: Option<f32>,
        threshold: f32,
    ) -> crate::studio::SnapResult {
        crate::studio::snap_point(
            x,
            y,
            grid_spacing,
            &self.vertical,
            &self.horizontal,
            threshold,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLACK: u32 = 0xff00_0000;
    const WHITE: u32 = 0xffff_ffff;
    const RED: u32 = 0xffff_0000;
    const GREEN: u32 = 0xff00_ff00;
    const BLUE: u32 = 0xff00_00ff;

    fn quadrant_canvas() -> Canvas {
        // 4x4: TL red, TR green, BL blue, BR white.
        let mut c = Canvas::new(4, 4, BLACK);
        for y in 0..4 {
            for x in 0..4 {
                c.pixels[(y * 4 + x) as usize] = match (x >= 2, y >= 2) {
                    (false, false) => RED,
                    (true, false) => GREEN,
                    (false, true) => BLUE,
                    (true, true) => WHITE,
                };
            }
        }
        c
    }

    #[test]
    fn homography_maps_corners_and_inverts() {
        let src = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        let dst = [(2.0, 1.0), (12.0, 3.0), (11.0, 13.0), (1.0, 11.0)];
        let h = Homography::from_correspondences(src, dst).unwrap();
        for (s, d) in src.iter().zip(dst.iter()) {
            let (u, v) = h.apply(s.0 as f64, s.1 as f64).unwrap();
            assert!((u - d.0 as f64).abs() < 1e-6, "{u} vs {}", d.0);
            assert!((v - d.1 as f64).abs() < 1e-6);
        }
        let inv = h.inverse().unwrap();
        let (x, y) = inv.apply(12.0, 3.0).unwrap();
        assert!((x - 10.0).abs() < 1e-6 && (y - 0.0).abs() < 1e-6);
        // Degenerate: three collinear / repeated / non-finite.
        assert!(Homography::from_correspondences(
            [(0.0, 0.0), (1.0, 0.0), (2.0, 0.0), (0.0, 1.0)],
            dst
        )
        .is_none());
        assert!(Homography::from_correspondences(
            [(0.0, 0.0), (0.0, 0.0), (1.0, 1.0), (0.0, 1.0)],
            dst
        )
        .is_none());
        assert!(Homography::from_correspondences(
            [(f32::NAN, 0.0), (1.0, 0.0), (1.0, 1.0), (0.0, 1.0)],
            dst
        )
        .is_none());
        assert!(Homography::identity().apply(f64::NAN, 0.0).is_none());
    }

    #[test]
    fn perspective_rectify_and_warp_round_trip() {
        let c = quadrant_canvas();
        // Identity quad rectifies to itself.
        let same = perspective_rectify(&c, [(0.0, 0.0), (3.0, 0.0), (3.0, 3.0), (0.0, 3.0)], 4, 4)
            .unwrap();
        assert_eq!(same.pixels, c.pixels);
        // Rectifying the top-left quadrant stretches red.
        let tl = perspective_rectify(&c, [(0.0, 0.0), (1.0, 0.0), (1.0, 1.0), (0.0, 1.0)], 4, 4)
            .unwrap();
        assert!(tl.pixels.iter().all(|&p| p == RED));
        // Warping into the right half leaves the left transparent.
        let half =
            perspective_warp_to_quad(&c, [(2.0, 0.0), (3.0, 0.0), (3.0, 3.0), (2.0, 3.0)]).unwrap();
        assert_eq!(half.pixels[0], 0, "outside quad is transparent");
        assert_eq!(half.pixels[3], GREEN);
        assert_eq!(half.pixels[15], WHITE);
        // Refusals.
        assert!(perspective_rectify(&c, [(0.0, 0.0); 4], 4, 4).is_none());
        assert!(
            perspective_rectify(&c, [(0.0, 0.0), (3.0, 0.0), (3.0, 3.0), (0.0, 3.0)], 1, 4)
                .is_none()
        );
        let hostile = Canvas {
            width: 4,
            height: 4,
            pixels: vec![RED; 3],
        };
        assert!(perspective_warp_to_quad(
            &hostile,
            [(0.0, 0.0), (3.0, 0.0), (3.0, 3.0), (0.0, 3.0)]
        )
        .is_none());
    }

    #[test]
    fn lens_distort_identity_and_bulge() {
        let c = quadrant_canvas();
        let same = lens_distort(&c, 0.0).unwrap();
        assert_eq!(same.pixels, c.pixels);
        // Strong barrel: centre magnified, corners pull in
        // from outside -> transparent or edge colour, no panic.
        let bulged = lens_distort(&c, 2.0).unwrap();
        assert_eq!(bulged.pixels.len(), 16);
        assert!(lens_distort(&c, f32::NAN).is_none());
        assert!(lens_distort(&c, f32::INFINITY).is_none());
        // Hostile magnitude refuses (proof22).
        assert!(lens_distort(&c, 1e30).is_none());
    }

    #[test]
    fn simplify_smooth_and_spline_paths() {
        // Nearly-straight line with jitter simplifies to ends.
        let line: Vec<(f32, f32)> = (0..=10).map(|i| (i as f32, (i % 2) as f32 * 0.1)).collect();
        let simple = simplify_path(&line, 0.5);
        assert_eq!(simple.len(), 2);
        assert_eq!(simple[0], (0.0, 0.0));
        // A spike survives a small epsilon.
        let spike = [(0.0, 0.0), (5.0, 0.0), (5.0, 5.0), (10.0, 0.0)];
        assert_eq!(simplify_path(&spike, 0.1).len(), 4);
        assert_eq!(simplify_path(&spike, 100.0).len(), 2);
        // Non-finite points / hostile epsilon refuse whole
        // (proof22), never drop-and-join or clamp.
        let dirty = [(0.0, 0.0), (f32::NAN, 1.0), (2.0, 0.0)];
        assert!(simplify_path(&dirty, f32::NAN).is_empty());
        assert!(simplify_path(&dirty, 0.5).is_empty());
        // Chaikin: open keeps endpoints, count grows ~2x.
        let square = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        let smooth = smooth_path(&square, 1, 0.25, false);
        assert_eq!(smooth.first(), Some(&(0.0, 0.0)));
        assert_eq!(smooth.last(), Some(&(0.0, 10.0)));
        assert_eq!(smooth.len(), 8);
        let closed = smooth_path(&square, 2, 0.25, true);
        assert_eq!(closed.len(), 16);
        // Smoothing a square shrinks its area (corners cut).
        assert!(polygon_signed_area(&closed).abs() < 100.0);
        // Catmull-Rom passes through control points.
        let curve = catmull_rom_points(&[(0.0, 0.0), (10.0, 10.0), (20.0, 0.0)], 4);
        assert_eq!(curve.len(), 9);
        assert_eq!(curve[0], (0.0, 0.0));
        assert_eq!(curve[4], (10.0, 10.0));
        assert_eq!(*curve.last().unwrap(), (20.0, 0.0));
    }

    #[test]
    fn path_metrics_and_text_on_path() {
        let path = [(0.0, 0.0), (30.0, 0.0), (30.0, 40.0)];
        assert_eq!(path_length(&path), 70.0);
        let (p, angle) = point_at_distance(&path, 45.0).unwrap();
        assert_eq!(p, (30.0, 15.0));
        assert!((angle - 90.0).abs() < 0.01);
        assert!(point_at_distance(&path, f32::NAN).is_none());
        assert!(point_at_distance(&[(1.0, 1.0)], 0.0).is_none());
        let resampled = resample_path(&path, 10.0);
        assert_eq!(resampled.len(), 8);
        assert_eq!(*resampled.last().unwrap(), (30.0, 40.0));
        // Polygon metrics on a 10x10 square.
        let square = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        assert_eq!(polygon_signed_area(&square).abs(), 100.0);
        assert_eq!(polygon_centroid(&square), Some((5.0, 5.0)));
        assert_eq!(polygon_perimeter(&square), 40.0);
        assert!(point_in_polygon((5.0, 5.0), &square));
        assert!(point_in_polygon((0.0, 5.0), &square), "edge counts");
        assert!(!point_in_polygon((15.0, 5.0), &square));
        assert!(!point_in_polygon((f32::NAN, 5.0), &square));
        // Text on path: glyphs advance along, turn the corner,
        // and fall invisible past the end.
        let placed = layout_text_on_path(
            &path,
            &[10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0],
            0.0,
            0.0,
        );
        assert_eq!(placed.len(), 8);
        assert_eq!((placed[0].x, placed[0].y), (5.0, 0.0));
        assert!((placed[3].angle_deg - 90.0).abs() < 0.01, "turned corner");
        assert!(placed[6].visible);
        assert!(!placed[7].visible, "centre past path end");
        // Hostile widths/tracking refuse whole (proof22).
        let hostile = layout_text_on_path(&path, &[f32::NAN, -5.0, 1e30], 0.0, f32::INFINITY);
        assert!(hostile.is_empty());
        let stats = path_stats(&square, 0.1);
        assert_eq!(stats.input_points, 4);
        assert_eq!(stats.closed_area_px2, 100.0);
        assert_eq!(stats.bounds, Some((0.0, 0.0, 10.0, 10.0)));
    }

    #[test]
    fn ordered_and_diffusion_dither() {
        // Mid grey to black/white: ordered dither mixes both,
        // plain nearest would pick one side only.
        for method in DitherMethod::ALL {
            let mut c = Canvas::new(16, 16, 0xff80_8080);
            let changed = quantize_dithered(&mut c, &[BLACK, WHITE], method, 1.0, true);
            assert!(changed > 0, "{}", method.label());
            let blacks = c.pixels.iter().filter(|&&p| p == BLACK).count();
            let whites = c.pixels.iter().filter(|&&p| p == WHITE).count();
            assert_eq!(blacks + whites, 256, "{}", method.label());
            assert!(
                blacks > 40 && whites > 40,
                "{} mixes: {blacks}/{whites}",
                method.label()
            );
            assert_eq!(DitherMethod::from_name(method.label()), Some(method));
        }
        assert_eq!(
            DitherMethod::from_name("jarvis"),
            Some(DitherMethod::JarvisJudiceNinke)
        );
        assert_eq!(DitherMethod::from_name("nope"), None);
        // Bayer pattern is deterministic and periodic.
        let mut a = Canvas::new(8, 8, 0xff80_8080);
        let mut b = a.clone();
        quantize_dithered(&mut a, &[BLACK, WHITE], DitherMethod::Bayer4, 1.0, false);
        quantize_dithered(&mut b, &[BLACK, WHITE], DitherMethod::Bayer4, 1.0, false);
        assert_eq!(a.pixels, b.pixels);
        for y in 0..4 {
            for x in 0..4 {
                assert_eq!(
                    a.pixels[(y * 8 + x) as usize],
                    a.pixels[((y + 4) * 8 + x + 4) as usize]
                );
            }
        }
        // Transparent pixels untouched; alpha preserved.
        let mut c = Canvas::new(4, 4, 0x0080_8080);
        c.pixels[0] = 0x8080_8080;
        quantize_dithered(&mut c, &[BLACK, WHITE], DitherMethod::Atkinson, 1.0, true);
        assert_eq!(c.pixels[1], 0x0080_8080);
        assert_eq!(c.pixels[0] >> 24, 0x80);
        // Empty palette / hostile canvas refuse quietly.
        let mut c = Canvas::new(4, 4, RED);
        assert_eq!(
            quantize_dithered(&mut c, &[], DitherMethod::Bayer2, 1.0, false),
            0
        );
        // Grayscale levels.
        let mut c = Canvas::new(8, 8, 0xff40_8040);
        dither_grayscale(&mut c, 4, DitherMethod::Bayer4, 1.0);
        for &p in &c.pixels {
            let (r, g, b) = ((p >> 16) & 0xff, (p >> 8) & 0xff, p & 0xff);
            assert_eq!(r, g);
            assert_eq!(g, b);
            assert!(matches!(r, 0 | 85 | 170 | 255), "level {r}");
        }
        // Preview does not mutate and reports error.
        let c = Canvas::new(8, 8, 0xff80_8080);
        let preview = dither_preview(&c, &[BLACK, WHITE], DitherMethod::Bayer4, 1.0).unwrap();
        assert_eq!(preview.opaque_pixels, 64);
        assert!(preview.changed > 0 && preview.mean_abs_error > 0.0);
        assert!(dither_preview(&c, &[], DitherMethod::Bayer4, 1.0).is_none());
        let on_palette = Canvas::new(4, 4, BLACK);
        let p2 = dither_preview(&on_palette, &[BLACK, WHITE], DitherMethod::Atkinson, 1.0).unwrap();
        assert_eq!(p2.changed, 0);
        assert_eq!(p2.mean_abs_error, 0.0);
    }

    #[test]
    fn animation_model_timing_and_onion() {
        let mut anim = Animation::new(4, 4).unwrap();
        assert!(Animation::new(0, 4).is_none());
        assert!(Animation::new(8192, 8192).is_none(), "pixel cap");
        assert!(anim.add_frame(Canvas::new(4, 4, RED), 100));
        assert!(anim.add_frame(Canvas::new(4, 4, GREEN), 200));
        assert!(anim.add_frame(Canvas::new(4, 4, BLUE), 100));
        assert!(
            !anim.add_frame(Canvas::new(2, 2, RED), 100),
            "size must match"
        );
        assert_eq!(anim.total_duration_ms(), 400);
        anim.loop_mode = LoopMode::Once;
        assert_eq!(anim.frame_at_time(0), Some(0));
        assert_eq!(anim.frame_at_time(150), Some(1));
        assert_eq!(anim.frame_at_time(399), Some(2));
        assert_eq!(anim.frame_at_time(400), None);
        anim.loop_mode = LoopMode::Loop;
        assert_eq!(anim.frame_at_time(400), Some(0));
        assert_eq!(
            anim.frame_at_time(u64::MAX),
            anim.frame_at_time(u64::MAX % 400)
        );
        anim.loop_mode = LoopMode::PingPong;
        assert_eq!(anim.playback_indices(), vec![0, 1, 2, 1]);
        // Cycle = 100+200+100+200 = 600.
        assert_eq!(anim.frame_at_time(450), Some(1), "on the way back");
        assert_eq!(anim.frame_at_time(600), Some(0));
        // Editing ops.
        assert!(anim.duplicate_frame(1));
        assert_eq!(anim.frame_count(), 4);
        assert!(anim.move_frame(3, 0));
        assert!(anim.remove_frame(0).is_some());
        assert!(anim.remove_frame(99).is_none());
        // Out-of-range duration refuses unmutated (proof22).
        let before_ms = anim.frame(0).unwrap().duration_ms;
        assert!(!anim.set_duration(0, 0));
        assert_eq!(anim.frame(0).unwrap().duration_ms, before_ms);
        assert_eq!(anim.retime_fps(10), 100);
        assert_eq!(anim.total_duration_ms(), 300);
        // Onion skin: current opaque over ghosts.
        let skin = anim.onion_skin(1, 1, 1, 0.5).unwrap();
        assert_eq!(skin.width, 4);
        assert!(anim.onion_skin(99, 1, 1, 0.5).is_none());
        // Ghost-only pixel: current transparent, prev red.
        let mut anim2 = Animation::new(2, 2).unwrap();
        anim2.add_frame(Canvas::new(2, 2, RED), 100);
        anim2.add_frame(Canvas::new(2, 2, 0), 100);
        let skin = anim2.onion_skin(1, 1, 0, 1.0).unwrap();
        let px = skin.pixels[0];
        assert!((px >> 16) & 0xff > 0x80, "red ghost shows: {px:08x}");
        assert!((px >> 8) & 0xff < 0x80, "tinted, not full red");
        // Frame diff.
        let a = Canvas::new(4, 4, RED);
        let mut b = a.clone();
        b.pixels[5] = BLUE;
        b.pixels[10] = BLUE;
        let diff = frame_diff(&a, &b).unwrap();
        assert_eq!(diff.changed_pixels, 2);
        assert_eq!(diff.bounds, Some((1, 1, 2, 2)));
        assert!(frame_diff(&a, &Canvas::new(2, 2, RED)).is_none());
    }

    #[test]
    fn seamless_tile_tools() {
        // Left half red, right half blue: hard vertical seam.
        let mut c = Canvas::new(8, 8, RED);
        for y in 0..8 {
            for x in 4..8 {
                c.pixels[(y * 8 + x) as usize] = BLUE;
            }
        }
        let before = seam_score(&c).unwrap();
        assert!(before.vertical_seam > 50.0);
        assert_eq!(before.horizontal_seam, 0.0);
        assert!(!is_seamless(&c, 1.0));
        assert!(make_seamless(&mut c, 3));
        let after = seam_score(&c).unwrap();
        assert!(
            after.vertical_seam < 1.0,
            "seam gone: {}",
            after.vertical_seam
        );
        assert!(is_seamless(&c, 1.0));
        // Interior far from edges untouched by a small blend.
        let mut c2 = Canvas::new(16, 16, RED);
        c2.pixels[(8 * 16 + 8) as usize] = GREEN;
        make_seamless(&mut c2, 2);
        assert_eq!(c2.pixels[(8 * 16 + 8) as usize], GREEN);
        // Offset wrap is toroidal and invertible.
        let base = quadrant_canvas();
        let shifted = offset_wrap(&base, 1, 0).unwrap();
        assert_eq!(shifted.pixels[0], base.pixels[3], "wrapped from right");
        let back = offset_wrap(&shifted, -1, 0).unwrap();
        assert_eq!(back.pixels, base.pixels);
        let huge = offset_wrap(&base, i32::MAX, i32::MIN).unwrap();
        assert_eq!(huge.pixels.len(), 16);
        // Tile preview.
        let tiled = tile_preview(&base, 3, 2).unwrap();
        assert_eq!((tiled.width, tiled.height), (12, 8));
        assert_eq!(tiled.pixels[4], base.pixels[0], "second tile starts");
        assert!(tile_preview(&base, 16, 16).is_some());
        let big = Canvas::new(1024, 1024, RED);
        assert!(tile_preview(&big, 16, 16).is_none(), "pixel cap");
    }

    #[test]
    fn inpaint_diffuses_from_boundary() {
        // Red field with a black hole: fill comes back red-ish.
        let mut c = Canvas::new(9, 9, RED);
        let mut mask = vec![false; 81];
        for y in 3..6 {
            for x in 3..6 {
                mask[(y * 9 + x) as usize] = true;
                c.pixels[(y * 9 + x) as usize] = BLACK;
            }
        }
        assert_eq!(inpaint(&mut c, &mask, 200), 9);
        for y in 3..6 {
            for x in 3..6 {
                let px = c.pixels[(y * 9 + x) as usize];
                assert!((px >> 16) & 0xff > 0xf0, "filled red: {px:08x}");
            }
        }
        // Gradient boundary: hole between red and blue fills
        // with a blend, not a hard edge or black.
        let mut c = Canvas::new(11, 3, RED);
        for y in 0..3 {
            for x in 6..11 {
                c.pixels[(y * 11 + x) as usize] = BLUE;
            }
        }
        let mut mask = vec![false; 33];
        for y in 0..3 {
            mask[(y * 11 + 5) as usize] = true;
            c.pixels[(y * 11 + 5) as usize] = BLACK;
        }
        inpaint(&mut c, &mask, 100);
        let mid = c.pixels[11 + 5];
        let (r, b) = ((mid >> 16) & 0xff, mid & 0xff);
        assert!(r > 60 && b > 60, "blended fill: {mid:08x}");
        // Transparent + colour variants.
        let mut c = Canvas::new(5, 5, GREEN);
        c.pixels[12] = 0;
        assert_eq!(inpaint_transparent(&mut c, 50), 1);
        assert_eq!(c.pixels[12], GREEN);
        let mut c = Canvas::new(5, 5, GREEN);
        c.pixels[12] = 0xffff_00ff;
        assert_eq!(inpaint_color(&mut c, 0xffff_00ff, 0, 50), 1);
        assert_eq!(c.pixels[12], GREEN);
        // Refusals: all masked, empty mask, wrong mask length.
        let mut c = Canvas::new(4, 4, RED);
        assert_eq!(inpaint(&mut c, &vec![true; 16], 10), 0);
        assert_eq!(inpaint(&mut c, &vec![false; 16], 10), 0);
        assert_eq!(inpaint(&mut c, &vec![true; 3], 10), 0);
        assert_eq!(c.pixels[0], RED, "untouched on refusal");
        // Hostile iteration count refuses whole, unmutated
        // (proof22), instead of silently shrinking the work.
        let mut c = Canvas::new(5, 5, GREEN);
        c.pixels[12] = 0;
        assert_eq!(inpaint_transparent(&mut c, u32::MAX), 0);
        assert_eq!(c.pixels[12], 0);
    }

    #[test]
    fn measurement_rulers_and_guides() {
        // 96 px at 96 dpi = 1 inch = 25.4 mm = 72 pt = 6 pc.
        assert!(
            (convert_length(96.0, MeasureUnit::Pixels, MeasureUnit::Inches, 96.0) - 1.0).abs()
                < 1e-4
        );
        assert!(
            (convert_length(1.0, MeasureUnit::Inches, MeasureUnit::Millimeters, 96.0) - 25.4).abs()
                < 1e-3
        );
        assert!(
            (convert_length(72.0, MeasureUnit::Points, MeasureUnit::Picas, 96.0) - 6.0).abs()
                < 1e-4
        );
        assert_eq!(
            convert_length(f32::NAN, MeasureUnit::Pixels, MeasureUnit::Inches, 96.0),
            0.0
        );
        assert_eq!(sanitize_dpi(f32::NAN), 96.0);
        assert_eq!(MeasureUnit::from_name("mm"), Some(MeasureUnit::Millimeters));
        assert_eq!(MeasureUnit::from_name("furlongs"), None);
        let m = measure_points((0.0, 0.0), (30.0, 40.0), 96.0, MeasureUnit::Pixels).unwrap();
        assert_eq!(m.distance_px, 50.0);
        assert!((m.angle_deg - 53.13).abs() < 0.1);
        assert!(
            measure_points((f32::INFINITY, 0.0), (1.0, 1.0), 96.0, MeasureUnit::Pixels).is_none()
        );
        // Ruler: 800px at 96dpi in inches, min 48px spacing
        // picks a 0.5in step; majors every 5 ticks.
        let ticks = ruler_ticks(800.0, 96.0, MeasureUnit::Inches, 48.0);
        assert!(ticks.len() > 10);
        assert_eq!(ticks[0].label, "0");
        assert!(ticks[0].major && !ticks[1].major && ticks[5].major);
        assert!((ticks[1].position_px - 48.0).abs() < 0.1);
        assert!(ruler_ticks(f32::NAN, 96.0, MeasureUnit::Pixels, 10.0).is_empty());
        assert!(ruler_ticks(-5.0, 96.0, MeasureUnit::Pixels, 10.0).is_empty());
        // Pixel ruler labels are integers.
        let px = ruler_ticks(200.0, 96.0, MeasureUnit::Pixels, 50.0);
        assert_eq!(px[1].position_px, 50.0);
        // Guide set: sorted, deduped, movable, snapping.
        let mut guides = GuideSet::new();
        assert!(guides.add_vertical(50.0));
        assert!(guides.add_vertical(10.0));
        assert!(!guides.add_vertical(50.001), "duplicate");
        assert!(!guides.add_vertical(f32::NAN));
        assert_eq!(guides.vertical(), &[10.0, 50.0]);
        assert!(guides.add_horizontal(20.0));
        let snapped = guides.snap(51.0, 19.0, None, 4.0);
        assert_eq!((snapped.x, snapped.y), (50.0, 20.0));
        assert!(guides.move_vertical(50.0, 60.0, 1.0));
        assert_eq!(guides.vertical(), &[10.0, 60.0]);
        assert!(!guides.move_vertical(60.0, 10.0, 1.0), "collision refused");
        assert_eq!(guides.vertical(), &[10.0, 60.0], "unchanged on refusal");
        assert_eq!(guides.remove_vertical_near(59.0, 2.0), Some(60.0));
        guides.clear();
        assert!(guides.vertical().is_empty() && guides.horizontal().is_empty());
    }

    #[test]
    fn hostile_canvases_refuse_everywhere() {
        let hostile = Canvas {
            width: 8192,
            height: 8192,
            pixels: vec![RED; 4],
        };
        assert!(seam_score(&hostile).is_none());
        assert!(offset_wrap(&hostile, 1, 1).is_none());
        assert!(tile_preview(&hostile, 2, 2).is_none());
        assert!(lens_distort(&hostile, 0.5).is_none());
        assert!(frame_diff(&hostile, &hostile).is_none());
        let mut h2 = hostile.clone();
        assert!(!make_seamless(&mut h2, 4));
        assert_eq!(
            quantize_dithered(&mut h2, &[BLACK, WHITE], DitherMethod::Bayer4, 1.0, false),
            0
        );
        assert_eq!(inpaint_transparent(&mut h2, 10), 0);
        // Oversized-but-consistent canvas hits the pixel cap.
        let big = Canvas::new(5000, 5000, RED);
        assert!(seam_score(&big).is_none(), "25M px over cap");
        // Huge point lists refuse whole (proof22), not
        // truncated to a prefix and not hung on.
        let many: Vec<(f32, f32)> = (0..500_000).map(|i| (i as f32, 0.0)).collect();
        assert!(simplify_path(&many, 1.0).is_empty());
        assert!(resample_path(&many, 0.01).is_empty());
        assert!(smooth_path(&many, 6, 0.25, false).is_empty());
    }
}
