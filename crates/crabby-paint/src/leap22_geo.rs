//! Leap-22 depth (part 2): scattered-data warp fields
//! (thin-plate splines and moving least squares), point-set
//! shape analysis (alpha shapes, rotating calipers, minimum
//! enclosing circle), and volumetric ray casting.
//!
//! What was already here and is deliberately *not* repeated:
//! mesh/liquify warp with a Catmull-Rom control grid and
//! radial liquify brushes (`warp_mesh`), homography warp
//! (`pro_tools`), Delaunay triangulation and Voronoi cells
//! (`triangulate`, reused here for alpha shapes), convex hull
//! of thresholded regions (`segment`), marching-tetrahedra
//! isosurface *meshes* (`leap20`), the Leap-18 triangle
//! renderer and Leap-21 ray tracer, and height-field normal
//! maps (`surface_maps`). None of those interpolate a warp
//! from scattered control points, characterise a point set's
//! concave shape/extremal rectangle, or render a scalar
//! volume with a transfer function.
//!
//! - **Thin-plate splines** ([`TpsWarp`]): Bookstein's
//!   bending-energy-minimising interpolant over scattered
//!   control points, with a regularisation lambda (exact
//!   interpolation at lambda = 0, smoothing above), bending
//!   energy reporting, Jacobian fold detection, and inverse-
//!   mapped canvas warping.
//! - **Moving least squares** ([`mls_deform_point`]):
//!   Schaefer, McPhail & Warren's deformation in affine,
//!   similarity and rigid flavours — the puppet-warp family,
//!   where rigid mode preserves local shape best.
//! - **Alpha shapes** ([`alpha_shape`]): Edelsbrunner's
//!   generalisation of the convex hull — Delaunay triangles
//!   whose circumradius is under a threshold, with boundary
//!   edges, kept area, and boundary-loop chaining. Small
//!   alpha hugs concavities and holes; large alpha is the
//!   convex hull.
//! - **Rotating calipers** ([`calipers_report`]): diameter,
//!   width, minimum-area and minimum-perimeter enclosing
//!   rectangles of a point set, all from its convex hull.
//! - **Minimum enclosing circle** ([`min_enclosing_circle`]):
//!   Welzl-style incremental boundary algorithm with a
//!   deterministic shuffle, exact for the input set.
//! - **Volumetric rendering** ([`raycast_volume`]): a scalar
//!   volume with trilinear sampling and gradient estimation,
//!   transfer-function front-to-back compositing, maximum-
//!   intensity projection, first-hit isosurface shading, and
//!   orthogonal/oblique slice extraction. Leap-20 extracts
//!   an isosurface *mesh*; this renders the volume itself,
//!   which is what a paint tool needs for smoke/cloud/CT-like
//!   material.
//!
//! Hardening as in earlier leaps: inputs re-validated
//! (forged canvases/volumes, non-finite coordinates,
//! mismatched lengths refused with `None`), caps charged
//! before allocation, checked/saturating size arithmetic,
//! deterministic seeds, pure std, no network.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;
use crate::triangulate::delaunay;

/// Largest canvas (pixels) Leap-22 part 2 will process.
pub const MAX_LEAP22_GEO_PIXELS: usize = 4_194_304;
/// Work budget for warp/render passes.
pub const MAX_LEAP22_GEO_WORK: usize = 536_870_912;
/// Most control points in a TPS/MLS warp.
pub const MAX_CONTROL_POINTS: usize = 512;
/// Most points in a shape-analysis input.
pub const MAX_SHAPE_POINTS: usize = 65_536;
/// Most voxels in a scalar volume.
pub const MAX_VOLUME_VOXELS22: usize = 16_777_216;
/// Largest volume dimension per axis.
pub const MAX_VOLUME_DIM: u32 = 512;
/// Most transfer-function stops.
pub const MAX_TRANSFER_STOPS: usize = 64;
/// Most ray-marching steps per ray.
pub const MAX_RAY_STEPS22: u32 = 4_096;

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas)
        && (canvas.width as usize).saturating_mul(canvas.height as usize) <= MAX_LEAP22_GEO_PIXELS
}

fn points_ok(points: &[(f32, f32)], cap: usize) -> bool {
    points.len() <= cap
        && points
            .iter()
            .all(|(x, y)| x.is_finite() && y.is_finite() && x.abs() <= 1e6 && y.abs() <= 1e6)
}

fn argb(r: f32, g: f32, b: f32) -> u32 {
    let c = |v: f32| -> u32 {
        if v.is_finite() {
            (v.clamp(0.0, 1.0) * 255.0).round() as u32
        } else {
            0
        }
    };
    0xFF00_0000 | (c(r) << 16) | (c(g) << 8) | c(b)
}

/// Bilinear sample of a canvas at fractional coordinates,
/// edge-clamped, returning straight RGBA in `0..=1`.
/// Interpolation is premultiplied: stored RGB under
/// alpha 0 is invisible and must not bleed into a
/// semi-transparent result (proof round 6).
fn sample_bilinear(canvas: &Canvas, x: f32, y: f32) -> [f32; 4] {
    let (w, h) = (canvas.width as f32, canvas.height as f32);
    let x = x.clamp(0.0, (w - 1.0).max(0.0));
    let y = y.clamp(0.0, (h - 1.0).max(0.0));
    let x0 = x.floor() as usize;
    let y0 = y.floor() as usize;
    let x1 = (x0 + 1).min(canvas.width as usize - 1);
    let y1 = (y0 + 1).min(canvas.height as usize - 1);
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;
    let px = |xx: usize, yy: usize| -> [f32; 4] {
        let p = canvas.pixels[yy * canvas.width as usize + xx];
        let alpha = ((p >> 24) & 0xFF) as f32 / 255.0;
        [
            ((p >> 16) & 0xFF) as f32 / 255.0 * alpha,
            ((p >> 8) & 0xFF) as f32 / 255.0 * alpha,
            (p & 0xFF) as f32 / 255.0 * alpha,
            alpha,
        ]
    };
    let (a, b, c, d) = (px(x0, y0), px(x1, y0), px(x0, y1), px(x1, y1));
    let mut out = [0f32; 4];
    for i in 0..4 {
        out[i] = a[i] * (1.0 - fx) * (1.0 - fy)
            + b[i] * fx * (1.0 - fy)
            + c[i] * (1.0 - fx) * fy
            + d[i] * fx * fy;
    }
    if out[3] > 0.0 {
        let alpha = out[3];
        for channel in &mut out[..3] {
            *channel = (*channel / alpha).clamp(0.0, 1.0);
        }
    } else {
        out = [0.0; 4];
    }
    out
}

fn pack_rgba(c: [f32; 4]) -> u32 {
    let a = if c[3].is_finite() {
        (c[3].clamp(0.0, 1.0) * 255.0).round() as u32
    } else {
        0
    };
    (a << 24) | (argb(c[0], c[1], c[2]) & 0x00FF_FFFF)
}

/// Solve `A x = b` (dense, partial pivoting) for several
/// right-hand sides at once. `None` if singular.
fn solve_linear(a: &mut [Vec<f64>], b: &mut [Vec<f64>]) -> Option<()> {
    let n = a.len();
    if n == 0 || b.len() != n {
        return None;
    }
    for col in 0..n {
        let pivot = (col..n).max_by(|&r1, &r2| {
            a[r1][col]
                .abs()
                .partial_cmp(&a[r2][col].abs())
                .unwrap_or(std::cmp::Ordering::Equal)
        })?;
        if a[pivot][col].abs() < 1e-12 {
            return None;
        }
        a.swap(col, pivot);
        b.swap(col, pivot);
        let diag = a[col][col];
        for row in 0..n {
            if row == col {
                continue;
            }
            let factor = a[row][col] / diag;
            if factor == 0.0 {
                continue;
            }
            for k in col..n {
                a[row][k] -= factor * a[col][k];
            }
            for k in 0..b[row].len() {
                let v = factor * b[col][k];
                b[row][k] -= v;
            }
        }
    }
    for i in 0..n {
        let diag = a[i][i];
        for v in b[i].iter_mut() {
            *v /= diag;
        }
    }
    Some(())
}

// ---------------------------------------------------------------------
// Thin-plate splines
// ---------------------------------------------------------------------

/// A fitted thin-plate spline warp: radial basis
/// `U(r) = r^2 ln r` over the source control points plus an
/// affine term. Construct with [`TpsWarp::fit`].
#[derive(Clone, Debug, PartialEq)]
pub struct TpsWarp {
    src: Vec<(f32, f32)>,
    weights: Vec<(f64, f64)>,
    affine: [[f64; 3]; 2],
    bending_energy: f64,
}

fn tps_kernel(r2: f64) -> f64 {
    if r2 <= 1e-18 {
        0.0
    } else {
        0.5 * r2 * r2.ln() // r^2 ln r
    }
}

impl TpsWarp {
    /// Fit a TPS mapping `src` control points to `dst`.
    /// Needs at least 3 non-collinear points, at most
    /// [`MAX_CONTROL_POINTS`]; `lambda` in `[0, 1e6]` is the
    /// smoothing regularisation (0 = exact interpolation).
    /// Duplicate source points are refused (they make the
    /// system singular in a way lambda would mask).
    pub fn fit(src: &[(f32, f32)], dst: &[(f32, f32)], lambda: f32) -> Option<Self> {
        if src.len() != dst.len()
            || src.len() < 3
            || !points_ok(src, MAX_CONTROL_POINTS)
            || !points_ok(dst, MAX_CONTROL_POINTS)
            || !lambda.is_finite()
            || !(0.0..=1e6).contains(&lambda)
        {
            return None;
        }
        let n = src.len();
        for i in 0..n {
            for j in i + 1..n {
                let dx = src[i].0 - src[j].0;
                let dy = src[i].1 - src[j].1;
                if dx * dx + dy * dy < 1e-12 {
                    return None;
                }
            }
        }
        // System [[K + lambda I, P], [P^T, 0]] [w; a] = [dst; 0]
        let m = n + 3;
        let mut a = vec![vec![0f64; m]; m];
        let mut b = vec![vec![0f64; 2]; m];
        for i in 0..n {
            for j in 0..n {
                let dx = src[i].0 as f64 - src[j].0 as f64;
                let dy = src[i].1 as f64 - src[j].1 as f64;
                a[i][j] = tps_kernel(dx * dx + dy * dy);
            }
            a[i][i] += lambda as f64;
            a[i][n] = 1.0;
            a[i][n + 1] = src[i].0 as f64;
            a[i][n + 2] = src[i].1 as f64;
            a[n][i] = 1.0;
            a[n + 1][i] = src[i].0 as f64;
            a[n + 2][i] = src[i].1 as f64;
            b[i][0] = dst[i].0 as f64;
            b[i][1] = dst[i].1 as f64;
        }
        // Bending energy needs K w before the solver destroys
        // the matrix; keep a copy of K.
        let k_copy: Vec<Vec<f64>> = a[..n].iter().map(|row| row[..n].to_vec()).collect();
        solve_linear(&mut a, &mut b)?;
        let weights: Vec<(f64, f64)> = b[..n].iter().map(|r| (r[0], r[1])).collect();
        let affine = [
            [b[n][0], b[n + 1][0], b[n + 2][0]],
            [b[n][1], b[n + 1][1], b[n + 2][1]],
        ];
        let mut energy = 0f64;
        for i in 0..n {
            for j in 0..n {
                energy +=
                    k_copy[i][j] * (weights[i].0 * weights[j].0 + weights[i].1 * weights[j].1);
            }
        }
        if !energy.is_finite()
            || weights
                .iter()
                .any(|(x, y)| !x.is_finite() || !y.is_finite())
        {
            return None;
        }
        Some(Self {
            src: src.to_vec(),
            weights,
            affine,
            bending_energy: energy,
        })
    }

    /// Map one point through the warp. Non-finite input maps
    /// to itself (documented, so a stray NaN cannot poison a
    /// whole warp pass).
    pub fn eval(&self, point: (f32, f32)) -> (f32, f32) {
        if !point.0.is_finite() || !point.1.is_finite() {
            return point;
        }
        let (x, y) = (point.0 as f64, point.1 as f64);
        let mut out = [
            self.affine[0][0] + self.affine[0][1] * x + self.affine[0][2] * y,
            self.affine[1][0] + self.affine[1][1] * x + self.affine[1][2] * y,
        ];
        for (i, &(sx, sy)) in self.src.iter().enumerate() {
            let dx = x - sx as f64;
            let dy = y - sy as f64;
            let u = tps_kernel(dx * dx + dy * dy);
            out[0] += self.weights[i].0 * u;
            out[1] += self.weights[i].1 * u;
        }
        (out[0] as f32, out[1] as f32)
    }

    /// Bending energy `w^T K w` (both coordinates): 0 for a
    /// purely affine warp, growing with non-affine bending.
    pub fn bending_energy(&self) -> f32 {
        self.bending_energy as f32
    }

    /// Number of control points.
    pub fn control_points(&self) -> usize {
        self.src.len()
    }

    /// Jacobian determinant at a point (central differences):
    /// negative means the warp folds there.
    pub fn jacobian_det(&self, point: (f32, f32), eps: f32) -> f32 {
        if !eps.is_finite() || eps <= 0.0 || eps > 1e4 {
            return f32::NAN;
        }
        let dx = self.eval((point.0 + eps, point.1));
        let dx0 = self.eval((point.0 - eps, point.1));
        let dy = self.eval((point.0, point.1 + eps));
        let dy0 = self.eval((point.0, point.1 - eps));
        let dxx = (dx.0 - dx0.0) / (2.0 * eps);
        let dxy = (dy.0 - dy0.0) / (2.0 * eps);
        let dyx = (dx.1 - dx0.1) / (2.0 * eps);
        let dyy = (dy.1 - dy0.1) / (2.0 * eps);
        dxx * dyy - dxy * dyx
    }

    /// Fraction of a `grid x grid` sampling of `bounds`
    /// (min_x, min_y, max_x, max_y) where the warp folds
    /// (Jacobian determinant <= 0). `grid` in `2..=256`.
    pub fn fold_fraction(&self, bounds: (f32, f32, f32, f32), grid: u32) -> Option<f32> {
        if !(2..=256).contains(&grid)
            || [bounds.0, bounds.1, bounds.2, bounds.3]
                .iter()
                .any(|v| !v.is_finite())
            || bounds.2 <= bounds.0
            || bounds.3 <= bounds.1
        {
            return None;
        }
        // eps past jacobian_det's cap makes every determinant
        // NaN, which counted as unfolded (perfect 0.0 without
        // evaluating anything): refuse oversized bounds.
        let eps = (bounds.2 - bounds.0).min(bounds.3 - bounds.1) / grid as f32;
        if !eps.is_finite() || eps <= 0.0 || eps > 1e4 {
            return None;
        }
        let mut folded = 0usize;
        for gy in 0..grid {
            for gx in 0..grid {
                let x = bounds.0 + (bounds.2 - bounds.0) * gx as f32 / (grid - 1) as f32;
                let y = bounds.1 + (bounds.3 - bounds.1) * gy as f32 / (grid - 1) as f32;
                let det = self.jacobian_det((x, y), eps);
                if !det.is_finite() {
                    return None;
                }
                if det <= 0.0 {
                    folded += 1;
                }
            }
        }
        Some(folded as f32 / (grid * grid) as f32)
    }
}

/// Warp a canvas by scattered control points via TPS.
/// Inverse mapping (fit dst -> src, sample the source) so
/// the output has no holes. Output size equals input size.
pub fn warp_canvas_tps(
    canvas: &Canvas,
    src: &[(f32, f32)],
    dst: &[(f32, f32)],
    lambda: f32,
) -> Option<Canvas> {
    if !canvas_ok(canvas) {
        return None;
    }
    let work = (canvas.width as usize)
        .checked_mul(canvas.height as usize)?
        .checked_mul(src.len().max(1))?;
    if work > MAX_LEAP22_GEO_WORK {
        return None;
    }
    let inverse = TpsWarp::fit(dst, src, lambda)?;
    let mut out = Canvas::new(canvas.width, canvas.height, 0);
    for y in 0..canvas.height {
        for x in 0..canvas.width {
            let (sx, sy) = inverse.eval((x as f32, y as f32));
            out.pixels[(y * canvas.width + x) as usize] =
                pack_rgba(sample_bilinear(canvas, sx, sy));
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------
// Moving least squares deformation
// ---------------------------------------------------------------------

/// MLS deformation flavour (Schaefer et al. 2006).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsKind {
    /// Full affine locally: can shear/scale freely.
    Affine,
    /// Similarity locally: rotation + uniform scale.
    Similarity,
    /// Rigid locally: rotation only, best shape preservation.
    Rigid,
}

/// Deform one point by moving least squares over control
/// point pairs. `alpha` in `(0, 4]` is the weight falloff
/// exponent (`w = 1/|p - p_i|^(2 alpha)`; 1 is classic).
/// A point coinciding with a control point maps exactly to
/// its target. Needs >= 2 pairs (>= 3 for affine to be
/// well-posed everywhere; with 2, affine falls back through
/// the regularised solve and may still return a value).
pub fn mls_deform_point(
    src: &[(f32, f32)],
    dst: &[(f32, f32)],
    point: (f32, f32),
    kind: MlsKind,
    alpha: f32,
) -> Option<(f32, f32)> {
    if src.len() != dst.len()
        || src.len() < 2
        || !points_ok(src, MAX_CONTROL_POINTS)
        || !points_ok(dst, MAX_CONTROL_POINTS)
        || !point.0.is_finite()
        || !point.1.is_finite()
        || !alpha.is_finite()
        || alpha <= 0.0
        || alpha > 4.0
    {
        return None;
    }
    let n = src.len();
    let mut weights = vec![0f64; n];
    for i in 0..n {
        let dx = point.0 as f64 - src[i].0 as f64;
        let dy = point.1 as f64 - src[i].1 as f64;
        let d2 = dx * dx + dy * dy;
        if d2 < 1e-12 {
            return Some(dst[i]);
        }
        weights[i] = 1.0 / d2.powf(alpha as f64);
    }
    let wsum: f64 = weights.iter().sum();
    if !wsum.is_finite() || wsum <= 0.0 {
        return None;
    }
    let mut p_star = [0f64; 2];
    let mut q_star = [0f64; 2];
    for i in 0..n {
        p_star[0] += weights[i] * src[i].0 as f64;
        p_star[1] += weights[i] * src[i].1 as f64;
        q_star[0] += weights[i] * dst[i].0 as f64;
        q_star[1] += weights[i] * dst[i].1 as f64;
    }
    p_star = [p_star[0] / wsum, p_star[1] / wsum];
    q_star = [q_star[0] / wsum, q_star[1] / wsum];
    let p_hat: Vec<[f64; 2]> = src
        .iter()
        .map(|s| [s.0 as f64 - p_star[0], s.1 as f64 - p_star[1]])
        .collect();
    let q_hat: Vec<[f64; 2]> = dst
        .iter()
        .map(|s| [s.0 as f64 - q_star[0], s.1 as f64 - q_star[1]])
        .collect();
    let v = [point.0 as f64 - p_star[0], point.1 as f64 - p_star[1]];
    let result = match kind {
        MlsKind::Affine => {
            // M = (sum w p_hat p_hat^T)^-1 (sum w p_hat q_hat^T);
            // f = v^T M + q_star. Solve the 2x2 system.
            let mut a = [[0f64; 2]; 2];
            let mut b = [[0f64; 2]; 2];
            for i in 0..n {
                for r in 0..2 {
                    for c in 0..2 {
                        a[r][c] += weights[i] * p_hat[i][r] * p_hat[i][c];
                        b[r][c] += weights[i] * p_hat[i][r] * q_hat[i][c];
                    }
                }
            }
            let det = a[0][0] * a[1][1] - a[0][1] * a[1][0];
            if det.abs() < 1e-18 {
                return None;
            }
            let a_inv = [
                [a[1][1] / det, -a[0][1] / det],
                [-a[1][0] / det, a[0][0] / det],
            ];
            let mut m = [[0f64; 2]; 2];
            for r in 0..2 {
                for c in 0..2 {
                    m[r][c] = a_inv[r][0] * b[0][c] + a_inv[r][1] * b[1][c];
                }
            }
            [
                v[0] * m[0][0] + v[1] * m[1][0] + q_star[0],
                v[0] * m[0][1] + v[1] * m[1][1] + q_star[1],
            ]
        }
        MlsKind::Similarity | MlsKind::Rigid => {
            // f = sum_i q_hat_i * (w_i / mu) * (p_hat_i . v,
            // p_hat_i_perp . v) style closed form via the
            // 2x2 similarity matrix [[a, b], [-b, a]]-transpose
            // accumulation (Schaefer eq. for similarity MLS).
            let mut mu = 0f64;
            for i in 0..n {
                mu += weights[i] * (p_hat[i][0] * p_hat[i][0] + p_hat[i][1] * p_hat[i][1]);
            }
            if mu.abs() < 1e-18 {
                return None;
            }
            // A_i rows: [p_hat, p_hat_perp] with perp (y, -x)
            // for the (x, y) -> similarity form; accumulate
            // M = sum w_i A_i^T q_hat_i as a 2-vector pair.
            let mut acc = [0f64; 2];
            for i in 0..n {
                let (px, py) = (p_hat[i][0], p_hat[i][1]);
                // Contribution of control i to the linear map
                // applied to v, before dividing by mu:
                //   [ px  py ]        [ qx ]
                //   [ py -px ]  ...   [ qy ]  dotted with v
                let dot = px * v[0] + py * v[1];
                let cross = py * v[0] - px * v[1];
                acc[0] += weights[i] * (q_hat[i][0] * dot + q_hat[i][1] * cross);
                acc[1] += weights[i] * (q_hat[i][1] * dot - q_hat[i][0] * cross);
            }
            let mut local = [acc[0] / mu, acc[1] / mu];
            if kind == MlsKind::Rigid {
                // Rescale so |local| = |v|: rotation only.
                let lv = (v[0] * v[0] + v[1] * v[1]).sqrt();
                let ll = (local[0] * local[0] + local[1] * local[1]).sqrt();
                if ll > 1e-18 && lv > 1e-18 {
                    local = [local[0] * lv / ll, local[1] * lv / ll];
                }
            }
            [local[0] + q_star[0], local[1] + q_star[1]]
        }
    };
    // Finiteness is checked after the f32 cast too
    // (proof round 12): a finite f64 result past f32::MAX
    // saturated to inf inside a Some.
    let out = (result[0] as f32, result[1] as f32);
    if !out.0.is_finite() || !out.1.is_finite() {
        return None;
    }
    Some(out)
}

/// Warp a canvas by MLS control points (inverse mapping:
/// control pairs are swapped for sampling, as with TPS).
pub fn warp_canvas_mls(
    canvas: &Canvas,
    src: &[(f32, f32)],
    dst: &[(f32, f32)],
    kind: MlsKind,
    alpha: f32,
) -> Option<Canvas> {
    if !canvas_ok(canvas) || src.len() != dst.len() {
        return None;
    }
    let work = (canvas.width as usize)
        .checked_mul(canvas.height as usize)?
        .checked_mul(src.len().max(1))?;
    if work > MAX_LEAP22_GEO_WORK {
        return None;
    }
    // Validate once up front so a bad spec refuses cleanly
    // instead of producing a half-warped canvas.
    mls_deform_point(dst, src, (0.0, 0.0), kind, alpha)?;
    let mut out = Canvas::new(canvas.width, canvas.height, 0);
    for y in 0..canvas.height {
        for x in 0..canvas.width {
            // Per-pixel failure (e.g. collinear inverse
            // control points making affine MLS singular)
            // refuses the warp instead of silently falling
            // back to identity pixels inside a Some.
            let (sx, sy) = mls_deform_point(dst, src, (x as f32, y as f32), kind, alpha)?;
            out.pixels[(y * canvas.width + x) as usize] =
                pack_rgba(sample_bilinear(canvas, sx, sy));
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------
// Alpha shapes, rotating calipers, minimum enclosing circle
// ---------------------------------------------------------------------

/// Convex hull (Andrew monotone chain), counter-clockwise,
/// no repeated closing point, collinear edge points dropped.
/// Fewer than 3 distinct points returns what there is (0, 1
/// or the 2 endpoints). Over-cap input or non-finite points
/// refuse (empty vec): the hull of a truncated prefix is
/// not the hull of the input (proof16).
pub fn convex_hull22(points: &[(f32, f32)]) -> Vec<(f32, f32)> {
    if points.len() > MAX_SHAPE_POINTS
        || points.iter().any(|(x, y)| !x.is_finite() || !y.is_finite())
    {
        return Vec::new();
    }
    let mut pts: Vec<(f32, f32)> = points.to_vec();
    pts.sort_unstable_by(|a, b| {
        a.0.partial_cmp(&b.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
    });
    pts.dedup();
    if pts.len() <= 1 {
        return pts;
    }
    // f64 cross: f32 products overflow to inf/NaN at
    // large coordinates and the hull came back wrong
    // (proof round 15).
    let cross = |o: (f32, f32), a: (f32, f32), b: (f32, f32)| -> f64 {
        (a.0 as f64 - o.0 as f64) * (b.1 as f64 - o.1 as f64)
            - (a.1 as f64 - o.1 as f64) * (b.0 as f64 - o.0 as f64)
    };
    let mut lower: Vec<(f32, f32)> = Vec::new();
    for &p in &pts {
        while lower.len() >= 2 && cross(lower[lower.len() - 2], lower[lower.len() - 1], p) <= 0.0 {
            lower.pop();
        }
        lower.push(p);
    }
    let mut upper: Vec<(f32, f32)> = Vec::new();
    for &p in pts.iter().rev() {
        while upper.len() >= 2 && cross(upper[upper.len() - 2], upper[upper.len() - 1], p) <= 0.0 {
            upper.pop();
        }
        upper.push(p);
    }
    lower.pop();
    upper.pop();
    lower.extend(upper);
    lower
}

/// Signed polygon area (positive = counter-clockwise).
pub fn polygon_area22(polygon: &[(f32, f32)]) -> f32 {
    if polygon.len() < 3
        || polygon
            .iter()
            .any(|(x, y)| !x.is_finite() || !y.is_finite())
    {
        return 0.0;
    }
    let mut sum = 0f64;
    for i in 0..polygon.len() {
        let (x1, y1) = polygon[i];
        let (x2, y2) = polygon[(i + 1) % polygon.len()];
        sum += x1 as f64 * y2 as f64 - x2 as f64 * y1 as f64;
    }
    // An area beyond f32 range is refused (0, the
    // invalid-input convention), not reported as inf.
    let area = sum / 2.0;
    if area.is_finite() && area.abs() <= f32::MAX as f64 {
        area as f32
    } else {
        0.0
    }
}

/// An alpha shape: kept Delaunay triangles plus the boundary
/// structure derived from them.
#[derive(Clone, Debug, PartialEq)]
pub struct AlphaShape {
    /// De-duplicated input points the indices refer to
    /// (as sanitised by `triangulate::delaunay`).
    pub points: Vec<(f32, f32)>,
    /// Kept triangles as point-index triples.
    pub triangles: Vec<[usize; 3]>,
    /// Boundary edges (in exactly one kept triangle),
    /// as point-index pairs.
    pub boundary_edges: Vec<[usize; 2]>,
    /// Total area of kept triangles.
    pub area: f32,
    /// Boundary loops chained from boundary edges; a loop
    /// that could not be closed (degenerate input) is still
    /// returned as an open chain.
    pub loops: Vec<Vec<usize>>,
}

/// Alpha shape of a point set: keep Delaunay triangles
/// whose circumradius is at most `max_circumradius`
/// (Edelsbrunner's alpha = 1 / max_circumradius; the radius
/// form is friendlier in pixel units). As the radius grows
/// the shape tends to the convex hull; as it shrinks it
/// fragments into clusters and holes appear. `None` for
/// fewer than 3 usable points, a non-positive/non-finite
/// radius, or input over the Delaunay cap
/// (`triangulate::MAX_TRIANGULATION_POINTS`, 4096): the
/// Bowyer-Watson work is points x triangles, charged by
/// that cap, not by [`MAX_SHAPE_POINTS`] (proof16).
pub fn alpha_shape(points: &[(f32, f32)], max_circumradius: f32) -> Option<AlphaShape> {
    if points.len() > crate::triangulate::MAX_TRIANGULATION_POINTS
        || !max_circumradius.is_finite()
        || max_circumradius <= 0.0
        || !points_ok(points, MAX_SHAPE_POINTS)
    {
        return None;
    }
    let tri = delaunay(points)?;
    if tri.points.len() < 3 || tri.triangles.is_empty() {
        return None;
    }
    let pts = &tri.points;
    let mut kept: Vec<[usize; 3]> = Vec::new();
    let mut area = 0f64;
    for t in &tri.triangles {
        let (a, b, c) = (pts[t.a], pts[t.b], pts[t.c]);
        let side = |p: (f32, f32), q: (f32, f32)| -> f64 {
            let dx = p.0 as f64 - q.0 as f64;
            let dy = p.1 as f64 - q.1 as f64;
            (dx * dx + dy * dy).sqrt()
        };
        let (la, lb, lc) = (side(b, c), side(a, c), side(a, b));
        let twice_area = ((b.0 as f64 - a.0 as f64) * (c.1 as f64 - a.1 as f64)
            - (b.1 as f64 - a.1 as f64) * (c.0 as f64 - a.0 as f64))
            .abs();
        if twice_area < 1e-18 {
            continue;
        }
        // Circumradius R = abc / (4 * area).
        let r = la * lb * lc / (2.0 * twice_area);
        if r <= max_circumradius as f64 {
            kept.push([t.a, t.b, t.c]);
            area += twice_area / 2.0;
        }
    }
    // Boundary edges: undirected edges used exactly once.
    let mut edge_count: std::collections::HashMap<(usize, usize), usize> =
        std::collections::HashMap::new();
    for t in &kept {
        for e in [[t[0], t[1]], [t[1], t[2]], [t[2], t[0]]] {
            let key = if e[0] < e[1] {
                (e[0], e[1])
            } else {
                (e[1], e[0])
            };
            *edge_count.entry(key).or_insert(0) += 1;
        }
    }
    let mut boundary_edges: Vec<[usize; 2]> = edge_count
        .iter()
        .filter(|(_, &n)| n == 1)
        .map(|(&(a, b), _)| [a, b])
        .collect();
    boundary_edges.sort_unstable();
    // Chain boundary edges into loops.
    let mut adjacency: std::collections::HashMap<usize, Vec<usize>> =
        std::collections::HashMap::new();
    for &[a, b] in &boundary_edges {
        adjacency.entry(a).or_default().push(b);
        adjacency.entry(b).or_default().push(a);
    }
    let mut used: std::collections::HashSet<(usize, usize)> = std::collections::HashSet::new();
    let mut loops: Vec<Vec<usize>> = Vec::new();
    for &[a, b] in &boundary_edges {
        if used.contains(&(a, b)) {
            continue;
        }
        let mut chain = vec![a, b];
        used.insert((a, b));
        used.insert((b, a));
        loop {
            let last = *chain.last().unwrap();
            if last == chain[0] && chain.len() > 2 {
                chain.pop();
                break;
            }
            let next = adjacency
                .get(&last)
                .and_then(|ns| ns.iter().copied().find(|&n| !used.contains(&(last, n))));
            match next {
                Some(n) => {
                    used.insert((last, n));
                    used.insert((n, last));
                    chain.push(n);
                    if chain.len() > boundary_edges.len() + 2 {
                        break;
                    }
                }
                None => break,
            }
        }
        if chain.len() >= 2 {
            loops.push(chain);
        }
    }
    Some(AlphaShape {
        points: tri.points,
        triangles: kept,
        boundary_edges,
        area: area as f32,
        loops,
    })
}

/// Extremal measurements of a point set from its convex
/// hull (rotating calipers).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CalipersReport {
    /// Hull vertex count.
    pub hull_points: usize,
    /// Hull area.
    pub hull_area: f32,
    /// Hull perimeter.
    pub hull_perimeter: f32,
    /// Diameter: largest distance between any two points,
    /// with the achieving pair.
    pub diameter: f32,
    /// Pair achieving the diameter.
    pub diameter_pair: [(f32, f32); 2],
    /// Width: smallest distance between parallel supporting
    /// lines (minimum caliper width).
    pub width: f32,
    /// Minimum-area enclosing rectangle area.
    pub min_rect_area: f32,
    /// Its side lengths (width, height).
    pub min_rect_sides: (f32, f32),
    /// Its rotation angle in degrees.
    pub min_rect_angle_deg: f32,
    /// Minimum-perimeter enclosing rectangle perimeter.
    pub min_perimeter_rect: f32,
}

/// Rotating-calipers report for a point set. `None` for
/// fewer than 3 distinct finite points or input over
/// [`MAX_SHAPE_POINTS`]. The O(h^2) antipodal scan is exact
/// and h is hull size; hulls over 8192 vertices are refused
/// rather than allowed to run quadratically without bound.
pub fn calipers_report(points: &[(f32, f32)]) -> Option<CalipersReport> {
    if points.len() > MAX_SHAPE_POINTS || !points_ok(points, MAX_SHAPE_POINTS) {
        return None;
    }
    let hull = convex_hull22(points);
    if hull.len() < 3 || hull.len() > 8192 {
        return None;
    }
    let h = hull.len();
    let mut perimeter = 0f32;
    for i in 0..h {
        let a = hull[i];
        let b = hull[(i + 1) % h];
        perimeter += ((b.0 - a.0).powi(2) + (b.1 - a.1).powi(2)).sqrt();
    }
    // Diameter by antipodal scan (exact O(h^2) over hull
    // vertices, bounded above).
    let mut diameter = 0f32;
    let mut diameter_pair = [hull[0], hull[1]];
    for i in 0..h {
        for j in i + 1..h {
            let d = ((hull[i].0 - hull[j].0).powi(2) + (hull[i].1 - hull[j].1).powi(2)).sqrt();
            if d > diameter {
                diameter = d;
                diameter_pair = [hull[i], hull[j]];
            }
        }
    }
    // For each hull edge direction, the enclosing rectangle
    // aligned to that edge: the minimum-area (and width, and
    // minimum-perimeter) rectangle always has one side flush
    // with a hull edge, so scanning edge frames is exact.
    let mut width = f32::INFINITY;
    let mut min_rect_area = f32::INFINITY;
    let mut min_rect_sides = (0f32, 0f32);
    let mut min_rect_angle = 0f32;
    let mut min_perimeter = f32::INFINITY;
    for i in 0..h {
        let a = hull[i];
        let b = hull[(i + 1) % h];
        let edge = (b.0 - a.0, b.1 - a.1);
        let len = (edge.0 * edge.0 + edge.1 * edge.1).sqrt();
        if len < 1e-12 {
            continue;
        }
        let u = (edge.0 / len, edge.1 / len);
        let v = (-u.1, u.0);
        let (mut umin, mut umax, mut vmin, mut vmax) = (
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::INFINITY,
            f32::NEG_INFINITY,
        );
        for &p in &hull {
            let pu = p.0 * u.0 + p.1 * u.1;
            let pv = p.0 * v.0 + p.1 * v.1;
            umin = umin.min(pu);
            umax = umax.max(pu);
            vmin = vmin.min(pv);
            vmax = vmax.max(pv);
        }
        let (su, sv) = (umax - umin, vmax - vmin);
        width = width.min(sv);
        let area = su * sv;
        if area < min_rect_area {
            min_rect_area = area;
            min_rect_sides = (su, sv);
            min_rect_angle = u.1.atan2(u.0).to_degrees();
        }
        min_perimeter = min_perimeter.min(2.0 * (su + sv));
    }
    Some(CalipersReport {
        hull_points: h,
        hull_area: polygon_area22(&hull).abs(),
        hull_perimeter: perimeter,
        diameter,
        diameter_pair,
        width,
        min_rect_area,
        min_rect_sides,
        min_rect_angle_deg: min_rect_angle,
        min_perimeter_rect: min_perimeter,
    })
}

/// A circle (centre + radius).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Circle22 {
    /// Centre.
    pub center: (f32, f32),
    /// Radius.
    pub radius: f32,
}

fn circle_from2(a: (f32, f32), b: (f32, f32)) -> Circle22 {
    // f64 midpoint/radius: at a 1e6 offset f32 spacing is
    // 0.0625 and squared terms cancel catastrophically
    // (proof round 8).
    let (ax, ay) = (a.0 as f64, a.1 as f64);
    let (bx, by) = (b.0 as f64, b.1 as f64);
    Circle22 {
        center: (((ax + bx) / 2.0) as f32, ((ay + by) / 2.0) as f32),
        radius: (((ax - bx) / 2.0).powi(2) + ((ay - by) / 2.0).powi(2)).sqrt() as f32,
    }
}

fn circle_from3(a: (f32, f32), b: (f32, f32), c: (f32, f32)) -> Circle22 {
    // Circumcircle in f64 relative to `a` as local origin
    // (proof round 8): the f32 a^2+b^2 form cancelled to
    // garbage at large offsets -- a unit triangle at
    // (1e6, 1e6) returned radius 0 / a circle 1e5x too
    // large. For obtuse triangles the MEC of the three
    // is the diameter circle of the longest side, so
    // take the smaller containing candidate.
    let (ax, ay) = (a.0 as f64, a.1 as f64);
    let (bx, by) = (b.0 as f64 - ax, b.1 as f64 - ay);
    let (cx, cy) = (c.0 as f64 - ax, c.1 as f64 - ay);
    let d = 2.0 * (bx * cy - by * cx);
    let mut best: Option<Circle22> = None;
    let mut consider = |mut circ: Circle22| {
        // The f32 centre rounds by up to half a spacing
        // (0.03 at 1e6), so a radius computed from the
        // exact centre may not contain the points from
        // the stored centre; enlarge to cover them.
        let needed = [a, b, c]
            .iter()
            .map(|p| {
                let dx = p.0 as f64 - circ.center.0 as f64;
                let dy = p.1 as f64 - circ.center.1 as f64;
                (dx * dx + dy * dy).sqrt()
            })
            .fold(0.0f64, f64::max);
        circ.radius = circ.radius.max(needed as f32);
        if best.is_none_or(|cur| circ.radius < cur.radius) {
            best = Some(circ);
        }
    };
    if d.abs() > 1e-12 {
        let b2 = bx * bx + by * by;
        let c2 = cx * cx + cy * cy;
        let ux = (cy * b2 - by * c2) / d;
        let uy = (bx * c2 - cx * b2) / d;
        let center = ((ax + ux) as f32, (ay + uy) as f32);
        let radius = (ux * ux + uy * uy).sqrt() as f32;
        consider(Circle22 { center, radius });
    }
    consider(circle_from2(a, b));
    consider(circle_from2(b, c));
    consider(circle_from2(a, c));
    best.unwrap_or(Circle22 {
        center: a,
        radius: 0.0,
    })
}

fn inside(circ: &Circle22, p: (f32, f32)) -> bool {
    let dx = p.0 as f64 - circ.center.0 as f64;
    let dy = p.1 as f64 - circ.center.1 as f64;
    (dx * dx + dy * dy).sqrt() <= circ.radius as f64 + 1e-5
}

/// Minimum enclosing circle of a point set (Welzl's
/// incremental algorithm; deterministic seeded shuffle keeps
/// the expected-linear behaviour without randomness in the
/// result). `None` for an empty set, non-finite points, or
/// input over [`MAX_SHAPE_POINTS`]. A single point gives a
/// zero-radius circle.
pub fn min_enclosing_circle(points: &[(f32, f32)]) -> Option<Circle22> {
    if points.is_empty() || !points_ok(points, MAX_SHAPE_POINTS) {
        return None;
    }
    let mut pts: Vec<(f32, f32)> = points.to_vec();
    // Deterministic Fisher-Yates (splitmix64).
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let mut next = move || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    for i in (1..pts.len()).rev() {
        let j = (next() % (i as u64 + 1)) as usize;
        pts.swap(i, j);
    }
    let mut circ = Circle22 {
        center: pts[0],
        radius: 0.0,
    };
    for i in 0..pts.len() {
        if inside(&circ, pts[i]) {
            continue;
        }
        circ = Circle22 {
            center: pts[i],
            radius: 0.0,
        };
        for j in 0..i {
            if inside(&circ, pts[j]) {
                continue;
            }
            circ = circle_from2(pts[i], pts[j]);
            for k in 0..j {
                if inside(&circ, pts[k]) {
                    continue;
                }
                circ = circle_from3(pts[i], pts[j], pts[k]);
            }
        }
    }
    Some(circ)
}

// ---------------------------------------------------------------------
// Volumetric ray casting
// ---------------------------------------------------------------------

/// A scalar volume: `data` is x-fastest, then y, then z.
/// Values are finite; the useful range is whatever the
/// transfer function / isovalue says it is (typically
/// `0..=1`).
#[derive(Clone, Debug, PartialEq)]
pub struct ScalarVolume {
    /// Dimensions [x, y, z], each `1..=MAX_VOLUME_DIM`.
    pub dims: [u32; 3],
    /// Voxel values, length = x*y*z.
    pub data: Vec<f32>,
}

impl ScalarVolume {
    /// Validated constructor.
    pub fn new(dims: [u32; 3], data: Vec<f32>) -> Option<Self> {
        let vol = Self { dims, data };
        if vol.validate() {
            Some(vol)
        } else {
            None
        }
    }
    fn validate(&self) -> bool {
        if self.dims.iter().any(|&d| d == 0 || d > MAX_VOLUME_DIM) {
            return false;
        }
        let expected = (self.dims[0] as usize)
            .checked_mul(self.dims[1] as usize)
            .and_then(|v| v.checked_mul(self.dims[2] as usize));
        matches!(expected, Some(n) if n == self.data.len() && n <= MAX_VOLUME_VOXELS22)
            && self.data.iter().all(|v| v.is_finite())
    }
    fn at(&self, x: usize, y: usize, z: usize) -> f32 {
        self.data[(z * self.dims[1] as usize + y) * self.dims[0] as usize + x]
    }
    /// Trilinear sample at fractional voxel coordinates,
    /// edge-clamped. `None` for a forged volume or
    /// non-finite coordinates.
    pub fn sample(&self, x: f32, y: f32, z: f32) -> Option<f32> {
        if !self.validate() || ![x, y, z].iter().all(|v| v.is_finite()) {
            return None;
        }
        Some(self.sample_unchecked(x, y, z))
    }
    fn sample_unchecked(&self, x: f32, y: f32, z: f32) -> f32 {
        let clamp_axis = |v: f32, dim: u32| v.clamp(0.0, (dim - 1) as f32);
        let x = clamp_axis(x, self.dims[0]);
        let y = clamp_axis(y, self.dims[1]);
        let z = clamp_axis(z, self.dims[2]);
        let x0 = x.floor() as usize;
        let y0 = y.floor() as usize;
        let z0 = z.floor() as usize;
        let x1 = (x0 + 1).min(self.dims[0] as usize - 1);
        let y1 = (y0 + 1).min(self.dims[1] as usize - 1);
        let z1 = (z0 + 1).min(self.dims[2] as usize - 1);
        let (fx, fy, fz) = (x - x0 as f32, y - y0 as f32, z - z0 as f32);
        let lerp = |a: f32, b: f32, t: f32| a + (b - a) * t;
        let c00 = lerp(self.at(x0, y0, z0), self.at(x1, y0, z0), fx);
        let c10 = lerp(self.at(x0, y1, z0), self.at(x1, y1, z0), fx);
        let c01 = lerp(self.at(x0, y0, z1), self.at(x1, y0, z1), fx);
        let c11 = lerp(self.at(x0, y1, z1), self.at(x1, y1, z1), fx);
        lerp(lerp(c00, c10, fy), lerp(c01, c11, fy), fz)
    }
    /// Gradient (central differences, per voxel) at
    /// fractional coordinates.
    pub fn gradient(&self, x: f32, y: f32, z: f32) -> Option<[f32; 3]> {
        if !self.validate() || ![x, y, z].iter().all(|v| v.is_finite()) {
            return None;
        }
        Some(self.gradient_unchecked(x, y, z))
    }
    /// Gradient without re-validating the whole volume.
    /// Callers that already validated once (ray casting,
    /// gradient-magnitude volume) must use this: validating
    /// per sample made those O(voxels^2) (proof round 6).
    fn gradient_unchecked(&self, x: f32, y: f32, z: f32) -> [f32; 3] {
        let e = 0.5f32;
        [
            (self.sample_unchecked(x + e, y, z) - self.sample_unchecked(x - e, y, z)) / (2.0 * e),
            (self.sample_unchecked(x, y + e, z) - self.sample_unchecked(x, y - e, z)) / (2.0 * e),
            (self.sample_unchecked(x, y, z + e) - self.sample_unchecked(x, y, z - e)) / (2.0 * e),
        ]
    }
    /// (min, max, mean) of voxel values.
    pub fn stats(&self) -> Option<(f32, f32, f32)> {
        if !self.validate() {
            return None;
        }
        let mut min = f32::INFINITY;
        let mut max = f32::NEG_INFINITY;
        let mut sum = 0f64;
        for &v in &self.data {
            min = min.min(v);
            max = max.max(v);
            sum += v as f64;
        }
        Some((min, max, (sum / self.data.len() as f64) as f32))
    }
    /// Fraction of voxels at or above `threshold`.
    pub fn fraction_above(&self, threshold: f32) -> Option<f32> {
        if !self.validate() || !threshold.is_finite() {
            return None;
        }
        let n = self.data.iter().filter(|&&v| v >= threshold).count();
        Some(n as f32 / self.data.len() as f32)
    }
    /// Histogram with `bins` buckets over [min, max]
    /// (2..=1024 bins). Counts sum to the voxel count.
    pub fn histogram(&self, bins: usize) -> Option<Vec<u32>> {
        if !(2..=1024).contains(&bins) {
            return None;
        }
        let (min, max, _) = self.stats()?;
        let mut out = vec![0u32; bins];
        // f64 span: +/-f32::MAX endpoints overflowed the
        // f32 span to inf and collapsed every bin (proof 13).
        let span = (max as f64 - min as f64).max(1e-12);
        for &v in &self.data {
            let idx = (((v as f64 - min as f64) / span) * bins as f64) as usize;
            out[idx.min(bins - 1)] += 1;
        }
        Some(out)
    }
}

/// Synthetic phantom volume: a few Gaussian blobs plus a
/// shell sphere, values in `0..=1` — test/demo material with
/// known structure. `dims` each `4..=128`.
pub fn phantom_volume(dims: [u32; 3]) -> Option<ScalarVolume> {
    if dims.iter().any(|&d| !(4..=128).contains(&d)) {
        return None;
    }
    let [dx, dy, dz] = dims;
    let mut data = Vec::with_capacity((dx * dy * dz) as usize);
    let centre = [
        (dx - 1) as f32 / 2.0,
        (dy - 1) as f32 / 2.0,
        (dz - 1) as f32 / 2.0,
    ];
    let scale = dx.min(dy).min(dz) as f32;
    for z in 0..dz {
        for y in 0..dy {
            for x in 0..dx {
                let p = [
                    (x as f32 - centre[0]) / scale,
                    (y as f32 - centre[1]) / scale,
                    (z as f32 - centre[2]) / scale,
                ];
                let r = (p[0] * p[0] + p[1] * p[1] + p[2] * p[2]).sqrt();
                let shell = (-((r - 0.36) / 0.045).powi(2)).exp() * 0.85;
                let core = (-(r / 0.16).powi(2)).exp();
                let blob = {
                    let q = [p[0] - 0.22, p[1] + 0.18, p[2] - 0.10];
                    (-((q[0] * q[0] + q[1] * q[1] + q[2] * q[2]) / 0.02)).exp() * 0.7
                };
                data.push((shell + core + blob).clamp(0.0, 1.0));
            }
        }
    }
    ScalarVolume::new(dims, data)
}

/// One transfer-function stop: scalar value -> RGBA.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TransferStop {
    /// Scalar value this stop applies at.
    pub value: f32,
    /// Colour/opacity, each in `0..=1` (non-premultiplied).
    pub rgba: [f32; 4],
}

/// Piecewise-linear transfer function over sorted stops.
#[derive(Clone, Debug, PartialEq)]
pub struct TransferFunction {
    stops: Vec<TransferStop>,
}

impl TransferFunction {
    /// Validated constructor: 1..=MAX_TRANSFER_STOPS stops,
    /// finite values, channels in `0..=1`. Stops are sorted
    /// by value; duplicate values keep the last.
    pub fn new(mut stops: Vec<TransferStop>) -> Option<Self> {
        if stops.is_empty() || stops.len() > MAX_TRANSFER_STOPS {
            return None;
        }
        if stops.iter().any(|s| {
            !s.value.is_finite()
                || s.rgba
                    .iter()
                    .any(|v| !v.is_finite() || !(0.0..=1.0).contains(v))
        }) {
            return None;
        }
        stops.sort_unstable_by(|a, b| {
            a.value
                .partial_cmp(&b.value)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        stops.dedup_by(|a, b| {
            if a.value == b.value {
                b.rgba = a.rgba;
                true
            } else {
                false
            }
        });
        Some(Self { stops })
    }
    /// A smoke/fire-style default: transparent low values,
    /// grey mid, warm bright core.
    pub fn smoke() -> Self {
        Self::new(vec![
            TransferStop {
                value: 0.0,
                rgba: [0.0, 0.0, 0.0, 0.0],
            },
            TransferStop {
                value: 0.25,
                rgba: [0.35, 0.38, 0.45, 0.10],
            },
            TransferStop {
                value: 0.55,
                rgba: [0.75, 0.72, 0.68, 0.35],
            },
            TransferStop {
                value: 0.85,
                rgba: [1.0, 0.75, 0.40, 0.75],
            },
            TransferStop {
                value: 1.0,
                rgba: [1.0, 0.95, 0.85, 0.95],
            },
        ])
        .expect("static stops are valid")
    }
    /// Map a scalar to RGBA (clamped to the end stops).
    pub fn map(&self, value: f32) -> [f32; 4] {
        if !value.is_finite() || self.stops.is_empty() {
            return [0.0; 4];
        }
        if value <= self.stops[0].value {
            return self.stops[0].rgba;
        }
        for w in self.stops.windows(2) {
            if value <= w[1].value {
                let span = (w[1].value as f64 - w[0].value as f64).max(1e-12);
                let t = ((value as f64 - w[0].value as f64) / span) as f32;
                let mut out = [0f32; 4];
                for i in 0..4 {
                    out[i] = w[0].rgba[i] + (w[1].rgba[i] - w[0].rgba[i]) * t;
                }
                return out;
            }
        }
        self.stops[self.stops.len() - 1].rgba
    }
    /// Stop count.
    pub fn stops(&self) -> usize {
        self.stops.len()
    }
}

/// How a volume render accumulates along each ray.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum VolumeMode {
    /// Front-to-back alpha compositing through the
    /// transfer function (emission-absorption model).
    Composite,
    /// Maximum-intensity projection, shaded through the
    /// transfer function at the maximum.
    Mip,
    /// First sample at/above the isovalue, shaded by
    /// gradient normal against a fixed light.
    Isosurface(f32),
}

/// Orthographic volume camera: yaw/pitch in degrees around
/// the volume centre, output size, marching step in voxels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VolumeCamera {
    /// Output width, 1..=1024.
    pub width: u32,
    /// Output height, 1..=1024.
    pub height: u32,
    /// Yaw around Y, degrees (finite).
    pub yaw_deg: f32,
    /// Pitch around X, degrees, clamped to [-89, 89].
    pub pitch_deg: f32,
    /// Ray-marching step in voxels, `[0.05, 8]`.
    pub step: f32,
}

impl Default for VolumeCamera {
    fn default() -> Self {
        Self {
            width: 160,
            height: 160,
            yaw_deg: 30.0,
            pitch_deg: 20.0,
            step: 0.5,
        }
    }
}

/// Render a volume orthographically over a background
/// colour. Rays march through the volume's bounding sphere;
/// compositing uses opacity correction for the step size
/// (`alpha' = 1 - (1-alpha)^step`) so changing the step
/// does not change brightness. Work is capped: output
/// pixels x steps must fit the budget.
pub fn raycast_volume(
    volume: &ScalarVolume,
    transfer: &TransferFunction,
    mode: VolumeMode,
    camera: VolumeCamera,
    background: u32,
) -> Option<Canvas> {
    if !volume.validate()
        || camera.width == 0
        || camera.height == 0
        || camera.width > 1024
        || camera.height > 1024
        || !camera.yaw_deg.is_finite()
        || !camera.pitch_deg.is_finite()
        || !camera.step.is_finite()
        || !(0.05..=8.0).contains(&camera.step)
    {
        return None;
    }
    if let VolumeMode::Isosurface(iso) = mode {
        if !iso.is_finite() {
            return None;
        }
    }
    let dims = [
        volume.dims[0] as f32,
        volume.dims[1] as f32,
        volume.dims[2] as f32,
    ];
    let centre = [
        (dims[0] - 1.0) / 2.0,
        (dims[1] - 1.0) / 2.0,
        (dims[2] - 1.0) / 2.0,
    ];
    let radius = 0.5 * (dims[0] * dims[0] + dims[1] * dims[1] + dims[2] * dims[2]).sqrt();
    // Clamping steps truncated rays before they reached the
    // volume (all-background Some for a solid volume):
    // refuse when the step cannot cover the diameter.
    let required_steps = (2.0 * radius / camera.step).ceil();
    if !required_steps.is_finite() || required_steps > MAX_RAY_STEPS22 as f32 {
        return None;
    }
    let steps = required_steps as u32;
    let work = (camera.width as usize)
        .checked_mul(camera.height as usize)?
        .checked_mul(steps as usize)?;
    if work > MAX_LEAP22_GEO_WORK {
        return None;
    }
    let yaw = camera.yaw_deg.to_radians();
    let pitch = camera.pitch_deg.clamp(-89.0, 89.0).to_radians();
    // Camera basis: forward (into the scene), right, up.
    let forward = [
        -yaw.sin() * pitch.cos(),
        -pitch.sin(),
        -yaw.cos() * pitch.cos(),
    ];
    let right = [yaw.cos(), 0.0, -yaw.sin()];
    let up = [
        right[1] * forward[2] - right[2] * forward[1],
        right[2] * forward[0] - right[0] * forward[2],
        right[0] * forward[1] - right[1] * forward[0],
    ];
    // Alpha-0 background is canonical transparent black;
    // its stored RGB must not become the visible backdrop.
    let background = if background >> 24 == 0 { 0 } else { background };
    let bg = [
        ((background >> 16) & 0xFF) as f32 / 255.0,
        ((background >> 8) & 0xFF) as f32 / 255.0,
        (background & 0xFF) as f32 / 255.0,
    ];
    let extent = dims[0].max(dims[1]).max(dims[2]);
    let mut out = Canvas::new(camera.width, camera.height, background);
    for py in 0..camera.height {
        for px in 0..camera.width {
            let u = (px as f32 + 0.5) / camera.width as f32 - 0.5;
            let v = 0.5 - (py as f32 + 0.5) / camera.height as f32;
            let mut origin = [0f32; 3];
            for i in 0..3 {
                origin[i] =
                    centre[i] + right[i] * u * extent + up[i] * v * extent - forward[i] * radius;
            }
            let mut colour = [0f32; 3];
            let mut alpha = 0f32;
            let mut max_value = f32::NEG_INFINITY;
            let mut hit: Option<[f32; 3]> = None;
            for s in 0..steps {
                let t = s as f32 * camera.step;
                let p = [
                    origin[0] + forward[0] * t,
                    origin[1] + forward[1] * t,
                    origin[2] + forward[2] * t,
                ];
                if p[0] < -0.5
                    || p[1] < -0.5
                    || p[2] < -0.5
                    || p[0] > dims[0] - 0.5
                    || p[1] > dims[1] - 0.5
                    || p[2] > dims[2] - 0.5
                {
                    continue;
                }
                let value = volume.sample_unchecked(p[0], p[1], p[2]);
                match mode {
                    VolumeMode::Mip => {
                        max_value = max_value.max(value);
                    }
                    VolumeMode::Isosurface(iso) => {
                        if value >= iso {
                            let g = volume.gradient_unchecked(p[0], p[1], p[2]);
                            let gl = (g[0] * g[0] + g[1] * g[1] + g[2] * g[2]).sqrt().max(1e-9);
                            // Normal points down-gradient (out
                            // of the material).
                            let n = [-g[0] / gl, -g[1] / gl, -g[2] / gl];
                            let light = [0.4f32, 0.7, 0.6];
                            let ll =
                                (light[0].powi(2) + light[1].powi(2) + light[2].powi(2)).sqrt();
                            let diffuse = ((n[0] * light[0] + n[1] * light[1] + n[2] * light[2])
                                / ll)
                                .clamp(0.0, 1.0);
                            let base = transfer.map(value);
                            let shade = 0.25 + 0.75 * diffuse;
                            hit = Some([base[0] * shade, base[1] * shade, base[2] * shade]);
                            break;
                        }
                    }
                    VolumeMode::Composite => {
                        let rgba = transfer.map(value);
                        let a = 1.0 - (1.0 - rgba[3].clamp(0.0, 1.0)).powf(camera.step);
                        if a > 0.0 {
                            let w = (1.0 - alpha) * a;
                            colour[0] += w * rgba[0];
                            colour[1] += w * rgba[1];
                            colour[2] += w * rgba[2];
                            alpha += w;
                            if alpha > 0.995 {
                                break;
                            }
                        }
                    }
                }
            }
            let rgb = match mode {
                VolumeMode::Mip => {
                    if max_value == f32::NEG_INFINITY {
                        bg
                    } else {
                        let rgba = transfer.map(max_value);
                        [
                            rgba[0] * rgba[3] + bg[0] * (1.0 - rgba[3]),
                            rgba[1] * rgba[3] + bg[1] * (1.0 - rgba[3]),
                            rgba[2] * rgba[3] + bg[2] * (1.0 - rgba[3]),
                        ]
                    }
                }
                VolumeMode::Isosurface(_) => hit.unwrap_or(bg),
                VolumeMode::Composite => [
                    colour[0] + bg[0] * (1.0 - alpha),
                    colour[1] + bg[1] * (1.0 - alpha),
                    colour[2] + bg[2] * (1.0 - alpha),
                ],
            };
            out.pixels[(py * camera.width + px) as usize] = argb(rgb[0], rgb[1], rgb[2]);
        }
    }
    Some(out)
}

/// Which axis a slice is perpendicular to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceAxis {
    /// Constant z (axial).
    Z,
    /// Constant y (coronal).
    Y,
    /// Constant x (sagittal).
    X,
}

/// Extract an orthogonal slice as a grayscale canvas scaled
/// by `scale` (nearest-neighbour magnification, 1..=16).
/// Values are mapped through `window` = (low, high): below
/// low is black, above high is white (CT-style windowing).
pub fn volume_slice(
    volume: &ScalarVolume,
    axis: SliceAxis,
    index: u32,
    window: (f32, f32),
    scale: u32,
) -> Option<Canvas> {
    if !volume.validate()
        || !(1..=16).contains(&scale)
        || !window.0.is_finite()
        || !window.1.is_finite()
        || window.1 <= window.0
    {
        return None;
    }
    let (w, h, depth) = match axis {
        SliceAxis::Z => (volume.dims[0], volume.dims[1], volume.dims[2]),
        SliceAxis::Y => (volume.dims[0], volume.dims[2], volume.dims[1]),
        SliceAxis::X => (volume.dims[1], volume.dims[2], volume.dims[0]),
    };
    if index >= depth {
        return None;
    }
    let (ow, oh) = (w.checked_mul(scale)?, h.checked_mul(scale)?);
    if (ow as usize).checked_mul(oh as usize)? > MAX_LEAP22_GEO_PIXELS {
        return None;
    }
    let mut out = Canvas::new(ow, oh, 0xFF00_0000);
    for y in 0..h {
        for x in 0..w {
            let value = match axis {
                SliceAxis::Z => volume.at(x as usize, y as usize, index as usize),
                SliceAxis::Y => volume.at(x as usize, index as usize, y as usize),
                SliceAxis::X => volume.at(index as usize, x as usize, y as usize),
            };
            let g = ((value as f64 - window.0 as f64) / (window.1 as f64 - window.0 as f64))
                .clamp(0.0, 1.0) as f32;
            let colour = argb(g, g, g);
            for dy in 0..scale {
                for dx in 0..scale {
                    out.pixels[((y * scale + dy) * ow + x * scale + dx) as usize] = colour;
                }
            }
        }
    }
    Some(out)
}

/// Gradient-magnitude volume (edge strength inside the
/// volume), same dimensions. Useful as a transfer-function
/// modulator and for boundary emphasis.
pub fn gradient_magnitude_volume(volume: &ScalarVolume) -> Option<ScalarVolume> {
    if !volume.validate() {
        return None;
    }
    let [dx, dy, dz] = volume.dims;
    let mut data = Vec::with_capacity(volume.data.len());
    for z in 0..dz {
        for y in 0..dy {
            for x in 0..dx {
                let g = volume.gradient_unchecked(x as f32, y as f32, z as f32);
                data.push((g[0] * g[0] + g[1] * g[1] + g[2] * g[2]).sqrt());
            }
        }
    }
    ScalarVolume::new(volume.dims, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grid_points() -> Vec<(f32, f32)> {
        let mut pts = Vec::new();
        for y in 0..5 {
            for x in 0..5 {
                pts.push((x as f32 * 10.0, y as f32 * 10.0));
            }
        }
        pts
    }

    // --- TPS ---

    #[test]
    fn tps_identity_and_affine() {
        let src = vec![
            (0.0, 0.0),
            (10.0, 0.0),
            (0.0, 10.0),
            (10.0, 10.0),
            (5.0, 5.0),
        ];
        let id = TpsWarp::fit(&src, &src, 0.0).unwrap();
        for p in [(3.0, 4.0), (7.5, 2.5), (0.0, 0.0)] {
            let q = id.eval(p);
            assert!(
                (q.0 - p.0).abs() < 1e-3 && (q.1 - p.1).abs() < 1e-3,
                "{p:?}->{q:?}"
            );
        }
        assert!(id.bending_energy().abs() < 1e-3);
        // Pure affine: scale x2, translate.
        let dst: Vec<(f32, f32)> = src.iter().map(|(x, y)| (x * 2.0 + 3.0, y - 1.0)).collect();
        let aff = TpsWarp::fit(&src, &dst, 0.0).unwrap();
        let q = aff.eval((4.0, 6.0));
        assert!((q.0 - 11.0).abs() < 1e-3 && (q.1 - 5.0).abs() < 1e-3);
        assert!(aff.bending_energy().abs() < 1e-2);
        assert!((aff.jacobian_det((5.0, 5.0), 0.01) - 2.0).abs() < 0.05);
    }

    #[test]
    fn tps_interpolates_control_points() {
        let src = grid_points();
        let mut dst = src.clone();
        dst[12] = (55.0, 48.0); // drag the centre
        let warp = TpsWarp::fit(&src, &dst, 0.0).unwrap();
        for (s, d) in src.iter().zip(dst.iter()) {
            let q = warp.eval(*s);
            assert!(
                (q.0 - d.0).abs() < 0.05 && (q.1 - d.1).abs() < 0.05,
                "{s:?} -> {q:?} want {d:?}"
            );
        }
        assert!(warp.bending_energy() > 0.0);
        assert_eq!(warp.control_points(), 25);
        // Smoothing lambda relaxes exact interpolation.
        let smooth = TpsWarp::fit(&src, &dst, 100.0).unwrap();
        let q = smooth.eval(src[12]);
        assert!((q.0 - 55.0).abs() > 0.1 || (q.1 - 48.0).abs() > 0.1);
        assert!(smooth.bending_energy() <= warp.bending_energy() + 1e-3);
    }

    #[test]
    fn tps_hostile() {
        assert!(TpsWarp::fit(&[(0.0, 0.0), (1.0, 1.0)], &[(0.0, 0.0), (1.0, 1.0)], 0.0).is_none());
        let src = vec![(0.0, 0.0), (10.0, 0.0), (0.0, 10.0)];
        assert!(TpsWarp::fit(&src, &src[..2], 0.0).is_none());
        assert!(TpsWarp::fit(&src, &src, f32::NAN).is_none());
        assert!(TpsWarp::fit(&src, &src, -1.0).is_none());
        let dup = vec![(0.0, 0.0), (0.0, 0.0), (10.0, 10.0)];
        assert!(TpsWarp::fit(&dup, &dup, 0.0).is_none());
        let nan = vec![(0.0, 0.0), (f32::NAN, 0.0), (0.0, 10.0)];
        assert!(TpsWarp::fit(&nan, &src, 0.0).is_none());
        // Collinear points: singular without lambda.
        let col = vec![(0.0, 0.0), (5.0, 0.0), (10.0, 0.0)];
        assert!(TpsWarp::fit(&col, &col, 0.0).is_none());
        let warp = TpsWarp::fit(&src, &src, 0.0).unwrap();
        assert_eq!(warp.eval((f32::NAN, 1.0)).0.is_nan(), true);
        assert!(warp.fold_fraction((0.0, 0.0, 10.0, 10.0), 8).unwrap() == 0.0);
        assert!(warp.fold_fraction((0.0, 0.0, 0.0, 10.0), 8).is_none());
    }

    #[test]
    fn tps_fold_detection() {
        // Swap two corners: the warp must fold somewhere.
        let src = vec![(0.0, 0.0), (40.0, 0.0), (0.0, 40.0), (40.0, 40.0)];
        let dst = vec![(40.0, 40.0), (0.0, 0.0), (40.0, 0.0), (0.0, 40.0)];
        let warp = TpsWarp::fit(&src, &dst, 0.0).unwrap();
        let folded = warp.fold_fraction((0.0, 0.0, 40.0, 40.0), 16).unwrap();
        assert!(folded > 0.0, "folded {folded}");
    }

    #[test]
    fn warp_canvas_tps_moves_content() {
        let mut c = Canvas::new(40, 40, 0xFF00_0000);
        // White block top-left.
        for y in 0..10 {
            for x in 0..10 {
                c.pixels[y * 40 + x] = 0xFFFF_FFFF;
            }
        }
        let src = vec![(0.0, 0.0), (39.0, 0.0), (0.0, 39.0), (39.0, 39.0)];
        // Identity warp preserves.
        let same = warp_canvas_tps(&c, &src, &src, 0.0).unwrap();
        assert_eq!(same.get(5, 5), Some(0xFFFF_FFFF));
        assert_eq!(same.get(30, 30), Some(0xFF00_0000));
        // Shift everything right by 20 (dst = src + 20 in x
        // for the left edge only is a stretch; use full shift
        // via dst points moved right, sampling clamps).
        let dst: Vec<(f32, f32)> = src.iter().map(|(x, y)| (x + 20.0, *y)).collect();
        let shifted = warp_canvas_tps(&c, &src, &dst, 0.0).unwrap();
        assert_eq!(shifted.get(25, 5), Some(0xFFFF_FFFF));
        assert!(warp_canvas_tps(&c, &src[..2], &dst[..2], 0.0).is_none());
    }

    // --- MLS ---

    #[test]
    fn mls_identity_and_translation() {
        let src = vec![(0.0, 0.0), (40.0, 0.0), (0.0, 40.0), (40.0, 40.0)];
        for kind in [MlsKind::Affine, MlsKind::Similarity, MlsKind::Rigid] {
            let q = mls_deform_point(&src, &src, (13.0, 17.0), kind, 1.0).unwrap();
            assert!(
                (q.0 - 13.0).abs() < 0.05 && (q.1 - 17.0).abs() < 0.05,
                "{kind:?} {q:?}"
            );
            let dst: Vec<(f32, f32)> = src.iter().map(|(x, y)| (x + 5.0, y - 3.0)).collect();
            let q = mls_deform_point(&src, &dst, (13.0, 17.0), kind, 1.0).unwrap();
            assert!(
                (q.0 - 18.0).abs() < 0.05 && (q.1 - 14.0).abs() < 0.05,
                "{kind:?} {q:?}"
            );
            // Control points map exactly.
            assert_eq!(
                mls_deform_point(&src, &dst, src[2], kind, 1.0).unwrap(),
                dst[2]
            );
        }
    }

    #[test]
    fn mls_rotation() {
        // Rotate control points 90 degrees about the centre.
        let src = vec![(0.0, 0.0), (40.0, 0.0), (0.0, 40.0), (40.0, 40.0)];
        let rot = |p: (f32, f32)| (20.0 - (p.1 - 20.0), 20.0 + (p.0 - 20.0));
        let dst: Vec<(f32, f32)> = src.iter().map(|&p| rot(p)).collect();
        for kind in [MlsKind::Similarity, MlsKind::Rigid, MlsKind::Affine] {
            let q = mls_deform_point(&src, &dst, (30.0, 20.0), kind, 1.0).unwrap();
            assert!(
                (q.0 - 20.0).abs() < 0.5 && (q.1 - 30.0).abs() < 0.5,
                "{kind:?} {q:?}"
            );
        }
    }

    #[test]
    fn mls_hostile_and_canvas() {
        let src = vec![(0.0, 0.0), (40.0, 0.0), (0.0, 40.0)];
        assert!(mls_deform_point(&src, &src, (1.0, 1.0), MlsKind::Rigid, 0.0).is_none());
        assert!(mls_deform_point(&src, &src, (f32::NAN, 1.0), MlsKind::Rigid, 1.0).is_none());
        assert!(mls_deform_point(&src[..1], &src[..1], (1.0, 1.0), MlsKind::Rigid, 1.0).is_none());
        let c = Canvas::new(20, 20, 0xFF80_4040);
        let out = warp_canvas_mls(&c, &src, &src, MlsKind::Similarity, 1.0).unwrap();
        assert_eq!(out.get(10, 10), Some(0xFF80_4040));
        assert!(warp_canvas_mls(&c, &src, &src[..2], MlsKind::Rigid, 1.0).is_none());
    }

    // --- Shapes ---

    #[test]
    fn hull_and_area() {
        let pts = vec![
            (0.0, 0.0),
            (10.0, 0.0),
            (10.0, 10.0),
            (0.0, 10.0),
            (5.0, 5.0),
            (5.0, 0.0),
            (10.0, 10.0),
        ];
        // Non-finite points refuse (proof16), not ignored.
        assert!(convex_hull22(&[(0.0, 0.0), (f32::NAN, 1.0)]).is_empty());
        let hull = convex_hull22(&pts);
        assert_eq!(hull.len(), 4);
        assert!((polygon_area22(&hull).abs() - 100.0).abs() < 1e-4);
        assert_eq!(convex_hull22(&[]).len(), 0);
        assert_eq!(convex_hull22(&[(1.0, 1.0)]).len(), 1);
        assert_eq!(polygon_area22(&[(0.0, 0.0), (1.0, 1.0)]), 0.0);
    }

    #[test]
    fn alpha_shape_limits() {
        // Two clusters far apart.
        let mut pts = Vec::new();
        for i in 0..20 {
            let a = i as f32 / 20.0 * std::f32::consts::TAU;
            pts.push((a.cos() * 5.0, a.sin() * 5.0));
            pts.push((40.0 + a.cos() * 5.0, a.sin() * 5.0));
        }
        pts.push((0.0, 0.0));
        pts.push((40.0, 0.0));
        // Large radius: one blob spanning both clusters,
        // area near the convex hull area.
        let big = alpha_shape(&pts, 1e6).unwrap();
        let hull_area = polygon_area22(&convex_hull22(&pts)).abs();
        assert!(
            (big.area - hull_area).abs() < 1.0,
            "{} vs {}",
            big.area,
            hull_area
        );
        assert_eq!(big.loops.len(), 1);
        // Small radius: two separate loops, less area.
        let small = alpha_shape(&pts, 6.0).unwrap();
        assert!(small.area < big.area);
        assert!(small.loops.len() >= 2, "loops {}", small.loops.len());
        assert!(!small.boundary_edges.is_empty());
        assert!(alpha_shape(&pts, 0.0).is_none());
        assert!(alpha_shape(&pts, f32::NAN).is_none());
        assert!(alpha_shape(&[(0.0, 0.0), (1.0, 1.0)], 5.0).is_none());
    }

    #[test]
    fn calipers_rectangle_and_triangle() {
        // 30x10 rectangle (plus interior points).
        let pts = vec![
            (0.0, 0.0),
            (30.0, 0.0),
            (30.0, 10.0),
            (0.0, 10.0),
            (15.0, 5.0),
        ];
        let r = calipers_report(&pts).unwrap();
        assert_eq!(r.hull_points, 4);
        assert!((r.hull_area - 300.0).abs() < 1e-3);
        assert!((r.diameter - (1000f32).sqrt()).abs() < 1e-3);
        assert!((r.width - 10.0).abs() < 1e-3);
        assert!((r.min_rect_area - 300.0).abs() < 1e-3);
        assert!((r.min_perimeter_rect - 80.0).abs() < 1e-3);
        // Rotated square: min rect recovers the square.
        let sq: Vec<(f32, f32)> = [(1.0, 0.0), (0.0, 1.0), (-1.0, 0.0), (0.0, -1.0)]
            .iter()
            .map(|(x, y)| (x * 10.0, y * 10.0))
            .collect();
        let r2 = calipers_report(&sq).unwrap();
        assert!(
            (r2.min_rect_area - 200.0).abs() < 0.1,
            "{}",
            r2.min_rect_area
        );
        assert!((r2.diameter - 20.0).abs() < 1e-3);
        assert!(calipers_report(&[(0.0, 0.0), (1.0, 1.0)]).is_none());
        assert!(calipers_report(&[(0.0, 0.0), (f32::INFINITY, 1.0), (1.0, 0.0)]).is_none());
    }

    #[test]
    fn min_enclosing_circle_cases() {
        // Right triangle: hypotenuse is the diameter.
        let c = min_enclosing_circle(&[(0.0, 0.0), (6.0, 0.0), (0.0, 8.0)]).unwrap();
        assert!((c.radius - 5.0).abs() < 1e-3, "{}", c.radius);
        assert!((c.center.0 - 3.0).abs() < 1e-3 && (c.center.1 - 4.0).abs() < 1e-3);
        // Points on a circle: recover it.
        let pts: Vec<(f32, f32)> = (0..36)
            .map(|i| {
                let a = i as f32 / 36.0 * std::f32::consts::TAU;
                (10.0 + a.cos() * 7.0, -3.0 + a.sin() * 7.0)
            })
            .collect();
        let c2 = min_enclosing_circle(&pts).unwrap();
        assert!((c2.radius - 7.0).abs() < 0.05);
        assert!((c2.center.0 - 10.0).abs() < 0.05);
        // Single point / pair / hostile.
        assert_eq!(min_enclosing_circle(&[(2.0, 3.0)]).unwrap().radius, 0.0);
        let pair = min_enclosing_circle(&[(0.0, 0.0), (4.0, 0.0)]).unwrap();
        assert!((pair.radius - 2.0).abs() < 1e-6);
        assert!(min_enclosing_circle(&[]).is_none());
        assert!(min_enclosing_circle(&[(f32::NAN, 0.0)]).is_none());
        // Contains everything, and is minimal-ish vs centroid.
        let mut state = 42u64;
        let mut rnd = move || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            ((state >> 33) % 1000) as f32 / 10.0
        };
        let cloud: Vec<(f32, f32)> = (0..300).map(|_| (rnd(), rnd())).collect();
        let mec = min_enclosing_circle(&cloud).unwrap();
        for p in &cloud {
            let d = ((p.0 - mec.center.0).powi(2) + (p.1 - mec.center.1).powi(2)).sqrt();
            assert!(d <= mec.radius + 1e-3);
        }
    }

    // --- Volume ---

    #[test]
    fn volume_basics() {
        let v = phantom_volume([32, 32, 32]).unwrap();
        let (min, max, mean) = v.stats().unwrap();
        assert!(min >= 0.0 && max <= 1.0 && mean > 0.0 && mean < 0.5);
        // Centre is bright (core), corner is dark.
        assert!(v.sample(15.5, 15.5, 15.5).unwrap() > 0.8);
        assert!(v.sample(0.0, 0.0, 0.0).unwrap() < 0.05);
        assert!(v.sample(f32::NAN, 0.0, 0.0).is_none());
        let hist = v.histogram(16).unwrap();
        assert_eq!(hist.iter().sum::<u32>(), 32 * 32 * 32);
        assert!(v.histogram(1).is_none());
        let frac = v.fraction_above(0.5).unwrap();
        assert!(frac > 0.0 && frac < 0.5);
        assert!(phantom_volume([2, 32, 32]).is_none());
        assert!(ScalarVolume::new([4, 4, 4], vec![0.0; 63]).is_none());
        assert!(ScalarVolume::new([4, 4, 4], vec![f32::NAN; 64]).is_none());
        let forged = ScalarVolume {
            dims: [4, 4, 4],
            data: vec![0.0; 3],
        };
        assert!(forged.sample(0.0, 0.0, 0.0).is_none());
        assert!(forged.stats().is_none());
    }

    #[test]
    fn transfer_function_mapping() {
        let tf = TransferFunction::smoke();
        assert_eq!(tf.map(0.0)[3], 0.0);
        assert!(tf.map(1.0)[3] > 0.9);
        assert_eq!(tf.map(-5.0), tf.map(0.0));
        assert_eq!(tf.map(5.0), tf.map(1.0));
        assert_eq!(tf.map(f32::NAN), [0.0; 4]);
        // Unsorted stops get sorted; duplicates collapse.
        let tf2 = TransferFunction::new(vec![
            TransferStop {
                value: 1.0,
                rgba: [1.0; 4],
            },
            TransferStop {
                value: 0.0,
                rgba: [0.0; 4],
            },
            TransferStop {
                value: 0.0,
                rgba: [0.5; 4],
            },
        ])
        .unwrap();
        assert_eq!(tf2.stops(), 2);
        assert!((tf2.map(0.5)[0] - 0.75).abs() < 1e-6);
        assert!(TransferFunction::new(vec![]).is_none());
        assert!(TransferFunction::new(vec![TransferStop {
            value: 0.0,
            rgba: [2.0; 4]
        }])
        .is_none());
    }

    #[test]
    fn raycast_modes_render_structure() {
        let v = phantom_volume([40, 40, 40]).unwrap();
        let tf = TransferFunction::smoke();
        let cam = VolumeCamera {
            width: 48,
            height: 48,
            ..Default::default()
        };
        for mode in [
            VolumeMode::Composite,
            VolumeMode::Mip,
            VolumeMode::Isosurface(0.5),
        ] {
            let img = raycast_volume(&v, &tf, mode, cam, 0xFF00_0000).unwrap();
            assert_eq!(img.width, 48);
            // Centre differs from the (background) corner.
            assert_ne!(img.get(24, 24), img.get(0, 0), "{mode:?}");
            assert_eq!(img.get(0, 0), Some(0xFF00_0000), "{mode:?}");
        }
        // Empty volume renders as pure background.
        let empty = ScalarVolume::new([16, 16, 16], vec![0.0; 4096]).unwrap();
        let img = raycast_volume(&empty, &tf, VolumeMode::Composite, cam, 0xFF10_2030).unwrap();
        assert!(img.pixels.iter().all(|&p| p == 0xFF10_2030));
        // Hostile camera / mode.
        assert!(raycast_volume(
            &v,
            &tf,
            VolumeMode::Composite,
            VolumeCamera { step: 0.0, ..cam },
            0
        )
        .is_none());
        assert!(raycast_volume(&v, &tf, VolumeMode::Isosurface(f32::NAN), cam, 0).is_none());
        assert!(raycast_volume(
            &v,
            &tf,
            VolumeMode::Mip,
            VolumeCamera { width: 0, ..cam },
            0
        )
        .is_none());
    }

    #[test]
    fn volume_slices_and_gradient() {
        let v = phantom_volume([32, 24, 16]).unwrap();
        let axial = volume_slice(&v, SliceAxis::Z, 8, (0.0, 1.0), 2).unwrap();
        assert_eq!((axial.width, axial.height), (64, 48));
        let coronal = volume_slice(&v, SliceAxis::Y, 12, (0.0, 1.0), 1).unwrap();
        assert_eq!((coronal.width, coronal.height), (32, 16));
        let sagittal = volume_slice(&v, SliceAxis::X, 16, (0.2, 0.8), 1).unwrap();
        assert_eq!((sagittal.width, sagittal.height), (24, 16));
        // Centre of the axial slice is bright.
        let centre = axial.get(32, 24).unwrap();
        assert!((centre & 0xFF) > 150);
        assert!(volume_slice(&v, SliceAxis::Z, 16, (0.0, 1.0), 1).is_none());
        assert!(volume_slice(&v, SliceAxis::Z, 8, (1.0, 0.0), 1).is_none());
        assert!(volume_slice(&v, SliceAxis::Z, 8, (0.0, 1.0), 0).is_none());
        let grad = gradient_magnitude_volume(&v).unwrap();
        assert_eq!(grad.dims, v.dims);
        let (_, gmax, _) = grad.stats().unwrap();
        assert!(gmax > 0.05);
        // Gradient points outward-ish at the core flank:
        // sampling +x of centre, x-gradient is negative.
        let g = v.gradient(18.0, 11.5, 7.5).unwrap();
        assert!(g[0] < 0.0, "grad {g:?}");
    }
}
