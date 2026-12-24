//! Leap-20 depth: stereo disparity, reaction-diffusion and
//! cellular automata, marching-tetrahedra isosurfaces, Radon
//! tomography, density/hierarchical clustering, and PCA/NMF
//! factorisation.
//!
//! Not repeated: optical flow (`optical_flow`), procedural
//! noise, Leap-18 mesh rendering, Hough voting, k-means
//! quantisers, mean-shift, GrabCut, SIFT-like descriptors.
//!
//! - **Stereo**: census costs (Zabih & Woodfill) aggregated by
//!   semi-global matching (Hirschmuller) over four scan
//!   directions, uniqueness test, parabolic sub-pixel
//!   refinement, left/right consistency, occlusion filling,
//!   metric depth, anaglyph compositing.
//! - **Dynamics**: Gray-Scott reaction-diffusion (9-point
//!   Laplacian, toroidal, seeded spots) with pattern stats;
//!   Life-like B/S rules with period detection, Brian's Brain
//!   and cyclic cellular automata.
//! - **Isosurfaces**: SDF volumes (sphere/torus/rounded box/
//!   capsule, smooth-min metaball blending) polygonised by
//!   marching tetrahedra (Kuhn subdivision, edge-key welding,
//!   gradient-oriented winding) with area/volume/Euler
//!   characteristic and a shaded render.
//! - **Tomography**: Radon transform (sinogram) by bilinear
//!   line integration and filtered back-projection with
//!   Ram-Lak/Shepp-Logan/Hann ramp filters.
//! - **Clustering**: exact k-d tree, DBSCAN, agglomerative
//!   hierarchical clustering (single/complete/average/Ward)
//!   with dendrogram, silhouette and Davies-Bouldin scores.
//! - **Factorisation**: cyclic Jacobi eigendecomposition, PCA
//!   (colour and patch), truncated-SVD low-rank approximation,
//!   Lee-Seung NMF with error trace.
//!
//! Hardening as in earlier leaps: re-validated inputs,
//! checked products, product work caps, bounded allocations,
//! deterministic seeds, pure std, no network.

use std::collections::{HashMap, HashSet};

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Largest canvas (pixels) any Leap-20 routine will process.
pub const MAX_LEAP20_PIXELS: usize = 4_194_304;
/// Work budget: checked products of cost factors must stay
/// under this bound.
pub const MAX_LEAP20_WORK: usize = 536_870_912;
/// Largest SGM disparity volume (pixels x disparities).
/// Cost + aggregate + per-pass previous volumes are three
/// live u32 volumes, so the work cap alone allowed
/// ~1.3 GiB of allocation (proof round 13).
pub const MAX_SGM_VOLUME_ENTRIES: usize = 33_554_432;
/// Largest stereo disparity searched (pixels).
pub const MAX_DISPARITY: u32 = 256;
/// Largest census window radius (7x7 window, 48-bit signature).
pub const MAX_CENSUS_RADIUS: u32 = 3;
/// Most Gray-Scott / cellular-automaton generations per call.
pub const MAX_CA_STEPS: u32 = 100_000;
/// Largest scalar volume (voxels) for isosurface extraction.
pub const MAX_VOLUME_VOXELS: usize = 4_194_304;
/// Most metaball / SDF primitives combined in one field.
pub const MAX_SDF_PRIMITIVES: usize = 256;
/// Most Radon projection angles.
pub const MAX_RADON_ANGLES: u32 = 720;
/// Most points in a k-d tree / DBSCAN point set.
pub const MAX_CLUSTER_POINTS: usize = 65_536;
/// Most sorted-insert work (points x k) one k-nearest
/// query may do: the best list insertion is O(n*k) element
/// moves, uncharged before proof round 14.
pub const MAX_KNN_WORK: usize = 16_777_216;
/// Most points in agglomerative clustering (cubic algorithm).
pub const MAX_HIERARCHICAL_POINTS: usize = 384;
/// Largest symmetric matrix side for Jacobi eigendecomposition.
pub const MAX_EIGEN_DIM: usize = 64;
/// Largest matrix (entries) for NMF / low-rank approximation.
pub const MAX_MATRIX_ENTRIES: usize = 4_194_304;
/// Most NMF iterations.
pub const MAX_NMF_ITERATIONS: u32 = 2_000;
/// Largest NMF / SVD rank.
pub const MAX_FACTOR_RANK: usize = 64;

/// Checked product of work factors against [`MAX_LEAP20_WORK`].
fn work_ok(factors: &[usize]) -> bool {
    let mut acc: usize = 1;
    for &f in factors {
        match acc.checked_mul(f.max(1)) {
            Some(v) if v <= MAX_LEAP20_WORK => acc = v,
            _ => return false,
        }
    }
    true
}

fn valid_canvas(canvas: &Canvas) -> Option<(usize, usize)> {
    if !is_consistent_canvas(canvas) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    if w.checked_mul(h).map_or(true, |n| n > MAX_LEAP20_PIXELS) {
        return None;
    }
    Some((w, h))
}

fn valid_pair(a: &Canvas, b: &Canvas) -> Option<(usize, usize)> {
    let (w, h) = valid_canvas(a)?;
    let (w2, h2) = valid_canvas(b)?;
    if w != w2 || h != h2 {
        return None;
    }
    Some((w, h))
}

fn channels(color: u32) -> (u8, u8, u8, u8) {
    (
        (color >> 24) as u8,
        (color >> 16) as u8,
        (color >> 8) as u8,
        color as u8,
    )
}

fn luma(color: u32) -> f64 {
    // Premultiplied: stored RGB under alpha 0 is invisible
    // and semi-transparent colour counts only in proportion
    // to its alpha (proof round 6, as in leap19).
    let (a, r, g, b) = channels(color);
    (0.2126 * r as f64 + 0.7152 * g as f64 + 0.0722 * b as f64) * a as f64 / 255.0
}

/// Premultiplied RGB in 0..=255 channel units.
fn premul_rgb(color: u32) -> [f64; 3] {
    let (a, r, g, b) = channels(color);
    let a = a as f64 / 255.0;
    [r as f64 * a, g as f64 * a, b as f64 * a]
}

fn luma_field(canvas: &Canvas) -> Vec<f64> {
    canvas.pixels.iter().map(|&p| luma(p)).collect()
}

fn gray_canvas(w: usize, h: usize, values: &[f64]) -> Option<Canvas> {
    if values.len() != w.checked_mul(h)? {
        return None;
    }
    let pixels: Vec<u32> = values
        .iter()
        .map(|&v| {
            let q = if v.is_finite() {
                v.clamp(0.0, 255.0).round() as u32
            } else {
                0
            };
            0xff00_0000 | (q << 16) | (q << 8) | q
        })
        .collect();
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

fn argb(r: f64, g: f64, b: f64) -> u32 {
    let q = |v: f64| -> u32 {
        if v.is_finite() {
            v.clamp(0.0, 255.0).round() as u32
        } else {
            0
        }
    };
    0xff00_0000 | (q(r) << 16) | (q(g) << 8) | q(b)
}

/// Deterministic xorshift64* PRNG (seed 0 is remapped).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
    /// Uniform in [0, 1).
    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

// ---------------------------------------------------------------------
// Stereo: census costs + semi-global matching
// ---------------------------------------------------------------------

/// Parameters for [`sgm_disparity`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StereoSpec {
    /// Disparities searched are `0..=max_disparity`.
    pub max_disparity: u32,
    /// Census window radius, 1..=[`MAX_CENSUS_RADIUS`].
    pub census_radius: u32,
    /// SGM penalty for a disparity change of exactly 1.
    pub p1: u32,
    /// SGM penalty for a disparity change larger than 1.
    /// Must exceed `p1` for the smoothness prior to make sense;
    /// smaller values are refused.
    pub p2: u32,
    /// Uniqueness ratio in [0, 1): a pixel is valid only if
    /// `best_cost < (1 - ratio) * second_best_cost`, where the
    /// second best excludes the winner's immediate neighbours.
    /// 0 disables the test.
    pub uniqueness_ratio: f64,
}

impl Default for StereoSpec {
    fn default() -> Self {
        StereoSpec {
            max_disparity: 64,
            census_radius: 2,
            p1: 8,
            p2: 32,
            uniqueness_ratio: 0.0,
        }
    }
}

impl StereoSpec {
    fn validate(&self) -> bool {
        self.max_disparity >= 1
            && self.max_disparity <= MAX_DISPARITY
            && self.census_radius >= 1
            && self.census_radius <= MAX_CENSUS_RADIUS
            && self.p1 >= 1
            && self.p2 > self.p1
            && self.p2 <= 100_000
            && self.uniqueness_ratio.is_finite()
            && (0.0..1.0).contains(&self.uniqueness_ratio)
    }
}

/// Census transform of a canvas: one bit per neighbour in the
/// `(2r+1)^2` window (centre excluded), set when the neighbour
/// is darker than the centre. Borders replicate. The signature
/// is invariant to any strictly monotone brightness change,
/// which is what makes census costs robust to exposure and
/// gain differences between the two cameras.
pub fn census_transform(canvas: &Canvas, radius: u32) -> Option<Vec<u64>> {
    let (w, h) = valid_canvas(canvas)?;
    if radius < 1 || radius > MAX_CENSUS_RADIUS {
        return None;
    }
    let r = radius as i64;
    let side = (2 * radius + 1) as usize;
    if !work_ok(&[w * h, side * side]) {
        return None;
    }
    let field = luma_field(canvas);
    let mut out = vec![0u64; w * h];
    for y in 0..h {
        for x in 0..w {
            let centre = field[y * w + x];
            let mut bits = 0u64;
            let mut bit = 0u32;
            for dy in -r..=r {
                for dx in -r..=r {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    let sx = (x as i64 + dx).clamp(0, w as i64 - 1) as usize;
                    let sy = (y as i64 + dy).clamp(0, h as i64 - 1) as usize;
                    if field[sy * w + sx] < centre {
                        bits |= 1u64 << bit;
                    }
                    bit += 1;
                }
            }
            out[y * w + x] = bits;
        }
    }
    Some(out)
}

/// A disparity map: per-pixel disparity (pixels, sub-pixel
/// refined), a confidence in [0, 1] from the cost margin, and
/// a validity mask (uniqueness / consistency failures).
#[derive(Clone, Debug, PartialEq)]
pub struct DisparityMap {
    pub width: u32,
    pub height: u32,
    pub disparity: Vec<f32>,
    pub confidence: Vec<f32>,
    pub valid: Vec<bool>,
}

impl DisparityMap {
    /// Re-validate a (possibly hand-built) map before use.
    pub fn validate(&self) -> bool {
        let (w, h) = (self.width as usize, self.height as usize);
        w >= 1
            && h >= 1
            && w.checked_mul(h).map_or(false, |n| {
                n <= MAX_LEAP20_PIXELS
                    && n == self.disparity.len()
                    && n == self.confidence.len()
                    && n == self.valid.len()
            })
            && self
                .disparity
                .iter()
                .all(|v| v.is_finite() && *v >= 0.0 && *v <= (MAX_DISPARITY + 1) as f32)
            && self
                .confidence
                .iter()
                .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
    }

    /// Fraction of pixels marked valid.
    pub fn valid_fraction(&self) -> Option<f64> {
        if !self.validate() {
            return None;
        }
        let n = self.valid.iter().filter(|&&v| v).count();
        Some(n as f64 / self.valid.len() as f64)
    }

    /// Median disparity over valid pixels.
    pub fn median_disparity(&self) -> Option<f64> {
        if !self.validate() {
            return None;
        }
        let mut vals: Vec<f64> = self
            .disparity
            .iter()
            .zip(&self.valid)
            .filter(|(_, &v)| v)
            .map(|(&d, _)| d as f64)
            .collect();
        if vals.is_empty() {
            return None;
        }
        vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let mid = vals.len() / 2;
        Some(if vals.len() % 2 == 1 {
            vals[mid]
        } else {
            0.5 * (vals[mid - 1] + vals[mid])
        })
    }
}

/// Raw census Hamming cost volume for one reference direction.
/// `sign = -1`: reference is the left image, match at `x - d`.
/// `sign = +1`: reference is the right image, match at `x + d`.
/// Out-of-frame matches get the maximum cost (all bits differ).
fn cost_volume(
    reference: &[u64],
    other: &[u64],
    w: usize,
    h: usize,
    disparities: usize,
    sign: i64,
    max_cost: u32,
) -> Vec<u32> {
    let mut cost = vec![max_cost; w * h * disparities];
    for y in 0..h {
        for x in 0..w {
            let sig = reference[y * w + x];
            for d in 0..disparities {
                let ox = x as i64 + sign * d as i64;
                if ox >= 0 && ox < w as i64 {
                    cost[(y * w + x) * disparities + d] =
                        (sig ^ other[y * w + ox as usize]).count_ones();
                }
            }
        }
    }
    cost
}

/// One SGM aggregation pass along direction `(dx, dy)`, added
/// into `agg`. Implements Hirschmüller's recurrence
/// `Lr(p,d) = C(p,d) + min(Lr(p-r,d), Lr(p-r,d-1)+P1,
/// Lr(p-r,d+1)+P1, min_k Lr(p-r,k)+P2) - min_k Lr(p-r,k)`,
/// where the final subtraction keeps path costs bounded.
#[allow(clippy::too_many_arguments)]
fn sgm_pass(
    cost: &[u32],
    agg: &mut [u32],
    w: usize,
    h: usize,
    disparities: usize,
    dx: i64,
    dy: i64,
    p1: u32,
    p2: u32,
) {
    // Visit pixels so predecessors (x-dx, y-dy) are done first.
    let xs: Vec<usize> = if dx >= 0 {
        (0..w).collect()
    } else {
        (0..w).rev().collect()
    };
    let ys: Vec<usize> = if dy >= 0 {
        (0..h).collect()
    } else {
        (0..h).rev().collect()
    };
    let mut prev = vec![0u32; w * h * disparities];
    for &y in &ys {
        for &x in &xs {
            let base = (y * w + x) * disparities;
            let px = x as i64 - dx;
            let py = y as i64 - dy;
            if px < 0 || py < 0 || px >= w as i64 || py >= h as i64 {
                for d in 0..disparities {
                    prev[base + d] = cost[base + d];
                    agg[base + d] = agg[base + d].saturating_add(cost[base + d]);
                }
                continue;
            }
            let pbase = (py as usize * w + px as usize) * disparities;
            let prev_min = (0..disparities).map(|d| prev[pbase + d]).min().unwrap_or(0);
            for d in 0..disparities {
                let mut best = prev[pbase + d];
                if d > 0 {
                    best = best.min(prev[pbase + d - 1].saturating_add(p1));
                }
                if d + 1 < disparities {
                    best = best.min(prev[pbase + d + 1].saturating_add(p1));
                }
                best = best.min(prev_min.saturating_add(p2));
                let v = cost[base + d].saturating_add(best).saturating_sub(prev_min);
                prev[base + d] = v;
                agg[base + d] = agg[base + d].saturating_add(v);
            }
        }
    }
}

/// Winner-take-all over an aggregated cost volume, with
/// uniqueness test, margin confidence and parabolic sub-pixel
/// refinement of the winning disparity.
fn wta_map(
    agg: &[u32],
    w: usize,
    h: usize,
    disparities: usize,
    uniqueness_ratio: f64,
) -> DisparityMap {
    let mut disparity = vec![0f32; w * h];
    let mut confidence = vec![0f32; w * h];
    let mut valid = vec![false; w * h];
    for i in 0..w * h {
        let base = i * disparities;
        let mut best_d = 0usize;
        let mut best = u32::MAX;
        for d in 0..disparities {
            if agg[base + d] < best {
                best = agg[base + d];
                best_d = d;
            }
        }
        let mut second = u32::MAX;
        for d in 0..disparities {
            if d.abs_diff(best_d) > 1 && agg[base + d] < second {
                second = agg[base + d];
            }
        }
        let second = if second == u32::MAX { best } else { second };
        let ok =
            (best as f64) < (1.0 - uniqueness_ratio) * (second as f64) || uniqueness_ratio == 0.0;
        valid[i] = ok;
        confidence[i] = if second > 0 {
            ((second as f64 - best as f64) / second as f64).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };
        // Parabolic interpolation through (d-1, d, d+1) costs.
        let mut refined = best_d as f64;
        if best_d > 0 && best_d + 1 < disparities {
            let (cm, c0, cp) = (
                agg[base + best_d - 1] as f64,
                best as f64,
                agg[base + best_d + 1] as f64,
            );
            let denom = cm - 2.0 * c0 + cp;
            if denom > 0.0 {
                refined += (0.5 * (cm - cp) / denom).clamp(-1.0, 1.0);
            }
        }
        disparity[i] = refined.max(0.0) as f32;
    }
    DisparityMap {
        width: w as u32,
        height: h as u32,
        disparity,
        confidence,
        valid,
    }
}

fn sgm_one_direction(
    reference: &[u64],
    other: &[u64],
    w: usize,
    h: usize,
    spec: &StereoSpec,
    sign: i64,
) -> DisparityMap {
    let disparities = spec.max_disparity as usize + 1;
    let side = 2 * spec.census_radius as usize + 1;
    let max_cost = (side * side - 1) as u32;
    let cost = cost_volume(reference, other, w, h, disparities, sign, max_cost);
    let mut agg = vec![0u32; w * h * disparities];
    for (dx, dy) in [(1i64, 0i64), (-1, 0), (0, 1), (0, -1)] {
        sgm_pass(&cost, &mut agg, w, h, disparities, dx, dy, spec.p1, spec.p2);
    }
    wta_map(&agg, w, h, disparities, spec.uniqueness_ratio)
}

/// Semi-global matching disparity for a rectified stereo pair:
/// the right image is the left image shifted left by the
/// disparity, so a scene point at left `x` appears at right
/// `x - d`. Both canvases must have the same size.
pub fn sgm_disparity(left: &Canvas, right: &Canvas, spec: &StereoSpec) -> Option<DisparityMap> {
    let (w, h) = valid_pair(left, right)?;
    if !spec.validate() {
        return None;
    }
    let disparities = spec.max_disparity as usize + 1;
    if w.checked_mul(h)
        .and_then(|px| px.checked_mul(disparities))
        .map_or(true, |e| e > MAX_SGM_VOLUME_ENTRIES)
    {
        return None;
    }
    // pixels x disparities x (4 SGM paths + cost volume).
    if !work_ok(&[w * h, disparities, 5]) {
        return None;
    }
    let cl = census_transform(left, spec.census_radius)?;
    let cr = census_transform(right, spec.census_radius)?;
    Some(sgm_one_direction(&cl, &cr, w, h, spec, -1))
}

/// Left/right consistency check: recompute disparity with the
/// right image as reference and invalidate left pixels whose
/// two estimates disagree by more than `tolerance` pixels.
/// Occluded pixels (visible in one camera only) fail this
/// test, which is exactly what it is for. Returns the cleaned
/// map and the number of pixels invalidated.
pub fn stereo_consistency_check(
    left: &Canvas,
    right: &Canvas,
    spec: &StereoSpec,
    tolerance: f64,
) -> Option<(DisparityMap, usize)> {
    let (w, h) = valid_pair(left, right)?;
    if !spec.validate() || !tolerance.is_finite() || !(0.0..=16.0).contains(&tolerance) {
        return None;
    }
    let disparities = spec.max_disparity as usize + 1;
    if w.checked_mul(h)
        .and_then(|px| px.checked_mul(disparities))
        .map_or(true, |e| e > MAX_SGM_VOLUME_ENTRIES)
    {
        return None;
    }
    if !work_ok(&[w * h, disparities, 10]) {
        return None;
    }
    let cl = census_transform(left, spec.census_radius)?;
    let cr = census_transform(right, spec.census_radius)?;
    let mut map = sgm_one_direction(&cl, &cr, w, h, spec, -1);
    let right_map = sgm_one_direction(&cr, &cl, w, h, spec, 1);
    let mut invalidated = 0usize;
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if !map.valid[i] {
                continue;
            }
            let rx = x as i64 - map.disparity[i].round() as i64;
            let consistent = rx >= 0
                && rx < w as i64
                && right_map.valid[y * w + rx as usize]
                && (right_map.disparity[y * w + rx as usize] as f64 - map.disparity[i] as f64)
                    .abs()
                    <= tolerance;
            if !consistent {
                map.valid[i] = false;
                invalidated += 1;
            }
        }
    }
    Some((map, invalidated))
}

/// Fill invalid disparity pixels by scanline interpolation
/// between the nearest valid neighbours on the row (nearest
/// valid value at the row ends; rows with no valid pixel take
/// the global median). Filled pixels stay marked invalid in
/// `valid` — the fill is a plausible surface, not a
/// measurement — but their disparity becomes usable.
pub fn fill_occlusions(map: &DisparityMap) -> Option<DisparityMap> {
    if !map.validate() {
        return None;
    }
    let (w, h) = (map.width as usize, map.height as usize);
    let median = map.median_disparity().unwrap_or(0.0) as f32;
    let mut out = map.clone();
    for y in 0..h {
        let row = y * w;
        let valid_xs: Vec<usize> = (0..w).filter(|&x| map.valid[row + x]).collect();
        if valid_xs.is_empty() {
            for x in 0..w {
                out.disparity[row + x] = median;
            }
            continue;
        }
        // Two-pointer sweep: rescanning valid_xs per invalid
        // pixel was quadratic on alternating rows.
        let mut next_valid = 0usize;
        for x in 0..w {
            while next_valid < valid_xs.len() && valid_xs[next_valid] <= x {
                next_valid += 1;
            }
            if map.valid[row + x] {
                continue;
            }
            let before = next_valid.checked_sub(1).map(|i| valid_xs[i]);
            let after = valid_xs.get(next_valid).copied();
            out.disparity[row + x] = match (before, after) {
                (Some(a), Some(b)) => {
                    let t = (x - a) as f32 / (b - a) as f32;
                    map.disparity[row + a] * (1.0 - t) + map.disparity[row + b] * t
                }
                (Some(a), None) => map.disparity[row + a],
                (None, Some(b)) => map.disparity[row + b],
                (None, None) => median,
            };
        }
    }
    Some(out)
}

/// Metric depth `Z = f * B / d` per pixel (same length unit
/// as `baseline` when `focal_px` is in pixels). Invalid or
/// zero-disparity pixels yield 0 (unknown / at infinity).
pub fn depth_from_disparity(map: &DisparityMap, focal_px: f64, baseline: f64) -> Option<Vec<f32>> {
    if !map.validate()
        || !focal_px.is_finite()
        || !baseline.is_finite()
        || focal_px <= 0.0
        || focal_px > 1.0e7
        || baseline <= 0.0
        || baseline > 1.0e6
    {
        return None;
    }
    // Finite inputs must not yield infinite depth: a
    // subnormal disparity at the focal/baseline caps
    // overflowed f32 (proof round 14).
    let mut out = Vec::with_capacity(map.disparity.len());
    for (&d, &v) in map.disparity.iter().zip(&map.valid) {
        if v && d > 0.0 {
            let z = focal_px * baseline / d as f64;
            if !z.is_finite() || z > f32::MAX as f64 {
                return None;
            }
            out.push(z as f32);
        } else {
            out.push(0.0);
        }
    }
    Some(out)
}

/// Render a disparity map as a grayscale canvas scaled by
/// `max_disparity`; invalid pixels render black.
pub fn disparity_canvas(map: &DisparityMap, max_disparity: f64) -> Option<Canvas> {
    if !map.validate() || !max_disparity.is_finite() || max_disparity <= 0.0 {
        return None;
    }
    let values: Vec<f64> = map
        .disparity
        .iter()
        .zip(&map.valid)
        .map(|(&d, &v)| {
            if v {
                255.0 * (d as f64 / max_disparity).clamp(0.0, 1.0)
            } else {
                0.0
            }
        })
        .collect();
    gray_canvas(map.width as usize, map.height as usize, &values)
}

/// Red/cyan anaglyph: red channel from the left image,
/// green/blue from the right. Viewed through red/cyan glasses
/// the pair fuses into a stereo image.
pub fn anaglyph(left: &Canvas, right: &Canvas) -> Option<Canvas> {
    let (w, h) = valid_pair(left, right)?;
    let pixels: Vec<u32> = left
        .pixels
        .iter()
        .zip(&right.pixels)
        .map(|(&l, &r)| {
            // Premultiplied channels: invisible stored RGB
            // must not become visible opaque colour.
            let lr = premul_rgb(l)[0].round() as u32;
            let rg = premul_rgb(r)[1].round() as u32;
            let rb = premul_rgb(r)[2].round() as u32;
            0xff00_0000 | (lr << 16) | (rg << 8) | rb
        })
        .collect();
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// Summary of a disparity map.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StereoReport {
    pub valid_fraction: f64,
    pub median_disparity: f64,
    pub mean_disparity: f64,
    pub max_disparity: f64,
    pub mean_confidence: f64,
}

pub fn stereo_report(map: &DisparityMap) -> Option<StereoReport> {
    if !map.validate() {
        return None;
    }
    let mut sum = 0f64;
    let mut max = 0f64;
    let mut count = 0usize;
    for (&d, &v) in map.disparity.iter().zip(&map.valid) {
        if v {
            sum += d as f64;
            max = max.max(d as f64);
            count += 1;
        }
    }
    // No valid pixels is no evidence: a report of 0.0
    // disparity is indistinguishable from genuine zero
    // disparity (proof16).
    if count == 0 {
        return None;
    }
    Some(StereoReport {
        valid_fraction: map.valid_fraction()?,
        median_disparity: map.median_disparity()?,
        mean_disparity: sum / count as f64,
        max_disparity: max,
        mean_confidence: map.confidence.iter().map(|&c| c as f64).sum::<f64>()
            / map.confidence.len() as f64,
    })
}

// ---------------------------------------------------------------------
// Reaction-diffusion (Gray-Scott) and cellular automata
// ---------------------------------------------------------------------

/// Gray-Scott parameters. Classic regimes (feed, kill):
/// mitosis (0.0367, 0.0649), coral (0.0545, 0.062),
/// worms (0.078, 0.061), maze (0.029, 0.057),
/// spots (0.035, 0.065), holes (0.039, 0.058).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GrayScottSpec {
    pub feed: f64,
    pub kill: f64,
    /// Diffusion rates; the activator `v` diffuses slower
    /// than the substrate `u`, which is what creates pattern.
    pub du: f64,
    pub dv: f64,
    pub dt: f64,
    pub steps: u32,
}

impl Default for GrayScottSpec {
    fn default() -> Self {
        GrayScottSpec {
            feed: 0.0545,
            kill: 0.062,
            du: 0.16,
            dv: 0.08,
            dt: 1.0,
            steps: 1_000,
        }
    }
}

impl GrayScottSpec {
    fn validate(&self) -> bool {
        [self.feed, self.kill, self.du, self.dv, self.dt]
            .iter()
            .all(|v| v.is_finite())
            && (0.0..=0.2).contains(&self.feed)
            && (0.0..=0.2).contains(&self.kill)
            && self.du > 0.0
            && self.du <= 1.0
            && self.dv > 0.0
            && self.dv <= 1.0
            && self.dt > 0.0
            && self.dt <= 1.0
            && self.steps <= MAX_CA_STEPS
    }
}

/// Two concentration fields after Gray-Scott evolution.
#[derive(Clone, Debug, PartialEq)]
pub struct ReactionField {
    pub width: u32,
    pub height: u32,
    pub u: Vec<f32>,
    pub v: Vec<f32>,
    pub steps_done: u32,
}

impl ReactionField {
    pub fn validate(&self) -> bool {
        let (w, h) = (self.width as usize, self.height as usize);
        w >= 1
            && h >= 1
            && w.checked_mul(h).map_or(false, |n| {
                n <= MAX_LEAP20_PIXELS && n == self.u.len() && n == self.v.len()
            })
            && self
                .u
                .iter()
                .chain(&self.v)
                .all(|x| x.is_finite() && (0.0..=1.0).contains(x))
    }
}

/// 9-point Laplacian (weights 0.2 orthogonal, 0.05 diagonal,
/// -1 centre), toroidal wrap so patterns tile seamlessly.
fn laplacian9(field: &[f64], w: usize, h: usize, x: usize, y: usize) -> f64 {
    let xm = (x + w - 1) % w;
    let xp = (x + 1) % w;
    let ym = (y + h - 1) % h;
    let yp = (y + 1) % h;
    0.2 * (field[y * w + xm] + field[y * w + xp] + field[ym * w + x] + field[yp * w + x])
        + 0.05 * (field[ym * w + xm] + field[ym * w + xp] + field[yp * w + xm] + field[yp * w + xp])
        - field[y * w + x]
}

/// Run the Gray-Scott model
/// `u' = Du*lap(u) - u*v^2 + F*(1-u)`,
/// `v' = Dv*lap(v) + u*v^2 - (F+k)*v`
/// from `u = 1, v = 0` with `seed_spots` randomly placed
/// activator blobs (deterministic for `seed`), concentrations
/// clamped to [0, 1] each step as a numerical safeguard.
pub fn gray_scott(
    width: u32,
    height: u32,
    spec: &GrayScottSpec,
    seed: u64,
    seed_spots: u32,
) -> Option<ReactionField> {
    let (w, h) = (width as usize, height as usize);
    if w < 4 || h < 4 || !spec.validate() || seed_spots > 10_000 {
        return None;
    }
    let n = w.checked_mul(h)?;
    if n > MAX_LEAP20_PIXELS || !work_ok(&[n, spec.steps.max(1) as usize, 9]) {
        return None;
    }
    let mut u = vec![1f64; n];
    let mut v = vec![0f64; n];
    let mut rng = Rng::new(seed);
    for _ in 0..seed_spots {
        let cx = rng.below(w) as i64;
        let cy = rng.below(h) as i64;
        let radius = 2 + rng.below(4) as i64;
        for dy in -radius..=radius {
            for dx in -radius..=radius {
                if dx * dx + dy * dy > radius * radius {
                    continue;
                }
                let x = (cx + dx).rem_euclid(w as i64) as usize;
                let y = (cy + dy).rem_euclid(h as i64) as usize;
                u[y * w + x] = 0.5;
                v[y * w + x] = 0.25 + 0.25 * rng.unit();
            }
        }
    }
    let (mut nu, mut nv) = (vec![0f64; n], vec![0f64; n]);
    for _ in 0..spec.steps {
        for y in 0..h {
            for x in 0..w {
                let i = y * w + x;
                let reaction = u[i] * v[i] * v[i];
                nu[i] = (u[i]
                    + spec.dt
                        * (spec.du * laplacian9(&u, w, h, x, y) - reaction
                            + spec.feed * (1.0 - u[i])))
                    .clamp(0.0, 1.0);
                nv[i] = (v[i]
                    + spec.dt
                        * (spec.dv * laplacian9(&v, w, h, x, y) + reaction
                            - (spec.feed + spec.kill) * v[i]))
                    .clamp(0.0, 1.0);
            }
        }
        std::mem::swap(&mut u, &mut nu);
        std::mem::swap(&mut v, &mut nv);
    }
    Some(ReactionField {
        width,
        height,
        u: u.iter().map(|&x| x as f32).collect(),
        v: v.iter().map(|&x| x as f32).collect(),
        steps_done: spec.steps,
    })
}

/// Pattern statistics of a reaction field.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ReactionReport {
    pub mean_u: f64,
    pub mean_v: f64,
    pub max_v: f64,
    /// Fraction of cells with `v > 0.25` (pattern coverage).
    pub coverage: f64,
    /// True when the activator has (nearly) died out.
    pub extinct: bool,
}

pub fn reaction_report(field: &ReactionField) -> Option<ReactionReport> {
    if !field.validate() {
        return None;
    }
    let n = field.v.len() as f64;
    let max_v = field.v.iter().fold(0f64, |m, &x| m.max(x as f64));
    Some(ReactionReport {
        mean_u: field.u.iter().map(|&x| x as f64).sum::<f64>() / n,
        mean_v: field.v.iter().map(|&x| x as f64).sum::<f64>() / n,
        max_v,
        coverage: field.v.iter().filter(|&&x| x > 0.25).count() as f64 / n,
        extinct: max_v < 0.01,
    })
}

/// Render a reaction field: activator concentration mapped
/// through a deep-teal -> cream ramp.
pub fn render_reaction(field: &ReactionField) -> Option<Canvas> {
    if !field.validate() {
        return None;
    }
    let (w, h) = (field.width as usize, field.height as usize);
    let pixels: Vec<u32> = field
        .v
        .iter()
        .map(|&v| {
            let t = (v as f64 / 0.5).clamp(0.0, 1.0);
            argb(8.0 + t * 240.0, 40.0 + t * 200.0, 60.0 + t * 160.0)
        })
        .collect();
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// A Life-like rule in B/S notation: a dead cell is born when
/// its live-neighbour count is in `birth`; a live cell
/// survives when its count is in `survive`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifeRule {
    pub birth: [bool; 9],
    pub survive: [bool; 9],
}

impl LifeRule {
    /// Parse `"B3/S23"` (Conway), `"B36/S23"` (HighLife),
    /// `"B3678/S34678"` (Day & Night), ... Case-insensitive,
    /// surrounding whitespace tolerated; duplicate digits,
    /// digits above 8, or missing halves are refused.
    pub fn parse(text: &str) -> Option<LifeRule> {
        if text.len() > 32 {
            return None;
        }
        let upper = text.trim().to_ascii_uppercase();
        let (b, s) = upper.split_once('/')?;
        let b = b.strip_prefix('B')?;
        let s = s.strip_prefix('S')?;
        let mut rule = LifeRule {
            birth: [false; 9],
            survive: [false; 9],
        };
        for (digits, table) in [(b, &mut rule.birth), (s, &mut rule.survive)] {
            for ch in digits.chars() {
                let d = ch.to_digit(10)? as usize;
                if d > 8 || table[d] {
                    return None;
                }
                table[d] = true;
            }
        }
        Some(rule)
    }

    pub fn conway() -> LifeRule {
        LifeRule::parse("B3/S23").expect("constant rule parses")
    }

    /// Canonical `"B.../S..."` text.
    pub fn to_text(&self) -> String {
        let mut out = String::from("B");
        for (d, &on) in self.birth.iter().enumerate() {
            if on {
                out.push(char::from_digit(d as u32, 10).unwrap_or('?'));
            }
        }
        out.push_str("/S");
        for (d, &on) in self.survive.iter().enumerate() {
            if on {
                out.push(char::from_digit(d as u32, 10).unwrap_or('?'));
            }
        }
        out
    }
}

/// Result of running a Life-like automaton.
#[derive(Clone, Debug, PartialEq)]
pub struct CaResult {
    pub width: u32,
    pub height: u32,
    pub cells: Vec<bool>,
    /// Live-cell count at generation 0 and after each step.
    pub population_history: Vec<usize>,
    /// Exact period once a previous state repeats (1 = still
    /// life), detected by hashing every generation.
    pub period: Option<usize>,
    pub extinct: bool,
}

impl CaResult {
    pub fn validate(&self) -> bool {
        let (w, h) = (self.width as usize, self.height as usize);
        let Some(n) = w.checked_mul(h) else {
            return false;
        };
        // History, period and extinction must agree with the
        // cells they describe (proof round 6): every history
        // entry is a population of this grid, the last one is
        // the final population, a period fits inside the run,
        // and extinction is exactly a final population of 0.
        w >= 1
            && h >= 1
            && n <= MAX_LEAP20_PIXELS
            && n == self.cells.len()
            && !self.population_history.is_empty()
            && self.population_history.len() <= MAX_CA_STEPS as usize + 1
            && self.population_history.iter().all(|&p| p <= n)
            && self.population_history.last() == Some(&self.population())
            && self
                .period
                .is_none_or(|p| p >= 1 && p < self.population_history.len())
            && self.extinct == (self.population() == 0)
    }

    pub fn population(&self) -> usize {
        self.cells.iter().filter(|&&c| c).count()
    }
}

fn ca_hash(cells: &[bool]) -> u64 {
    // FNV-1a over packed cells plus length.
    let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ cells.len() as u64;
    for chunk in cells.chunks(64) {
        let mut word = 0u64;
        for (i, &c) in chunk.iter().enumerate() {
            if c {
                word |= 1u64 << i;
            }
        }
        hash ^= word;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Run a Life-like automaton for `steps` generations.
/// `wrap` selects toroidal boundaries; otherwise cells outside
/// the grid are permanently dead. Stops early only in the
/// bookkeeping sense: evolution always runs the full count so
/// `cells` is exactly generation `steps`, but period and
/// extinction are recorded when first observed.
pub fn run_life_like(
    width: u32,
    height: u32,
    initial: &[bool],
    rule: &LifeRule,
    steps: u32,
    wrap: bool,
) -> Option<CaResult> {
    let (w, h) = (width as usize, height as usize);
    let n = w.checked_mul(h)?;
    if w < 1 || h < 1 || n > MAX_LEAP20_PIXELS || initial.len() != n || steps > MAX_CA_STEPS {
        return None;
    }
    if !work_ok(&[n, steps.max(1) as usize, 9]) {
        return None;
    }
    let mut cells = initial.to_vec();
    let mut next = vec![false; n];
    let mut history = vec![cells.iter().filter(|&&c| c).count()];
    let mut seen: HashMap<u64, usize> = HashMap::new();
    seen.insert(ca_hash(&cells), 0);
    let mut period = None;
    for generation in 1..=steps as usize {
        for y in 0..h {
            for x in 0..w {
                let mut neighbours = 0usize;
                for dy in -1i64..=1 {
                    for dx in -1i64..=1 {
                        if dx == 0 && dy == 0 {
                            continue;
                        }
                        let (nx, ny) = if wrap {
                            (
                                (x as i64 + dx).rem_euclid(w as i64) as usize,
                                (y as i64 + dy).rem_euclid(h as i64) as usize,
                            )
                        } else {
                            let (nx, ny) = (x as i64 + dx, y as i64 + dy);
                            if nx < 0 || ny < 0 || nx >= w as i64 || ny >= h as i64 {
                                continue;
                            }
                            (nx as usize, ny as usize)
                        };
                        if cells[ny * w + nx] {
                            neighbours += 1;
                        }
                    }
                }
                next[y * w + x] = if cells[y * w + x] {
                    rule.survive[neighbours]
                } else {
                    rule.birth[neighbours]
                };
            }
        }
        std::mem::swap(&mut cells, &mut next);
        history.push(cells.iter().filter(|&&c| c).count());
        if period.is_none() {
            let hash = ca_hash(&cells);
            if let Some(&first) = seen.get(&hash) {
                period = Some(generation - first);
            } else {
                seen.insert(hash, generation);
            }
        }
    }
    let extinct = history.last().map_or(false, |&p| p == 0);
    Some(CaResult {
        width,
        height,
        cells,
        population_history: history,
        period,
        extinct,
    })
}

/// Random soup initial state at the given live density.
pub fn life_soup(width: u32, height: u32, density: f64, seed: u64) -> Option<Vec<bool>> {
    let (w, h) = (width as usize, height as usize);
    let n = w.checked_mul(h)?;
    if w < 1
        || h < 1
        || n > MAX_LEAP20_PIXELS
        || !density.is_finite()
        || !(0.0..=1.0).contains(&density)
    {
        return None;
    }
    let mut rng = Rng::new(seed);
    Some((0..n).map(|_| rng.unit() < density).collect())
}

/// Render cells as a two-colour canvas.
pub fn render_cells(
    width: u32,
    height: u32,
    cells: &[bool],
    alive: u32,
    dead: u32,
) -> Option<Canvas> {
    let (w, h) = (width as usize, height as usize);
    let n = w.checked_mul(h)?;
    if w < 1 || h < 1 || n > MAX_LEAP20_PIXELS || cells.len() != n {
        return None;
    }
    // Alpha-0 colours render as canonical transparent black.
    let canon = |c: u32| if c >> 24 == 0 { 0 } else { c };
    let pixels: Vec<u32> = cells
        .iter()
        .map(|&c| canon(if c { alive } else { dead }))
        .collect();
    Canvas::from_pixels(width, height, pixels)
}

/// Brian's Brain: three states (0 off, 1 on, 2 dying). On
/// cells always become dying, dying cells turn off, and an
/// off cell turns on iff exactly two neighbours are on.
/// Produces diagonal gliders and chaotic growth from soup.
pub fn brians_brain(width: u32, height: u32, initial: &[u8], steps: u32) -> Option<Vec<u8>> {
    let (w, h) = (width as usize, height as usize);
    let n = w.checked_mul(h)?;
    if w < 1
        || h < 1
        || n > MAX_LEAP20_PIXELS
        || initial.len() != n
        || steps > MAX_CA_STEPS
        || initial.iter().any(|&s| s > 2)
        || !work_ok(&[n, steps.max(1) as usize, 9])
    {
        return None;
    }
    let mut cells = initial.to_vec();
    let mut next = vec![0u8; n];
    for _ in 0..steps {
        for y in 0..h {
            for x in 0..w {
                let i = y * w + x;
                next[i] = match cells[i] {
                    1 => 2,
                    2 => 0,
                    _ => {
                        let mut on = 0usize;
                        for dy in -1i64..=1 {
                            for dx in -1i64..=1 {
                                if dx == 0 && dy == 0 {
                                    continue;
                                }
                                let nx = (x as i64 + dx).rem_euclid(w as i64) as usize;
                                let ny = (y as i64 + dy).rem_euclid(h as i64) as usize;
                                if cells[ny * w + nx] == 1 {
                                    on += 1;
                                }
                            }
                        }
                        if on == 2 {
                            1
                        } else {
                            0
                        }
                    }
                };
            }
        }
        std::mem::swap(&mut cells, &mut next);
    }
    Some(cells)
}

/// Cyclic cellular automaton (Greenberg-Hastings): each cell
/// holds a state in `0..states`; it advances to the next
/// state (mod `states`) when at least `threshold` neighbours
/// already hold that next state. From random initial states
/// this self-organises into rotating spiral waves.
pub fn cyclic_ca(
    width: u32,
    height: u32,
    states: u8,
    threshold: u8,
    steps: u32,
    seed: u64,
) -> Option<Vec<u8>> {
    let (w, h) = (width as usize, height as usize);
    let n = w.checked_mul(h)?;
    if w < 1
        || h < 1
        || n > MAX_LEAP20_PIXELS
        || !(2..=64).contains(&states)
        || threshold < 1
        || threshold > 8
        || steps > MAX_CA_STEPS
        || !work_ok(&[n, steps.max(1) as usize, 9])
    {
        return None;
    }
    let mut rng = Rng::new(seed);
    let mut cells: Vec<u8> = (0..n).map(|_| rng.below(states as usize) as u8).collect();
    let mut next = vec![0u8; n];
    for _ in 0..steps {
        for y in 0..h {
            for x in 0..w {
                let i = y * w + x;
                let want = (cells[i] + 1) % states;
                let mut count = 0u8;
                for dy in -1i64..=1 {
                    for dx in -1i64..=1 {
                        if dx == 0 && dy == 0 {
                            continue;
                        }
                        let nx = (x as i64 + dx).rem_euclid(w as i64) as usize;
                        let ny = (y as i64 + dy).rem_euclid(h as i64) as usize;
                        if cells[ny * w + nx] == want {
                            count += 1;
                        }
                    }
                }
                next[i] = if count >= threshold { want } else { cells[i] };
            }
        }
        std::mem::swap(&mut cells, &mut next);
    }
    Some(cells)
}

/// HSV (h, s, v in [0, 1]) to RGB in [0, 1].
fn hsv_rgb(h: f64, s: f64, v: f64) -> (f64, f64, f64) {
    let h = h.rem_euclid(1.0) * 6.0;
    let i = h.floor() as i64;
    let f = h - i as f64;
    let (p, q, t) = (v * (1.0 - s), v * (1.0 - s * f), v * (1.0 - s * (1.0 - f)));
    match i.rem_euclid(6) {
        0 => (v, t, p),
        1 => (q, v, p),
        2 => (p, v, t),
        3 => (p, q, v),
        4 => (t, p, v),
        _ => (v, p, q),
    }
}

// ---------------------------------------------------------------------
// Isosurfaces: SDF volumes + marching tetrahedra
// ---------------------------------------------------------------------

/// A regular scalar volume, row-major with x fastest:
/// `values[(z * height + y) * width + x]`, samples spaced
/// `spacing` world units apart starting at the origin.
#[derive(Clone, Debug, PartialEq)]
pub struct ScalarField {
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub spacing: f32,
    pub values: Vec<f32>,
}

impl ScalarField {
    pub fn validate(&self) -> bool {
        let (w, h, d) = (
            self.width as usize,
            self.height as usize,
            self.depth as usize,
        );
        w >= 2
            && h >= 2
            && d >= 2
            && self.spacing.is_finite()
            && self.spacing > 0.0
            && w.checked_mul(h)
                .and_then(|n| n.checked_mul(d))
                .map_or(false, |n| n <= MAX_VOLUME_VOXELS && n == self.values.len())
            && self.values.iter().all(|v| v.is_finite())
    }

    fn at(&self, x: usize, y: usize, z: usize) -> f32 {
        self.values[(z * self.height as usize + y) * self.width as usize + x]
    }

    /// Trilinear sample at world coordinates (clamped to the
    /// volume bounds).
    pub fn sample(&self, p: [f64; 3]) -> Option<f64> {
        if !self.validate() || p.iter().any(|v| !v.is_finite()) {
            return None;
        }
        Some(self.sample_unchecked(p))
    }

    fn sample_unchecked(&self, p: [f64; 3]) -> f64 {
        let dims = [self.width, self.height, self.depth];
        let mut lo = [0usize; 3];
        let mut frac = [0f64; 3];
        for axis in 0..3 {
            let g = (p[axis] / self.spacing as f64).clamp(0.0, (dims[axis] - 1) as f64);
            let i = g.floor() as usize;
            lo[axis] = i.min(dims[axis] as usize - 2);
            frac[axis] = (g - lo[axis] as f64).clamp(0.0, 1.0);
        }
        let mut acc = 0f64;
        for dz in 0..2 {
            for dy in 0..2 {
                for dx in 0..2 {
                    let weight = (if dx == 1 { frac[0] } else { 1.0 - frac[0] })
                        * (if dy == 1 { frac[1] } else { 1.0 - frac[1] })
                        * (if dz == 1 { frac[2] } else { 1.0 - frac[2] });
                    acc += weight * self.at(lo[0] + dx, lo[1] + dy, lo[2] + dz) as f64;
                }
            }
        }
        acc
    }

    /// Numerical gradient at a world point (central
    /// differences of the trilinear interpolant).
    pub fn gradient(&self, p: [f64; 3]) -> Option<[f64; 3]> {
        if !self.validate() || p.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let grad = self.gradient_unchecked(p);
        grad.iter().all(|v| v.is_finite()).then_some(grad)
    }

    fn gradient_unchecked(&self, p: [f64; 3]) -> [f64; 3] {
        let e = self.spacing as f64 * 0.5;
        let mut grad = [0f64; 3];
        for axis in 0..3 {
            let mut plus = p;
            let mut minus = p;
            plus[axis] += e;
            minus[axis] -= e;
            grad[axis] = (self.sample_unchecked(plus) - self.sample_unchecked(minus)) / (2.0 * e);
        }
        grad
    }
}

/// Analytic signed-distance primitives (negative inside).
#[derive(Clone, Debug, PartialEq)]
pub enum SdfShape {
    Sphere {
        center: [f64; 3],
        radius: f64,
    },
    /// Torus around the Y axis through `center`: `ring` is the
    /// distance from the axis to the tube centre, `tube` the
    /// tube radius.
    Torus {
        center: [f64; 3],
        ring: f64,
        tube: f64,
    },
    /// Axis-aligned box with half-extents, optionally rounded.
    RoundedBox {
        center: [f64; 3],
        half: [f64; 3],
        rounding: f64,
    },
    /// Capsule around segment `a`-`b`.
    Capsule {
        a: [f64; 3],
        b: [f64; 3],
        radius: f64,
    },
}

impl SdfShape {
    fn validate(&self) -> bool {
        let finite3 = |p: &[f64; 3]| p.iter().all(|v| v.is_finite() && v.abs() <= 1.0e6);
        match self {
            SdfShape::Sphere { center, radius } => {
                finite3(center) && radius.is_finite() && *radius > 0.0 && *radius <= 1.0e6
            }
            SdfShape::Torus { center, ring, tube } => {
                finite3(center)
                    && ring.is_finite()
                    && tube.is_finite()
                    && *ring > 0.0
                    && *tube > 0.0
                    && *ring <= 1.0e6
                    && *tube <= 1.0e6
            }
            SdfShape::RoundedBox {
                center,
                half,
                rounding,
            } => {
                finite3(center)
                    && finite3(half)
                    && half.iter().all(|&v| v > 0.0)
                    && rounding.is_finite()
                    && *rounding >= 0.0
                    && *rounding <= 1.0e6
            }
            SdfShape::Capsule { a, b, radius } => {
                finite3(a) && finite3(b) && radius.is_finite() && *radius > 0.0 && *radius <= 1.0e6
            }
        }
    }

    /// Signed distance at `p` (exact for all four shapes).
    pub fn distance(&self, p: [f64; 3]) -> Option<f64> {
        if !self.validate() || p.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let d = self.distance_unchecked(p);
        // Representable distances stay finite via hypot
        // norms below; anything still non-finite refuses
        // instead of Some(inf) (proof16).
        d.is_finite().then_some(d)
    }

    fn distance_unchecked(&self, p: [f64; 3]) -> f64 {
        match self {
            SdfShape::Sphere { center, radius } => {
                let d = [p[0] - center[0], p[1] - center[1], p[2] - center[2]];
                d[0].hypot(d[1]).hypot(d[2]) - radius
            }
            SdfShape::Torus { center, ring, tube } => {
                let dx = p[0] - center[0];
                let dy = p[1] - center[1];
                let dz = p[2] - center[2];
                let q = dx.hypot(dz) - ring;
                q.hypot(dy) - tube
            }
            SdfShape::RoundedBox {
                center,
                half,
                rounding,
            } => {
                let q = [
                    (p[0] - center[0]).abs() - half[0],
                    (p[1] - center[1]).abs() - half[1],
                    (p[2] - center[2]).abs() - half[2],
                ];
                let outside = q[0].max(0.0).hypot(q[1].max(0.0)).hypot(q[2].max(0.0));
                let inside = q[0].max(q[1]).max(q[2]).min(0.0);
                outside + inside - rounding
            }
            SdfShape::Capsule { a, b, radius } => {
                let pa = [p[0] - a[0], p[1] - a[1], p[2] - a[2]];
                let ba = [b[0] - a[0], b[1] - a[1], b[2] - a[2]];
                // Project via the unit segment direction with
                // pa pre-scaled by its largest component: the
                // raw pa.ba overflowed to inf - inf = NaN for
                // mixed-sign huge queries, refusing a
                // representable distance (proof19).
                let seg_len = ba[0].hypot(ba[1]).hypot(ba[2]);
                let t = if seg_len > 0.0 {
                    let scale = pa[0].abs().max(pa[1].abs()).max(pa[2].abs());
                    if scale == 0.0 {
                        0.0
                    } else {
                        let proj = (pa[0] / scale * (ba[0] / seg_len)
                            + pa[1] / scale * (ba[1] / seg_len)
                            + pa[2] / scale * (ba[2] / seg_len))
                            * scale;
                        (proj / seg_len).clamp(0.0, 1.0)
                    }
                } else {
                    0.0
                };
                let d = [pa[0] - ba[0] * t, pa[1] - ba[1] * t, pa[2] - ba[2] * t];
                d[0].hypot(d[1]).hypot(d[2]) - radius
            }
        }
    }
}

/// Polynomial smooth-minimum (Quilez): blends two distance
/// fields with a fillet of radius `k`; `k = 0` is the plain
/// union minimum. This is the metaball blend.
pub fn smooth_min(a: f64, b: f64, k: f64) -> Option<f64> {
    if !a.is_finite() || !b.is_finite() || !k.is_finite() || k < 0.0 {
        return None;
    }
    if k == 0.0 {
        return Some(a.min(b));
    }
    let h = (0.5 + 0.5 * (b - a) / k).clamp(0.0, 1.0);
    Some(b * (1.0 - h) + a * h - k * h * (1.0 - h))
}

/// Sample a union of SDF shapes (smooth-blended with
/// `blend_k`, 0 = hard union) into a scalar volume whose
/// samples start at `origin`.
pub fn sdf_volume(
    width: u32,
    height: u32,
    depth: u32,
    spacing: f32,
    origin: [f64; 3],
    shapes: &[SdfShape],
    blend_k: f64,
) -> Option<ScalarField> {
    let (w, h, d) = (width as usize, height as usize, depth as usize);
    if w < 2
        || h < 2
        || d < 2
        || shapes.is_empty()
        || shapes.len() > MAX_SDF_PRIMITIVES
        || !spacing.is_finite()
        || spacing <= 0.0
        || origin.iter().any(|v| !v.is_finite() || v.abs() > 1.0e6)
        || !blend_k.is_finite()
        || blend_k < 0.0
        || shapes.iter().any(|s| !s.validate())
    {
        return None;
    }
    let n = w.checked_mul(h)?.checked_mul(d)?;
    if n > MAX_VOLUME_VOXELS || !work_ok(&[n, shapes.len()]) {
        return None;
    }
    let mut values = vec![0f32; n];
    for z in 0..d {
        for y in 0..h {
            for x in 0..w {
                let p = [
                    origin[0] + x as f64 * spacing as f64,
                    origin[1] + y as f64 * spacing as f64,
                    origin[2] + z as f64 * spacing as f64,
                ];
                let mut dist = f64::INFINITY;
                for shape in shapes {
                    let sd = shape.distance_unchecked(p);
                    dist = if dist.is_infinite() {
                        sd
                    } else {
                        smooth_min(dist, sd, blend_k)?
                    };
                }
                // Huge spacing/origin distances overflow f32:
                // refuse rather than return a field that fails
                // its own validate().
                let value = dist as f32;
                if !value.is_finite() {
                    return None;
                }
                values[(z * h + y) * w + x] = value;
            }
        }
    }
    // Shift so sample (0,0,0) is the world origin of the mesh:
    // vertices are emitted in grid coordinates times spacing,
    // and `origin` only chose where the field was sampled.
    Some(ScalarField {
        width,
        height,
        depth,
        spacing,
        values,
    })
}

/// A welded triangle mesh extracted from a scalar field.
#[derive(Clone, Debug, PartialEq)]
pub struct IsoMesh {
    pub vertices: Vec<[f32; 3]>,
    pub faces: Vec<[u32; 3]>,
}

impl IsoMesh {
    pub fn validate(&self) -> bool {
        let nv = self.vertices.len();
        nv <= MAX_VOLUME_VOXELS * 2
            && self.faces.len() <= MAX_VOLUME_VOXELS * 4
            && self
                .vertices
                .iter()
                .all(|v| v.iter().all(|c| c.is_finite()))
            && self
                .faces
                .iter()
                .all(|f| f.iter().all(|&i| (i as usize) < nv))
    }

    /// Total triangle area.
    pub fn surface_area(&self) -> Option<f64> {
        if !self.validate() {
            return None;
        }
        let mut area = 0f64;
        for f in &self.faces {
            area += triangle_area(
                self.vertices[f[0] as usize],
                self.vertices[f[1] as usize],
                self.vertices[f[2] as usize],
            );
        }
        area.is_finite().then_some(area)
    }

    /// Enclosed volume by the divergence theorem,
    /// `V = sum dot(a, cross(b, c)) / 6`. Signed: positive
    /// when windings face outward, as
    /// [`marching_tetrahedra`] orients them.
    pub fn signed_volume(&self) -> Option<f64> {
        if !self.validate() {
            return None;
        }
        let mut volume = 0f64;
        for f in &self.faces {
            let a = self.vertices[f[0] as usize];
            let b = self.vertices[f[1] as usize];
            let c = self.vertices[f[2] as usize];
            let cross = [
                b[1] as f64 * c[2] as f64 - b[2] as f64 * c[1] as f64,
                b[2] as f64 * c[0] as f64 - b[0] as f64 * c[2] as f64,
                b[0] as f64 * c[1] as f64 - b[1] as f64 * c[0] as f64,
            ];
            volume +=
                (a[0] as f64 * cross[0] + a[1] as f64 * cross[1] + a[2] as f64 * cross[2]) / 6.0;
        }
        volume.is_finite().then_some(volume)
    }

    /// Euler characteristic `V - E + F` (2 for a sphere-like
    /// closed surface, 0 for a torus). Meaningful only for the
    /// welded meshes [`marching_tetrahedra`] produces.
    pub fn euler_characteristic(&self) -> Option<i64> {
        if !self.validate() {
            return None;
        }
        let mut edges: HashSet<(u32, u32)> = HashSet::new();
        for f in &self.faces {
            for k in 0..3 {
                let (a, b) = (f[k], f[(k + 1) % 3]);
                edges.insert(if a < b { (a, b) } else { (b, a) });
            }
        }
        Some(self.vertices.len() as i64 - edges.len() as i64 + self.faces.len() as i64)
    }

    /// Axis-aligned bounds `(min, max)`, if any vertices.
    pub fn bounds(&self) -> Option<([f64; 3], [f64; 3])> {
        if !self.validate() || self.vertices.is_empty() {
            return None;
        }
        let mut lo = [f64::INFINITY; 3];
        let mut hi = [f64::NEG_INFINITY; 3];
        for v in &self.vertices {
            for axis in 0..3 {
                lo[axis] = lo[axis].min(v[axis] as f64);
                hi[axis] = hi[axis].max(v[axis] as f64);
            }
        }
        Some((lo, hi))
    }

    /// Area-weighted centroid of the surface.
    pub fn centroid(&self) -> Option<[f64; 3]> {
        if !self.validate() || self.faces.is_empty() {
            return None;
        }
        let mut acc = [0f64; 3];
        let mut total = 0f64;
        for f in &self.faces {
            let (a, b, c) = (
                self.vertices[f[0] as usize],
                self.vertices[f[1] as usize],
                self.vertices[f[2] as usize],
            );
            let area = triangle_area(a, b, c);
            for axis in 0..3 {
                acc[axis] += area * (a[axis] as f64 + b[axis] as f64 + c[axis] as f64) / 3.0;
            }
            total += area;
        }
        if total <= 0.0 || !total.is_finite() {
            return None;
        }
        let centroid = [acc[0] / total, acc[1] / total, acc[2] / total];
        centroid.iter().all(|v| v.is_finite()).then_some(centroid)
    }
}

fn triangle_area(a: [f32; 3], b: [f32; 3], c: [f32; 3]) -> f64 {
    let u = [
        b[0] as f64 - a[0] as f64,
        b[1] as f64 - a[1] as f64,
        b[2] as f64 - a[2] as f64,
    ];
    let v = [
        c[0] as f64 - a[0] as f64,
        c[1] as f64 - a[1] as f64,
        c[2] as f64 - a[2] as f64,
    ];
    let cross = [
        u[1] * v[2] - u[2] * v[1],
        u[2] * v[0] - u[0] * v[2],
        u[0] * v[1] - u[1] * v[0],
    ];
    0.5 * (cross[0] * cross[0] + cross[1] * cross[1] + cross[2] * cross[2]).sqrt()
}

/// Kuhn subdivision of a cube into 6 tetrahedra around the
/// (0,0,0)-(1,1,1) body diagonal; corner indices are
/// `dx + 2*dy + 4*dz`. The same orientation in every cube
/// makes face diagonals agree between neighbours, so the
/// welded mesh is crack-free.
const KUHN_TETS: [[usize; 4]; 6] = [
    [0, 1, 3, 7],
    [0, 1, 5, 7],
    [0, 2, 3, 7],
    [0, 2, 6, 7],
    [0, 4, 5, 7],
    [0, 4, 6, 7],
];

/// Extract the `iso` level set (`value < iso` is inside) as a
/// welded triangle mesh by marching tetrahedra. Vertices are
/// shared across tetrahedra via the grid edge they lie on,
/// and each triangle is wound so its normal points along the
/// field gradient (outward for SDFs at iso 0).
pub fn marching_tetrahedra(field: &ScalarField, iso: f64) -> Option<IsoMesh> {
    if !field.validate() || !iso.is_finite() {
        return None;
    }
    let (w, h, d) = (
        field.width as usize,
        field.height as usize,
        field.depth as usize,
    );
    if !work_ok(&[(w - 1) * (h - 1) * (d - 1), 6]) {
        return None;
    }
    let spacing = field.spacing as f64;
    let corner_offset = |c: usize| -> (usize, usize, usize) { (c & 1, (c >> 1) & 1, (c >> 2) & 1) };
    let mut vertices: Vec<[f32; 3]> = Vec::new();
    let mut faces: Vec<[u32; 3]> = Vec::new();
    // Weld map: sorted pair of global sample indices -> vertex.
    let mut weld: HashMap<(usize, usize), u32> = HashMap::new();

    let edge_vertex = |a_idx: usize,
                       a_pos: [f64; 3],
                       a_val: f64,
                       b_idx: usize,
                       b_pos: [f64; 3],
                       b_val: f64,
                       vertices: &mut Vec<[f32; 3]>,
                       weld: &mut HashMap<(usize, usize), u32>|
     -> u32 {
        let key = if a_idx < b_idx {
            (a_idx, b_idx)
        } else {
            (b_idx, a_idx)
        };
        if let Some(&id) = weld.get(&key) {
            return id;
        }
        let denom = b_val - a_val;
        let t = if denom.abs() > 1.0e-12 {
            ((iso - a_val) / denom).clamp(0.0, 1.0)
        } else {
            0.5
        };
        let pos = [
            (a_pos[0] + t * (b_pos[0] - a_pos[0])) as f32,
            (a_pos[1] + t * (b_pos[1] - a_pos[1])) as f32,
            (a_pos[2] + t * (b_pos[2] - a_pos[2])) as f32,
        ];
        let id = vertices.len() as u32;
        vertices.push(pos);
        weld.insert(key, id);
        id
    };

    for z in 0..d - 1 {
        for y in 0..h - 1 {
            for x in 0..w - 1 {
                // Gather the 8 cube corners.
                let mut idx = [0usize; 8];
                let mut pos = [[0f64; 3]; 8];
                let mut val = [0f64; 8];
                for c in 0..8 {
                    let (dx, dy, dz) = corner_offset(c);
                    let (cx, cy, cz) = (x + dx, y + dy, z + dz);
                    idx[c] = (cz * h + cy) * w + cx;
                    pos[c] = [
                        cx as f64 * spacing,
                        cy as f64 * spacing,
                        cz as f64 * spacing,
                    ];
                    val[c] = field.at(cx, cy, cz) as f64;
                }
                for tet in KUHN_TETS {
                    let inside: Vec<usize> =
                        tet.iter().copied().filter(|&c| val[c] < iso).collect();
                    let outside: Vec<usize> =
                        tet.iter().copied().filter(|&c| val[c] >= iso).collect();
                    if inside.is_empty() || outside.is_empty() {
                        continue;
                    }
                    // Crossing point on every inside-outside edge.
                    let mut cross: HashMap<(usize, usize), u32> = HashMap::new();
                    for &i in &inside {
                        for &o in &outside {
                            let id = edge_vertex(
                                idx[i],
                                pos[i],
                                val[i],
                                idx[o],
                                pos[o],
                                val[o],
                                &mut vertices,
                                &mut weld,
                            );
                            cross.insert((i, o), id);
                        }
                    }
                    let mut tris: Vec<[u32; 3]> = Vec::new();
                    match (inside.len(), outside.len()) {
                        (1, 3) => {
                            let i = inside[0];
                            tris.push([
                                cross[&(i, outside[0])],
                                cross[&(i, outside[1])],
                                cross[&(i, outside[2])],
                            ]);
                        }
                        (3, 1) => {
                            let o = outside[0];
                            tris.push([
                                cross[&(inside[0], o)],
                                cross[&(inside[1], o)],
                                cross[&(inside[2], o)],
                            ]);
                        }
                        (2, 2) => {
                            // Quad a-c, a-d, b-d, b-c split on a
                            // diagonal; both triangles share it.
                            let (a, b) = (inside[0], inside[1]);
                            let (c, dd) = (outside[0], outside[1]);
                            let (ac, ad, bc, bd) = (
                                cross[&(a, c)],
                                cross[&(a, dd)],
                                cross[&(b, c)],
                                cross[&(b, dd)],
                            );
                            tris.push([ac, ad, bd]);
                            tris.push([ac, bd, bc]);
                        }
                        _ => {}
                    }
                    for mut tri in tris {
                        // Orient along the field gradient.
                        let pts: Vec<[f64; 3]> = tri
                            .iter()
                            .map(|&id| {
                                let v = vertices[id as usize];
                                [v[0] as f64, v[1] as f64, v[2] as f64]
                            })
                            .collect();
                        let centroid = [
                            (pts[0][0] + pts[1][0] + pts[2][0]) / 3.0,
                            (pts[0][1] + pts[1][1] + pts[2][1]) / 3.0,
                            (pts[0][2] + pts[1][2] + pts[2][2]) / 3.0,
                        ];
                        let u = [
                            pts[1][0] - pts[0][0],
                            pts[1][1] - pts[0][1],
                            pts[1][2] - pts[0][2],
                        ];
                        let v = [
                            pts[2][0] - pts[0][0],
                            pts[2][1] - pts[0][1],
                            pts[2][2] - pts[0][2],
                        ];
                        let normal = [
                            u[1] * v[2] - u[2] * v[1],
                            u[2] * v[0] - u[0] * v[2],
                            u[0] * v[1] - u[1] * v[0],
                        ];
                        let grad = field.gradient_unchecked(centroid);
                        if normal[0] * grad[0] + normal[1] * grad[1] + normal[2] * grad[2] < 0.0 {
                            tri.swap(1, 2);
                        }
                        if tri[0] != tri[1] && tri[1] != tri[2] && tri[0] != tri[2] {
                            faces.push(tri);
                        }
                        // Output must satisfy IsoMesh::validate
                        // caps; a checkerboard field otherwise
                        // returns a mesh that fails its own
                        // validation after unbounded allocation.
                        if faces.len() > MAX_VOLUME_VOXELS * 4
                            || vertices.len() > MAX_VOLUME_VOXELS * 2
                        {
                            return None;
                        }
                    }
                }
            }
        }
    }
    let mesh = IsoMesh { vertices, faces };
    // Extreme spacing interpolated vertices past f32::MAX
    // to inf: never emit a mesh validate() rejects
    // (proof round 14).
    mesh.validate().then_some(mesh)
}

/// Orthographic shaded render of an iso mesh (view along -Z,
/// larger Z nearer), flat shading from a fixed light, fitted
/// to the canvas with a small margin. Background is dark.
pub fn render_iso_mesh(mesh: &IsoMesh, width: u32, height: u32) -> Option<Canvas> {
    let (w, h) = (width as usize, height as usize);
    if !mesh.validate() || w < 1 || h < 1 || w.checked_mul(h)? > MAX_LEAP20_PIXELS {
        return None;
    }
    if !work_ok(&[mesh.faces.len().max(1), 64]) {
        return None;
    }
    let mut pixels = vec![0xff10_1418u32; w * h];
    let (lo, hi) = match mesh.bounds() {
        Some(b) => b,
        None => return Canvas::from_pixels(width, height, pixels),
    };
    let span_x = (hi[0] - lo[0]).max(1.0e-9);
    let span_y = (hi[1] - lo[1]).max(1.0e-9);
    let scale = ((w as f64 * 0.92) / span_x).min((h as f64 * 0.92) / span_y);
    let project = |v: [f32; 3]| -> (f64, f64, f64) {
        (
            (v[0] as f64 - lo[0]) * scale + (w as f64 - span_x * scale) / 2.0,
            // Flip Y so +Y is up.
            h as f64 - ((v[1] as f64 - lo[1]) * scale + (h as f64 - span_y * scale) / 2.0),
            v[2] as f64,
        )
    };
    let light = {
        let l = [0.45f64, 0.65, 0.62];
        let n = (l[0] * l[0] + l[1] * l[1] + l[2] * l[2]).sqrt();
        [l[0] / n, l[1] / n, l[2] / n]
    };
    let mut zbuf = vec![f64::NEG_INFINITY; w * h];
    // Cumulative raster budget: per-face bbox checks alone
    // let many duplicate faces each scan the canvas.
    let mut raster_budget = MAX_LEAP20_WORK;
    for f in &mesh.faces {
        let a3 = mesh.vertices[f[0] as usize];
        let b3 = mesh.vertices[f[1] as usize];
        let c3 = mesh.vertices[f[2] as usize];
        let u = [
            b3[0] as f64 - a3[0] as f64,
            b3[1] as f64 - a3[1] as f64,
            b3[2] as f64 - a3[2] as f64,
        ];
        let v = [
            c3[0] as f64 - a3[0] as f64,
            c3[1] as f64 - a3[1] as f64,
            c3[2] as f64 - a3[2] as f64,
        ];
        let normal = [
            u[1] * v[2] - u[2] * v[1],
            u[2] * v[0] - u[0] * v[2],
            u[0] * v[1] - u[1] * v[0],
        ];
        let nl = (normal[0] * normal[0] + normal[1] * normal[1] + normal[2] * normal[2]).sqrt();
        if nl <= 0.0 {
            continue;
        }
        let diffuse = ((normal[0] * light[0] + normal[1] * light[1] + normal[2] * light[2]) / nl)
            .clamp(0.0, 1.0);
        let shade = 0.18 + 0.82 * diffuse;
        let color = argb(
            70.0 * shade + 40.0,
            150.0 * shade + 30.0,
            210.0 * shade + 20.0,
        );
        let (ax, ay, az) = project(a3);
        let (bx, by, bz) = project(b3);
        let (cx, cy, cz) = project(c3);
        let denom = (by - cy) * (ax - cx) + (cx - bx) * (ay - cy);
        if denom.abs() < 1.0e-12 {
            continue;
        }
        let min_x = ax.min(bx).min(cx).floor().max(0.0) as i64;
        let max_x = ax.max(bx).max(cx).ceil().min(w as f64 - 1.0) as i64;
        let min_y = ay.min(by).min(cy).floor().max(0.0) as i64;
        let max_y = ay.max(by).max(cy).ceil().min(h as f64 - 1.0) as i64;
        if max_x < min_x || max_y < min_y {
            continue;
        }
        let bbox = (max_x - min_x + 1) as usize * (max_y - min_y + 1) as usize;
        if bbox > raster_budget {
            return None;
        }
        raster_budget -= bbox;
        for py in min_y..=max_y {
            for px in min_x..=max_x {
                let (fx, fy) = (px as f64 + 0.5, py as f64 + 0.5);
                let w0 = ((by - cy) * (fx - cx) + (cx - bx) * (fy - cy)) / denom;
                let w1 = ((cy - ay) * (fx - cx) + (ax - cx) * (fy - cy)) / denom;
                let w2 = 1.0 - w0 - w1;
                if w0 < 0.0 || w1 < 0.0 || w2 < 0.0 {
                    continue;
                }
                let z = w0 * az + w1 * bz + w2 * cz;
                let i = py as usize * w + px as usize;
                if z > zbuf[i] {
                    zbuf[i] = z;
                    pixels[i] = color;
                }
            }
        }
    }
    Canvas::from_pixels(width, height, pixels)
}

// ---------------------------------------------------------------------
// Tomography: Radon transform + filtered back-projection
// ---------------------------------------------------------------------

/// A sinogram: line integrals of an image along lines with
/// unit normal `(cos theta, sin theta)` at signed distance
/// `s` from the image centre. `values[angle * bins + bin]`,
/// bin centres at `s = bin - (bins - 1) / 2` pixels. Angles
/// are `k * pi / angles` for `k in 0..angles` (theta and
/// theta + pi give the same lines with s negated, so half a
/// turn suffices).
#[derive(Clone, Debug, PartialEq)]
pub struct Sinogram {
    pub angles: u32,
    pub bins: u32,
    pub values: Vec<f64>,
    /// Source image size the projections came from.
    pub source_width: u32,
    pub source_height: u32,
}

impl Sinogram {
    pub fn validate(&self) -> bool {
        let (a, b) = (self.angles as usize, self.bins as usize);
        // Bins and value range are producer invariants: bins
        // is ceil(diagonal)+1 for the source size, and a
        // line integral of a [0,1] field lies in
        // [0, diagonal+2]. A forged sinogram outside them
        // back-projected to inf (proof round 14).
        let diag =
            ((self.source_width as f64).powi(2) + (self.source_height as f64).powi(2)).sqrt();
        a >= 1
            && a <= MAX_RADON_ANGLES as usize
            && b >= 1
            && self.source_width >= 1
            && self.source_height >= 1
            && b == diag.ceil() as usize + 1
            && a.checked_mul(b)
                .map_or(false, |n| n <= MAX_LEAP20_PIXELS && n == self.values.len())
            && self
                .values
                .iter()
                .all(|v| v.is_finite() && *v >= 0.0 && *v <= diag + 2.0)
    }

    fn bin_offset(&self) -> f64 {
        (self.bins as f64 - 1.0) / 2.0
    }
}

/// Bilinear sample of a luma field at fractional coordinates,
/// 0 outside.
fn sample_bilinear(field: &[f64], w: usize, h: usize, x: f64, y: f64) -> f64 {
    if x < -0.5 || y < -0.5 || x > w as f64 - 0.5 || y > h as f64 - 0.5 {
        return 0.0;
    }
    let x0 = x.floor();
    let y0 = y.floor();
    let fx = x - x0;
    let fy = y - y0;
    let mut acc = 0f64;
    for (dx, dy, weight) in [
        (0i64, 0i64, (1.0 - fx) * (1.0 - fy)),
        (1, 0, fx * (1.0 - fy)),
        (0, 1, (1.0 - fx) * fy),
        (1, 1, fx * fy),
    ] {
        let sx = x0 as i64 + dx;
        let sy = y0 as i64 + dy;
        if sx >= 0 && sy >= 0 && sx < w as i64 && sy < h as i64 {
            acc += weight * field[sy as usize * w + sx as usize];
        }
    }
    acc
}

/// Radon transform of a canvas's luma (normalised to [0, 1])
/// at `angles` evenly spaced orientations over [0, pi).
/// Each projection integrates along its lines with a 1-pixel
/// step and bilinear interpolation.
pub fn radon_transform(canvas: &Canvas, angles: u32) -> Option<Sinogram> {
    let (w, h) = valid_canvas(canvas)?;
    if angles < 1 || angles > MAX_RADON_ANGLES {
        return None;
    }
    let diag = ((w * w + h * h) as f64).sqrt();
    let bins = diag.ceil() as usize + 1;
    let steps = diag.ceil() as usize + 1;
    // angles x bins x line length.
    if !work_ok(&[angles as usize, bins, steps]) {
        return None;
    }
    let field: Vec<f64> = luma_field(canvas).iter().map(|v| v / 255.0).collect();
    let (cx, cy) = ((w as f64 - 1.0) / 2.0, (h as f64 - 1.0) / 2.0);
    let offset = (bins as f64 - 1.0) / 2.0;
    let mut values = vec![0f64; angles as usize * bins];
    for a in 0..angles as usize {
        let theta = a as f64 * std::f64::consts::PI / angles as f64;
        let (sin_t, cos_t) = theta.sin_cos();
        // Line direction is perpendicular to the normal.
        let (dx, dy) = (-sin_t, cos_t);
        for bin in 0..bins {
            let s = bin as f64 - offset;
            let (px, py) = (cx + s * cos_t, cy + s * sin_t);
            let mut sum = 0f64;
            let half = steps as f64 / 2.0;
            let mut t = -half;
            while t <= half {
                sum += sample_bilinear(&field, w, h, px + t * dx, py + t * dy);
                t += 1.0;
            }
            values[a * bins + bin] = sum;
        }
    }
    Some(Sinogram {
        angles,
        bins: bins as u32,
        values,
        source_width: canvas.width,
        source_height: canvas.height,
    })
}

/// Ramp-filter window for filtered back-projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RampFilter {
    /// Pure |nu| ramp (Ram-Lak): sharpest, most noise.
    RamLak,
    /// |nu| * sinc window: smoother edges.
    SheppLogan,
    /// |nu| * Hann window: smoothest, least ringing.
    Hann,
    /// No filtering: plain back-projection (1/r blur).
    None,
}

/// Naive DFT filter of one projection: zero-pad to a power of
/// two at least twice the length (so the ramp convolution is
/// linear, not circular), multiply by |k|/n times the window,
/// inverse transform. The |k|/n factor is the discrete form
/// of the |nu| ramp at 1-pixel detector spacing.
fn filter_projection(projection: &[f64], filter: RampFilter) -> Vec<f64> {
    let bins = projection.len();
    if filter == RampFilter::None {
        return projection.to_vec();
    }
    let mut n = 1usize;
    while n < bins * 2 {
        n *= 2;
    }
    // Forward DFT (real input).
    let mut re = vec![0f64; n];
    let mut im = vec![0f64; n];
    for k in 0..n {
        let (mut sr, mut si) = (0f64, 0f64);
        for (j, &p) in projection.iter().enumerate() {
            let angle = -std::f64::consts::TAU * (k * j) as f64 / n as f64;
            let (s, c) = angle.sin_cos();
            sr += p * c;
            si += p * s;
        }
        // Signed frequency index.
        let signed = if k <= n / 2 {
            k as f64
        } else {
            k as f64 - n as f64
        };
        let frac = signed.abs() / (n as f64 / 2.0); // 0..1 of Nyquist
        let window = match filter {
            RampFilter::RamLak => 1.0,
            RampFilter::SheppLogan => {
                if frac < 1.0e-12 {
                    1.0
                } else {
                    let x = std::f64::consts::PI * frac / 2.0;
                    x.sin() / x
                }
            }
            RampFilter::Hann => 0.5 * (1.0 + (std::f64::consts::PI * frac).cos()),
            RampFilter::None => 1.0,
        };
        let gain = signed.abs() / n as f64 * window;
        re[k] = sr * gain;
        im[k] = si * gain;
    }
    // Inverse DFT, real part.
    let mut out = vec![0f64; bins];
    for (j, slot) in out.iter_mut().enumerate() {
        let mut sr = 0f64;
        for k in 0..n {
            let angle = std::f64::consts::TAU * (k * j) as f64 / n as f64;
            let (s, c) = angle.sin_cos();
            sr += re[k] * c - im[k] * s;
        }
        *slot = sr / n as f64;
    }
    out
}

/// Filtered back-projection: reconstruct an image field
/// (row-major, nominal [0, 1] scale matching
/// [`radon_transform`]'s normalised input) at the sinogram's
/// source size. Each output pixel sums the filtered
/// projections at `s = x cos theta + y sin theta` (relative
/// to centre), scaled by `pi / angles`.
pub fn filtered_back_projection(sinogram: &Sinogram, filter: RampFilter) -> Option<Vec<f64>> {
    if !sinogram.validate() {
        return None;
    }
    let (w, h) = (
        sinogram.source_width as usize,
        sinogram.source_height as usize,
    );
    let pixels = w.checked_mul(h)?;
    if pixels > MAX_LEAP20_PIXELS {
        return None;
    }
    let bins = sinogram.bins as usize;
    let mut padded = 1usize;
    while padded < bins * 2 {
        padded *= 2;
    }
    // Filtering: angles x padded^2 (naive DFT); back-projection:
    // pixels x angles.
    if !work_ok(&[sinogram.angles as usize, padded, padded])
        || !work_ok(&[pixels, sinogram.angles as usize])
    {
        return None;
    }
    let filtered: Vec<Vec<f64>> = (0..sinogram.angles as usize)
        .map(|a| filter_projection(&sinogram.values[a * bins..(a + 1) * bins], filter))
        .collect();
    let offset = sinogram.bin_offset();
    let (cx, cy) = ((w as f64 - 1.0) / 2.0, (h as f64 - 1.0) / 2.0);
    let scale = std::f64::consts::PI / sinogram.angles as f64;
    let mut out = vec![0f64; pixels];
    for y in 0..h {
        for x in 0..w {
            let (rx, ry) = (x as f64 - cx, y as f64 - cy);
            let mut sum = 0f64;
            for a in 0..sinogram.angles as usize {
                let theta = a as f64 * std::f64::consts::PI / sinogram.angles as f64;
                let (sin_t, cos_t) = theta.sin_cos();
                let s = rx * cos_t + ry * sin_t + offset;
                // Linear interpolation between detector bins.
                let lo = s.floor();
                let frac = s - lo;
                let i0 = lo as i64;
                let sample = |i: i64| -> f64 {
                    if i >= 0 && (i as usize) < bins {
                        filtered[a][i as usize]
                    } else {
                        0.0
                    }
                };
                sum += sample(i0) * (1.0 - frac) + sample(i0 + 1) * frac;
            }
            out[y * w + x] = sum * scale;
        }
    }
    if out.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(out)
}

/// Reconstruct a canvas from a sinogram (values clamped to
/// the display range; use [`filtered_back_projection`] for
/// the raw field).
pub fn inverse_radon_canvas(sinogram: &Sinogram, filter: RampFilter) -> Option<Canvas> {
    let field = filtered_back_projection(sinogram, filter)?;
    let values: Vec<f64> = field.iter().map(|v| v * 255.0).collect();
    gray_canvas(
        sinogram.source_width as usize,
        sinogram.source_height as usize,
        &values,
    )
}

/// Reconstruction quality of a Radon/FBP round trip.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RadonReport {
    pub angles: u32,
    pub bins: u32,
    /// Pearson correlation between original and reconstruction.
    pub correlation: f64,
    /// RMSE in normalised [0, 1] luma units.
    pub rmse: f64,
    /// Peak absolute sinogram value.
    pub sinogram_peak: f64,
}

pub fn radon_report(canvas: &Canvas, angles: u32, filter: RampFilter) -> Option<RadonReport> {
    let sinogram = radon_transform(canvas, angles)?;
    let recon = filtered_back_projection(&sinogram, filter)?;
    let original: Vec<f64> = luma_field(canvas).iter().map(|v| v / 255.0).collect();
    if original.len() != recon.len() || original.is_empty() {
        return None;
    }
    let n = original.len() as f64;
    let mean_o = original.iter().sum::<f64>() / n;
    let mean_r = recon.iter().sum::<f64>() / n;
    let (mut cov, mut var_o, mut var_r, mut sse) = (0f64, 0f64, 0f64, 0f64);
    for i in 0..original.len() {
        cov += (original[i] - mean_o) * (recon[i] - mean_r);
        var_o += (original[i] - mean_o).powi(2);
        var_r += (recon[i] - mean_r).powi(2);
        sse += (original[i] - recon[i]).powi(2);
    }
    Some(RadonReport {
        angles: sinogram.angles,
        bins: sinogram.bins,
        correlation: if var_o > 0.0 && var_r > 0.0 {
            cov / (var_o.sqrt() * var_r.sqrt())
        } else {
            0.0
        },
        rmse: (sse / n).sqrt(),
        sinogram_peak: sinogram.values.iter().fold(0f64, |m, &v| m.max(v)),
    })
}

// ---------------------------------------------------------------------
// Clustering: exact k-d tree, DBSCAN, hierarchical, validity scores
// ---------------------------------------------------------------------

fn valid_points<const D: usize>(points: &[[f64; D]]) -> bool {
    !points.is_empty()
        && points.len() <= MAX_CLUSTER_POINTS
        && D >= 1
        && D <= 8
        && points
            .iter()
            .all(|p| p.iter().all(|v| v.is_finite() && v.abs() <= 1.0e9))
}

fn dist2<const D: usize>(a: &[f64; D], b: &[f64; D]) -> f64 {
    a.iter().zip(b).map(|(x, y)| (x - y) * (x - y)).sum()
}

struct KdNode<const D: usize> {
    point: usize,
    axis: usize,
    left: Option<Box<KdNode<D>>>,
    right: Option<Box<KdNode<D>>>,
}

/// Exact k-d tree over a fixed point set (median splits,
/// cycling axes). Queries are exact branch-and-bound, never
/// approximate: results match brute force, ties broken by
/// point index.
pub struct KdTree<const D: usize> {
    points: Vec<[f64; D]>,
    root: Option<Box<KdNode<D>>>,
}

impl<const D: usize> KdTree<D> {
    pub fn new(points: &[[f64; D]]) -> Option<KdTree<D>> {
        if !valid_points(points) {
            return None;
        }
        let points = points.to_vec();
        let mut indices: Vec<usize> = (0..points.len()).collect();
        let root = Self::build(&points, &mut indices, 0);
        Some(KdTree { points, root })
    }

    fn build(points: &[[f64; D]], indices: &mut [usize], depth: usize) -> Option<Box<KdNode<D>>> {
        if indices.is_empty() {
            return None;
        }
        let axis = depth % D;
        indices.sort_by(|&a, &b| {
            points[a][axis]
                .partial_cmp(&points[b][axis])
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.cmp(&b))
        });
        let mid = indices.len() / 2;
        let point = indices[mid];
        let (left, right) = indices.split_at_mut(mid);
        let right = &mut right[1..];
        Some(Box::new(KdNode {
            point,
            axis,
            left: Self::build(points, left, depth + 1),
            right: Self::build(points, right, depth + 1),
        }))
    }

    pub fn len(&self) -> usize {
        self.points.len()
    }

    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    /// Nearest point to `query`: `(index, distance)`.
    pub fn nearest(&self, query: &[f64; D]) -> Option<(usize, f64)> {
        self.k_nearest(query, 1).and_then(|v| v.into_iter().next())
    }

    /// The `k` nearest points, sorted by distance then index.
    pub fn k_nearest(&self, query: &[f64; D], k: usize) -> Option<Vec<(usize, f64)>> {
        // Queries share the points' coordinate cap: past it
        // squared distances overflow to inf and "nearest"
        // becomes an arbitrary tie at distance inf.
        if query.iter().any(|v| !v.is_finite() || v.abs() > 1.0e9)
            || k == 0
            || k > self.points.len()
            || self
                .points
                .len()
                .checked_mul(k)
                .map_or(true, |w| w > MAX_KNN_WORK)
        {
            return None;
        }
        // Best list kept sorted ascending by (dist2, index).
        let mut best: Vec<(f64, usize)> = Vec::with_capacity(k);
        if let Some(root) = &self.root {
            self.search_knn(root, query, k, &mut best);
        }
        Some(best.into_iter().map(|(d2, i)| (i, d2.sqrt())).collect())
    }

    fn search_knn(
        &self,
        node: &KdNode<D>,
        query: &[f64; D],
        k: usize,
        best: &mut Vec<(f64, usize)>,
    ) {
        let d2 = dist2(&self.points[node.point], query);
        // Insert maintaining sort order, truncate to k.
        let pos = best
            .iter()
            .position(|&(bd, bi)| d2 < bd || (d2 == bd && node.point < bi))
            .unwrap_or(best.len());
        if pos < k {
            best.insert(pos, (d2, node.point));
            best.truncate(k);
        }
        let axis = node.axis;
        let diff = query[axis] - self.points[node.point][axis];
        let (near, far) = if diff <= 0.0 {
            (&node.left, &node.right)
        } else {
            (&node.right, &node.left)
        };
        if let Some(child) = near {
            self.search_knn(child, query, k, best);
        }
        // Far side can only win if the splitting plane is
        // within the current worst distance (or list not full).
        let worst = if best.len() < k {
            f64::INFINITY
        } else {
            best.last().map_or(f64::INFINITY, |&(d, _)| d)
        };
        if diff * diff <= worst {
            if let Some(child) = far {
                self.search_knn(child, query, k, best);
            }
        }
    }

    /// All point indices within `radius` of `query`, sorted.
    pub fn radius_search(&self, query: &[f64; D], radius: f64) -> Option<Vec<usize>> {
        if query.iter().any(|v| !v.is_finite() || v.abs() > 1.0e9)
            || !radius.is_finite()
            || radius < 0.0
        {
            return None;
        }
        let mut out = Vec::new();
        if let Some(root) = &self.root {
            self.search_radius(root, query, radius * radius, &mut out);
        }
        out.sort_unstable();
        Some(out)
    }

    fn search_radius(
        &self,
        node: &KdNode<D>,
        query: &[f64; D],
        radius2: f64,
        out: &mut Vec<usize>,
    ) {
        if dist2(&self.points[node.point], query) <= radius2 {
            out.push(node.point);
        }
        let axis = node.axis;
        let diff = query[axis] - self.points[node.point][axis];
        let (near, far) = if diff <= 0.0 {
            (&node.left, &node.right)
        } else {
            (&node.right, &node.left)
        };
        if let Some(child) = near {
            self.search_radius(child, query, radius2, out);
        }
        if diff * diff <= radius2 {
            if let Some(child) = far {
                self.search_radius(child, query, radius2, out);
            }
        }
    }
}

/// DBSCAN result: cluster label per point (-1 = noise),
/// cluster count, noise count, and core-point flags.
#[derive(Clone, Debug, PartialEq)]
pub struct DbscanResult {
    pub labels: Vec<i32>,
    pub clusters: usize,
    pub noise: usize,
    pub core: Vec<bool>,
}

impl DbscanResult {
    pub fn validate(&self) -> bool {
        // Every claimed cluster must actually occur: a forged
        // count otherwise inflates cluster_sizes with empty
        // clusters (proof round 6).
        if self.labels.is_empty()
            || self.labels.len() > MAX_CLUSTER_POINTS
            || self.labels.len() != self.core.len()
            || self.clusters > self.labels.len()
            || self.noise != self.labels.iter().filter(|&&l| l == -1).count()
        {
            return false;
        }
        let mut seen = vec![false; self.clusters];
        for &label in &self.labels {
            if label == -1 {
                continue;
            }
            if label < 0 || label as usize >= self.clusters {
                return false;
            }
            seen[label as usize] = true;
        }
        seen.iter().all(|&s| s)
    }

    /// Size of each cluster, in label order.
    pub fn cluster_sizes(&self) -> Vec<usize> {
        // Forged cluster counts must not allocate/panic
        // (proof round 13: clusters = usize::MAX).
        if !self.validate() {
            return Vec::new();
        }
        let mut sizes = vec![0usize; self.clusters];
        for &label in &self.labels {
            if label >= 0 && (label as usize) < self.clusters {
                sizes[label as usize] += 1;
            }
        }
        sizes
    }
}

/// DBSCAN (Ester et al. 1996): a point is core when at least
/// `min_points` points (including itself) lie within `eps`;
/// clusters are density-connected core points plus their
/// border points; everything else is noise. Neighbourhoods
/// come from the exact k-d tree.
pub fn dbscan<const D: usize>(
    points: &[[f64; D]],
    eps: f64,
    min_points: usize,
) -> Option<DbscanResult> {
    if !valid_points(points)
        || !eps.is_finite()
        || eps <= 0.0
        || min_points < 1
        || min_points > points.len()
        || !work_ok(&[points.len(), points.len().min(1024)])
    {
        return None;
    }
    let tree = KdTree::new(points)?;
    let n = points.len();
    // Neighbourhoods are materialised, so their total size
    // is the memory term: coincident points make it n^2
    // entries from an n-point input. Budget it (proof 6).
    let mut neighbourhoods: Vec<Vec<usize>> = Vec::with_capacity(n);
    let mut entries = 0usize;
    for p in points {
        let nb = tree.radius_search(p, eps)?;
        entries = entries.checked_add(nb.len())?;
        if entries > MAX_LEAP20_WORK / 16 {
            return None;
        }
        neighbourhoods.push(nb);
    }
    let core: Vec<bool> = neighbourhoods
        .iter()
        .map(|nb| nb.len() >= min_points)
        .collect();
    const UNVISITED: i32 = -2;
    let mut labels = vec![UNVISITED; n];
    let mut clusters = 0usize;
    for start in 0..n {
        if labels[start] != UNVISITED {
            continue;
        }
        if !core[start] {
            labels[start] = -1; // tentative noise; may become border
            continue;
        }
        let label = clusters as i32;
        clusters += 1;
        labels[start] = label;
        let mut stack: Vec<usize> = neighbourhoods[start].clone();
        while let Some(i) = stack.pop() {
            if labels[i] == -1 {
                labels[i] = label; // border point claimed
                continue;
            }
            if labels[i] != UNVISITED {
                continue;
            }
            labels[i] = label;
            if core[i] {
                for &j in &neighbourhoods[i] {
                    if labels[j] == UNVISITED || labels[j] == -1 {
                        stack.push(j);
                    }
                }
            }
        }
    }
    let noise = labels.iter().filter(|&&l| l == -1).count();
    Some(DbscanResult {
        labels,
        clusters,
        noise,
        core,
    })
}

/// DBSCAN over a canvas's RGB colours (eps in 0-255 channel
/// units), returning labels in pixel order. Bounded to
/// [`MAX_CLUSTER_POINTS`] pixels — sample first for larger
/// canvases.
pub fn dbscan_canvas_colors(canvas: &Canvas, eps: f64, min_points: usize) -> Option<DbscanResult> {
    let (w, h) = valid_canvas(canvas)?;
    if w * h > MAX_CLUSTER_POINTS {
        return None;
    }
    let points: Vec<[f64; 3]> = canvas.pixels.iter().map(|&p| premul_rgb(p)).collect();
    dbscan(&points, eps, min_points)
}

/// Render cluster labels as a canvas (noise black, clusters
/// hue-spaced). `width * height` must equal the label count.
pub fn render_labels(width: u32, height: u32, result: &DbscanResult) -> Option<Canvas> {
    let (w, h) = (width as usize, height as usize);
    if !result.validate() || w.checked_mul(h)? != result.labels.len() {
        return None;
    }
    let pixels: Vec<u32> = result
        .labels
        .iter()
        .map(|&label| {
            if label < 0 {
                0xff00_0000
            } else {
                let hue = (label as f64 * 0.618_033_988_75).rem_euclid(1.0);
                let (r, g, b) = hsv_rgb(hue, 0.7, 0.95);
                argb(r * 255.0, g * 255.0, b * 255.0)
            }
        })
        .collect();
    Canvas::from_pixels(width, height, pixels)
}

/// Linkage criterion for agglomerative clustering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Linkage {
    /// Nearest pair across clusters (chains; finds elongated
    /// clusters).
    Single,
    /// Farthest pair (compact, diameter-bounded clusters).
    Complete,
    /// Mean pair distance (UPGMA).
    Average,
    /// Minimum increase in within-cluster variance (Ward);
    /// merge height is the Ward distance
    /// `sqrt(2 na nb / (na + nb)) * ||centroid_a - centroid_b||`.
    Ward,
}

/// One dendrogram merge. Leaves are `0..n`; merge `i` creates
/// cluster id `n + i`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Merge {
    pub left: usize,
    pub right: usize,
    pub height: f64,
    pub size: usize,
}

/// Agglomerative dendrogram over `n` points.
#[derive(Clone, Debug, PartialEq)]
pub struct Dendrogram {
    pub n: usize,
    pub merges: Vec<Merge>,
}

impl Dendrogram {
    pub fn validate(&self) -> bool {
        if self.n < 1 || self.n > MAX_HIERARCHICAL_POINTS || self.merges.len() != self.n - 1 {
            return false;
        }
        // Each cluster is consumed by exactly one merge and
        // merge sizes are the sum of the child sizes: a
        // forged tree reusing a cluster otherwise makes
        // labels_at silently return fewer than k clusters.
        let mut size = vec![1usize; self.n];
        let mut consumed = vec![false; self.n];
        for (i, m) in self.merges.iter().enumerate() {
            if m.left >= self.n + i
                || m.right >= self.n + i
                || m.left == m.right
                || consumed[m.left]
                || consumed[m.right]
                || !m.height.is_finite()
                || m.height < 0.0
                || m.size != size[m.left] + size[m.right]
            {
                return false;
            }
            consumed[m.left] = true;
            consumed[m.right] = true;
            size.push(m.size);
            consumed.push(false);
        }
        true
    }

    /// Flat labels cutting the tree to `k` clusters
    /// (1..=n), labels assigned in first-appearance order.
    pub fn labels_at(&self, k: usize) -> Option<Vec<usize>> {
        if !self.validate() || k < 1 || k > self.n {
            return None;
        }
        // Union-find replaying the first n-k merges.
        let mut parent: Vec<usize> = (0..self.n).collect();
        fn find(parent: &mut [usize], mut x: usize) -> usize {
            while parent[x] != x {
                parent[x] = parent[parent[x]];
                x = parent[x];
            }
            x
        }
        // Representative leaf for each cluster id.
        let mut rep: Vec<usize> = (0..self.n).collect();
        for (i, merge) in self.merges.iter().take(self.n - k).enumerate() {
            let ra = find(&mut parent, rep[merge.left]);
            let rb = find(&mut parent, rep[merge.right]);
            if ra != rb {
                parent[rb] = ra;
            }
            if rep.len() == self.n + i {
                rep.push(rep[merge.left]);
            }
        }
        let mut label_of_root: HashMap<usize, usize> = HashMap::new();
        let mut labels = Vec::with_capacity(self.n);
        for i in 0..self.n {
            let root = find(&mut parent, i);
            let next = label_of_root.len();
            labels.push(*label_of_root.entry(root).or_insert(next));
        }
        Some(labels)
    }
}

/// Agglomerative hierarchical clustering. Starts from
/// singletons and repeatedly merges the closest pair under
/// `linkage`; O(n^3) time, hence the
/// [`MAX_HIERARCHICAL_POINTS`] cap.
pub fn agglomerative<const D: usize>(points: &[[f64; D]], linkage: Linkage) -> Option<Dendrogram> {
    if !valid_points(points) || points.len() > MAX_HIERARCHICAL_POINTS {
        return None;
    }
    let n = points.len();
    if n == 1 {
        return Some(Dendrogram {
            n,
            merges: Vec::new(),
        });
    }
    if !work_ok(&[n, n, n]) {
        return None;
    }
    // Cluster bookkeeping indexed by cluster id (leaves then
    // merges). `members` only needed via sizes/centroids.
    let total = 2 * n - 1;
    let mut size = vec![0usize; total];
    let mut centroid: Vec<[f64; D]> = vec![[0f64; D]; total];
    let mut active = vec![false; total];
    for i in 0..n {
        size[i] = 1;
        centroid[i] = points[i];
        active[i] = true;
    }
    // Pairwise distances between active clusters, keyed by
    // (min_id, max_id) in a dense matrix over all ids.
    let mut dist = vec![vec![0f64; total]; total];
    for i in 0..n {
        for j in i + 1..n {
            let d = dist2(&points[i], &points[j]).sqrt();
            dist[i][j] = d;
            dist[j][i] = d;
        }
    }
    let ward_distance = |a: usize, b: usize, size: &[usize], centroid: &[[f64; D]]| -> f64 {
        let (na, nb) = (size[a] as f64, size[b] as f64);
        (2.0 * na * nb / (na + nb)).sqrt() * dist2(&centroid[a], &centroid[b]).sqrt()
    };
    if linkage == Linkage::Ward {
        for i in 0..n {
            for j in i + 1..n {
                let d = ward_distance(i, j, &size, &centroid);
                dist[i][j] = d;
                dist[j][i] = d;
            }
        }
    }
    let mut merges = Vec::with_capacity(n - 1);
    for step in 0..n - 1 {
        // Closest active pair (ties: lowest ids).
        let (mut best_a, mut best_b, mut best_d) = (usize::MAX, usize::MAX, f64::INFINITY);
        for a in 0..total {
            if !active[a] {
                continue;
            }
            for b in a + 1..total {
                if active[b] && dist[a][b] < best_d {
                    best_d = dist[a][b];
                    best_a = a;
                    best_b = b;
                }
            }
        }
        if best_a == usize::MAX {
            return None;
        }
        let new_id = n + step;
        size[new_id] = size[best_a] + size[best_b];
        for axis in 0..D {
            centroid[new_id][axis] = (centroid[best_a][axis] * size[best_a] as f64
                + centroid[best_b][axis] * size[best_b] as f64)
                / size[new_id] as f64;
        }
        merges.push(Merge {
            left: best_a,
            right: best_b,
            height: best_d,
            size: size[new_id],
        });
        // Distances from the merged cluster to the rest.
        for c in 0..total {
            if !active[c] || c == best_a || c == best_b {
                continue;
            }
            let d = match linkage {
                Linkage::Single => dist[best_a][c].min(dist[best_b][c]),
                Linkage::Complete => dist[best_a][c].max(dist[best_b][c]),
                Linkage::Average => {
                    (dist[best_a][c] * size[best_a] as f64 + dist[best_b][c] * size[best_b] as f64)
                        / size[new_id] as f64
                }
                Linkage::Ward => ward_distance(new_id, c, &size, &centroid),
            };
            dist[new_id][c] = d;
            dist[c][new_id] = d;
        }
        active[best_a] = false;
        active[best_b] = false;
        active[new_id] = true;
    }
    Some(Dendrogram { n, merges })
}

fn label_groups(labels: &[i32]) -> Option<HashMap<i32, Vec<usize>>> {
    if labels.is_empty() || labels.len() > MAX_CLUSTER_POINTS {
        return None;
    }
    let mut groups: HashMap<i32, Vec<usize>> = HashMap::new();
    for (i, &label) in labels.iter().enumerate() {
        if label >= 0 {
            groups.entry(label).or_default().push(i);
        }
    }
    if groups.len() < 2 {
        return None;
    }
    Some(groups)
}

/// Mean silhouette coefficient in [-1, 1] over non-noise
/// points: `(b - a) / max(a, b)` where `a` is the mean
/// distance to the own cluster and `b` the smallest mean
/// distance to another cluster. Singleton clusters score 0.
pub fn silhouette_score<const D: usize>(points: &[[f64; D]], labels: &[i32]) -> Option<f64> {
    if !valid_points(points) || points.len() != labels.len() {
        return None;
    }
    if !work_ok(&[points.len(), points.len()]) {
        return None;
    }
    let groups = label_groups(labels)?;
    let mut total = 0f64;
    let mut counted = 0usize;
    for (i, &label) in labels.iter().enumerate() {
        if label < 0 {
            continue;
        }
        let own = &groups[&label];
        if own.len() <= 1 {
            counted += 1;
            continue;
        }
        let a: f64 = own
            .iter()
            .filter(|&&j| j != i)
            .map(|&j| dist2(&points[i], &points[j]).sqrt())
            .sum::<f64>()
            / (own.len() - 1) as f64;
        let mut b = f64::INFINITY;
        for (&other_label, members) in &groups {
            if other_label == label {
                continue;
            }
            let mean: f64 = members
                .iter()
                .map(|&j| dist2(&points[i], &points[j]).sqrt())
                .sum::<f64>()
                / members.len() as f64;
            b = b.min(mean);
        }
        total += if a.max(b) > 0.0 {
            (b - a) / a.max(b)
        } else {
            0.0
        };
        counted += 1;
    }
    if counted == 0 {
        return None;
    }
    Some(total / counted as f64)
}

/// Davies-Bouldin index (lower is better): mean over clusters
/// of the worst `(scatter_i + scatter_j) / centroid distance`
/// ratio, scatter being mean distance to the centroid.
pub fn davies_bouldin<const D: usize>(points: &[[f64; D]], labels: &[i32]) -> Option<f64> {
    if !valid_points(points) || points.len() != labels.len() {
        return None;
    }
    let groups = label_groups(labels)?;
    // The pairwise cluster comparison is quadratic in the
    // cluster count; charge it like silhouette charges n^2.
    if !work_ok(&[groups.len(), groups.len()]) {
        return None;
    }
    let mut centroids: Vec<(i32, [f64; D], f64)> = Vec::new();
    for (&label, members) in &groups {
        let mut centroid = [0f64; D];
        for &j in members {
            for axis in 0..D {
                centroid[axis] += points[j][axis];
            }
        }
        for c in &mut centroid {
            *c /= members.len() as f64;
        }
        let scatter: f64 = members
            .iter()
            .map(|&j| dist2(&points[j], &centroid).sqrt())
            .sum::<f64>()
            / members.len() as f64;
        centroids.push((label, centroid, scatter));
    }
    let mut total = 0f64;
    for (i, (_, ci, si)) in centroids.iter().enumerate() {
        let mut worst = 0f64;
        for (j, (_, cj, sj)) in centroids.iter().enumerate() {
            if i == j {
                continue;
            }
            let separation = dist2(ci, cj).sqrt();
            // Coincident centroids with nonzero scatter have
            // no finite index; returning inf was a
            // false-ready score (proof round 14).
            if separation == 0.0 && si + sj > 0.0 {
                return None;
            }
            let ratio = if separation > 0.0 {
                (si + sj) / separation
            } else {
                0.0
            };
            worst = worst.max(ratio);
        }
        total += worst;
    }
    let index = total / centroids.len() as f64;
    index.is_finite().then_some(index)
}

// ---------------------------------------------------------------------
// Matrix factorisation: Jacobi eigen, PCA, SVD, NMF
// ---------------------------------------------------------------------

/// Eigendecomposition of a symmetric matrix: eigenvalues in
/// descending order, `vectors[i]` the matching unit
/// eigenvector, so `A = sum_i values[i] * v_i v_i^T`.
#[derive(Clone, Debug, PartialEq)]
pub struct EigenDecomp {
    pub values: Vec<f64>,
    pub vectors: Vec<Vec<f64>>,
}

impl EigenDecomp {
    pub fn validate(&self) -> bool {
        let n = self.values.len();
        n >= 1
            && n <= MAX_EIGEN_DIM
            && self.vectors.len() == n
            && self.values.iter().all(|v| v.is_finite())
            && self.vectors.iter().all(|v| {
                v.len() == n
                    && v.iter().all(|x| x.is_finite())
                    // Documented as unit eigenvectors; a zero
                    // or scaled vector is a forged basis.
                    && (v.iter().map(|x| x * x).sum::<f64>() - 1.0).abs() <= 1.0e-6
            })
            && self.values.windows(2).all(|w| w[0] >= w[1])
            // Unit vectors are not a basis unless pairwise
            // orthogonal: duplicate vectors validated as an
            // eigendecomposition (proof round 14).
            && (0..n).all(|i| {
                (i + 1..n).all(|j| {
                    self.vectors[i]
                        .iter()
                        .zip(&self.vectors[j])
                        .map(|(a, b)| a * b)
                        .sum::<f64>()
                        .abs()
                        <= 1.0e-6
                })
            })
    }
}

/// Cyclic Jacobi eigendecomposition of a symmetric matrix
/// given row-major (`n * n` entries). Repeatedly applies
/// Givens rotations annihilating the largest off-diagonal
/// structure sweep by sweep until the off-diagonal Frobenius
/// norm is negligible; quadratically convergent and very
/// accurate for the small matrices here. Non-symmetric input
/// (beyond a relative tolerance) is refused.
pub fn jacobi_eigen(matrix: &[f64], n: usize) -> Option<EigenDecomp> {
    if n < 1 || n > MAX_EIGEN_DIM || matrix.len() != n.checked_mul(n)? {
        return None;
    }
    if matrix.iter().any(|v| !v.is_finite()) {
        return None;
    }
    // Scale-invariant (proof16): normalise by the largest
    // entry before iterating and rescale eigenvalues after.
    // The old absolute 1e12 entry cap refused trivially
    // scalable PCA covariances / Gram matrices (squares of
    // accepted 1e6-scale inputs).
    let entry_scale = matrix.iter().fold(0f64, |m, &v| m.max(v.abs()));
    let scale = 1.0f64;
    for i in 0..n {
        for j in i + 1..n {
            if (matrix[i * n + j] - matrix[j * n + i]).abs() > 1.0e-9 * entry_scale.max(1.0) {
                return None;
            }
        }
    }
    let mut a: Vec<f64> = if entry_scale > 0.0 {
        matrix.iter().map(|v| v / entry_scale).collect()
    } else {
        matrix.to_vec()
    };
    // Symmetrise exactly so rotations preserve symmetry.
    for i in 0..n {
        for j in i + 1..n {
            let mean = 0.5 * (a[i * n + j] + a[j * n + i]);
            a[i * n + j] = mean;
            a[j * n + i] = mean;
        }
    }
    let mut v = vec![0f64; n * n];
    for i in 0..n {
        v[i * n + i] = 1.0;
    }
    for _sweep in 0..100 {
        let off: f64 = (0..n)
            .flat_map(|i| (0..n).map(move |j| (i, j)))
            .filter(|(i, j)| i != j)
            .map(|(i, j)| a[i * n + j] * a[i * n + j])
            .sum::<f64>()
            .sqrt();
        if off <= 1.0e-13 * scale {
            break;
        }
        for p in 0..n {
            for q in p + 1..n {
                let apq = a[p * n + q];
                if apq.abs() <= 1.0e-15 * scale {
                    continue;
                }
                let (app, aqq) = (a[p * n + p], a[q * n + q]);
                // Rotation angle annihilating a[p][q], computed
                // stably (Numerical Recipes formulation).
                let theta = (aqq - app) / (2.0 * apq);
                let t = theta.signum() / (theta.abs() + (theta * theta + 1.0).sqrt());
                let c = 1.0 / (t * t + 1.0).sqrt();
                let s = t * c;
                for k in 0..n {
                    let (akp, akq) = (a[k * n + p], a[k * n + q]);
                    a[k * n + p] = c * akp - s * akq;
                    a[k * n + q] = s * akp + c * akq;
                }
                for k in 0..n {
                    let (apk, aqk) = (a[p * n + k], a[q * n + k]);
                    a[p * n + k] = c * apk - s * aqk;
                    a[q * n + k] = s * apk + c * aqk;
                }
                for k in 0..n {
                    let (vkp, vkq) = (v[k * n + p], v[k * n + q]);
                    v[k * n + p] = c * vkp - s * vkq;
                    v[k * n + q] = s * vkp + c * vkq;
                }
            }
        }
    }
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&i, &j| {
        a[j * n + j]
            .partial_cmp(&a[i * n + i])
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let values: Vec<f64> = order.iter().map(|&i| a[i * n + i] * entry_scale).collect();
    if values.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let vectors: Vec<Vec<f64>> = order
        .iter()
        .map(|&i| (0..n).map(|k| v[k * n + i]).collect())
        .collect();
    Some(EigenDecomp { values, vectors })
}

/// Principal component model fitted to sample rows.
#[derive(Clone, Debug, PartialEq)]
pub struct PcaModel {
    pub mean: Vec<f64>,
    /// Principal axes (unit vectors), most variance first.
    pub components: Vec<Vec<f64>>,
    /// Eigenvalues of the sample covariance matrix.
    pub eigenvalues: Vec<f64>,
    /// `eigenvalues / sum(eigenvalues)`.
    pub explained_variance_ratio: Vec<f64>,
}

impl PcaModel {
    pub fn validate(&self) -> bool {
        let d = self.mean.len();
        d >= 1
            && d <= MAX_EIGEN_DIM
            && self.components.len() == d
            && self.eigenvalues.len() == d
            && self.explained_variance_ratio.len() == d
            && self.mean.iter().all(|v| v.is_finite())
            && self
                .components
                .iter()
                .all(|c| c.len() == d && c.iter().all(|x| x.is_finite()))
            && self
                .eigenvalues
                .iter()
                .all(|v| v.is_finite() && *v >= 0.0)
            && self.eigenvalues.windows(2).all(|w| w[0] >= w[1])
            && self
                .explained_variance_ratio
                .iter()
                .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
            // Ratios are shares of the total variance: they
            // sum to 1, or to 0 for a zero-variance model.
            && {
                let sum: f64 = self.explained_variance_ratio.iter().sum();
                sum <= 1.0e-9 || (sum - 1.0).abs() <= 1.0e-6
            }
            // Components are unit, pairwise-orthogonal
            // axes and each ratio is its eigenvalue's
            // share (proof round 12): zero components and
            // inverted ratios validated, so project()
            // returned zeros and components_for_variance
            // lied about the split.
            && self.components.iter().all(|c| {
                (c.iter().map(|x| x * x).sum::<f64>().sqrt() - 1.0).abs() <= 1.0e-6
            })
            && self.components.iter().enumerate().all(|(i, a)| {
                self.components[i + 1..].iter().all(|b| {
                    a.iter().zip(b).map(|(x, y)| x * y).sum::<f64>().abs() <= 1.0e-6
                })
            })
            && {
                let total: f64 = self.eigenvalues.iter().sum();
                self.eigenvalues
                    .iter()
                    .zip(&self.explained_variance_ratio)
                    .all(|(value, ratio)| {
                        let want = if total > 0.0 { value / total } else { 0.0 };
                        (ratio - want).abs() <= 1.0e-6
                    })
            }
    }

    /// Project a sample onto the first `k` components.
    pub fn project(&self, sample: &[f64], k: usize) -> Option<Vec<f64>> {
        if !self.validate() || sample.len() != self.mean.len() || k > self.components.len() {
            return None;
        }
        if sample.iter().any(|v| !v.is_finite()) {
            return None;
        }
        Some(
            self.components[..k]
                .iter()
                .map(|comp| {
                    comp.iter()
                        .zip(sample)
                        .zip(&self.mean)
                        .map(|((c, x), m)| c * (x - m))
                        .sum()
                })
                .collect(),
        )
    }

    /// Reconstruct a sample from its first-`k`-component
    /// projection (mean plus the retained subspace part).
    pub fn reconstruct(&self, sample: &[f64], k: usize) -> Option<Vec<f64>> {
        let coeffs = self.project(sample, k)?;
        let mut out = self.mean.clone();
        for (coeff, comp) in coeffs.iter().zip(&self.components) {
            for (slot, c) in out.iter_mut().zip(comp) {
                *slot += coeff * c;
            }
        }
        Some(out)
    }

    /// Components needed to explain at least `fraction` of
    /// the variance.
    pub fn components_for_variance(&self, fraction: f64) -> Option<usize> {
        if !self.validate() || !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
            return None;
        }
        if fraction == 0.0 {
            return Some(0);
        }
        let mut cumulative = 0f64;
        for (i, ratio) in self.explained_variance_ratio.iter().enumerate() {
            cumulative += ratio;
            if cumulative >= fraction {
                return Some(i + 1);
            }
        }
        // The retained ratios never reach the requested
        // fraction (e.g. a flat, zero-variance model):
        // claiming all components suffice is false-ready.
        None
    }
}

/// Fit PCA to sample rows (all the same length, at most
/// [`MAX_EIGEN_DIM`] features). Covariance uses the unbiased
/// `1 / (n - 1)` normalisation.
pub fn pca_fit(samples: &[Vec<f64>]) -> Option<PcaModel> {
    if samples.len() < 2 || samples.len() > MAX_CLUSTER_POINTS {
        return None;
    }
    let d = samples[0].len();
    if d < 1 || d > MAX_EIGEN_DIM {
        return None;
    }
    if samples
        .iter()
        .any(|s| s.len() != d || s.iter().any(|v| !v.is_finite() || v.abs() > 1.0e9))
    {
        return None;
    }
    if !work_ok(&[samples.len(), d, d]) {
        return None;
    }
    let n = samples.len() as f64;
    let mut mean = vec![0f64; d];
    for sample in samples {
        for (slot, x) in mean.iter_mut().zip(sample) {
            *slot += x / n;
        }
    }
    let mut covariance = vec![0f64; d * d];
    for sample in samples {
        for i in 0..d {
            for j in 0..d {
                covariance[i * d + j] += (sample[i] - mean[i]) * (sample[j] - mean[j]) / (n - 1.0);
            }
        }
    }
    let eigen = jacobi_eigen(&covariance, d)?;
    // Covariance is PSD; clamp tiny negative eigenvalues from
    // rounding to zero.
    let eigenvalues: Vec<f64> = eigen.values.iter().map(|v| v.max(0.0)).collect();
    let total: f64 = eigenvalues.iter().sum();
    let explained_variance_ratio: Vec<f64> = eigenvalues
        .iter()
        .map(|v| if total > 0.0 { v / total } else { 0.0 })
        .collect();
    Some(PcaModel {
        mean,
        components: eigen.vectors,
        eigenvalues,
        explained_variance_ratio,
    })
}

/// Mean squared reconstruction error of PCA with `k`
/// components over the fitting samples. By Eckart-Young this
/// equals the discarded eigenvalue mass (times `(n-1)/n`).
pub fn pca_reconstruction_mse(model: &PcaModel, samples: &[Vec<f64>], k: usize) -> Option<f64> {
    if !model.validate() || samples.is_empty() || samples.len() > MAX_CLUSTER_POINTS {
        return None;
    }
    let mut sse = 0f64;
    for sample in samples {
        let recon = model.reconstruct(sample, k)?;
        sse += sample
            .iter()
            .zip(&recon)
            .map(|(x, r)| (x - r) * (x - r))
            .sum::<f64>();
    }
    Some(sse / samples.len() as f64)
}

/// Colour-space PCA of a canvas: the principal axes of its
/// RGB distribution (sampled deterministically when the
/// canvas is large).
pub fn canvas_color_pca(canvas: &Canvas) -> Option<PcaModel> {
    let (w, h) = valid_canvas(canvas)?;
    let total = w * h;
    let stride = total.div_ceil(16_384).max(1);
    let samples: Vec<Vec<f64>> = canvas
        .pixels
        .iter()
        .step_by(stride)
        .map(|&p| premul_rgb(p).to_vec())
        .collect();
    if samples.len() < 2 {
        // Single pixel: zero-variance model around that
        // pixel's actual colour, not a zero-mean identity.
        let sample = samples.into_iter().next().unwrap_or_else(|| vec![0.0; 3]);
        return pca_fit(&[sample.clone(), sample]);
    }
    pca_fit(&samples)
}

/// Patch PCA report: non-overlapping `patch x patch` luma
/// patches fitted with PCA and reconstructed from `k`
/// components.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PatchPcaReport {
    pub patch: u32,
    pub patches: usize,
    pub components_used: usize,
    /// Fraction of patch variance the retained components hold.
    pub variance_retained: f64,
    /// Reconstruction RMSE in luma units.
    pub rmse: f64,
}

pub fn patch_pca(canvas: &Canvas, patch: u32, k: usize) -> Option<(Canvas, PatchPcaReport)> {
    let (w, h) = valid_canvas(canvas)?;
    let p = patch as usize;
    if p < 2 || p > 8 || w < p || h < p || k > p * p {
        return None;
    }
    let (pw, ph) = (w / p, h / p);
    let patches = pw.checked_mul(ph)?;
    if patches < 2 || patches > MAX_CLUSTER_POINTS || !work_ok(&[patches, p * p, p * p]) {
        return None;
    }
    let field = luma_field(canvas);
    let mut samples: Vec<Vec<f64>> = Vec::with_capacity(patches);
    for py in 0..ph {
        for px in 0..pw {
            let mut sample = Vec::with_capacity(p * p);
            for dy in 0..p {
                for dx in 0..p {
                    sample.push(field[(py * p + dy) * w + px * p + dx]);
                }
            }
            samples.push(sample);
        }
    }
    let model = pca_fit(&samples)?;
    let mut values = field.clone();
    let mut sse = 0f64;
    for (index, sample) in samples.iter().enumerate() {
        let recon = model.reconstruct(sample, k)?;
        let (px, py) = (index % pw, index / pw);
        for dy in 0..p {
            for dx in 0..p {
                let slot = (py * p + dy) * w + px * p + dx;
                values[slot] = recon[dy * p + dx];
                sse += (sample[dy * p + dx] - recon[dy * p + dx]).powi(2);
            }
        }
    }
    let report = PatchPcaReport {
        patch,
        patches,
        components_used: k,
        variance_retained: model.explained_variance_ratio[..k].iter().sum(),
        rmse: (sse / (patches * p * p) as f64).sqrt(),
    };
    Some((gray_canvas(w, h, &values)?, report))
}

/// Truncated SVD low-rank approximation via the normal
/// equations: eigendecompose `A^T A`, singular values are
/// square roots of its eigenvalues. Returns the rank-`k`
/// approximation (row-major, same shape) and all singular
/// values in descending order. Accurate for the moderate
/// condition numbers of image-like matrices.
pub fn low_rank_approx(
    matrix: &[f64],
    rows: usize,
    cols: usize,
    k: usize,
) -> Option<(Vec<f64>, Vec<f64>)> {
    let entries = rows.checked_mul(cols)?;
    if rows < 1
        || cols < 1
        || cols > MAX_EIGEN_DIM
        || entries > MAX_MATRIX_ENTRIES
        || matrix.len() != entries
        || k > rows.min(cols)
        || matrix.iter().any(|v| !v.is_finite() || v.abs() > 1.0e9)
        || !work_ok(&[rows, cols, cols])
    {
        return None;
    }
    // Gram matrix A^T A (cols x cols, symmetric PSD).
    let mut gram = vec![0f64; cols * cols];
    for i in 0..cols {
        for j in i..cols {
            let mut sum = 0f64;
            for r in 0..rows {
                sum += matrix[r * cols + i] * matrix[r * cols + j];
            }
            gram[i * cols + j] = sum;
            gram[j * cols + i] = sum;
        }
    }
    let eigen = jacobi_eigen(&gram, cols)?;
    let singular: Vec<f64> = eigen.values.iter().map(|v| v.max(0.0).sqrt()).collect();
    // A_k = sum_{i<k} (A v_i) v_i^T.
    let mut approx = vec![0f64; entries];
    for i in 0..k {
        let v = &eigen.vectors[i];
        for r in 0..rows {
            let coeff: f64 = (0..cols).map(|c| matrix[r * cols + c] * v[c]).sum();
            for c in 0..cols {
                approx[r * cols + c] += coeff * v[c];
            }
        }
    }
    Some((approx, singular))
}

/// Non-negative matrix factorisation result: `A ~= W * H`
/// with `W` rows x rank and `H` rank x cols, both entrywise
/// non-negative, plus the Frobenius error after each
/// iteration (non-increasing by Lee-Seung's theorem).
#[derive(Clone, Debug, PartialEq)]
pub struct NmfResult {
    pub rows: usize,
    pub cols: usize,
    pub rank: usize,
    pub w: Vec<f64>,
    pub h: Vec<f64>,
    pub error_history: Vec<f64>,
}

impl NmfResult {
    pub fn validate(&self) -> bool {
        // The reconstruction is rows x cols: cap it at the
        // matrix-entry budget so a forged result cannot
        // demand an unbounded allocation in reconstruct().
        self.rows >= 1
            && self.cols >= 1
            && self
                .rows
                .checked_mul(self.cols)
                .is_some_and(|n| n <= MAX_MATRIX_ENTRIES)
            && self.error_history.len() <= MAX_NMF_ITERATIONS as usize + 1
            && self.rank >= 1
            && self.rank <= MAX_FACTOR_RANK
            && self
                .rows
                .checked_mul(self.rank)
                .map_or(false, |n| n == self.w.len())
            && self
                .rank
                .checked_mul(self.cols)
                .map_or(false, |n| n == self.h.len())
            && self
                .w
                .iter()
                .chain(&self.h)
                .all(|v| v.is_finite() && *v >= 0.0)
            && self
                .error_history
                .iter()
                .all(|v| v.is_finite() && *v >= 0.0)
    }

    /// The reconstructed matrix `W * H`, row-major.
    pub fn reconstruct(&self) -> Option<Vec<f64>> {
        if !self.validate() {
            return None;
        }
        let mut out = vec![0f64; self.rows * self.cols];
        for r in 0..self.rows {
            for c in 0..self.cols {
                out[r * self.cols + c] = (0..self.rank)
                    .map(|i| self.w[r * self.rank + i] * self.h[i * self.cols + c])
                    .sum();
            }
        }
        // Forged huge factors overflowed to inf inside
        // Some (proof16).
        out.iter().all(|v| v.is_finite()).then_some(out)
    }

    /// Final relative Frobenius error `||A - WH|| / ||A||`
    /// given the original matrix.
    pub fn relative_error(&self, original: &[f64]) -> Option<f64> {
        if original.len() != self.rows.checked_mul(self.cols)?
            || original.iter().any(|v| !v.is_finite())
        {
            return None;
        }
        let recon = self.reconstruct()?;
        let num: f64 = original
            .iter()
            .zip(&recon)
            .map(|(a, b)| (a - b) * (a - b))
            .sum::<f64>()
            .sqrt();
        let den: f64 = original.iter().map(|a| a * a).sum::<f64>().sqrt();
        if !num.is_finite() || !den.is_finite() {
            return None;
        }
        // Zero original: relative error is 0 only when the
        // reconstruction is also zero (proof16).
        if den == 0.0 {
            return (num == 0.0).then_some(0.0);
        }
        let rel = num / den;
        rel.is_finite().then_some(rel)
    }
}

/// NMF by Lee-Seung multiplicative updates for the Frobenius
/// objective. Initial factors are seeded-random scaled to the
/// data magnitude; a small epsilon in denominators keeps
/// zero rows/columns safe.
pub fn nmf(
    matrix: &[f64],
    rows: usize,
    cols: usize,
    rank: usize,
    iterations: u32,
    seed: u64,
) -> Option<NmfResult> {
    let entries = rows.checked_mul(cols)?;
    if rows < 1
        || cols < 1
        || entries > MAX_MATRIX_ENTRIES
        || matrix.len() != entries
        || rank < 1
        || rank > MAX_FACTOR_RANK
        || rank > rows.max(cols)
        || iterations > MAX_NMF_ITERATIONS
        || matrix
            .iter()
            .any(|v| !v.is_finite() || *v < 0.0 || *v > 1.0e9)
        || !work_ok(&[entries, rank, iterations.max(1) as usize])
        // Factor storage and Gram-matrix work: rows*rank /
        // rank*cols entries and rank^2*(rows+cols) inner
        // iterations per sweep were uncharged (a 4M x 1
        // rank-64 call allocated 2 GB for W alone).
        || rows
            .checked_mul(rank)
            .and_then(|a| rank.checked_mul(cols).and_then(|b| a.checked_add(b)))
            .is_none_or(|n| n > MAX_MATRIX_ENTRIES)
        || !work_ok(&[
            rank,
            rank,
            rows.saturating_add(cols),
            iterations.max(1) as usize,
        ])
    {
        return None;
    }
    let mean = matrix.iter().sum::<f64>() / entries as f64;
    let scale = (mean / rank as f64).sqrt().max(1.0e-9);
    let mut rng = Rng::new(seed);
    let mut w: Vec<f64> = (0..rows * rank)
        .map(|_| scale * (0.5 + rng.unit()))
        .collect();
    let mut h: Vec<f64> = (0..rank * cols)
        .map(|_| scale * (0.5 + rng.unit()))
        .collect();
    const EPS: f64 = 1.0e-12;
    let mut error_history = Vec::with_capacity(iterations as usize);
    for _ in 0..iterations {
        // H *= (W^T A) / (W^T W H)
        let mut wta = vec![0f64; rank * cols];
        for i in 0..rank {
            for c in 0..cols {
                wta[i * cols + c] = (0..rows)
                    .map(|r| w[r * rank + i] * matrix[r * cols + c])
                    .sum();
            }
        }
        let mut wtw = vec![0f64; rank * rank];
        for i in 0..rank {
            for j in 0..rank {
                wtw[i * rank + j] = (0..rows).map(|r| w[r * rank + i] * w[r * rank + j]).sum();
            }
        }
        for i in 0..rank {
            for c in 0..cols {
                let denom: f64 = (0..rank).map(|j| wtw[i * rank + j] * h[j * cols + c]).sum();
                h[i * cols + c] *= wta[i * cols + c] / (denom + EPS);
            }
        }
        // W *= (A H^T) / (W H H^T)
        let mut aht = vec![0f64; rows * rank];
        for r in 0..rows {
            for i in 0..rank {
                aht[r * rank + i] = (0..cols)
                    .map(|c| matrix[r * cols + c] * h[i * cols + c])
                    .sum();
            }
        }
        let mut hht = vec![0f64; rank * rank];
        for i in 0..rank {
            for j in 0..rank {
                hht[i * rank + j] = (0..cols).map(|c| h[i * cols + c] * h[j * cols + c]).sum();
            }
        }
        for r in 0..rows {
            for i in 0..rank {
                let denom: f64 = (0..rank).map(|j| w[r * rank + j] * hht[j * rank + i]).sum();
                w[r * rank + i] *= aht[r * rank + i] / (denom + EPS);
            }
        }
        // Frobenius error of the current factorisation.
        let mut sse = 0f64;
        for r in 0..rows {
            for c in 0..cols {
                let approx: f64 = (0..rank).map(|i| w[r * rank + i] * h[i * cols + c]).sum();
                sse += (matrix[r * cols + c] - approx).powi(2);
            }
        }
        error_history.push(sse.sqrt());
    }
    Some(NmfResult {
        rows,
        cols,
        rank,
        w,
        h,
        error_history,
    })
}

/// NMF of a canvas's luma matrix at the given rank: returns
/// the reconstructed canvas and the factorisation (whose `h`
/// rows are basis images and `w` columns their weights).
pub fn nmf_canvas(
    canvas: &Canvas,
    rank: usize,
    iterations: u32,
    seed: u64,
) -> Option<(Canvas, NmfResult)> {
    let (w, h) = valid_canvas(canvas)?;
    let matrix: Vec<f64> = luma_field(canvas);
    let result = nmf(&matrix, h, w, rank, iterations, seed)?;
    let recon = result.reconstruct()?;
    Some((gray_canvas(w, h, &recon)?, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gray(w: u32, h: u32, f: impl Fn(u32, u32) -> u32) -> Canvas {
        let mut pixels = Vec::new();
        for y in 0..h {
            for x in 0..w {
                let q = f(x, y).min(255);
                pixels.push(0xff00_0000 | (q << 16) | (q << 8) | q);
            }
        }
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    fn textured(w: u32, h: u32, seed: u64) -> Canvas {
        let mut rng = Rng::new(seed);
        let pixels: Vec<u32> = (0..w * h)
            .map(|_| {
                let q = (rng.next_u64() % 256) as u32;
                0xff00_0000 | (q << 16) | (q << 8) | q
            })
            .collect();
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    /// Right image = left shifted left by `d` (scene at
    /// infinity fill on the exposed right strip).
    fn shifted_left(src: &Canvas, d: u32) -> Canvas {
        gray(src.width, src.height, |x, y| {
            let sx = (x + d).min(src.width - 1);
            src.pixels[(y * src.width + sx) as usize] & 0xff
        })
    }

    #[test]
    fn census_is_monotone_invariant() {
        // Even-valued texture so halving is exact/injective:
        // a monotone brightness change preserves comparisons.
        let base = textured(24, 18, 7);
        let a = gray(24, 18, |x, y| {
            (base.pixels[(y * 24 + x) as usize] & 0x7f) * 2
        });
        let b = gray(24, 18, |x, y| {
            let v = a.pixels[(y * 24 + x) as usize] & 0xff;
            (v / 2) + 40
        });
        assert_eq!(census_transform(&a, 2), census_transform(&b, 2));
        assert!(census_transform(&a, 0).is_none());
        assert!(census_transform(&a, MAX_CENSUS_RADIUS + 1).is_none());
    }

    #[test]
    fn sgm_recovers_known_disparity() {
        let left = textured(96, 64, 42);
        let right = shifted_left(&left, 6);
        let spec = StereoSpec {
            max_disparity: 16,
            ..StereoSpec::default()
        };
        let map = sgm_disparity(&left, &right, &spec).unwrap();
        let median = map.median_disparity().unwrap();
        assert!((median - 6.0).abs() < 0.6, "median {median}");
        // Interior pixels should mostly be near 6.
        let mut good = 0;
        let mut total = 0;
        for y in 8..56 {
            for x in 20..80 {
                let i = (y * 96 + x) as usize;
                total += 1;
                if map.valid[i] && (map.disparity[i] - 6.0).abs() < 1.0 {
                    good += 1;
                }
            }
        }
        assert!(good as f64 / total as f64 > 0.85, "{good}/{total}");
        let report = stereo_report(&map).unwrap();
        assert!(report.valid_fraction > 0.9);
        assert!(disparity_canvas(&map, 16.0).is_some());
    }

    #[test]
    fn sgm_identical_images_zero_disparity() {
        let img = textured(64, 48, 3);
        let spec = StereoSpec {
            max_disparity: 12,
            ..StereoSpec::default()
        };
        let map = sgm_disparity(&img, &img, &spec).unwrap();
        assert!(map.median_disparity().unwrap() < 0.6);
    }

    #[test]
    fn stereo_validation_and_helpers() {
        let left = textured(48, 32, 9);
        let right = shifted_left(&left, 4);
        let bad = StereoSpec {
            p1: 32,
            p2: 8,
            ..StereoSpec::default()
        };
        assert!(sgm_disparity(&left, &right, &bad).is_none());
        let spec = StereoSpec {
            max_disparity: 10,
            ..StereoSpec::default()
        };
        let (map, _invalidated) = stereo_consistency_check(&left, &right, &spec, 1.0).unwrap();
        assert!((map.median_disparity().unwrap() - 4.0).abs() < 0.6);
        let filled = fill_occlusions(&map).unwrap();
        assert!(filled.disparity.iter().all(|d| d.is_finite()));
        let depth = depth_from_disparity(&map, 500.0, 0.1).unwrap();
        // d ~ 4 => Z ~ 500*0.1/4 = 12.5 where valid.
        let mut depths: Vec<f32> = depth.into_iter().filter(|&z| z > 0.0).collect();
        depths.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let med = depths[depths.len() / 2];
        assert!((med - 12.5).abs() < 3.0, "depth {med}");
        assert!(depth_from_disparity(&map, -1.0, 0.1).is_none());
        let ana = anaglyph(&left, &right).unwrap();
        let (_, r, g, b) = channels(ana.pixels[100]);
        assert_eq!(r as u32, (left.pixels[100] >> 16) & 0xff);
        assert_eq!(g as u32, (right.pixels[100] >> 8) & 0xff);
        assert_eq!(b as u32, right.pixels[100] & 0xff);
        // Forged map rejected.
        let forged = DisparityMap {
            width: 4,
            height: 4,
            disparity: vec![1.0; 3],
            confidence: vec![0.5; 16],
            valid: vec![true; 16],
        };
        assert!(!forged.validate());
        assert!(fill_occlusions(&forged).is_none());
    }

    #[test]
    fn gray_scott_bounded_deterministic_and_grows() {
        let spec = GrayScottSpec {
            steps: 400,
            ..GrayScottSpec::default()
        };
        let a = gray_scott(64, 64, &spec, 5, 6).unwrap();
        let b = gray_scott(64, 64, &spec, 5, 6).unwrap();
        assert_eq!(a, b);
        assert!(a.u.iter().chain(&a.v).all(|x| (0.0..=1.0).contains(x)));
        let report = reaction_report(&a).unwrap();
        assert!(!report.extinct, "coral regime should sustain v");
        assert!(report.coverage > 0.01, "coverage {}", report.coverage);
        assert!(render_reaction(&a).is_some());
        // No feed/kill and no diffusion of v: activator decays
        // where reaction cannot sustain it... with F=k=0 the
        // reaction still converts u; just check validation.
        let bad = GrayScottSpec {
            feed: f64::NAN,
            ..GrayScottSpec::default()
        };
        assert!(gray_scott(32, 32, &bad, 1, 1).is_none());
        assert!(gray_scott(2, 32, &spec, 1, 1).is_none());
    }

    #[test]
    fn life_rules_parse_and_evolve() {
        assert_eq!(LifeRule::conway().to_text(), "B3/S23");
        assert_eq!(LifeRule::parse("b36/s23").unwrap().to_text(), "B36/S23");
        assert!(LifeRule::parse("B33/S23").is_none());
        assert!(LifeRule::parse("B9/S23").is_none());
        assert!(LifeRule::parse("3/23").is_none());
        assert!(LifeRule::parse("B3").is_none());
        // Block: still life, period 1.
        let mut block = vec![false; 100];
        for (x, y) in [(4, 4), (5, 4), (4, 5), (5, 5)] {
            block[y * 10 + x] = true;
        }
        let r = run_life_like(10, 10, &block, &LifeRule::conway(), 5, false).unwrap();
        assert_eq!(r.period, Some(1));
        assert_eq!(r.population(), 4);
        // Blinker: period 2.
        let mut blinker = vec![false; 100];
        for x in 4..7 {
            blinker[5 * 10 + x] = true;
        }
        let r = run_life_like(10, 10, &blinker, &LifeRule::conway(), 4, false).unwrap();
        assert_eq!(r.period, Some(2));
        assert_eq!(r.population_history, vec![3, 3, 3, 3, 3]);
        // Glider translates by (1,1) after 4 generations.
        let mut glider = vec![false; 400];
        for (x, y) in [(1, 0), (2, 1), (0, 2), (1, 2), (2, 2)] {
            glider[(y + 2) * 20 + x + 2] = true;
        }
        let r = run_life_like(20, 20, &glider, &LifeRule::conway(), 4, false).unwrap();
        let mut expected = vec![false; 400];
        for (x, y) in [(1, 0), (2, 1), (0, 2), (1, 2), (2, 2)] {
            expected[(y + 3) * 20 + x + 3] = true;
        }
        assert_eq!(r.cells, expected);
        // Single cell dies.
        let mut lone = vec![false; 25];
        lone[12] = true;
        let r = run_life_like(5, 5, &lone, &LifeRule::conway(), 2, true).unwrap();
        assert!(r.extinct);
        // Soup + canvas seeding + render.
        let soup = life_soup(32, 32, 0.3, 11).unwrap();
        let r = run_life_like(32, 32, &soup, &LifeRule::conway(), 20, true).unwrap();
        assert!(r.validate());
        assert!(render_cells(32, 32, &r.cells, 0xffffffff, 0xff000000).is_some());
        assert!(run_life_like(10, 10, &block[..50], &LifeRule::conway(), 1, false).is_none());
    }

    #[test]
    fn brians_brain_and_cyclic() {
        // A 2x2 on-block: each on cell becomes dying; corners
        // of the surrounding ring see exactly 2 on neighbours
        // at edge-adjacent positions... just check invariants
        // and the exact first step of a known seed: two
        // horizontally adjacent on cells birth the cells above
        // and below the gap? Cells above both see 2.
        let mut seed = vec![0u8; 100];
        seed[5 * 10 + 4] = 1;
        seed[5 * 10 + 5] = 1;
        let next = brians_brain(10, 10, &seed, 1).unwrap();
        assert_eq!(next[5 * 10 + 4], 2);
        assert_eq!(next[4 * 10 + 4], 1);
        assert_eq!(next[4 * 10 + 5], 1);
        assert_eq!(next[6 * 10 + 4], 1);
        assert!(brians_brain(10, 10, &[3u8; 100], 1).is_none());
        let cyc = cyclic_ca(48, 48, 8, 1, 60, 3).unwrap();
        assert!(cyc.iter().all(|&s| s < 8));
        // Spirals: many states should still be present.
        let present: HashSet<u8> = cyc.iter().copied().collect();
        assert!(present.len() >= 6, "states present {}", present.len());
        assert!(cyclic_ca(8, 8, 1, 1, 1, 1).is_none());
    }

    #[test]
    fn sdf_shapes_and_smooth_min() {
        let sphere = SdfShape::Sphere {
            center: [0.0, 0.0, 0.0],
            radius: 2.0,
        };
        assert!((sphere.distance([3.0, 0.0, 0.0]).unwrap() - 1.0).abs() < 1e-12);
        assert!((sphere.distance([0.0, 0.0, 0.0]).unwrap() + 2.0).abs() < 1e-12);
        let torus = SdfShape::Torus {
            center: [0.0; 3],
            ring: 3.0,
            tube: 1.0,
        };
        assert!(torus.distance([4.0, 0.0, 0.0]).unwrap().abs() < 1e-12);
        assert!((torus.distance([0.0, 0.0, 0.0]).unwrap() - 2.0).abs() < 1e-12);
        let capsule = SdfShape::Capsule {
            a: [0.0, 0.0, 0.0],
            b: [4.0, 0.0, 0.0],
            radius: 1.0,
        };
        assert!(capsule.distance([2.0, 1.0, 0.0]).unwrap().abs() < 1e-12);
        assert!((capsule.distance([6.0, 0.0, 0.0]).unwrap() - 1.0).abs() < 1e-12);
        let bx = SdfShape::RoundedBox {
            center: [0.0; 3],
            half: [1.0, 2.0, 3.0],
            rounding: 0.5,
        };
        assert!((bx.distance([0.0, 0.0, 0.0]).unwrap() + 1.5).abs() < 1e-12);
        // Smooth min dips below the hard min near the blend.
        assert_eq!(smooth_min(1.0, 2.0, 0.0), Some(1.0));
        let blended = smooth_min(0.0, 0.0, 1.0).unwrap();
        assert!((blended + 0.25).abs() < 1e-12);
        assert!(smooth_min(f64::NAN, 0.0, 1.0).is_none());
    }

    #[test]
    fn marching_tetrahedra_sphere_and_torus() {
        let field = sdf_volume(
            41,
            41,
            41,
            0.25,
            [-5.0, -5.0, -5.0],
            &[SdfShape::Sphere {
                center: [0.0, 0.0, 0.0],
                radius: 3.0,
            }],
            0.0,
        )
        .unwrap();
        let mesh = marching_tetrahedra(&field, 0.0).unwrap();
        assert!(mesh.validate());
        assert!(!mesh.faces.is_empty());
        let volume = mesh.signed_volume().unwrap();
        let expected_v = 4.0 / 3.0 * std::f64::consts::PI * 27.0;
        assert!(
            (volume - expected_v).abs() / expected_v < 0.08,
            "volume {volume} vs {expected_v}"
        );
        let area = mesh.surface_area().unwrap();
        let expected_a = 4.0 * std::f64::consts::PI * 9.0;
        assert!(
            (area - expected_a).abs() / expected_a < 0.12,
            "area {area} vs {expected_a}"
        );
        assert_eq!(mesh.euler_characteristic(), Some(2));
        let centroid = mesh.centroid().unwrap();
        // Grid coords: centre of the volume is (5,5,5).
        for axis in 0..3 {
            assert!((centroid[axis] - 5.0).abs() < 0.2);
        }
        let img = render_iso_mesh(&mesh, 96, 96).unwrap();
        let lit = img.pixels.iter().filter(|&&p| p != 0xff10_1418).count();
        assert!(lit > 1_000, "lit {lit}");
        // Torus: genus 1 => Euler characteristic 0.
        let field = sdf_volume(
            49,
            33,
            49,
            0.25,
            [-6.0, -4.0, -6.0],
            &[SdfShape::Torus {
                center: [0.0; 3],
                ring: 3.0,
                tube: 1.2,
            }],
            0.0,
        )
        .unwrap();
        let mesh = marching_tetrahedra(&field, 0.0).unwrap();
        assert_eq!(mesh.euler_characteristic(), Some(0));
        let expected_v = 2.0 * std::f64::consts::PI.powi(2) * 3.0 * 1.2 * 1.2;
        let volume = mesh.signed_volume().unwrap();
        assert!(
            (volume - expected_v).abs() / expected_v < 0.1,
            "torus volume {volume} vs {expected_v}"
        );
        // Empty level set and forged field.
        let empty = marching_tetrahedra(&field, -100.0).unwrap();
        assert!(empty.faces.is_empty());
        let forged = ScalarField {
            width: 4,
            height: 4,
            depth: 4,
            spacing: 1.0,
            values: vec![0.0; 10],
        };
        assert!(marching_tetrahedra(&forged, 0.0).is_none());
        // Metaball blend of two spheres stays one component
        // (Euler 2) when they overlap through the blend.
        let field = sdf_volume(
            49,
            33,
            33,
            0.25,
            [-6.0, -4.0, -4.0],
            &[
                SdfShape::Sphere {
                    center: [-1.6, 0.0, 0.0],
                    radius: 1.6,
                },
                SdfShape::Sphere {
                    center: [1.6, 0.0, 0.0],
                    radius: 1.6,
                },
            ],
            1.2,
        )
        .unwrap();
        let mesh = marching_tetrahedra(&field, 0.0).unwrap();
        assert_eq!(mesh.euler_characteristic(), Some(2));
    }

    #[test]
    fn radon_point_and_disk_reconstruction() {
        // Single bright pixel: each projection peaks at
        // s = x cos t + y sin t (relative to centre).
        let img = gray(65, 65, |x, y| if x == 44 && y == 32 { 255 } else { 0 });
        let sino = radon_transform(&img, 36).unwrap();
        assert!(sino.validate());
        let bins = sino.bins as usize;
        let offset = (bins as f64 - 1.0) / 2.0;
        for a in 0..36 {
            let theta = a as f64 * std::f64::consts::PI / 36.0;
            let expected_s = 12.0 * theta.cos();
            let row = &sino.values[a * bins..(a + 1) * bins];
            let peak = row
                .iter()
                .enumerate()
                .max_by(|x, y| x.1.partial_cmp(y.1).unwrap())
                .unwrap()
                .0 as f64
                - offset;
            assert!(
                (peak - expected_s).abs() <= 1.5,
                "angle {a}: {peak} vs {expected_s}"
            );
        }
        // Disk phantom reconstructs with high correlation and
        // centre value near 1.
        let disk = gray(64, 64, |x, y| {
            let (dx, dy) = (x as f64 - 31.5, y as f64 - 31.5);
            if dx * dx + dy * dy < 18.0 * 18.0 {
                255
            } else {
                0
            }
        });
        let report = radon_report(&disk, 90, RampFilter::RamLak).unwrap();
        assert!(report.correlation > 0.9, "corr {}", report.correlation);
        assert!(report.rmse < 0.25, "rmse {}", report.rmse);
        let sino = radon_transform(&disk, 90).unwrap();
        let recon = filtered_back_projection(&sino, RampFilter::Hann).unwrap();
        let centre = recon[32 * 64 + 32];
        let corner = recon[2 * 64 + 2];
        assert!(centre > 0.7, "centre {centre}");
        assert!(corner.abs() < 0.2, "corner {corner}");
        assert!(inverse_radon_canvas(&sino, RampFilter::SheppLogan).is_some());
        // Unfiltered back-projection is far blurrier (higher
        // RMSE) than Ram-Lak.
        let plain = radon_report(&disk, 90, RampFilter::None).unwrap();
        assert!(plain.rmse > report.rmse);
        assert!(radon_transform(&disk, 0).is_none());
        assert!(radon_transform(&disk, MAX_RADON_ANGLES + 1).is_none());
    }

    #[test]
    fn kd_tree_matches_brute_force() {
        let mut rng = Rng::new(99);
        let points: Vec<[f64; 2]> = (0..500)
            .map(|_| [rng.unit() * 100.0, rng.unit() * 100.0])
            .collect();
        let tree = KdTree::new(&points).unwrap();
        assert_eq!(tree.len(), 500);
        for _ in 0..25 {
            let query = [rng.unit() * 100.0, rng.unit() * 100.0];
            let mut brute: Vec<(f64, usize)> = points
                .iter()
                .enumerate()
                .map(|(i, p)| (dist2(p, &query), i))
                .collect();
            brute.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap().then(a.1.cmp(&b.1)));
            let knn = tree.k_nearest(&query, 7).unwrap();
            for (rank, (index, distance)) in knn.iter().enumerate() {
                assert_eq!(*index, brute[rank].1);
                assert!((distance - brute[rank].0.sqrt()).abs() < 1e-9);
            }
            assert_eq!(tree.nearest(&query).unwrap().0, brute[0].1);
            let radius = 12.0;
            let found = tree.radius_search(&query, radius).unwrap();
            let expected: Vec<usize> = brute
                .iter()
                .filter(|(d2, _)| *d2 <= radius * radius)
                .map(|&(_, i)| i)
                .collect::<Vec<_>>();
            let mut expected_sorted = expected.clone();
            expected_sorted.sort_unstable();
            assert_eq!(found, expected_sorted);
        }
        assert!(tree.k_nearest(&[0.0, 0.0], 0).is_none());
        assert!(tree.k_nearest(&[f64::NAN, 0.0], 1).is_none());
        assert!(KdTree::<2>::new(&[]).is_none());
    }

    fn blob_points() -> Vec<[f64; 2]> {
        let mut rng = Rng::new(1234);
        let mut points = Vec::new();
        for (cx, cy) in [(10.0, 10.0), (50.0, 12.0), (30.0, 45.0)] {
            for _ in 0..60 {
                // Box-Muller-ish: sum of uniforms, sd ~1.4.
                let dx: f64 = (0..4).map(|_| rng.unit()).sum::<f64>() - 2.0;
                let dy: f64 = (0..4).map(|_| rng.unit()).sum::<f64>() - 2.0;
                points.push([cx + dx * 2.0, cy + dy * 2.0]);
            }
        }
        points.push([90.0, 90.0]); // noise
        points.push([5.0, 80.0]); // noise
        points
    }

    #[test]
    fn dbscan_finds_blobs_and_noise() {
        let points = blob_points();
        let result = dbscan(&points, 3.0, 4).unwrap();
        assert!(result.validate());
        assert_eq!(result.clusters, 3);
        assert_eq!(result.noise, 2);
        assert_eq!(result.labels[180], -1);
        assert_eq!(result.labels[181], -1);
        let sizes = result.cluster_sizes();
        assert!(sizes.iter().all(|&s| s >= 55), "sizes {sizes:?}");
        let sil = silhouette_score(&points, &result.labels).unwrap();
        assert!(sil > 0.6, "sil {sil}");
        let db = davies_bouldin(&points, &result.labels).unwrap();
        assert!(db < 0.6, "db {db}");
        assert!(dbscan(&points, -1.0, 4).is_none());
        assert!(dbscan(&points, 3.0, 0).is_none());
        // Canvas colour clustering: two flat halves.
        let img = gray(32, 32, |x, _| if x < 16 { 30 } else { 220 });
        let colours = dbscan_canvas_colors(&img, 20.0, 8).unwrap();
        assert_eq!(colours.clusters, 2);
        assert_eq!(colours.noise, 0);
        assert!(render_labels(32, 32, &colours).is_some());
    }

    #[test]
    fn agglomerative_linkages_and_dendrogram() {
        let points = blob_points();
        let clean = &points[..180];
        for linkage in [
            Linkage::Single,
            Linkage::Complete,
            Linkage::Average,
            Linkage::Ward,
        ] {
            let tree = agglomerative(clean, linkage).unwrap();
            assert!(tree.validate());
            assert_eq!(tree.merges.len(), 179);
            // Merge heights are non-decreasing for these
            // linkages (no inversions).
            assert!(
                tree.merges
                    .windows(2)
                    .all(|w| w[1].height >= w[0].height - 1e-9),
                "{linkage:?} heights not monotone"
            );
            let labels = tree.labels_at(3).unwrap();
            // Each true blob should be (nearly) one label.
            for blob in 0..3 {
                let slice = &labels[blob * 60..(blob + 1) * 60];
                let majority = (0..3)
                    .map(|l| slice.iter().filter(|&&x| x == l).count())
                    .max()
                    .unwrap();
                assert!(
                    majority >= 58,
                    "{linkage:?} blob {blob} majority {majority}"
                );
            }
            assert_eq!(tree.labels_at(1).unwrap().iter().max(), Some(&0));
            assert!(tree.labels_at(0).is_none());
            assert!(tree.labels_at(181).is_none());
        }
        // Exact small case: points on a line at 0, 1, 10, 11.
        let line = vec![[0.0, 0.0], [1.0, 0.0], [10.0, 0.0], [11.0, 0.0]];
        let tree = agglomerative(&line, Linkage::Complete).unwrap();
        assert!((tree.merges[0].height - 1.0).abs() < 1e-12);
        assert!((tree.merges[1].height - 1.0).abs() < 1e-12);
        assert!((tree.merges[2].height - 11.0).abs() < 1e-12);
        let labels = tree.labels_at(2).unwrap();
        assert_eq!(labels[0], labels[1]);
        assert_eq!(labels[2], labels[3]);
        assert_ne!(labels[0], labels[2]);
    }

    #[test]
    fn jacobi_eigen_known_matrices() {
        let eigen = jacobi_eigen(&[2.0, 1.0, 1.0, 2.0], 2).unwrap();
        assert!(eigen.validate());
        assert!((eigen.values[0] - 3.0).abs() < 1e-10);
        assert!((eigen.values[1] - 1.0).abs() < 1e-10);
        // Orthonormal vectors.
        for v in &eigen.vectors {
            let norm: f64 = v.iter().map(|x| x * x).sum::<f64>().sqrt();
            assert!((norm - 1.0).abs() < 1e-10);
        }
        let dot: f64 = eigen.vectors[0]
            .iter()
            .zip(&eigen.vectors[1])
            .map(|(a, b)| a * b)
            .sum();
        assert!(dot.abs() < 1e-10);
        // Random symmetric 6x6: A v = lambda v and
        // reconstruction A = V Lambda V^T.
        let mut rng = Rng::new(8);
        let n = 6;
        let mut a = vec![0f64; n * n];
        for i in 0..n {
            for j in i..n {
                let value = rng.unit() * 4.0 - 2.0;
                a[i * n + j] = value;
                a[j * n + i] = value;
            }
        }
        let eigen = jacobi_eigen(&a, n).unwrap();
        for (value, vector) in eigen.values.iter().zip(&eigen.vectors) {
            for i in 0..n {
                let av: f64 = (0..n).map(|j| a[i * n + j] * vector[j]).sum();
                assert!((av - value * vector[i]).abs() < 1e-8);
            }
        }
        assert!(jacobi_eigen(&[1.0, 2.0, 0.0, 1.0], 2).is_none()); // asymmetric
        assert!(jacobi_eigen(&[1.0, 2.0], 2).is_none());
        assert!(jacobi_eigen(&[f64::NAN], 1).is_none());
    }

    #[test]
    fn pca_correlated_data_and_canvas() {
        // Points along y = 2x plus small noise: PC1 dominates.
        let mut rng = Rng::new(21);
        let samples: Vec<Vec<f64>> = (0..200)
            .map(|i| {
                let x = i as f64 / 10.0;
                vec![x, 2.0 * x + (rng.unit() - 0.5) * 0.2]
            })
            .collect();
        let model = pca_fit(&samples).unwrap();
        assert!(model.validate());
        assert!(model.explained_variance_ratio[0] > 0.98);
        let ratio_sum: f64 = model.explained_variance_ratio.iter().sum();
        assert!((ratio_sum - 1.0).abs() < 1e-9);
        assert_eq!(model.components_for_variance(0.95), Some(1));
        // Full reconstruction is exact; 1-component is close.
        let full = pca_reconstruction_mse(&model, &samples, 2).unwrap();
        assert!(full < 1e-20, "full mse {full}");
        let one = pca_reconstruction_mse(&model, &samples, 1).unwrap();
        assert!(one < 0.05, "one mse {one}");
        // PC1 direction is ~(1,2)/sqrt(5) up to sign.
        let pc1 = &model.components[0];
        let alignment = (pc1[0] * 0.4472 + pc1[1] * 0.8944).abs();
        assert!(alignment > 0.99, "alignment {alignment}");
        assert!(pca_fit(&[vec![1.0]]).is_none());
        assert!(model.project(&[1.0], 1).is_none());
        // Canvas colour PCA: red-green gradient image.
        let img = Canvas::from_pixels(
            64,
            64,
            (0..64 * 64)
                .map(|i| {
                    let x = (i % 64) as u32;
                    0xff00_0000 | ((x * 4) << 16) | ((255 - x * 4) << 8) | 40
                })
                .collect(),
        )
        .unwrap();
        let colour = canvas_color_pca(&img).unwrap();
        assert!(colour.explained_variance_ratio[0] > 0.99);
        // Patch PCA on a smooth gradient: few components hold
        // almost all variance, RMSE small.
        let smooth = gray(64, 64, |x, y| (x * 2 + y) % 256);
        let (recon, report) = patch_pca(&smooth, 4, 2).unwrap();
        assert_eq!(report.patches, 256);
        assert!(
            report.variance_retained > 0.9,
            "{}",
            report.variance_retained
        );
        assert!(report.rmse < 5.0, "rmse {}", report.rmse);
        assert_eq!(recon.width, 64);
        assert!(patch_pca(&smooth, 3, 99).is_none());
    }

    #[test]
    fn low_rank_and_nmf() {
        // Rank-1 matrix u v^T: singular values known.
        let u = [1.0, 2.0, 3.0];
        let v = [4.0, -1.0, 0.5, 2.0];
        let matrix: Vec<f64> = u
            .iter()
            .flat_map(|&a| v.iter().map(move |&b| a * b))
            .collect();
        let (approx, singular) = low_rank_approx(&matrix, 3, 4, 1).unwrap();
        let expected_sv =
            (u.iter().map(|x| x * x).sum::<f64>() * v.iter().map(|x| x * x).sum::<f64>()).sqrt();
        assert!((singular[0] - expected_sv).abs() < 1e-9);
        assert!(singular[1] < 1e-5, "sv2 {}", singular[1]);
        for (a, b) in approx.iter().zip(&matrix) {
            assert!((a - b).abs() < 1e-9);
        }
        let (zero, _) = low_rank_approx(&matrix, 3, 4, 0).unwrap();
        assert!(zero.iter().all(|&x| x == 0.0));
        assert!(low_rank_approx(&matrix, 3, 4, 4).is_none());
        // NMF recovers a planted non-negative rank-2 matrix.
        let mut rng = Rng::new(4);
        let (rows, cols, rank) = (20, 16, 2);
        let w_true: Vec<f64> = (0..rows * rank).map(|_| rng.unit() * 3.0).collect();
        let h_true: Vec<f64> = (0..rank * cols).map(|_| rng.unit() * 3.0).collect();
        let mut planted = vec![0f64; rows * cols];
        for r in 0..rows {
            for c in 0..cols {
                planted[r * cols + c] = (0..rank)
                    .map(|i| w_true[r * rank + i] * h_true[i * cols + c])
                    .sum();
            }
        }
        let result = nmf(&planted, rows, cols, 2, 300, 17).unwrap();
        assert!(result.validate());
        // Error history is non-increasing (Lee-Seung).
        assert!(
            result.error_history.windows(2).all(|w| w[1] <= w[0] + 1e-9),
            "error increased: {:?}",
            &result.error_history[..5]
        );
        let rel = result.relative_error(&planted).unwrap();
        assert!(rel < 0.02, "relative error {rel}");
        // Negative entries refused; canvas wrapper works.
        let mut bad = planted.clone();
        bad[0] = -1.0;
        assert!(nmf(&bad, rows, cols, 2, 10, 1).is_none());
        let img = gray(32, 24, |x, y| ((x * x + y * 3) % 200) + 20);
        let (recon, factors) = nmf_canvas(&img, 3, 100, 2).unwrap();
        assert_eq!(recon.width, 32);
        let original = luma_field(&img);
        assert!(factors.relative_error(&original).unwrap() < 0.2);
    }

    #[test]
    fn hostile_inputs_are_refused() {
        // Forged canvas (pixel count mismatch).
        let forged = Canvas {
            width: 100,
            height: 100,
            pixels: vec![0; 10],
        };
        assert!(census_transform(&forged, 2).is_none());
        assert!(radon_transform(&forged, 10).is_none());
        assert!(canvas_color_pca(&forged).is_none());
        // Non-finite points / samples.
        assert!(dbscan(&[[f64::INFINITY, 0.0]], 1.0, 1).is_none());
        assert!(agglomerative(&[[0.0, f64::NAN]], Linkage::Single).is_none());
        assert!(silhouette_score(&[[0.0, 0.0]], &[0]).is_none());
        assert!(pca_fit(&[vec![f64::NAN], vec![1.0]]).is_none());
        // Oversized work requests refused by caps, not run.
        let big = gray(256, 256, |x, y| (x + y) % 256);
        let spec = StereoSpec {
            max_disparity: MAX_DISPARITY,
            ..StereoSpec::default()
        };
        // 256*256*257*5 = 84M: allowed. A 2048x2048 canvas at
        // max disparity would exceed the work cap; simulate
        // via the cap arithmetic rather than allocating it.
        assert!(sgm_disparity(&big, &big, &spec).is_some());
        assert!(!work_ok(&[2048 * 2048, 257, 5]));
        assert!(gray_scott(
            512,
            512,
            &GrayScottSpec {
                steps: MAX_CA_STEPS,
                ..GrayScottSpec::default()
            },
            1,
            1
        )
        .is_none());
    }
}
