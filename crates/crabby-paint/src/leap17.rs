//! Leap-17 depth: scale-space keypoints with SIFT-like
//! descriptors and affine verification, HOG descriptors,
//! integral images with Haar-like features and local
//! statistics, image moments (Hu invariants and Zernike
//! moments), and visual saliency (spectral residual and
//! centre-surround).
//!
//! What was already here and is deliberately *not* repeated:
//! Harris corners and template matching (`register`), Canny
//! edges, structure tensors, GLCM/LBP texture descriptors,
//! mean-shift, active contours and curve fitting (`leap16`),
//! Gabor texture banks and phase correlation (`leap15`),
//! wavelets/DCT, GrabCut, panorama homographies with RANSAC
//! and texture quilting (`leap14`), optical flow, restoration,
//! fusion, Hough geometry and PatchMatch (Leap-13), and
//! connected-component area/centroid/perimeter statistics
//! (`segment`). This module adds the neighbouring classical
//! detection/description families those modules do not cover:
//!
//! - **Scale-space keypoints** (Lowe's SIFT pipeline, simplified
//!   but complete): Gaussian scale space over octaves,
//!   difference-of-Gaussians extrema with contrast and
//!   edge-response rejection, sub-pixel quadratic refinement,
//!   dominant-orientation assignment, 128-element gradient
//!   histogram descriptors (4x4 cells x 8 orientations,
//!   normalised, clipped, renormalised), mutual nearest
//!   neighbour matching with Lowe's ratio test, and affine
//!   model estimation with deterministic RANSAC verification.
//!   Harris (`register`) finds corners at one scale with no
//!   descriptor; homography RANSAC (`leap14`) needs four-point
//!   correspondences for perspective, not affine verification
//!   of descriptor matches.
//! - **HOG descriptors** (Dalal & Triggs): cell gradient
//!   orientation histograms with overlapping block
//!   normalisation (L2-Hys), signed or unsigned orientations,
//!   descriptor distance, a dominant-orientation glyph render
//!   and a report. GLCM/LBP (`leap16`) and Gabor banks
//!   (`leap15`) describe texture; HOG describes shape layout
//!   for detection windows, which nothing here produced.
//! - **Integral images** (summed-area tables, Viola-Jones):
//!   O(1) rectangle sum/mean/variance, integral box blur,
//!   per-pixel local mean/std fields, local contrast
//!   normalisation, and Haar-like rectangle features
//!   (edge/line/diagonal/centre-surround) with a generated
//!   feature bank and strongest-feature report. Earlier modules
//!   used summed-area tables internally (`fusion`,
//!   `optical_flow`) but exposed no integral-image API, no
//!   Haar features and no local-statistics fields.
//! - **Image moments**: raw, central and normalised central
//!   moments, the seven Hu invariants (with signed-log form),
//!   centroid/orientation/eccentricity/equivalent-ellipse
//!   shape statistics, Hu shape distance, and Zernike moments
//!   over the unit disc with a descriptor distance. `segment`
//!   reports area/centroid/perimeter only; no moment invariants
//!   existed for shape matching.
//! - **Visual saliency**: Hou-Zhang spectral-residual saliency
//!   (log-spectrum residual, inverse FFT), multi-scale
//!   centre-surround (difference-of-Gaussians) saliency, their
//!   combination, non-maximum-suppressed fixation peaks, a
//!   maximum-mass saliency window (integral-image search), a
//!   heat-map render and a report. Seam carving (`seam_carve`)
//!   explicitly had no saliency; nothing here could say where
//!   the eye is drawn or suggest a content-aware crop window.
//!
//! Hostile-input rules, as elsewhere in the crate, with the
//! forged-struct discipline the Leap-13/14/15/16 reviews
//! established: canvases must be consistent, every public
//! entry point re-validates any struct with public fields
//! (dimensions against buffer lengths, value finiteness and
//! magnitude bounds, internal consistency such as monotonic
//! integral tables, normalised descriptor norms, moment
//! inequalities), every dimension/count/iteration combination
//! is capped by a *product* work bound checked before
//! allocation (not by independent per-parameter caps),
//! non-finite parameters are refused or sanitised, randomised
//! steps are deterministic for a given seed, and no function
//! panics on untrusted input (all indexing is bounds-derived,
//! all arithmetic that can overflow is checked or saturating).

use crate::canvas::Canvas;
use crate::frequency::fft_1d;
use crate::imaging::is_consistent_canvas;

/// Most pixels in any Leap-17 canvas operation.
pub const MAX_LEAP17_PIXELS: usize = 4_194_304;
/// Product work cap: the checked product of the size factors
/// that drive a call's inner loops (pixels x levels x kernel
/// taps, descriptor pairs x dimension, iterations x points,
/// pixels x moments, ...) must not exceed this. Independent
/// per-parameter caps are not sufficient on their own.
pub const MAX_LEAP17_WORK: usize = 536_870_912;
/// Most keypoints detected, described or matched per call.
pub const MAX_KEYPOINTS: usize = 4_096;
/// Most octaves in the scale space.
pub const MAX_KEYPOINT_OCTAVES: usize = 6;
/// Most scale intervals per octave.
pub const MAX_SCALES_PER_OCTAVE: usize = 5;
/// Descriptor length: 4x4 cells x 8 orientation bins.
pub const DESCRIPTOR_DIM: usize = 128;
/// Most descriptor pairs compared in one matching call
/// (pairs x [`DESCRIPTOR_DIM`] is also work-capped).
pub const MAX_MATCH_PAIRS: usize = 1_048_576;
/// Most point correspondences in affine estimation/RANSAC.
pub const MAX_AFFINE_POINTS: usize = 65_536;
/// Most RANSAC iterations (iterations x points work-capped).
pub const MAX_RANSAC_ITERATIONS_17: u32 = 100_000;
/// Largest HOG descriptor length.
pub const MAX_HOG_DIM: usize = 65_536;
/// Largest HOG cell side in pixels.
pub const MAX_HOG_CELL: usize = 64;
/// Most Haar features generated/evaluated per call.
pub const MAX_HAAR_FEATURES: usize = 4_096;
/// Largest local-statistics / box-blur radius.
pub const MAX_LOCAL_RADIUS: u32 = 512;
/// Highest Zernike order.
pub const MAX_ZERNIKE_ORDER: u32 = 12;
/// Most saliency peaks returned.
pub const MAX_SALIENCY_PEAKS: usize = 256;
/// Coordinates in point inputs are bounded to this magnitude
/// so squared terms in `f64` stay far from overflow.
pub const MAX_POINT_COORD_17: f32 = 1.0e6;

fn sane(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        fallback
    }
}

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_LEAP17_PIXELS
}

fn dims(canvas: &Canvas) -> (usize, usize) {
    (canvas.width as usize, canvas.height as usize)
}

/// Checked product of work factors against the product cap.
fn work_ok(factors: &[usize]) -> bool {
    let mut product: usize = 1;
    for &f in factors {
        match product.checked_mul(f) {
            Some(p) if p <= MAX_LEAP17_WORK => product = p,
            _ => return false,
        }
    }
    true
}

/// Validate a caller-supplied field: dimensions consistent
/// with the buffer, pixel count capped, every value finite
/// and inside `lo..=hi`. Forged fields are the hostile case
/// here, so the value scan is part of validation, not trust.
fn field_ok(field: &[f32], width: usize, height: usize, lo: f32, hi: f32) -> bool {
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return false;
    }
    match width.checked_mul(height) {
        Some(n) if n == field.len() && n <= MAX_LEAP17_PIXELS => {}
        _ => return false,
    }
    field.iter().all(|&v| v.is_finite() && v >= lo && v <= hi)
}

/// Rec.601 luma in `0.0..=1.0`. Fully transparent pixels
/// are canonical transparent black (proof round 5).
fn luma(px: u32) -> f32 {
    if px >> 24 == 0 {
        return 0.0;
    }
    let r = ((px >> 16) & 0xff) as f32;
    let g = ((px >> 8) & 0xff) as f32;
    let b = (px & 0xff) as f32;
    (0.299 * r + 0.587 * g + 0.114 * b) / 255.0
}

fn luma_field(canvas: &Canvas) -> Vec<f32> {
    canvas.pixels.iter().map(|&px| luma(px)).collect()
}

fn argb(alpha: u32, r: f32, g: f32, b: f32) -> u32 {
    if alpha & 0xff == 0 {
        return 0;
    }
    let c = |v: f32| -> u32 {
        if v.is_finite() {
            (v.clamp(0.0, 1.0) * 255.0).round() as u32
        } else {
            0
        }
    };
    ((alpha & 0xff) << 24) | (c(r) << 16) | (c(g) << 8) | c(b)
}

fn field_canvas(width: usize, height: usize, field: &[f32]) -> Option<Canvas> {
    if !field_ok(field, width, height, -1.0e6, 1.0e6) {
        return None;
    }
    let pixels: Vec<u32> = field
        .iter()
        .map(|&v| {
            let v = sane(v, 0.0, 1.0, 0.0);
            argb(0xff, v, v, v)
        })
        .collect();
    Canvas::from_pixels(width as u32, height as u32, pixels)
}

/// Deterministic splitmix64 stream; the only randomness source
/// in this module, so a seed fully determines every result.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed ^ 0x9e37_79b9_7f4a_7c15)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
}

/// Separable Gaussian blur of a field, edge-clamped. Sigma is
/// sanitised; the kernel radius is capped, and callers are
/// responsible for the product work check (pixels x taps).
fn gaussian_blur(field: &[f32], width: usize, height: usize, sigma: f32) -> Vec<f32> {
    let sigma = sane(sigma, 0.1, 32.0, 1.0);
    let radius = ((3.0 * sigma).ceil() as i32).clamp(1, 96);
    let mut kernel = Vec::with_capacity((2 * radius + 1) as usize);
    let mut sum = 0.0f32;
    for i in -radius..=radius {
        let v = (-(i as f32 * i as f32) / (2.0 * sigma * sigma)).exp();
        kernel.push(v);
        sum += v;
    }
    if sum <= 0.0 || !sum.is_finite() {
        return field.to_vec();
    }
    for v in &mut kernel {
        *v /= sum;
    }
    let clamp_idx =
        |v: i32, max: usize| -> usize { v.clamp(0, max.saturating_sub(1) as i32) as usize };
    let mut tmp = vec![0.0f32; field.len()];
    for y in 0..height {
        for x in 0..width {
            let mut acc = 0.0f32;
            for (ki, &kv) in kernel.iter().enumerate() {
                let sx = clamp_idx(x as i32 + ki as i32 - radius, width);
                acc += kv * field[y * width + sx];
            }
            tmp[y * width + x] = acc;
        }
    }
    let mut out = vec![0.0f32; field.len()];
    for y in 0..height {
        for x in 0..width {
            let mut acc = 0.0f32;
            for (ki, &kv) in kernel.iter().enumerate() {
                let sy = clamp_idx(y as i32 + ki as i32 - radius, height);
                acc += kv * tmp[sy * width + x];
            }
            out[y * width + x] = acc;
        }
    }
    out
}

/// Bilinear sample with edge clamping; coordinates sanitised.
fn bilinear(field: &[f32], width: usize, height: usize, x: f32, y: f32) -> f32 {
    if width == 0 || height == 0 || field.len() != width.saturating_mul(height) {
        return 0.0;
    }
    let x = sane(x, 0.0, (width - 1) as f32, 0.0);
    let y = sane(y, 0.0, (height - 1) as f32, 0.0);
    let x0 = x.floor() as usize;
    let y0 = y.floor() as usize;
    let x1 = (x0 + 1).min(width - 1);
    let y1 = (y0 + 1).min(height - 1);
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;
    let top = field[y0 * width + x0] * (1.0 - fx) + field[y0 * width + x1] * fx;
    let bottom = field[y1 * width + x0] * (1.0 - fx) + field[y1 * width + x1] * fx;
    top * (1.0 - fy) + bottom * fy
}

/// Solve a 3x3 linear system by Gaussian elimination with
/// partial pivoting; `None` when (near-)singular or non-finite.
fn solve3(a: [[f64; 3]; 3], b: [f64; 3]) -> Option<[f64; 3]> {
    let mut m = [[0.0f64; 4]; 3];
    for i in 0..3 {
        for j in 0..3 {
            if !a[i][j].is_finite() {
                return None;
            }
            m[i][j] = a[i][j];
        }
        if !b[i].is_finite() {
            return None;
        }
        m[i][3] = b[i];
    }
    for col in 0..3 {
        let mut pivot = col;
        for row in col + 1..3 {
            if m[row][col].abs() > m[pivot][col].abs() {
                pivot = row;
            }
        }
        if m[pivot][col].abs() < 1.0e-12 {
            return None;
        }
        m.swap(col, pivot);
        let d = m[col][col];
        for row in 0..3 {
            if row != col {
                let factor = m[row][col] / d;
                for k in col..4 {
                    m[row][k] -= factor * m[col][k];
                }
            }
        }
    }
    let out = [m[0][3] / m[0][0], m[1][3] / m[1][1], m[2][3] / m[2][2]];
    if out.iter().all(|v| v.is_finite()) {
        Some(out)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// Scale-space keypoints, descriptors, matching, affine verification
// ---------------------------------------------------------------------

/// Keypoint detection parameters. All fields are public, so
/// every entry point re-validates/sanitises them and applies
/// the product work cap before allocating anything.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KeypointSpec {
    /// Octaves of scale space (clamped to 1..=MAX_KEYPOINT_OCTAVES).
    pub octaves: usize,
    /// Scale intervals per octave (clamped 1..=MAX_SCALES).
    pub scales_per_octave: usize,
    /// Base Gaussian sigma at the first level (0.8..=4.0).
    pub base_sigma: f32,
    /// Minimum absolute DoG response (0.0..=0.5).
    pub contrast_threshold: f32,
    /// Edge-response ratio limit r; reject when
    /// Tr(H)^2/Det(H) >= (r+1)^2/r (clamped 1.0..=50.0).
    pub edge_ratio: f32,
    /// Cap on returned keypoints (strongest first).
    pub max_keypoints: usize,
}

impl Default for KeypointSpec {
    fn default() -> Self {
        Self {
            octaves: 3,
            scales_per_octave: 3,
            base_sigma: 1.6,
            contrast_threshold: 0.03,
            edge_ratio: 10.0,
            max_keypoints: 512,
        }
    }
}

impl KeypointSpec {
    fn valid(self) -> bool {
        (1..=MAX_KEYPOINT_OCTAVES).contains(&self.octaves)
            && (1..=MAX_SCALES_PER_OCTAVE).contains(&self.scales_per_octave)
            && (0.8..=4.0).contains(&self.base_sigma)
            && (0.0..=0.5).contains(&self.contrast_threshold)
            && (1.0..=50.0).contains(&self.edge_ratio)
            && (1..=MAX_KEYPOINTS).contains(&self.max_keypoints)
    }
}

/// One detected keypoint, in original-canvas coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Keypoint {
    pub x: f32,
    pub y: f32,
    /// Gaussian sigma of the detecting level, in canvas pixels.
    pub scale: f32,
    pub octave: usize,
    /// Signed DoG response (positive: bright blob on dark).
    pub response: f32,
    /// Dominant gradient orientation, radians.
    pub orientation: f32,
}

/// Validate a (possibly forged) keypoint against a canvas of
/// the given size. Positions may sit slightly outside the
/// canvas (descriptor sampling clamps), but not arbitrarily.
fn keypoint_ok(kp: &Keypoint, width: usize, height: usize) -> bool {
    kp.x.is_finite()
        && kp.y.is_finite()
        && kp.scale.is_finite()
        && kp.response.is_finite()
        && kp.orientation.is_finite()
        && kp.x >= -64.0
        && kp.y >= -64.0
        && kp.x <= width as f32 + 64.0
        && kp.y <= height as f32 + 64.0
        && kp.scale >= 0.25
        && kp.scale <= 512.0
        && kp.response.abs() <= 4.0
        && kp.orientation.abs() <= 64.0
        && kp.octave <= MAX_KEYPOINT_OCTAVES
}

/// Dominant orientations at one scale-space location: 36-bin
/// gradient histogram, smoothed, peaks at >= 80% of the max
/// each yield an orientation (Lowe's secondary-peak rule).
fn dominant_orientations(
    level: &[f32],
    width: usize,
    height: usize,
    cx: usize,
    cy: usize,
    sigma: f32,
) -> Vec<f32> {
    let radius = ((4.5 * sigma).round() as i32).clamp(2, 32);
    let weight_sigma = (1.5 * sigma).max(0.5);
    let mut hist = [0.0f32; 36];
    for dy in -radius..=radius {
        for dx in -radius..=radius {
            let x = cx as i32 + dx;
            let y = cy as i32 + dy;
            if x < 1 || y < 1 || x + 1 >= width as i32 || y + 1 >= height as i32 {
                continue;
            }
            let (x, y) = (x as usize, y as usize);
            let gx = level[y * width + x + 1] - level[y * width + x - 1];
            let gy = level[(y + 1) * width + x] - level[(y - 1) * width + x];
            let mag = gx.hypot(gy);
            if mag <= 0.0 || !mag.is_finite() {
                continue;
            }
            let dist2 = (dx * dx + dy * dy) as f32;
            let weight = mag * (-dist2 / (2.0 * weight_sigma * weight_sigma)).exp();
            let mut angle = gy.atan2(gx);
            if angle < 0.0 {
                angle += std::f32::consts::TAU;
            }
            let bin = ((angle / std::f32::consts::TAU * 36.0).round() as i32).rem_euclid(36);
            hist[bin as usize] += weight;
        }
    }
    // Circular smoothing, two passes of [0.25, 0.5, 0.25].
    for _ in 0..2 {
        let prev = hist;
        for i in 0..36 {
            hist[i] = 0.25 * prev[(i + 35) % 36] + 0.5 * prev[i] + 0.25 * prev[(i + 1) % 36];
        }
    }
    let max = hist.iter().copied().fold(0.0f32, f32::max);
    if max <= 0.0 || !max.is_finite() {
        return vec![0.0];
    }
    let mut out = Vec::new();
    for i in 0..36 {
        if hist[i] >= 0.8 * max && hist[i] >= hist[(i + 35) % 36] && hist[i] >= hist[(i + 1) % 36] {
            // Parabolic interpolation of the peak position.
            let l = hist[(i + 35) % 36];
            let c = hist[i];
            let r = hist[(i + 1) % 36];
            let denom = l - 2.0 * c + r;
            let offset = if denom.abs() > 1.0e-12 {
                (0.5 * (l - r) / denom).clamp(-0.5, 0.5)
            } else {
                0.0
            };
            out.push((i as f32 + offset) / 36.0 * std::f32::consts::TAU);
        }
    }
    if out.is_empty() {
        out.push(0.0);
    }
    out.truncate(4);
    out
}

/// Detect scale-space keypoints: Gaussian pyramid per octave,
/// DoG extrema over the 26-neighbourhood, contrast and
/// edge-response rejection, sub-pixel refinement, dominant
/// orientation assignment. Strongest (largest |response|)
/// first, deterministic tie-breaking.
pub fn detect_keypoints(canvas: &Canvas, spec: KeypointSpec) -> Option<Vec<Keypoint>> {
    if !canvas_ok(canvas) || !spec.valid() {
        return None;
    }
    let (width, height) = dims(canvas);
    if width < 8 || height < 8 {
        return Some(Vec::new());
    }
    let levels = spec.scales_per_octave + 3;
    // Product cap: pixels x octaves x levels x kernel taps.
    // Taps are bounded by the largest incremental sigma.
    let k = 2.0f32.powf(1.0 / spec.scales_per_octave as f32);
    let max_sigma = spec.base_sigma * k.powi(spec.scales_per_octave as i32 + 2);
    let taps = (6.0 * max_sigma).ceil() as usize + 1;
    if !work_ok(&[width * height, spec.octaves, levels, taps]) {
        return None;
    }
    let mut found: Vec<Keypoint> = Vec::new();
    // Orientation assignment costs a window scan per extremum;
    // bound the number of extrema that reach it so pathological
    // textures cannot turn detection into unbounded work. The
    // budget only binds at densities far above max_keypoints.
    let candidate_budget = (spec.max_keypoints * 8).clamp(8192, 32768);
    let mut candidates = 0usize;
    let mut exhausted = false;
    let mut octave_base = gaussian_blur(&luma_field(canvas), width, height, spec.base_sigma);
    let (mut ow, mut oh) = (width, height);
    for octave in 0..spec.octaves {
        if ow < 8 || oh < 8 {
            break;
        }
        // Gaussian levels for this octave.
        let mut images: Vec<Vec<f32>> = Vec::with_capacity(levels);
        images.push(octave_base.clone());
        for level in 1..levels {
            let sigma_prev = spec.base_sigma * k.powi(level as i32 - 1);
            let sigma = spec.base_sigma * k.powi(level as i32);
            let incremental = (sigma * sigma - sigma_prev * sigma_prev).max(0.01).sqrt();
            let blurred = gaussian_blur(&images[level - 1], ow, oh, incremental);
            images.push(blurred);
        }
        // Difference-of-Gaussians layers.
        let dogs: Vec<Vec<f32>> = (0..levels - 1)
            .map(|i| {
                images[i + 1]
                    .iter()
                    .zip(images[i].iter())
                    .map(|(a, b)| a - b)
                    .collect()
            })
            .collect();
        let octave_scale = (1usize << octave) as f32;
        let edge_limit = (spec.edge_ratio + 1.0) * (spec.edge_ratio + 1.0) / spec.edge_ratio;
        for d in 1..dogs.len() - 1 {
            let dog = &dogs[d];
            for y in 1..oh - 1 {
                for x in 1..ow - 1 {
                    let v = dog[y * ow + x];
                    if !v.is_finite() || v.abs() < spec.contrast_threshold {
                        continue;
                    }
                    // 26-neighbourhood extremum test.
                    let mut is_max = true;
                    let mut is_min = true;
                    'neighbours: for dd in d - 1..=d + 1 {
                        for dy in -1i32..=1 {
                            for dx in -1i32..=1 {
                                if dd == d && dx == 0 && dy == 0 {
                                    continue;
                                }
                                let n = dogs[dd]
                                    [(y as i32 + dy) as usize * ow + (x as i32 + dx) as usize];
                                if n >= v {
                                    is_max = false;
                                }
                                if n <= v {
                                    is_min = false;
                                }
                                if !is_max && !is_min {
                                    break 'neighbours;
                                }
                            }
                        }
                    }
                    if !is_max && !is_min {
                        continue;
                    }
                    // Edge-response rejection (Hessian of DoG).
                    let dxx = dog[y * ow + x + 1] + dog[y * ow + x - 1] - 2.0 * v;
                    let dyy = dog[(y + 1) * ow + x] + dog[(y - 1) * ow + x] - 2.0 * v;
                    let dxy = (dog[(y + 1) * ow + x + 1]
                        - dog[(y + 1) * ow + x - 1]
                        - dog[(y - 1) * ow + x + 1]
                        + dog[(y - 1) * ow + x - 1])
                        * 0.25;
                    let trace = dxx + dyy;
                    let det = dxx * dyy - dxy * dxy;
                    if det <= 0.0 || trace * trace / det >= edge_limit {
                        continue;
                    }
                    // Sub-pixel quadratic refinement in (x, y, d).
                    let gx = (dog[y * ow + x + 1] - dog[y * ow + x - 1]) * 0.5;
                    let gy = (dog[(y + 1) * ow + x] - dog[(y - 1) * ow + x]) * 0.5;
                    let gs = (dogs[d + 1][y * ow + x] - dogs[d - 1][y * ow + x]) * 0.5;
                    let dxs = (dogs[d + 1][y * ow + x + 1]
                        - dogs[d + 1][y * ow + x - 1]
                        - dogs[d - 1][y * ow + x + 1]
                        + dogs[d - 1][y * ow + x - 1])
                        * 0.25;
                    let dys = (dogs[d + 1][(y + 1) * ow + x]
                        - dogs[d + 1][(y - 1) * ow + x]
                        - dogs[d - 1][(y + 1) * ow + x]
                        + dogs[d - 1][(y - 1) * ow + x])
                        * 0.25;
                    let dss = dogs[d + 1][y * ow + x] + dogs[d - 1][y * ow + x] - 2.0 * v;
                    let hessian = [
                        [dxx as f64, dxy as f64, dxs as f64],
                        [dxy as f64, dyy as f64, dys as f64],
                        [dxs as f64, dys as f64, dss as f64],
                    ];
                    let (mut fx, mut fy, mut fs) = (x as f32, y as f32, d as f32);
                    let mut response = v;
                    if let Some(offset) =
                        solve3(hessian, [-(gx as f64), -(gy as f64), -(gs as f64)])
                    {
                        if offset.iter().all(|o| o.abs() <= 0.5) {
                            fx += offset[0] as f32;
                            fy += offset[1] as f32;
                            fs += offset[2] as f32;
                            response = v + 0.5
                                * (gx * offset[0] as f32
                                    + gy * offset[1] as f32
                                    + gs * offset[2] as f32);
                        }
                    }
                    if response.abs() < spec.contrast_threshold {
                        continue;
                    }
                    candidates += 1;
                    if candidates > candidate_budget {
                        exhausted = true;
                        break;
                    }
                    let sigma_level = spec.base_sigma * k.powf(fs);
                    let orientations =
                        dominant_orientations(&images[d + 1], ow, oh, x, y, sigma_level);
                    for orientation in orientations {
                        found.push(Keypoint {
                            x: fx * octave_scale,
                            y: fy * octave_scale,
                            scale: sigma_level * octave_scale,
                            octave,
                            response,
                            orientation,
                        });
                        if exhausted || found.len() >= MAX_KEYPOINTS * 4 {
                            break;
                        }
                    }
                    if exhausted || found.len() >= MAX_KEYPOINTS * 4 {
                        break;
                    }
                }
                if exhausted || found.len() >= MAX_KEYPOINTS * 4 {
                    break;
                }
            }
            if exhausted || found.len() >= MAX_KEYPOINTS * 4 {
                break;
            }
        }
        if exhausted {
            break;
        }
        // Next octave: downsample the level whose sigma doubled.
        let source = &images[spec.scales_per_octave];
        let (nw, nh) = (ow / 2, oh / 2);
        if nw < 8 || nh < 8 {
            break;
        }
        let mut next = vec![0.0f32; nw * nh];
        for y in 0..nh {
            for x in 0..nw {
                next[y * nw + x] = source[(2 * y) * ow + 2 * x];
            }
        }
        octave_base = next;
        ow = nw;
        oh = nh;
    }
    found.sort_by(|a, b| {
        b.response
            .abs()
            .partial_cmp(&a.response.abs())
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.y.partial_cmp(&b.y).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| a.x.partial_cmp(&b.x).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| {
                a.orientation
                    .partial_cmp(&b.orientation)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    found.truncate(spec.max_keypoints);
    Some(found)
}

/// A keypoint with its 128-element descriptor.
#[derive(Clone, Debug, PartialEq)]
pub struct KeypointDescriptor {
    pub keypoint: Keypoint,
    pub values: Vec<f32>,
}

/// Validate a (possibly forged) descriptor: exact length,
/// finite bounded entries, and a norm consistent with the
/// normalise-clip-renormalise construction (<= 1). An
/// all-ones forged vector has norm ~11 and is refused.
fn descriptor_ok(d: &KeypointDescriptor) -> bool {
    if d.values.len() != DESCRIPTOR_DIM {
        return false;
    }
    // Keypoint geometry bounded independently of any canvas.
    if !keypoint_ok(&d.keypoint, 8192, 8192) {
        return false;
    }
    let mut norm2 = 0.0f64;
    for &v in &d.values {
        // Histogram descriptors are non-negative and
        // (after normalise-clip-renormalise) near unit
        // norm; an all-zero flat-patch descriptor matched
        // itself at distance 0 (proof round 13).
        if !v.is_finite() || !(0.0..=1.0).contains(&v) {
            return false;
        }
        norm2 += v as f64 * v as f64;
    }
    (0.25..=1.02).contains(&norm2)
}

/// Compute SIFT-like descriptors for keypoints on a canvas.
/// Forged keypoints (non-finite, wild scale/position) refuse
/// the whole call rather than being silently sampled.
pub fn describe_keypoints(
    canvas: &Canvas,
    keypoints: &[Keypoint],
) -> Option<Vec<KeypointDescriptor>> {
    if !canvas_ok(canvas) || keypoints.len() > MAX_KEYPOINTS {
        return None;
    }
    // Product cap: keypoints x 16x16 samples x gradient taps.
    if !work_ok(&[keypoints.len(), 256, 4]) {
        return None;
    }
    let (width, height) = dims(canvas);
    if !keypoints.iter().all(|kp| keypoint_ok(kp, width, height)) {
        return None;
    }
    let field = luma_field(canvas);
    let mut out = Vec::with_capacity(keypoints.len());
    for kp in keypoints {
        let spacing = kp.scale.max(1.0);
        let (cos_o, sin_o) = (kp.orientation.cos(), kp.orientation.sin());
        let mut values = vec![0.0f32; DESCRIPTOR_DIM];
        for sy in 0..16usize {
            for sx in 0..16usize {
                // Sample offset in keypoint frame, rotated to canvas.
                let ox = (sx as f32 - 7.5) * spacing;
                let oy = (sy as f32 - 7.5) * spacing;
                let px = kp.x + ox * cos_o - oy * sin_o;
                let py = kp.y + ox * sin_o + oy * cos_o;
                let step = spacing * 0.5;
                let gx = bilinear(&field, width, height, px + step, py)
                    - bilinear(&field, width, height, px - step, py);
                let gy = bilinear(&field, width, height, px, py + step)
                    - bilinear(&field, width, height, px, py - step);
                let mag = gx.hypot(gy);
                if mag <= 0.0 || !mag.is_finite() {
                    continue;
                }
                let gauss =
                    (-((sx as f32 - 7.5).powi(2) + (sy as f32 - 7.5).powi(2)) / (2.0 * 64.0)).exp();
                let weight = mag * gauss;
                // Gradient angle relative to keypoint orientation.
                let mut angle = gy.atan2(gx) - kp.orientation;
                while angle < 0.0 {
                    angle += std::f32::consts::TAU;
                }
                while angle >= std::f32::consts::TAU {
                    angle -= std::f32::consts::TAU;
                }
                // Trilinear distribution over (cell_x, cell_y, bin).
                let cx = sx as f32 / 4.0 - 0.5;
                let cy = sy as f32 / 4.0 - 0.5;
                let ob = angle / std::f32::consts::TAU * 8.0;
                let x0 = cx.floor() as i32;
                let y0 = cy.floor() as i32;
                let b0 = ob.floor() as i32;
                let fx = cx - x0 as f32;
                let fy = cy - y0 as f32;
                let fb = ob - b0 as f32;
                for (cell_x, wx) in [(x0, 1.0 - fx), (x0 + 1, fx)] {
                    if !(0..4).contains(&cell_x) {
                        continue;
                    }
                    for (cell_y, wy) in [(y0, 1.0 - fy), (y0 + 1, fy)] {
                        if !(0..4).contains(&cell_y) {
                            continue;
                        }
                        for (bin, wb) in [(b0, 1.0 - fb), (b0 + 1, fb)] {
                            let bin = bin.rem_euclid(8) as usize;
                            let idx = (cell_y as usize * 4 + cell_x as usize) * 8 + bin;
                            values[idx] += weight * wx * wy * wb;
                        }
                    }
                }
            }
        }
        // Normalise, clip at 0.2, renormalise (Lowe).
        let normalise = |v: &mut [f32]| {
            let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            if norm > 1.0e-12 && norm.is_finite() {
                for x in v.iter_mut() {
                    *x /= norm;
                }
            }
        };
        normalise(&mut values);
        for v in &mut values {
            *v = v.min(0.2);
        }
        normalise(&mut values);
        // A flat patch yields the all-zero descriptor
        // descriptor_ok refuses to match: the producer
        // must not emit what its own validator rejects
        // (proof round 15). Refuse the whole call, as
        // with forged keypoints.
        if values.iter().all(|&v| v == 0.0) {
            return None;
        }
        out.push(KeypointDescriptor {
            keypoint: *kp,
            values,
        });
    }
    Some(out)
}

/// One descriptor match: indices into the two input slices.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DescriptorMatch {
    pub query: usize,
    pub train: usize,
    pub distance: f32,
}

/// Euclidean distance between two descriptors; forged
/// descriptors (wrong length, non-finite, unnormalised) are
/// refused.
pub fn descriptor_distance(a: &KeypointDescriptor, b: &KeypointDescriptor) -> Option<f32> {
    if !descriptor_ok(a) || !descriptor_ok(b) {
        return None;
    }
    let sum: f64 = a
        .values
        .iter()
        .zip(b.values.iter())
        .map(|(x, y)| {
            let d = *x as f64 - *y as f64;
            d * d
        })
        .sum();
    Some(sum.sqrt() as f32)
}

/// Mutual nearest-neighbour matching with Lowe's ratio test:
/// a match survives only when each side is the other's best
/// and the best distance is below `ratio` x the second best.
/// Sorted by distance, deterministic.
pub fn match_descriptors(
    query: &[KeypointDescriptor],
    train: &[KeypointDescriptor],
    ratio: f32,
) -> Option<Vec<DescriptorMatch>> {
    if query.len() > MAX_KEYPOINTS || train.len() > MAX_KEYPOINTS {
        return None;
    }
    // Product caps: pairs, and pairs x descriptor dimension.
    let pairs = query.len().checked_mul(train.len())?;
    if pairs > MAX_MATCH_PAIRS || !work_ok(&[pairs, DESCRIPTOR_DIM]) {
        return None;
    }
    if !query.iter().all(descriptor_ok) || !train.iter().all(descriptor_ok) {
        return None;
    }
    if !(0.5..=0.99).contains(&ratio) {
        return None;
    }
    if query.is_empty() || train.len() < 2 {
        return Some(Vec::new());
    }
    let dist = |a: &KeypointDescriptor, b: &KeypointDescriptor| -> f32 {
        a.values
            .iter()
            .zip(b.values.iter())
            .map(|(x, y)| (x - y) * (x - y))
            .sum::<f32>()
            .sqrt()
    };
    // Best query for each train entry (mutual check).
    let mut best_query_for_train = vec![usize::MAX; train.len()];
    for (ti, t) in train.iter().enumerate() {
        let mut best = f32::INFINITY;
        for (qi, q) in query.iter().enumerate() {
            let d = dist(q, t);
            if d < best {
                best = d;
                best_query_for_train[ti] = qi;
            }
        }
    }
    let mut out = Vec::new();
    for (qi, q) in query.iter().enumerate() {
        let (mut best, mut second, mut best_ti) = (f32::INFINITY, f32::INFINITY, usize::MAX);
        for (ti, t) in train.iter().enumerate() {
            let d = dist(q, t);
            if d < best {
                second = best;
                best = d;
                best_ti = ti;
            } else if d < second {
                second = d;
            }
        }
        if best_ti == usize::MAX {
            continue;
        }
        if best < ratio * second && best_query_for_train[best_ti] == qi {
            out.push(DescriptorMatch {
                query: qi,
                train: best_ti,
                distance: best,
            });
        }
    }
    out.sort_by(|a, b| {
        a.distance
            .partial_cmp(&b.distance)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.query.cmp(&b.query))
            .then_with(|| a.train.cmp(&b.train))
    });
    Some(out)
}

/// Affine model: `x' = a*x + b*y + c`, `y' = d*x + e*y + f`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AffineModel {
    pub a: f32,
    pub b: f32,
    pub c: f32,
    pub d: f32,
    pub e: f32,
    pub f: f32,
}

impl AffineModel {
    pub fn identity() -> Self {
        Self {
            a: 1.0,
            b: 0.0,
            c: 0.0,
            d: 0.0,
            e: 1.0,
            f: 0.0,
        }
    }
    /// Determinant of the linear part (area scale factor).
    pub fn determinant(&self) -> f32 {
        self.a * self.e - self.b * self.d
    }
}

/// Validate a (possibly forged) affine model: finite entries
/// with bounded linear part and translation.
fn affine_ok(m: &AffineModel) -> bool {
    [m.a, m.b, m.d, m.e]
        .iter()
        .all(|v| v.is_finite() && v.abs() <= 1.0e4)
        && [m.c, m.f].iter().all(|v| v.is_finite() && v.abs() <= 1.0e7)
}

fn points_ok(points: &[(f32, f32)]) -> bool {
    points.len() <= MAX_AFFINE_POINTS
        && points.iter().all(|&(x, y)| {
            x.is_finite()
                && y.is_finite()
                && x.abs() <= MAX_POINT_COORD_17
                && y.abs() <= MAX_POINT_COORD_17
        })
}

/// Apply an affine model to points; forged models/points and
/// non-finite results are refused.
pub fn apply_affine(model: &AffineModel, points: &[(f32, f32)]) -> Option<Vec<(f32, f32)>> {
    if !affine_ok(model) || !points_ok(points) {
        return None;
    }
    let mut out = Vec::with_capacity(points.len());
    for &(x, y) in points {
        let nx = model.a * x + model.b * y + model.c;
        let ny = model.d * x + model.e * y + model.f;
        if !nx.is_finite() || !ny.is_finite() {
            return None;
        }
        out.push((nx, ny));
    }
    Some(out)
}

/// Least-squares affine fit from point correspondences
/// (normal equations, shared 3x3 system for both outputs).
pub fn estimate_affine(pairs: &[((f32, f32), (f32, f32))]) -> Option<AffineModel> {
    if pairs.len() < 3 || pairs.len() > MAX_AFFINE_POINTS {
        return None;
    }
    if !pairs
        .iter()
        .all(|&(p, q)| points_ok(&[p]) && points_ok(&[q]))
    {
        return None;
    }
    // Centre/scale-normalise both point sets before the
    // normal equations (proof16): absolute pivot thresholds
    // refused exact identity at 1e-7 scale, and singular
    // destinations (all points one place, or one line)
    // fitted a zero linear model reported as perfect.
    let n = pairs.len() as f64;
    let (mut cs, mut cd) = ([0.0f64; 2], [0.0f64; 2]);
    for &((x, y), (u, v)) in pairs {
        cs[0] += x as f64 / n;
        cs[1] += y as f64 / n;
        cd[0] += u as f64 / n;
        cd[1] += v as f64 / n;
    }
    let (mut ss, mut sd) = (0.0f64, 0.0f64);
    for &((x, y), (u, v)) in pairs {
        ss += (x as f64 - cs[0]).powi(2) + (y as f64 - cs[1]).powi(2);
        sd += (u as f64 - cd[0]).powi(2) + (v as f64 - cd[1]).powi(2);
    }
    let (ss, sd) = ((ss / n).sqrt(), (sd / n).sqrt());
    if !(ss > 0.0) || !(sd > 0.0) || !ss.is_finite() || !sd.is_finite() {
        return None;
    }
    // Normal matrix sum of [x y 1]^T [x y 1] on normalised
    // coordinates.
    let mut ata = [[0.0f64; 3]; 3];
    let mut atx = [0.0f64; 3];
    let mut aty = [0.0f64; 3];
    for &((x, y), (u, v)) in pairs {
        let row = [(x as f64 - cs[0]) / ss, (y as f64 - cs[1]) / ss, 1.0];
        let (u, v) = ((u as f64 - cd[0]) / sd, (v as f64 - cd[1]) / sd);
        for i in 0..3 {
            for j in 0..3 {
                ata[i][j] += row[i] * row[j];
            }
            atx[i] += row[i] * u;
            aty[i] += row[i] * v;
        }
    }
    let sol_x = solve3(ata, atx)?;
    let sol_y = solve3(ata, aty)?;
    // Singular linear part (destinations on a line) is not
    // an affine model of the plane.
    let det = sol_x[0] * sol_y[1] - sol_x[1] * sol_y[0];
    let det_scale = (sol_x[0] * sol_y[1]).abs() + (sol_x[1] * sol_y[0]).abs();
    if !det.is_finite() || det.abs() <= 1.0e-9 * det_scale.max(1.0e-300) {
        return None;
    }
    let ratio = sd / ss;
    let (a, b, d, e) = (
        sol_x[0] * ratio,
        sol_x[1] * ratio,
        sol_y[0] * ratio,
        sol_y[1] * ratio,
    );
    let model = AffineModel {
        a: a as f32,
        b: b as f32,
        c: (cd[0] + sd * sol_x[2] - a * cs[0] - b * cs[1]) as f32,
        d: d as f32,
        e: e as f32,
        f: (cd[1] + sd * sol_y[2] - d * cs[0] - e * cs[1]) as f32,
    };
    if affine_ok(&model) {
        Some(model)
    } else {
        None
    }
}

/// Result of affine RANSAC verification.
#[derive(Clone, Debug, PartialEq)]
pub struct AffineRansac {
    pub model: AffineModel,
    /// Indices of inlier correspondences, ascending.
    pub inliers: Vec<usize>,
    /// Mean reprojection error over inliers, pixels.
    pub mean_error: f32,
}

/// Deterministic RANSAC affine verification of descriptor
/// match correspondences: sample triples, count inliers
/// within `threshold` pixels, refit on the best inlier set.
/// Product-capped (iterations x points).
pub fn ransac_affine(
    pairs: &[((f32, f32), (f32, f32))],
    iterations: u32,
    threshold: f32,
    seed: u64,
) -> Option<AffineRansac> {
    if pairs.len() < 3 || pairs.len() > MAX_AFFINE_POINTS {
        return None;
    }
    if iterations == 0 || iterations > MAX_RANSAC_ITERATIONS_17 {
        return None;
    }
    if !work_ok(&[iterations as usize, pairs.len()]) {
        return None;
    }
    if !pairs
        .iter()
        .all(|&(p, q)| points_ok(&[p]) && points_ok(&[q]))
    {
        return None;
    }
    if !(0.01..=1.0e4).contains(&threshold) {
        return None;
    }
    let threshold = threshold as f64;
    let error = |m: &AffineModel, pair: &((f32, f32), (f32, f32))| -> f64 {
        let (x, y) = pair.0;
        let (u, v) = pair.1;
        let px = m.a as f64 * x as f64 + m.b as f64 * y as f64 + m.c as f64;
        let py = m.d as f64 * x as f64 + m.e as f64 * y as f64 + m.f as f64;
        (px - u as f64).hypot(py - v as f64)
    };
    let mut rng = Rng::new(seed);
    let mut best_inliers: Vec<usize> = Vec::new();
    for _ in 0..iterations {
        // Sample three distinct indices.
        let i0 = rng.below(pairs.len());
        let mut i1 = rng.below(pairs.len());
        while i1 == i0 {
            i1 = rng.below(pairs.len());
        }
        let mut i2 = rng.below(pairs.len());
        while i2 == i0 || i2 == i1 {
            i2 = rng.below(pairs.len());
        }
        let sample = [pairs[i0], pairs[i1], pairs[i2]];
        // Reject degenerate (collinear) samples by area.
        let (x0, y0) = sample[0].0;
        let (x1, y1) = sample[1].0;
        let (x2, y2) = sample[2].0;
        let area2 =
            ((x1 - x0) as f64 * (y2 - y0) as f64 - (x2 - x0) as f64 * (y1 - y0) as f64).abs();
        let edge_scale = ((x1 - x0) as f64)
            .hypot((y1 - y0) as f64)
            .max(((x2 - x0) as f64).hypot((y2 - y0) as f64));
        if area2 <= 1.0e-9 * edge_scale * edge_scale {
            continue;
        }
        let Some(model) = estimate_affine(&sample) else {
            continue;
        };
        let inliers: Vec<usize> = pairs
            .iter()
            .enumerate()
            .filter(|(_, p)| error(&model, p) <= threshold)
            .map(|(i, _)| i)
            .collect();
        if inliers.len() > best_inliers.len() {
            best_inliers = inliers;
            if best_inliers.len() == pairs.len() {
                break;
            }
        }
    }
    if best_inliers.len() < 3 {
        return None;
    }
    // Refit on all inliers, then recount once.
    let inlier_pairs: Vec<_> = best_inliers.iter().map(|&i| pairs[i]).collect();
    let model = estimate_affine(&inlier_pairs)?;
    let inliers: Vec<usize> = pairs
        .iter()
        .enumerate()
        .filter(|(_, p)| error(&model, p) <= threshold)
        .map(|(i, _)| i)
        .collect();
    if inliers.len() < 3 {
        return None;
    }
    let mean_error = inliers
        .iter()
        .map(|&i| error(&model, &pairs[i]))
        .sum::<f64>()
        / inliers.len() as f64;
    Some(AffineRansac {
        model,
        inliers,
        mean_error: mean_error as f32,
    })
}

/// Keypoint summary for the agent surface.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KeypointReport {
    pub count: usize,
    pub mean_scale: f32,
    pub strongest_response: f32,
    /// Keypoints per octave (index = octave).
    pub octave_histogram: [usize; MAX_KEYPOINT_OCTAVES],
    /// Shannon entropy of the 8-bin orientation histogram.
    pub orientation_entropy: f32,
}

/// Detect keypoints with the default spec and summarise.
pub fn keypoint_report(canvas: &Canvas) -> Option<KeypointReport> {
    let keypoints = detect_keypoints(canvas, KeypointSpec::default())?;
    let count = keypoints.len();
    let mean_scale = if count == 0 {
        0.0
    } else {
        keypoints.iter().map(|k| k.scale).sum::<f32>() / count as f32
    };
    let strongest_response = keypoints
        .iter()
        .map(|k| k.response.abs())
        .fold(0.0f32, f32::max);
    let mut octave_histogram = [0usize; MAX_KEYPOINT_OCTAVES];
    let mut orientation_bins = [0usize; 8];
    for kp in &keypoints {
        if kp.octave < MAX_KEYPOINT_OCTAVES {
            octave_histogram[kp.octave] += 1;
        }
        let mut angle = kp.orientation;
        while angle < 0.0 {
            angle += std::f32::consts::TAU;
        }
        let bin = ((angle / std::f32::consts::TAU * 8.0) as usize).min(7);
        orientation_bins[bin] += 1;
    }
    let orientation_entropy = if count == 0 {
        0.0
    } else {
        orientation_bins
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f32 / count as f32;
                -p * p.log2()
            })
            .sum()
    };
    Some(KeypointReport {
        count,
        mean_scale,
        strongest_response,
        octave_histogram,
        orientation_entropy,
    })
}

// ---------------------------------------------------------------------
// HOG descriptors (Dalal & Triggs)
// ---------------------------------------------------------------------

/// HOG parameters; re-validated at every entry point.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HogSpec {
    /// Cell side in pixels (2..=MAX_HOG_CELL).
    pub cell_size: usize,
    /// Block side in cells (1..=4), stride one cell.
    pub block_cells: usize,
    /// Orientation bins (4..=18).
    pub bins: usize,
    /// Signed orientations (0..2pi) instead of unsigned (0..pi).
    pub signed: bool,
}

impl Default for HogSpec {
    fn default() -> Self {
        Self {
            cell_size: 8,
            block_cells: 2,
            bins: 9,
            signed: false,
        }
    }
}

impl HogSpec {
    fn valid(self) -> bool {
        (2..=MAX_HOG_CELL).contains(&self.cell_size)
            && (1..=4).contains(&self.block_cells)
            && (4..=18).contains(&self.bins)
    }
    /// Descriptor length for a canvas, checked; `None` when the
    /// canvas holds no whole block or the product caps trip.
    fn descriptor_dim(self, width: usize, height: usize) -> Option<usize> {
        let cells_x = width / self.cell_size;
        let cells_y = height / self.cell_size;
        if cells_x < self.block_cells || cells_y < self.block_cells {
            return None;
        }
        let blocks_x = cells_x - self.block_cells + 1;
        let blocks_y = cells_y - self.block_cells + 1;
        let dim = blocks_x
            .checked_mul(blocks_y)?
            .checked_mul(self.block_cells)?
            .checked_mul(self.block_cells)?
            .checked_mul(self.bins)?;
        if dim > MAX_HOG_DIM || !work_ok(&[width.saturating_mul(height), self.bins]) {
            return None;
        }
        Some(dim)
    }
}

/// A HOG descriptor with the geometry that produced it.
#[derive(Clone, Debug, PartialEq)]
pub struct HogDescriptor {
    pub width: usize,
    pub height: usize,
    pub cell_size: usize,
    pub block_cells: usize,
    pub bins: usize,
    pub signed: bool,
    pub cells_x: usize,
    pub cells_y: usize,
    pub values: Vec<f32>,
}

/// Validate a (possibly forged) HOG descriptor: spec ranges,
/// cell geometry consistent with canvas size, value length
/// exactly the block product, finite bounded entries (block
/// normalisation keeps every entry <= 1).
fn hog_ok(h: &HogDescriptor) -> bool {
    if h.width == 0 || h.height == 0 || h.width > 8192 || h.height > 8192 {
        return false;
    }
    if !(2..=MAX_HOG_CELL).contains(&h.cell_size)
        || !(1..=4).contains(&h.block_cells)
        || !(4..=18).contains(&h.bins)
    {
        return false;
    }
    if h.cells_x != h.width / h.cell_size || h.cells_y != h.height / h.cell_size {
        return false;
    }
    let spec = HogSpec {
        cell_size: h.cell_size,
        block_cells: h.block_cells,
        bins: h.bins,
        signed: h.signed,
    };
    match spec.descriptor_dim(h.width, h.height) {
        Some(dim) if dim == h.values.len() => {}
        _ => return false,
    }
    if !h
        .values
        .iter()
        .all(|&v| v.is_finite() && (0.0..=1.0).contains(&v))
    {
        return false;
    }
    // Producer blocks are L2-Hys normalised: each block
    // is either exactly zero (flat cells) or near unit
    // norm. Per-entry bounds alone accepted all-ones /
    // all-0.2 forged blocks with norm 6 / 1.2
    // (proof round 15).
    let block_len = h.block_cells * h.block_cells * h.bins;
    h.values.chunks(block_len).all(|block| {
        let norm2: f64 = block.iter().map(|&v| v as f64 * v as f64).sum();
        norm2 <= 1.0e-12 || (0.25..=1.02).contains(&norm2)
    })
}

/// Raw per-cell orientation histograms, row-major cells,
/// `cells_x * cells_y * bins` values. Gradient votes are
/// magnitude-weighted with linear interpolation between the
/// two nearest orientation bins.
pub fn hog_cell_histograms(canvas: &Canvas, spec: HogSpec) -> Option<Vec<f32>> {
    if !canvas_ok(canvas) || !spec.valid() {
        return None;
    }
    let (width, height) = dims(canvas);
    spec.descriptor_dim(width, height)?;
    let cells_x = width / spec.cell_size;
    let cells_y = height / spec.cell_size;
    let field = luma_field(canvas);
    let mut cells = vec![0.0f32; cells_x * cells_y * spec.bins];
    let range = if spec.signed {
        std::f32::consts::TAU
    } else {
        std::f32::consts::PI
    };
    for y in 0..cells_y * spec.cell_size {
        for x in 0..cells_x * spec.cell_size {
            let xm = x.saturating_sub(1);
            let xp = (x + 1).min(width - 1);
            let ym = y.saturating_sub(1);
            let yp = (y + 1).min(height - 1);
            let gx = field[y * width + xp] - field[y * width + xm];
            let gy = field[yp * width + x] - field[ym * width + x];
            let mag = gx.hypot(gy);
            if mag <= 0.0 || !mag.is_finite() {
                continue;
            }
            let mut angle = gy.atan2(gx);
            while angle < 0.0 {
                angle += std::f32::consts::TAU;
            }
            if !spec.signed && angle >= std::f32::consts::PI {
                angle -= std::f32::consts::PI;
            }
            let pos = angle / range * spec.bins as f32 - 0.5;
            let b0 = pos.floor() as i32;
            let frac = pos - b0 as f32;
            let cell = (y / spec.cell_size) * cells_x + (x / spec.cell_size);
            for (bin, w) in [(b0, 1.0 - frac), (b0 + 1, frac)] {
                let bin = bin.rem_euclid(spec.bins as i32) as usize;
                cells[cell * spec.bins + bin] += mag * w;
            }
        }
    }
    Some(cells)
}

/// Full HOG descriptor: overlapping blocks of cells, each
/// block L2-Hys normalised (normalise, clip 0.2, renormalise).
pub fn hog_descriptor(canvas: &Canvas, spec: HogSpec) -> Option<HogDescriptor> {
    if !canvas_ok(canvas) || !spec.valid() {
        return None;
    }
    let (width, height) = dims(canvas);
    let dim = spec.descriptor_dim(width, height)?;
    let cells = hog_cell_histograms(canvas, spec)?;
    let cells_x = width / spec.cell_size;
    let cells_y = height / spec.cell_size;
    let blocks_x = cells_x - spec.block_cells + 1;
    let blocks_y = cells_y - spec.block_cells + 1;
    let block_len = spec.block_cells * spec.block_cells * spec.bins;
    let mut values = Vec::with_capacity(dim);
    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let mut block = Vec::with_capacity(block_len);
            for cy in by..by + spec.block_cells {
                for cx in bx..bx + spec.block_cells {
                    let start = (cy * cells_x + cx) * spec.bins;
                    block.extend_from_slice(&cells[start..start + spec.bins]);
                }
            }
            let normalise = |v: &mut [f32]| {
                let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
                if norm > 1.0e-12 && norm.is_finite() {
                    for x in v.iter_mut() {
                        *x /= norm;
                    }
                }
            };
            normalise(&mut block);
            for v in &mut block {
                *v = v.min(0.2);
            }
            normalise(&mut block);
            values.extend_from_slice(&block);
        }
    }
    Some(HogDescriptor {
        width,
        height,
        cell_size: spec.cell_size,
        block_cells: spec.block_cells,
        bins: spec.bins,
        signed: spec.signed,
        cells_x,
        cells_y,
        values,
    })
}

/// Euclidean distance between two HOG descriptors of identical
/// geometry/spec; forged descriptors are refused.
pub fn hog_distance(a: &HogDescriptor, b: &HogDescriptor) -> Option<f64> {
    if !hog_ok(a) || !hog_ok(b) {
        return None;
    }
    // All-zero descriptors (flat canvases) are no
    // evidence, not a perfect match (proof round 15,
    // mirroring the keypoint-descriptor rule).
    if a.values.iter().all(|&v| v == 0.0) || b.values.iter().all(|&v| v == 0.0) {
        return None;
    }
    if (
        a.width,
        a.height,
        a.cell_size,
        a.block_cells,
        a.bins,
        a.signed,
    ) != (
        b.width,
        b.height,
        b.cell_size,
        b.block_cells,
        b.bins,
        b.signed,
    ) {
        return None;
    }
    let sum: f64 = a
        .values
        .iter()
        .zip(b.values.iter())
        .map(|(x, y)| {
            let d = *x as f64 - *y as f64;
            d * d
        })
        .sum();
    Some(sum.sqrt())
}

/// Render dominant-orientation glyphs: one line per cell along
/// its strongest orientation bin, length scaled by relative
/// strength, white on black at canvas size.
pub fn render_hog(canvas: &Canvas, spec: HogSpec) -> Option<Canvas> {
    if !canvas_ok(canvas) || !spec.valid() {
        return None;
    }
    let (width, height) = dims(canvas);
    spec.descriptor_dim(width, height)?;
    let cells = hog_cell_histograms(canvas, spec)?;
    let cells_x = width / spec.cell_size;
    let cells_y = height / spec.cell_size;
    let range = if spec.signed {
        std::f32::consts::TAU
    } else {
        std::f32::consts::PI
    };
    let mut out = vec![0xff00_0000u32; width * height];
    let max_cell = cells
        .chunks(spec.bins)
        .map(|c| c.iter().copied().fold(0.0f32, f32::max))
        .fold(0.0f32, f32::max);
    if max_cell <= 0.0 {
        return Canvas::from_pixels(width as u32, height as u32, out);
    }
    for cy in 0..cells_y {
        for cx in 0..cells_x {
            let start = (cy * cells_x + cx) * spec.bins;
            let hist = &cells[start..start + spec.bins];
            let (bin, &strength) = hist
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))?;
            if strength <= 0.0 {
                continue;
            }
            // Gradient orientation -> glyph is perpendicular
            // (along the edge), the usual HOG visualisation.
            let angle = (bin as f32 + 0.5) / spec.bins as f32 * range + std::f32::consts::FRAC_PI_2;
            let half = spec.cell_size as f32 * 0.5 * (strength / max_cell).sqrt();
            let centre_x = (cx * spec.cell_size + spec.cell_size / 2) as f32;
            let centre_y = (cy * spec.cell_size + spec.cell_size / 2) as f32;
            let steps = (2.0 * half).ceil() as i32;
            for s in -steps..=steps {
                let t = if steps == 0 {
                    0.0
                } else {
                    s as f32 / steps as f32 * half
                };
                let x = (centre_x + t * angle.cos()).round() as i32;
                let y = (centre_y + t * angle.sin()).round() as i32;
                if x >= 0 && y >= 0 && (x as usize) < width && (y as usize) < height {
                    out[y as usize * width + x as usize] = 0xffff_ffff;
                }
            }
        }
    }
    Canvas::from_pixels(width as u32, height as u32, out)
}

/// HOG summary for the agent surface.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HogReport {
    pub descriptor_dim: usize,
    pub cells_x: usize,
    pub cells_y: usize,
    /// Strongest orientation bin overall (0..bins).
    pub dominant_bin: usize,
    /// Fraction of total vote mass in the dominant bin.
    pub dominant_fraction: f32,
    /// Shannon entropy of the global bin distribution.
    pub orientation_entropy: f32,
    /// Mean gradient magnitude per pixel.
    pub mean_magnitude: f32,
}

/// HOG report with the default spec (8px cells, 2x2 blocks,
/// 9 unsigned bins).
pub fn hog_report(canvas: &Canvas) -> Option<HogReport> {
    if !canvas_ok(canvas) {
        return None;
    }
    let spec = HogSpec::default();
    let (width, height) = dims(canvas);
    let descriptor = hog_descriptor(canvas, spec)?;
    let cells = hog_cell_histograms(canvas, spec)?;
    let mut totals = vec![0.0f64; spec.bins];
    for (i, &v) in cells.iter().enumerate() {
        totals[i % spec.bins] += v as f64;
    }
    let total: f64 = totals.iter().sum();
    let (dominant_bin, &dominant) = totals
        .iter()
        .enumerate()
        .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))?;
    let orientation_entropy = if total > 0.0 {
        totals
            .iter()
            .filter(|&&t| t > 0.0)
            .map(|&t| {
                let p = t / total;
                -p * p.log2()
            })
            .sum::<f64>() as f32
    } else {
        0.0
    };
    Some(HogReport {
        descriptor_dim: descriptor.values.len(),
        cells_x: descriptor.cells_x,
        cells_y: descriptor.cells_y,
        dominant_bin,
        dominant_fraction: if total > 0.0 {
            (dominant / total) as f32
        } else {
            0.0
        },
        orientation_entropy,
        mean_magnitude: if width * height > 0 {
            (total / (width * height) as f64) as f32
        } else {
            0.0
        },
    })
}

// ---------------------------------------------------------------------
// Integral images, local statistics, Haar-like features
// ---------------------------------------------------------------------

/// Summed-area tables of luma and squared luma, each
/// `(width+1) x (height+1)` with a zero first row/column.
#[derive(Clone, Debug, PartialEq)]
pub struct IntegralImage {
    pub width: usize,
    pub height: usize,
    pub sum: Vec<f64>,
    pub sq_sum: Vec<f64>,
}

/// Validate a (possibly forged) integral image: table sizes
/// consistent with dimensions, zero border, finite entries,
/// monotonic non-decreasing along both axes (luma is
/// non-negative), and totals bounded by the pixel count
/// (luma and squared luma are each <= 1 per pixel). A forged
/// table that would yield negative rectangle sums or absurd
/// variances is refused here, before any rectangle query.
fn integral_ok(ii: &IntegralImage) -> bool {
    if ii.width == 0 || ii.height == 0 || ii.width > 8192 || ii.height > 8192 {
        return false;
    }
    let pixels = match ii.width.checked_mul(ii.height) {
        Some(n) if n <= MAX_LEAP17_PIXELS => n,
        _ => return false,
    };
    let table = match (ii.width + 1).checked_mul(ii.height + 1) {
        Some(n) => n,
        None => return false,
    };
    if ii.sum.len() != table || ii.sq_sum.len() != table {
        return false;
    }
    let stride = ii.width + 1;
    for table_ref in [&ii.sum, &ii.sq_sum] {
        for y in 0..=ii.height {
            for x in 0..=ii.width {
                let v = table_ref[y * stride + x];
                if !v.is_finite() || v < -1.0e-9 || v > pixels as f64 + 1.0 {
                    return false;
                }
                if (x == 0 || y == 0) && v.abs() > 1.0e-9 {
                    return false;
                }
                if x > 0 && v < table_ref[y * stride + x - 1] - 1.0e-9 {
                    return false;
                }
                if y > 0 && v < table_ref[(y - 1) * stride + x] - 1.0e-9 {
                    return false;
                }
            }
        }
    }
    // Per-cell increments: each pixel contributes v to
    // sum and v^2 to sq_sum with v in 0..=1, so increments
    // lie in 0..=1 and sq_increment <= sum_increment.
    // Without this a forged table passed monotonicity and
    // rect_mean returned 100 for a 0..=1 field.
    for y in 0..ii.height {
        for x in 0..ii.width {
            let cell = |t: &[f64]| {
                t[(y + 1) * stride + x + 1] - t[y * stride + x + 1] - t[(y + 1) * stride + x]
                    + t[y * stride + x]
            };
            let (inc, sq_inc) = (cell(&ii.sum), cell(&ii.sq_sum));
            // Defining identity (proof16): one pixel
            // contributes v and v^2, so sq_inc == inc^2.
            // Tolerance covers summed-area cancellation in
            // large genuine tables.
            let tol = 1.0e-6 + 1.0e-9 * pixels as f64;
            if !(-1.0e-9..=1.0 + 1.0e-9).contains(&inc)
                || !(-1.0e-9..=1.0 + 1.0e-9).contains(&sq_inc)
                || sq_inc > inc + 1.0e-9
                || (sq_inc - inc * inc).abs() > tol
            {
                return false;
            }
        }
    }
    true
}

/// Build an integral image from a field of values in 0..=1.
/// Out-of-range or non-finite values refuse the call (they
/// would break the monotonicity invariants queries rely on).
pub fn integral_from_field(field: &[f32], width: usize, height: usize) -> Option<IntegralImage> {
    if !field_ok(field, width, height, 0.0, 1.0) {
        return None;
    }
    let stride = width + 1;
    let mut sum = vec![0.0f64; stride * (height + 1)];
    let mut sq_sum = vec![0.0f64; stride * (height + 1)];
    for y in 0..height {
        let mut row_sum = 0.0f64;
        let mut row_sq = 0.0f64;
        for x in 0..width {
            let v = field[y * width + x] as f64;
            row_sum += v;
            row_sq += v * v;
            sum[(y + 1) * stride + x + 1] = sum[y * stride + x + 1] + row_sum;
            sq_sum[(y + 1) * stride + x + 1] = sq_sum[y * stride + x + 1] + row_sq;
        }
    }
    Some(IntegralImage {
        width,
        height,
        sum,
        sq_sum,
    })
}

/// Integral image of a canvas's luma.
pub fn integral_image(canvas: &Canvas) -> Option<IntegralImage> {
    if !canvas_ok(canvas) {
        return None;
    }
    let (width, height) = dims(canvas);
    integral_from_field(&luma_field(canvas), width, height)
}

fn rect_ok(ii: &IntegralImage, x: usize, y: usize, w: usize, h: usize) -> bool {
    w > 0
        && h > 0
        && x.checked_add(w).is_some_and(|r| r <= ii.width)
        && y.checked_add(h).is_some_and(|b| b <= ii.height)
}

fn table_rect(table: &[f64], stride: usize, x: usize, y: usize, w: usize, h: usize) -> f64 {
    let (x2, y2) = (x + w, y + h);
    table[y2 * stride + x2] - table[y * stride + x2] - table[y2 * stride + x]
        + table[y * stride + x]
}

/// O(1) rectangle luma sum. Forged tables and out-of-bounds
/// rectangles are refused.
pub fn rect_sum(ii: &IntegralImage, x: usize, y: usize, w: usize, h: usize) -> Option<f64> {
    if !integral_ok(ii) || !rect_ok(ii, x, y, w, h) {
        return None;
    }
    let value = table_rect(&ii.sum, ii.width + 1, x, y, w, h);
    if value.is_finite() && value >= -1.0e-6 {
        Some(value.max(0.0))
    } else {
        None
    }
}

/// Rectangle mean luma.
pub fn rect_mean(ii: &IntegralImage, x: usize, y: usize, w: usize, h: usize) -> Option<f64> {
    Some(rect_sum(ii, x, y, w, h)? / (w as f64 * h as f64))
}

/// Rectangle luma variance, E[x^2] - E[x]^2. A forged table
/// producing a materially negative variance is refused
/// rather than clamped into plausibility.
pub fn rect_variance(ii: &IntegralImage, x: usize, y: usize, w: usize, h: usize) -> Option<f64> {
    if !integral_ok(ii) || !rect_ok(ii, x, y, w, h) {
        return None;
    }
    let n = w as f64 * h as f64;
    let mean = table_rect(&ii.sum, ii.width + 1, x, y, w, h) / n;
    let mean_sq = table_rect(&ii.sq_sum, ii.width + 1, x, y, w, h) / n;
    let variance = mean_sq - mean * mean;
    if !variance.is_finite() || variance < -1.0e-6 || variance > 1.0 {
        None
    } else {
        Some(variance.max(0.0))
    }
}

/// Rectangle luma standard deviation.
pub fn rect_std(ii: &IntegralImage, x: usize, y: usize, w: usize, h: usize) -> Option<f64> {
    Some(rect_variance(ii, x, y, w, h)?.sqrt())
}

/// Box blur via integral image: O(pixels) at any radius,
/// windows clipped at the borders. Colour channels are
/// blurred independently through three integral tables
/// (product-capped: pixels x channels).
pub fn box_blur_integral(canvas: &Canvas, radius: u32) -> Option<Canvas> {
    if !canvas_ok(canvas) || radius > MAX_LOCAL_RADIUS {
        return None;
    }
    let radius = radius as usize;
    let (width, height) = dims(canvas);
    if !work_ok(&[width * height, 3]) {
        return None;
    }
    let mut channels: Vec<Vec<f32>> = Vec::with_capacity(3);
    for shift in [16u32, 8, 0] {
        // Premultiplied: alpha-0 stored RGB must not
        // bleed into visible neighbours.
        let field: Vec<f32> = canvas
            .pixels
            .iter()
            .map(|&px| ((px >> shift) & 0xff) as f32 / 255.0 * ((px >> 24) as f32 / 255.0))
            .collect();
        let ii = integral_from_field(&field, width, height)?;
        let mut blurred = vec![0.0f32; width * height];
        for y in 0..height {
            let y0 = y.saturating_sub(radius);
            let y1 = (y + radius + 1).min(height);
            for x in 0..width {
                let x0 = x.saturating_sub(radius);
                let x1 = (x + radius + 1).min(width);
                let sum = table_rect(&ii.sum, width + 1, x0, y0, x1 - x0, y1 - y0);
                blurred[y * width + x] = (sum / ((x1 - x0) * (y1 - y0)) as f64) as f32;
            }
        }
        channels.push(blurred);
    }
    let pixels: Vec<u32> = (0..width * height)
        .map(|i| {
            let alpha = (canvas.pixels[i] >> 24) & 0xff;
            if alpha == 0 {
                return 0;
            }
            let a = alpha as f32 / 255.0;
            argb(
                alpha,
                channels[0][i] / a,
                channels[1][i] / a,
                channels[2][i] / a,
            )
        })
        .collect();
    Canvas::from_pixels(width as u32, height as u32, pixels)
}

/// Per-pixel local mean/std fields over a clipped square
/// window, from the integral image.
#[derive(Clone, Debug, PartialEq)]
pub struct LocalStats {
    pub width: usize,
    pub height: usize,
    pub mean: Vec<f32>,
    pub std: Vec<f32>,
}

/// Validate (possibly forged) local-stats fields.
fn local_stats_ok(stats: &LocalStats) -> bool {
    field_ok(&stats.mean, stats.width, stats.height, 0.0, 1.0)
        && field_ok(&stats.std, stats.width, stats.height, 0.0, 1.0)
}

/// Local mean/std fields for a canvas at the given radius.
pub fn local_stats(canvas: &Canvas, radius: u32) -> Option<LocalStats> {
    if !canvas_ok(canvas) || radius > MAX_LOCAL_RADIUS {
        return None;
    }
    let radius = radius as usize;
    let (width, height) = dims(canvas);
    let ii = integral_image(canvas)?;
    let mut mean = vec![0.0f32; width * height];
    let mut std = vec![0.0f32; width * height];
    for y in 0..height {
        let y0 = y.saturating_sub(radius);
        let y1 = (y + radius + 1).min(height);
        for x in 0..width {
            let x0 = x.saturating_sub(radius);
            let x1 = (x + radius + 1).min(width);
            let n = ((x1 - x0) * (y1 - y0)) as f64;
            let m = table_rect(&ii.sum, width + 1, x0, y0, x1 - x0, y1 - y0) / n;
            let ms = table_rect(&ii.sq_sum, width + 1, x0, y0, x1 - x0, y1 - y0) / n;
            mean[y * width + x] = m.clamp(0.0, 1.0) as f32;
            std[y * width + x] = (ms - m * m).max(0.0).sqrt().clamp(0.0, 1.0) as f32;
        }
    }
    Some(LocalStats {
        width,
        height,
        mean,
        std,
    })
}

/// Render a local-std field as a grayscale canvas; forged
/// stats are refused.
pub fn local_std_canvas(stats: &LocalStats) -> Option<Canvas> {
    if !local_stats_ok(stats) {
        return None;
    }
    // Std of 0..1 luma peaks at 0.5; scale for visibility.
    let scaled: Vec<f32> = stats.std.iter().map(|&v| (v * 2.0).min(1.0)).collect();
    field_canvas(stats.width, stats.height, &scaled)
}

/// Local contrast normalisation: `(x - local_mean) /
/// (local_std + eps)` mapped through 0.5 + 0.25*z, per
/// channel around the luma statistics. Flattens illumination
/// gradients while keeping local detail.
pub fn local_contrast_normalize(canvas: &Canvas, radius: u32, eps: f32) -> Option<Canvas> {
    if !canvas_ok(canvas) {
        return None;
    }
    if !(1.0e-4..=1.0).contains(&eps) {
        return None;
    }
    let (width, height) = dims(canvas);
    let stats = local_stats(canvas, radius)?;
    let pixels: Vec<u32> = canvas
        .pixels
        .iter()
        .enumerate()
        .map(|(i, &px)| {
            let alpha = (px >> 24) & 0xff;
            if alpha == 0 {
                return 0;
            }
            let denom = stats.std[i] + eps;
            let channel = |shift: u32| -> f32 {
                // Premultiplied, matching the luma stats:
                // stored RGB under low alpha is mostly
                // invisible and must not drive the z-score.
                let v = ((px >> shift) & 0xff) as f32 / 255.0 * (alpha as f32 / 255.0);
                0.5 + 0.25 * (v - stats.mean[i]) / denom
            };
            argb(alpha, channel(16), channel(8), channel(0))
        })
        .collect();
    Canvas::from_pixels(width as u32, height as u32, pixels)
}

/// Haar-like rectangle feature shapes (Viola-Jones).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HaarKind {
    /// Left half minus right half.
    EdgeVertical,
    /// Top half minus bottom half.
    EdgeHorizontal,
    /// Centre vertical stripe minus both flanks.
    LineVertical,
    /// Centre horizontal stripe minus both flanks.
    LineHorizontal,
    /// Diagonal quadrants: (TL + BR) - (TR + BL).
    Diagonal,
    /// Centre rectangle minus surrounding frame.
    CenterSurround,
}

impl HaarKind {
    pub fn all() -> [HaarKind; 6] {
        [
            HaarKind::EdgeVertical,
            HaarKind::EdgeHorizontal,
            HaarKind::LineVertical,
            HaarKind::LineHorizontal,
            HaarKind::Diagonal,
            HaarKind::CenterSurround,
        ]
    }
    fn index(self) -> usize {
        match self {
            HaarKind::EdgeVertical => 0,
            HaarKind::EdgeHorizontal => 1,
            HaarKind::LineVertical => 2,
            HaarKind::LineHorizontal => 3,
            HaarKind::Diagonal => 4,
            HaarKind::CenterSurround => 5,
        }
    }
}

/// One Haar-like feature: a rectangle split by kind, with a
/// weight. Public fields, re-validated at evaluation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HaarFeature {
    pub kind: HaarKind,
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
    pub weight: f32,
}

/// Validate a (possibly forged) Haar feature against an image
/// size: inside bounds, large enough to split, bounded weight.
fn haar_ok(f: &HaarFeature, width: usize, height: usize) -> bool {
    f.width >= 2
        && f.height >= 2
        && f.width <= width
        && f.height <= height
        && f.x.checked_add(f.width).is_some_and(|r| r <= width)
        && f.y.checked_add(f.height).is_some_and(|b| b <= height)
        && f.weight.is_finite()
        && f.weight.abs() <= 1.0e3
}

/// Evaluate a Haar feature: weighted difference of region
/// means (each region normalised by its own area, so values
/// are comparable across scales), in roughly -2..=2.
pub fn haar_feature_value(ii: &IntegralImage, feature: &HaarFeature) -> Option<f64> {
    if !integral_ok(ii) || !haar_ok(feature, ii.width, ii.height) {
        return None;
    }
    haar_value_inner(ii, feature)
}

/// Haar evaluation with validation already done by the caller
/// (the bank report validates the table once, not per feature:
/// re-validating would make its work features x pixels).
fn haar_value_inner(ii: &IntegralImage, feature: &HaarFeature) -> Option<f64> {
    let stride = ii.width + 1;
    let mean = |x: usize, y: usize, w: usize, h: usize| -> f64 {
        if w == 0 || h == 0 {
            0.0
        } else {
            table_rect(&ii.sum, stride, x, y, w, h) / (w * h) as f64
        }
    };
    let (x, y, w, h) = (feature.x, feature.y, feature.width, feature.height);
    let value = match feature.kind {
        HaarKind::EdgeVertical => {
            let half = w / 2;
            mean(x, y, half, h) - mean(x + half, y, w - half, h)
        }
        HaarKind::EdgeHorizontal => {
            let half = h / 2;
            mean(x, y, w, half) - mean(x, y + half, w, h - half)
        }
        HaarKind::LineVertical => {
            let third = (w / 3).max(1);
            let centre_w = w - 2 * third;
            if centre_w == 0 {
                return None;
            }
            mean(x + third, y, centre_w, h)
                - 0.5 * (mean(x, y, third, h) + mean(x + third + centre_w, y, third, h))
        }
        HaarKind::LineHorizontal => {
            let third = (h / 3).max(1);
            let centre_h = h - 2 * third;
            if centre_h == 0 {
                return None;
            }
            mean(x, y + third, w, centre_h)
                - 0.5 * (mean(x, y, w, third) + mean(x, y + third + centre_h, w, third))
        }
        HaarKind::Diagonal => {
            let hw = w / 2;
            let hh = h / 2;
            (mean(x, y, hw, hh) + mean(x + hw, y + hh, w - hw, h - hh))
                - (mean(x + hw, y, w - hw, hh) + mean(x, y + hh, hw, h - hh))
        }
        HaarKind::CenterSurround => {
            let inset_x = (w / 4).max(1);
            let inset_y = (h / 4).max(1);
            let cw = w - 2 * inset_x;
            let ch = h - 2 * inset_y;
            if cw == 0 || ch == 0 {
                return None;
            }
            let centre = mean(x + inset_x, y + inset_y, cw, ch);
            let total = table_rect(&ii.sum, stride, x, y, w, h);
            let centre_sum = table_rect(&ii.sum, stride, x + inset_x, y + inset_y, cw, ch);
            let surround_area = (w * h - cw * ch) as f64;
            let surround = (total - centre_sum) / surround_area;
            centre - surround
        }
    };
    let weighted = value * feature.weight as f64;
    if weighted.is_finite() {
        Some(weighted)
    } else {
        None
    }
}

/// Generate a deterministic Haar feature bank over an image
/// size: square windows at doubling scales, stride half the
/// window, all six kinds per position, capped at
/// MAX_HAAR_FEATURES (small scales first, kinds interleaved
/// so truncation keeps every kind represented).
pub fn haar_feature_bank(width: usize, height: usize) -> Option<Vec<HaarFeature>> {
    if width < 4 || height < 4 || width > 8192 || height > 8192 {
        return None;
    }
    if width
        .checked_mul(height)
        .is_none_or(|n| n > MAX_LEAP17_PIXELS)
    {
        return None;
    }
    let mut bank = Vec::new();
    let mut size = 4usize;
    while size <= width.min(height) && bank.len() < MAX_HAAR_FEATURES {
        let stride = (size / 2).max(1);
        let mut y = 0;
        while y + size <= height && bank.len() < MAX_HAAR_FEATURES {
            let mut x = 0;
            while x + size <= width && bank.len() < MAX_HAAR_FEATURES {
                for kind in HaarKind::all() {
                    if bank.len() >= MAX_HAAR_FEATURES {
                        break;
                    }
                    bank.push(HaarFeature {
                        kind,
                        x,
                        y,
                        width: size,
                        height: size,
                        weight: 1.0,
                    });
                }
                x += stride;
            }
            y += stride;
        }
        size *= 2;
    }
    Some(bank)
}

/// Haar bank summary over a canvas.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HaarReport {
    pub features_evaluated: usize,
    /// Strongest feature by absolute value, with its value.
    pub strongest: Option<(HaarFeature, f64)>,
    pub mean_abs_value: f64,
    /// Largest absolute value per kind, in HaarKind::all order.
    pub max_abs_by_kind: [f64; 6],
}

/// Evaluate the generated Haar bank on a canvas and summarise.
/// Product-capped: features x rectangle queries per feature.
pub fn haar_report(canvas: &Canvas) -> Option<HaarReport> {
    if !canvas_ok(canvas) {
        return None;
    }
    let (width, height) = dims(canvas);
    let bank = haar_feature_bank(width, height)?;
    if !work_ok(&[bank.len(), 8]) {
        return None;
    }
    let ii = integral_image(canvas)?;
    if !integral_ok(&ii) {
        return None;
    }
    let mut strongest: Option<(HaarFeature, f64)> = None;
    let mut max_abs_by_kind = [0.0f64; 6];
    let mut total_abs = 0.0f64;
    let mut evaluated = 0usize;
    for feature in &bank {
        // Bank features are valid by construction and the
        // table was validated once above the loop would be
        // features x pixels; validate explicitly once here.
        let value = haar_value_inner(&ii, feature)?;
        evaluated += 1;
        total_abs += value.abs();
        let slot = &mut max_abs_by_kind[feature.kind.index()];
        *slot = slot.max(value.abs());
        if strongest.is_none_or(|(_, best)| value.abs() > best.abs()) {
            strongest = Some((*feature, value));
        }
    }
    Some(HaarReport {
        features_evaluated: evaluated,
        strongest,
        mean_abs_value: if evaluated > 0 {
            total_abs / evaluated as f64
        } else {
            0.0
        },
        max_abs_by_kind,
    })
}

// ---------------------------------------------------------------------
// Image moments: Hu invariants, shape statistics, Zernike moments
// ---------------------------------------------------------------------

/// Raw, central and normalised central moments up to third
/// order, with the seven Hu invariants. `m_pq` is the raw
/// moment sum(w * x^p * y^q); `mu_pq` the central moment
/// about the centroid; `eta_pq` the scale-normalised central
/// moment mu_pq / m00^(1 + (p+q)/2).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Moments {
    pub m00: f64,
    pub m10: f64,
    pub m01: f64,
    pub m20: f64,
    pub m11: f64,
    pub m02: f64,
    pub m30: f64,
    pub m21: f64,
    pub m12: f64,
    pub m03: f64,
    pub centroid: (f64, f64),
    pub mu20: f64,
    pub mu11: f64,
    pub mu02: f64,
    pub mu30: f64,
    pub mu21: f64,
    pub mu12: f64,
    pub mu03: f64,
    pub hu: [f64; 7],
}

impl Moments {
    /// Signed-log Hu invariants, -sign(h)*log10|h|, the form
    /// shape matching usually compares (0 when h is 0).
    pub fn hu_log(&self) -> [f64; 7] {
        let mut out = [0.0f64; 7];
        for (i, &h) in self.hu.iter().enumerate() {
            if h.is_finite() && h != 0.0 {
                out[i] = -h.signum() * h.abs().log10();
            }
        }
        out
    }
}

/// Validate (possibly forged) moments: finite entries, mass
/// bounded by the pixel cap, centroid in canvas range,
/// non-negative second central moments satisfying the
/// Cauchy-Schwarz inequality mu11^2 <= mu20*mu02, and Hu
/// values of plausible magnitude.
fn moments_ok(m: &Moments) -> bool {
    let fields = [
        m.m00,
        m.m10,
        m.m01,
        m.m20,
        m.m11,
        m.m02,
        m.m30,
        m.m21,
        m.m12,
        m.m03,
        m.centroid.0,
        m.centroid.1,
        m.mu20,
        m.mu11,
        m.mu02,
        m.mu30,
        m.mu21,
        m.mu12,
        m.mu03,
    ];
    if !fields.iter().all(|v| v.is_finite()) {
        return false;
    }
    if m.m00 <= 0.0 || m.m00 > MAX_LEAP17_PIXELS as f64 {
        return false;
    }
    if !(0.0..=8192.0).contains(&m.centroid.0) || !(0.0..=8192.0).contains(&m.centroid.1) {
        return false;
    }
    if m.mu20 < 0.0 || m.mu02 < 0.0 {
        return false;
    }
    // Central moments of a field on an 8192-capped grid:
    // mu20 <= m00 * 8192^2 (likewise mu02, and third-order
    // by 8192^3). Unbounded forged mu20 = 1e308 passed and
    // shape_stats returned infinite axes.
    let bound2 = m.m00 * 8192.0 * 8192.0;
    let bound3 = bound2 * 8192.0;
    if m.mu20 > bound2
        || m.mu02 > bound2
        || m.mu11.abs() > bound2
        || m.mu30.abs() > bound3
        || m.mu03.abs() > bound3
        || m.mu21.abs() > bound3
        || m.mu12.abs() > bound3
    {
        return false;
    }
    if m.mu11 * m.mu11 > m.mu20 * m.mu02 * (1.0 + 1.0e-6) + 1.0e-9 {
        return false;
    }
    if !m.hu.iter().all(|&h| h.is_finite() && h.abs() <= 1.0e6) {
        return false;
    }
    // Cross-field identities (proof16): centroid, central
    // moments and Hu invariants are functions of the raw
    // moments; forged combinations (m20 = 100 with zero
    // central moments) reported zero axes.
    let (cx, cy) = (m.m10 / m.m00, m.m01 / m.m00);
    let mu20 = m.m20 - cx * m.m10;
    let mu02 = m.m02 - cy * m.m01;
    let mu11 = m.m11 - cx * m.m01;
    let mu30 = m.m30 - 3.0 * cx * m.m20 + 2.0 * cx * cx * m.m10;
    let mu03 = m.m03 - 3.0 * cy * m.m02 + 2.0 * cy * cy * m.m01;
    let mu21 = m.m21 - 2.0 * cx * m.m11 - cy * m.m20 + 2.0 * cx * cx * m.m01;
    let mu12 = m.m12 - 2.0 * cy * m.m11 - cx * m.m02 + 2.0 * cy * cy * m.m10;
    let eta = |mu: f64, order: f64| mu / m.m00.powf(1.0 + order / 2.0);
    let (e20, e02, e11) = (eta(mu20, 2.0), eta(mu02, 2.0), eta(mu11, 2.0));
    let (e30, e03, e21, e12) = (
        eta(mu30, 3.0),
        eta(mu03, 3.0),
        eta(mu21, 3.0),
        eta(mu12, 3.0),
    );
    let hu = [
        e20 + e02,
        (e20 - e02).powi(2) + 4.0 * e11 * e11,
        (e30 - 3.0 * e12).powi(2) + (3.0 * e21 - e03).powi(2),
        (e30 + e12).powi(2) + (e21 + e03).powi(2),
        (e30 - 3.0 * e12) * (e30 + e12) * ((e30 + e12).powi(2) - 3.0 * (e21 + e03).powi(2))
            + (3.0 * e21 - e03) * (e21 + e03) * (3.0 * (e30 + e12).powi(2) - (e21 + e03).powi(2)),
        (e20 - e02) * ((e30 + e12).powi(2) - (e21 + e03).powi(2))
            + 4.0 * e11 * (e30 + e12) * (e21 + e03),
        (3.0 * e21 - e03) * (e30 + e12) * ((e30 + e12).powi(2) - 3.0 * (e21 + e03).powi(2))
            - (e30 - 3.0 * e12) * (e21 + e03) * (3.0 * (e30 + e12).powi(2) - (e21 + e03).powi(2)),
    ];
    let close = |got: f64, want: f64| {
        got.is_finite()
            && want.is_finite()
            && (got - want).abs() <= 1.0e-6 * want.abs().max(1.0) + 1.0e-9
    };
    close(m.centroid.0, cx)
        && close(m.centroid.1, cy)
        && close(m.mu20, mu20)
        && close(m.mu02, mu02)
        && close(m.mu11, mu11)
        && close(m.mu30, mu30)
        && close(m.mu03, mu03)
        && close(m.mu21, mu21)
        && close(m.mu12, mu12)
        && m.hu.iter().zip(&hu).all(|(&got, &want)| close(got, want))
}

/// Moments of a weight field (values 0..=1). Zero-mass fields
/// return `None` (centroid undefined).
pub fn field_moments(field: &[f32], width: usize, height: usize) -> Option<Moments> {
    if !field_ok(field, width, height, 0.0, 1.0) {
        return None;
    }
    let mut raw = [0.0f64; 10]; // 00 10 01 20 11 02 30 21 12 03
    for y in 0..height {
        for x in 0..width {
            let w = field[y * width + x] as f64;
            if w == 0.0 {
                continue;
            }
            let (x, y) = (x as f64, y as f64);
            raw[0] += w;
            raw[1] += w * x;
            raw[2] += w * y;
            raw[3] += w * x * x;
            raw[4] += w * x * y;
            raw[5] += w * y * y;
            raw[6] += w * x * x * x;
            raw[7] += w * x * x * y;
            raw[8] += w * x * y * y;
            raw[9] += w * y * y * y;
        }
    }
    if raw[0] <= 0.0 {
        return None;
    }
    let cx = raw[1] / raw[0];
    let cy = raw[2] / raw[0];
    // Central moments from raw moments (standard identities).
    let mu20 = raw[3] - cx * raw[1];
    let mu02 = raw[5] - cy * raw[2];
    let mu11 = raw[4] - cx * raw[2];
    let mu30 = raw[6] - 3.0 * cx * raw[3] + 2.0 * cx * cx * raw[1];
    let mu03 = raw[9] - 3.0 * cy * raw[5] + 2.0 * cy * cy * raw[2];
    let mu21 = raw[7] - 2.0 * cx * raw[4] - cy * raw[3] + 2.0 * cx * cx * raw[2];
    let mu12 = raw[8] - 2.0 * cy * raw[4] - cx * raw[5] + 2.0 * cy * cy * raw[1];
    let eta = |mu: f64, order: f64| mu / raw[0].powf(1.0 + order / 2.0);
    let (e20, e02, e11) = (eta(mu20, 2.0), eta(mu02, 2.0), eta(mu11, 2.0));
    let (e30, e03, e21, e12) = (
        eta(mu30, 3.0),
        eta(mu03, 3.0),
        eta(mu21, 3.0),
        eta(mu12, 3.0),
    );
    let hu = [
        e20 + e02,
        (e20 - e02).powi(2) + 4.0 * e11 * e11,
        (e30 - 3.0 * e12).powi(2) + (3.0 * e21 - e03).powi(2),
        (e30 + e12).powi(2) + (e21 + e03).powi(2),
        (e30 - 3.0 * e12) * (e30 + e12) * ((e30 + e12).powi(2) - 3.0 * (e21 + e03).powi(2))
            + (3.0 * e21 - e03) * (e21 + e03) * (3.0 * (e30 + e12).powi(2) - (e21 + e03).powi(2)),
        (e20 - e02) * ((e30 + e12).powi(2) - (e21 + e03).powi(2))
            + 4.0 * e11 * (e30 + e12) * (e21 + e03),
        (3.0 * e21 - e03) * (e30 + e12) * ((e30 + e12).powi(2) - 3.0 * (e21 + e03).powi(2))
            - (e30 - 3.0 * e12) * (e21 + e03) * (3.0 * (e30 + e12).powi(2) - (e21 + e03).powi(2)),
    ];
    let moments = Moments {
        m00: raw[0],
        m10: raw[1],
        m01: raw[2],
        m20: raw[3],
        m11: raw[4],
        m02: raw[5],
        m30: raw[6],
        m21: raw[7],
        m12: raw[8],
        m03: raw[9],
        centroid: (cx, cy),
        mu20,
        mu11,
        mu02,
        mu30,
        mu21,
        mu12,
        mu03,
        hu,
    };
    if moments_ok(&moments) {
        Some(moments)
    } else {
        None
    }
}

/// Moments of a binary mask (foreground = true).
pub fn mask_moments(mask: &[bool], width: usize, height: usize) -> Option<Moments> {
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return None;
    }
    match width.checked_mul(height) {
        Some(n) if n == mask.len() && n <= MAX_LEAP17_PIXELS => {}
        _ => return None,
    }
    let field: Vec<f32> = mask.iter().map(|&b| if b { 1.0 } else { 0.0 }).collect();
    field_moments(&field, width, height)
}

/// Moments of a canvas thresholded at a luma level (0..1):
/// pixels at or above the level are foreground.
pub fn canvas_moments(canvas: &Canvas, level: f32) -> Option<Moments> {
    if !canvas_ok(canvas) {
        return None;
    }
    if !(0.0..=1.0).contains(&level) {
        return None;
    }
    let (width, height) = dims(canvas);
    let field: Vec<f32> = canvas
        .pixels
        .iter()
        .map(|&px| if luma(px) >= level { 1.0 } else { 0.0 })
        .collect();
    field_moments(&field, width, height)
}

/// Moments weighted by luma itself (no threshold).
pub fn luma_moments(canvas: &Canvas) -> Option<Moments> {
    if !canvas_ok(canvas) {
        return None;
    }
    let (width, height) = dims(canvas);
    field_moments(&luma_field(canvas), width, height)
}

/// Shape statistics derived from second central moments.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ShapeStats {
    /// Mass (foreground area for a mask).
    pub mass: f64,
    pub centroid: (f64, f64),
    /// Principal-axis orientation, radians in -pi/2..=pi/2.
    pub orientation: f64,
    /// Equivalent-ellipse full major axis length.
    pub major_axis: f64,
    /// Equivalent-ellipse full minor axis length.
    pub minor_axis: f64,
    /// Eccentricity 0 (circle) .. <1 (line).
    pub eccentricity: f64,
    /// Diameter of a circle with the same mass/area.
    pub equivalent_diameter: f64,
}

/// Shape statistics from moments; forged moments refused.
pub fn shape_stats(moments: &Moments) -> Option<ShapeStats> {
    if !moments_ok(moments) {
        return None;
    }
    // Covariance matrix [[mu20, mu11], [mu11, mu02]] / m00.
    let a = moments.mu20 / moments.m00;
    let b = moments.mu11 / moments.m00;
    let c = moments.mu02 / moments.m00;
    let trace = a + c;
    let det = a * c - b * b;
    let disc = ((trace * trace / 4.0) - det).max(0.0).sqrt();
    let lambda_max = (trace / 2.0 + disc).max(0.0);
    let lambda_min = (trace / 2.0 - disc).max(0.0);
    let orientation = 0.5 * (2.0 * b).atan2(a - c);
    Some(ShapeStats {
        mass: moments.m00,
        centroid: moments.centroid,
        orientation,
        major_axis: 4.0 * lambda_max.sqrt(),
        minor_axis: 4.0 * lambda_min.sqrt(),
        eccentricity: if lambda_max > 0.0 {
            (1.0 - lambda_min / lambda_max).max(0.0).sqrt()
        } else {
            0.0
        },
        equivalent_diameter: (4.0 * moments.m00 / std::f64::consts::PI).sqrt(),
    })
}

/// Shape distance between two moment sets: Euclidean distance
/// over signed-log Hu invariants. Forged moments refused.
pub fn hu_distance(a: &Moments, b: &Moments) -> Option<f64> {
    if !moments_ok(a) || !moments_ok(b) {
        return None;
    }
    let (la, lb) = (a.hu_log(), b.hu_log());
    Some(
        la.iter()
            .zip(lb.iter())
            .map(|(x, y)| (x - y) * (x - y))
            .sum::<f64>()
            .sqrt(),
    )
}

/// Moments + shape summary for a thresholded canvas.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MomentsReport {
    pub foreground_fraction: f32,
    pub shape: ShapeStats,
    pub hu_log: [f64; 7],
}

/// Moments report at a luma level; `None` when no foreground.
pub fn moments_report(canvas: &Canvas, level: f32) -> Option<MomentsReport> {
    if !canvas_ok(canvas) {
        return None;
    }
    let moments = canvas_moments(canvas, level)?;
    Some(MomentsReport {
        foreground_fraction: (moments.m00 / canvas.pixels.len() as f64) as f32,
        shape: shape_stats(&moments)?,
        hu_log: moments.hu_log(),
    })
}

/// One Zernike moment A_nm over the unit disc.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ZernikeMoment {
    pub order: u32,
    /// Repetition m >= 0 with the same parity as order.
    pub repetition: u32,
    pub magnitude: f64,
    pub phase: f64,
}

/// Radial polynomial coefficients for R_n^m: pairs of
/// (power, coefficient), highest power first.
fn zernike_radial(order: u32, repetition: u32) -> Vec<(u32, f64)> {
    let factorial = |n: u32| -> f64 { (1..=n).map(|i| i as f64).product() };
    let mut terms = Vec::new();
    let steps = (order - repetition) / 2;
    for s in 0..=steps {
        let coeff = (-1.0f64).powi(s as i32) * factorial(order - s)
            / (factorial(s)
                * factorial((order + repetition) / 2 - s)
                * factorial((order - repetition) / 2 - s));
        terms.push((order - 2 * s, coeff));
    }
    terms
}

/// Zernike moments of a mask up to `max_order`, mapping the
/// image centre to the unit-disc centre and the smaller
/// half-dimension to radius 1. Product-capped:
/// pixels x moment count.
pub fn zernike_moments(
    mask: &[bool],
    width: usize,
    height: usize,
    max_order: u32,
) -> Option<Vec<ZernikeMoment>> {
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return None;
    }
    match width.checked_mul(height) {
        Some(n) if n == mask.len() && n <= MAX_LEAP17_PIXELS => {}
        _ => return None,
    }
    if max_order > MAX_ZERNIKE_ORDER {
        return None;
    }
    let mut specs: Vec<(u32, u32, Vec<(u32, f64)>)> = Vec::new();
    for n in 0..=max_order {
        let mut m = n % 2;
        while m <= n {
            specs.push((n, m, zernike_radial(n, m)));
            m += 2;
        }
    }
    if !work_ok(&[width * height, specs.len()]) {
        return None;
    }
    let radius = (width.min(height) as f64) / 2.0;
    if radius < 1.0 {
        return None;
    }
    let cx = (width - 1) as f64 / 2.0;
    let cy = (height - 1) as f64 / 2.0;
    let pixel_area = 1.0 / (radius * radius);
    let mut sums = vec![(0.0f64, 0.0f64); specs.len()];
    for y in 0..height {
        for x in 0..width {
            if !mask[y * width + x] {
                continue;
            }
            let nx = (x as f64 - cx) / radius;
            let ny = (y as f64 - cy) / radius;
            let r2 = nx * nx + ny * ny;
            if r2 > 1.0 {
                continue;
            }
            let r = r2.sqrt();
            let theta = ny.atan2(nx);
            for (i, (_, m, terms)) in specs.iter().enumerate() {
                let radial: f64 = terms.iter().map(|&(p, c)| c * r.powi(p as i32)).sum();
                // A_nm ~ sum f * conj(R * exp(i m theta)).
                let angle = *m as f64 * theta;
                sums[i].0 += radial * angle.cos();
                sums[i].1 -= radial * angle.sin();
            }
        }
    }
    let mut out = Vec::with_capacity(specs.len());
    for (i, (n, m, _)) in specs.iter().enumerate() {
        let scale = (*n as f64 + 1.0) / std::f64::consts::PI * pixel_area;
        let (re, im) = (sums[i].0 * scale, sums[i].1 * scale);
        out.push(ZernikeMoment {
            order: *n,
            repetition: *m,
            magnitude: re.hypot(im),
            phase: im.atan2(re),
        });
    }
    Some(out)
}

/// Validate a (possibly forged) Zernike moment list: count
/// bounded, orders/repetitions legal and strictly increasing
/// in the canonical sequence, magnitudes/phases plausible.
fn zernike_ok(list: &[ZernikeMoment]) -> bool {
    if list.is_empty() || list.len() > 91 {
        return false;
    }
    let mut previous: Option<(u32, u32)> = None;
    for z in list {
        if z.order > MAX_ZERNIKE_ORDER
            || z.repetition > z.order
            || (z.order - z.repetition) % 2 != 0
            || !z.magnitude.is_finite()
            || !(0.0..=10.0).contains(&z.magnitude)
            || !z.phase.is_finite()
            || z.phase.abs() > std::f64::consts::PI + 0.01
        {
            return false;
        }
        if let Some(prev) = previous {
            if (z.order, z.repetition) <= prev {
                return false;
            }
        }
        previous = Some((z.order, z.repetition));
    }
    true
}

/// Distance between Zernike magnitude vectors of identical
/// (order, repetition) sequence; forged lists refused.
pub fn zernike_distance(a: &[ZernikeMoment], b: &[ZernikeMoment]) -> Option<f64> {
    if !zernike_ok(a) || !zernike_ok(b) || a.len() != b.len() {
        return None;
    }
    if a.iter()
        .zip(b.iter())
        .any(|(x, y)| (x.order, x.repetition) != (y.order, y.repetition))
    {
        return None;
    }
    Some(
        a.iter()
            .zip(b.iter())
            .map(|(x, y)| (x.magnitude - y.magnitude).powi(2))
            .sum::<f64>()
            .sqrt(),
    )
}

// ---------------------------------------------------------------------
// Visual saliency: spectral residual + centre-surround
// ---------------------------------------------------------------------

fn normalise_field(field: &mut [f32]) {
    let max = field.iter().copied().fold(0.0f32, f32::max);
    if max > 1.0e-12 && max.is_finite() {
        for v in field.iter_mut() {
            *v = (*v / max).clamp(0.0, 1.0);
        }
    } else {
        for v in field.iter_mut() {
            *v = 0.0;
        }
    }
}

/// Spectral-residual saliency (Hou & Zhang): the log amplitude
/// spectrum minus its local average, recombined with the
/// original phase and inverse-transformed; squared, blurred
/// and normalised to 0..=1. Padded to power-of-two dimensions
/// (product-capped); output is canvas-sized.
pub fn spectral_residual_saliency(canvas: &Canvas) -> Option<Vec<f32>> {
    if !canvas_ok(canvas) {
        return None;
    }
    let (width, height) = dims(canvas);
    let padded_w = width.next_power_of_two();
    let padded_h = height.next_power_of_two();
    // Product caps: padded pixels, and padded x log factor.
    let padded = padded_w.checked_mul(padded_h)?;
    if padded > MAX_LEAP17_PIXELS || !work_ok(&[padded, 80]) {
        return None;
    }
    let field = luma_field(canvas);
    // Mean-subtract so the DC bin does not dominate the log
    // spectrum residual (a constant offset is not salient).
    let mean = field.iter().map(|&v| v as f64).sum::<f64>() / field.len() as f64;
    let mut bins = vec![(0.0f64, 0.0f64); padded];
    for y in 0..height {
        for x in 0..width {
            bins[y * padded_w + x] = (field[y * width + x] as f64 - mean, 0.0);
        }
    }
    let fft2 = |bins: &mut [(f64, f64)], inverse: bool| -> bool {
        for y in 0..padded_h {
            if !fft_1d(&mut bins[y * padded_w..(y + 1) * padded_w], inverse) {
                return false;
            }
        }
        let mut column = vec![(0.0f64, 0.0f64); padded_h];
        for x in 0..padded_w {
            for y in 0..padded_h {
                column[y] = bins[y * padded_w + x];
            }
            if !fft_1d(&mut column, inverse) {
                return false;
            }
            for y in 0..padded_h {
                bins[y * padded_w + x] = column[y];
            }
        }
        true
    };
    if !fft2(&mut bins, false) {
        return None;
    }
    // Log amplitude and phase; residual = log amp - 3x3 mean.
    let mut log_amp = vec![0.0f64; padded];
    let mut phase = vec![(0.0f64, 0.0f64); padded];
    for (i, &(re, im)) in bins.iter().enumerate() {
        let amp = re.hypot(im);
        log_amp[i] = (amp + 1.0e-12).ln();
        if amp > 1.0e-12 {
            phase[i] = (re / amp, im / amp);
        }
    }
    let mut residual = vec![0.0f64; padded];
    for y in 0..padded_h {
        for x in 0..padded_w {
            let mut sum = 0.0f64;
            let mut count = 0.0f64;
            for dy in -1i32..=1 {
                for dx in -1i32..=1 {
                    let sx = (x as i32 + dx).rem_euclid(padded_w as i32) as usize;
                    let sy = (y as i32 + dy).rem_euclid(padded_h as i32) as usize;
                    sum += log_amp[sy * padded_w + sx];
                    count += 1.0;
                }
            }
            residual[y * padded_w + x] = log_amp[y * padded_w + x] - sum / count;
        }
    }
    for i in 0..padded {
        let amp = residual[i].exp();
        bins[i] = (amp * phase[i].0, amp * phase[i].1);
    }
    if !fft2(&mut bins, true) {
        return None;
    }
    let mut saliency = vec![0.0f32; width * height];
    for y in 0..height {
        for x in 0..width {
            let (re, im) = bins[y * padded_w + x];
            saliency[y * width + x] = (re * re + im * im) as f32;
        }
    }
    let sigma = ((width.min(height) as f32) / 64.0).clamp(1.0, 8.0);
    let mut blurred = gaussian_blur(&saliency, width, height, sigma);
    normalise_field(&mut blurred);
    Some(blurred)
}

/// Centre-surround saliency: summed absolute differences of
/// Gaussians across scale pairs, each normalised, total
/// normalised to 0..=1. Product-capped (pixels x scales).
pub fn center_surround_saliency(canvas: &Canvas) -> Option<Vec<f32>> {
    if !canvas_ok(canvas) {
        return None;
    }
    let (width, height) = dims(canvas);
    let base = (width.min(height) as f32 / 64.0).clamp(0.8, 2.0);
    // Product cap with the real blur tap count at the largest
    // sigma (base x 8), not a nominal constant.
    let taps = (6.0 * base * 8.0).ceil() as usize + 1;
    if !work_ok(&[width * height, 4, taps]) {
        return None;
    }
    let field = luma_field(canvas);
    let sigmas = [base, base * 2.0, base * 4.0, base * 8.0];
    let levels: Vec<Vec<f32>> = sigmas
        .iter()
        .map(|&sigma| gaussian_blur(&field, width, height, sigma))
        .collect();
    let mut saliency = vec![0.0f32; width * height];
    for pair in [(0usize, 2usize), (1, 3), (0, 3)] {
        let mut diff: Vec<f32> = levels[pair.0]
            .iter()
            .zip(levels[pair.1].iter())
            .map(|(a, b)| (a - b).abs())
            .collect();
        normalise_field(&mut diff);
        for (acc, v) in saliency.iter_mut().zip(diff.iter()) {
            *acc += v;
        }
    }
    normalise_field(&mut saliency);
    Some(saliency)
}

/// Convex combination of two saliency fields of the same
/// size; forged fields (non-finite, outside 0..=1, mismatched
/// geometry) are refused.
pub fn combine_saliency(
    a: &[f32],
    b: &[f32],
    width: usize,
    height: usize,
    alpha: f32,
) -> Option<Vec<f32>> {
    if !field_ok(a, width, height, 0.0, 1.0) || !field_ok(b, width, height, 0.0, 1.0) {
        return None;
    }
    // A convex combination is the combination: the old
    // renormalisation fabricated a maximally salient
    // pixel (max 1.0) out of near-flat fields, and a
    // non-finite/out-of-range alpha silently became
    // 0.5 / clamped (proof round 11).
    if !alpha.is_finite() || !(0.0..=1.0).contains(&alpha) {
        return None;
    }
    Some(
        a.iter()
            .zip(b.iter())
            .map(|(x, y)| alpha * x + (1.0 - alpha) * y)
            .collect(),
    )
}

/// One saliency fixation peak.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SaliencyPeak {
    pub x: usize,
    pub y: usize,
    pub value: f32,
}

/// Non-maximum-suppressed saliency peaks: greedy strongest
/// first, each accepted peak suppresses candidates within
/// `min_distance` pixels. Forged fields refused.
pub fn saliency_peaks(
    field: &[f32],
    width: usize,
    height: usize,
    max_peaks: usize,
    min_distance: f32,
    threshold: f32,
) -> Option<Vec<SaliencyPeak>> {
    if !field_ok(field, width, height, 0.0, 1.0) {
        return None;
    }
    if max_peaks == 0
        || max_peaks > MAX_SALIENCY_PEAKS
        || !(0.0..=4096.0).contains(&min_distance)
        || !(0.0..=1.0).contains(&threshold)
    {
        return None;
    }
    // Product cap: candidates x accepted peaks in suppression.
    if !work_ok(&[field.len(), max_peaks]) {
        return None;
    }
    let mut candidates: Vec<usize> = (0..field.len())
        .filter(|&i| field[i] >= threshold)
        .collect();
    candidates.sort_by(|&a, &b| {
        field[b]
            .partial_cmp(&field[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.cmp(&b))
    });
    let mut peaks: Vec<SaliencyPeak> = Vec::new();
    for idx in candidates {
        if peaks.len() >= max_peaks {
            break;
        }
        let (x, y) = (idx % width, idx / width);
        let suppressed = peaks.iter().any(|p| {
            let dx = x as f32 - p.x as f32;
            let dy = y as f32 - p.y as f32;
            dx.hypot(dy) < min_distance
        });
        if !suppressed {
            peaks.push(SaliencyPeak {
                x,
                y,
                value: field[idx],
            });
        }
    }
    Some(peaks)
}

/// Window of the given size with maximum total saliency,
/// found in O(pixels) through the integral image. Returns
/// `(x, y, width, height)`. Forged fields refused.
pub fn saliency_best_window(
    field: &[f32],
    width: usize,
    height: usize,
    window_width: usize,
    window_height: usize,
) -> Option<(usize, usize, usize, usize)> {
    if !field_ok(field, width, height, 0.0, 1.0) {
        return None;
    }
    if window_width == 0 || window_height == 0 || window_width > width || window_height > height {
        return None;
    }
    let ii = integral_from_field(field, width, height)?;
    let mut best = (0usize, 0usize);
    let mut best_mass = f64::NEG_INFINITY;
    for y in 0..=height - window_height {
        for x in 0..=width - window_width {
            let mass = table_rect(&ii.sum, width + 1, x, y, window_width, window_height);
            if mass > best_mass {
                best_mass = mass;
                best = (x, y);
            }
        }
    }
    Some((best.0, best.1, window_width, window_height))
}

/// Suggested content-aware crop window covering roughly
/// `area_fraction` of the canvas at the canvas aspect ratio,
/// positioned at maximum saliency mass.
pub fn saliency_crop(
    field: &[f32],
    width: usize,
    height: usize,
    area_fraction: f32,
) -> Option<(usize, usize, usize, usize)> {
    if !field_ok(field, width, height, 0.0, 1.0) {
        return None;
    }
    if !(0.01..=1.0).contains(&area_fraction) {
        return None;
    }
    let fraction = area_fraction;
    let scale = fraction.sqrt();
    let window_width = ((width as f32 * scale).round() as usize).clamp(1, width);
    let window_height = ((height as f32 * scale).round() as usize).clamp(1, height);
    saliency_best_window(field, width, height, window_width, window_height)
}

/// Heat-map render of a saliency field (black -> red ->
/// yellow -> white). Forged fields refused.
pub fn saliency_canvas(field: &[f32], width: usize, height: usize) -> Option<Canvas> {
    if !field_ok(field, width, height, 0.0, 1.0) {
        return None;
    }
    let pixels: Vec<u32> = field
        .iter()
        .map(|&v| {
            let r = (v * 3.0).min(1.0);
            let g = (v * 3.0 - 1.0).clamp(0.0, 1.0);
            let b = (v * 3.0 - 2.0).clamp(0.0, 1.0);
            argb(0xff, r, g, b)
        })
        .collect();
    Canvas::from_pixels(width as u32, height as u32, pixels)
}

/// Saliency summary for the agent surface, over the combined
/// spectral-residual + centre-surround map.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SaliencyReport {
    pub mean: f32,
    pub max: f32,
    /// Strongest fixation peak, if any above 0.5.
    pub peak: Option<SaliencyPeak>,
    /// Shannon entropy of the 16-bin saliency histogram.
    pub entropy: f32,
    /// Fraction of pixels above half maximum.
    pub coverage_above_half: f32,
    /// Saliency-weighted centroid in canvas coordinates.
    pub centroid: (f32, f32),
    /// Suggested crop window `(x, y, w, h)` at 50% area.
    pub crop: (usize, usize, usize, usize),
}

/// Combined saliency report for a canvas.
pub fn saliency_report(canvas: &Canvas) -> Option<SaliencyReport> {
    if !canvas_ok(canvas) {
        return None;
    }
    let (width, height) = dims(canvas);
    let spectral = spectral_residual_saliency(canvas)?;
    let surround = center_surround_saliency(canvas)?;
    let field = combine_saliency(&spectral, &surround, width, height, 0.5)?;
    let n = field.len() as f64;
    let mean = field.iter().map(|&v| v as f64).sum::<f64>() / n;
    let max = field.iter().copied().fold(0.0f32, f32::max);
    let peaks = saliency_peaks(&field, width, height, 1, 8.0, 0.5)?;
    let mut bins = [0usize; 16];
    for &v in &field {
        bins[((v * 16.0) as usize).min(15)] += 1;
    }
    let entropy = bins
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum::<f64>() as f32;
    let coverage = field.iter().filter(|&&v| v > 0.5 * max).count() as f32 / field.len() as f32;
    let total: f64 = field.iter().map(|&v| v as f64).sum();
    let centroid = if total > 0.0 {
        let cx = field
            .iter()
            .enumerate()
            .map(|(i, &v)| (i % width) as f64 * v as f64)
            .sum::<f64>()
            / total;
        let cy = field
            .iter()
            .enumerate()
            .map(|(i, &v)| (i / width) as f64 * v as f64)
            .sum::<f64>()
            / total;
        (cx as f32, cy as f32)
    } else {
        (width as f32 / 2.0, height as f32 / 2.0)
    };
    Some(SaliencyReport {
        mean: mean as f32,
        max,
        peak: peaks.first().copied(),
        entropy,
        coverage_above_half: coverage,
        centroid,
        crop: saliency_crop(&field, width, height, 0.5)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disc(size: usize, cx: f32, cy: f32, r: f32, fg: u32, bg: u32) -> Canvas {
        let mut canvas = Canvas::new(size as u32, size as u32, bg);
        for y in 0..size {
            for x in 0..size {
                if (x as f32 - cx).hypot(y as f32 - cy) <= r {
                    canvas.pixels[y * size + x] = fg;
                }
            }
        }
        canvas
    }

    fn textured(dx: i32, dy: i32) -> Canvas {
        let size = 128usize;
        let mut canvas = Canvas::new(size as u32, size as u32, 0xff20_2020);
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as u32
        };
        for _ in 0..28 {
            let cx = 16 + (next() % 96) as i32 + dx;
            let cy = 16 + (next() % 96) as i32 + dy;
            let r = 3 + (next() % 7) as i32;
            let shade = 0x60 + (next() % 0x9f);
            let colour = 0xff00_0000 | (shade << 16) | (shade << 8) | shade;
            for y in 0..size as i32 {
                for x in 0..size as i32 {
                    if (x - cx) * (x - cx) + (y - cy) * (y - cy) <= r * r {
                        canvas.pixels[y as usize * size + x as usize] = colour;
                    }
                }
            }
        }
        canvas
    }

    fn inconsistent() -> Canvas {
        Canvas {
            width: 10,
            height: 10,
            pixels: vec![0; 3],
        }
    }

    #[test]
    fn detects_bright_blob_at_centre() {
        let canvas = disc(64, 32.0, 32.0, 10.0, 0xffff_ffff, 0xff00_0000);
        let spec = KeypointSpec {
            contrast_threshold: 0.01,
            ..KeypointSpec::default()
        };
        let keypoints = detect_keypoints(&canvas, spec).unwrap();
        assert!(!keypoints.is_empty(), "no keypoints on a disc");
        let best = keypoints
            .iter()
            .min_by(|a, b| {
                let da = (a.x - 32.0).hypot(a.y - 32.0);
                let db = (b.x - 32.0).hypot(b.y - 32.0);
                da.partial_cmp(&db).unwrap()
            })
            .unwrap();
        assert!((best.x - 32.0).hypot(best.y - 32.0) < 3.0, "{best:?}");
        assert!(best.scale > 1.0 && best.scale < 20.0, "{best:?}");
        assert!(best.response.abs() >= 0.01);
    }

    #[test]
    fn flat_and_tiny_canvases_have_no_keypoints() {
        let flat = Canvas::new(64, 64, 0xff80_8080);
        assert!(detect_keypoints(&flat, KeypointSpec::default())
            .unwrap()
            .is_empty());
        let tiny = Canvas::new(4, 4, 0xffff_ffff);
        assert!(detect_keypoints(&tiny, KeypointSpec::default())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn keypoint_spec_hostile_values_are_refused() {
        let canvas = disc(64, 32.0, 32.0, 10.0, 0xffff_ffff, 0xff00_0000);
        let spec = KeypointSpec {
            octaves: usize::MAX,
            scales_per_octave: usize::MAX,
            base_sigma: f32::NAN,
            contrast_threshold: f32::INFINITY,
            edge_ratio: -5.0,
            max_keypoints: usize::MAX,
        };
        assert!(detect_keypoints(&canvas, spec).is_none());
    }

    #[test]
    fn keypoint_product_cap_rejects_huge_work() {
        let canvas = Canvas::new(2048, 2048, 0xff00_0000);
        let spec = KeypointSpec {
            octaves: MAX_KEYPOINT_OCTAVES,
            scales_per_octave: MAX_SCALES_PER_OCTAVE,
            base_sigma: 4.0,
            ..KeypointSpec::default()
        };
        assert!(detect_keypoints(&canvas, spec).is_none());
    }

    #[test]
    fn descriptors_are_normalised_and_self_match() {
        let canvas = textured(0, 0);
        let spec = KeypointSpec {
            contrast_threshold: 0.01,
            ..KeypointSpec::default()
        };
        let keypoints = detect_keypoints(&canvas, spec).unwrap();
        assert!(keypoints.len() >= 8, "only {} keypoints", keypoints.len());
        let descriptors = describe_keypoints(&canvas, &keypoints).unwrap();
        for d in &descriptors {
            assert_eq!(d.values.len(), DESCRIPTOR_DIM);
            let norm: f32 = d.values.iter().map(|v| v * v).sum::<f32>().sqrt();
            assert!(norm <= 1.001, "norm {norm}");
            assert!(d.values.iter().all(|v| v.is_finite() && *v >= 0.0));
        }
        assert_eq!(
            descriptor_distance(&descriptors[0], &descriptors[0]),
            Some(0.0)
        );
        let matches = match_descriptors(&descriptors, &descriptors, 0.75).unwrap();
        assert!(!matches.is_empty());
        assert!(matches.iter().all(|m| m.query == m.train));
        assert!(matches.iter().all(|m| m.distance < 1.0e-6));
    }

    #[test]
    fn shifted_texture_matches_and_affine_recovers_translation() {
        let a = textured(0, 0);
        let b = textured(6, -4);
        let spec = KeypointSpec {
            contrast_threshold: 0.01,
            ..KeypointSpec::default()
        };
        let desc_a = describe_keypoints(&a, &detect_keypoints(&a, spec).unwrap()).unwrap();
        let desc_b = describe_keypoints(&b, &detect_keypoints(&b, spec).unwrap()).unwrap();
        let matches = match_descriptors(&desc_a, &desc_b, 0.85).unwrap();
        assert!(matches.len() >= 3, "only {} matches", matches.len());
        let pairs: Vec<_> = matches
            .iter()
            .map(|m| {
                let ka = desc_a[m.query].keypoint;
                let kb = desc_b[m.train].keypoint;
                ((ka.x, ka.y), (kb.x, kb.y))
            })
            .collect();
        let result = ransac_affine(&pairs, 500, 3.0, 42).unwrap();
        assert!(result.inliers.len() >= 3, "{result:?}");
        assert!((result.model.a - 1.0).abs() < 0.2, "{result:?}");
        assert!((result.model.e - 1.0).abs() < 0.2, "{result:?}");
        assert!((result.model.c - 6.0).abs() < 2.5, "{result:?}");
        assert!((result.model.f + 4.0).abs() < 2.5, "{result:?}");
    }

    #[test]
    fn forged_keypoints_and_descriptors_are_refused() {
        let canvas = textured(0, 0);
        let good = Keypoint {
            x: 32.0,
            y: 32.0,
            scale: 2.0,
            octave: 0,
            response: 0.1,
            orientation: 0.0,
        };
        for bad in [
            Keypoint {
                x: f32::NAN,
                ..good
            },
            Keypoint {
                scale: 1.0e9,
                ..good
            },
            Keypoint { scale: 0.0, ..good },
            Keypoint { x: -1.0e6, ..good },
            Keypoint {
                orientation: f32::INFINITY,
                ..good
            },
            Keypoint {
                octave: usize::MAX,
                ..good
            },
        ] {
            assert!(describe_keypoints(&canvas, &[bad]).is_none(), "{bad:?}");
        }
        assert!(describe_keypoints(&canvas, &[good]).is_some());
        let forged = |values: Vec<f32>| KeypointDescriptor {
            keypoint: good,
            values,
        };
        let mut unit_values = vec![0.0; DESCRIPTOR_DIM];
        unit_values[0] = 1.0;
        let valid = forged(unit_values);
        assert!(descriptor_distance(&forged(vec![1.0; DESCRIPTOR_DIM]), &valid).is_none());
        assert!(descriptor_distance(&forged(vec![0.0; 64]), &valid).is_none());
        let mut nan_values = vec![0.0; DESCRIPTOR_DIM];
        nan_values[3] = f32::NAN;
        assert!(descriptor_distance(&forged(nan_values), &valid).is_none());
        assert!(match_descriptors(
            &[forged(vec![1.0; DESCRIPTOR_DIM])],
            &[valid.clone(), valid.clone()],
            0.75
        )
        .is_none());
    }

    #[test]
    fn match_product_cap_rejects_pair_explosion() {
        let kp = Keypoint {
            x: 0.0,
            y: 0.0,
            scale: 1.0,
            octave: 0,
            response: 0.0,
            orientation: 0.0,
        };
        let one = KeypointDescriptor {
            keypoint: kp,
            values: vec![0.0; DESCRIPTOR_DIM],
        };
        let many = vec![one; 1025];
        assert!(match_descriptors(&many, &many, 0.75).is_none());
    }

    #[test]
    fn affine_estimate_apply_and_forgery() {
        let pairs = [
            ((0.0, 0.0), (5.0, 7.0)),
            ((10.0, 0.0), (25.0, 7.0)),
            ((0.0, 10.0), (5.0, 27.0)),
            ((10.0, 10.0), (25.0, 27.0)),
        ];
        let model = estimate_affine(&pairs).unwrap();
        assert!((model.a - 2.0).abs() < 1.0e-4);
        assert!((model.e - 2.0).abs() < 1.0e-4);
        assert!((model.c - 5.0).abs() < 1.0e-4);
        assert!((model.f - 7.0).abs() < 1.0e-4);
        assert!((model.determinant() - 4.0).abs() < 1.0e-3);
        let moved = apply_affine(&model, &[(1.0, 2.0)]).unwrap();
        assert!((moved[0].0 - 7.0).abs() < 1.0e-4);
        assert!((moved[0].1 - 11.0).abs() < 1.0e-4);
        let collinear = [
            ((0.0, 0.0), (0.0, 0.0)),
            ((1.0, 1.0), (1.0, 1.0)),
            ((2.0, 2.0), (2.0, 2.0)),
        ];
        assert!(estimate_affine(&collinear).is_none());
        assert!(estimate_affine(&pairs[..2]).is_none());
        let forged = AffineModel {
            a: f32::NAN,
            ..AffineModel::identity()
        };
        assert!(apply_affine(&forged, &[(0.0, 0.0)]).is_none());
        assert!(apply_affine(&AffineModel::identity(), &[(1.0e9, 0.0)]).is_none());
        assert!(apply_affine(&AffineModel::identity(), &[(f32::INFINITY, 0.0)]).is_none());
    }

    #[test]
    fn ransac_rejects_outliers_and_caps_product() {
        let mut pairs: Vec<_> = (0..20)
            .map(|i| {
                let x = (i % 5) as f32 * 10.0;
                let y = (i / 5) as f32 * 10.0;
                ((x, y), (x + 3.0, y - 2.0))
            })
            .collect();
        pairs.push(((0.0, 0.0), (90.0, 90.0)));
        pairs.push(((40.0, 30.0), (-50.0, 10.0)));
        let result = ransac_affine(&pairs, 1000, 1.0, 7).unwrap();
        assert_eq!(result.inliers.len(), 20);
        assert!((result.model.c - 3.0).abs() < 0.1);
        assert!((result.model.f + 2.0).abs() < 0.1);
        assert!(result.mean_error < 0.1);
        assert_eq!(result, ransac_affine(&pairs, 1000, 1.0, 7).unwrap());
        let many = vec![((0.0, 0.0), (0.0, 0.0)); 10_000];
        assert!(ransac_affine(&many, MAX_RANSAC_ITERATIONS_17, 1.0, 1).is_none());
        let bad = [
            ((0.0, 0.0), (0.0, 0.0)),
            ((1.0, 0.0), (f32::NAN, 0.0)),
            ((0.0, 1.0), (0.0, 1.0)),
        ];
        assert!(ransac_affine(&bad, 10, 1.0, 1).is_none());
    }

    #[test]
    fn keypoint_report_summarises_texture() {
        let canvas = textured(0, 0);
        let report = keypoint_report(&canvas).unwrap();
        assert!(report.count > 0, "{report:?}");
        assert_eq!(report.octave_histogram.iter().sum::<usize>(), report.count);
        assert!(report.mean_scale > 0.0);
        assert!(report.orientation_entropy >= 0.0);
        assert!(keypoint_report(&inconsistent()).is_none());
    }

    fn vertical_edge(size: usize) -> Canvas {
        let mut canvas = Canvas::new(size as u32, size as u32, 0xff00_0000);
        for y in 0..size {
            for x in size / 2..size {
                canvas.pixels[y * size + x] = 0xffff_ffff;
            }
        }
        canvas
    }

    fn horizontal_edge(size: usize) -> Canvas {
        let mut canvas = Canvas::new(size as u32, size as u32, 0xff00_0000);
        for y in size / 2..size {
            for x in 0..size {
                canvas.pixels[y * size + x] = 0xffff_ffff;
            }
        }
        canvas
    }

    #[test]
    fn hog_descriptor_geometry_and_orientation() {
        let canvas = vertical_edge(64);
        let hog = hog_descriptor(&canvas, HogSpec::default()).unwrap();
        assert_eq!((hog.cells_x, hog.cells_y), (8, 8));
        assert_eq!(hog.values.len(), 7 * 7 * 36);
        assert!(hog.values.iter().all(|v| (0.0..=1.0).contains(v)));
        assert_eq!(hog_distance(&hog, &hog), Some(0.0));
        let report = hog_report(&canvas).unwrap();
        assert!(
            report.dominant_bin == 0 || report.dominant_bin == 8,
            "{report:?}"
        );
        assert!(report.dominant_fraction > 0.4, "{report:?}");
        let horizontal = hog_report(&horizontal_edge(64)).unwrap();
        assert_eq!(horizontal.dominant_bin, 4, "{horizontal:?}");
        assert!(horizontal.dominant_fraction > 0.9, "{horizontal:?}");
        let other = hog_descriptor(&horizontal_edge(64), HogSpec::default()).unwrap();
        assert!(hog_distance(&hog, &other).unwrap() > 1.0);
    }

    #[test]
    fn hog_flat_render_and_spec_edges() {
        let flat = Canvas::new(64, 64, 0xff80_8080);
        let report = hog_report(&flat).unwrap();
        assert_eq!(report.mean_magnitude, 0.0);
        let rendered = render_hog(&flat, HogSpec::default()).unwrap();
        assert!(rendered.pixels.iter().all(|&px| px == 0xff00_0000));
        let edge_render = render_hog(&vertical_edge(64), HogSpec::default()).unwrap();
        assert!(edge_render.pixels.iter().any(|&px| px == 0xffff_ffff));
        let spec = HogSpec {
            cell_size: MAX_HOG_CELL,
            ..HogSpec::default()
        };
        assert!(hog_descriptor(&Canvas::new(16, 16, 0), spec).is_none());
        let hostile = HogSpec {
            cell_size: 0,
            block_cells: usize::MAX,
            bins: usize::MAX,
            signed: true,
        };
        match hog_descriptor(&vertical_edge(64), hostile) {
            None => {}
            Some(h) => assert!(h.values.len() <= MAX_HOG_DIM),
        }
        let unsigned = hog_descriptor(&vertical_edge(64), HogSpec::default()).unwrap();
        let signed = hog_descriptor(
            &vertical_edge(64),
            HogSpec {
                signed: true,
                ..HogSpec::default()
            },
        )
        .unwrap();
        assert!(hog_distance(&unsigned, &signed).is_none());
    }

    #[test]
    fn hog_forged_descriptors_are_refused() {
        let good = hog_descriptor(&vertical_edge(64), HogSpec::default()).unwrap();
        let mut truncated = good.clone();
        truncated.values.truncate(10);
        assert!(hog_distance(&truncated, &good).is_none());
        let mut nan = good.clone();
        nan.values[0] = f32::NAN;
        assert!(hog_distance(&nan, &good).is_none());
        let mut over = good.clone();
        over.values[0] = 5.0;
        assert!(hog_distance(&over, &good).is_none());
        let mut geometry = good.clone();
        geometry.cells_x = 3;
        assert!(hog_distance(&geometry, &good).is_none());
        let mut spec = good.clone();
        spec.bins = 1000;
        assert!(hog_distance(&spec, &good).is_none());
        assert!(hog_report(&inconsistent()).is_none());
    }

    #[test]
    fn integral_rect_queries_match_brute_force() {
        let (w, h) = (7usize, 5usize);
        let field: Vec<f32> = (0..w * h).map(|i| (i % 9) as f32 / 8.0).collect();
        let ii = integral_from_field(&field, w, h).unwrap();
        for (x, y, rw, rh) in [(0, 0, w, h), (1, 1, 3, 2), (6, 4, 1, 1), (0, 2, 7, 1)] {
            let mut brute = 0.0f64;
            for yy in y..y + rh {
                for xx in x..x + rw {
                    brute += field[yy * w + xx] as f64;
                }
            }
            let got = rect_sum(&ii, x, y, rw, rh).unwrap();
            assert!((got - brute).abs() < 1.0e-9, "{got} vs {brute}");
            let mean = rect_mean(&ii, x, y, rw, rh).unwrap();
            assert!((mean - brute / (rw * rh) as f64).abs() < 1.0e-9);
        }
        let halves = integral_from_field(&[0.0, 0.0, 1.0, 1.0], 4, 1).unwrap();
        assert!((rect_variance(&halves, 0, 0, 4, 1).unwrap() - 0.25).abs() < 1.0e-12);
        assert!((rect_std(&halves, 0, 0, 4, 1).unwrap() - 0.5).abs() < 1.0e-12);
        let constant = integral_from_field(&[0.5; 16], 4, 4).unwrap();
        assert!(rect_variance(&constant, 0, 0, 4, 4).unwrap() < 1.0e-12);
    }

    #[test]
    fn integral_forged_tables_and_rects_are_refused() {
        let good = integral_from_field(&[0.25; 16], 4, 4).unwrap();
        assert!(rect_sum(&good, 0, 0, 4, 4).is_some());
        assert!(rect_sum(&good, 3, 0, 2, 1).is_none());
        assert!(rect_sum(&good, 0, 0, 0, 1).is_none());
        assert!(rect_sum(&good, usize::MAX, 0, 1, 1).is_none());
        assert!(rect_sum(&good, 0, usize::MAX, 1, usize::MAX).is_none());
        let mut nonmono = good.clone();
        nonmono.sum[12] = -5.0;
        assert!(rect_sum(&nonmono, 0, 0, 4, 4).is_none());
        let mut border = good.clone();
        border.sum[0] = 1.0;
        assert!(rect_sum(&border, 0, 0, 4, 4).is_none());
        let mut truncated = good.clone();
        truncated.sq_sum.truncate(4);
        assert!(rect_variance(&truncated, 0, 0, 4, 4).is_none());
        let mut absurd = good.clone();
        for v in &mut absurd.sum {
            *v *= 100.0;
        }
        assert!(rect_sum(&absurd, 0, 0, 4, 4).is_none());
        let mut nan = good.clone();
        nan.sum[6] = f64::NAN;
        assert!(rect_sum(&nan, 0, 0, 4, 4).is_none());
        assert!(integral_from_field(&[1.5; 4], 2, 2).is_none());
        assert!(integral_from_field(&[f32::NAN; 4], 2, 2).is_none());
        assert!(integral_from_field(&[0.5; 4], usize::MAX, 2).is_none());
        assert!(integral_image(&inconsistent()).is_none());
    }

    #[test]
    fn box_blur_and_local_stats_behave() {
        let flat = Canvas::new(32, 32, 0xff40_8040);
        let blurred = box_blur_integral(&flat, 5).unwrap();
        assert!(blurred.pixels.iter().all(|&px| px == 0xff40_8040));
        let stats = local_stats(&flat, 4).unwrap();
        assert!(stats.std.iter().all(|&v| v < 1.0e-6));
        let mut checker = Canvas::new(32, 32, 0xff00_0000);
        for y in 0..32 {
            for x in 0..32 {
                if (x + y) % 2 == 0 {
                    checker.pixels[y * 32 + x] = 0xffff_ffff;
                }
            }
        }
        let checker_stats = local_stats(&checker, 2).unwrap();
        assert!(checker_stats.std[16 * 32 + 16] > 0.4);
        let std_canvas = local_std_canvas(&checker_stats).unwrap();
        assert_eq!((std_canvas.width, std_canvas.height), (32, 32));
        let mut forged = checker_stats.clone();
        forged.std[0] = f32::NAN;
        assert!(local_std_canvas(&forged).is_none());
        let mut forged2 = checker_stats.clone();
        forged2.mean.truncate(3);
        assert!(local_std_canvas(&forged2).is_none());
        let mut impulse = Canvas::new(21, 21, 0xff00_0000);
        impulse.pixels[10 * 21 + 10] = 0xffff_ffff;
        let spread = box_blur_integral(&impulse, 2).unwrap();
        assert!(spread.pixels[10 * 21 + 10] > 0xff00_0000);
        assert_eq!(spread.pixels[0], 0xff00_0000);
        let mut gradient = Canvas::new(64, 16, 0xff00_0000);
        for y in 0..16 {
            for x in 0..64 {
                let v = (x * 4) as u32;
                gradient.pixels[y * 64 + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        let normalised = local_contrast_normalize(&gradient, 8, 0.05).unwrap();
        assert!(local_contrast_normalize(&gradient, 8, f32::NAN).is_none());
        assert_eq!(normalised.pixels.len(), 64 * 16);
    }

    #[test]
    fn haar_features_have_expected_signs() {
        let mut canvas = Canvas::new(32, 32, 0xff00_0000);
        for y in 0..32 {
            for x in 0..16 {
                canvas.pixels[y * 32 + x] = 0xffff_ffff;
            }
        }
        let ii = integral_image(&canvas).unwrap();
        let feature = |kind| HaarFeature {
            kind,
            x: 0,
            y: 0,
            width: 32,
            height: 32,
            weight: 1.0,
        };
        assert!(haar_feature_value(&ii, &feature(HaarKind::EdgeVertical)).unwrap() > 0.9);
        assert!(
            haar_feature_value(&ii, &feature(HaarKind::EdgeHorizontal))
                .unwrap()
                .abs()
                < 0.01
        );
        let mut stripe = Canvas::new(30, 30, 0xff00_0000);
        for y in 0..30 {
            for x in 10..20 {
                stripe.pixels[y * 30 + x] = 0xffff_ffff;
            }
        }
        let ii = integral_image(&stripe).unwrap();
        let line = HaarFeature {
            kind: HaarKind::LineVertical,
            x: 0,
            y: 0,
            width: 30,
            height: 30,
            weight: 1.0,
        };
        assert!(haar_feature_value(&ii, &line).unwrap() > 0.9);
        let block = disc(32, 16.0, 16.0, 6.0, 0xffff_ffff, 0xff00_0000);
        let ii = integral_image(&block).unwrap();
        assert!(haar_feature_value(&ii, &feature(HaarKind::CenterSurround)).unwrap() > 0.3);
        let mut diag = Canvas::new(32, 32, 0xff00_0000);
        for y in 0..32 {
            for x in 0..32 {
                if (x < 16) == (y < 16) {
                    diag.pixels[y * 32 + x] = 0xffff_ffff;
                }
            }
        }
        let ii = integral_image(&diag).unwrap();
        assert!(haar_feature_value(&ii, &feature(HaarKind::Diagonal)).unwrap() > 1.9);
    }

    #[test]
    fn haar_bank_report_and_forgery() {
        let bank = haar_feature_bank(64, 64).unwrap();
        assert!(!bank.is_empty() && bank.len() <= MAX_HAAR_FEATURES);
        for kind in HaarKind::all() {
            assert!(bank.iter().any(|f| f.kind == kind), "{kind:?}");
        }
        assert!(haar_feature_bank(2, 64).is_none());
        assert!(haar_feature_bank(8192, 8192).is_none());
        assert!(haar_feature_bank(usize::MAX, 64).is_none());
        let report = haar_report(&vertical_edge(64)).unwrap();
        assert_eq!(report.features_evaluated, bank.len());
        let (_, value) = report.strongest.unwrap();
        assert!(value.abs() > 0.5, "{report:?}");
        assert!(report.max_abs_by_kind[0] > 0.5);
        let ii = integral_image(&vertical_edge(32)).unwrap();
        for bad in [
            HaarFeature {
                kind: HaarKind::EdgeVertical,
                x: 30,
                y: 0,
                width: 8,
                height: 8,
                weight: 1.0,
            },
            HaarFeature {
                kind: HaarKind::EdgeVertical,
                x: 0,
                y: 0,
                width: 1,
                height: 8,
                weight: 1.0,
            },
            HaarFeature {
                kind: HaarKind::EdgeVertical,
                x: 0,
                y: 0,
                width: 8,
                height: 8,
                weight: f32::NAN,
            },
            HaarFeature {
                kind: HaarKind::EdgeVertical,
                x: usize::MAX,
                y: 0,
                width: 8,
                height: 8,
                weight: 1.0,
            },
        ] {
            assert!(haar_feature_value(&ii, &bad).is_none(), "{bad:?}");
        }
        assert!(haar_report(&inconsistent()).is_none());
    }

    fn rect_mask(w: usize, h: usize, x0: usize, y0: usize, rw: usize, rh: usize) -> Vec<bool> {
        let mut mask = vec![false; w * h];
        for y in y0..y0 + rh {
            for x in x0..x0 + rw {
                mask[y * w + x] = true;
            }
        }
        mask
    }

    #[test]
    fn moments_of_rectangle_and_disc() {
        let mask = rect_mask(64, 64, 10, 20, 20, 10);
        let m = mask_moments(&mask, 64, 64).unwrap();
        assert_eq!(m.m00, 200.0);
        assert!((m.centroid.0 - 19.5).abs() < 1.0e-9);
        assert!((m.centroid.1 - 24.5).abs() < 1.0e-9);
        let shape = shape_stats(&m).unwrap();
        assert!(shape.orientation.abs() < 0.01, "{shape:?}");
        assert!(shape.major_axis > shape.minor_axis * 1.8);
        assert!(shape.eccentricity > 0.8);
        assert!((shape.equivalent_diameter - (800.0 / std::f64::consts::PI).sqrt()).abs() < 0.01);
        let tall = mask_moments(&rect_mask(64, 64, 20, 10, 10, 20), 64, 64).unwrap();
        assert!(shape_stats(&tall).unwrap().orientation.abs() > 1.4);
        let canvas = disc(64, 32.0, 32.0, 14.0, 0xffff_ffff, 0xff00_0000);
        let report = moments_report(&canvas, 0.5).unwrap();
        assert!(report.shape.eccentricity < 0.2, "{report:?}");
        assert!(report.foreground_fraction > 0.1);
        assert!(luma_moments(&canvas).is_some());
    }

    #[test]
    fn hu_invariants_translation_and_scale() {
        let a = mask_moments(&rect_mask(64, 64, 5, 5, 20, 10), 64, 64).unwrap();
        let b = mask_moments(&rect_mask(64, 64, 30, 40, 20, 10), 64, 64).unwrap();
        assert!(hu_distance(&a, &b).unwrap() < 1.0e-9);
        let small = mask_moments(&rect_mask(64, 64, 5, 5, 10, 5), 64, 64).unwrap();
        assert!(hu_distance(&a, &small).unwrap() < 0.2);
        let disc_mask: Vec<bool> = (0..64 * 64)
            .map(|i| {
                let (x, y) = ((i % 64) as f32, (i / 64) as f32);
                (x - 32.0).hypot(y - 32.0) <= 14.0
            })
            .collect();
        let d = mask_moments(&disc_mask, 64, 64).unwrap();
        assert!(hu_distance(&a, &d).unwrap() > hu_distance(&a, &small).unwrap());
    }

    #[test]
    fn moments_forgery_and_empty_inputs() {
        assert!(mask_moments(&vec![false; 64], 8, 8).is_none());
        assert!(mask_moments(&vec![true; 63], 8, 8).is_none());
        assert!(mask_moments(&vec![true; 64], usize::MAX, 8).is_none());
        assert!(field_moments(&[f32::NAN; 16], 4, 4).is_none());
        assert!(field_moments(&[2.0; 16], 4, 4).is_none());
        assert!(canvas_moments(&inconsistent(), 0.5).is_none());
        let good = mask_moments(&rect_mask(32, 32, 4, 4, 10, 10), 32, 32).unwrap();
        let mut negative = good;
        negative.mu20 = -1.0;
        assert!(shape_stats(&negative).is_none());
        let mut cauchy = good;
        cauchy.mu11 = (good.mu20 * good.mu02).sqrt() * 2.0;
        assert!(shape_stats(&cauchy).is_none());
        assert!(hu_distance(&cauchy, &good).is_none());
        let mut mass = good;
        mass.m00 = 1.0e12;
        assert!(shape_stats(&mass).is_none());
        let mut hu = good;
        hu.hu[0] = f64::INFINITY;
        assert!(hu_distance(&hu, &good).is_none());
    }

    #[test]
    fn zernike_moments_disc_and_distance() {
        let size = 64usize;
        let disc_mask: Vec<bool> = (0..size * size)
            .map(|i| {
                let (x, y) = ((i % size) as f32, (i / size) as f32);
                (x - 31.5).hypot(y - 31.5) <= 31.5
            })
            .collect();
        let moments = zernike_moments(&disc_mask, size, size, 6).unwrap();
        assert_eq!(moments[0].order, 0);
        assert!(
            (moments[0].magnitude - 1.0).abs() < 0.05,
            "{:?}",
            moments[0]
        );
        assert_eq!(zernike_distance(&moments, &moments), Some(0.0));
        let half: Vec<bool> = (0..size * size)
            .map(|i| disc_mask[i] && (i % size) < size / 2)
            .collect();
        let half_moments = zernike_moments(&half, size, size, 6).unwrap();
        assert!(zernike_distance(&moments, &half_moments).unwrap() > 0.3);
        assert!(zernike_moments(&disc_mask, size, size, 1000).is_none());
        let at_cap = zernike_moments(&disc_mask, size, size, MAX_ZERNIKE_ORDER).unwrap();
        assert!(at_cap.len() <= 91);
        let mut parity = moments.clone();
        parity[1].order = 2;
        parity[1].repetition = 1;
        assert!(zernike_distance(&parity, &moments).is_none());
        let mut magnitude = moments.clone();
        magnitude[0].magnitude = 100.0;
        assert!(zernike_distance(&magnitude, &moments).is_none());
        let mut phase = moments.clone();
        phase[0].phase = 99.0;
        assert!(zernike_distance(&phase, &moments).is_none());
        assert!(zernike_moments(&disc_mask, size, size - 1, 4).is_none());
    }

    fn odd_patch() -> Canvas {
        // A disc, not a rectangle: a rectangle on a flat ground
        // has sinc zeros in its spectrum, which makes the
        // log-spectrum residual pathological in a way natural
        // images (the spectral-residual assumption) are not.
        disc(64, 48.0, 14.0, 6.0, 0xffff_ffff, 0xff80_8080)
    }

    #[test]
    fn saliency_finds_odd_patch() {
        let canvas = odd_patch();
        for field in [
            center_surround_saliency(&canvas).unwrap(),
            spectral_residual_saliency(&canvas).unwrap(),
        ] {
            assert_eq!(field.len(), 64 * 64);
            assert!(field
                .iter()
                .all(|v| v.is_finite() && (0.0..=1.0).contains(v)));
            let argmax = field
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.partial_cmp(b.1).unwrap())
                .map(|(i, _)| (i % 64, i / 64))
                .unwrap();
            let dist = (argmax.0 as f32 - 48.0).hypot(argmax.1 as f32 - 14.0);
            assert!(dist < 18.0, "peak at {argmax:?}");
        }
        let report = saliency_report(&canvas).unwrap();
        // Proof round 11 (chief-call): the combined field
        // is no longer renormalised to a fabricated max
        // of 1.0; the honest peak still clears 0.5.
        assert!(report.max > 0.5, "{report:?}");
        assert!(report.peak.is_some());
        assert!(report.centroid.0 > 32.0, "{report:?}");
        let (cx, cy, cw, ch) = report.crop;
        assert!(
            cx <= 48 && 48 < cx + cw && cy <= 14 && 14 < cy + ch,
            "{report:?}"
        );
        assert!(saliency_report(&inconsistent()).is_none());
    }

    #[test]
    fn saliency_peaks_windows_and_forgery() {
        let (w, h) = (32usize, 32usize);
        let mut field = vec![0.0f32; w * h];
        field[5 * w + 5] = 1.0;
        field[6 * w + 6] = 0.9;
        field[25 * w + 25] = 0.8;
        let peaks = saliency_peaks(&field, w, h, 10, 8.0, 0.5).unwrap();
        assert_eq!(peaks.len(), 2);
        assert_eq!((peaks[0].x, peaks[0].y), (5, 5));
        assert_eq!((peaks[1].x, peaks[1].y), (25, 25));
        assert!(saliency_peaks(&field, w, h, usize::MAX, f32::NAN, f32::NAN).is_none());
        let window = saliency_best_window(&field, w, h, 8, 8).unwrap();
        assert!(window.0 <= 5 && 5 < window.0 + 8);
        assert!(saliency_best_window(&field, w, h, 64, 8).is_none());
        assert!(saliency_best_window(&field, w, h, 0, 8).is_none());
        let crop = saliency_crop(&field, w, h, 0.25).unwrap();
        assert_eq!((crop.2, crop.3), (16, 16));
        let mut bad = field.clone();
        bad[0] = 2.0;
        assert!(saliency_peaks(&bad, w, h, 4, 4.0, 0.5).is_none());
        bad[0] = f32::NAN;
        assert!(saliency_best_window(&bad, w, h, 8, 8).is_none());
        assert!(combine_saliency(&field, &bad, w, h, 0.5).is_none());
        assert!(combine_saliency(&field, &field[..16], w, h, 0.5).is_none());
        // Proof round 11 (chief-call): a non-finite alpha
        // refuses instead of defaulting to 0.5, and the
        // combination is not renormalised.
        assert!(combine_saliency(&field, &field, w, h, f32::NAN).is_none());
        let combined = combine_saliency(&field, &field, w, h, 0.5).unwrap();
        assert_eq!(combined[5 * w + 5], 1.0);
        let heat = saliency_canvas(&[0.0, 1.0], 2, 1).unwrap();
        assert_eq!(heat.pixels[0], 0xff00_0000);
        assert_eq!(heat.pixels[1], 0xffff_ffff);
        assert!(saliency_canvas(&[2.0], 1, 1).is_none());
    }

    #[test]
    fn inconsistent_canvas_refused_everywhere() {
        let bad = inconsistent();
        assert!(detect_keypoints(&bad, KeypointSpec::default()).is_none());
        assert!(describe_keypoints(&bad, &[]).is_none());
        assert!(keypoint_report(&bad).is_none());
        assert!(hog_descriptor(&bad, HogSpec::default()).is_none());
        assert!(hog_report(&bad).is_none());
        assert!(integral_image(&bad).is_none());
        assert!(box_blur_integral(&bad, 2).is_none());
        assert!(local_stats(&bad, 2).is_none());
        assert!(haar_report(&bad).is_none());
        assert!(canvas_moments(&bad, 0.5).is_none());
        assert!(moments_report(&bad, 0.5).is_none());
        assert!(spectral_residual_saliency(&bad).is_none());
        assert!(center_surround_saliency(&bad).is_none());
        assert!(saliency_report(&bad).is_none());
    }
}
