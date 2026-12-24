//! Leap-16 depth: Canny edges and structure tensors, exact
//! Euclidean distance transforms, mean-shift segmentation,
//! GLCM/LBP texture descriptors, active contours (Kass snake
//! and Chan–Vese level sets), and curve fitting/simplification.
//!
//! What was already here and is deliberately *not* repeated:
//! grayscale/binary morphology with structuring elements,
//! opening/closing/gradient/top-hat/black-hat and Zhang–Suen
//! skeletonisation (`morphology`), marching-squares contours
//! and polygon offsetting (`contour`), Bowyer–Watson Delaunay
//! and exact Voronoi cells (`triangulate`), Perlin/value/Worley
//! noise and fBm (`procedural`), brush pressure/jitter/scatter
//! dynamics (`brush_engine`, `paint_ops`), ICC/CMYK soft-proof
//! gamut reporting (`color_mgmt`, `cmyk`), ΔE palette analysis
//! (`imaging`, `access`), Sobel edge-detect as a destructive
//! canvas op (`canvas`), Harris corners (`register`), SLIC and
//! watershed (`superpixels`), GrabCut graph cuts (`leap14`),
//! and Gabor texture banks (`leap15`). This module adds the
//! neighbouring classical families those modules do not cover:
//!
//! - **Canny edge detection** (Canny 1986), the scale-space
//!   version: separable Gaussian
//!   derivative gradients, non-maximum suppression along the
//!   quantised gradient direction, and double-threshold
//!   hysteresis tracking, plus the **structure tensor**
//!   (Förstner–Gülch): smoothed gradient outer products giving
//!   per-pixel orientation, coherence, cornerness (Shi–Tomasi
//!   minimum eigenvalue) and an anisotropy report. Sobel in
//!   `canvas` is a fixed 3×3 emboss-style op; nothing here
//!   produced a thinned, hysteresis-linked edge map or a tensor
//!   field before (`analyze::canny_edges` is the fixed 3x3
//!   Sobel variant with no sigma, no suppressed magnitudes and
//!   no chain statistics).
//! - **Exact Euclidean distance transform** (Felzenszwalb &
//!   Huttenlocher separable lower-envelope algorithm, O(n) per
//!   axis): distance to the nearest background/foreground
//!   pixel, signed distance fields, a two-pass chamfer
//!   approximation for comparison, nearest-seed labelling by
//!   jump flooding (deterministic tie-breaking), medial-axis
//!   ridge extraction from the distance field, and
//!   distance-driven outline/glow rendering. `segment` has a
//!   foreground-to-background EDT of a thresholded canvas only;
//!   the signed field, the reverse side, arbitrary masks,
//!   chamfer comparison, seed labelling and medial axis are new.
//! - **Mean-shift segmentation** (Comaniciu & Meer): joint
//!   spatial+range mode seeking with a flat/Epanechnikov
//!   kernel, mode merging, region labelling and a posterised
//!   render. Distinct from SLIC's fixed-grid k-means and from
//!   GrabCut's binary graph cut: the region count is an output,
//!   not an input.
//! - **Texture descriptors**: grey-level co-occurrence
//!   matrices (Haralick) over quantised luma with
//!   contrast/correlation/energy/homogeneity/entropy and
//!   friends, and local binary patterns (Ojala) with the
//!   uniform-pattern histogram. Gabor banks (`leap15`) measure
//!   oriented frequency energy; GLCM/LBP measure spatial
//!   co-occurrence and micro-patterns — the other classic half
//!   of texture description.
//! - **Active contours**: a Kass–Witkin–Terzopoulos snake
//!   (internal elasticity/rigidity + image-gradient external
//!   energy, greedy minimisation) for boundary snapping, and
//!   Chan–Vese two-phase level-set segmentation (region means,
//!   length regularisation) for objects whose edges are weak
//!   but whose interiors differ.
//! - **Curve fitting and simplification**: Ramer–Douglas–
//!   Peucker and Visvalingam–Whyatt polyline simplification
//!   (open and closed), total-least-squares line fit, Kasa and
//!   Taubin algebraic circle fits, and Schneider's least-
//!   squares cubic Bézier fit with Newton reparameterisation —
//!   the vectorisation chain that turns `contour` polylines
//!   into editable paths (`vector_path` edits nodes; nothing
//!   fitted them from points).
//!
//! Hostile-input rules, as elsewhere in the crate: canvases
//! must be consistent, every dimension/count/work product is
//! capped and checked before allocation, non-finite parameters
//! are refused or sanitised, randomised steps are deterministic
//! for a given seed, and no function panics on untrusted input
//! (all indexing is bounds-derived, all arithmetic that can
//! overflow is checked or saturating).

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Most pixels in any Leap-16 canvas operation.
pub const MAX_LEAP16_PIXELS: usize = 16_777_216;
/// Largest Gaussian sigma accepted by Canny / tensor smoothing.
pub const MAX_CANNY_SIGMA: f32 = 16.0;
/// Most seeds in one nearest-seed labelling.
pub const MAX_SEEDS: usize = 65_536;
/// Most mean-shift iterations per pixel trajectory.
pub const MAX_MEAN_SHIFT_ITERATIONS: u32 = 100;
/// Largest mean-shift spatial bandwidth (pixels).
pub const MAX_MEAN_SHIFT_SPATIAL: f32 = 64.0;
/// Most grey levels in a GLCM (matrix is levels²).
pub const MAX_GLCM_LEVELS: u32 = 64;
/// Largest GLCM offset distance.
pub const MAX_GLCM_DISTANCE: u32 = 64;
/// Most snake control points.
pub const MAX_SNAKE_POINTS: usize = 4_096;
/// Most snake / Chan–Vese iterations per call.
pub const MAX_CONTOUR_ITERATIONS: u32 = 2_000;
/// Most points in one polyline fit/simplification.
pub const MAX_POLYLINE_POINTS: usize = 65_536;
/// Coordinates are clamped to this magnitude in curve fits so
/// squared terms in `f64` stay far from overflow.
pub const MAX_CURVE_COORD: f32 = 1.0e6;

fn sane(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        fallback
    }
}

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_LEAP16_PIXELS
}

/// Sigma must already be in range (proof18): silently
/// clamping/defaulting it ran a different derivative than
/// requested.
fn sigma_ok(sigma: f32) -> bool {
    (0.3..=MAX_CANNY_SIGMA).contains(&sigma)
}

fn kernel_taps(sigma: f32) -> usize {
    2 * ((3.0 * sigma).ceil() as usize).clamp(1, 48) + 1
}

/// Gradient components are luma-per-pixel from a normalised
/// derivative kernel: finite and within [-2, 2] by
/// construction. Forged entries outside that are not
/// evidence (proof18).
fn gradient_ok(v: f32) -> bool {
    v.is_finite() && v.abs() <= 2.0
}

fn dims(canvas: &Canvas) -> (usize, usize) {
    (canvas.width as usize, canvas.height as usize)
}

/// Rec.601 luma in `0.0..=1.0`; fully transparent pixels
/// are canonical transparent black via `rgb` (proof 5).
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

fn rgb(px: u32) -> [f32; 3] {
    // Fully transparent pixels are canonical transparent
    // black: stored RGB is invisible and must not drive
    // analysis (proof round 5).
    if px >> 24 == 0 {
        return [0.0; 3];
    }
    [
        ((px >> 16) & 0xff) as f32 / 255.0,
        ((px >> 8) & 0xff) as f32 / 255.0,
        (px & 0xff) as f32 / 255.0,
    ]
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
    // Refuse past-canvas dims before allocating the pixel
    // buffer or casting usize dims to u32 (proof20).
    if width == 0
        || height == 0
        || width > crate::canvas::MAX_CANVAS_DIM as usize
        || height > crate::canvas::MAX_CANVAS_DIM as usize
        || field.len() != width.checked_mul(height)?
    {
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
    fn next_f32(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }
}

// ---------------------------------------------------------------------
// Canny edge detection + structure tensor
// ---------------------------------------------------------------------

/// Gradient field of a canvas: per-pixel `gx`, `gy` (luma per
/// pixel) from separable Gaussian derivatives.
#[derive(Clone, Debug, PartialEq)]
pub struct GradientField {
    pub width: usize,
    pub height: usize,
    pub gx: Vec<f32>,
    pub gy: Vec<f32>,
}

impl GradientField {
    /// Gradient magnitude at `(x, y)`, 0 outside.
    pub fn magnitude_at(&self, x: usize, y: usize) -> f32 {
        // Forged pub-field geometry must not panic.
        if x >= self.width || y >= self.height {
            return 0.0;
        }
        let Some(i) = y.checked_mul(self.width).and_then(|r| r.checked_add(x)) else {
            return 0.0;
        };
        match (self.gx.get(i), self.gy.get(i)) {
            (Some(&a), Some(&b)) if gradient_ok(a) && gradient_ok(b) => a.hypot(b),
            _ => 0.0,
        }
    }
    /// Gradient direction in radians, `(-π, π]`, 0 outside.
    pub fn direction_at(&self, x: usize, y: usize) -> f32 {
        if x >= self.width || y >= self.height {
            return 0.0;
        }
        let Some(i) = y.checked_mul(self.width).and_then(|r| r.checked_add(x)) else {
            return 0.0;
        };
        match (self.gx.get(i), self.gy.get(i)) {
            (Some(&a), Some(&b)) if gradient_ok(a) && gradient_ok(b) => b.atan2(a),
            _ => 0.0,
        }
    }
    pub fn magnitudes(&self) -> Vec<f32> {
        // A forged/truncated field has no whole-field
        // magnitudes; zipping to the shorter vector reported
        // a prefix as the field (proof18).
        match self.width.checked_mul(self.height) {
            Some(n) if n <= MAX_LEAP16_PIXELS && self.gx.len() == n && self.gy.len() == n => {}
            _ => return Vec::new(),
        }
        if self.gx.iter().chain(&self.gy).any(|&v| !gradient_ok(v)) {
            return Vec::new();
        }
        self.gx
            .iter()
            .zip(&self.gy)
            .map(|(a, b)| a.hypot(*b))
            .collect()
    }
}

/// 1-D Gaussian kernel (normalised) and its derivative kernel,
/// radius `ceil(3σ)` capped so work stays bounded.
fn gaussian_kernels(sigma: f32) -> (Vec<f32>, Vec<f32>) {
    debug_assert!(sigma_ok(sigma));
    let radius = ((3.0 * sigma).ceil() as i32).clamp(1, 48);
    let mut smooth = Vec::with_capacity((2 * radius + 1) as usize);
    let mut deriv = Vec::with_capacity((2 * radius + 1) as usize);
    let two_s2 = 2.0 * sigma * sigma;
    for i in -radius..=radius {
        let x = i as f32;
        let g = (-x * x / two_s2).exp();
        smooth.push(g);
        // d/dx of the Gaussian; sign chosen so convolution with
        // a rising edge yields a positive derivative.
        deriv.push(x / (sigma * sigma) * g);
    }
    let sum: f32 = smooth.iter().sum();
    if sum > 0.0 {
        for v in &mut smooth {
            *v /= sum;
        }
    }
    // Normalise the derivative so a unit ramp gives response 1
    // under correlation (kernel[i] applied at x + i).
    let moment: f32 = deriv
        .iter()
        .enumerate()
        .map(|(k, &d)| d * (k as f32 - radius as f32))
        .sum();
    if moment.abs() > 1e-12 {
        for v in &mut deriv {
            *v /= moment;
        }
    }
    (smooth, deriv)
}

fn convolve_axis(field: &[f32], w: usize, h: usize, kernel: &[f32], horizontal: bool) -> Vec<f32> {
    let radius = (kernel.len() / 2) as i32;
    let mut out = vec![0.0f32; field.len()];
    for y in 0..h {
        for x in 0..w {
            let mut acc = 0.0f32;
            for (k, &kv) in kernel.iter().enumerate() {
                let off = k as i32 - radius;
                let (sx, sy) = if horizontal {
                    ((x as i32 + off).clamp(0, w as i32 - 1), y as i32)
                } else {
                    (x as i32, (y as i32 + off).clamp(0, h as i32 - 1))
                };
                acc += kv * field[sy as usize * w + sx as usize];
            }
            out[y * w + x] = acc;
        }
    }
    out
}

/// Gaussian-derivative gradient of the canvas luma at `sigma`.
/// `None` for an inconsistent/oversized canvas.
pub fn gradient_field(canvas: &Canvas, sigma: f32) -> Option<GradientField> {
    if !canvas_ok(canvas) || !sigma_ok(sigma) {
        return None;
    }
    // Charge pixels x taps across the four separable
    // passes (proof18): a max-size canvas at sigma 16 was
    // ~6.5e9 tap operations under a pixel-only cap.
    let work = canvas.pixels.len().checked_mul(4 * kernel_taps(sigma));
    if work.map_or(true, |w| w > 268_435_456) {
        return None;
    }
    let (w, h) = dims(canvas);
    let field = luma_field(canvas);
    let (smooth, deriv) = gaussian_kernels(sigma);
    // gx = deriv_x (smooth_y field); gy = deriv_y (smooth_x field).
    let tmp = convolve_axis(&field, w, h, &smooth, false);
    let gx = convolve_axis(&tmp, w, h, &deriv, true);
    let tmp = convolve_axis(&field, w, h, &smooth, true);
    let gy = convolve_axis(&tmp, w, h, &deriv, false);
    Some(GradientField {
        width: w,
        height: h,
        gx,
        gy,
    })
}

/// Result of [`canny_detect`]: a thinned binary edge map plus the
/// magnitudes that produced it.
#[derive(Clone, Debug, PartialEq)]
pub struct CannyResult {
    pub width: usize,
    pub height: usize,
    /// `true` where a hysteresis-linked edge pixel sits.
    pub edges: Vec<bool>,
    /// Non-maximum-suppressed gradient magnitude per pixel.
    pub suppressed: Vec<f32>,
    pub edge_count: usize,
    /// Longest 8-connected edge chain (pixels), a cheap proxy
    /// for "is this a real contour or speckle".
    pub longest_chain: usize,
}

impl CannyResult {
    pub fn edge_fraction(&self) -> f32 {
        // Count the map itself: a forged edge_count past the
        // map length reported fractions above 1 (proof18).
        if self.edges.is_empty() || self.width.checked_mul(self.height) != Some(self.edges.len()) {
            0.0
        } else {
            self.edges.iter().filter(|&&e| e).count() as f32 / self.edges.len() as f32
        }
    }
    /// White-on-black rendering of the edge map.
    pub fn to_canvas(&self) -> Option<Canvas> {
        let field: Vec<f32> = self
            .edges
            .iter()
            .map(|&e| if e { 1.0 } else { 0.0 })
            .collect();
        field_canvas(self.width, self.height, &field)
    }
}

/// Non-maximum suppression: keep a pixel only if its magnitude
/// is >= both neighbours along the quantised gradient axis.
pub fn non_max_suppress(grad: &GradientField) -> Vec<f32> {
    let (w, h) = (grad.width, grad.height);
    let mag = grad.magnitudes();
    let mut out = vec![0.0f32; mag.len()];
    if w < 3 || h < 3 || mag.len() != w.saturating_mul(h) {
        return out;
    }
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let i = y * w + x;
            let m = mag[i];
            if m <= 0.0 {
                continue;
            }
            // Quantise direction to 4 axes (0°, 45°, 90°, 135°).
            let angle = grad.gy[i].atan2(grad.gx[i]).abs();
            let sector = ((angle / std::f32::consts::FRAC_PI_4).round() as i32).rem_euclid(4);
            let (dx, dy): (i32, i32) = match sector {
                0 => (1, 0),
                1 => {
                    if grad.gx[i] * grad.gy[i] >= 0.0 {
                        (1, 1)
                    } else {
                        (1, -1)
                    }
                }
                2 => (0, 1),
                _ => {
                    if grad.gx[i] * grad.gy[i] >= 0.0 {
                        (1, -1)
                    } else {
                        (1, 1)
                    }
                }
            };
            let a = mag[((y as i32 + dy) as usize) * w + (x as i32 + dx) as usize];
            let b = mag[((y as i32 - dy) as usize) * w + (x as i32 - dx) as usize];
            if m >= a && m >= b {
                out[i] = m;
            }
        }
    }
    out
}

/// Double-threshold hysteresis: strong pixels (`>= high`) seed
/// chains that may continue through weak pixels (`>= low`).
/// Thresholds are sanitised so `0 <= low <= high`.
pub fn hysteresis(
    suppressed: &[f32],
    width: usize,
    height: usize,
    low: f32,
    high: f32,
) -> Vec<bool> {
    let n = width.saturating_mul(height);
    // Refuse whole (empty) on mismatched geometry, invalid
    // thresholds or forged magnitudes instead of reporting
    // an all-clear map or clamping the thresholds into a
    // different test (proof18).
    if width == 0
        || height == 0
        || suppressed.len() != n
        || n > MAX_LEAP16_PIXELS
        || !(0.0..=4.0).contains(&high)
        || !(0.0..=high).contains(&low)
        || suppressed
            .iter()
            .any(|&m| !m.is_finite() || !(0.0..=4.0).contains(&m))
    {
        return Vec::new();
    }
    let mut edges = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    for (i, &m) in suppressed.iter().enumerate() {
        if m >= high && m > 0.0 {
            edges[i] = true;
            stack.push(i);
        }
    }
    while let Some(i) = stack.pop() {
        let (x, y) = ((i % width) as i32, (i / width) as i32);
        for dy in -1..=1i32 {
            for dx in -1..=1i32 {
                if dx == 0 && dy == 0 {
                    continue;
                }
                let (nx, ny) = (x + dx, y + dy);
                if nx < 0 || ny < 0 || nx >= width as i32 || ny >= height as i32 {
                    continue;
                }
                let j = ny as usize * width + nx as usize;
                if !edges[j] && suppressed[j] >= low && suppressed[j] > 0.0 {
                    edges[j] = true;
                    stack.push(j);
                }
            }
        }
    }
    edges
}

fn longest_chain(edges: &[bool], width: usize, height: usize) -> usize {
    let mut seen = vec![false; edges.len()];
    let mut best = 0usize;
    for start in 0..edges.len() {
        if !edges[start] || seen[start] {
            continue;
        }
        let mut count = 0usize;
        let mut stack = vec![start];
        seen[start] = true;
        while let Some(i) = stack.pop() {
            count += 1;
            let (x, y) = ((i % width) as i32, (i / width) as i32);
            for dy in -1..=1i32 {
                for dx in -1..=1i32 {
                    let (nx, ny) = (x + dx, y + dy);
                    if nx < 0 || ny < 0 || nx >= width as i32 || ny >= height as i32 {
                        continue;
                    }
                    let j = ny as usize * width + nx as usize;
                    if edges[j] && !seen[j] {
                        seen[j] = true;
                        stack.push(j);
                    }
                }
            }
        }
        best = best.max(count);
    }
    best
}

/// Full Canny pipeline. `low`/`high` are gradient-magnitude
/// thresholds in luma-per-pixel units (a hard black/white step
/// at σ=1 peaks near 0.4). Out-of-range sigma/thresholds are
/// refused, not defaulted (proof18).
pub fn canny_detect(canvas: &Canvas, sigma: f32, low: f32, high: f32) -> Option<CannyResult> {
    if !(0.0..=4.0).contains(&high) || !(0.0..=high).contains(&low) {
        return None;
    }
    let grad = gradient_field(canvas, sigma)?;
    let (w, h) = (grad.width, grad.height);
    let suppressed = non_max_suppress(&grad);
    let edges = hysteresis(&suppressed, w, h, low, high);
    if edges.len() != suppressed.len() {
        return None;
    }
    let edge_count = edges.iter().filter(|&&e| e).count();
    let chain = longest_chain(&edges, w, h);
    Some(CannyResult {
        width: w,
        height: h,
        edges,
        suppressed,
        edge_count,
        longest_chain: chain,
    })
}

/// Summary of a Canny run for agent/GUI reporting.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CannyReport {
    pub edge_count: usize,
    pub edge_fraction: f32,
    pub longest_chain: usize,
    pub mean_edge_magnitude: f32,
    pub max_magnitude: f32,
}

pub fn canny_report(canvas: &Canvas, sigma: f32, low: f32, high: f32) -> Option<CannyReport> {
    let result = canny_detect(canvas, sigma, low, high)?;
    let mut sum = 0.0f64;
    let mut max = 0.0f32;
    for (i, &m) in result.suppressed.iter().enumerate() {
        max = max.max(m);
        if result.edges[i] {
            sum += m as f64;
        }
    }
    Some(CannyReport {
        edge_count: result.edge_count,
        edge_fraction: result.edge_fraction(),
        longest_chain: result.longest_chain,
        mean_edge_magnitude: if result.edge_count > 0 {
            (sum / result.edge_count as f64) as f32
        } else {
            0.0
        },
        max_magnitude: max,
    })
}

/// Structure-tensor field: smoothed `[[Jxx, Jxy], [Jxy, Jyy]]`
/// per pixel, from gradients at `sigma` integrated at `rho`.
#[derive(Clone, Debug, PartialEq)]
pub struct StructureTensor {
    pub width: usize,
    pub height: usize,
    pub jxx: Vec<f32>,
    pub jxy: Vec<f32>,
    pub jyy: Vec<f32>,
}

impl StructureTensor {
    /// Eigenvalues `(λ1 >= λ2)` at `(x, y)`.
    pub fn eigenvalues_at(&self, x: usize, y: usize) -> (f32, f32) {
        if x >= self.width || y >= self.height {
            return (0.0, 0.0);
        }
        let Some(i) = y.checked_mul(self.width).and_then(|r| r.checked_add(x)) else {
            return (0.0, 0.0);
        };
        match (self.jxx.get(i), self.jxy.get(i), self.jyy.get(i)) {
            (Some(&a), Some(&b), Some(&c)) => eigen(a, b, c),
            _ => (0.0, 0.0),
        }
    }
    /// Coherence `(λ1-λ2)/(λ1+λ2)` in `0..=1`: 1 = perfectly
    /// oriented structure, 0 = flat or isotropic.
    pub fn coherence_at(&self, x: usize, y: usize) -> f32 {
        let (l1, l2) = self.eigenvalues_at(x, y);
        let denom = l1 + l2;
        if denom <= 1e-12 {
            0.0
        } else {
            ((l1 - l2) / denom).clamp(0.0, 1.0)
        }
    }
    /// Dominant gradient orientation in radians, `(-π/2, π/2]`
    /// (orientation is sign-ambiguous, hence the half range).
    pub fn orientation_at(&self, x: usize, y: usize) -> f32 {
        if x >= self.width || y >= self.height {
            return 0.0;
        }
        let Some(i) = y.checked_mul(self.width).and_then(|r| r.checked_add(x)) else {
            return 0.0;
        };
        match (self.jxx.get(i), self.jxy.get(i), self.jyy.get(i)) {
            (Some(&a), Some(&b), Some(&c)) if tensor_ok(a, b, c) => 0.5 * (2.0 * b).atan2(a - c),
            _ => 0.0,
        }
    }
    /// Shi–Tomasi cornerness: the smaller eigenvalue. Large
    /// only where gradients point in two directions (a corner).
    pub fn cornerness_at(&self, x: usize, y: usize) -> f32 {
        self.eigenvalues_at(x, y).1
    }
    pub fn coherence_field(&self) -> Vec<f32> {
        let n = self
            .width
            .checked_mul(self.height)
            .unwrap_or(0)
            .min(self.jxx.len())
            .min(self.jxy.len())
            .min(self.jyy.len());
        (0..n)
            .map(|i| {
                let (l1, l2) = eigen(self.jxx[i], self.jxy[i], self.jyy[i]);
                let d = l1 + l2;
                if d <= 1e-12 {
                    0.0
                } else {
                    ((l1 - l2) / d).clamp(0.0, 1.0)
                }
            })
            .collect()
    }
}

/// A structure tensor is positive semidefinite by
/// construction (smoothed outer products): finite,
/// non-negative diagonal, det >= 0. Forged entries that
/// violate this read as flat (0, 0) instead of having
/// their negative eigenvalue clamped into fabricated
/// coherence (proof round 15). Computed in f64 so
/// extreme finite entries stay finite.
fn tensor_ok(jxx: f32, jxy: f32, jyy: f32) -> bool {
    jxx.is_finite()
        && jxy.is_finite()
        && jyy.is_finite()
        && jxx >= 0.0
        && jyy >= 0.0
        && (jxx as f64) * (jyy as f64) >= (jxy as f64) * (jxy as f64)
}

fn eigen(jxx: f32, jxy: f32, jyy: f32) -> (f32, f32) {
    if !tensor_ok(jxx, jxy, jyy) {
        return (0.0, 0.0);
    }
    let (jxx, jxy, jyy) = (jxx as f64, jxy as f64, jyy as f64);
    let trace = jxx + jyy;
    let diff = jxx - jyy;
    let disc = (diff * diff + 4.0 * jxy * jxy).sqrt();
    (
        (((trace + disc) * 0.5).max(0.0)) as f32,
        (((trace - disc) * 0.5).max(0.0)) as f32,
    )
}

pub fn structure_tensor(canvas: &Canvas, sigma: f32, rho: f32) -> Option<StructureTensor> {
    // Charge pixels x kernel taps across the gradient and
    // tensor-smoothing convolutions (~10 separable passes):
    // 640x640 at sigma=rho=16 was ~400M tap operations
    // under a pixel-only cap (proof round 13).
    if !canvas_ok(canvas) || !sigma_ok(sigma) || !sigma_ok(rho) {
        return None;
    }
    let work = canvas
        .pixels
        .len()
        .checked_mul(4 * kernel_taps(sigma) + 6 * kernel_taps(rho));
    if work.map_or(true, |w| w > 268_435_456) {
        return None;
    }
    let grad = gradient_field(canvas, sigma)?;
    let (w, h) = (grad.width, grad.height);
    let (smooth, _) = gaussian_kernels(rho);
    let blur = |field: Vec<f32>| {
        let tmp = convolve_axis(&field, w, h, &smooth, true);
        convolve_axis(&tmp, w, h, &smooth, false)
    };
    let jxx = blur(grad.gx.iter().map(|v| v * v).collect());
    let jxy = blur(grad.gx.iter().zip(&grad.gy).map(|(a, b)| a * b).collect());
    let jyy = blur(grad.gy.iter().map(|v| v * v).collect());
    Some(StructureTensor {
        width: w,
        height: h,
        jxx,
        jxy,
        jyy,
    })
}

/// Tensor summary: how oriented vs isotropic the canvas is,
/// and where the strongest corner sits.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TensorReport {
    pub mean_coherence: f32,
    pub oriented_fraction: f32,
    pub max_cornerness: f32,
    pub strongest_corner: Option<(usize, usize)>,
    pub mean_energy: f32,
}

pub fn tensor_report(canvas: &Canvas, sigma: f32, rho: f32) -> Option<TensorReport> {
    let tensor = structure_tensor(canvas, sigma, rho)?;
    let n = tensor.width * tensor.height;
    if n == 0 {
        return None;
    }
    let mut coh_sum = 0.0f64;
    let mut oriented = 0usize;
    let mut energy_sum = 0.0f64;
    let mut max_corner = 0.0f32;
    let mut strongest = None;
    for y in 0..tensor.height {
        for x in 0..tensor.width {
            let coh = tensor.coherence_at(x, y);
            coh_sum += coh as f64;
            if coh > 0.8 {
                oriented += 1;
            }
            let (l1, l2) = tensor.eigenvalues_at(x, y);
            energy_sum += (l1 + l2) as f64;
            if l2 > max_corner {
                max_corner = l2;
                strongest = Some((x, y));
            }
        }
    }
    Some(TensorReport {
        mean_coherence: (coh_sum / n as f64) as f32,
        oriented_fraction: oriented as f32 / n as f32,
        max_cornerness: max_corner,
        strongest_corner: strongest,
        mean_energy: (energy_sum / n as f64) as f32,
    })
}

// ---------------------------------------------------------------------
// Exact Euclidean distance transform + nearest-seed labelling
// ---------------------------------------------------------------------

/// Which side of a threshold the distance is measured from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DistanceSide {
    /// Distance from each foreground pixel to the nearest
    /// background pixel (0 on background).
    ForegroundToBackground,
    /// Distance from each background pixel to the nearest
    /// foreground pixel (0 on foreground).
    BackgroundToForeground,
}

/// A distance field over a canvas-sized grid.
#[derive(Clone, Debug, PartialEq)]
pub struct DistanceField {
    pub width: usize,
    pub height: usize,
    /// Euclidean distance in pixels; `f32::INFINITY` only when
    /// the measured-to set is empty.
    pub distances: Vec<f32>,
}

impl DistanceField {
    /// Shape matches the distances and no entry is NaN
    /// (signed fields may be negative, empty-target fields
    /// may be +inf; NaN is never produced).
    fn honest(&self) -> bool {
        // Producer distances are bounded by the grid
        // diagonal (signed fields included) and only
        // `+inf` marks an empty target set; a forged
        // 1e30 / -inf entry is not a distance field
        // (proof20).
        let diagonal = ((self.width as f64).powi(2) + (self.height as f64).powi(2)).sqrt() as f32;
        self.width > 0
            && self.height > 0
            && self.width.checked_mul(self.height) == Some(self.distances.len())
            && self.distances.iter().all(|d| {
                !d.is_nan() && *d != f32::NEG_INFINITY && d.abs() <= diagonal.max(1.0)
                    || *d == f32::INFINITY
            })
    }
    pub fn at(&self, x: usize, y: usize) -> f32 {
        if x >= self.width || y >= self.height {
            return f32::INFINITY;
        }
        y.checked_mul(self.width)
            .and_then(|r| r.checked_add(x))
            .and_then(|i| self.distances.get(i).copied())
            .filter(|d| !d.is_nan())
            .unwrap_or(f32::INFINITY)
    }
    pub fn max_finite(&self) -> f32 {
        if !self.honest() {
            return 0.0;
        }
        // Signed fields can be all-negative: the maximum
        // is then negative, not a fabricated 0. No finite
        // entries at all reads 0.
        let max = self
            .distances
            .iter()
            .copied()
            .filter(|d| d.is_finite())
            .fold(f32::NEG_INFINITY, f32::max);
        if max.is_finite() {
            max
        } else {
            0.0
        }
    }
    pub fn mean_finite(&self) -> f32 {
        if !self.honest() {
            return 0.0;
        }
        let (mut sum, mut count) = (0.0f64, 0usize);
        for &d in &self.distances {
            if d.is_finite() {
                sum += d as f64;
                count += 1;
            }
        }
        if count == 0 {
            0.0
        } else {
            (sum / count as f64) as f32
        }
    }
    /// Greyscale rendering, distances normalised by `scale`
    /// (non-finite distances render white).
    pub fn to_canvas(&self, scale: f32) -> Option<Canvas> {
        if !self.honest() || !(0.001..=1.0e6).contains(&scale) {
            return None;
        }
        let field: Vec<f32> = self
            .distances
            .iter()
            .map(|&d| if d.is_finite() { d / scale } else { 1.0 })
            .collect();
        field_canvas(self.width, self.height, &field)
    }
}

const EDT_INF: f64 = 1.0e18;

/// Felzenszwalb–Huttenlocher 1-D squared distance transform:
/// `out[q] = min_p (q-p)² + f[p]`, exact, O(n).
fn edt_1d(f: &[f64], out: &mut [f64], v: &mut [usize], z: &mut [f64]) {
    let n = f.len();
    if n == 0 {
        return;
    }
    let mut k = 0usize;
    v[0] = 0;
    z[0] = f64::NEG_INFINITY;
    z[1] = f64::INFINITY;
    for q in 1..n {
        // Intersection of parabola q with parabola v[k].
        let mut s = ((f[q] + (q * q) as f64) - (f[v[k]] + (v[k] * v[k]) as f64))
            / (2.0 * q as f64 - 2.0 * v[k] as f64);
        while s <= z[k] {
            k -= 1;
            s = ((f[q] + (q * q) as f64) - (f[v[k]] + (v[k] * v[k]) as f64))
                / (2.0 * q as f64 - 2.0 * v[k] as f64);
        }
        k += 1;
        v[k] = q;
        z[k] = s;
        z[k + 1] = f64::INFINITY;
    }
    k = 0;
    for q in 0..n {
        while z[k + 1] < q as f64 {
            k += 1;
        }
        let d = q as f64 - v[k] as f64;
        out[q] = d * d + f[v[k]];
    }
}

/// Exact EDT of a binary mask (`true` = foreground). Distances
/// are to the nearest pixel of the opposite class per `side`;
/// pixels of the target class itself get 0. If the target class
/// is empty every distance is infinite.
pub fn exact_distance_transform(
    mask: &[bool],
    width: usize,
    height: usize,
    side: DistanceSide,
) -> Option<DistanceField> {
    let n = width.checked_mul(height)?;
    if width == 0 || height == 0 || mask.len() != n || n > MAX_LEAP16_PIXELS {
        return None;
    }
    // Seeds (distance 0) are the class we measure *to*.
    let seed_is_foreground = matches!(side, DistanceSide::BackgroundToForeground);
    if !mask.iter().any(|&m| m == seed_is_foreground) {
        return Some(DistanceField {
            width,
            height,
            distances: vec![f32::INFINITY; n],
        });
    }
    // Column pass then row pass on squared distances.
    let mut grid: Vec<f64> = mask
        .iter()
        .map(|&m| {
            if m == seed_is_foreground {
                0.0
            } else {
                EDT_INF
            }
        })
        .collect();
    let max_dim = width.max(height);
    let mut f = vec![0.0f64; max_dim];
    let mut out = vec![0.0f64; max_dim];
    let mut v = vec![0usize; max_dim + 1];
    let mut z = vec![0.0f64; max_dim + 2];
    for x in 0..width {
        for y in 0..height {
            f[y] = grid[y * width + x];
        }
        edt_1d(&f[..height], &mut out[..height], &mut v, &mut z);
        for y in 0..height {
            grid[y * width + x] = out[y];
        }
    }
    for y in 0..height {
        let row = y * width;
        f[..width].copy_from_slice(&grid[row..row + width]);
        edt_1d(&f[..width], &mut out[..width], &mut v, &mut z);
        grid[row..row + width].copy_from_slice(&out[..width]);
    }
    let distances = grid
        .iter()
        .map(|&d2| {
            if d2 >= EDT_INF / 2.0 {
                f32::INFINITY
            } else {
                d2.max(0.0).sqrt() as f32
            }
        })
        .collect();
    Some(DistanceField {
        width,
        height,
        distances,
    })
}

/// Threshold a canvas into a foreground mask (luma >= level).
pub fn threshold_mask(canvas: &Canvas, level: f32) -> Option<Vec<bool>> {
    if !canvas_ok(canvas) || !(0.0..=1.0).contains(&level) {
        return None;
    }
    Some(canvas.pixels.iter().map(|&px| luma(px) >= level).collect())
}

/// EDT of the canvas thresholded at `level`.
pub fn canvas_distance(canvas: &Canvas, level: f32, side: DistanceSide) -> Option<DistanceField> {
    let mask = threshold_mask(canvas, level)?;
    let (w, h) = dims(canvas);
    exact_distance_transform(&mask, w, h, side)
}

/// Signed distance field: positive inside foreground (distance
/// to background), negative outside (minus distance to
/// foreground). The field `contour::marching_squares` wants for
/// smooth iso-lines at any offset.
pub fn signed_distance(mask: &[bool], width: usize, height: usize) -> Option<DistanceField> {
    let inside =
        exact_distance_transform(mask, width, height, DistanceSide::ForegroundToBackground)?;
    let outside =
        exact_distance_transform(mask, width, height, DistanceSide::BackgroundToForeground)?;
    let distances = mask
        .iter()
        .enumerate()
        .map(|(i, &fg)| {
            if fg {
                inside.distances[i]
            } else {
                -outside.distances[i]
            }
        })
        .collect();
    Some(DistanceField {
        width,
        height,
        distances,
    })
}

/// Two-pass chamfer distance approximation (weights 1 and √2).
/// Cheaper than the exact EDT and within ~8% of it; kept so
/// callers can trade accuracy for speed and so tests can bound
/// the approximation against the exact field.
pub fn chamfer_distance(
    mask: &[bool],
    width: usize,
    height: usize,
    side: DistanceSide,
) -> Option<DistanceField> {
    let n = width.checked_mul(height)?;
    if width == 0 || height == 0 || mask.len() != n || n > MAX_LEAP16_PIXELS {
        return None;
    }
    let seed_is_foreground = matches!(side, DistanceSide::BackgroundToForeground);
    const INF: f32 = 1.0e9;
    let diag = std::f32::consts::SQRT_2;
    let mut d: Vec<f32> = mask
        .iter()
        .map(|&m| if m == seed_is_foreground { 0.0 } else { INF })
        .collect();
    // Forward pass: neighbours already visited (W, NW, N, NE).
    for y in 0..height {
        for x in 0..width {
            let i = y * width + x;
            let mut best = d[i];
            if x > 0 {
                best = best.min(d[i - 1] + 1.0);
            }
            if y > 0 {
                best = best.min(d[i - width] + 1.0);
                if x > 0 {
                    best = best.min(d[i - width - 1] + diag);
                }
                if x + 1 < width {
                    best = best.min(d[i - width + 1] + diag);
                }
            }
            d[i] = best;
        }
    }
    // Backward pass: E, SE, S, SW.
    for y in (0..height).rev() {
        for x in (0..width).rev() {
            let i = y * width + x;
            let mut best = d[i];
            if x + 1 < width {
                best = best.min(d[i + 1] + 1.0);
            }
            if y + 1 < height {
                best = best.min(d[i + width] + 1.0);
                if x + 1 < width {
                    best = best.min(d[i + width + 1] + diag);
                }
                if x > 0 {
                    best = best.min(d[i + width - 1] + diag);
                }
            }
            d[i] = best;
        }
    }
    for v in &mut d {
        if *v >= INF / 2.0 {
            *v = f32::INFINITY;
        }
    }
    Some(DistanceField {
        width,
        height,
        distances: d,
    })
}

/// Nearest-seed labelling (discrete Voronoi diagram) by jump
/// flooding: O(log max(w,h)) passes, exact for all but a
/// vanishing fraction of pathological ties, and deterministic —
/// equal distances keep the lower seed index. Seeds outside the
/// grid are clamped in; duplicate seed pixels keep the first.
/// Returns one seed index per pixel, or `None` for no seeds /
/// hostile geometry.
pub fn nearest_seed_labels(seeds: &[(f32, f32)], width: usize, height: usize) -> Option<Vec<u32>> {
    let n = width.checked_mul(height)?;
    if width == 0
        || height == 0
        || n > MAX_LEAP16_PIXELS
        || seeds.is_empty()
        || seeds.len() > MAX_SEEDS
    {
        return None;
    }
    let mut pts: Vec<(f32, f32)> = Vec::with_capacity(seeds.len());
    for &(x, y) in seeds {
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        pts.push((
            x.clamp(0.0, (width - 1) as f32),
            y.clamp(0.0, (height - 1) as f32),
        ));
    }
    const NONE: u32 = u32::MAX;
    let mut labels = vec![NONE; n];
    for (idx, &(x, y)) in pts.iter().enumerate() {
        let i = y.round() as usize * width + x.round() as usize;
        if labels[i] == NONE {
            labels[i] = idx as u32;
        }
    }
    let dist2 = |label: u32, x: usize, y: usize| -> f32 {
        let (sx, sy) = pts[label as usize];
        let (dx, dy) = (x as f32 - sx, y as f32 - sy);
        dx * dx + dy * dy
    };
    let mut step = (width.max(height) as u32).next_power_of_two() as i32 / 2;
    while step >= 1 {
        let prev = labels.clone();
        for y in 0..height {
            for x in 0..width {
                let i = y * width + x;
                let mut best = prev[i];
                let mut best_d = if best == NONE {
                    f32::INFINITY
                } else {
                    dist2(best, x, y)
                };
                for dy in [-step, 0, step] {
                    for dx in [-step, 0, step] {
                        if dx == 0 && dy == 0 {
                            continue;
                        }
                        let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                        if nx < 0 || ny < 0 || nx >= width as i32 || ny >= height as i32 {
                            continue;
                        }
                        let cand = prev[ny as usize * width + nx as usize];
                        if cand == NONE || cand == best {
                            continue;
                        }
                        let d = dist2(cand, x, y);
                        if d < best_d || (d == best_d && cand < best) {
                            best = cand;
                            best_d = d;
                        }
                    }
                }
                labels[i] = best;
            }
        }
        step /= 2;
    }
    if labels.iter().any(|&l| l == NONE) {
        return None;
    }
    Some(labels)
}

/// Per-seed pixel counts of a labelling (territory areas).
pub fn label_areas(labels: &[u32], seed_count: usize) -> Vec<usize> {
    let mut areas = vec![0usize; seed_count.min(MAX_SEEDS)];
    for &l in labels {
        if (l as usize) < areas.len() {
            areas[l as usize] += 1;
        }
    }
    areas
}

/// Medial-axis ridge of a foreground mask: foreground pixels
/// whose distance is a local maximum across the distance
/// gradient (no 8-neighbour is strictly farther from the
/// background by more than a hair, and at least one neighbour
/// is closer), thinned to ridge pixels with their radius.
/// Returns `(x, y, radius)` triples, capped.
pub fn medial_axis(mask: &[bool], width: usize, height: usize) -> Option<Vec<(usize, usize, f32)>> {
    let field =
        exact_distance_transform(mask, width, height, DistanceSide::ForegroundToBackground)?;
    let mut out = Vec::new();
    for y in 0..height {
        for x in 0..width {
            let i = y * width + x;
            if !mask[i] {
                continue;
            }
            let d = field.distances[i];
            if !d.is_finite() || d <= 0.0 {
                continue;
            }
            let mut is_ridge = true;
            let mut has_closer = false;
            for dy in -1..=1i32 {
                for dx in -1..=1i32 {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                    if nx < 0 || ny < 0 || nx >= width as i32 || ny >= height as i32 {
                        continue;
                    }
                    let nd = field.distances[ny as usize * width + nx as usize];
                    if nd > d + 0.5 {
                        is_ridge = false;
                    }
                    if nd < d - 0.5 {
                        has_closer = true;
                    }
                }
            }
            if is_ridge && has_closer {
                out.push((x, y, d));
                if out.len() >= MAX_LEAP16_PIXELS / 4 {
                    return Some(out);
                }
            }
        }
    }
    Some(out)
}

/// Distance-driven outline: paint `color` on background pixels
/// within `width_px` of the thresholded foreground, fading with
/// distance (a glow when wide, a keyline when narrow).
pub fn distance_outline(canvas: &Canvas, level: f32, width_px: f32, color: u32) -> Option<Canvas> {
    if !canvas_ok(canvas) || !(0.5..=512.0).contains(&width_px) {
        return None;
    }
    let field = canvas_distance(canvas, level, DistanceSide::BackgroundToForeground)?;
    let (cr, cg, cb) = {
        let [r, g, b] = rgb(color);
        (r, g, b)
    };
    let ca = ((color >> 24) & 0xff) as f32 / 255.0;
    let mut out = canvas.clone();
    for (i, px) in out.pixels.iter_mut().enumerate() {
        let d = field.distances[i];
        if d.is_finite() && d > 0.0 && d <= width_px {
            // Composite the outline colour over the pixel
            // premultiplied, preserving the pixel's alpha:
            // forcing opaque turned transparent pixels
            // into opaque black even at t = 0.
            let t = (1.0 - d / (width_px + 1.0)) * ca;
            let a = ((*px >> 24) & 0xff) as f32 / 255.0;
            let [r, g, b] = rgb(*px);
            let out_a = t + a * (1.0 - t);
            if out_a <= 0.0 {
                *px = 0;
            } else {
                let mix = |dst: f32, src: f32| (src * t + dst * a * (1.0 - t)) / out_a;
                *px = argb(
                    (out_a * 255.0).round() as u32,
                    mix(r, cr),
                    mix(g, cg),
                    mix(b, cb),
                );
            }
        }
    }
    Some(out)
}

/// Distance-field summary for agent/GUI reporting.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DistanceReport {
    pub foreground_fraction: f32,
    pub max_inside_distance: f32,
    pub mean_inside_distance: f32,
    /// Location of the deepest foreground pixel (pole of
    /// inaccessibility), if any foreground exists.
    pub deepest: Option<(usize, usize)>,
    pub medial_points: usize,
}

pub fn distance_report(canvas: &Canvas, level: f32) -> Option<DistanceReport> {
    let mask = threshold_mask(canvas, level)?;
    let (w, h) = dims(canvas);
    let field = exact_distance_transform(&mask, w, h, DistanceSide::ForegroundToBackground)?;
    let fg = mask.iter().filter(|&&m| m).count();
    // Inside distances are defined over foreground pixels
    // only: averaging in background zeros diluted the
    // mean, and an all-foreground canvas (no background
    // to measure to) reported max/mean 0 at fraction 1
    // instead of refusing (proof round 15).
    if fg > 0 && fg == mask.len() {
        return None;
    }
    let mut deepest = None;
    let mut best = 0.0f32;
    let mut sum = 0.0f64;
    for y in 0..h {
        for x in 0..w {
            let d = field.distances[y * w + x];
            if mask[y * w + x] && d.is_finite() {
                sum += d as f64;
                if d > best {
                    best = d;
                    deepest = Some((x, y));
                }
            }
        }
    }
    let medial = medial_axis(&mask, w, h).map(|v| v.len()).unwrap_or(0);
    Some(DistanceReport {
        foreground_fraction: fg as f32 / mask.len().max(1) as f32,
        max_inside_distance: best,
        mean_inside_distance: if fg > 0 {
            (sum / fg as f64) as f32
        } else {
            0.0
        },
        deepest,
        medial_points: medial,
    })
}

// ---------------------------------------------------------------------
// Mean-shift segmentation (Comaniciu & Meer)
// ---------------------------------------------------------------------

/// Kernel profile for mean-shift weighting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeanShiftKernel {
    /// Flat (uniform) kernel: every point in the window counts
    /// equally — the original Comaniciu–Meer choice.
    Flat,
    /// Epanechnikov kernel `1 - u²`: centre-weighted, faster
    /// convergence on smooth colour ramps.
    Epanechnikov,
}

/// Mean-shift parameters. Spatial bandwidth in pixels, range
/// bandwidth in RGB units (`0..=1` per channel, Euclidean).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MeanShiftSpec {
    pub spatial: f32,
    pub range: f32,
    pub kernel: MeanShiftKernel,
    pub max_iterations: u32,
    /// Modes closer than this (spatial px and range units, both)
    /// merge into one region.
    pub merge_spatial: f32,
    pub merge_range: f32,
}

impl Default for MeanShiftSpec {
    fn default() -> Self {
        MeanShiftSpec {
            spatial: 8.0,
            range: 0.25,
            kernel: MeanShiftKernel::Flat,
            max_iterations: 30,
            merge_spatial: 8.0,
            merge_range: 0.25,
        }
    }
}

impl MeanShiftSpec {
    fn valid(self) -> bool {
        (1.0..=MAX_MEAN_SHIFT_SPATIAL).contains(&self.spatial)
            && (0.01..=2.0).contains(&self.range)
            && (1..=MAX_MEAN_SHIFT_ITERATIONS).contains(&self.max_iterations)
            && (0.0..=MAX_MEAN_SHIFT_SPATIAL).contains(&self.merge_spatial)
            && (0.0..=2.0).contains(&self.merge_range)
    }
}

/// One converged mean-shift mode = one region.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MeanShiftRegion {
    pub centre: (f32, f32),
    pub mean_color: [f32; 3],
    pub pixels: usize,
}

/// Mean-shift result: a label per pixel plus region summaries.
#[derive(Clone, Debug, PartialEq)]
pub struct MeanShiftResult {
    pub width: usize,
    pub height: usize,
    pub labels: Vec<u32>,
    pub regions: Vec<MeanShiftRegion>,
    /// Mean trajectory length (iterations to converge).
    pub mean_iterations: f32,
}

impl MeanShiftResult {
    /// Posterised render: every pixel replaced by its region's
    /// mean colour.
    pub fn to_canvas(&self) -> Option<Canvas> {
        // Forged results refuse whole: labels must name a
        // region, region pixel counts must match the
        // labels, colours/centres/iterations must be in
        // producer range. Rendering unknown labels black
        // reported a posterisation that never happened.
        if self.width == 0
            || self.height == 0
            || self.labels.len() != self.width.checked_mul(self.height)?
            || self.labels.is_empty()
            || self.regions.is_empty()
            || !(0.0..=MAX_MEAN_SHIFT_ITERATIONS as f32).contains(&self.mean_iterations)
        {
            return None;
        }
        let mut counts = vec![0usize; self.regions.len()];
        for &l in &self.labels {
            *counts.get_mut(l as usize)? += 1;
        }
        for (region, &count) in self.regions.iter().zip(&counts) {
            if region.pixels != count
                || count == 0
                || !region.centre.0.is_finite()
                || !region.centre.1.is_finite()
                || region.centre.0 < 0.0
                || region.centre.1 < 0.0
                || region.centre.0 > (self.width - 1) as f32
                || region.centre.1 > (self.height - 1) as f32
                || region.mean_color.iter().any(|c| !(0.0..=1.0).contains(c))
            {
                return None;
            }
        }
        let pixels: Vec<u32> = self
            .labels
            .iter()
            .map(|&l| {
                let c = self.regions[l as usize].mean_color;
                argb(0xff, c[0], c[1], c[2])
            })
            .collect();
        Canvas::from_pixels(
            u32::try_from(self.width).ok()?,
            u32::try_from(self.height).ok()?,
            pixels,
        )
    }
}

/// Mean-shift segmentation. Each pixel climbs to a mode in
/// joint (x, y, r, g, b) space; nearby modes merge. Work is
/// capped: canvases over 512×512 pixels are refused (the
/// per-pixel window search is quadratic in bandwidth), as are
/// bandwidths whose window would make the total work explode.
pub fn mean_shift_segment(canvas: &Canvas, spec: MeanShiftSpec) -> Option<MeanShiftResult> {
    if !canvas_ok(canvas) || canvas.pixels.len() > 512 * 512 || !spec.valid() {
        return None;
    }
    let (w, h) = dims(canvas);
    let colors: Vec<[f32; 3]> = canvas.pixels.iter().map(|&px| rgb(px)).collect();
    let radius = spec.spatial.ceil() as i32;
    // Work guard: pixels × window area × iterations.
    let window = (2 * radius as u64 + 1).pow(2);
    let work = (w as u64)
        .checked_mul(h as u64)?
        .checked_mul(window)?
        .checked_mul(spec.max_iterations as u64)?;
    if work > 4_000_000_000 {
        return None;
    }
    let range2 = spec.range * spec.range;
    let spatial2 = spec.spatial * spec.spatial;
    // Converged mode per pixel: (x, y, r, g, b).
    let mut modes: Vec<[f32; 5]> = Vec::with_capacity(w * h);
    let mut iter_sum = 0u64;
    for sy in 0..h {
        for sx in 0..w {
            let c = colors[sy * w + sx];
            let mut cur = [sx as f32, sy as f32, c[0], c[1], c[2]];
            let mut iters = 0u32;
            for _ in 0..spec.max_iterations {
                iters += 1;
                let cx = cur[0].round() as i32;
                let cy = cur[1].round() as i32;
                let (mut sw, mut acc) = (0.0f64, [0.0f64; 5]);
                for yy in (cy - radius)..=(cy + radius) {
                    if yy < 0 || yy >= h as i32 {
                        continue;
                    }
                    for xx in (cx - radius)..=(cx + radius) {
                        if xx < 0 || xx >= w as i32 {
                            continue;
                        }
                        let dx = xx as f32 - cur[0];
                        let dy = yy as f32 - cur[1];
                        let d_spatial2 = dx * dx + dy * dy;
                        if d_spatial2 > spatial2 {
                            continue;
                        }
                        let pc = colors[yy as usize * w + xx as usize];
                        let dr = pc[0] - cur[2];
                        let dg = pc[1] - cur[3];
                        let db = pc[2] - cur[4];
                        let d_range2 = dr * dr + dg * dg + db * db;
                        if d_range2 > range2 {
                            continue;
                        }
                        let weight = match spec.kernel {
                            MeanShiftKernel::Flat => 1.0f64,
                            MeanShiftKernel::Epanechnikov => {
                                let u = (d_spatial2 / spatial2 + d_range2 / range2) * 0.5;
                                (1.0 - u).max(0.0) as f64
                            }
                        };
                        if weight <= 0.0 {
                            continue;
                        }
                        sw += weight;
                        acc[0] += weight * xx as f64;
                        acc[1] += weight * yy as f64;
                        acc[2] += weight * pc[0] as f64;
                        acc[3] += weight * pc[1] as f64;
                        acc[4] += weight * pc[2] as f64;
                    }
                }
                if sw <= 0.0 {
                    break;
                }
                let next = [
                    (acc[0] / sw) as f32,
                    (acc[1] / sw) as f32,
                    (acc[2] / sw) as f32,
                    (acc[3] / sw) as f32,
                    (acc[4] / sw) as f32,
                ];
                let shift = (next[0] - cur[0]).abs()
                    + (next[1] - cur[1]).abs()
                    + (next[2] - cur[2]).abs()
                    + (next[3] - cur[3]).abs()
                    + (next[4] - cur[4]).abs();
                cur = next;
                if shift < 0.01 {
                    break;
                }
            }
            iter_sum += iters as u64;
            modes.push(cur);
        }
    }
    // Merge modes: greedy union against region representatives.
    // The merge scan is pixels x reps and reps can reach
    // the pixel count (checkerboard, zero merge radii):
    // charge it against the same work budget and refuse
    // rather than running ~1e10 hypot/sqrt pairs.
    let mut labels = vec![0u32; w * h];
    let mut reps: Vec<[f32; 5]> = Vec::new();
    let mut merge_work: u64 = 0;
    for (i, mode) in modes.iter().enumerate() {
        merge_work = merge_work.saturating_add(reps.len() as u64);
        if merge_work > 536_870_912 {
            return None;
        }
        let mut assigned = None;
        for (r, rep) in reps.iter().enumerate() {
            let ds = (mode[0] - rep[0]).hypot(mode[1] - rep[1]);
            let dr = ((mode[2] - rep[2]).powi(2)
                + (mode[3] - rep[3]).powi(2)
                + (mode[4] - rep[4]).powi(2))
            .sqrt();
            if ds <= spec.merge_spatial && dr <= spec.merge_range {
                assigned = Some(r);
                break;
            }
        }
        let idx = match assigned {
            Some(r) => r,
            None => {
                reps.push(*mode);
                reps.len() - 1
            }
        };
        labels[i] = idx as u32;
    }
    // Adjacency merge: neighbouring regions whose mean colours
    // are within merge_range are one region (the standard
    // Comaniciu-Meer post-step; without it a flat area splits
    // into a grid of spatial modes).
    {
        let mut mean_colors = vec![[0.0f64; 3]; reps.len()];
        let mut counts = vec![0usize; reps.len()];
        for (i, &label) in labels.iter().enumerate() {
            let m = &mut mean_colors[label as usize];
            m[0] += colors[i][0] as f64;
            m[1] += colors[i][1] as f64;
            m[2] += colors[i][2] as f64;
            counts[label as usize] += 1;
        }
        for (m, &c) in mean_colors.iter_mut().zip(&counts) {
            if c > 0 {
                m[0] /= c as f64;
                m[1] /= c as f64;
                m[2] /= c as f64;
            }
        }
        let mut parent: Vec<usize> = (0..reps.len()).collect();
        fn find(parent: &mut [usize], mut a: usize) -> usize {
            while parent[a] != a {
                parent[a] = parent[parent[a]];
                a = parent[a];
            }
            a
        }
        let mut try_union = |parent: &mut Vec<usize>, a: usize, b: usize| {
            if a == b {
                return;
            }
            let (ma, mb) = (mean_colors[a], mean_colors[b]);
            let d = ((ma[0] - mb[0]).powi(2) + (ma[1] - mb[1]).powi(2) + (ma[2] - mb[2]).powi(2))
                .sqrt();
            if d <= spec.merge_range as f64 {
                let (ra, rb) = (find(parent, a), find(parent, b));
                if ra != rb {
                    parent[rb.max(ra)] = ra.min(rb);
                }
            }
        };
        for y in 0..h {
            for x in 0..w {
                let i = y * w + x;
                if x + 1 < w {
                    try_union(&mut parent, labels[i] as usize, labels[i + 1] as usize);
                }
                if y + 1 < h {
                    try_union(&mut parent, labels[i] as usize, labels[i + w] as usize);
                }
            }
        }
        // Compact roots to 0..k, preserving first-seen order.
        let mut remap = vec![usize::MAX; reps.len()];
        let mut new_reps: Vec<[f32; 5]> = Vec::new();
        for label in labels.iter_mut() {
            let root = find(&mut parent, *label as usize);
            if remap[root] == usize::MAX {
                remap[root] = new_reps.len();
                new_reps.push(reps[root]);
            }
            *label = remap[root] as u32;
        }
        reps = new_reps;
    }
    // Region summaries from the original pixels.
    let mut regions: Vec<MeanShiftRegion> = reps
        .iter()
        .map(|rep| MeanShiftRegion {
            centre: (rep[0], rep[1]),
            mean_color: [0.0; 3],
            pixels: 0,
        })
        .collect();
    let mut sums = vec![[0.0f64; 5]; reps.len()];
    for (i, &label) in labels.iter().enumerate() {
        let s = &mut sums[label as usize];
        s[0] += (i % w) as f64;
        s[1] += (i / w) as f64;
        s[2] += colors[i][0] as f64;
        s[3] += colors[i][1] as f64;
        s[4] += colors[i][2] as f64;
        regions[label as usize].pixels += 1;
    }
    for (r, region) in regions.iter_mut().enumerate() {
        if region.pixels > 0 {
            let n = region.pixels as f64;
            region.centre = ((sums[r][0] / n) as f32, (sums[r][1] / n) as f32);
            region.mean_color = [
                (sums[r][2] / n) as f32,
                (sums[r][3] / n) as f32,
                (sums[r][4] / n) as f32,
            ];
        }
    }
    Some(MeanShiftResult {
        width: w,
        height: h,
        labels,
        regions,
        mean_iterations: iter_sum as f32 / (w * h).max(1) as f32,
    })
}

/// Mean-shift summary for agent/GUI reporting.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MeanShiftReport {
    pub region_count: usize,
    pub largest_region_fraction: f32,
    pub mean_iterations: f32,
}

pub fn mean_shift_report(canvas: &Canvas, spec: MeanShiftSpec) -> Option<MeanShiftReport> {
    let result = mean_shift_segment(canvas, spec)?;
    let largest = result.regions.iter().map(|r| r.pixels).max().unwrap_or(0);
    Some(MeanShiftReport {
        region_count: result.regions.len(),
        largest_region_fraction: largest as f32 / result.labels.len().max(1) as f32,
        mean_iterations: result.mean_iterations,
    })
}

// ---------------------------------------------------------------------
// GLCM (Haralick) + LBP texture descriptors
// ---------------------------------------------------------------------

/// Haralick features of one GLCM.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlcmFeatures {
    pub contrast: f64,
    pub dissimilarity: f64,
    pub homogeneity: f64,
    pub energy: f64,
    pub entropy: f64,
    pub correlation: f64,
    pub asm: f64,
    pub max_probability: f64,
    pub cluster_shade: f64,
    pub cluster_prominence: f64,
    pub inverse_difference_moment: f64,
    pub sum_average: f64,
}

impl GlcmFeatures {
    /// Feature vector in a fixed order, for distance queries.
    pub fn to_vec(&self) -> [f64; 8] {
        [
            self.contrast,
            self.dissimilarity,
            self.homogeneity,
            self.energy,
            self.entropy,
            self.correlation,
            self.max_probability,
            self.inverse_difference_moment,
        ]
    }
}

/// Normalised symmetric GLCM: `matrix[i * levels + j]` is the
/// probability that a pixel of quantised level `i` has a
/// neighbour at the given offset of level `j` (counted both
/// ways, so the matrix is symmetric).
#[derive(Clone, Debug, PartialEq)]
pub struct Glcm {
    pub levels: usize,
    pub matrix: Vec<f64>,
    pub pairs: usize,
}

impl Glcm {
    pub fn features(&self) -> GlcmFeatures {
        // Forged levels/matrix geometry: missing entries
        // read as 0 instead of panicking; absurd levels
        // (quadratic loops) read as an empty matrix.
        // Probability invariants: entries finite and
        // non-negative, total mass ~1, symmetric, pairs
        // present. A forged matrix summing to 2 reported
        // energy 2 / max_probability 2 (proof round 13);
        // infallible signature, so forged reads as zero.
        let honest = self.levels >= 1
            && self.levels <= 4096
            && self.levels.checked_mul(self.levels) == Some(self.matrix.len())
            && self.pairs > 0
            && self.matrix.iter().all(|v| v.is_finite() && *v >= 0.0)
            && (self.matrix.iter().sum::<f64>() - 1.0).abs() <= 1e-6
            && (0..self.levels).all(|i| {
                (0..self.levels).all(|j| {
                    (self.matrix[i * self.levels + j] - self.matrix[j * self.levels + i]).abs()
                        <= 1e-9
                })
            });
        let levels = if honest { self.levels } else { 0 };
        let p = |i: usize, j: usize| {
            self.matrix
                .get(i * self.levels + j)
                .copied()
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(0.0)
        };
        let (mut contrast, mut dissimilarity, mut homogeneity, mut asm) = (0.0, 0.0, 0.0, 0.0);
        let (mut entropy, mut max_prob, mut idm) = (0.0, 0.0f64, 0.0);
        let (mut mu_i, mut mu_j) = (0.0, 0.0);
        for i in 0..levels {
            for j in 0..levels {
                let v = p(i, j);
                if v <= 0.0 {
                    continue;
                }
                let d = i as f64 - j as f64;
                contrast += d * d * v;
                dissimilarity += d.abs() * v;
                homogeneity += v / (1.0 + d.abs());
                idm += v / (1.0 + d * d);
                asm += v * v;
                entropy -= v * v.log2();
                max_prob = max_prob.max(v);
                mu_i += i as f64 * v;
                mu_j += j as f64 * v;
            }
        }
        let (mut var_i, mut var_j, mut cov, mut shade, mut prominence, mut sum_avg) =
            (0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
        for i in 0..levels {
            for j in 0..levels {
                let v = p(i, j);
                if v <= 0.0 {
                    continue;
                }
                var_i += (i as f64 - mu_i).powi(2) * v;
                var_j += (j as f64 - mu_j).powi(2) * v;
                cov += (i as f64 - mu_i) * (j as f64 - mu_j) * v;
                let s = i as f64 + j as f64 - mu_i - mu_j;
                shade += s.powi(3) * v;
                prominence += s.powi(4) * v;
                sum_avg += (i + j) as f64 * v;
            }
        }
        let denom = (var_i.sqrt() * var_j.sqrt()).max(1e-12);
        GlcmFeatures {
            contrast,
            dissimilarity,
            homogeneity,
            energy: asm.sqrt(),
            entropy,
            correlation: (cov / denom).clamp(-1.0, 1.0),
            asm,
            max_probability: max_prob,
            cluster_shade: shade,
            cluster_prominence: prominence,
            inverse_difference_moment: idm,
            sum_average: sum_avg,
        }
    }
}

fn quantised_luma(canvas: &Canvas, levels: usize) -> Vec<usize> {
    canvas
        .pixels
        .iter()
        .map(|&px| ((luma(px) * levels as f32) as usize).min(levels - 1))
        .collect()
}

/// Build a GLCM at offset `(dx, dy)` (each within
/// ±[`MAX_GLCM_DISTANCE`], not both zero; out-of-range
/// levels/offsets refuse instead of clamping).
pub fn glcm(canvas: &Canvas, levels: u32, dx: i32, dy: i32) -> Option<Glcm> {
    if !canvas_ok(canvas)
        || !(2..=MAX_GLCM_LEVELS).contains(&levels)
        || dx.unsigned_abs() > MAX_GLCM_DISTANCE
        || dy.unsigned_abs() > MAX_GLCM_DISTANCE
    {
        return None;
    }
    let levels = levels as usize;
    if dx == 0 && dy == 0 {
        return None;
    }
    let (w, h) = dims(canvas);
    let q = quantised_luma(canvas, levels);
    let mut matrix = vec![0.0f64; levels * levels];
    let mut pairs = 0usize;
    for y in 0..h {
        for x in 0..w {
            let (nx, ny) = (x as i32 + dx, y as i32 + dy);
            if nx < 0 || ny < 0 || nx >= w as i32 || ny >= h as i32 {
                continue;
            }
            let a = q[y * w + x];
            let b = q[ny as usize * w + nx as usize];
            matrix[a * levels + b] += 1.0;
            matrix[b * levels + a] += 1.0;
            pairs += 1;
        }
    }
    if pairs == 0 {
        return None;
    }
    let total = (2 * pairs) as f64;
    for v in &mut matrix {
        *v /= total;
    }
    Some(Glcm {
        levels,
        matrix,
        pairs,
    })
}

/// GLCM features averaged over the four principal directions
/// (0°, 45°, 90°, 135°) at `distance` — rotation-robust in the
/// usual Haralick way. Also returns the per-direction spread of
/// contrast, an anisotropy cue.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlcmReport {
    pub mean: GlcmFeatures,
    pub contrast_spread: f64,
    pub levels: usize,
    pub distance: u32,
}

pub fn glcm_report(canvas: &Canvas, levels: u32, distance: u32) -> Option<GlcmReport> {
    if !(1..=MAX_GLCM_DISTANCE).contains(&distance) {
        return None;
    }
    let d = distance as i32;
    let offsets = [(d, 0), (d, d), (0, d), (-d, d)];
    let mut feats = Vec::with_capacity(4);
    for (dx, dy) in offsets {
        feats.push(glcm(canvas, levels, dx, dy)?.features());
    }
    let mean_of =
        |f: &dyn Fn(&GlcmFeatures) -> f64| feats.iter().map(f).sum::<f64>() / feats.len() as f64;
    let mean = GlcmFeatures {
        contrast: mean_of(&|f| f.contrast),
        dissimilarity: mean_of(&|f| f.dissimilarity),
        homogeneity: mean_of(&|f| f.homogeneity),
        energy: mean_of(&|f| f.energy),
        entropy: mean_of(&|f| f.entropy),
        correlation: mean_of(&|f| f.correlation),
        asm: mean_of(&|f| f.asm),
        max_probability: mean_of(&|f| f.max_probability),
        cluster_shade: mean_of(&|f| f.cluster_shade),
        cluster_prominence: mean_of(&|f| f.cluster_prominence),
        inverse_difference_moment: mean_of(&|f| f.inverse_difference_moment),
        sum_average: mean_of(&|f| f.sum_average),
    };
    let contrasts: Vec<f64> = feats.iter().map(|f| f.contrast).collect();
    let spread = contrasts.iter().copied().fold(f64::MIN, f64::max)
        - contrasts.iter().copied().fold(f64::MAX, f64::min);
    Some(GlcmReport {
        mean,
        contrast_spread: spread,
        levels: levels as usize,
        distance,
    })
}

/// Normalised distance between two GLCM feature sets (each
/// feature scaled by a typical magnitude so no single term
/// dominates purely by units).
pub fn glcm_feature_distance(a: &GlcmFeatures, b: &GlcmFeatures) -> f64 {
    // Forged feature sets (non-finite or outside producer
    // ranges) are infinitely far, even from themselves:
    // identical NaN features reported a perfect match.
    // Ranges are the ones averaging in glcm_report
    // preserves.
    let honest = |f: &GlcmFeatures| {
        f.contrast.is_finite()
            && f.contrast >= 0.0
            && f.dissimilarity.is_finite()
            && f.dissimilarity >= 0.0
            && (0.0..=1.0).contains(&f.homogeneity)
            && (0.0..=1.0).contains(&f.energy)
            && f.entropy.is_finite()
            && f.entropy >= 0.0
            && (-1.0..=1.0).contains(&f.correlation)
            && (0.0..=1.0).contains(&f.asm)
            && (0.0..=1.0).contains(&f.max_probability)
            && f.cluster_shade.is_finite()
            && f.cluster_prominence.is_finite()
            && (0.0..=1.0).contains(&f.inverse_difference_moment)
            && f.sum_average.is_finite()
            && f.sum_average >= 0.0
    };
    if !honest(a) || !honest(b) {
        return f64::INFINITY;
    }
    const SCALES: [f64; 8] = [50.0, 5.0, 0.5, 0.5, 3.0, 1.0, 0.5, 0.5];
    let (va, vb) = (a.to_vec(), b.to_vec());
    va.iter()
        .zip(&vb)
        .zip(&SCALES)
        .map(|((x, y), s)| ((x - y) / s).powi(2))
        .sum::<f64>()
        .sqrt()
}

/// LBP code at one pixel: 8 neighbours clockwise from east,
/// bit set when neighbour luma >= centre. Border pixels use
/// clamped neighbours.
pub fn lbp_code(canvas: &Canvas, x: usize, y: usize) -> Option<u8> {
    if !canvas_ok(canvas) {
        return None;
    }
    let (w, h) = dims(canvas);
    if x >= w || y >= h {
        return None;
    }
    let field = luma_field(canvas);
    Some(lbp_code_field(&field, w, h, x, y))
}

fn lbp_code_field(field: &[f32], w: usize, h: usize, x: usize, y: usize) -> u8 {
    const OFFSETS: [(i32, i32); 8] = [
        (1, 0),
        (1, 1),
        (0, 1),
        (-1, 1),
        (-1, 0),
        (-1, -1),
        (0, -1),
        (1, -1),
    ];
    let centre = field[y * w + x];
    let mut code = 0u8;
    for (bit, (dx, dy)) in OFFSETS.iter().enumerate() {
        let nx = (x as i32 + dx).clamp(0, w as i32 - 1) as usize;
        let ny = (y as i32 + dy).clamp(0, h as i32 - 1) as usize;
        if field[ny * w + nx] >= centre {
            code |= 1 << bit;
        }
    }
    code
}

/// Number of 0/1 transitions around the LBP ring; <= 2 means a
/// "uniform" pattern (edge/corner/spot), the rest are noise.
pub fn lbp_transitions(code: u8) -> u32 {
    let mut transitions = 0;
    for bit in 0..8 {
        let a = (code >> bit) & 1;
        let b = (code >> ((bit + 1) % 8)) & 1;
        if a != b {
            transitions += 1;
        }
    }
    transitions
}

/// Uniform-pattern bin for a code: popcount (0..=8) for uniform
/// patterns, 9 for non-uniform. The classic 10-bin LBP^u2
/// histogram of Ojala et al.
pub fn lbp_uniform_bin(code: u8) -> usize {
    if lbp_transitions(code) <= 2 {
        code.count_ones() as usize
    } else {
        9
    }
}

/// LBP descriptor: the 10-bin uniform histogram (normalised)
/// plus the full 256-bin histogram and the uniform fraction.
#[derive(Clone, Debug, PartialEq)]
pub struct LbpDescriptor {
    pub uniform_histogram: [f64; 10],
    pub full_histogram: Vec<f64>,
    pub uniform_fraction: f64,
    pub entropy: f64,
}

pub fn lbp_descriptor(canvas: &Canvas) -> Option<LbpDescriptor> {
    if !canvas_ok(canvas) {
        return None;
    }
    let (w, h) = dims(canvas);
    if w < 3 || h < 3 {
        return None;
    }
    let field = luma_field(canvas);
    let mut uniform = [0.0f64; 10];
    let mut full = vec![0.0f64; 256];
    let mut count = 0usize;
    let mut uniform_count = 0usize;
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let code = lbp_code_field(&field, w, h, x, y);
            uniform[lbp_uniform_bin(code)] += 1.0;
            full[code as usize] += 1.0;
            count += 1;
            if lbp_transitions(code) <= 2 {
                uniform_count += 1;
            }
        }
    }
    if count == 0 {
        return None;
    }
    let n = count as f64;
    for v in &mut uniform {
        *v /= n;
    }
    let mut entropy = 0.0;
    for v in &mut full {
        *v /= n;
        if *v > 0.0 {
            entropy -= *v * v.log2();
        }
    }
    Some(LbpDescriptor {
        uniform_histogram: uniform,
        full_histogram: full,
        uniform_fraction: uniform_count as f64 / n,
        entropy,
    })
}

/// Chi-square distance between two LBP uniform histograms.
pub fn lbp_distance(a: &LbpDescriptor, b: &LbpDescriptor) -> f64 {
    // Forged negative/non-finite histograms are not a
    // distance-0 match; report infinite distance.
    if a.uniform_histogram
        .iter()
        .chain(&b.uniform_histogram)
        .any(|v| !v.is_finite() || *v < 0.0)
    {
        return f64::INFINITY;
    }
    // Zero-mass histograms are no evidence, not a
    // perfect match (proof round 11).
    if a.uniform_histogram.iter().sum::<f64>() <= 0.0
        || b.uniform_histogram.iter().sum::<f64>() <= 0.0
    {
        return f64::INFINITY;
    }
    a.uniform_histogram
        .iter()
        .zip(&b.uniform_histogram)
        .map(|(x, y)| {
            let denom = x + y;
            if denom > 1e-12 {
                (x - y).powi(2) / denom
            } else {
                0.0
            }
        })
        .sum::<f64>()
        .sqrt()
}

/// Render the LBP code field as greyscale (code / 255).
pub fn lbp_canvas(canvas: &Canvas) -> Option<Canvas> {
    if !canvas_ok(canvas) {
        return None;
    }
    let (w, h) = dims(canvas);
    let field = luma_field(canvas);
    let codes: Vec<f32> = (0..h)
        .flat_map(|y| (0..w).map(move |x| (x, y)))
        .map(|(x, y)| lbp_code_field(&field, w, h, x, y) as f32 / 255.0)
        .collect();
    field_canvas(w, h, &codes)
}

// ---------------------------------------------------------------------
// Active contours: Kass snake + Chan–Vese level set
// ---------------------------------------------------------------------

/// Snake energy weights (Kass–Witkin–Terzopoulos).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SnakeSpec {
    /// Elasticity: penalises stretching (first derivative).
    pub alpha: f32,
    /// Rigidity: penalises bending (second derivative).
    pub beta: f32,
    /// External weight: attraction to gradient magnitude.
    pub gamma: f32,
    pub iterations: u32,
    /// Search radius (pixels) for the greedy move each sweep.
    pub search_radius: i32,
}

impl Default for SnakeSpec {
    fn default() -> Self {
        SnakeSpec {
            alpha: 0.5,
            beta: 0.5,
            gamma: 1.0,
            iterations: 100,
            search_radius: 2,
        }
    }
}

impl SnakeSpec {
    /// Spec fields must already be in range (proof18):
    /// silently clamping/defaulting them fitted a different
    /// contour than requested.
    fn valid(self) -> bool {
        (0.0..=100.0).contains(&self.alpha)
            && (0.0..=100.0).contains(&self.beta)
            && (0.0..=100.0).contains(&self.gamma)
            && (1..=MAX_CONTOUR_ITERATIONS).contains(&self.iterations)
            && (1..=8).contains(&self.search_radius)
    }
}

/// A closed snake after fitting, with its final energy split.
#[derive(Clone, Debug, PartialEq)]
pub struct SnakeResult {
    pub points: Vec<(f32, f32)>,
    pub internal_energy: f32,
    pub external_energy: f32,
    pub iterations_run: u32,
    pub moved_last_sweep: usize,
}

impl SnakeResult {
    pub fn total_energy(&self) -> f32 {
        self.internal_energy + self.external_energy
    }
    /// Enclosed area (shoelace, absolute).
    pub fn area(&self) -> f32 {
        signed_polygon_area(&self.points).abs()
    }
}

/// Initialise a circular snake of `count` points.
pub fn snake_circle(centre: (f32, f32), radius: f32, count: usize) -> Option<Vec<(f32, f32)>> {
    if !centre.0.is_finite()
        || !centre.1.is_finite()
        || centre.0.abs() > MAX_CURVE_COORD
        || centre.1.abs() > MAX_CURVE_COORD
        || !(3..=MAX_SNAKE_POINTS).contains(&count)
        || !(1.0..=MAX_CURVE_COORD).contains(&radius)
    {
        return None;
    }
    Some(
        (0..count)
            .map(|i| {
                let t = i as f32 / count as f32 * std::f32::consts::TAU;
                (centre.0 + radius * t.cos(), centre.1 + radius * t.sin())
            })
            .collect(),
    )
}

fn snake_energies(
    points: &[(f32, f32)],
    external: &[f32],
    w: usize,
    h: usize,
    spec: &SnakeSpec,
) -> (f32, f32) {
    let n = points.len();
    if n < 3 {
        return (0.0, 0.0);
    }
    // Mean spacing normalises elasticity so alpha is scale-free.
    let mut spacing = 0.0f32;
    for i in 0..n {
        let a = points[i];
        let b = points[(i + 1) % n];
        spacing += (a.0 - b.0).hypot(a.1 - b.1);
    }
    spacing = (spacing / n as f32).max(1e-6);
    let (mut internal, mut ext) = (0.0f32, 0.0f32);
    for i in 0..n {
        let prev = points[(i + n - 1) % n];
        let cur = points[i];
        let next = points[(i + 1) % n];
        let stretch = ((cur.0 - prev.0).hypot(cur.1 - prev.1) - spacing).powi(2);
        let bend =
            (prev.0 - 2.0 * cur.0 + next.0).powi(2) + (prev.1 - 2.0 * cur.1 + next.1).powi(2);
        internal += spec.alpha * stretch + spec.beta * bend;
        let x = (cur.0.round() as i32).clamp(0, w as i32 - 1) as usize;
        let y = (cur.1.round() as i32).clamp(0, h as i32 - 1) as usize;
        ext -= spec.gamma * external[y * w + x];
    }
    (internal, ext)
}

/// Fit a closed snake to the canvas's gradient-magnitude field
/// by greedy minimisation (Williams & Shah): each sweep, every
/// point moves to the best position in its search window under
/// the total energy, evaluated locally. Deterministic; points
/// are clamped inside the canvas. Refuses fewer than 3 or more
/// than [`MAX_SNAKE_POINTS`] initial points and non-finite
/// coordinates.
pub fn snake_fit(canvas: &Canvas, initial: &[(f32, f32)], spec: SnakeSpec) -> Option<SnakeResult> {
    if !canvas_ok(canvas) || initial.len() < 3 || initial.len() > MAX_SNAKE_POINTS {
        return None;
    }
    if initial.iter().any(|p| !p.0.is_finite() || !p.1.is_finite()) || !spec.valid() {
        return None;
    }
    let (w, h) = dims(canvas);
    // Initial points outside the canvas are refused, not
    // clamped into a different contour (proof18).
    if w == 0
        || h == 0
        || initial
            .iter()
            .any(|p| p.0 < 0.0 || p.1 < 0.0 || p.0 > (w - 1) as f32 || p.1 > (h - 1) as f32)
    {
        return None;
    }
    // Charge points x iterations x search window as one
    // product (proof18): every factor in cap was ~2.4e9
    // local-energy evaluations.
    let window = (2 * spec.search_radius as usize + 1).pow(2);
    let work = initial
        .len()
        .checked_mul(spec.iterations as usize)
        .and_then(|v| v.checked_mul(window));
    if work.map_or(true, |v| v > 268_435_456) {
        return None;
    }
    // External potential: negative (capped) distance to the
    // nearest Canny edge, so the capture range is the whole
    // canvas instead of the gradient's few pixels — a snake
    // initialised far from the boundary still feels a pull.
    // Falls back to normalised gradient magnitude when the
    // canvas has no detectable edges.
    let external: Vec<f32> = match canny_detect(canvas, 1.0, 0.05, 0.15) {
        Some(canny) if canny.edge_count > 0 => {
            let field =
                exact_distance_transform(&canny.edges, w, h, DistanceSide::BackgroundToForeground)?;
            field
                .distances
                .iter()
                .map(|&d| {
                    if d.is_finite() {
                        -d.min(64.0) / 8.0
                    } else {
                        -8.0
                    }
                })
                .collect()
        }
        _ => {
            let grad = gradient_field(canvas, 1.0)?;
            let mag = grad.magnitudes();
            let max_mag = mag.iter().copied().fold(0.0f32, f32::max).max(1e-9);
            mag.iter().map(|m| m / max_mag).collect()
        }
    };
    let clamp_pt = |p: (f32, f32)| {
        (
            p.0.clamp(0.0, (w - 1) as f32),
            p.1.clamp(0.0, (h - 1) as f32),
        )
    };
    let mut points: Vec<(f32, f32)> = initial.iter().map(|&p| clamp_pt(p)).collect();
    let n = points.len();
    let mut moved_last = 0usize;
    let mut iterations_run = 0u32;
    for _ in 0..spec.iterations {
        iterations_run += 1;
        // Mean spacing for the elasticity normalisation.
        let mut spacing = 0.0f32;
        for i in 0..n {
            let a = points[i];
            let b = points[(i + 1) % n];
            spacing += (a.0 - b.0).hypot(a.1 - b.1);
        }
        spacing = (spacing / n as f32).max(1e-6);
        let mut moved = 0usize;
        for i in 0..n {
            let prev = points[(i + n - 1) % n];
            let next = points[(i + 1) % n];
            let cur = points[i];
            let local_energy = |p: (f32, f32)| -> f32 {
                let stretch = ((p.0 - prev.0).hypot(p.1 - prev.1) - spacing).powi(2)
                    + ((next.0 - p.0).hypot(next.1 - p.1) - spacing).powi(2);
                let bend =
                    (prev.0 - 2.0 * p.0 + next.0).powi(2) + (prev.1 - 2.0 * p.1 + next.1).powi(2);
                let x = (p.0.round() as i32).clamp(0, w as i32 - 1) as usize;
                let y = (p.1.round() as i32).clamp(0, h as i32 - 1) as usize;
                spec.alpha * stretch + spec.beta * bend - spec.gamma * external[y * w + x] * 4.0
            };
            let mut best = cur;
            let mut best_e = local_energy(cur);
            for dy in -spec.search_radius..=spec.search_radius {
                for dx in -spec.search_radius..=spec.search_radius {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    let cand = clamp_pt((cur.0 + dx as f32, cur.1 + dy as f32));
                    let e = local_energy(cand);
                    if e < best_e - 1e-9 {
                        best_e = e;
                        best = cand;
                    }
                }
            }
            if best != cur {
                points[i] = best;
                moved += 1;
            }
        }
        moved_last = moved;
        if moved == 0 {
            break;
        }
    }
    let (internal, ext) = snake_energies(&points, &external, w, h, &spec);
    Some(SnakeResult {
        points,
        internal_energy: internal,
        external_energy: ext,
        iterations_run,
        moved_last_sweep: moved_last,
    })
}

/// Chan–Vese parameters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ChanVeseSpec {
    /// Length regularisation μ (higher = smoother boundary).
    pub mu: f32,
    /// Fidelity weights for inside/outside means.
    pub lambda_in: f32,
    pub lambda_out: f32,
    pub iterations: u32,
    /// Time step; clamped to the stable range for the scheme.
    pub dt: f32,
}

impl Default for ChanVeseSpec {
    fn default() -> Self {
        ChanVeseSpec {
            mu: 0.2,
            lambda_in: 1.0,
            lambda_out: 1.0,
            iterations: 200,
            dt: 0.5,
        }
    }
}

impl ChanVeseSpec {
    /// Spec fields must already be in range (proof round
    /// 15): silently clamping/defaulting them ran a
    /// different segmentation than requested, and zero
    /// fidelity weights on both sides leave the initial
    /// circle as a fabricated result.
    fn valid(self) -> bool {
        (0.0..=10.0).contains(&self.mu)
            && (0.0..=100.0).contains(&self.lambda_in)
            && (0.0..=100.0).contains(&self.lambda_out)
            && self.lambda_in + self.lambda_out > 0.0
            && (1..=MAX_CONTOUR_ITERATIONS).contains(&self.iterations)
            && (0.01..=1.0).contains(&self.dt)
    }
}

/// Chan–Vese result: foreground mask plus the fitted region
/// means and energy trace endpoints.
#[derive(Clone, Debug, PartialEq)]
pub struct ChanVeseResult {
    pub width: usize,
    pub height: usize,
    pub foreground: Vec<bool>,
    pub mean_inside: f32,
    pub mean_outside: f32,
    pub foreground_fraction: f32,
    pub boundary_length: usize,
    pub iterations_run: u32,
}

impl ChanVeseResult {
    pub fn to_canvas(&self) -> Option<Canvas> {
        let field: Vec<f32> = self
            .foreground
            .iter()
            .map(|&f| if f { 1.0 } else { 0.0 })
            .collect();
        field_canvas(self.width, self.height, &field)
    }
}

/// Chan–Vese two-phase segmentation of the canvas luma,
/// initialised from a centred circle covering half the smaller
/// side. The level-set function is evolved with the standard
/// semi-implicit scheme and periodically renormalised toward a
/// signed distance (via the exact EDT) so it stays well-behaved
/// for hundreds of iterations. Work-capped at 1024×1024.
pub fn chan_vese_segment(canvas: &Canvas, spec: ChanVeseSpec) -> Option<ChanVeseResult> {
    if !canvas_ok(canvas) || canvas.pixels.len() > 1024 * 1024 || !spec.valid() {
        return None;
    }
    // Charge pixels x iterations (plus periodic EDT
    // renormalisation) as one product.
    if canvas
        .pixels
        .len()
        .checked_mul(spec.iterations as usize)
        .is_none_or(|work| work > 268_435_456)
    {
        return None;
    }
    let (w, h) = dims(canvas);
    if w < 4 || h < 4 {
        return None;
    }
    let field = luma_field(canvas);
    // A flat field has no two-phase evidence; the
    // initial circle would be reported as a
    // segmentation fabricated from nothing.
    if field.iter().all(|&v| v == field[0]) {
        return None;
    }
    let (cx, cy) = (w as f32 / 2.0, h as f32 / 2.0);
    let radius = (w.min(h) as f32) / 4.0;
    let mut phi: Vec<f32> = (0..h)
        .flat_map(|y| (0..w).map(move |x| (x, y)))
        .map(|(x, y)| radius - (x as f32 - cx).hypot(y as f32 - cy))
        .collect();
    let eps = 1.0f32;
    let mut iterations_run = 0u32;
    for iter in 0..spec.iterations {
        iterations_run += 1;
        // Region means under the current partition.
        let (mut sum_in, mut n_in, mut sum_out, mut n_out) = (0.0f64, 0usize, 0.0f64, 0usize);
        for (i, &p) in phi.iter().enumerate() {
            if p >= 0.0 {
                sum_in += field[i] as f64;
                n_in += 1;
            } else {
                sum_out += field[i] as f64;
                n_out += 1;
            }
        }
        if n_in == 0 || n_out == 0 {
            break;
        }
        let c_in = (sum_in / n_in as f64) as f32;
        let c_out = (sum_out / n_out as f64) as f32;
        // Evolve: dphi = dt * delta_eps(phi) *
        //   [ mu * div(grad phi / |grad phi|)
        //     - lambda_in (u - c_in)^2 + lambda_out (u - c_out)^2 ]
        let mut next = phi.clone();
        for y in 0..h {
            for x in 0..w {
                let i = y * w + x;
                let p = phi[i];
                let delta = eps / (std::f32::consts::PI * (eps * eps + p * p));
                let xl = if x > 0 { phi[i - 1] } else { p };
                let xr = if x + 1 < w { phi[i + 1] } else { p };
                let yu = if y > 0 { phi[i - w] } else { p };
                let yd = if y + 1 < h { phi[i + w] } else { p };
                let gx = (xr - xl) * 0.5;
                let gy = (yd - yu) * 0.5;
                let grad_mag = (gx * gx + gy * gy).sqrt().max(1e-6);
                // Curvature via normalised-gradient divergence,
                // approximated with one-sided terms.
                let curvature = ((xr - p) / ((xr - p).powi(2) + gy * gy + 1e-6).sqrt()
                    - (p - xl) / ((p - xl).powi(2) + gy * gy + 1e-6).sqrt()
                    + (yd - p) / ((yd - p).powi(2) + gx * gx + 1e-6).sqrt()
                    - (p - yu) / ((p - yu).powi(2) + gx * gx + 1e-6).sqrt())
                    * 0.5;
                let _ = grad_mag;
                let fidelity = -spec.lambda_in * (field[i] - c_in).powi(2)
                    + spec.lambda_out * (field[i] - c_out).powi(2);
                next[i] = p + spec.dt
                    * delta
                    * std::f32::consts::PI
                    * (spec.mu * curvature + fidelity * 4.0);
            }
        }
        phi = next;
        // Renormalise to a signed distance every 50 iterations
        // using the exact EDT, keeping the zero level set.
        if (iter + 1) % 50 == 0 {
            let mask: Vec<bool> = phi.iter().map(|&p| p >= 0.0).collect();
            if let Some(sdf) = signed_distance(&mask, w, h) {
                for (p, d) in phi.iter_mut().zip(&sdf.distances) {
                    if d.is_finite() {
                        *p = *d;
                    }
                }
            }
        }
    }
    let foreground: Vec<bool> = phi.iter().map(|&p| p >= 0.0).collect();
    let (mut sum_in, mut n_in, mut sum_out, mut n_out) = (0.0f64, 0usize, 0.0f64, 0usize);
    for (i, &fg) in foreground.iter().enumerate() {
        if fg {
            sum_in += field[i] as f64;
            n_in += 1;
        } else {
            sum_out += field[i] as f64;
            n_out += 1;
        }
    }
    let mut boundary = 0usize;
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if (x + 1 < w && foreground[i] != foreground[i + 1])
                || (y + 1 < h && foreground[i] != foreground[i + w])
            {
                boundary += 1;
            }
        }
    }
    Some(ChanVeseResult {
        width: w,
        height: h,
        foreground_fraction: n_in as f32 / (w * h) as f32,
        foreground,
        mean_inside: if n_in > 0 {
            (sum_in / n_in as f64) as f32
        } else {
            0.0
        },
        mean_outside: if n_out > 0 {
            (sum_out / n_out as f64) as f32
        } else {
            0.0
        },
        boundary_length: boundary,
        iterations_run,
    })
}

// ---------------------------------------------------------------------
// Curve fitting + polyline simplification
// ---------------------------------------------------------------------

fn sanitise_points(points: &[(f32, f32)]) -> Option<Vec<(f64, f64)>> {
    if points.len() > MAX_POLYLINE_POINTS {
        return None;
    }
    let mut out = Vec::with_capacity(points.len());
    for &(x, y) in points {
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        // Past-cap coordinates are refused, not clamped
        // into a different curve (proof18).
        if x.abs() > MAX_CURVE_COORD || y.abs() > MAX_CURVE_COORD {
            return None;
        }
        out.push((x as f64, y as f64));
    }
    Some(out)
}

/// Signed polygon area (shoelace); sign follows winding.
pub fn signed_polygon_area(points: &[(f32, f32)]) -> f32 {
    if points.len() < 3 || points.len() > MAX_POLYLINE_POINTS {
        return 0.0;
    }
    // A non-finite or past-cap vertex voids the whole
    // polygon; skipping it reported the area of a different
    // shape, and huge coordinates overflowed to infinity
    // (proof18).
    if points.iter().any(|p| {
        !p.0.is_finite()
            || !p.1.is_finite()
            || p.0.abs() > MAX_CURVE_COORD
            || p.1.abs() > MAX_CURVE_COORD
    }) {
        return 0.0;
    }
    let mut sum = 0.0f64;
    for i in 0..points.len() {
        let a = points[i];
        let b = points[(i + 1) % points.len()];
        sum += a.0 as f64 * b.1 as f64 - b.0 as f64 * a.1 as f64;
    }
    let area = sum * 0.5;
    if area.is_finite() && area.abs() <= f32::MAX as f64 {
        area as f32
    } else {
        0.0
    }
}

/// Polyline length; `closed` adds the wrap segment.
pub fn polyline_length(points: &[(f32, f32)], closed: bool) -> f32 {
    if points.len() < 2 || points.len() > MAX_POLYLINE_POINTS {
        return 0.0;
    }
    if points.iter().any(|p| {
        !p.0.is_finite()
            || !p.1.is_finite()
            || p.0.abs() > MAX_CURVE_COORD
            || p.1.abs() > MAX_CURVE_COORD
    }) {
        return 0.0;
    }
    let mut total = 0.0f64;
    let segments = if closed {
        points.len()
    } else {
        points.len() - 1
    };
    for i in 0..segments {
        let a = points[i];
        let b = points[(i + 1) % points.len()];
        total += (a.0 as f64 - b.0 as f64).hypot(a.1 as f64 - b.1 as f64);
    }
    if total.is_finite() && total <= f32::MAX as f64 {
        total as f32
    } else {
        0.0
    }
}

/// Discrete curvature at each interior point (circumcircle
/// curvature `4·Area / (|ab||bc||ca|)`, 0 for collinear).
/// Endpoints of an open polyline get 0; closed wraps.
pub fn polyline_curvature(points: &[(f32, f32)], closed: bool) -> Option<Vec<f32>> {
    let pts = sanitise_points(points)?;
    let n = pts.len();
    if n < 3 {
        return Some(vec![0.0; n]);
    }
    let mut out = vec![0.0f32; n];
    for i in 0..n {
        if !closed && (i == 0 || i == n - 1) {
            continue;
        }
        let a = pts[(i + n - 1) % n];
        let b = pts[i];
        let c = pts[(i + 1) % n];
        let ab = (a.0 - b.0).hypot(a.1 - b.1);
        let bc = (b.0 - c.0).hypot(b.1 - c.1);
        let ca = (c.0 - a.0).hypot(c.1 - a.1);
        let cross = (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0);
        let denom = ab * bc * ca;
        out[i] = if denom > 1e-12 {
            (2.0 * cross.abs() / denom) as f32
        } else {
            0.0
        };
    }
    Some(out)
}

fn point_segment_distance(p: (f64, f64), a: (f64, f64), b: (f64, f64)) -> f64 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len2 = dx * dx + dy * dy;
    if len2 <= 1e-18 {
        return (p.0 - a.0).hypot(p.1 - a.1);
    }
    let t = (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / len2).clamp(0.0, 1.0);
    (p.0 - (a.0 + t * dx)).hypot(p.1 - (a.1 + t * dy))
}

/// Ramer–Douglas–Peucker simplification: keep the smallest
/// subset (endpoints always kept) whose polyline stays within
/// `epsilon` of every dropped point. Iterative (explicit stack)
/// so hostile point counts cannot overflow the call stack.
/// Returns kept indices into `points`, ascending.
pub fn rdp_simplify(points: &[(f32, f32)], epsilon: f32) -> Option<Vec<usize>> {
    let pts = sanitise_points(points)?;
    let n = pts.len();
    if n <= 2 {
        return Some((0..n).collect());
    }
    if !(0.0..=MAX_CURVE_COORD).contains(&epsilon) {
        return None;
    }
    let eps = epsilon as f64;
    let mut keep = vec![false; n];
    keep[0] = true;
    keep[n - 1] = true;
    let mut stack = vec![(0usize, n - 1)];
    while let Some((lo, hi)) = stack.pop() {
        if hi <= lo + 1 {
            continue;
        }
        let (mut far_idx, mut far_dist) = (lo, -1.0f64);
        for i in lo + 1..hi {
            let d = point_segment_distance(pts[i], pts[lo], pts[hi]);
            if d > far_dist {
                far_dist = d;
                far_idx = i;
            }
        }
        if far_dist > eps {
            keep[far_idx] = true;
            stack.push((lo, far_idx));
            stack.push((far_idx, hi));
        }
    }
    Some((0..n).filter(|&i| keep[i]).collect())
}

/// RDP for a closed ring: split at the point farthest from
/// point 0, simplify both chains, merge. Kept indices ascending.
pub fn rdp_simplify_closed(points: &[(f32, f32)], epsilon: f32) -> Option<Vec<usize>> {
    let pts = sanitise_points(points)?;
    let n = pts.len();
    if n <= 3 {
        return Some((0..n).collect());
    }
    let mut far = 0usize;
    let mut far_d = -1.0f64;
    for i in 1..n {
        let d = (pts[i].0 - pts[0].0).hypot(pts[i].1 - pts[0].1);
        if d > far_d {
            far_d = d;
            far = i;
        }
    }
    let chain_a: Vec<(f32, f32)> = points[..=far].to_vec();
    let mut chain_b: Vec<(f32, f32)> = points[far..].to_vec();
    chain_b.push(points[0]);
    let keep_a = rdp_simplify(&chain_a, epsilon)?;
    let keep_b = rdp_simplify(&chain_b, epsilon)?;
    let mut keep = vec![false; n];
    for &i in &keep_a {
        keep[i] = true;
    }
    for &i in &keep_b {
        keep[(far + i) % n] = true;
    }
    Some((0..n).filter(|&i| keep[i]).collect())
}

/// Visvalingam–Whyatt simplification: repeatedly remove the
/// point whose triangle with its neighbours has the smallest
/// effective area, until `target` points remain (open polyline;
/// endpoints never removed). Often preserves shape better than
/// RDP at aggressive reductions. Returns kept indices ascending.
pub fn visvalingam_simplify(points: &[(f32, f32)], target: usize) -> Option<Vec<usize>> {
    if target < 2 {
        return None;
    }
    let pts = sanitise_points(points)?;
    let n = pts.len();
    if n <= 2 || target >= n {
        return Some((0..n).collect());
    }
    // Doubly-linked list over indices.
    let mut prev: Vec<Option<usize>> = (0..n).map(|i| i.checked_sub(1)).collect();
    let mut next: Vec<Option<usize>> = (0..n)
        .map(|i| if i + 1 < n { Some(i + 1) } else { None })
        .collect();
    let mut alive = vec![true; n];
    let area_of = |pts: &[(f64, f64)], a: usize, b: usize, c: usize| -> f64 {
        let (ax, ay) = pts[a];
        let (bx, by) = pts[b];
        let (cx, cy) = pts[c];
        ((bx - ax) * (cy - ay) - (by - ay) * (cx - ax)).abs() * 0.5
    };
    let mut remaining = n;
    // O(n²) worst case is fine under the point cap for typical
    // contour sizes; refuse absurd work explicitly.
    if (n as u64).saturating_mul(n as u64) > 400_000_000 {
        return None;
    }
    while remaining > target {
        let (mut worst, mut worst_area) = (None, f64::INFINITY);
        let mut cur = next[0];
        while let Some(i) = cur {
            if i == n - 1 {
                break;
            }
            if let (Some(a), Some(c)) = (prev[i], next[i]) {
                let area = area_of(&pts, a, i, c);
                if area < worst_area {
                    worst_area = area;
                    worst = Some(i);
                }
            }
            cur = next[i];
        }
        let Some(i) = worst else { break };
        alive[i] = false;
        if let Some(a) = prev[i] {
            next[a] = next[i];
        }
        if let Some(c) = next[i] {
            prev[c] = prev[i];
        }
        remaining -= 1;
    }
    Some((0..n).filter(|&i| alive[i]).collect())
}

/// Total-least-squares line fit (orthogonal regression).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LineFit {
    /// A point on the line (the centroid).
    pub point: (f32, f32),
    /// Unit direction.
    pub direction: (f32, f32),
    /// RMS perpendicular distance of the points.
    pub rms_error: f32,
    pub max_error: f32,
}

pub fn fit_line_tls(points: &[(f32, f32)]) -> Option<LineFit> {
    let pts = sanitise_points(points)?;
    if pts.len() < 2 {
        return None;
    }
    let n = pts.len() as f64;
    let cx = pts.iter().map(|p| p.0).sum::<f64>() / n;
    let cy = pts.iter().map(|p| p.1).sum::<f64>() / n;
    let (mut sxx, mut syy, mut sxy) = (0.0, 0.0, 0.0);
    for p in &pts {
        let (dx, dy) = (p.0 - cx, p.1 - cy);
        sxx += dx * dx;
        syy += dy * dy;
        sxy += dx * dy;
    }
    if sxx + syy <= 1e-18 {
        return None;
    }
    // Principal axis angle of the covariance matrix.
    let theta = 0.5 * (2.0 * sxy).atan2(sxx - syy);
    let (dir_x, dir_y) = (theta.cos(), theta.sin());
    let (mut sum_sq, mut max_err) = (0.0f64, 0.0f64);
    for p in &pts {
        // Perpendicular distance = |cross(direction, p - c)|.
        let err = (dir_x * (p.1 - cy) - dir_y * (p.0 - cx)).abs();
        sum_sq += err * err;
        max_err = max_err.max(err);
    }
    Some(LineFit {
        point: (cx as f32, cy as f32),
        direction: (dir_x as f32, dir_y as f32),
        rms_error: (sum_sq / n).sqrt() as f32,
        max_error: max_err as f32,
    })
}

/// Algebraic circle fit result.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CircleFit {
    pub centre: (f32, f32),
    pub radius: f32,
    /// RMS radial error `|dist(point, centre) - radius|`.
    pub rms_error: f32,
    pub max_error: f32,
}

fn circle_errors(pts: &[(f64, f64)], cx: f64, cy: f64, r: f64) -> (f32, f32) {
    let (mut sum_sq, mut max_err) = (0.0f64, 0.0f64);
    for p in pts {
        let err = ((p.0 - cx).hypot(p.1 - cy) - r).abs();
        sum_sq += err * err;
        max_err = max_err.max(err);
    }
    (
        (sum_sq / pts.len().max(1) as f64).sqrt() as f32,
        max_err as f32,
    )
}

/// Kasa algebraic circle fit: minimise
/// `Σ (x²+y² + Dx + Ey + F)²` by linear least squares.
/// Fast and exact on full circles; slightly biased on short
/// arcs (see [`fit_circle_taubin`]).
pub fn fit_circle_kasa(points: &[(f32, f32)]) -> Option<CircleFit> {
    let pts = sanitise_points(points)?;
    if pts.len() < 3 {
        return None;
    }
    let n = pts.len() as f64;
    let cx0 = pts.iter().map(|p| p.0).sum::<f64>() / n;
    let cy0 = pts.iter().map(|p| p.1).sum::<f64>() / n;
    // Centre first for conditioning.
    let (mut sxx, mut sxy, mut syy, mut sxz, mut syz) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for p in &pts {
        let (x, y) = (p.0 - cx0, p.1 - cy0);
        let z = x * x + y * y;
        sxx += x * x;
        sxy += x * y;
        syy += y * y;
        sxz += x * z;
        syz += y * z;
    }
    let det = sxx * syy - sxy * sxy;
    if det.abs() <= 1e-18 {
        return None;
    }
    // Solve [[sxx, sxy], [sxy, syy]] [a, b]^T = [sxz, syz] / 2
    let a = (sxz * syy - syz * sxy) / (2.0 * det);
    let b = (syz * sxx - sxz * sxy) / (2.0 * det);
    let mean_z = pts
        .iter()
        .map(|p| (p.0 - cx0).powi(2) + (p.1 - cy0).powi(2))
        .sum::<f64>()
        / n;
    let r2 = mean_z + a * a + b * b;
    if r2 <= 0.0 || !r2.is_finite() {
        return None;
    }
    let (cx, cy, r) = (cx0 + a, cy0 + b, r2.sqrt());
    let (rms, max) = circle_errors(&pts, cx, cy, r);
    Some(CircleFit {
        centre: (cx as f32, cy as f32),
        radius: r as f32,
        rms_error: rms,
        max_error: max,
    })
}

/// Taubin algebraic circle fit: Kasa's objective normalised by
/// the mean squared gradient, which removes most of Kasa's
/// small-arc bias. Solved by a few Newton iterations on the
/// characteristic equation (Pratt/Taubin family), seeded from
/// the Kasa solution; falls back to Kasa if anything degenerates.
pub fn fit_circle_taubin(points: &[(f32, f32)]) -> Option<CircleFit> {
    let pts = sanitise_points(points)?;
    if pts.len() < 3 {
        return None;
    }
    let kasa = fit_circle_kasa(points)?;
    let n = pts.len() as f64;
    let cx0 = pts.iter().map(|p| p.0).sum::<f64>() / n;
    let cy0 = pts.iter().map(|p| p.1).sum::<f64>() / n;
    // Moments of centred coordinates.
    let (mut mxx, mut myy, mut mxy, mut mxz, mut myz, mut mzz, mut mz) =
        (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    for p in &pts {
        let (x, y) = (p.0 - cx0, p.1 - cy0);
        let z = x * x + y * y;
        mxx += x * x;
        myy += y * y;
        mxy += x * y;
        mxz += x * z;
        myz += y * z;
        mzz += z * z;
        mz += z;
    }
    let inv_n = 1.0 / n;
    let (mxx, myy, mxy, mxz, myz, mzz, mz) = (
        mxx * inv_n,
        myy * inv_n,
        mxy * inv_n,
        mxz * inv_n,
        myz * inv_n,
        mzz * inv_n,
        mz * inv_n,
    );
    let cov_xy = mxx * myy - mxy * mxy;
    let var_z = mzz - mz * mz;
    if cov_xy <= 1e-18 || var_z <= 1e-18 {
        return Some(kasa);
    }
    // Newton on Taubin's equation in eta (see Chernov's notes):
    //   f(eta) = ... solved via the standard iteration.
    let a3 = 4.0 * mz;
    let a2 = -3.0 * mz * mz - mzz;
    let a1 = var_z * mz + 4.0 * cov_xy * mz - mxz * mxz - myz * myz;
    let a0 = mxz * (mxz * myy - myz * mxy) + myz * (myz * mxx - mxz * mxy) - var_z * cov_xy;
    let a22 = a2 + a2;
    let a33 = a3 + a3 + a3;
    let mut eta = 0.0f64;
    for _ in 0..50 {
        let f = a0 + eta * (a1 + eta * (a2 + eta * a3));
        let df = a1 + eta * (a22 + eta * a33);
        if df.abs() <= 1e-18 {
            break;
        }
        let step = f / df;
        eta -= step;
        if step.abs() <= 1e-12 * (1.0 + eta.abs()) {
            break;
        }
    }
    if !eta.is_finite() {
        return Some(kasa);
    }
    let det = eta * eta - eta * mz + cov_xy;
    if det.abs() <= 1e-18 {
        return Some(kasa);
    }
    let a = (mxz * (myy - eta) - myz * mxy) / (2.0 * det);
    let b = (myz * (mxx - eta) - mxz * mxy) / (2.0 * det);
    let r2 = a * a + b * b + mz;
    if r2 <= 0.0 || !r2.is_finite() {
        return Some(kasa);
    }
    let (cx, cy, r) = (cx0 + a, cy0 + b, r2.sqrt());
    let (rms, max) = circle_errors(&pts, cx, cy, r);
    // Never return a worse fit than the seed.
    if rms > kasa.rms_error * 1.5 {
        return Some(kasa);
    }
    Some(CircleFit {
        centre: (cx as f32, cy as f32),
        radius: r as f32,
        rms_error: rms,
        max_error: max,
    })
}

/// Cubic Bézier segment fitted to a polyline.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BezierFit {
    pub p0: (f32, f32),
    pub p1: (f32, f32),
    pub p2: (f32, f32),
    pub p3: (f32, f32),
    pub max_error: f32,
    pub rms_error: f32,
}

impl BezierFit {
    /// Producer invariants: control points finite and
    /// within the curve coordinate cap, errors finite and
    /// non-negative.
    fn honest(&self) -> bool {
        [self.p0, self.p1, self.p2, self.p3].iter().all(|p| {
            p.0.is_finite()
                && p.1.is_finite()
                && p.0.abs() <= MAX_CURVE_COORD
                && p.1.abs() <= MAX_CURVE_COORD
        }) && self.max_error.is_finite()
            && self.max_error >= 0.0
            && self.rms_error.is_finite()
            && self.rms_error >= 0.0
    }
    /// Point at `t` in `0..=1`; out-of-range `t` or a
    /// forged fit reads `(NaN, NaN)`, never a clamped
    /// endpoint (proof20).
    pub fn point_at(&self, t: f32) -> (f32, f32) {
        if !self.honest() || !(0.0..=1.0).contains(&t) {
            return (f32::NAN, f32::NAN);
        }
        let t = t as f64;
        let u = 1.0 - t;
        let (b0, b1, b2, b3) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
        (
            (b0 * self.p0.0 as f64
                + b1 * self.p1.0 as f64
                + b2 * self.p2.0 as f64
                + b3 * self.p3.0 as f64) as f32,
            (b0 * self.p0.1 as f64
                + b1 * self.p1.1 as f64
                + b2 * self.p2.1 as f64
                + b3 * self.p3.1 as f64) as f32,
        )
    }
    /// Sample `count` points along the curve (endpoints
    /// included). Counts outside `2..=MAX_POLYLINE_POINTS`
    /// or a forged fit yield an empty refusal, never a
    /// clamped count (proof20).
    pub fn sample(&self, count: usize) -> Vec<(f32, f32)> {
        if !self.honest() || !(2..=MAX_POLYLINE_POINTS).contains(&count) {
            return Vec::new();
        }
        (0..count)
            .map(|i| self.point_at(i as f32 / (count - 1) as f32))
            .collect()
    }
}

/// Schneider's least-squares cubic Bézier fit: endpoints fixed
/// to the polyline ends, end tangents from the end chords,
/// chord-length parameterisation refined by Newton iterations.
/// `None` for fewer than 2 points or a degenerate (zero-length)
/// polyline.
pub fn fit_bezier_cubic(points: &[(f32, f32)]) -> Option<BezierFit> {
    let pts = sanitise_points(points)?;
    if pts.len() < 2 {
        return None;
    }
    if pts.len() == 2 {
        let p0 = (pts[0].0 as f32, pts[0].1 as f32);
        let p3 = (pts[1].0 as f32, pts[1].1 as f32);
        let lerp = |t: f64| {
            (
                (pts[0].0 + (pts[1].0 - pts[0].0) * t) as f32,
                (pts[0].1 + (pts[1].1 - pts[0].1) * t) as f32,
            )
        };
        return Some(BezierFit {
            p0,
            p1: lerp(1.0 / 3.0),
            p2: lerp(2.0 / 3.0),
            p3,
            max_error: 0.0,
            rms_error: 0.0,
        });
    }
    // Chord-length parameterisation.
    let mut u = vec![0.0f64; pts.len()];
    for i in 1..pts.len() {
        u[i] = u[i - 1] + (pts[i].0 - pts[i - 1].0).hypot(pts[i].1 - pts[i - 1].1);
    }
    let total = u[pts.len() - 1];
    if total <= 1e-12 {
        return None;
    }
    for v in &mut u {
        *v /= total;
    }
    let unit = |a: (f64, f64), b: (f64, f64)| -> (f64, f64) {
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let len = dx.hypot(dy).max(1e-12);
        (dx / len, dy / len)
    };
    let t0 = unit(pts[0], pts[1]);
    let t3 = unit(pts[pts.len() - 1], pts[pts.len() - 2]);
    let mut fit = bezier_least_squares(&pts, &u, t0, t3)?;
    // Newton reparameterisation rounds.
    for _ in 0..4 {
        let mut changed = false;
        for i in 1..pts.len() - 1 {
            let refined = bezier_newton(&fit, pts[i], u[i]);
            if (refined - u[i]).abs() > 1e-6 {
                changed = true;
            }
            u[i] = refined;
        }
        fit = bezier_least_squares(&pts, &u, t0, t3)?;
        if !changed {
            break;
        }
    }
    // Error at the fitted parameters.
    let (mut sum_sq, mut max_err) = (0.0f64, 0.0f64);
    for (i, p) in pts.iter().enumerate() {
        let q = fit.point_at(u[i] as f32);
        let err = (q.0 as f64 - p.0).hypot(q.1 as f64 - p.1);
        sum_sq += err * err;
        max_err = max_err.max(err);
    }
    fit.max_error = max_err as f32;
    fit.rms_error = (sum_sq / pts.len() as f64).sqrt() as f32;
    Some(fit)
}

fn bezier_least_squares(
    pts: &[(f64, f64)],
    u: &[f64],
    t0: (f64, f64),
    t3: (f64, f64),
) -> Option<BezierFit> {
    // Solve for alpha_l, alpha_r with P1 = P0 + alpha_l * t0,
    // P2 = P3 + alpha_r * t3 (Schneider's formulation).
    let p0 = pts[0];
    let p3 = pts[pts.len() - 1];
    let (mut c00, mut c01, mut c11, mut x0, mut x1) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for (i, p) in pts.iter().enumerate() {
        let t = u[i];
        let v = 1.0 - t;
        let b0 = v * v * v;
        let b1 = 3.0 * v * v * t;
        let b2 = 3.0 * v * t * t;
        let b3 = t * t * t;
        let a0 = (t0.0 * b1, t0.1 * b1);
        let a1 = (t3.0 * b2, t3.1 * b2);
        let tmp = (
            p.0 - (b0 + b1) * p0.0 - (b2 + b3) * p3.0,
            p.1 - (b0 + b1) * p0.1 - (b2 + b3) * p3.1,
        );
        c00 += a0.0 * a0.0 + a0.1 * a0.1;
        c01 += a0.0 * a1.0 + a0.1 * a1.1;
        c11 += a1.0 * a1.0 + a1.1 * a1.1;
        x0 += a0.0 * tmp.0 + a0.1 * tmp.1;
        x1 += a1.0 * tmp.0 + a1.1 * tmp.1;
    }
    let det = c00 * c11 - c01 * c01;
    let chord = (p3.0 - p0.0).hypot(p3.1 - p0.1);
    let (alpha_l, alpha_r) = if det.abs() > 1e-18 {
        let al = (x0 * c11 - x1 * c01) / det;
        let ar = (c00 * x1 - c01 * x0) / det;
        if al > 0.0 && ar > 0.0 && al.is_finite() && ar.is_finite() {
            (al, ar)
        } else {
            (chord / 3.0, chord / 3.0)
        }
    } else {
        (chord / 3.0, chord / 3.0)
    };
    Some(BezierFit {
        p0: (p0.0 as f32, p0.1 as f32),
        p1: (
            (p0.0 + alpha_l * t0.0) as f32,
            (p0.1 + alpha_l * t0.1) as f32,
        ),
        p2: (
            (p3.0 + alpha_r * t3.0) as f32,
            (p3.1 + alpha_r * t3.1) as f32,
        ),
        p3: (p3.0 as f32, p3.1 as f32),
        max_error: 0.0,
        rms_error: 0.0,
    })
}

fn bezier_newton(fit: &BezierFit, p: (f64, f64), u: f64) -> f64 {
    // One Newton step for min_u |B(u) - p|².
    let ctrl = [
        (fit.p0.0 as f64, fit.p0.1 as f64),
        (fit.p1.0 as f64, fit.p1.1 as f64),
        (fit.p2.0 as f64, fit.p2.1 as f64),
        (fit.p3.0 as f64, fit.p3.1 as f64),
    ];
    let v = 1.0 - u;
    let b = [v * v * v, 3.0 * v * v * u, 3.0 * v * u * u, u * u * u];
    let q = (
        (0..4).map(|i| b[i] * ctrl[i].0).sum::<f64>(),
        (0..4).map(|i| b[i] * ctrl[i].1).sum::<f64>(),
    );
    // First and second derivatives.
    let d1 = (
        3.0 * (v * v * (ctrl[1].0 - ctrl[0].0)
            + 2.0 * v * u * (ctrl[2].0 - ctrl[1].0)
            + u * u * (ctrl[3].0 - ctrl[2].0)),
        3.0 * (v * v * (ctrl[1].1 - ctrl[0].1)
            + 2.0 * v * u * (ctrl[2].1 - ctrl[1].1)
            + u * u * (ctrl[3].1 - ctrl[2].1)),
    );
    let d2 = (
        6.0 * (v * (ctrl[2].0 - 2.0 * ctrl[1].0 + ctrl[0].0)
            + u * (ctrl[3].0 - 2.0 * ctrl[2].0 + ctrl[1].0)),
        6.0 * (v * (ctrl[2].1 - 2.0 * ctrl[1].1 + ctrl[0].1)
            + u * (ctrl[3].1 - 2.0 * ctrl[2].1 + ctrl[1].1)),
    );
    let diff = (q.0 - p.0, q.1 - p.1);
    let numerator = diff.0 * d1.0 + diff.1 * d1.1;
    let denominator = d1.0 * d1.0 + d1.1 * d1.1 + diff.0 * d2.0 + diff.1 * d2.1;
    if denominator.abs() <= 1e-18 {
        return u;
    }
    (u - numerator / denominator).clamp(0.0, 1.0)
}

/// Seeded jitter helper for tests/previews: perturb points by
/// up to `amount` px deterministically. (Also the module's one
/// sanctioned use of randomness — everything else is exact.)
pub fn jitter_points(points: &[(f32, f32)], amount: f32, seed: u64) -> Option<Vec<(f32, f32)>> {
    if !(0.0..=1.0e4).contains(&amount) {
        return None;
    }
    let pts = sanitise_points(points)?;
    let mut rng = Rng::new(seed);
    Some(
        pts.iter()
            .map(|&(x, y)| {
                (
                    x as f32 + (rng.next_f32() * 2.0 - 1.0) * amount,
                    y as f32 + (rng.next_f32() * 2.0 - 1.0) * amount,
                )
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grey(v: u32) -> u32 {
        0xff00_0000 | (v << 16) | (v << 8) | v
    }

    fn canvas_from(w: u32, h: u32, f: impl Fn(u32, u32) -> u32) -> Canvas {
        let mut pixels = Vec::new();
        for y in 0..h {
            for x in 0..w {
                pixels.push(f(x, y));
            }
        }
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    /// White disc on black.
    fn disc(size: u32, radius: f32) -> Canvas {
        let c = size as f32 / 2.0;
        canvas_from(size, size, |x, y| {
            if (x as f32 - c).hypot(y as f32 - c) <= radius {
                grey(255)
            } else {
                grey(0)
            }
        })
    }

    #[test]
    fn gradient_of_ramp_is_constant() {
        let canvas = canvas_from(64, 16, |x, _| grey(x * 4));
        let grad = gradient_field(&canvas, 1.0).unwrap();
        let m = grad.magnitude_at(32, 8);
        // Ramp slope: 4/255 per pixel.
        assert!((m - 4.0 / 255.0).abs() < 0.002, "m={m}");
        assert!(grad.gx[8 * 64 + 32] > 0.0);
        assert!(grad.gy[8 * 64 + 32].abs() < 1e-6);
    }

    #[test]
    fn canny_finds_step_edge_as_thin_chain() {
        let canvas = canvas_from(64, 64, |x, _| if x >= 32 { grey(255) } else { grey(0) });
        let result = canny_detect(&canvas, 1.0, 0.05, 0.15).unwrap();
        assert!(result.edge_count >= 50, "{}", result.edge_count);
        // Thin: at most ~2 columns of edges.
        assert!(result.edge_count <= 64 * 3, "{}", result.edge_count);
        assert!(result.longest_chain >= 50);
        for y in 0..64 {
            for x in 0..64 {
                if result.edges[y * 64 + x] {
                    assert!((30..=34).contains(&x), "edge at x={x}");
                }
            }
        }
        let report = canny_report(&canvas, 1.0, 0.05, 0.15).unwrap();
        assert!(report.edge_fraction > 0.0 && report.edge_fraction < 0.1);
        assert!(report.max_magnitude > 0.15);
    }

    #[test]
    fn canny_flat_canvas_has_no_edges() {
        let canvas = Canvas::new(32, 32, grey(128));
        let result = canny_detect(&canvas, 1.0, 0.05, 0.15).unwrap();
        assert_eq!(result.edge_count, 0);
        assert_eq!(result.longest_chain, 0);
    }

    #[test]
    fn hysteresis_links_weak_to_strong_only() {
        // Strong at (0,0), weak chain to (4,0), isolated weak at (4,4).
        let mut suppressed = vec![0.0f32; 25];
        suppressed[0] = 1.0;
        for x in 1..5 {
            suppressed[x] = 0.1;
        }
        suppressed[4 * 5 + 4] = 0.1;
        let edges = hysteresis(&suppressed, 5, 5, 0.05, 0.5);
        assert!(edges[..5].iter().all(|&e| e));
        assert!(!edges[24]);
    }

    #[test]
    fn structure_tensor_orientation_and_coherence() {
        // Vertical stripes: gradients horizontal, coherent.
        let canvas = canvas_from(
            64,
            64,
            |x, _| if (x / 4) % 2 == 0 { grey(255) } else { grey(0) },
        );
        let tensor = structure_tensor(&canvas, 1.0, 2.0).unwrap();
        let coh = tensor.coherence_at(32, 32);
        assert!(coh > 0.7, "coh={coh}");
        let report = tensor_report(&canvas, 1.0, 2.0).unwrap();
        assert!(report.mean_coherence > 0.4);
        assert!(report.mean_energy > 0.0);
        // Flat canvas: no energy, no corner.
        let flat = Canvas::new(16, 16, grey(90));
        let report = tensor_report(&flat, 1.0, 2.0).unwrap();
        assert!(report.max_cornerness < 1e-9);
        assert_eq!(report.strongest_corner, None);
    }

    #[test]
    fn tensor_cornerness_peaks_at_corner() {
        // Bright quadrant: corner at centre.
        let canvas = canvas_from(64, 64, |x, y| {
            if x >= 32 && y >= 32 {
                grey(255)
            } else {
                grey(0)
            }
        });
        let tensor = structure_tensor(&canvas, 1.0, 2.0).unwrap();
        let corner = tensor.cornerness_at(32, 32);
        let edge = tensor.cornerness_at(32, 8);
        assert!(corner > edge * 4.0, "corner={corner} edge={edge}");
    }

    #[test]
    fn edt_exact_on_simple_mask() {
        // 5x5, foreground = centre column x=2.
        let mut mask = vec![false; 25];
        for y in 0..5 {
            mask[y * 5 + 2] = true;
        }
        let field =
            exact_distance_transform(&mask, 5, 5, DistanceSide::BackgroundToForeground).unwrap();
        assert_eq!(field.at(2, 2), 0.0);
        assert_eq!(field.at(0, 2), 2.0);
        assert_eq!(field.at(4, 0), 2.0);
        // Foreground-to-background: centre column is 1 from bg.
        let inside =
            exact_distance_transform(&mask, 5, 5, DistanceSide::ForegroundToBackground).unwrap();
        assert_eq!(inside.at(2, 2), 1.0);
        assert_eq!(inside.at(0, 0), 0.0);
    }

    #[test]
    fn edt_diagonal_is_euclidean_not_chamfer() {
        // Single foreground pixel at origin of 8x8.
        let mut mask = vec![false; 64];
        mask[0] = true;
        let exact =
            exact_distance_transform(&mask, 8, 8, DistanceSide::BackgroundToForeground).unwrap();
        assert!((exact.at(3, 4) - 5.0).abs() < 1e-5);
        assert!((exact.at(7, 7) - (98.0f32).sqrt()).abs() < 1e-4);
        let chamfer = chamfer_distance(&mask, 8, 8, DistanceSide::BackgroundToForeground).unwrap();
        // Chamfer approximates within 10%.
        for i in 0..64 {
            let (e, c) = (exact.distances[i], chamfer.distances[i]);
            assert!((e - c).abs() <= 0.1 * e + 0.01, "i={i} e={e} c={c}");
        }
    }

    #[test]
    fn edt_empty_target_is_infinite() {
        let mask = vec![true; 16];
        let field =
            exact_distance_transform(&mask, 4, 4, DistanceSide::ForegroundToBackground).unwrap();
        assert!(field.distances.iter().all(|d| d.is_infinite()));
        assert_eq!(field.max_finite(), 0.0);
    }

    #[test]
    fn signed_distance_signs() {
        let canvas = disc(64, 16.0);
        let mask = threshold_mask(&canvas, 0.5).unwrap();
        let sdf = signed_distance(&mask, 64, 64).unwrap();
        assert!(sdf.at(32, 32) > 12.0, "{}", sdf.at(32, 32));
        assert!(sdf.at(0, 0) < -12.0);
        let report = distance_report(&canvas, 0.5).unwrap();
        assert!(report.max_inside_distance > 12.0);
        assert!(report.deepest.is_some());
        assert!(report.medial_points > 0);
        assert!(report.foreground_fraction > 0.1 && report.foreground_fraction < 0.4);
    }

    #[test]
    fn nearest_seed_labels_partition() {
        let labels = nearest_seed_labels(&[(4.0, 4.0), (27.0, 4.0), (16.0, 27.0)], 32, 32).unwrap();
        assert_eq!(labels[4 * 32 + 4], 0);
        assert_eq!(labels[4 * 32 + 27], 1);
        assert_eq!(labels[27 * 32 + 16], 2);
        let areas = label_areas(&labels, 3);
        assert_eq!(areas.iter().sum::<usize>(), 32 * 32);
        assert!(areas.iter().all(|&a| a > 100));
        // Brute-force check on a sample of pixels.
        let seeds = [(4.0f32, 4.0f32), (27.0, 4.0), (16.0, 27.0)];
        for y in (0..32).step_by(3) {
            for x in (0..32).step_by(3) {
                let mut best = 0;
                let mut best_d = f32::INFINITY;
                for (i, s) in seeds.iter().enumerate() {
                    let d = (x as f32 - s.0).hypot(y as f32 - s.1);
                    if d < best_d {
                        best_d = d;
                        best = i;
                    }
                }
                assert_eq!(labels[y * 32 + x] as usize, best, "at {x},{y}");
            }
        }
        assert!(nearest_seed_labels(&[], 8, 8).is_none());
        assert!(nearest_seed_labels(&[(f32::NAN, 0.0)], 8, 8).is_none());
    }

    #[test]
    fn distance_outline_paints_halo() {
        let canvas = disc(64, 12.0);
        let out = distance_outline(&canvas, 0.5, 6.0, 0xffff_0000).unwrap();
        // Just outside the disc should gain red; far corner not.
        let near = out.pixels[32 * 64 + 47];
        assert!((near >> 16) & 0xff > 40, "{near:08x}");
        assert_eq!(out.pixels[0], grey(0));
        // Interior unchanged.
        assert_eq!(out.pixels[32 * 64 + 32], grey(255));
    }

    #[test]
    fn mean_shift_two_colour_regions() {
        let canvas = canvas_from(48, 48, |x, _| if x < 24 { grey(30) } else { grey(220) });
        let spec = MeanShiftSpec {
            spatial: 6.0,
            range: 0.2,
            ..Default::default()
        };
        let result = mean_shift_segment(&canvas, spec).unwrap();
        assert_eq!(result.regions.len(), 2, "{:?}", result.regions);
        assert_ne!(result.labels[24 * 48 + 4], result.labels[24 * 48 + 44]);
        let report = mean_shift_report(&canvas, spec).unwrap();
        assert_eq!(report.region_count, 2);
        assert!(report.largest_region_fraction > 0.4);
        let poster = result.to_canvas().unwrap();
        assert_eq!(poster.width, 48);
    }

    #[test]
    fn mean_shift_flat_is_one_region() {
        let canvas = Canvas::new(24, 24, grey(100));
        let result = mean_shift_segment(&canvas, MeanShiftSpec::default()).unwrap();
        assert_eq!(result.regions.len(), 1);
        assert_eq!(result.regions[0].pixels, 24 * 24);
    }

    #[test]
    fn glcm_flat_vs_checkerboard() {
        let flat = Canvas::new(32, 32, grey(128));
        let flat_feats = glcm_report(&flat, 16, 1).unwrap().mean;
        assert!(flat_feats.contrast.abs() < 1e-9);
        assert!(flat_feats.energy > 0.99);
        assert!(flat_feats.entropy.abs() < 1e-9);
        let checker = canvas_from(
            32,
            32,
            |x, y| {
                if (x + y) % 2 == 0 {
                    grey(255)
                } else {
                    grey(0)
                }
            },
        );
        let checker_feats = glcm_report(&checker, 16, 1).unwrap().mean;
        assert!(checker_feats.contrast > 50.0);
        assert!(checker_feats.entropy > 0.5);
        let d = glcm_feature_distance(&flat_feats, &checker_feats);
        assert!(d > 1.0);
        assert_eq!(glcm_feature_distance(&flat_feats, &flat_feats), 0.0);
        assert!(glcm(&flat, 16, 0, 0).is_none());
    }

    #[test]
    fn glcm_matrix_normalised_symmetric() {
        let canvas = disc(48, 14.0);
        let m = glcm(&canvas, 8, 1, 0).unwrap();
        let sum: f64 = m.matrix.iter().sum();
        assert!((sum - 1.0).abs() < 1e-9);
        for i in 0..8 {
            for j in 0..8 {
                assert!((m.matrix[i * 8 + j] - m.matrix[j * 8 + i]).abs() < 1e-12);
            }
        }
    }

    #[test]
    fn lbp_uniform_bins_and_descriptor() {
        assert_eq!(lbp_uniform_bin(0b0000_0000), 0);
        assert_eq!(lbp_uniform_bin(0b1111_1111), 8);
        assert_eq!(lbp_uniform_bin(0b0000_1111), 4);
        assert_eq!(lbp_uniform_bin(0b0101_0101), 9);
        assert_eq!(lbp_transitions(0b0101_0101), 8);
        let flat = Canvas::new(32, 32, grey(77));
        let desc = lbp_descriptor(&flat).unwrap();
        // Flat: every neighbour >= centre, code 255, bin 8.
        assert!(desc.uniform_histogram[8] > 0.99);
        assert!(desc.uniform_fraction > 0.99);
        let checker = canvas_from(
            32,
            32,
            |x, y| {
                if (x + y) % 2 == 0 {
                    grey(255)
                } else {
                    grey(0)
                }
            },
        );
        let checker_desc = lbp_descriptor(&checker).unwrap();
        assert!(lbp_distance(&desc, &checker_desc) > 0.5);
        assert!(lbp_canvas(&checker).is_some());
        assert!(lbp_code(&flat, 5, 5).unwrap() == 255);
        assert!(lbp_code(&flat, 99, 5).is_none());
    }

    #[test]
    fn snake_shrinks_onto_disc() {
        let canvas = disc(96, 24.0);
        let initial = snake_circle((48.0, 48.0), 38.0, 40).unwrap();
        let result = snake_fit(&canvas, &initial, SnakeSpec::default()).unwrap();
        // Mean radius should approach the disc radius (24).
        let mean_r: f32 = result
            .points
            .iter()
            .map(|p| (p.0 - 48.0).hypot(p.1 - 48.0))
            .sum::<f32>()
            / result.points.len() as f32;
        assert!((mean_r - 24.0).abs() < 5.0, "mean_r={mean_r}");
        assert!(result.area() > 800.0);
    }

    #[test]
    fn snake_rejects_hostile_input() {
        let canvas = disc(32, 8.0);
        assert!(snake_fit(&canvas, &[(0.0, 0.0), (1.0, 1.0)], SnakeSpec::default()).is_none());
        assert!(snake_fit(
            &canvas,
            &[(0.0, 0.0), (f32::NAN, 1.0), (2.0, 2.0)],
            SnakeSpec::default()
        )
        .is_none());
        assert!(snake_circle((0.0, 0.0), 5.0, 2).is_none());
    }

    #[test]
    fn chan_vese_segments_disc() {
        let canvas = disc(64, 18.0);
        let result = chan_vese_segment(&canvas, ChanVeseSpec::default()).unwrap();
        assert!(result.foreground[32 * 64 + 32]);
        assert!(!result.foreground[0]);
        assert!(result.mean_inside > 0.8, "{}", result.mean_inside);
        assert!(result.mean_outside < 0.2);
        // Disc area fraction: pi*18^2/64^2 ~= 0.248.
        assert!(
            (result.foreground_fraction - 0.248).abs() < 0.06,
            "{}",
            result.foreground_fraction
        );
        assert!(result.boundary_length > 40);
        assert!(result.to_canvas().is_some());
    }

    #[test]
    fn chan_vese_inverted_disc() {
        // Dark disc on bright ground: inside mean below outside.
        let c = 32.0f32;
        let canvas = canvas_from(64, 64, |x, y| {
            if (x as f32 - c).hypot(y as f32 - c) <= 16.0 {
                grey(20)
            } else {
                grey(235)
            }
        });
        let result = chan_vese_segment(&canvas, ChanVeseSpec::default()).unwrap();
        assert!(result.mean_inside < result.mean_outside);
        assert!(result.foreground_fraction > 0.1 && result.foreground_fraction < 0.4);
    }

    #[test]
    fn rdp_simplifies_and_keeps_endpoints() {
        // Straight line with tiny jitter: 2 points at eps 1.
        let line: Vec<(f32, f32)> = (0..50).map(|i| (i as f32, (i % 2) as f32 * 0.1)).collect();
        let kept = rdp_simplify(&line, 1.0).unwrap();
        assert_eq!(kept, vec![0, 49]);
        // A spike survives.
        let mut spike = line.clone();
        spike[25].1 = 20.0;
        let kept = rdp_simplify(&spike, 1.0).unwrap();
        assert!(kept.contains(&25));
        assert_eq!(kept.first(), Some(&0));
        assert_eq!(kept.last(), Some(&49));
    }

    #[test]
    fn rdp_closed_ring() {
        let ring: Vec<(f32, f32)> = (0..128)
            .map(|i| {
                let t = i as f32 / 128.0 * std::f32::consts::TAU;
                (50.0 + 40.0 * t.cos(), 50.0 + 40.0 * t.sin())
            })
            .collect();
        let kept = rdp_simplify_closed(&ring, 1.0).unwrap();
        assert!(kept.len() >= 8 && kept.len() < 64, "{}", kept.len());
        let simplified: Vec<(f32, f32)> = kept.iter().map(|&i| ring[i]).collect();
        let area = signed_polygon_area(&simplified).abs();
        let expected = std::f32::consts::PI * 1600.0;
        assert!((area - expected).abs() / expected < 0.05, "area={area}");
    }

    #[test]
    fn visvalingam_reduces_to_target() {
        let pts: Vec<(f32, f32)> = (0..100)
            .map(|i| (i as f32, (i as f32 * 0.2).sin() * 10.0))
            .collect();
        let kept = visvalingam_simplify(&pts, 12).unwrap();
        assert_eq!(kept.len(), 12);
        assert_eq!(kept.first(), Some(&0));
        assert_eq!(kept.last(), Some(&99));
        assert!(kept.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn fit_line_tls_recovers_direction() {
        let pts: Vec<(f32, f32)> = (0..50).map(|i| (i as f32, 2.0 * i as f32 + 3.0)).collect();
        let fit = fit_line_tls(&pts).unwrap();
        let expected = (1.0f32 / 5.0f32.sqrt(), 2.0 / 5.0f32.sqrt());
        let dot = (fit.direction.0 * expected.0 + fit.direction.1 * expected.1).abs();
        assert!(dot > 0.999, "dot={dot}");
        assert!(fit.rms_error < 1e-4);
        // Vertical line: TLS handles what y-on-x regression cannot.
        let vertical: Vec<(f32, f32)> = (0..20).map(|i| (7.0, i as f32)).collect();
        let fit = fit_line_tls(&vertical).unwrap();
        assert!(fit.direction.1.abs() > 0.999);
        assert!(fit_line_tls(&[(1.0, 1.0)]).is_none());
    }

    #[test]
    fn fit_circle_recovers_centre_and_radius() {
        let pts: Vec<(f32, f32)> = (0..72)
            .map(|i| {
                let t = i as f32 / 72.0 * std::f32::consts::TAU;
                (30.0 + 12.0 * t.cos(), 40.0 + 12.0 * t.sin())
            })
            .collect();
        for fit in [
            fit_circle_kasa(&pts).unwrap(),
            fit_circle_taubin(&pts).unwrap(),
        ] {
            assert!((fit.centre.0 - 30.0).abs() < 0.05, "{fit:?}");
            assert!((fit.centre.1 - 40.0).abs() < 0.05);
            assert!((fit.radius - 12.0).abs() < 0.05);
            assert!(fit.rms_error < 0.01);
        }
        // Short noisy arc: Taubin should not be worse than Kasa
        // by much, and both stay finite.
        let arc: Vec<(f32, f32)> = (0..20)
            .map(|i| {
                let t = i as f32 / 19.0 * 0.9;
                (50.0 * t.cos(), 50.0 * t.sin())
            })
            .collect();
        let jittered = jitter_points(&arc, 0.05, 42).unwrap();
        let kasa = fit_circle_kasa(&jittered).unwrap();
        let taubin = fit_circle_taubin(&jittered).unwrap();
        assert!(kasa.radius.is_finite() && taubin.radius.is_finite());
        assert!((taubin.radius - 50.0).abs() < 5.0, "{taubin:?}");
        assert!(fit_circle_kasa(&[(0.0, 0.0), (1.0, 0.0)]).is_none());
    }

    #[test]
    fn fit_bezier_tracks_quarter_circle() {
        let pts: Vec<(f32, f32)> = (0..33)
            .map(|i| {
                let t = i as f32 / 32.0 * std::f32::consts::FRAC_PI_2;
                (100.0 * t.cos(), 100.0 * t.sin())
            })
            .collect();
        let fit = fit_bezier_cubic(&pts).unwrap();
        assert_eq!(fit.p0, pts[0]);
        assert!((fit.p3.1 - 100.0).abs() < 0.1);
        assert!(fit.max_error < 1.0, "max_error={}", fit.max_error);
        let samples = fit.sample(17);
        assert_eq!(samples.len(), 17);
        for s in &samples {
            let r = s.0.hypot(s.1);
            assert!((r - 100.0).abs() < 1.5, "r={r}");
        }
        assert!(fit_bezier_cubic(&[(1.0, 1.0)]).is_none());
        assert!(fit_bezier_cubic(&[(1.0, 1.0), (1.0, 1.0), (1.0, 1.0)]).is_none());
    }

    #[test]
    fn polyline_metrics() {
        let square = vec![(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)];
        assert_eq!(signed_polygon_area(&square).abs(), 100.0);
        assert_eq!(polyline_length(&square, true), 40.0);
        assert_eq!(polyline_length(&square, false), 30.0);
        let curvature = polyline_curvature(&square, true).unwrap();
        assert!(curvature.iter().all(|&c| c > 0.0));
        let straight = vec![(0.0, 0.0), (1.0, 0.0), (2.0, 0.0)];
        let curvature = polyline_curvature(&straight, false).unwrap();
        assert_eq!(curvature[1], 0.0);
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        let canvas = Canvas::new(8, 8, grey(0));
        // Non-finite parameters refuse (proof18).
        assert!(canny_detect(&canvas, f32::NAN, f32::INFINITY, f32::NAN).is_none());
        assert!(structure_tensor(&canvas, f32::INFINITY, f32::NAN).is_none());
        assert!(glcm_report(&canvas, 0, 0).is_none());
        assert!(mean_shift_segment(
            &canvas,
            MeanShiftSpec {
                spatial: f32::NAN,
                range: f32::INFINITY,
                kernel: MeanShiftKernel::Epanechnikov,
                max_iterations: u32::MAX,
                merge_spatial: -5.0,
                merge_range: f32::NAN,
            }
        )
        .is_none());
        // Inconsistent canvas refused everywhere.
        let bad = Canvas {
            width: 10,
            height: 10,
            pixels: vec![0; 3],
        };
        assert!(canny_detect(&bad, 1.0, 0.1, 0.2).is_none());
        assert!(gradient_field(&bad, 1.0).is_none());
        assert!(glcm_report(&bad, 16, 1).is_none());
        assert!(lbp_descriptor(&bad).is_none());
        assert!(chan_vese_segment(&bad, ChanVeseSpec::default()).is_none());
        assert!(distance_report(&bad, 0.5).is_none());
        // Mismatched masks / point sets.
        assert!(
            exact_distance_transform(&[true; 3], 2, 2, DistanceSide::ForegroundToBackground)
                .is_none()
        );
        assert!(rdp_simplify(&[(f32::NAN, 0.0), (1.0, 1.0)], 1.0).is_none());
        assert!(fit_line_tls(&[(0.0, 0.0), (f32::INFINITY, 1.0)]).is_none());
        assert!(hysteresis(&[1.0], 100, 100, 0.1, 0.2).iter().all(|&e| !e));
    }

    #[test]
    fn jitter_is_deterministic() {
        let pts = vec![(1.0, 2.0), (3.0, 4.0)];
        assert_eq!(
            jitter_points(&pts, 1.0, 7).unwrap(),
            jitter_points(&pts, 1.0, 7).unwrap()
        );
        assert_ne!(
            jitter_points(&pts, 1.0, 7).unwrap(),
            jitter_points(&pts, 1.0, 8).unwrap()
        );
    }
}
