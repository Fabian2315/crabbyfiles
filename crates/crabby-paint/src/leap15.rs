//! Leap-15 depth: guided/joint edge-preserving filtering,
//! Poisson-disk sampling and weighted stippling, Retinex
//! illumination/reflectance separation, Gabor texture
//! analysis, Bayer demosaicing and sensor correction, and
//! phase-correlation registration with LSB steganography
//! audit.
//!
//! What was already here and is deliberately *not* repeated:
//! plain bilateral / anisotropic diffusion / Kuwahara
//! (`filters`), non-local means and TV denoise (`restore`),
//! marching-squares contours (`contour`), colour-vision
//! simulation and contrast audit (`access`), perceptual
//! hashes and CLAHE (`analyze`), morphological
//! reconstruction and skeletonisation (`morphology`), and
//! template-matching registration (`register`). This module
//! adds the neighbouring classical families those modules
//! do not cover:
//!
//! - **Guided filtering** (He, Sun & Tang): O(1)-per-pixel
//!   box-filter local linear model `q = a*I + b` fitted
//!   against a guidance image, plus joint/cross bilateral
//!   filtering (range weights from a second image),
//!   guided feathering of a mask against the canvas, and
//!   detail enhancement from a guided base layer.
//! - **Poisson-disk sampling** (Bridson): blue-noise point
//!   sets with a guaranteed minimum spacing, variable-radius
//!   sampling driven by image darkness, and weighted
//!   stippling by Lloyd relaxation of Voronoi cells under a
//!   density field (Secord), rendered back to a canvas.
//! - **Retinex**: single- and multi-scale Retinex (SSR/MSR)
//!   with colour restoration (MSRCR, Jobson–Rahman–Woodell),
//!   separating a smooth illumination field from reflectance.
//! - **Gabor texture analysis**: quadrature Gabor kernels
//!   over scale/orientation banks, magnitude/phase response
//!   fields, dominant orientation/scale estimation, and
//!   texture feature vectors with a normalised distance.
//! - **Camera pipeline**: Bayer mosaicing and demosaicing
//!   (bilinear and Malvar–He–Cutler gradient-corrected),
//!   hot/dead-pixel detection and correction, flat-field
//!   and vignette-gain correction, and lateral chromatic-
//!   aberration channel resampling.
//! - **Phase correlation** (Kuglin–Hines) translation
//!   estimation via the normalised cross-power spectrum,
//!   with sub-pixel peak refinement, and **LSB
//!   steganography**: framed embed/extract with a CRC-32
//!   check, capacity planning, and a chi-square
//!   pairs-of-values audit for hidden LSB payloads.
//!
//! Hostile-input rules, as elsewhere in the crate: canvases
//! must be consistent, every dimension/count/work product is
//! capped and checked before allocation, non-finite
//! parameters are refused or sanitised, randomised steps are
//! deterministic for a given seed, and no function panics on
//! untrusted input (all indexing is bounds-derived, all
//! arithmetic that can overflow is checked or saturating).

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Most pixels in any Leap-15 canvas operation.
pub const MAX_LEAP15_PIXELS: usize = 4_194_304;
/// Largest guided/joint filter radius.
pub const MAX_GUIDED_RADIUS: u32 = 256;
/// Most Poisson-disk / stipple points.
pub const MAX_SAMPLE_POINTS: usize = 65_536;
/// Most Lloyd relaxation iterations for stippling.
pub const MAX_LLOYD_ITERATIONS: u32 = 512;
/// Most Retinex scales.
pub const MAX_RETINEX_SCALES: usize = 8;
/// Largest Gabor kernel side.
pub const MAX_GABOR_KERNEL: u32 = 63;
/// Most Gabor bank orientations / scales.
pub const MAX_GABOR_ORIENTATIONS: usize = 16;
/// Most Gabor bank scales.
pub const MAX_GABOR_SCALES: usize = 8;
/// Most pixels in a phase-correlation FFT (padded square).
pub const MAX_PHASE_PIXELS: usize = 1_048_576;
/// Most payload bytes in an LSB embed/extract.
pub const MAX_STEGO_BYTES: usize = 1_048_576;
/// Most hot/dead pixels reported by sensor audit.
pub const MAX_SENSOR_DEFECTS: usize = 65_536;

// ---------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------

/// Deterministic xorshift64* RNG (same family as the other
/// seeded modules; a zero seed is remapped so the state can
/// never stick at zero).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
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
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform in `0..n` (`n == 0` yields 0).
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
    /// Uniform in `0.0..1.0`.
    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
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

fn alpha(px: u32) -> u32 {
    (px >> 24) & 0xff
}

fn pack(a: u32, c: [f32; 3]) -> u32 {
    // Alpha 0 is canonical transparent: stored RGB under
    // it is invisible and must not be emitted (proof16).
    if a & 0xff == 0 {
        return 0;
    }
    let q = |v: f32| -> u32 {
        if v.is_finite() {
            (v.clamp(0.0, 1.0) * 255.0).round() as u32
        } else {
            0
        }
    };
    ((a & 0xff) << 24) | (q(c[0]) << 16) | (q(c[1]) << 8) | q(c[2])
}

fn luma(px: u32) -> f32 {
    let [r, g, b] = rgb(px);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// Validate a canvas: consistent and within the pixel cap.
/// Returns `(width, height, pixels)`.
fn checked(canvas: &Canvas, cap: usize) -> Option<(usize, usize, usize)> {
    if !is_consistent_canvas(canvas) {
        return None;
    }
    let n = (canvas.width as u64).checked_mul(canvas.height as u64)?;
    if n == 0 || n > cap as u64 {
        return None;
    }
    Some((canvas.width as usize, canvas.height as usize, n as usize))
}

/// Validate a field slice against a geometry.
fn checked_field(field: &[f32], w: usize, h: usize) -> bool {
    w.checked_mul(h).is_some_and(|n| n == field.len() && n > 0)
}

/// Clamp an index into `0..len` (`len` must be non-zero).
fn clamp_idx(v: i64, len: usize) -> usize {
    v.clamp(0, len.saturating_sub(1) as i64) as usize
}

/// Box mean of a field with the given radius, via a summed-
/// area table in `f64` so large flat regions stay exact.
/// Windows shrink at the borders (the mean is over the
/// clipped window), matching the guided-filter convention.
fn box_mean(field: &[f32], w: usize, h: usize, radius: usize) -> Option<Vec<f32>> {
    if !checked_field(field, w, h) {
        return None;
    }
    let sw = w.checked_add(1)?;
    let mut sat = vec![0f64; sw.checked_mul(h.checked_add(1)?)?];
    for y in 0..h {
        let mut row = 0f64;
        for x in 0..w {
            let v = field[y * w + x];
            row += if v.is_finite() { v as f64 } else { 0.0 };
            sat[(y + 1) * sw + x + 1] = sat[y * sw + x + 1] + row;
        }
    }
    let r = radius.min(w.max(h)) as i64;
    let mut out = vec![0f32; w * h];
    for y in 0..h {
        let y0 = (y as i64 - r).max(0) as usize;
        let y1 = ((y as i64 + r + 1).min(h as i64)) as usize;
        for x in 0..w {
            let x0 = (x as i64 - r).max(0) as usize;
            let x1 = ((x as i64 + r + 1).min(w as i64)) as usize;
            let sum = sat[y1 * sw + x1] - sat[y0 * sw + x1] - sat[y1 * sw + x0] + sat[y0 * sw + x0];
            let count = ((x1 - x0) * (y1 - y0)) as f64;
            out[y * w + x] = if count > 0.0 {
                (sum / count) as f32
            } else {
                0.0
            };
        }
    }
    Some(out)
}

/// Box mean in f64 end to end (guided-filter products of
/// large finite fields overflow f32 and were laundered
/// to a plausible zero field — proof17).
fn box_mean_f64(field: &[f64], w: usize, h: usize, radius: usize) -> Option<Vec<f64>> {
    if w.checked_mul(h).is_none_or(|n| n != field.len() || n == 0) {
        return None;
    }
    let sw = w.checked_add(1)?;
    let mut sat = vec![0f64; sw.checked_mul(h.checked_add(1)?)?];
    for y in 0..h {
        let mut row = 0f64;
        for x in 0..w {
            row += field[y * w + x];
            sat[(y + 1) * sw + x + 1] = sat[y * sw + x + 1] + row;
        }
    }
    let r = radius.min(w.max(h)) as i64;
    let mut out = vec![0f64; w * h];
    for y in 0..h {
        let y0 = (y as i64 - r).max(0) as usize;
        let y1 = ((y as i64 + r + 1).min(h as i64)) as usize;
        for x in 0..w {
            let x0 = (x as i64 - r).max(0) as usize;
            let x1 = ((x as i64 + r + 1).min(w as i64)) as usize;
            let sum = sat[y1 * sw + x1] - sat[y0 * sw + x1] - sat[y1 * sw + x0] + sat[y0 * sw + x0];
            out[y * w + x] = sum / ((x1 - x0) * (y1 - y0)) as f64;
        }
    }
    Some(out)
}

/// Separable Gaussian blur of a field (edge-clamped), sigma
/// in pixels. Radius is `ceil(3*sigma)`, capped.
/// Kernel-tap budget for one separable blur (both
/// passes). The pixel cap alone allowed 4M px x 2049
/// taps x 2 passes per blur, and Retinex multiplies that
/// by scales x channels (~4e11 taps at the caps).
const MAX_BLUR_TAPS: u64 = 268_435_456;

fn blur_taps(w: usize, h: usize, sigma: f32) -> u64 {
    // Callers validate sigma into 0.05..=512 first.
    let radius = ((3.0 * sigma).ceil() as usize).clamp(1, 1024);
    (w as u64)
        .saturating_mul(h as u64)
        .saturating_mul(2 * radius as u64 + 1)
        .saturating_mul(2)
}

fn gaussian_blur_field(field: &[f32], w: usize, h: usize, sigma: f32) -> Option<Vec<f32>> {
    if !checked_field(field, w, h) || !(0.05..=512.0).contains(&sigma) {
        return None;
    }
    if blur_taps(w, h, sigma) > MAX_BLUR_TAPS {
        return None;
    }
    let radius = ((3.0 * sigma).ceil() as usize).clamp(1, 1024);
    let mut kernel = Vec::with_capacity(radius * 2 + 1);
    let mut total = 0f64;
    for i in 0..=(radius * 2) {
        let d = i as f64 - radius as f64;
        let v = (-(d * d) / (2.0 * sigma as f64 * sigma as f64)).exp();
        kernel.push(v);
        total += v;
    }
    if total <= 0.0 || !total.is_finite() {
        return None;
    }
    for k in &mut kernel {
        *k /= total;
    }
    let clean: Vec<f32> = field
        .iter()
        .map(|v| if v.is_finite() { *v } else { 0.0 })
        .collect();
    let mut tmp = vec![0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut acc = 0f64;
            for (ki, k) in kernel.iter().enumerate() {
                let sx = clamp_idx(x as i64 + ki as i64 - radius as i64, w);
                acc += k * clean[y * w + sx] as f64;
            }
            tmp[y * w + x] = acc as f32;
        }
    }
    let mut out = vec![0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut acc = 0f64;
            for (ki, k) in kernel.iter().enumerate() {
                let sy = clamp_idx(y as i64 + ki as i64 - radius as i64, h);
                acc += k * tmp[sy * w + x] as f64;
            }
            out[y * w + x] = acc as f32;
        }
    }
    Some(out)
}

/// Per-channel fields of a canvas in `0..=1`.
fn channel_fields(canvas: &Canvas) -> [Vec<f32>; 3] {
    let mut out = [
        Vec::with_capacity(canvas.pixels.len()),
        Vec::with_capacity(canvas.pixels.len()),
        Vec::with_capacity(canvas.pixels.len()),
    ];
    for &px in &canvas.pixels {
        let c = rgb(px);
        out[0].push(c[0]);
        out[1].push(c[1]);
        out[2].push(c[2]);
    }
    out
}

fn canvas_from_fields(src: &Canvas, fields: &[Vec<f32>; 3]) -> Option<Canvas> {
    let (w, h, n) = checked(src, MAX_LEAP15_PIXELS)?;
    if fields.iter().any(|f| f.len() != n) {
        return None;
    }
    let mut pixels = Vec::with_capacity(n);
    for i in 0..n {
        pixels.push(pack(
            alpha(src.pixels[i]),
            [fields[0][i], fields[1][i], fields[2][i]],
        ));
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

fn luma_field(canvas: &Canvas) -> Vec<f32> {
    canvas.pixels.iter().map(|&px| luma(px)).collect()
}

// ---------------------------------------------------------------------
// 1. Guided filtering and joint bilateral filtering
// ---------------------------------------------------------------------

/// Guided-filter one field against a guidance field of the
/// same geometry. `eps` is the regularisation (variance
/// threshold): windows whose guidance variance is well below
/// `eps` are smoothed flat; strong guidance edges survive.
/// Radius at most [`MAX_GUIDED_RADIUS`], `eps` in `(0, 10]`,
/// fields finite — otherwise refused.
pub fn guided_filter_field(
    guide: &[f32],
    input: &[f32],
    width: usize,
    height: usize,
    radius: u32,
    eps: f32,
) -> Option<Vec<f32>> {
    if !checked_field(guide, width, height) || !checked_field(input, width, height) {
        return None;
    }
    if width.checked_mul(height)? > MAX_LEAP15_PIXELS {
        return None;
    }
    // Parameters/fields refuse instead of being sanitised
    // into a different filter (proof17).
    if radius > MAX_GUIDED_RADIUS
        || !(eps > 0.0 && eps <= 10.0)
        || guide.iter().chain(input.iter()).any(|v| !v.is_finite())
    {
        return None;
    }
    let r = radius as usize;
    let eps = eps as f64;
    let guide: Vec<f64> = guide.iter().map(|&v| v as f64).collect();
    let input: Vec<f64> = input.iter().map(|&v| v as f64).collect();
    let mean_i = box_mean_f64(&guide, width, height, r)?;
    let mean_p = box_mean_f64(&input, width, height, r)?;
    let ip: Vec<f64> = guide.iter().zip(&input).map(|(a, b)| a * b).collect();
    let mean_ip = box_mean_f64(&ip, width, height, r)?;
    let ii: Vec<f64> = guide.iter().map(|a| a * a).collect();
    let mean_ii = box_mean_f64(&ii, width, height, r)?;
    let n = width * height;
    let mut a_field = vec![0f64; n];
    let mut b_field = vec![0f64; n];
    for i in 0..n {
        let cov = mean_ip[i] - mean_i[i] * mean_p[i];
        let var = (mean_ii[i] - mean_i[i] * mean_i[i]).max(0.0);
        let a = cov / (var + eps);
        a_field[i] = a;
        b_field[i] = mean_p[i] - a * mean_i[i];
    }
    let mean_a = box_mean_f64(&a_field, width, height, r)?;
    let mean_b = box_mean_f64(&b_field, width, height, r)?;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let v = mean_a[i] * guide[i] + mean_b[i];
        if !v.is_finite() || v.abs() > f32::MAX as f64 {
            return None;
        }
        out.push(v as f32);
    }
    Some(out)
}

/// Self-guided smoothing of a canvas: each channel is guided
/// by the canvas luma, so colour edges aligned with luma
/// edges are preserved while flat areas smooth out. This is
/// the classic edge-preserving base layer for detail work.
pub fn guided_smooth(canvas: &Canvas, radius: u32, eps: f32) -> Option<Canvas> {
    let (w, h, _) = checked(canvas, MAX_LEAP15_PIXELS)?;
    let guide = luma_field(canvas);
    let fields = channel_fields(canvas);
    let mut out: [Vec<f32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for c in 0..3 {
        out[c] = guided_filter_field(&guide, &fields[c], w, h, radius, eps)?;
    }
    canvas_from_fields(canvas, &out)
}

/// Cross-guided smoothing: `input` is smoothed under the
/// edge structure of `guide` (same dimensions). Transferring
/// a sharp guide's edges onto a noisy/flat input is the
/// joint-upsampling and flash/no-flash use case.
pub fn guided_filter_canvas(
    guide: &Canvas,
    input: &Canvas,
    radius: u32,
    eps: f32,
) -> Option<Canvas> {
    let (w, h, _) = checked(input, MAX_LEAP15_PIXELS)?;
    let (gw, gh, _) = checked(guide, MAX_LEAP15_PIXELS)?;
    if gw != w || gh != h {
        return None;
    }
    let guide_luma = luma_field(guide);
    let fields = channel_fields(input);
    let mut out: [Vec<f32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for c in 0..3 {
        out[c] = guided_filter_field(&guide_luma, &fields[c], w, h, radius, eps)?;
    }
    canvas_from_fields(input, &out)
}

/// Guided feathering: refine a coarse alpha `mask` (values
/// `0..=1`, canvas geometry) so its transition band snaps
/// to the canvas's own edges. Returns the refined mask, or
/// `None` when the refinement overshoots `0..=1` by more
/// than float dust (proof21: clamping reported a mask the
/// filter never produced).
pub fn guided_feather(canvas: &Canvas, mask: &[f32], radius: u32, eps: f32) -> Option<Vec<f32>> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if mask.len() != n || mask.iter().any(|v| !(0.0..=1.0).contains(v)) {
        return None;
    }
    let guide = luma_field(canvas);
    let refined = guided_filter_field(&guide, mask, w, h, radius, eps)?;
    mask_in_range(refined)
}

/// A refined alpha field, refused when it leaves `0..=1`
/// by more than float dust; dust at the bounds is exact.
fn mask_in_range(refined: Vec<f32>) -> Option<Vec<f32>> {
    if refined
        .iter()
        .any(|v| !v.is_finite() || *v < -1e-6 || *v > 1.0 + 1e-6)
    {
        return None;
    }
    Some(refined.iter().map(|v| v.clamp(0.0, 1.0)).collect())
}

/// Detail enhancement: guided base layer plus `amount` times
/// the detail residual (`amount` 1 = identity, >1 boosts
/// texture, 0 = base only). Amount in `0..=8`.
pub fn guided_detail_enhance(
    canvas: &Canvas,
    radius: u32,
    eps: f32,
    amount: f32,
) -> Option<Canvas> {
    if !(0.0..=8.0).contains(&amount) {
        return None;
    }
    let (w, h, _) = checked(canvas, MAX_LEAP15_PIXELS)?;
    let guide = luma_field(canvas);
    let fields = channel_fields(canvas);
    let mut out: [Vec<f32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for c in 0..3 {
        let base = guided_filter_field(&guide, &fields[c], w, h, radius, eps)?;
        out[c] = fields[c]
            .iter()
            .zip(&base)
            .map(|(v, b)| b + amount * (v - b))
            .collect();
    }
    canvas_from_fields(canvas, &out)
}

/// Joint (cross) bilateral filter: spatial weights as usual,
/// but range weights come from `guide`'s colours instead of
/// the input's, so the input is smoothed within — not
/// across — the guide's regions. `sigma_space` in pixels,
/// `sigma_range` in `0..=1` colour distance. Work is capped:
/// radius derives from `sigma_space` and the product of
/// pixels and window area must stay bounded.
pub fn joint_bilateral(
    guide: &Canvas,
    input: &Canvas,
    sigma_space: f32,
    sigma_range: f32,
) -> Option<Canvas> {
    let (w, h, n) = checked(input, MAX_LEAP15_PIXELS)?;
    let (gw, gh, _) = checked(guide, MAX_LEAP15_PIXELS)?;
    if gw != w || gh != h {
        return None;
    }
    if !(0.1..=64.0).contains(&sigma_space) || !(0.001..=2.0).contains(&sigma_range) {
        return None;
    }
    let ss = sigma_space as f64;
    let sr = sigma_range as f64;
    let radius = ((3.0 * ss).ceil() as i64).clamp(1, MAX_GUIDED_RADIUS as i64);
    let side = (2 * radius + 1) as u64;
    let work = (n as u64).checked_mul(side.checked_mul(side)?)?;
    if work > 2_000_000_000 {
        return None;
    }
    let guide_rgb: Vec<[f32; 3]> = guide.pixels.iter().map(|&px| rgb(px)).collect();
    let input_rgb: Vec<[f32; 3]> = input.pixels.iter().map(|&px| rgb(px)).collect();
    let mut fields: [Vec<f32>; 3] = [vec![0.0; n], vec![0.0; n], vec![0.0; n]];
    for y in 0..h as i64 {
        for x in 0..w as i64 {
            let centre = guide_rgb[(y as usize) * w + x as usize];
            let mut wsum = 0f64;
            let mut acc = [0f64; 3];
            for dy in -radius..=radius {
                let sy = clamp_idx(y + dy, h);
                for dx in -radius..=radius {
                    let sx = clamp_idx(x + dx, w);
                    let idx = sy * w + sx;
                    let g = guide_rgb[idx];
                    let d2 = (dx * dx + dy * dy) as f64;
                    let c2 = (0..3)
                        .map(|c| {
                            let d = g[c] as f64 - centre[c] as f64;
                            d * d
                        })
                        .sum::<f64>();
                    let weight = (-d2 / (2.0 * ss * ss)).exp() * (-c2 / (2.0 * sr * sr)).exp();
                    wsum += weight;
                    for c in 0..3 {
                        acc[c] += weight * input_rgb[idx][c] as f64;
                    }
                }
            }
            let i = (y as usize) * w + x as usize;
            for c in 0..3 {
                fields[c][i] = if wsum > 0.0 {
                    (acc[c] / wsum) as f32
                } else {
                    input_rgb[i][c]
                };
            }
        }
    }
    canvas_from_fields(input, &fields)
}

/// Summary of how much a guided base layer differs from its
/// source: mean absolute detail, detail energy fraction, and
/// the fraction of pixels whose luma detail exceeds `0.05`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GuidedReport {
    pub mean_abs_detail: f64,
    pub detail_energy_fraction: f64,
    pub strong_detail_fraction: f64,
}

pub fn guided_report(canvas: &Canvas, radius: u32, eps: f32) -> Option<GuidedReport> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    let guide = luma_field(canvas);
    let base = guided_filter_field(&guide, &guide, w, h, radius, eps)?;
    let mut abs_sum = 0f64;
    let mut detail_energy = 0f64;
    let mut total_energy = 0f64;
    let mut strong = 0usize;
    for i in 0..n {
        let d = guide[i] as f64 - base[i] as f64;
        abs_sum += d.abs();
        detail_energy += d * d;
        total_energy += (guide[i] as f64) * (guide[i] as f64);
        if d.abs() > 0.05 {
            strong += 1;
        }
    }
    Some(GuidedReport {
        mean_abs_detail: abs_sum / n as f64,
        detail_energy_fraction: if total_energy > 0.0 {
            detail_energy / total_energy
        } else {
            0.0
        },
        strong_detail_fraction: strong as f64 / n as f64,
    })
}

// ---------------------------------------------------------------------
// 2. Poisson-disk sampling and weighted stippling
// ---------------------------------------------------------------------

/// A sampled point in canvas coordinates (pixel units,
/// origin at the top-left pixel centre).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SamplePoint {
    pub x: f32,
    pub y: f32,
}

/// Bridson Poisson-disk sampling in a `width` x `height`
/// rectangle: points are at least `min_dist` apart (blue
/// noise), generated deterministically from `seed`. Returns
/// at most [`MAX_SAMPLE_POINTS`] points. Non-finite or
/// non-positive geometry yields an empty set.
pub fn poisson_disk(width: f32, height: f32, min_dist: f32, seed: u64) -> Vec<SamplePoint> {
    poisson_disk_variable(width, height, seed, &|_, _| min_dist)
}

/// Variable-radius Poisson-disk sampling: the local minimum
/// spacing at a candidate point is `radius_at(x, y)`
/// (sanitised per call; a pair must respect the smaller of
/// the two radii, scaled by 0.5 each side — the standard
/// variable-density relaxation). The grid cell uses the
/// smallest radius seen so far via a conservative fixed
/// cell derived from probing the field on a coarse lattice.
pub fn poisson_disk_variable<F: Fn(f32, f32) -> f32>(
    width: f32,
    height: f32,
    seed: u64,
    radius_at: &F,
) -> Vec<SamplePoint> {
    if !width.is_finite()
        || !height.is_finite()
        || width <= 0.0
        || height <= 0.0
        || width > 16_384.0
        || height > 16_384.0
    {
        return Vec::new();
    }
    // Probe for a conservative minimum radius to size the grid.
    let mut r_min = f32::INFINITY;
    let mut r_max = 0f32;
    for iy in 0..=16 {
        for ix in 0..=16 {
            let r = radius_at(width * ix as f32 / 16.0, height * iy as f32 / 16.0);
            if r.is_finite() && r > 0.0 {
                r_min = r_min.min(r);
                r_max = r_max.max(r);
            }
        }
    }
    // Refuse radii the grid cannot honour instead of
    // clamping them into a different spacing request
    // (proof round 15): below the cell floor, past the
    // radius cap, or with a ratio the 64-cell scan reach
    // cannot cover (r_max / cell > 64).
    if !r_min.is_finite() || r_min < 0.25 || r_max > 4096.0 {
        return Vec::new();
    }
    let cell = r_min / std::f32::consts::SQRT_2;
    if r_max / cell > 64.0 {
        return Vec::new();
    }
    let gw = ((width / cell).ceil() as usize).clamp(1, 8192);
    let gh = ((height / cell).ceil() as usize).clamp(1, 8192);
    // The grid dimensions must cover the rectangle at
    // this cell size; clamping them compresses the
    // mapping and breaks the spacing scan.
    if (gw as f32) * cell < width || (gh as f32) * cell < height {
        return Vec::new();
    }
    if gw.checked_mul(gh).is_none_or(|n| n > 16_777_216) {
        return Vec::new();
    }
    // A candidate whose local radius is non-finite or
    // outside the probed range cannot be spacing-checked
    // against the grid; reject it (NaN sentinel) rather
    // than clamping it into a different radius.
    let radius_of = |x: f32, y: f32| -> f32 {
        let r = radius_at(x, y);
        if r.is_finite() && r >= r_min * 0.5 && r <= r_max {
            r
        } else {
            f32::NAN
        }
    };
    let mut grid: Vec<Option<usize>> = vec![None; gw * gh];
    let mut points: Vec<SamplePoint> = Vec::new();
    let mut radii: Vec<f32> = Vec::new();
    let mut active: Vec<usize> = Vec::new();
    let mut rng = Rng::new(seed);
    let cell_of = |x: f32, y: f32| -> (usize, usize) {
        (
            ((x / cell) as usize).min(gw - 1),
            ((y / cell) as usize).min(gh - 1),
        )
    };
    let insert = |points: &mut Vec<SamplePoint>,
                  radii: &mut Vec<f32>,
                  grid: &mut Vec<Option<usize>>,
                  p: SamplePoint,
                  r: f32|
     -> usize {
        let idx = points.len();
        points.push(p);
        radii.push(r);
        let (cx, cy) = cell_of(p.x, p.y);
        grid[cy * gw + cx] = Some(idx);
        idx
    };
    let first = SamplePoint {
        x: (rng.unit() as f32) * width,
        y: (rng.unit() as f32) * height,
    };
    let fr = radius_of(first.x, first.y);
    if !fr.is_finite() {
        return Vec::new();
    }
    active.push(insert(&mut points, &mut radii, &mut grid, first, fr));
    // Neighbourhood reach in cells for the largest radius.
    let reach = ((r_max / cell).ceil() as i64).clamp(1, 64);
    // Charge scan cells visited (proof18): a tiny-radius
    // field with one large-radius corner made every
    // candidate scan ~127x127 cells, so reaching the point
    // cap was ~1e9 visits under per-factor caps. Past the
    // budget the sampling refuses whole (empty) instead of
    // returning a partial set as complete.
    let mut scan_work: u64 = 0;
    const MAX_POISSON_SCAN_WORK: u64 = 67_108_864;
    while !active.is_empty() && points.len() < MAX_SAMPLE_POINTS {
        let pick = rng.below(active.len());
        let centre_idx = active[pick];
        let centre = points[centre_idx];
        let centre_r = radii[centre_idx];
        let mut placed = false;
        for _ in 0..30 {
            let angle = rng.unit() * std::f64::consts::TAU;
            let dist = centre_r as f64 * (1.0 + rng.unit());
            let x = centre.x as f64 + dist * angle.cos();
            let y = centre.y as f64 + dist * angle.sin();
            if x < 0.0 || y < 0.0 || x >= width as f64 || y >= height as f64 {
                continue;
            }
            let (x, y) = (x as f32, y as f32);
            let r = radius_of(x, y);
            if !r.is_finite() {
                continue;
            }
            let (cx, cy) = cell_of(x, y);
            // One point per grid cell: inserting into an
            // occupied cell would evict the earlier point
            // from every later spacing scan.
            if grid[cy * gw + cx].is_some() {
                continue;
            }
            let mut ok = true;
            scan_work = scan_work
                .saturating_add(((2 * reach + 1) as u64).saturating_mul((2 * reach + 1) as u64));
            if scan_work > MAX_POISSON_SCAN_WORK {
                return Vec::new();
            }
            'scan: for gy in (cy as i64 - reach)..=(cy as i64 + reach) {
                if gy < 0 || gy >= gh as i64 {
                    continue;
                }
                for gx in (cx as i64 - reach)..=(cx as i64 + reach) {
                    if gx < 0 || gx >= gw as i64 {
                        continue;
                    }
                    if let Some(other) = grid[gy as usize * gw + gx as usize] {
                        let q = points[other];
                        let need = 0.5 * (r + radii[other]);
                        let dx = x - q.x;
                        let dy = y - q.y;
                        if dx * dx + dy * dy < need * need {
                            ok = false;
                            break 'scan;
                        }
                    }
                }
            }
            if ok {
                let idx = insert(&mut points, &mut radii, &mut grid, SamplePoint { x, y }, r);
                active.push(idx);
                placed = true;
                break;
            }
        }
        if !placed {
            active.swap_remove(pick);
        }
    }
    points
}

/// Density field for stippling: darkness (`1 - luma`) raised
/// to `gamma`, so dark regions attract more stipples.
pub fn stipple_density(canvas: &Canvas, gamma: f32) -> Option<Vec<f32>> {
    let (_, _, _) = checked(canvas, MAX_LEAP15_PIXELS)?;
    // Refuse, never sanitise (proof16): a NaN/out-of-range
    // gamma sampled a different density than requested.
    if !gamma.is_finite() || !(0.05..=8.0).contains(&gamma) {
        return None;
    }
    Some(
        canvas
            .pixels
            .iter()
            .map(|&px| {
                // Composite over white: transparent pixels
                // carry no ink density, alpha-1 black almost
                // none (proof16).
                let a = alpha(px) as f32 / 255.0;
                let darkness = a * (1.0 - luma(px));
                darkness.clamp(0.0, 1.0).powf(gamma)
            })
            .collect(),
    )
}

/// Weighted stippling by Lloyd relaxation (Secord): `count`
/// points start from a seeded density-weighted scatter, then
/// repeatedly move to the density-weighted centroid of their
/// Voronoi cell (computed by exact nearest-point assignment
/// over the pixel grid, work-capped). Deterministic in
/// `seed`. Points that own no density stay put.
pub fn stipple_points(
    canvas: &Canvas,
    count: usize,
    iterations: u32,
    gamma: f32,
    seed: u64,
) -> Option<Vec<SamplePoint>> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if count == 0 || count > MAX_SAMPLE_POINTS {
        return None;
    }
    if iterations > MAX_LLOYD_ITERATIONS {
        return None;
    }
    // Exact assignment is O(pixels * points * iterations).
    let work = (n as u64)
        .checked_mul(count as u64)?
        .checked_mul(iterations.max(1) as u64)?;
    if work > 4_000_000_000 {
        return None;
    }
    let density = stipple_density(canvas, gamma)?;
    let total: f64 = density.iter().map(|v| *v as f64).sum();
    // Zero density is no evidence: fabricating uniform
    // points reports a stippling of nothing (proof16).
    if !(total > 0.0) || !total.is_finite() {
        return None;
    }
    let mut rng = Rng::new(seed);
    let mut points: Vec<SamplePoint> = Vec::with_capacity(count);
    if total > 0.0 {
        // Inverse-CDF scatter over the density field.
        let mut cdf = Vec::with_capacity(n);
        let mut acc = 0f64;
        for v in &density {
            acc += *v as f64;
            cdf.push(acc);
        }
        for _ in 0..count {
            let target = rng.unit() * total;
            let idx = cdf.partition_point(|v| *v < target).min(n - 1);
            points.push(SamplePoint {
                x: ((idx % w) as f32 + rng.unit() as f32 - 0.5).clamp(0.0, (w - 1) as f32),
                y: ((idx / w) as f32 + rng.unit() as f32 - 0.5).clamp(0.0, (h - 1) as f32),
            });
        }
    }
    for _ in 0..iterations {
        let mut sum_w = vec![0f64; count];
        let mut sum_x = vec![0f64; count];
        let mut sum_y = vec![0f64; count];
        for y in 0..h {
            for x in 0..w {
                let d = density[y * w + x] as f64;
                if d <= 0.0 {
                    continue;
                }
                let mut best = 0usize;
                let mut best_d = f64::INFINITY;
                for (i, p) in points.iter().enumerate() {
                    let dx = x as f64 - p.x as f64;
                    let dy = y as f64 - p.y as f64;
                    let dist = dx * dx + dy * dy;
                    if dist < best_d {
                        best_d = dist;
                        best = i;
                    }
                }
                sum_w[best] += d;
                sum_x[best] += d * x as f64;
                sum_y[best] += d * y as f64;
            }
        }
        let mut moved = 0f64;
        for i in 0..count {
            if sum_w[i] > 0.0 {
                let nx = (sum_x[i] / sum_w[i]) as f32;
                let ny = (sum_y[i] / sum_w[i]) as f32;
                moved += ((nx - points[i].x).abs() + (ny - points[i].y).abs()) as f64;
                points[i].x = nx.clamp(0.0, (w - 1) as f32);
                points[i].y = ny.clamp(0.0, (h - 1) as f32);
            }
        }
        if moved < 1e-4 {
            break;
        }
    }
    Some(points)
}

/// Render stipple points as filled discs of `radius` in
/// `ink` over `background`, same geometry as `canvas`.
pub fn render_stipple(
    canvas: &Canvas,
    points: &[SamplePoint],
    radius: f32,
    ink: u32,
    background: u32,
) -> Option<Canvas> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if points.len() > MAX_SAMPLE_POINTS {
        return None;
    }
    if !(0.1..=256.0).contains(&radius)
        || points.iter().any(|p| !p.x.is_finite() || !p.y.is_finite())
    {
        return None;
    }
    // Alpha-0 ink/background canonicalise to transparent
    // black; stored RGB must not be emitted.
    let ink = if ink >> 24 == 0 { 0 } else { ink };
    let background = if background >> 24 == 0 { 0 } else { background };
    // Charge points x disc-window area: 8192 points at
    // radius 32 on a 1x1 canvas scanned ~35M cells to
    // paint one pixel (proof round 13).
    let side = 2 * radius.ceil() as usize + 1;
    if points
        .len()
        .checked_mul(side)
        .and_then(|v| v.checked_mul(side))
        .map_or(true, |work| work > 33_554_432)
    {
        return None;
    }
    let mut pixels = vec![background; n];
    let r = radius.ceil() as i64;
    for p in points {
        let cx = p.x.round() as i64;
        let cy = p.y.round() as i64;
        for dy in -r..=r {
            for dx in -r..=r {
                let d2 = (dx * dx + dy * dy) as f32;
                if d2 > radius * radius {
                    continue;
                }
                let x = cx.saturating_add(dx);
                let y = cy.saturating_add(dy);
                if x >= 0 && y >= 0 && x < w as i64 && y < h as i64 {
                    pixels[y as usize * w + x as usize] = ink;
                }
            }
        }
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// Quality summary of a point set in a rectangle: count,
/// minimum / mean nearest-neighbour distance, and coverage
/// (fraction of a coarse probe lattice within `probe_radius`
/// of some point). Brute force, capped at
/// [`MAX_SAMPLE_POINTS`]; probe lattice is at most 128x128.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SampleReport {
    pub count: usize,
    pub min_neighbour: f64,
    pub mean_neighbour: f64,
    pub coverage: f64,
}

pub fn sample_report(
    points: &[SamplePoint],
    width: f32,
    height: f32,
    probe_radius: f32,
) -> Option<SampleReport> {
    // At least two finite points: a singleton has no
    // neighbour distance, non-finite points must not be
    // silently dropped, and the pairwise scan is charged
    // (proof round 13).
    if points.len() < 2
        || points.len() > MAX_SAMPLE_POINTS
        || points
            .len()
            .checked_mul(points.len())
            .map_or(true, |work| work > 33_554_432)
    {
        return None;
    }
    if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
        return None;
    }
    if points.iter().any(|p| !p.x.is_finite() || !p.y.is_finite()) {
        return None;
    }
    let clean: Vec<SamplePoint> = points.to_vec();
    let mut min_n = f64::INFINITY;
    let mut sum_n = 0f64;
    for (i, p) in clean.iter().enumerate() {
        let mut best = f64::INFINITY;
        for (j, q) in clean.iter().enumerate() {
            if i == j {
                continue;
            }
            let dx = p.x as f64 - q.x as f64;
            let dy = p.y as f64 - q.y as f64;
            // hypot: dx*dx overflowed for huge finite
            // separations and the infinite distance was
            // reported as 0.
            best = best.min(dx.hypot(dy));
        }
        if best.is_finite() {
            min_n = min_n.min(best);
            sum_n += best;
        }
    }
    if !(0.0..=4096.0).contains(&probe_radius) {
        return None;
    }
    let probe = probe_radius as f64;
    let lattice = 64usize;
    let mut covered = 0usize;
    for iy in 0..lattice {
        for ix in 0..lattice {
            let x = width as f64 * (ix as f64 + 0.5) / lattice as f64;
            let y = height as f64 * (iy as f64 + 0.5) / lattice as f64;
            let hit = clean.iter().any(|p| {
                let dx = x - p.x as f64;
                let dy = y - p.y as f64;
                dx.hypot(dy) <= probe
            });
            if hit {
                covered += 1;
            }
        }
    }
    Some(SampleReport {
        count: clean.len(),
        min_neighbour: if min_n.is_finite() { min_n } else { 0.0 },
        mean_neighbour: if clean.len() > 1 {
            sum_n / clean.len() as f64
        } else {
            0.0
        },
        coverage: covered as f64 / (lattice * lattice) as f64,
    })
}

// ---------------------------------------------------------------------
// 3. Retinex illumination / reflectance separation
// ---------------------------------------------------------------------

/// Illumination estimate: Gaussian surround of the luma at
/// `sigma` (the Retinex surround function). Returned as a
/// `0..=1`-ish field (values are a blurred luma, so in range
/// for in-range input).
pub fn illumination_field(canvas: &Canvas, sigma: f32) -> Option<Vec<f32>> {
    let (w, h, _) = checked(canvas, MAX_LEAP15_PIXELS)?;
    gaussian_blur_field(&luma_field(canvas), w, h, sigma)
}

/// Single-scale Retinex reflectance per channel:
/// `log(I) - log(surround(I))`, shifted/scaled by `gain` and
/// `offset` into display range. `sigma` is the surround
/// scale; larger preserves more global contrast, smaller
/// compresses illumination more aggressively.
pub fn retinex_ssr(canvas: &Canvas, sigma: f32, gain: f32, offset: f32) -> Option<Canvas> {
    retinex_msr(canvas, &[sigma], gain, offset, false)
}

/// Multi-scale Retinex: average of SSR over `sigmas`
/// (1..=[`MAX_RETINEX_SCALES`] scales). With
/// `colour_restore`, applies the Jobson–Rahman–Woodell
/// colour-restoration factor `beta * log(alpha * I / sum I)`
/// per channel (MSRCR), which prevents the grey-world wash
/// of plain MSR. `gain`/`offset` map log-reflectance to
/// display values.
pub fn retinex_msr(
    canvas: &Canvas,
    sigmas: &[f32],
    gain: f32,
    offset: f32,
    colour_restore: bool,
) -> Option<Canvas> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if sigmas.is_empty()
        || sigmas.len() > MAX_RETINEX_SCALES
        || sigmas.iter().any(|s| !(0.5..=512.0).contains(s))
        || !(-16.0..=16.0).contains(&gain)
        || !(-4.0..=4.0).contains(&offset)
    {
        return None;
    }
    let gain = gain as f64;
    let offset = offset as f64;
    // Total tap budget across scales x channels: each
    // blur is individually capped, but 8 scales x 3
    // channels of near-cap blurs is still a hang.
    let total_taps: u64 = sigmas
        .iter()
        .map(|&sigma| blur_taps(w, h, sigma).saturating_mul(3))
        .fold(0u64, u64::saturating_add);
    if total_taps > MAX_BLUR_TAPS * 2 {
        return None;
    }
    let fields = channel_fields(canvas);
    let mut acc: [Vec<f64>; 3] = [vec![0.0; n], vec![0.0; n], vec![0.0; n]];
    for &sigma in sigmas {
        for c in 0..3 {
            let surround = gaussian_blur_field(&fields[c], w, h, sigma)?;
            for i in 0..n {
                let v = fields[c][i] as f64;
                let s = surround[i] as f64;
                acc[c][i] += ((v + 1e-4).ln() - (s + 1e-4).ln()) / sigmas.len() as f64;
            }
        }
    }
    let mut out: [Vec<f32>; 3] = [vec![0.0; n], vec![0.0; n], vec![0.0; n]];
    for i in 0..n {
        let sum: f64 = (0..3).map(|c| fields[c][i] as f64).sum();
        for c in 0..3 {
            let mut v = acc[c][i];
            if colour_restore {
                // alpha=125, beta=46 in the original paper for
                // 0..255 data; rescaled here for 0..1 data and
                // normalised so neutral colours stay neutral.
                let ratio = (3.0 * fields[c][i] as f64 + 1e-4) / (sum + 3e-4);
                v *= 1.0 + 0.6 * ratio.ln();
            }
            out[c][i] = (offset + gain * v) as f32;
        }
    }
    canvas_from_fields(canvas, &out)
}

/// Reflectance/illumination split report: dynamic range of
/// the illumination field at `sigma`, mean reflectance
/// log-ratio magnitude, and the fraction of pixels where
/// illumination explains most of the local variation
/// (surround within 5% of the pixel luma).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetinexReport {
    pub illumination_min: f64,
    pub illumination_max: f64,
    pub illumination_mean: f64,
    pub mean_abs_log_reflectance: f64,
    pub flat_fraction: f64,
}

pub fn retinex_report(canvas: &Canvas, sigma: f32) -> Option<RetinexReport> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    let luma = luma_field(canvas);
    let illum = gaussian_blur_field(&luma, w, h, sigma)?;
    let mut lo = f64::INFINITY;
    let mut hi = f64::NEG_INFINITY;
    let mut sum = 0f64;
    let mut log_sum = 0f64;
    let mut flat = 0usize;
    for i in 0..n {
        let s = illum[i] as f64;
        lo = lo.min(s);
        hi = hi.max(s);
        sum += s;
        log_sum += ((luma[i] as f64 + 1e-4).ln() - (s + 1e-4).ln()).abs();
        if (s - luma[i] as f64).abs() <= 0.05 {
            flat += 1;
        }
    }
    Some(RetinexReport {
        illumination_min: lo,
        illumination_max: hi,
        illumination_mean: sum / n as f64,
        mean_abs_log_reflectance: log_sum / n as f64,
        flat_fraction: flat as f64 / n as f64,
    })
}

/// Homomorphic-style illumination flattening: divide each
/// channel by its Gaussian surround (raised to `strength`
/// in `0..=1`) and rescale by the mean surround, removing
/// slow shading/vignetting while keeping local contrast.
/// Distinct from Retinex's log domain: ratios stay linear.
pub fn flatten_illumination(canvas: &Canvas, sigma: f32, strength: f32) -> Option<Canvas> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if !(0.0..=1.0).contains(&strength) {
        return None;
    }
    let strength = strength as f64;
    let illum = gaussian_blur_field(&luma_field(canvas), w, h, sigma)?;
    let mean: f64 = illum.iter().map(|v| *v as f64).sum::<f64>() / n as f64;
    let fields = channel_fields(canvas);
    let mut out: [Vec<f32>; 3] = [vec![0.0; n], vec![0.0; n], vec![0.0; n]];
    for i in 0..n {
        let denom = (illum[i] as f64).max(1e-4);
        let scale = (mean.max(1e-4) / denom).powf(strength);
        for c in 0..3 {
            out[c][i] = (fields[c][i] as f64 * scale) as f32;
        }
    }
    canvas_from_fields(canvas, &out)
}

// ---------------------------------------------------------------------
// 4. Gabor texture analysis
// ---------------------------------------------------------------------

/// One Gabor kernel: even (cosine) and odd (sine) parts,
/// row-major `side * side`, DC-removed on the even part so
/// flat fields give zero response.
#[derive(Debug, Clone, PartialEq)]
pub struct GaborKernel {
    pub side: usize,
    pub even: Vec<f32>,
    pub odd: Vec<f32>,
    pub wavelength: f32,
    pub orientation: f32,
}

/// Build a Gabor kernel. `wavelength` is the carrier period
/// in pixels (>= 2), `orientation` the carrier direction in
/// radians, `bandwidth` octaves (sets sigma), `aspect` the
/// spatial aspect ratio gamma (0..=1]. Side is derived from
/// sigma and capped at [`MAX_GABOR_KERNEL`].
pub fn gabor_kernel(
    wavelength: f32,
    orientation: f32,
    bandwidth: f32,
    aspect: f32,
) -> Option<GaborKernel> {
    // Refuse parameters outside the documented ranges
    // instead of clamping/defaulting them into a
    // different kernel (proof round 15).
    if !(2.0..=512.0).contains(&wavelength)
        || !orientation.is_finite()
        || orientation.abs() > 64.0
        || !(0.25..=4.0).contains(&bandwidth)
        || !(0.05..=1.0).contains(&aspect)
    {
        return None;
    }
    // sigma from bandwidth (Kruizinga & Petkov relation).
    let ratio = ((2f32.powf(bandwidth) + 1.0) / (2f32.powf(bandwidth) - 1.0)).max(1.0);
    let sigma = wavelength / std::f32::consts::PI * (std::f32::consts::LN_2 / 2.0).sqrt() * ratio;
    let radius = ((3.0 * sigma).ceil() as usize).clamp(1, (MAX_GABOR_KERNEL as usize - 1) / 2);
    let side = radius * 2 + 1;
    let (sin_t, cos_t) = orientation.sin_cos();
    let mut even = vec![0f32; side * side];
    let mut odd = vec![0f32; side * side];
    let mut even_sum = 0f64;
    let mut norm = 0f64;
    for y in 0..side {
        for x in 0..side {
            let dx = x as f32 - radius as f32;
            let dy = y as f32 - radius as f32;
            let xp = dx * cos_t + dy * sin_t;
            let yp = -dx * sin_t + dy * cos_t;
            let env = (-(xp * xp + aspect * aspect * yp * yp) / (2.0 * sigma * sigma)).exp();
            let phase = std::f32::consts::TAU * xp / wavelength;
            even[y * side + x] = env * phase.cos();
            odd[y * side + x] = env * phase.sin();
            even_sum += even[y * side + x] as f64;
            norm += env as f64;
        }
    }
    if norm <= 0.0 || !norm.is_finite() {
        return None;
    }
    let dc = (even_sum / norm) as f32;
    for y in 0..side {
        for x in 0..side {
            let dx = x as f32 - radius as f32;
            let dy = y as f32 - radius as f32;
            let xp = dx * cos_t + dy * sin_t;
            let yp = -dx * sin_t + dy * cos_t;
            let env = (-(xp * xp + aspect * aspect * yp * yp) / (2.0 * sigma * sigma)).exp();
            even[y * side + x] = (even[y * side + x] - dc * env) / norm as f32;
            odd[y * side + x] /= norm as f32;
        }
    }
    Some(GaborKernel {
        side,
        even,
        odd,
        wavelength,
        orientation,
    })
}

/// Convolve a field with one kernel part (edge-clamped).
fn convolve_field(
    field: &[f32],
    w: usize,
    h: usize,
    kernel: &[f32],
    side: usize,
) -> Option<Vec<f32>> {
    if !checked_field(field, w, h) || side == 0 || side.checked_mul(side) != Some(kernel.len()) {
        return None;
    }
    let work = (w as u64)
        .checked_mul(h as u64)?
        .checked_mul((side as u64).checked_mul(side as u64)?)?;
    if work > 2_000_000_000 {
        return None;
    }
    let r = (side / 2) as i64;
    let mut out = vec![0f32; w * h];
    for y in 0..h as i64 {
        for x in 0..w as i64 {
            let mut acc = 0f64;
            for ky in 0..side as i64 {
                let sy = clamp_idx(y + ky - r, h);
                for kx in 0..side as i64 {
                    let sx = clamp_idx(x + kx - r, w);
                    let kv = kernel[(ky as usize) * side + kx as usize];
                    if kv.is_finite() {
                        acc += kv as f64 * field[sy * w + sx] as f64;
                    }
                }
            }
            out[y as usize * w + x as usize] = acc as f32;
        }
    }
    Some(out)
}

/// Gabor response of a canvas luma: magnitude and phase
/// fields for one kernel.
pub fn gabor_response(canvas: &Canvas, kernel: &GaborKernel) -> Option<(Vec<f32>, Vec<f32>)> {
    // Validate a possibly forged kernel against what
    // gabor_kernel can emit: odd side within the cap,
    // finite taps bounded by the normalisation, not
    // both parts zero, wavelength/orientation in range.
    if kernel.side < 3
        || kernel.side > MAX_GABOR_KERNEL as usize
        || kernel.side % 2 == 0
        || !(2.0..=512.0).contains(&kernel.wavelength)
        || !kernel.orientation.is_finite()
        || kernel.orientation.abs() > 64.0
        || kernel
            .even
            .iter()
            .chain(kernel.odd.iter())
            .any(|v| !v.is_finite() || v.abs() > 1.0)
        || kernel
            .even
            .iter()
            .chain(kernel.odd.iter())
            .all(|v| *v == 0.0)
    {
        return None;
    }
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    let luma = luma_field(canvas);
    let re = convolve_field(&luma, w, h, &kernel.even, kernel.side)?;
    let im = convolve_field(&luma, w, h, &kernel.odd, kernel.side)?;
    let mut magnitude = vec![0f32; n];
    let mut phase = vec![0f32; n];
    for i in 0..n {
        magnitude[i] = (re[i] * re[i] + im[i] * im[i]).sqrt();
        phase[i] = im[i].atan2(re[i]);
    }
    if magnitude.iter().chain(phase.iter()).any(|v| !v.is_finite()) {
        return None;
    }
    Some((magnitude, phase))
}

/// One bank entry's energy summary.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GaborEnergy {
    pub wavelength: f32,
    pub orientation: f32,
    pub mean_magnitude: f64,
    pub max_magnitude: f64,
}

/// Texture report over a scale/orientation bank: per-entry
/// energies, the dominant (strongest mean) entry, and an
/// orientation-coherence score in `0..=1` (1 = all energy at
/// one orientation, via double-angle vector averaging).
#[derive(Debug, Clone, PartialEq)]
pub struct GaborReport {
    pub energies: Vec<GaborEnergy>,
    pub dominant_wavelength: f32,
    pub dominant_orientation: f32,
    pub orientation_coherence: f64,
    pub total_energy: f64,
}

pub fn gabor_bank_report(
    canvas: &Canvas,
    wavelengths: &[f32],
    orientations: usize,
) -> Option<GaborReport> {
    let (_, _, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if wavelengths.is_empty()
        || wavelengths.len() > MAX_GABOR_SCALES
        || orientations == 0
        || orientations > MAX_GABOR_ORIENTATIONS
    {
        return None;
    }
    // Charge the bank total (proof round 8): each
    // convolution was capped at 2e9 taps, but 8 scales x
    // 16 orientations x 2 convolutions ran ~5e11 taps
    // with no total. Kernel side depends only on
    // wavelength, so price the bank before running it.
    let mut total_taps = 0u64;
    for &wl in wavelengths {
        let kernel = gabor_kernel(wl, 0.0, 1.0, 0.5)?;
        let side = kernel.side as u64;
        total_taps = total_taps.saturating_add(
            (n as u64)
                .saturating_mul(side)
                .saturating_mul(side)
                .saturating_mul(2)
                .saturating_mul(orientations as u64),
        );
        if total_taps > 2_000_000_000 {
            return None;
        }
    }
    let mut energies = Vec::new();
    for &wl in wavelengths {
        for o in 0..orientations {
            let theta = std::f32::consts::PI * o as f32 / orientations as f32;
            let kernel = gabor_kernel(wl, theta, 1.0, 0.5)?;
            let (magnitude, _) = gabor_response(canvas, &kernel)?;
            let mean = magnitude.iter().map(|v| *v as f64).sum::<f64>() / n as f64;
            let max = magnitude.iter().fold(0f64, |a, v| a.max(*v as f64));
            energies.push(GaborEnergy {
                wavelength: kernel.wavelength,
                orientation: theta,
                mean_magnitude: mean,
                max_magnitude: max,
            });
        }
    }
    let dominant = energies
        .iter()
        .max_by(|a, b| a.mean_magnitude.total_cmp(&b.mean_magnitude))?;
    let total: f64 = energies.iter().map(|e| e.mean_magnitude).sum();
    let (mut vx, mut vy) = (0f64, 0f64);
    for e in &energies {
        let a = 2.0 * e.orientation as f64;
        vx += e.mean_magnitude * a.cos();
        vy += e.mean_magnitude * a.sin();
    }
    let coherence = if total > 0.0 {
        ((vx * vx + vy * vy).sqrt() / total).clamp(0.0, 1.0)
    } else {
        0.0
    };
    Some(GaborReport {
        dominant_wavelength: dominant.wavelength,
        dominant_orientation: dominant.orientation,
        energies,
        orientation_coherence: coherence,
        total_energy: total,
    })
}

/// Normalised Gabor texture feature vector: mean magnitude
/// per bank entry, L1-normalised (all-zero for flat input).
/// Suitable for texture comparison / classification input.
pub fn gabor_features(
    canvas: &Canvas,
    wavelengths: &[f32],
    orientations: usize,
) -> Option<Vec<f32>> {
    let report = gabor_bank_report(canvas, wavelengths, orientations)?;
    if report.total_energy <= 0.0 {
        return Some(vec![0.0; report.energies.len()]);
    }
    Some(
        report
            .energies
            .iter()
            .map(|e| (e.mean_magnitude / report.total_energy) as f32)
            .collect(),
    )
}

/// Distance between two feature vectors of equal length:
/// chi-square distance in `0..=2`, `None` on length
/// mismatch or non-finite entries.
pub fn texture_distance(a: &[f32], b: &[f32]) -> Option<f64> {
    if a.is_empty() || a.len() != b.len() || a.len() > MAX_GABOR_SCALES * MAX_GABOR_ORIENTATIONS {
        return None;
    }
    let mut sum = 0f64;
    let (mut mass_a, mut mass_b) = (0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        // Negative entries are not a histogram: they made
        // the denominator <= 0 and reported opposites as
        // identical (distance 0).
        if !x.is_finite() || !y.is_finite() || *x < 0.0 || *y < 0.0 {
            return None;
        }
        mass_a += *x as f64;
        mass_b += *y as f64;
        let denom = *x as f64 + *y as f64;
        if denom > 0.0 {
            let d = *x as f64 - *y as f64;
            sum += d * d / denom;
        }
    }
    // Zero-mass histograms are no evidence, not a
    // perfect match (proof round 11).
    if mass_a <= 0.0 || mass_b <= 0.0 {
        return None;
    }
    Some(sum)
}

/// Local orientation field from a two-orientation quadrature
/// pair is overkill; instead this estimates per-pixel
/// dominant orientation by comparing bank magnitudes at one
/// wavelength. Returns `(orientation, strength)` fields;
/// orientation in `0..pi`.
pub fn gabor_orientation_field(
    canvas: &Canvas,
    wavelength: f32,
    orientations: usize,
) -> Option<(Vec<f32>, Vec<f32>)> {
    let (_, _, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if orientations == 0 || orientations > MAX_GABOR_ORIENTATIONS {
        return None;
    }
    let mut best_theta = vec![0f32; n];
    let mut best_mag = vec![-1f32; n];
    for o in 0..orientations {
        let theta = std::f32::consts::PI * o as f32 / orientations as f32;
        let kernel = gabor_kernel(wavelength, theta, 1.0, 0.5)?;
        let (magnitude, _) = gabor_response(canvas, &kernel)?;
        for i in 0..n {
            if magnitude[i] > best_mag[i] {
                best_mag[i] = magnitude[i];
                best_theta[i] = theta;
            }
        }
    }
    Some((best_theta, best_mag))
}

// ---------------------------------------------------------------------
// 5. Bayer demosaicing and sensor correction
// ---------------------------------------------------------------------

/// Bayer colour-filter-array layout, named by the 2x2 tile
/// starting at (0,0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BayerPattern {
    Rggb,
    Bggr,
    Grbg,
    Gbrg,
}

impl BayerPattern {
    /// Channel index (0=R, 1=G, 2=B) sampled at `(x, y)`.
    pub fn channel_at(self, x: usize, y: usize) -> usize {
        let tile: [[usize; 2]; 2] = match self {
            BayerPattern::Rggb => [[0, 1], [1, 2]],
            BayerPattern::Bggr => [[2, 1], [1, 0]],
            BayerPattern::Grbg => [[1, 0], [2, 1]],
            BayerPattern::Gbrg => [[1, 2], [0, 1]],
        };
        tile[y & 1][x & 1]
    }
    pub fn name(self) -> &'static str {
        match self {
            BayerPattern::Rggb => "RGGB",
            BayerPattern::Bggr => "BGGR",
            BayerPattern::Grbg => "GRBG",
            BayerPattern::Gbrg => "GBRG",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_uppercase().as_str() {
            "RGGB" => Some(BayerPattern::Rggb),
            "BGGR" => Some(BayerPattern::Bggr),
            "GRBG" => Some(BayerPattern::Grbg),
            "GBRG" => Some(BayerPattern::Gbrg),
            _ => None,
        }
    }
}

/// Mosaic a canvas into raw Bayer samples in `0..=1`
/// (one sample per pixel, the CFA channel's value).
pub fn bayer_mosaic(canvas: &Canvas, pattern: BayerPattern) -> Option<Vec<f32>> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    let mut out = vec![0f32; n];
    for y in 0..h {
        for x in 0..w {
            out[y * w + x] = rgb(canvas.pixels[y * w + x])[pattern.channel_at(x, y)];
        }
    }
    Some(out)
}

/// Demosaicing algorithm choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemosaicMethod {
    /// Bilinear interpolation of each channel plane.
    Bilinear,
    /// Malvar–He–Cutler gradient-corrected linear filters.
    Malvar,
}

/// Demosaic raw Bayer samples into a canvas. Alpha is opaque.
/// Samples are sanitised to `0..=1`.
pub fn demosaic(
    raw: &[f32],
    width: usize,
    height: usize,
    pattern: BayerPattern,
    method: DemosaicMethod,
) -> Option<Canvas> {
    if !checked_field(raw, width, height) {
        return None;
    }
    let n = width.checked_mul(height)?;
    if n > MAX_LEAP15_PIXELS || width > 8192 || height > 8192 {
        return None;
    }
    // A 1-wide/1-tall strip never samples one CFA
    // channel, and raw samples outside 0..=1 are not
    // sensor data: refuse instead of fabricating /
    // sanitising (proof round 15).
    if width < 2 || height < 2 || raw.iter().any(|v| !(0.0..=1.0).contains(v)) {
        return None;
    }
    let raw: Vec<f32> = raw.to_vec();
    // Mirrored reflection (not clamping): reflection
    // preserves Bayer parity, clamping would sample the
    // wrong CFA channel at the borders.
    let reflect = |v: i64, len: usize| -> usize {
        if len <= 1 {
            return 0;
        }
        let period = 2 * (len as i64 - 1);
        let m = v.rem_euclid(period);
        if m >= len as i64 {
            (period - m) as usize
        } else {
            m as usize
        }
    };
    let at = |x: i64, y: i64| -> f32 { raw[reflect(y, height) * width + reflect(x, width)] };
    let mut pixels = vec![0u32; n];
    for y in 0..height as i64 {
        for x in 0..width as i64 {
            let sampled = pattern.channel_at(x as usize, y as usize);
            let mut c = [0f32; 3];
            c[sampled] = at(x, y);
            match method {
                DemosaicMethod::Bilinear => {
                    for ch in 0..3 {
                        if ch == sampled {
                            continue;
                        }
                        // Average same-channel neighbours in the
                        // 3x3 window (2 or 4 of them for Bayer).
                        let mut sum = 0f32;
                        let mut count = 0f32;
                        for dy in -1..=1i64 {
                            for dx in -1..=1i64 {
                                if dx == 0 && dy == 0 {
                                    continue;
                                }
                                let nx = x + dx;
                                let ny = y + dy;
                                if nx < 0 || ny < 0 || nx >= width as i64 || ny >= height as i64 {
                                    continue;
                                }
                                if pattern.channel_at(nx as usize, ny as usize) == ch {
                                    sum += at(nx, ny);
                                    count += 1.0;
                                }
                            }
                        }
                        c[ch] = if count > 0.0 { sum / count } else { at(x, y) };
                    }
                }
                DemosaicMethod::Malvar => {
                    // Malvar-He-Cutler 5x5 kernels, applied by
                    // case: green at R/B, R/B at green (two
                    // orientations), R at B / B at R.
                    let g = |dx: i64, dy: i64| at(x + dx, y + dy);
                    let centre = g(0, 0);
                    if sampled == 1 {
                        // Green site: missing R and B lie along
                        // one axis each.
                        let horiz_ch = pattern.channel_at((x + 1).max(0) as usize, y as usize);
                        // Published kernels (unit DC gain):
                        // R/B at green, channel along x:
                        //   [0 0 .5 0 0; 0 -1 0 -1 0;
                        //    -1 4 5 4 -1; ...] / 8, transposed
                        // for the channel along y.
                        let diag = g(-1, -1) + g(1, -1) + g(-1, 1) + g(1, 1);
                        let horiz = (0.5 * (g(0, -2) + g(0, 2)) - diag - g(-2, 0) - g(2, 0)
                            + 4.0 * (g(-1, 0) + g(1, 0))
                            + 5.0 * centre)
                            / 8.0;
                        let vert = (0.5 * (g(-2, 0) + g(2, 0)) - diag - g(0, -2) - g(0, 2)
                            + 4.0 * (g(0, -1) + g(0, 1))
                            + 5.0 * centre)
                            / 8.0;
                        if horiz_ch == 0 {
                            c[0] = horiz;
                            c[2] = vert;
                        } else {
                            c[2] = horiz;
                            c[0] = vert;
                        }
                    } else {
                        // R or B site: green from the cross
                        // kernel, opposite colour from diagonals.
                        c[1] = (-g(-2, 0) - g(2, 0) - g(0, -2) - g(0, 2)
                            + 2.0 * (g(-1, 0) + g(1, 0) + g(0, -1) + g(0, 1))
                            + 4.0 * centre)
                            / 8.0;
                        let other = 2 - sampled;
                        // R at B / B at R kernel:
                        // [-1.5 axial-2, +2 diagonals, 6 centre]/8.
                        c[other] = (-1.5 * (g(-2, 0) + g(2, 0) + g(0, -2) + g(0, 2))
                            + 2.0 * (g(-1, -1) + g(1, -1) + g(-1, 1) + g(1, 1))
                            + 6.0 * centre)
                            / 8.0;
                    }
                }
            }
            pixels[y as usize * width + x as usize] = pack(0xff, c);
        }
    }
    Canvas::from_pixels(width as u32, height as u32, pixels)
}

/// A detected sensor defect.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SensorDefect {
    pub x: usize,
    pub y: usize,
    pub value: f32,
    /// Median of same-channel neighbours (the expected value).
    pub expected: f32,
    /// True for hot (too bright), false for dead/stuck-low.
    pub hot: bool,
}

/// Detect hot/dead pixels in raw Bayer samples: a sample
/// deviating from the median of its same-channel neighbours
/// (distance-2 axial + diagonal) by more than `threshold`
/// is a defect. More than [`MAX_SENSOR_DEFECTS`] defects
/// refuses rather than truncating the scan.
pub fn detect_sensor_defects(
    raw: &[f32],
    width: usize,
    height: usize,
    pattern: BayerPattern,
    threshold: f32,
) -> Option<Vec<SensorDefect>> {
    if !checked_field(raw, width, height) || width.checked_mul(height)? > MAX_LEAP15_PIXELS {
        return None;
    }
    // False-clean audits refuse (proof17): invalid raw
    // samples, a substituted threshold, or geometry too
    // small for every pixel to have >= 3 same-channel
    // neighbours (below 3x3 some pixels are unaudited).
    if width < 3
        || height < 3
        || !(0.0..=1.0).contains(&threshold)
        || raw.iter().any(|v| !(0.0..=1.0).contains(v))
    {
        return None;
    }
    let at = |x: i64, y: i64| -> Option<f32> {
        if x < 0 || y < 0 || x >= width as i64 || y >= height as i64 {
            None
        } else {
            Some(raw[y as usize * width + x as usize])
        }
    };
    let mut defects = Vec::new();
    for y in 0..height as i64 {
        for x in 0..width as i64 {
            let _ = pattern.channel_at(x as usize, y as usize);
            let mut neighbours: Vec<f32> = Vec::with_capacity(8);
            for (dx, dy) in [
                (-2, 0),
                (2, 0),
                (0, -2),
                (0, 2),
                (-2, -2),
                (2, -2),
                (-2, 2),
                (2, 2),
            ] {
                if let Some(v) = at(x + dx, y + dy) {
                    neighbours.push(v);
                }
            }
            if neighbours.len() < 3 {
                continue;
            }
            neighbours.sort_by(|a, b| a.total_cmp(b));
            let median = neighbours[neighbours.len() / 2];
            let value = at(x, y).unwrap_or(0.0);
            if (value - median).abs() > threshold {
                defects.push(SensorDefect {
                    x: x as usize,
                    y: y as usize,
                    value,
                    expected: median,
                    hot: value > median,
                });
                if defects.len() > MAX_SENSOR_DEFECTS {
                    // Truncated scan: indistinguishable from
                    // complete, and correction would leave
                    // the rest defective while reporting
                    // success. Refuse (proof17).
                    return None;
                }
            }
        }
    }
    Some(defects)
}

/// Replace detected defects in raw samples with their
/// expected (neighbour-median) values. Returns the corrected
/// samples and the defect count.
pub fn correct_sensor_defects(
    raw: &[f32],
    width: usize,
    height: usize,
    pattern: BayerPattern,
    threshold: f32,
) -> Option<(Vec<f32>, usize)> {
    let defects = detect_sensor_defects(raw, width, height, pattern, threshold)?;
    let mut out: Vec<f32> = raw.to_vec();
    for d in &defects {
        out[d.y * width + d.x] = d.expected.clamp(0.0, 1.0);
    }
    Some((out, defects.len()))
}

/// Flat-field correction: `corrected = raw * mean(flat) /
/// flat` per pixel (with an optional dark frame subtracted
/// first when supplied via [`flat_field_correct_dark`]).
/// Gains are clamped so a near-zero flat sample cannot blow
/// up the result.
pub fn flat_field_correct(
    raw: &[f32],
    flat: &[f32],
    width: usize,
    height: usize,
) -> Option<Vec<f32>> {
    flat_field_correct_dark(raw, flat, None, width, height)
}

pub fn flat_field_correct_dark(
    raw: &[f32],
    flat: &[f32],
    dark: Option<&[f32]>,
    width: usize,
    height: usize,
) -> Option<Vec<f32>> {
    if !checked_field(raw, width, height) || !checked_field(flat, width, height) {
        return None;
    }
    if width.checked_mul(height)? > MAX_LEAP15_PIXELS {
        return None;
    }
    if let Some(d) = dark {
        if !checked_field(d, width, height) {
            return None;
        }
    }
    // Samples are 0..=1 sensor data (as
    // detect_sensor_defects already requires); invalid
    // samples were cleaned to 0 and corrected anyway.
    let in_range = |field: &[f32]| field.iter().all(|v| (0.0..=1.0).contains(v));
    if !in_range(raw) || !in_range(flat) || dark.is_some_and(|d| !in_range(d)) {
        return None;
    }
    let flat_mean: f64 = flat.iter().map(|v| *v as f64).sum::<f64>() / flat.len() as f64;
    if flat_mean <= 0.0 {
        return None;
    }
    let mut out = vec![0f32; raw.len()];
    for i in 0..raw.len() {
        let dark_v = dark.map(|d| d[i]).unwrap_or(0.0);
        let flat_v = flat[i] - dark_v;
        if flat_v <= 0.0 {
            // Dead flat pixel: no signal to correct with.
            return None;
        }
        let gain = (flat_mean / flat_v as f64).clamp(0.25, 8.0);
        out[i] = ((raw[i] - dark_v) as f64 * gain).clamp(0.0, 1.0) as f32;
    }
    Some(out)
}

/// Vignette gain field: `1 + a*r^2 + b*r^4 + c*r^6` with `r`
/// the normalised distance from the centre (1 at the
/// corner), the standard polynomial lens-shading model.
/// Gains are clamped to `0.25..=8`.
pub fn vignette_gain_field(width: usize, height: usize, coeffs: [f32; 3]) -> Option<Vec<f32>> {
    let n = width.checked_mul(height)?;
    if n == 0 || n > MAX_LEAP15_PIXELS || width > 8192 || height > 8192 {
        return None;
    }
    if coeffs.iter().any(|v| !(-4.0..=16.0).contains(v)) {
        return None;
    }
    let [a, b, c] = coeffs.map(|v| v as f64);
    let cx = (width - 1) as f64 / 2.0;
    let cy = (height - 1) as f64 / 2.0;
    let max_r2 = (cx * cx + cy * cy).max(1e-9);
    let mut out = vec![0f32; n];
    for y in 0..height {
        for x in 0..width {
            let dx = x as f64 - cx;
            let dy = y as f64 - cy;
            let r2 = (dx * dx + dy * dy) / max_r2;
            let gain = 1.0 + a * r2 + b * r2 * r2 + c * r2 * r2 * r2;
            out[y * width + x] = gain.clamp(0.25, 8.0) as f32;
        }
    }
    Some(out)
}

/// Apply a per-pixel gain field to a canvas (lens-shading /
/// flat-field style correction in display space).
pub fn apply_gain_field(canvas: &Canvas, gains: &[f32]) -> Option<Canvas> {
    let (_, _, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if gains.len() != n || gains.iter().any(|g| !(0.0..=16.0).contains(g)) {
        return None;
    }
    let fields = channel_fields(canvas);
    let mut out: [Vec<f32>; 3] = [vec![0.0; n], vec![0.0; n], vec![0.0; n]];
    for i in 0..n {
        let g = gains[i];
        for c in 0..3 {
            out[c][i] = fields[c][i] * g;
        }
    }
    canvas_from_fields(canvas, &out)
}

/// Lateral chromatic-aberration correction: resample the red
/// and blue channels radially about the centre by
/// `red_scale` / `blue_scale` (1.0 = unchanged; green is
/// the reference). Bilinear, edge-clamped.
pub fn correct_chromatic_aberration(
    canvas: &Canvas,
    red_scale: f32,
    blue_scale: f32,
) -> Option<Canvas> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if !(0.9..=1.1).contains(&red_scale) || !(0.9..=1.1).contains(&blue_scale) {
        return None;
    }
    let scales = [red_scale as f64, 1.0, blue_scale as f64];
    let fields = channel_fields(canvas);
    let cx = (w - 1) as f64 / 2.0;
    let cy = (h - 1) as f64 / 2.0;
    let sample = |field: &[f32], x: f64, y: f64| -> f32 {
        let x = x.clamp(0.0, (w - 1) as f64);
        let y = y.clamp(0.0, (h - 1) as f64);
        let x0 = x.floor() as usize;
        let y0 = y.floor() as usize;
        let x1 = (x0 + 1).min(w - 1);
        let y1 = (y0 + 1).min(h - 1);
        let fx = (x - x0 as f64) as f32;
        let fy = (y - y0 as f64) as f32;
        field[y0 * w + x0] * (1.0 - fx) * (1.0 - fy)
            + field[y0 * w + x1] * fx * (1.0 - fy)
            + field[y1 * w + x0] * (1.0 - fx) * fy
            + field[y1 * w + x1] * fx * fy
    };
    let mut out: [Vec<f32>; 3] = [vec![0.0; n], vec![0.0; n], vec![0.0; n]];
    for y in 0..h {
        for x in 0..w {
            for c in 0..3 {
                let sx = cx + (x as f64 - cx) * scales[c];
                let sy = cy + (y as f64 - cy) * scales[c];
                out[c][y * w + x] = sample(&fields[c], sx, sy);
            }
        }
    }
    canvas_from_fields(canvas, &out)
}

/// Sensor audit summary for a canvas treated as a raw frame:
/// hot/dead defect counts on its luma-as-raw samples and the
/// corner-to-centre brightness ratio (vignetting indicator).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SensorReport {
    pub hot: usize,
    pub dead: usize,
    pub corner_centre_ratio: f64,
}

pub fn sensor_report(canvas: &Canvas, threshold: f32) -> Option<SensorReport> {
    let (w, h, _) = checked(canvas, MAX_LEAP15_PIXELS)?;
    // Corner/centre patches need room to be distinct;
    // a 1x1 "perfect audit" is false-ready (proof17).
    if w < 16 || h < 16 {
        return None;
    }
    let raw = luma_field(canvas);
    let defects = detect_sensor_defects(&raw, w, h, BayerPattern::Rggb, threshold)?;
    let hot = defects.iter().filter(|d| d.hot).count();
    let dead = defects.len() - hot;
    let patch = |cx: usize, cy: usize| -> f64 {
        let r = 2usize;
        let mut sum = 0f64;
        let mut count = 0usize;
        for dy in 0..=2 * r {
            for dx in 0..=2 * r {
                let x = cx.saturating_add(dx).saturating_sub(r).min(w - 1);
                let y = cy.saturating_add(dy).saturating_sub(r).min(h - 1);
                sum += raw[y * w + x] as f64;
                count += 1;
            }
        }
        sum / count as f64
    };
    let centre = patch(w / 2, h / 2);
    let corners = (patch(0, 0) + patch(w - 1, 0) + patch(0, h - 1) + patch(w - 1, h - 1)) / 4.0;
    Some(SensorReport {
        hot,
        dead,
        corner_centre_ratio: if centre > 1e-6 { corners / centre } else { 0.0 },
    })
}

// ---------------------------------------------------------------------
// 6. Phase-correlation registration and LSB steganography
// ---------------------------------------------------------------------

/// Iterative radix-2 FFT (complex, `f64`). Length must be a
/// power of two; `inverse` conjugates and scales by `1/n`.
fn fft(re: &mut [f64], im: &mut [f64], inverse: bool) {
    let n = re.len();
    if n <= 1 || im.len() != n || !n.is_power_of_two() {
        return;
    }
    // Bit-reversal permutation.
    let bits = n.trailing_zeros();
    for i in 0..n {
        let j = (i as u32).reverse_bits() >> (32 - bits);
        let j = j as usize;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let sign = if inverse { 1.0 } else { -1.0 };
    let mut len = 2usize;
    while len <= n {
        let ang = sign * std::f64::consts::TAU / len as f64;
        let (wlen_re, wlen_im) = (ang.cos(), ang.sin());
        for chunk in (0..n).step_by(len) {
            let (mut w_re, mut w_im) = (1.0f64, 0.0f64);
            for k in 0..len / 2 {
                let u = chunk + k;
                let v = chunk + k + len / 2;
                let t_re = re[v] * w_re - im[v] * w_im;
                let t_im = re[v] * w_im + im[v] * w_re;
                re[v] = re[u] - t_re;
                im[v] = im[u] - t_im;
                re[u] += t_re;
                im[u] += t_im;
                let next_re = w_re * wlen_re - w_im * wlen_im;
                w_im = w_re * wlen_im + w_im * wlen_re;
                w_re = next_re;
            }
        }
        len *= 2;
    }
    if inverse {
        for i in 0..n {
            re[i] /= n as f64;
            im[i] /= n as f64;
        }
    }
}

fn next_pow2_at_least(v: usize) -> Option<usize> {
    let mut p = 1usize;
    while p < v {
        p = p.checked_mul(2)?;
        if p > MAX_PHASE_PIXELS {
            return None;
        }
    }
    Some(p)
}

/// Phase-correlation shift estimate between two same-size
/// canvases: `moving` is `reference` shifted by `(dx, dy)`
/// (positive dx = content moved right). `peak` is the
/// normalised correlation peak height (1 = perfect shifted
/// copy), `peak_ratio` peak over mean response, and
/// `sub_dx/sub_dy` a parabolic sub-pixel refinement.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PhaseShift {
    pub dx: i32,
    pub dy: i32,
    pub sub_dx: f64,
    pub sub_dy: f64,
    pub peak: f64,
    pub peak_ratio: f64,
}

pub fn phase_correlation(reference: &Canvas, moving: &Canvas) -> Option<PhaseShift> {
    let (w, h, n) = checked(reference, MAX_LEAP15_PIXELS)?;
    let (mw, mh, _) = checked(moving, MAX_LEAP15_PIXELS)?;
    if mw != w || mh != h || n > MAX_PHASE_PIXELS {
        return None;
    }
    let pw = next_pow2_at_least(w)?;
    let ph = next_pow2_at_least(h)?;
    if pw.checked_mul(ph)? > MAX_PHASE_PIXELS {
        return None;
    }
    // Windowed (Hann) mean-removed luma spectra.
    let spectrum = |canvas: &Canvas| -> (Vec<f64>, Vec<f64>) {
        let luma = luma_field(canvas);
        let mean: f64 = luma.iter().map(|v| *v as f64).sum::<f64>() / n as f64;
        let mut re = vec![0f64; pw * ph];
        let mut im = vec![0f64; pw * ph];
        for y in 0..h {
            let wy = if h > 1 {
                0.5 - 0.5 * (std::f64::consts::TAU * y as f64 / (h - 1) as f64).cos()
            } else {
                1.0
            };
            for x in 0..w {
                let wx = if w > 1 {
                    0.5 - 0.5 * (std::f64::consts::TAU * x as f64 / (w - 1) as f64).cos()
                } else {
                    1.0
                };
                re[y * pw + x] = (luma[y * w + x] as f64 - mean) * wx * wy;
            }
        }
        // Rows then columns.
        for y in 0..ph {
            let (mut rr, mut ri): (Vec<f64>, Vec<f64>) = (
                re[y * pw..(y + 1) * pw].to_vec(),
                im[y * pw..(y + 1) * pw].to_vec(),
            );
            fft(&mut rr, &mut ri, false);
            re[y * pw..(y + 1) * pw].copy_from_slice(&rr);
            im[y * pw..(y + 1) * pw].copy_from_slice(&ri);
        }
        for x in 0..pw {
            let mut cr: Vec<f64> = (0..ph).map(|y| re[y * pw + x]).collect();
            let mut ci: Vec<f64> = (0..ph).map(|y| im[y * pw + x]).collect();
            fft(&mut cr, &mut ci, false);
            for y in 0..ph {
                re[y * pw + x] = cr[y];
                im[y * pw + x] = ci[y];
            }
        }
        (re, im)
    };
    let (a_re, a_im) = spectrum(reference);
    let (b_re, b_im) = spectrum(moving);
    // Normalised cross-power spectrum: B * conj(A) / |B * conj(A)|.
    let mut re = vec![0f64; pw * ph];
    let mut im = vec![0f64; pw * ph];
    for i in 0..pw * ph {
        let num_re = b_re[i] * a_re[i] + b_im[i] * a_im[i];
        let num_im = b_im[i] * a_re[i] - b_re[i] * a_im[i];
        let mag = (num_re * num_re + num_im * num_im).sqrt();
        if mag > 1e-12 {
            re[i] = num_re / mag;
            im[i] = num_im / mag;
        }
    }
    // Inverse 2-D FFT.
    for y in 0..ph {
        let (mut rr, mut ri): (Vec<f64>, Vec<f64>) = (
            re[y * pw..(y + 1) * pw].to_vec(),
            im[y * pw..(y + 1) * pw].to_vec(),
        );
        fft(&mut rr, &mut ri, true);
        re[y * pw..(y + 1) * pw].copy_from_slice(&rr);
        im[y * pw..(y + 1) * pw].copy_from_slice(&ri);
    }
    for x in 0..pw {
        let mut cr: Vec<f64> = (0..ph).map(|y| re[y * pw + x]).collect();
        let mut ci: Vec<f64> = (0..ph).map(|y| im[y * pw + x]).collect();
        fft(&mut cr, &mut ci, true);
        for y in 0..ph {
            re[y * pw + x] = cr[y];
            im[y * pw + x] = ci[y];
        }
    }
    // Peak search over the response (real part).
    let mut best = f64::NEG_INFINITY;
    let mut best_idx = 0usize;
    let mut sum = 0f64;
    for (i, v) in re.iter().enumerate() {
        sum += v.abs();
        if *v > best {
            best = *v;
            best_idx = i;
        }
    }
    let mean_abs = sum / (pw * ph) as f64;
    let px = (best_idx % pw) as i64;
    let py = (best_idx / pw) as i64;
    // Wrap to signed shift in (-size/2, size/2].
    let wrap = |v: i64, size: usize| -> i64 {
        if v > size as i64 / 2 {
            v - size as i64
        } else {
            v
        }
    };
    let dx = wrap(px, pw);
    let dy = wrap(py, ph);
    // Parabolic sub-pixel refinement (circular neighbours).
    let at = |x: i64, y: i64| -> f64 {
        let xx = x.rem_euclid(pw as i64) as usize;
        let yy = y.rem_euclid(ph as i64) as usize;
        re[yy * pw + xx]
    };
    let refine = |c: f64, l: f64, r: f64| -> f64 {
        let denom = l - 2.0 * c + r;
        if denom.abs() < 1e-12 {
            0.0
        } else {
            (0.5 * (l - r) / denom).clamp(-1.0, 1.0)
        }
    };
    let sub_x = refine(best, at(px - 1, py), at(px + 1, py));
    let sub_y = refine(best, at(px, py - 1), at(px, py + 1));
    Some(PhaseShift {
        dx: dx as i32,
        dy: dy as i32,
        sub_dx: dx as f64 + sub_x,
        sub_dy: dy as f64 + sub_y,
        peak: best,
        peak_ratio: if mean_abs > 1e-12 {
            best / mean_abs
        } else {
            0.0
        },
    })
}

/// CRC-32 (IEEE) of a byte slice, table-free bitwise form
/// (payloads are capped, so speed is not a concern).
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Stego frame magic: `CRB1`.
const STEGO_MAGIC: [u8; 4] = *b"CRB1";
/// Frame overhead: magic + u32 length + u32 CRC.
pub const STEGO_OVERHEAD: usize = 12;

/// Payload capacity in bytes for a canvas (3 LSBs per pixel
/// in R/G/B, minus frame overhead). Zero when too small.
pub fn stego_capacity(canvas: &Canvas) -> usize {
    match checked(canvas, MAX_LEAP15_PIXELS) {
        Some((_, _, n)) => (n * 3 / 8).saturating_sub(STEGO_OVERHEAD),
        None => 0,
    }
}

/// Embed `payload` in the R/G/B LSBs of a copy of `canvas`,
/// framed with magic, length and CRC-32. Pixel values change
/// by at most 1 per channel. `None` when the payload exceeds
/// capacity or the cap.
pub fn stego_embed(canvas: &Canvas, payload: &[u8]) -> Option<Canvas> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if payload.len() > MAX_STEGO_BYTES || payload.len() > stego_capacity(canvas) {
        return None;
    }
    let mut frame = Vec::with_capacity(STEGO_OVERHEAD + payload.len());
    frame.extend_from_slice(&STEGO_MAGIC);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&crc32(payload).to_le_bytes());
    frame.extend_from_slice(payload);
    let mut pixels = canvas.pixels.clone();
    let mut bit = 0usize;
    for px in pixels.iter_mut().take(n) {
        for shift in [16u32, 8, 0] {
            if bit >= frame.len() * 8 {
                break;
            }
            let b = (frame[bit / 8] >> (bit % 8)) & 1;
            *px = (*px & !(1u32 << shift)) | ((b as u32) << shift);
            bit += 1;
        }
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// Extract a framed LSB payload. `None` when no valid frame
/// is present (bad magic, implausible length, CRC mismatch)
/// — a clean canvas is an expected `None`, not an error.
pub fn stego_extract(canvas: &Canvas) -> Option<Vec<u8>> {
    let (_, _, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    let total_bits = n.checked_mul(3)?;
    let read_bytes = |count: usize| -> Option<Vec<u8>> {
        if count.checked_mul(8)? > total_bits || count > MAX_STEGO_BYTES + STEGO_OVERHEAD {
            return None;
        }
        let mut out = vec![0u8; count];
        let mut bit = 0usize;
        for px in canvas.pixels.iter().take(n) {
            for shift in [16u32, 8, 0] {
                if bit >= count * 8 {
                    return Some(out);
                }
                let b = ((px >> shift) & 1) as u8;
                out[bit / 8] |= b << (bit % 8);
                bit += 1;
            }
        }
        Some(out)
    };
    let header = read_bytes(STEGO_OVERHEAD)?;
    if header[0..4] != STEGO_MAGIC {
        return None;
    }
    let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    let crc = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    if len > MAX_STEGO_BYTES || len > stego_capacity(canvas) {
        return None;
    }
    let frame = read_bytes(STEGO_OVERHEAD + len)?;
    let payload = frame[STEGO_OVERHEAD..].to_vec();
    if crc32(&payload) != crc {
        return None;
    }
    Some(payload)
}

/// Chi-square pairs-of-values audit: LSB embedding equalises
/// the frequencies of value pairs (2k, 2k+1). Returns the
/// chi-square statistic, degrees of freedom, and a
/// suspicion score in `0..=1` (near 1 when pair frequencies
/// are suspiciously equal relative to chance, per the
/// Westfeld–Pfitzmann attack). A heuristic audit, not proof.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StegoAudit {
    pub chi_square: f64,
    pub degrees_of_freedom: usize,
    pub suspicion: f64,
    pub capacity_bytes: usize,
    pub framed_payload: bool,
}

pub fn stego_audit(canvas: &Canvas) -> Option<StegoAudit> {
    let (_, _, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    let mut hist = [0u64; 256];
    for &px in canvas.pixels.iter().take(n) {
        for shift in [16u32, 8, 0] {
            hist[((px >> shift) & 0xff) as usize] += 1;
        }
    }
    let mut chi = 0f64;
    let mut categories = 0usize;
    for k in 0..128 {
        let pair = hist[2 * k] + hist[2 * k + 1];
        if pair < 8 {
            continue;
        }
        let expected = pair as f64 / 2.0;
        for v in [hist[2 * k], hist[2 * k + 1]] {
            let d = v as f64 - expected;
            chi += d * d / expected;
        }
        categories += 1;
    }
    let dof = categories.saturating_sub(1);
    // Suspicion: chi-square per dof near 0 means pairs are
    // equalised (embedded); natural images sit well above 1.
    let suspicion = if dof > 0 {
        let ratio = chi / dof as f64;
        (1.0 / (1.0 + ratio)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    Some(StegoAudit {
        chi_square: chi,
        degrees_of_freedom: dof,
        suspicion,
        capacity_bytes: stego_capacity(canvas),
        framed_payload: stego_extract(canvas).is_some(),
    })
}

/// LSB plane visualisation: bit `bit` (0 = LSB) of each
/// channel stretched to black/white, for visual inspection
/// of hidden planes.
pub fn bit_plane(canvas: &Canvas, bit: u32) -> Option<Canvas> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    if bit > 7 {
        return None;
    }
    let mut pixels = Vec::with_capacity(n);
    for &px in canvas.pixels.iter().take(n) {
        let ch = |shift: u32| -> u32 {
            if (px >> (shift + bit)) & 1 == 1 {
                0xff
            } else {
                0
            }
        };
        // Opaque: carrying source alpha emitted stored
        // RGB under alpha 0 (proof16).
        pixels.push(0xff00_0000 | (ch(16) << 16) | (ch(8) << 8) | ch(0));
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

// ---------------------------------------------------------------------
// 7. Cross-cutting utilities built on the subsystems above
// ---------------------------------------------------------------------

/// Guided upsampling (joint upsampling): a low-resolution
/// field (e.g. a coarse alpha matte or depth map) is
/// bilinearly upsampled to the guide canvas geometry, then
/// refined with the guided filter so its edges snap to the
/// guide's structure. `None` when the refinement overshoots
/// `0..=1` by more than float dust (proof21).
pub fn guided_upsample(
    guide: &Canvas,
    low: &[f32],
    low_width: usize,
    low_height: usize,
    radius: u32,
    eps: f32,
) -> Option<Vec<f32>> {
    let (w, h, n) = checked(guide, MAX_LEAP15_PIXELS)?;
    if !checked_field(low, low_width, low_height)
        || low_width > w.saturating_mul(4)
        || low_height > h.saturating_mul(4)
        || low.iter().any(|v| !(0.0..=1.0).contains(v))
    {
        return None;
    }
    let mut up = vec![0f32; n];
    for y in 0..h {
        // Pixel-centre aligned mapping into the low-res field.
        let fy = ((y as f64 + 0.5) * low_height as f64 / h as f64 - 0.5)
            .clamp(0.0, (low_height - 1) as f64);
        let y0 = fy.floor() as usize;
        let y1 = (y0 + 1).min(low_height - 1);
        let ty = (fy - y0 as f64) as f32;
        for x in 0..w {
            let fx = ((x as f64 + 0.5) * low_width as f64 / w as f64 - 0.5)
                .clamp(0.0, (low_width - 1) as f64);
            let x0 = fx.floor() as usize;
            let x1 = (x0 + 1).min(low_width - 1);
            let tx = (fx - x0 as f64) as f32;
            let sample = |xx: usize, yy: usize| -> f32 { low[yy * low_width + xx] };
            up[y * w + x] = sample(x0, y0) * (1.0 - tx) * (1.0 - ty)
                + sample(x1, y0) * tx * (1.0 - ty)
                + sample(x0, y1) * (1.0 - tx) * ty
                + sample(x1, y1) * tx * ty;
        }
    }
    let guide_luma = luma_field(guide);
    let refined = guided_filter_field(&guide_luma, &up, w, h, radius, eps)?;
    mask_in_range(refined)
}

/// Density-driven Poisson-disk sampling over a canvas:
/// minimum spacing interpolates between `min_radius` in the
/// darkest areas and `max_radius` in the brightest, so
/// samples concentrate where the image is dark (a blue-noise
/// alternative to Lloyd stippling, with a hard spacing
/// guarantee instead of a centroid equilibrium).
pub fn poisson_disk_canvas(
    canvas: &Canvas,
    min_radius: f32,
    max_radius: f32,
    seed: u64,
) -> Option<Vec<SamplePoint>> {
    let (w, h, _) = checked(canvas, MAX_LEAP15_PIXELS)?;
    // Refuse, never sanitise (proof16): substituted radii
    // sample at a spacing the caller never asked for.
    if !min_radius.is_finite()
        || !max_radius.is_finite()
        || !(0.5..=512.0).contains(&min_radius)
        || !(0.5..=1024.0).contains(&max_radius)
        || max_radius < min_radius
    {
        return None;
    }
    let (lo, hi) = (min_radius, max_radius);
    // Composite over white so transparent guide pixels
    // read bright (sparse), not dark (dense).
    let luma: Vec<f32> = canvas
        .pixels
        .iter()
        .map(|&px| {
            let a = alpha(px) as f32 / 255.0;
            a * luma(px) + (1.0 - a)
        })
        .collect();
    let radius_at = |x: f32, y: f32| -> f32 {
        let ix = clamp_idx(x.round() as i64, w);
        let iy = clamp_idx(y.round() as i64, h);
        let darkness = 1.0 - luma[iy * w + ix].clamp(0.0, 1.0);
        hi + (lo - hi) * darkness
    };
    let points = poisson_disk_variable(w as f32, h as f32, seed, &radius_at);
    if points.is_empty() {
        None
    } else {
        Some(points)
    }
}

/// Demosaicing quality report against a reference canvas:
/// per-channel RMSE and overall PSNR in dB (capped at 99).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DemosaicReport {
    pub rmse: [f64; 3],
    pub psnr_db: f64,
    pub max_abs_error: f64,
}

pub fn demosaic_report(reference: &Canvas, demosaiced: &Canvas) -> Option<DemosaicReport> {
    let (w, h, n) = checked(reference, MAX_LEAP15_PIXELS)?;
    let (dw, dh, _) = checked(demosaiced, MAX_LEAP15_PIXELS)?;
    if dw != w || dh != h {
        return None;
    }
    let mut sse = [0f64; 3];
    let mut max_err = 0f64;
    for i in 0..n {
        let a = rgb(reference.pixels[i]);
        let b = rgb(demosaiced.pixels[i]);
        for c in 0..3 {
            let d = a[c] as f64 - b[c] as f64;
            sse[c] += d * d;
            max_err = max_err.max(d.abs());
        }
    }
    let rmse = [
        (sse[0] / n as f64).sqrt(),
        (sse[1] / n as f64).sqrt(),
        (sse[2] / n as f64).sqrt(),
    ];
    let mse: f64 = sse.iter().sum::<f64>() / (3.0 * n as f64);
    let psnr_db = if mse <= 1e-12 {
        99.0
    } else {
        (10.0 * (1.0 / mse).log10()).min(99.0)
    };
    Some(DemosaicReport {
        rmse,
        psnr_db,
        max_abs_error: max_err,
    })
}

/// Integer-translate a canvas by `(dx, dy)` with edge
/// replication (the alignment step after a phase-correlation
/// estimate). Shifts are clamped to the canvas extent.
pub fn translate_canvas(canvas: &Canvas, dx: i32, dy: i32) -> Option<Canvas> {
    let (w, h, n) = checked(canvas, MAX_LEAP15_PIXELS)?;
    let dx = (dx as i64).clamp(-(w as i64), w as i64);
    let dy = (dy as i64).clamp(-(h as i64), h as i64);
    let mut pixels = vec![0u32; n];
    for y in 0..h as i64 {
        let sy = clamp_idx(y - dy, h);
        for x in 0..w as i64 {
            let sx = clamp_idx(x - dx, w);
            pixels[y as usize * w + x as usize] = canvas.pixels[sy * w + sx];
        }
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// Align `moving` onto `reference` by the phase-correlation
/// shift estimate. Returns the aligned canvas and the
/// estimate; the caller can judge `peak` before trusting it.
pub fn phase_align(reference: &Canvas, moving: &Canvas) -> Option<(Canvas, PhaseShift)> {
    let shift = phase_correlation(reference, moving)?;
    // Content in `moving` sits at reference position + shift,
    // so translating by -shift brings it back.
    let aligned = translate_canvas(moving, -shift.dx, -shift.dy)?;
    Some((aligned, shift))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canvas(w: u32, h: u32, fill: u32) -> Canvas {
        Canvas::new(w, h, fill)
    }

    fn half_canvas() -> Canvas {
        // Left black, right white, sharp vertical edge.
        let mut c = canvas(32, 32, 0xff00_0000);
        for y in 0..32usize {
            for x in 16..32usize {
                c.pixels[y * 32 + x] = 0xffff_ffff;
            }
        }
        c
    }

    fn noisy_flat() -> Canvas {
        let mut c = canvas(32, 32, 0xff80_8080);
        let mut rng = Rng::new(7);
        for px in &mut c.pixels {
            let d = (rng.below(41) as i32 - 20).clamp(-128, 127);
            let v = (128 + d).clamp(0, 255) as u32;
            *px = 0xff00_0000 | (v << 16) | (v << 8) | v;
        }
        c
    }

    fn mean_abs_diff(a: &Canvas, b: &Canvas) -> f64 {
        a.pixels
            .iter()
            .zip(&b.pixels)
            .map(|(x, y)| (luma(*x) - luma(*y)).abs() as f64)
            .sum::<f64>()
            / a.pixels.len() as f64
    }

    // ---- guided filtering ----

    #[test]
    fn guided_smooth_preserves_edge_smooths_flat() {
        let mut c = half_canvas();
        // Add noise away from the edge.
        let mut rng = Rng::new(3);
        for px in &mut c.pixels {
            let base = if *px == 0xffff_ffff { 235 } else { 20 };
            let v = (base + rng.below(21) as i32 - 10).clamp(0, 255) as u32;
            *px = 0xff00_0000 | (v << 16) | (v << 8) | v;
        }
        let out = guided_smooth(&c, 4, 0.01).unwrap();
        // Edge contrast largely retained.
        let left = luma(out.pixels[16 * 32 + 8]);
        let right = luma(out.pixels[16 * 32 + 24]);
        assert!(right - left > 0.6, "left {left} right {right}");
        // Flat-region variance reduced.
        let var = |cv: &Canvas| -> f64 {
            let vals: Vec<f64> = (0..32)
                .flat_map(|y| (2..12).map(move |x| (y, x)))
                .map(|(y, x)| luma(cv.pixels[y * 32 + x]) as f64)
                .collect();
            let m = vals.iter().sum::<f64>() / vals.len() as f64;
            vals.iter().map(|v| (v - m) * (v - m)).sum::<f64>() / vals.len() as f64
        };
        assert!(var(&out) < var(&c) * 0.5, "{} vs {}", var(&out), var(&c));
    }

    #[test]
    fn guided_flat_is_identity() {
        let c = canvas(16, 16, 0xff40_80_c0);
        let out = guided_smooth(&c, 4, 0.01).unwrap();
        assert!(mean_abs_diff(&c, &out) < 0.01);
    }

    #[test]
    fn guided_cross_transfers_structure() {
        // Flat grey input guided by a half/half guide: the
        // output must stay near grey (no structure invented
        // in value), but a noisy input guided by the sharp
        // guide keeps the edge sharper than self-guided.
        let guide = half_canvas();
        let flat = canvas(32, 32, 0xff80_8080);
        let out = guided_filter_canvas(&guide, &flat, 4, 0.01).unwrap();
        assert!(mean_abs_diff(&flat, &out) < 0.02);
        // Mismatched geometry refused.
        assert!(guided_filter_canvas(&guide, &canvas(8, 8, 0), 4, 0.01).is_none());
    }

    #[test]
    fn guided_feather_snaps_to_edge() {
        let c = half_canvas();
        // Coarse mask: ramp across the middle.
        let mut mask = vec![0f32; 32 * 32];
        for y in 0..32 {
            for x in 0..32 {
                mask[y * 32 + x] = (x as f32 / 31.0).clamp(0.0, 1.0);
            }
        }
        let refined = guided_feather(&c, &mask, 4, 0.001).unwrap();
        // Left of edge pulled down, right pulled up vs ramp.
        assert!(refined[16 * 32 + 12] < mask[16 * 32 + 12]);
        assert!(refined[16 * 32 + 20] > mask[16 * 32 + 20]);
        assert!(refined.iter().all(|v| (0.0..=1.0).contains(v)));
        assert!(guided_feather(&c, &[0.0; 4], 4, 0.01).is_none());
    }

    #[test]
    fn guided_detail_amount_one_is_identity() {
        let c = noisy_flat();
        let out = guided_detail_enhance(&c, 4, 0.01, 1.0).unwrap();
        assert!(mean_abs_diff(&c, &out) < 0.01);
        let boosted = guided_detail_enhance(&c, 4, 0.01, 3.0).unwrap();
        let base = guided_detail_enhance(&c, 4, 0.01, 0.0).unwrap();
        assert!(mean_abs_diff(&boosted, &c) > mean_abs_diff(&base, &c) * 0.5);
    }

    #[test]
    fn joint_bilateral_respects_guide_regions() {
        // Input: smooth ramp. Guide: half/half. Output should
        // not blend across the guide edge as much as within.
        let guide = half_canvas();
        let mut input = canvas(32, 32, 0xff00_0000);
        for y in 0..32usize {
            for x in 0..32usize {
                let v = (x * 255 / 31) as u32;
                input.pixels[y * 32 + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        let out = joint_bilateral(&guide, &input, 3.0, 0.05).unwrap();
        // Just left of edge stays darker than just right.
        let l = luma(out.pixels[16 * 32 + 15]);
        let r = luma(out.pixels[16 * 32 + 16]);
        assert!(r > l + 0.05, "l {l} r {r}");
        assert!(joint_bilateral(&guide, &canvas(4, 4, 0), 3.0, 0.1).is_none());
        // Hostile sigmas sanitised, not panicking.
        assert!(joint_bilateral(&guide, &input, f32::NAN, f32::INFINITY).is_none());
    }

    #[test]
    fn guided_report_flat_vs_textured() {
        let flat = guided_report(&canvas(16, 16, 0xff80_8080), 4, 0.01).unwrap();
        assert!(flat.mean_abs_detail < 1e-6);
        let noisy = guided_report(&noisy_flat(), 4, 0.01).unwrap();
        assert!(noisy.mean_abs_detail > 0.005);
        assert!(noisy.strong_detail_fraction > 0.0);
    }

    #[test]
    fn guided_field_hostile_inputs() {
        // Refused, not sanitised (proof17).
        assert!(guided_filter_field(&[f32::NAN; 16], &[0.5; 16], 4, 4, 2, f32::NAN).is_none());
        assert!(guided_filter_field(&[0.0; 3], &[0.0; 16], 4, 4, 2, 0.01).is_none());
        assert!(guided_filter_field(&[], &[], 0, 0, 2, 0.01).is_none());
        assert!(guided_filter_field(&[0.5; 64], &[0.5; 64], 8, 8, u32::MAX, -1.0).is_none());
        let big = guided_filter_field(&[0.5; 64], &[0.5; 64], 8, 8, 8, 0.01).unwrap();
        assert!(big.iter().all(|v| (*v - 0.5).abs() < 1e-4));
    }

    // ---- Poisson-disk / stippling ----

    #[test]
    fn poisson_disk_min_spacing_and_determinism() {
        let pts = poisson_disk(100.0, 100.0, 8.0, 42);
        assert!(pts.len() > 50, "count {}", pts.len());
        let report = sample_report(&pts, 100.0, 100.0, 8.0).unwrap();
        // Bridson guarantee (allow float slack).
        assert!(report.min_neighbour >= 7.9, "min {}", report.min_neighbour);
        assert!(report.coverage > 0.8);
        let again = poisson_disk(100.0, 100.0, 8.0, 42);
        assert_eq!(pts, again);
        let other = poisson_disk(100.0, 100.0, 8.0, 43);
        assert_ne!(pts, other);
        for p in &pts {
            assert!((0.0..100.0).contains(&p.x) && (0.0..100.0).contains(&p.y));
        }
    }

    #[test]
    fn poisson_disk_hostile_geometry() {
        assert!(poisson_disk(f32::NAN, 10.0, 2.0, 1).is_empty());
        assert!(poisson_disk(10.0, -5.0, 2.0, 1).is_empty());
        assert!(poisson_disk(10.0, 10.0, 0.0, 1).is_empty());
        assert!(poisson_disk(10.0, 10.0, f32::INFINITY, 1).is_empty());
        // Huge radius: at most a handful of points.
        let pts = poisson_disk(50.0, 50.0, 1e9, 1);
        assert!(pts.len() <= 4);
    }

    #[test]
    fn poisson_disk_variable_density() {
        // Small radius on the left, large on the right:
        // left half must end up denser.
        let pts = poisson_disk_variable(120.0, 60.0, 9, &|x, _| {
            if x < 60.0 {
                4.0
            } else {
                14.0
            }
        });
        let left = pts.iter().filter(|p| p.x < 60.0).count();
        let right = pts.iter().filter(|p| p.x >= 60.0).count();
        assert!(left > right * 2, "left {left} right {right}");
    }

    #[test]
    fn stipple_concentrates_in_dark_regions() {
        let c = half_canvas(); // left black (dense), right white
        let pts = stipple_points(&c, 60, 12, 1.0, 5).unwrap();
        assert_eq!(pts.len(), 60);
        let left = pts.iter().filter(|p| p.x < 16.0).count();
        assert!(left >= 50, "left {left}");
        let again = stipple_points(&c, 60, 12, 1.0, 5).unwrap();
        assert_eq!(pts, again);
        assert!(stipple_points(&c, 0, 4, 1.0, 5).is_none());
        assert!(stipple_points(&c, MAX_SAMPLE_POINTS + 1, 4, 1.0, 5).is_none());
    }

    #[test]
    fn stipple_render_and_report() {
        let c = half_canvas();
        let pts = stipple_points(&c, 40, 8, 1.0, 5).unwrap();
        let img = render_stipple(&c, &pts, 1.5, 0xff00_0000, 0xffff_ffff).unwrap();
        let dark = img.pixels.iter().filter(|p| **p == 0xff00_0000).count();
        assert!(dark > 40);
        // Hostile points/radius refuse (proof19).
        let bad = vec![SamplePoint {
            x: f32::NAN,
            y: 1e30,
        }];
        assert!(render_stipple(&c, &bad, f32::NAN, 0, 0).is_none());
        assert!(sample_report(&[], 10.0, 10.0, 2.0).is_none());
        assert!(sample_report(&pts, f32::NAN, 10.0, 2.0).is_none());
    }

    // ---- Retinex ----

    #[test]
    fn retinex_flattens_illumination_gradient() {
        // Smooth left-dark to right-bright shading, no detail.
        let mut c = canvas(48, 48, 0xff00_0000);
        for y in 0..48usize {
            for x in 0..48usize {
                let v = (40 + x * 180 / 47) as u32;
                c.pixels[y * 48 + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        let out = retinex_msr(&c, &[4.0, 16.0], 0.6, 0.5, false).unwrap();
        let l = luma(out.pixels[24 * 48 + 6]) as f64;
        let r = luma(out.pixels[24 * 48 + 42]) as f64;
        let orig_gap = (luma(c.pixels[24 * 48 + 42]) - luma(c.pixels[24 * 48 + 6])) as f64;
        assert!(
            (r - l).abs() < orig_gap * 0.6,
            "l {l} r {r} orig {orig_gap}"
        );
        let report = retinex_report(&c, 12.0).unwrap();
        assert!(report.illumination_max > report.illumination_min + 0.3);
        assert!(retinex_msr(&c, &[], 1.0, 0.5, false).is_none());
        assert!(retinex_msr(&c, &[f32::NAN; 9], 1.0, 0.5, false).is_none());
    }

    #[test]
    fn retinex_colour_restore_keeps_hue() {
        let mut c = canvas(32, 32, 0xffc0_4020);
        for y in 0..32usize {
            for x in 16..32usize {
                c.pixels[y * 32 + x] = 0xff60_2010;
            }
        }
        let out = retinex_msr(&c, &[8.0], 0.5, 0.5, true).unwrap();
        let px = rgb(out.pixels[16 * 32 + 8]);
        assert!(px[0] > px[1] && px[1] > px[2], "{px:?}");
        let ssr = retinex_ssr(&c, 8.0, 0.5, 0.5).unwrap();
        assert_eq!(ssr.pixels.len(), c.pixels.len());
    }

    #[test]
    fn flatten_illumination_removes_shading() {
        let mut c = canvas(48, 48, 0xff00_0000);
        for y in 0..48usize {
            for x in 0..48usize {
                // Checker detail under a shading ramp.
                let shade = 0.4 + 0.6 * x as f32 / 47.0;
                let base = if (x / 4 + y / 4) % 2 == 0 {
                    200.0
                } else {
                    100.0
                };
                let v = (base * shade) as u32;
                c.pixels[y * 48 + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        let out = flatten_illumination(&c, 12.0, 1.0).unwrap();
        let mean_col = |cv: &Canvas, x0: usize, x1: usize| -> f64 {
            let mut s = 0f64;
            let mut n = 0usize;
            for y in 0..48usize {
                for x in x0..x1 {
                    s += luma(cv.pixels[y * 48 + x]) as f64;
                    n += 1;
                }
            }
            s / n as f64
        };
        let before = (mean_col(&c, 40, 48) - mean_col(&c, 0, 8)).abs();
        let after = (mean_col(&out, 40, 48) - mean_col(&out, 0, 8)).abs();
        assert!(after < before * 0.5, "before {before} after {after}");
        let illum = illumination_field(&c, 12.0).unwrap();
        assert_eq!(illum.len(), 48 * 48);
    }

    // ---- Gabor ----

    #[test]
    fn gabor_kernel_dc_removed_and_odd_antisymmetric() {
        let k = gabor_kernel(8.0, 0.0, 1.0, 0.5).unwrap();
        assert!(k.side >= 5 && k.side % 2 == 1);
        let even_sum: f32 = k.even.iter().sum();
        assert!(even_sum.abs() < 0.02, "dc {even_sum}");
        let odd_sum: f32 = k.odd.iter().sum();
        assert!(odd_sum.abs() < 0.02, "odd dc {odd_sum}");
        assert!(gabor_kernel(f32::NAN, 0.0, 1.0, 0.5).is_none());
        assert!(gabor_kernel(8.0, f32::INFINITY, 1.0, 0.5).is_none());
        // Out-of-range parameters refuse instead of
        // clamping into a different kernel (proof15).
        assert!(gabor_kernel(1e9, 0.0, f32::NAN, f32::NAN).is_none());
    }

    #[test]
    fn gabor_responds_to_matching_grating() {
        // Vertical stripes, period 8: carrier along x
        // (orientation 0) at wavelength 8 must dominate.
        let mut c = canvas(64, 64, 0xff00_0000);
        for y in 0..64usize {
            for x in 0..64usize {
                let v = (127.5 + 127.5 * (std::f32::consts::TAU * x as f32 / 8.0).cos()) as u32;
                c.pixels[y * 64 + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        let report = gabor_bank_report(&c, &[4.0, 8.0, 16.0], 4).unwrap();
        assert_eq!(report.dominant_wavelength, 8.0);
        assert!(report.dominant_orientation.abs() < 0.01);
        assert!(report.orientation_coherence > 0.5);
        // Flat canvas: near-zero energy.
        let flat = gabor_bank_report(&canvas(32, 32, 0xff80_8080), &[8.0], 4).unwrap();
        assert!(flat.total_energy < 0.01, "{}", flat.total_energy);
        assert!(gabor_bank_report(&c, &[], 4).is_none());
        assert!(gabor_bank_report(&c, &[8.0], 0).is_none());
        assert!(gabor_bank_report(&c, &[8.0], MAX_GABOR_ORIENTATIONS + 1).is_none());
    }

    #[test]
    fn gabor_features_and_distance() {
        let mut stripes = canvas(48, 48, 0xff00_0000);
        for y in 0..48usize {
            for x in 0..48usize {
                let v = if (x / 4) % 2 == 0 { 255 } else { 0 };
                stripes.pixels[y * 48 + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
            }
        }
        let f1 = gabor_features(&stripes, &[8.0], 4).unwrap();
        let sum: f32 = f1.iter().sum();
        assert!((sum - 1.0).abs() < 1e-4);
        assert!(texture_distance(&f1, &f1).unwrap() < 1e-9);
        let flat_f = gabor_features(&canvas(48, 48, 0xff80_8080), &[8.0], 4).unwrap();
        assert!(texture_distance(&f1, &flat_f).unwrap() > 0.1);
        assert!(texture_distance(&f1, &[0.0]).is_none());
        assert!(texture_distance(&[f32::NAN], &[0.0]).is_none());
        let (theta, strength) = gabor_orientation_field(&stripes, 8.0, 4).unwrap();
        assert_eq!(theta.len(), 48 * 48);
        assert!(strength[24 * 48 + 24] > 0.05);
    }

    // ---- Bayer / sensor ----

    #[test]
    fn bayer_patterns_cover_channels() {
        for pattern in [
            BayerPattern::Rggb,
            BayerPattern::Bggr,
            BayerPattern::Grbg,
            BayerPattern::Gbrg,
        ] {
            let mut counts = [0usize; 3];
            for y in 0..2 {
                for x in 0..2 {
                    counts[pattern.channel_at(x, y)] += 1;
                }
            }
            assert_eq!(counts, [1, 2, 1], "{}", pattern.name());
            assert_eq!(BayerPattern::from_name(pattern.name()), Some(pattern));
        }
        assert_eq!(BayerPattern::from_name("xxxx"), None);
        assert_eq!(BayerPattern::from_name("rggb"), Some(BayerPattern::Rggb));
    }

    #[test]
    fn demosaic_round_trip_flat_and_gradient() {
        let flat = canvas(16, 16, 0xff40_80_c0);
        for method in [DemosaicMethod::Bilinear, DemosaicMethod::Malvar] {
            let raw = bayer_mosaic(&flat, BayerPattern::Rggb).unwrap();
            let out = demosaic(&raw, 16, 16, BayerPattern::Rggb, method).unwrap();
            assert!(mean_abs_diff(&flat, &out) < 0.01, "{method:?}");
        }
        // Smooth gradient: Malvar should be at least as good
        // as bilinear on average.
        let mut grad = canvas(32, 32, 0xff00_0000);
        for y in 0..32usize {
            for x in 0..32usize {
                let r = (x * 255 / 31) as u32;
                let g = (y * 255 / 31) as u32;
                let b = ((x + y) * 255 / 62) as u32;
                grad.pixels[y * 32 + x] = 0xff00_0000 | (r << 16) | (g << 8) | b;
            }
        }
        let raw = bayer_mosaic(&grad, BayerPattern::Bggr).unwrap();
        let bil = demosaic(&raw, 32, 32, BayerPattern::Bggr, DemosaicMethod::Bilinear).unwrap();
        let mal = demosaic(&raw, 32, 32, BayerPattern::Bggr, DemosaicMethod::Malvar).unwrap();
        assert!(mean_abs_diff(&grad, &mal) <= mean_abs_diff(&grad, &bil) + 0.005);
        assert!(mean_abs_diff(&grad, &mal) < 0.03);
        assert!(demosaic(
            &[0.5; 3],
            4,
            4,
            BayerPattern::Rggb,
            DemosaicMethod::Bilinear
        )
        .is_none());
        // Non-finite raw samples refuse (proof15).
        assert!(demosaic(
            &[f32::NAN; 16],
            4,
            4,
            BayerPattern::Rggb,
            DemosaicMethod::Malvar
        )
        .is_none());
    }

    #[test]
    fn sensor_defects_detected_and_corrected() {
        let mut raw = vec![0.5f32; 32 * 32];
        raw[10 * 32 + 10] = 1.0; // hot
        raw[20 * 32 + 22] = 0.0; // dead
        let defects = detect_sensor_defects(&raw, 32, 32, BayerPattern::Rggb, 0.25).unwrap();
        assert_eq!(defects.len(), 2, "{defects:?}");
        assert!(defects.iter().any(|d| d.hot && d.x == 10 && d.y == 10));
        assert!(defects.iter().any(|d| !d.hot && d.x == 22 && d.y == 20));
        let (fixed, count) =
            correct_sensor_defects(&raw, 32, 32, BayerPattern::Rggb, 0.25).unwrap();
        assert_eq!(count, 2);
        assert!((fixed[10 * 32 + 10] - 0.5).abs() < 1e-6);
        // Clean frame: no defects.
        let clean = vec![0.5f32; 16 * 16];
        assert!(
            detect_sensor_defects(&clean, 16, 16, BayerPattern::Rggb, 0.25)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn flat_field_and_vignette_correction() {
        // Raw = scene * vignette; flat = vignette frame.
        let gains = vignette_gain_field(32, 32, [0.8, 0.2, 0.0]).unwrap();
        assert!(gains[0] > gains[16 * 32 + 16]);
        assert!((gains[16 * 32 + 16] - 1.0).abs() < 0.05);
        let flat: Vec<f32> = gains.iter().map(|g| 0.8 / g).collect();
        let raw: Vec<f32> = flat.iter().map(|f| 0.5 * f / 0.8).collect();
        let corrected = flat_field_correct(&raw, &flat, 32, 32).unwrap();
        let mean: f32 = corrected.iter().sum::<f32>() / corrected.len() as f32;
        let var: f32 = corrected
            .iter()
            .map(|v| (v - mean) * (v - mean))
            .sum::<f32>()
            / corrected.len() as f32;
        assert!(var < 1e-4, "var {var}");
        assert!(flat_field_correct(&raw, &[0.0; 4], 32, 32).is_none());
        // Dark-frame variant.
        let dark = vec![0.05f32; 32 * 32];
        let raw_dark: Vec<f32> = raw.iter().map(|v| v + 0.05).collect();
        let flat_dark: Vec<f32> = flat.iter().map(|v| v + 0.05).collect();
        assert!(flat_field_correct_dark(&raw_dark, &flat_dark, Some(&dark), 32, 32).is_some());
        // Gain field applied to a canvas brightens corners.
        let c = canvas(32, 32, 0xff40_4040);
        let out = apply_gain_field(&c, &gains).unwrap();
        assert!(luma(out.pixels[0]) > luma(out.pixels[16 * 32 + 16]));
        assert!(apply_gain_field(&c, &[1.0; 4]).is_none());
        assert!(vignette_gain_field(0, 4, [0.0; 3]).is_none());
        assert!(vignette_gain_field(4, 4, [f32::NAN; 3]).is_none());
    }

    #[test]
    fn chromatic_aberration_identity_and_shift() {
        let c = half_canvas();
        let same = correct_chromatic_aberration(&c, 1.0, 1.0).unwrap();
        assert!(mean_abs_diff(&c, &same) < 0.01);
        let shifted = correct_chromatic_aberration(&c, 1.02, 0.98).unwrap();
        // Fringing appears near the edge: R and B diverge.
        let px = rgb(shifted.pixels[16 * 32 + 15]);
        assert!((px[0] - px[2]).abs() > 0.01, "{px:?}");
        assert!(correct_chromatic_aberration(&c, f32::NAN, f32::INFINITY).is_none());
    }

    #[test]
    fn sensor_report_counts_and_ratio() {
        let mut c = canvas(32, 32, 0xff80_8080);
        c.pixels[10 * 32 + 10] = 0xffff_ffff;
        let report = sensor_report(&c, 0.25).unwrap();
        assert_eq!(report.hot, 1);
        assert_eq!(report.dead, 0);
        assert!((report.corner_centre_ratio - 1.0).abs() < 0.1);
    }

    // ---- phase correlation / stego ----

    fn shifted_pair(dx: i32, dy: i32) -> (Canvas, Canvas) {
        // Random-dot reference, circularly shifted copy.
        let mut reference = canvas(64, 64, 0xff00_0000);
        let mut rng = Rng::new(11);
        for px in &mut reference.pixels {
            let v = rng.below(256) as u32;
            *px = 0xff00_0000 | (v << 16) | (v << 8) | v;
        }
        let mut moving = canvas(64, 64, 0xff00_0000);
        for y in 0..64i32 {
            for x in 0..64i32 {
                let sx = (x - dx).rem_euclid(64);
                let sy = (y - dy).rem_euclid(64);
                moving.pixels[(y * 64 + x) as usize] = reference.pixels[(sy * 64 + sx) as usize];
            }
        }
        (reference, moving)
    }

    #[test]
    fn phase_correlation_recovers_shift() {
        let (reference, moving) = shifted_pair(5, -3);
        let shift = phase_correlation(&reference, &moving).unwrap();
        assert_eq!((shift.dx, shift.dy), (5, -3), "{shift:?}");
        assert!(shift.peak > 0.3, "peak {}", shift.peak);
        assert!(shift.peak_ratio > 3.0);
        assert!((shift.sub_dx - 5.0).abs() < 0.6);
        let (reference, same) = shifted_pair(0, 0);
        let zero = phase_correlation(&reference, &same).unwrap();
        assert_eq!((zero.dx, zero.dy), (0, 0));
        assert!(phase_correlation(&reference, &canvas(8, 8, 0)).is_none());
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn stego_round_trip_and_capacity() {
        let c = noisy_flat();
        assert!(stego_capacity(&c) > 100);
        let payload = b"hello crabby paint leap fifteen";
        let embedded = stego_embed(&c, payload).unwrap();
        // Visually near-identical: max channel change 1.
        for (a, b) in c.pixels.iter().zip(&embedded.pixels) {
            for shift in [16, 8, 0] {
                let d = ((a >> shift) & 0xff) as i32 - ((b >> shift) & 0xff) as i32;
                assert!(d.abs() <= 1);
            }
        }
        assert_eq!(stego_extract(&embedded).unwrap(), payload);
        // Empty payload frames fine.
        let empty = stego_embed(&c, b"").unwrap();
        assert_eq!(stego_extract(&empty).unwrap(), b"");
        // Oversize refused; clean canvas extracts nothing.
        let huge = vec![0u8; stego_capacity(&c) + 1];
        assert!(stego_embed(&c, &huge).is_none());
        assert!(stego_extract(&canvas(16, 16, 0xff80_8080)).is_none());
        // Corruption breaks the CRC.
        let mut corrupt = embedded.clone();
        corrupt.pixels[100] ^= 1;
        assert!(stego_extract(&corrupt).is_none());
    }

    #[test]
    fn stego_audit_and_bit_plane() {
        let c = noisy_flat();
        let audit = stego_audit(&c).unwrap();
        assert_eq!(audit.capacity_bytes, stego_capacity(&c));
        assert!(!audit.framed_payload);
        assert!((0.0..=1.0).contains(&audit.suspicion));
        let embedded = stego_embed(&c, &[0xabu8; 64]).unwrap();
        let audit2 = stego_audit(&embedded).unwrap();
        assert!(audit2.framed_payload);
        let plane = bit_plane(&embedded, 0).unwrap();
        assert!(plane
            .pixels
            .iter()
            .all(|p| [0x00, 0xff].contains(&((p >> 16) & 0xff))));
        assert!(bit_plane(&c, 8).is_none());
        assert!(bit_plane(&c, u32::MAX).is_none());
    }

    #[test]
    fn hostile_canvases_refused_everywhere() {
        // Hand-built inconsistent canvas: dims vs buffer.
        let bad = Canvas {
            width: 64,
            height: 64,
            pixels: vec![0; 10],
        };
        assert!(guided_smooth(&bad, 4, 0.01).is_none());
        assert!(guided_report(&bad, 4, 0.01).is_none());
        assert!(stipple_points(&bad, 10, 4, 1.0, 1).is_none());
        assert!(retinex_ssr(&bad, 8.0, 1.0, 0.5).is_none());
        assert!(gabor_bank_report(&bad, &[8.0], 4).is_none());
        assert!(bayer_mosaic(&bad, BayerPattern::Rggb).is_none());
        assert!(sensor_report(&bad, 0.25).is_none());
        assert!(phase_correlation(&bad, &bad).is_none());
        assert_eq!(stego_capacity(&bad), 0);
        assert!(stego_embed(&bad, b"x").is_none());
        assert!(stego_extract(&bad).is_none());
        assert!(stego_audit(&bad).is_none());
        assert!(bit_plane(&bad, 0).is_none());
        // Zero-size hand-built canvas.
        let zero = Canvas {
            width: 0,
            height: 0,
            pixels: Vec::new(),
        };
        assert!(guided_smooth(&zero, 4, 0.01).is_none());
        assert!(illumination_field(&zero, 4.0).is_none());
    }

    #[test]
    fn box_mean_and_gaussian_helpers() {
        let field = vec![1.0f32; 25];
        let out = box_mean(&field, 5, 5, 2).unwrap();
        assert!(out.iter().all(|v| (*v - 1.0).abs() < 1e-6));
        let mut impulse = vec![0f32; 81];
        impulse[40] = 1.0;
        let blurred = gaussian_blur_field(&impulse, 9, 9, 1.0).unwrap();
        let sum: f32 = blurred.iter().sum();
        assert!((sum - 1.0).abs() < 0.05, "sum {sum}");
        assert!(blurred[40] > blurred[0]);
        assert!(box_mean(&field, 5, 4, 1).is_none());
        assert!(gaussian_blur_field(&field, 5, 5, f32::NAN).is_none());
    }

    #[test]
    fn guided_upsample_and_density_disk() {
        let guide = half_canvas();
        // 4x4 low-res mask, left 0 right 1.
        let mut low = vec![0f32; 16];
        for y in 0..4 {
            for x in 2..4 {
                low[y * 4 + x] = 1.0;
            }
        }
        let up = guided_upsample(&guide, &low, 4, 4, 4, 0.001).unwrap();
        assert_eq!(up.len(), 32 * 32);
        assert!(up[16 * 32 + 4] < 0.25, "{}", up[16 * 32 + 4]);
        assert!(up[16 * 32 + 28] > 0.75, "{}", up[16 * 32 + 28]);
        assert!(guided_upsample(&guide, &low, 3, 4, 4, 0.01).is_none());
        assert!(guided_upsample(&guide, &[f32::NAN; 16], 4, 4, 4, 0.01).is_none());
        // Density disk: dark left half denser than white right.
        let pts = poisson_disk_canvas(&guide, 3.0, 12.0, 7).unwrap();
        let left = pts.iter().filter(|p| p.x < 16.0).count();
        let right = pts.iter().filter(|p| p.x >= 16.0).count();
        assert!(left > right, "left {left} right {right}");
        assert!(poisson_disk_canvas(&guide, f32::NAN, f32::INFINITY, 7).is_none());
        // proof16: refuse, never sanitise
    }

    #[test]
    fn demosaic_report_and_phase_align() {
        let grad = {
            let mut c = canvas(32, 32, 0xff00_0000);
            for y in 0..32usize {
                for x in 0..32usize {
                    let r = (x * 255 / 31) as u32;
                    let g = (y * 255 / 31) as u32;
                    c.pixels[y * 32 + x] = 0xff00_0000 | (r << 16) | (g << 8) | 128;
                }
            }
            c
        };
        let raw = bayer_mosaic(&grad, BayerPattern::Rggb).unwrap();
        let out = demosaic(&raw, 32, 32, BayerPattern::Rggb, DemosaicMethod::Malvar).unwrap();
        let report = demosaic_report(&grad, &out).unwrap();
        assert!(report.psnr_db > 30.0, "{report:?}");
        assert!(report.max_abs_error < 0.1);
        let perfect = demosaic_report(&grad, &grad).unwrap();
        assert_eq!(perfect.psnr_db, 99.0);
        assert!(demosaic_report(&grad, &canvas(8, 8, 0)).is_none());
        // Phase align recovers the reference interior.
        let (reference, moving) = shifted_pair(4, 6);
        let (aligned, shift) = phase_align(&reference, &moving).unwrap();
        assert_eq!((shift.dx, shift.dy), (4, 6));
        // Interior (away from replicated edge) matches exactly
        // because the pair was a circular shift.
        let interior: f64 = (10..54usize)
            .flat_map(|y| (10..54usize).map(move |x| (y, x)))
            .map(|(y, x)| {
                (luma(aligned.pixels[y * 64 + x]) - luma(reference.pixels[y * 64 + x])).abs() as f64
            })
            .sum();
        assert!(interior < 1e-6, "interior {interior}");
        assert!(translate_canvas(&reference, i32::MIN, i32::MAX).is_some());
    }
}
