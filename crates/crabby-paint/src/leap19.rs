//! Leap-19 depth: windowed image-quality metrics,
//! blue-noise halftoning (void-and-cluster + direct binary
//! search), live-wire intelligent scissors, 1-D barcode
//! encode/decode, and edge-preserving smoothing by weighted
//! least squares and the domain transform.
//!
//! What was already here and is deliberately *not* repeated:
//! global (single-window) SSIM and PSNR difference stats
//! (`register`), block-DCT PSNR (`leap14`), AM/FM halftone
//! screening (`cmyk`), Bayer ordered and Atkinson/Burkes/
//! Jarvis/Stucki/Sierra error-diffusion dithering
//! (`pro_tools`, `palette`), GrabCut graph-cut segmentation
//! (`leap14`), Canny/structure tensors and exact distance
//! transforms (`leap16`), guided/joint-bilateral filtering
//! (`leap15`), bilateral/anisotropic/Kuwahara filters
//! (`filters`), and ICC/CIEDE2000 colour work (`color_mgmt`,
//! `imaging`). This module adds the neighbouring classical
//! families those modules do not cover:
//!
//! - **Quality metrics**: windowed SSIM with the standard
//!   11x11 Gaussian window (Wang et al.) as a map plus mean,
//!   multi-scale SSIM (MS-SSIM) with the published scale
//!   weights, GMSD (gradient-magnitude similarity deviation,
//!   Xue et al.), per-channel SSIM, and a combined quality
//!   report (MAE/RMSE/PSNR/SSIM/MS-SSIM/GMSD).
//! - **Blue-noise halftoning**: void-and-cluster threshold
//!   masks (Ulichney) generated deterministically from a seed,
//!   threshold-mask application at any gray level, and direct
//!   binary search (Analoui & Allebach) refinement of a
//!   halftone under a Gaussian human-visual-system PSF with
//!   toggle and neighbour-swap moves.
//! - **Live wire / intelligent scissors** (Mortensen &
//!   Barrett): a per-pixel cost field from gradient magnitude,
//!   Laplacian zero-crossings and gradient direction, Dijkstra
//!   least-cost paths from a seed, and path extraction from a
//!   cost map with full re-validation of the (public-field)
//!   map before it is walked.
//! - **1-D barcodes**: EAN-13, UPC-A, EAN-8 and Interleaved
//!   2-of-5 encoding with check digits, module rendering to a
//!   canvas with quiet zones, and scanline decoding of
//!   EAN-13/UPC-A/EAN-8 and ITF back to digits.
//! - **Edge-preserving smoothing**: the weighted-least-
//!   squares filter (Farbman et al.) solved by conjugate
//!   gradients, the domain-transform recursive filter
//!   (Gastal & Oliveira) with an optional joint guide, and
//!   detail enhancement from a WLS base layer.
//!
//! Hardening, per cross-review lessons from earlier leaps:
//! every public entry re-validates its inputs (public-field
//! structs can be forged), dimensions use checked products,
//! work caps are charged as products of all cost factors
//! (pixels x window x passes x channels, never sums), all
//! float parameters must be finite and in range, and every
//! allocation is bounded by those caps before it happens.
//! Deterministic, no new dependencies, no network.

use std::cmp::Ordering;
use std::collections::BinaryHeap;

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Largest canvas (pixels) any Leap-19 routine will process.
pub const MAX_LEAP19_PIXELS: usize = 4_194_304;
/// Work budget: checked products of cost factors (pixels,
/// window area, passes, channels, iterations) must stay
/// under this bound.
pub const MAX_LEAP19_WORK: usize = 536_870_912;
/// Largest void-and-cluster mask side.
pub const MAX_BLUE_NOISE_SIZE: u32 = 128;
/// Most DBS refinement passes.
pub const MAX_DBS_PASSES: u32 = 16;
/// Most conjugate-gradient iterations for the WLS solver.
pub const MAX_WLS_ITERATIONS: u32 = 512;
/// Most domain-transform recursion iterations.
pub const MAX_DT_ITERATIONS: u32 = 16;
/// Most digits in a barcode payload (ITF).
pub const MAX_BARCODE_DIGITS: usize = 64;
/// Most modules in a rendered/decoded barcode.
pub const MAX_BARCODE_MODULES: usize = 4_096;
/// Largest barcode render scale / height (pixels).
pub const MAX_BARCODE_RENDER_DIM: u32 = 4_096;

/// Checked product of work factors against [`MAX_LEAP19_WORK`].
fn work_ok(factors: &[usize]) -> bool {
    let mut acc: usize = 1;
    for &f in factors {
        match acc.checked_mul(f.max(1)) {
            Some(v) if v <= MAX_LEAP19_WORK => acc = v,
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
    if w.checked_mul(h).map_or(true, |n| n > MAX_LEAP19_PIXELS) {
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
    // to its alpha (proof round 5).
    let (a, r, g, b) = channels(color);
    (0.2126 * r as f64 + 0.7152 * g as f64 + 0.0722 * b as f64) * a as f64 / 255.0
}

/// Luma composited over white: transparent pixels read
/// white (no ink), alpha-1 white near-white. Ink/bar
/// decisions must use this, not premultiplied luma, which
/// reads transparent as black (proof16).
fn luma_over_white(color: u32) -> f64 {
    luma(color) + (255.0 - (color >> 24) as f64)
}

fn luma_field(canvas: &Canvas) -> Vec<f64> {
    canvas.pixels.iter().map(|&p| luma(p)).collect()
}

fn channel_field(canvas: &Canvas, shift: u32) -> Vec<f64> {
    // Premultiplied channel, like `luma`.
    canvas
        .pixels
        .iter()
        .map(|&p| ((p >> shift) & 0xff) as f64 * (p >> 24) as f64 / 255.0)
        .collect()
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
}

// ---------------------------------------------------------------------
// Image quality: windowed SSIM, MS-SSIM, GMSD
// ---------------------------------------------------------------------

/// Standard SSIM Gaussian window: 11 taps, sigma 1.5.
fn ssim_kernel() -> [f64; 11] {
    let mut k = [0f64; 11];
    let mut sum = 0.0;
    for (i, tap) in k.iter_mut().enumerate() {
        let d = i as f64 - 5.0;
        *tap = (-d * d / (2.0 * 1.5 * 1.5)).exp();
        sum += *tap;
    }
    for tap in k.iter_mut() {
        *tap /= sum;
    }
    k
}

/// Separable convolution with the SSIM kernel, replicated
/// borders. Caller has charged pixels x 22 work.
fn blur_ssim(field: &[f64], w: usize, h: usize) -> Vec<f64> {
    let k = ssim_kernel();
    let mut tmp = vec![0f64; field.len()];
    for y in 0..h {
        for x in 0..w {
            let mut acc = 0.0;
            for (i, &tap) in k.iter().enumerate() {
                let sx = (x as i64 + i as i64 - 5).clamp(0, w as i64 - 1) as usize;
                acc += tap * field[y * w + sx];
            }
            tmp[y * w + x] = acc;
        }
    }
    let mut out = vec![0f64; field.len()];
    for y in 0..h {
        for x in 0..w {
            let mut acc = 0.0;
            for (i, &tap) in k.iter().enumerate() {
                let sy = (y as i64 + i as i64 - 5).clamp(0, h as i64 - 1) as usize;
                acc += tap * tmp[sy * w + x];
            }
            out[y * w + x] = acc;
        }
    }
    out
}

const SSIM_C1: f64 = (0.01 * 255.0) * (0.01 * 255.0);
const SSIM_C2: f64 = (0.03 * 255.0) * (0.03 * 255.0);
const SSIM_C3: f64 = SSIM_C2 / 2.0;

/// Per-pixel SSIM components at one scale: returns
/// (luminance, contrast, structure, combined) means and,
/// when `want_map`, the combined map.
fn ssim_components(
    a: &[f64],
    b: &[f64],
    w: usize,
    h: usize,
    want_map: bool,
) -> (f64, f64, f64, f64, Vec<f64>) {
    let mu_a = blur_ssim(a, w, h);
    let mu_b = blur_ssim(b, w, h);
    let a2: Vec<f64> = a.iter().map(|v| v * v).collect();
    let b2: Vec<f64> = b.iter().map(|v| v * v).collect();
    let ab: Vec<f64> = a.iter().zip(b).map(|(x, y)| x * y).collect();
    let e_a2 = blur_ssim(&a2, w, h);
    let e_b2 = blur_ssim(&b2, w, h);
    let e_ab = blur_ssim(&ab, w, h);
    let n = a.len();
    let (mut sl, mut sc, mut ss, mut st) = (0f64, 0f64, 0f64, 0f64);
    let mut map = if want_map { vec![0f64; n] } else { Vec::new() };
    for i in 0..n {
        let (ma, mb) = (mu_a[i], mu_b[i]);
        let va = (e_a2[i] - ma * ma).max(0.0);
        let vb = (e_b2[i] - mb * mb).max(0.0);
        let cov = e_ab[i] - ma * mb;
        let (sa, sb) = (va.sqrt(), vb.sqrt());
        let lum = (2.0 * ma * mb + SSIM_C1) / (ma * ma + mb * mb + SSIM_C1);
        let con = (2.0 * sa * sb + SSIM_C2) / (va + vb + SSIM_C2);
        let stru = (cov + SSIM_C3) / (sa * sb + SSIM_C3);
        let combined = lum * con * stru;
        sl += lum;
        sc += con;
        ss += stru;
        st += combined;
        if want_map {
            map[i] = combined;
        }
    }
    let inv = 1.0 / n as f64;
    (sl * inv, sc * inv, ss * inv, st * inv, map)
}

/// Windowed SSIM result: mean score plus the per-pixel map.
#[derive(Clone, Debug, PartialEq)]
pub struct SsimMap {
    pub width: u32,
    pub height: u32,
    /// Mean SSIM over the map, -1..=1 (1 = identical).
    pub mean: f64,
    /// Mean luminance / contrast / structure terms.
    pub luminance: f64,
    pub contrast: f64,
    pub structure: f64,
    /// Per-pixel SSIM, row-major, `width * height` entries.
    pub values: Vec<f64>,
}

impl SsimMap {
    /// Re-validate a (possibly hand-built) map before use.
    pub fn validate(&self) -> bool {
        let (w, h) = (self.width as usize, self.height as usize);
        // Range and mean-consistency, not just finiteness:
        // a forged mean=999 / values=[-50] map validated
        // and to_canvas silently clamped it (proof 11).
        w >= 1
            && h >= 1
            && w.checked_mul(h)
                .map_or(false, |n| n <= MAX_LEAP19_PIXELS && n == self.values.len())
            && (-1.0..=1.0).contains(&self.mean)
            && (-1.0..=1.0).contains(&self.luminance)
            && (-1.0..=1.0).contains(&self.contrast)
            && (-1.0..=1.0).contains(&self.structure)
            && self.values.iter().all(|v| (-1.0..=1.0).contains(v))
            && (self.values.iter().sum::<f64>() / self.values.len() as f64 - self.mean).abs()
                <= 1e-6
    }

    /// Fraction of pixels whose SSIM is below `threshold`
    /// (non-finite threshold yields `None`).
    pub fn fraction_below(&self, threshold: f64) -> Option<f64> {
        if !self.validate() || !threshold.is_finite() {
            return None;
        }
        let below = self.values.iter().filter(|&&v| v < threshold).count();
        Some(below as f64 / self.values.len() as f64)
    }

    /// Visualise the map: white = identical, black = worst.
    pub fn to_canvas(&self) -> Option<Canvas> {
        if !self.validate() {
            return None;
        }
        let scaled: Vec<f64> = self
            .values
            .iter()
            .map(|v| ((v.clamp(-1.0, 1.0) + 1.0) / 2.0) * 255.0)
            .collect();
        gray_canvas(self.width as usize, self.height as usize, &scaled)
    }
}

/// Windowed SSIM (11x11 Gaussian, sigma 1.5) on luma.
/// `None` on inconsistent or differently-sized canvases.
pub fn windowed_ssim(a: &Canvas, b: &Canvas) -> Option<SsimMap> {
    let (w, h) = valid_pair(a, b)?;
    if !work_ok(&[w, h, 22, 5]) {
        return None;
    }
    let fa = luma_field(a);
    let fb = luma_field(b);
    let (lum, con, stru, mean, values) = ssim_components(&fa, &fb, w, h, true);
    Some(SsimMap {
        width: w as u32,
        height: h as u32,
        mean,
        luminance: lum,
        contrast: con,
        structure: stru,
        values,
    })
}

/// Mean windowed SSIM per RGB channel: `[r, g, b]`.
pub fn channel_ssim(a: &Canvas, b: &Canvas) -> Option<[f64; 3]> {
    let (w, h) = valid_pair(a, b)?;
    if !work_ok(&[w, h, 22, 5, 3]) {
        return None;
    }
    let mut out = [0f64; 3];
    for (i, shift) in [16u32, 8, 0].iter().enumerate() {
        let fa = channel_field(a, *shift);
        let fb = channel_field(b, *shift);
        out[i] = ssim_components(&fa, &fb, w, h, false).3;
    }
    Some(out)
}

/// 2x2 box downsample; odd trailing row/column dropped.
fn downsample2(field: &[f64], w: usize, h: usize) -> (Vec<f64>, usize, usize) {
    let (nw, nh) = (w / 2, h / 2);
    let mut out = vec![0f64; nw * nh];
    for y in 0..nh {
        for x in 0..nw {
            let i = (2 * y) * w + 2 * x;
            out[y * nw + x] = (field[i] + field[i + 1] + field[i + w] + field[i + w + 1]) / 4.0;
        }
    }
    (out, nw, nh)
}

/// Published MS-SSIM scale weights (Wang, Simoncelli &
/// Bovik) for scales 1..=5.
pub const MS_SSIM_WEIGHTS: [f64; 5] = [0.0448, 0.2856, 0.3001, 0.2363, 0.1333];

/// Multi-scale SSIM on luma. Uses as many of the five
/// scales as the image size supports (each scale needs both
/// sides >= 16 before downsampling to the next); weights are
/// renormalised over the scales actually used, and the
/// luminance term is taken at the coarsest scale only, per
/// the original formulation. Returns `(score, scales_used)`.
pub fn ms_ssim(a: &Canvas, b: &Canvas) -> Option<(f64, usize)> {
    let (mut w, mut h) = valid_pair(a, b)?;
    if !work_ok(&[w, h, 22, 5, 2]) {
        return None;
    }
    let mut fa = luma_field(a);
    let mut fb = luma_field(b);
    let mut cs_terms: Vec<f64> = Vec::new();
    let mut luminance = 1.0f64;
    loop {
        let (lum, con, stru, _, _) = ssim_components(&fa, &fb, w, h, false);
        cs_terms.push((con * stru).max(0.0));
        luminance = lum.max(0.0);
        if cs_terms.len() >= 5 || w < 32 || h < 32 {
            break;
        }
        let (na, nw, nh) = downsample2(&fa, w, h);
        let (nb, _, _) = downsample2(&fb, w, h);
        fa = na;
        fb = nb;
        w = nw;
        h = nh;
    }
    let scales = cs_terms.len();
    let weight_sum: f64 = MS_SSIM_WEIGHTS[..scales].iter().sum();
    if weight_sum <= 0.0 || !weight_sum.is_finite() {
        return None;
    }
    let mut score = 1.0f64;
    for (i, cs) in cs_terms.iter().enumerate() {
        let exponent = MS_SSIM_WEIGHTS[i] / weight_sum;
        // The coarsest scale also carries the luminance term.
        let term = if i + 1 == scales { cs * luminance } else { *cs };
        score *= term.max(0.0).powf(exponent);
    }
    if score.is_finite() {
        Some((score.clamp(0.0, 1.0), scales))
    } else {
        None
    }
}

/// GMSD: gradient-magnitude similarity deviation (Xue et
/// al.). Lower is better; 0 for identical images. Uses
/// Prewitt gradients on luma and the standard stabiliser
/// `c = 170` for 8-bit imagery. Returns `(gmsd, mean_gms)`.
pub fn gmsd(a: &Canvas, b: &Canvas) -> Option<(f64, f64)> {
    let (w, h) = valid_pair(a, b)?;
    if !work_ok(&[w, h, 9]) {
        return None;
    }
    let fa = luma_field(a);
    let fb = luma_field(b);
    let grad_mag = |f: &[f64], x: usize, y: usize| -> f64 {
        let xm = x.saturating_sub(1);
        let xp = (x + 1).min(w - 1);
        let ym = y.saturating_sub(1);
        let yp = (y + 1).min(h - 1);
        let gx = (f[ym * w + xp] + f[y * w + xp] + f[yp * w + xp])
            - (f[ym * w + xm] + f[y * w + xm] + f[yp * w + xm]);
        let gy = (f[yp * w + xm] + f[yp * w + x] + f[yp * w + xp])
            - (f[ym * w + xm] + f[ym * w + x] + f[ym * w + xp]);
        (gx * gx + gy * gy).sqrt() / 3.0
    };
    let c = 170.0f64;
    let n = (w * h) as f64;
    let mut mean = 0.0f64;
    let mut gms: Vec<f64> = Vec::with_capacity(w * h);
    for y in 0..h {
        for x in 0..w {
            let ga = grad_mag(&fa, x, y);
            let gb = grad_mag(&fb, x, y);
            let v = (2.0 * ga * gb + c) / (ga * ga + gb * gb + c);
            gms.push(v);
            mean += v;
        }
    }
    mean /= n;
    let var = gms.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / n;
    Some((var.sqrt(), mean))
}

/// Combined quality report for two same-sized canvases.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QualityReport19 {
    /// Mean absolute per-channel (RGB) error, 0..=255.
    pub mae: f64,
    /// Root-mean-square per-channel error.
    pub rmse: f64,
    /// PSNR in dB; `None` when identical (infinite).
    pub psnr_db: Option<f64>,
    /// Mean windowed SSIM on luma.
    pub ssim: f64,
    /// Per-channel mean windowed SSIM `[r, g, b]`.
    pub channel_ssim: [f64; 3],
    /// MS-SSIM score and scales used.
    pub ms_ssim: f64,
    pub ms_scales: usize,
    /// GMSD (lower better, 0 identical) and mean GMS.
    pub gmsd: f64,
    pub mean_gms: f64,
    /// Fraction of pixels differing in any RGB channel.
    pub changed_fraction: f64,
    /// Largest single-channel error, 0..=255.
    pub max_abs: u32,
}

/// Full quality comparison. `None` on inconsistent or
/// differently-sized canvases.
pub fn quality_report19(a: &Canvas, b: &Canvas) -> Option<QualityReport19> {
    let (w, h) = valid_pair(a, b)?;
    if !work_ok(&[w, h, 22, 5, 4]) {
        return None;
    }
    let n = (w * h) as f64;
    let (mut abs_sum, mut sq_sum) = (0f64, 0f64);
    let mut max_abs = 0u32;
    let mut changed = 0usize;
    // Error over premultiplied RGBA: alpha is part of the
    // image (opaque black vs transparent black is a real
    // change), and stored RGB under alpha 0 is invisible
    // (proof round 5).
    let premul = |px: u32| -> [f64; 4] {
        let a = (px >> 24) as f64;
        [
            a,
            ((px >> 16) & 0xff) as f64 * a / 255.0,
            ((px >> 8) & 0xff) as f64 * a / 255.0,
            (px & 0xff) as f64 * a / 255.0,
        ]
    };
    for (&pa, &pb) in a.pixels.iter().zip(b.pixels.iter()) {
        let (ca, cb) = (premul(pa), premul(pb));
        let mut differs = false;
        for ch in 0..4 {
            let d = (ca[ch] - cb[ch]).abs();
            abs_sum += d;
            sq_sum += d * d;
            max_abs = max_abs.max(d.round() as u32);
            differs |= d > 0.5;
        }
        if differs {
            changed += 1;
        }
    }
    let mse = sq_sum / (4.0 * n);
    let ssim = windowed_ssim(a, b)?.mean;
    let ch = channel_ssim(a, b)?;
    let (ms, scales) = ms_ssim(a, b)?;
    let (g, mean_gms) = gmsd(a, b)?;
    Some(QualityReport19 {
        mae: abs_sum / (4.0 * n),
        rmse: mse.sqrt(),
        psnr_db: if mse <= 0.0 {
            None
        } else {
            Some(10.0 * (255.0f64 * 255.0 / mse).log10())
        },
        ssim,
        channel_ssim: ch,
        ms_ssim: ms,
        ms_scales: scales,
        gmsd: g,
        mean_gms,
        changed_fraction: changed as f64 / n,
        max_abs,
    })
}

// ---------------------------------------------------------------------
// Blue-noise halftoning: void-and-cluster + direct binary search
// ---------------------------------------------------------------------

/// A void-and-cluster blue-noise threshold mask. `ranks[i]`
/// is the order (0 = first) in which pixel `i` turns on as
/// the gray level rises; a permutation of `0..size*size`.
/// Fields are public, so consumers re-validate.
#[derive(Clone, Debug, PartialEq)]
pub struct BlueNoiseMask {
    pub size: u32,
    pub ranks: Vec<u32>,
}

impl BlueNoiseMask {
    /// True when `ranks` is exactly a permutation of
    /// `0..size*size` and the size is within caps.
    pub fn validate(&self) -> bool {
        let size = self.size as usize;
        if size < 2 || self.size > MAX_BLUE_NOISE_SIZE {
            return false;
        }
        let n = match size.checked_mul(size) {
            Some(n) => n,
            None => return false,
        };
        if self.ranks.len() != n {
            return false;
        }
        let mut seen = vec![false; n];
        for &r in &self.ranks {
            let r = r as usize;
            if r >= n || seen[r] {
                return false;
            }
            seen[r] = true;
        }
        true
    }

    /// Threshold in `0..1` for mask cell `(x, y)` (wrapped),
    /// or `None` for a forged mask.
    pub fn threshold_at(&self, x: usize, y: usize) -> Option<f64> {
        if !self.validate() {
            return None;
        }
        let size = self.size as usize;
        let rank = self.ranks[(y % size) * size + (x % size)] as f64;
        Some((rank + 0.5) / (size * size) as f64)
    }

    /// Render the mask itself as a gray canvas (rank order).
    pub fn to_canvas(&self) -> Option<Canvas> {
        if !self.validate() {
            return None;
        }
        let size = self.size as usize;
        let n = (size * size) as f64;
        let values: Vec<f64> = self
            .ranks
            .iter()
            .map(|&r| (r as f64 + 0.5) / n * 255.0)
            .collect();
        gray_canvas(size, size, &values)
    }
}

/// Gaussian energy kernel for void-and-cluster, radius
/// `ceil(3*sigma)`, toroidal distances handled by callers.
fn vc_kernel(sigma: f64) -> (Vec<f64>, i64) {
    let radius = (3.0 * sigma).ceil() as i64;
    let side = (2 * radius + 1) as usize;
    let mut k = vec![0f64; side * side];
    for dy in -radius..=radius {
        for dx in -radius..=radius {
            let d2 = (dx * dx + dy * dy) as f64;
            k[((dy + radius) as usize) * side + (dx + radius) as usize] =
                (-d2 / (2.0 * sigma * sigma)).exp();
        }
    }
    (k, radius)
}

/// Add `delta * kernel` centred at `(cx, cy)` (toroidal)
/// into the energy field.
fn vc_add_energy(
    energy: &mut [f64],
    size: usize,
    cx: usize,
    cy: usize,
    kernel: &[f64],
    radius: i64,
    delta: f64,
) {
    let side = (2 * radius + 1) as usize;
    let s = size as i64;
    for dy in -radius..=radius {
        let y = (cy as i64 + dy).rem_euclid(s) as usize;
        for dx in -radius..=radius {
            let x = (cx as i64 + dx).rem_euclid(s) as usize;
            energy[y * size + x] +=
                delta * kernel[((dy + radius) as usize) * side + (dx + radius) as usize];
        }
    }
}

/// Generate a void-and-cluster blue-noise threshold mask
/// (Ulichney 1993). `size` in `4..=MAX_BLUE_NOISE_SIZE`,
/// `sigma` the Gaussian energy spread (finite, 0.5..=4.0;
/// 1.5 is the classic value). Deterministic for a given
/// seed. Work is charged as `size^4` (one argmin/argmax
/// scan per rank) plus the kernel footprint per toggle.
pub fn void_and_cluster_mask(size: u32, sigma: f64, seed: u64) -> Option<BlueNoiseMask> {
    if !(4..=MAX_BLUE_NOISE_SIZE).contains(&size)
        || !sigma.is_finite()
        || !(0.5..=4.0).contains(&sigma)
    {
        return None;
    }
    let size = size as usize;
    let n = size.checked_mul(size)?;
    let radius = (3.0 * sigma).ceil() as usize;
    let footprint = (2 * radius + 1) * (2 * radius + 1);
    if !work_ok(&[n, n]) || !work_ok(&[n, footprint, 2]) {
        return None;
    }
    let (kernel, kradius) = vc_kernel(sigma);
    let mut rng = Rng::new(seed);

    // Phase 0: start from a random ~10% minority pattern and
    // relax it: repeatedly move the tightest cluster (max
    // energy minority pixel) into the largest void (min
    // energy majority pixel) until stable.
    let minority = (n / 10).max(1);
    let mut on = vec![false; n];
    let mut placed = 0usize;
    while placed < minority {
        let i = rng.below(n);
        if !on[i] {
            on[i] = true;
            placed += 1;
        }
    }
    let mut energy = vec![0f64; n];
    for i in 0..n {
        if on[i] {
            vc_add_energy(&mut energy, size, i % size, i / size, &kernel, kradius, 1.0);
        }
    }
    for _ in 0..n {
        // Tightest cluster: on-pixel with max energy.
        let mut cluster: Option<usize> = None;
        let mut best = f64::NEG_INFINITY;
        for i in 0..n {
            if on[i] && energy[i] > best {
                best = energy[i];
                cluster = Some(i);
            }
        }
        let cluster = cluster?;
        on[cluster] = false;
        vc_add_energy(
            &mut energy,
            size,
            cluster % size,
            cluster / size,
            &kernel,
            kradius,
            -1.0,
        );
        // Largest void: off-pixel with min energy.
        let mut void: Option<usize> = None;
        let mut best = f64::INFINITY;
        for i in 0..n {
            if !on[i] && energy[i] < best {
                best = energy[i];
                void = Some(i);
            }
        }
        let void = void?;
        if void == cluster {
            on[void] = true;
            vc_add_energy(
                &mut energy,
                size,
                void % size,
                void / size,
                &kernel,
                kradius,
                1.0,
            );
            break;
        }
        on[void] = true;
        vc_add_energy(
            &mut energy,
            size,
            void % size,
            void / size,
            &kernel,
            kradius,
            1.0,
        );
    }

    let mut ranks = vec![0u32; n];

    // Phase 1: rank the initial minority pixels by removing
    // the tightest cluster each time; they get the lowest
    // ranks (they turn on first as gray rises... in the
    // classic formulation phase 1 assigns ranks
    // minority-1 down to 0).
    {
        let mut e = energy.clone();
        let mut state = on.clone();
        let mut rank = minority;
        while rank > 0 {
            rank -= 1;
            let mut cluster: Option<usize> = None;
            let mut best = f64::NEG_INFINITY;
            for i in 0..n {
                if state[i] && e[i] > best {
                    best = e[i];
                    cluster = Some(i);
                }
            }
            let cluster = cluster?;
            ranks[cluster] = rank as u32;
            state[cluster] = false;
            vc_add_energy(
                &mut e,
                size,
                cluster % size,
                cluster / size,
                &kernel,
                kradius,
                -1.0,
            );
        }
    }

    // Phase 2: from the relaxed pattern, repeatedly fill the
    // largest void, assigning increasing ranks, until half
    // the pixels are on.
    {
        let mut e = energy.clone();
        let mut state = on.clone();
        let mut rank = minority;
        while rank < n / 2 {
            let mut void: Option<usize> = None;
            let mut best = f64::INFINITY;
            for i in 0..n {
                if !state[i] && e[i] < best {
                    best = e[i];
                    void = Some(i);
                }
            }
            let void = void?;
            ranks[void] = rank as u32;
            rank += 1;
            state[void] = true;
            vc_add_energy(
                &mut e,
                size,
                void % size,
                void / size,
                &kernel,
                kradius,
                1.0,
            );
        }

        // Phase 3: past half, work with the minority (off)
        // pixels: remove the tightest cluster of off-pixels,
        // i.e. track energy of the complement. Rebuild energy
        // for off-pixels and assign the remaining ranks.
        let mut e_off = vec![0f64; n];
        for i in 0..n {
            if !state[i] {
                vc_add_energy(&mut e_off, size, i % size, i / size, &kernel, kradius, 1.0);
            }
        }
        while rank < n {
            let mut cluster: Option<usize> = None;
            let mut best = f64::NEG_INFINITY;
            for i in 0..n {
                if !state[i] && e_off[i] > best {
                    best = e_off[i];
                    cluster = Some(i);
                }
            }
            let cluster = cluster?;
            ranks[cluster] = rank as u32;
            rank += 1;
            state[cluster] = true;
            vc_add_energy(
                &mut e_off,
                size,
                cluster % size,
                cluster / size,
                &kernel,
                kradius,
                -1.0,
            );
        }
    }

    let mask = BlueNoiseMask {
        size: size as u32,
        ranks,
    };
    if mask.validate() {
        Some(mask)
    } else {
        None
    }
}

/// Halftone a canvas with a threshold mask: output is black
/// where luma/255 is below the tiled mask threshold, white
/// otherwise. Alpha is preserved from the source.
pub fn apply_blue_noise_mask(canvas: &Canvas, mask: &BlueNoiseMask) -> Option<Canvas> {
    let (w, h) = valid_canvas(canvas)?;
    if !mask.validate() || !work_ok(&[w, h]) {
        return None;
    }
    let size = mask.size as usize;
    let n = (size * size) as f64;
    let mut pixels = Vec::with_capacity(w * h);
    for y in 0..h {
        for x in 0..w {
            let p = canvas.pixels[y * w + x];
            if p >> 24 == 0 {
                // Canonical transparent black, never
                // alpha-0 white/black RGB (proof round 14).
                pixels.push(0);
                continue;
            }
            let rank = mask.ranks[(y % size) * size + (x % size)] as f64;
            let threshold = (rank + 0.5) / n;
            // Composite over white: near-transparent pixels
            // are near-white, not full ink.
            let ink = (luma(p) + (255.0 - (p >> 24) as f64)) / 255.0 < threshold;
            let v = if ink { 0u32 } else { 0x00ff_ffff };
            pixels.push((p & 0xff00_0000) | v);
        }
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// Ink coverage of a bilevel canvas: fraction of pixels with
/// luma below 128. `None` on an inconsistent canvas.
pub fn ink_coverage19(canvas: &Canvas) -> Option<f64> {
    let (w, h) = valid_canvas(canvas)?;
    // Composite over white first: transparent pixels are
    // no ink whatever RGB they store (proof round 14).
    let ink = canvas
        .pixels
        .iter()
        .filter(|&&p| luma(p) + (255.0 - (p >> 24) as f64) < 128.0)
        .count();
    Some(ink as f64 / (w * h) as f64)
}

/// Direct-binary-search parameters. Public fields are
/// re-validated at every entry point.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DbsSpec {
    /// Gaussian HVS point-spread sigma in pixels, 0.5..=4.0.
    pub sigma: f64,
    /// Refinement passes over the image, 1..=MAX_DBS_PASSES.
    pub passes: u32,
    /// Also try swapping each pixel with its 4 neighbours.
    pub swaps: bool,
}

impl Default for DbsSpec {
    fn default() -> Self {
        DbsSpec {
            sigma: 1.5,
            passes: 2,
            swaps: true,
        }
    }
}

impl DbsSpec {
    pub fn validate(&self) -> bool {
        self.sigma.is_finite()
            && (0.5..=4.0).contains(&self.sigma)
            && (1..=MAX_DBS_PASSES).contains(&self.passes)
    }
}

/// Outcome of a DBS refinement.
#[derive(Clone, Debug, PartialEq)]
pub struct DbsReport {
    pub canvas: Canvas,
    /// Mean squared error between PSF-blurred halftone and
    /// the source gray, before refinement.
    pub error_before: f64,
    /// Same, after refinement (never worse than before).
    pub error_after: f64,
    /// Accepted toggle/swap moves across all passes.
    pub moves: usize,
    /// Passes actually run (stops early when a pass makes
    /// no improving move).
    pub passes_run: u32,
}

/// Normalised Gaussian PSF kernel (radius ceil(3 sigma)).
fn psf_kernel(sigma: f64) -> (Vec<f64>, i64) {
    let (mut k, radius) = vc_kernel(sigma);
    let sum: f64 = k.iter().sum();
    if sum > 0.0 {
        for v in k.iter_mut() {
            *v /= sum;
        }
    }
    (k, radius)
}

/// Convolve a 0/1 field with the PSF (replicated borders
/// are *not* used: out-of-frame contributes 0, matching the
/// delta updates in DBS exactly).
fn psf_blur(field: &[f64], w: usize, h: usize, kernel: &[f64], radius: i64) -> Vec<f64> {
    let side = (2 * radius + 1) as usize;
    let mut out = vec![0f64; w * h];
    for y in 0..h {
        for x in 0..w {
            if field[y * w + x] == 0.0 {
                continue;
            }
            for dy in -radius..=radius {
                let yy = y as i64 + dy;
                if yy < 0 || yy >= h as i64 {
                    continue;
                }
                for dx in -radius..=radius {
                    let xx = x as i64 + dx;
                    if xx < 0 || xx >= w as i64 {
                        continue;
                    }
                    out[yy as usize * w + xx as usize] += field[y * w + x]
                        * kernel[((dy + radius) as usize) * side + (dx + radius) as usize];
                }
            }
        }
    }
    out
}

/// Delta of the DBS objective `sum (blurred - gray)^2` for a
/// set of pixel changes `(index, delta_value)`, given the
/// current error field. Exact, including footprint overlap
/// between simultaneous changes (swaps).
fn dbs_delta(
    error: &[f64],
    w: usize,
    h: usize,
    kernel: &[f64],
    radius: i64,
    changes: &[(usize, f64)],
) -> f64 {
    let side = (2 * radius + 1) as usize;
    // Union bounding box of the change footprints.
    let (mut x0, mut y0) = (i64::MAX, i64::MAX);
    let (mut x1, mut y1) = (i64::MIN, i64::MIN);
    for &(idx, _) in changes {
        let (cx, cy) = ((idx % w) as i64, (idx / w) as i64);
        x0 = x0.min(cx - radius);
        x1 = x1.max(cx + radius);
        y0 = y0.min(cy - radius);
        y1 = y1.max(cy + radius);
    }
    x0 = x0.max(0);
    y0 = y0.max(0);
    x1 = x1.min(w as i64 - 1);
    y1 = y1.min(h as i64 - 1);
    let mut delta = 0.0f64;
    for yy in y0..=y1 {
        for xx in x0..=x1 {
            let mut shift = 0.0f64;
            for &(idx, dv) in changes {
                let (cx, cy) = ((idx % w) as i64, (idx / w) as i64);
                let (dx, dy) = (xx - cx, yy - cy);
                if dx.abs() <= radius && dy.abs() <= radius {
                    shift += dv * kernel[((dy + radius) as usize) * side + (dx + radius) as usize];
                }
            }
            if shift != 0.0 {
                let e = error[yy as usize * w + xx as usize];
                delta += (e + shift) * (e + shift) - e * e;
            }
        }
    }
    delta
}

fn dbs_apply(
    error: &mut [f64],
    w: usize,
    h: usize,
    kernel: &[f64],
    radius: i64,
    changes: &[(usize, f64)],
) {
    let side = (2 * radius + 1) as usize;
    for &(idx, dv) in changes {
        let (cx, cy) = ((idx % w) as i64, (idx / w) as i64);
        for dy in -radius..=radius {
            let yy = cy + dy;
            if yy < 0 || yy >= h as i64 {
                continue;
            }
            for dx in -radius..=radius {
                let xx = cx + dx;
                if xx < 0 || xx >= w as i64 {
                    continue;
                }
                error[yy as usize * w + xx as usize] +=
                    dv * kernel[((dy + radius) as usize) * side + (dx + radius) as usize];
            }
        }
    }
}

/// Refine a bilevel halftone of `source` by direct binary
/// search. `initial` is the starting halftone (any canvas;
/// luma < 128 counts as ink); when `None`, a plain 50%
/// threshold of the source is used. The objective is the
/// squared error between the PSF-blurred halftone and the
/// source gray level, so the result is a blue-noise-like
/// pattern tuned to this image. Deterministic raster scan.
pub fn direct_binary_search(
    source: &Canvas,
    initial: Option<&Canvas>,
    spec: &DbsSpec,
) -> Option<DbsReport> {
    let (w, h) = valid_canvas(source)?;
    if !spec.validate() {
        return None;
    }
    if let Some(init) = initial {
        let (iw, ih) = valid_canvas(init)?;
        if iw != w || ih != h {
            return None;
        }
    }
    let radius = (3.0 * spec.sigma).ceil() as usize;
    let footprint = (2 * radius + 1) * (2 * radius + 1);
    // Charged as a product: pixels x passes x footprint x
    // candidate moves (toggle + up to 4 swaps).
    let moves_per_pixel = if spec.swaps { 5 } else { 1 };
    if !work_ok(&[w, h, spec.passes as usize, footprint, moves_per_pixel]) {
        return None;
    }
    let gray: Vec<f64> = source
        .pixels
        .iter()
        .map(|&p| luma_over_white(p) / 255.0)
        .collect();
    // Ink = 1.0 in the blurred field means "dark"; compare
    // against darkness (1 - gray) so both live in 0..=1.
    let darkness: Vec<f64> = gray.iter().map(|g| 1.0 - g).collect();
    let mut ink: Vec<f64> = match initial {
        Some(init) => init
            .pixels
            .iter()
            .map(|&p| if luma_over_white(p) < 128.0 { 1.0 } else { 0.0 })
            .collect(),
        None => darkness
            .iter()
            .map(|&d| if d >= 0.5 { 1.0 } else { 0.0 })
            .collect(),
    };
    let (kernel, kradius) = psf_kernel(spec.sigma);
    let blurred = psf_blur(&ink, w, h, &kernel, kradius);
    let mut error: Vec<f64> = blurred.iter().zip(&darkness).map(|(b, d)| b - d).collect();
    let objective = |e: &[f64]| e.iter().map(|v| v * v).sum::<f64>() / e.len() as f64;
    let error_before = objective(&error);
    let mut moves = 0usize;
    let mut passes_run = 0u32;
    for _ in 0..spec.passes {
        passes_run += 1;
        let mut improved = false;
        for y in 0..h {
            for x in 0..w {
                let idx = y * w + x;
                // Toggle candidate.
                let dv = if ink[idx] > 0.5 { -1.0 } else { 1.0 };
                let delta = dbs_delta(&error, w, h, &kernel, kradius, &[(idx, dv)]);
                if delta < -1e-12 {
                    dbs_apply(&mut error, w, h, &kernel, kradius, &[(idx, dv)]);
                    ink[idx] += dv;
                    moves += 1;
                    improved = true;
                    continue;
                }
                if !spec.swaps {
                    continue;
                }
                // Swap with each neighbour of opposite state.
                for (nx, ny) in [
                    (x.wrapping_sub(1), y),
                    (x + 1, y),
                    (x, y.wrapping_sub(1)),
                    (x, y + 1),
                ] {
                    if nx >= w || ny >= h {
                        continue;
                    }
                    let nidx = ny * w + nx;
                    if (ink[nidx] > 0.5) == (ink[idx] > 0.5) {
                        continue;
                    }
                    let ndv = -dv;
                    let delta =
                        dbs_delta(&error, w, h, &kernel, kradius, &[(idx, dv), (nidx, ndv)]);
                    if delta < -1e-12 {
                        dbs_apply(
                            &mut error,
                            w,
                            h,
                            &kernel,
                            kradius,
                            &[(idx, dv), (nidx, ndv)],
                        );
                        ink[idx] += dv;
                        ink[nidx] += ndv;
                        moves += 1;
                        improved = true;
                        break;
                    }
                }
            }
        }
        if !improved {
            break;
        }
    }
    let error_after = objective(&error);
    let pixels: Vec<u32> = ink
        .iter()
        .zip(source.pixels.iter())
        .map(|(&v, &p)| {
            if p >> 24 == 0 {
                return 0;
            }
            let rgb = if v > 0.5 { 0 } else { 0x00ff_ffff };
            (p & 0xff00_0000) | rgb
        })
        .collect();
    Some(DbsReport {
        canvas: Canvas::from_pixels(w as u32, h as u32, pixels)?,
        error_before,
        error_after,
        moves,
        passes_run,
    })
}

/// Halftone `source` end-to-end: void-and-cluster mask at
/// `mask_size`, then DBS refinement. Convenience wrapper
/// charging both stages' caps through their own entries.
pub fn blue_noise_halftone(
    source: &Canvas,
    mask_size: u32,
    seed: u64,
    spec: &DbsSpec,
) -> Option<DbsReport> {
    let mask = void_and_cluster_mask(mask_size, 1.5, seed)?;
    let initial = apply_blue_noise_mask(source, &mask)?;
    direct_binary_search(source, Some(&initial), spec)
}

// ---------------------------------------------------------------------
// Live wire / intelligent scissors
// ---------------------------------------------------------------------

/// Weights for the live-wire cost field. Public fields are
/// re-validated at every entry point: all finite, in
/// `0..=16`, and not all zero.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LiveWireWeights {
    /// Gradient-magnitude term: strong edges are cheap.
    pub gradient: f64,
    /// Laplacian zero-crossing term: edge centres are cheap.
    pub laplacian: f64,
    /// Gradient-direction term: travelling *along* an edge
    /// (perpendicular to the gradient) is cheap.
    pub direction: f64,
}

impl Default for LiveWireWeights {
    fn default() -> Self {
        // Mortensen & Barrett's published weights.
        LiveWireWeights {
            gradient: 0.43,
            laplacian: 0.43,
            direction: 0.14,
        }
    }
}

impl LiveWireWeights {
    pub fn validate(&self) -> bool {
        [self.gradient, self.laplacian, self.direction]
            .iter()
            .all(|v| v.is_finite() && (0.0..=16.0).contains(v))
            && self.gradient + self.laplacian + self.direction > 0.0
    }
}

/// Per-pixel live-wire cost components, each in `0..=1`
/// (0 = ideal edge pixel). Public fields; re-validated by
/// consumers.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveWireField {
    pub width: u32,
    pub height: u32,
    /// `1 - normalised gradient magnitude`.
    pub gradient_cost: Vec<f64>,
    /// 0 at a Laplacian zero-crossing, 1 elsewhere.
    pub laplacian_cost: Vec<f64>,
    /// Unit gradient direction x/y per pixel (0,0 when flat).
    pub dir_x: Vec<f64>,
    pub dir_y: Vec<f64>,
}

impl LiveWireField {
    pub fn validate(&self) -> bool {
        let (w, h) = (self.width as usize, self.height as usize);
        if w < 1 || h < 1 {
            return false;
        }
        let n = match w.checked_mul(h) {
            Some(n) if n <= MAX_LEAP19_PIXELS => n,
            _ => return false,
        };
        self.gradient_cost.len() == n
            && self.laplacian_cost.len() == n
            && self.dir_x.len() == n
            && self.dir_y.len() == n
            && self
                .gradient_cost
                .iter()
                .chain(self.laplacian_cost.iter())
                .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
            && self
                .dir_x
                .iter()
                .chain(self.dir_y.iter())
                .all(|v| v.is_finite() && (-1.0..=1.0).contains(v))
    }
}

/// Build the live-wire cost field for a canvas: Sobel
/// gradient magnitude/direction on luma plus Laplacian
/// zero-crossings.
pub fn live_wire_field(canvas: &Canvas) -> Option<LiveWireField> {
    let (w, h) = valid_canvas(canvas)?;
    if !work_ok(&[w, h, 9]) {
        return None;
    }
    let f = luma_field(canvas);
    let at = |x: i64, y: i64| -> f64 {
        let x = x.clamp(0, w as i64 - 1) as usize;
        let y = y.clamp(0, h as i64 - 1) as usize;
        f[y * w + x]
    };
    let mut mag = vec![0f64; w * h];
    let mut dir_x = vec![0f64; w * h];
    let mut dir_y = vec![0f64; w * h];
    let mut lap = vec![0f64; w * h];
    let mut max_mag = 0f64;
    for y in 0..h as i64 {
        for x in 0..w as i64 {
            let gx = (at(x + 1, y - 1) + 2.0 * at(x + 1, y) + at(x + 1, y + 1))
                - (at(x - 1, y - 1) + 2.0 * at(x - 1, y) + at(x - 1, y + 1));
            let gy = (at(x - 1, y + 1) + 2.0 * at(x, y + 1) + at(x + 1, y + 1))
                - (at(x - 1, y - 1) + 2.0 * at(x, y - 1) + at(x + 1, y - 1));
            let m = (gx * gx + gy * gy).sqrt();
            let i = y as usize * w + x as usize;
            mag[i] = m;
            if m > max_mag {
                max_mag = m;
            }
            if m > 1e-9 {
                dir_x[i] = gx / m;
                dir_y[i] = gy / m;
            }
            lap[i] = at(x - 1, y) + at(x + 1, y) + at(x, y - 1) + at(x, y + 1) - 4.0 * at(x, y);
        }
    }
    let gradient_cost: Vec<f64> = mag
        .iter()
        .map(|&m| {
            if max_mag > 0.0 {
                1.0 - (m / max_mag).clamp(0.0, 1.0)
            } else {
                1.0
            }
        })
        .collect();
    // Zero-crossing: Laplacian sign differs from any
    // 4-neighbour (and is not identically zero there).
    let mut laplacian_cost = vec![1f64; w * h];
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            let sign = lap[i].signum();
            let crossing = [
                (x.wrapping_sub(1), y),
                (x + 1, y),
                (x, y.wrapping_sub(1)),
                (x, y + 1),
            ]
            .iter()
            .any(|&(nx, ny)| nx < w && ny < h && lap[ny * w + nx].signum() == -sign && sign != 0.0);
            if crossing {
                laplacian_cost[i] = 0.0;
            }
        }
    }
    Some(LiveWireField {
        width: w as u32,
        height: h as u32,
        gradient_cost,
        laplacian_cost,
        dir_x,
        dir_y,
    })
}

/// Cost of stepping from pixel `from` to adjacent pixel `to`
/// (indices into a validated field), scaled by step length
/// (1 or sqrt(2)). Always strictly positive so Dijkstra
/// terminates with a proper tree.
fn live_wire_step_cost(
    field: &LiveWireField,
    weights: &LiveWireWeights,
    from: usize,
    to: usize,
    step_len: f64,
    step_dir: (f64, f64),
) -> f64 {
    // Direction cost: 0 when travelling perpendicular to the
    // gradient (along the edge), 1 when parallel to it.
    let dir_cost = |i: usize| -> f64 {
        let (gx, gy) = (field.dir_x[i], field.dir_y[i]);
        if gx == 0.0 && gy == 0.0 {
            0.5
        } else {
            (gx * step_dir.0 + gy * step_dir.1).abs().clamp(0.0, 1.0)
        }
    };
    let base = weights.gradient * field.gradient_cost[to]
        + weights.laplacian * field.laplacian_cost[to]
        + weights.direction * (dir_cost(from) + dir_cost(to)) / 2.0;
    // Epsilon floor: even perfect edge pixels cost a little,
    // which keeps paths short among equally-good edges.
    (base + 1e-4) * step_len
}

/// A Dijkstra cost map from a live-wire seed: accumulated
/// cost and parent pointer per pixel. Public fields;
/// [`LiveWireMap::path_to`] re-validates before walking.
#[derive(Clone, Debug, PartialEq)]
pub struct LiveWireMap {
    pub width: u32,
    pub height: u32,
    pub seed: (u32, u32),
    /// Accumulated least cost from the seed (`INFINITY` =
    /// unreached, only possible on a forged map).
    pub cost: Vec<f64>,
    /// Parent pixel index on the least-cost tree; the seed's
    /// parent is itself.
    pub parent: Vec<u32>,
}

impl LiveWireMap {
    pub fn validate(&self) -> bool {
        let (w, h) = (self.width as usize, self.height as usize);
        if w < 1 || h < 1 || self.seed.0 as usize >= w || self.seed.1 as usize >= h {
            return false;
        }
        let n = match w.checked_mul(h) {
            Some(n) if n <= MAX_LEAP19_PIXELS => n,
            _ => return false,
        };
        if self.cost.len() != n || self.parent.len() != n {
            return false;
        }
        // Structural consistency (proof round 8): shape
        // checks alone let a forged map teleport across
        // the grid at zero cost. The seed costs 0 and is
        // its own parent; every other reached pixel has
        // an adjacent parent with strictly lower cost
        // (step costs are floored above zero), which
        // also proves the chain terminates at the seed;
        // unreached pixels are their own parent.
        let seed_idx = self.seed.1 as usize * w + self.seed.0 as usize;
        if self.cost[seed_idx] != 0.0 || self.parent[seed_idx] as usize != seed_idx {
            return false;
        }
        for idx in 0..n {
            let c = self.cost[idx];
            if c.is_nan() || c < 0.0 {
                return false;
            }
            let parent = self.parent[idx] as usize;
            if parent >= n {
                return false;
            }
            if idx == seed_idx {
                continue;
            }
            if !c.is_finite() {
                if parent != idx {
                    return false;
                }
                continue;
            }
            if parent == idx || !self.cost[parent].is_finite() || self.cost[parent] >= c {
                return false;
            }
            let (x, y) = ((idx % w) as i64, (idx / w) as i64);
            let (px, py) = ((parent % w) as i64, (parent / w) as i64);
            if (x - px).abs() > 1 || (y - py).abs() > 1 {
                return false;
            }
        }
        true
    }

    /// Least-cost path from the seed to `(x, y)` inclusive,
    /// seed first. `None` on a forged/inconsistent map, an
    /// out-of-bounds target, an unreached target, or a parent
    /// chain that does not reach the seed within `w*h` steps
    /// (cycle guard).
    pub fn path_to(&self, x: u32, y: u32) -> Option<Vec<(u32, u32)>> {
        if !self.validate() {
            return None;
        }
        let (w, h) = (self.width as usize, self.height as usize);
        if x as usize >= w || y as usize >= h {
            return None;
        }
        let seed_idx = self.seed.1 as usize * w + self.seed.0 as usize;
        let mut idx = y as usize * w + x as usize;
        if !self.cost[idx].is_finite() {
            return None;
        }
        let mut reversed = Vec::new();
        for _ in 0..=(w * h) {
            reversed.push(((idx % w) as u32, (idx / w) as u32));
            if idx == seed_idx {
                reversed.reverse();
                return Some(reversed);
            }
            idx = self.parent[idx] as usize;
        }
        None
    }

    /// Total least cost to `(x, y)`, or `None` as above.
    pub fn cost_to(&self, x: u32, y: u32) -> Option<f64> {
        if !self.validate() {
            return None;
        }
        let (w, h) = (self.width as usize, self.height as usize);
        if x as usize >= w || y as usize >= h {
            return None;
        }
        let c = self.cost[y as usize * w + x as usize];
        if c.is_finite() {
            Some(c)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
struct HeapEntry {
    cost: f64,
    idx: usize,
}

impl Eq for HeapEntry {}

impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap by cost, tie-break by index for
        // determinism. Costs are never NaN here.
        other
            .cost
            .partial_cmp(&self.cost)
            .unwrap_or(Ordering::Equal)
            .then(other.idx.cmp(&self.idx))
    }
}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Run Dijkstra from `seed` over the live-wire cost field.
/// The whole map is computed (interactive scissors re-query
/// it as the cursor moves); work is charged as
/// pixels x 8 neighbours.
pub fn live_wire_map(
    canvas: &Canvas,
    seed: (u32, u32),
    weights: &LiveWireWeights,
) -> Option<LiveWireMap> {
    let (w, h) = valid_canvas(canvas)?;
    if !weights.validate() || seed.0 as usize >= w || seed.1 as usize >= h {
        return None;
    }
    if !work_ok(&[w, h, 8]) {
        return None;
    }
    let field = live_wire_field(canvas)?;
    let n = w * h;
    let seed_idx = seed.1 as usize * w + seed.0 as usize;
    let mut cost = vec![f64::INFINITY; n];
    let mut parent: Vec<u32> = (0..n as u32).collect();
    cost[seed_idx] = 0.0;
    let mut heap = BinaryHeap::new();
    heap.push(HeapEntry {
        cost: 0.0,
        idx: seed_idx,
    });
    while let Some(entry) = heap.pop() {
        if entry.cost > cost[entry.idx] {
            continue;
        }
        let (x, y) = ((entry.idx % w) as i64, (entry.idx / w) as i64);
        for dy in -1i64..=1 {
            for dx in -1i64..=1 {
                if dx == 0 && dy == 0 {
                    continue;
                }
                let (nx, ny) = (x + dx, y + dy);
                if nx < 0 || ny < 0 || nx >= w as i64 || ny >= h as i64 {
                    continue;
                }
                let nidx = ny as usize * w + nx as usize;
                let step_len = ((dx * dx + dy * dy) as f64).sqrt();
                let step_dir = (dx as f64 / step_len, dy as f64 / step_len);
                let step =
                    live_wire_step_cost(&field, weights, entry.idx, nidx, step_len, step_dir);
                let new_cost = entry.cost + step;
                if new_cost < cost[nidx] - 1e-12 {
                    cost[nidx] = new_cost;
                    parent[nidx] = entry.idx as u32;
                    heap.push(HeapEntry {
                        cost: new_cost,
                        idx: nidx,
                    });
                }
            }
        }
    }
    Some(LiveWireMap {
        width: w as u32,
        height: h as u32,
        seed,
        cost,
        parent,
    })
}

/// Convenience: least-cost live-wire path from `seed` to
/// `target`, seed first, with its total cost.
pub fn live_wire_path(
    canvas: &Canvas,
    seed: (u32, u32),
    target: (u32, u32),
    weights: &LiveWireWeights,
) -> Option<(Vec<(u32, u32)>, f64)> {
    let map = live_wire_map(canvas, seed, weights)?;
    let path = map.path_to(target.0, target.1)?;
    let cost = map.cost_to(target.0, target.1)?;
    Some((path, cost))
}

/// Snap a point to the strongest edge pixel within
/// `radius` (Chebyshev) of it — the usual live-wire seed
/// placement helper. Ties break toward the nearer pixel,
/// then raster order. `None` on bad input.
pub fn snap_to_edge(canvas: &Canvas, point: (u32, u32), radius: u32) -> Option<(u32, u32)> {
    let (w, h) = valid_canvas(canvas)?;
    if point.0 as usize >= w || point.1 as usize >= h || radius > 1024 {
        return None;
    }
    let side = (2 * radius as usize + 1).min(w.max(h));
    if !work_ok(&[side, side]) {
        return None;
    }
    let field = live_wire_field(canvas)?;
    let (px, py) = (point.0 as i64, point.1 as i64);
    let r = radius as i64;
    let mut best: Option<(f64, i64, usize)> = None;
    for y in (py - r).max(0)..=(py + r).min(h as i64 - 1) {
        for x in (px - r).max(0)..=(px + r).min(w as i64 - 1) {
            let i = y as usize * w + x as usize;
            let score = field.gradient_cost[i];
            let dist = (x - px).abs().max((y - py).abs());
            let cand = (score, dist, i);
            if best.map_or(true, |b| cand < b) {
                best = Some(cand);
            }
        }
    }
    let (_, _, i) = best?;
    Some(((i % w) as u32, (i / w) as u32))
}

// ---------------------------------------------------------------------
// 1-D barcodes: EAN-13 / UPC-A / EAN-8 / Interleaved 2-of-5
// ---------------------------------------------------------------------

/// Barcode symbology supported by Leap-19.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarcodeKind {
    Ean13,
    UpcA,
    Ean8,
    Interleaved2Of5,
}

impl BarcodeKind {
    /// Payload digits expected *excluding* any check digit
    /// (ITF has no check digit; `None` = variable even count).
    pub fn payload_digits(self) -> Option<usize> {
        match self {
            BarcodeKind::Ean13 => Some(12),
            BarcodeKind::UpcA => Some(11),
            BarcodeKind::Ean8 => Some(7),
            BarcodeKind::Interleaved2Of5 => None,
        }
    }

    /// Total modules including guards, when fixed.
    pub fn module_count(self) -> Option<usize> {
        match self {
            BarcodeKind::Ean13 | BarcodeKind::UpcA => Some(95),
            BarcodeKind::Ean8 => Some(67),
            BarcodeKind::Interleaved2Of5 => None,
        }
    }
}

/// An encoded barcode: digit string (including check digit
/// where the symbology has one) and module pattern
/// (`true` = bar). Public fields; consumers re-validate by
/// re-encoding, so a forged pattern cannot render.
#[derive(Clone, Debug, PartialEq)]
pub struct Barcode19 {
    pub kind: BarcodeKind,
    pub digits: String,
    pub modules: Vec<bool>,
}

impl Barcode19 {
    pub fn validate(&self) -> bool {
        if self.modules.len() > MAX_BARCODE_MODULES || self.digits.len() > MAX_BARCODE_DIGITS + 1 {
            return false;
        }
        match encode_barcode(self.kind, &self.digits) {
            Some(re) => re.modules == self.modules,
            None => false,
        }
    }
}

// EAN digit patterns, 7 modules each.
const EAN_L: [&str; 10] = [
    "0001101", "0011001", "0010011", "0111101", "0100011", "0110001", "0101111", "0111011",
    "0110111", "0001011",
];
const EAN_G: [&str; 10] = [
    "0100111", "0110011", "0011011", "0100001", "0011101", "0111001", "0000101", "0010001",
    "0001001", "0010111",
];
/// Left-group parity (L/G) selected by the first EAN-13 digit.
const EAN13_PARITY: [&str; 10] = [
    "LLLLLL", "LLGLGG", "LLGGLG", "LLGGGL", "LGLLGG", "LGGLLG", "LGGGLL", "LGLGLG", "LGLGGL",
    "LGGLGL",
];

fn parse_digits(s: &str, max: usize) -> Option<Vec<u32>> {
    if s.is_empty() || s.len() > max || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(s.bytes().map(|b| (b - b'0') as u32).collect())
}

/// EAN/UPC check digit for a payload: alternating weights
/// starting with `first_weight` (1 for EAN-13, 3 for UPC-A
/// and EAN-8) on the leftmost payload digit.
fn ean_check_digit(payload: &[u32], first_weight: u32) -> u32 {
    let mut sum = 0u32;
    for (i, &d) in payload.iter().enumerate() {
        let w = if i % 2 == 0 {
            first_weight
        } else {
            4 - first_weight
        };
        sum += d * w;
    }
    (10 - (sum % 10)) % 10
}

fn push_pattern(modules: &mut Vec<bool>, pattern: &str) {
    modules.extend(pattern.bytes().map(|b| b == b'1'));
}

fn push_r_pattern(modules: &mut Vec<bool>, digit: u32) {
    // R pattern is the bitwise complement of L.
    modules.extend(EAN_L[digit as usize].bytes().map(|b| b == b'0'));
}

fn encode_ean13(full: &[u32]) -> Vec<bool> {
    // full: 13 digits including check.
    let mut m = Vec::with_capacity(95);
    push_pattern(&mut m, "101");
    let parity = EAN13_PARITY[full[0] as usize];
    for (i, &d) in full[1..7].iter().enumerate() {
        if parity.as_bytes()[i] == b'L' {
            push_pattern(&mut m, EAN_L[d as usize]);
        } else {
            push_pattern(&mut m, EAN_G[d as usize]);
        }
    }
    push_pattern(&mut m, "01010");
    for &d in &full[7..13] {
        push_r_pattern(&mut m, d);
    }
    push_pattern(&mut m, "101");
    m
}

fn encode_ean8(full: &[u32]) -> Vec<bool> {
    let mut m = Vec::with_capacity(67);
    push_pattern(&mut m, "101");
    for &d in &full[..4] {
        push_pattern(&mut m, EAN_L[d as usize]);
    }
    push_pattern(&mut m, "01010");
    for &d in &full[4..8] {
        push_r_pattern(&mut m, d);
    }
    push_pattern(&mut m, "101");
    m
}

// ITF digit patterns: five elements, exactly two wide.
const ITF_PATTERNS: [&str; 10] = [
    "NNWWN", "WNNNW", "NWNNW", "WWNNN", "NNWNW", "WNWNN", "NWWNN", "NNNWW", "WNNWN", "NWNWN",
];

fn encode_itf(digits: &[u32]) -> Vec<bool> {
    // Narrow = 1 module, wide = 2 modules.
    let mut m = Vec::new();
    // Start: narrow bar, narrow space, narrow bar, narrow space.
    m.extend([true, false, true, false]);
    for pair in digits.chunks_exact(2) {
        let bars = ITF_PATTERNS[pair[0] as usize].as_bytes();
        let spaces = ITF_PATTERNS[pair[1] as usize].as_bytes();
        for i in 0..5 {
            let bw = if bars[i] == b'W' { 2 } else { 1 };
            m.extend(std::iter::repeat(true).take(bw));
            let sw = if spaces[i] == b'W' { 2 } else { 1 };
            m.extend(std::iter::repeat(false).take(sw));
        }
    }
    // Stop: wide bar, narrow space, narrow bar.
    m.extend([true, true, false, true]);
    m
}

/// Encode a barcode. For EAN-13/UPC-A/EAN-8, `digits` may
/// be the payload (check digit computed and appended) or
/// the full string including a correct check digit; a wrong
/// check digit is refused. ITF needs an even digit count
/// (2..=MAX_BARCODE_DIGITS). Non-digit input is refused.
pub fn encode_barcode(kind: BarcodeKind, digits: &str) -> Option<Barcode19> {
    match kind {
        BarcodeKind::Ean13 | BarcodeKind::UpcA | BarcodeKind::Ean8 => {
            let payload_len = kind.payload_digits()?;
            let first_weight = if kind == BarcodeKind::Ean13 { 1 } else { 3 };
            let parsed = parse_digits(digits, payload_len + 1)?;
            let full: Vec<u32> = if parsed.len() == payload_len {
                let mut f = parsed.clone();
                f.push(ean_check_digit(&parsed, first_weight));
                f
            } else if parsed.len() == payload_len + 1 {
                if ean_check_digit(&parsed[..payload_len], first_weight) != parsed[payload_len] {
                    return None;
                }
                parsed
            } else {
                return None;
            };
            let modules = match kind {
                BarcodeKind::Ean13 => encode_ean13(&full),
                // UPC-A is EAN-13 with an implicit leading 0,
                // which is not part of the printed digits.
                BarcodeKind::UpcA => {
                    let mut ean = vec![0u32];
                    ean.extend_from_slice(&full);
                    encode_ean13(&ean)
                }
                _ => encode_ean8(&full),
            };
            Some(Barcode19 {
                kind,
                digits: full.iter().map(|d| char::from(b'0' + *d as u8)).collect(),
                modules,
            })
        }
        BarcodeKind::Interleaved2Of5 => {
            let parsed = parse_digits(digits, MAX_BARCODE_DIGITS)?;
            if parsed.len() % 2 != 0 || parsed.len() < 2 {
                return None;
            }
            let modules = encode_itf(&parsed);
            if modules.len() > MAX_BARCODE_MODULES {
                return None;
            }
            Some(Barcode19 {
                kind,
                digits: digits.to_string(),
                modules,
            })
        }
    }
}

/// Check digit that *would* complete an EAN/UPC payload, or
/// `None` for ITF / malformed payloads.
pub fn barcode_check_digit(kind: BarcodeKind, payload: &str) -> Option<u32> {
    let payload_len = kind.payload_digits()?;
    let parsed = parse_digits(payload, payload_len)?;
    if parsed.len() != payload_len {
        return None;
    }
    let first_weight = if kind == BarcodeKind::Ean13 { 1 } else { 3 };
    Some(ean_check_digit(&parsed, first_weight))
}

/// Render a barcode to a canvas: black bars on white,
/// `scale` pixels per module, `height` pixels tall, and
/// `quiet_modules` of white on each side. All dimensions
/// are capped and the pixel product is charged.
pub fn render_barcode(
    barcode: &Barcode19,
    scale: u32,
    height: u32,
    quiet_modules: u32,
) -> Option<Canvas> {
    if !barcode.validate()
        || scale < 1
        || scale > MAX_BARCODE_RENDER_DIM
        || height < 1
        || height > MAX_BARCODE_RENDER_DIM
        || quiet_modules > 64
    {
        return None;
    }
    let total_modules = barcode.modules.len() + 2 * quiet_modules as usize;
    let w = total_modules.checked_mul(scale as usize)?;
    let h = height as usize;
    if w > MAX_BARCODE_RENDER_DIM as usize * 4 || !work_ok(&[w, h]) || w * h > MAX_LEAP19_PIXELS {
        return None;
    }
    let mut pixels = vec![0xffff_ffffu32; w * h];
    for (i, &bar) in barcode.modules.iter().enumerate() {
        if !bar {
            continue;
        }
        let x0 = (quiet_modules as usize + i) * scale as usize;
        for y in 0..h {
            for x in x0..x0 + scale as usize {
                pixels[y * w + x] = 0xff00_0000;
            }
        }
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// Extract a scanline (row `y`) from a rendered barcode
/// canvas as bar/space booleans (luma < 128 = bar).
pub fn barcode_scanline(canvas: &Canvas, y: u32) -> Option<Vec<bool>> {
    let (w, h) = valid_canvas(canvas)?;
    if y as usize >= h || w > MAX_BARCODE_MODULES * 64 {
        return None;
    }
    Some(
        canvas.pixels[y as usize * w..(y as usize + 1) * w]
            .iter()
            .map(|&p| luma_over_white(p) < 128.0)
            .collect(),
    )
}

/// Trim quiet zones; `None` when the scanline is all space
/// or implausibly long.
fn trim_scanline(scan: &[bool]) -> Option<&[bool]> {
    if scan.len() > MAX_BARCODE_MODULES * 64 {
        return None;
    }
    let first = scan.iter().position(|&b| b)?;
    let last = scan.iter().rposition(|&b| b)?;
    Some(&scan[first..=last])
}

/// Sample a trimmed scanline down to `modules` modules by
/// centre sampling. Requires at least one sample per module.
fn sample_modules(trimmed: &[bool], modules: usize) -> Option<Vec<bool>> {
    if trimmed.len() < modules || modules == 0 {
        return None;
    }
    let step = trimmed.len() as f64 / modules as f64;
    let mut out = Vec::with_capacity(modules);
    for i in 0..modules {
        let pos = ((i as f64 + 0.5) * step) as usize;
        out.push(trimmed[pos.min(trimmed.len() - 1)]);
    }
    Some(out)
}

fn pattern_string(modules: &[bool]) -> String {
    modules.iter().map(|&b| if b { '1' } else { '0' }).collect()
}

fn decode_ean_modules(kind: BarcodeKind, m: &[bool]) -> Option<String> {
    let s = pattern_string(m);
    let (left_count, total_digits) = match kind {
        BarcodeKind::Ean13 | BarcodeKind::UpcA => (6usize, 13usize),
        BarcodeKind::Ean8 => (4usize, 8usize),
        BarcodeKind::Interleaved2Of5 => return None,
    };
    if s.len() != kind.module_count()? {
        return None;
    }
    if &s[0..3] != "101" {
        return None;
    }
    let mid = 3 + left_count * 7;
    if &s[mid..mid + 5] != "01010" || &s[s.len() - 3..] != "101" {
        return None;
    }
    let mut digits: Vec<u32> = Vec::new();
    let mut parity = String::new();
    for i in 0..left_count {
        let chunk = &s[3 + i * 7..3 + (i + 1) * 7];
        if let Some(d) = EAN_L.iter().position(|&p| p == chunk) {
            digits.push(d as u32);
            parity.push('L');
        } else if let Some(d) = EAN_G.iter().position(|&p| p == chunk) {
            digits.push(d as u32);
            parity.push('G');
        } else {
            return None;
        }
    }
    let first = if kind == BarcodeKind::Ean8 {
        None
    } else {
        Some(EAN13_PARITY.iter().position(|&p| p == parity)? as u32)
    };
    let right_start = mid + 5;
    for i in 0..(total_digits - left_count - usize::from(first.is_some())) {
        let chunk = &s[right_start + i * 7..right_start + (i + 1) * 7];
        // R = complement of L.
        let comp: String = chunk
            .chars()
            .map(|c| if c == '1' { '0' } else { '1' })
            .collect();
        digits.push(EAN_L.iter().position(|&p| p == comp)? as u32);
    }
    let mut full: Vec<u32> = Vec::new();
    if let Some(f) = first {
        full.push(f);
    }
    full.extend(digits);
    if full.len() != total_digits {
        return None;
    }
    // Verify check digit, then strip the implicit UPC zero.
    let (payload, check, first_weight) = match kind {
        BarcodeKind::Ean13 => (&full[..12], full[12], 1),
        BarcodeKind::UpcA => {
            if full[0] != 0 {
                return None;
            }
            (&full[1..12], full[12], 3)
        }
        _ => (&full[..7], full[7], 3),
    };
    if ean_check_digit(payload, first_weight) != check {
        return None;
    }
    let printed: &[u32] = if kind == BarcodeKind::UpcA {
        &full[1..]
    } else {
        &full
    };
    Some(
        printed
            .iter()
            .map(|d| char::from(b'0' + *d as u8))
            .collect(),
    )
}

fn decode_itf_scanline(trimmed: &[bool]) -> Option<String> {
    // Run-length encode; classify wide vs narrow by the
    // minimum run (wide = 2x narrow in our rendering, but
    // accept any ratio >= 1.5).
    let mut runs: Vec<(bool, usize)> = Vec::new();
    for &b in trimmed {
        match runs.last_mut() {
            Some((v, n)) if *v == b => *n += 1,
            _ => runs.push((b, 1)),
        }
    }
    // Start (4 runs) + 10 runs per digit pair + stop (3 runs).
    if runs.len() < 4 + 10 + 3 || (runs.len() - 7) % 10 != 0 {
        return None;
    }
    let pairs = (runs.len() - 7) / 10;
    if pairs == 0 || pairs * 2 > MAX_BARCODE_DIGITS {
        return None;
    }
    let min_run = runs.iter().map(|&(_, n)| n).min()? as f64;
    if min_run < 1.0 {
        return None;
    }
    let wide = |n: usize| -> Option<bool> {
        let ratio = n as f64 / min_run;
        if ratio < 1.5 {
            Some(false)
        } else if ratio < 3.5 {
            Some(true)
        } else {
            None
        }
    };
    // Start: N bar, N space, N bar, N space.
    for i in 0..4 {
        if runs[i].0 != (i % 2 == 0) || wide(runs[i].1)? {
            return None;
        }
    }
    // Stop: W bar, N space, N bar.
    let stop = runs.len() - 3;
    if !runs[stop].0 || !wide(runs[stop].1)? || runs[stop + 1].0 || wide(runs[stop + 1].1)? {
        return None;
    }
    if !runs[stop + 2].0 || wide(runs[stop + 2].1)? {
        return None;
    }
    let mut digits = String::new();
    for p in 0..pairs {
        let base = 4 + p * 10;
        let mut bar_pat = String::new();
        let mut space_pat = String::new();
        for i in 0..5 {
            let (bv, bn) = runs[base + 2 * i];
            let (sv, sn) = runs[base + 2 * i + 1];
            if !bv || sv {
                return None;
            }
            bar_pat.push(if wide(bn)? { 'W' } else { 'N' });
            space_pat.push(if wide(sn)? { 'W' } else { 'N' });
        }
        let d1 = ITF_PATTERNS.iter().position(|&p| p == bar_pat)?;
        let d2 = ITF_PATTERNS.iter().position(|&p| p == space_pat)?;
        digits.push(char::from(b'0' + d1 as u8));
        digits.push(char::from(b'0' + d2 as u8));
    }
    Some(digits)
}

/// Decode a bar/space scanline (e.g. from
/// [`barcode_scanline`]) for the given symbology. Quiet
/// zones are trimmed; EAN/UPC scanlines are centre-sampled
/// to the fixed module count, so any integer render scale
/// works. Returns the digit string including check digit.
pub fn decode_barcode_scanline(kind: BarcodeKind, scan: &[bool]) -> Option<String> {
    let trimmed = trim_scanline(scan)?;
    match kind {
        BarcodeKind::Interleaved2Of5 => decode_itf_scanline(trimmed),
        _ => {
            let modules = sample_modules(trimmed, kind.module_count()?)?;
            decode_ean_modules(kind, &modules)
        }
    }
}

// ---------------------------------------------------------------------
// Edge-preserving smoothing: WLS filter + domain transform
// ---------------------------------------------------------------------

/// Weighted-least-squares filter parameters (Farbman et
/// al.). Public fields are re-validated at every entry.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WlsSpec {
    /// Smoothness weight lambda, finite, `0..=1e6`.
    /// Larger = smoother. 0 is the identity. Affinities
    /// use normalised-luma gradients, so useful values
    /// are O(0.01..=1) rather than the paper's log-luma
    /// scaling.
    pub lambda: f64,
    /// Gradient exponent alpha, finite, `0..=4`
    /// (1.2 is the paper's value).
    pub alpha: f64,
    /// Conjugate-gradient iteration cap,
    /// `1..=MAX_WLS_ITERATIONS`.
    pub iterations: u32,
}

impl Default for WlsSpec {
    fn default() -> Self {
        WlsSpec {
            lambda: 0.25,
            alpha: 1.2,
            iterations: 100,
        }
    }
}

impl WlsSpec {
    pub fn validate(&self) -> bool {
        self.lambda.is_finite()
            && (0.0..=1.0e6).contains(&self.lambda)
            && self.alpha.is_finite()
            && (0.0..=4.0).contains(&self.alpha)
            && (1..=MAX_WLS_ITERATIONS).contains(&self.iterations)
    }
}

/// Affinity weights between horizontally/vertically adjacent
/// pixels from guide luma gradients:
/// `a = 1 / (|dL|^alpha + eps)`, luma normalised to 0..=1.
fn wls_affinities(guide: &[f64], w: usize, h: usize, alpha: f64) -> (Vec<f64>, Vec<f64>) {
    let eps = 1e-4f64;
    // ax[i] connects i and i+1 (same row); ay[i] connects i
    // and i+w. Entries that would wrap are left 0.
    let mut ax = vec![0f64; w * h];
    let mut ay = vec![0f64; w * h];
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if x + 1 < w {
                let d = ((guide[i + 1] - guide[i]) / 255.0).abs();
                ax[i] = 1.0 / (d.powf(alpha) + eps);
            }
            if y + 1 < h {
                let d = ((guide[i + w] - guide[i]) / 255.0).abs();
                ay[i] = 1.0 / (d.powf(alpha) + eps);
            }
        }
    }
    (ax, ay)
}

/// Apply the WLS system matrix `(I + lambda * L)` where `L`
/// is the affinity-weighted graph Laplacian.
fn wls_apply(u: &[f64], w: usize, h: usize, ax: &[f64], ay: &[f64], lambda: f64, out: &mut [f64]) {
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            let mut acc = u[i];
            if x + 1 < w {
                acc += lambda * ax[i] * (u[i] - u[i + 1]);
            }
            if x > 0 {
                acc += lambda * ax[i - 1] * (u[i] - u[i - 1]);
            }
            if y + 1 < h {
                acc += lambda * ay[i] * (u[i] - u[i + w]);
            }
            if y > 0 {
                acc += lambda * ay[i - w] * (u[i] - u[i - w]);
            }
            out[i] = acc;
        }
    }
}

/// Solve one channel of the WLS system by conjugate
/// gradients. The matrix is symmetric positive definite
/// (identity plus a weighted Laplacian), so CG is exact in
/// exact arithmetic and stable here; iteration stops early
/// on a tiny residual. Returns (solution, iterations used).
fn wls_solve_channel(
    g: &[f64],
    w: usize,
    h: usize,
    ax: &[f64],
    ay: &[f64],
    spec: &WlsSpec,
) -> (Vec<f64>, u32) {
    let n = g.len();
    let mut u = g.to_vec();
    if spec.lambda == 0.0 {
        return (u, 0);
    }
    let mut au = vec![0f64; n];
    wls_apply(&u, w, h, ax, ay, spec.lambda, &mut au);
    let mut r: Vec<f64> = g.iter().zip(&au).map(|(gi, ai)| gi - ai).collect();
    let mut p = r.clone();
    let mut rs: f64 = r.iter().map(|v| v * v).sum();
    let g_norm: f64 = g.iter().map(|v| v * v).sum::<f64>().sqrt().max(1.0);
    let mut used = 0u32;
    for _ in 0..spec.iterations {
        if rs.sqrt() <= 1e-7 * g_norm {
            break;
        }
        let mut ap = vec![0f64; n];
        wls_apply(&p, w, h, ax, ay, spec.lambda, &mut ap);
        let pap: f64 = p.iter().zip(&ap).map(|(a, b)| a * b).sum();
        if !(pap > 0.0) || !pap.is_finite() {
            break;
        }
        let step = rs / pap;
        for i in 0..n {
            u[i] += step * p[i];
            r[i] -= step * ap[i];
        }
        let rs_new: f64 = r.iter().map(|v| v * v).sum();
        used += 1;
        if !rs_new.is_finite() {
            break;
        }
        let beta = rs_new / rs.max(1e-300);
        for i in 0..n {
            p[i] = r[i] + beta * p[i];
        }
        rs = rs_new;
    }
    (u, used)
}

/// Outcome of a WLS smoothing.
#[derive(Clone, Debug, PartialEq)]
pub struct WlsReport {
    pub canvas: Canvas,
    /// CG iterations used by the slowest channel.
    pub iterations_used: u32,
    /// Mean absolute change per channel, 0..=255.
    pub mean_abs_change: f64,
}

/// Edge-preserving WLS smoothing. Affinities come from the
/// canvas's own luma; each RGB channel is solved against
/// the same system. Alpha is preserved. Work is charged as
/// pixels x iterations x channels.
pub fn wls_smooth(canvas: &Canvas, spec: &WlsSpec) -> Option<WlsReport> {
    let (w, h) = valid_canvas(canvas)?;
    if !spec.validate() {
        return None;
    }
    if !work_ok(&[w, h, spec.iterations as usize, 3, 5]) {
        return None;
    }
    let guide = luma_field(canvas);
    let (ax, ay) = wls_affinities(&guide, w, h, spec.alpha);
    let mut solved: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut iterations_used = 0u32;
    for (i, shift) in [16u32, 8, 0].iter().enumerate() {
        let g = channel_field(canvas, *shift);
        let (u, used) = wls_solve_channel(&g, w, h, &ax, &ay, spec);
        iterations_used = iterations_used.max(used);
        solved[i] = u;
    }
    let mut pixels = Vec::with_capacity(w * h);
    let mut change = 0f64;
    for i in 0..w * h {
        let src = canvas.pixels[i];
        let alpha = src >> 24;
        if alpha == 0 {
            // Canonical transparent black; premultiplied
            // solving must not resurrect stored RGB.
            pixels.push(0);
            continue;
        }
        let mut px = src & 0xff00_0000;
        for (c, shift) in [16u32, 8, 0].iter().enumerate() {
            // Solved values are premultiplied; unpremultiply
            // on write-back (proof round 8 -- semi-transparent
            // pixels used to darken by their alpha factor).
            let v = solved[c][i] * 255.0 / alpha as f64;
            let q = if v.is_finite() {
                v.clamp(0.0, 255.0).round() as u32
            } else {
                (src >> shift) & 0xff
            };
            change += (q as f64 - ((src >> shift) & 0xff) as f64).abs();
            px |= q << shift;
        }
        pixels.push(px);
    }
    Some(WlsReport {
        canvas: Canvas::from_pixels(w as u32, h as u32, pixels)?,
        iterations_used,
        mean_abs_change: change / (3.0 * (w * h) as f64),
    })
}

/// Detail enhancement from a WLS base layer:
/// `out = base + gain * (src - base)`, per channel.
/// `gain` finite in `0..=8` (1 = identity, >1 enhances).
pub fn wls_detail_enhance(canvas: &Canvas, spec: &WlsSpec, gain: f64) -> Option<Canvas> {
    let (w, h) = valid_canvas(canvas)?;
    if !gain.is_finite() || !(0.0..=8.0).contains(&gain) {
        return None;
    }
    let base = wls_smooth(canvas, spec)?.canvas;
    let mut pixels = Vec::with_capacity(w * h);
    for i in 0..w * h {
        let (src, bas) = (canvas.pixels[i], base.pixels[i]);
        if src >> 24 == 0 {
            pixels.push(0);
            continue;
        }
        let mut px = src & 0xff00_0000;
        for shift in [16u32, 8, 0] {
            let s = ((src >> shift) & 0xff) as f64;
            let b = ((bas >> shift) & 0xff) as f64;
            let v = b + gain * (s - b);
            let q = if v.is_finite() {
                v.clamp(0.0, 255.0).round() as u32
            } else {
                s as u32
            };
            px |= q << shift;
        }
        pixels.push(px);
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// Domain-transform filter parameters (Gastal & Oliveira).
/// Public fields are re-validated at every entry.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DomainTransformSpec {
    /// Spatial sigma in pixels, finite, `0.1..=512`.
    pub sigma_s: f64,
    /// Range sigma in luma units (0..=255 scale), finite,
    /// `0.1..=512`. Smaller preserves weaker edges.
    pub sigma_r: f64,
    /// Recursion iterations, `1..=MAX_DT_ITERATIONS`
    /// (3 is the paper's default).
    pub iterations: u32,
}

impl Default for DomainTransformSpec {
    fn default() -> Self {
        DomainTransformSpec {
            sigma_s: 60.0,
            sigma_r: 30.0,
            iterations: 3,
        }
    }
}

impl DomainTransformSpec {
    pub fn validate(&self) -> bool {
        self.sigma_s.is_finite()
            && (0.1..=512.0).contains(&self.sigma_s)
            && self.sigma_r.is_finite()
            && (0.1..=512.0).contains(&self.sigma_r)
            && (1..=MAX_DT_ITERATIONS).contains(&self.iterations)
    }
}

/// One recursive-filter pass along rows (or columns when
/// `vertical`), forward then backward, with per-step
/// feedback coefficients from the guide's domain transform.
/// `a` holds the feedback coefficient for the step *into*
/// each pixel along the scan direction.
fn dt_pass(field: &mut [f64], a: &[f64], w: usize, h: usize, vertical: bool) {
    let (outer, inner) = if vertical { (w, h) } else { (h, w) };
    let idx = |o: usize, i: usize| -> usize {
        if vertical {
            i * w + o
        } else {
            o * w + i
        }
    };
    for o in 0..outer {
        // Forward.
        for i in 1..inner {
            let (cur, prev) = (idx(o, i), idx(o, i - 1));
            let coeff = a[cur];
            field[cur] = (1.0 - coeff) * field[cur] + coeff * field[prev];
        }
        // Backward.
        for i in (0..inner.saturating_sub(1)).rev() {
            let (cur, next) = (idx(o, i), idx(o, i + 1));
            let coeff = a[next];
            field[cur] = (1.0 - coeff) * field[cur] + coeff * field[next];
        }
    }
}

/// Domain-transform edge-preserving smoothing. When `guide`
/// is given (same size), edge locations come from the guide
/// (joint filtering); otherwise from the canvas itself.
/// Alpha is preserved. Work is charged as
/// pixels x iterations x channels x 2 directions.
pub fn domain_transform_smooth(
    canvas: &Canvas,
    guide: Option<&Canvas>,
    spec: &DomainTransformSpec,
) -> Option<Canvas> {
    let (w, h) = valid_canvas(canvas)?;
    if !spec.validate() {
        return None;
    }
    if let Some(g) = guide {
        let (gw, gh) = valid_canvas(g)?;
        if gw != w || gh != h {
            return None;
        }
    }
    if !work_ok(&[w, h, spec.iterations as usize, 3, 2]) {
        return None;
    }
    let guide_canvas = guide.unwrap_or(canvas);
    // Domain transform of the guide: ct_h[i] is the
    // transformed distance of the step into pixel i from the
    // left; ct_v likewise from above. Colour distance uses
    // the guide's RGB (L1), per the paper.
    let ratio = spec.sigma_s / spec.sigma_r;
    let mut ct_h = vec![0f64; w * h];
    let mut ct_v = vec![0f64; w * h];
    // Premultiplied colour distance: stored RGB under
    // alpha 0 is invisible and must not create guide
    // edges (proof round 8).
    let colour_dist = |p: u32, q: u32| -> f64 {
        let (pa, pr, pg, pb) = channels(p);
        let (qa, qr, qg, qb) = channels(q);
        let premul = |a: u8, c: u8| c as f64 * a as f64 / 255.0;
        (premul(pa, pr) - premul(qa, qr)).abs()
            + (premul(pa, pg) - premul(qa, qg)).abs()
            + (premul(pa, pb) - premul(qa, qb)).abs()
    };
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if x > 0 {
                ct_h[i] =
                    1.0 + ratio * colour_dist(guide_canvas.pixels[i], guide_canvas.pixels[i - 1]);
            }
            if y > 0 {
                ct_v[i] =
                    1.0 + ratio * colour_dist(guide_canvas.pixels[i], guide_canvas.pixels[i - w]);
            }
        }
    }
    let mut solved: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for (c, shift) in [16u32, 8, 0].iter().enumerate() {
        let mut field = channel_field(canvas, *shift);
        for iter in 0..spec.iterations {
            // Per-iteration spatial sigma shrinks so the
            // cascade approximates the target kernel.
            let sigma_h = spec.sigma_s
                * (3.0f64).sqrt()
                * 2f64.powi(spec.iterations as i32 - iter as i32 - 1)
                / (2f64.powi(spec.iterations as i32) - 1.0).sqrt();
            let a_h: Vec<f64> = ct_h
                .iter()
                .map(|&ct| (-(2.0f64).sqrt() * ct / sigma_h.max(1e-9)).exp())
                .collect();
            let a_v: Vec<f64> = ct_v
                .iter()
                .map(|&ct| (-(2.0f64).sqrt() * ct / sigma_h.max(1e-9)).exp())
                .collect();
            dt_pass(&mut field, &a_h, w, h, false);
            dt_pass(&mut field, &a_v, w, h, true);
        }
        solved[c] = field;
    }
    let mut pixels = Vec::with_capacity(w * h);
    for i in 0..w * h {
        let src = canvas.pixels[i];
        let alpha = src >> 24;
        if alpha == 0 {
            pixels.push(0);
            continue;
        }
        let mut px = src & 0xff00_0000;
        for (c, shift) in [16u32, 8, 0].iter().enumerate() {
            // Unpremultiply on write-back (proof round 8).
            let v = solved[c][i] * 255.0 / alpha as f64;
            let q = if v.is_finite() {
                v.clamp(0.0, 255.0).round() as u32
            } else {
                (src >> shift) & 0xff
            };
            px |= q << shift;
        }
        pixels.push(px);
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

// ---------------------------------------------------------------------
// Quality triage + print dot-gain simulation
// ---------------------------------------------------------------------

/// One tile of an SSIM map with its mean/min scores.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SsimTile {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub mean: f64,
    pub min: f64,
}

/// The `count` worst tiles of an SSIM map (lowest mean
/// first), for damage localisation. Tiles are `tile`x`tile`
/// (edge tiles clipped). The map is re-validated; `tile` in
/// `1..=1024`, `count` in `1..=256`.
pub fn worst_ssim_tiles(map: &SsimMap, tile: u32, count: usize) -> Option<Vec<SsimTile>> {
    if !map.validate() || tile < 1 || tile > 1024 || count < 1 || count > 256 {
        return None;
    }
    let (w, h) = (map.width as usize, map.height as usize);
    let t = tile as usize;
    if !work_ok(&[w, h]) {
        return None;
    }
    let mut tiles = Vec::new();
    let mut ty = 0usize;
    while ty < h {
        let th = t.min(h - ty);
        let mut tx = 0usize;
        while tx < w {
            let tw = t.min(w - tx);
            let mut sum = 0f64;
            let mut min = f64::INFINITY;
            for y in ty..ty + th {
                for x in tx..tx + tw {
                    let v = map.values[y * w + x];
                    sum += v;
                    if v < min {
                        min = v;
                    }
                }
            }
            tiles.push(SsimTile {
                x: tx as u32,
                y: ty as u32,
                width: tw as u32,
                height: th as u32,
                mean: sum / (tw * th) as f64,
                min,
            });
            tx += t;
        }
        ty += t;
    }
    tiles.sort_by(|a, b| {
        a.mean
            .partial_cmp(&b.mean)
            .unwrap_or(Ordering::Equal)
            .then(a.y.cmp(&b.y))
            .then(a.x.cmp(&b.x))
    });
    tiles.truncate(count);
    Some(tiles)
}

/// Coarse quality verdict from a [`QualityReport19`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QualityVerdict {
    Identical,
    Excellent,
    Good,
    Fair,
    Poor,
}

/// Classify a quality report. The report's public fields
/// are re-validated (finite, in range) before classifying;
/// a forged report yields `None`. Thresholds are the usual
/// rules of thumb: SSIM >= 0.99 excellent, >= 0.95 good,
/// >= 0.85 fair, otherwise poor; GMSD can demote by one
/// band when it exceeds 0.05.
pub fn quality_verdict(report: &QualityReport19) -> Option<QualityVerdict> {
    let finite = report.mae.is_finite()
        && report.rmse.is_finite()
        && report.ssim.is_finite()
        && report.ms_ssim.is_finite()
        && report.gmsd.is_finite()
        && report.mean_gms.is_finite()
        && report.changed_fraction.is_finite()
        && report.channel_ssim.iter().all(|v| v.is_finite())
        && report.psnr_db.map_or(true, |v| v.is_finite());
    // Cross-field consistency (proof round 11): the
    // fields of an honest report constrain each other —
    // mae <= max_abs, mae <= 255 * changed_fraction (only
    // changed pixels contribute error), rmse <= max_abs,
    // PSNR is infinite exactly when rmse is 0, and the
    // SSIM-family fields live in their ranges. A forged
    // report mixing Identical markers with huge errors
    // previously earned Identical by early return.
    // Tolerances reflect the producer: errors are
    // premultiplied per channel, max_abs is rounded, and
    // a pixel counts as changed only past 0.5, so
    // unchanged pixels contribute at most 0.5 to mae.
    let eps = 0.5 + 1e-6;
    if !finite
        || report.mae < 0.0
        || report.mae > report.max_abs as f64 + eps
        || report.mae > 255.0 * report.changed_fraction + eps
        || report.rmse < report.mae - 1e-9
        || report.rmse > report.max_abs as f64 + eps
        || !(-1.0..=1.0).contains(&report.ssim)
        || report
            .channel_ssim
            .iter()
            .any(|v| !(-1.0..=1.0).contains(v))
        || !(0.0..=1.0).contains(&report.ms_ssim)
        || report.ms_scales == 0
        || report.ms_scales > 5
        || report.gmsd < 0.0
        || report.gmsd > 1.0
        || !(0.0..=1.0).contains(&report.mean_gms)
        || !(0.0..=1.0).contains(&report.changed_fraction)
        || report.max_abs > 255
        || (report.rmse == 0.0) != report.psnr_db.is_none()
    {
        return None;
    }
    // Perfect similarity markers cannot coexist with
    // material error (proof round 13: SSIM/MS-SSIM/GMS
    // all perfect with mae=rmse=max_abs=255 earned
    // Excellent). Near-perfect honest reports have
    // markers strictly below 1 or near-zero error.
    let perfect_markers = report.ssim == 1.0
        && report.channel_ssim.iter().all(|&v| v == 1.0)
        && report.ms_ssim == 1.0
        && report.gmsd == 0.0
        && report.mean_gms == 1.0;
    if perfect_markers && (report.mae > eps || report.rmse > eps || report.max_abs > 1) {
        return None;
    }
    // Zero error with imperfect similarity markers is a
    // forged mix, not an Excellent image (proof round 14:
    // mean_gms=0 beside identical error fields).
    if report.changed_fraction == 0.0
        && report.max_abs == 0
        && report.mae == 0.0
        && report.rmse == 0.0
        && !(report.ssim == 1.0
            && report.channel_ssim.iter().all(|&v| v == 1.0)
            && report.ms_ssim == 1.0
            && report.gmsd == 0.0
            && report.mean_gms == 1.0)
    {
        return None;
    }
    if report.changed_fraction == 0.0
        && report.max_abs == 0
        && report.mae == 0.0
        && report.rmse == 0.0
        && report.ssim == 1.0
        && report.channel_ssim.iter().all(|&v| v == 1.0)
        && report.ms_ssim == 1.0
        && report.gmsd == 0.0
        && report.mean_gms == 1.0
    {
        // Identical means every error field agrees.
        return Some(QualityVerdict::Identical);
    }
    let mut band = if report.ssim >= 0.99 {
        0
    } else if report.ssim >= 0.95 {
        1
    } else if report.ssim >= 0.85 {
        2
    } else {
        3
    };
    if report.gmsd > 0.05 && band < 3 {
        band += 1;
    }
    Some(match band {
        0 => QualityVerdict::Excellent,
        1 => QualityVerdict::Good,
        2 => QualityVerdict::Fair,
        _ => QualityVerdict::Poor,
    })
}

/// Outcome of a dot-gain simulation.
#[derive(Clone, Debug, PartialEq)]
pub struct DotGainReport {
    pub canvas: Canvas,
    pub coverage_before: f64,
    pub coverage_after: f64,
}

/// Simulate print dot gain on a bilevel halftone: ink dots
/// grow, modelled by blurring the ink field with a Gaussian
/// PSF (sigma 0.8) and re-thresholding at `0.5 - gain/4`.
/// `gain` finite in `0..=1` (0 = identity up to the
/// blur/threshold round trip on isolated pixels, which is
/// the honest behaviour of the model). Coverage after is
/// >= coverage before for gain > 0 on typical halftones.
pub fn dot_gain_simulate(halftone: &Canvas, gain: f64) -> Option<DotGainReport> {
    let (w, h) = valid_canvas(halftone)?;
    if !gain.is_finite() || !(0.0..=1.0).contains(&gain) {
        return None;
    }
    let (kernel, radius) = psf_kernel(0.8);
    let footprint = (2 * radius as usize + 1) * (2 * radius as usize + 1);
    if !work_ok(&[w, h, footprint]) {
        return None;
    }
    let ink: Vec<f64> = halftone
        .pixels
        .iter()
        .map(|&p| if luma_over_white(p) < 128.0 { 1.0 } else { 0.0 })
        .collect();
    let coverage_before = ink.iter().sum::<f64>() / ink.len() as f64;
    let blurred = psf_blur(&ink, w, h, &kernel, radius);
    let threshold = 0.5 - gain / 4.0;
    let mut ink_after = 0usize;
    let pixels: Vec<u32> = blurred
        .iter()
        .zip(halftone.pixels.iter())
        .map(|(&b, &p)| {
            if p >> 24 == 0 {
                return 0;
            }
            let is_ink = b >= threshold;
            if is_ink {
                ink_after += 1;
            }
            (p & 0xff00_0000) | if is_ink { 0 } else { 0x00ff_ffff }
        })
        .collect();
    Some(DotGainReport {
        canvas: Canvas::from_pixels(w as u32, h as u32, pixels)?,
        coverage_before,
        coverage_after: ink_after as f64 / ink.len() as f64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gray(w: u32, h: u32, v: u8) -> Canvas {
        let q = v as u32;
        Canvas::new(w, h, 0xff00_0000 | (q << 16) | (q << 8) | q)
    }

    fn gradient(w: u32, h: u32) -> Canvas {
        let mut pixels = Vec::new();
        for y in 0..h {
            for x in 0..w {
                let r = (x * 255 / w.max(1)) as u32;
                let g = (y * 255 / h.max(1)) as u32;
                pixels.push(0xff00_0000 | (r << 16) | (g << 8) | 128);
            }
        }
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    fn step_edge(w: u32, h: u32) -> Canvas {
        let mut pixels = Vec::new();
        for _y in 0..h {
            for x in 0..w {
                pixels.push(if x < w / 2 { 0xff20_2020 } else { 0xffe0_e0e0 });
            }
        }
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    fn noisy(base: &Canvas, amplitude: i32, seed: u64) -> Canvas {
        let mut rng = Rng::new(seed);
        let pixels: Vec<u32> = base
            .pixels
            .iter()
            .map(|&p| {
                let mut out = p & 0xff00_0000;
                for shift in [16u32, 8, 0] {
                    let v = ((p >> shift) & 0xff) as i32
                        + (rng.below((2 * amplitude + 1) as usize) as i32 - amplitude);
                    out |= (v.clamp(0, 255) as u32) << shift;
                }
                out
            })
            .collect();
        Canvas::from_pixels(base.width, base.height, pixels).unwrap()
    }

    fn forged_canvas() -> Canvas {
        Canvas {
            width: u32::MAX,
            height: u32::MAX,
            pixels: vec![0xff00_0000; 4],
        }
    }

    // ---- quality metrics ----

    #[test]
    fn ssim_identical_is_one() {
        let a = gradient(64, 48);
        let map = windowed_ssim(&a, &a).unwrap();
        assert!((map.mean - 1.0).abs() < 1e-9, "{}", map.mean);
        assert_eq!(map.values.len(), 64 * 48);
        assert!(map.validate());
        assert_eq!(map.fraction_below(0.99), Some(0.0));
        let (ms, scales) = ms_ssim(&a, &a).unwrap();
        assert!((ms - 1.0).abs() < 1e-9);
        assert!(scales >= 2);
        let (g, mean_gms) = gmsd(&a, &a).unwrap();
        assert!(g.abs() < 1e-12);
        assert!((mean_gms - 1.0).abs() < 1e-12);
        let report = quality_report19(&a, &a).unwrap();
        assert_eq!(report.psnr_db, None);
        assert_eq!(report.mae, 0.0);
        assert_eq!(report.changed_fraction, 0.0);
        assert!(report.channel_ssim.iter().all(|v| (v - 1.0).abs() < 1e-9));
    }

    #[test]
    fn ssim_degrades_with_distortion() {
        let a = gradient(96, 96);
        let mild = noisy(&a, 4, 7);
        let strong = noisy(&a, 40, 7);
        let s_mild = windowed_ssim(&a, &mild).unwrap().mean;
        let s_strong = windowed_ssim(&a, &strong).unwrap().mean;
        assert!(s_mild > s_strong, "{s_mild} vs {s_strong}");
        assert!(s_mild < 1.0 && s_strong > -1.0);
        let (ms_mild, _) = ms_ssim(&a, &mild).unwrap();
        let (ms_strong, _) = ms_ssim(&a, &strong).unwrap();
        assert!(ms_mild > ms_strong);
        let (g_mild, _) = gmsd(&a, &mild).unwrap();
        let (g_strong, _) = gmsd(&a, &strong).unwrap();
        assert!(g_strong > g_mild, "{g_strong} vs {g_mild}");
        let report = quality_report19(&a, &strong).unwrap();
        assert!(report.psnr_db.unwrap() > 0.0);
        assert!(report.rmse > report.mae);
        assert!(report.max_abs > 0);
        assert!(report.changed_fraction > 0.9);
    }

    #[test]
    fn ssim_inverted_and_constant() {
        let black = gray(32, 32, 0);
        let white = gray(32, 32, 255);
        let map = windowed_ssim(&black, &white).unwrap();
        // Luminance term near zero, contrast/structure 1.
        assert!(map.mean.abs() < 0.01, "{}", map.mean);
        assert!((map.contrast - 1.0).abs() < 1e-9);
        let mid_a = gray(32, 32, 100);
        let mid_b = gray(32, 32, 110);
        let s = windowed_ssim(&mid_a, &mid_b).unwrap().mean;
        assert!(s > 0.99 && s < 1.0, "{s}");
        // Small images still work (replicated borders).
        let tiny = gradient(3, 2);
        assert!(windowed_ssim(&tiny, &tiny).is_some());
        let (ms, scales) = ms_ssim(&tiny, &tiny).unwrap();
        assert_eq!(scales, 1);
        assert!((ms - 1.0).abs() < 1e-9);
    }

    #[test]
    fn quality_rejects_bad_inputs() {
        let a = gradient(16, 16);
        let b = gradient(16, 8);
        assert!(windowed_ssim(&a, &b).is_none());
        assert!(ms_ssim(&a, &b).is_none());
        assert!(gmsd(&a, &b).is_none());
        assert!(quality_report19(&a, &b).is_none());
        assert!(channel_ssim(&a, &b).is_none());
        let forged = forged_canvas();
        assert!(windowed_ssim(&forged, &forged).is_none());
        assert!(quality_report19(&forged, &a).is_none());
        // Forged SSIM map: wrong length / NaN values.
        let mut map = windowed_ssim(&a, &a).unwrap();
        map.values.pop();
        assert!(!map.validate());
        assert!(map.to_canvas().is_none());
        assert!(map.fraction_below(0.5).is_none());
        let mut map2 = windowed_ssim(&a, &a).unwrap();
        map2.values[0] = f64::NAN;
        assert!(!map2.validate());
        let map3 = windowed_ssim(&a, &a).unwrap();
        assert!(map3.fraction_below(f64::NAN).is_none());
        assert!(map3.to_canvas().is_some());
    }

    // ---- blue-noise halftoning ----

    #[test]
    fn void_and_cluster_mask_is_permutation_and_deterministic() {
        let m1 = void_and_cluster_mask(32, 1.5, 42).unwrap();
        let m2 = void_and_cluster_mask(32, 1.5, 42).unwrap();
        let m3 = void_and_cluster_mask(32, 1.5, 43).unwrap();
        assert_eq!(m1, m2);
        assert_ne!(m1.ranks, m3.ranks);
        assert!(m1.validate());
        let t = m1.threshold_at(3, 5).unwrap();
        assert!((0.0..1.0).contains(&t));
        // Wrapping coordinates.
        assert_eq!(m1.threshold_at(35, 37), m1.threshold_at(3, 5));
        assert!(m1.to_canvas().is_some());
    }

    #[test]
    fn void_and_cluster_early_ranks_are_spread() {
        // Blue-noise property: the first 1/8 of pixels to
        // turn on are well spread, not clustered. Mean
        // nearest-neighbour distance should exceed 2 cells.
        let mask = void_and_cluster_mask(64, 1.5, 1).unwrap();
        let size = 64i64;
        let early: Vec<(i64, i64)> = mask
            .ranks
            .iter()
            .enumerate()
            .filter(|(_, &r)| (r as usize) < 64 * 64 / 8)
            .map(|(i, _)| ((i % 64) as i64, (i / 64) as i64))
            .collect();
        let mut total = 0.0f64;
        for &(x, y) in &early {
            let mut best = f64::INFINITY;
            for &(ox, oy) in &early {
                if (ox, oy) == (x, y) {
                    continue;
                }
                let dx = (x - ox).abs().min(size - (x - ox).abs()) as f64;
                let dy = (y - oy).abs().min(size - (y - oy).abs()) as f64;
                best = best.min((dx * dx + dy * dy).sqrt());
            }
            total += best;
        }
        let mean_nn = total / early.len() as f64;
        assert!(mean_nn > 2.0, "mean NN distance {mean_nn}");
    }

    #[test]
    fn void_and_cluster_rejects_bad_params() {
        assert!(void_and_cluster_mask(3, 1.5, 1).is_none());
        assert!(void_and_cluster_mask(MAX_BLUE_NOISE_SIZE + 1, 1.5, 1).is_none());
        assert!(void_and_cluster_mask(u32::MAX, 1.5, 1).is_none());
        assert!(void_and_cluster_mask(32, f64::NAN, 1).is_none());
        assert!(void_and_cluster_mask(32, 0.1, 1).is_none());
        assert!(void_and_cluster_mask(32, f64::INFINITY, 1).is_none());
        // Forged mask: duplicate ranks.
        let mut forged = void_and_cluster_mask(16, 1.5, 1).unwrap();
        forged.ranks[1] = forged.ranks[0];
        assert!(!forged.validate());
        assert!(forged.threshold_at(0, 0).is_none());
        assert!(apply_blue_noise_mask(&gray(16, 16, 128), &forged).is_none());
        let huge = BlueNoiseMask {
            size: u32::MAX,
            ranks: vec![0; 4],
        };
        assert!(!huge.validate());
    }

    #[test]
    fn blue_noise_mask_coverage_tracks_gray() {
        let mask = void_and_cluster_mask(64, 1.5, 9).unwrap();
        for (level, want) in [(191u8, 0.25f64), (128, 0.5), (64, 0.75)] {
            let out = apply_blue_noise_mask(&gray(64, 64, level), &mask).unwrap();
            let cov = ink_coverage19(&out).unwrap();
            assert!((cov - want).abs() < 0.02, "level {level}: {cov} vs {want}");
        }
        // Gradient halftone: left (dark) denser than right.
        let out = apply_blue_noise_mask(&gradient(128, 64), &mask).unwrap();
        let left: Vec<u32> = out
            .pixels
            .iter()
            .enumerate()
            .filter(|(i, _)| i % 128 < 32)
            .map(|(_, &p)| p)
            .collect();
        let left_cov = left.iter().filter(|&&p| luma(p) < 128.0).count() as f64 / left.len() as f64;
        assert!(left_cov > 0.5, "{left_cov}");
    }

    #[test]
    fn dbs_improves_objective_and_tracks_tone() {
        let source = gray(48, 48, 128);
        let report = blue_noise_halftone(&source, 32, 5, &DbsSpec::default()).unwrap();
        assert!(report.error_after <= report.error_before);
        assert!(report.error_after < report.error_before);
        let cov = ink_coverage19(&report.canvas).unwrap();
        assert!((cov - 0.5).abs() < 0.05, "{cov}");
        // From a plain threshold start, DBS still improves.
        let grad = gradient(64, 64);
        let r2 = direct_binary_search(&grad, None, &DbsSpec::default()).unwrap();
        assert!(r2.error_after < r2.error_before);
        assert!(r2.moves > 0);
        assert!(r2.passes_run >= 1);
    }

    #[test]
    fn dbs_rejects_bad_inputs() {
        let source = gray(16, 16, 128);
        let bad_sigma = DbsSpec {
            sigma: f64::NAN,
            ..Default::default()
        };
        assert!(direct_binary_search(&source, None, &bad_sigma).is_none());
        let bad_passes = DbsSpec {
            passes: MAX_DBS_PASSES + 1,
            ..Default::default()
        };
        assert!(direct_binary_search(&source, None, &bad_passes).is_none());
        let wrong_size = gray(8, 8, 0);
        assert!(direct_binary_search(&source, Some(&wrong_size), &DbsSpec::default()).is_none());
        assert!(direct_binary_search(&forged_canvas(), None, &DbsSpec::default()).is_none());
        assert!(ink_coverage19(&forged_canvas()).is_none());
    }

    // ---- live wire ----

    #[test]
    fn live_wire_follows_step_edge() {
        // Vertical edge between x=31 (dark) and x=32 (light).
        let canvas = step_edge(64, 64);
        let (path, cost) =
            live_wire_path(&canvas, (31, 2), (31, 61), &LiveWireWeights::default()).unwrap();
        assert_eq!(path.first(), Some(&(31, 2)));
        assert_eq!(path.last(), Some(&(31, 61)));
        assert!(cost > 0.0);
        // Path should hug the edge columns, not wander into
        // the flat regions.
        let max_dev = path
            .iter()
            .map(|&(x, _)| (x as i64 - 31).abs().min((x as i64 - 32).abs()))
            .max()
            .unwrap();
        assert!(max_dev <= 2, "max deviation {max_dev}");
        assert!(path.len() >= 60);
    }

    #[test]
    fn live_wire_flat_image_is_near_straight() {
        let canvas = gray(40, 40, 128);
        let (path, _) =
            live_wire_path(&canvas, (2, 2), (37, 37), &LiveWireWeights::default()).unwrap();
        // Diagonal is optimal on a uniform cost field.
        assert!(path.len() <= 40, "len {}", path.len());
        let map = live_wire_map(&canvas, (2, 2), &LiveWireWeights::default()).unwrap();
        assert_eq!(map.cost_to(2, 2), Some(0.0));
        assert!(map.cost_to(37, 37).unwrap() > map.cost_to(10, 10).unwrap());
        assert!(map.validate());
    }

    #[test]
    fn live_wire_snap_and_validation() {
        let canvas = step_edge(64, 64);
        let snapped = snap_to_edge(&canvas, (28, 32), 6).unwrap();
        assert!(snapped.0 == 31 || snapped.0 == 32, "snapped to {snapped:?}");
        assert!(snap_to_edge(&canvas, (100, 0), 4).is_none());
        assert!(snap_to_edge(&canvas, (0, 0), u32::MAX).is_none());
        // Bad weights / seed.
        let zero = LiveWireWeights {
            gradient: 0.0,
            laplacian: 0.0,
            direction: 0.0,
        };
        assert!(live_wire_map(&canvas, (0, 0), &zero).is_none());
        let nan = LiveWireWeights {
            gradient: f64::NAN,
            ..Default::default()
        };
        assert!(live_wire_map(&canvas, (0, 0), &nan).is_none());
        assert!(live_wire_map(&canvas, (64, 0), &LiveWireWeights::default()).is_none());
        assert!(live_wire_field(&forged_canvas()).is_none());
    }

    #[test]
    fn live_wire_forged_map_refused() {
        let canvas = step_edge(16, 16);
        let mut map = live_wire_map(&canvas, (0, 0), &LiveWireWeights::default()).unwrap();
        // Parent cycle away from the seed.
        map.parent[5] = 6;
        map.parent[6] = 5;
        assert!(map.path_to(5, 0).is_none());
        // NaN cost.
        let mut map2 = live_wire_map(&canvas, (0, 0), &LiveWireWeights::default()).unwrap();
        map2.cost[3] = f64::NAN;
        assert!(!map2.validate());
        assert!(map2.path_to(3, 0).is_none());
        // Truncated buffers / parent out of range.
        let mut map3 = live_wire_map(&canvas, (0, 0), &LiveWireWeights::default()).unwrap();
        map3.parent[0] = u32::MAX;
        assert!(!map3.validate());
        let mut map4 = live_wire_map(&canvas, (0, 0), &LiveWireWeights::default()).unwrap();
        map4.cost.pop();
        assert!(!map4.validate());
        // Out-of-bounds target on a good map.
        let good = live_wire_map(&canvas, (0, 0), &LiveWireWeights::default()).unwrap();
        assert!(good.path_to(16, 0).is_none());
        assert!(good.cost_to(0, 16).is_none());
        // Forged field.
        let mut field = live_wire_field(&canvas).unwrap();
        field.gradient_cost[0] = 2.0;
        assert!(!field.validate());
    }

    // ---- barcodes ----

    #[test]
    fn ean13_known_vector_roundtrip() {
        // Classic example: 590123412345 + check 7.
        assert_eq!(
            barcode_check_digit(BarcodeKind::Ean13, "590123412345"),
            Some(7)
        );
        let bc = encode_barcode(BarcodeKind::Ean13, "590123412345").unwrap();
        assert_eq!(bc.digits, "5901234123457");
        assert_eq!(bc.modules.len(), 95);
        assert!(bc.validate());
        // Full form with correct check also accepted.
        let bc2 = encode_barcode(BarcodeKind::Ean13, "5901234123457").unwrap();
        assert_eq!(bc, bc2);
        // Wrong check refused.
        assert!(encode_barcode(BarcodeKind::Ean13, "5901234123458").is_none());
        for scale in [1u32, 2, 3, 5] {
            let img = render_barcode(&bc, scale, 40, 10).unwrap();
            let scan = barcode_scanline(&img, 20).unwrap();
            let decoded = decode_barcode_scanline(BarcodeKind::Ean13, &scan).unwrap();
            assert_eq!(decoded, "5901234123457", "scale {scale}");
        }
    }

    #[test]
    fn upc_and_ean8_roundtrip() {
        // UPC-A example: 03600029145 + check 2.
        assert_eq!(
            barcode_check_digit(BarcodeKind::UpcA, "03600029145"),
            Some(2)
        );
        let upc = encode_barcode(BarcodeKind::UpcA, "03600029145").unwrap();
        assert_eq!(upc.digits, "036000291452");
        assert_eq!(upc.modules.len(), 95);
        let img = render_barcode(&upc, 3, 50, 9).unwrap();
        let scan = barcode_scanline(&img, 25).unwrap();
        assert_eq!(
            decode_barcode_scanline(BarcodeKind::UpcA, &scan).unwrap(),
            "036000291452"
        );
        // EAN-8 example: 9638507 + check 4.
        assert_eq!(barcode_check_digit(BarcodeKind::Ean8, "9638507"), Some(4));
        let ean8 = encode_barcode(BarcodeKind::Ean8, "9638507").unwrap();
        assert_eq!(ean8.digits, "96385074");
        assert_eq!(ean8.modules.len(), 67);
        let img = render_barcode(&ean8, 2, 40, 7).unwrap();
        let scan = barcode_scanline(&img, 10).unwrap();
        assert_eq!(
            decode_barcode_scanline(BarcodeKind::Ean8, &scan).unwrap(),
            "96385074"
        );
    }

    #[test]
    fn itf_roundtrip() {
        for digits in ["12", "123456", "00112233445566778899"] {
            let bc = encode_barcode(BarcodeKind::Interleaved2Of5, digits).unwrap();
            assert!(bc.validate());
            for scale in [1u32, 2, 4] {
                let img = render_barcode(&bc, scale, 30, 10).unwrap();
                let scan = barcode_scanline(&img, 15).unwrap();
                let decoded = decode_barcode_scanline(BarcodeKind::Interleaved2Of5, &scan).unwrap();
                assert_eq!(decoded, digits, "scale {scale}");
            }
        }
        assert!(encode_barcode(BarcodeKind::Interleaved2Of5, "123").is_none());
        assert!(encode_barcode(BarcodeKind::Interleaved2Of5, "").is_none());
        assert_eq!(
            barcode_check_digit(BarcodeKind::Interleaved2Of5, "12"),
            None
        );
    }

    #[test]
    fn barcode_rejects_bad_input() {
        assert!(encode_barcode(BarcodeKind::Ean13, "59012341234a").is_none());
        assert!(encode_barcode(BarcodeKind::Ean13, "123").is_none());
        assert!(encode_barcode(BarcodeKind::Ean13, "").is_none());
        assert!(encode_barcode(BarcodeKind::UpcA, "0360002914520").is_none());
        let long = "1".repeat(200);
        assert!(encode_barcode(BarcodeKind::Interleaved2Of5, &long).is_none());
        // Forged barcode cannot render.
        let mut bc = encode_barcode(BarcodeKind::Ean13, "590123412345").unwrap();
        bc.modules[10] = !bc.modules[10];
        assert!(!bc.validate());
        assert!(render_barcode(&bc, 2, 40, 10).is_none());
        let good = encode_barcode(BarcodeKind::Ean13, "590123412345").unwrap();
        assert!(render_barcode(&good, 0, 40, 10).is_none());
        assert!(render_barcode(&good, u32::MAX, 40, 10).is_none());
        assert!(render_barcode(&good, 2, u32::MAX, 10).is_none());
        // Garbage scanlines.
        assert!(decode_barcode_scanline(BarcodeKind::Ean13, &[]).is_none());
        assert!(decode_barcode_scanline(BarcodeKind::Ean13, &vec![false; 200]).is_none());
        assert!(decode_barcode_scanline(BarcodeKind::Ean13, &vec![true; 200]).is_none());
        assert!(decode_barcode_scanline(BarcodeKind::Interleaved2Of5, &vec![true; 50]).is_none());
        assert!(barcode_scanline(&forged_canvas(), 0).is_none());
        assert!(barcode_scanline(&gray(10, 10, 0), 10).is_none());
    }

    #[test]
    fn barcode_all_first_digits() {
        // Every EAN-13 parity pattern encodes/decodes.
        for first in 0..10u32 {
            let payload = format!("{first}12345678901");
            let bc = encode_barcode(BarcodeKind::Ean13, &payload).unwrap();
            let img = render_barcode(&bc, 2, 30, 10).unwrap();
            let scan = barcode_scanline(&img, 15).unwrap();
            let decoded = decode_barcode_scanline(BarcodeKind::Ean13, &scan).unwrap();
            assert_eq!(decoded, bc.digits);
        }
    }

    // ---- WLS + domain transform ----

    #[test]
    fn wls_constant_and_identity() {
        let flat = gray(32, 32, 128);
        let out = wls_smooth(&flat, &WlsSpec::default()).unwrap();
        assert_eq!(out.canvas.pixels, flat.pixels);
        assert!(out.mean_abs_change < 1e-9);
        let grad = gradient(32, 32);
        let identity = WlsSpec {
            lambda: 0.0,
            ..Default::default()
        };
        let out = wls_smooth(&grad, &identity).unwrap();
        assert_eq!(out.canvas.pixels, grad.pixels);
        assert_eq!(out.iterations_used, 0);
    }

    #[test]
    fn wls_smooths_noise_preserves_edge() {
        let edge = step_edge(64, 64);
        let noisy_edge = noisy(&edge, 12, 3);
        let spec = WlsSpec {
            lambda: 0.1,
            alpha: 1.2,
            iterations: 200,
        };
        let out = wls_smooth(&noisy_edge, &spec).unwrap();
        // Closer to the clean edge than the noisy input.
        let before = quality_report19(&edge, &noisy_edge).unwrap();
        let after = quality_report19(&edge, &out.canvas).unwrap();
        assert!(after.mae < before.mae, "{} vs {}", after.mae, before.mae);
        assert!(after.ssim > before.ssim);
        // Edge contrast retained: dark side stays dark,
        // light side stays light.
        let dark = luma(out.canvas.pixels[32 * 64 + 8]);
        let light = luma(out.canvas.pixels[32 * 64 + 56]);
        assert!(dark < 80.0, "{dark}");
        assert!(light > 175.0, "{light}");
        assert!(out.iterations_used > 0);
    }

    #[test]
    fn wls_detail_enhance_behaviour() {
        let grad = gradient(48, 48);
        let spec = WlsSpec::default();
        let identity = wls_detail_enhance(&grad, &spec, 1.0).unwrap();
        assert_eq!(identity.pixels, grad.pixels);
        let flat = wls_detail_enhance(&grad, &spec, 0.0).unwrap();
        let base = wls_smooth(&grad, &spec).unwrap().canvas;
        assert_eq!(flat.pixels, base.pixels);
        assert!(wls_detail_enhance(&grad, &spec, f64::NAN).is_none());
        assert!(wls_detail_enhance(&grad, &spec, 100.0).is_none());
    }

    #[test]
    fn wls_rejects_bad_spec() {
        let a = gradient(16, 16);
        for spec in [
            WlsSpec {
                lambda: -1.0,
                ..Default::default()
            },
            WlsSpec {
                lambda: f64::INFINITY,
                ..Default::default()
            },
            WlsSpec {
                alpha: f64::NAN,
                ..Default::default()
            },
            WlsSpec {
                alpha: 99.0,
                ..Default::default()
            },
            WlsSpec {
                iterations: 0,
                ..Default::default()
            },
            WlsSpec {
                iterations: u32::MAX,
                ..Default::default()
            },
        ] {
            assert!(wls_smooth(&a, &spec).is_none(), "{spec:?}");
        }
        assert!(wls_smooth(&forged_canvas(), &WlsSpec::default()).is_none());
    }

    #[test]
    fn domain_transform_constant_and_edge() {
        let flat = gray(32, 32, 90);
        let out = domain_transform_smooth(&flat, None, &DomainTransformSpec::default()).unwrap();
        assert_eq!(out.pixels, flat.pixels);
        let edge = step_edge(64, 64);
        let noisy_edge = noisy(&edge, 12, 11);
        let spec = DomainTransformSpec {
            sigma_s: 30.0,
            sigma_r: 25.0,
            iterations: 3,
        };
        let out = domain_transform_smooth(&noisy_edge, None, &spec).unwrap();
        let before = quality_report19(&edge, &noisy_edge).unwrap();
        let after = quality_report19(&edge, &out).unwrap();
        assert!(after.mae < before.mae, "{} vs {}", after.mae, before.mae);
        let dark = luma(out.pixels[32 * 64 + 8]);
        let light = luma(out.pixels[32 * 64 + 56]);
        assert!(dark < 80.0 && light > 175.0, "{dark} {light}");
    }

    #[test]
    fn domain_transform_joint_guide() {
        // Joint filtering: guide carries the edge, input is
        // noisy flat-ish; output should respect guide edge.
        let guide = step_edge(64, 64);
        let input = noisy(&gray(64, 64, 128), 20, 5);
        let spec = DomainTransformSpec {
            sigma_s: 40.0,
            sigma_r: 20.0,
            iterations: 3,
        };
        let joint = domain_transform_smooth(&input, Some(&guide), &spec).unwrap();
        let plain = domain_transform_smooth(&input, None, &spec).unwrap();
        // Both denoise toward 128; joint must not be worse
        // by much and both beat the input noise level.
        let clean = gray(64, 64, 128);
        let mae_in = quality_report19(&clean, &input).unwrap().mae;
        let mae_joint = quality_report19(&clean, &joint).unwrap().mae;
        let mae_plain = quality_report19(&clean, &plain).unwrap().mae;
        assert!(mae_joint < mae_in, "{mae_joint} vs {mae_in}");
        assert!(mae_plain < mae_in);
        // Mismatched guide refused.
        let wrong = gray(8, 8, 0);
        assert!(domain_transform_smooth(&input, Some(&wrong), &spec).is_none());
    }

    #[test]
    fn domain_transform_rejects_bad_spec() {
        let a = gradient(16, 16);
        for spec in [
            DomainTransformSpec {
                sigma_s: 0.0,
                ..Default::default()
            },
            DomainTransformSpec {
                sigma_s: f64::NAN,
                ..Default::default()
            },
            DomainTransformSpec {
                sigma_r: -5.0,
                ..Default::default()
            },
            DomainTransformSpec {
                sigma_r: f64::INFINITY,
                ..Default::default()
            },
            DomainTransformSpec {
                iterations: 0,
                ..Default::default()
            },
            DomainTransformSpec {
                iterations: u32::MAX,
                ..Default::default()
            },
        ] {
            assert!(
                domain_transform_smooth(&a, None, &spec).is_none(),
                "{spec:?}"
            );
        }
        assert!(
            domain_transform_smooth(&forged_canvas(), None, &DomainTransformSpec::default())
                .is_none()
        );
    }

    #[test]
    fn work_caps_charge_products() {
        // A large canvas with a huge iteration count must be
        // refused by the product cap, not attempted.
        let big = gray(1024, 1024, 128);
        let spec = WlsSpec {
            lambda: 1.0,
            alpha: 1.2,
            iterations: MAX_WLS_ITERATIONS,
        };
        assert!(wls_smooth(&big, &spec).is_none());
        let dt = DomainTransformSpec {
            iterations: MAX_DT_ITERATIONS,
            ..Default::default()
        };
        // 1024^2 * 16 * 3 * 2 = 100M, within budget: allowed.
        assert!(domain_transform_smooth(&big, None, &dt).is_some());
    }

    #[test]
    fn worst_tiles_and_verdict() {
        let a = gradient(64, 64);
        // Damage only the bottom-right quadrant.
        let mut pixels = a.pixels.clone();
        for y in 32..64 {
            for x in 32..64 {
                pixels[y * 64 + x] = 0xff00_0000;
            }
        }
        let damaged = Canvas::from_pixels(64, 64, pixels).unwrap();
        let map = windowed_ssim(&a, &damaged).unwrap();
        let tiles = worst_ssim_tiles(&map, 16, 4).unwrap();
        assert_eq!(tiles.len(), 4);
        assert!(tiles[0].x >= 32 && tiles[0].y >= 32, "{tiles:?}");
        assert!(tiles[0].mean <= tiles[3].mean);
        assert!(worst_ssim_tiles(&map, 0, 4).is_none());
        assert!(worst_ssim_tiles(&map, 16, 0).is_none());
        assert!(worst_ssim_tiles(&map, 16, 10_000).is_none());
        let identical = quality_report19(&a, &a).unwrap();
        assert_eq!(quality_verdict(&identical), Some(QualityVerdict::Identical));
        let mild = quality_report19(&a, &noisy(&a, 2, 1)).unwrap();
        assert!(matches!(
            quality_verdict(&mild),
            Some(QualityVerdict::Excellent | QualityVerdict::Good)
        ));
        let wrecked = quality_report19(&a, &noisy(&a, 120, 1)).unwrap();
        assert_eq!(quality_verdict(&wrecked), Some(QualityVerdict::Poor));
        // Forged report refused.
        let mut forged = identical;
        forged.ssim = 5.0;
        assert!(quality_verdict(&forged).is_none());
        forged = identical;
        forged.mae = f64::NAN;
        assert!(quality_verdict(&forged).is_none());
    }

    #[test]
    fn dot_gain_grows_coverage() {
        let mask = void_and_cluster_mask(64, 1.5, 2).unwrap();
        let halftone = apply_blue_noise_mask(&gray(64, 64, 128), &mask).unwrap();
        let none = dot_gain_simulate(&halftone, 0.0).unwrap();
        let some = dot_gain_simulate(&halftone, 0.6).unwrap();
        assert!((none.coverage_before - 0.5).abs() < 0.02);
        assert!(
            some.coverage_after > none.coverage_after,
            "{} vs {}",
            some.coverage_after,
            none.coverage_after
        );
        assert!(dot_gain_simulate(&halftone, f64::NAN).is_none());
        assert!(dot_gain_simulate(&halftone, 2.0).is_none());
        assert!(dot_gain_simulate(&forged_canvas(), 0.5).is_none());
    }
}
