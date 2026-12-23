//! Leap-14 depth: wavelets + DCT, GrabCut graph-cut
//! segmentation, Telea / Navier–Stokes-style inpainting,
//! panorama geometry, Efros–Leung texture quilting, and
//! depth-from-defocus.
//!
//! What was already here and is deliberately *not* repeated:
//! radix-2 FFT band/notch filtering (`frequency`), SLIC
//! superpixels and watershed (`superpixels`), PatchMatch
//! texture optimisation and Criminisi exemplar fill
//! (`patchmatch`), diffusion inpainting (`pro_tools`),
//! harmonic/Poisson fill and trimap matting (`poisson`),
//! perspective warp to a quad (`pro_tools`), and focus
//! stacking with a winner-index depth map (`fusion`). This
//! module adds the neighbouring classical families those
//! modules do not cover:
//!
//! - **Wavelets**: orthonormal Haar and Daubechies-4 (D4)
//!   discrete wavelet transforms, 1-D and multi-level 2-D,
//!   with exact inverses, subband energy accounting,
//!   VisuShrink universal-threshold denoising (MAD noise
//!   estimate, soft/hard shrinkage), and keep-largest-
//!   coefficient compression planning with an energy/byte
//!   estimate.
//! - **Block DCT**: orthonormal 8x8 DCT-II/III, JPEG Annex-K
//!   luminance/chrominance quantisation tables scaled by
//!   quality, zig-zag scan order, per-block coefficient
//!   counts, a first-order entropy rate estimate, and a
//!   whole-canvas compress/reconstruct round trip with PSNR.
//! - **GrabCut**: Rother–Kolmogorov–Blake iterative
//!   segmentation — foreground/background Gaussian-mixture
//!   colour models fitted by EM, then an exact binary
//!   labelling by s-t graph cut (Dinic max-flow on the grid
//!   graph with contrast-sensitive Potts terms and hard
//!   trimap constraints), iterated to a fixed point.
//! - **PDE inpainting**: Telea's fast-marching method
//!   (eikonal arrival-time field, fill in arrival order with
//!   direction/distance/level weights) and a Navier–Stokes-
//!   style smoothness-transport fill (Bertalmío et al.'s
//!   isophote-continuation idea realised as damped
//!   biharmonic relaxation, which transports image
//!   smoothness — not just values — into the hole).
//! - **Panorama geometry**: Hartley-normalised DLT
//!   homography estimation, seeded RANSAC with inlier refit,
//!   homography warping, cylindrical and spherical
//!   projection warps, output-bounds planning, and a
//!   feather-blended two-frame stitch.
//! - **Texture quilting**: Efros–Leung block quilting with
//!   overlap-SSD candidate search, seeded choice among
//!   near-best blocks, and minimum-error boundary cuts
//!   (dynamic-programming seams) in the overlap.
//! - **Depth from defocus**: per-pixel blur-sigma estimation
//!   from the gradient-magnitude ratio of a sharp/blurred
//!   pair, mapped through a thin-lens defocus model to a
//!   relative depth field with confidence.
//!
//! Hostile-input rules, as elsewhere in the crate: canvases
//! must be consistent, every dimension/count/work product is
//! capped and checked before allocation, non-finite
//! parameters are refused or sanitised, randomised steps are
//! deterministic for a given seed, and no function panics on
//! untrusted input (all indexing is bounds-derived).

use crate::canvas::{Canvas, MAX_CANVAS_DIM};
use crate::imaging::is_consistent_canvas;
use std::cmp::Ordering;
use std::collections::BinaryHeap;

/// Most pixels in any Leap-14 canvas operation.
pub const MAX_LEAP14_PIXELS: usize = 4_194_304;
/// Most pixels in a GrabCut graph (nodes + grid edges are
/// allocated per pixel, so this is tighter).
pub const MAX_GRABCUT_PIXELS: usize = 262_144;
/// Most Gaussian-mixture components per GrabCut class.
pub const MAX_GMM_COMPONENTS: usize = 8;
/// Most GrabCut EM/graph-cut iterations.
pub const MAX_GRABCUT_ITERATIONS: u32 = 32;
/// Most wavelet decomposition levels.
pub const MAX_WAVELET_LEVELS: usize = 12;
/// Most point correspondences for homography estimation.
pub const MAX_CORRESPONDENCES: usize = 65_536;
/// Most RANSAC iterations for homography estimation.
pub const MAX_RANSAC_ITERATIONS: u32 = 100_000;
/// Most RANSAC pair evaluations (`iterations * pairs`);
/// the iteration count is clamped down to fit, as with
/// Navier–Stokes inpainting, so a large correspondence set
/// cannot multiply the iteration cap into unbounded work.
pub const MAX_RANSAC_WORK: u64 = 16_777_216;
/// Largest panorama output side / pixel count.
pub const MAX_PANORAMA_DIM: u32 = 8192;
/// Most pixels in a stitched panorama.
pub const MAX_PANORAMA_PIXELS: usize = 16_777_216;
/// Most quilting output pixels.
pub const MAX_QUILT_PIXELS: usize = 4_194_304;
/// Largest quilting block side.
pub const MAX_QUILT_BLOCK: u32 = 256;
/// Most quilting candidate-scan visits
/// (`candidate positions * blocks placed * block * block`):
/// the inner scan visits the whole block per candidate, so
/// the block area is part of the product, not just the
/// position and block counts.
pub const MAX_QUILT_WORK: u64 = 2_000_000_000;
/// Most Navier–Stokes relaxation iterations.
pub const MAX_NS_ITERATIONS: u32 = 20_000;
/// Largest Telea fill radius.
pub const MAX_TELEA_RADIUS: u32 = 32;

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

fn finite(v: f32) -> bool {
    v.is_finite()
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

/// Validate a canvas for a Leap-14 operation: consistent and
/// within the pixel cap. Returns `(width, height, pixels)`.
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

/// Bilinear sample of a canvas at fractional `(x, y)` as
/// premultiplied RGBA in `0..=1` (rgb already scaled by
/// alpha); `None` outside the pixel-centre hull extended
/// by half a pixel (so edge pixels are reachable).
/// Proof round 13: straight RGB with alpha discarded let
/// an alpha-1 pixel warp to fully opaque.
fn sample_bilinear(canvas: &Canvas, x: f32, y: f32) -> Option<[f32; 4]> {
    if !finite(x) || !finite(y) {
        return None;
    }
    let (w, h) = (canvas.width as f32, canvas.height as f32);
    if x < -0.5 || y < -0.5 || x > w - 0.5 || y > h - 0.5 {
        return None;
    }
    let x = x.clamp(0.0, (w - 1.0).max(0.0));
    let y = y.clamp(0.0, (h - 1.0).max(0.0));
    let x0 = x.floor() as usize;
    let y0 = y.floor() as usize;
    let x1 = (x0 + 1).min(canvas.width as usize - 1);
    let y1 = (y0 + 1).min(canvas.height as usize - 1);
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;
    let at = |xx: usize, yy: usize| {
        let px = canvas.pixels[yy * canvas.width as usize + xx];
        let a = (px >> 24) as f32 / 255.0;
        let c = rgb(px);
        [c[0] * a, c[1] * a, c[2] * a, a]
    };
    let (a, b, c, d) = (at(x0, y0), at(x1, y0), at(x0, y1), at(x1, y1));
    let mut out = [0.0f32; 4];
    for i in 0..4 {
        out[i] = a[i] * (1.0 - fx) * (1.0 - fy)
            + b[i] * fx * (1.0 - fy)
            + c[i] * (1.0 - fx) * fy
            + d[i] * fx * fy;
    }
    Some(out)
}

/// Pack premultiplied RGBA back to straight-alpha ARGB;
/// fully transparent canonicalises to 0.
fn pack_premultiplied(c: [f32; 4]) -> u32 {
    let a = (c[3].clamp(0.0, 1.0) * 255.0).round() as u32;
    if a == 0 {
        return 0;
    }
    let inv = 1.0 / c[3].max(1e-9);
    pack(a, [c[0] * inv, c[1] * inv, c[2] * inv])
}

// ---------------------------------------------------------------------
// 1. Wavelets: Haar / Daubechies-4 DWT, denoising, compression
// ---------------------------------------------------------------------

/// Orthonormal wavelet family for the DWT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaveletKind {
    /// Haar: 2-tap, piecewise-constant, exact on steps.
    Haar,
    /// Daubechies D4: 4-tap, two vanishing moments, smoother
    /// reconstruction of gradients.
    Daubechies4,
}

impl WaveletKind {
    /// Low-pass (scaling) filter taps, orthonormal scaling.
    pub fn lowpass(self) -> &'static [f64] {
        match self {
            WaveletKind::Haar => &[0.7071067811865476, 0.7071067811865476],
            // (1±√3)/(4√2), (3±√3)/(4√2) — standard D4 taps.
            WaveletKind::Daubechies4 => &[
                0.4829629131445341,
                0.8365163037378079,
                0.2241438680420134,
                -0.1294095225512604,
            ],
        }
    }
    /// High-pass (wavelet) taps: quadrature mirror of low-pass.
    pub fn highpass(self) -> Vec<f64> {
        let h = self.lowpass();
        let n = h.len();
        (0..n)
            .map(|i| {
                let sign = if i % 2 == 0 { 1.0 } else { -1.0 };
                sign * h[n - 1 - i]
            })
            .collect()
    }
    /// Short stable name for reports / agent verbs.
    pub fn name(self) -> &'static str {
        match self {
            WaveletKind::Haar => "haar",
            WaveletKind::Daubechies4 => "daubechies4",
        }
    }
}

/// One level of a 1-D DWT step on an even-length signal with
/// periodic extension. Returns `(approx, detail)`, each half
/// the input length. `None` for odd/empty/non-finite input.
pub fn dwt_1d(signal: &[f64], kind: WaveletKind) -> Option<(Vec<f64>, Vec<f64>)> {
    let n = signal.len();
    if n == 0 || n % 2 != 0 || n > MAX_LEAP14_PIXELS {
        return None;
    }
    if signal.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let h = kind.lowpass();
    let g = kind.highpass();
    let half = n / 2;
    let mut approx = vec![0.0f64; half];
    let mut detail = vec![0.0f64; half];
    for i in 0..half {
        let (mut a, mut d) = (0.0f64, 0.0f64);
        for (k, (&hk, &gk)) in h.iter().zip(g.iter()).enumerate() {
            let v = signal[(2 * i + k) % n];
            a += hk * v;
            d += gk * v;
        }
        approx[i] = a;
        detail[i] = d;
    }
    Some((approx, detail))
}

/// Exact inverse of [`dwt_1d`] (transpose of the orthonormal
/// periodic filter bank).
pub fn idwt_1d(approx: &[f64], detail: &[f64], kind: WaveletKind) -> Option<Vec<f64>> {
    let half = approx.len();
    if half == 0 || detail.len() != half || half > MAX_LEAP14_PIXELS / 2 {
        return None;
    }
    if approx.iter().chain(detail.iter()).any(|v| !v.is_finite()) {
        return None;
    }
    let h = kind.lowpass();
    let g = kind.highpass();
    let n = half * 2;
    let mut out = vec![0.0f64; n];
    for i in 0..half {
        for (k, (&hk, &gk)) in h.iter().zip(g.iter()).enumerate() {
            out[(2 * i + k) % n] += hk * approx[i] + gk * detail[i];
        }
    }
    Some(out)
}

/// A multi-level 2-D DWT in the usual packed layout: the
/// top-left quadrant recurses, detail subbands (LH/HL/HH per
/// level) fill the rest. Odd dimensions are padded by edge
/// replication to a multiple of `2^levels`; the original size
/// is remembered so [`idwt_2d`] crops back exactly.
#[derive(Clone, Debug, PartialEq)]
pub struct WaveletDecomposition {
    pub kind: WaveletKind,
    pub levels: usize,
    /// Original (unpadded) dimensions.
    pub width: u32,
    pub height: u32,
    /// Padded dimensions actually transformed.
    pub padded_width: u32,
    pub padded_height: u32,
    /// Packed coefficients, row-major over the padded size.
    pub coeffs: Vec<f64>,
}

impl WaveletDecomposition {
    /// Validate the public fields against each other, as
    /// [`idwt_2d`] does: level count within
    /// [`MAX_WAVELET_LEVELS`], padded dimensions non-zero and
    /// divisible by `2^levels`, and `coeffs.len()` exactly
    /// the padded area. Returns `(padded_width,
    /// padded_height)`. A hand-built decomposition that fails
    /// this has no meaningful subband geometry, so the
    /// accessors below refuse it (empty / zero / `None`)
    /// instead of trusting `levels` or the padded dimensions
    /// for capacities and loop bounds.
    fn validated_geometry(&self) -> Option<(usize, usize)> {
        if self.levels > MAX_WAVELET_LEVELS {
            return None;
        }
        let pw = self.padded_width as usize;
        let ph = self.padded_height as usize;
        if pw == 0 || ph == 0 {
            return None;
        }
        let mult = 1usize << self.levels;
        if pw % mult != 0 || ph % mult != 0 || self.coeffs.len() != pw.checked_mul(ph)? {
            return None;
        }
        Some((pw, ph))
    }
    /// `(width, height)` of the coarsest approximation band.
    pub fn approx_size(&self) -> (usize, usize) {
        let s = 1usize << self.levels.min(31);
        (
            (self.padded_width as usize / s).max(1),
            (self.padded_height as usize / s).max(1),
        )
    }
    /// Total coefficient energy (Parseval: equals the padded
    /// signal energy for these orthonormal families).
    pub fn energy(&self) -> f64 {
        self.coeffs.iter().map(|c| c * c).sum()
    }
    /// Energy in the coarsest approximation band. Zero for a
    /// hand-built decomposition with inconsistent geometry
    /// (see `validated_geometry`).
    pub fn approx_energy(&self) -> f64 {
        let Some((pw, _)) = self.validated_geometry() else {
            return 0.0;
        };
        let (aw, ah) = self.approx_size();
        let mut e = 0.0;
        for y in 0..ah {
            for x in 0..aw {
                if let Some(c) = self.coeffs.get(y * pw + x) {
                    e += c * c;
                }
            }
        }
        e
    }
    /// Per-level detail energy, finest level first. Empty
    /// for a hand-built decomposition with inconsistent
    /// geometry (see `validated_geometry`).
    pub fn detail_energies(&self) -> Vec<f64> {
        let Some((pw, ph)) = self.validated_geometry() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(self.levels);
        // Level l (1 = finest) details live in the border of
        // the (pw/2^(l-1)) x (ph/2^(l-1)) block outside its
        // top-left quadrant.
        for l in 1..=self.levels {
            let bw = pw >> (l - 1);
            let bh = ph >> (l - 1);
            let (qw, qh) = (bw / 2, bh / 2);
            let mut e = 0.0;
            for y in 0..bh {
                for x in 0..bw {
                    if x < qw && y < qh {
                        continue;
                    }
                    if let Some(c) = self.coeffs.get(y * pw + x) {
                        e += c * c;
                    }
                }
            }
            out.push(e);
        }
        out
    }
    /// Largest absolute detail coefficient (0 if none).
    pub fn max_detail(&self) -> f64 {
        let (aw, ah) = self.approx_size();
        let pw = self.padded_width as usize;
        let mut m = 0.0f64;
        for (i, c) in self.coeffs.iter().enumerate() {
            let (x, y) = (i % pw.max(1), i / pw.max(1));
            if x < aw && y < ah {
                continue;
            }
            m = m.max(c.abs());
        }
        m
    }
}

/// Largest useful level count for a `w` x `h` field: the
/// approximation band must stay at least 1x1 and, for D4, at
/// least the filter length at the last step is preferred but
/// periodic extension keeps smaller sizes exact.
pub fn max_wavelet_levels(width: u32, height: u32) -> usize {
    let m = width.min(height);
    if m < 2 {
        return 0;
    }
    let mut levels = 0;
    let mut s = m;
    while s >= 2 && levels < MAX_WAVELET_LEVELS {
        s /= 2;
        levels += 1;
    }
    levels
}

fn pad_to(v: usize, multiple: usize) -> usize {
    if multiple <= 1 {
        v
    } else {
        v.div_ceil(multiple) * multiple
    }
}

/// Multi-level 2-D DWT of a scalar field (`width*height`
/// values, row-major). `levels` is clamped to what the size
/// supports; zero levels returns the field itself packed.
pub fn dwt_2d(
    field: &[f64],
    width: u32,
    height: u32,
    kind: WaveletKind,
    levels: usize,
) -> Option<WaveletDecomposition> {
    let (w, h) = (width as usize, height as usize);
    if w == 0 || h == 0 || field.len() != w.checked_mul(h)? {
        return None;
    }
    if field.len() > MAX_LEAP14_PIXELS || field.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let levels = levels.min(max_wavelet_levels(width, height));
    let mult = 1usize << levels;
    let pw = pad_to(w, mult);
    let ph = pad_to(h, mult);
    if pw.checked_mul(ph)? > MAX_LEAP14_PIXELS * 4 {
        return None;
    }
    // Edge-replication padding.
    let mut coeffs = vec![0.0f64; pw * ph];
    for y in 0..ph {
        let sy = y.min(h - 1);
        for x in 0..pw {
            let sx = x.min(w - 1);
            coeffs[y * pw + x] = field[sy * w + sx];
        }
    }
    let mut bw = pw;
    let mut bh = ph;
    for _ in 0..levels {
        // Rows of the active block.
        for y in 0..bh {
            let row: Vec<f64> = coeffs[y * pw..y * pw + bw].to_vec();
            let (a, d) = dwt_1d(&row, kind)?;
            coeffs[y * pw..y * pw + bw / 2].copy_from_slice(&a);
            coeffs[y * pw + bw / 2..y * pw + bw].copy_from_slice(&d);
        }
        // Columns of the active block.
        for x in 0..bw {
            let col: Vec<f64> = (0..bh).map(|y| coeffs[y * pw + x]).collect();
            let (a, d) = dwt_1d(&col, kind)?;
            for (i, v) in a.iter().enumerate() {
                coeffs[i * pw + x] = *v;
            }
            for (i, v) in d.iter().enumerate() {
                coeffs[(bh / 2 + i) * pw + x] = *v;
            }
        }
        bw /= 2;
        bh /= 2;
    }
    Some(WaveletDecomposition {
        kind,
        levels,
        width,
        height,
        padded_width: pw as u32,
        padded_height: ph as u32,
        coeffs,
    })
}

/// Exact inverse of [`dwt_2d`]: returns the original-size
/// field. A hand-built decomposition with inconsistent
/// geometry is refused.
pub fn idwt_2d(decomp: &WaveletDecomposition) -> Option<Vec<f64>> {
    let (pw, ph) = (decomp.padded_width as usize, decomp.padded_height as usize);
    let (w, h) = (decomp.width as usize, decomp.height as usize);
    if pw == 0 || ph == 0 || w == 0 || h == 0 || w > pw || h > ph {
        return None;
    }
    if decomp.levels > MAX_WAVELET_LEVELS {
        return None;
    }
    let mult = 1usize << decomp.levels;
    if pw % mult != 0 || ph % mult != 0 || decomp.coeffs.len() != pw.checked_mul(ph)? {
        return None;
    }
    if decomp.coeffs.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut coeffs = decomp.coeffs.clone();
    // Undo levels coarsest-first: block sizes double each step.
    for l in (1..=decomp.levels).rev() {
        let bw = pw >> (l - 1);
        let bh = ph >> (l - 1);
        // Columns first (forward did rows, then columns).
        for x in 0..bw {
            let a: Vec<f64> = (0..bh / 2).map(|y| coeffs[y * pw + x]).collect();
            let d: Vec<f64> = (0..bh / 2).map(|y| coeffs[(bh / 2 + y) * pw + x]).collect();
            let col = idwt_1d(&a, &d, decomp.kind)?;
            for (y, v) in col.iter().enumerate() {
                coeffs[y * pw + x] = *v;
            }
        }
        for y in 0..bh {
            let a = coeffs[y * pw..y * pw + bw / 2].to_vec();
            let d = coeffs[y * pw + bw / 2..y * pw + bw].to_vec();
            let row = idwt_1d(&a, &d, decomp.kind)?;
            coeffs[y * pw..y * pw + bw].copy_from_slice(&row);
        }
    }
    let mut out = Vec::with_capacity(w * h);
    for y in 0..h {
        out.extend_from_slice(&coeffs[y * pw..y * pw + w]);
    }
    Some(out)
}

/// Shrinkage rule for wavelet denoising.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shrinkage {
    /// Soft thresholding (Donoho–Johnstone): continuous,
    /// shrinks survivors toward zero.
    Soft,
    /// Hard thresholding: keeps survivors untouched.
    Hard,
}

/// Apply a threshold to one coefficient.
pub fn shrink(coeff: f64, threshold: f64, rule: Shrinkage) -> f64 {
    if !coeff.is_finite() || !threshold.is_finite() || threshold < 0.0 {
        return 0.0;
    }
    match rule {
        Shrinkage::Hard => {
            if coeff.abs() <= threshold {
                0.0
            } else {
                coeff
            }
        }
        Shrinkage::Soft => {
            let a = coeff.abs() - threshold;
            if a <= 0.0 {
                0.0
            } else {
                a.copysign(coeff)
            }
        }
    }
}

/// Median of a slice (copy-sorted; `None` when empty or any
/// value is non-finite).
pub fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() || values.len() > MAX_LEAP14_PIXELS * 4 {
        return None;
    }
    if values.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut v = values.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let mid = v.len() / 2;
    Some(if v.len() % 2 == 1 {
        v[mid]
    } else {
        0.5 * (v[mid - 1] + v[mid])
    })
}

/// MAD noise-sigma estimate from the finest HH subband:
/// `median(|HH|) / 0.6745` (Donoho–Johnstone). `None` when
/// the decomposition has no detail level, or when a
/// hand-built decomposition's geometry is inconsistent
/// with its coefficient count.
pub fn wavelet_noise_sigma(decomp: &WaveletDecomposition) -> Option<f64> {
    if decomp.levels == 0 {
        return None;
    }
    // Validated first: the capacity and loop bounds below
    // are derived from the padded dimensions, which must
    // agree with `coeffs.len()` before they are trusted.
    let (pw, ph) = decomp.validated_geometry()?;
    let mut hh = Vec::with_capacity((pw / 2) * (ph / 2));
    for y in ph / 2..ph {
        for x in pw / 2..pw {
            hh.push(decomp.coeffs.get(y * pw + x)?.abs());
        }
    }
    Some(median(&hh)? / 0.6745)
}

/// VisuShrink universal threshold `sigma * sqrt(2 ln N)`.
pub fn universal_threshold(sigma: f64, n: usize) -> f64 {
    if !sigma.is_finite() || sigma < 0.0 || n < 2 {
        return 0.0;
    }
    sigma * (2.0 * (n as f64).ln()).sqrt()
}

/// Summary of a wavelet analysis of a canvas's luma.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WaveletReport {
    pub kind: WaveletKind,
    pub levels: usize,
    /// Fraction of energy in the coarsest approximation.
    pub approx_energy_fraction: f64,
    /// MAD noise sigma estimate (luma units, `0..=1` scale).
    pub noise_sigma: f64,
    /// Universal threshold derived from the sigma estimate.
    pub threshold: f64,
    /// Detail coefficients above the threshold.
    pub significant_details: usize,
    /// Total detail coefficients.
    pub detail_count: usize,
}

/// Wavelet-analyse a canvas's luma field.
pub fn wavelet_report(canvas: &Canvas, kind: WaveletKind, levels: usize) -> Option<WaveletReport> {
    let (_, _, n) = checked(canvas, MAX_LEAP14_PIXELS)?;
    let field: Vec<f64> = canvas.pixels.iter().map(|&p| luma(p) as f64).collect();
    let decomp = dwt_2d(&field, canvas.width, canvas.height, kind, levels)?;
    let total = decomp.energy();
    let sigma = wavelet_noise_sigma(&decomp).unwrap_or(0.0);
    let threshold = universal_threshold(sigma, n);
    let (aw, ah) = decomp.approx_size();
    let pw = decomp.padded_width as usize;
    let (mut significant, mut detail_count) = (0usize, 0usize);
    for (i, c) in decomp.coeffs.iter().enumerate() {
        let (x, y) = (i % pw, i / pw);
        if x < aw && y < ah {
            continue;
        }
        detail_count += 1;
        if c.abs() > threshold {
            significant += 1;
        }
    }
    Some(WaveletReport {
        kind,
        levels: decomp.levels,
        approx_energy_fraction: if total > 0.0 {
            decomp.approx_energy() / total
        } else {
            1.0
        },
        noise_sigma: sigma,
        threshold,
        significant_details: significant,
        detail_count,
    })
}

/// Denoise a canvas per RGB channel by wavelet shrinkage.
/// `threshold_scale` multiplies the per-channel universal
/// threshold (1.0 = VisuShrink); alpha is preserved.
pub fn wavelet_denoise(
    canvas: &Canvas,
    kind: WaveletKind,
    levels: usize,
    rule: Shrinkage,
    threshold_scale: f32,
) -> Option<Canvas> {
    let (_, _, n) = checked(canvas, MAX_LEAP14_PIXELS)?;
    if !(0.0..=16.0).contains(&threshold_scale) {
        return None;
    }
    let scale = threshold_scale as f64;
    let mut channels: [Vec<f64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for ch in 0..3 {
        let field: Vec<f64> = canvas.pixels.iter().map(|&p| rgb(p)[ch] as f64).collect();
        let mut decomp = dwt_2d(&field, canvas.width, canvas.height, kind, levels)?;
        let sigma = wavelet_noise_sigma(&decomp).unwrap_or(0.0);
        let t = universal_threshold(sigma, n) * scale;
        let (aw, ah) = decomp.approx_size();
        let pw = decomp.padded_width as usize;
        for (i, c) in decomp.coeffs.iter_mut().enumerate() {
            let (x, y) = (i % pw, i / pw);
            if x < aw && y < ah {
                continue;
            }
            *c = shrink(*c, t, rule);
        }
        channels[ch] = idwt_2d(&decomp)?;
    }
    let pixels = canvas
        .pixels
        .iter()
        .enumerate()
        .map(|(i, &p)| {
            pack(
                alpha(p),
                [
                    channels[0][i] as f32,
                    channels[1][i] as f32,
                    channels[2][i] as f32,
                ],
            )
        })
        .collect();
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

/// Compression plan: keep the largest `keep_fraction` of
/// coefficients (approximation always kept), zero the rest.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WaveletCompressPlan {
    pub kept_coefficients: usize,
    pub total_coefficients: usize,
    /// Fraction of total energy retained by the kept set.
    pub energy_retained: f64,
    /// Rough coded size: kept coefficients at an assumed
    /// 12 bits each plus a position bitmap, in bytes.
    pub estimated_bytes: usize,
    /// PSNR (dB) of the reconstruction vs the original luma;
    /// `f64::INFINITY` when lossless at this keep fraction.
    pub psnr_db: f64,
}

/// Plan (and measure) wavelet compression of a canvas's luma.
pub fn wavelet_compress_plan(
    canvas: &Canvas,
    kind: WaveletKind,
    levels: usize,
    keep_fraction: f32,
) -> Option<WaveletCompressPlan> {
    checked(canvas, MAX_LEAP14_PIXELS)?;
    if !(keep_fraction > 0.0 && keep_fraction <= 1.0) {
        return None;
    }
    let keep_fraction = keep_fraction as f64;
    let field: Vec<f64> = canvas.pixels.iter().map(|&p| luma(p) as f64).collect();
    let mut decomp = dwt_2d(&field, canvas.width, canvas.height, kind, levels)?;
    let total = decomp.coeffs.len();
    // Approximation coefficients are always kept, so the
    // kept set is at least the approx block even when the
    // fraction asks for fewer (the plan reports the true
    // kept count).
    let (aw0, ah0) = decomp.approx_size();
    let keep = ((total as f64 * keep_fraction).ceil() as usize)
        .max(aw0 * ah0)
        .min(total);
    // Rank by magnitude; approximation coefficients are forced
    // into the kept set by ranking them first.
    let (aw, ah) = decomp.approx_size();
    let pw = decomp.padded_width as usize;
    let mut order: Vec<usize> = (0..total).collect();
    order.sort_by(|&a, &b| {
        let approx = |i: usize| (i % pw) < aw && (i / pw) < ah;
        match (approx(a), approx(b)) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => decomp.coeffs[b]
                .abs()
                .partial_cmp(&decomp.coeffs[a].abs())
                .unwrap_or(Ordering::Equal),
        }
    });
    let mut kept = vec![false; total];
    for &i in order.iter().take(keep) {
        kept[i] = true;
    }
    let total_energy = decomp.energy();
    let mut kept_energy = 0.0;
    for (i, c) in decomp.coeffs.iter_mut().enumerate() {
        if kept[i] {
            kept_energy += *c * *c;
        } else {
            *c = 0.0;
        }
    }
    let recon = idwt_2d(&decomp)?;
    let mse = field
        .iter()
        .zip(recon.iter())
        .map(|(a, b)| (a - b) * (a - b))
        .sum::<f64>()
        / field.len().max(1) as f64;
    Some(WaveletCompressPlan {
        kept_coefficients: keep,
        total_coefficients: total,
        energy_retained: if total_energy > 0.0 {
            kept_energy / total_energy
        } else {
            1.0
        },
        estimated_bytes: (keep * 12).div_ceil(8) + total.div_ceil(8),
        psnr_db: if mse <= 0.0 {
            f64::INFINITY
        } else {
            -10.0 * mse.log10()
        },
    })
}

// ---------------------------------------------------------------------
// 2. Block DCT (JPEG-style 8x8) codec planning
// ---------------------------------------------------------------------

/// JPEG Annex-K luminance quantisation table (quality 50).
pub const JPEG_LUMA_QUANT: [u16; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, //
    12, 12, 14, 19, 26, 58, 60, 55, //
    14, 13, 16, 24, 40, 57, 69, 56, //
    14, 17, 22, 29, 51, 87, 80, 62, //
    18, 22, 37, 56, 68, 109, 103, 77, //
    24, 35, 55, 64, 81, 104, 113, 92, //
    49, 64, 78, 87, 103, 121, 120, 101, //
    72, 92, 95, 98, 112, 100, 103, 99,
];

/// JPEG Annex-K chrominance quantisation table (quality 50).
pub const JPEG_CHROMA_QUANT: [u16; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, //
    18, 21, 26, 66, 99, 99, 99, 99, //
    24, 26, 56, 99, 99, 99, 99, 99, //
    47, 66, 99, 99, 99, 99, 99, 99, //
    99, 99, 99, 99, 99, 99, 99, 99, //
    99, 99, 99, 99, 99, 99, 99, 99, //
    99, 99, 99, 99, 99, 99, 99, 99, //
    99, 99, 99, 99, 99, 99, 99, 99,
];

/// Standard JPEG zig-zag scan: `ZIGZAG[i]` is the row-major
/// index of the i-th coefficient in scan order.
pub const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, //
    17, 24, 32, 25, 18, 11, 4, 5, //
    12, 19, 26, 33, 40, 48, 41, 34, //
    27, 20, 13, 6, 7, 14, 21, 28, //
    35, 42, 49, 56, 57, 50, 43, 36, //
    29, 22, 15, 23, 30, 37, 44, 51, //
    58, 59, 52, 45, 38, 31, 39, 46, //
    53, 60, 61, 54, 47, 55, 62, 63,
];

/// Scale a base quantisation table by JPEG quality
/// (`1..=100`; the usual libjpeg scaling law). An
/// out-of-range quality or a base entry outside `1..=255`
/// yields the all-zero refusal table (no producer table
/// contains 0), never a clamped quality (proof20).
pub fn scaled_quant_table(base: &[u16; 64], quality: u32) -> [u16; 64] {
    if !(1..=100).contains(&quality) || base.iter().any(|&b| !(1..=255).contains(&b)) {
        return [0u16; 64];
    }
    let q = quality;
    let scale = if q < 50 { 5000 / q } else { 200 - q * 2 };
    let mut out = [1u16; 64];
    for (o, &b) in out.iter_mut().zip(base.iter()) {
        let v = (b as u32 * scale + 50) / 100;
        *o = v.clamp(1, 255) as u16;
    }
    out
}

/// Orthonormal DCT-II basis factor `C(k)` for length 8.
fn dct_c(k: usize) -> f64 {
    if k == 0 {
        (1.0f64 / 8.0).sqrt()
    } else {
        (2.0f64 / 8.0).sqrt()
    }
}

/// 1-D orthonormal DCT-II of length 8.
pub fn dct_1d_8(input: &[f64; 8]) -> [f64; 8] {
    let mut out = [0.0f64; 8];
    for (k, o) in out.iter_mut().enumerate() {
        let mut sum = 0.0;
        for (n, &v) in input.iter().enumerate() {
            let angle = std::f64::consts::PI * (2 * n + 1) as f64 * k as f64 / 16.0;
            sum += v * angle.cos();
        }
        *o = dct_c(k) * sum;
    }
    out
}

/// 1-D orthonormal DCT-III (exact inverse of [`dct_1d_8`]).
pub fn idct_1d_8(input: &[f64; 8]) -> [f64; 8] {
    let mut out = [0.0f64; 8];
    for (n, o) in out.iter_mut().enumerate() {
        let mut sum = 0.0;
        for (k, &v) in input.iter().enumerate() {
            let angle = std::f64::consts::PI * (2 * n + 1) as f64 * k as f64 / 16.0;
            sum += dct_c(k) * v * angle.cos();
        }
        *o = sum;
    }
    out
}

/// 2-D orthonormal DCT-II of an 8x8 block (row-major),
/// separable rows-then-columns. Non-finite entries are
/// treated as zero so a hostile block cannot poison a plan.
pub fn dct_2d_8x8(block: &[f64; 64]) -> [f64; 64] {
    let clean = |v: f64| if v.is_finite() { v } else { 0.0 };
    let mut tmp = [0.0f64; 64];
    for y in 0..8 {
        let mut row = [0.0f64; 8];
        for x in 0..8 {
            row[x] = clean(block[y * 8 + x]);
        }
        let t = dct_1d_8(&row);
        tmp[y * 8..y * 8 + 8].copy_from_slice(&t);
    }
    let mut out = [0.0f64; 64];
    for x in 0..8 {
        let mut col = [0.0f64; 8];
        for y in 0..8 {
            col[y] = tmp[y * 8 + x];
        }
        let t = dct_1d_8(&col);
        for y in 0..8 {
            out[y * 8 + x] = t[y];
        }
    }
    out
}

/// 2-D DCT-III, exact inverse of [`dct_2d_8x8`].
pub fn idct_2d_8x8(block: &[f64; 64]) -> [f64; 64] {
    let clean = |v: f64| if v.is_finite() { v } else { 0.0 };
    let mut tmp = [0.0f64; 64];
    for x in 0..8 {
        let mut col = [0.0f64; 8];
        for y in 0..8 {
            col[y] = clean(block[y * 8 + x]);
        }
        let t = idct_1d_8(&col);
        for y in 0..8 {
            tmp[y * 8 + x] = t[y];
        }
    }
    let mut out = [0.0f64; 64];
    for y in 0..8 {
        let mut row = [0.0f64; 8];
        row.copy_from_slice(&tmp[y * 8..y * 8 + 8]);
        let t = idct_1d_8(&row);
        out[y * 8..y * 8 + 8].copy_from_slice(&t);
    }
    out
}

/// Quantise DCT coefficients (in 0..=255 sample units, DC
/// level-shifted by the caller) with a quantisation table,
/// rounding half away from zero as JPEG encoders do.
pub fn quantize_block(coeffs: &[f64; 64], table: &[u16; 64]) -> [i32; 64] {
    let mut out = [0i32; 64];
    for i in 0..64 {
        let step = (table[i]).max(1) as f64;
        let v = if coeffs[i].is_finite() {
            coeffs[i] / step
        } else {
            0.0
        };
        out[i] = v.round().clamp(-2048.0, 2048.0) as i32;
    }
    out
}

/// Dequantise: multiply back by the table steps.
pub fn dequantize_block(quantized: &[i32; 64], table: &[u16; 64]) -> [f64; 64] {
    let mut out = [0.0f64; 64];
    for i in 0..64 {
        out[i] = quantized[i] as f64 * (table[i]).max(1) as f64;
    }
    out
}

/// Coefficients of a quantised block in zig-zag scan order.
pub fn zigzag_scan(quantized: &[i32; 64]) -> [i32; 64] {
    let mut out = [0i32; 64];
    for (i, &idx) in ZIGZAG.iter().enumerate() {
        out[i] = quantized[idx];
    }
    out
}

/// Position (0-based scan index) of the last non-zero
/// coefficient in zig-zag order; `None` for an all-zero block.
pub fn last_nonzero_scan(quantized: &[i32; 64]) -> Option<usize> {
    let scan = zigzag_scan(quantized);
    scan.iter().rposition(|&v| v != 0)
}

/// First-order entropy estimate (bits) for a multiset of
/// quantised coefficient values, plus one end-of-block symbol
/// per block. A planning estimate, not a Huffman table.
pub fn entropy_estimate_bits(values: &[i32], blocks: usize) -> f64 {
    if values.is_empty() {
        return blocks as f64; // EOB only
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let n = sorted.len() as f64;
    let mut bits = 0.0;
    let mut run = 1usize;
    for i in 1..=sorted.len() {
        if i == sorted.len() || sorted[i] != sorted[i - 1] {
            let p = run as f64 / n;
            bits -= run as f64 * p.log2();
            run = 1;
        } else {
            run += 1;
        }
    }
    bits + blocks as f64
}

/// Whole-canvas block-DCT codec report at a JPEG quality.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DctReport {
    pub quality: u32,
    /// 8x8 blocks processed (edge blocks are padded).
    pub blocks: usize,
    /// Non-zero quantised coefficients over all channels.
    pub nonzero_coefficients: usize,
    /// Total coefficients examined (blocks * 64 * 3).
    pub total_coefficients: usize,
    /// Estimated coded size in bytes (entropy estimate).
    pub estimated_bytes: usize,
    /// Estimated bits per pixel.
    pub bits_per_pixel: f64,
    /// PSNR (dB) of the reconstruction; infinite if exact.
    pub psnr_db: f64,
}

/// Run the block-DCT round trip on a canvas: YCbCr-ish split
/// (luma with the luma table, two chroma differences with the
/// chroma table), 8x8 blocks edge-padded, level shift 128.
/// Returns the reconstructed canvas and the report.
pub fn dct_round_trip(canvas: &Canvas, quality: u32) -> Option<(Canvas, DctReport)> {
    let (w, h, n) = checked(canvas, MAX_LEAP14_PIXELS)?;
    if !(1..=100).contains(&quality) {
        return None;
    }
    let luma_table = scaled_quant_table(&JPEG_LUMA_QUANT, quality);
    let chroma_table = scaled_quant_table(&JPEG_CHROMA_QUANT, quality);
    // Split into Y, Cb, Cr in 0..=255 units.
    let mut planes: [Vec<f64>; 3] = [vec![0.0; n], vec![0.0; n], vec![0.0; n]];
    for (i, &p) in canvas.pixels.iter().enumerate() {
        let [r, g, b] = rgb(p);
        let (r, g, b) = (r as f64 * 255.0, g as f64 * 255.0, b as f64 * 255.0);
        planes[0][i] = 0.299 * r + 0.587 * g + 0.114 * b;
        planes[1][i] = 128.0 + 0.564 * (b - planes[0][i]);
        planes[2][i] = 128.0 + 0.713 * (r - planes[0][i]);
    }
    let bw = w.div_ceil(8);
    let bh = h.div_ceil(8);
    let blocks = bw.checked_mul(bh)?;
    let mut nonzero = 0usize;
    let mut all_values: Vec<i32> = Vec::new();
    let mut recon_planes: [Vec<f64>; 3] = [vec![0.0; n], vec![0.0; n], vec![0.0; n]];
    for ch in 0..3 {
        let table = if ch == 0 { &luma_table } else { &chroma_table };
        for by in 0..bh {
            for bx in 0..bw {
                let mut block = [0.0f64; 64];
                for y in 0..8 {
                    let sy = (by * 8 + y).min(h - 1);
                    for x in 0..8 {
                        let sx = (bx * 8 + x).min(w - 1);
                        block[y * 8 + x] = planes[ch][sy * w + sx] - 128.0;
                    }
                }
                let coeffs = dct_2d_8x8(&block);
                let q = quantize_block(&coeffs, table);
                nonzero += q.iter().filter(|&&v| v != 0).count();
                // Rate estimate counts scan values up to the
                // last non-zero (trailing zeros are one EOB).
                if let Some(last) = last_nonzero_scan(&q) {
                    let scan = zigzag_scan(&q);
                    all_values.extend_from_slice(&scan[..=last]);
                }
                let back = idct_2d_8x8(&dequantize_block(&q, table));
                for y in 0..8 {
                    let sy = by * 8 + y;
                    if sy >= h {
                        break;
                    }
                    for x in 0..8 {
                        let sx = bx * 8 + x;
                        if sx >= w {
                            break;
                        }
                        recon_planes[ch][sy * w + sx] = back[y * 8 + x] + 128.0;
                    }
                }
            }
        }
    }
    let mut pixels = Vec::with_capacity(n);
    let mut mse = 0.0f64;
    for i in 0..n {
        let y = recon_planes[0][i];
        let cb = recon_planes[1][i] - 128.0;
        let cr = recon_planes[2][i] - 128.0;
        let r = y + 1.402 * cr;
        let g = y - 0.344 * cb - 0.714 * cr;
        let b = y + 1.772 * cb;
        let orig = rgb(canvas.pixels[i]);
        let rec = [r / 255.0, g / 255.0, b / 255.0];
        for ch in 0..3 {
            let d = orig[ch] as f64 - rec[ch].clamp(0.0, 1.0);
            mse += d * d;
        }
        pixels.push(pack(
            alpha(canvas.pixels[i]),
            [rec[0] as f32, rec[1] as f32, rec[2] as f32],
        ));
    }
    mse /= (n * 3) as f64;
    let bits = entropy_estimate_bits(&all_values, blocks * 3);
    let report = DctReport {
        quality,
        blocks,
        nonzero_coefficients: nonzero,
        total_coefficients: blocks * 64 * 3,
        estimated_bytes: (bits / 8.0).ceil() as usize,
        bits_per_pixel: bits / n as f64,
        psnr_db: if mse <= 0.0 {
            f64::INFINITY
        } else {
            -10.0 * mse.log10()
        },
    };
    Some((
        Canvas::from_pixels(canvas.width, canvas.height, pixels)?,
        report,
    ))
}

/// Report-only view of [`dct_round_trip`].
pub fn dct_report(canvas: &Canvas, quality: u32) -> Option<DctReport> {
    dct_round_trip(canvas, quality).map(|(_, r)| r)
}

// ---------------------------------------------------------------------
// 3. GrabCut: GMM colour models + exact graph-cut labelling
// ---------------------------------------------------------------------

/// Trimap label for GrabCut: hard background, hard
/// foreground, or unknown (to be decided by the cut).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrimapLabel {
    SureBackground,
    SureForeground,
    Unknown,
}

/// Build a trimap from a foreground rectangle: outside is
/// sure background, inside is unknown (the classic GrabCut
/// rectangle initialisation). The rectangle is clipped.
pub fn trimap_from_rect(
    width: u32,
    height: u32,
    rect: (i32, i32, u32, u32),
) -> Option<Vec<TrimapLabel>> {
    let n = (width as u64).checked_mul(height as u64)?;
    if n == 0 || n > MAX_GRABCUT_PIXELS as u64 {
        return None;
    }
    let (rx, ry, rw, rh) = rect;
    // End coordinates in i64: casting a `rw`/`rh` above
    // i32::MAX to i32 would wrap negative and silently
    // empty the rectangle.
    let (x_end, y_end) = (rx as i64 + rw as i64, ry as i64 + rh as i64);
    let mut out = vec![TrimapLabel::SureBackground; n as usize];
    for y in 0..height as i32 {
        for x in 0..width as i32 {
            if x >= rx && y >= ry && (x as i64) < x_end && (y as i64) < y_end {
                out[y as usize * width as usize + x as usize] = TrimapLabel::Unknown;
            }
        }
    }
    Some(out)
}

/// One diagonal-covariance Gaussian component in RGB space.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GaussianComponent {
    pub weight: f64,
    pub mean: [f64; 3],
    /// Per-channel variance (floored during fitting).
    pub variance: [f64; 3],
}

impl GaussianComponent {
    /// Producer invariants: weight in `(0, 1]`, means in
    /// the colour domain `fit_gmm` accepts, variances at
    /// or above the density floor and within the domain
    /// variance bound.
    fn valid(&self) -> bool {
        self.weight.is_finite()
            && self.weight > 0.0
            && self.weight <= 1.0
            && self.mean.iter().all(|v| v.is_finite() && v.abs() <= 1.0e6)
            && self
                .variance
                .iter()
                .all(|v| v.is_finite() && *v >= 1.0e-6 && *v <= 1.0e12)
    }

    /// Log density of a colour under this component.
    /// `NEG_INFINITY` for a forged component or a
    /// non-finite colour (proof round 15: negative
    /// variance was silently floored into a fabricated
    /// sharp density).
    pub fn log_density(&self, colour: [f64; 3]) -> f64 {
        if !self.valid() || colour.iter().any(|v| !v.is_finite()) {
            return f64::NEG_INFINITY;
        }
        let mut acc = 0.0;
        for ch in 0..3 {
            let var = self.variance[ch];
            let d = colour[ch] - self.mean[ch];
            acc += -0.5 * (d * d / var + var.ln() + std::f64::consts::TAU.ln());
        }
        acc
    }
}

/// A Gaussian-mixture colour model (diagonal covariances).
#[derive(Clone, Debug, PartialEq)]
pub struct GaussianMixture {
    pub components: Vec<GaussianComponent>,
}

impl GaussianMixture {
    /// Producer invariants: 1..=MAX_GMM_COMPONENTS valid
    /// components whose weights sum to 1.
    fn valid(&self) -> bool {
        !self.components.is_empty()
            && self.components.len() <= MAX_GMM_COMPONENTS
            && self.components.iter().all(|c| c.valid())
            && (self.components.iter().map(|c| c.weight).sum::<f64>() - 1.0).abs() <= 1.0e-6
    }

    /// Log probability of a colour under the mixture
    /// (log-sum-exp over components). `NEG_INFINITY`
    /// for a forged mixture / non-finite colour.
    pub fn log_probability(&self, colour: [f64; 3]) -> f64 {
        if !self.valid() || colour.iter().any(|v| !v.is_finite()) {
            return f64::NEG_INFINITY;
        }
        let mut terms: Vec<f64> = self
            .components
            .iter()
            .map(|c| c.weight.ln() + c.log_density(colour))
            .collect();
        let max = terms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        if !max.is_finite() {
            return max;
        }
        for t in terms.iter_mut() {
            *t = (*t - max).exp();
        }
        max + terms.iter().sum::<f64>().ln()
    }

    /// Most likely component index for a colour, or
    /// `None` for an empty mixture / non-finite colour
    /// (returning 0 was indistinguishable from a real
    /// assignment to component 0).
    pub fn assign(&self, colour: [f64; 3]) -> Option<usize> {
        if !self.valid() || colour.iter().any(|v| !v.is_finite()) {
            return None;
        }
        let mut best = 0usize;
        let mut best_ll = f64::NEG_INFINITY;
        for (i, c) in self.components.iter().enumerate() {
            let ll = c.weight.ln() + c.log_density(colour);
            if ll > best_ll {
                best_ll = ll;
                best = i;
            }
        }
        if best_ll.is_finite() {
            Some(best)
        } else {
            None
        }
    }
}

/// Fit a GMM to colours by deterministic k-means seeding
/// (farthest-point) followed by EM with diagonal covariances
/// and a variance floor. `components` must be in
/// `1..=MAX_GMM_COMPONENTS` and no more than the sample
/// count, `em_iterations` at most 200, and the
/// colours x components x iterations product is charged
/// (proof round 15: all three were silently clamped /
/// uncharged).
pub fn fit_gmm(
    colours: &[[f64; 3]],
    components: usize,
    em_iterations: u32,
) -> Option<GaussianMixture> {
    if colours.is_empty() || colours.len() > MAX_GRABCUT_PIXELS {
        return None;
    }
    // Colour-domain magnitudes only: 1e308 samples
    // overflowed the moment arithmetic into a fabricated
    // mixture (proof round 13).
    if colours
        .iter()
        .flatten()
        .any(|v| !v.is_finite() || v.abs() > 1.0e6)
    {
        return None;
    }
    if components == 0
        || components > MAX_GMM_COMPONENTS
        || components > colours.len()
        || em_iterations > 200
        || colours
            .len()
            .checked_mul(components)
            .and_then(|v| v.checked_mul(em_iterations.max(1) as usize))
            .is_none_or(|work| work > 268_435_456)
    {
        return None;
    }
    let k = components;
    // Farthest-point seeding from the sample mean's nearest
    // sample: deterministic, spreads components over colour
    // space without an RNG.
    let mut mean = [0.0f64; 3];
    for c in colours {
        for ch in 0..3 {
            mean[ch] += c[ch];
        }
    }
    for m in mean.iter_mut() {
        *m /= colours.len() as f64;
    }
    let dist2 = |a: [f64; 3], b: [f64; 3]| -> f64 {
        (0..3).map(|ch| (a[ch] - b[ch]) * (a[ch] - b[ch])).sum()
    };
    let mut seeds: Vec<[f64; 3]> = Vec::with_capacity(k);
    let first = colours
        .iter()
        .min_by(|a, b| {
            dist2(**a, mean)
                .partial_cmp(&dist2(**b, mean))
                .unwrap_or(Ordering::Equal)
        })
        .copied()?;
    seeds.push(first);
    while seeds.len() < k {
        let next = colours
            .iter()
            .max_by(|a, b| {
                let da = seeds
                    .iter()
                    .map(|s| dist2(**a, *s))
                    .fold(f64::INFINITY, f64::min);
                let db = seeds
                    .iter()
                    .map(|s| dist2(**b, *s))
                    .fold(f64::INFINITY, f64::min);
                da.partial_cmp(&db).unwrap_or(Ordering::Equal)
            })
            .copied()?;
        seeds.push(next);
    }
    // Global variance as the initial component variance.
    let mut global_var = [0.0f64; 3];
    for c in colours {
        for ch in 0..3 {
            global_var[ch] += (c[ch] - mean[ch]) * (c[ch] - mean[ch]);
        }
    }
    for v in global_var.iter_mut() {
        *v = (*v / colours.len() as f64).max(1e-4);
    }
    let mut mixture = GaussianMixture {
        components: seeds
            .iter()
            .map(|&s| GaussianComponent {
                weight: 1.0 / k as f64,
                mean: s,
                variance: global_var,
            })
            .collect(),
    };
    let iterations = em_iterations;
    for _ in 0..iterations {
        // E-step responsibilities, M-step moments.
        let mut nk = vec![0.0f64; k];
        let mut sums = vec![[0.0f64; 3]; k];
        // Flat responsibilities: a Vec<Vec<_>> allocated
        // one inner vector per colour per iteration.
        let mut resp: Vec<f64> = Vec::with_capacity(colours.len() * k);
        for &c in colours {
            let logs: Vec<f64> = mixture
                .components
                .iter()
                .map(|comp| comp.weight.max(1e-12).ln() + comp.log_density(c))
                .collect();
            let max = logs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let mut r: Vec<f64> = logs.iter().map(|l| (l - max).exp()).collect();
            let total: f64 = r.iter().sum();
            if total > 0.0 && total.is_finite() {
                for v in r.iter_mut() {
                    *v /= total;
                }
            } else {
                r = vec![1.0 / k as f64; k];
            }
            for (i, &w) in r.iter().enumerate() {
                nk[i] += w;
                for ch in 0..3 {
                    sums[i][ch] += w * c[ch];
                }
            }
            resp.extend_from_slice(&r);
        }
        let mut vars = vec![[0.0f64; 3]; k];
        for (i, comp) in mixture.components.iter_mut().enumerate() {
            if nk[i] > 1e-9 {
                comp.weight = nk[i] / colours.len() as f64;
                for ch in 0..3 {
                    comp.mean[ch] = sums[i][ch] / nk[i];
                }
            } else {
                comp.weight = 1e-9;
            }
        }
        for (idx, &c) in colours.iter().enumerate() {
            for i in 0..k {
                let w = resp[idx * k + i];
                for ch in 0..3 {
                    let d = c[ch] - mixture.components[i].mean[ch];
                    vars[i][ch] += w * d * d;
                }
            }
        }
        for (i, comp) in mixture.components.iter_mut().enumerate() {
            if nk[i] > 1e-9 {
                for ch in 0..3 {
                    comp.variance[ch] = (vars[i][ch] / nk[i]).max(1e-4);
                }
            }
        }
    }
    Some(mixture)
}

// --- Dinic max-flow over i64 capacities (scaled costs) ---

struct Dinic {
    graph: Vec<Vec<(usize, i64, usize)>>, // to, capacity, reverse index
    level: Vec<i32>,
    it: Vec<usize>,
}

impl Dinic {
    fn new(nodes: usize) -> Self {
        Self {
            graph: vec![Vec::new(); nodes],
            level: vec![0; nodes],
            it: vec![0; nodes],
        }
    }
    fn add_edge(&mut self, from: usize, to: usize, cap: i64) {
        if cap <= 0 || from >= self.graph.len() || to >= self.graph.len() {
            return;
        }
        let fwd = (to, cap, self.graph[to].len());
        let rev = (from, 0, self.graph[from].len());
        self.graph[from].push(fwd);
        self.graph[to].push(rev);
    }
    /// Undirected penalty edge = two directed arcs sharing
    /// capacity (the standard s-t cut construction).
    fn add_undirected(&mut self, a: usize, b: usize, cap: i64) {
        if cap <= 0 {
            return;
        }
        // One forward + one backward residual pair with the
        // capacity on both directions: add_edge twice would
        // double-count, so build manually.
        let fwd_idx = self.graph[a].len();
        let rev_idx = self.graph[b].len();
        self.graph[a].push((b, cap, rev_idx));
        self.graph[b].push((a, cap, fwd_idx));
    }
    fn bfs(&mut self, source: usize, sink: usize) -> bool {
        for l in self.level.iter_mut() {
            *l = -1;
        }
        let mut queue = std::collections::VecDeque::new();
        self.level[source] = 0;
        queue.push_back(source);
        while let Some(v) = queue.pop_front() {
            for &(to, cap, _) in &self.graph[v] {
                if cap > 0 && self.level[to] < 0 {
                    self.level[to] = self.level[v] + 1;
                    queue.push_back(to);
                }
            }
        }
        self.level[sink] >= 0
    }
    /// One augmenting path in the level graph, iterative so
    /// a snake-like level path on a large grid cannot blow
    /// the call stack.
    fn dfs(&mut self, source: usize, sink: usize) -> i64 {
        // Stack of (node, edge index taken from parent).
        let mut stack: Vec<(usize, usize)> = vec![(source, usize::MAX)];
        let mut bottleneck = i64::MAX / 4;
        while let Some(&(v, _)) = stack.last() {
            if v == sink {
                // Augment along the stacked path.
                for w in 1..stack.len() {
                    let (node, edge_idx) = stack[w];
                    let parent = stack[w - 1].0;
                    let rev = self.graph[parent][edge_idx].2;
                    self.graph[parent][edge_idx].1 -= bottleneck;
                    self.graph[node][rev].1 += bottleneck;
                }
                return bottleneck;
            }
            let mut advanced = false;
            while self.it[v] < self.graph[v].len() {
                let idx = self.it[v];
                let (to, cap, _) = self.graph[v][idx];
                if cap > 0 && self.level[to] == self.level[v] + 1 {
                    bottleneck = bottleneck.min(cap);
                    stack.push((to, idx));
                    advanced = true;
                    break;
                }
                self.it[v] += 1;
            }
            if !advanced {
                // Dead end: retreat, and do not retry the edge
                // that led here from the parent.
                stack.pop();
                if let Some(&(parent, _)) = stack.last() {
                    self.it[parent] += 1;
                    // Recompute bottleneck for the shorter path.
                    bottleneck = i64::MAX / 4;
                    for w in 1..stack.len() {
                        let (node, edge_idx) = stack[w];
                        let _ = node;
                        let par = stack[w - 1].0;
                        bottleneck = bottleneck.min(self.graph[par][edge_idx].1);
                    }
                }
            }
        }
        0
    }
    fn max_flow(&mut self, source: usize, sink: usize) -> i64 {
        let mut total = 0i64;
        while self.bfs(source, sink) {
            for i in self.it.iter_mut() {
                *i = 0;
            }
            loop {
                let pushed = self.dfs(source, sink);
                if pushed == 0 {
                    break;
                }
                total = total.saturating_add(pushed);
            }
        }
        total
    }
    /// Nodes reachable from `source` in the residual graph
    /// after max-flow: the source side of the min cut.
    fn reachable(&self, source: usize) -> Vec<bool> {
        let mut seen = vec![false; self.graph.len()];
        let mut stack = vec![source];
        seen[source] = true;
        while let Some(v) = stack.pop() {
            for &(to, cap, _) in &self.graph[v] {
                if cap > 0 && !seen[to] {
                    seen[to] = true;
                    stack.push(to);
                }
            }
        }
        seen
    }
}

/// Result of a GrabCut segmentation.
#[derive(Clone, Debug, PartialEq)]
pub struct GrabCutResult {
    pub width: u32,
    pub height: u32,
    /// `true` = foreground, per pixel row-major.
    pub foreground: Vec<bool>,
    pub foreground_count: usize,
    /// Iterations actually run (stops at a fixed point).
    pub iterations: u32,
    /// Final labelling energy (data + smoothness), lower is
    /// better; comparable across runs on the same image.
    pub energy: f64,
}

impl GrabCutResult {
    /// Foreground fraction `0.0..=1.0`.
    pub fn foreground_fraction(&self) -> f64 {
        if self.foreground.is_empty() {
            0.0
        } else {
            self.foreground_count as f64 / self.foreground.len() as f64
        }
    }
    /// Mask canvas: white foreground, black background.
    pub fn mask_canvas(&self) -> Option<Canvas> {
        let pixels = self
            .foreground
            .iter()
            .map(|&fg| if fg { 0xFFFF_FFFF } else { 0xFF00_0000 })
            .collect();
        Canvas::from_pixels(self.width, self.height, pixels)
    }
    /// Cut-out canvas: foreground kept, background made
    /// transparent.
    pub fn cutout(&self, canvas: &Canvas) -> Option<Canvas> {
        if canvas.width != self.width || canvas.height != self.height {
            return None;
        }
        if !is_consistent_canvas(canvas) || self.foreground.len() != canvas.pixels.len() {
            return None;
        }
        let pixels = canvas
            .pixels
            .iter()
            .zip(self.foreground.iter())
            // Foreground keeps its own alpha (forcing
            // opaque manufactured colour from alpha-0
            // stored RGB); background is canonical
            // transparent, not stored RGB under alpha 0.
            .map(|(&p, &fg)| if fg && p >> 24 != 0 { p } else { 0 })
            .collect();
        Canvas::from_pixels(self.width, self.height, pixels)
    }
}

/// GrabCut segmentation. `gamma` weights the contrast-
/// sensitive smoothness term (classic value 50 in 0..=255
/// colour units; here colours are `0..=1`, so the default
/// scale is folded in — pass ~50). Iterates GMM refit +
/// graph cut until the labelling stops changing or
/// `iterations` is hit.
pub fn grabcut(
    canvas: &Canvas,
    trimap: &[TrimapLabel],
    components: usize,
    iterations: u32,
    gamma: f32,
) -> Option<GrabCutResult> {
    let (w, h, n) = checked(canvas, MAX_GRABCUT_PIXELS)?;
    if trimap.len() != n || components == 0 || components > MAX_GMM_COMPONENTS {
        return None;
    }
    // Refuse, never sanitise (proof16).
    if !gamma.is_finite() || !(0.0..=10_000.0).contains(&gamma) {
        return None;
    }
    if iterations == 0 || iterations > MAX_GRABCUT_ITERATIONS {
        return None;
    }
    let gamma = gamma as f64;
    let colours: Vec<[f64; 3]> = canvas
        .pixels
        .iter()
        .map(|&p| {
            let c = rgb(p);
            [c[0] as f64, c[1] as f64, c[2] as f64]
        })
        .collect();
    // Initial labelling: sure FG + unknown start foreground
    // (rectangle initialisation), sure BG background.
    let mut labels: Vec<bool> = trimap
        .iter()
        .map(|t| *t != TrimapLabel::SureBackground)
        .collect();
    // Undecided pixels with no sure-background seed have
    // no background model to decide against (proof round
    // 12): an all-Unknown trimap returned all-foreground
    // at energy 0.0, a perfect segmentation of pixels
    // nobody decided. Refuse; fully decided trimaps and
    // rectangle init (sure BG + unknown) still run.
    let has_unknown = trimap.iter().any(|t| *t == TrimapLabel::Unknown);
    let has_sure_bg = trimap.iter().any(|t| *t == TrimapLabel::SureBackground);
    if has_unknown && !has_sure_bg {
        return None;
    }
    if labels.iter().all(|&l| l) || labels.iter().all(|&l| !l) {
        // Degenerate trimap: nothing to decide.
        let fg = labels.iter().filter(|&&l| l).count();
        return Some(GrabCutResult {
            width: canvas.width,
            height: canvas.height,
            foreground: labels,
            foreground_count: fg,
            iterations: 0,
            energy: 0.0,
        });
    }
    // Contrast scale beta: 1 / (2 * mean squared neighbour
    // colour difference), the GrabCut prescription.
    let mut diff_sum = 0.0f64;
    let mut diff_count = 0usize;
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if x + 1 < w {
                diff_sum += (0..3)
                    .map(|ch| {
                        let d = colours[i][ch] - colours[i + 1][ch];
                        d * d
                    })
                    .sum::<f64>();
                diff_count += 1;
            }
            if y + 1 < h {
                diff_sum += (0..3)
                    .map(|ch| {
                        let d = colours[i][ch] - colours[i + w][ch];
                        d * d
                    })
                    .sum::<f64>();
                diff_count += 1;
            }
        }
    }
    let beta = if diff_count > 0 && diff_sum > 0.0 {
        1.0 / (2.0 * diff_sum / diff_count as f64)
    } else {
        0.0
    };
    const SCALE: f64 = 1000.0;
    let mut energy = 0.0f64;
    let mut run = 0u32;
    for iter in 0..iterations {
        run = iter + 1;
        let fg_colours: Vec<[f64; 3]> = colours
            .iter()
            .zip(labels.iter())
            .filter(|(_, &l)| l)
            .map(|(&c, _)| c)
            .collect();
        let bg_colours: Vec<[f64; 3]> = colours
            .iter()
            .zip(labels.iter())
            .filter(|(_, &l)| !l)
            .map(|(&c, _)| c)
            .collect();
        if fg_colours.is_empty() || bg_colours.is_empty() {
            break;
        }
        // A class smaller than the requested component
        // count gets as many components as it has
        // samples (fit_gmm itself refuses over-asking).
        let k = components.min(fg_colours.len()).min(bg_colours.len());
        let fg_gmm = fit_gmm(&fg_colours, k, 10)?;
        let bg_gmm = fit_gmm(&bg_colours, k, 10)?;
        // Unary costs: -log p(colour | class), shifted so the
        // cheaper class costs 0 (keeps capacities small).
        let mut unary_fg = vec![0.0f64; n]; // cost of labelling FG
        let mut unary_bg = vec![0.0f64; n];
        let mut max_unary = 0.0f64;
        for i in 0..n {
            let d_fg = -fg_gmm.log_probability(colours[i]);
            let d_bg = -bg_gmm.log_probability(colours[i]);
            let (d_fg, d_bg) = (
                if d_fg.is_finite() { d_fg } else { 1e6 },
                if d_bg.is_finite() { d_bg } else { 1e6 },
            );
            let shift = d_fg.min(d_bg);
            unary_fg[i] = d_fg - shift;
            unary_bg[i] = d_bg - shift;
            max_unary = max_unary.max(unary_fg[i]).max(unary_bg[i]);
        }
        // Hard-constraint penalty K: larger than any possible
        // gain from flipping a sure pixel.
        let k_cost = 1.0 + max_unary + gamma * 8.0;
        let source = n;
        let sink = n + 1;
        let mut dinic = Dinic::new(n + 2);
        let cap = |cost: f64| -> i64 {
            if cost.is_finite() && cost > 0.0 {
                (cost * SCALE).round().min(1e12) as i64
            } else {
                0
            }
        };
        for i in 0..n {
            // Pixel on the source side = foreground: then
            // pixel->sink crosses the cut, so that edge
            // carries the FG-labelling cost; source->pixel
            // crosses when the pixel is background and
            // carries the BG-labelling cost.
            let (mut cost_fg, mut cost_bg) = (unary_fg[i], unary_bg[i]);
            match trimap[i] {
                TrimapLabel::SureForeground => cost_bg += k_cost,
                TrimapLabel::SureBackground => cost_fg += k_cost,
                TrimapLabel::Unknown => {}
            }
            dinic.add_edge(source, i, cap(cost_bg));
            dinic.add_edge(i, sink, cap(cost_fg));
        }
        let smooth = |a: usize, b: usize| -> f64 {
            let d2: f64 = (0..3)
                .map(|ch| {
                    let d = colours[a][ch] - colours[b][ch];
                    d * d
                })
                .sum();
            gamma * (-beta * d2).exp()
        };
        for y in 0..h {
            for x in 0..w {
                let i = y * w + x;
                if x + 1 < w {
                    dinic.add_undirected(i, i + 1, cap(smooth(i, i + 1)));
                }
                if y + 1 < h {
                    dinic.add_undirected(i, i + w, cap(smooth(i, i + w)));
                }
            }
        }
        dinic.max_flow(source, sink);
        let reachable = dinic.reachable(source);
        let new_labels: Vec<bool> = (0..n).map(|i| reachable[i]).collect();
        // Energy of the new labelling under this iteration's
        // models (data + smoothness, hard terms excluded).
        energy = 0.0;
        for i in 0..n {
            energy += if new_labels[i] {
                unary_fg[i]
            } else {
                unary_bg[i]
            };
        }
        for y in 0..h {
            for x in 0..w {
                let i = y * w + x;
                if x + 1 < w && new_labels[i] != new_labels[i + 1] {
                    energy += smooth(i, i + 1);
                }
                if y + 1 < h && new_labels[i] != new_labels[i + w] {
                    energy += smooth(i, i + w);
                }
            }
        }
        let changed = new_labels != labels;
        labels = new_labels;
        if !changed {
            break;
        }
    }
    let fg = labels.iter().filter(|&&l| l).count();
    Some(GrabCutResult {
        width: canvas.width,
        height: canvas.height,
        foreground: labels,
        foreground_count: fg,
        iterations: run,
        energy,
    })
}

/// Convenience: GrabCut from a foreground rectangle.
pub fn grabcut_rect(
    canvas: &Canvas,
    rect: (i32, i32, u32, u32),
    components: usize,
    iterations: u32,
) -> Option<GrabCutResult> {
    let trimap = trimap_from_rect(canvas.width, canvas.height, rect)?;
    grabcut(canvas, &trimap, components, iterations, 50.0)
}

// ---------------------------------------------------------------------
// 4. PDE inpainting: Telea fast marching + Navier-Stokes transport
// ---------------------------------------------------------------------

/// Heap entry for fast marching: smallest arrival time first.
#[derive(Clone, Copy, PartialEq)]
struct MarchEntry {
    time: f64,
    index: usize,
}
impl Eq for MarchEntry {}
impl PartialOrd for MarchEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for MarchEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap is a max-heap: invert for min-first.
        other
            .time
            .partial_cmp(&self.time)
            .unwrap_or(Ordering::Equal)
            .then_with(|| other.index.cmp(&self.index))
    }
}

/// Eikonal arrival-time field for a hole mask (`true` = hole)
/// by fast marching: known pixels have time 0, hole pixels
/// get their geodesic distance to the known region. Returns
/// `None` for a mismatched mask or an all-hole mask (nothing
/// to march from).
pub fn fast_marching_times(width: u32, height: u32, hole: &[bool]) -> Option<Vec<f64>> {
    let (w, h) = (width as usize, height as usize);
    let n = w.checked_mul(h)?;
    if n == 0 || n > MAX_LEAP14_PIXELS || hole.len() != n {
        return None;
    }
    if hole.iter().all(|&v| v) {
        return None;
    }
    const KNOWN: u8 = 0;
    const BAND: u8 = 1;
    const FAR: u8 = 2;
    let mut state = vec![FAR; n];
    let mut time = vec![f64::INFINITY; n];
    let mut heap = BinaryHeap::new();
    for i in 0..n {
        if !hole[i] {
            state[i] = KNOWN;
            time[i] = 0.0;
        }
    }
    // Solve the upwind eikonal update from accepted neighbours.
    let solve = |time: &[f64], state: &[u8], x: usize, y: usize| -> f64 {
        let mut tx = f64::INFINITY;
        let mut ty = f64::INFINITY;
        if x > 0 && state[y * w + x - 1] == KNOWN {
            tx = tx.min(time[y * w + x - 1]);
        }
        if x + 1 < w && state[y * w + x + 1] == KNOWN {
            tx = tx.min(time[y * w + x + 1]);
        }
        if y > 0 && state[(y - 1) * w + x] == KNOWN {
            ty = ty.min(time[(y - 1) * w + x]);
        }
        if y + 1 < h && state[(y + 1) * w + x] == KNOWN {
            ty = ty.min(time[(y + 1) * w + x]);
        }
        if tx.is_infinite() && ty.is_infinite() {
            return f64::INFINITY;
        }
        if tx.is_infinite() {
            return ty + 1.0;
        }
        if ty.is_infinite() {
            return tx + 1.0;
        }
        let d = (tx - ty).abs();
        if d >= 1.0 {
            tx.min(ty) + 1.0
        } else {
            0.5 * (tx + ty + (2.0 - d * d).max(0.0).sqrt())
        }
    };
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            if hole[i] {
                let t = solve(&time, &state, x, y);
                if t.is_finite() {
                    state[i] = BAND;
                    time[i] = t;
                    heap.push(MarchEntry { time: t, index: i });
                }
            }
        }
    }
    while let Some(entry) = heap.pop() {
        let i = entry.index;
        if state[i] == KNOWN || entry.time > time[i] + 1e-12 {
            continue;
        }
        state[i] = KNOWN;
        let (x, y) = (i % w, i / w);
        for (nx, ny) in neighbours4(x, y, w, h) {
            let j = ny * w + nx;
            if state[j] != KNOWN {
                let t = solve(&time, &state, nx, ny);
                if t < time[j] {
                    time[j] = t;
                    state[j] = BAND;
                    heap.push(MarchEntry { time: t, index: j });
                }
            }
        }
    }
    Some(time)
}

fn neighbours4(x: usize, y: usize, w: usize, h: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(4);
    if x > 0 {
        out.push((x - 1, y));
    }
    if x + 1 < w {
        out.push((x + 1, y));
    }
    if y > 0 {
        out.push((x, y - 1));
    }
    if y + 1 < h {
        out.push((x, y + 1));
    }
    out
}

/// Telea (2004) fast-marching inpainting. Hole pixels are
/// filled in eikonal arrival order; each takes a weighted
/// average of known/filled neighbours within `radius`, with
/// Telea's direction (isophote alignment), distance, and
/// level-set weights, plus a first-order gradient term so
/// ramps continue instead of flattening. Known pixels are
/// returned untouched; alpha of hole pixels is preserved.
pub fn telea_inpaint(canvas: &Canvas, hole: &[bool], radius: u32) -> Option<Canvas> {
    let (w, h, n) = checked(canvas, MAX_LEAP14_PIXELS)?;
    if hole.len() != n || !(1..=MAX_TELEA_RADIUS).contains(&radius) {
        return None;
    }
    if hole.iter().all(|&v| !v) {
        return Some(canvas.clone());
    }
    let radius = radius as i32;
    // Charge hole pixels x window area (proof round 8):
    // only the canvas pixel cap applied, so a 2048x2048
    // all-hole canvas at radius 32 scanned ~1.8e10
    // neighbours (with a gradient evaluation each).
    let hole_count = hole.iter().filter(|&&v| v).count() as u64;
    let side = (2 * radius + 1) as u64;
    if hole_count.saturating_mul(side).saturating_mul(side) > 536_870_912 {
        return None;
    }
    let time = fast_marching_times(canvas.width, canvas.height, hole)?;
    // Fill order: increasing arrival time.
    let mut order: Vec<usize> = (0..n).filter(|&i| hole[i]).collect();
    order.sort_by(|&a, &b| {
        time[a]
            .partial_cmp(&time[b])
            .unwrap_or(Ordering::Equal)
            .then(a.cmp(&b))
    });
    let mut img: Vec<[f64; 3]> = canvas
        .pixels
        .iter()
        .map(|&p| {
            let c = rgb(p);
            [c[0] as f64, c[1] as f64, c[2] as f64]
        })
        .collect();
    let mut filled: Vec<bool> = hole.iter().map(|&v| !v).collect();
    // Gradient of the time field (points away from known
    // region, i.e. along the marching direction).
    let time_grad = |x: usize, y: usize| -> (f64, f64) {
        let gx = if x > 0 && x + 1 < w {
            (time[y * w + x + 1] - time[y * w + x - 1]) / 2.0
        } else if x + 1 < w {
            time[y * w + x + 1] - time[y * w + x]
        } else if x > 0 {
            time[y * w + x] - time[y * w + x - 1]
        } else {
            0.0
        };
        let gy = if y > 0 && y + 1 < h {
            (time[(y + 1) * w + x] - time[(y - 1) * w + x]) / 2.0
        } else if y + 1 < h {
            time[(y + 1) * w + x] - time[y * w + x]
        } else if y > 0 {
            time[y * w + x] - time[(y - 1) * w + x]
        } else {
            0.0
        };
        (gx, gy)
    };
    for &i in &order {
        let (x, y) = ((i % w) as i32, (i / w) as i32);
        let (tgx, tgy) = time_grad(x as usize, y as usize);
        let tg_norm = (tgx * tgx + tgy * tgy).sqrt().max(1e-9);
        let (mut acc, mut wsum) = ([0.0f64; 3], 0.0f64);
        for dy in -radius..=radius {
            for dx in -radius..=radius {
                if dx == 0 && dy == 0 {
                    continue;
                }
                let (nx, ny) = (x + dx, y + dy);
                if nx < 0 || ny < 0 || nx >= w as i32 || ny >= h as i32 {
                    continue;
                }
                let j = ny as usize * w + nx as usize;
                if !filled[j] {
                    continue;
                }
                let dist = ((dx * dx + dy * dy) as f64).sqrt();
                // Direction weight: neighbours along the
                // marching direction count most.
                let dir = ((-(dx as f64) * tgx - (dy as f64) * tgy) / (dist * tg_norm)).abs();
                let dst = 1.0 / (dist * dist);
                let lev = 1.0 / (1.0 + (time[i] - time[j]).abs());
                let weight = dir.max(1e-3) * dst * lev;
                // First-order term: extrapolate the neighbour
                // along its image gradient toward (x, y).
                let grad = image_gradient(&img, &filled, w, h, nx as usize, ny as usize);
                for ch in 0..3 {
                    let extrapolated =
                        img[j][ch] + grad[ch].0 * (-(dx as f64)) + grad[ch].1 * (-(dy as f64));
                    acc[ch] += weight * extrapolated;
                }
                wsum += weight;
            }
        }
        if wsum > 0.0 {
            for ch in 0..3 {
                img[i][ch] = acc[ch] / wsum;
            }
        }
        filled[i] = true;
    }
    let pixels = canvas
        .pixels
        .iter()
        .enumerate()
        .map(|(i, &p)| {
            if hole[i] {
                pack(
                    alpha(p),
                    [img[i][0] as f32, img[i][1] as f32, img[i][2] as f32],
                )
            } else {
                p
            }
        })
        .collect();
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

/// Per-channel image gradient at a filled pixel (central
/// differences where both sides are filled, else one-sided,
/// else zero).
fn image_gradient(
    img: &[[f64; 3]],
    filled: &[bool],
    w: usize,
    h: usize,
    x: usize,
    y: usize,
) -> [(f64, f64); 3] {
    let mut out = [(0.0, 0.0); 3];
    let at = |xx: usize, yy: usize| img[yy * w + xx];
    let ok = |xx: usize, yy: usize| filled[yy * w + xx];
    for ch in 0..3 {
        let gx = if x > 0 && x + 1 < w && ok(x - 1, y) && ok(x + 1, y) {
            (at(x + 1, y)[ch] - at(x - 1, y)[ch]) / 2.0
        } else if x + 1 < w && ok(x + 1, y) {
            at(x + 1, y)[ch] - at(x, y)[ch]
        } else if x > 0 && ok(x - 1, y) {
            at(x, y)[ch] - at(x - 1, y)[ch]
        } else {
            0.0
        };
        let gy = if y > 0 && y + 1 < h && ok(x, y - 1) && ok(x, y + 1) {
            (at(x, y + 1)[ch] - at(x, y - 1)[ch]) / 2.0
        } else if y + 1 < h && ok(x, y + 1) {
            at(x, y + 1)[ch] - at(x, y)[ch]
        } else if y > 0 && ok(x, y - 1) {
            at(x, y)[ch] - at(x, y - 1)[ch]
        } else {
            0.0
        };
        out[ch] = (gx, gy);
    }
    out
}

/// Navier–Stokes-style inpainting (Bertalmío–Sapiro–Caselles–
/// Ballester): smoothness (the Laplacian) is transported
/// into the hole along isophotes. Realised here as damped
/// Jacobi relaxation of the biharmonic equation
/// `Δ²I = 0` inside the hole with known pixels fixed, which
/// is the steady state of that transport and continues
/// gradients/curvature across the hole better than harmonic
/// (ΔI = 0) fill. Initialised from the Telea fill so a
/// modest iteration count already looks coherent.
/// `iterations` is capped; work is also capped by pixels.
pub fn navier_stokes_inpaint(canvas: &Canvas, hole: &[bool], iterations: u32) -> Option<Canvas> {
    let (w, h, n) = checked(canvas, MAX_LEAP14_PIXELS)?;
    if hole.len() != n || iterations == 0 || iterations > MAX_NS_ITERATIONS {
        return None;
    }
    if hole.iter().all(|&v| !v) {
        return Some(canvas.clone());
    }
    // Work cap: iterations * hole pixels bounded; refuse
    // rather than silently running fewer iterations.
    let hole_count = hole.iter().filter(|&&v| v).count().max(1);
    if (iterations as u64).saturating_mul(hole_count as u64) > 268_435_456 {
        return None;
    }
    let seed = telea_inpaint(canvas, hole, 3)?;
    let mut img: Vec<[f64; 3]> = seed
        .pixels
        .iter()
        .map(|&p| {
            let c = rgb(p);
            [c[0] as f64, c[1] as f64, c[2] as f64]
        })
        .collect();
    // Biharmonic stencil (13-point): Δ²I at centre =
    // 20c - 8*(4-neighbours) + 2*(diagonals) + (distance-2
    // axis neighbours). Jacobi update solves for c.
    let get = |img: &[[f64; 3]], x: i32, y: i32, ch: usize| -> f64 {
        let cx = x.clamp(0, w as i32 - 1) as usize;
        let cy = y.clamp(0, h as i32 - 1) as usize;
        img[cy * w + cx][ch]
    };
    let damping = 0.5f64;
    for _ in 0..iterations {
        let prev = img.clone();
        let mut max_change = 0.0f64;
        for y in 0..h as i32 {
            for x in 0..w as i32 {
                let i = y as usize * w + x as usize;
                if !hole[i] {
                    continue;
                }
                for ch in 0..3 {
                    let axis1 = get(&prev, x - 1, y, ch)
                        + get(&prev, x + 1, y, ch)
                        + get(&prev, x, y - 1, ch)
                        + get(&prev, x, y + 1, ch);
                    let diag = get(&prev, x - 1, y - 1, ch)
                        + get(&prev, x + 1, y - 1, ch)
                        + get(&prev, x - 1, y + 1, ch)
                        + get(&prev, x + 1, y + 1, ch);
                    let axis2 = get(&prev, x - 2, y, ch)
                        + get(&prev, x + 2, y, ch)
                        + get(&prev, x, y - 2, ch)
                        + get(&prev, x, y + 2, ch);
                    let target = (8.0 * axis1 - 2.0 * diag - axis2) / 20.0;
                    let next = prev[i][ch] + damping * (target - prev[i][ch]);
                    max_change = max_change.max((next - prev[i][ch]).abs());
                    img[i][ch] = next;
                }
            }
        }
        if max_change < 1e-7 {
            break;
        }
    }
    let pixels = canvas
        .pixels
        .iter()
        .enumerate()
        .map(|(i, &p)| {
            if hole[i] {
                pack(
                    alpha(p),
                    [img[i][0] as f32, img[i][1] as f32, img[i][2] as f32],
                )
            } else {
                p
            }
        })
        .collect();
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

/// Hole mask from a rectangle (clipped), for inpainting
/// callers and tests.
pub fn hole_from_rect(width: u32, height: u32, rect: (i32, i32, u32, u32)) -> Option<Vec<bool>> {
    let n = (width as u64).checked_mul(height as u64)?;
    if n == 0 || n > MAX_LEAP14_PIXELS as u64 {
        return None;
    }
    let (rx, ry, rw, rh) = rect;
    // End coordinates in i64: casting a `rw`/`rh` above
    // i32::MAX to i32 would wrap negative and silently
    // empty the rectangle.
    let (x_end, y_end) = (rx as i64 + rw as i64, ry as i64 + rh as i64);
    let mut out = vec![false; n as usize];
    for y in 0..height as i32 {
        for x in 0..width as i32 {
            if x >= rx && y >= ry && (x as i64) < x_end && (y as i64) < y_end {
                out[y as usize * width as usize + x as usize] = true;
            }
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------
// 5. Panorama geometry: homography DLT/RANSAC, projections, stitch
// ---------------------------------------------------------------------

/// A 3x3 homography (row-major), mapping points by
/// `(x, y, 1) -> (X/W, Y/W)`. Normalised so `m[8] == 1`
/// when that entry is usable.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HomographyMatrix {
    pub m: [f64; 9],
}

impl HomographyMatrix {
    pub fn identity() -> Self {
        Self {
            m: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
        }
    }
    /// Translation homography.
    pub fn translation(dx: f64, dy: f64) -> Self {
        Self {
            m: [1.0, 0.0, dx, 0.0, 1.0, dy, 0.0, 0.0, 1.0],
        }
    }
    /// Map a point; `None` when it lands on the horizon
    /// (`W ~ 0`) or the input is non-finite.
    pub fn apply(&self, x: f64, y: f64) -> Option<(f64, f64)> {
        if !x.is_finite() || !y.is_finite() || self.m.iter().any(|v| !v.is_finite()) {
            return None;
        }
        if self.m.iter().all(|v| *v == 0.0) {
            return None;
        }
        // Per-row exponent scaling (proof16, extending
        // proof15's global scaling): scaling every entry
        // by the largest flushed entries ~1e308 times
        // smaller to zero, refusing representable results
        // (diag(1e308, 1e-308, 1) at (0, 1)). Each row dot
        // is evaluated in double-double arithmetic on
        // mantissas aligned to the row's largest term
        // exponent, carrying the exponent separately; the
        // quotient is rescaled by the exponent difference
        // in exact power-of-two steps. Exactly
        // representable results (scaled identity, integer
        // translations) stay exact.
        fn two_sum(a: f64, b: f64) -> (f64, f64) {
            let s = a + b;
            let bb = s - a;
            (s, (a - (s - bb)) + (b - bb))
        }
        fn product(a: f64, b: f64) -> (f64, f64) {
            let hi = a * b;
            (hi, a.mul_add(b, -hi))
        }
        // (mantissa in [1, 2) or 0, exponent) with
        // v = mantissa * 2^exponent, exact incl. subnormals.
        fn decompose(v: f64) -> (f64, i32) {
            if v == 0.0 {
                return (0.0, 0);
            }
            let bits = v.to_bits();
            let exp = ((bits >> 52) & 0x7ff) as i32;
            if exp == 0 {
                // Subnormal: scale into the normal range.
                let (m, e) = decompose(v * 18446744073709551616.0); // 2^64
                return (m, e - 64);
            }
            let mantissa = f64::from_bits((bits & !(0x7ff_u64 << 52)) | (1023_u64 << 52));
            (mantissa, exp - 1023)
        }
        // One product term as (double-double mantissa,
        // exponent); the constant term has b = 1.
        let term = |a: f64, b: f64| -> ((f64, f64), i32) {
            let (ma, ea) = decompose(a);
            let (mb, eb) = decompose(b);
            if ma == 0.0 || mb == 0.0 {
                return ((0.0, 0.0), i32::MIN / 2);
            }
            (product(ma, mb), ea + eb)
        };
        // Row dot as (double-double mantissa, exponent,
        // sum of |aligned terms|).
        let dot = |row: usize| -> ((f64, f64), i32, f64) {
            let terms = [
                term(self.m[3 * row], x),
                term(self.m[3 * row + 1], y),
                term(self.m[3 * row + 2], 1.0),
            ];
            let emax = terms.iter().map(|t| t.1).max().unwrap_or(0);
            let aligned: Vec<(f64, f64)> = terms
                .iter()
                .map(|&(dd, e)| {
                    let shift = e - emax;
                    if shift < -1200 {
                        (0.0, 0.0)
                    } else {
                        let f = (shift as f64).exp2();
                        (dd.0 * f, dd.1 * f)
                    }
                })
                .collect();
            let (s1, e1) = two_sum(aligned[0].0, aligned[1].0);
            let (s, e2) = two_sum(s1, aligned[2].0);
            let lo = e1 + e2 + aligned[0].1 + aligned[1].1 + aligned[2].1;
            let hi = s + lo;
            let mag = aligned.iter().map(|t| t.0.abs() + t.1.abs()).sum();
            ((hi, lo - (hi - s)), emax, mag)
        };
        let (w, w_exp, w_terms) = dot(2);
        if !w.0.is_finite() || (w.0 + w.1).abs() <= 1e-12 * w_terms {
            return None;
        }
        let divide = |row: usize| -> f64 {
            let (n, n_exp, _) = dot(row);
            if n.0 == 0.0 && n.1 == 0.0 {
                return 0.0;
            }
            let q1 = n.0 / w.0;
            let (ph, pl) = product(q1, w.0);
            let rem = (n.0 - ph) + (n.1 - pl - q1 * w.1);
            let mut q = q1 + rem / w.0;
            // Rescale by 2^(n_exp - w_exp) in exact steps.
            let mut shift = n_exp - w_exp;
            while shift > 0 {
                let step = shift.min(512);
                q *= (step as f64).exp2();
                shift -= step;
                if !q.is_finite() {
                    break;
                }
            }
            while shift < 0 {
                let step = shift.max(-512);
                q *= (step as f64).exp2();
                shift -= step;
                if q == 0.0 {
                    break;
                }
            }
            q
        };
        let u = divide(0);
        let v = divide(1);
        if u.is_finite() && v.is_finite() {
            Some((u, v))
        } else {
            None
        }
    }
    /// Matrix inverse (adjugate); `None` when singular.
    pub fn inverse(&self) -> Option<Self> {
        if self.m.iter().any(|v| !v.is_finite()) {
            return None;
        }
        // Equilibrate by diagonal row/column scaling
        // (A = R * M * C) and test singularity on A, so
        // the verdict is invariant under projective
        // rescaling and under row/column scale disparity
        // (a large translation is not singular, proof
        // round 15). inv(M) = C * inv(A) * R.
        let mut a = self.m;
        let (mut r_scale, mut c_scale) = ([1.0f64; 3], [1.0f64; 3]);
        for _ in 0..16 {
            for r in 0..3 {
                let max = (0..3).fold(0.0f64, |acc, c| acc.max(a[3 * r + c].abs()));
                if max == 0.0 || !max.is_finite() {
                    return None;
                }
                if max != 1.0 {
                    let f = 1.0 / max;
                    if !f.is_finite() || f == 0.0 {
                        return None;
                    }
                    for c in 0..3 {
                        a[3 * r + c] *= f;
                    }
                    r_scale[r] *= f;
                }
            }
            for c in 0..3 {
                let max = (0..3).fold(0.0f64, |acc, r| acc.max(a[3 * r + c].abs()));
                if max == 0.0 || !max.is_finite() {
                    return None;
                }
                if max != 1.0 {
                    let f = 1.0 / max;
                    if !f.is_finite() || f == 0.0 {
                        return None;
                    }
                    for r in 0..3 {
                        a[3 * r + c] *= f;
                    }
                    c_scale[c] *= f;
                }
            }
        }
        if r_scale
            .iter()
            .chain(c_scale.iter())
            .any(|v| !v.is_finite() || *v == 0.0)
            || a.iter().any(|v| !v.is_finite())
        {
            return None;
        }
        let det = a[0] * (a[4] * a[8] - a[5] * a[7]) - a[1] * (a[3] * a[8] - a[5] * a[6])
            + a[2] * (a[3] * a[7] - a[4] * a[6]);
        let row_norm = |r: usize| {
            (a[3 * r] * a[3 * r] + a[3 * r + 1] * a[3 * r + 1] + a[3 * r + 2] * a[3 * r + 2]).sqrt()
        };
        let hadamard = row_norm(0) * row_norm(1) * row_norm(2);
        if !det.is_finite() || hadamard == 0.0 || det.abs() <= 1e-12 * hadamard {
            return None;
        }
        let adj = [
            (a[4] * a[8] - a[5] * a[7]) / det,
            (a[2] * a[7] - a[1] * a[8]) / det,
            (a[1] * a[5] - a[2] * a[4]) / det,
            (a[5] * a[6] - a[3] * a[8]) / det,
            (a[0] * a[8] - a[2] * a[6]) / det,
            (a[2] * a[3] - a[0] * a[5]) / det,
            (a[3] * a[7] - a[4] * a[6]) / det,
            (a[1] * a[6] - a[0] * a[7]) / det,
            (a[0] * a[4] - a[1] * a[3]) / det,
        ];
        let mut inv = [0.0f64; 9];
        for r in 0..3 {
            for c in 0..3 {
                inv[3 * r + c] = c_scale[r] * adj[3 * r + c] * r_scale[c];
            }
        }
        // Adjugate/scale overflow must not return inf
        // or flushed-to-zero entries.
        if inv.iter().all(|v| v.is_finite()) {
            Some(Self { m: inv })
        } else {
            None
        }
    }
    /// Composition `self ∘ other` (apply `other` first).
    pub fn compose(&self, other: &Self) -> Self {
        let mut m = [0.0f64; 9];
        for r in 0..3 {
            for c in 0..3 {
                m[r * 3 + c] = (0..3).map(|k| self.m[r * 3 + k] * other.m[k * 3 + c]).sum();
            }
        }
        Self { m }
    }
    /// Scale-normalised copy (`m[8] = 1` when possible).
    pub fn normalized(&self) -> Self {
        if self.m[8] != 0.0 && self.m.iter().all(|v| v.is_finite()) {
            let s = self.m[8];
            let mut m = self.m;
            for v in m.iter_mut() {
                *v /= s;
            }
            if m.iter().all(|v| v.is_finite()) {
                return Self { m };
            }
        }
        // m[8] == 0 (or division overflows): scale by the
        // largest entry so the copy is still canonical.
        let scale = self.m.iter().fold(0.0f64, |a, v| a.max(v.abs()));
        if scale > 0.0 && scale.is_finite() {
            let mut m = self.m;
            for v in m.iter_mut() {
                *v /= scale;
            }
            Self { m }
        } else {
            *self
        }
    }
}

/// Solve `A x = b` for a small dense system by Gaussian
/// elimination with partial pivoting. `None` when singular
/// or non-finite.
fn solve_linear(a_in: &[Vec<f64>], b_in: &[f64]) -> Option<Vec<f64>> {
    let n = b_in.len();
    if n == 0 || a_in.len() != n || a_in.iter().any(|row| row.len() != n) {
        return None;
    }
    let mut a: Vec<Vec<f64>> = a_in.to_vec();
    let mut b: Vec<f64> = b_in.to_vec();
    if a.iter().flatten().chain(b.iter()).any(|v| !v.is_finite()) {
        return None;
    }
    for col in 0..n {
        let pivot = (col..n).max_by(|&r1, &r2| {
            a[r1][col]
                .abs()
                .partial_cmp(&a[r2][col].abs())
                .unwrap_or(Ordering::Equal)
        })?;
        if a[pivot][col].abs() < 1e-12 {
            return None;
        }
        a.swap(col, pivot);
        b.swap(col, pivot);
        let diag = a[col][col];
        for row in (col + 1)..n {
            let factor = a[row][col] / diag;
            if factor == 0.0 {
                continue;
            }
            for k in col..n {
                a[row][k] -= factor * a[col][k];
            }
            b[row] -= factor * b[col];
        }
    }
    let mut x = vec![0.0f64; n];
    for i in (0..n).rev() {
        let mut sum = b[i];
        for k in (i + 1)..n {
            sum -= a[i][k] * x[k];
        }
        x[i] = sum / a[i][i];
    }
    if x.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(x)
}

/// Hartley normalisation transform for a point set:
/// centroid to origin, mean distance to √2.
fn normalizer(points: &[(f64, f64)]) -> Option<(HomographyMatrix, Vec<(f64, f64)>)> {
    if points.is_empty() {
        return None;
    }
    let n = points.len() as f64;
    let (mut cx, mut cy) = (0.0f64, 0.0f64);
    for (i, p) in points.iter().enumerate() {
        cx += (p.0 - cx) / (i + 1) as f64;
        cy += (p.1 - cy) / (i + 1) as f64;
    }
    let mut mean_dist = 0.0f64;
    for (i, p) in points.iter().enumerate() {
        let d = (p.0 - cx).hypot(p.1 - cy);
        mean_dist += (d - mean_dist) / (i + 1) as f64;
    }
    let _ = n;
    if mean_dist == 0.0 || !mean_dist.is_finite() {
        return None;
    }
    let s = std::f64::consts::SQRT_2 / mean_dist;
    let t = HomographyMatrix {
        m: [s, 0.0, -s * cx, 0.0, s, -s * cy, 0.0, 0.0, 1.0],
    };
    let normalized = points
        .iter()
        .map(|p| ((p.0 - cx) * s, (p.1 - cy) * s))
        .collect();
    Some((t, normalized))
}

/// Estimate a homography from point correspondences
/// `src -> dst` by Hartley-normalised DLT (least squares
/// over all pairs, `h33 = 1`). Needs at least 4 pairs;
/// degenerate (collinear/coincident) sets are refused.
pub fn estimate_homography(pairs: &[((f64, f64), (f64, f64))]) -> Option<HomographyMatrix> {
    if pairs.len() < 4 || pairs.len() > MAX_CORRESPONDENCES {
        return None;
    }
    if pairs.iter().any(|(a, b)| {
        ![a.0, a.1, b.0, b.1]
            .iter()
            .all(|v| v.is_finite() && v.abs() <= 1.0e7)
    }) {
        return None;
    }
    let src: Vec<(f64, f64)> = pairs.iter().map(|p| p.0).collect();
    let dst: Vec<(f64, f64)> = pairs.iter().map(|p| p.1).collect();
    let (t_src, src_n) = normalizer(&src)?;
    let (t_dst, dst_n) = normalizer(&dst)?;
    // Normal equations for the 8 unknowns (h33 = 1).
    let mut ata = vec![vec![0.0f64; 8]; 8];
    let mut atb = vec![0.0f64; 8];
    for (&(x, y), &(u, v)) in src_n.iter().zip(dst_n.iter()) {
        let rows = [
            ([x, y, 1.0, 0.0, 0.0, 0.0, -u * x, -u * y], u),
            ([0.0, 0.0, 0.0, x, y, 1.0, -v * x, -v * y], v),
        ];
        for (row, rhs) in rows {
            for i in 0..8 {
                atb[i] += row[i] * rhs;
                for j in 0..8 {
                    ata[i][j] += row[i] * row[j];
                }
            }
        }
    }
    let h = solve_linear(&ata, &atb)?;
    let h_norm = HomographyMatrix {
        m: [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], 1.0],
    };
    // Denormalise: H = T_dst^-1 * H_norm * T_src.
    let result = t_dst.inverse()?.compose(&h_norm).compose(&t_src);
    let result = result.normalized();
    // A degenerate destination set (three collinear /
    // duplicate points) solves to a singular matrix
    // that does not map its own correspondences; the
    // DLT residual alone does not refuse it
    // (proof round 15).
    result.inverse()?;
    reprojection_error(&result, pairs)?;
    Some(result)
}

/// Mean reprojection error (pixels) of a homography over
/// correspondences; `None` when any point maps to the horizon.
pub fn reprojection_error(h: &HomographyMatrix, pairs: &[((f64, f64), (f64, f64))]) -> Option<f64> {
    if pairs.is_empty() || pairs.len() > MAX_CORRESPONDENCES {
        return None;
    }
    let mut sum = 0.0;
    for &(src, dst) in pairs {
        if ![src.0, src.1, dst.0, dst.1].iter().all(|v| v.is_finite()) {
            return None;
        }
        let (u, v) = h.apply(src.0, src.1)?;
        sum += ((u - dst.0).powi(2) + (v - dst.1).powi(2)).sqrt();
    }
    let mean = sum / pairs.len() as f64;
    if mean.is_finite() {
        Some(mean)
    } else {
        None
    }
}

/// RANSAC homography result.
#[derive(Clone, Debug, PartialEq)]
pub struct RansacHomography {
    pub homography: HomographyMatrix,
    /// Indices of inlier correspondences (error <= threshold).
    pub inliers: Vec<usize>,
    /// Mean reprojection error over the inliers.
    pub inlier_error: f64,
    /// Hypotheses actually evaluated.
    pub iterations: u32,
}

/// Seeded RANSAC homography: sample minimal 4-point sets,
/// score by inlier count at `threshold_px`, refit on the
/// best inlier set. Deterministic for a given seed.
/// `iterations` must be at most [`MAX_RANSAC_ITERATIONS`]
/// with `iterations * pairs.len()` within
/// [`MAX_RANSAC_WORK`] pair evaluations, else refused.
pub fn ransac_homography(
    pairs: &[((f64, f64), (f64, f64))],
    threshold_px: f64,
    iterations: u32,
    seed: u64,
) -> Option<RansacHomography> {
    if pairs.len() < 4 || pairs.len() > MAX_CORRESPONDENCES {
        return None;
    }
    if !threshold_px.is_finite() || threshold_px <= 0.0 || iterations == 0 {
        return None;
    }
    // Non-finite / oversized correspondences are hostile
    // input, not ordinary outliers to silently drop.
    if pairs.iter().any(|(a, b)| {
        ![a.0, a.1, b.0, b.1]
            .iter()
            .all(|v| v.is_finite() && v.abs() <= 1.0e7)
    }) {
        return None;
    }
    // Combined work cap: every hypothesis is scored over
    // all pairs, so bound the product, not just each factor
    // (100k iterations x 65,536 pairs would otherwise be
    // ~6.5B evaluations). Refuse rather than silently
    // evaluating fewer hypotheses than requested.
    if iterations > MAX_RANSAC_ITERATIONS
        || (iterations as u64).saturating_mul(pairs.len() as u64) > MAX_RANSAC_WORK
    {
        return None;
    }
    let mut rng = Rng::new(seed);
    let mut best: Option<(HomographyMatrix, Vec<usize>)> = None;
    let mut evaluated = 0u32;
    for _ in 0..iterations {
        // Sample 4 distinct indices.
        let mut sample: Vec<usize> = Vec::with_capacity(4);
        let mut guard = 0;
        while sample.len() < 4 && guard < 64 {
            guard += 1;
            let idx = rng.below(pairs.len());
            if !sample.contains(&idx) {
                sample.push(idx);
            }
        }
        if sample.len() < 4 {
            continue;
        }
        let subset: Vec<((f64, f64), (f64, f64))> = sample.iter().map(|&i| pairs[i]).collect();
        let Some(h) = estimate_homography(&subset) else {
            continue;
        };
        evaluated += 1;
        let mut inliers = Vec::new();
        for (i, &(src, dst)) in pairs.iter().enumerate() {
            if let Some((u, v)) = h.apply(src.0, src.1) {
                let err = ((u - dst.0).powi(2) + (v - dst.1).powi(2)).sqrt();
                if err <= threshold_px {
                    inliers.push(i);
                }
            }
        }
        let better = match &best {
            None => true,
            Some((_, current)) => inliers.len() > current.len(),
        };
        if better {
            let all = inliers.len() == pairs.len();
            best = Some((h, inliers));
            if all {
                break;
            }
        }
    }
    let (_h, inliers) = best?;
    if inliers.len() < 4 {
        return None;
    }
    // Refit on inliers for the final model. The reported
    // inliers/error must describe the refined model, and
    // a failed refit is a refusal, not a fallback model
    // with an infinite "mean error" inside a Some
    // (proof round 15).
    let inlier_pairs: Vec<((f64, f64), (f64, f64))> = inliers.iter().map(|&i| pairs[i]).collect();
    let refined = estimate_homography(&inlier_pairs)?;
    let mut refined_inliers = Vec::new();
    for (i, &(src, dst)) in pairs.iter().enumerate() {
        if let Some((u, v)) = refined.apply(src.0, src.1) {
            let err = ((u - dst.0).powi(2) + (v - dst.1).powi(2)).sqrt();
            if err <= threshold_px {
                refined_inliers.push(i);
            }
        }
    }
    if refined_inliers.len() < 4 {
        return None;
    }
    let refined_pairs: Vec<((f64, f64), (f64, f64))> =
        refined_inliers.iter().map(|&i| pairs[i]).collect();
    let error = reprojection_error(&refined, &refined_pairs)?;
    Some(RansacHomography {
        homography: refined,
        inliers: refined_inliers,
        inlier_error: error,
        iterations: evaluated,
    })
}

/// Output bounds plan for warping a `width` x `height` frame
/// by a homography: transformed corner extent, the integer
/// offset to add, and the output size (capped).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WarpBounds {
    pub offset_x: i32,
    pub offset_y: i32,
    pub width: u32,
    pub height: u32,
}

/// Plan warp output bounds; `None` when a corner maps to the
/// horizon, the extent exceeds panorama caps, or the min
/// corner sits so far from the origin that the `i32` offset
/// (and the callers' arithmetic on it) could overflow — a
/// huge pure translation has a tiny extent but no usable
/// offset, so size caps alone do not bound it.
pub fn warp_bounds(h: &HomographyMatrix, width: u32, height: u32) -> Option<WarpBounds> {
    if width == 0 || height == 0 {
        return None;
    }
    let corners = [
        (0.0, 0.0),
        (width as f64 - 1.0, 0.0),
        (width as f64 - 1.0, height as f64 - 1.0),
        (0.0, height as f64 - 1.0),
    ];
    // The horizon line must not cross the frame: corner
    // w values of differing sign mean the true extent is
    // unbounded and corner-only bounds would report a
    // folded output (proof round 15).
    let scale =
        h.m.iter()
            .fold(0.0f64, |a, v| a.max(v.abs()))
            .log2()
            .floor()
            .exp2();
    if scale == 0.0 || h.m.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let ws: Vec<f64> = corners
        .iter()
        .map(|&(x, y)| (h.m[6] * x + h.m[7] * y + h.m[8]) / scale)
        .collect();
    if ws.iter().any(|&w| w == 0.0) || (ws.iter().any(|&w| w > 0.0) && ws.iter().any(|&w| w < 0.0))
    {
        return None;
    }
    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for (x, y) in corners {
        let (u, v) = h.apply(x, y)?;
        min_x = min_x.min(u);
        min_y = min_y.min(v);
        max_x = max_x.max(u);
        max_y = max_y.max(v);
    }
    let out_w = (max_x - min_x).ceil() + 1.0;
    let out_h = (max_y - min_y).ceil() + 1.0;
    if !(1.0..=MAX_PANORAMA_DIM as f64).contains(&out_w)
        || !(1.0..=MAX_PANORAMA_DIM as f64).contains(&out_h)
    {
        return None;
    }
    if out_w * out_h > MAX_PANORAMA_PIXELS as f64 {
        return None;
    }
    // Origin cap: keep the offset far enough inside i32
    // that adding/subtracting any in-bounds coordinate
    // (0..MAX_PANORAMA_DIM) or negating it can never
    // overflow. Checked in f64 before the cast, which
    // would otherwise saturate silently.
    let offset_limit = i32::MAX as f64 - MAX_PANORAMA_DIM as f64 - 1.0;
    let offset_x = -min_x.floor();
    let offset_y = -min_y.floor();
    if !(-offset_limit..=offset_limit).contains(&offset_x)
        || !(-offset_limit..=offset_limit).contains(&offset_y)
    {
        return None;
    }
    Some(WarpBounds {
        offset_x: offset_x as i32,
        offset_y: offset_y as i32,
        width: out_w as u32,
        height: out_h as u32,
    })
}

/// Warp a canvas by a homography into the planned bounds
/// (inverse mapping, bilinear). Uncovered pixels are
/// transparent.
pub fn warp_homography(canvas: &Canvas, h: &HomographyMatrix) -> Option<Canvas> {
    checked(canvas, MAX_LEAP14_PIXELS)?;
    let bounds = warp_bounds(h, canvas.width, canvas.height)?;
    let inverse = h.inverse()?;
    let mut pixels = vec![0u32; bounds.width as usize * bounds.height as usize];
    for y in 0..bounds.height as i32 {
        for x in 0..bounds.width as i32 {
            // i64 so the offset subtraction cannot overflow
            // even at the edge of the accepted offset range.
            let (u, v) = (
                x as i64 - bounds.offset_x as i64,
                y as i64 - bounds.offset_y as i64,
            );
            if let Some((sx, sy)) = inverse.apply(u as f64, v as f64) {
                if let Some(c) = sample_bilinear(canvas, sx as f32, sy as f32) {
                    pixels[y as usize * bounds.width as usize + x as usize] = pack_premultiplied(c);
                }
            }
        }
    }
    Canvas::from_pixels(bounds.width, bounds.height, pixels)
}

/// Projection surface for panorama warping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Projection {
    /// Cylindrical: `x' = f * atan((x-cx)/f)`,
    /// `y' = f * (y-cy) / sqrt((x-cx)^2 + f^2)`.
    Cylindrical,
    /// Spherical: longitude/latitude about the centre.
    Spherical,
}

/// Forward-map a pixel through a projection (relative to the
/// image centre, focal length `focal_px`).
pub fn project_point(
    projection: Projection,
    x: f64,
    y: f64,
    centre: (f64, f64),
    focal_px: f64,
) -> Option<(f64, f64)> {
    // Canvas-scale magnitudes only: extreme finite
    // inputs overflowed dx/dy and the focal products
    // into NaN/inf inside a Some (proof round 15).
    if ![x, y, centre.0, centre.1]
        .iter()
        .all(|v| v.is_finite() && v.abs() <= 1.0e7)
        || !focal_px.is_finite()
        || focal_px <= 0.0
        || focal_px > 1.0e7
    {
        return None;
    }
    let dx = x - centre.0;
    let dy = y - centre.1;
    let denom = dx.hypot(focal_px);
    let out = match projection {
        Projection::Cylindrical => {
            let u = focal_px * (dx / focal_px).atan();
            let v = focal_px * (dy / denom);
            (centre.0 + u, centre.1 + v)
        }
        Projection::Spherical => {
            let lon = (dx / focal_px).atan();
            let lat = (dy / denom).atan();
            (centre.0 + focal_px * lon, centre.1 + focal_px * lat)
        }
    };
    if out.0.is_finite() && out.1.is_finite() {
        Some(out)
    } else {
        None
    }
}

/// Warp a canvas onto a cylindrical/spherical surface (the
/// classic panorama pre-warp so overlapping frames differ by
/// near-translation). Output keeps the input size; uncovered
/// pixels are transparent.
pub fn warp_projection(canvas: &Canvas, projection: Projection, focal_px: f32) -> Option<Canvas> {
    let (w, h, n) = checked(canvas, MAX_LEAP14_PIXELS)?;
    if !focal_px.is_finite() || focal_px <= 0.0 || focal_px > 1.0e6 {
        return None;
    }
    let focal = focal_px as f64;
    let centre = ((w as f64 - 1.0) / 2.0, (h as f64 - 1.0) / 2.0);
    let mut pixels = vec![0u32; n];
    for y in 0..h {
        for x in 0..w {
            // Inverse map: undo the projection analytically.
            let u = x as f64 - centre.0;
            let v = y as f64 - centre.1;
            let (sx, sy) = match projection {
                Projection::Cylindrical => {
                    // Same longitude guard as Spherical:
                    // tan periodicity otherwise wraps the
                    // image into columns outside the
                    // forward projection's range.
                    if (u / focal).abs() >= std::f64::consts::FRAC_PI_2 {
                        continue;
                    }
                    let dx = focal * (u / focal).tan();
                    let dy = v * (dx * dx + focal * focal).sqrt() / focal;
                    (centre.0 + dx, centre.1 + dy)
                }
                Projection::Spherical => {
                    let lon = u / focal;
                    let lat = v / focal;
                    if lon.abs() >= std::f64::consts::FRAC_PI_2
                        || lat.abs() >= std::f64::consts::FRAC_PI_2
                    {
                        continue;
                    }
                    let dx = focal * lon.tan();
                    let dy = lat.tan() * (dx * dx + focal * focal).sqrt();
                    (centre.0 + dx, centre.1 + dy)
                }
            };
            if let Some(c) = sample_bilinear(canvas, sx as f32, sy as f32) {
                pixels[y * w + x] = pack_premultiplied(c);
            }
        }
    }
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

/// Stitch two frames: `moving` is mapped into `reference`
/// coordinates by `h_moving_to_ref`; the output covers the
/// union, feather-blending the overlap by distance to each
/// frame's border. Returns the panorama and its bounds plan
/// relative to the reference frame.
pub fn stitch_pair(
    reference: &Canvas,
    moving: &Canvas,
    h_moving_to_ref: &HomographyMatrix,
) -> Option<(Canvas, WarpBounds)> {
    checked(reference, MAX_LEAP14_PIXELS)?;
    checked(moving, MAX_LEAP14_PIXELS)?;
    let moving_bounds = warp_bounds(h_moving_to_ref, moving.width, moving.height)?;
    // Union of reference rect (0,0,rw,rh) and warped moving,
    // in i64: negating/adding the i32 offset cannot overflow
    // here even at the edge of the accepted offset range.
    let min_x = (-(moving_bounds.offset_x as i64)).min(0);
    let min_y = (-(moving_bounds.offset_y as i64)).min(0);
    let max_x =
        (reference.width as i64).max(-(moving_bounds.offset_x as i64) + moving_bounds.width as i64);
    let max_y = (reference.height as i64)
        .max(-(moving_bounds.offset_y as i64) + moving_bounds.height as i64);
    let (out_w64, out_h64) = (max_x - min_x, max_y - min_y);
    if out_w64 <= 0
        || out_h64 <= 0
        || out_w64 > MAX_PANORAMA_DIM as i64
        || out_h64 > MAX_PANORAMA_DIM as i64
        || out_w64 as u64 * out_h64 as u64 > MAX_PANORAMA_PIXELS as u64
    {
        return None;
    }
    // Output fits the panorama caps and the union includes
    // the reference origin, so the min corner is within one
    // output extent of zero and casts back to i32 safely.
    let (out_w, out_h) = (out_w64 as u32, out_h64 as u32);
    let (min_x, min_y) = (min_x as i32, min_y as i32);
    let inverse = h_moving_to_ref.inverse()?;
    let border_weight = |x: f64, y: f64, w: u32, h: u32| -> f64 {
        let d = x.min(y).min(w as f64 - 1.0 - x).min(h as f64 - 1.0 - y);
        (d + 1.0).clamp(0.0, 64.0)
    };
    let mut pixels = vec![0u32; out_w as usize * out_h as usize];
    for oy in 0..out_h as i32 {
        for ox in 0..out_w as i32 {
            let (rx, ry) = (ox + min_x, oy + min_y); // reference coords
            let ref_sample = sample_bilinear(reference, rx as f32, ry as f32);
            let mov_sample = inverse.apply(rx as f64, ry as f64).and_then(|(sx, sy)| {
                sample_bilinear(moving, sx as f32, sy as f32).map(|c| (c, sx, sy))
            });
            let idx = oy as usize * out_w as usize + ox as usize;
            pixels[idx] = match (ref_sample, mov_sample) {
                (Some(a), Some((b, sx, sy))) => {
                    let wa = border_weight(rx as f64, ry as f64, reference.width, reference.height);
                    let wb = border_weight(sx, sy, moving.width, moving.height);
                    let total = wa + wb;
                    let mut c = [0.0f32; 4];
                    for ch in 0..4 {
                        c[ch] = ((a[ch] as f64 * wa + b[ch] as f64 * wb) / total) as f32;
                    }
                    pack_premultiplied(c)
                }
                (Some(a), None) => pack_premultiplied(a),
                (None, Some((b, _, _))) => pack_premultiplied(b),
                (None, None) => 0,
            };
        }
    }
    let bounds = WarpBounds {
        offset_x: -min_x,
        offset_y: -min_y,
        width: out_w,
        height: out_h,
    };
    Some((Canvas::from_pixels(out_w, out_h, pixels)?, bounds))
}

// ---------------------------------------------------------------------
// 6. Efros-Leung texture quilting with minimum-error boundary cuts
// ---------------------------------------------------------------------

/// Minimum-error vertical boundary cut through an error
/// surface (`width` x `height`, row-major): the DP path from
/// top row to bottom row minimising total error, moving at
/// most one column per row. Returns the column per row.
pub fn min_error_cut_vertical(error: &[f64], width: usize, height: usize) -> Option<Vec<usize>> {
    if width == 0 || height == 0 || error.len() != width.checked_mul(height)? {
        return None;
    }
    if error.len() > MAX_QUILT_PIXELS || error.iter().any(|v| !v.is_finite() || *v < 0.0) {
        return None;
    }
    let mut cost = error.to_vec();
    let mut parent = vec![0usize; width * height];
    for y in 1..height {
        for x in 0..width {
            let mut best_x = x;
            let mut best = cost[(y - 1) * width + x];
            if x > 0 && cost[(y - 1) * width + x - 1] < best {
                best = cost[(y - 1) * width + x - 1];
                best_x = x - 1;
            }
            if x + 1 < width && cost[(y - 1) * width + x + 1] < best {
                best = cost[(y - 1) * width + x + 1];
                best_x = x + 1;
            }
            cost[y * width + x] += best;
            parent[y * width + x] = best_x;
        }
    }
    let mut x = (0..width).min_by(|&a, &b| {
        cost[(height - 1) * width + a]
            .partial_cmp(&cost[(height - 1) * width + b])
            .unwrap_or(Ordering::Equal)
    })?;
    let mut path = vec![0usize; height];
    for y in (0..height).rev() {
        path[y] = x;
        x = parent[y * width + x];
    }
    Some(path)
}

/// Minimum-error horizontal boundary cut: row per column.
pub fn min_error_cut_horizontal(error: &[f64], width: usize, height: usize) -> Option<Vec<usize>> {
    if width == 0 || height == 0 || error.len() != width.checked_mul(height)? {
        return None;
    }
    // Transpose and reuse the vertical DP.
    let mut transposed = vec![0.0f64; error.len()];
    for y in 0..height {
        for x in 0..width {
            transposed[x * height + y] = error[y * width + x];
        }
    }
    min_error_cut_vertical(&transposed, height, width)
}

/// Quilting parameters (Efros–Leung 2001).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QuiltSpec {
    pub output_width: u32,
    pub output_height: u32,
    /// Square block side sampled from the texture.
    pub block: u32,
    /// Overlap width between neighbouring blocks.
    pub overlap: u32,
    /// Candidate tolerance: blocks within
    /// `(1 + tolerance) * best_error` are eligible for the
    /// seeded random choice.
    pub tolerance: f32,
    pub seed: u64,
}

impl Default for QuiltSpec {
    fn default() -> Self {
        Self {
            output_width: 128,
            output_height: 128,
            block: 32,
            overlap: 8,
            tolerance: 0.1,
            seed: 1,
        }
    }
}

/// Quilting outcome summary.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QuiltReport {
    pub blocks_placed: usize,
    /// Mean overlap SSD (per pixel, premultiplied RGBA) of chosen blocks.
    pub mean_overlap_error: f64,
}

/// Synthesise a texture by Efros–Leung quilting: place blocks
/// in raster order, search the sample exhaustively for blocks
/// whose overlap region matches what is already placed, pick
/// seeded-randomly among near-best candidates, and composite
/// through a minimum-error boundary cut so seams hide where
/// the two blocks already agree.
pub fn quilt_texture(sample: &Canvas, spec: QuiltSpec) -> Option<(Canvas, QuiltReport)> {
    let (sw, sh, _) = checked(sample, MAX_LEAP14_PIXELS)?;
    let (ow, oh) = (spec.output_width as usize, spec.output_height as usize);
    if ow == 0
        || oh == 0
        || spec.output_width > MAX_CANVAS_DIM
        || spec.output_height > MAX_CANVAS_DIM
        || ow.checked_mul(oh)? > MAX_QUILT_PIXELS
    {
        return None;
    }
    // Spec fields refuse instead of being silently
    // rewritten into a different quilting (proof17).
    if spec.block < 2 || spec.block > MAX_QUILT_BLOCK {
        return None;
    }
    let block = spec.block as usize;
    if block > sw || block > sh {
        return None;
    }
    if spec.overlap == 0 || spec.overlap as usize >= block {
        return None;
    }
    let overlap = spec.overlap as usize;
    if !(0.0..=10.0).contains(&spec.tolerance) {
        return None;
    }
    let tolerance = spec.tolerance as f64;
    // Candidate search work cap: positions * blocks placed
    // * block area. The inner scan visits the whole
    // block x block square for every candidate (only the
    // overlap strip scores, but every cell is visited), so
    // omitting the block area would understate the real
    // work by up to MAX_QUILT_BLOCK^2.
    let positions_x = sw - block + 1;
    let positions_y = sh - block + 1;
    let step = block - overlap;
    let blocks_x = ow.div_ceil(step);
    let blocks_y = oh.div_ceil(step);
    let work = (positions_x as u64)
        .checked_mul(positions_y as u64)?
        .checked_mul(blocks_x as u64)?
        .checked_mul(blocks_y as u64)?
        .checked_mul(block as u64)?
        .checked_mul(block as u64)?;
    if work > MAX_QUILT_WORK {
        return None;
    }
    // Premultiplied RGBA: discarding alpha resurrects
    // transparent sample pixels as opaque (proof17).
    let sample_rgb: Vec<[f64; 4]> = sample
        .pixels
        .iter()
        .map(|&p| {
            let a = alpha(p) as f64 / 255.0;
            let c = rgb(p);
            [c[0] as f64 * a, c[1] as f64 * a, c[2] as f64 * a, a]
        })
        .collect();
    let mut out: Vec<Option<[f64; 4]>> = vec![None; ow * oh];
    let mut rng = Rng::new(spec.seed);
    let mut placed = 0usize;
    let mut error_sum = 0.0f64;
    let mut error_blocks = 0usize;
    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let ox = bx * step;
            let oy = by * step;
            // Score every candidate block by overlap SSD
            // against already-placed output.
            let mut scores: Vec<(f64, usize, usize)> =
                Vec::with_capacity(positions_x * positions_y);
            for sy in 0..positions_y {
                for sx in 0..positions_x {
                    let (mut ssd, mut count) = (0.0f64, 0usize);
                    for y in 0..block {
                        let yy = oy + y;
                        if yy >= oh {
                            break;
                        }
                        for x in 0..block {
                            let xx = ox + x;
                            if xx >= ow {
                                break;
                            }
                            if let Some(existing) = out[yy * ow + xx] {
                                let cand = sample_rgb[(sy + y) * sw + (sx + x)];
                                for ch in 0..4 {
                                    let d = existing[ch] - cand[ch];
                                    ssd += d * d;
                                }
                                count += 1;
                            }
                        }
                    }
                    let score = if count > 0 { ssd / count as f64 } else { 0.0 };
                    scores.push((score, sx, sy));
                }
            }
            let best = scores.iter().map(|s| s.0).fold(f64::INFINITY, f64::min);
            let eligible: Vec<&(f64, usize, usize)> = scores
                .iter()
                .filter(|s| s.0 <= best * (1.0 + tolerance) + 1e-12)
                .collect();
            let chosen = eligible[rng.below(eligible.len())];
            let (score, sx, sy) = *chosen;
            if bx > 0 || by > 0 {
                error_sum += score;
                error_blocks += 1;
            }
            // Composite through min-error cuts: vertical cut
            // in the left overlap, horizontal in the top.
            let mut take_new = vec![true; block * block];
            if bx > 0 {
                let mut err = vec![0.0f64; overlap * block];
                for y in 0..block {
                    for x in 0..overlap {
                        let (xx, yy) = (ox + x, oy + y);
                        let e = if xx < ow && yy < oh {
                            match out[yy * ow + xx] {
                                Some(existing) => {
                                    let cand = sample_rgb[(sy + y) * sw + (sx + x)];
                                    (0..4)
                                        .map(|ch| {
                                            let d = existing[ch] - cand[ch];
                                            d * d
                                        })
                                        .sum()
                                }
                                None => 0.0,
                            }
                        } else {
                            0.0
                        };
                        err[y * overlap + x] = e;
                    }
                }
                if let Some(cut) = min_error_cut_vertical(&err, overlap, block) {
                    for y in 0..block {
                        for x in 0..overlap {
                            if x < cut[y] {
                                take_new[y * block + x] = false;
                            }
                        }
                    }
                }
            }
            if by > 0 {
                let mut err = vec![0.0f64; block * overlap];
                for y in 0..overlap {
                    for x in 0..block {
                        let (xx, yy) = (ox + x, oy + y);
                        let e = if xx < ow && yy < oh {
                            match out[yy * ow + xx] {
                                Some(existing) => {
                                    let cand = sample_rgb[(sy + y) * sw + (sx + x)];
                                    (0..4)
                                        .map(|ch| {
                                            let d = existing[ch] - cand[ch];
                                            d * d
                                        })
                                        .sum()
                                }
                                None => 0.0,
                            }
                        } else {
                            0.0
                        };
                        err[y * block + x] = e;
                    }
                }
                if let Some(cut) = min_error_cut_horizontal(&err, block, overlap) {
                    for x in 0..block {
                        for y in 0..overlap {
                            if y < cut[x] {
                                take_new[y * block + x] = false;
                            }
                        }
                    }
                }
            }
            for y in 0..block {
                let yy = oy + y;
                if yy >= oh {
                    break;
                }
                for x in 0..block {
                    let xx = ox + x;
                    if xx >= ow {
                        break;
                    }
                    if take_new[y * block + x] || out[yy * ow + xx].is_none() {
                        out[yy * ow + xx] = Some(sample_rgb[(sy + y) * sw + (sx + x)]);
                    }
                }
            }
            placed += 1;
        }
    }
    let pixels: Vec<u32> = out
        .iter()
        .map(|p| match p {
            Some(c) => pack_premultiplied([c[0] as f32, c[1] as f32, c[2] as f32, c[3] as f32]),
            None => 0,
        })
        .collect();
    let report = QuiltReport {
        blocks_placed: placed,
        mean_overlap_error: if error_blocks > 0 {
            error_sum / error_blocks as f64
        } else {
            0.0
        },
    };
    Some((
        Canvas::from_pixels(spec.output_width, spec.output_height, pixels)?,
        report,
    ))
}

// ---------------------------------------------------------------------
// 7. Depth from defocus
// ---------------------------------------------------------------------

/// Thin-lens defocus model parameters. Blur sigma grows with
/// distance from the focal plane; the mapping here is the
/// standard first-order model
/// `sigma = aperture * |1 - focus_depth / depth| * scale`,
/// inverted per pixel. Depths are in arbitrary scene units.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DefocusModel {
    /// Depth that is in focus (sigma = 0).
    pub focus_depth: f64,
    /// Aperture factor: sigma per unit relative defocus.
    pub aperture: f64,
    /// Sigma of the known extra blur between the pair (the
    /// blurred frame is the sharp frame convolved with a
    /// Gaussian of this sigma at the focal plane; scene
    /// defocus adds in quadrature).
    pub pair_sigma: f64,
}

impl Default for DefocusModel {
    fn default() -> Self {
        Self {
            focus_depth: 1.0,
            aperture: 4.0,
            pair_sigma: 1.5,
        }
    }
}

/// Depth-from-defocus result.
#[derive(Clone, Debug, PartialEq)]
pub struct DefocusDepth {
    pub width: u32,
    pub height: u32,
    /// Estimated scene blur sigma per pixel.
    pub sigma: Vec<f32>,
    /// Relative depth per pixel (same units as
    /// `focus_depth`); the nearer/farther ambiguity is
    /// resolved toward the far side unless `near_side` was
    /// requested — see [`depth_from_defocus`].
    pub depth: Vec<f32>,
    /// Confidence `0..=1` from local gradient strength:
    /// textureless pixels cannot support a blur estimate.
    pub confidence: Vec<f32>,
}

impl DefocusDepth {
    /// Mean depth over pixels with confidence above `floor`.
    pub fn mean_depth(&self, floor: f32) -> Option<f32> {
        let mut sum = 0.0f64;
        let mut count = 0usize;
        for (d, c) in self.depth.iter().zip(self.confidence.iter()) {
            if *c >= floor && d.is_finite() {
                sum += *d as f64;
                count += 1;
            }
        }
        if count == 0 {
            None
        } else {
            Some((sum / count as f64) as f32)
        }
    }
    /// Depth visualised as greyscale (near = bright),
    /// normalised over confident pixels.
    pub fn depth_canvas(&self) -> Option<Canvas> {
        let confident: Vec<f32> = self
            .depth
            .iter()
            .zip(self.confidence.iter())
            .filter(|(_, &c)| c > 0.1)
            .map(|(&d, _)| d)
            .collect();
        if confident.is_empty() {
            return None;
        }
        let lo = confident.iter().copied().fold(f32::INFINITY, f32::min);
        let hi = confident.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let span = (hi - lo).max(1e-6);
        let pixels = self
            .depth
            .iter()
            .map(|&d| {
                let t = 1.0 - ((d - lo) / span).clamp(0.0, 1.0);
                pack(0xff, [t, t, t])
            })
            .collect();
        Canvas::from_pixels(self.width, self.height, pixels)
    }
}

fn gradient_magnitude(field: &[f64], w: usize, h: usize) -> Vec<f64> {
    let mut out = vec![0.0f64; w * h];
    for y in 0..h {
        for x in 0..w {
            let gx = if x > 0 && x + 1 < w {
                (field[y * w + x + 1] - field[y * w + x - 1]) / 2.0
            } else if x + 1 < w {
                field[y * w + x + 1] - field[y * w + x]
            } else if x > 0 {
                field[y * w + x] - field[y * w + x - 1]
            } else {
                0.0
            };
            let gy = if y > 0 && y + 1 < h {
                (field[(y + 1) * w + x] - field[(y - 1) * w + x]) / 2.0
            } else if y + 1 < h {
                field[(y + 1) * w + x] - field[y * w + x]
            } else if y > 0 {
                field[y * w + x] - field[(y - 1) * w + x]
            } else {
                0.0
            };
            out[y * w + x] = (gx * gx + gy * gy).sqrt();
        }
    }
    out
}

fn box_blur_field(field: &[f64], w: usize, h: usize, radius: usize) -> Vec<f64> {
    let mut out = vec![0.0f64; w * h];
    for y in 0..h {
        for x in 0..w {
            let (mut sum, mut count) = (0.0, 0usize);
            for dy in -(radius as i32)..=(radius as i32) {
                for dx in -(radius as i32)..=(radius as i32) {
                    let nx = x as i32 + dx;
                    let ny = y as i32 + dy;
                    if nx >= 0 && ny >= 0 && nx < w as i32 && ny < h as i32 {
                        sum += field[ny as usize * w + nx as usize];
                        count += 1;
                    }
                }
            }
            out[y * w + x] = sum / count.max(1) as f64;
        }
    }
    out
}

/// Estimate relative depth from a sharp/blurred pair of the
/// same scene (e.g. two apertures). For a step edge blurred
/// by Gaussian sigma, gradient magnitude scales as
/// `1/sigma`, so the gradient ratio between the frames —
/// locally pooled for stability — estimates the relative
/// blur; the model then maps sigma to depth. `near_side`
/// resolves the front/back-of-focus ambiguity.
pub fn depth_from_defocus(
    sharp: &Canvas,
    blurred: &Canvas,
    model: DefocusModel,
    near_side: bool,
) -> Option<DefocusDepth> {
    let (w, h, n) = checked(sharp, MAX_LEAP14_PIXELS)?;
    let (w2, h2, _) = checked(blurred, MAX_LEAP14_PIXELS)?;
    if w != w2 || h != h2 {
        return None;
    }
    if !model.focus_depth.is_finite()
        || model.focus_depth <= 0.0
        || !model.aperture.is_finite()
        || model.aperture <= 0.0
        || !model.pair_sigma.is_finite()
        || model.pair_sigma <= 0.0
    {
        return None;
    }
    let sharp_field: Vec<f64> = sharp.pixels.iter().map(|&p| luma(p) as f64).collect();
    let blurred_field: Vec<f64> = blurred.pixels.iter().map(|&p| luma(p) as f64).collect();
    let g_sharp = gradient_magnitude(&sharp_field, w, h);
    let g_blurred = gradient_magnitude(&blurred_field, w, h);
    // Pool gradient energy locally (5x5) before ratioing:
    // per-pixel ratios are noise-dominated.
    let pool = |g: &[f64]| {
        let squared: Vec<f64> = g.iter().map(|v| v * v).collect();
        box_blur_field(&squared, w, h, 3)
    };
    let e_sharp = pool(&g_sharp);
    let e_blurred = pool(&g_blurred);
    let mut sigma = vec![0.0f32; n];
    let mut depth = vec![0.0f32; n];
    let mut confidence = vec![0.0f32; n];
    for i in 0..n {
        // Gradient energy ratio for step-edge content:
        // a Gaussian-blurred step has gradient peak ~1/sigma
        // spread over ~sigma pixels, so pooled gradient
        // energy scales as 1/sigma and
        // E_blurred / E_sharp ~ sigma_scene /
        // sqrt(sigma_scene^2 + pair_sigma^2).
        // A blurred frame with MORE gradient energy than
        // the sharp frame contradicts the pair (swapped
        // arguments): no-evidence, not maximum blur at
        // high confidence (proof round 13).
        let contradictory = e_sharp[i] > 1e-12 && e_blurred[i] > e_sharp[i] * 1.05;
        let ratio = if e_sharp[i] > 1e-12 {
            (e_blurred[i] / e_sharp[i]).clamp(0.0, 1.0)
        } else {
            1.0
        };
        // ratio = s / sqrt(s^2 + p^2)
        //   =>  s^2 = ratio^2 p^2 / (1 - ratio^2)
        let s2 = if ratio >= 0.999 {
            // Essentially no extra blur: scene already very
            // blurred relative to the pair sigma, or flat.
            64.0
        } else {
            ratio * ratio * model.pair_sigma * model.pair_sigma / (1.0 - ratio * ratio)
        };
        // Textureless pixels carry no blur information:
        // report sigma 0 at zero confidence rather than a
        // spurious large value from a 0/0 ratio.
        let s = if e_sharp[i] <= 1e-10 || contradictory {
            0.0
        } else {
            s2.sqrt().min(32.0)
        };
        sigma[i] = s as f32;
        // Invert sigma = aperture * |1 - focus/depth|.
        let rel = (s / model.aperture).min(0.999);
        let d = if near_side {
            model.focus_depth / (1.0 + rel)
        } else {
            model.focus_depth / (1.0 - rel)
        };
        depth[i] = d as f32;
        // Confidence from sharp-frame gradient energy.
        confidence[i] = if contradictory {
            0.0
        } else {
            (e_sharp[i] / (e_sharp[i] + 1e-4)).clamp(0.0, 1.0) as f32
        };
    }
    Some(DefocusDepth {
        width: sharp.width,
        height: sharp.height,
        sigma,
        depth,
        confidence,
    })
}

/// Forward defocus model: blur sigma at a scene depth.
pub fn defocus_sigma(model: DefocusModel, depth: f64) -> Option<f64> {
    if !depth.is_finite()
        || depth <= 0.0
        || !model.focus_depth.is_finite()
        || model.focus_depth <= 0.0
        || !model.aperture.is_finite()
        || model.aperture < 0.0
    {
        return None;
    }
    Some(model.aperture * (1.0 - model.focus_depth / depth).abs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canvas_from(w: u32, h: u32, mut f: impl FnMut(u32, u32) -> u32) -> Canvas {
        let mut pixels = Vec::new();
        for y in 0..h {
            for x in 0..w {
                pixels.push(f(x, y));
            }
        }
        Canvas::from_pixels(w, h, pixels).unwrap()
    }

    fn grey(v: u32) -> u32 {
        let v = v.min(255);
        0xFF00_0000 | (v << 16) | (v << 8) | v
    }

    // --- wavelets ---

    #[test]
    fn dwt_1d_round_trip_both_families() {
        let signal: Vec<f64> = (0..64)
            .map(|i| (i as f64 * 0.3).sin() + i as f64 / 64.0)
            .collect();
        for kind in [WaveletKind::Haar, WaveletKind::Daubechies4] {
            let (a, d) = dwt_1d(&signal, kind).unwrap();
            assert_eq!(a.len(), 32);
            // Parseval: orthonormal transform preserves energy.
            let e_in: f64 = signal.iter().map(|v| v * v).sum();
            let e_out: f64 = a.iter().chain(d.iter()).map(|v| v * v).sum();
            assert!((e_in - e_out).abs() < 1e-9, "{kind:?}");
            let back = idwt_1d(&a, &d, kind).unwrap();
            for (x, y) in signal.iter().zip(back.iter()) {
                assert!((x - y).abs() < 1e-10, "{kind:?}");
            }
        }
    }

    #[test]
    fn dwt_haar_constant_signal_has_no_detail() {
        let (a, d) = dwt_1d(&[3.0; 8], WaveletKind::Haar).unwrap();
        assert!(d.iter().all(|v| v.abs() < 1e-12));
        assert!(a
            .iter()
            .all(|v| (v - 3.0 * std::f64::consts::SQRT_2).abs() < 1e-12));
    }

    #[test]
    fn dwt_2d_round_trip_odd_size() {
        let (w, h) = (37u32, 23u32);
        let field: Vec<f64> = (0..w * h)
            .map(|i| ((i % w) as f64 / w as f64) + ((i / w) as f64).sin())
            .collect();
        for kind in [WaveletKind::Haar, WaveletKind::Daubechies4] {
            let decomp = dwt_2d(&field, w, h, kind, 3).unwrap();
            assert_eq!(decomp.levels, 3);
            assert_eq!(decomp.padded_width % 8, 0);
            let back = idwt_2d(&decomp).unwrap();
            assert_eq!(back.len(), field.len());
            for (x, y) in field.iter().zip(back.iter()) {
                assert!((x - y).abs() < 1e-9, "{kind:?}");
            }
            let details = decomp.detail_energies();
            assert_eq!(details.len(), 3);
            let total = decomp.energy();
            let sum = decomp.approx_energy() + details.iter().sum::<f64>();
            assert!((total - sum).abs() < 1e-6);
        }
    }

    #[test]
    fn dwt_rejects_hostile_input() {
        assert!(dwt_1d(&[1.0, 2.0, 3.0], WaveletKind::Haar).is_none());
        assert!(dwt_1d(&[], WaveletKind::Haar).is_none());
        assert!(dwt_1d(&[f64::NAN, 0.0], WaveletKind::Haar).is_none());
        assert!(dwt_2d(&[0.0; 5], 2, 2, WaveletKind::Haar, 1).is_none());
        assert!(dwt_2d(&[f64::INFINITY; 4], 2, 2, WaveletKind::Haar, 1).is_none());
        assert_eq!(max_wavelet_levels(1, 100), 0);
        assert_eq!(max_wavelet_levels(64, 32), 5);
        let mut bad = dwt_2d(&[1.0; 16], 4, 4, WaveletKind::Haar, 2).unwrap();
        bad.coeffs.pop();
        assert!(idwt_2d(&bad).is_none());
    }

    #[test]
    fn wavelet_accessors_refuse_hostile_geometry() {
        // Pub fields let a caller hand-build geometry that
        // dwt_2d would never produce. The accessors must
        // validate against coeffs.len() instead of trusting
        // levels/padded dims for capacities and loop bounds
        // (levels: usize::MAX used to panic on capacity
        // overflow in detail_energies).
        let hostile = [
            // Absurd level count, otherwise consistent.
            WaveletDecomposition {
                kind: WaveletKind::Haar,
                levels: usize::MAX,
                width: 4,
                height: 4,
                padded_width: 4,
                padded_height: 4,
                coeffs: vec![1.0; 16],
            },
            // Level count above the cap.
            WaveletDecomposition {
                kind: WaveletKind::Haar,
                levels: MAX_WAVELET_LEVELS + 1,
                width: 4,
                height: 4,
                padded_width: 4,
                padded_height: 4,
                coeffs: vec![1.0; 16],
            },
            // Padded dims wildly larger than the coeffs:
            // approx_energy/noise-sigma must not loop or
            // allocate from the unvalidated dims.
            WaveletDecomposition {
                kind: WaveletKind::Haar,
                levels: 1,
                width: 2,
                height: 2,
                padded_width: u32::MAX,
                padded_height: u32::MAX,
                coeffs: vec![1.0; 4],
            },
            // Coefficient count short of the padded area.
            WaveletDecomposition {
                kind: WaveletKind::Haar,
                levels: 1,
                width: 4,
                height: 4,
                padded_width: 4,
                padded_height: 4,
                coeffs: vec![1.0; 3],
            },
            // Zero padded dimension.
            WaveletDecomposition {
                kind: WaveletKind::Haar,
                levels: 0,
                width: 0,
                height: 0,
                padded_width: 0,
                padded_height: 0,
                coeffs: Vec::new(),
            },
        ];
        for decomp in &hostile {
            assert!(decomp.detail_energies().is_empty(), "{decomp:?}");
            assert_eq!(decomp.approx_energy(), 0.0, "{decomp:?}");
            assert!(wavelet_noise_sigma(decomp).is_none(), "{decomp:?}");
            assert!(idwt_2d(decomp).is_none(), "{decomp:?}");
        }
        // A consistent hand-built decomposition still works:
        // 2x2, one level, approx band is coeffs[0] alone and
        // HH is coeffs[3].
        let ok = WaveletDecomposition {
            kind: WaveletKind::Haar,
            levels: 1,
            width: 2,
            height: 2,
            padded_width: 2,
            padded_height: 2,
            coeffs: vec![3.0, 0.0, 0.0, 0.6745],
        };
        assert_eq!(ok.approx_energy(), 9.0);
        assert_eq!(ok.detail_energies().len(), 1);
        assert!((wavelet_noise_sigma(&ok).unwrap() - 1.0).abs() < 1e-12);
    }

    #[test]
    fn shrinkage_rules() {
        assert_eq!(shrink(0.5, 1.0, Shrinkage::Soft), 0.0);
        assert!((shrink(2.5, 1.0, Shrinkage::Soft) - 1.5).abs() < 1e-12);
        assert!((shrink(-2.5, 1.0, Shrinkage::Soft) + 1.5).abs() < 1e-12);
        assert_eq!(shrink(2.5, 1.0, Shrinkage::Hard), 2.5);
        assert_eq!(shrink(f64::NAN, 1.0, Shrinkage::Soft), 0.0);
        assert_eq!(universal_threshold(0.0, 1000), 0.0);
        assert!(universal_threshold(0.1, 1024) > 0.3);
    }

    #[test]
    fn wavelet_denoise_reduces_noise() {
        // Smooth ramp + deterministic pseudo-noise.
        let mut rng = Rng::new(7);
        let clean = canvas_from(64, 64, |x, _| grey(60 + x * 2));
        let noisy = canvas_from(64, 64, |x, _| {
            let noise = (rng.unit() - 0.5) * 60.0;
            let v = ((60 + x * 2) as f64 + noise).clamp(0.0, 255.0) as u32;
            grey(v)
        });
        let mse = |a: &Canvas, b: &Canvas| -> f64 {
            a.pixels
                .iter()
                .zip(b.pixels.iter())
                .map(|(&p, &q)| {
                    let d = luma(p) as f64 - luma(q) as f64;
                    d * d
                })
                .sum::<f64>()
                / a.pixels.len() as f64
        };
        let denoised =
            wavelet_denoise(&noisy, WaveletKind::Daubechies4, 3, Shrinkage::Soft, 1.0).unwrap();
        assert!(
            mse(&denoised, &clean) < mse(&noisy, &clean) * 0.6,
            "denoised {} vs noisy {}",
            mse(&denoised, &clean),
            mse(&noisy, &clean)
        );
        let report = wavelet_report(&noisy, WaveletKind::Haar, 3).unwrap();
        assert!(report.noise_sigma > 0.0);
        assert!(report.detail_count > report.significant_details);
        assert!(report.approx_energy_fraction > 0.5);
    }

    #[test]
    fn wavelet_compress_plan_monotone() {
        let c = canvas_from(64, 64, |x, y| grey(((x * x + y * 3) % 256) as u32));
        let small = wavelet_compress_plan(&c, WaveletKind::Haar, 3, 0.02).unwrap();
        let big = wavelet_compress_plan(&c, WaveletKind::Haar, 3, 0.5).unwrap();
        assert!(big.kept_coefficients > small.kept_coefficients);
        assert!(big.energy_retained >= small.energy_retained);
        assert!(big.psnr_db >= small.psnr_db);
        assert!(big.estimated_bytes > small.estimated_bytes);
        let full = wavelet_compress_plan(&c, WaveletKind::Haar, 3, 1.0).unwrap();
        assert!((full.energy_retained - 1.0).abs() < 1e-9);
    }

    // --- DCT ---

    #[test]
    fn dct_round_trip_and_dc() {
        let mut block = [0.0f64; 64];
        for (i, v) in block.iter_mut().enumerate() {
            *v = (i as f64).sin() * 40.0;
        }
        let coeffs = dct_2d_8x8(&block);
        let back = idct_2d_8x8(&coeffs);
        for (a, b) in block.iter().zip(back.iter()) {
            assert!((a - b).abs() < 1e-9);
        }
        // Constant block: only DC, value = 8 * level.
        let flat = dct_2d_8x8(&[16.0; 64]);
        assert!((flat[0] - 128.0).abs() < 1e-9);
        assert!(flat[1..].iter().all(|v| v.abs() < 1e-9));
    }

    #[test]
    fn quant_tables_and_zigzag() {
        let q50 = scaled_quant_table(&JPEG_LUMA_QUANT, 50);
        assert_eq!(q50, JPEG_LUMA_QUANT);
        let q100 = scaled_quant_table(&JPEG_LUMA_QUANT, 100);
        assert!(q100.iter().all(|&v| v == 1));
        let q10 = scaled_quant_table(&JPEG_LUMA_QUANT, 10);
        assert!(q10.iter().zip(q50.iter()).all(|(a, b)| a >= b));
        // Zig-zag is a permutation starting at DC.
        let mut seen = [false; 64];
        for &i in ZIGZAG.iter() {
            assert!(!seen[i]);
            seen[i] = true;
        }
        assert_eq!(ZIGZAG[0], 0);
        let mut q = [0i32; 64];
        q[63] = 5;
        assert_eq!(last_nonzero_scan(&q), Some(63));
        assert_eq!(last_nonzero_scan(&[0; 64]), None);
    }

    #[test]
    fn dct_canvas_quality_tradeoff() {
        let c = canvas_from(40, 24, |x, y| {
            let r = (x * 6) % 256;
            let g = (y * 10) % 256;
            0xFF00_0000 | (r << 16) | (g << 8) | ((x + y) * 4 % 256)
        });
        let (_, low) = dct_round_trip(&c, 10).unwrap();
        let (recon, high) = dct_round_trip(&c, 95).unwrap();
        assert_eq!((recon.width, recon.height), (40, 24));
        assert!(high.psnr_db > low.psnr_db);
        assert!(high.nonzero_coefficients >= low.nonzero_coefficients);
        assert!(high.estimated_bytes >= low.estimated_bytes);
        assert_eq!(high.blocks, 5 * 3);
        // Flat canvas compresses to almost nothing.
        let flat = Canvas::new(32, 32, grey(128));
        let report = dct_report(&flat, 75).unwrap();
        assert!(report.bits_per_pixel < 1.0);
        assert!(report.psnr_db > 40.0);
    }

    // --- GrabCut ---

    #[test]
    fn gmm_fits_two_clusters() {
        let mut colours = Vec::new();
        let mut rng = Rng::new(3);
        for _ in 0..200 {
            colours.push([0.9 + (rng.unit() - 0.5) * 0.05, 0.1, 0.1]);
            colours.push([0.1, 0.1, 0.9 + (rng.unit() - 0.5) * 0.05]);
        }
        let gmm = fit_gmm(&colours, 2, 30).unwrap();
        assert_eq!(gmm.components.len(), 2);
        let red = gmm.assign([0.9, 0.1, 0.1]).unwrap();
        let blue = gmm.assign([0.1, 0.1, 0.9]).unwrap();
        assert_ne!(red, blue);
        assert!(gmm.log_probability([0.9, 0.1, 0.1]) > gmm.log_probability([0.5, 0.5, 0.5]));
        assert!(fit_gmm(&[], 2, 10).is_none());
        assert!(fit_gmm(&[[f64::NAN, 0.0, 0.0]], 1, 10).is_none());
    }

    #[test]
    fn grabcut_segments_disc_from_background() {
        // Blue background, red disc in the middle.
        let c = canvas_from(48, 48, |x, y| {
            let dx = x as i32 - 24;
            let dy = y as i32 - 24;
            if dx * dx + dy * dy < 12 * 12 {
                0xFFD0_2020
            } else {
                0xFF20_20C0
            }
        });
        let result = grabcut_rect(&c, (8, 8, 32, 32), 3, 6).unwrap();
        // Centre is foreground, corners background.
        assert!(result.foreground[24 * 48 + 24]);
        assert!(!result.foreground[0]);
        assert!(!result.foreground[47 * 48 + 47]);
        // Disc area ~452 px; allow generous tolerance.
        assert!(
            (350..=600).contains(&result.foreground_count),
            "fg {}",
            result.foreground_count
        );
        assert!(result.energy.is_finite());
        let mask = result.mask_canvas().unwrap();
        assert_eq!(mask.pixels[24 * 48 + 24], 0xFFFF_FFFF);
        let cutout = result.cutout(&c).unwrap();
        assert_eq!(alpha(cutout.pixels[0]), 0);
        assert_eq!(alpha(cutout.pixels[24 * 48 + 24]), 0xff);
    }

    #[test]
    fn grabcut_respects_hard_constraints_and_hostile_input() {
        let c = canvas_from(16, 16, |_, _| grey(200));
        let mut trimap = vec![TrimapLabel::Unknown; 256];
        trimap[0] = TrimapLabel::SureForeground;
        trimap[255] = TrimapLabel::SureBackground;
        let result = grabcut(&c, &trimap, 2, 4, 50.0).unwrap();
        assert!(result.foreground[0]);
        assert!(!result.foreground[255]);
        // Mismatched trimap refused.
        assert!(grabcut(&c, &trimap[..10], 2, 4, 50.0).is_none());
        // All-sure trimap is a degenerate no-op.
        let all_bg = vec![TrimapLabel::SureBackground; 256];
        let result = grabcut(&c, &all_bg, 2, 4, 50.0).unwrap();
        assert_eq!(result.foreground_count, 0);
        assert!(trimap_from_rect(0, 10, (0, 0, 1, 1)).is_none());
    }

    #[test]
    fn rect_extents_beyond_i32_do_not_wrap() {
        // rw/rh above i32::MAX used to wrap negative in the
        // u32 -> i32 cast, silently emptying the rectangle.
        let trimap = trimap_from_rect(8, 8, (0, 0, u32::MAX, u32::MAX)).unwrap();
        assert!(trimap.iter().all(|l| *l == TrimapLabel::Unknown));
        let hole = hole_from_rect(8, 8, (0, 0, u32::MAX, u32::MAX)).unwrap();
        assert!(hole.iter().all(|h| *h));
        // Huge extent from a negative origin still covers
        // the whole frame; a huge extent starting past the
        // frame still covers none of it.
        let hole = hole_from_rect(8, 8, (-4, -4, u32::MAX, u32::MAX)).unwrap();
        assert!(hole.iter().all(|h| *h));
        let hole = hole_from_rect(8, 8, (100, 0, u32::MAX, u32::MAX)).unwrap();
        assert!(hole.iter().all(|h| !*h));
        // Ordinary clipping is unchanged.
        let hole = hole_from_rect(8, 8, (6, 6, 10, 10)).unwrap();
        assert_eq!(hole.iter().filter(|h| **h).count(), 4);
    }

    // --- inpainting ---

    #[test]
    fn fast_marching_times_grow_into_hole() {
        let hole = hole_from_rect(21, 21, (5, 5, 11, 11)).unwrap();
        let time = fast_marching_times(21, 21, &hole).unwrap();
        assert_eq!(time[0], 0.0);
        let centre = time[10 * 21 + 10];
        let edge = time[5 * 21 + 10];
        assert!(centre > edge && edge > 0.0);
        assert!((centre - 6.0).abs() < 1.5, "centre {centre}");
        assert!(fast_marching_times(4, 4, &[true; 16]).is_none());
        assert!(fast_marching_times(4, 4, &[true; 3]).is_none());
    }

    #[test]
    fn telea_fills_hole_and_keeps_known_pixels() {
        // Horizontal ramp; hole in the middle should continue it.
        let c = canvas_from(48, 32, |x, _| grey(x * 5));
        let hole = hole_from_rect(48, 32, (20, 8, 10, 16)).unwrap();
        let filled = telea_inpaint(&c, &hole, 4).unwrap();
        for (i, (&orig, &new)) in c.pixels.iter().zip(filled.pixels.iter()).enumerate() {
            if !hole[i] {
                assert_eq!(orig, new);
            }
        }
        // Centre of hole approximates the ramp value there.
        let centre = luma(filled.pixels[16 * 48 + 25]) * 255.0;
        assert!((centre - 125.0).abs() < 25.0, "centre {centre}");
        // No hole: identity. All hole: refused.
        assert_eq!(telea_inpaint(&c, &[false; 48 * 32], 4).unwrap(), c);
        assert!(telea_inpaint(&c, &[true; 48 * 32], 4).is_none());
        assert!(telea_inpaint(&c, &[true; 10], 4).is_none());
    }

    #[test]
    fn navier_stokes_continues_gradient() {
        // Diagonal ramp; biharmonic fill should stay close to
        // the analytic ramp inside the hole.
        let c = canvas_from(48, 48, |x, y| grey((x + y) * 2));
        let hole = hole_from_rect(48, 48, (18, 18, 12, 12)).unwrap();
        let filled = navier_stokes_inpaint(&c, &hole, 400).unwrap();
        let centre = luma(filled.pixels[24 * 48 + 24]) * 255.0;
        assert!((centre - 96.0).abs() < 12.0, "centre {centre}");
        for (i, (&orig, &new)) in c.pixels.iter().zip(filled.pixels.iter()).enumerate() {
            if !hole[i] {
                assert_eq!(orig, new);
            }
        }
    }

    // --- panorama ---

    fn known_homography() -> HomographyMatrix {
        HomographyMatrix {
            m: [1.02, 0.05, 12.0, -0.03, 0.98, 7.0, 0.0004, -0.0002, 1.0],
        }
    }

    #[test]
    fn homography_dlt_recovers_known_transform() {
        let h = known_homography();
        let src = [
            (0.0, 0.0),
            (100.0, 0.0),
            (100.0, 80.0),
            (0.0, 80.0),
            (50.0, 40.0),
            (20.0, 70.0),
        ];
        let pairs: Vec<_> = src
            .iter()
            .map(|&(x, y)| ((x, y), h.apply(x, y).unwrap()))
            .collect();
        let est = estimate_homography(&pairs).unwrap();
        assert!(reprojection_error(&est, &pairs).unwrap() < 1e-6);
        let inv = est.inverse().unwrap();
        let (x, y) = inv
            .apply(
                est.apply(33.0, 44.0).unwrap().0,
                est.apply(33.0, 44.0).unwrap().1,
            )
            .unwrap();
        assert!((x - 33.0).abs() < 1e-6 && (y - 44.0).abs() < 1e-6);
        assert!(estimate_homography(&pairs[..3]).is_none());
        // Collinear points are degenerate.
        let collinear: Vec<_> = (0..6)
            .map(|i| ((i as f64 * 10.0, 0.0), (i as f64 * 10.0 + 5.0, 0.0)))
            .collect();
        assert!(estimate_homography(&collinear).is_none());
    }

    #[test]
    fn ransac_rejects_outliers() {
        let h = HomographyMatrix::translation(15.0, -6.0);
        let mut rng = Rng::new(11);
        let mut pairs = Vec::new();
        for _ in 0..60 {
            let x = rng.unit() * 200.0;
            let y = rng.unit() * 150.0;
            pairs.push(((x, y), h.apply(x, y).unwrap()));
        }
        for _ in 0..20 {
            let x = rng.unit() * 200.0;
            let y = rng.unit() * 150.0;
            pairs.push(((x, y), (rng.unit() * 200.0, rng.unit() * 150.0)));
        }
        let result = ransac_homography(&pairs, 1.5, 500, 42).unwrap();
        assert!(
            result.inliers.len() >= 58,
            "inliers {}",
            result.inliers.len()
        );
        assert!(result.inlier_error < 0.01);
        let est = result.homography.normalized();
        assert!((est.m[2] - 15.0).abs() < 0.1);
        assert!((est.m[5] + 6.0).abs() < 0.1);
        // Deterministic for a seed.
        let again = ransac_homography(&pairs, 1.5, 500, 42).unwrap();
        assert_eq!(result.inliers, again.inliers);
        assert!(ransac_homography(&pairs, -1.0, 10, 1).is_none());
    }

    #[test]
    fn ransac_work_cap_refuses_iterations() {
        // Combined cap: iterations * pairs must stay within
        // MAX_RANSAC_WORK even when both factors are asked
        // for at their individual maxima. 4096 pairs at
        // MAX_RANSAC_ITERATIONS would be ~410M evaluations;
        // the request refuses instead of silently evaluating
        // fewer hypotheses (proof19).
        let h = HomographyMatrix::translation(5.0, 3.0);
        let mut pairs = Vec::new();
        for i in 0..3072 {
            let (x, y) = ((i % 64) as f64 * 4.0, (i / 64) as f64 * 4.0);
            pairs.push(((x, y), h.apply(x, y).unwrap()));
        }
        for i in 0..1024 {
            let (x, y) = ((i % 32) as f64 * 8.0, (i / 32) as f64 * 8.0);
            pairs.push(((x, y), (x + 500.0, y - 500.0)));
        }
        assert_eq!(pairs.len(), 4096);
        assert!(ransac_homography(&pairs, 1.5, MAX_RANSAC_ITERATIONS, 9).is_none());
        let budget = (MAX_RANSAC_WORK / pairs.len() as u64) as u32;
        let result = ransac_homography(&pairs, 1.5, budget, 9).unwrap();
        assert!(
            result.iterations <= budget,
            "evaluated {} > budget {budget}",
            result.iterations
        );
        assert!(result.iterations > 0);
        // The clamped search still finds the inlier set.
        assert!(
            result.inliers.len() >= 3000,
            "inliers {}",
            result.inliers.len()
        );
    }

    #[test]
    fn warp_and_stitch_pair() {
        let left = canvas_from(40, 30, |x, _| grey(40 + x * 4));
        let right = canvas_from(40, 30, |x, _| grey(40 + (x + 20) * 4));
        // Right frame sits 20px to the right in reference coords.
        let h = HomographyMatrix::translation(20.0, 0.0);
        let (pano, bounds) = stitch_pair(&left, &right, &h).unwrap();
        assert_eq!((bounds.width, bounds.height), (60, 30));
        assert_eq!((pano.width, pano.height), (60, 30));
        // Ramp continues across the seam.
        let seam = luma(pano.pixels[15 * 60 + 30]) * 255.0;
        assert!((seam - (40.0 + 30.0 * 4.0)).abs() < 12.0, "seam {seam}");
        // Warping by identity preserves size and content.
        let warped = warp_homography(&left, &HomographyMatrix::identity()).unwrap();
        assert_eq!((warped.width, warped.height), (40, 30));
        assert_eq!(warped.pixels[15 * 40 + 20], left.pixels[15 * 40 + 20]);
        // Extreme scale refused by bounds caps.
        let huge = HomographyMatrix {
            m: [1000.0, 0.0, 0.0, 0.0, 1000.0, 0.0, 0.0, 0.0, 1.0],
        };
        assert!(warp_bounds(&huge, 40, 30).is_none());
    }

    #[test]
    fn warp_huge_translation_refused_not_panicking() {
        // A huge pure translation has a tiny extent, so size
        // caps pass; the offset used to saturate to
        // i32::MIN/MAX and then overflow in warp_homography
        // (x - offset) and stitch_pair (-offset).
        let canvas = canvas_from(4, 4, |x, y| grey(x * 10 + y));
        for (dx, dy) in [
            (1e18, 0.0),
            (-1e18, 0.0),
            (0.0, 1e18),
            (0.0, -1e18),
            (1e18, -1e18),
        ] {
            let h = HomographyMatrix::translation(dx, dy);
            assert!(warp_bounds(&h, 4, 4).is_none(), "({dx}, {dy})");
            assert!(warp_homography(&canvas, &h).is_none(), "({dx}, {dy})");
            assert!(stitch_pair(&canvas, &canvas, &h).is_none(), "({dx}, {dy})");
        }
        // A large but representable translation still plans
        // and warps; stitching it is refused by the union
        // size caps, not by overflow.
        let h = HomographyMatrix::translation(1_000_000.0, -1_000_000.0);
        let bounds = warp_bounds(&h, 4, 4).unwrap();
        assert_eq!((bounds.offset_x, bounds.offset_y), (-1_000_000, 1_000_000));
        assert_eq!((bounds.width, bounds.height), (4, 4));
        let warped = warp_homography(&canvas, &h).unwrap();
        assert_eq!((warped.width, warped.height), (4, 4));
        assert!(stitch_pair(&canvas, &canvas, &h).is_none());
    }

    #[test]
    fn projection_warps_keep_centre() {
        let c = canvas_from(64, 48, |x, y| grey((x + y) % 256));
        for proj in [Projection::Cylindrical, Projection::Spherical] {
            let warped = warp_projection(&c, proj, 80.0).unwrap();
            assert_eq!((warped.width, warped.height), (64, 48));
            // Centre pixel maps to itself.
            let centre = warped.pixels[24 * 64 + 32];
            assert!(alpha(centre) == 0xff);
            let (u, v) = project_point(proj, 31.5, 23.5, (31.5, 23.5), 80.0).unwrap();
            assert!((u - 31.5).abs() < 1e-9 && (v - 23.5).abs() < 1e-9);
        }
        assert!(project_point(Projection::Cylindrical, 0.0, 0.0, (0.0, 0.0), 0.0).is_none());
        assert!(project_point(Projection::Cylindrical, f64::NAN, 0.0, (0.0, 0.0), 10.0).is_none());
    }

    // --- quilting ---

    #[test]
    fn min_error_cut_finds_valley() {
        // Error surface with a cheap diagonal valley.
        let (w, h) = (6usize, 6usize);
        let mut err = vec![10.0f64; w * h];
        for y in 0..h {
            err[y * w + y.min(w - 1)] = 0.0;
        }
        let cut = min_error_cut_vertical(&err, w, h).unwrap();
        assert_eq!(cut.len(), h);
        for (y, &x) in cut.iter().enumerate() {
            assert_eq!(x, y.min(w - 1));
        }
        let hcut = min_error_cut_horizontal(&err, w, h).unwrap();
        assert_eq!(hcut.len(), w);
        assert!(min_error_cut_vertical(&[f64::NAN; 4], 2, 2).is_none());
        assert!(min_error_cut_vertical(&[1.0; 3], 2, 2).is_none());
    }

    #[test]
    fn quilting_synthesises_larger_texture() {
        // Checker-ish sample texture.
        let sample = canvas_from(48, 48, |x, y| {
            if (x / 8 + y / 8) % 2 == 0 {
                0xFFC0_4030
            } else {
                0xFF30_40C0
            }
        });
        let spec = QuiltSpec {
            output_width: 96,
            output_height: 80,
            block: 24,
            overlap: 6,
            tolerance: 0.1,
            seed: 5,
        };
        let (out, report) = quilt_texture(&sample, spec).unwrap();
        assert_eq!((out.width, out.height), (96, 80));
        assert!(report.blocks_placed > 1);
        assert!(report.mean_overlap_error.is_finite());
        // Every output pixel came from the sample palette.
        for &p in &out.pixels {
            assert!(p == 0xFFC0_4030 || p == 0xFF30_40C0, "pixel {p:#x}");
        }
        // Deterministic for a seed.
        let (again, _) = quilt_texture(&sample, spec).unwrap();
        assert_eq!(out.pixels, again.pixels);
        // Block larger than sample refused.
        let bad = QuiltSpec { block: 64, ..spec };
        assert!(quilt_texture(&sample, bad).is_none());
    }

    #[test]
    fn quilt_work_cap_includes_block_area() {
        // Positions * blocks alone is small here
        // (257^2 positions x 25 blocks ~ 1.7M), but every
        // candidate scan visits block*block = 65,536 cells,
        // so the real work is ~108B visits and must be
        // refused by MAX_QUILT_WORK.
        let sample = canvas_from(512, 512, |x, y| grey((x + y) % 256));
        let spec = QuiltSpec {
            output_width: 512,
            output_height: 512,
            block: MAX_QUILT_BLOCK,
            overlap: 128,
            tolerance: 0.1,
            seed: 5,
        };
        assert!(quilt_texture(&sample, spec).is_none());
        // A modest sample/block/output stays well inside
        // the cap and still quilts.
        let small = canvas_from(64, 64, |x, y| grey((x * 3 + y) % 256));
        let ok = QuiltSpec {
            output_width: 32,
            output_height: 32,
            block: 16,
            overlap: 4,
            tolerance: 0.1,
            seed: 5,
        };
        assert!(quilt_texture(&small, ok).is_some());
    }

    // --- depth from defocus ---

    fn gaussian_blur_canvas(c: &Canvas, sigma: f64) -> Canvas {
        // Separable Gaussian blur on luma, grey output.
        let (w, h) = (c.width as usize, c.height as usize);
        let radius = (sigma * 3.0).ceil() as i32;
        let kernel: Vec<f64> = (-radius..=radius)
            .map(|i| (-(i as f64).powi(2) / (2.0 * sigma * sigma)).exp())
            .collect();
        let ksum: f64 = kernel.iter().sum();
        let field: Vec<f64> = c.pixels.iter().map(|&p| luma(p) as f64).collect();
        let mut tmp = vec![0.0f64; w * h];
        for y in 0..h {
            for x in 0..w {
                let mut acc = 0.0;
                for (ki, &kv) in kernel.iter().enumerate() {
                    let sx = (x as i32 + ki as i32 - radius).clamp(0, w as i32 - 1) as usize;
                    acc += kv * field[y * w + sx];
                }
                tmp[y * w + x] = acc / ksum;
            }
        }
        let mut out = vec![0.0f64; w * h];
        for y in 0..h {
            for x in 0..w {
                let mut acc = 0.0;
                for (ki, &kv) in kernel.iter().enumerate() {
                    let sy = (y as i32 + ki as i32 - radius).clamp(0, h as i32 - 1) as usize;
                    acc += kv * tmp[sy * w + x];
                }
                out[y * w + x] = acc / ksum;
            }
        }
        let pixels = out
            .iter()
            .map(|&v| grey((v * 255.0).round() as u32))
            .collect();
        Canvas::from_pixels(c.width, c.height, pixels).unwrap()
    }

    #[test]
    fn defocus_depth_orders_blur_levels() {
        // Left half: sharp checker. Right half: same checker
        // pre-blurred (more scene defocus). Then the pair's
        // second frame blurs everything a bit more.
        let checker = canvas_from(64, 64, |x, y| {
            if (x / 16 + y / 16) % 2 == 0 {
                grey(230)
            } else {
                grey(25)
            }
        });
        let pre_blurred = gaussian_blur_canvas(&checker, 2.0);
        let sharp = canvas_from(64, 64, |x, y| {
            if x < 32 {
                checker.pixels[(y * 64 + x) as usize]
            } else {
                pre_blurred.pixels[(y * 64 + x) as usize]
            }
        });
        let blurred = gaussian_blur_canvas(&sharp, 1.5);
        let model = DefocusModel::default();
        let result = depth_from_defocus(&sharp, &blurred, model, false).unwrap();
        let mean_sigma = |x0: usize, x1: usize| -> f64 {
            // Confidence-weighted: flat pixels carry no blur
            // information and must not dilute the estimate.
            let mut sum = 0.0;
            let mut weight = 0.0;
            for y in 16..48 {
                for x in x0..x1 {
                    let c = result.confidence[y * 64 + x] as f64;
                    sum += c * result.sigma[y * 64 + x] as f64;
                    weight += c;
                }
            }
            sum / weight.max(1e-9)
        };
        // The pre-blurred half must read as larger scene sigma.
        assert!(
            mean_sigma(40, 56) > mean_sigma(8, 24) + 0.08,
            "right {} left {}",
            mean_sigma(40, 56),
            mean_sigma(8, 24)
        );
        assert!(result.mean_depth(0.1).is_some());
        assert!(result.depth_canvas().is_some());
        // Forward model sanity.
        assert_eq!(defocus_sigma(model, model.focus_depth).unwrap(), 0.0);
        assert!(defocus_sigma(model, 2.0).unwrap() > 0.0);
        assert!(defocus_sigma(model, -1.0).is_none());
        // Mismatched sizes refused.
        let small = Canvas::new(8, 8, grey(0));
        assert!(depth_from_defocus(&sharp, &small, model, false).is_none());
    }

    #[test]
    fn hostile_canvases_refused() {
        let mut bad = Canvas::new(8, 8, grey(0));
        bad.pixels.truncate(10);
        assert!(wavelet_report(&bad, WaveletKind::Haar, 2).is_none());
        assert!(dct_report(&bad, 75).is_none());
        assert!(grabcut_rect(&bad, (0, 0, 4, 4), 2, 2).is_none());
        assert!(telea_inpaint(&bad, &[false; 64], 3).is_none());
        assert!(quilt_texture(&bad, QuiltSpec::default()).is_none());
    }
}
