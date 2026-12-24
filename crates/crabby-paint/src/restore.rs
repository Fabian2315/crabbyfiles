//! Image restoration: deconvolution and denoisers
//! (Paint Leap-13).
//!
//! `filters` blurs and edge-preservingly smooths, and
//! `frequency` filters bands, but nothing *inverted* a blur
//! or modelled noise. This module adds the restoration
//! toolbox:
//!
//! - **[`Psf`]**: point-spread functions — Gaussian, motion
//!   (length + angle), disk/bokeh, box, Airy-ish — validated
//!   and normalised, plus [`convolve_psf`] to apply one.
//! - **[`richardson_lucy`]**: iterative Richardson–Lucy
//!   deconvolution (the astronomy/microscopy standard):
//!   positivity-preserving, no ringing at moderate iteration
//!   counts, per channel.
//! - **[`wiener_deconvolve`]**: frequency-domain Wiener
//!   deconvolution using the crate FFT, with a
//!   noise-to-signal regulariser.
//! - **[`non_local_means`]**: patch-similarity denoising —
//!   pixels are averaged with weights from how similar their
//!   neighbourhoods are, preserving repeated texture that
//!   local filters smear.
//! - **[`tv_denoise`]**: total-variation (ROF) denoising via
//!   Chambolle's projection algorithm — cartoon-flat regions
//!   with sharp edges kept.
//! - **[`adaptive_median`]**: growing-window median that
//!   removes salt-and-pepper impulse noise while leaving
//!   clean pixels untouched.
//! - **[`estimate_noise_sigma`]**: Immerkäer's Laplacian
//!   noise estimator, and [`sharpness`] (mean gradient
//!   energy) to judge whether restoration helped.
//!
//! Hostile-input rules: canvases must be consistent, pixel
//! and work counts capped, PSF kernels validated (finite,
//! non-negative, bounded side, positive mass), parameters
//! clamped or refused when non-finite, no panics.

use crate::canvas::Canvas;
use crate::frequency::fft_1d;
use crate::imaging::is_consistent_canvas;

/// Most pixels in one restoration operation.
pub const MAX_RESTORE_PIXELS: usize = 4_194_304;
/// Largest PSF side.
pub const MAX_PSF_SIDE: usize = 63;
/// Most Richardson–Lucy iterations.
pub const MAX_RL_ITERATIONS: u32 = 500;
/// Largest non-local-means search radius.
pub const MAX_NLM_SEARCH: u32 = 16;
/// Largest non-local-means patch radius.
pub const MAX_NLM_PATCH: u32 = 8;
/// Most TV iterations.
pub const MAX_TV_ITERATIONS: u32 = 2_000;

/// A normalised point-spread function, row-major, odd sides
/// so it has a centre.
#[derive(Clone, Debug, PartialEq)]
pub struct Psf {
    pub width: usize,
    pub height: usize,
    pub kernel: Vec<f32>,
}

impl Psf {
    /// Validate and normalise a caller kernel. Sides must be
    /// odd, within [`MAX_PSF_SIDE`], entries finite and
    /// non-negative with positive total mass.
    pub fn from_kernel(width: usize, height: usize, kernel: Vec<f32>) -> Option<Self> {
        if width == 0 || height == 0 || width % 2 == 0 || height % 2 == 0 {
            return None;
        }
        if width > MAX_PSF_SIDE || height > MAX_PSF_SIDE {
            return None;
        }
        if kernel.len() != width.checked_mul(height)? {
            return None;
        }
        if kernel.iter().any(|&k| !k.is_finite() || k < 0.0) {
            return None;
        }
        let sum: f64 = kernel.iter().map(|&k| k as f64).sum();
        if sum <= 0.0 || !sum.is_finite() {
            return None;
        }
        Some(Self {
            width,
            height,
            kernel: kernel.iter().map(|&k| (k as f64 / sum) as f32).collect(),
        })
    }

    /// Gaussian PSF, `sigma` in pixels (0.1..=16.0), radius
    /// covering about 3 sigma. Out-of-range sigma refuses.
    pub fn gaussian(sigma: f32) -> Option<Self> {
        if !(0.1..=16.0).contains(&sigma) {
            return None;
        }
        let radius = ((sigma * 3.0).ceil() as usize).clamp(1, MAX_PSF_SIDE / 2);
        let side = 2 * radius + 1;
        let mut kernel = vec![0.0f32; side * side];
        for y in 0..side {
            for x in 0..side {
                let dx = x as f32 - radius as f32;
                let dy = y as f32 - radius as f32;
                kernel[y * side + x] = (-(dx * dx + dy * dy) / (2.0 * sigma * sigma)).exp();
            }
        }
        Self::from_kernel(side, side, kernel)
    }

    /// Linear motion PSF: `length` pixels along `angle_deg`
    /// (0 = horizontal, positive rotates clockwise in image
    /// coordinates). Samples the segment densely so diagonal
    /// motion has no gaps.
    pub fn motion(length: f32, angle_deg: f32) -> Option<Self> {
        if !(1.0..=MAX_PSF_SIDE as f32).contains(&length) || !angle_deg.is_finite() {
            return None;
        }
        // Reduce first, as in filters::motion_blur_kernel:
        // a huge finite angle must not reach to_radians().
        let angle_deg = angle_deg.rem_euclid(360.0);
        let radius = ((length / 2.0).ceil() as usize).clamp(1, MAX_PSF_SIDE / 2);
        let side = 2 * radius + 1;
        let theta = angle_deg.to_radians();
        let (dx, dy) = (theta.cos(), theta.sin());
        let mut kernel = vec![0.0f32; side * side];
        let steps = (length * 8.0).ceil() as usize;
        for s in 0..=steps {
            let t = -length / 2.0 + length * s as f32 / steps as f32;
            // Bilinear splat so sub-pixel positions spread.
            let fx = radius as f32 + t * dx;
            let fy = radius as f32 + t * dy;
            let (x0, y0) = (fx.floor() as i32, fy.floor() as i32);
            let (tx, ty) = (fx - x0 as f32, fy - y0 as f32);
            for (ox, oy, wgt) in [
                (0, 0, (1.0 - tx) * (1.0 - ty)),
                (1, 0, tx * (1.0 - ty)),
                (0, 1, (1.0 - tx) * ty),
                (1, 1, tx * ty),
            ] {
                let (x, y) = (x0 + ox, y0 + oy);
                if x >= 0 && y >= 0 && (x as usize) < side && (y as usize) < side {
                    kernel[y as usize * side + x as usize] += wgt;
                }
            }
        }
        Self::from_kernel(side, side, kernel)
    }

    /// Uniform disk (defocus/bokeh) PSF of `radius` pixels,
    /// anti-aliased at the rim by coverage sampling.
    pub fn disk(radius: f32) -> Option<Self> {
        if !(0.5..=(MAX_PSF_SIDE / 2) as f32).contains(&radius) {
            return None;
        }
        let r = radius.ceil() as usize;
        let side = 2 * r + 1;
        let mut kernel = vec![0.0f32; side * side];
        for y in 0..side {
            for x in 0..side {
                // 3x3 supersampling for rim coverage.
                let mut covered = 0.0f32;
                for sy in -1..=1 {
                    for sx in -1..=1 {
                        let dx = x as f32 - r as f32 + sx as f32 / 3.0;
                        let dy = y as f32 - r as f32 + sy as f32 / 3.0;
                        if dx * dx + dy * dy <= radius * radius {
                            covered += 1.0;
                        }
                    }
                }
                kernel[y * side + x] = covered / 9.0;
            }
        }
        Self::from_kernel(side, side, kernel)
    }

    /// Box PSF of odd `side`.
    pub fn box_psf(side: usize) -> Option<Self> {
        if side == 0 || side % 2 == 0 || side > MAX_PSF_SIDE {
            return None;
        }
        Self::from_kernel(side, side, vec![1.0; side * side])
    }

    /// Airy-disk approximation `(2 J1(q)/q)^2` via its
    /// series — the diffraction PSF of a circular aperture.
    /// `scale` sets the first zero at about `3.83 * scale`
    /// pixels.
    pub fn airy(scale: f32) -> Option<Self> {
        if !(0.2..=8.0).contains(&scale) {
            return None;
        }
        let radius = ((scale * 8.0).ceil() as usize).clamp(1, MAX_PSF_SIDE / 2);
        let side = 2 * radius + 1;
        let mut kernel = vec![0.0f32; side * side];
        for y in 0..side {
            for x in 0..side {
                let dx = x as f32 - radius as f32;
                let dy = y as f32 - radius as f32;
                let q = (dx * dx + dy * dy).sqrt() / scale;
                kernel[y * side + x] = airy_intensity(q);
            }
        }
        Self::from_kernel(side, side, kernel)
    }

    /// The 180-degree-rotated kernel (the adjoint), used by
    /// Richardson–Lucy.
    pub fn flipped(&self) -> Self {
        let mut kernel = self.kernel.clone();
        kernel.reverse();
        Self {
            width: self.width,
            height: self.height,
            kernel,
        }
    }

    /// Total mass (1.0 for a normalised PSF).
    pub fn mass(&self) -> f32 {
        self.kernel.iter().sum()
    }

    /// Re-validate a possibly hand-constructed PSF. The
    /// fields are public, so every entry point that indexes
    /// `kernel[ky * width + kx]` must check the invariants
    /// [`Psf::from_kernel`] establishes — odd sides within
    /// [`MAX_PSF_SIDE`], `kernel.len() == width * height`,
    /// entries finite and non-negative with positive mass —
    /// rather than trusting them. A forged
    /// `Psf { width: 100_000, height: 100_000, kernel: vec![1.0] }`
    /// otherwise passes a length-based work check and then
    /// panics out of bounds (or loops unboundedly).
    fn is_valid(&self) -> bool {
        if self.width == 0 || self.height == 0 || self.width % 2 == 0 || self.height % 2 == 0 {
            return false;
        }
        if self.width > MAX_PSF_SIDE || self.height > MAX_PSF_SIDE {
            return false;
        }
        if self.kernel.len() != self.width * self.height {
            return false;
        }
        if self.kernel.iter().any(|&k| !k.is_finite() || k < 0.0) {
            return false;
        }
        let mass: f64 = self.kernel.iter().map(|&k| k as f64).sum();
        // Constructors normalise mass to 1: a forged kernel
        // with mass 100 amplified instead of blurring
        // (proof16).
        mass.is_finite() && (mass - 1.0).abs() <= 1e-3
    }
}

fn airy_intensity(q: f32) -> f32 {
    if q < 1e-4 {
        return 1.0;
    }
    // J1 series: sum (-1)^k (q/2)^(2k+1) / (k! (k+1)!)
    let mut term = q / 2.0;
    let mut j1 = term;
    for k in 1..24 {
        term *= -(q * q / 4.0) / (k as f32 * (k + 1) as f32);
        j1 += term;
        if term.abs() < 1e-9 {
            break;
        }
    }
    let amp = 2.0 * j1 / q;
    (amp * amp).clamp(0.0, 1.0)
}

fn channels(canvas: &Canvas) -> Option<(usize, usize, [Vec<f32>; 3])> {
    if !is_consistent_canvas(canvas) {
        return None;
    }
    let n = canvas.pixels.len();
    if n > MAX_RESTORE_PIXELS {
        return None;
    }
    let mut rgb = [vec![0.0f32; n], vec![0.0f32; n], vec![0.0f32; n]];
    for (i, &px) in canvas.pixels.iter().enumerate() {
        // Premultiplied channels: restoration filters spread
        // energy between neighbours, so stored RGB under
        // alpha 0 must contribute nothing. `assemble`
        // unpremultiplies by the template alpha.
        let a = ((px >> 24) & 0xff) as f32 / 255.0;
        rgb[0][i] = ((px >> 16) & 0xff) as f32 / 255.0 * a;
        rgb[1][i] = ((px >> 8) & 0xff) as f32 / 255.0 * a;
        rgb[2][i] = (px & 0xff) as f32 / 255.0 * a;
    }
    Some((canvas.width as usize, canvas.height as usize, rgb))
}

fn assemble(template: &Canvas, rgb: &[Vec<f32>; 3]) -> Canvas {
    let mut out = template.clone();
    for (i, px) in out.pixels.iter_mut().enumerate() {
        let c = |x: f32| -> u32 {
            if x.is_finite() {
                (x * 255.0).round().clamp(0.0, 255.0) as u32
            } else {
                0
            }
        };
        let a = (*px >> 24) & 0xff;
        if a == 0 {
            *px = 0;
        } else {
            let un = 255.0 / a as f32;
            *px = (*px & 0xff00_0000)
                | (c(rgb[0][i] * un) << 16)
                | (c(rgb[1][i] * un) << 8)
                | c(rgb[2][i] * un);
        }
    }
    out
}

fn convolve_field(field: &[f32], w: usize, h: usize, psf: &Psf) -> Vec<f32> {
    let (rx, ry) = ((psf.width / 2) as i32, (psf.height / 2) as i32);
    let mut out = vec![0.0f32; w * h];
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let mut acc = 0.0f32;
            for ky in 0..psf.height as i32 {
                let sy = (y + ky - ry).clamp(0, h as i32 - 1) as usize;
                for kx in 0..psf.width as i32 {
                    let sx = (x + kx - rx).clamp(0, w as i32 - 1) as usize;
                    acc += field[sy * w + sx] * psf.kernel[ky as usize * psf.width + kx as usize];
                }
            }
            out[y as usize * w + x as usize] = acc;
        }
    }
    out
}

fn work_ok(n: usize, psf: &Psf, iterations: u32) -> bool {
    // Callers validate the PSF first, so width * height ==
    // kernel.len(); charge the true kernel area either way.
    n.checked_mul(psf.width)
        .and_then(|x| x.checked_mul(psf.height))
        .and_then(|x| x.checked_mul(iterations.max(1) as usize))
        .map_or(false, |work| work <= 536_870_912)
}

/// Blur `canvas` by `psf` (edge-clamped; alpha preserved).
pub fn convolve_psf(canvas: &Canvas, psf: &Psf) -> Option<Canvas> {
    if !psf.is_valid() {
        return None;
    }
    let (w, h, rgb) = channels(canvas)?;
    if !work_ok(w * h, psf, 1) {
        return None;
    }
    let out = [
        convolve_field(&rgb[0], w, h, psf),
        convolve_field(&rgb[1], w, h, psf),
        convolve_field(&rgb[2], w, h, psf),
    ];
    Some(assemble(canvas, &out))
}

/// Richardson–Lucy deconvolution of `canvas` blurred by
/// `psf`. Iterations must be in 1..=[`MAX_RL_ITERATIONS`];
/// more iterations sharpen more but amplify noise — 10–50
/// is the useful range for photographs. The estimate stays
/// non-negative by construction.
pub fn richardson_lucy(canvas: &Canvas, psf: &Psf, iterations: u32) -> Option<Canvas> {
    if !psf.is_valid() {
        return None;
    }
    if iterations == 0 || iterations > MAX_RL_ITERATIONS {
        return None;
    }
    let (w, h, observed) = channels(canvas)?;
    let iters = iterations;
    if !work_ok(w * h, psf, iters.saturating_mul(2)) {
        return None;
    }
    let flipped = psf.flipped();
    let mut estimate = observed.clone();
    for ch in 0..3 {
        // A floor keeps the ratio finite on black regions.
        for v in estimate[ch].iter_mut() {
            *v = (*v).max(1e-4);
        }
    }
    for _ in 0..iters {
        for ch in 0..3 {
            let blurred = convolve_field(&estimate[ch], w, h, psf);
            let ratio: Vec<f32> = observed[ch]
                .iter()
                .zip(&blurred)
                .map(|(&o, &b)| o / b.max(1e-6))
                .collect();
            let correction = convolve_field(&ratio, w, h, &flipped);
            for (e, &c) in estimate[ch].iter_mut().zip(&correction) {
                *e = (*e * c).clamp(0.0, 4.0);
            }
        }
    }
    Some(assemble(canvas, &estimate))
}

fn fft2(data: &mut [(f64, f64)], w: usize, h: usize, inverse: bool) -> bool {
    let mut row = vec![(0.0, 0.0); w];
    for y in 0..h {
        row.copy_from_slice(&data[y * w..(y + 1) * w]);
        if !fft_1d(&mut row, inverse) {
            return false;
        }
        data[y * w..(y + 1) * w].copy_from_slice(&row);
    }
    let mut col = vec![(0.0, 0.0); h];
    for x in 0..w {
        for y in 0..h {
            col[y] = data[y * w + x];
        }
        if !fft_1d(&mut col, inverse) {
            return false;
        }
        for y in 0..h {
            data[y * w + x] = col[y];
        }
    }
    true
}

/// Wiener deconvolution: in the frequency domain the
/// estimate is `conj(H) / (|H|^2 + K)` times the observed
/// spectrum, where `K` is `noise_to_signal` (typical
/// `1e-4..=1e-2`; larger is gentler). The canvas is padded
/// to powers of two, so the convolution is circular —
/// expect some wrap-around at the edges on strong blurs.
pub fn wiener_deconvolve(canvas: &Canvas, psf: &Psf, noise_to_signal: f32) -> Option<Canvas> {
    if !(1e-8..=1.0).contains(&noise_to_signal) || !psf.is_valid() {
        return None;
    }
    let (w, h, rgb) = channels(canvas)?;
    // Mirror-pad to at least double size: the FFT treats
    // the field as periodic, and a mirrored extension has
    // no edge discontinuity to ring across the result.
    let pw = (2 * w).next_power_of_two().max(2);
    let ph = (2 * h).next_power_of_two().max(2);
    if pw.checked_mul(ph).map_or(true, |n| n > 16_777_216) {
        return None;
    }
    // PSF spectrum, kernel centred on the origin (wrapping).
    let mut psf_spec = vec![(0.0f64, 0.0f64); pw * ph];
    let (rx, ry) = ((psf.width / 2) as i32, (psf.height / 2) as i32);
    for ky in 0..psf.height as i32 {
        for kx in 0..psf.width as i32 {
            let x = (kx - rx).rem_euclid(pw as i32) as usize;
            let y = (ky - ry).rem_euclid(ph as i32) as usize;
            psf_spec[y * pw + x].0 += psf.kernel[ky as usize * psf.width + kx as usize] as f64;
        }
    }
    if !fft2(&mut psf_spec, pw, ph, false) {
        return None;
    }
    let k = noise_to_signal as f64;
    let mut out = [
        vec![0.0f32; w * h],
        vec![0.0f32; w * h],
        vec![0.0f32; w * h],
    ];
    for ch in 0..3 {
        let mirror = |i: usize, n: usize| -> usize {
            if n == 1 {
                return 0;
            }
            let m = i % (2 * n);
            if m < n {
                m
            } else {
                2 * n - 1 - m
            }
        };
        let mut spec = vec![(0.0f64, 0.0f64); pw * ph];
        for y in 0..ph {
            for x in 0..pw {
                spec[y * pw + x].0 = rgb[ch][mirror(y, h) * w + mirror(x, w)] as f64;
            }
        }
        if !fft2(&mut spec, pw, ph, false) {
            return None;
        }
        for i in 0..pw * ph {
            let (hr, hi) = psf_spec[i];
            let denom = hr * hr + hi * hi + k;
            let (sr, si) = spec[i];
            // conj(H) * S / (|H|^2 + K)
            spec[i] = ((hr * sr + hi * si) / denom, (hr * si - hi * sr) / denom);
        }
        if !fft2(&mut spec, pw, ph, true) {
            return None;
        }
        for y in 0..h {
            for x in 0..w {
                out[ch][y * w + x] = spec[y * pw + x].0 as f32;
            }
        }
    }
    Some(assemble(canvas, &out))
}

/// Non-local means denoising. Each pixel becomes a weighted
/// average of pixels within `search_radius`, weights from
/// Gaussian patch similarity over `patch_radius`
/// neighbourhoods; `h` is the filtering strength in luma
/// units (typical `0.05..=0.2`). Work is capped hard —
/// this is the most expensive filter in the crate.
pub fn non_local_means(
    canvas: &Canvas,
    patch_radius: u32,
    search_radius: u32,
    h: f32,
) -> Option<Canvas> {
    if !(1e-4..=2.0).contains(&h) || patch_radius > MAX_NLM_PATCH || search_radius > MAX_NLM_SEARCH
    {
        return None;
    }
    let (w, hgt, rgb) = channels(canvas)?;
    let pr = patch_radius as i32;
    let sr = search_radius as i32;
    let patch = (2 * pr + 1) as usize;
    let search = (2 * sr + 1) as usize;
    let work = (w * hgt)
        .checked_mul(search.checked_mul(search)?)?
        .checked_mul(patch.checked_mul(patch)?)?;
    if work > 1_073_741_824 {
        return None;
    }
    let h2 = (h as f64).powi(2);
    let at = |field: &[f32], x: i32, y: i32| -> f32 {
        field[y.clamp(0, hgt as i32 - 1) as usize * w + x.clamp(0, w as i32 - 1) as usize]
    };
    let mut out = [
        vec![0.0f32; w * hgt],
        vec![0.0f32; w * hgt],
        vec![0.0f32; w * hgt],
    ];
    for y in 0..hgt as i32 {
        for x in 0..w as i32 {
            let (mut wsum, mut acc) = (0.0f64, [0.0f64; 3]);
            let mut max_w = 0.0f64;
            // First pass collects weights so the centre pixel
            // can take the max neighbour weight (the standard
            // fix for NLM's self-weight bias).
            let mut weights: Vec<(i32, i32, f64)> = Vec::with_capacity(search * search);
            for dy in -sr..=sr {
                for dx in -sr..=sr {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    let mut dist = 0.0f64;
                    for py in -pr..=pr {
                        for px in -pr..=pr {
                            for ch in 0..3 {
                                let d = at(&rgb[ch], x + px, y + py)
                                    - at(&rgb[ch], x + dx + px, y + dy + py);
                                dist += (d as f64) * (d as f64);
                            }
                        }
                    }
                    dist /= (patch * patch * 3) as f64;
                    let weight = (-dist / h2).exp();
                    if weight > max_w {
                        max_w = weight;
                    }
                    weights.push((dx, dy, weight));
                }
            }
            weights.push((0, 0, max_w.max(1e-12)));
            for (dx, dy, weight) in weights {
                wsum += weight;
                for ch in 0..3 {
                    acc[ch] += weight * at(&rgb[ch], x + dx, y + dy) as f64;
                }
            }
            let i = y as usize * w + x as usize;
            for ch in 0..3 {
                out[ch][i] = (acc[ch] / wsum.max(1e-12)) as f32;
            }
        }
    }
    Some(assemble(canvas, &out))
}

/// Total-variation denoising (Rudin–Osher–Fatemi) by
/// Chambolle's dual projection. `lambda` is the fidelity
/// weight: smaller `lambda` flattens more (typical
/// `0.02..=0.2` for values in `0..=1`). Lambda must be in
/// 1e-4..=10.0 and iterations in 1..=[`MAX_TV_ITERATIONS`];
/// work capped.
pub fn tv_denoise(canvas: &Canvas, lambda: f32, iterations: u32) -> Option<Canvas> {
    if !(1e-4..=10.0).contains(&lambda) || iterations == 0 || iterations > MAX_TV_ITERATIONS {
        return None;
    }
    let (w, h, rgb) = channels(canvas)?;
    let iters = iterations as usize;
    if (w * h).checked_mul(iters).map_or(true, |x| x > 536_870_912) {
        return None;
    }
    let tau = 0.02f32; // Chambolle step, <= 1/8 for stability
    let mut out = [
        vec![0.0f32; w * h],
        vec![0.0f32; w * h],
        vec![0.0f32; w * h],
    ];
    for ch in 0..3 {
        let f = &rgb[ch];
        // Dual field p = (p1, p2), |p| <= 1.
        let (mut p1, mut p2) = (vec![0.0f32; w * h], vec![0.0f32; w * h]);
        for _ in 0..iters {
            // u = f - lambda * div(p)
            let mut u = vec![0.0f32; w * h];
            for y in 0..h {
                for x in 0..w {
                    let i = y * w + x;
                    let div_x = p1[i] - if x == 0 { 0.0 } else { p1[i - 1] };
                    let div_y = p2[i] - if y == 0 { 0.0 } else { p2[i - w] };
                    u[i] = f[i] - lambda * (div_x + div_y);
                }
            }
            // p += tau * grad(div(p) - f/lambda)
            //    = p - tau * grad(u) / lambda, then project
            // onto the unit ball (Chambolle 2004).
            for y in 0..h {
                for x in 0..w {
                    let i = y * w + x;
                    let gx = if x + 1 < w { u[i + 1] - u[i] } else { 0.0 };
                    let gy = if y + 1 < h { u[i + w] - u[i] } else { 0.0 };
                    let np1 = p1[i] - tau * gx / lambda;
                    let np2 = p2[i] - tau * gy / lambda;
                    let norm = (np1 * np1 + np2 * np2).sqrt().max(1.0);
                    p1[i] = np1 / norm;
                    p2[i] = np2 / norm;
                }
            }
        }
        for y in 0..h {
            for x in 0..w {
                let i = y * w + x;
                let div_x = p1[i] - if x == 0 { 0.0 } else { p1[i - 1] };
                let div_y = p2[i] - if y == 0 { 0.0 } else { p2[i - w] };
                out[ch][i] = f[i] - lambda * (div_x + div_y);
            }
        }
    }
    Some(assemble(canvas, &out))
}

/// Adaptive median filter for impulse (salt-and-pepper)
/// noise: the window grows from 3x3 up to
/// `2*max_radius+1` until the median is not itself an
/// impulse; pixels that are not impulses pass through
/// unchanged, so detail survives.
pub fn adaptive_median(canvas: &Canvas, max_radius: u32) -> Option<Canvas> {
    if max_radius == 0 || max_radius > 8 {
        return None;
    }
    let (w, h, rgb) = channels(canvas)?;
    let max_r = max_radius as i32;
    // Charge what actually runs (proof round 8): 3
    // channels x every radius 1..=max_r (a flat image
    // grows the window at every pixel), not one max-size
    // window. The old charge undercounted by ~10x.
    let window_taps: usize = (1..=max_r as usize).map(|r| (2 * r + 1).pow(2)).sum();
    let work = (w * h).checked_mul(window_taps)?.checked_mul(3)?;
    if work > 268_435_456 {
        return None;
    }
    let mut out = rgb.clone();
    let mut window: Vec<f32> = Vec::new();
    for ch in 0..3 {
        let field = &rgb[ch];
        for y in 0..h as i32 {
            for x in 0..w as i32 {
                let centre = field[y as usize * w + x as usize];
                let mut r = 1i32;
                loop {
                    window.clear();
                    for wy in (y - r).max(0)..=(y + r).min(h as i32 - 1) {
                        for wx in (x - r).max(0)..=(x + r).min(w as i32 - 1) {
                            window.push(field[wy as usize * w + wx as usize]);
                        }
                    }
                    window.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                    let (min, med, max) = (
                        window[0],
                        window[window.len() / 2],
                        window[window.len() - 1],
                    );
                    if med > min && med < max {
                        // Median is clean: keep centre unless
                        // it is itself an impulse.
                        out[ch][y as usize * w + x as usize] = if centre > min && centre < max {
                            centre
                        } else {
                            med
                        };
                        break;
                    }
                    if r >= max_r {
                        out[ch][y as usize * w + x as usize] = med;
                        break;
                    }
                    r += 1;
                }
            }
        }
    }
    Some(assemble(canvas, &out))
}

/// Immerkäer noise estimate: standard deviation of the
/// luma noise, from the Laplacian mask
/// `[[1,-2,1],[-2,4,-2],[1,-2,1]]` which annihilates
/// smooth image content. Returns sigma in `0..=1` units.
pub fn estimate_noise_sigma(canvas: &Canvas) -> Option<f32> {
    let (w, h, rgb) = channels(canvas)?;
    if w < 3 || h < 3 {
        return Some(0.0);
    }
    let luma: Vec<f32> = (0..w * h)
        .map(|i| 0.299 * rgb[0][i] + 0.587 * rgb[1][i] + 0.114 * rgb[2][i])
        .collect();
    let mut sum = 0.0f64;
    for y in 1..h - 1 {
        for x in 1..w - 1 {
            let i = y * w + x;
            let lap = luma[i - w - 1] - 2.0 * luma[i - w] + luma[i - w + 1] - 2.0 * luma[i - 1]
                + 4.0 * luma[i]
                - 2.0 * luma[i + 1]
                + luma[i + w - 1]
                - 2.0 * luma[i + w]
                + luma[i + w + 1];
            sum += lap.abs() as f64;
        }
    }
    let count = ((w - 2) * (h - 2)) as f64;
    // E|lap| for Gaussian noise: sigma_lap = 6*sigma, mean
    // absolute value = sigma_lap * sqrt(2/pi).
    let sigma = sum / count / 6.0 * (std::f64::consts::PI / 2.0).sqrt();
    Some((sigma as f32).clamp(0.0, 1.0))
}

/// Mean gradient magnitude (Tenengrad-style sharpness) of
/// the luma channel, `0..~1`. Higher is sharper; compare
/// before/after restoration on the same canvas.
pub fn sharpness(canvas: &Canvas) -> Option<f32> {
    let (w, h, rgb) = channels(canvas)?;
    if w < 2 || h < 2 {
        return Some(0.0);
    }
    let luma = |x: usize, y: usize| {
        let i = y * w + x;
        0.299 * rgb[0][i] + 0.587 * rgb[1][i] + 0.114 * rgb[2][i]
    };
    let mut sum = 0.0f64;
    for y in 0..h - 1 {
        for x in 0..w - 1 {
            let gx = luma(x + 1, y) - luma(x, y);
            let gy = luma(x, y + 1) - luma(x, y);
            sum += ((gx * gx + gy * gy) as f64).sqrt();
        }
    }
    Some((sum / ((w - 1) * (h - 1)) as f64) as f32)
}

/// Mean squared error between two same-sized canvases in
/// `0..=1` channel units — the restoration scoreboard.
pub fn mean_squared_error(a: &Canvas, b: &Canvas) -> Option<f32> {
    if a.width != b.width || a.height != b.height {
        return None;
    }
    let (_, _, ra) = channels(a)?;
    let (_, _, rb) = channels(b)?;
    let mut sum = 0.0f64;
    for ch in 0..3 {
        for i in 0..ra[ch].len() {
            let d = (ra[ch][i] - rb[ch][i]) as f64;
            sum += d * d;
        }
    }
    Some((sum / (3 * ra[0].len()) as f64) as f32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(w: u32, h: u32) -> Canvas {
        let mut c = Canvas::new(w, h, 0xff00_0000);
        for y in 0..h {
            for x in 0..w {
                let v = 128.0
                    + 70.0 * ((x as f32) * 0.30).sin() * ((y as f32) * 0.22).cos()
                    + if (x / 8 + y / 8) % 2 == 0 {
                        25.0
                    } else {
                        -25.0
                    };
                let g = v.round().clamp(0.0, 255.0) as u32;
                c.pixels[(y * w + x) as usize] =
                    0xff00_0000 | (g << 16) | (((g * 3 / 4) & 0xff) << 8) | (255 - g);
            }
        }
        c
    }

    /// Deterministic Gaussian-ish noise via summed uniforms.
    fn add_noise(canvas: &Canvas, sigma: f32, seed: u32) -> Canvas {
        let mut state = seed.max(1);
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 8) as f32 / (1 << 24) as f32
        };
        let mut out = canvas.clone();
        for px in out.pixels.iter_mut() {
            let mut ch = [0u32; 3];
            for (k, shift) in [16, 8, 0].iter().enumerate() {
                let noise: f32 = (0..4).map(|_| next() - 0.5).sum::<f32>() / 2.0;
                let v = ((*px >> shift) & 0xff) as f32 + noise * sigma * 255.0 * 2.0;
                ch[k] = v.round().clamp(0.0, 255.0) as u32;
            }
            *px = 0xff00_0000 | (ch[0] << 16) | (ch[1] << 8) | ch[2];
        }
        out
    }

    #[test]
    fn psf_constructors_normalised_and_shaped() {
        for psf in [
            Psf::gaussian(1.5).unwrap(),
            Psf::motion(9.0, 30.0).unwrap(),
            Psf::disk(3.0).unwrap(),
            Psf::box_psf(5).unwrap(),
            Psf::airy(1.2).unwrap(),
        ] {
            assert!((psf.mass() - 1.0).abs() < 1e-4, "mass {}", psf.mass());
            assert_eq!(psf.width % 2, 1);
        }
        // Horizontal motion: mass only in the centre row band.
        let m = Psf::motion(11.0, 0.0).unwrap();
        let centre = m.height / 2;
        let off: f32 = m
            .kernel
            .iter()
            .enumerate()
            .filter(|(i, _)| i / m.width != centre)
            .map(|(_, &k)| k)
            .sum();
        assert!(off < 0.02, "off-row mass {off}");
        // Airy centre is the peak.
        let a = Psf::airy(1.0).unwrap();
        let mid = a.kernel[a.kernel.len() / 2];
        assert!(a.kernel.iter().all(|&k| k <= mid + 1e-9));
        // Invalid kernels refused.
        assert!(Psf::from_kernel(2, 2, vec![1.0; 4]).is_none());
        assert!(Psf::from_kernel(3, 3, vec![0.0; 9]).is_none());
        assert!(Psf::from_kernel(3, 3, vec![f32::NAN; 9]).is_none());
        assert!(Psf::gaussian(-1.0).is_none());
        assert!(Psf::motion(0.5, 0.0).is_none());
    }

    #[test]
    fn richardson_lucy_and_wiener_deblur() {
        let original = pattern(64, 64);
        let psf = Psf::gaussian(1.4).unwrap();
        let blurred = convolve_psf(&original, &psf).unwrap();
        let blur_err = mean_squared_error(&original, &blurred).unwrap();
        assert!(blur_err > 0.0);
        assert!(sharpness(&blurred).unwrap() < sharpness(&original).unwrap());
        let rl = richardson_lucy(&blurred, &psf, 30).unwrap();
        let rl_err = mean_squared_error(&original, &rl).unwrap();
        assert!(rl_err < blur_err * 0.6, "RL {rl_err} vs blur {blur_err}");
        let wiener = wiener_deconvolve(&blurred, &psf, 1e-3).unwrap();
        let w_err = mean_squared_error(&original, &wiener).unwrap();
        assert!(w_err < blur_err, "Wiener {w_err} vs blur {blur_err}");
        // Motion blur is invertible too.
        let motion = Psf::motion(7.0, 0.0).unwrap();
        let smeared = convolve_psf(&original, &motion).unwrap();
        let fixed = richardson_lucy(&smeared, &motion, 40).unwrap();
        assert!(
            mean_squared_error(&original, &fixed).unwrap()
                < mean_squared_error(&original, &smeared).unwrap()
        );
    }

    #[test]
    fn denoisers_reduce_error() {
        let clean = Canvas::new(48, 48, 0xff80_8080);
        let noisy = add_noise(&clean, 0.06, 42);
        let noisy_err = mean_squared_error(&clean, &noisy).unwrap();
        let nlm = non_local_means(&noisy, 2, 4, 0.12).unwrap();
        assert!(
            mean_squared_error(&clean, &nlm).unwrap() < noisy_err * 0.4,
            "NLM err"
        );
        let tv = tv_denoise(&noisy, 0.08, 150).unwrap();
        assert!(
            mean_squared_error(&clean, &tv).unwrap() < noisy_err * 0.5,
            "TV err"
        );
        // Noise estimate lands in the right ballpark and a
        // clean canvas reads ~zero.
        let sigma = estimate_noise_sigma(&noisy).unwrap();
        assert!(sigma > 0.02 && sigma < 0.2, "sigma {sigma}");
        assert!(estimate_noise_sigma(&clean).unwrap() < 0.005);
    }

    #[test]
    fn adaptive_median_kills_impulses_keeps_detail() {
        let mut c = pattern(48, 48);
        let clean = c.clone();
        // 10% salt-and-pepper.
        let mut state = 7u32;
        for px in c.pixels.iter_mut() {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            if state % 10 == 0 {
                *px = if state % 20 == 0 {
                    0xffff_ffff
                } else {
                    0xff00_0000
                };
            }
        }
        let fixed = adaptive_median(&c, 3).unwrap();
        assert!(
            mean_squared_error(&clean, &fixed).unwrap()
                < mean_squared_error(&clean, &c).unwrap() * 0.4
        );
        // A clean smooth ramp is untouched (its centre is
        // always the window median, never an impulse).
        let mut ramp = Canvas::new(48, 48, 0xff00_0000);
        for y in 0..48u32 {
            for x in 0..48u32 {
                let g = 40 + x * 3 + y;
                ramp.pixels[(y * 48 + x) as usize] = 0xff00_0000 | (g << 16) | (g << 8) | g;
            }
        }
        let untouched = adaptive_median(&ramp, 2).unwrap();
        // Interior exactly untouched (border windows are
        // truncated, so border extrema may be replaced).
        for y in 2..46 {
            for x in 2..46 {
                assert_eq!(untouched.pixels[y * 48 + x], ramp.pixels[y * 48 + x]);
            }
        }
    }

    #[test]
    fn hostile_inputs_refused_not_panicking() {
        let a = Canvas::new(16, 16, 0xff80_8080);
        let psf = Psf::gaussian(1.0).unwrap();
        let mut broken = a.clone();
        broken.pixels.truncate(2);
        assert!(convolve_psf(&broken, &psf).is_none());
        assert!(richardson_lucy(&broken, &psf, 10).is_none());
        assert!(wiener_deconvolve(&a, &psf, f32::NAN).is_none());
        assert!(wiener_deconvolve(&a, &psf, -1.0).is_none());
        assert!(non_local_means(&a, 2, 4, 0.0).is_none());
        let big = Canvas::new(128, 128, 0xff80_8080);
        assert!(non_local_means(&big, u32::MAX, u32::MAX, 0.1).is_none()); // work cap
        assert!(tv_denoise(&a, f32::INFINITY, 10).is_none());
        assert!(mean_squared_error(&a, &Canvas::new(8, 8, 0)).is_none());
        // Huge iteration counts clamp instead of hanging:
        // (work cap refuses this combination outright).
        assert!(richardson_lucy(&a, &Psf::box_psf(63).unwrap(), u32::MAX).is_none());
    }

    #[test]
    fn forged_psf_refused_not_panicking() {
        // Regression (Glint Leap-13 review): Psf fields are
        // public, so entry points must re-validate. The
        // first case used to pass the kernel-length work
        // check and panic indexing kernel[ky*width+kx].
        let a = Canvas::new(16, 16, 0xff80_8080);
        let forged = [
            // Huge sides, tiny kernel.
            Psf {
                width: 100_000,
                height: 100_000,
                kernel: vec![1.0],
            },
            // Kernel shorter than width*height.
            Psf {
                width: 5,
                height: 5,
                kernel: vec![1.0; 3],
            },
            // Kernel longer than width*height.
            Psf {
                width: 3,
                height: 3,
                kernel: vec![1.0; 25],
            },
            // Even side (no centre).
            Psf {
                width: 4,
                height: 4,
                kernel: vec![1.0; 16],
            },
            // Side beyond the cap, consistent length.
            Psf {
                width: 65,
                height: 65,
                kernel: vec![1.0; 65 * 65],
            },
            // Non-finite / negative / zero-mass entries.
            Psf {
                width: 3,
                height: 3,
                kernel: vec![f32::NAN; 9],
            },
            Psf {
                width: 3,
                height: 3,
                kernel: vec![f32::INFINITY; 9],
            },
            Psf {
                width: 3,
                height: 3,
                kernel: vec![-1.0; 9],
            },
            Psf {
                width: 3,
                height: 3,
                kernel: vec![0.0; 9],
            },
            Psf {
                width: 0,
                height: 0,
                kernel: vec![],
            },
        ];
        for psf in &forged {
            assert!(convolve_psf(&a, psf).is_none(), "{psf:?}");
            assert!(richardson_lucy(&a, psf, 10).is_none(), "{psf:?}");
            assert!(wiener_deconvolve(&a, psf, 1e-3).is_none(), "{psf:?}");
        }
        // A hand-built normalised kernel works; an
        // unnormalised one (mass 9) refuses (proof16).
        let unnormalised = Psf {
            width: 3,
            height: 3,
            kernel: vec![1.0; 9],
        };
        assert!(convolve_psf(&a, &unnormalised).is_none());
        let ok = Psf {
            width: 3,
            height: 3,
            kernel: vec![1.0 / 9.0; 9],
        };
        assert!(convolve_psf(&a, &ok).is_some());
        assert!(wiener_deconvolve(&a, &ok, 1e-3).is_some());
    }
}
