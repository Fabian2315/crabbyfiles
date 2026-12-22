//! Convolution & edge-preserving filters (Paint Leap-8).
//!
//! `canvas` has fixed 3×3 sharpen/emboss/Sobel and a
//! Gaussian blur; there was no general kernel machinery and
//! no edge-preserving smoothing. This module adds:
//!
//! - **General convolution** ([`convolve`]) with arbitrary
//!   odd kernels up to 15×15, divisor/bias, and four border
//!   modes ([`EdgeMode`]: clamp/wrap/mirror/constant), plus
//!   **separable convolution** ([`convolve_separable`]) and
//!   kernel factories (box, Gaussian, Sobel, Laplacian,
//!   emboss, sharpen, motion-blur at an angle).
//! - **Bilateral filter** ([`bilateral`]): spatial × range
//!   Gaussian weights — smooths flat areas, keeps edges.
//! - **Anisotropic diffusion** ([`anisotropic_diffusion`]):
//!   Perona–Malik iterations with exponential conductance.
//! - **Kuwahara filter** ([`kuwahara`]): picks the
//!   lowest-variance quadrant mean — the painterly
//!   flattening filter.
//! - **Unsharp mask** ([`unsharp_mask`]) with radius /
//!   amount / threshold, and **high-pass** ([`high_pass`]).
//!
//! Honest limits: filters act on straight (non-premultiplied)
//! RGB and preserve the centre alpha, so a hard alpha edge
//! can bleed colour from transparent pixels — composite
//! first for production work; bilateral/Kuwahara are
//! O(pixels × window²) with radius capped accordingly;
//! diffusion stability requires the step clamp applied here
//! (γ ≤ 0.25 for the 4-neighbour scheme).
//!
//! Hostile-input rules: inconsistent canvases refused,
//! kernels validated (odd, bounded, finite), parameters
//! clamped/sanitised, work bounded by [`MAX_FILTER_WORK`],
//! no panics, deterministic.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Largest canvas (pixels) filters will process.
pub const MAX_FILTER_PIXELS: usize = 33_554_432;
/// Largest kernel side (must be odd).
pub const MAX_KERNEL_SIDE: usize = 15;
/// Bound on pixels × window area for one filter call.
pub const MAX_FILTER_WORK: u64 = 2_000_000_000;
/// Largest bilateral/Kuwahara/unsharp radius.
pub const MAX_FILTER_RADIUS: u32 = 16;
/// Most diffusion iterations.
pub const MAX_DIFFUSION_ITERATIONS: u32 = 200;

/// How convolution samples outside the canvas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeMode {
    /// Replicate the nearest edge pixel.
    Clamp,
    /// Tile the image.
    Wrap,
    /// Reflect about the edge (…c b | a b c … c | b a…).
    Mirror,
    /// A fixed colour outside.
    Constant(u32),
}

fn usable(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_FILTER_PIXELS
}

fn rgb(px: u32) -> [f32; 3] {
    // Fully transparent pixels have no colour: their
    // stored RGB must not bleed into filtered neighbours.
    if px >> 24 == 0 {
        return [0.0; 3];
    }
    [
        ((px >> 16) & 0xff) as f32,
        ((px >> 8) & 0xff) as f32,
        (px & 0xff) as f32,
    ]
}

fn pack(alpha: u32, c: [f32; 3]) -> u32 {
    if alpha == 0 {
        return 0; // canonical transparent
    }
    let q = |v: f32| v.round().clamp(0.0, 255.0) as u32;
    (alpha << 24) | (q(c[0]) << 16) | (q(c[1]) << 8) | q(c[2])
}

fn sample(canvas: &Canvas, x: i32, y: i32, edge: EdgeMode) -> u32 {
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let (sx, sy) = match edge {
        EdgeMode::Clamp => (x.clamp(0, w - 1), y.clamp(0, h - 1)),
        EdgeMode::Wrap => (x.rem_euclid(w), y.rem_euclid(h)),
        EdgeMode::Mirror => {
            let mirror = |v: i32, n: i32| -> i32 {
                if n == 1 {
                    return 0;
                }
                let period = 2 * (n - 1);
                let m = v.rem_euclid(period);
                if m >= n {
                    period - m
                } else {
                    m
                }
            };
            (mirror(x, w), mirror(y, h))
        }
        EdgeMode::Constant(colour) => {
            if x < 0 || y < 0 || x >= w || y >= h {
                return colour;
            }
            (x, y)
        }
    };
    canvas.pixels[(sy * w + sx) as usize]
}

/// Convolve with a row-major `kw × kh` kernel (both odd,
/// ≤ [`MAX_KERNEL_SIDE`], all finite). `divisor` 0 or
/// non-finite means "sum of kernel, or 1 if that is ~0".
/// `bias` is added after division (emboss-style).
pub fn convolve(
    canvas: &Canvas,
    kernel: &[f32],
    kw: usize,
    kh: usize,
    divisor: f32,
    bias: f32,
    edge: EdgeMode,
) -> Option<Canvas> {
    if !usable(canvas)
        || kw == 0
        || kh == 0
        || kw % 2 == 0
        || kh % 2 == 0
        || kw > MAX_KERNEL_SIDE
        || kh > MAX_KERNEL_SIDE
        || kernel.len() != kw * kh
        || kernel.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    if canvas.pixels.len() as u64 * (kw * kh) as u64 > MAX_FILTER_WORK {
        return None;
    }
    // Scale the kernel by its largest tap before any
    // summing: finite-but-huge taps (3e38) summed to inf
    // (divisor inf -> bias-only output) or inf-inf=NaN
    // (black), and tiny taps underflowed the same way.
    // Scaling kernel and divisor by the same factor is
    // exact; bias is added after division, unscaled.
    let scale = kernel.iter().fold(0f32, |m, v| m.max(v.abs()));
    let kernel: Vec<f32> = if scale > 0.0 && scale != 1.0 {
        kernel.iter().map(|v| v / scale).collect()
    } else {
        kernel.to_vec()
    };
    let kernel = &kernel[..];
    let divisor = if divisor.is_finite() && divisor != 0.0 {
        divisor / scale.max(f32::MIN_POSITIVE)
    } else {
        let sum: f32 = kernel.iter().sum();
        if sum.abs() > 1e-9 {
            sum
        } else {
            1.0
        }
    };
    let divisor = if divisor.is_finite() && divisor != 0.0 {
        divisor
    } else if divisor.is_infinite() {
        // Divisor dwarfed the kernel: output is bias only,
        // represented exactly by an infinite divisor.
        divisor
    } else {
        1.0
    };
    let bias = if bias.is_finite() {
        bias.clamp(-255.0, 255.0)
    } else {
        0.0
    };
    let (rx, ry) = ((kw / 2) as i32, (kh / 2) as i32);
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let mut out = canvas.clone();
    for y in 0..h {
        for x in 0..w {
            let mut acc = [0f32; 3];
            for ky in 0..kh as i32 {
                for kx in 0..kw as i32 {
                    let weight = kernel[ky as usize * kw + kx as usize];
                    if weight == 0.0 {
                        continue;
                    }
                    let c = rgb(sample(canvas, x + kx - rx, y + ky - ry, edge));
                    for ch in 0..3 {
                        acc[ch] += weight * c[ch];
                    }
                }
            }
            let centre = canvas.pixels[(y * w + x) as usize];
            out.pixels[(y * w + x) as usize] = pack(
                centre >> 24,
                [
                    acc[0] / divisor + bias,
                    acc[1] / divisor + bias,
                    acc[2] / divisor + bias,
                ],
            );
        }
    }
    Some(out)
}

/// Separable convolution: horizontal 1D kernel then
/// vertical (each odd length ≤ [`MAX_KERNEL_SIDE`],
/// normalised by their own sums when a sum is non-zero).
pub fn convolve_separable(
    canvas: &Canvas,
    kernel_x: &[f32],
    kernel_y: &[f32],
    edge: EdgeMode,
) -> Option<Canvas> {
    let norm = |k: &[f32]| -> Option<Vec<f32>> {
        if k.is_empty()
            || k.len() % 2 == 0
            || k.len() > MAX_KERNEL_SIDE
            || k.iter().any(|v| !v.is_finite())
        {
            return None;
        }
        let scale = k.iter().fold(0f32, |m, v| m.max(v.abs()));
        if scale == 0.0 {
            return Some(k.to_vec());
        }
        let scaled: Vec<f32> = k.iter().map(|v| v / scale).collect();
        let sum: f32 = scaled.iter().sum();
        Some(if sum.abs() > 1e-9 {
            scaled.iter().map(|v| v / sum).collect()
        } else {
            scaled
        })
    };
    let kx = norm(kernel_x)?;
    let ky = norm(kernel_y)?;
    let horiz = convolve(canvas, &kx, kx.len(), 1, 1.0, 0.0, edge)?;
    convolve(&horiz, &ky, 1, ky.len(), 1.0, 0.0, edge)
}

/// Box-blur kernel `(2r+1)²`, radius clamped so the side
/// fits [`MAX_KERNEL_SIDE`].
pub fn box_kernel(radius: u32) -> (Vec<f32>, usize) {
    let r = radius.min(7) as usize;
    let side = 2 * r + 1;
    (vec![1.0; side * side], side)
}

/// 1D Gaussian kernel for `sigma` (radius = ceil(3σ),
/// capped); pair with [`convolve_separable`].
pub fn gaussian_kernel_1d(sigma: f32) -> Vec<f32> {
    let sigma = if sigma.is_finite() {
        sigma.clamp(0.1, 8.0)
    } else {
        1.0
    };
    let r = ((sigma * 3.0).ceil() as i32).clamp(1, 7);
    (-r..=r)
        .map(|i| (-(i as f32).powi(2) / (2.0 * sigma * sigma)).exp())
        .collect()
}

/// Sobel gradient kernel (x direction; transpose for y by
/// passing `vertical=true`).
pub fn sobel_kernel(vertical: bool) -> [f32; 9] {
    if vertical {
        [-1.0, -2.0, -1.0, 0.0, 0.0, 0.0, 1.0, 2.0, 1.0]
    } else {
        [-1.0, 0.0, 1.0, -2.0, 0.0, 2.0, -1.0, 0.0, 1.0]
    }
}

/// Laplacian (4-neighbour) kernel.
pub fn laplacian_kernel() -> [f32; 9] {
    [0.0, -1.0, 0.0, -1.0, 4.0, -1.0, 0.0, -1.0, 0.0]
}

/// Motion-blur kernel: `length` taps along `angle_deg`
/// (0 = horizontal), as a square kernel with side =
/// smallest odd ≥ length (capped). Taps are placed by
/// rounding the line positions; weights are uniform.
pub fn motion_blur_kernel(length: u32, angle_deg: f32) -> (Vec<f32>, usize) {
    let length = length.clamp(1, MAX_KERNEL_SIDE as u32);
    let side = if length % 2 == 1 { length } else { length + 1 } as usize;
    let angle = if angle_deg.is_finite() {
        // Reduce first: 1e38 degrees to_radians() is inf,
        // sin/cos NaN, kernel collapses to identity.
        angle_deg.rem_euclid(360.0)
    } else {
        0.0
    };
    let (sin, cos) = angle.to_radians().sin_cos();
    let mut kernel = vec![0f32; side * side];
    let centre = (side / 2) as i32;
    let mut taps = 0f32;
    for i in 0..length {
        let t = i as f32 - (length - 1) as f32 / 2.0;
        let x = centre + (t * cos).round() as i32;
        let y = centre + (t * sin).round() as i32;
        if x >= 0 && y >= 0 && (x as usize) < side && (y as usize) < side {
            kernel[y as usize * side + x as usize] += 1.0;
            taps += 1.0;
        }
    }
    if taps > 0.0 {
        for v in &mut kernel {
            *v /= taps;
        }
    }
    (kernel, side)
}

fn window_work_ok(canvas: &Canvas, radius: u32) -> bool {
    let side = 2 * radius as u64 + 1;
    usable(canvas) && canvas.pixels.len() as u64 * side * side <= MAX_FILTER_WORK
}

/// Bilateral filter: Gaussian spatial weights (σ_space)
/// times Gaussian range weights over colour distance
/// (σ_color, in 0..255 units). Large σ_color → plain
/// Gaussian blur; small → edges preserved.
pub fn bilateral(
    canvas: &Canvas,
    radius: u32,
    sigma_space: f32,
    sigma_color: f32,
) -> Option<Canvas> {
    if radius == 0 {
        return usable(canvas).then(|| canvas.clone());
    }
    let radius = radius.min(MAX_FILTER_RADIUS);
    if !window_work_ok(canvas, radius) {
        return None;
    }
    let ss = if sigma_space.is_finite() {
        sigma_space.clamp(0.1, 64.0)
    } else {
        radius as f32
    };
    let sc = if sigma_color.is_finite() {
        sigma_color.clamp(1.0, 512.0)
    } else {
        32.0
    };
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let r = radius as i32;
    let mut out = canvas.clone();
    for y in 0..h {
        for x in 0..w {
            let centre = canvas.pixels[(y * w + x) as usize];
            let cc = rgb(centre);
            let (mut acc, mut wsum) = ([0f32; 3], 0f32);
            for dy in -r..=r {
                for dx in -r..=r {
                    let c = rgb(sample(canvas, x + dx, y + dy, EdgeMode::Clamp));
                    let spatial = (-((dx * dx + dy * dy) as f32) / (2.0 * ss * ss)).exp();
                    let dist2: f32 = (0..3).map(|ch| (c[ch] - cc[ch]).powi(2)).sum();
                    let weight = spatial * (-dist2 / (2.0 * sc * sc)).exp();
                    for ch in 0..3 {
                        acc[ch] += weight * c[ch];
                    }
                    wsum += weight;
                }
            }
            out.pixels[(y * w + x) as usize] =
                pack(centre >> 24, [acc[0] / wsum, acc[1] / wsum, acc[2] / wsum]);
        }
    }
    Some(out)
}

/// Perona–Malik anisotropic diffusion: `iterations` steps
/// of edge-stopping smoothing. `kappa` is the gradient
/// magnitude (per channel, 0..255) above which diffusion
/// is suppressed; `gamma` is the step size, clamped to the
/// stable range (0, 0.25].
pub fn anisotropic_diffusion(
    canvas: &Canvas,
    iterations: u32,
    kappa: f32,
    gamma: f32,
) -> Option<Canvas> {
    if !usable(canvas) {
        return None;
    }
    if iterations == 0 {
        return Some(canvas.clone());
    }
    let iterations = iterations.min(MAX_DIFFUSION_ITERATIONS);
    if canvas.pixels.len() as u64 * iterations as u64 > MAX_FILTER_WORK {
        return None;
    }
    let kappa = if kappa.is_finite() {
        kappa.clamp(1.0, 255.0)
    } else {
        30.0
    };
    let gamma = if gamma.is_finite() {
        gamma.clamp(0.01, 0.25)
    } else {
        0.2
    };
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let mut cur: Vec<[f32; 3]> = canvas.pixels.iter().map(|&p| rgb(p)).collect();
    for _ in 0..iterations {
        let prev = cur.clone();
        for y in 0..h {
            for x in 0..w {
                let i = y * w + x;
                for ch in 0..3 {
                    let mut delta = 0f32;
                    for (nx, ny) in [
                        (x.saturating_sub(1), y),
                        ((x + 1).min(w - 1), y),
                        (x, y.saturating_sub(1)),
                        (x, (y + 1).min(h - 1)),
                    ] {
                        let grad = prev[ny * w + nx][ch] - prev[i][ch];
                        let conductance = (-(grad / kappa).powi(2)).exp();
                        delta += conductance * grad;
                    }
                    cur[i][ch] = prev[i][ch] + gamma * delta;
                }
            }
        }
    }
    let mut out = canvas.clone();
    for (px, c) in out.pixels.iter_mut().zip(cur.iter()) {
        *px = pack(*px >> 24, *c);
    }
    Some(out)
}

/// Kuwahara filter: output is the mean of the
/// lowest-variance quadrant of the `(2r+1)²` window —
/// flattens texture while keeping edges crisp (painterly).
pub fn kuwahara(canvas: &Canvas, radius: u32) -> Option<Canvas> {
    if radius == 0 {
        return usable(canvas).then(|| canvas.clone());
    }
    let radius = radius.min(MAX_FILTER_RADIUS);
    if !window_work_ok(canvas, radius) {
        return None;
    }
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let r = radius as i32;
    let mut out = canvas.clone();
    // Quadrants: [x range, y range] relative offsets.
    let quads = [(-r, 0, -r, 0), (0, r, -r, 0), (-r, 0, 0, r), (0, r, 0, r)];
    for y in 0..h {
        for x in 0..w {
            let centre = canvas.pixels[(y * w + x) as usize];
            let mut best: Option<(f32, [f32; 3])> = None;
            for &(x0, x1, y0, y1) in &quads {
                let (mut sum, mut sumsq, mut n) = ([0f64; 3], [0f64; 3], 0f64);
                for dy in y0..=y1 {
                    for dx in x0..=x1 {
                        let c = rgb(sample(canvas, x + dx, y + dy, EdgeMode::Clamp));
                        for ch in 0..3 {
                            sum[ch] += c[ch] as f64;
                            sumsq[ch] += (c[ch] as f64).powi(2);
                        }
                        n += 1.0;
                    }
                }
                let mean = [sum[0] / n, sum[1] / n, sum[2] / n];
                let var: f64 = (0..3)
                    .map(|ch| (sumsq[ch] / n - mean[ch].powi(2)).max(0.0))
                    .sum();
                if best.map_or(true, |(bv, _)| (var as f32) < bv) {
                    best = Some((var as f32, [mean[0] as f32, mean[1] as f32, mean[2] as f32]));
                }
            }
            out.pixels[(y * w + x) as usize] = pack(centre >> 24, best.unwrap().1);
        }
    }
    Some(out)
}

fn gaussian_blur(canvas: &Canvas, radius: u32) -> Option<Canvas> {
    let sigma = (radius as f32 / 2.0).max(0.5);
    let kernel = gaussian_kernel_1d(sigma);
    convolve_separable(canvas, &kernel, &kernel, EdgeMode::Clamp)
}

/// Unsharp mask: `out = in + amount × (in − blur)` where
/// the difference exceeds `threshold` (per channel), else
/// unchanged — sharpens edges without amplifying grain.
pub fn unsharp_mask(canvas: &Canvas, radius: u32, amount: f32, threshold: f32) -> Option<Canvas> {
    if !usable(canvas) {
        return None;
    }
    let radius = radius.clamp(1, MAX_FILTER_RADIUS);
    let amount = if amount.is_finite() {
        amount.clamp(0.0, 10.0)
    } else {
        1.0
    };
    let threshold = if threshold.is_finite() {
        threshold.clamp(0.0, 255.0)
    } else {
        0.0
    };
    let blurred = gaussian_blur(canvas, radius)?;
    let mut out = canvas.clone();
    for (px, &b) in out.pixels.iter_mut().zip(blurred.pixels.iter()) {
        let (c, bc) = (rgb(*px), rgb(b));
        let mut res = [0f32; 3];
        for ch in 0..3 {
            let diff = c[ch] - bc[ch];
            res[ch] = if diff.abs() > threshold {
                c[ch] + amount * diff
            } else {
                c[ch]
            };
        }
        *px = pack(*px >> 24, res);
    }
    Some(out)
}

/// High-pass: `128 + (in − blur)` — mid-grey where flat,
/// the detail layer for frequency-separation retouching.
pub fn high_pass(canvas: &Canvas, radius: u32) -> Option<Canvas> {
    if !usable(canvas) {
        return None;
    }
    let blurred = gaussian_blur(canvas, radius.clamp(1, MAX_FILTER_RADIUS))?;
    let mut out = canvas.clone();
    for (px, &b) in out.pixels.iter_mut().zip(blurred.pixels.iter()) {
        let (c, bc) = (rgb(*px), rgb(b));
        *px = pack(
            *px >> 24,
            [
                128.0 + c[0] - bc[0],
                128.0 + c[1] - bc[1],
                128.0 + c[2] - bc[2],
            ],
        );
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn half() -> Canvas {
        // Left black, right white, sharp vertical edge.
        let mut c = Canvas::new(20, 10, 0xff00_0000);
        for y in 0..10usize {
            for x in 10..20usize {
                c.pixels[y * 20 + x] = 0xffff_ffff;
            }
        }
        c
    }
    fn red(c: &Canvas, x: i32, y: i32) -> u32 {
        (c.get(x, y).unwrap() >> 16) & 0xff
    }

    #[test]
    fn identity_and_box() {
        let c = half();
        let id = convolve(
            &c,
            &[0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0],
            3,
            3,
            0.0,
            0.0,
            EdgeMode::Clamp,
        )
        .unwrap();
        assert_eq!(id.pixels, c.pixels);
        let (k, side) = box_kernel(2);
        let blurred = convolve(&c, &k, side, side, 0.0, 0.0, EdgeMode::Clamp).unwrap();
        assert!(
            red(&blurred, 9, 5) > 0 && red(&blurred, 9, 5) < 255,
            "edge softened"
        );
        assert_eq!(red(&blurred, 0, 5), 0);
        assert_eq!(red(&blurred, 19, 5), 255);
    }

    #[test]
    fn edge_modes_differ() {
        let c = half();
        let shift_left = [0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0]; // sample x-1
        let clamp = convolve(&c, &shift_left, 3, 3, 1.0, 0.0, EdgeMode::Clamp).unwrap();
        let wrap = convolve(&c, &shift_left, 3, 3, 1.0, 0.0, EdgeMode::Wrap).unwrap();
        let constant = convolve(
            &c,
            &shift_left,
            3,
            3,
            1.0,
            0.0,
            EdgeMode::Constant(0xffff_0000),
        )
        .unwrap();
        assert_eq!(red(&clamp, 0, 5), 0);
        assert_eq!(red(&wrap, 0, 5), 255, "wraps to white right edge");
        assert_eq!(red(&constant, 0, 5), 255);
        let mirror = convolve(&c, &shift_left, 3, 3, 1.0, 0.0, EdgeMode::Mirror).unwrap();
        assert_eq!(red(&mirror, 0, 5), 0);
    }

    #[test]
    fn separable_gaussian_and_kernels() {
        let k = gaussian_kernel_1d(1.0);
        assert_eq!(k.len() % 2, 1);
        let blurred = convolve_separable(&half(), &k, &k, EdgeMode::Clamp).unwrap();
        assert!(red(&blurred, 9, 5) > 0 && red(&blurred, 10, 5) < 255);
        let (mk, side) = motion_blur_kernel(5, 0.0);
        let sum: f32 = mk.iter().sum();
        assert!((sum - 1.0).abs() < 0.01 && side == 5);
        let sobel = convolve(
            &half(),
            &sobel_kernel(false),
            3,
            3,
            1.0,
            0.0,
            EdgeMode::Clamp,
        )
        .unwrap();
        assert_eq!(
            red(&sobel, 10, 5),
            255,
            "strong x gradient at edge (clamped)"
        );
        assert_eq!(red(&sobel, 2, 5), 0);
        let lap = convolve(
            &half(),
            &laplacian_kernel(),
            3,
            3,
            1.0,
            128.0,
            EdgeMode::Clamp,
        )
        .unwrap();
        assert_eq!(red(&lap, 2, 5), 128, "flat area = bias");
    }

    #[test]
    fn bilateral_preserves_edge_smooths_noise() {
        let mut c = half();
        // Salt noise in the black half.
        c.pixels[5 * 20 + 3] = 0xff40_4040;
        let out = bilateral(&c, 3, 3.0, 60.0).unwrap();
        assert!(red(&out, 3, 5) < 48, "noise smoothed toward black");
        assert!(red(&out, 9, 5) < 40, "edge not bled: {}", red(&out, 9, 5));
        assert!(red(&out, 10, 5) > 215);
    }

    #[test]
    fn diffusion_smooths_flat_keeps_edge() {
        let mut c = Canvas::new(20, 10, 0xff80_8080);
        c.pixels[5 * 20 + 5] = 0xffc0_c0c0; // bump
        for y in 0..10usize {
            for x in 14..20usize {
                c.pixels[y * 20 + x] = 0xff00_0000; // hard edge
            }
        }
        let out = anisotropic_diffusion(&c, 20, 30.0, 0.2).unwrap();
        assert!(
            red(&out, 5, 5) < 0xc0 && red(&out, 5, 5) > 0x80,
            "bump relaxed"
        );
        assert!(
            red(&out, 13, 5) > 100,
            "edge preserved: {}",
            red(&out, 13, 5)
        );
    }

    #[test]
    fn kuwahara_flattens_but_keeps_edge() {
        let mut c = half();
        // Checker noise on the white side.
        for y in 0..10usize {
            for x in 12..20usize {
                if (x + y) % 2 == 0 {
                    c.pixels[y * 20 + x] = 0xffc8_c8c8;
                }
            }
        }
        let out = kuwahara(&c, 2).unwrap();
        assert!(red(&out, 9, 5) < 30, "black side stays black");
        let v = red(&out, 16, 5);
        assert!((0xc8..=0xff).contains(&v));
    }

    #[test]
    fn unsharp_and_high_pass() {
        let c = half();
        let sharp = unsharp_mask(&c, 2, 1.5, 0.0).unwrap();
        assert_eq!(red(&sharp, 10, 5), 255);
        assert_eq!(red(&sharp, 9, 5), 0);
        // Threshold above the diff leaves pixels untouched.
        let flat = Canvas::new(8, 8, 0xff80_8080);
        assert_eq!(
            unsharp_mask(&flat, 2, 2.0, 5.0).unwrap().pixels,
            flat.pixels
        );
        let hp = high_pass(&flat, 2).unwrap();
        assert!(
            hp.pixels.iter().all(|&p| p == 0xff80_8080),
            "flat = mid grey"
        );
        let hp_edge = high_pass(&c, 2).unwrap();
        assert!(red(&hp_edge, 10, 5) > 128 && red(&hp_edge, 9, 5) < 128);
    }

    #[test]
    fn hostile_kernels_refused() {
        let c = half();
        assert!(
            convolve(&c, &[1.0; 4], 2, 2, 1.0, 0.0, EdgeMode::Clamp).is_none(),
            "even"
        );
        assert!(convolve(&c, &[f32::NAN; 9], 3, 3, 1.0, 0.0, EdgeMode::Clamp).is_none());
        assert!(
            convolve(&c, &[1.0; 8], 3, 3, 1.0, 0.0, EdgeMode::Clamp).is_none(),
            "len"
        );
        assert!(convolve_separable(&c, &[1.0, 1.0], &[1.0], EdgeMode::Clamp).is_none());
        let bad = Canvas {
            width: 4,
            height: 4,
            pixels: vec![0; 1],
        };
        assert!(bilateral(&bad, 2, 1.0, 10.0).is_none());
        assert!(kuwahara(&c, u32::MAX).is_some(), "radius clamps");
        assert!(anisotropic_diffusion(&c, u32::MAX, f32::NAN, f32::NAN).is_some());
    }
}
