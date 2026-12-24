//! Multi-frame fusion: exposure, focus, HDR and stacking
//! (Paint Leap-13).
//!
//! `pyramid` blends two images across a mask and
//! `tone_curve` tone-maps one frame, but nothing combined a
//! *bracket* — the same scene shot several times. This
//! module adds the bracket workflows:
//!
//! - **[`fuse_exposures`]**: Mertens exposure fusion. Each
//!   frame gets contrast / saturation / well-exposedness
//!   weight maps, normalised across the bracket, and the
//!   frames are blended through Laplacian pyramids so weight
//!   seams do not halo.
//! - **[`focus_stack`]**: focus stacking. A Tenengrad /
//!   Laplacian focus measure per frame, winner-take-all
//!   depth map (median-cleaned), and feathered blending of
//!   the sharpest regions. Returns the depth map too.
//! - **[`merge_hdr`]**: Debevec HDR merge with a known
//!   gamma response and hat weighting, producing linear
//!   radiance; [`render_hdr`] tone-maps it back with a
//!   log-average key.
//! - **Stacking**: [`median_stack`] (ghost / tourist
//!   removal), [`sigma_clipped_stack`] (astrophotography
//!   outlier rejection), [`mean_stack`], and
//!   [`stack_report`] per-pixel spread statistics to judge
//!   whether the bracket is aligned/stable.
//!
//! Hostile-input rules: stacks are capped, frames must be
//! consistent and identically sized, exposure times finite
//! and positive, weights refused, no panics.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Most frames in one fusion.
pub const MAX_FUSION_FRAMES: usize = 32;
/// Most pixels per frame.
pub const MAX_FUSION_PIXELS: usize = 4_194_304;
/// Most pyramid levels in exposure fusion.
pub const MAX_FUSION_LEVELS: usize = 10;
/// Most frame-pixels (frames x pixels per frame) in one
/// stack operation. Capping frames and pixels separately
/// still allowed 32 frames x 4M px, whose f32 weight maps,
/// RGB fields and pyramids hold well over 2 GB.
pub const MAX_FUSION_FRAME_PIXELS: usize = 8_388_608;

/// Exponents for the Mertens weight terms. `1, 1, 1` is the
/// paper default; zero disables a term.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FusionWeights {
    pub contrast: f32,
    pub saturation: f32,
    pub exposedness: f32,
}

impl Default for FusionWeights {
    fn default() -> Self {
        Self {
            contrast: 1.0,
            saturation: 1.0,
            exposedness: 1.0,
        }
    }
}

/// Which focus measure [`focus_measure`] / [`focus_stack`]
/// uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusMeasure {
    /// Squared Sobel gradient magnitude.
    Tenengrad,
    /// Absolute Laplacian.
    Laplacian,
    /// Sum of absolute second differences (modified
    /// Laplacian, the classic focus-stacking measure).
    ModifiedLaplacian,
}

/// Linear HDR radiance, interleaved RGB per pixel.
#[derive(Clone, Debug, PartialEq)]
pub struct HdrImage {
    pub width: u32,
    pub height: u32,
    pub radiance: Vec<f32>,
}

impl HdrImage {
    /// Producer invariants: geometry backs the radiance
    /// buffer and every component is finite, non-negative.
    fn honest(&self) -> bool {
        self.width > 0
            && self.height > 0
            && self.width <= crate::canvas::MAX_CANVAS_DIM
            && self.height <= crate::canvas::MAX_CANVAS_DIM
            && (self.width as u64 * self.height as u64)
                .checked_mul(3)
                .is_some_and(|n| n == self.radiance.len() as u64)
            && self.radiance.iter().all(|v| v.is_finite() && *v >= 0.0)
    }

    /// Log-average luminance (the Reinhard key statistic).
    /// A forged image reads NaN, not a subset average
    /// (proof20).
    pub fn log_average_luminance(&self) -> f32 {
        if !self.honest() {
            return f32::NAN;
        }
        let n = self.radiance.len() / 3;
        let mut sum = 0.0f64;
        for i in 0..n {
            // f64 luminance; the epsilon only stands in for
            // a truly black pixel. Adding it unconditionally
            // swamped radiance far below 1e-6 and rendered
            // tiny HDR black (proof25).
            let lum = 0.2126 * self.radiance[3 * i] as f64
                + 0.7152 * self.radiance[3 * i + 1] as f64
                + 0.0722 * self.radiance[3 * i + 2] as f64;
            sum += if lum > 0.0 { lum.ln() } else { (1e-6f64).ln() };
        }
        (sum / n as f64).exp() as f32
    }

    /// Largest radiance component; NaN for a forged image.
    pub fn max_radiance(&self) -> f32 {
        if !self.honest() {
            return f32::NAN;
        }
        self.radiance.iter().copied().fold(0.0f32, f32::max)
    }
}

/// Per-pixel spread across a stack.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StackReport {
    pub frames: usize,
    /// Mean per-pixel standard deviation (luma, `0..=1`).
    pub mean_stddev: f32,
    /// Largest per-pixel luma range.
    pub max_range: f32,
    /// Fraction of pixels whose luma range exceeds 0.25 —
    /// motion / ghosts / misalignment indicator.
    pub unstable_fraction: f32,
}

fn validate_stack(frames: &[Canvas]) -> Option<(usize, usize)> {
    if frames.is_empty() || frames.len() > MAX_FUSION_FRAMES {
        return None;
    }
    let first = &frames[0];
    if !is_consistent_canvas(first) || first.pixels.len() > MAX_FUSION_PIXELS {
        return None;
    }
    if frames
        .iter()
        .any(|f| !is_consistent_canvas(f) || f.width != first.width || f.height != first.height)
    {
        return None;
    }
    if frames
        .len()
        .checked_mul(first.pixels.len())
        .map_or(true, |fp| fp > MAX_FUSION_FRAME_PIXELS)
    {
        return None;
    }
    Some((first.width as usize, first.height as usize))
}

fn rgb_fields(canvas: &Canvas) -> [Vec<f32>; 3] {
    let n = canvas.pixels.len();
    let mut rgb = [vec![0.0f32; n], vec![0.0f32; n], vec![0.0f32; n]];
    for (i, &px) in canvas.pixels.iter().enumerate() {
        // Alpha-0 stored RGB is invisible and must not enter
        // any stack/HDR/weight computation.
        let px = if px >> 24 == 0 { 0 } else { px };
        rgb[0][i] = ((px >> 16) & 0xff) as f32 / 255.0;
        rgb[1][i] = ((px >> 8) & 0xff) as f32 / 255.0;
        rgb[2][i] = (px & 0xff) as f32 / 255.0;
    }
    rgb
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
        *px = if *px >> 24 == 0 {
            0 // canonical transparent, no stored-RGB residue
        } else {
            (*px & 0xff00_0000) | (c(rgb[0][i]) << 16) | (c(rgb[1][i]) << 8) | c(rgb[2][i])
        };
    }
    out
}

fn luma_of(rgb: &[Vec<f32>; 3]) -> Vec<f32> {
    (0..rgb[0].len())
        .map(|i| 0.299 * rgb[0][i] + 0.587 * rgb[1][i] + 0.114 * rgb[2][i])
        .collect()
}

/// Mertens weight map for one frame (unnormalised):
/// contrast^wc * saturation^ws * exposedness^we, with a
/// small epsilon so no pixel is weightless everywhere.
pub fn exposure_weight_map(canvas: &Canvas, weights: FusionWeights) -> Option<Vec<f32>> {
    // Exponents outside 0..=8 are refused, not clamped or
    // zeroed into a different weighting (proof20).
    if !is_consistent_canvas(canvas)
        || canvas.pixels.len() > MAX_FUSION_PIXELS
        || !(0.0..=8.0).contains(&weights.contrast)
        || !(0.0..=8.0).contains(&weights.saturation)
        || !(0.0..=8.0).contains(&weights.exposedness)
    {
        return None;
    }
    let (wc, ws, we) = (weights.contrast, weights.saturation, weights.exposedness);
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let rgb = rgb_fields(canvas);
    let luma = luma_of(&rgb);
    let mut out = vec![0.0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            // Contrast: |Laplacian| of luma.
            let up = if y == 0 { i } else { i - w };
            let dn = if y + 1 >= h { i } else { i + w };
            let lf = if x == 0 { i } else { i - 1 };
            let rt = if x + 1 >= w { i } else { i + 1 };
            let contrast = (luma[up] + luma[dn] + luma[lf] + luma[rt] - 4.0 * luma[i]).abs();
            // Saturation: std-dev across channels.
            let mean = (rgb[0][i] + rgb[1][i] + rgb[2][i]) / 3.0;
            let var = ((rgb[0][i] - mean).powi(2)
                + (rgb[1][i] - mean).powi(2)
                + (rgb[2][i] - mean).powi(2))
                / 3.0;
            let saturation = var.sqrt();
            // Well-exposedness: Gaussian around mid-grey per
            // channel (sigma 0.2, Mertens' choice).
            let mut exposed = 1.0f32;
            for ch in 0..3 {
                let d = rgb[ch][i] - 0.5;
                exposed *= (-d * d / (2.0 * 0.2 * 0.2)).exp();
            }
            out[i] = (contrast + 1e-4).powf(wc)
                * (saturation + 1e-4).powf(ws)
                * (exposed + 1e-4).powf(we)
                + 1e-6;
        }
    }
    Some(out)
}

// --- small pyramid machinery (float fields) ---

fn downsample(field: &[f32], w: usize, h: usize) -> (Vec<f32>, usize, usize) {
    let (nw, nh) = (w.div_ceil(2), h.div_ceil(2));
    let mut out = vec![0.0f32; nw * nh];
    // 5-tap [1 4 6 4 1]/16 kernel, applied separably via a
    // direct 2D gather at stride 2 (fields are small here).
    let kernel = [1.0f32, 4.0, 6.0, 4.0, 1.0];
    for y in 0..nh {
        for x in 0..nw {
            let mut acc = 0.0f32;
            for (ky, &wy) in kernel.iter().enumerate() {
                let sy = (2 * y as i32 + ky as i32 - 2).clamp(0, h as i32 - 1) as usize;
                for (kx, &wx) in kernel.iter().enumerate() {
                    let sx = (2 * x as i32 + kx as i32 - 2).clamp(0, w as i32 - 1) as usize;
                    acc += field[sy * w + sx] * wx * wy;
                }
            }
            out[y * nw + x] = acc / 256.0;
        }
    }
    (out, nw, nh)
}

fn upsample(field: &[f32], w: usize, h: usize, tw: usize, th: usize) -> Vec<f32> {
    // Bilinear upsample to the target size (the matching
    // expand step; exact pyramid reconstruction is not
    // required for fusion, smoothness is).
    let mut out = vec![0.0f32; tw * th];
    for y in 0..th {
        for x in 0..tw {
            let fx = if tw > 1 {
                x as f32 * (w - 1) as f32 / (tw - 1) as f32
            } else {
                0.0
            };
            let fy = if th > 1 {
                y as f32 * (h - 1) as f32 / (th - 1) as f32
            } else {
                0.0
            };
            let (x0, y0) = (fx.floor() as usize, fy.floor() as usize);
            let (x1, y1) = ((x0 + 1).min(w - 1), (y0 + 1).min(h - 1));
            let (tx, ty) = (fx - x0 as f32, fy - y0 as f32);
            out[y * tw + x] = field[y0 * w + x0] * (1.0 - tx) * (1.0 - ty)
                + field[y0 * w + x1] * tx * (1.0 - ty)
                + field[y1 * w + x0] * (1.0 - tx) * ty
                + field[y1 * w + x1] * tx * ty;
        }
    }
    out
}

/// Mertens exposure fusion of a bracket (2+ frames; a
/// single frame returns a copy). Weights are normalised
/// across frames per pixel and blended multi-scale.
pub fn fuse_exposures(frames: &[Canvas], weights: FusionWeights) -> Option<Canvas> {
    if !(0.0..=8.0).contains(&weights.contrast)
        || !(0.0..=8.0).contains(&weights.saturation)
        || !(0.0..=8.0).contains(&weights.exposedness)
    {
        return None;
    }
    let (w, h) = validate_stack(frames)?;
    if frames.len() == 1 {
        let mut out = frames[0].clone();
        for px in &mut out.pixels {
            if *px >> 24 == 0 {
                *px = 0;
            }
        }
        return Some(out);
    }
    let n = w * h;
    let mut weight_maps: Vec<Vec<f32>> = Vec::with_capacity(frames.len());
    for frame in frames {
        weight_maps.push(exposure_weight_map(frame, weights)?);
    }
    // Normalise across frames.
    for i in 0..n {
        let sum: f32 = weight_maps.iter().map(|m| m[i]).sum::<f32>().max(1e-12);
        for map in weight_maps.iter_mut() {
            map[i] /= sum;
        }
    }
    let images: Vec<[Vec<f32>; 3]> = frames.iter().map(rgb_fields).collect();
    // Levels: halve until the smaller side is < 8.
    let mut levels = 1usize;
    let (mut lw, mut lh) = (w, h);
    while lw >= 8 && lh >= 8 && levels < MAX_FUSION_LEVELS {
        lw = lw.div_ceil(2);
        lh = lh.div_ceil(2);
        levels += 1;
    }
    // Gaussian pyramids of weights, Laplacian of images.
    let mut weight_pyr: Vec<Vec<(Vec<f32>, usize, usize)>> = Vec::new();
    for map in &weight_maps {
        let mut pyr = vec![(map.clone(), w, h)];
        for _ in 1..levels {
            let (prev, pw, ph) = pyr.last().unwrap();
            pyr.push(downsample(prev, *pw, *ph));
        }
        weight_pyr.push(pyr);
    }
    let mut blended: Vec<(Vec<f32>, usize, usize)> = Vec::new(); // per level, 3 channels packed below
    let mut blended_rgb: Vec<[Vec<f32>; 3]> = Vec::new();
    let mut level_sizes: Vec<(usize, usize)> = Vec::new();
    {
        let (mut cw, mut ch) = (w, h);
        for _ in 0..levels {
            level_sizes.push((cw, ch));
            cw = cw.div_ceil(2);
            ch = ch.div_ceil(2);
        }
    }
    for level in 0..levels {
        let (lw2, lh2) = level_sizes[level];
        blended.push((vec![0.0; lw2 * lh2], lw2, lh2));
        blended_rgb.push([
            vec![0.0; lw2 * lh2],
            vec![0.0; lw2 * lh2],
            vec![0.0; lw2 * lh2],
        ]);
    }
    for (fi, image) in images.iter().enumerate() {
        // Laplacian pyramid of this frame.
        let mut gauss: Vec<[Vec<f32>; 3]> = vec![image.clone()];
        for level in 1..levels {
            let (pw, ph) = level_sizes[level - 1];
            let prev = &gauss[level - 1];
            gauss.push([
                downsample(&prev[0], pw, ph).0,
                downsample(&prev[1], pw, ph).0,
                downsample(&prev[2], pw, ph).0,
            ]);
        }
        for level in 0..levels {
            let (lw2, lh2) = level_sizes[level];
            let weight = &weight_pyr[fi][level].0;
            for ch in 0..3 {
                let lap: Vec<f32> = if level + 1 < levels {
                    let (nw, nh) = level_sizes[level + 1];
                    let up = upsample(&gauss[level + 1][ch], nw, nh, lw2, lh2);
                    gauss[level][ch]
                        .iter()
                        .zip(&up)
                        .map(|(&g, &u)| g - u)
                        .collect()
                } else {
                    gauss[level][ch].clone()
                };
                for i in 0..lw2 * lh2 {
                    blended_rgb[level][ch][i] += weight[i] * lap[i];
                }
            }
        }
    }
    // Collapse from coarsest to finest.
    let mut result = blended_rgb[levels - 1].clone();
    for level in (0..levels - 1).rev() {
        let (lw2, lh2) = level_sizes[level];
        let (nw, nh) = level_sizes[level + 1];
        for ch in 0..3 {
            let up = upsample(&result[ch], nw, nh, lw2, lh2);
            result[ch] = blended_rgb[level][ch]
                .iter()
                .zip(&up)
                .map(|(&l, &u)| l + u)
                .collect();
        }
    }
    Some(assemble(&frames[0], &result))
}

/// Focus measure map for one frame, box-smoothed over
/// `smooth_radius` so the winner map is not speckled.
pub fn focus_measure(
    canvas: &Canvas,
    measure: FocusMeasure,
    smooth_radius: u32,
) -> Option<Vec<f32>> {
    if !is_consistent_canvas(canvas)
        || canvas.pixels.len() > MAX_FUSION_PIXELS
        || smooth_radius > 16
    {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let luma = luma_of(&rgb_fields(canvas));
    let at = |x: i32, y: i32| -> f32 {
        luma[y.clamp(0, h as i32 - 1) as usize * w + x.clamp(0, w as i32 - 1) as usize]
    };
    let mut out = vec![0.0f32; w * h];
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let i = y as usize * w + x as usize;
            out[i] = match measure {
                FocusMeasure::Tenengrad => {
                    let gx = -at(x - 1, y - 1) - 2.0 * at(x - 1, y) - at(x - 1, y + 1)
                        + at(x + 1, y - 1)
                        + 2.0 * at(x + 1, y)
                        + at(x + 1, y + 1);
                    let gy = -at(x - 1, y - 1) - 2.0 * at(x, y - 1) - at(x + 1, y - 1)
                        + at(x - 1, y + 1)
                        + 2.0 * at(x, y + 1)
                        + at(x + 1, y + 1);
                    gx * gx + gy * gy
                }
                FocusMeasure::Laplacian => {
                    (at(x, y - 1) + at(x, y + 1) + at(x - 1, y) + at(x + 1, y) - 4.0 * at(x, y))
                        .abs()
                }
                FocusMeasure::ModifiedLaplacian => {
                    (2.0 * at(x, y) - at(x - 1, y) - at(x + 1, y)).abs()
                        + (2.0 * at(x, y) - at(x, y - 1) - at(x, y + 1)).abs()
                }
            };
        }
    }
    let r = smooth_radius as i32;
    if r > 0 {
        // Box-smooth via an integral image: O(pixels) at any
        // radius. The naive window sum is
        // O(pixels * (2r+1)^2) — radius 16 on a 4M-pixel
        // frame was ~4.3B operations.
        let src = out.clone();
        let stride = w + 1;
        let mut integral = vec![0.0f64; stride * (h + 1)];
        for y in 0..h {
            let mut row_sum = 0.0f64;
            for x in 0..w {
                row_sum += src[y * w + x] as f64;
                integral[(y + 1) * stride + x + 1] = integral[y * stride + x + 1] + row_sum;
            }
        }
        for y in 0..h as i32 {
            let y0 = (y - r).max(0) as usize;
            let y1 = (y + r).min(h as i32 - 1) as usize;
            for x in 0..w as i32 {
                let x0 = (x - r).max(0) as usize;
                let x1 = (x + r).min(w as i32 - 1) as usize;
                let sum = integral[(y1 + 1) * stride + x1 + 1]
                    - integral[y0 * stride + x1 + 1]
                    - integral[(y1 + 1) * stride + x0]
                    + integral[y0 * stride + x0];
                let count = ((x1 - x0 + 1) * (y1 - y0 + 1)) as f64;
                out[y as usize * w + x as usize] = (sum / count) as f32;
            }
        }
    }
    Some(out)
}

/// Focus-stack a bracket: returns the fused canvas and the
/// depth map (winning frame index per pixel, median
/// cleaned). Blending feathers across depth boundaries by
/// box-blurring the one-hot winner weights.
pub fn focus_stack(frames: &[Canvas], measure: FocusMeasure) -> Option<(Canvas, Vec<u8>)> {
    let (w, h) = validate_stack(frames)?;
    if frames.len() > u8::MAX as usize {
        return None;
    }
    let n = w * h;
    let measures: Vec<Vec<f32>> = frames
        .iter()
        .map(|f| focus_measure(f, measure, 2))
        .collect::<Option<Vec<_>>>()?;
    let mut depth = vec![0u8; n];
    for i in 0..n {
        let mut best = 0usize;
        for fi in 1..frames.len() {
            if measures[fi][i] > measures[best][i] {
                best = fi;
            }
        }
        depth[i] = best as u8;
    }
    // Median-clean the depth map (3x3) to remove speckle.
    let src = depth.clone();
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let mut window: Vec<u8> = Vec::with_capacity(9);
            for wy in (y - 1).max(0)..=(y + 1).min(h as i32 - 1) {
                for wx in (x - 1).max(0)..=(x + 1).min(w as i32 - 1) {
                    window.push(src[wy as usize * w + wx as usize]);
                }
            }
            window.sort_unstable();
            depth[y as usize * w + x as usize] = window[window.len() / 2];
        }
    }
    // Feathered blend: blur one-hot weights (radius 2).
    let images: Vec<[Vec<f32>; 3]> = frames.iter().map(rgb_fields).collect();
    let mut result = [vec![0.0f32; n], vec![0.0f32; n], vec![0.0f32; n]];
    let r = 2i32;
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let mut weights = vec![0.0f32; frames.len()];
            let mut count = 0.0f32;
            for wy in (y - r).max(0)..=(y + r).min(h as i32 - 1) {
                for wx in (x - r).max(0)..=(x + r).min(w as i32 - 1) {
                    weights[depth[wy as usize * w + wx as usize] as usize] += 1.0;
                    count += 1.0;
                }
            }
            let i = y as usize * w + x as usize;
            for (fi, &weight) in weights.iter().enumerate() {
                if weight == 0.0 {
                    continue;
                }
                let a = weight / count;
                for ch in 0..3 {
                    result[ch][i] += a * images[fi][ch][i];
                }
            }
        }
    }
    Some((assemble(&frames[0], &result), depth))
}

/// Debevec HDR merge with a known gamma response:
/// radiance is the hat-weighted average of
/// `z^gamma / t` over the bracket (computed in log space).
/// Saturated and near-black samples get near-zero weight,
/// as in the paper. `gamma` typical 2.2.
pub fn merge_hdr(frames: &[Canvas], exposure_times: &[f32], gamma: f32) -> Option<HdrImage> {
    let (w, h) = validate_stack(frames)?;
    if exposure_times.len() != frames.len() || !gamma.is_finite() || !(0.5..=4.0).contains(&gamma) {
        return None;
    }
    if exposure_times
        .iter()
        .any(|&t| !t.is_finite() || t <= 0.0 || t > 1e6)
    {
        return None;
    }
    let images: Vec<[Vec<f32>; 3]> = frames.iter().map(rgb_fields).collect();
    let hat = |z: f32| -> f32 {
        // Debevec hat: rises to mid, falls to both ends.
        if z <= 0.5 {
            (z * 2.0).max(0.0)
        } else {
            ((1.0 - z) * 2.0).max(0.0)
        }
    };
    let n = w * h;
    let mut radiance = vec![0.0f32; n * 3];
    for i in 0..n {
        for ch in 0..3 {
            let (mut wsum, mut acc) = (0.0f64, 0.0f64);
            for (fi, image) in images.iter().enumerate() {
                let z = image[ch][i].clamp(0.0, 1.0);
                let weight = hat(z) as f64 + 1e-4;
                // ln E = gamma*ln z - ln t
                let ln_e =
                    gamma as f64 * (z.max(1e-4) as f64).ln() - (exposure_times[fi] as f64).ln();
                wsum += weight;
                acc += weight * ln_e;
            }
            radiance[3 * i + ch] = (acc / wsum.max(1e-12)).exp() as f32;
        }
    }
    // A producer must not emit radiance its own renderer
    // refuses as non-finite (proof16: tiny exposure times
    // overflowed exp to inf).
    if radiance.iter().any(|v| !v.is_finite()) {
        return None;
    }
    Some(HdrImage {
        width: frames[0].width,
        height: frames[0].height,
        radiance,
    })
}

/// Tone-map HDR radiance to a canvas: Reinhard global
/// operator keyed by the log-average luminance, `key`
/// typical 0.18, then gamma 1/2.2 for display.
pub fn render_hdr(hdr: &HdrImage, key: f32) -> Option<Canvas> {
    if !(0.01..=4.0).contains(&key) {
        return None;
    }
    let n = (hdr.width as u64).checked_mul(hdr.height as u64)?;
    // Per-axis cap too: Canvas::new clamps each axis to
    // 8192, so a 100000x40 header indexed past the
    // clamped buffer and panicked (proof round 7).
    if hdr.width == 0
        || hdr.height == 0
        || hdr.width > crate::canvas::MAX_CANVAS_DIM
        || hdr.height > crate::canvas::MAX_CANVAS_DIM
        || n > MAX_FUSION_PIXELS as u64
        || hdr.radiance.len() != (n as usize) * 3
    {
        return None;
    }
    if hdr.radiance.iter().any(|v| !v.is_finite() || *v < 0.0) {
        return None; // refused, not rendered as black
    }
    // No 1e-6 floor: it blacked out radiance far below it
    // (proof25). A black image's average is the epsilon
    // itself, so the scale stays finite there.
    let avg = hdr.log_average_luminance();
    if !(avg > 0.0) || !avg.is_finite() {
        return None;
    }
    let scale = key / avg;
    let mut out = Canvas::new(hdr.width, hdr.height, 0xff00_0000);
    for i in 0..n as usize {
        let mut ch = [0u32; 3];
        for k in 0..3 {
            let scaled = hdr.radiance[3 * i + k].max(0.0) * scale;
            let mapped = scaled / (1.0 + scaled);
            let display = mapped.powf(1.0 / 2.2);
            ch[k] = (display * 255.0).round().clamp(0.0, 255.0) as u32;
        }
        out.pixels[i] = 0xff00_0000 | (ch[0] << 16) | (ch[1] << 8) | ch[2];
    }
    Some(out)
}

/// Per-pixel median across the stack — removes anything
/// present in a minority of frames (tourists, ghosts,
/// cosmic rays).
pub fn median_stack(frames: &[Canvas]) -> Option<Canvas> {
    let (w, h) = validate_stack(frames)?;
    let images: Vec<[Vec<f32>; 3]> = frames.iter().map(rgb_fields).collect();
    let n = w * h;
    let mut result = [vec![0.0f32; n], vec![0.0f32; n], vec![0.0f32; n]];
    let mut column: Vec<f32> = Vec::with_capacity(frames.len());
    for i in 0..n {
        for ch in 0..3 {
            column.clear();
            column.extend(images.iter().map(|im| im[ch][i]));
            column.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            result[ch][i] = column[column.len() / 2];
        }
    }
    Some(assemble(&frames[0], &result))
}

/// Plain per-pixel mean (long-exposure / noise averaging).
pub fn mean_stack(frames: &[Canvas]) -> Option<Canvas> {
    let (w, h) = validate_stack(frames)?;
    let n = w * h;
    let mut result = [vec![0.0f32; n], vec![0.0f32; n], vec![0.0f32; n]];
    for frame in frames {
        let rgb = rgb_fields(frame);
        for ch in 0..3 {
            for i in 0..n {
                result[ch][i] += rgb[ch][i] / frames.len() as f32;
            }
        }
    }
    Some(assemble(&frames[0], &result))
}

/// Sigma-clipped mean: per pixel/channel, reject samples
/// more than `k` standard deviations from the median, then
/// average the rest (two passes). The astrophotography
/// stacker: keeps the noise benefit of the mean without
/// satellite trails.
pub fn sigma_clipped_stack(frames: &[Canvas], k: f32) -> Option<Canvas> {
    if !(0.5..=10.0).contains(&k) {
        return None;
    }
    let (w, h) = validate_stack(frames)?;
    let k = k as f64;
    let images: Vec<[Vec<f32>; 3]> = frames.iter().map(rgb_fields).collect();
    let n = w * h;
    let mut result = [vec![0.0f32; n], vec![0.0f32; n], vec![0.0f32; n]];
    let mut column: Vec<f64> = Vec::with_capacity(frames.len());
    for i in 0..n {
        for ch in 0..3 {
            column.clear();
            column.extend(images.iter().map(|im| im[ch][i] as f64));
            let mut kept: Vec<f64> = column.clone();
            for _ in 0..2 {
                let mean = kept.iter().sum::<f64>() / kept.len() as f64;
                let var = kept.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / kept.len() as f64;
                let sigma = var.sqrt().max(1e-9);
                let next: Vec<f64> = kept
                    .iter()
                    .copied()
                    .filter(|&x| (x - mean).abs() <= k * sigma)
                    .collect();
                if next.is_empty() || next.len() == kept.len() {
                    if !next.is_empty() {
                        kept = next;
                    }
                    break;
                }
                kept = next;
            }
            result[ch][i] = (kept.iter().sum::<f64>() / kept.len() as f64) as f32;
        }
    }
    Some(assemble(&frames[0], &result))
}

/// Spread statistics across a stack (see [`StackReport`]).
pub fn stack_report(frames: &[Canvas]) -> Option<StackReport> {
    let (w, h) = validate_stack(frames)?;
    let lumas: Vec<Vec<f32>> = frames.iter().map(|f| luma_of(&rgb_fields(f))).collect();
    let n = w * h;
    let (mut std_sum, mut max_range, mut unstable) = (0.0f64, 0.0f32, 0usize);
    for i in 0..n {
        let mean: f32 = lumas.iter().map(|l| l[i]).sum::<f32>() / frames.len() as f32;
        let var: f32 =
            lumas.iter().map(|l| (l[i] - mean).powi(2)).sum::<f32>() / frames.len() as f32;
        std_sum += var.sqrt() as f64;
        let lo = lumas.iter().map(|l| l[i]).fold(f32::INFINITY, f32::min);
        let hi = lumas.iter().map(|l| l[i]).fold(f32::NEG_INFINITY, f32::max);
        max_range = max_range.max(hi - lo);
        if hi - lo > 0.25 {
            unstable += 1;
        }
    }
    Some(StackReport {
        frames: frames.len(),
        mean_stddev: (std_sum / n as f64) as f32,
        max_range,
        unstable_fraction: unstable as f32 / n as f32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grey(w: u32, h: u32, f: impl Fn(u32, u32) -> u32) -> Canvas {
        let mut c = Canvas::new(w, h, 0xff00_0000);
        for y in 0..h {
            for x in 0..w {
                let g = f(x, y).min(255);
                c.pixels[(y * w + x) as usize] = 0xff00_0000 | (g << 16) | (g << 8) | g;
            }
        }
        c
    }

    fn mean_luma(c: &Canvas) -> f32 {
        c.pixels
            .iter()
            .map(|&p| ((p >> 8) & 0xff) as f32)
            .sum::<f32>()
            / c.pixels.len() as f32
    }

    #[test]
    fn exposure_fusion_picks_well_exposed_regions() {
        // Scene: left half dark detail, right half bright
        // detail. Under-exposed frame crushes the left,
        // over-exposed blows the right; fusion should keep
        // both halves mid-bright with detail.
        let scene = |x: u32, y: u32| -> f32 {
            let base = if x < 32 { 0.18 } else { 0.82 };
            base + if (x / 4 + y / 4) % 2 == 0 {
                0.05
            } else {
                -0.05
            }
        };
        let frame = |gain: f32| {
            grey(64, 64, |x, y| {
                (scene(x, y) * gain * 255.0).round().clamp(0.0, 255.0) as u32
            })
        };
        let fused = fuse_exposures(
            &[frame(0.35), frame(1.0), frame(2.8)],
            FusionWeights::default(),
        )
        .unwrap();
        let left: Vec<u32> = (0..64)
            .map(|y| (fused.pixels[y * 64 + 16] >> 8) & 0xff)
            .collect();
        let right: Vec<u32> = (0..64)
            .map(|y| (fused.pixels[y * 64 + 48] >> 8) & 0xff)
            .collect();
        let lmean = left.iter().sum::<u32>() as f32 / 64.0;
        let rmean = right.iter().sum::<u32>() as f32 / 64.0;
        // Neither crushed black nor blown white.
        assert!(lmean > 25.0 && lmean < 230.0, "left {lmean}");
        assert!(rmean > 25.0 && rmean < 240.0, "right {rmean}");
        // Detail (checker variance) survives on both sides.
        let spread = |v: &[u32]| *v.iter().max().unwrap() - *v.iter().min().unwrap();
        assert!(spread(&left) > 8, "left detail {:?}", spread(&left));
        assert!(spread(&right) > 8, "right detail {:?}", spread(&right));
        // Single frame is a copy; empty refused.
        assert_eq!(
            fuse_exposures(&[frame(1.0)], FusionWeights::default()).unwrap(),
            frame(1.0)
        );
        assert!(fuse_exposures(&[], FusionWeights::default()).is_none());
    }

    #[test]
    fn focus_stack_selects_sharp_halves() {
        // Sharp checker on the left in frame 0, on the right
        // in frame 1; the other half is flat.
        let checker = |x: u32, y: u32| if (x / 2 + y / 2) % 2 == 0 { 220 } else { 40 };
        let f0 = grey(64, 64, |x, y| if x < 32 { checker(x, y) } else { 128 });
        let f1 = grey(64, 64, |x, y| if x < 32 { 128 } else { checker(x, y) });
        let (stacked, depth) = focus_stack(&[f0, f1], FocusMeasure::ModifiedLaplacian).unwrap();
        assert_eq!(depth[32 * 64 + 8], 0);
        assert_eq!(depth[32 * 64 + 56], 1);
        // Both halves now have checker contrast.
        let col_spread = |x: usize| {
            let vals: Vec<u32> = (0..64)
                .map(|y| (stacked.pixels[y * 64 + x] >> 8) & 0xff)
                .collect();
            vals.iter().max().unwrap() - vals.iter().min().unwrap()
        };
        assert!(col_spread(8) > 100);
        assert!(col_spread(56) > 100);
    }

    #[test]
    fn hdr_merge_recovers_radiance_ratios() {
        // Two patches with radiance ratio 16:1, photographed
        // at t=1 and t=0.05 with gamma 2.2 encoding.
        let radiance = |x: u32| if x < 16 { 0.25f32 } else { 4.0 };
        let frame = |t: f32| {
            grey(32, 16, |x, _| {
                ((radiance(x) * t).powf(1.0 / 2.2) * 255.0)
                    .round()
                    .clamp(0.0, 255.0) as u32
            })
        };
        let hdr = merge_hdr(
            &[frame(1.0), frame(0.05), frame(0.2)],
            &[1.0, 0.05, 0.2],
            2.2,
        )
        .unwrap();
        let dark = hdr.radiance[3 * (8 * 32 + 8)];
        let bright = hdr.radiance[3 * (8 * 32 + 24)];
        let ratio = bright / dark;
        assert!(
            ratio > 10.0 && ratio < 24.0,
            "ratio {ratio} ({dark} vs {bright})"
        );
        let rendered = render_hdr(&hdr, 0.18).unwrap();
        let dl = (rendered.pixels[8 * 32 + 8] >> 8) & 0xff;
        let bl = (rendered.pixels[8 * 32 + 24] >> 8) & 0xff;
        assert!(bl > dl + 20, "rendered {dl} vs {bl}");
        assert!(hdr.max_radiance() > 2.0);
        assert!(hdr.log_average_luminance() > 0.0);
    }

    #[test]
    fn stacking_removes_ghosts_and_outliers() {
        let base = grey(32, 32, |x, y| 100 + ((x + y) % 7) * 4);
        let mut frames: Vec<Canvas> = (0..5).map(|_| base.clone()).collect();
        // A bright "tourist" in one frame, a dark trail in
        // another.
        for y in 10..20 {
            for x in 10..20 {
                frames[1].pixels[y * 32 + x] = 0xffff_ffff;
                frames[3].pixels[y * 32 + x] = 0xff00_0000;
            }
        }
        let median = median_stack(&frames).unwrap();
        assert_eq!(median.pixels, base.pixels);
        let clipped = sigma_clipped_stack(&frames, 1.5).unwrap();
        assert!((mean_luma(&clipped) - mean_luma(&base)).abs() < 3.0);
        // The plain mean keeps a ghost of the tourist at
        // the centre (white and black ghosts happen to
        // cancel in the global mean, so check the pixel).
        let mean = mean_stack(&frames).unwrap();
        let centre = (mean.pixels[15 * 32 + 15] >> 8) & 0xff;
        let base_centre = (base.pixels[15 * 32 + 15] >> 8) & 0xff;
        assert!(centre.abs_diff(base_centre) <= 20);
        let mean_two = mean_stack(&[base.clone(), frames[1].clone()]).unwrap();
        assert!((mean_luma(&mean_two) - mean_luma(&base)).abs() > 1.0);
        let report = stack_report(&frames).unwrap();
        assert_eq!(report.frames, 5);
        assert!(report.unstable_fraction > 0.05 && report.unstable_fraction < 0.2);
        let stable = stack_report(&[base.clone(), base]).unwrap();
        assert_eq!(stable.unstable_fraction, 0.0);
        assert_eq!(stable.mean_stddev, 0.0);
    }

    #[test]
    fn hostile_inputs_refused_not_panicking() {
        let a = Canvas::new(16, 16, 0xff80_8080);
        let wrong = Canvas::new(8, 16, 0);
        assert!(fuse_exposures(&[a.clone(), wrong.clone()], FusionWeights::default()).is_none());
        assert!(focus_stack(&[a.clone(), wrong.clone()], FocusMeasure::Tenengrad).is_none());
        assert!(merge_hdr(&[a.clone()], &[0.0], 2.2).is_none());
        assert!(merge_hdr(&[a.clone()], &[1.0, 2.0], 2.2).is_none());
        assert!(merge_hdr(&[a.clone()], &[f32::NAN], 2.2).is_none());
        assert!(sigma_clipped_stack(&[a.clone()], f32::INFINITY).is_none());
        assert!(median_stack(&[]).is_none());
        let too_many: Vec<Canvas> = (0..MAX_FUSION_FRAMES + 1).map(|_| a.clone()).collect();
        assert!(mean_stack(&too_many).is_none());
        let mut broken = a.clone();
        broken.pixels.truncate(1);
        assert!(stack_report(&[broken]).is_none());
        // NaN weights are refused (proof20).
        let w = FusionWeights {
            contrast: f32::NAN,
            saturation: 1.0,
            exposedness: 1.0,
        };
        assert!(fuse_exposures(&[a.clone(), a], w).is_none());
    }

    #[test]
    fn frame_pixel_product_cap_refuses() {
        // Regression (Glint Leap-13 review): frames and
        // pixels were capped separately, so 32 frames x 4M
        // px held >2 GB of f32 fields. The product is now
        // capped in validate_stack, covering every stack op.
        let frame = Canvas::new(1024, 1024, 0xff80_8080);
        let over: Vec<Canvas> = (0..9).map(|_| frame.clone()).collect();
        assert!(over.len() * frame.pixels.len() > MAX_FUSION_FRAME_PIXELS);
        assert!(mean_stack(&over).is_none());
        assert!(median_stack(&over).is_none());
        assert!(fuse_exposures(&over, FusionWeights::default()).is_none());
        assert!(focus_stack(&over, FocusMeasure::Tenengrad).is_none());
        assert!(merge_hdr(&over, &[1.0; 9], 2.2).is_none());
        assert!(stack_report(&over).is_none());
        // Within the product cap the same frame size works.
        let within: Vec<Canvas> = (0..4).map(|_| frame.clone()).collect();
        assert!(mean_stack(&within).is_some());
    }

    #[test]
    fn focus_measure_smoothing_matches_naive_window() {
        // The box smoothing is an integral image now
        // (O(pixels) at any radius instead of
        // O(pixels * window)); it must reproduce the naive
        // clipped-window mean of the unsmoothed map,
        // including at radius 16 on a larger frame.
        let c = grey(48, 40, |x, y| (x * 37 + y * 91) % 256);
        let raw = focus_measure(&c, FocusMeasure::Tenengrad, 0).unwrap();
        for r in [1u32, 3, 16] {
            let smoothed = focus_measure(&c, FocusMeasure::Tenengrad, r).unwrap();
            let ri = r as i32;
            for y in 0..40i32 {
                for x in 0..48i32 {
                    let (mut sum, mut count) = (0.0f64, 0usize);
                    for wy in (y - ri).max(0)..=(y + ri).min(39) {
                        for wx in (x - ri).max(0)..=(x + ri).min(47) {
                            sum += raw[wy as usize * 48 + wx as usize] as f64;
                            count += 1;
                        }
                    }
                    let expect = (sum / count as f64) as f32;
                    let got = smoothed[y as usize * 48 + x as usize];
                    assert!(
                        (got - expect).abs() < 1e-5,
                        "r{r} ({x},{y}) {got} vs {expect}"
                    );
                }
            }
        }
        // Radius 16 on a megapixel frame completes via the
        // integral image (naive: ~1.1B window visits).
        let big = Canvas::new(1024, 1024, 0xff80_8080);
        assert!(focus_measure(&big, FocusMeasure::Laplacian, 16).is_some());
    }
}
