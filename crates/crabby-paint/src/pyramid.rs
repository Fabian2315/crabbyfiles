//! Image pyramids & multi-scale blending (Paint Leap-8).
//!
//! Resampling kernels exist (`imaging::scaled_with`) but
//! there was no multi-scale representation. This module
//! adds Burt–Adelson pyramids:
//!
//! - **Gaussian pyramid** ([`gaussian_pyramid`]): 5-tap
//!   `[1,4,6,4,1]/16` reduce by 2 (ceil), level 0 = source.
//!   Also serves as a **mipmap chain** ([`mip_chain`],
//!   down to 1×1) with trilinear sampling
//!   ([`sample_mip`]) for texture-style minification.
//! - **Laplacian pyramid** ([`laplacian_pyramid`] +
//!   [`reconstruct_laplacian`]): band-pass levels stored as
//!   signed float planes, reconstructing the source to
//!   within quantisation.
//! - **Pyramid blending** ([`pyramid_blend`]): composite
//!   two images through a mask across scales — the
//!   seamless-composite technique (no halo at the seam
//!   that a single feathered mask leaves).
//! - **Detail boost** ([`detail_boost`]): amplify the
//!   fine Laplacian bands (clarity/local contrast) with a
//!   per-level gain falloff.
//!
//! Honest limits: reduce uses the classic 5-tap kernel
//! (not a Lanczos mipmap — `imaging` has those kernels for
//! single-step scaling); expand is the matching
//! zero-insert + same kernel ×4, so reconstruction is
//! exact only through the stored Laplacian residuals, not
//! from the Gaussian levels alone; blending needs
//! same-size inputs and a mask (grey = mix fraction);
//! alpha is treated as a fourth channel throughout.
//!
//! Hostile-input rules: inconsistent/mismatched canvases
//! refused, levels refused past [`MAX_PYRAMID_LEVELS`] and
//! to what the size supports, allocations bounded by
//! [`MAX_PYRAMID_PIXELS`] (total across levels ≈ 4/3×
//! source), no panics, deterministic.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Most pyramid levels (level 0 = source).
pub const MAX_PYRAMID_LEVELS: usize = 16;
/// Largest source canvas (pixels) for pyramid work.
pub const MAX_PYRAMID_PIXELS: usize = 33_554_432;

const KERNEL: [f32; 5] = [1.0, 4.0, 6.0, 4.0, 1.0];

fn usable(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_PYRAMID_PIXELS
}

/// Premultiplied float channels [A, R*A/255, ...]: pyramid
/// averaging in straight alpha lets a transparent white
/// pixel halo grey into opaque neighbours.
fn channels(px: u32) -> [f32; 4] {
    let a = (px >> 24) as f32;
    let k = a / 255.0;
    [
        a,
        ((px >> 16) & 0xff) as f32 * k,
        ((px >> 8) & 0xff) as f32 * k,
        (px & 0xff) as f32 * k,
    ]
}

fn pack(c: [f32; 4]) -> u32 {
    let q = |v: f32| {
        if v.is_finite() {
            v.round().clamp(0.0, 255.0) as u32
        } else {
            0
        }
    };
    let a = q(c[0]);
    if a == 0 {
        return 0;
    }
    // Un-premultiply.
    let k = 255.0 / c[0].clamp(1.0, 255.0);
    (a << 24) | (q(c[1] * k) << 16) | (q(c[2] * k) << 8) | q(c[3] * k)
}

fn to_planes(canvas: &Canvas) -> Vec<[f32; 4]> {
    canvas.pixels.iter().map(|&p| channels(p)).collect()
}

fn from_planes(width: u32, height: u32, planes: &[[f32; 4]]) -> Canvas {
    let mut out = Canvas::new(width, height, 0);
    for (px, c) in out.pixels.iter_mut().zip(planes.iter()) {
        *px = pack(*c);
    }
    out
}

/// Reflect-101 index (…c b | a b c … c | b a…): the border
/// mode that keeps expand's zero-inserted pattern correctly
/// normalised at edges, unlike clamping.
fn mirror_index(v: i32, n: usize) -> usize {
    if n == 1 {
        return 0;
    }
    let period = 2 * (n as i32 - 1);
    let m = v.rem_euclid(period);
    if m >= n as i32 {
        (period - m) as usize
    } else {
        m as usize
    }
}

/// Blur (separable 5-tap, mirrored borders) at same size.
fn blur_planes(src: &[[f32; 4]], w: usize, h: usize) -> Vec<[f32; 4]> {
    let mut tmp = vec![[0f32; 4]; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut acc = [0f32; 4];
            for (ki, &kw) in KERNEL.iter().enumerate() {
                let sx = mirror_index(x as i32 + ki as i32 - 2, w);
                for ch in 0..4 {
                    acc[ch] += kw * src[y * w + sx][ch];
                }
            }
            for ch in 0..4 {
                tmp[y * w + x][ch] = acc[ch] / 16.0;
            }
        }
    }
    let mut out = vec![[0f32; 4]; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut acc = [0f32; 4];
            for (ki, &kw) in KERNEL.iter().enumerate() {
                let sy = mirror_index(y as i32 + ki as i32 - 2, h);
                for ch in 0..4 {
                    acc[ch] += kw * tmp[sy * w + x][ch];
                }
            }
            for ch in 0..4 {
                out[y * w + x][ch] = acc[ch] / 16.0;
            }
        }
    }
    out
}

/// Reduce planes by 2 (ceil): blur then subsample even
/// coordinates. Returns (planes, w, h).
fn reduce_planes(src: &[[f32; 4]], w: usize, h: usize) -> (Vec<[f32; 4]>, usize, usize) {
    let blurred = blur_planes(src, w, h);
    let (nw, nh) = (w.div_ceil(2), h.div_ceil(2));
    let mut out = vec![[0f32; 4]; nw * nh];
    for y in 0..nh {
        for x in 0..nw {
            out[y * nw + x] = blurred[(2 * y) * w + 2 * x];
        }
    }
    (out, nw, nh)
}

/// Expand planes to exactly `tw × th` (expected ≈ 2×):
/// zero-insert on even coordinates, blur with kernel ×2
/// per axis (×4 total gain compensation).
fn expand_planes(src: &[[f32; 4]], w: usize, h: usize, tw: usize, th: usize) -> Vec<[f32; 4]> {
    let mut up = vec![[0f32; 4]; tw * th];
    for y in 0..h {
        for x in 0..w {
            if 2 * x < tw && 2 * y < th {
                up[(2 * y) * tw + 2 * x] = src[y * w + x];
            }
        }
    }
    // blur_planes divides by 16 per axis; expand needs ×2
    // per axis relative to that, i.e. multiply result by 4.
    let blurred = blur_planes(&up, tw, th);
    blurred
        .iter()
        .map(|c| [c[0] * 4.0, c[1] * 4.0, c[2] * 4.0, c[3] * 4.0])
        .collect()
}

/// How many levels a `w × h` image supports (until 1×1),
/// capped at [`MAX_PYRAMID_LEVELS`]. Zero or past-canvas
/// dims support 0 levels (proof20).
pub fn max_levels(width: u32, height: u32) -> usize {
    if width == 0
        || height == 0
        || width > crate::canvas::MAX_CANVAS_DIM
        || height > crate::canvas::MAX_CANVAS_DIM
    {
        return 0;
    }
    let mut levels = 1usize;
    let (mut w, mut h) = (width, height);
    while (w > 1 || h > 1) && levels < MAX_PYRAMID_LEVELS {
        w = w.div_ceil(2);
        h = h.div_ceil(2);
        levels += 1;
    }
    levels
}

/// Gaussian pyramid: `levels` canvases, level 0 = source
/// clone, each next half size (ceil). `levels` past what
/// the size supports is refused, not clamped (proof20).
pub fn gaussian_pyramid(canvas: &Canvas, levels: usize) -> Option<Vec<Canvas>> {
    if !usable(canvas) || levels == 0 || levels > max_levels(canvas.width, canvas.height) {
        return None;
    }
    let mut out = vec![canvas.clone()];
    let (mut planes, mut w, mut h) = (
        to_planes(canvas),
        canvas.width as usize,
        canvas.height as usize,
    );
    for _ in 1..levels {
        let (next, nw, nh) = reduce_planes(&planes, w, h);
        out.push(from_planes(nw as u32, nh as u32, &next));
        planes = next;
        w = nw;
        h = nh;
    }
    Some(out)
}

/// Mipmap chain: Gaussian pyramid all the way to 1×1.
pub fn mip_chain(canvas: &Canvas) -> Option<Vec<Canvas>> {
    if !usable(canvas) {
        return None;
    }
    gaussian_pyramid(canvas, max_levels(canvas.width, canvas.height))
}

/// Bilinear sample of one canvas at normalised `(u, v)`
/// (0..1, clamped), returned as float channels [A,R,G,B].
fn sample_bilinear(canvas: &Canvas, u: f32, v: f32) -> [f32; 4] {
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    let x = (u.clamp(0.0, 1.0) * (w - 1) as f32).clamp(0.0, (w - 1) as f32);
    let y = (v.clamp(0.0, 1.0) * (h - 1) as f32).clamp(0.0, (h - 1) as f32);
    let (x0, y0) = (x.floor() as usize, y.floor() as usize);
    let (x1, y1) = ((x0 + 1).min(w - 1), (y0 + 1).min(h - 1));
    let (fx, fy) = (x - x0 as f32, y - y0 as f32);
    let mut out = [0f32; 4];
    for ch in 0..4 {
        let top = channels(canvas.pixels[y0 * w + x0])[ch] * (1.0 - fx)
            + channels(canvas.pixels[y0 * w + x1])[ch] * fx;
        let bot = channels(canvas.pixels[y1 * w + x0])[ch] * (1.0 - fx)
            + channels(canvas.pixels[y1 * w + x1])[ch] * fx;
        out[ch] = top * (1.0 - fy) + bot * fy;
    }
    out
}

/// Trilinear mip sample: bilinear within the two nearest
/// levels, lerped by the fractional part of `level`
/// (0 = full res). Returns float [A,R,G,B] 0..255.
/// Out-of-range `(u, v, level)` and chains whose levels
/// do not halve are refused (proof20).
pub fn sample_mip(chain: &[Canvas], u: f32, v: f32, level: f32) -> Option<[f32; 4]> {
    if chain.is_empty()
        || chain.len() > MAX_PYRAMID_LEVELS
        // 1x1 halves to 1x1, so repeated 1x1 levels passed
        // the halving check; a real chain is at most
        // max_levels long (proof25).
        || chain.len() > max_levels(chain[0].width, chain[0].height)
        || chain.iter().any(|c| !usable(c))
        || chain.windows(2).any(|pair| {
            pair[1].width != pair[0].width.div_ceil(2)
                || pair[1].height != pair[0].height.div_ceil(2)
        })
        || !(0.0..=1.0).contains(&u)
        || !(0.0..=1.0).contains(&v)
        || !(0.0..=(chain.len() - 1) as f32).contains(&level)
    {
        return None;
    }
    let lo = level.floor() as usize;
    let hi = (lo + 1).min(chain.len() - 1);
    let frac = level - lo as f32;
    let a = sample_bilinear(&chain[lo], u, v);
    let b = sample_bilinear(&chain[hi], u, v);
    Some([
        a[0] + (b[0] - a[0]) * frac,
        a[1] + (b[1] - a[1]) * frac,
        a[2] + (b[2] - a[2]) * frac,
        a[3] + (b[3] - a[3]) * frac,
    ])
}

/// One Laplacian band: signed float planes [A,R,G,B].
#[derive(Clone, Debug)]
pub struct LapLevel {
    pub width: u32,
    pub height: u32,
    pub planes: Vec<[f32; 4]>,
}

/// Laplacian pyramid: band-pass levels plus the final
/// low-pass residual (last entry). `levels` counts bands +
/// residual, refused past support like [`gaussian_pyramid`].
pub fn laplacian_pyramid(canvas: &Canvas, levels: usize) -> Option<Vec<LapLevel>> {
    // Float planes at every level: cap well below the
    // Gaussian cap so blend (two Laplacians + mask) stays
    // bounded in memory.
    if !usable(canvas)
        || canvas.pixels.len() > 8_388_608
        || levels == 0
        || levels > max_levels(canvas.width, canvas.height)
    {
        return None;
    }
    // Gaussian levels in float planes.
    let mut gauss: Vec<(Vec<[f32; 4]>, usize, usize)> = vec![(
        to_planes(canvas),
        canvas.width as usize,
        canvas.height as usize,
    )];
    for _ in 1..levels {
        let (planes, w, h) = gauss.last().unwrap();
        gauss.push(reduce_planes(planes, *w, *h));
    }
    let mut out = Vec::with_capacity(levels);
    for i in 0..levels - 1 {
        let (planes, w, h) = &gauss[i];
        let (next, nw, nh) = &gauss[i + 1];
        let expanded = expand_planes(next, *nw, *nh, *w, *h);
        let band: Vec<[f32; 4]> = planes
            .iter()
            .zip(expanded.iter())
            .map(|(a, b)| [a[0] - b[0], a[1] - b[1], a[2] - b[2], a[3] - b[3]])
            .collect();
        out.push(LapLevel {
            width: *w as u32,
            height: *h as u32,
            planes: band,
        });
    }
    let (planes, w, h) = gauss.into_iter().last().unwrap();
    out.push(LapLevel {
        width: w as u32,
        height: h as u32,
        planes,
    });
    Some(out)
}

/// Reconstruct a canvas from a Laplacian pyramid (inverse
/// of [`laplacian_pyramid`], exact to float precision
/// before final quantisation). Validates level geometry:
/// each level must be the ceil-half of the previous.
pub fn reconstruct_laplacian(levels: &[LapLevel]) -> Option<Canvas> {
    if levels.is_empty() || levels.len() > MAX_PYRAMID_LEVELS {
        return None;
    }
    for level in levels {
        if level.width == 0
            || level.height == 0
            || level.width > crate::canvas::MAX_CANVAS_DIM
            || level.height > crate::canvas::MAX_CANVAS_DIM
            || level.planes.len() > MAX_PYRAMID_PIXELS
            || level.planes.len() as u64 != level.width as u64 * level.height as u64
            || level
                .planes
                .iter()
                .any(|c| c.iter().any(|v| !v.is_finite() || v.abs() > 8192.0))
        {
            return None;
        }
    }
    for pair in levels.windows(2) {
        if pair[1].width != pair[0].width.div_ceil(2)
            || pair[1].height != pair[0].height.div_ceil(2)
        {
            return None;
        }
    }
    // The residual (last level) is a premultiplied plane,
    // not a band (proof25): alpha in 0..=255 and no RGB
    // channel past alpha. Bands stay unbounded here —
    // detail_boost legitimately scales them.
    if levels.last().unwrap().planes.iter().any(|c| {
        !(0.0..=255.0).contains(&c[0]) || c[1..].iter().any(|&v| v < -0.01 || v > c[0] + 0.01)
    }) {
        return None;
    }
    let last = levels.last().unwrap();
    let (mut planes, mut w, mut h) = (
        last.planes.clone(),
        last.width as usize,
        last.height as usize,
    );
    for level in levels[..levels.len() - 1].iter().rev() {
        let expanded = expand_planes(&planes, w, h, level.width as usize, level.height as usize);
        planes = level
            .planes
            .iter()
            .zip(expanded.iter())
            .map(|(band, base)| {
                [
                    band[0] + base[0],
                    band[1] + base[1],
                    band[2] + base[2],
                    band[3] + base[3],
                ]
            })
            .collect();
        w = level.width as usize;
        h = level.height as usize;
    }
    Some(from_planes(w as u32, h as u32, &planes))
}

/// Multi-scale blend: `mask` grey 255 = take `a`, 0 = take
/// `b`, in between mixes per scale. All inputs same size.
pub fn pyramid_blend(a: &Canvas, b: &Canvas, mask: &Canvas, levels: usize) -> Option<Canvas> {
    if !usable(a) || !usable(b) || !usable(mask) {
        return None;
    }
    if a.width != b.width
        || a.height != b.height
        || a.width != mask.width
        || a.height != mask.height
    {
        return None;
    }
    if levels == 0 || levels > max_levels(a.width, a.height) {
        return None;
    }
    let lap_a = laplacian_pyramid(a, levels)?;
    let lap_b = laplacian_pyramid(b, levels)?;
    // Gaussian pyramid of the mask (mix fraction per level).
    let mut mask_levels: Vec<(Vec<f32>, usize, usize)> = vec![(
        mask.pixels
            .iter()
            .map(|&p| {
                // Mask strength is luma x alpha: a
                // transparent white mask takes nothing,
                // an opaque red mask is not "blue=0".
                let a = (p >> 24) as f32 / 255.0;
                let luma = (0.299 * ((p >> 16) & 0xff) as f32
                    + 0.587 * ((p >> 8) & 0xff) as f32
                    + 0.114 * (p & 0xff) as f32)
                    / 255.0;
                luma * a
            })
            .collect(),
        mask.width as usize,
        mask.height as usize,
    )];
    for _ in 1..levels {
        let (m, w, h) = mask_levels.last().unwrap();
        let as_planes: Vec<[f32; 4]> = m.iter().map(|&v| [v, v, v, v]).collect();
        let (reduced, nw, nh) = reduce_planes(&as_planes, *w, *h);
        mask_levels.push((reduced.iter().map(|c| c[0]).collect(), nw, nh));
    }
    let mut blended = Vec::with_capacity(levels);
    for i in 0..levels {
        let (m, _, _) = &mask_levels[i];
        let planes: Vec<[f32; 4]> = lap_a[i]
            .planes
            .iter()
            .zip(lap_b[i].planes.iter())
            .zip(m.iter())
            .map(|((pa, pb), &t)| {
                let t = t.clamp(0.0, 1.0);
                [
                    pa[0] * t + pb[0] * (1.0 - t),
                    pa[1] * t + pb[1] * (1.0 - t),
                    pa[2] * t + pb[2] * (1.0 - t),
                    pa[3] * t + pb[3] * (1.0 - t),
                ]
            })
            .collect();
        blended.push(LapLevel {
            width: lap_a[i].width,
            height: lap_a[i].height,
            planes,
        });
    }
    reconstruct_laplacian(&blended)
}

/// Detail/clarity boost: multiply Laplacian bands by
/// `1 + gain × falloff^level` (finest band most), then
/// reconstruct. `gain` 0 = identity, 1 ≈ double fine
/// detail; negative softens. Outside `-0.9..=4` refused
/// (proof20).
pub fn detail_boost(canvas: &Canvas, levels: usize, gain: f32) -> Option<Canvas> {
    if !usable(canvas) || !(-0.9..=4.0).contains(&gain) {
        return None;
    }
    let mut lap = laplacian_pyramid(canvas, levels)?;
    let bands = lap.len().saturating_sub(1);
    for (i, level) in lap.iter_mut().take(bands).enumerate() {
        let factor = 1.0 + gain * 0.6f32.powi(i as i32);
        for c in &mut level.planes {
            for ch in 0..4 {
                c[ch] *= factor;
            }
        }
    }
    reconstruct_laplacian(&lap)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scene() -> Canvas {
        let mut c = Canvas::new(32, 24, 0xff20_4060);
        for y in 0..24usize {
            for x in 0..32usize {
                if (x / 4 + y / 4) % 2 == 0 {
                    c.pixels[y * 32 + x] = 0xffc0_8040;
                }
            }
        }
        c
    }

    #[test]
    fn gaussian_levels_halve() {
        let pyr = gaussian_pyramid(&scene(), 4).unwrap();
        let sizes: Vec<(u32, u32)> = pyr.iter().map(|c| (c.width, c.height)).collect();
        assert_eq!(sizes, vec![(32, 24), (16, 12), (8, 6), (4, 3)]);
        assert_eq!(pyr[0].pixels, scene().pixels);
        // Odd sizes ceil.
        let odd = Canvas::new(7, 5, 0xff80_8080);
        let pyr = gaussian_pyramid(&odd, 3).unwrap();
        assert_eq!((pyr[1].width, pyr[1].height), (4, 3));
        assert_eq!((pyr[2].width, pyr[2].height), (2, 2));
        // Flat stays flat at every level.
        assert!(pyr
            .iter()
            .all(|c| c.pixels.iter().all(|&p| p == 0xff80_8080)));
    }

    #[test]
    fn mip_chain_reaches_1x1_and_samples() {
        let chain = mip_chain(&scene()).unwrap();
        let last = chain.last().unwrap();
        assert_eq!((last.width, last.height), (1, 1));
        let centre = sample_mip(&chain, 0.5, 0.5, 0.0).unwrap();
        assert!(centre.iter().all(|v| (0.0..=255.0).contains(v)));
        // Deep level ≈ image average: between the two colours.
        let deep = (chain.len() - 1) as f32;
        let avg = sample_mip(&chain, 0.5, 0.5, deep).unwrap();
        assert!(avg[1] > 0x20 as f32 && avg[1] < 0xc0 as f32, "avg {avg:?}");
        assert!(sample_mip(&[], 0.0, 0.0, 0.0).is_none());
        assert!(sample_mip(&chain, 0.5, 0.5, 99.0).is_none());
        assert!(sample_mip(&chain, f32::NAN, f32::INFINITY, f32::NAN).is_none());
    }

    #[test]
    fn laplacian_reconstructs() {
        let c = scene();
        let lap = laplacian_pyramid(&c, 4).unwrap();
        assert_eq!(lap.len(), 4);
        let back = reconstruct_laplacian(&lap).unwrap();
        assert_eq!((back.width, back.height), (32, 24));
        for (a, b) in c.pixels.iter().zip(back.pixels.iter()) {
            for shift in [24, 16, 8, 0] {
                let d = ((a >> shift) & 0xff) as i32 - ((b >> shift) & 0xff) as i32;
                assert!(d.abs() <= 1, "{a:#x} vs {b:#x}");
            }
        }
    }

    #[test]
    fn blend_mask_extremes_and_seam() {
        let a = Canvas::new(32, 16, 0xffff_0000);
        let b = Canvas::new(32, 16, 0xff00_00ff);
        let all_a = Canvas::new(32, 16, 0xffff_ffff);
        let out = pyramid_blend(&a, &b, &all_a, 4).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0xffff_0000));
        let all_b = Canvas::new(32, 16, 0xff00_0000);
        let out = pyramid_blend(&a, &b, &all_b, 4).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0xff00_00ff));
        // Half mask: far from seam pure, near seam mixed.
        let mut half = Canvas::new(32, 16, 0xff00_0000);
        for y in 0..16usize {
            for x in 16..32usize {
                half.pixels[y * 32 + x] = 0xffff_ffff;
            }
        }
        let out = pyramid_blend(&a, &b, &half, 4).unwrap();
        // Far from the seam: near-pure (coarse mask levels
        // spread a few percent across the whole image).
        let left = out.get(2, 8).unwrap();
        assert!(
            (left & 0xff) > 240 && ((left >> 16) & 0xff) < 16,
            "{left:#x}"
        );
        let right = out.get(29, 8).unwrap();
        assert!(
            ((right >> 16) & 0xff) > 240 && (right & 0xff) < 16,
            "{right:#x}"
        );
        let seam = out.get(16, 8).unwrap();
        let r = (seam >> 16) & 0xff;
        assert!(r > 20 && r < 235, "seam mixes, r={r}");
    }

    #[test]
    fn detail_boost_identity_and_effect() {
        let c = scene();
        let same = detail_boost(&c, 4, 0.0).unwrap();
        assert_eq!(same.pixels, c.pixels);
        let boosted = detail_boost(&c, 4, 1.0).unwrap();
        assert_ne!(boosted.pixels, c.pixels);
        let flat = Canvas::new(16, 16, 0xff80_8080);
        assert_eq!(detail_boost(&flat, 4, 2.0).unwrap().pixels, flat.pixels);
    }

    #[test]
    fn hostile_geometry_refused() {
        let bad = Canvas {
            width: 8,
            height: 8,
            pixels: vec![0; 3],
        };
        assert!(gaussian_pyramid(&bad, 3).is_none());
        let a = Canvas::new(8, 8, 0);
        let b = Canvas::new(9, 8, 0);
        assert!(pyramid_blend(&a, &b, &a, 2).is_none());
        assert!(reconstruct_laplacian(&[]).is_none());
        let wrong = vec![
            LapLevel {
                width: 8,
                height: 8,
                planes: vec![[0.0; 4]; 64],
            },
            LapLevel {
                width: 3,
                height: 4,
                planes: vec![[0.0; 4]; 12],
            },
        ];
        assert!(reconstruct_laplacian(&wrong).is_none(), "not ceil-half");
        let nan = vec![LapLevel {
            width: 2,
            height: 2,
            planes: vec![[f32::NAN; 4]; 4],
        }];
        assert!(reconstruct_laplacian(&nan).is_none());
        // Levels past size are refused (proof20).
        assert!(gaussian_pyramid(&a, 99).is_none());
        assert_eq!(
            gaussian_pyramid(&a, max_levels(8, 8)).unwrap().len(),
            max_levels(8, 8)
        );
    }
}
