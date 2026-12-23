//! Imaging depth for Crabby Paint (Leap-5): the pure,
//! unit-testable math a paint app is expected to have beyond
//! the basics already in `canvas`/`document`/`paint_ops`:
//!
//! - **Resampling kernels** ([`scaled_with`]): nearest,
//!   bilinear, Catmull-Rom bicubic, Mitchell and Lanczos-3,
//!   separable, in premultiplied alpha, with the kernel
//!   widened on downscale so shrinking anti-aliases instead
//!   of aliasing (the existing `Canvas::scaled` is bilinear
//!   only and does not widen).
//! - **Extra blend modes** ([`ExtraBlendMode`]): the
//!   Photoshop/Krita modes the 12 in `document` do not cover
//!   (vivid/linear/pin light, hard mix, subtract, divide and
//!   the non-separable hue/saturation/color/luminosity),
//!   composited with the same W3C premultiplied formula as
//!   `blend_layer_pixel`. They live beside `BlendMode`
//!   rather than inside it so the project format, the GUI
//!   cycle order and `BlendMode::ALL` are untouched; wiring
//!   them into layers is a chief/GUI decision.
//! - **Fill metrics + wand diagnostics** ([`wand_report`],
//!   [`flood_fill_with`]): tolerance measured by Chebyshev
//!   (the existing rule), Euclidean RGBA, redmean or
//!   luma+alpha, contiguous or global, with a read-only
//!   report (matched count, bounds, mean colour, perimeter,
//!   border contact) so a caller can preview a fill before
//!   committing to it.
//! - **Image statistics** ([`image_stats`]): per-channel
//!   mean/stddev/min/max, Shannon entropy, luma percentiles
//!   and exact dominant colours (distinct-colour tracking is
//!   capped, with a `truncated` flag, so a hostile canvas
//!   cannot grow the map without bound).
//! - **Colour science**: sRGB -> CIE XYZ (D65) -> CIE Lab,
//!   CIE76 and CIEDE2000 differences, WCAG relative
//!   luminance/contrast, and bounded palette analysis
//!   (pairwise ΔE spread, near-duplicates, hue/lightness
//!   spread) for palette tooling.
//! - **Brush depth**: pressure response curves
//!   ([`PressureCurve`], including a cubic-Bézier easing)
//!   and deterministic jittered stamp sampling along a
//!   polyline ([`sample_stroke`]) with exact spacing.
//!
//! Hostile-input rules throughout: a canvas whose public
//! fields disagree (zero/oversized dimensions, pixel buffer
//! of the wrong length) is refused (`None`/empty) rather
//! than indexed; allocations are bounded by the `MAX_*`
//! constants; non-finite floats are sanitised or refused,
//! never propagated into pixels.

use std::collections::HashMap;

use crate::canvas::{clamp_or, Canvas, MAX_CANVAS_DIM};
use crate::document::Selection;
use crate::paint_ops::StrokePoint;
use crate::palette::{color_distance, rgb_to_hsl};

/// Largest destination (and intermediate) pixel count one
/// resample will allocate: 16.7M pixels is a 4096x4096
/// image, well past export-preset sizes, and keeps the
/// premultiplied f32 intermediate at 256 MiB worst case.
pub const MAX_RESAMPLE_PIXELS: u64 = 16_777_216;
/// Exact dominant-colour tracking cap (see [`image_stats`]).
pub const MAX_TRACKED_COLORS: usize = 65_536;
/// Most dominant colours one stats call returns.
pub const MAX_DOMINANT_COLORS: usize = 64;
/// Palette analysis is pairwise, so its input is capped:
/// 1024 colours is ~524k ΔE evaluations, still instant.
pub const MAX_PALETTE_ANALYSIS: usize = 1024;
/// Most stamps one [`sample_stroke`] call returns.
pub const MAX_STAMP_SAMPLES: usize = 262_144;
/// Most input points one [`sample_stroke`] call walks.
pub const MAX_STROKE_INPUT_POINTS: usize = 1_048_576;

/// The canvas invariant every function here relies on.
/// `Canvas` fields are public, so a hand-built canvas can
/// present dimensions that disagree with its pixel buffer;
/// such a canvas is refused rather than indexed.
pub fn is_consistent_canvas(canvas: &Canvas) -> bool {
    canvas.width >= 1
        && canvas.height >= 1
        && canvas.width <= MAX_CANVAS_DIM
        && canvas.height <= MAX_CANVAS_DIM
        && canvas.pixels.len() as u64 == canvas.width as u64 * canvas.height as u64
}

fn channels(px: u32) -> [u32; 4] {
    [
        (px >> 24) & 0xff,
        (px >> 16) & 0xff,
        (px >> 8) & 0xff,
        px & 0xff,
    ]
}

// ---------------------------------------------------------------------
// Resampling kernels
// ---------------------------------------------------------------------

/// Reconstruction kernel for [`scaled_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResampleKernel {
    Nearest,
    Bilinear,
    /// Catmull-Rom cubic (interpolating, mild ringing).
    Bicubic,
    /// Mitchell-Netravali B=C=1/3 (not interpolating: an
    /// identity-size resample softens very slightly, which
    /// is the documented Mitchell trade-off).
    Mitchell,
    /// Windowed sinc, 3 lobes (sharpest, most ringing).
    Lanczos3,
}

impl ResampleKernel {
    pub const ALL: [ResampleKernel; 5] = [
        ResampleKernel::Nearest,
        ResampleKernel::Bilinear,
        ResampleKernel::Bicubic,
        ResampleKernel::Mitchell,
        ResampleKernel::Lanczos3,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ResampleKernel::Nearest => "Nearest",
            ResampleKernel::Bilinear => "Bilinear",
            ResampleKernel::Bicubic => "Bicubic (Catmull-Rom)",
            ResampleKernel::Mitchell => "Mitchell",
            ResampleKernel::Lanczos3 => "Lanczos-3",
        }
    }

    /// Parse a kernel name (`nearest`, `bilinear`, `bicubic`,
    /// `mitchell`, `lanczos3`/`lanczos`), case-insensitive.
    /// Oversized or unknown names are `None`.
    pub fn from_name(name: &str) -> Option<Self> {
        if name.len() > 32 {
            return None;
        }
        match name.trim().to_ascii_lowercase().as_str() {
            "nearest" => Some(ResampleKernel::Nearest),
            "bilinear" => Some(ResampleKernel::Bilinear),
            "bicubic" | "catmull-rom" | "catmullrom" => Some(ResampleKernel::Bicubic),
            "mitchell" => Some(ResampleKernel::Mitchell),
            "lanczos3" | "lanczos-3" | "lanczos" => Some(ResampleKernel::Lanczos3),
            _ => None,
        }
    }

    /// Kernel support radius in source pixels at scale 1.
    pub fn support(self) -> f64 {
        match self {
            ResampleKernel::Nearest => 0.5,
            ResampleKernel::Bilinear => 1.0,
            ResampleKernel::Bicubic | ResampleKernel::Mitchell => 2.0,
            ResampleKernel::Lanczos3 => 3.0,
        }
    }

    /// Kernel weight at distance `x` (source pixels, scale 1).
    /// Non-finite `x` weighs 0.
    pub fn weight(self, x: f64) -> f64 {
        if !x.is_finite() {
            return 0.0;
        }
        let x = x.abs();
        match self {
            ResampleKernel::Nearest => {
                if x < 0.5 {
                    1.0
                } else {
                    0.0
                }
            }
            ResampleKernel::Bilinear => (1.0 - x).max(0.0),
            ResampleKernel::Bicubic => {
                // Catmull-Rom: Keys cubic with a = -0.5.
                if x < 1.0 {
                    1.5 * x * x * x - 2.5 * x * x + 1.0
                } else if x < 2.0 {
                    -0.5 * x * x * x + 2.5 * x * x - 4.0 * x + 2.0
                } else {
                    0.0
                }
            }
            ResampleKernel::Mitchell => {
                let (b, c) = (1.0 / 3.0, 1.0 / 3.0);
                if x < 1.0 {
                    ((12.0 - 9.0 * b - 6.0 * c) * x * x * x
                        + (-18.0 + 12.0 * b + 6.0 * c) * x * x
                        + (6.0 - 2.0 * b))
                        / 6.0
                } else if x < 2.0 {
                    ((-b - 6.0 * c) * x * x * x
                        + (6.0 * b + 30.0 * c) * x * x
                        + (-12.0 * b - 48.0 * c) * x
                        + (8.0 * b + 24.0 * c))
                        / 6.0
                } else {
                    0.0
                }
            }
            ResampleKernel::Lanczos3 => {
                if x < 1e-9 {
                    1.0
                } else if x >= 3.0 {
                    0.0
                } else {
                    let px = std::f64::consts::PI * x;
                    3.0 * px.sin() * (px / 3.0).sin() / (px * px)
                }
            }
        }
    }
}

/// Per-destination-pixel source contributions for one axis:
/// `(source index, weight)` pairs, weights renormalised to
/// sum to 1 after edge clamping (so constant images stay
/// exactly constant right up to the border). On downscale
/// the kernel widens by the scale factor (proper
/// anti-aliasing); the tap count is then proportional to
/// the scale, so total work stays ~support x source length.
fn axis_contributions(
    src_len: u32,
    dst_len: u32,
    kernel: ResampleKernel,
) -> Vec<Vec<(usize, f32)>> {
    let scale = src_len as f64 / dst_len as f64;
    let mut out = Vec::with_capacity(dst_len as usize);
    if kernel == ResampleKernel::Nearest {
        for i in 0..dst_len {
            let s = (((i as f64 + 0.5) * scale).floor() as i64).clamp(0, src_len as i64 - 1);
            out.push(vec![(s as usize, 1.0f32)]);
        }
        return out;
    }
    let filter_scale = scale.max(1.0);
    let radius = kernel.support() * filter_scale;
    for i in 0..dst_len {
        let center = (i as f64 + 0.5) * scale - 0.5;
        let start = ((center - radius).ceil() as i64).max(-(src_len as i64));
        let end = ((center + radius).floor() as i64).min(2 * src_len as i64);
        let mut taps: Vec<(usize, f64)> = Vec::new();
        let mut sum = 0.0f64;
        let mut s = start;
        while s <= end {
            let w = kernel.weight((s as f64 - center) / filter_scale) / filter_scale;
            if w != 0.0 {
                let idx = s.clamp(0, src_len as i64 - 1) as usize;
                // Edge clamping folds several taps onto the
                // border pixel; merge them (indices arrive in
                // non-decreasing order).
                match taps.last_mut() {
                    Some((last_idx, last_w)) if *last_idx == idx => *last_w += w,
                    _ => taps.push((idx, w)),
                }
                sum += w;
            }
            s += 1;
        }
        if taps.is_empty() || sum.abs() < 1e-12 {
            let idx = (center.round() as i64).clamp(0, src_len as i64 - 1) as usize;
            out.push(vec![(idx, 1.0f32)]);
        } else {
            out.push(
                taps.into_iter()
                    .map(|(idx, w)| (idx, (w / sum) as f32))
                    .collect(),
            );
        }
    }
    out
}

/// Resample `canvas` to `width` x `height` with `kernel`,
/// separable and in premultiplied alpha (stored RGB of
/// transparent pixels can never bleed into the result, and
/// negative kernel lobes clamp instead of wrapping).
///
/// Returns `None` for an inconsistent source canvas, a
/// destination outside 1..=[`MAX_CANVAS_DIM`] (refused, as
/// in `Canvas::scaled`, not clamped), or a
/// destination/intermediate past [`MAX_RESAMPLE_PIXELS`].
pub fn scaled_with(
    canvas: &Canvas,
    width: u32,
    height: u32,
    kernel: ResampleKernel,
) -> Option<Canvas> {
    if !is_consistent_canvas(canvas)
        || width == 0
        || height == 0
        || width > MAX_CANVAS_DIM
        || height > MAX_CANVAS_DIM
    {
        return None;
    }
    let (dw, dh) = (width, height);
    if dw as u64 * dh as u64 > MAX_RESAMPLE_PIXELS
        || dw as u64 * canvas.height as u64 > MAX_RESAMPLE_PIXELS
    {
        return None;
    }
    let (sw, sh) = (canvas.width, canvas.height);
    let x_taps = axis_contributions(sw, dw, kernel);
    let y_taps = axis_contributions(sh, dh, kernel);
    // Horizontal pass into premultiplied f32 [a, r, g, b]
    // (colour premultiplied by a/255).
    let mut mid = vec![[0f32; 4]; dw as usize * sh as usize];
    for y in 0..sh as usize {
        for (dx, taps) in x_taps.iter().enumerate() {
            let mut acc = [0f32; 4];
            for &(sx, w) in taps {
                let px = canvas.pixels[y * sw as usize + sx];
                let a = ((px >> 24) & 0xff) as f32;
                acc[0] += a * w;
                for (i, shift) in [16u32, 8, 0].iter().enumerate() {
                    acc[i + 1] += ((px >> shift) & 0xff) as f32 * a / 255.0 * w;
                }
            }
            mid[y * dw as usize + dx] = acc;
        }
    }
    let mut out = Canvas::new(dw, dh, 0);
    for (dy, taps) in y_taps.iter().enumerate() {
        for dx in 0..dw as usize {
            let mut acc = [0f32; 4];
            for &(sy, w) in taps {
                let p = mid[sy * dw as usize + dx];
                for i in 0..4 {
                    acc[i] += p[i] * w;
                }
            }
            let a = acc[0].round().clamp(0.0, 255.0) as u32;
            out.pixels[dy * dw as usize + dx] = if a == 0 || acc[0] <= 0.0 {
                0
            } else {
                let chan = |v: f32| (v * 255.0 / acc[0]).round().clamp(0.0, 255.0) as u32;
                (a << 24) | (chan(acc[1]) << 16) | (chan(acc[2]) << 8) | chan(acc[3])
            };
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------
// Extra blend modes
// ---------------------------------------------------------------------

/// Blend modes beyond the 12 in `document::BlendMode`,
/// following the W3C compositing/blending definitions
/// (separable formulas per channel; hue/saturation/color/
/// luminosity are the non-separable W3C modes). Kept as a
/// separate enum so the project format and GUI cycle are
/// unchanged until the chief wires them into layers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtraBlendMode {
    VividLight,
    LinearLight,
    PinLight,
    HardMix,
    /// `dst - src` (black blend = no change).
    Subtract,
    /// `dst / src` (white blend = no change, black = white).
    Divide,
    Hue,
    Saturation,
    Color,
    Luminosity,
}

impl ExtraBlendMode {
    pub const ALL: [ExtraBlendMode; 10] = [
        ExtraBlendMode::VividLight,
        ExtraBlendMode::LinearLight,
        ExtraBlendMode::PinLight,
        ExtraBlendMode::HardMix,
        ExtraBlendMode::Subtract,
        ExtraBlendMode::Divide,
        ExtraBlendMode::Hue,
        ExtraBlendMode::Saturation,
        ExtraBlendMode::Color,
        ExtraBlendMode::Luminosity,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ExtraBlendMode::VividLight => "Vivid Light",
            ExtraBlendMode::LinearLight => "Linear Light",
            ExtraBlendMode::PinLight => "Pin Light",
            ExtraBlendMode::HardMix => "Hard Mix",
            ExtraBlendMode::Subtract => "Subtract",
            ExtraBlendMode::Divide => "Divide",
            ExtraBlendMode::Hue => "Hue",
            ExtraBlendMode::Saturation => "Saturation",
            ExtraBlendMode::Color => "Color",
            ExtraBlendMode::Luminosity => "Luminosity",
        }
    }

    fn channel(self, dst: f32, src: f32) -> f32 {
        match self {
            ExtraBlendMode::VividLight => {
                if src <= 0.5 {
                    // ColorBurn(dst, 2*src); src=0 burns to 0
                    // unless dst is already white.
                    if src <= 0.0 {
                        if dst >= 1.0 {
                            1.0
                        } else {
                            0.0
                        }
                    } else {
                        1.0 - ((1.0 - dst) / (2.0 * src)).min(1.0)
                    }
                } else {
                    // ColorDodge(dst, 2*(src-0.5)).
                    let s = 2.0 * (src - 0.5);
                    if s >= 1.0 {
                        1.0
                    } else {
                        (dst / (1.0 - s)).min(1.0)
                    }
                }
            }
            // LinearBurn below 0.5 and LinearDodge above both
            // reduce to dst + 2*src - 1.
            ExtraBlendMode::LinearLight => dst + 2.0 * src - 1.0,
            ExtraBlendMode::PinLight => {
                if src <= 0.5 {
                    dst.min(2.0 * src)
                } else {
                    dst.max(2.0 * src - 1.0)
                }
            }
            ExtraBlendMode::HardMix => {
                if dst + src >= 1.0 {
                    1.0
                } else {
                    0.0
                }
            }
            ExtraBlendMode::Subtract => dst - src,
            ExtraBlendMode::Divide => {
                if src <= 0.0 {
                    1.0
                } else {
                    dst / src
                }
            }
            // Non-separable modes never reach here.
            _ => src,
        }
        .clamp(0.0, 1.0)
    }
}

fn lum(rgb: [f32; 3]) -> f32 {
    0.3 * rgb[0] + 0.59 * rgb[1] + 0.11 * rgb[2]
}

fn clip_color(mut rgb: [f32; 3]) -> [f32; 3] {
    let l = lum(rgb);
    let n = rgb[0].min(rgb[1]).min(rgb[2]);
    let x = rgb[0].max(rgb[1]).max(rgb[2]);
    if n < 0.0 {
        for c in &mut rgb {
            *c = l + (*c - l) * l / (l - n).max(f32::EPSILON);
        }
    }
    if x > 1.0 {
        for c in &mut rgb {
            *c = l + (*c - l) * (1.0 - l) / (x - l).max(f32::EPSILON);
        }
    }
    rgb
}

fn set_lum(rgb: [f32; 3], l: f32) -> [f32; 3] {
    let d = l - lum(rgb);
    clip_color([rgb[0] + d, rgb[1] + d, rgb[2] + d])
}

fn set_sat(rgb: [f32; 3], s: f32) -> [f32; 3] {
    let mut idx = [0usize, 1, 2];
    idx.sort_by(|&a, &b| {
        rgb[a]
            .partial_cmp(&rgb[b])
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let (min_i, mid_i, max_i) = (idx[0], idx[1], idx[2]);
    let mut out = [0f32; 3];
    if rgb[max_i] > rgb[min_i] {
        out[mid_i] = (rgb[mid_i] - rgb[min_i]) * s / (rgb[max_i] - rgb[min_i]);
        out[max_i] = s;
    }
    out
}

/// The blended RGB (0..=1 per channel) of `src` over `dst`
/// under `mode`, before alpha compositing. Inputs outside
/// 0..=1 read `[NaN; 3]` instead of clamping (proof21).
pub fn extra_blend_rgb(mode: ExtraBlendMode, dst: [f32; 3], src: [f32; 3]) -> [f32; 3] {
    if dst
        .iter()
        .chain(src.iter())
        .any(|v| !(0.0..=1.0).contains(v))
    {
        return [f32::NAN; 3];
    }
    match mode {
        ExtraBlendMode::Hue => set_lum(
            set_sat(
                src,
                dst[0].max(dst[1]).max(dst[2]) - dst[0].min(dst[1]).min(dst[2]),
            ),
            lum(dst),
        ),
        ExtraBlendMode::Saturation => set_lum(
            set_sat(
                dst,
                src[0].max(src[1]).max(src[2]) - src[0].min(src[1]).min(src[2]),
            ),
            lum(dst),
        ),
        ExtraBlendMode::Color => set_lum(src, lum(dst)),
        ExtraBlendMode::Luminosity => set_lum(dst, lum(src)),
        _ => [
            mode.channel(dst[0], src[0]),
            mode.channel(dst[1], src[1]),
            mode.channel(dst[2], src[2]),
        ],
    }
    .map(|c| c.clamp(0.0, 1.0))
}

/// Blend one layer pixel over the composite beneath it
/// under an [`ExtraBlendMode`], honouring layer opacity
/// and the pixel's own alpha with the same W3C
/// premultiplied formula as `document::blend_layer_pixel`
/// (a transparent backdrop's stored RGB cannot contaminate
/// the result; opacity outside 0..=1 reads transparent
/// black, proof21).
pub fn blend_extra_pixel(dst: u32, src: u32, opacity: f32, mode: ExtraBlendMode) -> u32 {
    if !(0.0..=1.0).contains(&opacity) {
        return 0;
    }
    let src_a = ((src >> 24) & 0xff) as f32 * opacity;
    if src_a <= 0.5 {
        return if dst >> 24 == 0 { 0 } else { dst };
    }
    let a_s = src_a / 255.0;
    let a_b = ((dst >> 24) & 0xff) as f32 / 255.0;
    let a_o = a_s + a_b - a_s * a_b;
    if a_o <= 0.0 {
        return 0;
    }
    let rgb = |px: u32| {
        [
            ((px >> 16) & 0xff) as f32 / 255.0,
            ((px >> 8) & 0xff) as f32 / 255.0,
            (px & 0xff) as f32 / 255.0,
        ]
    };
    let (d, s) = (rgb(dst), rgb(src));
    let blended = extra_blend_rgb(mode, d, s);
    let mut out = ((a_o * 255.0).round().clamp(0.0, 255.0) as u32) << 24;
    for i in 0..3 {
        let co = a_s * (1.0 - a_b) * s[i] + a_s * a_b * blended[i] + (1.0 - a_s) * a_b * d[i];
        let v = (co / a_o * 255.0).round().clamp(0.0, 255.0) as u32;
        out |= v << (16 - 8 * i as u32);
    }
    out
}

// ---------------------------------------------------------------------
// Fill metrics, wand diagnostics, metric flood fill
// ---------------------------------------------------------------------

/// How a fill/wand tolerance is measured against the seed
/// colour. `tolerance` is in each metric's own units (see
/// [`color_matches`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillMetric {
    /// Per-channel max difference, alpha included — the
    /// existing `Canvas::flood_fill` rule.
    Chebyshev,
    /// Euclidean distance over RGBA.
    Euclidean,
    /// Redmean perceptual distance over RGB, plus the
    /// alpha difference must also fit the tolerance.
    Redmean,
    /// Rec.709 luma difference, plus alpha difference.
    Luma,
}

impl FillMetric {
    pub const ALL: [FillMetric; 4] = [
        FillMetric::Chebyshev,
        FillMetric::Euclidean,
        FillMetric::Redmean,
        FillMetric::Luma,
    ];

    pub fn label(self) -> &'static str {
        match self {
            FillMetric::Chebyshev => "Per-channel",
            FillMetric::Euclidean => "Euclidean RGBA",
            FillMetric::Redmean => "Redmean",
            FillMetric::Luma => "Luma",
        }
    }
}

fn luma_of(px: u32) -> f32 {
    // Alpha-weighted: invisible stored RGB has no luma.
    let [a, r, g, b] = channels(px);
    (0.2126 * r as f32 + 0.7152 * g as f32 + 0.0722 * b as f32) * a as f32 / 255.0
}

/// Canonical form for matching: alpha 0 erases stored RGB.
fn canonical(px: u32) -> u32 {
    if px >> 24 == 0 {
        0
    } else {
        px
    }
}

/// Does `px` match `seed` within `tolerance` under `metric`?
/// Tolerance units: Chebyshev/Luma are 0..=255 channel
/// steps; Euclidean is 0..=510 (RGBA diagonal); Redmean is
/// the square root of `palette::color_distance`, 0..~765.
/// Larger tolerances simply match everything.
pub fn color_matches(seed: u32, px: u32, tolerance: u16, metric: FillMetric) -> bool {
    let tol = tolerance as f32;
    let (seed, px) = (canonical(seed), canonical(px));
    let (s, p) = (channels(seed), channels(px));
    match metric {
        FillMetric::Chebyshev => (0..4).all(|i| s[i].abs_diff(p[i]) as f32 <= tol),
        FillMetric::Euclidean => {
            let sq: u32 = (0..4)
                .map(|i| {
                    let d = s[i] as i32 - p[i] as i32;
                    (d * d) as u32
                })
                .sum();
            (sq as f32).sqrt() <= tol
        }
        FillMetric::Redmean => {
            (color_distance(seed, px) as f32).sqrt() <= tol && s[0].abs_diff(p[0]) as f32 <= tol
        }
        FillMetric::Luma => {
            (luma_of(seed) - luma_of(px)).abs() <= tol && s[0].abs_diff(p[0]) as f32 <= tol
        }
    }
}

/// Read-only preview of a magic-wand/fill region: what a
/// fill at the seed point would touch, without touching it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WandReport {
    pub seed_color: u32,
    pub matched: u64,
    /// Matched / total canvas pixels, 0..=1.
    pub fraction: f32,
    pub bounds: Option<Selection>,
    /// Mean ARGB of matched pixels (alpha averaged too).
    pub mean_color: u32,
    /// Edges from a matched pixel to a non-matched pixel or
    /// off-canvas: a compactness/roughness signal.
    pub perimeter: u64,
    pub touches_border: bool,
    /// Pixels actually recoloured by [`flood_fill_with`]
    /// (0 for a pure [`wand_report`] preview, and 0 when
    /// the fill colour already equals the seed).
    pub changed: usize,
}

/// Matched-pixel mask for a seed/tolerance/metric, or
/// `None` for an inconsistent canvas / out-of-bounds seed.
/// Contiguous walks 4-connected neighbours from the seed;
/// global matches anywhere on the canvas.
fn wand_mask(
    canvas: &Canvas,
    x: i32,
    y: i32,
    tolerance: u16,
    metric: FillMetric,
    contiguous: bool,
) -> Option<Vec<bool>> {
    if !is_consistent_canvas(canvas) {
        return None;
    }
    let seed = canvas.get(x, y)?;
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let matches = |px: u32| color_matches(seed, px, tolerance, metric);
    let mut mask = vec![false; canvas.pixels.len()];
    if !contiguous {
        for (i, &px) in canvas.pixels.iter().enumerate() {
            mask[i] = matches(px);
        }
        return Some(mask);
    }
    // Iterative flood: the stack holds at most one entry per
    // matched pixel, and visited is marked on push so no
    // pixel is queued twice.
    let mut stack = vec![(x, y)];
    mask[(y * w + x) as usize] = true;
    while let Some((cx, cy)) = stack.pop() {
        for (nx, ny) in [(cx - 1, cy), (cx + 1, cy), (cx, cy - 1), (cx, cy + 1)] {
            if nx < 0 || ny < 0 || nx >= w || ny >= h {
                continue;
            }
            let i = (ny * w + nx) as usize;
            if !mask[i] && matches(canvas.pixels[i]) {
                mask[i] = true;
                stack.push((nx, ny));
            }
        }
    }
    Some(mask)
}

fn report_from_mask(canvas: &Canvas, seed_color: u32, mask: &[bool]) -> WandReport {
    let (w, h) = (canvas.width as i32, canvas.height as i32);
    let mut matched = 0u64;
    let mut perimeter = 0u64;
    let mut touches_border = false;
    // Premultiplied sums: mean RGB is over visible colour.
    let mut sums = [0f64; 4];
    let (mut min_x, mut min_y, mut max_x, mut max_y) = (w, h, -1i32, -1i32);
    for y in 0..h {
        for x in 0..w {
            let i = (y * w + x) as usize;
            if !mask[i] {
                continue;
            }
            matched += 1;
            min_x = min_x.min(x);
            min_y = min_y.min(y);
            max_x = max_x.max(x);
            max_y = max_y.max(y);
            if x == 0 || y == 0 || x == w - 1 || y == h - 1 {
                touches_border = true;
            }
            let ch = channels(canvas.pixels[i]);
            sums[0] += ch[0] as f64;
            for c in 1..4 {
                sums[c] += ch[c] as f64 * ch[0] as f64 / 255.0;
            }
            for (nx, ny) in [(x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)] {
                if nx < 0 || ny < 0 || nx >= w || ny >= h || !mask[(ny * w + nx) as usize] {
                    perimeter += 1;
                }
            }
        }
    }
    let total = canvas.pixels.len() as u64;
    WandReport {
        seed_color: canonical(seed_color),
        matched,
        fraction: if total == 0 {
            0.0
        } else {
            matched as f32 / total as f32
        },
        bounds: if matched == 0 {
            None
        } else {
            Some(Selection {
                x: min_x,
                y: min_y,
                width: (max_x - min_x + 1) as u32,
                height: (max_y - min_y + 1) as u32,
            })
        },
        mean_color: if matched == 0 || sums[0] <= 0.0 {
            0
        } else {
            let mean_a = sums[0] / matched as f64;
            let mut px = (mean_a.round().clamp(0.0, 255.0) as u32) << 24;
            for c in 1..4 {
                let straight = (sums[c] / matched as f64) * 255.0 / mean_a;
                px |= (straight.round().clamp(0.0, 255.0) as u32) << (24 - 8 * c as u32);
            }
            px
        },
        perimeter,
        touches_border,
        changed: 0,
    }
}

/// Preview the region a fill/wand at (`x`, `y`) would
/// select. Read-only; `None` for an inconsistent canvas or
/// an out-of-bounds seed point.
pub fn wand_report(
    canvas: &Canvas,
    x: i32,
    y: i32,
    tolerance: u16,
    metric: FillMetric,
    contiguous: bool,
) -> Option<WandReport> {
    let mask = wand_mask(canvas, x, y, tolerance, metric, contiguous)?;
    Some(report_from_mask(canvas, canvas.get(x, y)?, &mask))
}

/// Flood-fill with a choice of tolerance metric and
/// contiguous/global reach, returning the region report
/// (with `changed` set). Tolerance is always measured
/// against the seed colour, never a neighbour, so a slow
/// gradient cannot leak the fill. Filling with the seed
/// colour itself changes nothing (`changed == 0`) but
/// still reports the region. `None` for an inconsistent
/// canvas or out-of-bounds seed.
pub fn flood_fill_with(
    canvas: &mut Canvas,
    x: i32,
    y: i32,
    color: u32,
    tolerance: u16,
    metric: FillMetric,
    contiguous: bool,
) -> Option<WandReport> {
    let mask = wand_mask(canvas, x, y, tolerance, metric, contiguous)?;
    let seed = canvas.get(x, y)?;
    let mut report = report_from_mask(canvas, seed, &mask);
    if color != seed {
        for (i, &m) in mask.iter().enumerate() {
            if m {
                canvas.pixels[i] = color;
                report.changed += 1;
            }
        }
    }
    Some(report)
}

// ---------------------------------------------------------------------
// Image statistics
// ---------------------------------------------------------------------

/// One exact colour and how often it occurs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DominantColor {
    pub color: u32,
    pub count: u64,
    /// Count / counted (alpha > 0) pixels, 0..=1.
    pub fraction: f32,
}

/// Tone/colour statistics over a canvas. Channel means,
/// deviations, extrema, entropy and dominant colours cover
/// pixels with alpha > 0 (stored RGB of fully transparent
/// pixels is meaningless and excluded, as in the
/// histogram); `mean_alpha` covers every pixel.
#[derive(Clone, Debug, PartialEq)]
pub struct ImageStats {
    pub counted: u64,
    pub transparent: u64,
    /// Mean of [alpha, red, green, blue] over counted pixels.
    pub mean: [f32; 4],
    /// Population standard deviation of [alpha, r, g, b].
    pub stddev: [f32; 4],
    pub min: [u8; 4],
    pub max: [u8; 4],
    /// Mean alpha over all pixels, 0..=255.
    pub mean_alpha: f32,
    /// Shannon entropy in bits of [red, green, blue, luma]
    /// distributions (0 = flat, 8 = uniform over 256 bins).
    pub entropy_bits: [f32; 4],
    /// Luma percentiles [p5, p25, p50, p75, p95].
    pub luma_percentiles: [u8; 5],
    /// Most frequent exact colours, count-descending
    /// (ties break by colour value for determinism).
    pub dominant: Vec<DominantColor>,
    /// Distinct counted colours seen, capped at
    /// [`MAX_TRACKED_COLORS`]; see `dominant_truncated`.
    pub distinct_colors: usize,
    /// True when distinct colours exceeded the tracking
    /// cap: `dominant` then covers only the colours tracked
    /// before the cap was hit and may miss a latecomer.
    pub dominant_truncated: bool,
}

fn entropy_bits(bins: &[u32; 256], counted: u64) -> f32 {
    if counted == 0 {
        return 0.0;
    }
    let mut h = 0f64;
    for &c in bins {
        if c > 0 {
            let p = c as f64 / counted as f64;
            h -= p * p.log2();
        }
    }
    h as f32
}

/// Smallest bin whose cumulative count reaches `q`
/// (0..=1) of `counted`. `q` sanitises into range.
pub fn histogram_percentile(bins: &[u32; 256], _counted: u64, q: f32) -> u8 {
    // The bins are the data (proof round 12): a `counted`
    // that disagrees with their sum fabricated a
    // percentile no bin reached (255) or cut the
    // distribution short, so the sum wins.
    let counted = bins.iter().map(|&c| c as u64).sum::<u64>();
    if counted == 0 {
        return 0;
    }
    let q = clamp_or(q, 0.0, 1.0, 0.5) as f64;
    let target = (counted as f64 * q).ceil().max(1.0) as u64;
    let mut acc = 0u64;
    for (i, &c) in bins.iter().enumerate() {
        acc += c as u64;
        if acc >= target {
            return i as u8;
        }
    }
    255
}

/// Compute [`ImageStats`], returning at most `top_n`
/// dominant colours (at most [`MAX_DOMINANT_COLORS`]; past
/// it, `None` rather than a clamped count, proof24).
/// `None` for an inconsistent canvas.
pub fn image_stats(canvas: &Canvas, top_n: usize) -> Option<ImageStats> {
    if !is_consistent_canvas(canvas) || top_n > MAX_DOMINANT_COLORS {
        return None;
    }
    let mut counted = 0u64;
    let mut transparent = 0u64;
    let mut alpha_sum_all = 0u64;
    let mut sums = [0f64; 4];
    let mut sums_sq = [0f64; 4];
    let mut min = [255u8; 4];
    let mut max = [0u8; 4];
    let mut bins = [[0u32; 256]; 4]; // r, g, b, luma
    let mut counts: HashMap<u32, u64> = HashMap::new();
    let mut truncated = false;
    for &px in &canvas.pixels {
        let ch = channels(px);
        alpha_sum_all += ch[0] as u64;
        if ch[0] == 0 {
            transparent += 1;
            continue;
        }
        counted += 1;
        for c in 0..4 {
            sums[c] += ch[c] as f64;
            sums_sq[c] += (ch[c] as f64) * (ch[c] as f64);
            min[c] = min[c].min(ch[c] as u8);
            max[c] = max[c].max(ch[c] as u8);
        }
        bins[0][ch[1] as usize] += 1;
        bins[1][ch[2] as usize] += 1;
        bins[2][ch[3] as usize] += 1;
        bins[3][(luma_of(px).round() as usize).min(255)] += 1;
        match counts.get_mut(&px) {
            Some(n) => *n += 1,
            None => {
                if counts.len() < MAX_TRACKED_COLORS {
                    counts.insert(px, 1);
                } else {
                    truncated = true;
                }
            }
        }
    }
    let total = canvas.pixels.len() as u64;
    let (mean, stddev) = if counted == 0 {
        ([0.0; 4], [0.0; 4])
    } else {
        let mut mean = [0f32; 4];
        let mut stddev = [0f32; 4];
        for c in 0..4 {
            let m = sums[c] / counted as f64;
            let var = (sums_sq[c] / counted as f64 - m * m).max(0.0);
            mean[c] = m as f32;
            stddev[c] = var.sqrt() as f32;
        }
        (mean, stddev)
    };
    let mut dominant: Vec<DominantColor> = counts
        .iter()
        .map(|(&color, &count)| DominantColor {
            color,
            count,
            fraction: if counted == 0 {
                0.0
            } else {
                count as f32 / counted as f32
            },
        })
        .collect();
    dominant.sort_by(|a, b| b.count.cmp(&a.count).then(a.color.cmp(&b.color)));
    dominant.truncate(top_n);
    Some(ImageStats {
        counted,
        transparent,
        mean,
        stddev,
        min: if counted == 0 { [0; 4] } else { min },
        max,
        mean_alpha: if total == 0 {
            0.0
        } else {
            alpha_sum_all as f32 / total as f32
        },
        entropy_bits: [
            entropy_bits(&bins[0], counted),
            entropy_bits(&bins[1], counted),
            entropy_bits(&bins[2], counted),
            entropy_bits(&bins[3], counted),
        ],
        luma_percentiles: [0.05, 0.25, 0.5, 0.75, 0.95]
            .map(|q| histogram_percentile(&bins[3], counted, q)),
        distinct_colors: counts.len(),
        dominant,
        dominant_truncated: truncated,
    })
}

// ---------------------------------------------------------------------
// Colour science: Lab, ΔE, luminance/contrast, palette analysis
// ---------------------------------------------------------------------

/// CIE L*a*b* (D65). `l` is 0..=100; `a`/`b` roughly
/// -128..=127 for sRGB colours.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Lab {
    pub l: f32,
    pub a: f32,
    pub b: f32,
}

fn srgb_to_linear(c: f32) -> f32 {
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// ARGB (alpha ignored) to CIE Lab under D65.
pub fn argb_to_lab(color: u32) -> Lab {
    let [_, r, g, b] = channels(color);
    let (r, g, b) = (
        srgb_to_linear(r as f32 / 255.0),
        srgb_to_linear(g as f32 / 255.0),
        srgb_to_linear(b as f32 / 255.0),
    );
    // sRGB D65 matrix to XYZ, normalised by the white point.
    let x = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.95047;
    let y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    let z = (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.08883;
    let f = |t: f32| {
        if t > 0.008856 {
            t.cbrt()
        } else {
            7.787 * t + 16.0 / 116.0
        }
    };
    let (fx, fy, fz) = (f(x), f(y), f(z));
    Lab {
        l: 116.0 * fy - 16.0,
        a: 500.0 * (fx - fy),
        b: 200.0 * (fy - fz),
    }
}

/// CIE76 ΔE: plain Euclidean distance in Lab. Non-finite
/// components yield `f32::INFINITY` rather than NaN, so
/// nearest-colour searches still order sanely.
pub fn delta_e_76(a: Lab, b: Lab) -> f32 {
    let d = ((a.l - b.l).powi(2) + (a.a - b.a).powi(2) + (a.b - b.b).powi(2)).sqrt();
    if d.is_nan() {
        f32::INFINITY
    } else {
        d
    }
}

/// CIEDE2000 ΔE, the perceptual difference palette tooling
/// actually wants (~1.0 is a just-noticeable difference).
/// Non-finite or out-of-gamut components (L outside
/// `0..=100`, a/b beyond ±512) yield `f32::INFINITY`:
/// huge finite values overflowed `c^7` to inf/inf = NaN,
/// which the final `.max(0.0)` turned into a false 0.0
/// ("identical") for maximally different colours.
pub fn delta_e_2000(a: Lab, b: Lab) -> f32 {
    let in_range = |c: Lab| {
        [c.l, c.a, c.b].iter().all(|v| v.is_finite())
            && (0.0..=100.0).contains(&c.l)
            && c.a.abs() <= 512.0
            && c.b.abs() <= 512.0
    };
    if !in_range(a) || !in_range(b) {
        return f32::INFINITY;
    }
    let (l1, a1, b1) = (a.l as f64, a.a as f64, a.b as f64);
    let (l2, a2, b2) = (b.l as f64, b.a as f64, b.b as f64);
    let c1 = (a1 * a1 + b1 * b1).sqrt();
    let c2 = (a2 * a2 + b2 * b2).sqrt();
    let c_mean = (c1 + c2) / 2.0;
    // Stable form of c^7/(c^7+25^7): no overflow at large c.
    let ratio = |c: f64| 1.0 / (1.0 + (25.0 / c.max(1e-12)).powi(7));
    let g = 0.5 * (1.0 - ratio(c_mean).sqrt());
    let a1p = a1 * (1.0 + g);
    let a2p = a2 * (1.0 + g);
    let c1p = (a1p * a1p + b1 * b1).sqrt();
    let c2p = (a2p * a2p + b2 * b2).sqrt();
    let hue = |ap: f64, bb: f64| {
        if ap == 0.0 && bb == 0.0 {
            0.0
        } else {
            bb.atan2(ap).to_degrees().rem_euclid(360.0)
        }
    };
    let h1p = hue(a1p, b1);
    let h2p = hue(a2p, b2);
    let dl = l2 - l1;
    let dc = c2p - c1p;
    let dh = if c1p * c2p == 0.0 {
        0.0
    } else if (h2p - h1p).abs() <= 180.0 {
        h2p - h1p
    } else if h2p - h1p > 180.0 {
        h2p - h1p - 360.0
    } else {
        h2p - h1p + 360.0
    };
    let dh_big = 2.0 * (c1p * c2p).sqrt() * (dh.to_radians() / 2.0).sin();
    let l_mean = (l1 + l2) / 2.0;
    let c_mean_p = (c1p + c2p) / 2.0;
    let h_mean = if c1p * c2p == 0.0 {
        h1p + h2p
    } else if (h1p - h2p).abs() <= 180.0 {
        (h1p + h2p) / 2.0
    } else if h1p + h2p < 360.0 {
        (h1p + h2p + 360.0) / 2.0
    } else {
        (h1p + h2p - 360.0) / 2.0
    };
    let t = 1.0 - 0.17 * (h_mean - 30.0).to_radians().cos()
        + 0.24 * (2.0 * h_mean).to_radians().cos()
        + 0.32 * (3.0 * h_mean + 6.0).to_radians().cos()
        - 0.20 * (4.0 * h_mean - 63.0).to_radians().cos();
    let d_theta = 30.0 * (-((h_mean - 275.0) / 25.0).powi(2)).exp();
    let r_c = 2.0 * ratio(c_mean_p).sqrt();
    let s_l = 1.0 + 0.015 * (l_mean - 50.0).powi(2) / (20.0 + (l_mean - 50.0).powi(2)).sqrt();
    let s_c = 1.0 + 0.045 * c_mean_p;
    let s_h = 1.0 + 0.015 * c_mean_p * t;
    let r_t = -(2.0 * d_theta).to_radians().sin() * r_c;
    let term_l = dl / s_l;
    let term_c = dc / s_c;
    let term_h = dh_big / s_h;
    (term_l * term_l + term_c * term_c + term_h * term_h + r_t * term_c * term_h)
        .max(0.0)
        .sqrt() as f32
}

/// WCAG relative luminance (0 = black, 1 = white), alpha
/// ignored.
pub fn relative_luminance(color: u32) -> f32 {
    let [_, r, g, b] = channels(color);
    0.2126 * srgb_to_linear(r as f32 / 255.0)
        + 0.7152 * srgb_to_linear(g as f32 / 255.0)
        + 0.0722 * srgb_to_linear(b as f32 / 255.0)
}

/// WCAG contrast ratio between two colours, 1.0..=21.0,
/// order-independent.
pub fn contrast_ratio(a: u32, b: u32) -> f32 {
    let (la, lb) = (relative_luminance(a), relative_luminance(b));
    let (hi, lo) = (la.max(lb), la.min(lb));
    (hi + 0.05) / (lo + 0.05)
}

/// Palette-level analysis: how spread out / redundant a
/// set of colours is, in perceptual (ΔE2000) terms.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PaletteReport {
    pub colors: usize,
    /// Smallest pairwise ΔE2000 (the closest pair).
    pub min_delta_e: f32,
    pub mean_delta_e: f32,
    pub max_delta_e: f32,
    /// Pairs closer than ΔE 2.3 (a common "same colour"
    /// threshold): near-duplicates worth merging.
    pub near_duplicate_pairs: usize,
    pub mean_lightness: f32,
    pub lightness_range: (f32, f32),
    /// Circular mean hue (degrees) over colours saturated
    /// enough for hue to mean anything; `None` if none are.
    pub mean_hue: Option<f32>,
    /// Hue spread: 1 - mean resultant length, 0 = all hues
    /// aligned, approaching 1 = hues all around the wheel.
    pub hue_spread: f32,
    pub mean_saturation: f32,
}

/// Analyse a palette. `None` for fewer than 2 colours or
/// more than [`MAX_PALETTE_ANALYSIS`] (pairwise cost).
pub fn analyze_palette(colors: &[u32]) -> Option<PaletteReport> {
    if colors.len() < 2 || colors.len() > MAX_PALETTE_ANALYSIS {
        return None;
    }
    // Alpha-0 stored RGB is not a colour (proof round
    // 12): canonicalise to black, as access/palette do,
    // instead of analysing hidden RGB as a real entry.
    let colors: Vec<u32> = colors.iter().map(|&c| canonical(c) | 0xff00_0000).collect();
    let colors = &colors[..];
    let labs: Vec<Lab> = colors.iter().map(|&c| argb_to_lab(c)).collect();
    let (mut min_de, mut max_de, mut sum_de, mut pairs, mut near_dup) =
        (f32::INFINITY, 0f32, 0f64, 0u64, 0usize);
    for i in 0..labs.len() {
        for j in (i + 1)..labs.len() {
            let de = delta_e_2000(labs[i], labs[j]);
            min_de = min_de.min(de);
            max_de = max_de.max(de);
            sum_de += de as f64;
            pairs += 1;
            if de < 2.3 {
                near_dup += 1;
            }
        }
    }
    let (mut l_sum, mut l_lo, mut l_hi) = (0f64, f32::INFINITY, f32::NEG_INFINITY);
    for lab in &labs {
        l_sum += lab.l as f64;
        l_lo = l_lo.min(lab.l);
        l_hi = l_hi.max(lab.l);
    }
    let (mut hue_x, mut hue_y, mut hue_n, mut sat_sum) = (0f64, 0f64, 0usize, 0f64);
    for &c in colors {
        let [_, r, g, b] = channels(c);
        let (h, s, _l) = rgb_to_hsl(r, g, b);
        sat_sum += s as f64;
        if s > 0.05 {
            hue_x += (h as f64).to_radians().cos();
            hue_y += (h as f64).to_radians().sin();
            hue_n += 1;
        }
    }
    let (mean_hue, hue_spread) = if hue_n == 0 {
        (None, 0.0)
    } else {
        let r = ((hue_x * hue_x + hue_y * hue_y).sqrt() / hue_n as f64).min(1.0);
        (
            Some(hue_y.atan2(hue_x).to_degrees().rem_euclid(360.0) as f32),
            (1.0 - r) as f32,
        )
    };
    Some(PaletteReport {
        colors: colors.len(),
        min_delta_e: min_de,
        mean_delta_e: (sum_de / pairs as f64) as f32,
        max_delta_e: max_de,
        near_duplicate_pairs: near_dup,
        mean_lightness: (l_sum / labs.len() as f64) as f32,
        lightness_range: (l_lo, l_hi),
        mean_hue,
        hue_spread,
        mean_saturation: (sat_sum / colors.len() as f64) as f32,
    })
}

/// Nearest palette colour to `color` by ΔE2000, with the
/// distance. Bounded like [`analyze_palette`]; `None` for
/// an empty or oversized palette.
pub fn nearest_palette_color(color: u32, palette: &[u32]) -> Option<(u32, f32)> {
    if palette.is_empty() || palette.len() > MAX_PALETTE_ANALYSIS {
        return None;
    }
    let target = argb_to_lab(canonical(color));
    palette
        .iter()
        .map(|&c| {
            let c = canonical(c) | 0xff00_0000;
            (c, delta_e_2000(target, argb_to_lab(c)))
        })
        .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
}

// ---------------------------------------------------------------------
// Brush depth: pressure curves + jittered stamp sampling
// ---------------------------------------------------------------------

/// Stylus pressure response curve: maps raw pressure
/// 0..=1 to the effective pressure a brush should use.
/// Every curve fixes 0 and 1 and is monotonic
/// non-decreasing, so a firmer press never paints lighter.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PressureCurve {
    Linear,
    /// Gamma < 1: light touches already paint strongly.
    Soft,
    /// Gamma > 1: needs a firm press to reach full strength.
    Firm,
    /// Smoothstep: gentle at both ends, steep in the middle.
    SCurve,
    /// Explicit gamma, 0.1..=10.
    Gamma(f32),
    /// Cubic-Bézier easing with control points (x1, y1),
    /// (x2, y2), endpoints fixed at (0,0)/(1,1). Controls
    /// must lie in the unit square, which keeps the curve
    /// a monotonic function.
    Bezier {
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
    },
}

impl PressureCurve {
    pub fn label(self) -> &'static str {
        match self {
            PressureCurve::Linear => "Linear",
            PressureCurve::Soft => "Soft",
            PressureCurve::Firm => "Firm",
            PressureCurve::SCurve => "S-curve",
            PressureCurve::Gamma(_) => "Gamma",
            PressureCurve::Bezier { .. } => "Custom Bézier",
        }
    }

    /// True when the curve parameters are inside their
    /// documented ranges.
    pub(crate) fn is_valid(self) -> bool {
        match self {
            PressureCurve::Gamma(g) => (0.1..=10.0).contains(&g),
            PressureCurve::Bezier { x1, y1, x2, y2 } => {
                [x1, y1, x2, y2].iter().all(|v| (0.0..=1.0).contains(v))
            }
            _ => true,
        }
    }

    /// Effective pressure for raw `pressure` (0..=1). An
    /// invalid curve or pressure refuses as NaN instead of
    /// clamping/defaulting into a different curve (proof24).
    pub fn apply(self, pressure: f32) -> f32 {
        if !self.is_valid() || !(0.0..=1.0).contains(&pressure) {
            return f32::NAN;
        }
        let p = pressure;
        if p <= 0.0 {
            return 0.0;
        }
        if p >= 1.0 {
            return 1.0;
        }
        let out = match self {
            PressureCurve::Linear => p,
            PressureCurve::Soft => p.powf(0.5),
            PressureCurve::Firm => p.powf(2.0),
            PressureCurve::SCurve => p * p * (3.0 - 2.0 * p),
            PressureCurve::Gamma(g) => p.powf(g),
            PressureCurve::Bezier { x1, y1, x2, y2 } => {
                // Solve x(t) = p by bisection: x is monotonic
                // for controls in the unit square.
                let bez = |t: f32, c1: f32, c2: f32| {
                    let u = 1.0 - t;
                    3.0 * u * u * t * c1 + 3.0 * u * t * t * c2 + t * t * t
                };
                let (mut lo, mut hi) = (0f32, 1f32);
                for _ in 0..24 {
                    let mid = (lo + hi) / 2.0;
                    if bez(mid, x1, x2) < p {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                bez((lo + hi) / 2.0, y1, y2)
            }
        };
        clamp_or(out, 0.0, 1.0, 0.0)
    }
}

/// One stamp placement sampled from a stroke polyline.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StampSample {
    pub x: f32,
    pub y: f32,
    /// Effective (curve-mapped) pressure, 0..=1.
    pub pressure: f32,
    /// Arc length from the stroke start, in pixels.
    pub arc: f32,
}

/// Deterministic xorshift64* — jitter must be reproducible
/// for a given seed (tests, replay, undo), never OS-random.
fn next_rand(state: &mut u64) -> f32 {
    let mut x = if *state == 0 {
        0x9e37_79b9_7f4a_7c15
    } else {
        *state
    };
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    let v = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
    // Top 24 bits to [0, 1).
    ((v >> 40) as f32) / (1u64 << 24) as f32
}

/// Sample stamp placements along a stroke polyline at exact
/// `spacing_px` arc-length intervals (the final point is
/// always included, even if it falls inside a spacing
/// step), interpolating pressure and mapping it through
/// `curve`. `jitter_px` offsets interior stamps by a
/// deterministic pseudo-random amount in
/// `[-jitter, +jitter]` per axis (endpoints stay exact, so
/// a jittered stroke still starts/ends where the pen did);
/// the same `seed` reproduces the same stroke.
///
/// A non-finite or forged-pressure point, spacing outside
/// 0.5..=1024, jitter outside 0..=256, an invalid curve, or
/// input/output past the caps
/// ([`MAX_STROKE_INPUT_POINTS`]/[`MAX_STAMP_SAMPLES`])
/// refuses empty whole instead of dropping/clamping/
/// truncating into a different stroke (proof24).
pub fn sample_stroke(
    points: &[StrokePoint],
    spacing_px: f32,
    jitter_px: f32,
    seed: u64,
    curve: PressureCurve,
) -> Vec<StampSample> {
    if !(0.5..=1024.0).contains(&spacing_px)
        || !(0.0..=256.0).contains(&jitter_px)
        || !curve.is_valid()
        || points.len() > MAX_STROKE_INPUT_POINTS
        || points
            .iter()
            .any(|p| !p.x.is_finite() || !p.y.is_finite() || !(0.0..=1.0).contains(&p.pressure))
    {
        return Vec::new();
    }
    let spacing = spacing_px as f64;
    let jitter = jitter_px;
    let pts: Vec<StrokePoint> = points.to_vec();
    if pts.is_empty() {
        return Vec::new();
    }
    // Charge the output count before sampling: a truncated
    // stamp list reported a partial stroke as complete.
    let total_arc: f64 = pts
        .windows(2)
        .map(|w| {
            ((w[1].x as f64 - w[0].x as f64).powi(2) + (w[1].y as f64 - w[0].y as f64).powi(2))
                .sqrt()
        })
        .sum();
    if total_arc / spacing + 2.0 > MAX_STAMP_SAMPLES as f64 {
        return Vec::new();
    }
    let mut out: Vec<StampSample> = Vec::new();
    let mut rng = seed;
    let mut push =
        |out: &mut Vec<StampSample>, x: f64, y: f64, pressure: f32, arc: f64, interior: bool| {
            if out.len() >= MAX_STAMP_SAMPLES {
                return;
            }
            let (mut x, mut y) = (x as f32, y as f32);
            if interior && jitter > 0.0 {
                x += (next_rand(&mut rng) * 2.0 - 1.0) * jitter;
                y += (next_rand(&mut rng) * 2.0 - 1.0) * jitter;
            }
            out.push(StampSample {
                x,
                y,
                pressure: curve.apply(pressure),
                arc: arc as f32,
            });
        };
    push(
        &mut out,
        pts[0].x as f64,
        pts[0].y as f64,
        pts[0].pressure,
        0.0,
        false,
    );
    let mut arc = 0f64;
    let mut next_at = spacing;
    for (seg, w) in pts.windows(2).enumerate() {
        let (a, b) = (w[0], w[1]);
        let len = ((b.x as f64 - a.x as f64).powi(2) + (b.y as f64 - a.y as f64).powi(2)).sqrt();
        if len <= 0.0 || !len.is_finite() {
            continue;
        }
        while next_at <= arc + len && out.len() < MAX_STAMP_SAMPLES {
            let t = (next_at - arc) / len;
            let x = a.x as f64 + (b.x as f64 - a.x as f64) * t;
            let y = a.y as f64 + (b.y as f64 - a.y as f64) * t;
            let pa = a.pressure;
            let pb = b.pressure;
            // The exact stroke end is an endpoint, not
            // interior: it gets its own un-jittered stamp
            // below, so skip jitter only there.
            let is_end = (next_at - (arc + len)).abs() < 1e-9 && seg + 2 == pts.len();
            push(&mut out, x, y, pa + (pb - pa) * t as f32, next_at, !is_end);
            next_at += spacing;
        }
        arc += len;
        if out.len() >= MAX_STAMP_SAMPLES {
            return out;
        }
    }
    // Always land on the exact final point unless the grid
    // already put a stamp there.
    let last = pts[pts.len() - 1];
    let already = out
        .last()
        .map(|s| (s.arc as f64 - arc).abs() < 1e-4 && arc > 0.0)
        .unwrap_or(false);
    if !already && arc > 0.0 {
        push(
            &mut out,
            last.x as f64,
            last.y as f64,
            last.pressure,
            arc,
            false,
        );
    }
    out
}

/// Draw a jittered, pressure-curved stroke: stamps from
/// [`sample_stroke`] laid with `Canvas::stamp`, radius and
/// alpha scaled by effective pressure (radius keeps a 10%
/// floor so light touches leave a hairline). Returns stamps
/// laid. An inconsistent canvas paints nothing.
#[allow(clippy::too_many_arguments)]
pub fn draw_jittered_stroke(
    canvas: &mut Canvas,
    points: &[StrokePoint],
    color: u32,
    radius: f32,
    hardness: f32,
    spacing_px: f32,
    jitter_px: f32,
    seed: u64,
    curve: PressureCurve,
) -> usize {
    if !is_consistent_canvas(canvas)
        || !(0.5..=256.0).contains(&radius)
        || !(0.0..=1.0).contains(&hardness)
    {
        // Invalid radius/hardness refuse unmutated instead
        // of painting the sanitised different brush
        // (proof24). sample_stroke validates the rest.
        return 0;
    }
    let base_a = ((color >> 24) & 0xff) as f32;
    // Plan and charge stamps x clipped stamp area before
    // painting (proof round 8): sample count and radius
    // were capped separately, their product was not.
    // Over-budget strokes refuse whole and unmutated.
    let (cw, ch) = (canvas.width as f64, canvas.height as f64);
    let mut plan: Vec<(f32, f32, f32, u32)> = Vec::new();
    let mut work = 0u64;
    for s in sample_stroke(points, spacing_px, jitter_px, seed, curve) {
        let a = (base_a * s.pressure).round() as u32;
        if a == 0 {
            continue;
        }
        let r = (radius * (0.1 + 0.9 * s.pressure)).max(0.4);
        let x0 = (s.x as f64 - r as f64).floor().max(0.0);
        let x1 = (s.x as f64 + r as f64).ceil().min(cw);
        let y0 = (s.y as f64 - r as f64).floor().max(0.0);
        let y1 = (s.y as f64 + r as f64).ceil().min(ch);
        work = work.saturating_add(((x1 - x0).max(0.0) * (y1 - y0).max(0.0)) as u64);
        if work > crate::paint_ops::MAX_STROKE_WORK {
            return 0;
        }
        plan.push((s.x, s.y, r, (color & 0x00ff_ffff) | (a << 24)));
    }
    let laid = plan.len();
    for (x, y, r, stamp_color) in plan {
        canvas.stamp(x, y, r, stamp_color, hardness);
    }
    laid
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canvas(w: u32, h: u32, px: Vec<u32>) -> Canvas {
        Canvas::from_pixels(w, h, px).unwrap()
    }

    #[test]
    fn kernels_partition_and_identity() {
        for k in ResampleKernel::ALL {
            // Weights integrate to ~1 (sampled finely).
            let mut sum = 0.0;
            let mut x = -k.support();
            while x <= k.support() {
                sum += k.weight(x) * 0.001;
                x += 0.001;
            }
            assert!((sum - 1.0).abs() < 0.01, "{} integral {sum}", k.label());
            assert_eq!(k.weight(f64::NAN), 0.0);
        }
        assert_eq!(
            ResampleKernel::from_name(" Lanczos-3 "),
            Some(ResampleKernel::Lanczos3)
        );
        assert_eq!(ResampleKernel::from_name("spline36"), None);
        assert_eq!(ResampleKernel::from_name(&"x".repeat(100)), None);
        // Interpolating kernels reproduce the image exactly
        // at identity size; Mitchell softens slightly.
        let src = canvas(4, 1, vec![0xff000000, 0xff808080, 0xffffffff, 0xff102030]);
        for k in [
            ResampleKernel::Nearest,
            ResampleKernel::Bilinear,
            ResampleKernel::Bicubic,
            ResampleKernel::Lanczos3,
        ] {
            assert_eq!(
                scaled_with(&src, 4, 1, k).unwrap().pixels,
                src.pixels,
                "{}",
                k.label()
            );
        }
        let m = scaled_with(&src, 4, 1, ResampleKernel::Mitchell).unwrap();
        assert!((m.pixels[1] & 0xff).abs_diff(0x80) <= 16);
    }

    #[test]
    fn resample_constant_alpha_and_downscale_antialias() {
        // Constant colour (incl. at borders) stays constant.
        let src = Canvas::new(7, 5, 0x80402010);
        for k in ResampleKernel::ALL {
            let out = scaled_with(&src, 13, 3, k).unwrap();
            assert!(out.pixels.iter().all(|&p| p == 0x80402010), "{}", k.label());
        }
        // Transparent stored RGB must not bleed: half
        // transparent-red, half opaque blue -> no red fringe.
        let src = canvas(2, 1, vec![0x00ff0000, 0xff0000ff]);
        let out = scaled_with(&src, 8, 1, ResampleKernel::Lanczos3).unwrap();
        for &p in &out.pixels {
            assert_eq!((p >> 16) & 0xff, 0, "red bleed {p:08x}");
        }
        // Downscaling a checkerboard 8x averages to mid-grey
        // for every kernel (kernel widening), not aliased
        // black or white.
        let mut px = Vec::new();
        for y in 0..16 {
            for x in 0..16 {
                px.push(if (x + y) % 2 == 0 {
                    0xff000000
                } else {
                    0xffffffff
                });
            }
        }
        let src = canvas(16, 16, px);
        for k in ResampleKernel::ALL {
            let out = scaled_with(&src, 2, 2, k).unwrap();
            if k == ResampleKernel::Nearest {
                continue; // nearest honestly aliases
            }
            for &p in &out.pixels {
                let v = p & 0xff;
                assert!((100..=155).contains(&v), "{} checker {v}", k.label());
            }
        }
        // Hostile: inconsistent canvas / oversized destination.
        let bad = Canvas {
            width: 0,
            height: 4,
            pixels: vec![],
        };
        assert!(scaled_with(&bad, 4, 4, ResampleKernel::Bilinear).is_none());
        let src = Canvas::new(4, 4, 0xff000000);
        assert!(scaled_with(&src, 8192, 8192, ResampleKernel::Bilinear).is_none());
    }

    #[test]
    fn extra_blend_identities_and_extremes() {
        let dst = 0xff804020;
        // Identity blends: subtract/divide/pin-light neutral
        // colours, linear/vivid mid-grey (within rounding).
        assert_eq!(
            blend_extra_pixel(dst, 0xff000000, 1.0, ExtraBlendMode::Subtract),
            dst
        );
        assert_eq!(
            blend_extra_pixel(dst, 0xffffffff, 1.0, ExtraBlendMode::Divide),
            dst
        );
        for mode in [ExtraBlendMode::LinearLight, ExtraBlendMode::VividLight] {
            let out = blend_extra_pixel(dst, 0xff808080, 1.0, mode);
            for shift in [16, 8, 0] {
                assert!(
                    ((out >> shift) & 0xff).abs_diff((dst >> shift) & 0xff) <= 2,
                    "{mode:?}"
                );
            }
        }
        // Hard mix thresholds per channel; divide by black
        // is white; subtract white is black.
        assert_eq!(
            blend_extra_pixel(0xff808080, 0xff808080, 1.0, ExtraBlendMode::HardMix),
            0xffffffff
        );
        assert_eq!(
            blend_extra_pixel(0xff404040, 0xff404040, 1.0, ExtraBlendMode::HardMix),
            0xff000000
        );
        assert_eq!(
            blend_extra_pixel(dst, 0xff000000, 1.0, ExtraBlendMode::Divide),
            0xffffffff
        );
        assert_eq!(
            blend_extra_pixel(dst, 0xffffffff, 1.0, ExtraBlendMode::Subtract),
            0xff000000
        );
        // Pin light: dark blend caps, light blend floors.
        assert_eq!(
            blend_extra_pixel(0xffc0c0c0, 0xff202020, 1.0, ExtraBlendMode::PinLight),
            0xff404040
        );
        // Opacity 0 / transparent source: backdrop kept.
        // NaN opacity refuses (proof21).
        for mode in ExtraBlendMode::ALL {
            assert_eq!(blend_extra_pixel(dst, 0xff00ff00, 0.0, mode), dst);
            assert_eq!(blend_extra_pixel(dst, 0xff00ff00, f32::NAN, mode), 0);
            assert_eq!(blend_extra_pixel(dst, 0x0000ff00, 1.0, mode), dst);
        }
        // Half opacity lands between backdrop and full blend.
        let full = blend_extra_pixel(dst, 0xffffffff, 1.0, ExtraBlendMode::LinearLight);
        let half = blend_extra_pixel(dst, 0xffffffff, 0.5, ExtraBlendMode::LinearLight);
        assert!((half & 0xff) > (dst & 0xff) && (half & 0xff) < (full & 0xff));
    }

    #[test]
    fn nonseparable_blend_preserves_what_it_should() {
        let dst = [0.2, 0.4, 0.6];
        let src = [0.9, 0.1, 0.3];
        // Luminosity takes src luminance, dst hue/sat.
        let out = extra_blend_rgb(ExtraBlendMode::Luminosity, dst, src);
        assert!((lum(out) - lum(src)).abs() < 0.01);
        // Color/Hue keep dst luminance.
        for mode in [
            ExtraBlendMode::Color,
            ExtraBlendMode::Hue,
            ExtraBlendMode::Saturation,
        ] {
            let out = extra_blend_rgb(mode, dst, src);
            assert!((lum(out) - lum(dst)).abs() < 0.01, "{mode:?} lum");
            assert!(out.iter().all(|c| (0.0..=1.0).contains(c)));
        }
        // Color with grey src desaturates to dst luminance.
        let out = extra_blend_rgb(ExtraBlendMode::Color, dst, [0.5, 0.5, 0.5]);
        assert!((out[0] - out[1]).abs() < 0.01 && (out[1] - out[2]).abs() < 0.01);
        // Out-of-range inputs refuse as NaN (proof21).
        let out = extra_blend_rgb(ExtraBlendMode::Hue, [f32::NAN, 2.0, -1.0], src);
        assert!(out.iter().all(|c| c.is_nan()));
    }

    #[test]
    fn wand_metrics_and_fill_modes() {
        // Two red regions separated by blue; near-red differs
        // mostly in green.
        let (r, near, b) = (0xffff0000, 0xffff2020, 0xff0000ff);
        let mut c = canvas(5, 1, vec![r, near, b, r, r]);
        let rep = wand_report(&c, 0, 0, 0, FillMetric::Chebyshev, true).unwrap();
        assert_eq!(rep.matched, 1);
        let rep = wand_report(&c, 0, 0, 0, FillMetric::Chebyshev, false).unwrap();
        assert_eq!(rep.matched, 3);
        assert_eq!(rep.bounds.unwrap().width, 5);
        assert!(rep.touches_border);
        // Tolerance 32 per-channel admits near-red contiguously.
        let rep = wand_report(&c, 0, 0, 32, FillMetric::Chebyshev, true).unwrap();
        assert_eq!(rep.matched, 2);
        // Euclidean needs sqrt(32^2+32^2) ~= 45 for near-red.
        assert_eq!(
            wand_report(&c, 0, 0, 44, FillMetric::Euclidean, true)
                .unwrap()
                .matched,
            1
        );
        assert_eq!(
            wand_report(&c, 0, 0, 46, FillMetric::Euclidean, true)
                .unwrap()
                .matched,
            2
        );
        // Luma: red vs blue luma differs hugely; a generous
        // luma tolerance crosses the blue barrier globally
        // but contiguous reach still stops at it when the
        // barrier itself does not match... with tol 200 it
        // does match, so contiguous covers all.
        assert_eq!(
            wand_report(&c, 0, 0, 10, FillMetric::Luma, false)
                .unwrap()
                .matched,
            3
        );
        assert_eq!(
            wand_report(&c, 0, 0, 200, FillMetric::Luma, true)
                .unwrap()
                .matched,
            5
        );
        // Fill reports + recolours; same-colour fill is a no-op.
        let rep =
            flood_fill_with(&mut c, 3, 0, 0xff00ff00, 0, FillMetric::Chebyshev, false).unwrap();
        assert_eq!((rep.matched, rep.changed), (3, 3));
        assert_eq!(c.pixels[3], 0xff00ff00);
        let rep =
            flood_fill_with(&mut c, 3, 0, 0xff00ff00, 0, FillMetric::Chebyshev, false).unwrap();
        assert_eq!(rep.changed, 0);
        // Perimeter of a lone pixel is 4; of a 2x2 block, 8.
        let c = canvas(3, 3, vec![b, b, b, b, r, b, b, b, b]);
        assert_eq!(
            wand_report(&c, 1, 1, 0, FillMetric::Chebyshev, true)
                .unwrap()
                .perimeter,
            4
        );
        // Hostile seed / canvas.
        assert!(wand_report(&c, -1, 0, 0, FillMetric::Chebyshev, true).is_none());
        let bad = Canvas {
            width: 3,
            height: 3,
            pixels: vec![0; 2],
        };
        assert!(wand_report(&bad, 0, 0, 0, FillMetric::Chebyshev, true).is_none());
    }

    #[test]
    fn image_stats_known_values() {
        // Half black, half white, plus transparent noise RGB.
        let c = canvas(4, 1, vec![0xff000000, 0xffffffff, 0x00ff0000, 0xffffffff]);
        let s = image_stats(&c, 8).unwrap();
        assert_eq!((s.counted, s.transparent), (3, 1));
        assert!((s.mean[1] - 170.0).abs() < 0.1);
        assert_eq!(s.dominant[0].color, 0xffffffff);
        assert_eq!(s.dominant[0].count, 2);
        assert!((s.dominant[0].fraction - 2.0 / 3.0).abs() < 0.001);
        assert_eq!(s.luma_percentiles[2], 255); // median of [0,255,255]
        assert!(s.entropy_bits[3] > 0.9 && s.entropy_bits[3] < 1.0);
        assert!(!s.dominant_truncated);
        // Flat image: zero entropy/deviation.
        let s = image_stats(&Canvas::new(4, 4, 0xff336699), 4).unwrap();
        assert_eq!(s.entropy_bits, [0.0; 4]);
        assert_eq!(s.stddev, [0.0; 4]);
        assert_eq!(s.distinct_colors, 1);
        // All transparent: counted 0, no NaNs.
        let s = image_stats(&Canvas::new(2, 2, 0x00112233), 4).unwrap();
        assert_eq!(s.counted, 0);
        assert!(s.mean.iter().all(|v| v.is_finite()));
        assert!(s.dominant.is_empty());
        let bad = Canvas {
            width: 2,
            height: 2,
            pixels: vec![],
        };
        assert!(image_stats(&bad, 4).is_none());
    }

    #[test]
    fn lab_delta_e_and_contrast_known_values() {
        let white = argb_to_lab(0xffffffff);
        assert!((white.l - 100.0).abs() < 0.1 && white.a.abs() < 0.1 && white.b.abs() < 0.1);
        let black = argb_to_lab(0xff000000);
        assert!(black.l.abs() < 0.1);
        // sRGB red Lab is approx (53.24, 80.09, 67.20).
        let red = argb_to_lab(0xffff0000);
        assert!((red.l - 53.24).abs() < 0.5 && (red.a - 80.09).abs() < 0.5);
        assert_eq!(delta_e_2000(red, red), 0.0);
        // Sharma CIEDE2000 reference pair #1: 2.0425.
        let de = delta_e_2000(
            Lab {
                l: 50.0,
                a: 2.6772,
                b: -79.7751,
            },
            Lab {
                l: 50.0,
                a: 0.0,
                b: -82.7485,
            },
        );
        assert!((de - 2.0425).abs() < 0.001, "de2000 {de}");
        assert_eq!(
            delta_e_2000(
                Lab {
                    l: f32::NAN,
                    a: 0.0,
                    b: 0.0
                },
                red
            ),
            f32::INFINITY
        );
        assert!((contrast_ratio(0xff000000, 0xffffffff) - 21.0).abs() < 0.1);
        assert_eq!(contrast_ratio(red_color(), red_color()), 1.0);
        fn red_color() -> u32 {
            0xffff0000
        }
    }

    #[test]
    fn palette_analysis_and_nearest() {
        let pal = [0xffff0000, 0xfffe0101, 0xff0000ff, 0xff00ff00];
        let rep = analyze_palette(&pal).unwrap();
        assert_eq!(rep.colors, 4);
        assert_eq!(rep.near_duplicate_pairs, 1); // the two reds
        assert!(rep.min_delta_e < 2.3 && rep.max_delta_e > 50.0);
        assert!(rep.mean_hue.is_some());
        assert!(analyze_palette(&[0xff000000]).is_none());
        assert!(analyze_palette(&vec![0xff000000; MAX_PALETTE_ANALYSIS + 1]).is_none());
        let (near, de) = nearest_palette_color(0xfffd0202, &pal).unwrap();
        assert!(near == 0xffff0000 || near == 0xfffe0101);
        assert!(de < 2.3);
        assert!(nearest_palette_color(0xff000000, &[]).is_none());
        // Greys have no hue.
        let rep = analyze_palette(&[0xff000000, 0xff808080, 0xffffffff]).unwrap();
        assert!(rep.mean_hue.is_none() && rep.hue_spread == 0.0);
    }

    #[test]
    fn pressure_curves_monotonic_and_fixed_endpoints() {
        let curves = [
            PressureCurve::Linear,
            PressureCurve::Soft,
            PressureCurve::Firm,
            PressureCurve::SCurve,
            PressureCurve::Gamma(0.3),
            PressureCurve::Bezier {
                x1: 0.1,
                y1: 0.9,
                x2: 0.9,
                y2: 0.1,
            },
        ];
        for curve in curves {
            assert_eq!(curve.apply(0.0), 0.0, "{}", curve.label());
            assert_eq!(curve.apply(1.0), 1.0, "{}", curve.label());
            let mut prev = 0.0;
            for i in 0..=20 {
                let v = curve.apply(i as f32 / 20.0);
                assert!(v >= prev - 1e-6, "{} not monotonic at {i}", curve.label());
                prev = v;
            }
            assert!(curve.apply(f32::NAN).is_nan());
        }
        // Invalid curves refuse as NaN (proof24).
        assert!(PressureCurve::Gamma(f32::NAN).apply(0.5).is_nan());
        assert!(PressureCurve::Bezier {
            x1: -5.0,
            y1: 99.0,
            x2: f32::NAN,
            y2: -1.0,
        }
        .apply(0.5)
        .is_nan());
        assert!(PressureCurve::Soft.apply(0.25) > 0.25);
        assert!(PressureCurve::Firm.apply(0.25) < 0.25);
        assert!((PressureCurve::SCurve.apply(0.5) - 0.5).abs() < 1e-6);
    }

    #[test]
    fn stamp_sampling_spacing_jitter_determinism() {
        let pts = [
            StrokePoint::with_pressure(0.0, 0.0, 0.0, 0.0),
            StrokePoint::with_pressure(30.0, 40.0, 1.0, 0.0),
        ];
        // 50px stroke at 10px spacing: stamps at 0,10,...,50.
        let s = sample_stroke(&pts, 10.0, 0.0, 42, PressureCurve::Linear);
        assert_eq!(s.len(), 6);
        assert_eq!((s[0].x, s[0].y), (0.0, 0.0));
        assert_eq!((s[5].x, s[5].y), (30.0, 40.0));
        for w in s.windows(2) {
            let d = ((w[1].x - w[0].x).powi(2) + (w[1].y - w[0].y).powi(2)).sqrt();
            assert!((d - 10.0).abs() < 0.01);
        }
        assert!((s[5].pressure - 1.0).abs() < 1e-6);
        // Jitter: deterministic per seed, endpoints exact,
        // interior offsets bounded.
        let a = sample_stroke(&pts, 5.0, 3.0, 7, PressureCurve::Linear);
        let b = sample_stroke(&pts, 5.0, 3.0, 7, PressureCurve::Linear);
        let c = sample_stroke(&pts, 5.0, 3.0, 8, PressureCurve::Linear);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!((a[0].x, a[0].y), (0.0, 0.0));
        let last = a[a.len() - 1];
        assert_eq!((last.x, last.y), (30.0, 40.0));
        // Hostile inputs refuse empty whole (proof24).
        assert!(sample_stroke(&[], 5.0, 0.0, 1, PressureCurve::Linear).is_empty());
        let bad = [StrokePoint::new(f32::NAN, 0.0), StrokePoint::new(10.0, 0.0)];
        assert!(sample_stroke(&bad, 5.0, 0.0, 1, PressureCurve::Linear).is_empty());
        assert!(sample_stroke(&pts, f32::NAN, f32::INFINITY, 1, PressureCurve::Linear).is_empty());
        // Drawing lays stamps and respects an inconsistent canvas.
        let mut cv = Canvas::new(40, 40, 0xffffffff);
        let laid = draw_jittered_stroke(
            &mut cv,
            &pts,
            0xff000000,
            4.0,
            1.0,
            5.0,
            1.0,
            3,
            PressureCurve::Soft,
        );
        assert!(laid > 0);
        let mut bad = Canvas {
            width: 0,
            height: 0,
            pixels: vec![],
        };
        assert_eq!(
            draw_jittered_stroke(
                &mut bad,
                &pts,
                0xff000000,
                4.0,
                1.0,
                5.0,
                0.0,
                3,
                PressureCurve::Linear
            ),
            0
        );
    }
}
