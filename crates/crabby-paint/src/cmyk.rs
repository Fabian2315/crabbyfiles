//! Print colour: CMYK separation & halftone screening
//! (Paint Leap-8).
//!
//! `analyze` plans print geometry (paper/DPI/poster) but
//! the colour side was RGB-only. This module adds:
//!
//! - **RGB ⇄ CMYK** ([`rgb_to_cmyk`], [`cmyk_to_argb`])
//!   with grey-component replacement (GCR) control: how
//!   much of the common grey moves into the black plate.
//! - **Total ink limiting** ([`limit_total_ink`]): scale
//!   CMY (then K if needed) so no pixel exceeds a press
//!   limit like 300%.
//! - **Separations** ([`separate`]): four plate canvases
//!   (grey value = ink amount, 255 = full ink) plus
//!   [`InkCoverage`] statistics — per-plate mean/max,
//!   total-ink mean, fraction of pixels over the limit —
//!   and [`proof`] to recombine plates into an RGB preview.
//! - **Halftone screening** ([`halftone_plate`],
//!   [`halftone_preview`]): AM clustered-dot screening at a
//!   screen angle (the classic rosette when the four plates
//!   use 15°/75°/0°/45°) and FM dispersed-dot (Bayer-ordered)
//!   screening, plus a subtractive composite preview.
//! - **Channel split/merge** ([`split_channels`],
//!   [`merge_channels`]) for R/G/B/A plate work.
//!
//! Honest limits: this is the naive device-CMYK transform
//! (no ICC profiles, no rendering intents, no dot-gain
//! curve — a real press needs its profile); GCR is a
//! single global factor, not a black-generation curve;
//! halftone cells are square-grid approximations, not
//! rational-tangent screens; alpha is ignored by
//! separation (composite first) and preserved by channel
//! split/merge.
//!
//! Hostile-input rules: inconsistent canvases refused,
//! factors clamped/sanitised, allocations bounded by
//! [`MAX_CMYK_PIXELS`], no panics, deterministic.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Largest canvas (pixels) separation will process.
pub const MAX_CMYK_PIXELS: usize = 16_777_216;
/// Largest halftone cell (pixels per dot period).
pub const MAX_HALFTONE_CELL: u32 = 64;

/// One CMYK colour, each component 0..=1 (1 = full ink).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cmyk {
    pub c: f32,
    pub m: f32,
    pub y: f32,
    pub k: f32,
}

impl Cmyk {
    /// Total ink 0..=4 (×100 for the press "%" figure).
    pub fn total(&self) -> f32 {
        self.c + self.m + self.y + self.k
    }
}

fn clamp01(v: f32, fallback: f32) -> f32 {
    // Infinities clamp to the near bound (gcr=-inf is 0,
    // not full GCR); only NaN uses the fallback.
    if v.is_nan() {
        fallback
    } else {
        v.clamp(0.0, 1.0)
    }
}

fn clamp_total(v: f32) -> f32 {
    if v.is_nan() {
        4.0
    } else {
        v.clamp(0.0, 4.0)
    }
}

/// Convert an ARGB colour to CMYK. `gcr` 0..=1: fraction
/// of the common grey component moved to the black plate
/// (1 = full GCR / naive K = min(C,M,Y); 0 = no black
/// plate at all, CMY only). The colour is composited
/// over white paper by alpha first: transparent pixels
/// lay down no ink, whatever RGB they store.
pub fn rgb_to_cmyk(argb: u32, gcr: f32) -> Cmyk {
    let gcr = clamp01(gcr, 1.0);
    let a = (argb >> 24) as f32 / 255.0;
    let mix = |shift: u32| {
        let c = ((argb >> shift) & 0xff) as f32 / 255.0;
        c * a + (1.0 - a)
    };
    let (r, g, b) = (mix(16), mix(8), mix(0));
    let (c0, m0, y0) = (1.0 - r, 1.0 - g, 1.0 - b);
    let grey = c0.min(m0).min(y0);
    let k = grey * gcr;
    if k >= 0.999_999 {
        return Cmyk {
            c: 0.0,
            m: 0.0,
            y: 0.0,
            k: 1.0,
        };
    }
    let denom = 1.0 - k;
    Cmyk {
        c: ((c0 - k) / denom).clamp(0.0, 1.0),
        m: ((m0 - k) / denom).clamp(0.0, 1.0),
        y: ((y0 - k) / denom).clamp(0.0, 1.0),
        k,
    }
}

/// Convert CMYK back to opaque ARGB (the inverse of
/// [`rgb_to_cmyk`] up to quantisation, for any GCR).
pub fn cmyk_to_argb(cmyk: Cmyk) -> u32 {
    let (c, m, y, k) = (
        clamp01(cmyk.c, 0.0),
        clamp01(cmyk.m, 0.0),
        clamp01(cmyk.y, 0.0),
        clamp01(cmyk.k, 0.0),
    );
    let r = ((1.0 - c) * (1.0 - k) * 255.0).round() as u32;
    let g = ((1.0 - m) * (1.0 - k) * 255.0).round() as u32;
    let b = ((1.0 - y) * (1.0 - k) * 255.0).round() as u32;
    0xff00_0000 | (r << 16) | (g << 8) | b
}

/// "Rich black": black supported by CMY for a deeper print
/// black (a common recipe is 60/40/40/100).
pub fn rich_black() -> Cmyk {
    Cmyk {
        c: 0.6,
        m: 0.4,
        y: 0.4,
        k: 1.0,
    }
}

/// Registration black: 100% of every plate (crop marks).
pub fn registration_black() -> Cmyk {
    Cmyk {
        c: 1.0,
        m: 1.0,
        y: 1.0,
        k: 1.0,
    }
}

/// Limit total ink to `max_total` (e.g. 3.0 = 300%): CMY
/// are scaled down proportionally first (preserving hue),
/// K only if K alone exceeds the limit.
pub fn limit_total_ink(cmyk: Cmyk, max_total: f32) -> Cmyk {
    let max_total = clamp_total(max_total);
    let mut out = Cmyk {
        c: clamp01(cmyk.c, 0.0),
        m: clamp01(cmyk.m, 0.0),
        y: clamp01(cmyk.y, 0.0),
        k: clamp01(cmyk.k, 0.0),
    };
    if out.total() <= max_total {
        return out;
    }
    let cmy = out.c + out.m + out.y;
    let budget = (max_total - out.k).max(0.0);
    if cmy > 0.0 {
        let s = budget / cmy;
        out.c *= s;
        out.m *= s;
        out.y *= s;
    }
    if out.k > max_total {
        out.k = max_total;
    }
    out
}

/// Ink statistics for a separation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct InkCoverage {
    /// Mean ink per plate [C, M, Y, K], 0..=1.
    pub mean: [f32; 4],
    /// Max ink per plate.
    pub max: [f32; 4],
    /// Mean total ink 0..=4.
    pub mean_total: f32,
    /// Worst-pixel total ink.
    pub max_total: f32,
    /// Fraction of pixels whose (pre-limit) total exceeded
    /// the limit passed to [`separate`].
    pub over_limit_fraction: f32,
}

/// Four separation plates + coverage. Plate pixels are
/// opaque greys: value = ink × 255.
#[derive(Clone, Debug)]
pub struct Separations {
    pub c: Canvas,
    pub m: Canvas,
    pub y: Canvas,
    pub k: Canvas,
    pub coverage: InkCoverage,
}

fn usable(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_CMYK_PIXELS
}

fn plate(canvas: &Canvas) -> Canvas {
    Canvas::new(canvas.width, canvas.height, 0xff00_0000)
}

fn ink_px(ink: f32) -> u32 {
    let g = (ink.clamp(0.0, 1.0) * 255.0).round() as u32;
    0xff00_0000 | (g << 16) | (g << 8) | g
}

/// Separate a canvas into CMYK plates with GCR and a total
/// ink limit (applied per pixel; coverage reports both the
/// limited plates and how much was over the limit).
pub fn separate(canvas: &Canvas, gcr: f32, max_total_ink: f32) -> Option<Separations> {
    // The Option surface refuses out-of-range parameters
    // whole (proof round 23); the scalar rgb_to_cmyk /
    // limit_total_ink clamps stay as pinned in proof2.
    if !usable(canvas) || !(0.0..=1.0).contains(&gcr) || !(0.0..=4.0).contains(&max_total_ink) {
        return None;
    }
    let (mut pc, mut pm, mut py, mut pk) =
        (plate(canvas), plate(canvas), plate(canvas), plate(canvas));
    let mut sums = [0f64; 4];
    let mut maxs = [0f32; 4];
    let (mut total_sum, mut max_total, mut over) = (0f64, 0f32, 0usize);
    let limit = max_total_ink;
    for (i, &px) in canvas.pixels.iter().enumerate() {
        let raw = rgb_to_cmyk(px, gcr);
        if raw.total() > limit {
            over += 1;
        }
        let cmyk = limit_total_ink(raw, limit);
        let vals = [cmyk.c, cmyk.m, cmyk.y, cmyk.k];
        pc.pixels[i] = ink_px(vals[0]);
        pm.pixels[i] = ink_px(vals[1]);
        py.pixels[i] = ink_px(vals[2]);
        pk.pixels[i] = ink_px(vals[3]);
        for ch in 0..4 {
            sums[ch] += vals[ch] as f64;
            maxs[ch] = maxs[ch].max(vals[ch]);
        }
        total_sum += cmyk.total() as f64;
        max_total = max_total.max(cmyk.total());
    }
    let n = canvas.pixels.len() as f64;
    Some(Separations {
        c: pc,
        m: pm,
        y: py,
        k: pk,
        coverage: InkCoverage {
            mean: [
                (sums[0] / n) as f32,
                (sums[1] / n) as f32,
                (sums[2] / n) as f32,
                (sums[3] / n) as f32,
            ],
            max: maxs,
            mean_total: (total_sum / n) as f32,
            max_total,
            over_limit_fraction: over as f32 / n as f32,
        },
    })
}

/// A plate pixel is an opaque grey (value = ink/channel
/// x 255), as [`separate`]/[`split_channels`] emit. A
/// forged non-grey or non-opaque plate must refuse, not
/// be read by its blue channel alone (proof round 12).
fn plate_ok(canvas: &Canvas) -> bool {
    usable(canvas)
        && canvas.pixels.iter().all(|&px| {
            px >> 24 == 0xff
                && (px >> 16) & 0xff == (px >> 8) & 0xff
                && (px >> 8) & 0xff == px & 0xff
        })
}

/// Recombine plates into an RGB proof (inverse of
/// [`separate`] up to quantisation/ink limiting). All four
/// plates must share dimensions and be opaque greys.
pub fn proof(sep: &Separations) -> Option<Canvas> {
    let (w, h) = (sep.c.width, sep.c.height);
    if !plate_ok(&sep.c)
        || [(&sep.m), (&sep.y), (&sep.k)]
            .iter()
            .any(|p| p.width != w || p.height != h || !plate_ok(p))
    {
        return None;
    }
    // Coverage metadata must agree with the plates
    // (proof25), within quantisation tolerance (coverage
    // is computed pre-quantisation). over_limit_fraction
    // depends on the separate() limit, so it is only
    // range-checked.
    {
        let plates = [&sep.c, &sep.m, &sep.y, &sep.k];
        let n = sep.c.pixels.len() as f64;
        let mut mean = [0.0f64; 4];
        let mut max = [0.0f32; 4];
        let mut max_total = 0.0f32;
        for i in 0..sep.c.pixels.len() {
            let mut total = 0.0f32;
            for (j, plate) in plates.iter().enumerate() {
                let ink = (plate.pixels[i] & 0xff) as f32 / 255.0;
                mean[j] += ink as f64;
                max[j] = max[j].max(ink);
                total += ink;
            }
            max_total = max_total.max(total);
        }
        let cov = &sep.coverage;
        let honest = (0..4).all(|j| {
            (cov.mean[j] as f64 - mean[j] / n).abs() <= 0.01 && (cov.max[j] - max[j]).abs() <= 0.01
        }) && (cov.mean_total as f64 - mean.iter().sum::<f64>() / n).abs() <= 0.02
            && (cov.max_total - max_total).abs() <= 0.02
            && (0.0..=1.0).contains(&cov.over_limit_fraction);
        if !honest {
            return None;
        }
    }
    let mut out = plate(&sep.c);
    for i in 0..out.pixels.len() {
        let ink = |c: &Canvas| (c.pixels[i] & 0xff) as f32 / 255.0;
        out.pixels[i] = cmyk_to_argb(Cmyk {
            c: ink(&sep.c),
            m: ink(&sep.m),
            y: ink(&sep.y),
            k: ink(&sep.k),
        });
    }
    Some(out)
}

/// Which channel [`split_channels`] extracts / merge reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Red,
    Green,
    Blue,
    Alpha,
}

impl Channel {
    fn shift(self) -> u32 {
        match self {
            Self::Alpha => 24,
            Self::Red => 16,
            Self::Green => 8,
            Self::Blue => 0,
        }
    }
}

/// Split into [R, G, B, A] grey plates (value = channel).
pub fn split_channels(canvas: &Canvas) -> Option<[Canvas; 4]> {
    if !usable(canvas) {
        return None;
    }
    let mut plates = [plate(canvas), plate(canvas), plate(canvas), plate(canvas)];
    for (i, &px) in canvas.pixels.iter().enumerate() {
        for (pi, ch) in [Channel::Red, Channel::Green, Channel::Blue, Channel::Alpha]
            .iter()
            .enumerate()
        {
            plates[pi].pixels[i] = ink_px(((px >> ch.shift()) & 0xff) as f32 / 255.0);
        }
    }
    Some(plates)
}

/// Merge [R, G, B, A] grey plates back into ARGB.
pub fn merge_channels(plates: &[Canvas; 4]) -> Option<Canvas> {
    let (w, h) = (plates[0].width, plates[0].height);
    if plates
        .iter()
        .any(|p| p.width != w || p.height != h || !plate_ok(p))
    {
        return None;
    }
    let mut out = plate(&plates[0]);
    for i in 0..out.pixels.len() {
        let mut px = 0u32;
        for (pi, ch) in [Channel::Red, Channel::Green, Channel::Blue, Channel::Alpha]
            .iter()
            .enumerate()
        {
            px |= (plates[pi].pixels[i] & 0xff) << ch.shift();
        }
        out.pixels[i] = if px >> 24 == 0 { 0 } else { px };
    }
    Some(out)
}

/// Halftone screening method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HalftoneMethod {
    /// AM clustered dot: dots grow from cell centres on a
    /// rotated grid (`angle_deg`).
    ClusteredDot,
    /// FM dispersed dot: Bayer 8×8 ordered thresholds
    /// (angle ignored).
    DispersedDot,
}

/// Classic screen angles [C, M, Y, K] in degrees.
pub const SCREEN_ANGLES: [f32; 4] = [15.0, 75.0, 0.0, 45.0];

const BAYER8: [[u8; 8]; 8] = [
    [0, 32, 8, 40, 2, 34, 10, 42],
    [48, 16, 56, 24, 50, 18, 58, 26],
    [12, 44, 4, 36, 14, 46, 6, 38],
    [60, 28, 52, 20, 62, 30, 54, 22],
    [3, 35, 11, 43, 1, 33, 9, 41],
    [51, 19, 59, 27, 49, 17, 57, 25],
    [15, 47, 7, 39, 13, 45, 5, 37],
    [63, 31, 55, 23, 61, 29, 53, 21],
];

/// Screen one ink plate (grey = ink amount) to pure
/// black/white dots: white = paper (no ink), black = ink.
/// `cell` is the dot period in pixels (2..=
/// [`MAX_HALFTONE_CELL`]).
pub fn halftone_plate(
    plate_canvas: &Canvas,
    cell: u32,
    angle_deg: f32,
    method: HalftoneMethod,
) -> Option<Canvas> {
    if !usable(plate_canvas) || cell < 2 || cell > MAX_HALFTONE_CELL || !angle_deg.is_finite() {
        return None;
    }
    // An ink plate is grey (proof25): reading a colour
    // canvas's luma invented an ink amount. Semi-
    // transparent grey stays allowed (alpha weights ink);
    // alpha-0 stored RGB lays down nothing either way.
    if plate_canvas.pixels.iter().any(|&px| {
        px >> 24 != 0 && !((px >> 16) & 0xff == (px >> 8) & 0xff && (px >> 8) & 0xff == px & 0xff)
    }) {
        return None;
    }
    let cell = cell as f32;
    let angle = angle_deg.rem_euclid(360.0);
    let (sin, cos) = angle.to_radians().sin_cos();
    let (w, h) = (plate_canvas.width as usize, plate_canvas.height as usize);
    let mut out = plate(plate_canvas);
    for y in 0..h {
        for x in 0..w {
            // Ink is plate luma weighted by alpha: a
            // transparent plate pixel lays down nothing.
            let px = plate_canvas.pixels[y * w + x];
            let luma = (0.299 * ((px >> 16) & 0xff) as f32
                + 0.587 * ((px >> 8) & 0xff) as f32
                + 0.114 * (px & 0xff) as f32)
                / 255.0;
            let ink = luma * (px >> 24) as f32 / 255.0;
            let on = match method {
                HalftoneMethod::DispersedDot => {
                    let t = (BAYER8[y % 8][x % 8] as f32 + 0.5) / 64.0;
                    ink > t
                }
                HalftoneMethod::ClusteredDot => {
                    // Rotate into screen space, fold into one
                    // cell, threshold by distance from centre:
                    // dot area grows ~ ink (circular dot,
                    // checkerboard past 50% via the corners).
                    let u = (x as f32 * cos + y as f32 * sin) / cell;
                    let v = (-(x as f32) * sin + y as f32 * cos) / cell;
                    let (fu, fv) = (u - u.floor() - 0.5, v - v.floor() - 0.5);
                    // Cosine spot function: threshold 0 at the
                    // cell centre, 1 at the corners, ~0.5 dot
                    // area at 50% ink.
                    let spot = ((2.0 * std::f32::consts::PI * fu).cos()
                        + (2.0 * std::f32::consts::PI * fv).cos())
                        / 2.0;
                    ink > (1.0 - spot) / 2.0
                }
            };
            out.pixels[y * w + x] = if on { 0xff00_0000 } else { 0xffff_ffff };
        }
    }
    Some(out)
}

/// Halftone all four plates at the classic screen angles
/// and composite subtractively over white — a print-preview
/// rosette. `gcr`/`max_total_ink` as in [`separate`].
pub fn halftone_preview(
    canvas: &Canvas,
    cell: u32,
    method: HalftoneMethod,
    gcr: f32,
    max_total_ink: f32,
) -> Option<Canvas> {
    let sep = separate(canvas, gcr, max_total_ink)?;
    let plates = [&sep.c, &sep.m, &sep.y, &sep.k];
    let mut screened = Vec::new();
    for (i, p) in plates.iter().enumerate() {
        screened.push(halftone_plate(p, cell, SCREEN_ANGLES[i], method)?);
    }
    let mut out = plate(canvas);
    for i in 0..out.pixels.len() {
        let ink = |p: &Canvas| {
            if p.pixels[i] == 0xff00_0000 {
                1.0f32
            } else {
                0.0
            }
        };
        out.pixels[i] = cmyk_to_argb(Cmyk {
            c: ink(&screened[0]),
            m: ink(&screened[1]),
            y: ink(&screened[2]),
            k: ink(&screened[3]),
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f32, b: f32) -> bool {
        (a - b).abs() < 0.01
    }

    #[test]
    fn primary_conversions() {
        let red = rgb_to_cmyk(0xffff_0000, 1.0);
        assert!(close(red.c, 0.0) && close(red.m, 1.0) && close(red.y, 1.0) && close(red.k, 0.0));
        let white = rgb_to_cmyk(0xffff_ffff, 1.0);
        assert!(close(white.total(), 0.0));
        let black = rgb_to_cmyk(0xff00_0000, 1.0);
        assert!(close(black.k, 1.0) && close(black.total(), 1.0));
        // No GCR: black is 100/100/100/0.
        let black0 = rgb_to_cmyk(0xff00_0000, 0.0);
        assert!(close(black0.c, 1.0) && close(black0.k, 0.0) && close(black0.total(), 3.0));
    }

    #[test]
    fn roundtrip_any_gcr() {
        for colour in [0xff12_3456, 0xffab_cd_ef, 0xff77_8899, 0xffff_8000] {
            for gcr in [0.0, 0.5, 1.0] {
                let back = cmyk_to_argb(rgb_to_cmyk(colour, gcr));
                for shift in [16, 8, 0] {
                    let d = ((colour >> shift) & 0xff) as i32 - ((back >> shift) & 0xff) as i32;
                    assert!(d.abs() <= 1, "{colour:#x} gcr {gcr} -> {back:#x}");
                }
            }
        }
    }

    #[test]
    fn ink_limit_scales_cmy_first() {
        let limited = limit_total_ink(registration_black(), 3.0);
        assert!(close(limited.total(), 3.0));
        assert!(close(limited.k, 1.0), "K preserved");
        assert!(close(limited.c, 2.0 / 3.0));
        assert!(close(rich_black().total(), 2.4));
        // NaN limit = no limit.
        assert!(close(
            limit_total_ink(registration_black(), f32::NAN).total(),
            4.0
        ));
    }

    #[test]
    fn separate_and_proof() {
        let mut c = Canvas::new(4, 2, 0xffff_0000);
        c.pixels[0] = 0xffff_ffff;
        let sep = separate(&c, 1.0, 4.0).unwrap();
        assert_eq!(sep.c.get(0, 0), Some(0xff00_0000), "white: no cyan ink");
        assert_eq!(sep.m.get(1, 0), Some(0xffff_ffff), "red: full magenta");
        assert!(sep.coverage.mean[1] > 0.8);
        assert_eq!(sep.coverage.over_limit_fraction, 0.0);
        let back = proof(&sep).unwrap();
        assert_eq!(back.get(1, 0), Some(0xffff_0000));
        assert_eq!(back.get(0, 0), Some(0xffff_ffff));
    }

    #[test]
    fn over_limit_fraction_reported() {
        // Dark colour, no GCR -> total near 3; limit 2.0.
        let c = Canvas::new(2, 2, 0xff10_1010);
        let sep = separate(&c, 0.0, 2.0).unwrap();
        assert_eq!(sep.coverage.over_limit_fraction, 1.0);
        assert!(sep.coverage.max_total <= 2.0 + 0.01);
    }

    #[test]
    fn channel_split_merge_roundtrip() {
        let mut c = Canvas::new(3, 3, 0x8012_3456);
        c.pixels[4] = 0xffab_cd_ef;
        let plates = split_channels(&c).unwrap();
        assert_eq!(plates[0].get(1, 1), Some(0xffab_abab));
        assert_eq!(plates[3].get(0, 0), Some(0xff80_8080));
        let back = merge_channels(&plates).unwrap();
        assert_eq!(back.pixels, c.pixels);
    }

    #[test]
    fn halftone_dot_density_tracks_ink() {
        for (ink, lo, hi) in [(0u32, 0.0, 0.02), (128, 0.35, 0.65), (255, 0.98, 1.0)] {
            let plate_c = Canvas::new(64, 64, 0xff00_0000 | (ink << 16) | (ink << 8) | ink);
            for method in [HalftoneMethod::ClusteredDot, HalftoneMethod::DispersedDot] {
                let out = halftone_plate(&plate_c, 8, 45.0, method).unwrap();
                let frac = out.pixels.iter().filter(|&&p| p == 0xff00_0000).count() as f32
                    / out.pixels.len() as f32;
                assert!(
                    (lo..=hi).contains(&frac),
                    "ink {ink} {method:?} frac {frac}"
                );
            }
        }
    }

    #[test]
    fn halftone_preview_white_and_black() {
        let white = Canvas::new(16, 16, 0xffff_ffff);
        let out = halftone_preview(&white, 6, HalftoneMethod::ClusteredDot, 1.0, 4.0).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0xffff_ffff));
        let black = Canvas::new(16, 16, 0xff00_0000);
        let out = halftone_preview(&black, 6, HalftoneMethod::DispersedDot, 1.0, 4.0).unwrap();
        assert!(out.pixels.iter().all(|&p| p == 0xff00_0000));
    }

    #[test]
    fn hostile_inputs() {
        let bad = Canvas {
            width: 3,
            height: 3,
            pixels: vec![0; 1],
        };
        assert!(separate(&bad, 1.0, 4.0).is_none());
        assert!(halftone_plate(&bad, 8, f32::NAN, HalftoneMethod::ClusteredDot).is_none());
        let c = Canvas::new(4, 4, 0xff80_8080);
        // Out-of-range cell / non-finite angle refuse
        // (proof round 23), never clamp/default.
        assert!(
            halftone_plate(&c, u32::MAX, f32::INFINITY, HalftoneMethod::ClusteredDot).is_none()
        );
        // NaN gcr falls back to full GCR, still round-trips.
        assert_eq!(
            cmyk_to_argb(rgb_to_cmyk(0xff80_8080, f32::NAN)),
            0xff80_8080
        );
    }
}
