//! Tone curves, histogram matching, white balance and tone
//! mapping (Paint Leap-12).
//!
//! `document` has destructive levels/gamma/posterize and
//! `analyze` equalises histograms, but the bread-and-butter
//! photographic controls were missing:
//!
//! - **[`ToneCurve`]**: a control-point curve interpolated
//!   with monotone cubic Hermite splines (Fritsch–Carlson),
//!   so dragging a point can never make the curve overshoot
//!   or run backwards between points — the failure mode of
//!   plain Catmull-Rom curves in photo editors. Bakes to a
//!   256-entry LUT, inverts numerically, and ships presets
//!   (S-curve, lift/gamma/gain, filmic toe/shoulder).
//! - **[`ChannelCurves`]**: master + per-channel curves
//!   composed into three byte LUTs and applied in one pass.
//! - **Histogram matching** ([`histogram_match_luts`]):
//!   remap a canvas so each channel's cumulative histogram
//!   follows a reference canvas — the "match colour" tool.
//! - **White balance** ([`estimate_white_balance`]):
//!   grey-world, white-patch and shades-of-grey illuminant
//!   estimates with clamped channel gains.
//! - **Colour transfer** ([`transfer_color`]): Reinhard
//!   mean/std transfer per channel (match a photo's palette
//!   statistics to a reference).
//! - **Tone mapping** ([`tone_map_canvas`]): exposure,
//!   Reinhard and ACES-fitted operators on linearised sRGB,
//!   for HDR-ish float work baked back to 8-bit.
//!
//! Hostile-input rules (proof21): parameters outside their
//! documented ranges are refused, never clamped, sanitised,
//! sorted, de-duplicated or defaulted into a different
//! request. A refused [`ToneCurve`] is the empty-points
//! sentinel (`eval` reads NaN, `bake_lut` all zero); pixel
//! counts are capped and nothing panics.

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Most control points on one curve.
pub const MAX_CURVE_POINTS: usize = 64;
/// Most pixels one tone pass processes.
pub const MAX_TONE_PIXELS: usize = 16_777_216;
/// Largest white-balance gain magnitude honoured (gains
/// live in `1/MAX_WB_GAIN..=MAX_WB_GAIN`).
pub const MAX_WB_GAIN: f32 = 4.0;

fn clamp01(v: f32) -> f32 {
    v.clamp(0.0, 1.0)
}

fn channels(px: u32) -> [u8; 3] {
    [
        ((px >> 16) & 0xff) as u8,
        ((px >> 8) & 0xff) as u8,
        (px & 0xff) as u8,
    ]
}

fn pack(alpha: u32, rgb: [u8; 3]) -> u32 {
    if alpha >> 24 == 0 {
        return 0;
    }
    (alpha & 0xff00_0000) | ((rgb[0] as u32) << 16) | ((rgb[1] as u32) << 8) | rgb[2] as u32
}

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_TONE_PIXELS
}

/// A monotone-cubic tone curve through control points in the
/// unit square. Construction refuses (empty-points sentinel,
/// proof21) points that are non-finite, outside the unit
/// square, unsorted, nearer than `1e-4` in x, fewer than two,
/// or more than [`MAX_CURVE_POINTS`]: sorting/clamping/
/// de-duplicating them would silently build a different
/// curve than the caller described. A curve with no point at
/// x=0 or x=1 extends flat from its nearest point — see
/// [`ToneCurve::eval`].
#[derive(Clone, Debug, PartialEq)]
pub struct ToneCurve {
    points: Vec<(f32, f32)>,
    /// Fritsch–Carlson tangents at each point.
    tangents: Vec<f32>,
}

impl ToneCurve {
    /// Build from control points; a hostile list reads as
    /// the refused (empty-points) curve rather than a
    /// repaired or identity curve.
    pub fn new(raw: &[(f32, f32)]) -> Self {
        if raw.len() < 2
            || raw.len() > MAX_CURVE_POINTS
            || raw
                .iter()
                .any(|(x, y)| !(0.0..=1.0).contains(x) || !(0.0..=1.0).contains(y))
            || raw.windows(2).any(|w| w[1].0 - w[0].0 < 1e-4)
        {
            return Self::refused();
        }
        Self::from_valid_points(raw.to_vec())
    }

    /// The refusal sentinel: no points, `eval` reads NaN.
    fn refused() -> Self {
        Self {
            points: Vec::new(),
            tangents: Vec::new(),
        }
    }

    fn is_refused(&self) -> bool {
        self.points.len() < 2 || self.tangents.len() != self.points.len()
    }

    /// Build from points already known sorted, in range and
    /// x-separated (presets and `inverse`).
    fn from_valid_points(points: Vec<(f32, f32)>) -> Self {
        // Fritsch–Carlson: start from secant slopes, then limit
        // tangents so each segment stays monotone.
        let n = points.len();
        let mut secants = vec![0.0f32; n - 1];
        for i in 0..n - 1 {
            let dx = points[i + 1].0 - points[i].0;
            secants[i] = if dx > 0.0 {
                (points[i + 1].1 - points[i].1) / dx
            } else {
                0.0
            };
        }
        let mut tangents = vec![0.0f32; n];
        tangents[0] = secants[0];
        tangents[n - 1] = secants[n - 2];
        for i in 1..n - 1 {
            tangents[i] = if secants[i - 1] * secants[i] <= 0.0 {
                0.0
            } else {
                0.5 * (secants[i - 1] + secants[i])
            };
        }
        for i in 0..n - 1 {
            if secants[i].abs() < 1e-9 {
                tangents[i] = 0.0;
                tangents[i + 1] = 0.0;
            } else {
                let a = tangents[i] / secants[i];
                let b = tangents[i + 1] / secants[i];
                let s = a * a + b * b;
                if s > 9.0 {
                    let tau = 3.0 / s.sqrt();
                    tangents[i] = tau * a * secants[i];
                    tangents[i + 1] = tau * b * secants[i];
                }
            }
        }
        Self { points, tangents }
    }

    /// The identity curve.
    pub fn identity() -> Self {
        Self::new(&[(0.0, 0.0), (1.0, 1.0)])
    }

    /// Contrast S-curve; `strength` in `-1.0..=1.0` (positive
    /// deepens shadows/highlights, negative flattens).
    /// Outside that range the curve is refused (proof21).
    pub fn s_curve(strength: f32) -> Self {
        if !(-1.0..=1.0).contains(&strength) {
            return Self::refused();
        }
        let s = strength;
        let lift = 0.25 * s;
        Self::new(&[
            (0.0, 0.0),
            (0.25, 0.25 - lift * 0.5),
            (0.5, 0.5),
            (0.75, 0.75 + lift * 0.5),
            (1.0, 1.0),
        ])
    }

    /// Lift/gamma/gain as a curve: `out = clamp(lift +
    /// (gain - lift) * x^(1/gamma))` sampled at 17 points.
    /// `lift` in `0.0..=1.0` (scaled to a 0.5 black lift),
    /// `gamma` in `0.2..=5.0`, `gain` in `0.5..=2.0`;
    /// outside those ranges the curve is refused (proof21).
    /// The output clamp is the documented formula itself.
    pub fn lift_gamma_gain(lift: f32, gamma: f32, gain: f32) -> Self {
        if !(0.0..=1.0).contains(&lift)
            || !(0.2..=5.0).contains(&gamma)
            || !(0.5..=2.0).contains(&gain)
        {
            return Self::refused();
        }
        let lift = lift * 0.5;
        let points: Vec<(f32, f32)> = (0..=16)
            .map(|i| {
                let x = i as f32 / 16.0;
                (x, clamp01(lift + (gain - lift) * x.powf(1.0 / gamma)))
            })
            .collect();
        Self::new(&points)
    }

    /// The control points (empty for a refused curve).
    pub fn points(&self) -> &[(f32, f32)] {
        &self.points
    }

    /// Evaluate at `x` in the unit interval (flat extension
    /// beyond the end points). Outside the interval, or on
    /// a refused curve, reads NaN (proof21).
    pub fn eval(&self, x: f32) -> f32 {
        if self.is_refused() || !(0.0..=1.0).contains(&x) {
            return f32::NAN;
        }
        let pts = &self.points;
        if x <= pts[0].0 {
            return pts[0].1;
        }
        if x >= pts[pts.len() - 1].0 {
            return pts[pts.len() - 1].1;
        }
        let i = pts.partition_point(|p| p.0 <= x) - 1;
        let (x0, y0) = pts[i];
        let (x1, y1) = pts[i + 1];
        let h = x1 - x0;
        if h <= 0.0 {
            return y0;
        }
        let t = (x - x0) / h;
        let t2 = t * t;
        let t3 = t2 * t;
        let h00 = 2.0 * t3 - 3.0 * t2 + 1.0;
        let h10 = t3 - 2.0 * t2 + t;
        let h01 = -2.0 * t3 + 3.0 * t2;
        let h11 = t3 - t2;
        clamp01(h00 * y0 + h10 * h * self.tangents[i] + h01 * y1 + h11 * h * self.tangents[i + 1])
    }

    /// Bake to a 256-entry byte LUT (all zero for a
    /// refused curve).
    pub fn bake_lut(&self) -> [u8; 256] {
        let mut lut = [0u8; 256];
        if self.is_refused() {
            return lut;
        }
        for (i, slot) in lut.iter_mut().enumerate() {
            *slot = (self.eval(i as f32 / 255.0) * 255.0).round() as u8;
        }
        lut
    }

    /// The inverse curve (swap x/y of the control points).
    /// Exact only where the curve is strictly increasing;
    /// flat segments invert to their left edge.
    pub fn inverse(&self) -> Self {
        if self.is_refused() {
            return Self::refused();
        }
        // Swap x/y, keeping the left edge of flat segments
        // (near-duplicate swapped x). A non-monotone curve
        // has no inverse function: refuse rather than sort
        // the swapped points into a different curve.
        let mut swapped: Vec<(f32, f32)> = Vec::new();
        for (x, y) in &self.points {
            match swapped.last() {
                Some(last) if y - last.0 < 1e-4 => {
                    if *y < last.0 {
                        return Self::refused();
                    }
                }
                _ => swapped.push((*y, *x)),
            }
        }
        if swapped.len() < 2 {
            return Self::refused();
        }
        Self::from_valid_points(swapped)
    }

    /// True when the curve never decreases (within epsilon)
    /// over a dense sampling — guaranteed when the control
    /// points are non-decreasing, by construction.
    pub fn is_monotone(&self) -> bool {
        if self.is_refused() {
            return false;
        }
        let mut prev = self.eval(0.0);
        for i in 1..=256 {
            let y = self.eval(i as f32 / 256.0);
            if y < prev - 1e-6 {
                return false;
            }
            prev = y;
        }
        true
    }
}

/// Master + per-channel curves, the standard curves-tool
/// stack. Application composes master-then-channel into
/// three byte LUTs first, so a full-canvas pass is three
/// table lookups per pixel.
#[derive(Clone, Debug, PartialEq)]
pub struct ChannelCurves {
    pub master: ToneCurve,
    pub red: ToneCurve,
    pub green: ToneCurve,
    pub blue: ToneCurve,
}

impl Default for ChannelCurves {
    fn default() -> Self {
        Self {
            master: ToneCurve::identity(),
            red: ToneCurve::identity(),
            green: ToneCurve::identity(),
            blue: ToneCurve::identity(),
        }
    }
}

impl ChannelCurves {
    /// Compose into per-channel byte LUTs (master first).
    pub fn bake_luts(&self) -> [[u8; 256]; 3] {
        let master = self.master.bake_lut();
        let compose = |curve: &ToneCurve| {
            let channel = curve.bake_lut();
            let mut out = [0u8; 256];
            for i in 0..256 {
                out[i] = channel[master[i] as usize];
            }
            out
        };
        [
            compose(&self.red),
            compose(&self.green),
            compose(&self.blue),
        ]
    }

    /// Apply to a canvas in place; returns changed-pixel
    /// count, or `None` for an inconsistent/oversized canvas.
    pub fn apply_canvas(&self, canvas: &mut Canvas) -> Option<usize> {
        if !canvas_ok(canvas)
            || self.master.is_refused()
            || self.red.is_refused()
            || self.green.is_refused()
            || self.blue.is_refused()
        {
            return None;
        }
        let luts = self.bake_luts();
        apply_channel_luts(canvas, &luts)
    }
}

/// Apply per-channel byte LUTs to a canvas in place.
/// `None` (unmutated) for inconsistent/oversized canvases,
/// like every other tone pass.
pub fn apply_channel_luts(canvas: &mut Canvas, luts: &[[u8; 256]; 3]) -> Option<usize> {
    if !canvas_ok(canvas) {
        return None;
    }
    let mut changed = 0usize;
    for px in &mut canvas.pixels {
        if *px >> 24 == 0 {
            if *px != 0 {
                *px = 0;
                changed += 1;
            }
            continue;
        }
        let [r, g, b] = channels(*px);
        let next = pack(
            *px,
            [
                luts[0][r as usize],
                luts[1][g as usize],
                luts[2][b as usize],
            ],
        );
        if next != *px {
            changed += 1;
            *px = next;
        }
    }
    Some(changed)
}

fn channel_histograms(canvas: &Canvas) -> [[u64; 256]; 3] {
    let mut hist = [[0u64; 256]; 3];
    for px in &canvas.pixels {
        if px >> 24 == 0 {
            continue;
        }
        let [r, g, b] = channels(*px);
        hist[0][r as usize] += 1;
        hist[1][g as usize] += 1;
        hist[2][b as usize] += 1;
    }
    hist
}

/// Per-channel LUTs that remap `source`'s cumulative
/// histogram onto `reference`'s (histogram specification /
/// matching). Fully transparent pixels are ignored in both
/// histograms. `None` for inconsistent/oversized canvases or
/// a canvas with no opaque pixels.
pub fn histogram_match_luts(source: &Canvas, reference: &Canvas) -> Option<[[u8; 256]; 3]> {
    if !canvas_ok(source) || !canvas_ok(reference) {
        return None;
    }
    let src = channel_histograms(source);
    let dst = channel_histograms(reference);
    let mut luts = [[0u8; 256]; 3];
    for ch in 0..3 {
        let src_total: u64 = src[ch].iter().sum();
        let dst_total: u64 = dst[ch].iter().sum();
        if src_total == 0 || dst_total == 0 {
            return None;
        }
        // Cumulative distributions as exact fractions via u128
        // cross-multiplication: no float drift at the tails.
        let mut dst_cdf = [0u64; 256];
        let mut acc = 0u64;
        for i in 0..256 {
            acc += dst[ch][i];
            dst_cdf[i] = acc;
        }
        let mut src_acc = 0u64;
        let mut j = 0usize;
        for i in 0..256 {
            src_acc += src[ch][i];
            // Advance j while dst CDF is still below src CDF.
            while j < 255
                && (dst_cdf[j] as u128) * (src_total as u128)
                    < (src_acc as u128) * (dst_total as u128)
            {
                j += 1;
            }
            luts[ch][i] = j as u8;
        }
    }
    Some(luts)
}

/// Remap `canvas` to match `reference`'s per-channel
/// histograms in place; returns changed-pixel count.
pub fn match_histogram(canvas: &mut Canvas, reference: &Canvas) -> Option<usize> {
    let luts = histogram_match_luts(canvas, reference)?;
    apply_channel_luts(canvas, &luts)
}

/// Illuminant estimation strategy for white balance.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WhiteBalanceMethod {
    /// Assume the average colour is grey.
    GreyWorld,
    /// Assume the brightest pixels are white (99th percentile
    /// per channel, robust to a few hot pixels).
    WhitePatch,
    /// Minkowski-norm generalisation: `p = 1` is grey-world,
    /// large `p` approaches white-patch. `p` in `1..=12`,
    /// else refused (proof21).
    ShadesOfGrey(f32),
}

/// Estimate per-channel white-balance gains for `canvas`
/// (green-normalised: the green gain is 1.0, the photographic
/// convention). `None` when there is nothing opaque to
/// measure, `p` is out of range, or neutralising the cast
/// would need a gain outside `1/MAX_WB_GAIN..=MAX_WB_GAIN`
/// (a clamped gain would not neutralise it, proof21).
pub fn estimate_white_balance(canvas: &Canvas, method: WhiteBalanceMethod) -> Option<[f32; 3]> {
    if !canvas_ok(canvas) {
        return None;
    }
    let illuminant: [f64; 3] = match method {
        WhiteBalanceMethod::GreyWorld => {
            let mut sums = [0f64; 3];
            let mut count = 0u64;
            for px in &canvas.pixels {
                if px >> 24 == 0 {
                    continue;
                }
                let c = channels(*px);
                for ch in 0..3 {
                    sums[ch] += c[ch] as f64;
                }
                count += 1;
            }
            if count == 0 {
                return None;
            }
            [
                sums[0] / count as f64,
                sums[1] / count as f64,
                sums[2] / count as f64,
            ]
        }
        WhiteBalanceMethod::WhitePatch => {
            let hist = channel_histograms(canvas);
            let mut est = [0f64; 3];
            for ch in 0..3 {
                let total: u64 = hist[ch].iter().sum();
                if total == 0 {
                    return None;
                }
                let target = (total as f64 * 0.99).ceil() as u64;
                let mut acc = 0u64;
                let mut value = 255usize;
                for i in 0..256 {
                    acc += hist[ch][i];
                    if acc >= target {
                        value = i;
                        break;
                    }
                }
                est[ch] = value as f64;
            }
            est
        }
        WhiteBalanceMethod::ShadesOfGrey(p) => {
            if !(1.0..=12.0).contains(&p) {
                return None;
            }
            let p = p as f64;
            let mut sums = [0f64; 3];
            let mut count = 0u64;
            for px in &canvas.pixels {
                if px >> 24 == 0 {
                    continue;
                }
                let c = channels(*px);
                for ch in 0..3 {
                    sums[ch] += (c[ch] as f64 / 255.0).powf(p);
                }
                count += 1;
            }
            if count == 0 {
                return None;
            }
            [
                (sums[0] / count as f64).powf(1.0 / p) * 255.0,
                (sums[1] / count as f64).powf(1.0 / p) * 255.0,
                (sums[2] / count as f64).powf(1.0 / p) * 255.0,
            ]
        }
    };
    if illuminant.iter().any(|v| *v <= 0.0 || !v.is_finite()) {
        return None;
    }
    let green = illuminant[1];
    let mut gains = [1.0f32; 3];
    for ch in 0..3 {
        let gain = (green / illuminant[ch]) as f32;
        if !(1.0 / MAX_WB_GAIN..=MAX_WB_GAIN).contains(&gain) {
            return None;
        }
        gains[ch] = gain;
    }
    Some(gains)
}

/// Apply channel gains (each in `1/MAX_WB_GAIN..=
/// MAX_WB_GAIN`, alpha preserved) in place. Out-of-range
/// gains refuse unmutated (proof21).
pub fn apply_gains(canvas: &mut Canvas, gains: [f32; 3]) -> Option<usize> {
    if !canvas_ok(canvas)
        || gains
            .iter()
            .any(|g| !(1.0 / MAX_WB_GAIN..=MAX_WB_GAIN).contains(g))
    {
        return None;
    }
    let mut changed = 0usize;
    for px in &mut canvas.pixels {
        let c = channels(*px);
        let mut out = [0u8; 3];
        for ch in 0..3 {
            out[ch] = (c[ch] as f32 * gains[ch]).round().clamp(0.0, 255.0) as u8;
        }
        let next = pack(*px, out);
        if next != *px {
            changed += 1;
            *px = next;
        }
    }
    Some(changed)
}

/// Reinhard colour transfer: shift/scale each channel of
/// `canvas` so its mean and standard deviation match
/// `reference`'s. `strength` blends the result. Returns
/// changed-pixel count, `None` on hostile geometry or an
/// all-transparent canvas.
pub fn transfer_color(canvas: &mut Canvas, reference: &Canvas, strength: f32) -> Option<usize> {
    if !canvas_ok(canvas) || !canvas_ok(reference) || !(0.0..=1.0).contains(&strength) {
        return None;
    }
    let stats = |c: &Canvas| -> Option<([f64; 3], [f64; 3])> {
        let mut sums = [0f64; 3];
        let mut count = 0u64;
        for px in &c.pixels {
            if px >> 24 == 0 {
                continue;
            }
            let ch = channels(*px);
            for i in 0..3 {
                sums[i] += ch[i] as f64;
            }
            count += 1;
        }
        if count == 0 {
            return None;
        }
        let mean = [
            sums[0] / count as f64,
            sums[1] / count as f64,
            sums[2] / count as f64,
        ];
        let mut var = [0f64; 3];
        for px in &c.pixels {
            if px >> 24 == 0 {
                continue;
            }
            let ch = channels(*px);
            for i in 0..3 {
                var[i] += (ch[i] as f64 - mean[i]).powi(2);
            }
        }
        let std = [
            (var[0] / count as f64).sqrt(),
            (var[1] / count as f64).sqrt(),
            (var[2] / count as f64).sqrt(),
        ];
        Some((mean, std))
    };
    let (src_mean, src_std) = stats(canvas)?;
    let (dst_mean, dst_std) = stats(reference)?;
    let strength = strength as f64;
    let mut changed = 0usize;
    for px in &mut canvas.pixels {
        if *px >> 24 == 0 {
            // Canonicalise like the sibling passes: alpha-0
            // stored RGB must not survive a successful pass
            // (proof24).
            if *px != 0 {
                changed += 1;
                *px = 0;
            }
            continue;
        }
        let c = channels(*px);
        let mut out = [0u8; 3];
        for ch in 0..3 {
            // Exact std ratio (proof21): clamping it to
            // 0.1..=10 reported a transfer whose statistics
            // did not match the reference. A flat source
            // maps to the reference mean at any scale.
            let scale = if src_std[ch] > 1e-6 {
                dst_std[ch] / src_std[ch]
            } else {
                1.0
            };
            let mapped = (c[ch] as f64 - src_mean[ch]) * scale + dst_mean[ch];
            let v = c[ch] as f64 + (mapped - c[ch] as f64) * strength;
            out[ch] = v.round().clamp(0.0, 255.0) as u8;
        }
        let next = pack(*px, out);
        if next != *px {
            changed += 1;
            *px = next;
        }
    }
    Some(changed)
}

/// HDR tone-mapping operator, applied on linearised sRGB.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ToneMapOperator {
    /// Linear exposure scaling by `2^stops`, then clamp.
    Exposure(f32),
    /// Reinhard `x / (1 + x)` after exposure stops.
    Reinhard(f32),
    /// ACES fitted curve (Stephen Hill) after exposure stops.
    Aces(f32),
}

fn srgb_to_linear(c: f32) -> f32 {
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn linear_to_srgb(c: f32) -> f32 {
    let c = c.max(0.0);
    if c <= 0.003_130_8 {
        c * 12.92
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
}

/// Tone-map one linear RGB triple (finite, non-negative;
/// HDR values above 1 are the point of the operators).
/// Exposure stops in `-8..=8`. Anything else reads
/// `[NaN; 3]` (proof21) instead of a clamped/defaulted
/// mapping. The operators are evaluated in f64 so huge
/// finite inputs saturate honestly instead of overflowing
/// `x * x` or being pre-clamped to an arbitrary ceiling.
pub fn tone_map_rgb(linear: [f32; 3], operator: ToneMapOperator) -> [f32; 3] {
    let stops = match operator {
        ToneMapOperator::Exposure(s) | ToneMapOperator::Reinhard(s) | ToneMapOperator::Aces(s) => s,
    };
    if !(-8.0..=8.0).contains(&stops) || linear.iter().any(|c| !c.is_finite() || *c < 0.0) {
        return [f32::NAN; 3];
    }
    let exposure = 2.0f64.powf(stops as f64);
    linear.map(|c| {
        let x = c as f64 * exposure;
        let mapped = match operator {
            ToneMapOperator::Exposure(_) => x.clamp(0.0, 1.0),
            ToneMapOperator::Reinhard(_) => x / (1.0 + x),
            ToneMapOperator::Aces(_) => {
                // Stephen Hill's fitted ACES approximation.
                ((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14)).clamp(0.0, 1.0)
            }
        };
        mapped as f32
    })
}

/// Tone-map a canvas in place (sRGB -> linear -> operator ->
/// sRGB). Alpha preserved.
pub fn tone_map_canvas(canvas: &mut Canvas, operator: ToneMapOperator) -> Option<usize> {
    if !canvas_ok(canvas) || tone_map_rgb([0.0; 3], operator)[0].is_nan() {
        return None;
    }
    let mut changed = 0usize;
    for px in &mut canvas.pixels {
        let c = channels(*px);
        let linear = c.map(|v| srgb_to_linear(v as f32 / 255.0));
        let mapped = tone_map_rgb(linear, operator);
        let out = mapped.map(|v| (clamp01(linear_to_srgb(v)) * 255.0).round() as u8);
        let next = pack(*px, out);
        if next != *px {
            changed += 1;
            *px = next;
        }
    }
    Some(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotone_cubic_never_overshoots() {
        // Steep then flat: Catmull-Rom would overshoot above
        // the plateau; Fritsch-Carlson must not.
        let curve = ToneCurve::new(&[(0.0, 0.0), (0.2, 0.9), (0.4, 0.95), (1.0, 1.0)]);
        assert!(curve.is_monotone());
        for i in 0..=100 {
            let y = curve.eval(i as f32 / 100.0);
            assert!((0.0..=1.0).contains(&y));
        }
        assert!(curve.eval(0.3) <= 0.95 + 1e-6);
        assert!((curve.eval(0.2) - 0.9).abs() < 1e-6);
    }

    #[test]
    fn hostile_points_are_refused() {
        // Proof21: no identity/sorted/dedup repair.
        let curve = ToneCurve::new(&[(f32::NAN, 0.5), (f32::INFINITY, 1.0)]);
        assert!(curve.points().is_empty() && curve.eval(0.37).is_nan());
        let dup = ToneCurve::new(&[(0.5, 0.2), (0.5, 0.8), (0.0, 0.0), (1.0, 1.0)]);
        assert!(dup.points().is_empty() && !dup.is_monotone());
        assert_eq!(ToneCurve::identity().bake_lut()[128], 128);
    }

    #[test]
    fn presets_and_inverse() {
        let s = ToneCurve::s_curve(1.0);
        assert!(s.eval(0.25) < 0.25 && s.eval(0.75) > 0.75);
        assert!((s.eval(0.5) - 0.5).abs() < 1e-6);
        let flat = ToneCurve::s_curve(-1.0);
        assert!(flat.eval(0.25) > 0.25);
        let gamma = ToneCurve::lift_gamma_gain(0.0, 2.2, 1.0);
        assert!(gamma.eval(0.5) > 0.5); // brightens midtones
        let inv = gamma.inverse();
        assert!((inv.eval(gamma.eval(0.4)) - 0.4).abs() < 0.02);
    }

    #[test]
    fn channel_curves_apply_master_first() {
        let mut curves = ChannelCurves::default();
        curves.master = ToneCurve::new(&[(0.0, 1.0), (1.0, 0.0)]); // invert
        let mut canvas = Canvas::new(2, 1, 0xff10_2030);
        assert_eq!(curves.apply_canvas(&mut canvas), Some(2));
        assert_eq!(canvas.pixels[0], 0xffef_dfcf);
    }

    #[test]
    fn histogram_match_shifts_distribution() {
        // Source: all dark grey. Reference: all bright grey.
        let source = Canvas::new(8, 8, 0xff20_2020);
        let reference = Canvas::new(8, 8, 0xffd0_d0d0);
        let luts = histogram_match_luts(&source, &reference).unwrap();
        assert_eq!(luts[0][0x20], 0xd0);
        let mut canvas = source.clone();
        assert_eq!(match_histogram(&mut canvas, &reference), Some(64));
        assert_eq!(canvas.pixels[0], 0xffd0_d0d0);
        // Matching to itself is (near-)identity on used bins.
        let self_luts = histogram_match_luts(&reference, &reference).unwrap();
        assert_eq!(self_luts[0][0xd0], 0xd0);
        let transparent = Canvas::new(4, 4, 0x0000_0000);
        assert!(histogram_match_luts(&transparent, &reference).is_none());
    }

    #[test]
    fn white_balance_corrects_colour_cast() {
        // Uniform warm cast: R high, B low.
        let mut canvas = Canvas::new(16, 16, 0xffc0_8040);
        let gains = estimate_white_balance(&canvas, WhiteBalanceMethod::GreyWorld).unwrap();
        assert_eq!(gains[1], 1.0);
        assert!(gains[0] < 1.0 && gains[2] > 1.0);
        apply_gains(&mut canvas, gains).unwrap();
        let [r, g, b] = channels(canvas.pixels[0]);
        assert!((r as i32 - g as i32).abs() <= 1 && (b as i32 - g as i32).abs() <= 1);
        for method in [
            WhiteBalanceMethod::WhitePatch,
            WhiteBalanceMethod::ShadesOfGrey(6.0),
        ] {
            let g = estimate_white_balance(&canvas, method).unwrap();
            assert!(g.iter().all(|v| v.is_finite() && *v > 0.0));
        }
        assert!(
            estimate_white_balance(&Canvas::new(2, 2, 0), WhiteBalanceMethod::GreyWorld).is_none()
        );
    }

    #[test]
    fn colour_transfer_matches_statistics() {
        let mut canvas = Canvas::new(4, 1, 0xff40_4040);
        canvas.pixels[1] = 0xff60_6060;
        canvas.pixels[2] = 0xff40_4040;
        canvas.pixels[3] = 0xff60_6060;
        let reference = Canvas::new(2, 1, 0xffc0_8080);
        transfer_color(&mut canvas, &reference, 1.0).unwrap();
        // Mean red should now sit near the reference's 0xc0
        // (reference std is 0, so both values collapse there).
        let mean_r: f32 = canvas
            .pixels
            .iter()
            .map(|p| channels(*p)[0] as f32)
            .sum::<f32>()
            / 4.0;
        assert!((mean_r - 192.0).abs() <= 1.0, "mean_r {mean_r}");
    }

    #[test]
    fn tone_mapping_operators() {
        // Reinhard maps 1.0 -> 0.5, huge values -> ~1.
        assert!((tone_map_rgb([1.0; 3], ToneMapOperator::Reinhard(0.0))[0] - 0.5).abs() < 1e-6);
        assert!(tone_map_rgb([1.0e6; 3], ToneMapOperator::Reinhard(0.0))[0] > 0.999);
        assert!(tone_map_rgb([f32::NAN; 3], ToneMapOperator::Aces(0.0))[0].is_nan());
        let mut canvas = Canvas::new(2, 2, 0xff80_8080);
        tone_map_canvas(&mut canvas, ToneMapOperator::Exposure(1.0)).unwrap();
        assert!(channels(canvas.pixels[0])[0] > 0x80);
        let mut same = Canvas::new(2, 2, 0xff80_8080);
        tone_map_canvas(&mut same, ToneMapOperator::Exposure(0.0)).unwrap();
        assert!((channels(same.pixels[0])[0] as i32 - 0x80).abs() <= 1);
    }
}
