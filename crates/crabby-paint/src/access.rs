//! Colour-vision accessibility depth (Paint Leap-7).
//!
//! `imaging` already has WCAG luminance/contrast and ΔE
//! palette analysis. What a paint tool still needs for
//! accessible artwork:
//!
//! - **Colour-vision deficiency simulation**
//!   ([`simulate_color`], [`simulate_canvas`]): protanopia,
//!   deuteranopia, tritanopia and achromatopsia via the
//!   Machado/Oliveira/Fernandes (2009) physiologically-based
//!   matrices at severity 1.0, interpolated toward identity
//!   for anomalous trichromacy severities in between.
//!   Applied in linear sRGB, alpha preserved.
//! - **Daltonization** ([`daltonize_color`],
//!   [`daltonize_canvas`]): shift the error between the
//!   original and simulated colour into channels the viewer
//!   can still distinguish (the classic Fidaner et al.
//!   redistribution), so red/green artwork gains a
//!   blue/yellow separation instead of just being previewed.
//! - **Palette contrast audit** ([`audit_palette_contrast`]):
//!   every foreground/background pair checked against WCAG
//!   AA/AAA thresholds for normal and large text, worst
//!   pairs first, capped pair count.
//! - **Confusable-pair detection**
//!   ([`confusable_pairs`]): palette pairs that are clearly
//!   distinct normally (ΔE2000 above a threshold) but
//!   collapse under a simulated deficiency — the pairs a
//!   designer must not rely on colour alone to separate.
//! - **Gamut helpers**: sRGB -> linear -> XYZ -> xy
//!   chromaticity, point-in-triangle gamut test for
//!   sRGB/Display-P3/Adobe-RGB primaries, and
//!   [`gamut_map_chroma`], a chroma-reduction gamut mapping
//!   in Lab (hold L and hue, bisect chroma) for colours
//!   specified outside sRGB.
//!
//! Hostile-input rules: inconsistent canvases are refused,
//! palette sizes capped, severities/thresholds refused
//! (NaN -> documented default), no panics.

use crate::canvas::Canvas;
use crate::imaging::{argb_to_lab, contrast_ratio, delta_e_2000, is_consistent_canvas, Lab};

/// Most palette colours one audit/confusable scan accepts
/// (pairwise work is quadratic; 256 -> 32k pairs).
pub const MAX_AUDIT_COLORS: usize = 256;
/// Most pairs retained in a report (worst first).
pub const MAX_REPORT_PAIRS: usize = 512;
/// Most pixels one canvas simulation/daltonize pass
/// processes. A consistent canvas can be 8192x8192
/// (67M px); without this cap each call allocated a
/// 256 MiB copy, where sibling modules cap at 16.7M px.
pub const MAX_ACCESS_PIXELS: usize = 16_777_216;

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas) && canvas.pixels.len() <= MAX_ACCESS_PIXELS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisionDeficiency {
    /// No red cones (~1% of men).
    Protanopia,
    /// No green cones (most common).
    Deuteranopia,
    /// No blue cones (rare).
    Tritanopia,
    /// No colour vision.
    Achromatopsia,
}

impl VisionDeficiency {
    pub const ALL: [VisionDeficiency; 4] = [
        VisionDeficiency::Protanopia,
        VisionDeficiency::Deuteranopia,
        VisionDeficiency::Tritanopia,
        VisionDeficiency::Achromatopsia,
    ];
    pub fn label(self) -> &'static str {
        match self {
            VisionDeficiency::Protanopia => "protanopia",
            VisionDeficiency::Deuteranopia => "deuteranopia",
            VisionDeficiency::Tritanopia => "tritanopia",
            VisionDeficiency::Achromatopsia => "achromatopsia",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "protanopia" | "protan" => Some(VisionDeficiency::Protanopia),
            "deuteranopia" | "deutan" => Some(VisionDeficiency::Deuteranopia),
            "tritanopia" | "tritan" => Some(VisionDeficiency::Tritanopia),
            "achromatopsia" | "mono" | "monochrome" => Some(VisionDeficiency::Achromatopsia),
            _ => None,
        }
    }
    /// Machado et al. (2009) simulation matrix at severity
    /// 1.0, row-major over linear RGB.
    fn matrix(self) -> [[f32; 3]; 3] {
        match self {
            VisionDeficiency::Protanopia => [
                [0.152286, 1.052583, -0.204868],
                [0.114503, 0.786281, 0.099216],
                [-0.003882, -0.048116, 1.051998],
            ],
            VisionDeficiency::Deuteranopia => [
                [0.367322, 0.860646, -0.227968],
                [0.280085, 0.672501, 0.047413],
                [-0.011820, 0.042940, 0.968881],
            ],
            VisionDeficiency::Tritanopia => [
                [1.255528, -0.076749, -0.178779],
                [-0.078411, 0.930809, 0.147602],
                [0.004733, 0.691367, 0.303967],
            ],
            VisionDeficiency::Achromatopsia => [
                [0.2126, 0.7152, 0.0722],
                [0.2126, 0.7152, 0.0722],
                [0.2126, 0.7152, 0.0722],
            ],
        }
    }
}

fn srgb_to_linear(c: f32) -> f32 {
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn linear_to_srgb(c: f32) -> f32 {
    let c = c.clamp(0.0, 1.0);
    if c <= 0.0031308 {
        c * 12.92
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
}

/// Fully transparent colours are canonical transparent
/// black: stored RGB is invisible and must not drive a
/// simulation, an audit verdict, or a gamut answer
/// (proof round 5).
fn canonical(color: u32) -> u32 {
    if color >> 24 == 0 {
        0
    } else {
        color
    }
}

/// Effective colour for verdicts: premultiplied over
/// black, extending proof5's alpha-0 = black. Without
/// this, alpha-1 white vs alpha-1 black audits as
/// 21:1 AAA although both are 99.6% transparent
/// (proof17). Alpha-preserving transforms
/// (simulate/daltonize) do not use this.
fn effective(color: u32) -> u32 {
    let (alpha, srgb) = channels(color);
    let k = alpha as f32 / 255.0;
    pack(0xff, [srgb[0] * k, srgb[1] * k, srgb[2] * k])
}

fn channels(color: u32) -> (u32, [f32; 3]) {
    (
        color >> 24,
        [
            ((color >> 16) & 0xff) as f32 / 255.0,
            ((color >> 8) & 0xff) as f32 / 255.0,
            (color & 0xff) as f32 / 255.0,
        ],
    )
}

fn pack(alpha: u32, rgb: [f32; 3]) -> u32 {
    let chan = |v: f32| (v.clamp(0.0, 1.0) * 255.0).round() as u32;
    (alpha << 24) | (chan(rgb[0]) << 16) | (chan(rgb[1]) << 8) | chan(rgb[2])
}

fn simulate_linear(rgb: [f32; 3], deficiency: VisionDeficiency, severity: f32) -> [f32; 3] {
    let m = deficiency.matrix();
    let mut out = [0f32; 3];
    for (row, slot) in out.iter_mut().enumerate() {
        let simulated = m[row][0] * rgb[0] + m[row][1] * rgb[1] + m[row][2] * rgb[2];
        *slot = rgb[row] + (simulated - rgb[row]) * severity;
    }
    out
}

/// Simulate one ARGB colour under a deficiency at
/// `severity` (0 = unchanged, 1 = full dichromacy).
/// Out-of-range severity reads transparent black (the
/// refusal sentinel), never a clamped/defaulted
/// simulation (proof20). Alpha is preserved.
pub fn simulate_color(color: u32, deficiency: VisionDeficiency, severity: f32) -> u32 {
    if !(0.0..=1.0).contains(&severity) {
        return 0;
    }
    let color = canonical(color);
    if severity == 0.0 {
        return color;
    }
    let (alpha, srgb) = channels(color);
    let linear = [
        srgb_to_linear(srgb[0]),
        srgb_to_linear(srgb[1]),
        srgb_to_linear(srgb[2]),
    ];
    let sim = simulate_linear(linear, deficiency, severity);
    pack(
        alpha,
        [
            linear_to_srgb(sim[0]),
            linear_to_srgb(sim[1]),
            linear_to_srgb(sim[2]),
        ],
    )
}

/// Simulate a whole canvas (new canvas; input untouched).
pub fn simulate_canvas(
    canvas: &Canvas,
    deficiency: VisionDeficiency,
    severity: f32,
) -> Option<Canvas> {
    // Refuse out-of-range severity instead of clamping /
    // defaulting it into a different simulation (proof18).
    if !canvas_ok(canvas) || !(0.0..=1.0).contains(&severity) {
        return None;
    }
    let pixels = canvas
        .pixels
        .iter()
        .map(|&px| simulate_color(px, deficiency, severity))
        .collect();
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

/// Daltonize one colour: compute the simulation error and
/// redistribute it into distinguishable channels. For
/// protan/deutan the red error is pushed into green/blue;
/// for tritan the blue error into red/green. `strength`
/// in `0..=1` scales the correction; outside reads
/// transparent black (proof20).
pub fn daltonize_color(color: u32, deficiency: VisionDeficiency, strength: f32) -> u32 {
    if !(0.0..=1.0).contains(&strength) {
        return 0;
    }
    let color = canonical(color);
    if strength == 0.0 || deficiency == VisionDeficiency::Achromatopsia {
        // No channels to redistribute into for monochromacy.
        return color;
    }
    let (alpha, srgb) = channels(color);
    let linear = [
        srgb_to_linear(srgb[0]),
        srgb_to_linear(srgb[1]),
        srgb_to_linear(srgb[2]),
    ];
    let sim = simulate_linear(linear, deficiency, 1.0);
    let err = [linear[0] - sim[0], linear[1] - sim[1], linear[2] - sim[2]];
    // Fidaner-style redistribution matrix (rows = output
    // channel correction from RGB error).
    let shift = match deficiency {
        VisionDeficiency::Protanopia | VisionDeficiency::Deuteranopia => {
            [[0.0, 0.0, 0.0], [0.7, 1.0, 0.0], [0.7, 0.0, 1.0]]
        }
        VisionDeficiency::Tritanopia => [[1.0, 0.0, 0.7], [0.0, 1.0, 0.7], [0.0, 0.0, 0.0]],
        VisionDeficiency::Achromatopsia => [[0.0; 3]; 3],
    };
    let mut out = linear;
    for row in 0..3 {
        let correction = shift[row][0] * err[0] + shift[row][1] * err[1] + shift[row][2] * err[2];
        out[row] = linear[row] + (correction - err[row]) * strength;
        // The -err term avoids double-counting the channel's
        // own error where the matrix already includes it;
        // net effect: out = linear + strength*(shift*err - err)
        // for shifted channels, unchanged elsewhere when
        // strength=1 and shift row is identity+extra.
        if shift[row] == [0.0, 0.0, 0.0] {
            out[row] = linear[row];
        }
    }
    pack(
        alpha,
        [
            linear_to_srgb(out[0]),
            linear_to_srgb(out[1]),
            linear_to_srgb(out[2]),
        ],
    )
}

/// Daltonize a whole canvas (new canvas; input untouched).
pub fn daltonize_canvas(
    canvas: &Canvas,
    deficiency: VisionDeficiency,
    strength: f32,
) -> Option<Canvas> {
    if !canvas_ok(canvas) || !(0.0..=1.0).contains(&strength) {
        return None;
    }
    let pixels = canvas
        .pixels
        .iter()
        .map(|&px| daltonize_color(px, deficiency, strength))
        .collect();
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

// ------------------------------------------------------ contrast audit

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ContrastPair {
    pub foreground: usize,
    pub background: usize,
    pub ratio: f32,
    /// WCAG AA normal text (>= 4.5).
    pub aa_normal: bool,
    /// WCAG AA large text (>= 3.0).
    pub aa_large: bool,
    /// WCAG AAA normal text (>= 7.0).
    pub aaa_normal: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ContrastAudit {
    pub colors: usize,
    /// All unordered pairs, worst ratio first, capped at
    /// [`MAX_REPORT_PAIRS`] (see `truncated`).
    pub pairs: Vec<ContrastPair>,
    pub total_pairs: usize,
    pub aa_normal_pass: usize,
    pub aa_large_pass: usize,
    pub aaa_normal_pass: usize,
    pub truncated: bool,
}

/// Audit every unordered palette pair for WCAG contrast.
/// Palettes past [`MAX_AUDIT_COLORS`] are refused whole
/// (empty pairs, zero pass counts, `truncated` set, honest
/// `colors`/`total_pairs`): auditing only a prefix reported
/// pass counts for a different palette (proof18). Fewer
/// than 2 colours yields an empty audit, not an error.
pub fn audit_palette_contrast(colors: &[u32]) -> ContrastAudit {
    if colors.len() > MAX_AUDIT_COLORS {
        let n = colors.len();
        return ContrastAudit {
            colors: n,
            pairs: Vec::new(),
            total_pairs: n.saturating_mul(n - 1) / 2,
            aa_normal_pass: 0,
            aa_large_pass: 0,
            aaa_normal_pass: 0,
            truncated: true,
        };
    }
    let mut pairs = Vec::new();
    let (mut aa, mut aa_large, mut aaa) = (0usize, 0usize, 0usize);
    for i in 0..colors.len() {
        for j in (i + 1)..colors.len() {
            let ratio = contrast_ratio(effective(colors[i]), effective(colors[j]));
            let pair = ContrastPair {
                foreground: i,
                background: j,
                ratio,
                aa_normal: ratio >= 4.5,
                aa_large: ratio >= 3.0,
                aaa_normal: ratio >= 7.0,
            };
            aa += pair.aa_normal as usize;
            aa_large += pair.aa_large as usize;
            aaa += pair.aaa_normal as usize;
            pairs.push(pair);
        }
    }
    let total_pairs = pairs.len();
    pairs.sort_by(|a, b| {
        a.ratio
            .partial_cmp(&b.ratio)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let truncated = total_pairs > MAX_REPORT_PAIRS;
    pairs.truncate(MAX_REPORT_PAIRS);
    ContrastAudit {
        colors: colors.len(),
        pairs,
        total_pairs,
        aa_normal_pass: aa,
        aa_large_pass: aa_large,
        aaa_normal_pass: aaa,
        truncated,
    }
}

/// Best text colour (black or white) on `background`, with
/// its contrast ratio — the common "label on a swatch"
/// decision, made by the numbers.
pub fn best_text_on(background: u32) -> (u32, f32) {
    let background = effective(background);
    let on_black = contrast_ratio(0xff00_0000, background);
    let on_white = contrast_ratio(0xffff_ffff, background);
    if on_black >= on_white {
        (0xff00_0000, on_black)
    } else {
        (0xffff_ffff, on_white)
    }
}

// ---------------------------------------------------- confusable pairs

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ConfusablePair {
    pub a: usize,
    pub b: usize,
    /// ΔE2000 under normal vision.
    pub delta_e_normal: f32,
    /// ΔE2000 after simulation.
    pub delta_e_simulated: f32,
}

/// Pairs distinct normally (`delta_e_normal >= distinct`)
/// but collapsed under simulation
/// (`delta_e_simulated <= collapsed`). Defaults a caller
/// might use: distinct 10, collapsed 5. Sorted by simulated
/// ΔE ascending (most confusable first), capped.
pub fn confusable_pairs(
    colors: &[u32],
    deficiency: VisionDeficiency,
    distinct: f32,
    collapsed: f32,
) -> Vec<ConfusablePair> {
    // Over-cap palettes and invalid thresholds are refused
    // whole (empty): a prefix scan or a defaulted/clamped
    // threshold reported pairs for a different request
    // (proof18).
    if colors.len() > MAX_AUDIT_COLORS
        || !(0.0..=200.0).contains(&distinct)
        || !(0.0..=200.0).contains(&collapsed)
    {
        return Vec::new();
    }
    let labs: Vec<Lab> = colors.iter().map(|&c| argb_to_lab(effective(c))).collect();
    let sim_labs: Vec<Lab> = colors
        .iter()
        .map(|&c| argb_to_lab(effective(simulate_color(c, deficiency, 1.0))))
        .collect();
    let mut out = Vec::new();
    for i in 0..colors.len() {
        for j in (i + 1)..colors.len() {
            let normal = delta_e_2000(labs[i], labs[j]);
            if normal < distinct {
                continue;
            }
            let simulated = delta_e_2000(sim_labs[i], sim_labs[j]);
            if simulated <= collapsed {
                out.push(ConfusablePair {
                    a: i,
                    b: j,
                    delta_e_normal: normal,
                    delta_e_simulated: simulated,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        a.delta_e_simulated
            .partial_cmp(&b.delta_e_simulated)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out.truncate(MAX_REPORT_PAIRS);
    out
}

// ------------------------------------------------------------- gamut

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorGamut {
    Srgb,
    DisplayP3,
    AdobeRgb,
}

impl ColorGamut {
    pub fn label(self) -> &'static str {
        match self {
            ColorGamut::Srgb => "sRGB",
            ColorGamut::DisplayP3 => "Display P3",
            ColorGamut::AdobeRgb => "Adobe RGB",
        }
    }
    /// CIE xy primaries (R, G, B), D65 white for all three.
    fn primaries(self) -> [(f32, f32); 3] {
        match self {
            ColorGamut::Srgb => [(0.64, 0.33), (0.30, 0.60), (0.15, 0.06)],
            ColorGamut::DisplayP3 => [(0.680, 0.320), (0.265, 0.690), (0.150, 0.060)],
            ColorGamut::AdobeRgb => [(0.64, 0.33), (0.21, 0.71), (0.15, 0.06)],
        }
    }
}

/// CIE xy chromaticity of a colour (D65). Black maps to the
/// D65 white point (chromaticity is undefined at zero
/// luminance; white is the least surprising answer).
pub fn chromaticity(color: u32) -> (f32, f32) {
    // Only an opaque colour has a definite chromaticity
    // (proof25): alpha-1 red answered with the red
    // primary as if opaque. Non-opaque reads as the D65
    // white point, like transparent/black.
    if color >> 24 != 0xff {
        return (0.3127, 0.3290);
    }
    let (_, srgb) = channels(canonical(color));
    let (r, g, b) = (
        srgb_to_linear(srgb[0]),
        srgb_to_linear(srgb[1]),
        srgb_to_linear(srgb[2]),
    );
    // sRGB D65 -> XYZ.
    let x = 0.4124 * r + 0.3576 * g + 0.1805 * b;
    let y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    let z = 0.0193 * r + 0.1192 * g + 0.9505 * b;
    let sum = x + y + z;
    if sum <= f32::EPSILON {
        return (0.3127, 0.3290);
    }
    (x / sum, y / sum)
}

fn point_in_triangle(p: (f32, f32), tri: [(f32, f32); 3]) -> bool {
    let sign = |a: (f32, f32), b: (f32, f32), c: (f32, f32)| {
        (a.0 - c.0) * (b.1 - c.1) - (b.0 - c.0) * (a.1 - c.1)
    };
    let d1 = sign(p, tri[0], tri[1]);
    let d2 = sign(p, tri[1], tri[2]);
    let d3 = sign(p, tri[2], tri[0]);
    // Tolerance covers matrix rounding at the primaries
    // themselves (pure sRGB red must be in sRGB).
    let has_neg = d1 < -0.002 || d2 < -0.002 || d3 < -0.002;
    let has_pos = d1 > 0.002 || d2 > 0.002 || d3 > 0.002;
    !(has_neg && has_pos)
}

/// Is the colour's chromaticity inside `gamut`? (Every sRGB
/// colour is inside sRGB by construction; this is for
/// checking e.g. whether a palette survives a P3->sRGB
/// round trip, or classifying wide-gamut picks.)
pub fn in_gamut(color: u32, gamut: ColorGamut) -> bool {
    // A transparent colour has no chromaticity to be inside
    // a gamut; stored RGB must not answer for it (proof18).
    if color >> 24 != 0xff {
        return false;
    }
    point_in_triangle(chromaticity(color), gamut.primaries())
}

/// Lab -> ARGB with chroma-reduction gamut mapping: if the
/// Lab colour is outside sRGB, bisect chroma (holding L and
/// hue angle) until it fits, instead of per-channel
/// clipping which shifts hue. Returns the mapped colour
/// and whether mapping was needed.
pub fn gamut_map_lab(lab: Lab) -> (u32, bool) {
    fn lab_to_linear(lab: Lab) -> [f32; 3] {
        // Lab (D65) -> XYZ -> linear sRGB.
        let fy = (lab.l + 16.0) / 116.0;
        let fx = fy + lab.a / 500.0;
        let fz = fy - lab.b / 200.0;
        let inv = |t: f32| {
            if t > 6.0 / 29.0 {
                t * t * t
            } else {
                3.0 * (6.0 / 29.0) * (6.0 / 29.0) * (t - 16.0 / 116.0)
            }
        };
        let (x, y, z) = (0.95047 * inv(fx), inv(fy), 1.08883 * inv(fz));
        [
            3.2406 * x - 1.5372 * y - 0.4986 * z,
            -0.9689 * x + 1.8758 * y + 0.0415 * z,
            0.0557 * x - 0.2040 * y + 1.0570 * z,
        ]
    }
    fn fits(rgb: [f32; 3]) -> bool {
        rgb.iter().all(|&v| (-0.001..=1.001).contains(&v))
    }
    // Invalid Lab is refused as transparent black with the
    // mapped flag set, not clamped/defaulted into a
    // fabricated colour reported as in-gamut (proof18).
    if !(0.0..=100.0).contains(&lab.l)
        || !(-200.0..=200.0).contains(&lab.a)
        || !(-200.0..=200.0).contains(&lab.b)
    {
        return (0, true);
    }
    let (l, a, b) = (lab.l, lab.a, lab.b);
    let direct = lab_to_linear(Lab { l, a, b });
    if fits(direct) {
        return (
            pack(
                0xff,
                [
                    linear_to_srgb(direct[0]),
                    linear_to_srgb(direct[1]),
                    linear_to_srgb(direct[2]),
                ],
            ),
            false,
        );
    }
    // Bisect chroma scale in [0, 1]; grey at this L always fits.
    let (mut lo, mut hi) = (0.0f32, 1.0f32);
    for _ in 0..24 {
        let mid = (lo + hi) / 2.0;
        if fits(lab_to_linear(Lab {
            l,
            a: a * mid,
            b: b * mid,
        })) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let mapped = lab_to_linear(Lab {
        l,
        a: a * lo,
        b: b * lo,
    });
    (
        pack(
            0xff,
            [
                linear_to_srgb(mapped[0]),
                linear_to_srgb(mapped[1]),
                linear_to_srgb(mapped[2]),
            ],
        ),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulation_basics() {
        // Severity 0 is identity; NaN is refused (proof20).
        assert_eq!(
            simulate_color(0xffff_0000, VisionDeficiency::Protanopia, 0.0),
            0xffff_0000
        );
        assert_eq!(
            simulate_color(0xffff_0000, VisionDeficiency::Protanopia, f32::NAN),
            0
        );
        // Pure red under protanopia darkens a lot (no red cones).
        let sim = simulate_color(0xffff_0000, VisionDeficiency::Protanopia, 1.0);
        assert!((sim >> 16) & 0xff < 160, "sim={sim:08x}");
        // Grey is (nearly) invariant under every deficiency.
        for d in VisionDeficiency::ALL {
            let sim = simulate_color(0xff80_8080, d, 1.0);
            for shift in [16, 8, 0] {
                let v = (sim >> shift) & 0xff;
                assert!((v as i32 - 128).abs() <= 3, "{d:?} grey -> {sim:08x}");
            }
        }
        // Achromatopsia output is grey; alpha preserved.
        let sim = simulate_color(0x80ff_0000, VisionDeficiency::Achromatopsia, 1.0);
        assert_eq!(sim >> 24, 0x80);
        assert_eq!((sim >> 16) & 0xff, (sim >> 8) & 0xff);
        // Red/green collapse under deuteranopia.
        let red = simulate_color(0xffff_0000, VisionDeficiency::Deuteranopia, 1.0);
        let green = simulate_color(0xff00_ff00, VisionDeficiency::Deuteranopia, 1.0);
        let d_sim = delta_e_2000(argb_to_lab(red), argb_to_lab(green));
        let d_norm = delta_e_2000(argb_to_lab(0xffff_0000), argb_to_lab(0xff00_ff00));
        assert!(d_sim < d_norm / 2.0, "sim {d_sim} vs normal {d_norm}");
    }

    #[test]
    fn daltonize_separates_red_green() {
        let red = 0xffc0_0000;
        let green = 0xff00_c000;
        let before = delta_e_2000(
            argb_to_lab(simulate_color(red, VisionDeficiency::Deuteranopia, 1.0)),
            argb_to_lab(simulate_color(green, VisionDeficiency::Deuteranopia, 1.0)),
        );
        let d_red = daltonize_color(red, VisionDeficiency::Deuteranopia, 1.0);
        let d_green = daltonize_color(green, VisionDeficiency::Deuteranopia, 1.0);
        let after = delta_e_2000(
            argb_to_lab(simulate_color(d_red, VisionDeficiency::Deuteranopia, 1.0)),
            argb_to_lab(simulate_color(d_green, VisionDeficiency::Deuteranopia, 1.0)),
        );
        assert!(after > before, "before {before} after {after}");
        assert_eq!(
            daltonize_color(red, VisionDeficiency::Deuteranopia, 0.0),
            red
        );
        // Canvas forms refuse inconsistent canvases.
        let bad = Canvas {
            width: 2,
            height: 2,
            pixels: vec![0],
        };
        assert!(simulate_canvas(&bad, VisionDeficiency::Protanopia, 1.0).is_none());
        assert!(daltonize_canvas(&bad, VisionDeficiency::Protanopia, 1.0).is_none());
    }

    #[test]
    fn contrast_audit_and_best_text() {
        let audit = audit_palette_contrast(&[0xff00_0000, 0xffff_ffff, 0xff77_7777]);
        assert_eq!(audit.total_pairs, 3);
        // Worst first: grey/white or grey/black, best last 21:1.
        assert!((audit.pairs[2].ratio - 21.0).abs() < 0.1);
        assert_eq!(audit.aaa_normal_pass, 1);
        assert!(audit.pairs[0].ratio <= audit.pairs[1].ratio);
        assert_eq!(best_text_on(0xffff_ffff).0, 0xff00_0000);
        assert_eq!(best_text_on(0xff00_0000).0, 0xffff_ffff);
        assert_eq!(audit_palette_contrast(&[]).total_pairs, 0);
        assert_eq!(audit_palette_contrast(&[0]).total_pairs, 0);
    }

    #[test]
    fn confusable_pairs_finds_red_green() {
        let palette = [0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xffff_ffff];
        let pairs = confusable_pairs(&palette, VisionDeficiency::Deuteranopia, 10.0, 25.0);
        assert!(
            pairs.iter().any(|p| p.a == 0 && p.b == 1),
            "pairs: {pairs:?}"
        );
        // Blue/white stay distinct under deuteranopia.
        assert!(!pairs.iter().any(|p| p.a == 2 && p.b == 3));
    }

    #[test]
    fn gamut_helpers() {
        // sRGB primaries are in sRGB and in the wider P3.
        for c in [0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xff80_8080] {
            assert!(in_gamut(c, ColorGamut::Srgb), "{c:08x}");
            assert!(in_gamut(c, ColorGamut::DisplayP3), "{c:08x}");
        }
        let (x, y) = chromaticity(0xffff_ffff);
        assert!((x - 0.3127).abs() < 0.01 && (y - 0.3290).abs() < 0.01);
        // In-gamut Lab round-trips without mapping.
        let lab = argb_to_lab(0xff33_6699);
        let (back, mapped) = gamut_map_lab(lab);
        assert!(!mapped);
        assert!(delta_e_2000(argb_to_lab(back), lab) < 1.0);
        // Wildly out-of-gamut Lab gets chroma-mapped, hue kept.
        let wild = Lab {
            l: 50.0,
            a: 120.0,
            b: -120.0,
        };
        let (mapped_color, was_mapped) = gamut_map_lab(wild);
        assert!(was_mapped);
        let back_lab = argb_to_lab(mapped_color);
        assert!((back_lab.l - 50.0).abs() < 2.0);
        // Hue angle preserved (a/b ratio sign pattern).
        assert!(back_lab.a > 0.0 && back_lab.b < 0.0);
        // NaN Lab does not panic.
        let _ = gamut_map_lab(Lab {
            l: f32::NAN,
            a: f32::NAN,
            b: f32::INFINITY,
        });
    }
}
