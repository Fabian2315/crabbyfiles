//! Leap-23 depth: CAM16 colour appearance and Yule-Nielsen
//! Neugebauer halftone print prediction.
//!
//! Not repeated from earlier work: OKLab/Lab/DeltaE/Bradford
//! (`leap18`, `imaging`), CMYK separation + AM/FM screening
//! (`cmyk`), blue-noise halftoning + dot-gain simulation
//! (`leap19`), Kubelka-Munk pigment mixing (`leap22`). Those
//! cannot answer this module's two questions:
//!
//! - **How does a colour look under given viewing conditions,
//!   and what XYZ looks the same under different ones?**
//!   CAM16 (Li et al. 2017), the CIE-endorsed CIECAM02
//!   successor with the CAT16 adaptation matrix, predicts
//!   lightness J, chroma C, hue h/H, brightness Q,
//!   colourfulness M and saturation s from XYZ, adapting
//!   luminance, background and surround ([`cam16_forward`],
//!   [`cam16_inverse_jch`], [`appearance_adapt_argb`]).
//!   Bradford only maps XYZ between whites; CAM16 carries
//!   *appearance* across illuminant, luminance (Hunt/Stevens
//!   effects) and surround. [`cam16_ucs`] / [`delta_e_cam16`]
//!   give CAM16-UCS appearance differences.
//! - **What reflectance will a halftone print produce from
//!   ink coverages?** The Demichel equations give each
//!   overprint primary's area fraction; Neugebauer averages
//!   primary reflectances by area and the Yule-Nielsen
//!   n-factor corrects for light scattering in the paper
//!   (optical dot gain) ([`NeugebauerModel`]). Included:
//!   mechanical dot-gain effective area ([`effective_area`]),
//!   Murray-Davies densitometry ([`murray_davies_area`]),
//!   n calibration ([`fit_yule_nielsen_n`]) and CMY inversion
//!   ([`invert_cmy`]). `cmyk` decides where dots go and
//!   `leap22` mixes wet pigments; this predicts the patch.
//!
//! Hardening as in earlier leaps: every public entry
//! re-validates inputs (forged structs, mismatched lengths,
//! non-finite/out-of-range values refused with `None`),
//! work/allocation caps are charged before the work they
//! bound, size arithmetic is checked, deterministic, pure
//! std. CAM16 arithmetic is f64 with XYZ scaled so the
//! adopted white has Y = 100 (crate [`Xyz`], white Y = 1,
//! is converted at the boundary).

use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;
use crate::leap18::{argb_to_xyz, xyz_to_argb, WhitePoint, Xyz};

/// Largest canvas (pixels) Leap-23 will process.
pub const MAX_LEAP23_PIXELS: usize = 4_194_304;
/// Work budget: checked products of cost factors must stay
/// under this many elementary operations.
pub const MAX_LEAP23_WORK: usize = 536_870_912;
/// Most inks in a Neugebauer model (2^4 = 16 primaries).
pub const MAX_NEUGEBAUER_INKS: usize = 4;
/// Most spectral bands in a Neugebauer model.
pub const MAX_NEUGEBAUER_BANDS: usize = 31;
/// Most measured samples accepted by [`fit_yule_nielsen_n`].
pub const MAX_NEUGEBAUER_SAMPLES: usize = 1_024;
/// Smallest accepted Yule-Nielsen n-factor.
pub const MIN_YULE_NIELSEN_N: f64 = 0.5;
/// Largest accepted Yule-Nielsen n-factor.
pub const MAX_YULE_NIELSEN_N: f64 = 10.0;
/// Widest single-ink ramp from [`coverage_ramp_canvas`].
pub const MAX_RAMP_STEPS: u32 = 512;
/// Largest adapting luminance accepted, cd/m^2.
pub const MAX_ADAPTING_LUMINANCE: f64 = 1_000_000.0;

fn finite_in(v: f64, lo: f64, hi: f64) -> bool {
    v.is_finite() && v >= lo && v <= hi
}

fn canvas_ok(canvas: &Canvas) -> bool {
    is_consistent_canvas(canvas)
        && (canvas.width as usize).saturating_mul(canvas.height as usize) <= MAX_LEAP23_PIXELS
}

/// Stimulus XYZ on the crate scale (white Y = 1). Small
/// negative components are tolerated (the CAM16 response is
/// signed); magnitudes past the `leap18` bound are refused.
fn valid_stimulus(xyz: Xyz) -> bool {
    [xyz.x, xyz.y, xyz.z]
        .iter()
        .all(|v| v.is_finite() && v.abs() <= 16.0)
}

// CAM16 colour appearance model (Li et al. 2017)

/// CAT16 chromatic-adaptation matrix (XYZ, Yw = 100, to
/// sharpened cone-like responses).
const M16: [[f64; 3]; 3] = [
    [0.401_288, 0.650_173, -0.051_461],
    [-0.250_268, 1.204_414, 0.045_854],
    [-0.002_079, 0.048_952, 0.953_127],
];
/// Inverse of [`M16`] (published rounded values; the test
/// suite verifies the product is the identity to ~1e-6).
const M16_INV: [[f64; 3]; 3] = [
    [1.862_067_86, -1.011_254_63, 0.149_186_77],
    [0.387_526_54, 0.621_447_44, -0.008_973_98],
    [-0.015_841_50, -0.034_122_94, 1.049_964_44],
];

fn mat_vec(m: &[[f64; 3]; 3], v: [f64; 3]) -> [f64; 3] {
    let mut out = [0.0; 3];
    for (i, row) in m.iter().enumerate() {
        out[i] = row[0] * v[0] + row[1] * v[1] + row[2] * v[2];
    }
    out
}

/// Viewing surround category; selects the CAM16 surround
/// parameters (f, c, Nc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surround {
    /// Average surround (typical office / print viewing).
    Average,
    /// Dim surround (typical TV / monitor in a darkish room).
    Dim,
    /// Dark surround (cinema / dark room).
    Dark,
}

impl Surround {
    /// CAM16 surround parameters `(f, c, Nc)`: f scales the
    /// degree of adaptation, c is the surround impact on
    /// lightness contrast, Nc the chromatic induction factor.
    pub fn factors(self) -> (f64, f64, f64) {
        match self {
            Surround::Average => (1.0, 0.69, 1.0),
            Surround::Dim => (0.9, 0.59, 0.9),
            Surround::Dark => (0.8, 0.525, 0.8),
        }
    }
}

/// CAM16 viewing conditions. `white` is the adopted white
/// (crate XYZ scale; rescaled internally to Y = 100),
/// `adapting_luminance` is La in cd/m^2 (> 0), and
/// `background_y` is Yb on a 0..=100 scale (white = 100,
/// mid-grey ~20); Yb = 0 is refused (model divides by n^0.2).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cam16Viewing {
    /// Adopted white point (crate XYZ scale).
    pub white: Xyz,
    /// Adapting-field luminance La, cd/m^2.
    pub adapting_luminance: f64,
    /// Background luminance factor Yb, 0 < Yb <= 100.
    pub background_y: f64,
    /// Surround category.
    pub surround: Surround,
}

impl Cam16Viewing {
    /// Re-validate a (possibly forged) viewing description.
    pub fn validate(&self) -> bool {
        let w = self.white;
        w.x.is_finite()
            && w.y.is_finite()
            && w.z.is_finite()
            && finite_in(w.x as f64, 0.0, 8.0)
            && finite_in(w.y as f64, 0.05, 8.0)
            && finite_in(w.z as f64, 0.0, 8.0)
            && finite_in(
                self.adapting_luminance,
                f64::MIN_POSITIVE,
                MAX_ADAPTING_LUMINANCE,
            )
            && self.adapting_luminance > 0.0
            && finite_in(self.background_y, f64::MIN_POSITIVE, 100.0)
            && self.background_y > 0.0
    }

    /// Average surround, Yb = 20, given white and La.
    pub fn average(white: Xyz, adapting_luminance: f64) -> Option<Self> {
        Self::preset(white, adapting_luminance, Surround::Average)
    }

    /// Dim surround, Yb = 20, given white and La.
    pub fn dim(white: Xyz, adapting_luminance: f64) -> Option<Self> {
        Self::preset(white, adapting_luminance, Surround::Dim)
    }

    /// Dark surround, Yb = 20, given white and La.
    pub fn dark(white: Xyz, adapting_luminance: f64) -> Option<Self> {
        Self::preset(white, adapting_luminance, Surround::Dark)
    }

    fn preset(white: Xyz, la: f64, surround: Surround) -> Option<Self> {
        let v = Cam16Viewing {
            white,
            adapting_luminance: la,
            background_y: 20.0,
            surround,
        };
        if v.validate() {
            Some(v)
        } else {
            None
        }
    }

    /// Typical sRGB viewing: D65 white, La = 64 cd/m^2
    /// (the sRGB reference adapting luminance), Yb = 20,
    /// average surround.
    pub fn srgb_average() -> Self {
        Cam16Viewing {
            white: WhitePoint::D65.xyz(),
            adapting_luminance: 64.0,
            background_y: 20.0,
            surround: Surround::Average,
        }
    }
}

/// Degree of chromatic adaptation D in 0..=1: 1 is complete
/// adaptation to the white. Rises with La and with the
/// surround factor f.
pub fn adaptation_degree(viewing: &Cam16Viewing) -> Option<f64> {
    if !viewing.validate() {
        return None;
    }
    let (f, _, _) = viewing.surround.factors();
    let la = viewing.adapting_luminance;
    let d = f * (1.0 - (1.0 / 3.6) * ((-la - 42.0) / 92.0).exp());
    Some(d.clamp(0.0, 1.0))
}

/// Luminance-level adaptation factor FL: drives the Hunt
/// effect (colourfulness grows with luminance) and the
/// Stevens effect (lightness contrast grows).
pub fn luminance_factor(viewing: &Cam16Viewing) -> Option<f64> {
    if !viewing.validate() {
        return None;
    }
    let la = viewing.adapting_luminance;
    let k = 1.0 / (5.0 * la + 1.0);
    let k4 = k.powi(4);
    Some(0.2 * k4 * la + 0.1 * (1.0 - k4).powi(2) * (5.0 * la).cbrt())
}

/// Precomputed viewing-dependent CAM16 quantities.
struct Derived {
    c: f64,
    nc: f64,
    fl: f64,
    n: f64,
    nbb: f64,
    ncb: f64,
    z: f64,
    /// Per-channel adaptation gains D_RGB.
    d_rgb: [f64; 3],
    /// Achromatic response of the adapted white.
    a_w: f64,
    /// Scale from crate XYZ to Yw = 100 XYZ.
    scale: f64,
}

/// Signed post-adaptation cone response (the +0.1 offset is
/// part of the model, modelling neural noise).
fn response(x: f64, fl: f64) -> f64 {
    let t = (fl * x.abs() / 100.0).powf(0.42);
    400.0 * x.signum() * t / (t + 27.13) + 0.1
}

fn derive(viewing: &Cam16Viewing) -> Option<Derived> {
    if !viewing.validate() {
        return None;
    }
    let (_, c, nc) = viewing.surround.factors();
    let d = adaptation_degree(viewing)?;
    let fl = luminance_factor(viewing)?;
    let scale = 100.0 / viewing.white.y as f64;
    let white100 = [
        viewing.white.x as f64 * scale,
        100.0,
        viewing.white.z as f64 * scale,
    ];
    let rgb_w = mat_vec(&M16, white100);
    // A white whose cone responses are not all positive has
    // no meaningful adaptation gains.
    if rgb_w.iter().any(|v| !v.is_finite() || *v <= 1e-9) {
        return None;
    }
    let mut d_rgb = [0.0; 3];
    let mut rgb_wc = [0.0; 3];
    for i in 0..3 {
        d_rgb[i] = d * 100.0 / rgb_w[i] + 1.0 - d;
        rgb_wc[i] = d_rgb[i] * rgb_w[i];
    }
    let n = viewing.background_y / 100.0;
    let nbb = 0.725 * n.powf(-0.2);
    let rw = [
        response(rgb_wc[0], fl),
        response(rgb_wc[1], fl),
        response(rgb_wc[2], fl),
    ];
    let a_w = (2.0 * rw[0] + rw[1] + rw[2] / 20.0 - 0.305) * nbb;
    if !a_w.is_finite() || a_w <= 0.0 {
        return None;
    }
    Some(Derived {
        c,
        nc,
        fl,
        n,
        nbb,
        ncb: nbb,
        z: 1.48 + n.sqrt(),
        d_rgb,
        a_w,
        scale,
    })
}

/// CAM16 appearance correlates: J lightness (can exceed
/// 100 above the white), C chroma, h hue degrees 0..360,
/// Q brightness, M colourfulness, s saturation, and
/// hue_quadrature H 0..400 (0 red, 100 yellow, 200 green,
/// 300 blue).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cam16 {
    /// Lightness J.
    pub j: f64,
    /// Chroma C.
    pub c: f64,
    /// Hue angle h, degrees 0..360.
    pub h: f64,
    /// Brightness Q.
    pub q: f64,
    /// Colourfulness M.
    pub m: f64,
    /// Saturation s.
    pub s: f64,
    /// Hue quadrature H, 0..400.
    pub hue_quadrature: f64,
}

impl Cam16 {
    /// Re-validate a (possibly forged) appearance value.
    pub fn validate(&self) -> bool {
        // Cross-field consistency, not just ranges: hue
        // quadrature is a function of h, M vanishes exactly
        // when C does (M = C * FL^1/4, FL > 0), and black
        // (J = 0) has no chroma/brightness/colourfulness.
        // A forged value otherwise scores delta-E 0 against
        // a genuinely different colour.
        finite_in(self.j, 0.0, 400.0)
            && finite_in(self.c, 0.0, 200.0)
            && finite_in(self.h, 0.0, 360.0)
            && finite_in(self.q, 0.0, 10_000.0)
            && finite_in(self.m, 0.0, 1_000.0)
            && finite_in(self.s, 0.0, 1_000.0)
            && finite_in(self.hue_quadrature, 0.0, 400.0)
            && hue_quadrature(self.h).is_some_and(|hq| (hq - self.hue_quadrature).abs() <= 1.0e-6)
            && (self.c == 0.0) == (self.m == 0.0)
            && (self.j != 0.0 || (self.c == 0.0 && self.q == 0.0 && self.s == 0.0))
            // q/m/s are derived, not free (proof round
            // 12): Q vanishes exactly when J does,
            // s = 100*sqrt(M/Q), and M = C*FL^(1/4) with
            // FL <= ~17.1 over the accepted adapting
            // luminance range, so M/C <= ~2.04. Forged
            // q/m/s otherwise scored delta-E 0 between
            // different chromas (UCS reads only j/m/h).
            && (self.j == 0.0) == (self.q == 0.0)
            && (self.c == 0.0 || self.m / self.c <= 2.1)
            && (self.q == 0.0
                || (self.s - 100.0 * (self.m / self.q).sqrt()).abs()
                    <= 1.0e-6 * self.s.max(1.0))
    }
}

const UNIQUE_HUES: [f64; 5] = [20.14, 90.00, 164.25, 237.53, 380.14];
const UNIQUE_ECC: [f64; 5] = [0.8, 0.7, 1.0, 1.2, 0.8];
const UNIQUE_NAMES: [&str; 5] = ["Red", "Yellow", "Green", "Blue", "Red"];

/// Hue quadrature H (0..400) for a hue angle h in degrees
/// (any finite value; normalised mod 360).
pub fn hue_quadrature(h: f64) -> Option<f64> {
    if !h.is_finite() || h.abs() > 3600.0 {
        return None;
    }
    let h = h.rem_euclid(360.0);
    let hp = if h < UNIQUE_HUES[0] { h + 360.0 } else { h };
    for i in 0..4 {
        if hp >= UNIQUE_HUES[i] && hp < UNIQUE_HUES[i + 1] {
            let a = (hp - UNIQUE_HUES[i]) / UNIQUE_ECC[i];
            let b = (UNIQUE_HUES[i + 1] - hp) / UNIQUE_ECC[i + 1];
            return Some(100.0 * i as f64 + 100.0 * a / (a + b));
        }
    }
    None // unreachable: hp is always in [20.14, 380.14)
}

/// Hue composition: percentages of the two neighbouring
/// unique hues, e.g. 70% Yellow + 30% Green. Percentages
/// sum to 100.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HueComposition {
    /// Lower unique hue name ("Red"/"Yellow"/"Green"/"Blue").
    pub first: &'static str,
    /// Percentage of `first`, 0..=100.
    pub first_percent: f64,
    /// Upper unique hue name.
    pub second: &'static str,
    /// Percentage of `second`, 0..=100.
    pub second_percent: f64,
}

/// Hue composition for a hue angle h in degrees.
pub fn hue_composition(h: f64) -> Option<HueComposition> {
    let big_h = hue_quadrature(h)?;
    let i = ((big_h / 100.0).floor() as usize).min(3);
    let second_percent = big_h - 100.0 * i as f64;
    Some(HueComposition {
        first: UNIQUE_NAMES[i],
        first_percent: 100.0 - second_percent,
        second: UNIQUE_NAMES[i + 1],
        second_percent,
    })
}

fn forward_derived(xyz: Xyz, der: &Derived) -> Option<Cam16> {
    if !valid_stimulus(xyz) {
        return None;
    }
    let xyz100 = [
        xyz.x as f64 * der.scale,
        xyz.y as f64 * der.scale,
        xyz.z as f64 * der.scale,
    ];
    let rgb = mat_vec(&M16, xyz100);
    let mut r = [0.0; 3];
    for i in 0..3 {
        r[i] = response(der.d_rgb[i] * rgb[i], der.fl);
    }
    let (rp, gp, bp) = (r[0], r[1], r[2]);
    let a = rp - 12.0 * gp / 11.0 + bp / 11.0;
    let b = (rp + gp - 2.0 * bp) / 9.0;
    let h = b.atan2(a).to_degrees().rem_euclid(360.0);
    let achromatic = (2.0 * rp + gp + bp / 20.0 - 0.305) * der.nbb;
    // Epsilon: black's achromatic response is 0 up to float residue.
    let j = if achromatic <= 1e-12 {
        0.0
    } else {
        100.0 * (achromatic / der.a_w).powf(der.c * der.z)
    };
    if !j.is_finite() || j > 400.0 {
        return None;
    }
    let c = if j <= 0.0 {
        0.0
    } else {
        let e_t = 0.25 * ((h.to_radians() + 2.0).cos() + 3.8);
        let denom = rp + gp + 21.0 * bp / 20.0;
        if denom <= 0.0 {
            return None;
        }
        let t = (50_000.0 / 13.0) * der.nc * der.ncb * e_t * (a * a + b * b).sqrt() / denom;
        t.powf(0.9) * (j / 100.0).sqrt() * (1.64 - 0.29f64.powf(der.n)).powf(0.73)
    };
    let q = (4.0 / der.c) * (j / 100.0).sqrt() * (der.a_w + 4.0) * der.fl.powf(0.25);
    let m = c * der.fl.powf(0.25);
    let s = if q > 0.0 { 100.0 * (m / q).sqrt() } else { 0.0 };
    let cam = Cam16 {
        j,
        c,
        h,
        q,
        m,
        s,
        hue_quadrature: hue_quadrature(h)?,
    };
    if cam.validate() {
        Some(cam)
    } else {
        None
    }
}

/// CAM16 forward model: XYZ (crate scale) under `viewing`
/// to appearance correlates.
pub fn cam16_forward(xyz: Xyz, viewing: &Cam16Viewing) -> Option<Cam16> {
    forward_derived(xyz, &derive(viewing)?)
}

/// CAM16 inverse model: lightness J, chroma C and hue angle
/// h (degrees, normalised mod 360) under `viewing` back to
/// XYZ on the crate scale. J = 0 is black regardless of C.
/// Results with any |component| > 64 are refused rather
/// than returned as unusable tristimulus values.
pub fn cam16_inverse_jch(j: f64, c: f64, h: f64, viewing: &Cam16Viewing) -> Option<Xyz> {
    if !finite_in(j, 0.0, 400.0) || !finite_in(c, 0.0, 200.0) || !h.is_finite() || h.abs() > 3600.0
    {
        return None;
    }
    let der = derive(viewing)?;
    if j == 0.0 {
        return Some(Xyz {
            x: 0.0,
            y: 0.0,
            z: 0.0,
        });
    }
    let h_deg = h.rem_euclid(360.0);
    let h_rad = h_deg.to_radians();
    let t = if c == 0.0 {
        0.0
    } else {
        let base = c / ((j / 100.0).sqrt() * (1.64 - 0.29f64.powf(der.n)).powf(0.73));
        base.powf(1.0 / 0.9)
    };
    if !t.is_finite() {
        return None;
    }
    let achromatic = der.a_w * (j / 100.0).powf(1.0 / (der.c * der.z));
    let e_t = 0.25 * ((h_rad + 2.0).cos() + 3.8);
    let p1 = (50_000.0 / 13.0) * der.nc * der.ncb * e_t;
    let p2 = achromatic / der.nbb + 0.305;
    let (a, b) = if t == 0.0 {
        (0.0, 0.0)
    } else {
        let denom = 23.0 * p1 + 11.0 * t * h_rad.cos() + 108.0 * t * h_rad.sin();
        if denom <= 0.0 {
            return None;
        }
        let r = 23.0 * t * p2 / denom;
        (r * h_rad.cos(), r * h_rad.sin())
    };
    let bp = (p2 - (11.0 * a + 108.0 * b) / 23.0 - 9.0 * b) / 3.05;
    let rp = (11.0 * a + 108.0 * b) / 23.0 + bp;
    let gp = 9.0 * b + 2.0 * bp - rp;
    let mut rgb = [0.0; 3];
    for (i, resp) in [rp, gp, bp].iter().enumerate() {
        let x = resp - 0.1;
        if x.abs() >= 400.0 {
            return None;
        }
        let mag = (100.0 / der.fl) * (27.13 * x.abs() / (400.0 - x.abs())).powf(1.0 / 0.42);
        rgb[i] = x.signum() * mag / der.d_rgb[i];
    }
    let xyz100 = mat_vec(&M16_INV, rgb);
    let xyz = Xyz {
        x: (xyz100[0] / der.scale) as f32,
        y: (xyz100[1] / der.scale) as f32,
        z: (xyz100[2] / der.scale) as f32,
    };
    if [xyz.x, xyz.y, xyz.z]
        .iter()
        .all(|v| v.is_finite() && v.abs() <= 64.0)
    {
        Some(xyz)
    } else {
        None
    }
}

/// CAM16-UCS coordinates (J', a', b'): a roughly uniform
/// space built from J and M, for appearance differences.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cam16Ucs {
    /// J' = 1.7 J / (1 + 0.007 J).
    pub j_prime: f64,
    /// a' = M' cos h.
    pub a_prime: f64,
    /// b' = M' sin h.
    pub b_prime: f64,
}

/// Convert appearance correlates to CAM16-UCS, with
/// M' = ln(1 + 0.0228 M) / 0.0228.
pub fn cam16_ucs(cam: &Cam16) -> Option<Cam16Ucs> {
    if !cam.validate() {
        return None;
    }
    let j_prime = 1.7 * cam.j / (1.0 + 0.007 * cam.j);
    let m_prime = (1.0 + 0.0228 * cam.m).ln() / 0.0228;
    let h = cam.h.to_radians();
    Some(Cam16Ucs {
        j_prime,
        a_prime: m_prime * h.cos(),
        b_prime: m_prime * h.sin(),
    })
}

/// CAM16-UCS colour difference between two appearance
/// values (Euclidean distance in J'a'b'). Both values must
/// have been computed under the same viewing conditions for
/// the difference to mean anything.
pub fn delta_e_cam16_ucs(a: &Cam16, b: &Cam16) -> Option<f64> {
    let (ua, ub) = (cam16_ucs(a)?, cam16_ucs(b)?);
    let dj = ua.j_prime - ub.j_prime;
    let da = ua.a_prime - ub.a_prime;
    let db = ua.b_prime - ub.b_prime;
    Some((dj * dj + da * da + db * db).sqrt())
}

/// CAM16-UCS colour difference between two XYZ stimuli
/// under one set of viewing conditions.
pub fn delta_e_cam16(a: Xyz, b: Xyz, viewing: &Cam16Viewing) -> Option<f64> {
    let der = derive(viewing)?;
    delta_e_cam16_ucs(&forward_derived(a, &der)?, &forward_derived(b, &der)?)
}

/// Appearance correlates of an sRGB ARGB colour. The colour
/// is interpreted as XYZ under the sRGB (D65) primaries via
/// `leap18`, then viewed under `viewing` — pass a D65-white
/// viewing unless deliberately modelling a mismatch.
pub fn cam16_from_argb(argb: u32, viewing: &Cam16Viewing) -> Option<Cam16> {
    // Premultiply by alpha, as cam16_canvas_report
    // does: alpha-1 stored RGB is (nearly) invisible
    // and must not report opaque appearance correlates
    // (proof round 15).
    let a = (argb >> 24) as f64 / 255.0;
    let argb = if a >= 1.0 {
        argb
    } else {
        let ch = |shift: u32| (((argb >> shift) & 0xff) as f64 * a).round() as u32;
        (argb & 0xff00_0000) | (ch(16) << 16) | (ch(8) << 8) | ch(0)
    };
    cam16_forward(argb_to_xyz(argb), viewing)
}

/// ARGB for appearance correlates J/C/h under `viewing`.
/// Out-of-gamut results are channel-clamped by
/// `leap18::xyz_to_argb`; extreme J/C whose XYZ exceeds
/// that module's bound are refused with `None`.
pub fn cam16_to_argb(j: f64, c: f64, h: f64, alpha: u8, viewing: &Cam16Viewing) -> Option<u32> {
    xyz_to_argb(cam16_inverse_jch(j, c, h, viewing)?, alpha)
}

/// Corresponding-colour prediction: ARGB that, under `to`,
/// has the same J/C/h as `argb` under `from`. Input XYZ
/// (sRGB/D65) is interpreted under the `from` white and the
/// result re-encoded through sRGB with clamping, so this
/// is exact only if both whites are D65 or the result
/// stays in gamut. Alpha preserved.
pub fn appearance_adapt_argb(argb: u32, from: &Cam16Viewing, to: &Cam16Viewing) -> Option<u32> {
    // Adaptation preserves the stored colour's
    // appearance and the alpha separately, so it reads
    // the unpremultiplied RGB (cam16_from_argb reports
    // the visible, premultiplied colour instead).
    let cam = cam16_forward(argb_to_xyz(argb), from)?;
    let alpha = (argb >> 24) as u8;
    cam16_to_argb(cam.j, cam.c, cam.h, alpha, to)
}

/// Canvas appearance summary. `hue_shares` are fractions
/// of *chromatic* pixels (C >= 1) per hue-quadrature
/// quadrant [R-Y, Y-G, G-B, B-R]; all zero if none.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Cam16CanvasReport {
    /// Pixels examined.
    pub pixels: usize,
    /// Pixels with C >= 1.
    pub chromatic_pixels: usize,
    /// Mean lightness J.
    pub mean_j: f64,
    /// Mean chroma C.
    pub mean_c: f64,
    /// Mean saturation s.
    pub mean_s: f64,
    /// Smallest J in the canvas.
    pub min_j: f64,
    /// Largest J in the canvas.
    pub max_j: f64,
    /// Chromatic-pixel hue-quadrant shares, summing to 1
    /// when `chromatic_pixels > 0`.
    pub hue_shares: [f64; 4],
}

/// Appearance report for a whole canvas under `viewing`.
pub fn cam16_canvas_report(canvas: &Canvas, viewing: &Cam16Viewing) -> Option<Cam16CanvasReport> {
    if !canvas_ok(canvas) {
        return None;
    }
    let der = derive(viewing)?;
    let pixels = canvas.pixels.len();
    if pixels.checked_mul(64)? > MAX_LEAP23_WORK {
        return None;
    }
    let (mut sum_j, mut sum_c, mut sum_s) = (0.0, 0.0, 0.0);
    let (mut min_j, mut max_j) = (f64::INFINITY, f64::NEG_INFINITY);
    let mut chromatic = 0usize;
    let mut quadrants = [0usize; 4];
    for &px in &canvas.pixels {
        // Premultiply by alpha: alpha-0 stored RGB is
        // invisible and must not report as chromatic
        // (proof round 7).
        let a = (px >> 24) as f64 / 255.0;
        let px = if a == 0.0 {
            0
        } else if a < 1.0 {
            let ch = |shift: u32| (((px >> shift) & 0xff) as f64 * a).round() as u32;
            (px & 0xff00_0000) | (ch(16) << 16) | (ch(8) << 8) | ch(0)
        } else {
            px
        };
        let cam = forward_derived(argb_to_xyz(px), &der)?;
        sum_j += cam.j;
        sum_c += cam.c;
        sum_s += cam.s;
        min_j = min_j.min(cam.j);
        max_j = max_j.max(cam.j);
        if cam.c >= 1.0 {
            chromatic += 1;
            let q = ((cam.hue_quadrature / 100.0).floor() as usize).min(3);
            quadrants[q] += 1;
        }
    }
    let n = pixels as f64;
    let mut hue_shares = [0.0; 4];
    if chromatic > 0 {
        for i in 0..4 {
            hue_shares[i] = quadrants[i] as f64 / chromatic as f64;
        }
    }
    Some(Cam16CanvasReport {
        pixels,
        chromatic_pixels: chromatic,
        mean_j: sum_j / n,
        mean_c: sum_c / n,
        mean_s: sum_s / n,
        min_j,
        max_j,
        hue_shares,
    })
}

/// Re-render a canvas so every pixel keeps its appearance
/// when viewing conditions change from `from` to `to`
/// (per-pixel [`appearance_adapt_argb`], alpha preserved).
/// Refused as a whole if any pixel cannot be carried over.
pub fn adapt_canvas_appearance(
    canvas: &Canvas,
    from: &Cam16Viewing,
    to: &Cam16Viewing,
) -> Option<Canvas> {
    if !canvas_ok(canvas) {
        return None;
    }
    let pixels = canvas.pixels.len();
    if pixels.checked_mul(128)? > MAX_LEAP23_WORK {
        return None;
    }
    let der_from = derive(from)?;
    let mut out = Vec::with_capacity(pixels);
    for &px in &canvas.pixels {
        let cam = forward_derived(argb_to_xyz(px), &der_from)?;
        out.push(cam16_to_argb(cam.j, cam.c, cam.h, (px >> 24) as u8, to)?);
    }
    Canvas::from_pixels(canvas.width, canvas.height, out)
}

// Yule-Nielsen Neugebauer halftone print prediction

/// Neugebauer print model: `2^ink_count` overprint
/// primaries, each `bands` reflectances. Index bit i set =
/// ink i present (0 = paper, last = all inks). `n` is the
/// Yule-Nielsen factor (1 = plain averaging; real systems
/// typically 1.5..=3).
#[derive(Clone, Debug, PartialEq)]
pub struct NeugebauerModel {
    /// Number of inks, 1..=4.
    pub ink_count: usize,
    /// Number of spectral bands, 1..=31.
    pub bands: usize,
    /// `2^ink_count` primaries, each `bands` reflectances
    /// in 0..=1.
    pub primaries: Vec<Vec<f64>>,
    /// Yule-Nielsen n-factor, 0.5..=10.
    pub n: f64,
}

impl NeugebauerModel {
    /// Re-validate a (possibly forged) model.
    pub fn validate(&self) -> bool {
        self.validate_with_n(self.n)
    }

    fn validate_with_n(&self, n: f64) -> bool {
        if !(1..=MAX_NEUGEBAUER_INKS).contains(&self.ink_count)
            || !(1..=MAX_NEUGEBAUER_BANDS).contains(&self.bands)
            || !finite_in(n, MIN_YULE_NIELSEN_N, MAX_YULE_NIELSEN_N)
        {
            return false;
        }
        if self.primaries.len() != 1usize << self.ink_count {
            return false;
        }
        self.primaries
            .iter()
            .all(|p| p.len() == self.bands && p.iter().all(|r| finite_in(*r, 0.0, 1.0)))
    }

    /// Build a 3-band model from paper + single-ink
    /// reflectances, deriving overprints multiplicatively:
    /// R_over = R_paper * prod(R_ink / R_paper) per band
    /// (clamped 0..=1). First-order approximation when only
    /// single-ink patches are measured; supply measured
    /// overprints directly via the struct fields instead.
    pub fn from_inks_rgb(paper: [f64; 3], inks: &[[f64; 3]], n: f64) -> Option<Self> {
        if inks.is_empty() || inks.len() > MAX_NEUGEBAUER_INKS {
            return None;
        }
        if paper.iter().any(|r| !finite_in(*r, 0.01, 1.0))
            || inks.iter().flatten().any(|r| !finite_in(*r, 0.0, 1.0))
            || !finite_in(n, MIN_YULE_NIELSEN_N, MAX_YULE_NIELSEN_N)
        {
            return None;
        }
        let count = 1usize << inks.len();
        let mut primaries = Vec::with_capacity(count);
        for mask in 0..count {
            let mut primary = paper;
            for (i, ink) in inks.iter().enumerate() {
                if mask & (1 << i) != 0 {
                    for band in 0..3 {
                        primary[band] *= ink[band] / paper[band];
                    }
                }
            }
            primaries.push(
                primary
                    .iter()
                    .map(|r| r.clamp(0.0, 1.0))
                    .collect::<Vec<f64>>(),
            );
        }
        let model = NeugebauerModel {
            ink_count: inks.len(),
            bands: 3,
            primaries,
            n,
        };
        if model.validate() {
            Some(model)
        } else {
            None
        }
    }

    /// Approximate 3-band CMY model, n = 2.0. Plausible
    /// documented approximations, not measured data: paper
    /// (0.92, 0.92, 0.90), cyan (0.08, 0.65, 0.75), magenta
    /// (0.80, 0.12, 0.70), yellow (0.90, 0.85, 0.08);
    /// overprints derived multiplicatively.
    pub fn default_cmy() -> Self {
        // Constants are in range by construction.
        Self::from_inks_rgb(
            [0.92, 0.92, 0.90],
            &[[0.08, 0.65, 0.75], [0.80, 0.12, 0.70], [0.90, 0.85, 0.08]],
            2.0,
        )
        .expect("built-in CMY constants are valid")
    }

    /// Approximate 3-band CMYK model: [`Self::default_cmy`]
    /// plus a near-neutral black ink (0.05, 0.05, 0.05),
    /// n = 2.0. Same approximation caveat.
    pub fn default_cmyk() -> Self {
        Self::from_inks_rgb(
            [0.92, 0.92, 0.90],
            &[
                [0.08, 0.65, 0.75],
                [0.80, 0.12, 0.70],
                [0.90, 0.85, 0.08],
                [0.05, 0.05, 0.05],
            ],
            2.0,
        )
        .expect("built-in CMYK constants are valid")
    }

    fn valid_coverages(&self, coverages: &[f64]) -> bool {
        coverages.len() == self.ink_count && coverages.iter().all(|a| finite_in(*a, 0.0, 1.0))
    }

    fn predict_with_n(&self, coverages: &[f64], n: f64) -> Option<Vec<f64>> {
        let areas = demichel_areas(coverages)?;
        let inv_n = 1.0 / n;
        let mut out = vec![0.0; self.bands];
        for (band, slot) in out.iter_mut().enumerate() {
            let mut sum = 0.0;
            for (mask, area) in areas.iter().enumerate() {
                if *area > 0.0 {
                    sum += area * self.primaries[mask][band].powf(inv_n);
                }
            }
            *slot = sum.powf(n).clamp(0.0, 1.0);
        }
        Some(out)
    }

    /// Predicted reflectance per band for ink `coverages`
    /// (one per ink, 0..=1): per band,
    /// R = (sum over primaries of area * R_primary^(1/n))^n.
    pub fn predict(&self, coverages: &[f64]) -> Option<Vec<f64>> {
        if !self.validate() || !self.valid_coverages(coverages) {
            return None;
        }
        self.predict_with_n(coverages, self.n)
    }

    /// [`Self::predict`] with mechanical dot gain applied
    /// to every coverage first (see [`effective_area`]).
    pub fn predict_with_gain(&self, coverages: &[f64], gain: f64) -> Option<Vec<f64>> {
        if !self.validate() || !self.valid_coverages(coverages) {
            return None;
        }
        let mut effective = Vec::with_capacity(coverages.len());
        for a in coverages {
            effective.push(effective_area(*a, gain)?);
        }
        self.predict_with_n(&effective, self.n)
    }
}

/// Demichel area equations: the area fraction of primary
/// `mask` is prod over inks of (a_i if ink i is in the mask
/// else 1 - a_i). Coverages are 1..=4 values in 0..=1; the
/// returned `2^k` areas sum to 1.
pub fn demichel_areas(coverages: &[f64]) -> Option<Vec<f64>> {
    if coverages.is_empty() || coverages.len() > MAX_NEUGEBAUER_INKS {
        return None;
    }
    if coverages.iter().any(|a| !finite_in(*a, 0.0, 1.0)) {
        return None;
    }
    let count = 1usize << coverages.len();
    let mut areas = Vec::with_capacity(count);
    for mask in 0..count {
        let mut area = 1.0;
        for (i, a) in coverages.iter().enumerate() {
            area *= if mask & (1 << i) != 0 { *a } else { 1.0 - a };
        }
        areas.push(area);
    }
    Some(areas)
}

/// Effective (printed) dot area for a nominal coverage
/// under mechanical dot gain:
/// a_eff = a + gain * a * (1 - a), with `gain` in 0..=1.
/// Endpoints are fixed (0 -> 0, 1 -> 1) and the curve is
/// monotonic; peak gain is gain/4 at a = 0.5.
pub fn effective_area(nominal: f64, gain: f64) -> Option<f64> {
    if !finite_in(nominal, 0.0, 1.0) || !finite_in(gain, 0.0, 1.0) {
        return None;
    }
    Some(nominal + gain * nominal * (1.0 - nominal))
}

/// Inverse of [`effective_area`]: the nominal coverage that
/// prints as `effective` under `gain`. Solves the quadratic
/// in the numerically stable form
/// a = 2 a_eff / ((1 + gain) + sqrt((1 + gain)^2 - 4 gain a_eff)).
pub fn nominal_area(effective: f64, gain: f64) -> Option<f64> {
    if !finite_in(effective, 0.0, 1.0) || !finite_in(gain, 0.0, 1.0) {
        return None;
    }
    if gain == 0.0 {
        return Some(effective);
    }
    let disc = (1.0 + gain).powi(2) - 4.0 * gain * effective;
    if disc < 0.0 {
        return None;
    }
    Some(2.0 * effective / ((1.0 + gain) + disc.sqrt()))
}

/// Murray-Davies effective dot area from single-band
/// reflectances of paper, solid ink and the halftone
/// sample: a = (1 - R_sample/R_paper) / (1 - R_solid/R_paper).
/// This is how effective area (and hence dot gain) is
/// measured from a densitometer. The result is not clamped:
/// a sample outside [R_solid, R_paper] yields an area
/// outside 0..=1, which is diagnostic, not an error.
pub fn murray_davies_area(r_paper: f64, r_solid: f64, r_sample: f64) -> Option<f64> {
    if !finite_in(r_paper, 0.0, 1.0)
        || !finite_in(r_solid, 0.0, 1.0)
        || !finite_in(r_sample, 0.0, 1.0)
        || r_paper <= 0.0
        || r_solid >= r_paper
    {
        return None;
    }
    let denom = 1.0 - r_solid / r_paper;
    if denom <= 1e-12 {
        return None;
    }
    // Numerator can overflow for subnormal r_paper:
    // Some(-inf) for in-range input (proof16).
    let area = (1.0 - r_sample / r_paper) / denom;
    area.is_finite().then_some(area)
}

/// Calibrate n from measured patches (`samples` =
/// (coverages, measured reflectance) pairs; model `n`
/// ignored) by grid search over [0.5, 10] plus
/// golden-section refinement. Returns `(n, rmse)`.
pub fn fit_yule_nielsen_n(
    model: &NeugebauerModel,
    samples: &[(Vec<f64>, Vec<f64>)],
) -> Option<(f64, f64)> {
    if !model.validate_with_n(2.0) || samples.is_empty() || samples.len() > MAX_NEUGEBAUER_SAMPLES {
        return None;
    }
    for (coverages, measured) in samples {
        if !model.valid_coverages(coverages)
            || measured.len() != model.bands
            || measured.iter().any(|r| !finite_in(*r, 0.0, 1.0))
        {
            return None;
        }
    }
    // ~460 objective evaluations, each samples*primaries*bands.
    let per_eval = samples
        .len()
        .checked_mul(model.primaries.len())?
        .checked_mul(model.bands)?;
    if per_eval.checked_mul(512)? > MAX_LEAP23_WORK {
        return None;
    }
    let rmse = |n: f64| -> f64 {
        let mut sq = 0.0;
        for (coverages, measured) in samples {
            // Inputs were validated above; prediction cannot
            // fail, but stay total if it ever did.
            let predicted = match model.predict_with_n(coverages, n) {
                Some(p) => p,
                None => return f64::INFINITY,
            };
            for band in 0..model.bands {
                let d = predicted[band] - measured[band];
                sq += d * d;
            }
        }
        (sq / (samples.len() * model.bands) as f64).sqrt()
    };
    let step = 0.025;
    let mut best_n = MIN_YULE_NIELSEN_N;
    let mut best_err = rmse(best_n);
    let mut worst_err = best_err;
    let mut n = MIN_YULE_NIELSEN_N + step;
    while n <= MAX_YULE_NIELSEN_N + 1e-12 {
        let err = rmse(n);
        if err < best_err {
            best_err = err;
            best_n = n;
        }
        worst_err = worst_err.max(err);
        n += step;
    }
    // Flat objective: the samples identify nothing about n
    // (e.g. zero coverage predicts the paper primary for
    // every n). Returning an arbitrary n with ~0 RMSE is a
    // false calibration.
    if worst_err - best_err <= 1.0e-12 {
        return None;
    }
    // Golden-section refinement on the bracketing interval.
    let mut lo = (best_n - step).max(MIN_YULE_NIELSEN_N);
    let mut hi = (best_n + step).min(MAX_YULE_NIELSEN_N);
    let inv_phi = (5.0f64.sqrt() - 1.0) / 2.0;
    let mut x1 = hi - inv_phi * (hi - lo);
    let mut x2 = lo + inv_phi * (hi - lo);
    let (mut f1, mut f2) = (rmse(x1), rmse(x2));
    for _ in 0..80 {
        if hi - lo < 1e-9 {
            break;
        }
        if f1 < f2 {
            hi = x2;
            x2 = x1;
            f2 = f1;
            x1 = hi - inv_phi * (hi - lo);
            f1 = rmse(x1);
        } else {
            lo = x1;
            x1 = x2;
            f1 = f2;
            x2 = lo + inv_phi * (hi - lo);
            f2 = rmse(x2);
        }
    }
    let refined = 0.5 * (lo + hi);
    let refined_err = rmse(refined);
    if refined_err < best_err {
        Some((refined, refined_err))
    } else {
        Some((best_n, best_err))
    }
}

/// Invert a 3-ink, 3-band model: CMY coverages whose
/// predicted reflectance best matches `target_rgb`
/// (0..=1 per band), by deterministic coordinate descent
/// with shrinking steps from ten starts (cube corners,
/// centre, naive 1 - target guess). Returns coverages and
/// RMSE; out-of-gamut targets get the closest printable
/// colour with a larger RMSE.
pub fn invert_cmy(model: &NeugebauerModel, target_rgb: [f64; 3]) -> Option<([f64; 3], f64)> {
    if !model.validate() || model.ink_count != 3 || model.bands != 3 {
        return None;
    }
    if target_rgb.iter().any(|r| !finite_in(*r, 0.0, 1.0)) {
        return None;
    }
    // Flat model: every coverage predicts the same
    // colour, so coverages are unidentifiable and any
    // returned triple is fabricated (proof round 13,
    // mirroring the Yule-Nielsen flat-objective refusal).
    let corner = model.predict_with_n(&[0.0, 0.0, 0.0], model.n)?;
    let mut identifiable = false;
    for mask in 1..8usize {
        let cov = [
            if mask & 1 != 0 { 1.0 } else { 0.0 },
            if mask & 2 != 0 { 1.0 } else { 0.0 },
            if mask & 4 != 0 { 1.0 } else { 0.0 },
        ];
        let p = model.predict_with_n(&cov, model.n)?;
        if (0..3).any(|i| (p[i] - corner[i]).abs() > 1e-12) {
            identifiable = true;
        }
    }
    if !identifiable {
        return None;
    }
    // Per-ink identifiability (proof round 15): an ink
    // whose primaries are identical with/without it is
    // inert, and its returned coverage would be
    // fabricated even when the other inks identify.
    for ink in 0..3 {
        let mut ink_identifiable = false;
        for mask in 0..8usize {
            if mask & (1 << ink) != 0 {
                continue;
            }
            let cov = |m: usize| {
                [
                    if m & 1 != 0 { 1.0 } else { 0.0 },
                    if m & 2 != 0 { 1.0 } else { 0.0 },
                    if m & 4 != 0 { 1.0 } else { 0.0 },
                ]
            };
            let without = model.predict_with_n(&cov(mask), model.n)?;
            let with = model.predict_with_n(&cov(mask | (1 << ink)), model.n)?;
            if (0..3).any(|i| (with[i] - without[i]).abs() > 1e-12) {
                ink_identifiable = true;
            }
        }
        if !ink_identifiable {
            return None;
        }
    }
    let objective = |cov: [f64; 3]| -> f64 {
        match model.predict_with_n(&cov, model.n) {
            Some(p) => (0..3).map(|i| (p[i] - target_rgb[i]).powi(2)).sum(),
            None => f64::INFINITY,
        }
    };
    let mut starts: Vec<[f64; 3]> = Vec::with_capacity(10);
    for mask in 0..8usize {
        starts.push([
            if mask & 1 != 0 { 1.0 } else { 0.0 },
            if mask & 2 != 0 { 1.0 } else { 0.0 },
            if mask & 4 != 0 { 1.0 } else { 0.0 },
        ]);
    }
    starts.push([0.5, 0.5, 0.5]);
    starts.push([
        1.0 - target_rgb[0],
        1.0 - target_rgb[1],
        1.0 - target_rgb[2],
    ]);
    let mut best: Option<([f64; 3], f64)> = None;
    for start in starts {
        let mut cov = start;
        let mut err = objective(cov);
        let mut step = 0.25;
        // Bounded: step halves on every fruitless round and
        // the loop stops below 1e-7 (~22 halvings), with a
        // hard round cap regardless.
        for _ in 0..400 {
            if step < 1e-7 {
                break;
            }
            let mut improved = false;
            for axis in 0..3 {
                for dir in [-1.0, 1.0] {
                    let mut trial = cov;
                    trial[axis] = (trial[axis] + dir * step).clamp(0.0, 1.0);
                    if trial[axis] == cov[axis] {
                        continue;
                    }
                    let trial_err = objective(trial);
                    if trial_err < err {
                        cov = trial;
                        err = trial_err;
                        improved = true;
                    }
                }
            }
            if !improved {
                step *= 0.5;
            }
        }
        if best.map_or(true, |(_, best_err)| err < best_err) {
            best = Some((cov, err));
        }
    }
    let (cov, err) = best?;
    Some((cov, (err / 3.0).sqrt()))
}

/// Linear reflectance 0..=1 to an sRGB byte.
fn reflectance_to_srgb_byte(r: f64) -> u32 {
    let c = r.clamp(0.0, 1.0);
    let encoded = if c <= 0.003_130_8 {
        12.92 * c
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    };
    (encoded.clamp(0.0, 1.0) * 255.0).round() as u32
}

fn reflectance_rgb_to_argb(rgb: &[f64]) -> u32 {
    0xff00_0000
        | (reflectance_to_srgb_byte(rgb[0]) << 16)
        | (reflectance_to_srgb_byte(rgb[1]) << 8)
        | reflectance_to_srgb_byte(rgb[2])
}

/// Render predicted print colour for per-pixel [C, M, Y, K]
/// coverages 0..=1 (only the first `ink_count` channels
/// drive the model; the rest are still validated). Model
/// must be 3-band; reflectance is treated as linear and
/// sRGB-encoded, alpha opaque. Length must be width*height.
pub fn predict_coverage_canvas(
    model: &NeugebauerModel,
    width: u32,
    height: u32,
    coverages: &[[f32; 4]],
) -> Option<Canvas> {
    if !model.validate() || model.bands != 3 || width == 0 || height == 0 {
        return None;
    }
    let pixels = (width as usize).checked_mul(height as usize)?;
    if pixels != coverages.len() || pixels > MAX_LEAP23_PIXELS {
        return None;
    }
    if pixels.checked_mul(model.primaries.len() * model.bands)? > MAX_LEAP23_WORK {
        return None;
    }
    let mut out = Vec::with_capacity(pixels);
    for cov in coverages {
        if cov.iter().any(|a| !a.is_finite() || *a < 0.0 || *a > 1.0) {
            return None;
        }
        let used: Vec<f64> = cov[..model.ink_count].iter().map(|a| *a as f64).collect();
        out.push(reflectance_rgb_to_argb(
            &model.predict_with_n(&used, model.n)?,
        ));
    }
    Canvas::from_pixels(width, height, out)
}

/// Print-test chart: one row per ink, single-ink coverage
/// ramp 0..1 in `steps` columns (2..=512), 3-band model,
/// rows in ink order (C, M, Y[, K] for the defaults).
pub fn coverage_ramp_canvas(model: &NeugebauerModel, steps: u32) -> Option<Canvas> {
    if !model.validate() || model.bands != 3 || !(2..=MAX_RAMP_STEPS).contains(&steps) {
        return None;
    }
    let width = steps;
    let height = model.ink_count as u32;
    let mut coverages = Vec::with_capacity((width * height) as usize);
    for ink in 0..model.ink_count {
        for s in 0..steps {
            let mut cov = [0.0f32; 4];
            cov[ink] = s as f32 / (steps - 1) as f32;
            coverages.push(cov);
        }
    }
    predict_coverage_canvas(model, width, height, &coverages)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn approx(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }
    #[test]
    fn cat16_inverse_is_identity() {
        for i in 0..3 {
            for j in 0..3 {
                let sum: f64 = (0..3).map(|k| M16[i][k] * M16_INV[k][j]).sum();
                assert!(
                    approx(sum, if i == j { 1.0 } else { 0.0 }, 1e-6),
                    "({i},{j})={sum}"
                );
            }
        }
    }
    #[test]
    fn white_and_black_appearance() {
        let v = Cam16Viewing::srgb_average();
        let white = cam16_forward(WhitePoint::D65.xyz(), &v).unwrap();
        assert!(approx(white.j, 100.0, 1e-6) && white.c < 5.0, "{white:?}");
        let black = cam16_forward(
            Xyz {
                x: 0.0,
                y: 0.0,
                z: 0.0,
            },
            &v,
        )
        .unwrap();
        assert!(black.j == 0.0 && black.c == 0.0 && black.q == 0.0 && black.s == 0.0);
    }
    #[test]
    fn forward_inverse_round_trip() {
        let v = Cam16Viewing::srgb_average();
        for argb in [
            0xffff_0000u32,
            0xff00_ff00,
            0xff00_00ff,
            0xff80_4020,
            0xff80_8080,
        ] {
            let xyz = argb_to_xyz(argb);
            let cam = cam16_forward(xyz, &v).unwrap();
            let back = cam16_inverse_jch(cam.j, cam.c, cam.h, &v).unwrap();
            assert!(approx(back.x as f64, xyz.x as f64, 2e-3), "{argb:#x} x");
            assert!(approx(back.y as f64, xyz.y as f64, 2e-3), "{argb:#x} y");
            assert!(approx(back.z as f64, xyz.z as f64, 2e-3), "{argb:#x} z");
            let cam2 = cam16_forward(back, &v).unwrap();
            assert!(approx(cam2.j, cam.j, 0.05) && approx(cam2.c, cam.c, 0.05));
            if cam.c > 1.0 {
                let dh = (cam2.h - cam.h).abs();
                assert!(dh < 0.1 || dh > 359.9, "hue {} vs {}", cam2.h, cam.h);
            }
        }
        for v in [
            Cam16Viewing::dim(WhitePoint::D50.xyz(), 20.0).unwrap(),
            Cam16Viewing::dark(WhitePoint::D65.xyz(), 5.0).unwrap(),
        ] {
            let xyz = Xyz {
                x: 0.25,
                y: 0.30,
                z: 0.10,
            };
            let cam = cam16_forward(xyz, &v).unwrap();
            let back = cam16_inverse_jch(cam.j, cam.c, cam.h, &v).unwrap();
            assert!(approx(back.x as f64, 0.25, 2e-3) && approx(back.y as f64, 0.30, 2e-3));
            assert!(approx(back.z as f64, 0.10, 2e-3));
        }
    }
    #[test]
    fn adaptation_and_hunt_effect() {
        let lo = Cam16Viewing::average(WhitePoint::D65.xyz(), 1.0).unwrap();
        let hi = Cam16Viewing::average(WhitePoint::D65.xyz(), 1000.0).unwrap();
        assert!(adaptation_degree(&hi).unwrap() > adaptation_degree(&lo).unwrap());
        assert!(luminance_factor(&hi).unwrap() > luminance_factor(&lo).unwrap());
        let red = argb_to_xyz(0xffff_0000);
        let (a, b) = (
            cam16_forward(red, &lo).unwrap(),
            cam16_forward(red, &hi).unwrap(),
        );
        assert!(
            b.m > a.m && b.q > a.q,
            "Hunt: M {}->{}, Q {}->{}",
            a.m,
            b.m,
            a.q,
            b.q
        );
    }
    #[test]
    fn corresponding_colour_white_stays_white() {
        let average = Cam16Viewing::srgb_average();
        let dark = Cam16Viewing::dark(WhitePoint::D65.xyz(), 5.0).unwrap();
        let adapted = appearance_adapt_argb(0x80ff_ffff, &average, &dark).unwrap();
        assert_eq!(adapted >> 24, 0x80); // alpha preserved
                                         // cam16_from_argb now reports the premultiplied
                                         // visible colour (proof15), so read the stored
                                         // RGB back at full alpha.
        let cam = cam16_from_argb(adapted | 0xff00_0000, &dark).unwrap();
        assert!(approx(cam.j, 100.0, 1.0), "adapted white J {}", cam.j);
    }
    #[test]
    fn hue_quadrature_and_composition() {
        for (h, want) in [
            (20.14, 0.0),
            (90.0, 100.0),
            (164.25, 200.0),
            (237.53, 300.0),
        ] {
            assert!(approx(hue_quadrature(h).unwrap(), want, 1e-9), "h={h}");
        }
        let h0 = hue_quadrature(0.0).unwrap();
        assert!(h0 > 300.0 && h0 < 400.0); // wraps into blue-red
        let comp = hue_composition(90.0).unwrap();
        assert!(comp.first == "Yellow" && approx(comp.first_percent, 100.0, 1e-9));
        let comp = hue_composition(0.0).unwrap();
        assert!(comp.first == "Blue" && comp.second == "Red");
        assert!(approx(
            comp.first_percent + comp.second_percent,
            100.0,
            1e-9
        ));
        assert!(hue_quadrature(f64::NAN).is_none());
    }
    #[test]
    fn ucs_delta() {
        let v = Cam16Viewing::srgb_average();
        let red = cam16_from_argb(0xffff_0000, &v).unwrap();
        let green = cam16_from_argb(0xff00_ff00, &v).unwrap();
        assert_eq!(delta_e_cam16_ucs(&red, &red).unwrap(), 0.0);
        assert!(delta_e_cam16_ucs(&red, &green).unwrap() > 10.0);
        assert_eq!(
            delta_e_cam16(argb_to_xyz(0xffff_0000), argb_to_xyz(0xffff_0000), &v),
            Some(0.0)
        );
        let ucs = cam16_ucs(&red).unwrap();
        assert!(ucs.j_prime > 0.0 && ucs.j_prime < 1.7 * red.j);
    }
    #[test]
    fn cam16_hostile_inputs() {
        let v = Cam16Viewing::srgb_average();
        let mut bad = v;
        bad.adapting_luminance = f64::NAN;
        assert!(cam16_forward(WhitePoint::D65.xyz(), &bad).is_none());
        bad = v;
        bad.background_y = 0.0;
        assert!(!bad.validate() && cam16_forward(WhitePoint::D65.xyz(), &bad).is_none());
        bad = v;
        bad.white = Xyz {
            x: -1.0,
            y: 1.0,
            z: 1.0,
        };
        assert!(cam16_forward(WhitePoint::D65.xyz(), &bad).is_none());
        let neg = Xyz {
            x: -100.0,
            y: 0.0,
            z: 0.0,
        };
        let nan = Xyz {
            x: f32::NAN,
            y: 0.0,
            z: 0.0,
        };
        assert!(cam16_forward(neg, &v).is_none() && cam16_forward(nan, &v).is_none());
        assert!(cam16_inverse_jch(-1.0, 10.0, 0.0, &v).is_none());
        assert!(cam16_inverse_jch(50.0, f64::INFINITY, 0.0, &v).is_none());
        assert_eq!(
            cam16_inverse_jch(0.0, 30.0, 120.0, &v),
            Some(Xyz {
                x: 0.0,
                y: 0.0,
                z: 0.0
            })
        );
        assert!(Cam16Viewing::average(WhitePoint::D65.xyz(), -5.0).is_none());
    }
    #[test]
    fn canvas_report_and_adapt() {
        let v = Cam16Viewing::srgb_average();
        let canvas = Canvas::new(4, 3, 0xffff_0000);
        let report = cam16_canvas_report(&canvas, &v).unwrap();
        let red = cam16_from_argb(0xffff_0000, &v).unwrap();
        assert!(report.pixels == 12 && report.chromatic_pixels == 12);
        assert!(approx(report.mean_j, red.j, 1e-9) && approx(report.min_j, report.max_j, 1e-9));
        assert!(approx(report.hue_shares.iter().sum(), 1.0, 1e-9));
        let grey = cam16_canvas_report(&Canvas::new(2, 2, 0xff00_0000), &v).unwrap();
        assert!(grey.hue_shares.iter().all(|s| *s == 0.0));
        let forged = Canvas {
            width: 100_000,
            height: 100_000,
            pixels: vec![0xff00_0000; 4],
        };
        assert!(cam16_canvas_report(&forged, &v).is_none());
        assert!(adapt_canvas_appearance(&forged, &v, &v).is_none());
        let adapted = adapt_canvas_appearance(&canvas, &v, &v).unwrap();
        assert_eq!((adapted.width, adapted.height), (4, 3));
        let px = adapted.pixels[0];
        assert!(((px >> 16) & 0xff) >= 253 && ((px >> 8) & 0xff) <= 2 && (px & 0xff) <= 2);
    }
    #[test]
    fn demichel_areas_sum_and_corners() {
        let areas = demichel_areas(&[0.2, 0.5, 0.7]).unwrap();
        assert_eq!(areas.len(), 8);
        assert!(approx(areas.iter().sum(), 1.0, 1e-12));
        assert!(approx(areas[0], 0.8 * 0.5 * 0.3, 1e-12)); // paper
        assert!(approx(areas[7], 0.2 * 0.5 * 0.7, 1e-12)); // CMY overprint
        let corner = demichel_areas(&[1.0, 0.0, 1.0, 0.0]).unwrap();
        assert!(corner.len() == 16 && approx(corner[0b0101], 1.0, 1e-12));
        assert!(demichel_areas(&[]).is_none() && demichel_areas(&[0.5; 5]).is_none());
        assert!(demichel_areas(&[f64::NAN]).is_none() && demichel_areas(&[1.5]).is_none());
    }
    #[test]
    fn predict_endpoints_and_plain_neugebauer() {
        let model = NeugebauerModel::default_cmy();
        let paper = model.predict(&[0.0, 0.0, 0.0]).unwrap();
        assert!(approx(paper[0], 0.92, 1e-12) && approx(paper[2], 0.90, 1e-12));
        let full = model.predict(&[1.0, 1.0, 1.0]).unwrap();
        for band in 0..3 {
            assert!(
                approx(full[band], model.primaries[7][band], 1e-12) && full[band] < paper[band]
            );
        }
        let mut plain = model.clone();
        plain.n = 1.0; // n = 1 is exactly area-weighted averaging
        let cov = [0.3, 0.4, 0.2];
        let (predicted, areas) = (plain.predict(&cov).unwrap(), demichel_areas(&cov).unwrap());
        for band in 0..3 {
            let manual: f64 = (0..8).map(|m| areas[m] * plain.primaries[m][band]).sum();
            assert!(approx(predicted[band], manual, 1e-12));
        }
    }
    #[test]
    fn yule_nielsen_darkens_midtones() {
        // Half paper (R=1), half black (R=0): n=1 -> 0.5, n=2 -> 0.25.
        let mut model = NeugebauerModel {
            ink_count: 1,
            bands: 1,
            primaries: vec![vec![1.0], vec![0.0]],
            n: 1.0,
        };
        assert!(approx(model.predict(&[0.5]).unwrap()[0], 0.5, 1e-12));
        model.n = 2.0;
        assert!(approx(model.predict(&[0.5]).unwrap()[0], 0.25, 1e-12));
        let cmy = NeugebauerModel::default_cmy();
        let mut plain = cmy.clone();
        plain.n = 1.0;
        let (yn, pl) = (
            cmy.predict(&[0.5; 3]).unwrap(),
            plain.predict(&[0.5; 3]).unwrap(),
        );
        assert!((0..3).all(|band| yn[band] < pl[band]));
    }
    #[test]
    fn effective_area_curve() {
        assert!(effective_area(0.0, 0.8) == Some(0.0) && effective_area(1.0, 0.8) == Some(1.0));
        assert!(approx(effective_area(0.5, 0.4).unwrap(), 0.6, 1e-12));
        let mut prev = -1.0;
        for i in 0..=20 {
            let a = i as f64 / 20.0;
            let eff = effective_area(a, 0.7).unwrap();
            assert!(eff > prev && approx(nominal_area(eff, 0.7).unwrap(), a, 1e-12));
            prev = eff;
        }
        assert_eq!(nominal_area(0.3, 0.0), Some(0.3));
        assert!(effective_area(0.5, 1.5).is_none() && nominal_area(f64::NAN, 0.5).is_none());
        let model = NeugebauerModel::default_cmy();
        let cov = [0.5, 0.3, 0.2];
        let (plain, gained) = (
            model.predict(&cov).unwrap(),
            model.predict_with_gain(&cov, 0.6).unwrap(),
        );
        assert!((0..3).all(|band| gained[band] < plain[band]));
        assert!(model.predict_with_gain(&cov, -0.1).is_none());
    }
    #[test]
    fn murray_davies_known_values() {
        assert!(approx(
            murray_davies_area(0.9, 0.1, 0.5).unwrap(),
            0.5,
            1e-12
        ));
        assert!(approx(
            murray_davies_area(0.9, 0.1, 0.9).unwrap(),
            0.0,
            1e-12
        ));
        assert!(approx(
            murray_davies_area(0.9, 0.1, 0.1).unwrap(),
            1.0,
            1e-12
        ));
        assert!(murray_davies_area(0.0, 0.1, 0.5).is_none());
        assert!(murray_davies_area(0.5, 0.5, 0.5).is_none());
        assert!(murray_davies_area(0.9, 0.1, f64::NAN).is_none());
    }
    #[test]
    fn fit_recovers_synthetic_n() {
        let mut truth = NeugebauerModel::default_cmy();
        truth.n = 2.5;
        let mut samples = Vec::new();
        for c in [0.0, 0.25, 0.5, 0.75, 1.0] {
            for m in [0.0, 0.5, 1.0] {
                for y in [0.0, 0.5, 1.0] {
                    samples.push((vec![c, m, y], truth.predict(&[c, m, y]).unwrap()));
                }
            }
        }
        let mut start = NeugebauerModel::default_cmy();
        start.n = 1.0;
        let (n, rmse) = fit_yule_nielsen_n(&start, &samples).unwrap();
        assert!(approx(n, 2.5, 0.05) && rmse < 1e-6, "n={n} rmse={rmse}");
        assert!(fit_yule_nielsen_n(&start, &[]).is_none());
        assert!(fit_yule_nielsen_n(&start, &[(vec![0.5, 0.5], vec![0.5; 3])]).is_none());
    }
    #[test]
    fn invert_cmy_recovers_coverages() {
        let model = NeugebauerModel::default_cmy();
        for cov in [[0.2, 0.5, 0.7], [0.0, 0.0, 0.0], [0.9, 0.1, 0.3], [0.45; 3]] {
            let t = model.predict(&cov).unwrap();
            let (found, rmse) = invert_cmy(&model, [t[0], t[1], t[2]]).unwrap();
            assert!(
                (0..3).all(|i| approx(found[i], cov[i], 0.02)),
                "{cov:?} -> {found:?}"
            );
            assert!(rmse < 1e-4, "rmse {rmse}");
        }
        assert!(invert_cmy(&NeugebauerModel::default_cmyk(), [0.5; 3]).is_none());
        assert!(invert_cmy(&model, [0.5, f64::NAN, 0.5]).is_none());
        assert!(invert_cmy(&model, [1.5, 0.5, 0.5]).is_none());
    }
    #[test]
    fn neugebauer_hostile_models() {
        let mut m = NeugebauerModel::default_cmy();
        m.primaries.pop();
        assert!(!m.validate() && m.predict(&[0.5; 3]).is_none());
        let mut m = NeugebauerModel::default_cmy();
        m.primaries[3][1] = 1.5;
        assert!(m.predict(&[0.5; 3]).is_none());
        let mut m = NeugebauerModel::default_cmy();
        m.bands = 64;
        assert!(!m.validate());
        let mut m = NeugebauerModel::default_cmy();
        m.n = f64::NAN;
        assert!(m.predict(&[0.5; 3]).is_none());
        let m = NeugebauerModel::default_cmy();
        assert!(m.predict(&[0.5, 0.5]).is_none() && m.predict(&[0.5, f64::NAN, 0.5]).is_none());
        assert!(NeugebauerModel::from_inks_rgb([0.9; 3], &[], 2.0).is_none());
        assert!(NeugebauerModel::from_inks_rgb([0.0; 3], &[[0.1; 3]], 2.0).is_none());
    }
    #[test]
    fn coverage_canvas_and_ramp() {
        let model = NeugebauerModel::default_cmyk();
        let canvas = predict_coverage_canvas(&model, 3, 2, &vec![[0.0f32; 4]; 6]).unwrap();
        let px = canvas.pixels[0]; // bare paper: bright, opaque
        assert!(px >> 24 == 0xff && ((px >> 16) & 0xff) > 240);
        assert!(canvas.pixels.iter().all(|p| *p == px));
        let black = predict_coverage_canvas(&model, 1, 1, &[[0.0, 0.0, 0.0, 1.0]]).unwrap();
        assert!(((black.pixels[0] >> 16) & 0xff) < 80);
        assert!(predict_coverage_canvas(&model, 3, 2, &vec![[0.0f32; 4]; 5]).is_none());
        assert!(predict_coverage_canvas(&model, 1, 1, &[[f32::NAN, 0.0, 0.0, 0.0]]).is_none());
        assert!(predict_coverage_canvas(&model, 0, 1, &[]).is_none());
        let ramp = coverage_ramp_canvas(&model, 16).unwrap();
        assert_eq!((ramp.width, ramp.height), (16, 4));
        let cyan = ramp.pixels[15]; // solid cyan absorbs red
        assert!(((cyan >> 16) & 0xff) < ((cyan >> 8) & 0xff));
        assert!(coverage_ramp_canvas(&model, 1).is_none());
        assert!(coverage_ramp_canvas(&model, MAX_RAMP_STEPS + 1).is_none());
    }
}
