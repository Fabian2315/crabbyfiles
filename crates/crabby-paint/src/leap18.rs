//! Leap-18 depth: OKLab/OKLCh perceptual colour science with
//! chromatic adaptation, image-forensics audit, keyframe
//! animation timelines, a software 3-D mesh renderer, and
//! vector polygon booleans with ear-clipping triangulation.
//!
//! Not repeated from earlier modules: CIE Lab/DeltaE2000
//! (`imaging`), colour-vision simulation and Lab gamut mapping
//! (`access`), device CMYK/halftoning (`cmyk`), ICC parsing
//! (`color_mgmt`), LSB steganography audit (`leap15`),
//! animation frames/onion skin (`pro_tools`), height-field
//! normal maps/relighting (`surface_maps`), contour offsetting
//! (`contour`, explicitly not a clipper), Delaunay point
//! triangulation (`triangulate`), and Bezier path editing with
//! Sutherland-Hodgman convex clipping (`vector_path`).
//!
//! - **Colour**: sRGB/linear/XYZ, XYZ<->Lab under A/D50/D65/
//!   D75, OKLab/OKLCh with DeltaEOK, gamut test + chroma-
//!   reduction mapping, shortest-arc hue interpolation and
//!   perceptual gradients, CIE94/CMC differences, Bradford
//!   adaptation, von Kries white balance, CCT both ways, and
//!   a whole-canvas perceptual report.
//! - **Forensics**: noise-residual field with per-tile
//!   inconsistency z-scores, JPEG 8x8 blockiness, error-level
//!   analysis via the Leap-14 DCT quantiser, copy-move
//!   detection (quantised block signatures + SSD verification),
//!   and a double-quantisation comb score. Audit signals with
//!   honest limits, not proof of tampering.
//! - **Timeline**: full easing catalogue plus CSS cubic-bezier
//!   solver, scalar/colour keyframe tracks with once/loop/
//!   ping-pong mapping, Catmull-Rom motion paths with
//!   arc-length parameterisation, frame schedules/retiming,
//!   and dirty rect/tiles. Frames existed; tracks did not.
//! - **3-D**: Vec3, look-at perspective camera, validated
//!   indexed meshes, primitives (cube/tetrahedron/sphere/
//!   cylinder/torus), mesh statistics, and a z-buffered
//!   rasteriser (backface culling, flat/Gouraud/wireframe).
//! - **Polygons**: simplicity validation, centroid/convexity,
//!   ear-clipping triangulation, and union/intersection/
//!   difference/xor returning regions with holes. Degenerate
//!   contacts (vertex on edge, collinear overlap) are refused.
//!
//! Hostile-input rules as in Leap-13..17: consistent canvases,
//! forged-struct re-validation at every public entry point,
//! product work caps checked before allocation, non-finite
//! parameters refused or sanitised, no panics on untrusted
//! input.

use crate::canvas::Canvas;
use crate::imaging::{is_consistent_canvas, Lab};
use std::collections::HashMap;

/// Most pixels in any Leap-18 canvas operation.
pub const MAX_LEAP18_PIXELS: usize = 4_194_304;
/// Product work cap: the checked product of the size factors
/// that drive a call's inner loops (pixels x blocks, faces x
/// canvas pixels, polygon vertices squared, keyframes x
/// samples, ...) must not exceed this. Independent
/// per-parameter caps are not sufficient on their own.
pub const MAX_LEAP18_WORK: usize = 536_870_912;
/// Most gradient steps / schedule frames produced at once.
pub const MAX_GRADIENT_STEPS: usize = 65_536;
/// Most keyframes in one track.
pub const MAX_KEYFRAMES: usize = 65_536;
/// Most points in a motion path.
pub const MAX_MOTION_PATH_POINTS: usize = 65_536;
/// Largest forensic block side (noise/copy-move blocks).
pub const MAX_FORENSIC_BLOCK: u32 = 256;
/// Most copy-move pairs returned.
pub const MAX_COPY_MOVE_PAIRS: usize = 4_096;
/// Most sliding windows copy-move detection will
/// materialise into signature buckets (proof round 15:
/// ~1M windows were bucketed before any cap applied).
pub const MAX_COPY_MOVE_WINDOWS: usize = 262_144;
/// Most vertices / faces in a mesh.
pub const MAX_MESH_VERTICES: usize = 262_144;
/// Most faces in a mesh.
pub const MAX_MESH_FACES: usize = 262_144;
/// Largest render side for the 3-D rasteriser.
pub const MAX_RENDER_DIM: u32 = 2_048;
/// Most vertices in one polygon for boolean/triangulation work.
pub const MAX_BOOLEAN_POINTS: usize = 4_096;
/// Coordinates in point/vertex inputs are bounded to this
/// magnitude so squared terms in `f64` stay far from overflow.
pub const MAX_COORD_18: f32 = 1.0e6;

fn sane(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        fallback
    }
}

/// Checked product of work factors against [`MAX_LEAP18_WORK`].
fn work_ok(factors: &[usize]) -> bool {
    let mut acc: usize = 1;
    for &f in factors {
        match acc.checked_mul(f.max(1)) {
            Some(v) if v <= MAX_LEAP18_WORK => acc = v,
            _ => return false,
        }
    }
    true
}

fn valid_canvas(canvas: &Canvas) -> Option<(usize, usize)> {
    if !is_consistent_canvas(canvas) {
        return None;
    }
    let (w, h) = (canvas.width as usize, canvas.height as usize);
    if w.checked_mul(h).map_or(true, |n| n > MAX_LEAP18_PIXELS) {
        return None;
    }
    Some((w, h))
}

fn channels(color: u32) -> (u8, u8, u8, u8) {
    (
        (color >> 24) as u8,
        (color >> 16) as u8,
        (color >> 8) as u8,
        color as u8,
    )
}

fn argb(a: u8, r: f64, g: f64, b: f64) -> u32 {
    if a == 0 {
        return 0;
    }
    let q = |v: f64| -> u32 {
        if v.is_finite() {
            (v.clamp(0.0, 1.0) * 255.0).round() as u32
        } else {
            0
        }
    };
    ((a as u32) << 24) | (q(r) << 16) | (q(g) << 8) | q(b)
}

fn luma(color: u32) -> f32 {
    if color >> 24 == 0 {
        return 0.0;
    }
    let (_, r, g, b) = channels(color);
    0.2126 * r as f32 + 0.7152 * g as f32 + 0.0722 * b as f32
}

// ---------------------------------------------------------------------
// Perceptual colour science: OKLab/OKLCh, XYZ, adaptation, CCT
// ---------------------------------------------------------------------

/// OKLab colour (Ottosson 2020). `l` is perceptual lightness
/// (0 black, 1 white for sRGB); `a`/`b` are green-red and
/// blue-yellow opponent axes, roughly -0.4..=0.4 in gamut.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Oklab {
    pub l: f32,
    pub a: f32,
    pub b: f32,
}

/// Cylindrical OKLCh: lightness, chroma (>= 0) and hue angle in
/// degrees (0..360; meaningless at near-zero chroma).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Oklch {
    pub l: f32,
    pub c: f32,
    pub h: f32,
}

/// CIE XYZ tristimulus, Y normalised so the reference white has
/// Y = 1 (sRGB D65 white is approx (0.9505, 1, 1.0890)).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Xyz {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

/// Reference illuminants for adaptation / Lab conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhitePoint {
    /// CIE illuminant A (tungsten, ~2856 K).
    A,
    /// D50 (print viewing, ~5000 K).
    D50,
    /// D65 (sRGB reference, ~6500 K).
    D65,
    /// D75 (north sky, ~7500 K).
    D75,
}

impl WhitePoint {
    /// XYZ of the white (Y = 1), CIE 1931 2-degree observer.
    pub fn xyz(self) -> Xyz {
        match self {
            WhitePoint::A => Xyz {
                x: 1.0985,
                y: 1.0,
                z: 0.3558,
            },
            WhitePoint::D50 => Xyz {
                x: 0.9642,
                y: 1.0,
                z: 0.8251,
            },
            WhitePoint::D65 => Xyz {
                x: 0.9505,
                y: 1.0,
                z: 1.0890,
            },
            WhitePoint::D75 => Xyz {
                x: 0.9497,
                y: 1.0,
                z: 1.2264,
            },
        }
    }
}

fn valid_oklab(c: Oklab) -> bool {
    c.l.is_finite()
        && c.a.is_finite()
        && c.b.is_finite()
        && (-0.5..=1.5).contains(&c.l)
        && c.a.abs() <= 1.0
        && c.b.abs() <= 1.0
}

fn valid_oklch(c: Oklch) -> bool {
    c.l.is_finite()
        && c.c.is_finite()
        && c.h.is_finite()
        && (-0.5..=1.5).contains(&c.l)
        && (0.0..=1.0).contains(&c.c)
        && c.h.abs() <= 36_000.0
}

fn valid_xyz(c: Xyz) -> bool {
    c.x.is_finite()
        && c.y.is_finite()
        && c.z.is_finite()
        && c.x.abs() <= 16.0
        && c.y.abs() <= 16.0
        && c.z.abs() <= 16.0
}

fn valid_lab(c: Lab) -> bool {
    c.l.is_finite()
        && c.a.is_finite()
        && c.b.is_finite()
        && (-50.0..=150.0).contains(&c.l)
        && c.a.abs() <= 512.0
        && c.b.abs() <= 512.0
}

/// sRGB electro-optical transfer: 0..=1 gamma-encoded to linear.
pub fn srgb_to_linear(c: f32) -> f32 {
    let c = sane(c, 0.0, 1.0, 0.0) as f64;
    (if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }) as f32
}

/// Inverse of [`srgb_to_linear`]; out-of-range linear values are
/// clamped, non-finite becomes 0.
pub fn linear_to_srgb(c: f32) -> f32 {
    let c = sane(c, 0.0, 1.0, 0.0) as f64;
    (if c <= 0.003_130_8 {
        12.92 * c
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }) as f32
}

fn linear_rgb(color: u32) -> (f64, f64, f64) {
    // Fully transparent is canonical transparent black:
    // stored RGB is invisible (proof round 5). This also
    // covers argb_to_xyz and, through it, CAM16.
    if color >> 24 == 0 {
        return (0.0, 0.0, 0.0);
    }
    let (_, r, g, b) = channels(color);
    (
        srgb_to_linear(r as f32 / 255.0) as f64,
        srgb_to_linear(g as f32 / 255.0) as f64,
        srgb_to_linear(b as f32 / 255.0) as f64,
    )
}

/// ARGB to OKLab (alpha ignored except that fully
/// transparent is canonical transparent black).
pub fn argb_to_oklab(color: u32) -> Oklab {
    let (r, g, b) = linear_rgb(color);
    let l = (0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b).cbrt();
    let m = (0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b).cbrt();
    let s = (0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b).cbrt();
    Oklab {
        l: (0.210_454_255_3 * l + 0.793_617_785_0 * m - 0.004_072_046_8 * s) as f32,
        a: (1.977_998_495_1 * l - 2.428_592_205_0 * m + 0.450_593_709_9 * s) as f32,
        b: (0.025_904_037_1 * l + 0.782_771_766_2 * m - 0.808_675_766_0 * s) as f32,
    }
}

fn oklab_to_linear(c: Oklab) -> (f64, f64, f64) {
    let (l, a, b) = (c.l as f64, c.a as f64, c.b as f64);
    let l_ = l + 0.396_337_777_4 * a + 0.215_803_757_3 * b;
    let m_ = l - 0.105_561_345_8 * a - 0.063_854_172_8 * b;
    let s_ = l - 0.089_484_177_5 * a - 1.291_485_548_0 * b;
    let (l3, m3, s3) = (l_ * l_ * l_, m_ * m_ * m_, s_ * s_ * s_);
    (
        4.076_741_662_1 * l3 - 3.307_711_591_3 * m3 + 0.230_969_929_2 * s3,
        -1.268_438_004_6 * l3 + 2.609_757_401_1 * m3 - 0.341_319_396_5 * s3,
        -0.004_196_086_3 * l3 - 0.703_418_614_7 * m3 + 1.707_614_701_0 * s3,
    )
}

/// OKLab to ARGB with the given alpha. Out-of-gamut colours are
/// channel-clamped (see [`gamut_map_oklch`] for a perceptual
/// mapping instead); forged/non-finite components are refused.
pub fn oklab_to_argb(color: Oklab, alpha: u8) -> Option<u32> {
    if !valid_oklab(color) {
        return None;
    }
    let (r, g, b) = oklab_to_linear(color);
    Some(argb(
        alpha,
        linear_to_srgb(r as f32) as f64,
        linear_to_srgb(g as f32) as f64,
        linear_to_srgb(b as f32) as f64,
    ))
}

/// OKLab to cylindrical OKLCh. Hue is normalised to 0..360 and
/// reported as 0 for (near-)achromatic colours.
pub fn oklab_to_oklch(color: Oklab) -> Option<Oklch> {
    if !valid_oklab(color) {
        return None;
    }
    let c = (color.a * color.a + color.b * color.b).sqrt();
    let h = if c < 1.0e-6 {
        0.0
    } else {
        let deg = color.b.atan2(color.a).to_degrees();
        if deg < 0.0 {
            deg + 360.0
        } else {
            deg
        }
    };
    Some(Oklch { l: color.l, c, h })
}

/// OKLCh to OKLab; hue wraps, forged components are refused.
pub fn oklch_to_oklab(color: Oklch) -> Option<Oklab> {
    if !valid_oklch(color) {
        return None;
    }
    let rad = (color.h as f64).rem_euclid(360.0).to_radians();
    Some(Oklab {
        l: color.l,
        a: (color.c as f64 * rad.cos()) as f32,
        b: (color.c as f64 * rad.sin()) as f32,
    })
}

/// ARGB to OKLCh (alpha ignored).
pub fn argb_to_oklch(color: u32) -> Oklch {
    oklab_to_oklch(argb_to_oklab(color)).unwrap_or(Oklch {
        l: 0.0,
        c: 0.0,
        h: 0.0,
    })
}

/// OKLCh to ARGB (channel-clamped if out of gamut).
pub fn oklch_to_argb(color: Oklch, alpha: u8) -> Option<u32> {
    oklab_to_argb(oklch_to_oklab(color)?, alpha)
}

/// DeltaEOK: Euclidean distance in OKLab (~0.02 is a typical
/// just-noticeable difference). Forged inputs yield `None`.
pub fn delta_e_ok(a: Oklab, b: Oklab) -> Option<f32> {
    if !valid_oklab(a) || !valid_oklab(b) {
        return None;
    }
    let (dl, da, db) = (a.l - b.l, a.a - b.a, a.b - b.b);
    Some((dl * dl + da * da + db * db).sqrt())
}

/// Whether an OKLCh colour lies inside the sRGB gamut (with a
/// small epsilon for boundary colours).
pub fn oklch_in_gamut(color: Oklch) -> bool {
    match oklch_to_oklab(color) {
        Some(lab) => {
            let (r, g, b) = oklab_to_linear(lab);
            [r, g, b].iter().all(|&v| (-1.0e-4..=1.0001).contains(&v))
        }
        None => false,
    }
}

/// Gamut-map an OKLCh colour by reducing chroma at constant
/// lightness/hue (bisection) until it fits sRGB. Already-in-gamut
/// colours pass through unchanged; lightness outside 0..=1 is
/// clamped first, since no chroma can save it.
pub fn gamut_map_oklch(color: Oklch) -> Option<Oklch> {
    if !valid_oklch(color) {
        return None;
    }
    let mut out = Oklch {
        l: color.l.clamp(0.0, 1.0),
        c: color.c,
        h: color.h.rem_euclid(360.0),
    };
    if oklch_in_gamut(out) {
        return Some(out);
    }
    let (mut lo, mut hi) = (0.0f32, out.c);
    for _ in 0..32 {
        let mid = 0.5 * (lo + hi);
        out.c = mid;
        if oklch_in_gamut(out) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    out.c = lo;
    Some(out)
}

/// Interpolate two OKLCh colours at `t` (clamped 0..=1) along
/// the shortest hue arc. When one end is achromatic its hue is
/// borrowed from the other end, so grey-to-red does not sweep
/// the rainbow. The result is gamut-mapped.
pub fn interpolate_oklch(a: Oklch, b: Oklch, t: f32) -> Option<Oklch> {
    if !valid_oklch(a) || !valid_oklch(b) || !t.is_finite() {
        return None;
    }
    let t = t.clamp(0.0, 1.0);
    let (mut ha, mut hb) = (a.h.rem_euclid(360.0), b.h.rem_euclid(360.0));
    if a.c < 1.0e-4 {
        ha = hb;
    }
    if b.c < 1.0e-4 {
        hb = ha;
    }
    let mut dh = hb - ha;
    if dh > 180.0 {
        dh -= 360.0;
    } else if dh < -180.0 {
        dh += 360.0;
    }
    gamut_map_oklch(Oklch {
        l: a.l + (b.l - a.l) * t,
        c: a.c + (b.c - a.c) * t,
        h: ha + dh * t,
    })
}

/// A perceptual gradient between two ARGB colours through
/// OKLCh, `steps` long (2..=[`MAX_GRADIENT_STEPS`]), alpha
/// interpolated linearly. Endpoints reproduce the inputs.
pub fn perceptual_gradient(from: u32, to: u32, steps: usize) -> Option<Vec<u32>> {
    if !(2..=MAX_GRADIENT_STEPS).contains(&steps) {
        return None;
    }
    let (a, b) = (argb_to_oklch(from), argb_to_oklch(to));
    let (aa, ba) = (channels(from).0 as f32, channels(to).0 as f32);
    let mut out = Vec::with_capacity(steps);
    for i in 0..steps {
        let t = i as f32 / (steps - 1) as f32;
        let mixed = interpolate_oklch(a, b, t)?;
        let alpha = (aa + (ba - aa) * t).round().clamp(0.0, 255.0) as u8;
        out.push(oklch_to_argb(mixed, alpha)?);
    }
    // Pin the endpoints exactly; the round trip can drift by 1.
    out[0] = from;
    out[steps - 1] = to;
    Some(out)
}

/// ARGB to CIE XYZ (D65, Y of white = 1).
pub fn argb_to_xyz(color: u32) -> Xyz {
    let (r, g, b) = linear_rgb(color);
    Xyz {
        x: (0.412_390_799_3 * r + 0.357_584_339_5 * g + 0.180_480_788_4 * b) as f32,
        y: (0.212_639_005_9 * r + 0.715_168_678_8 * g + 0.072_192_315_4 * b) as f32,
        z: (0.019_330_818_7 * r + 0.119_194_779_8 * g + 0.950_532_152_2 * b) as f32,
    }
}

/// CIE XYZ (D65) to ARGB, channel-clamped; forged XYZ refused.
pub fn xyz_to_argb(color: Xyz, alpha: u8) -> Option<u32> {
    if !valid_xyz(color) {
        return None;
    }
    let (x, y, z) = (color.x as f64, color.y as f64, color.z as f64);
    let r = 3.240_454_2 * x - 1.537_138_5 * y - 0.498_531_4 * z;
    let g = -0.969_266_0 * x + 1.876_010_8 * y + 0.041_556_0 * z;
    let b = 0.055_643_4 * x - 0.204_025_9 * y + 1.057_225_2 * z;
    Some(argb(
        alpha,
        linear_to_srgb(r as f32) as f64,
        linear_to_srgb(g as f32) as f64,
        linear_to_srgb(b as f32) as f64,
    ))
}

/// XYZ to CIE Lab relative to `white`.
pub fn xyz_to_lab(color: Xyz, white: WhitePoint) -> Option<Lab> {
    if !valid_xyz(color) {
        return None;
    }
    let w = white.xyz();
    let f = |t: f64| {
        if t > 0.008_856 {
            t.cbrt()
        } else {
            7.787 * t + 16.0 / 116.0
        }
    };
    let fx = f(color.x as f64 / w.x as f64);
    let fy = f(color.y as f64 / w.y as f64);
    let fz = f(color.z as f64 / w.z as f64);
    Some(Lab {
        l: (116.0 * fy - 16.0) as f32,
        a: (500.0 * (fx - fy)) as f32,
        b: (200.0 * (fy - fz)) as f32,
    })
}

/// CIE Lab (relative to `white`) back to XYZ.
pub fn lab_to_xyz(color: Lab, white: WhitePoint) -> Option<Xyz> {
    if !valid_lab(color) {
        return None;
    }
    let w = white.xyz();
    let fy = (color.l as f64 + 16.0) / 116.0;
    let fx = fy + color.a as f64 / 500.0;
    let fz = fy - color.b as f64 / 200.0;
    let inv = |t: f64| {
        if t > 0.206_893 {
            t * t * t
        } else {
            (t - 16.0 / 116.0) / 7.787
        }
    };
    Some(Xyz {
        x: (inv(fx) * w.x as f64) as f32,
        y: (inv(fy) * w.y as f64) as f32,
        z: (inv(fz) * w.z as f64) as f32,
    })
}

/// Bradford chromatic adaptation of an XYZ colour from one
/// illuminant to another (the transform ICC profiles use).
pub fn bradford_adapt(color: Xyz, from: WhitePoint, to: WhitePoint) -> Option<Xyz> {
    if !valid_xyz(color) {
        return None;
    }
    if from == to {
        return Some(color);
    }
    // Bradford cone-response matrix and its inverse.
    const M: [[f64; 3]; 3] = [
        [0.8951, 0.2664, -0.1614],
        [-0.7502, 1.7135, 0.0367],
        [0.0389, -0.0685, 1.0296],
    ];
    const MINV: [[f64; 3]; 3] = [
        [0.986_992_9, -0.147_054_3, 0.159_962_7],
        [0.432_305_3, 0.518_360_3, 0.049_291_2],
        [-0.008_528_7, 0.040_042_8, 0.968_486_7],
    ];
    let apply = |m: [[f64; 3]; 3], v: [f64; 3]| {
        [
            m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
            m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
            m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
        ]
    };
    let (wf, wt) = (from.xyz(), to.xyz());
    let cone_from = apply(M, [wf.x as f64, wf.y as f64, wf.z as f64]);
    let cone_to = apply(M, [wt.x as f64, wt.y as f64, wt.z as f64]);
    if cone_from.iter().any(|v| v.abs() < 1.0e-9) {
        return None;
    }
    let mut cone = apply(M, [color.x as f64, color.y as f64, color.z as f64]);
    for i in 0..3 {
        cone[i] *= cone_to[i] / cone_from[i];
    }
    let out = apply(MINV, cone);
    let xyz = Xyz {
        x: out[0] as f32,
        y: out[1] as f32,
        z: out[2] as f32,
    };
    valid_xyz(xyz).then_some(xyz)
}

/// Von Kries white balance: adapt every pixel of `canvas` from
/// illuminant `from` to `to` (Bradford in XYZ). Alpha preserved.
pub fn white_balance(canvas: &Canvas, from: WhitePoint, to: WhitePoint) -> Option<Canvas> {
    let (w, h) = valid_canvas(canvas)?;
    let mut pixels = Vec::with_capacity(w * h);
    for &px in &canvas.pixels {
        let adapted = bradford_adapt(argb_to_xyz(px), from, to)?;
        pixels.push(xyz_to_argb(adapted, channels(px).0)?);
    }
    Canvas::from_pixels(canvas.width, canvas.height, pixels)
}

/// CIE94 colour difference. `graphic_arts` selects the graphic
/// arts weighting (kL=1, K1=0.045, K2=0.015); otherwise textiles
/// (kL=2, K1=0.048, K2=0.014). Asymmetric: `reference` first.
pub fn delta_e_94(reference: Lab, sample: Lab, graphic_arts: bool) -> Option<f32> {
    if !valid_lab(reference) || !valid_lab(sample) {
        return None;
    }
    let (kl, k1, k2) = if graphic_arts {
        (1.0f64, 0.045, 0.015)
    } else {
        (2.0, 0.048, 0.014)
    };
    let dl = reference.l as f64 - sample.l as f64;
    let c1 = ((reference.a as f64).powi(2) + (reference.b as f64).powi(2)).sqrt();
    let c2 = ((sample.a as f64).powi(2) + (sample.b as f64).powi(2)).sqrt();
    let dc = c1 - c2;
    let da = reference.a as f64 - sample.a as f64;
    let db = reference.b as f64 - sample.b as f64;
    let dh2 = (da * da + db * db - dc * dc).max(0.0);
    let sl = 1.0;
    let sc = 1.0 + k1 * c1;
    let sh = 1.0 + k2 * c1;
    Some(((dl / (kl * sl)).powi(2) + (dc / sc).powi(2) + dh2 / (sh * sh)).sqrt() as f32)
}

/// CMC(l:c) colour difference, the textile/print acceptability
/// metric. `lightness_weight` is `l` (2.0 for acceptability,
/// 1.0 for perceptibility) with `c = 1`. Asymmetric.
pub fn delta_e_cmc(reference: Lab, sample: Lab, lightness_weight: f32) -> Option<f32> {
    if !valid_lab(reference) || !valid_lab(sample) || !lightness_weight.is_finite() {
        return None;
    }
    let lw = (lightness_weight as f64).clamp(0.1, 10.0);
    let (l1, a1, b1) = (reference.l as f64, reference.a as f64, reference.b as f64);
    let (l2, a2, b2) = (sample.l as f64, sample.a as f64, sample.b as f64);
    let c1 = (a1 * a1 + b1 * b1).sqrt();
    let c2 = (a2 * a2 + b2 * b2).sqrt();
    let dl = l1 - l2;
    let dc = c1 - c2;
    let dh2 = ((a1 - a2).powi(2) + (b1 - b2).powi(2) - dc * dc).max(0.0);
    let sl = if l1 < 16.0 {
        0.511
    } else {
        0.040_975 * l1 / (1.0 + 0.017_65 * l1)
    };
    let sc = 0.0638 * c1 / (1.0 + 0.0131 * c1) + 0.638;
    let h1 = b1.atan2(a1).to_degrees().rem_euclid(360.0);
    let f = (c1.powi(4) / (c1.powi(4) + 1900.0)).sqrt();
    let t = if (164.0..=345.0).contains(&h1) {
        0.56 + (0.2 * (h1 + 168.0).to_radians().cos()).abs()
    } else {
        0.36 + (0.4 * (h1 + 35.0).to_radians().cos()).abs()
    };
    let sh = sc * (f * t + 1.0 - f);
    Some(((dl / (lw * sl)).powi(2) + (dc / sc).powi(2) + dh2 / (sh * sh)).sqrt() as f32)
}

/// Approximate sRGB colour of a black-body radiator at `kelvin`
/// (1000..=40000 K, Tanner Helland's fit). Refused outside.
pub fn cct_to_argb(kelvin: f32) -> Option<u32> {
    if !kelvin.is_finite() || !(1000.0..=40_000.0).contains(&kelvin) {
        return None;
    }
    let t = kelvin as f64 / 100.0;
    let r = if t <= 66.0 {
        255.0
    } else {
        329.698_727_446 * (t - 60.0).powf(-0.133_204_759_2)
    };
    let g = if t <= 66.0 {
        99.470_802_586_1 * t.ln() - 161.119_568_166_1
    } else {
        288.122_169_528_3 * (t - 60.0).powf(-0.075_514_849_2)
    };
    let b = if t >= 66.0 {
        255.0
    } else if t <= 19.0 {
        0.0
    } else {
        138.517_731_223_1 * (t - 10.0).ln() - 305.044_792_730_7
    };
    Some(argb(0xff, r / 255.0, g / 255.0, b / 255.0))
}

/// Estimate correlated colour temperature of a colour via its
/// CIE xy chromaticity and McCamy's approximation. Meaningful
/// only for near-Planckian colours; still returns a number for
/// others (clamped to 1000..=40000), `None` for black.
pub fn argb_to_cct(color: u32) -> Option<f32> {
    let xyz = argb_to_xyz(color);
    let sum = xyz.x + xyz.y + xyz.z;
    if sum <= 1.0e-6 {
        return None;
    }
    let (x, y) = (xyz.x as f64 / sum as f64, xyz.y as f64 / sum as f64);
    let n = (x - 0.3320) / (0.1858 - y);
    let cct = 449.0 * n.powi(3) + 3525.0 * n.powi(2) + 6823.3 * n + 5520.33;
    if cct.is_finite() {
        Some((cct as f32).clamp(1000.0, 40_000.0))
    } else {
        None
    }
}

/// Whole-canvas perceptual colour summary (read-only).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PerceptualReport {
    /// Mean OKLab over opaque-ish pixels (alpha >= 128).
    pub mean: Oklab,
    /// Mean OKLCh chroma.
    pub mean_chroma: f32,
    /// Standard deviation of OKLab lightness.
    pub lightness_std: f32,
    /// Fraction of counted pixels that are near-achromatic
    /// (chroma < 0.02).
    pub achromatic_fraction: f32,
    /// 12-bin hue histogram (30-degree bins) over chromatic
    /// pixels, as fractions summing to ~1 (all zero if none).
    pub hue_histogram: [f32; 12],
    /// Pixels counted (alpha >= 128).
    pub counted: usize,
}

/// Perceptual colour report for a canvas; `None` if the canvas
/// is inconsistent/oversized or has no counted pixels.
pub fn perceptual_report(canvas: &Canvas) -> Option<PerceptualReport> {
    valid_canvas(canvas)?;
    let (mut sl, mut sa, mut sb, mut sl2, mut sc) = (0f64, 0f64, 0f64, 0f64, 0f64);
    let mut hist = [0usize; 12];
    let (mut counted, mut achromatic, mut chromatic) = (0usize, 0usize, 0usize);
    for &px in &canvas.pixels {
        if channels(px).0 < 128 {
            continue;
        }
        let lab = argb_to_oklab(px);
        let lch = oklab_to_oklch(lab)?;
        sl += lab.l as f64;
        sa += lab.a as f64;
        sb += lab.b as f64;
        sl2 += (lab.l as f64).powi(2);
        sc += lch.c as f64;
        counted += 1;
        if lch.c < 0.02 {
            achromatic += 1;
        } else {
            chromatic += 1;
            let bin = ((lch.h / 30.0) as usize).min(11);
            hist[bin] += 1;
        }
    }
    if counted == 0 {
        return None;
    }
    let n = counted as f64;
    let mean_l = sl / n;
    let var = (sl2 / n - mean_l * mean_l).max(0.0);
    let mut hue_histogram = [0f32; 12];
    if chromatic > 0 {
        for i in 0..12 {
            hue_histogram[i] = hist[i] as f32 / chromatic as f32;
        }
    }
    Some(PerceptualReport {
        mean: Oklab {
            l: mean_l as f32,
            a: (sa / n) as f32,
            b: (sb / n) as f32,
        },
        mean_chroma: (sc / n) as f32,
        lightness_std: var.sqrt() as f32,
        achromatic_fraction: achromatic as f32 / counted as f32,
        hue_histogram,
        counted,
    })
}

// ---------------------------------------------------------------------
// Image forensics: noise, blockiness, ELA, copy-move, double quant
// ---------------------------------------------------------------------

fn luma_field(canvas: &Canvas) -> Vec<f32> {
    canvas.pixels.iter().map(|&p| luma(p)).collect()
}

/// High-pass noise residual: luma minus the mean of its 8
/// neighbours (edge-clamped), one value per pixel in row order.
/// Sensor noise lives here; smooth artwork is near zero.
pub fn noise_residual(canvas: &Canvas) -> Option<Vec<f32>> {
    let (w, h) = valid_canvas(canvas)?;
    let field = luma_field(canvas);
    let mut out = vec![0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            let mut sum = 0f32;
            let mut n = 0f32;
            for dy in -1i32..=1 {
                for dx in -1i32..=1 {
                    if dx == 0 && dy == 0 {
                        continue;
                    }
                    let nx = (x as i32 + dx).clamp(0, w as i32 - 1) as usize;
                    let ny = (y as i32 + dy).clamp(0, h as i32 - 1) as usize;
                    sum += field[ny * w + nx];
                    n += 1.0;
                }
            }
            out[y * w + x] = field[y * w + x] - sum / n;
        }
    }
    Some(out)
}

/// Per-block noise statistics over a grid of `block`x`block`
/// tiles (partial edge tiles included).
#[derive(Clone, Debug, PartialEq)]
pub struct NoiseReport {
    /// Tile side used.
    pub block: u32,
    /// Tiles across / down.
    pub cols: usize,
    pub rows: usize,
    /// Residual standard deviation per tile, row-major.
    pub tile_std: Vec<f32>,
    /// Median tile std (robust host-noise estimate).
    pub median_std: f32,
    /// Largest |z| of tile std vs the median/MAD spread.
    pub max_abs_z: f32,
    /// Tile index (row-major) of that largest deviation.
    pub worst_tile: usize,
    /// Fraction of tiles with |z| > 3.5.
    pub outlier_fraction: f32,
}

fn median(sorted: &[f32]) -> f32 {
    if sorted.is_empty() {
        return 0.0;
    }
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        0.5 * (sorted[mid - 1] + sorted[mid])
    }
}

/// Noise-inconsistency report: tiles whose residual std deviates
/// strongly from the image-wide median are splice candidates.
/// Flat tiles (std ~ 0) in a noisy image also score high; read
/// `tile_std` alongside the z-scores, this is a signal, not a
/// verdict. `block` is 4..=[`MAX_FORENSIC_BLOCK`].
pub fn noise_report(canvas: &Canvas, block: u32) -> Option<NoiseReport> {
    let (w, h) = valid_canvas(canvas)?;
    if !(4..=MAX_FORENSIC_BLOCK).contains(&block) {
        return None;
    }
    let residual = noise_residual(canvas)?;
    let b = block as usize;
    let cols = w.div_ceil(b);
    let rows = h.div_ceil(b);
    if !work_ok(&[cols, rows, b, b]) {
        return None;
    }
    let mut tile_std = Vec::with_capacity(cols * rows);
    for ty in 0..rows {
        for tx in 0..cols {
            let (x0, y0) = (tx * b, ty * b);
            let (x1, y1) = ((x0 + b).min(w), (y0 + b).min(h));
            let mut vals = Vec::with_capacity((x1 - x0) * (y1 - y0));
            for y in y0..y1 {
                for x in x0..x1 {
                    vals.push(residual[y * w + x]);
                }
            }
            let n = vals.len() as f32;
            let mean = vals.iter().sum::<f32>() / n;
            let var = vals.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / n;
            tile_std.push(var.sqrt());
        }
    }
    let mut sorted = tile_std.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let med = median(&sorted);
    let mut devs: Vec<f32> = tile_std.iter().map(|v| (v - med).abs()).collect();
    devs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    // MAD scaled to a sigma estimate; floor avoids div-by-zero
    // blowups on perfectly uniform images.
    let sigma = (1.4826 * median(&devs)).max(1.0e-3);
    let (mut max_abs_z, mut worst_tile, mut outliers) = (0f32, 0usize, 0usize);
    for (i, &v) in tile_std.iter().enumerate() {
        let z = ((v - med) / sigma).abs();
        if z > max_abs_z {
            max_abs_z = z;
            worst_tile = i;
        }
        if z > 3.5 {
            outliers += 1;
        }
    }
    Some(NoiseReport {
        block,
        cols,
        rows,
        outlier_fraction: outliers as f32 / tile_std.len().max(1) as f32,
        tile_std,
        median_std: med,
        max_abs_z,
        worst_tile,
    })
}

/// Render a [`NoiseReport`]'s tile z-scores as a heat canvas
/// (black = consistent, red = outlier), one pixel per tile
/// scaled up by `scale` (1..=64). Forged reports are refused:
/// tile count must match cols*rows and values must be finite.
pub fn noise_heat_canvas(report: &NoiseReport, scale: u32) -> Option<Canvas> {
    if report.cols == 0
        || report.rows == 0
        || report.cols > 4096
        || report.rows > 4096
        || !(1..=64).contains(&scale)
        || report.tile_std.len() != report.cols.checked_mul(report.rows)?
        || !report.median_std.is_finite()
        || report.tile_std.iter().any(|v| !v.is_finite() || *v < 0.0)
    {
        return None;
    }
    let w = report.cols.checked_mul(scale as usize)?;
    let h = report.rows.checked_mul(scale as usize)?;
    // Output pixel product cap: each side was checked
    // against the pixel cap separately, so a 5000x4000
    // sheet (20M pixels) passed (proof round 13).
    if !work_ok(&[w, h])
        || w > MAX_LEAP18_PIXELS
        || h > MAX_LEAP18_PIXELS
        || w.checked_mul(h).map_or(true, |px| px > MAX_LEAP18_PIXELS)
    {
        return None;
    }
    let mut sorted = report.tile_std.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let med = median(&sorted);
    let mut devs: Vec<f32> = report.tile_std.iter().map(|v| (v - med).abs()).collect();
    devs.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let sigma = (1.4826 * median(&devs)).max(1.0e-3);
    let mut pixels = vec![0xff00_0000u32; w * h];
    for ty in 0..report.rows {
        for tx in 0..report.cols {
            let z = ((report.tile_std[ty * report.cols + tx] - med) / sigma).abs();
            let heat = (z / 6.0).clamp(0.0, 1.0);
            let color = argb(0xff, heat as f64, (heat * 0.35) as f64, 0.0);
            for dy in 0..scale as usize {
                for dx in 0..scale as usize {
                    pixels[(ty * scale as usize + dy) * w + tx * scale as usize + dx] = color;
                }
            }
        }
    }
    Canvas::from_pixels(w as u32, h as u32, pixels)
}

/// JPEG blockiness summary.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BlockinessReport {
    /// Mean |luma step| across vertical/horizontal 8-pixel
    /// block boundaries.
    pub boundary_step: f32,
    /// Mean |luma step| at non-boundary adjacencies.
    pub interior_step: f32,
    /// boundary / interior; ~1 for never-JPEGged content,
    /// clearly above 1 after block DCT compression (the more
    /// so at low quality). 1.0 when both are zero.
    pub ratio: f32,
}

/// Measure 8x8-grid blockiness. Needs at least 16x16 to have
/// both boundary and interior samples.
pub fn blockiness_report(canvas: &Canvas) -> Option<BlockinessReport> {
    let (w, h) = valid_canvas(canvas)?;
    if w < 16 || h < 16 {
        return None;
    }
    let field = luma_field(canvas);
    let (mut bsum, mut bn, mut isum, mut in_) = (0f64, 0u64, 0f64, 0u64);
    for y in 0..h {
        for x in 1..w {
            let step = (field[y * w + x] - field[y * w + x - 1]).abs() as f64;
            if x % 8 == 0 {
                bsum += step;
                bn += 1;
            } else {
                isum += step;
                in_ += 1;
            }
        }
    }
    for y in 1..h {
        for x in 0..w {
            let step = (field[y * w + x] - field[(y - 1) * w + x]).abs() as f64;
            if y % 8 == 0 {
                bsum += step;
                bn += 1;
            } else {
                isum += step;
                in_ += 1;
            }
        }
    }
    if bn == 0 || in_ == 0 {
        return None;
    }
    let boundary = (bsum / bn as f64) as f32;
    let interior = (isum / in_ as f64) as f32;
    let ratio = if interior > 1.0e-6 {
        boundary / interior
    } else if boundary > 1.0e-6 {
        f32::INFINITY.min(1.0e6)
    } else {
        1.0
    };
    Some(BlockinessReport {
        boundary_step: boundary,
        interior_step: interior,
        ratio,
    })
}

/// Error-level analysis: recompress luma through the Leap-14
/// 8x8 DCT quantiser at `quality` (1..=100) and return the
/// amplified absolute difference as a canvas plus its mean.
/// Regions compressed at a different quality than the rest of
/// the image light up. Only full 8x8 blocks are analysed;
/// the remainder strip is black.
pub fn error_level_canvas(canvas: &Canvas, quality: u32, amplify: f32) -> Option<(Canvas, f32)> {
    let (w, h) = valid_canvas(canvas)?;
    if !(1..=100).contains(&quality) || !amplify.is_finite() {
        return None;
    }
    let amplify = amplify.clamp(1.0, 256.0);
    let (round_trip, _) = crate::leap14::dct_round_trip(canvas, quality)?;
    if round_trip.width != canvas.width || round_trip.height != canvas.height {
        return None;
    }
    let mut pixels = vec![0xff00_0000u32; w * h];
    let mut total = 0f64;
    for i in 0..w * h {
        let d = (luma(canvas.pixels[i]) - luma(round_trip.pixels[i])).abs();
        total += d as f64;
        let v = (d * amplify / 255.0).clamp(0.0, 1.0);
        pixels[i] = argb(0xff, v as f64, v as f64, v as f64);
    }
    let mean = (total / (w * h) as f64) as f32;
    Some((
        Canvas::from_pixels(canvas.width, canvas.height, pixels)?,
        mean,
    ))
}

/// One detected copy-move pair: two block origins whose content
/// matches within tolerance.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CopyMovePair {
    pub a: (u32, u32),
    pub b: (u32, u32),
    /// Block side.
    pub block: u32,
    /// Mean squared luma difference over the block (0 = exact).
    pub mse: f32,
}

/// Copy-move (clone) detection: slide `block`x`block` windows
/// on a `stride` grid, bucket them by a quantised
/// mean-normalised signature (4x4 sub-means, so mild re-encoding
/// noise still buckets together), then verify candidate pairs
/// by exact MSE against `max_mse`. Pairs closer than one block
/// are ignored (trivial self-overlap), flat blocks are skipped
/// (every sky matches every sky), output is sorted and capped
/// at [`MAX_COPY_MOVE_PAIRS`]. Work is product-capped: the
/// candidate-pair count is checked before verification.
pub fn copy_move_detect(
    canvas: &Canvas,
    block: u32,
    stride: u32,
    max_mse: f32,
) -> Option<Vec<CopyMovePair>> {
    let (w, h) = valid_canvas(canvas)?;
    if !(8..=MAX_FORENSIC_BLOCK).contains(&block)
        || stride == 0
        || stride > block
        || !max_mse.is_finite()
        || max_mse < 0.0
    {
        return None;
    }
    let (b, s) = (block as usize, stride as usize);
    if w < b || h < b {
        return Some(Vec::new());
    }
    let cols = (w - b) / s + 1;
    let rows = (h - b) / s + 1;
    if cols
        .checked_mul(rows)
        .is_none_or(|n| n > MAX_COPY_MOVE_WINDOWS)
        || !work_ok(&[cols, rows, b, b])
    {
        return None;
    }
    let field = luma_field(canvas);
    let signature = |x0: usize, y0: usize| -> Option<[i32; 16]> {
        // 4x4 sub-block means, mean-normalised and quantised to
        // steps of 4 luma units.
        let sub = b / 4;
        if sub == 0 {
            return None;
        }
        let mut means = [0f32; 16];
        for sy in 0..4 {
            for sx in 0..4 {
                let mut sum = 0f32;
                for y in 0..sub {
                    for x in 0..sub {
                        sum += field[(y0 + sy * sub + y) * w + x0 + sx * sub + x];
                    }
                }
                means[sy * 4 + sx] = sum / (sub * sub) as f32;
            }
        }
        let mean = means.iter().sum::<f32>() / 16.0;
        let spread = means.iter().map(|m| (m - mean).abs()).fold(0f32, f32::max);
        if spread < 6.0 {
            return None; // flat block: no forensic value
        }
        let mut sig = [0i32; 16];
        for (slot, m) in sig.iter_mut().zip(means.iter()) {
            *slot = ((m - mean) / 4.0).round() as i32;
        }
        Some(sig)
    };
    let mut buckets: HashMap<[i32; 16], Vec<(usize, usize)>> = HashMap::new();
    for gy in 0..rows {
        for gx in 0..cols {
            let (x, y) = (gx * s, gy * s);
            if let Some(sig) = signature(x, y) {
                buckets.entry(sig).or_default().push((x, y));
            }
        }
    }
    // Product cap on verification work before doing any of it.
    let mut candidate_pairs: usize = 0;
    for members in buckets.values() {
        let n = members.len();
        candidate_pairs = candidate_pairs.checked_add(n.checked_mul(n.saturating_sub(1))? / 2)?;
    }
    if !work_ok(&[candidate_pairs.max(1), b, b]) {
        return None;
    }
    let mut out: Vec<CopyMovePair> = Vec::new();
    let mut keys: Vec<&[i32; 16]> = buckets.keys().collect();
    keys.sort();
    for key in keys {
        let members = &buckets[key];
        for i in 0..members.len() {
            for j in (i + 1)..members.len() {
                let (ax, ay) = members[i];
                let (bx, by) = members[j];
                if ax.abs_diff(bx) < b && ay.abs_diff(by) < b {
                    continue;
                }
                let mut sse = 0f64;
                for y in 0..b {
                    for x in 0..b {
                        let d = field[(ay + y) * w + ax + x] as f64
                            - field[(by + y) * w + bx + x] as f64;
                        sse += d * d;
                    }
                }
                let mse = (sse / (b * b) as f64) as f32;
                if mse <= max_mse {
                    out.push(CopyMovePair {
                        a: (ax as u32, ay as u32),
                        b: (bx as u32, by as u32),
                        block,
                        mse,
                    });
                    if out.len() >= MAX_COPY_MOVE_PAIRS {
                        out.sort_by(|p, q| (p.a, p.b).cmp(&(q.a, q.b)));
                        return Some(out);
                    }
                }
            }
        }
    }
    out.sort_by(|p, q| (p.a, p.b).cmp(&(q.a, q.b)));
    Some(out)
}

/// Double-quantisation comb score in 0..=1: histogram the
/// quantised AC DCT coefficients (quality-75 table) over all
/// 8x8 blocks and measure how strongly the histogram is combed
/// (periodic gaps), the classic fingerprint of an image that
/// was JPEG-compressed twice at different qualities. A single
/// compression at a similar quality also combs somewhat; treat
/// as a signal. `None` below 16x16.
pub fn double_quantization_score(canvas: &Canvas) -> Option<f32> {
    let (w, h) = valid_canvas(canvas)?;
    if w < 16 || h < 16 {
        return None;
    }
    let field = luma_field(canvas);
    // JPEG luminance base table scaled to quality 75, inlined
    // via leap14's scaler over the standard table.
    const BASE: [u16; 64] = [
        16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69,
        56, 14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81,
        104, 113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
    ];
    let table = crate::leap14::scaled_quant_table(&BASE, 75);
    // Histogram of quantised coefficients in -32..=32.
    let mut hist = [0u64; 65];
    let mut total = 0u64;
    for by in (0..h - 7).step_by(8) {
        for bx in (0..w - 7).step_by(8) {
            let mut block = [0f64; 64];
            for y in 0..8 {
                for x in 0..8 {
                    block[y * 8 + x] = field[(by + y) * w + bx + x] as f64 - 128.0;
                }
            }
            let coeffs = crate::leap14::dct_2d_8x8(&block);
            let quant = crate::leap14::quantize_block(&coeffs, &table);
            for (i, &q) in quant.iter().enumerate() {
                if i == 0 {
                    continue; // DC
                }
                if (-32..=32).contains(&q) {
                    hist[(q + 32) as usize] += 1;
                    total += 1;
                }
            }
        }
    }
    if total < 256 {
        return None;
    }
    // Comb strength: mean absolute second difference of the
    // log-histogram, normalised. A smooth (single-quantisation
    // or never-quantised) histogram scores low.
    // The zero bin (index 32) is excluded (proof round
    // 12): a flat canvas puts every AC coefficient there,
    // and its log-histogram second difference scored
    // maximum suspicion for the least suspicious image
    // possible. Too few occupied non-zero bins is no
    // evidence (score 0), not a comb.
    let occupied = hist
        .iter()
        .enumerate()
        .filter(|(i, &c)| *i != 32 && c > 0)
        .count();
    if occupied < 8 {
        return Some(0.0);
    }
    let logs: Vec<f64> = hist.iter().map(|&c| (c as f64 + 1.0).ln()).collect();
    let mut acc = 0f64;
    let mut n = 0usize;
    for i in 1..64 {
        if i != 32 && hist[i] > 0 {
            acc += (logs[i - 1] - 2.0 * logs[i] + logs[i + 1]).abs();
            n += 1;
        }
    }
    if n == 0 {
        return Some(0.0);
    }
    Some(((acc / n as f64) / 1.5).clamp(0.0, 1.0) as f32)
}

/// Combined forensic audit (read-only summary).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ForensicReport {
    /// Noise tile outlier fraction and worst |z| (16px tiles).
    pub noise_outlier_fraction: f32,
    pub noise_max_abs_z: f32,
    /// JPEG blockiness ratio (1.0 = no grid evidence).
    pub blockiness_ratio: f32,
    /// Mean error level at quality 90, luma units.
    pub error_level_mean: f32,
    /// Copy-move pairs found (16px blocks, stride 8, MSE <= 25).
    pub copy_move_pairs: usize,
    /// Double-quantisation comb score 0..=1.
    pub double_quant_score: f32,
    /// Heuristic suspicion 0..=1 combining the signals. A
    /// triage aid only: clean but heavily processed images can
    /// score, and careful forgeries can score near zero.
    pub suspicion: f32,
}

/// Run the forensic audit suite over a canvas. Small canvases
/// (< 32x32) yield `None` rather than noise dressed as signal.
pub fn forensic_report(canvas: &Canvas) -> Option<ForensicReport> {
    let (w, h) = valid_canvas(canvas)?;
    if w < 32 || h < 32 {
        return None;
    }
    let noise = noise_report(canvas, 16)?;
    let blockiness = blockiness_report(canvas)?;
    let (_, ela_mean) = error_level_canvas(canvas, 90, 1.0)?;
    let pairs = copy_move_detect(canvas, 16, 8, 25.0)?;
    let dq = double_quantization_score(canvas)?;
    let suspicion = suspicion_from(noise.outlier_fraction, blockiness.ratio, pairs.len(), dq);
    Some(ForensicReport {
        noise_outlier_fraction: noise.outlier_fraction,
        noise_max_abs_z: noise.max_abs_z,
        blockiness_ratio: blockiness.ratio,
        error_level_mean: ela_mean,
        copy_move_pairs: pairs.len(),
        double_quant_score: dq,
        suspicion,
    })
}

fn suspicion_from(
    noise_outlier_fraction: f32,
    blockiness_ratio: f32,
    copy_move_pairs: usize,
    double_quant_score: f32,
) -> f32 {
    (0.30 * noise_outlier_fraction.clamp(0.0, 1.0)
        + 0.20 * ((blockiness_ratio - 1.0) / 1.5).clamp(0.0, 1.0)
        + 0.25 * (copy_move_pairs as f32 / 8.0).clamp(0.0, 1.0)
        + 0.25 * double_quant_score.clamp(0.0, 1.0))
    .clamp(0.0, 1.0)
}

/// Validate a (possibly forged) [`ForensicReport`] and return
/// its suspicion if every field is in range and the stored
/// suspicion is the value its own signals produce (proof
/// round 12: the derived score was trusted, so zero
/// signals with suspicion 1.0 validated).
pub fn forensic_suspicion(report: &ForensicReport) -> Option<f32> {
    let ok = report.noise_outlier_fraction.is_finite()
        && (0.0..=1.0).contains(&report.noise_outlier_fraction)
        && report.noise_max_abs_z.is_finite()
        && report.noise_max_abs_z >= 0.0
        && report.blockiness_ratio.is_finite()
        && report.blockiness_ratio >= 0.0
        && report.error_level_mean.is_finite()
        && report.error_level_mean >= 0.0
        && report.copy_move_pairs <= MAX_COPY_MOVE_PAIRS
        && (0.0..=1.0).contains(&report.double_quant_score)
        && (0.0..=1.0).contains(&report.suspicion)
        && (suspicion_from(
            report.noise_outlier_fraction,
            report.blockiness_ratio,
            report.copy_move_pairs,
            report.double_quant_score,
        ) - report.suspicion)
            .abs()
            <= 1.0e-6;
    ok.then_some(report.suspicion)
}

// ---------------------------------------------------------------------
// Animation timelines: easing, keyframe tracks, motion paths
// ---------------------------------------------------------------------

/// Easing curves for keyframe segments. `apply` maps segment
/// progress 0..=1 to eased progress; back/elastic may overshoot
/// outside 0..=1 mid-curve (that is their point), endpoints are
/// always exact.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Easing {
    Linear,
    QuadIn,
    QuadOut,
    QuadInOut,
    CubicIn,
    CubicOut,
    CubicInOut,
    QuartIn,
    QuartOut,
    QuartInOut,
    SineIn,
    SineOut,
    SineInOut,
    ExpoIn,
    ExpoOut,
    ExpoInOut,
    CircIn,
    CircOut,
    CircInOut,
    BackIn,
    BackOut,
    BackInOut,
    ElasticIn,
    ElasticOut,
    ElasticInOut,
    BounceIn,
    BounceOut,
    BounceInOut,
    /// Hold each of `n` equal steps (n clamped 1..=1024),
    /// jumping at step ends (`jump-end`, the CSS default).
    Steps(u32),
    /// CSS cubic-bezier(x1, y1, x2, y2); x must lie in 0..=1
    /// for the curve to be a function, y may overshoot.
    CubicBezier(f32, f32, f32, f32),
}

fn bounce_out(t: f32) -> f32 {
    const N1: f32 = 7.5625;
    const D1: f32 = 2.75;
    if t < 1.0 / D1 {
        N1 * t * t
    } else if t < 2.0 / D1 {
        let t = t - 1.5 / D1;
        N1 * t * t + 0.75
    } else if t < 2.5 / D1 {
        let t = t - 2.25 / D1;
        N1 * t * t + 0.9375
    } else {
        let t = t - 2.625 / D1;
        N1 * t * t + 0.984_375
    }
}

impl Easing {
    /// Whether the easing's parameters are usable (only
    /// `CubicBezier`/`Steps` can be forged into nonsense).
    pub fn is_valid(self) -> bool {
        match self {
            Easing::Steps(n) => (1..=1024).contains(&n),
            Easing::CubicBezier(x1, y1, x2, y2) => {
                [x1, y1, x2, y2].iter().all(|v| v.is_finite())
                    && (0.0..=1.0).contains(&x1)
                    && (0.0..=1.0).contains(&x2)
                    && y1.abs() <= 10.0
                    && y2.abs() <= 10.0
            }
            _ => true,
        }
    }

    /// Eased progress for `t` (clamped 0..=1; non-finite t
    /// yields 0). Invalid bezier parameters fall back to linear
    /// rather than panicking — callers that care check
    /// [`Easing::is_valid`] first (track sampling does).
    pub fn apply(self, t: f32) -> f32 {
        if !t.is_finite() {
            return 0.0;
        }
        let t = t.clamp(0.0, 1.0);
        if t == 0.0 || t == 1.0 {
            // Steps jump-end still holds 0 at t=0 and reaches 1
            // only at t=1, so exact endpoints hold for all.
            return t;
        }
        const C1: f32 = 1.70158;
        const C3: f32 = C1 + 1.0;
        const C2: f32 = C1 * 1.525;
        const C4: f32 = std::f32::consts::TAU / 3.0;
        const C5: f32 = std::f32::consts::TAU / 4.5;
        match self {
            Easing::Linear => t,
            Easing::QuadIn => t * t,
            Easing::QuadOut => 1.0 - (1.0 - t) * (1.0 - t),
            Easing::QuadInOut => {
                if t < 0.5 {
                    2.0 * t * t
                } else {
                    1.0 - (-2.0 * t + 2.0).powi(2) / 2.0
                }
            }
            Easing::CubicIn => t.powi(3),
            Easing::CubicOut => 1.0 - (1.0 - t).powi(3),
            Easing::CubicInOut => {
                if t < 0.5 {
                    4.0 * t.powi(3)
                } else {
                    1.0 - (-2.0 * t + 2.0).powi(3) / 2.0
                }
            }
            Easing::QuartIn => t.powi(4),
            Easing::QuartOut => 1.0 - (1.0 - t).powi(4),
            Easing::QuartInOut => {
                if t < 0.5 {
                    8.0 * t.powi(4)
                } else {
                    1.0 - (-2.0 * t + 2.0).powi(4) / 2.0
                }
            }
            Easing::SineIn => 1.0 - (t * std::f32::consts::FRAC_PI_2).cos(),
            Easing::SineOut => (t * std::f32::consts::FRAC_PI_2).sin(),
            Easing::SineInOut => -(std::f32::consts::PI * t).cos() / 2.0 + 0.5,
            Easing::ExpoIn => 2f32.powf(10.0 * t - 10.0),
            Easing::ExpoOut => 1.0 - 2f32.powf(-10.0 * t),
            Easing::ExpoInOut => {
                if t < 0.5 {
                    2f32.powf(20.0 * t - 10.0) / 2.0
                } else {
                    (2.0 - 2f32.powf(-20.0 * t + 10.0)) / 2.0
                }
            }
            Easing::CircIn => 1.0 - (1.0 - t * t).max(0.0).sqrt(),
            Easing::CircOut => (1.0 - (t - 1.0) * (t - 1.0)).max(0.0).sqrt(),
            Easing::CircInOut => {
                if t < 0.5 {
                    (1.0 - (1.0 - (2.0 * t).powi(2)).max(0.0).sqrt()) / 2.0
                } else {
                    ((1.0 - (-2.0 * t + 2.0).powi(2)).max(0.0).sqrt() + 1.0) / 2.0
                }
            }
            Easing::BackIn => C3 * t.powi(3) - C1 * t * t,
            Easing::BackOut => 1.0 + C3 * (t - 1.0).powi(3) + C1 * (t - 1.0).powi(2),
            Easing::BackInOut => {
                if t < 0.5 {
                    ((2.0 * t).powi(2) * ((C2 + 1.0) * 2.0 * t - C2)) / 2.0
                } else {
                    ((2.0 * t - 2.0).powi(2) * ((C2 + 1.0) * (t * 2.0 - 2.0) + C2) + 2.0) / 2.0
                }
            }
            Easing::ElasticIn => -(2f32.powf(10.0 * t - 10.0) * ((t * 10.0 - 10.75) * C4).sin()),
            Easing::ElasticOut => 2f32.powf(-10.0 * t) * ((t * 10.0 - 0.75) * C4).sin() + 1.0,
            Easing::ElasticInOut => {
                if t < 0.5 {
                    -(2f32.powf(20.0 * t - 10.0) * ((20.0 * t - 11.125) * C5).sin()) / 2.0
                } else {
                    (2f32.powf(-20.0 * t + 10.0) * ((20.0 * t - 11.125) * C5).sin()) / 2.0 + 1.0
                }
            }
            Easing::BounceOut => bounce_out(t),
            Easing::BounceIn => 1.0 - bounce_out(1.0 - t),
            Easing::BounceInOut => {
                if t < 0.5 {
                    (1.0 - bounce_out(1.0 - 2.0 * t)) / 2.0
                } else {
                    (1.0 + bounce_out(2.0 * t - 1.0)) / 2.0
                }
            }
            Easing::Steps(n) => {
                let n = n.clamp(1, 1024) as f32;
                (t * n).floor() / n
            }
            Easing::CubicBezier(x1, y1, x2, y2) => {
                if !self.is_valid() {
                    return t;
                }
                cubic_bezier_ease(x1, y1, x2, y2, t)
            }
        }
    }
}

/// Solve CSS cubic-bezier easing: find the curve parameter u
/// with x(u) = t (Newton with bisection fallback, x is
/// monotonic for x1,x2 in 0..=1), then return y(u).
fn cubic_bezier_ease(x1: f32, y1: f32, x2: f32, y2: f32, t: f32) -> f32 {
    let (x1, y1, x2, y2, t) = (x1 as f64, y1 as f64, x2 as f64, y2 as f64, t as f64);
    let bez = |p1: f64, p2: f64, u: f64| {
        let v = 1.0 - u;
        3.0 * v * v * u * p1 + 3.0 * v * u * u * p2 + u * u * u
    };
    let deriv = |p1: f64, p2: f64, u: f64| {
        let v = 1.0 - u;
        3.0 * v * v * p1 + 6.0 * v * u * (p2 - p1) + 3.0 * u * u * (1.0 - p2)
    };
    let mut u = t;
    for _ in 0..8 {
        let err = bez(x1, x2, u) - t;
        if err.abs() < 1.0e-7 {
            return bez(y1, y2, u) as f32;
        }
        let d = deriv(x1, x2, u);
        if d.abs() < 1.0e-7 {
            break;
        }
        u = (u - err / d).clamp(0.0, 1.0);
    }
    let (mut lo, mut hi) = (0.0f64, 1.0f64);
    for _ in 0..48 {
        u = 0.5 * (lo + hi);
        if bez(x1, x2, u) < t {
            lo = u;
        } else {
            hi = u;
        }
    }
    bez(y1, y2, 0.5 * (lo + hi)) as f32
}

/// How a track maps times outside its key range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrackLoopMode {
    /// Clamp to the first/last key value.
    Once,
    /// Wrap around the track duration.
    Loop,
    /// Alternate forward/backward each duration.
    PingPong,
}

fn map_time(time: f32, start: f32, end: f32, mode: TrackLoopMode) -> f32 {
    let duration = end - start;
    if duration <= 0.0 {
        return start;
    }
    match mode {
        TrackLoopMode::Once => time.clamp(start, end),
        TrackLoopMode::Loop => start + (time - start).rem_euclid(duration),
        TrackLoopMode::PingPong => {
            let phase = (time - start).rem_euclid(2.0 * duration);
            if phase <= duration {
                start + phase
            } else {
                start + 2.0 * duration - phase
            }
        }
    }
}

/// One scalar keyframe: time, value, and the easing used on the
/// segment *starting* at this key.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScalarKey {
    pub time: f32,
    pub value: f32,
    pub easing: Easing,
}

/// A scalar animation track (opacity, rotation, scale, ...).
/// Keys must be strictly increasing in time; sampling
/// re-validates, so a forged track yields `None`, never a panic.
#[derive(Clone, Debug, PartialEq)]
pub struct ScalarTrack {
    pub keys: Vec<ScalarKey>,
}

impl ScalarTrack {
    /// Build a track, refusing empty/oversized/unsorted/
    /// non-finite key lists and invalid easings.
    pub fn new(keys: Vec<ScalarKey>) -> Option<Self> {
        let track = ScalarTrack { keys };
        track.validate().then_some(track)
    }

    fn validate(&self) -> bool {
        !self.keys.is_empty()
            && self.keys.len() <= MAX_KEYFRAMES
            && self.keys.iter().all(|k| {
                k.time.is_finite()
                    && k.value.is_finite()
                    && k.time.abs() <= 1.0e7
                    && k.value.abs() <= 1.0e7
                    && k.easing.is_valid()
            })
            && self.keys.windows(2).all(|w| w[1].time > w[0].time)
    }

    /// Track duration (last key time minus first; 0 for 1 key).
    pub fn duration(&self) -> Option<f32> {
        self.validate().then(|| {
            self.keys.last().map_or(0.0, |k| k.time) - self.keys.first().map_or(0.0, |k| k.time)
        })
    }

    /// Sample the track at `time` under `mode`.
    pub fn sample(&self, time: f32, mode: TrackLoopMode) -> Option<f32> {
        if !self.validate() || !time.is_finite() {
            return None;
        }
        if self.keys.len() == 1 {
            return Some(self.keys[0].value);
        }
        let (start, end) = (self.keys[0].time, self.keys[self.keys.len() - 1].time);
        let t = map_time(time, start, end, mode);
        // Binary search for the segment containing t.
        let idx = match self
            .keys
            .binary_search_by(|k| k.time.partial_cmp(&t).unwrap_or(std::cmp::Ordering::Equal))
        {
            Ok(i) => return Some(self.keys[i].value),
            Err(i) => i,
        };
        if idx == 0 {
            return Some(self.keys[0].value);
        }
        if idx >= self.keys.len() {
            return Some(self.keys[self.keys.len() - 1].value);
        }
        let (a, b) = (self.keys[idx - 1], self.keys[idx]);
        let progress = (t - a.time) / (b.time - a.time);
        Some(a.value + (b.value - a.value) * a.easing.apply(progress))
    }

    /// Sample `count` evenly spaced values across the track
    /// (inclusive ends), product-capped.
    pub fn sample_many(&self, count: usize, mode: TrackLoopMode) -> Option<Vec<f32>> {
        if count == 0 || count > MAX_GRADIENT_STEPS || !work_ok(&[count, self.keys.len().max(1)]) {
            return None;
        }
        let duration = self.duration()?;
        let start = self.keys.first()?.time;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let t = if count == 1 {
                start
            } else {
                start + duration * i as f32 / (count - 1) as f32
            };
            out.push(self.sample(t, mode)?);
        }
        Some(out)
    }
}

/// One colour keyframe (ARGB), eased in OKLCh space.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ColourKey {
    pub time: f32,
    pub color: u32,
    pub easing: Easing,
}

/// A colour animation track; interpolation is perceptual
/// (OKLCh shortest-arc hue), not muddy RGB lerp.
#[derive(Clone, Debug, PartialEq)]
pub struct ColourTrack {
    pub keys: Vec<ColourKey>,
}

impl ColourTrack {
    pub fn new(keys: Vec<ColourKey>) -> Option<Self> {
        let track = ColourTrack { keys };
        track.validate().then_some(track)
    }

    fn validate(&self) -> bool {
        !self.keys.is_empty()
            && self.keys.len() <= MAX_KEYFRAMES
            && self
                .keys
                .iter()
                .all(|k| k.time.is_finite() && k.time.abs() <= 1.0e7 && k.easing.is_valid())
            && self.keys.windows(2).all(|w| w[1].time > w[0].time)
    }

    pub fn sample(&self, time: f32, mode: TrackLoopMode) -> Option<u32> {
        if !self.validate() || !time.is_finite() {
            return None;
        }
        if self.keys.len() == 1 {
            return Some(self.keys[0].color);
        }
        let (start, end) = (self.keys[0].time, self.keys[self.keys.len() - 1].time);
        let t = map_time(time, start, end, mode);
        let idx = match self
            .keys
            .binary_search_by(|k| k.time.partial_cmp(&t).unwrap_or(std::cmp::Ordering::Equal))
        {
            Ok(i) => return Some(self.keys[i].color),
            Err(i) => i,
        };
        if idx == 0 {
            return Some(self.keys[0].color);
        }
        if idx >= self.keys.len() {
            return Some(self.keys[self.keys.len() - 1].color);
        }
        let (a, b) = (self.keys[idx - 1], self.keys[idx]);
        let progress = a.easing.apply((t - a.time) / (b.time - a.time));
        // Easing overshoot (back/elastic) is clamped for colour:
        // extrapolating hue/chroma past the keys is never wanted.
        let progress = progress.clamp(0.0, 1.0);
        let mixed = interpolate_oklch(argb_to_oklch(a.color), argb_to_oklch(b.color), progress)?;
        let alpha = (channels(a.color).0 as f32
            + (channels(b.color).0 as f32 - channels(a.color).0 as f32) * progress)
            .round()
            .clamp(0.0, 255.0) as u8;
        oklch_to_argb(mixed, alpha)
    }
}

/// A Catmull-Rom motion path through control points, with
/// arc-length parameterisation so constant-speed travel is
/// `point_at_distance(speed * t)`.
#[derive(Clone, Debug, PartialEq)]
pub struct MotionPath {
    pub points: Vec<(f32, f32)>,
    /// Closed loop back to the first point.
    pub closed: bool,
}

impl MotionPath {
    pub fn new(points: Vec<(f32, f32)>, closed: bool) -> Option<Self> {
        let path = MotionPath { points, closed };
        path.validate().then_some(path)
    }

    fn validate(&self) -> bool {
        self.points.len() >= 2
            && self.points.len() <= MAX_MOTION_PATH_POINTS
            && self.points.iter().all(|&(x, y)| {
                x.is_finite() && y.is_finite() && x.abs() <= MAX_COORD_18 && y.abs() <= MAX_COORD_18
            })
    }

    fn segment_count(&self) -> usize {
        if self.closed {
            self.points.len()
        } else {
            self.points.len() - 1
        }
    }

    fn control(&self, index: i32) -> (f32, f32) {
        let n = self.points.len() as i32;
        if self.closed {
            self.points[index.rem_euclid(n) as usize]
        } else {
            self.points[index.clamp(0, n - 1) as usize]
        }
    }

    /// Point on segment `seg` at local `u` in 0..=1
    /// (centripetal-free uniform Catmull-Rom).
    fn segment_point(&self, seg: usize, u: f32) -> (f32, f32) {
        let p0 = self.control(seg as i32 - 1);
        let p1 = self.control(seg as i32);
        let p2 = self.control(seg as i32 + 1);
        let p3 = self.control(seg as i32 + 2);
        let (u2, u3) = (u * u, u * u * u);
        let axis = |a: f32, b: f32, c: f32, d: f32| {
            0.5 * ((2.0 * b)
                + (-a + c) * u
                + (2.0 * a - 5.0 * b + 4.0 * c - d) * u2
                + (-a + 3.0 * b - 3.0 * c + d) * u3)
        };
        (axis(p0.0, p1.0, p2.0, p3.0), axis(p0.1, p1.1, p2.1, p3.1))
    }

    /// Flattened polyline approximation (16 subdivisions per
    /// segment), the basis for length/arc queries.
    fn flatten(&self) -> Option<Vec<(f32, f32)>> {
        if !self.validate() || !work_ok(&[self.segment_count(), 16]) {
            return None;
        }
        let segs = self.segment_count();
        let mut out = Vec::with_capacity(segs * 16 + 1);
        for seg in 0..segs {
            for i in 0..16 {
                out.push(self.segment_point(seg, i as f32 / 16.0));
            }
        }
        out.push(self.segment_point(segs - 1, 1.0));
        Some(out)
    }

    /// Approximate total arc length.
    pub fn length(&self) -> Option<f32> {
        let flat = self.flatten()?;
        Some(
            flat.windows(2)
                .map(|w| (w[1].0 - w[0].0).hypot(w[1].1 - w[0].1))
                .sum(),
        )
    }

    /// Point at arc distance `distance` from the start
    /// (clamped to the path; wraps if closed and `wrap`).
    pub fn point_at_distance(&self, distance: f32, wrap: bool) -> Option<(f32, f32)> {
        if !distance.is_finite() {
            return None;
        }
        let flat = self.flatten()?;
        let total: f32 = flat
            .windows(2)
            .map(|w| (w[1].0 - w[0].0).hypot(w[1].1 - w[0].1))
            .sum();
        if total <= 0.0 {
            return flat.first().copied();
        }
        let mut d = if wrap && self.closed {
            distance.rem_euclid(total)
        } else {
            distance.clamp(0.0, total)
        };
        for w in flat.windows(2) {
            let seg = (w[1].0 - w[0].0).hypot(w[1].1 - w[0].1);
            if d <= seg {
                let t = if seg > 0.0 { d / seg } else { 0.0 };
                return Some((
                    w[0].0 + (w[1].0 - w[0].0) * t,
                    w[0].1 + (w[1].1 - w[0].1) * t,
                ));
            }
            d -= seg;
        }
        flat.last().copied()
    }

    /// Unit tangent at arc distance `distance` (finite
    /// difference over a small epsilon).
    pub fn tangent_at_distance(&self, distance: f32) -> Option<(f32, f32)> {
        let total = self.length()?;
        let eps = (total / 1000.0).max(1.0e-4);
        let a = self.point_at_distance(distance - eps, false)?;
        let b = self.point_at_distance(distance + eps, false)?;
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let len = dx.hypot(dy);
        if len <= 0.0 {
            return Some((1.0, 0.0));
        }
        Some((dx / len, dy / len))
    }
}

/// Frame start times for `duration` seconds at `fps`
/// (0 < fps <= 1000), capped at [`MAX_GRADIENT_STEPS`] frames.
pub fn frame_schedule(duration: f32, fps: f32) -> Option<Vec<f32>> {
    if !duration.is_finite() || !fps.is_finite() || duration < 0.0 || fps <= 0.0 || fps > 1000.0 {
        return None;
    }
    let count = (duration * fps).floor() as usize;
    if count > MAX_GRADIENT_STEPS {
        return None;
    }
    Some((0..count).map(|i| i as f32 / fps).collect())
}

/// Retime a frame sequence: for each output frame at `dst_fps`,
/// the nearest source frame index at `src_fps`, preserving
/// total duration. Counts are capped and product-checked.
pub fn retime_frames(src_frames: usize, src_fps: f32, dst_fps: f32) -> Option<Vec<usize>> {
    if src_frames == 0
        || src_frames > MAX_GRADIENT_STEPS
        || !src_fps.is_finite()
        || !dst_fps.is_finite()
        || src_fps <= 0.0
        || dst_fps <= 0.0
        || src_fps > 1000.0
        || dst_fps > 1000.0
    {
        return None;
    }
    let dst_frames =
        ((src_frames as f64 * dst_fps as f64 / src_fps as f64).round() as usize).max(1);
    if dst_frames > MAX_GRADIENT_STEPS || !work_ok(&[src_frames, dst_frames]) {
        return None;
    }
    Some(
        (0..dst_frames)
            .map(|i| {
                let src = (i as f64 * src_fps as f64 / dst_fps as f64).round() as usize;
                src.min(src_frames - 1)
            })
            .collect(),
    )
}

/// Axis-aligned dirty rectangle between two frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    /// Pixels that changed beyond the threshold.
    pub changed: usize,
}

/// Bounding box of pixels differing by more than `threshold`
/// in any channel (alpha included). `None` if frames differ in
/// size/are inconsistent, or nothing changed.
pub fn dirty_rect(a: &Canvas, b: &Canvas, threshold: u8) -> Option<DirtyRect> {
    let (w, h) = valid_canvas(a)?;
    if valid_canvas(b)? != (w, h) {
        return None;
    }
    let (mut x0, mut y0, mut x1, mut y1, mut changed) = (w, h, 0usize, 0usize, 0usize);
    for y in 0..h {
        for x in 0..w {
            // Alpha-0 stored RGB is invisible: canonicalise
            // before comparing (proof round 14).
            let canon = |p: u32| if p >> 24 == 0 { 0 } else { p };
            let (pa, pb) = (canon(a.pixels[y * w + x]), canon(b.pixels[y * w + x]));
            if pa == pb {
                continue;
            }
            let (ca, cb) = (channels(pa), channels(pb));
            let diff = [ca.0, ca.1, ca.2, ca.3]
                .iter()
                .zip([cb.0, cb.1, cb.2, cb.3].iter())
                .map(|(u, v)| u.abs_diff(*v))
                .max()
                .unwrap_or(0);
            if diff > threshold {
                changed += 1;
                x0 = x0.min(x);
                y0 = y0.min(y);
                x1 = x1.max(x);
                y1 = y1.max(y);
            }
        }
    }
    if changed == 0 {
        return None;
    }
    Some(DirtyRect {
        x: x0 as u32,
        y: y0 as u32,
        width: (x1 - x0 + 1) as u32,
        height: (y1 - y0 + 1) as u32,
        changed,
    })
}

/// Dirty tile coordinates (tile grid `tile` px) between frames,
/// row-major, for tiled incremental redraw. Product-capped.
pub fn dirty_tiles(a: &Canvas, b: &Canvas, tile: u32, threshold: u8) -> Option<Vec<(u32, u32)>> {
    let (w, h) = valid_canvas(a)?;
    if valid_canvas(b)? != (w, h) || tile == 0 || tile > 4096 {
        return None;
    }
    let cols = w.div_ceil(tile as usize);
    let rows = h.div_ceil(tile as usize);
    if !work_ok(&[cols, rows]) {
        return None;
    }
    let mut dirty = vec![false; cols * rows];
    for y in 0..h {
        for x in 0..w {
            // Alpha-0 stored RGB is invisible: canonicalise
            // before comparing (proof round 14).
            let canon = |p: u32| if p >> 24 == 0 { 0 } else { p };
            let (pa, pb) = (canon(a.pixels[y * w + x]), canon(b.pixels[y * w + x]));
            if pa == pb {
                continue;
            }
            let (ca, cb) = (channels(pa), channels(pb));
            let diff = [ca.0, ca.1, ca.2, ca.3]
                .iter()
                .zip([cb.0, cb.1, cb.2, cb.3].iter())
                .map(|(u, v)| u.abs_diff(*v))
                .max()
                .unwrap_or(0);
            if diff > threshold {
                dirty[(y / tile as usize) * cols + x / tile as usize] = true;
            }
        }
    }
    let mut out = Vec::new();
    for ty in 0..rows {
        for tx in 0..cols {
            if dirty[ty * cols + tx] {
                out.push((tx as u32, ty as u32));
            }
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------
// Software 3-D: vectors, camera, meshes, z-buffer rasteriser
// ---------------------------------------------------------------------

/// A 3-D point/vector. Right-handed coordinates, y up.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Vec3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Vec3 {
    pub const ZERO: Vec3 = Vec3 {
        x: 0.0,
        y: 0.0,
        z: 0.0,
    };

    pub fn new(x: f32, y: f32, z: f32) -> Vec3 {
        Vec3 { x, y, z }
    }

    fn is_sane(self) -> bool {
        [self.x, self.y, self.z]
            .iter()
            .all(|v| v.is_finite() && v.abs() <= MAX_COORD_18)
    }

    pub fn add(self, o: Vec3) -> Vec3 {
        Vec3::new(self.x + o.x, self.y + o.y, self.z + o.z)
    }

    pub fn sub(self, o: Vec3) -> Vec3 {
        Vec3::new(self.x - o.x, self.y - o.y, self.z - o.z)
    }

    pub fn scale(self, s: f32) -> Vec3 {
        Vec3::new(self.x * s, self.y * s, self.z * s)
    }

    pub fn dot(self, o: Vec3) -> f32 {
        self.x * o.x + self.y * o.y + self.z * o.z
    }

    pub fn cross(self, o: Vec3) -> Vec3 {
        Vec3::new(
            self.y * o.z - self.z * o.y,
            self.z * o.x - self.x * o.z,
            self.x * o.y - self.y * o.x,
        )
    }

    pub fn length(self) -> f32 {
        self.dot(self).sqrt()
    }

    /// Unit vector, or `None` for zero/non-finite input.
    /// Scale-invariant (f64): direction vectors like face
    /// normals carry area magnitude, so the position bound
    /// in `is_sane` must not refuse them — meshes with
    /// edges over ~1000 units rendered blank with all
    /// vertex normals falling back to +Y.
    pub fn normalized(self) -> Option<Vec3> {
        if ![self.x, self.y, self.z].iter().all(|v| v.is_finite()) {
            return None;
        }
        let (x, y, z) = (self.x as f64, self.y as f64, self.z as f64);
        let len = (x * x + y * y + z * z).sqrt();
        if len <= 1.0e-12 || !len.is_finite() {
            return None;
        }
        Some(Vec3::new(
            (x / len) as f32,
            (y / len) as f32,
            (z / len) as f32,
        ))
    }

    /// Rotate about the Y axis by `degrees` (turntable motion).
    pub fn rotate_y(self, degrees: f32) -> Option<Vec3> {
        if !self.is_sane() || !degrees.is_finite() {
            return None;
        }
        let (sin, cos) = degrees.to_radians().sin_cos();
        Some(Vec3::new(
            self.x * cos + self.z * sin,
            self.y,
            -self.x * sin + self.z * cos,
        ))
    }

    /// Rotate about the X axis by `degrees`.
    pub fn rotate_x(self, degrees: f32) -> Option<Vec3> {
        if !self.is_sane() || !degrees.is_finite() {
            return None;
        }
        let (sin, cos) = degrees.to_radians().sin_cos();
        Some(Vec3::new(
            self.x,
            self.y * cos - self.z * sin,
            self.y * sin + self.z * cos,
        ))
    }
}

/// Pinhole perspective camera.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Camera {
    pub eye: Vec3,
    pub target: Vec3,
    pub up: Vec3,
    /// Vertical field of view in degrees (1..=179).
    pub fov_degrees: f32,
    /// Near/far clip distances (0 < near < far).
    pub near: f32,
    pub far: f32,
}

impl Camera {
    /// A camera at `eye` looking at `target`, y-up, 50-degree
    /// fov, near 0.1, far 1000. `None` if eye == target.
    pub fn looking_at(eye: Vec3, target: Vec3) -> Option<Camera> {
        let cam = Camera {
            eye,
            target,
            up: Vec3::new(0.0, 1.0, 0.0),
            fov_degrees: 50.0,
            near: 0.1,
            far: 1000.0,
        };
        cam.validate().then_some(cam)
    }

    fn validate(&self) -> bool {
        self.eye.is_sane()
            && self.target.is_sane()
            && self.up.is_sane()
            && self.eye.sub(self.target).length() > 1.0e-6
            && self.up.length() > 1.0e-6
            // Up parallel to the view direction can never
            // form a basis: looking_at returned a camera
            // whose project/render always refused (proof 14).
            && self
                .target
                .sub(self.eye)
                .normalized()
                .is_some_and(|f| f.cross(self.up).length() > 1.0e-6)
            && self.fov_degrees.is_finite()
            && (1.0..=179.0).contains(&self.fov_degrees)
            && self.near.is_finite()
            && self.far.is_finite()
            && self.near > 0.0
            && self.far > self.near
            && self.far <= 1.0e7
    }

    /// Orthonormal (right, up, forward) basis; forward points
    /// from eye toward target. `None` if up is parallel to the
    /// view direction.
    fn basis(&self) -> Option<(Vec3, Vec3, Vec3)> {
        if !self.validate() {
            return None;
        }
        let forward = self.target.sub(self.eye).normalized()?;
        let right = forward.cross(self.up).normalized()?;
        let up = right.cross(forward);
        Some((right, up, forward))
    }

    /// Project a world point to pixel coordinates in a
    /// `width`x`height` viewport, returning (x, y, depth) with
    /// depth the forward distance. `None` behind the near
    /// plane, beyond far, or for a forged camera.
    pub fn project(&self, point: Vec3, width: u32, height: u32) -> Option<(f32, f32, f32)> {
        if !point.is_sane() || width == 0 || height == 0 || width > 16384 || height > 16384 {
            return None;
        }
        let (right, up, forward) = self.basis()?;
        let rel = point.sub(self.eye);
        let depth = rel.dot(forward);
        if !(self.near..=self.far).contains(&depth) {
            return None;
        }
        let focal = 0.5 * height as f32 / (0.5 * self.fov_degrees.to_radians()).tan();
        let x = width as f32 / 2.0 + rel.dot(right) * focal / depth;
        let y = height as f32 / 2.0 - rel.dot(up) * focal / depth;
        if x.is_finite() && y.is_finite() {
            Some((x, y, depth))
        } else {
            None
        }
    }
}

/// An indexed triangle mesh with a colour per face.
#[derive(Clone, Debug, PartialEq)]
pub struct Mesh {
    pub vertices: Vec<Vec3>,
    /// Triangle vertex indices, counter-clockwise when viewed
    /// from outside (right-handed, y up).
    pub faces: Vec<[u32; 3]>,
    /// One ARGB per face (same length as `faces`).
    pub face_colors: Vec<u32>,
}

impl Mesh {
    fn validate(&self) -> bool {
        !self.vertices.is_empty()
            && self.vertices.len() <= MAX_MESH_VERTICES
            && !self.faces.is_empty()
            && self.faces.len() <= MAX_MESH_FACES
            && self.face_colors.len() == self.faces.len()
            && self.vertices.iter().all(|v| v.is_sane())
            && self
                .faces
                .iter()
                .all(|f| f.iter().all(|&i| (i as usize) < self.vertices.len()))
    }

    /// Axis-aligned cube of `size` centred at the origin, one
    /// colour per face from `colors` (6 entries: +x,-x,+y,-y,+z,-z).
    pub fn cube(size: f32, colors: [u32; 6]) -> Option<Mesh> {
        if !size.is_finite() || size <= 0.0 || size > MAX_COORD_18 {
            return None;
        }
        let s = size / 2.0;
        let v = [
            Vec3::new(-s, -s, -s),
            Vec3::new(s, -s, -s),
            Vec3::new(s, s, -s),
            Vec3::new(-s, s, -s),
            Vec3::new(-s, -s, s),
            Vec3::new(s, -s, s),
            Vec3::new(s, s, s),
            Vec3::new(-s, s, s),
        ];
        // (quad corners CCW from outside, colour index)
        let quads: [([u32; 4], usize); 6] = [
            ([1, 2, 6, 5], 0), // +x
            ([4, 7, 3, 0], 1), // -x
            ([3, 7, 6, 2], 2), // +y
            ([0, 1, 5, 4], 3), // -y
            ([4, 5, 6, 7], 4), // +z
            ([0, 3, 2, 1], 5), // -z
        ];
        let mut faces = Vec::with_capacity(12);
        let mut face_colors = Vec::with_capacity(12);
        for (q, ci) in quads {
            faces.push([q[0], q[1], q[2]]);
            faces.push([q[0], q[2], q[3]]);
            face_colors.push(colors[ci]);
            face_colors.push(colors[ci]);
        }
        let mesh = Mesh {
            vertices: v.to_vec(),
            faces,
            face_colors,
        };
        mesh.validate().then_some(mesh)
    }

    /// Regular tetrahedron inscribed in a sphere of `radius`.
    pub fn tetrahedron(radius: f32, color: u32) -> Option<Mesh> {
        if !radius.is_finite() || radius <= 0.0 || radius > MAX_COORD_18 {
            return None;
        }
        let a = radius / 3f32.sqrt();
        let vertices = vec![
            Vec3::new(a, a, a),
            Vec3::new(a, -a, -a),
            Vec3::new(-a, a, -a),
            Vec3::new(-a, -a, a),
        ];
        let faces = vec![[0, 1, 2], [0, 3, 1], [0, 2, 3], [1, 3, 2]];
        let mesh = Mesh {
            face_colors: vec![color; faces.len()],
            vertices,
            faces,
        };
        mesh.validate().then_some(mesh)
    }

    /// UV sphere: `segments` around, `rings` pole to pole.
    /// Counts are product-capped before allocation.
    pub fn sphere(radius: f32, segments: u32, rings: u32, color: u32) -> Option<Mesh> {
        if !radius.is_finite()
            || radius <= 0.0
            || radius > MAX_COORD_18
            || !(3..=512).contains(&segments)
            || !(2..=512).contains(&rings)
            || !work_ok(&[segments as usize, rings as usize, 4])
        {
            return None;
        }
        let (seg, rng) = (segments as usize, rings as usize);
        let mut vertices = Vec::with_capacity((rng + 1) * seg);
        for ring in 0..=rng {
            let phi = std::f32::consts::PI * ring as f32 / rng as f32;
            for s in 0..seg {
                let theta = std::f32::consts::TAU * s as f32 / seg as f32;
                vertices.push(Vec3::new(
                    radius * phi.sin() * theta.cos(),
                    radius * phi.cos(),
                    radius * phi.sin() * theta.sin(),
                ));
            }
        }
        let mut faces = Vec::with_capacity(rng * seg * 2);
        for ring in 0..rng {
            for s in 0..seg {
                let a = (ring * seg + s) as u32;
                let b = (ring * seg + (s + 1) % seg) as u32;
                let c = ((ring + 1) * seg + (s + 1) % seg) as u32;
                let d = ((ring + 1) * seg + s) as u32;
                faces.push([a, c, d]);
                faces.push([a, b, c]);
            }
        }
        let mesh = Mesh {
            face_colors: vec![color; faces.len()],
            vertices,
            faces,
        };
        mesh.validate().then_some(mesh)
    }

    /// Open-ended cylinder (side only, no caps) along Y.
    pub fn cylinder(radius: f32, height: f32, segments: u32, color: u32) -> Option<Mesh> {
        if !radius.is_finite()
            || !height.is_finite()
            || radius <= 0.0
            || height <= 0.0
            || radius > MAX_COORD_18
            || height > MAX_COORD_18
            || !(3..=1024).contains(&segments)
        {
            return None;
        }
        let seg = segments as usize;
        let mut vertices = Vec::with_capacity(seg * 2);
        for &y in &[height / 2.0, -height / 2.0] {
            for s in 0..seg {
                let theta = std::f32::consts::TAU * s as f32 / seg as f32;
                vertices.push(Vec3::new(radius * theta.cos(), y, radius * theta.sin()));
            }
        }
        let mut faces = Vec::with_capacity(seg * 2);
        for s in 0..seg {
            let a = s as u32;
            let b = ((s + 1) % seg) as u32;
            let c = (seg + (s + 1) % seg) as u32;
            let d = (seg + s) as u32;
            faces.push([a, c, d]);
            faces.push([a, b, c]);
        }
        let mesh = Mesh {
            face_colors: vec![color; faces.len()],
            vertices,
            faces,
        };
        mesh.validate().then_some(mesh)
    }

    /// Torus in the XZ plane: `major` ring radius, `minor` tube
    /// radius. Counts are product-capped.
    pub fn torus(major: f32, minor: f32, segments: u32, sides: u32, color: u32) -> Option<Mesh> {
        if !major.is_finite()
            || !minor.is_finite()
            || major <= 0.0
            || minor <= 0.0
            || major > MAX_COORD_18
            || minor > MAX_COORD_18
            || !(3..=512).contains(&segments)
            || !(3..=512).contains(&sides)
            || !work_ok(&[segments as usize, sides as usize, 4])
        {
            return None;
        }
        let (seg, sid) = (segments as usize, sides as usize);
        let mut vertices = Vec::with_capacity(seg * sid);
        for i in 0..seg {
            let theta = std::f32::consts::TAU * i as f32 / seg as f32;
            for j in 0..sid {
                let phi = std::f32::consts::TAU * j as f32 / sid as f32;
                let ring = major + minor * phi.cos();
                vertices.push(Vec3::new(
                    ring * theta.cos(),
                    minor * phi.sin(),
                    ring * theta.sin(),
                ));
            }
        }
        let mut faces = Vec::with_capacity(seg * sid * 2);
        for i in 0..seg {
            for j in 0..sid {
                let a = (i * sid + j) as u32;
                let b = (((i + 1) % seg) * sid + j) as u32;
                let c = (((i + 1) % seg) * sid + (j + 1) % sid) as u32;
                let d = (i * sid + (j + 1) % sid) as u32;
                faces.push([a, d, c]);
                faces.push([a, c, b]);
            }
        }
        let mesh = Mesh {
            face_colors: vec![color; faces.len()],
            vertices,
            faces,
        };
        mesh.validate().then_some(mesh)
    }

    /// Transformed copy: rotate about Y then X (degrees), then
    /// translate. Forged meshes/parameters are refused.
    pub fn transformed(&self, rotate_y_deg: f32, rotate_x_deg: f32, offset: Vec3) -> Option<Mesh> {
        if !self.validate() || !offset.is_sane() {
            return None;
        }
        let mut vertices = Vec::with_capacity(self.vertices.len());
        for v in &self.vertices {
            vertices.push(
                v.rotate_y(rotate_y_deg)?
                    .rotate_x(rotate_x_deg)?
                    .add(offset),
            );
        }
        let mesh = Mesh {
            vertices,
            faces: self.faces.clone(),
            face_colors: self.face_colors.clone(),
        };
        mesh.validate().then_some(mesh)
    }

    fn face_normal(&self, face: [u32; 3]) -> Vec3 {
        let (a, b, c) = (
            self.vertices[face[0] as usize],
            self.vertices[face[1] as usize],
            self.vertices[face[2] as usize],
        );
        b.sub(a).cross(c.sub(a))
    }

    /// Area-weighted per-vertex normals (unit length; isolated
    /// or degenerate-only vertices get +Y).
    pub fn vertex_normals(&self) -> Option<Vec<Vec3>> {
        if !self.validate() {
            return None;
        }
        let mut normals = vec![Vec3::ZERO; self.vertices.len()];
        for &face in &self.faces {
            let n = self.face_normal(face);
            for &i in &face {
                normals[i as usize] = normals[i as usize].add(n);
            }
        }
        Some(
            normals
                .into_iter()
                .map(|n| n.normalized().unwrap_or(Vec3::new(0.0, 1.0, 0.0)))
                .collect(),
        )
    }
}

/// Mesh statistics summary.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MeshReport {
    pub vertices: usize,
    pub faces: usize,
    pub bounds_min: Vec3,
    pub bounds_max: Vec3,
    /// Total surface area.
    pub surface_area: f32,
    /// Signed volume (positive for outward-wound closed meshes;
    /// meaningful only when the mesh is closed).
    pub signed_volume: f32,
    /// Faces with (near-)zero area.
    pub degenerate_faces: usize,
}

/// Statistics for a mesh; forged meshes are refused.
pub fn mesh_report(mesh: &Mesh) -> Option<MeshReport> {
    if !mesh.validate() {
        return None;
    }
    let mut min = mesh.vertices[0];
    let mut max = mesh.vertices[0];
    for v in &mesh.vertices {
        min = Vec3::new(min.x.min(v.x), min.y.min(v.y), min.z.min(v.z));
        max = Vec3::new(max.x.max(v.x), max.y.max(v.y), max.z.max(v.z));
    }
    let (mut area, mut volume, mut degenerate) = (0f64, 0f64, 0usize);
    for &face in &mesh.faces {
        let (a, b, c) = (
            mesh.vertices[face[0] as usize],
            mesh.vertices[face[1] as usize],
            mesh.vertices[face[2] as usize],
        );
        let cross = b.sub(a).cross(c.sub(a));
        let face_area = 0.5 * cross.length() as f64;
        if face_area < 1.0e-12 {
            degenerate += 1;
        }
        area += face_area;
        volume += a.dot(b.cross(c)) as f64 / 6.0;
    }
    Some(MeshReport {
        vertices: mesh.vertices.len(),
        faces: mesh.faces.len(),
        bounds_min: min,
        bounds_max: max,
        surface_area: area as f32,
        signed_volume: volume as f32,
        degenerate_faces: degenerate,
    })
}

/// Shading model for [`render_mesh`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shading {
    /// One Lambert term per face.
    Flat,
    /// Per-vertex normals interpolated across the face.
    Gouraud,
    /// Edges only, over the background.
    Wireframe,
}

/// Render options.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RenderOptions {
    pub shading: Shading,
    /// Direction *toward* the light (normalised internally).
    pub light_dir: Vec3,
    /// Ambient term 0..=1.
    pub ambient: f32,
    pub background: u32,
    /// Skip faces facing away from the camera.
    pub backface_cull: bool,
}

impl Default for RenderOptions {
    fn default() -> Self {
        RenderOptions {
            shading: Shading::Flat,
            light_dir: Vec3::new(0.5, 0.8, 0.6),
            ambient: 0.25,
            background: 0xff10_1018,
            backface_cull: true,
        }
    }
}

fn shade(color: u32, intensity: f32) -> u32 {
    let (a, r, g, b) = channels(color);
    let i = intensity.clamp(0.0, 1.5) as f64;
    argb(
        a,
        r as f64 / 255.0 * i,
        g as f64 / 255.0 * i,
        b as f64 / 255.0 * i,
    )
}

/// Render a mesh with a z-buffer. Triangles crossing the near
/// plane are dropped whole (no clipping stage — keep the
/// camera outside the mesh). Work is product-capped
/// (faces x canvas pixels) before allocation.
pub fn render_mesh(
    mesh: &Mesh,
    camera: &Camera,
    width: u32,
    height: u32,
    options: RenderOptions,
) -> Option<Canvas> {
    if !mesh.validate()
        || width == 0
        || height == 0
        || width > MAX_RENDER_DIM
        || height > MAX_RENDER_DIM
        || !options.light_dir.is_sane()
        || !options.ambient.is_finite()
        || !work_ok(&[mesh.faces.len(), width as usize, height as usize])
    {
        return None;
    }
    let (right, up, forward) = camera.basis()?;
    let light = options
        .light_dir
        .normalized()
        .unwrap_or(Vec3::new(0.0, 1.0, 0.0));
    let ambient = options.ambient.clamp(0.0, 1.0);
    let (w, h) = (width as usize, height as usize);
    let mut pixels = vec![options.background; w * h];
    let mut zbuf = vec![f32::INFINITY; w * h];
    let vertex_normals = if options.shading == Shading::Gouraud {
        mesh.vertex_normals()?
    } else {
        Vec::new()
    };
    let project = |p: Vec3| -> Option<(f32, f32, f32)> {
        let rel = p.sub(camera.eye);
        let depth = rel.dot(forward);
        if !(camera.near..=camera.far).contains(&depth) {
            return None;
        }
        let focal = 0.5 * height as f32 / (0.5 * camera.fov_degrees.to_radians()).tan();
        Some((
            width as f32 / 2.0 + rel.dot(right) * focal / depth,
            height as f32 / 2.0 - rel.dot(up) * focal / depth,
            depth,
        ))
    };
    for (fi, &face) in mesh.faces.iter().enumerate() {
        let verts = [
            mesh.vertices[face[0] as usize],
            mesh.vertices[face[1] as usize],
            mesh.vertices[face[2] as usize],
        ];
        let normal = mesh.face_normal(face);
        let Some(unit_normal) = normal.normalized() else {
            continue; // degenerate face
        };
        if options.backface_cull {
            let centroid = verts[0].add(verts[1]).add(verts[2]).scale(1.0 / 3.0);
            if unit_normal.dot(camera.eye.sub(centroid)) <= 0.0 {
                continue;
            }
        }
        let (Some(p0), Some(p1), Some(p2)) =
            (project(verts[0]), project(verts[1]), project(verts[2]))
        else {
            continue;
        };
        let color = mesh.face_colors[fi];
        if options.shading == Shading::Wireframe {
            for (a, b) in [(p0, p1), (p1, p2), (p2, p0)] {
                draw_line(&mut pixels, &mut zbuf, w, h, a, b, color);
            }
            continue;
        }
        let flat_intensity = ambient + (1.0 - ambient) * unit_normal.dot(light).max(0.0);
        let vertex_intensity: [f32; 3] = if options.shading == Shading::Gouraud {
            let mut v = [0f32; 3];
            for (i, &idx) in face.iter().enumerate() {
                v[i] = ambient + (1.0 - ambient) * vertex_normals[idx as usize].dot(light).max(0.0);
            }
            v
        } else {
            [flat_intensity; 3]
        };
        // Barycentric raster over the clamped bounding box.
        let min_x = p0.0.min(p1.0).min(p2.0).floor().max(0.0) as i32;
        let max_x = p0.0.max(p1.0).max(p2.0).ceil().min(w as f32 - 1.0) as i32;
        let min_y = p0.1.min(p1.1).min(p2.1).floor().max(0.0) as i32;
        let max_y = p0.1.max(p1.1).max(p2.1).ceil().min(h as f32 - 1.0) as i32;
        if min_x > max_x || min_y > max_y {
            continue;
        }
        let denom = (p1.1 - p2.1) * (p0.0 - p2.0) + (p2.0 - p1.0) * (p0.1 - p2.1);
        if denom.abs() < 1.0e-9 {
            continue;
        }
        for y in min_y..=max_y {
            for x in min_x..=max_x {
                let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
                let w0 = ((p1.1 - p2.1) * (px - p2.0) + (p2.0 - p1.0) * (py - p2.1)) / denom;
                let w1 = ((p2.1 - p0.1) * (px - p2.0) + (p0.0 - p2.0) * (py - p2.1)) / denom;
                let w2 = 1.0 - w0 - w1;
                if w0 < 0.0 || w1 < 0.0 || w2 < 0.0 {
                    continue;
                }
                // Perspective-correct depth via 1/depth interp.
                let inv_depth = w0 / p0.2 + w1 / p1.2 + w2 / p2.2;
                if inv_depth <= 0.0 {
                    continue;
                }
                let depth = 1.0 / inv_depth;
                let idx = y as usize * w + x as usize;
                if depth < zbuf[idx] {
                    zbuf[idx] = depth;
                    let intensity = w0 * vertex_intensity[0]
                        + w1 * vertex_intensity[1]
                        + w2 * vertex_intensity[2];
                    pixels[idx] = shade(color, intensity);
                }
            }
        }
    }
    Canvas::from_pixels(width, height, pixels)
}

fn draw_line(
    pixels: &mut [u32],
    zbuf: &mut [f32],
    w: usize,
    h: usize,
    a: (f32, f32, f32),
    b: (f32, f32, f32),
    color: u32,
) {
    let steps = ((b.0 - a.0).abs().max((b.1 - a.1).abs())).ceil() as i32;
    if steps <= 0 || steps > 8192 {
        return;
    }
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let x = a.0 + (b.0 - a.0) * t;
        let y = a.1 + (b.1 - a.1) * t;
        let depth = a.2 + (b.2 - a.2) * t;
        if x < 0.0 || y < 0.0 || x >= w as f32 || y >= h as f32 {
            continue;
        }
        let idx = y as usize * w + x as usize;
        if depth <= zbuf[idx] + 1.0e-4 {
            zbuf[idx] = depth;
            pixels[idx] = color;
        }
    }
}

// ---------------------------------------------------------------------
// Polygon booleans, ear clipping, convex clipping
// ---------------------------------------------------------------------

/// A simple polygon as (x, y) vertices in order (either
/// winding; functions normalise internally). Coordinates are
/// plain Cartesian — y-up vs y-down only flips winding signs,
/// which the area/centroid functions report consistently.
pub type Polygon18 = Vec<(f32, f32)>;

/// A region: one outer loop plus zero or more hole loops.
#[derive(Clone, Debug, PartialEq)]
pub struct PolygonRegion {
    pub outer: Polygon18,
    pub holes: Vec<Polygon18>,
}

/// Boolean operation for [`polygon_boolean`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BooleanOp {
    Union,
    Intersection,
    /// A minus B.
    Difference,
    Xor,
}

type Pt = (f64, f64);

fn to_pts(poly: &[(f32, f32)]) -> Vec<Pt> {
    poly.iter().map(|&(x, y)| (x as f64, y as f64)).collect()
}

fn from_pts(pts: &[Pt]) -> Polygon18 {
    pts.iter().map(|&(x, y)| (x as f32, y as f32)).collect()
}

fn signed_area_pts(pts: &[Pt]) -> f64 {
    let mut acc = 0f64;
    for i in 0..pts.len() {
        let (x1, y1) = pts[i];
        let (x2, y2) = pts[(i + 1) % pts.len()];
        acc += x1 * y2 - x2 * y1;
    }
    acc / 2.0
}

fn cross2(a: Pt, b: Pt, c: Pt) -> f64 {
    (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
}

/// Segment intersection: `Some((alpha, beta))` parameters along
/// ab and cd if they cross at a single point, `None` if
/// parallel/disjoint. Collinear overlaps return the sentinel
/// alpha = -1 so callers can refuse them as degenerate.
fn segment_intersection(a: Pt, b: Pt, c: Pt, d: Pt) -> Option<(f64, f64)> {
    let r = (b.0 - a.0, b.1 - a.1);
    let s = (d.0 - c.0, d.1 - c.1);
    let denom = r.0 * s.1 - r.1 * s.0;
    let qp = (c.0 - a.0, c.1 - a.1);
    if denom.abs() < 1.0e-12 {
        // Parallel: collinear overlap is degenerate for our
        // purposes; disjoint parallel is fine.
        if (qp.0 * r.1 - qp.1 * r.0).abs() < 1.0e-9 {
            let rr = r.0 * r.0 + r.1 * r.1;
            if rr > 0.0 {
                let t0 = (qp.0 * r.0 + qp.1 * r.1) / rr;
                let t1 = t0 + (s.0 * r.0 + s.1 * r.1) / rr;
                let (lo, hi) = (t0.min(t1), t0.max(t1));
                if hi > 0.0 && lo < 1.0 {
                    return Some((-1.0, -1.0));
                }
            }
        }
        return None;
    }
    let alpha = (qp.0 * s.1 - qp.1 * s.0) / denom;
    let beta = (qp.0 * r.1 - qp.1 * r.0) / denom;
    if (0.0..=1.0).contains(&alpha) && (0.0..=1.0).contains(&beta) {
        Some((alpha, beta))
    } else {
        None
    }
}

fn basic_polygon_ok(poly: &[(f32, f32)]) -> bool {
    poly.len() >= 3
        && poly.len() <= MAX_BOOLEAN_POINTS
        && poly.iter().all(|&(x, y)| {
            x.is_finite() && y.is_finite() && x.abs() <= MAX_COORD_18 && y.abs() <= MAX_COORD_18
        })
        && (0..poly.len()).all(|i| poly[i] != poly[(i + 1) % poly.len()])
}

/// Whether a polygon is simple (non-self-intersecting, no
/// repeated consecutive vertices, non-zero area). O(n^2) with a
/// product work cap; oversized input is simply `false`.
pub fn polygon_is_simple(poly: &[(f32, f32)]) -> bool {
    if !basic_polygon_ok(poly) || !work_ok(&[poly.len(), poly.len()]) {
        return false;
    }
    let pts = to_pts(poly);
    if signed_area_pts(&pts).abs() < 1.0e-12 {
        return false;
    }
    let n = pts.len();
    for i in 0..n {
        for j in (i + 1)..n {
            let adjacent = j == i + 1 || (i == 0 && j == n - 1);
            if adjacent {
                continue;
            }
            if segment_intersection(pts[i], pts[(i + 1) % n], pts[j], pts[(j + 1) % n]).is_some() {
                return false;
            }
        }
    }
    true
}

/// Area centroid; `None` for degenerate (zero-area) polygons.
pub fn polygon_centroid18(poly: &[(f32, f32)]) -> Option<(f32, f32)> {
    if !basic_polygon_ok(poly) {
        return None;
    }
    let pts = to_pts(poly);
    let area = signed_area_pts(&pts);
    if area.abs() < 1.0e-12 {
        return None;
    }
    let (mut cx, mut cy) = (0f64, 0f64);
    for i in 0..pts.len() {
        let (x1, y1) = pts[i];
        let (x2, y2) = pts[(i + 1) % pts.len()];
        let f = x1 * y2 - x2 * y1;
        cx += (x1 + x2) * f;
        cy += (y1 + y2) * f;
    }
    Some(((cx / (6.0 * area)) as f32, (cy / (6.0 * area)) as f32))
}

/// Whether every interior angle turns the same way.
pub fn polygon_is_convex(poly: &[(f32, f32)]) -> bool {
    if !basic_polygon_ok(poly) {
        return false;
    }
    let pts = to_pts(poly);
    let n = pts.len();
    let mut sign = 0f64;
    for i in 0..n {
        let c = cross2(pts[i], pts[(i + 1) % n], pts[(i + 2) % n]);
        if c.abs() < 1.0e-12 {
            continue;
        }
        if sign == 0.0 {
            sign = c;
        } else if c * sign < 0.0 {
            return false;
        }
    }
    sign != 0.0
}

/// Winding-number point-in-polygon (boundary counts as inside
/// only if exactly on a vertex/edge within epsilon is *not*
/// promised; treat boundary results as unspecified).
pub fn polygon_contains_point(poly: &[(f32, f32)], point: (f32, f32)) -> bool {
    if !basic_polygon_ok(poly) || !point.0.is_finite() || !point.1.is_finite() {
        return false;
    }
    point_in_pts(&to_pts(poly), (point.0 as f64, point.1 as f64))
}

fn point_in_pts(pts: &[Pt], p: Pt) -> bool {
    let mut winding = 0i32;
    let n = pts.len();
    for i in 0..n {
        let a = pts[i];
        let b = pts[(i + 1) % n];
        if a.1 <= p.1 {
            if b.1 > p.1 && cross2(a, b, p) > 0.0 {
                winding += 1;
            }
        } else if b.1 <= p.1 && cross2(a, b, p) < 0.0 {
            winding -= 1;
        }
    }
    winding != 0
}

/// Ear-clipping triangulation of a simple (possibly concave)
/// polygon: triangles as index triples into the input order,
/// each counter-clockwise in the polygon's own winding frame.
/// `None` for non-simple/oversized input.
pub fn ear_clip_triangulate(poly: &[(f32, f32)]) -> Option<Vec<[usize; 3]>> {
    if !polygon_is_simple(poly) {
        return None;
    }
    let pts = to_pts(poly);
    let n = pts.len();
    // Work CCW; remember whether we flipped so indices map back.
    let mut order: Vec<usize> = (0..n).collect();
    if signed_area_pts(&pts) < 0.0 {
        order.reverse();
    }
    let point_in_triangle = |p: Pt, a: Pt, b: Pt, c: Pt| -> bool {
        cross2(a, b, p) >= -1.0e-12 && cross2(b, c, p) >= -1.0e-12 && cross2(c, a, p) >= -1.0e-12
    };
    let mut triangles = Vec::with_capacity(n - 2);
    let mut guard = 0usize;
    while order.len() > 3 {
        guard += 1;
        if guard > n * n + 16 {
            return None;
        }
        let m = order.len();
        let mut clipped = false;
        for i in 0..m {
            let (ia, ib, ic) = (order[(i + m - 1) % m], order[i], order[(i + 1) % m]);
            let (a, b, c) = (pts[ia], pts[ib], pts[ic]);
            if cross2(a, b, c) <= 1.0e-12 {
                continue; // reflex or collinear: not an ear tip
            }
            let blocked = order
                .iter()
                .any(|&j| j != ia && j != ib && j != ic && point_in_triangle(pts[j], a, b, c));
            if blocked {
                continue;
            }
            triangles.push([ia, ib, ic]);
            order.remove(i);
            clipped = true;
            break;
        }
        if !clipped {
            return None;
        }
    }
    triangles.push([order[0], order[1], order[2]]);
    Some(triangles)
}

/// Sutherland-Hodgman clip of a simple subject polygon against
/// a convex clip polygon. Returns the clipped polygon (possibly

/// Boolean operation on two simple polygons, returning regions
/// (outer loop + holes). Implementation: split both polygons at
/// their edge crossings, select the boundary sub-segments the
/// operation keeps, and stitch them into loops keeping the
/// result interior on the left; loops are then classified
/// outer/hole by signed area and holes assigned to the smallest
/// containing outer.
///
/// Degenerate contacts — a vertex exactly on the other
/// polygon's edge, coincident vertices, collinear overlapping
/// edges (including identical polygons) — return `None`
/// instead of guessing. Nudge such inputs by an epsilon.
pub fn polygon_boolean(
    a: &[(f32, f32)],
    b: &[(f32, f32)],
    op: BooleanOp,
) -> Option<Vec<PolygonRegion>> {
    if !polygon_is_simple(a) || !polygon_is_simple(b) {
        return None;
    }
    if !work_ok(&[a.len(), b.len()]) {
        return None;
    }
    let mut pa = to_pts(a);
    let mut pb = to_pts(b);
    if signed_area_pts(&pa) < 0.0 {
        pa.reverse();
    }
    if signed_area_pts(&pb) < 0.0 {
        pb.reverse();
    }
    let (na, nb) = (pa.len(), pb.len());
    // Find crossings; refuse degeneracies.
    // crossings: (edge_a, alpha, edge_b, beta, point)
    let mut crossings: Vec<(usize, f64, usize, f64, Pt)> = Vec::new();
    for i in 0..na {
        for j in 0..nb {
            if let Some((alpha, beta)) =
                segment_intersection(pa[i], pa[(i + 1) % na], pb[j], pb[(j + 1) % nb])
            {
                if alpha < 0.0
                    || !(1.0e-9..=1.0 - 1.0e-9).contains(&alpha)
                    || !(1.0e-9..=1.0 - 1.0e-9).contains(&beta)
                {
                    return None; // degenerate contact
                }
                let p = (
                    pa[i].0 + (pa[(i + 1) % na].0 - pa[i].0) * alpha,
                    pa[i].1 + (pa[(i + 1) % na].1 - pa[i].1) * alpha,
                );
                crossings.push((i, alpha, j, beta, p));
            }
        }
    }
    // Crossing-driven work budget: build_loop filters
    // all crossings per edge and select() runs
    // point-in-polygon per sub-segment, so cost scales
    // with crossings x vertices — comb polygons produced
    // ~1e6 crossings inside the a.len() x b.len() cap.
    if !work_ok(&[na + nb + crossings.len(), na + nb]) {
        return None;
    }
    // Node ids: A vertices 0..na, B vertices na..na+nb,
    // crossings after that (shared by both polygons).
    let node_pt = |id: usize, crossings: &[(usize, f64, usize, f64, Pt)]| -> Pt {
        if id < na {
            pa[id]
        } else if id < na + nb {
            pb[id - na]
        } else {
            crossings[id - na - nb].4
        }
    };
    // Ordered node loop for each polygon with crossings inserted.
    let build_loop = |n: usize, offset: usize, is_a: bool| -> Vec<usize> {
        let mut loop_nodes = Vec::new();
        for edge in 0..n {
            loop_nodes.push(offset + edge);
            let mut on_edge: Vec<(f64, usize)> = crossings
                .iter()
                .enumerate()
                .filter(|(_, c)| if is_a { c.0 == edge } else { c.2 == edge })
                .map(|(idx, c)| (if is_a { c.1 } else { c.3 }, na + nb + idx))
                .collect();
            on_edge.sort_by(|x, y| x.0.partial_cmp(&y.0).unwrap_or(std::cmp::Ordering::Equal));
            loop_nodes.extend(on_edge.into_iter().map(|(_, id)| id));
        }
        loop_nodes
    };
    let loop_a = build_loop(na, 0, true);
    let loop_b = build_loop(nb, na, false);
    // Select directed boundary sub-segments per the operation.
    // (from_node, to_node)
    let mut edges: Vec<(usize, usize)> = Vec::new();
    let mut select = |loop_nodes: &[usize], other: &[Pt], is_a: bool| {
        let m = loop_nodes.len();
        for i in 0..m {
            let (from, to) = (loop_nodes[i], loop_nodes[(i + 1) % m]);
            let (pf, pt) = (node_pt(from, &crossings), node_pt(to, &crossings));
            let mid = ((pf.0 + pt.0) / 2.0, (pf.1 + pt.1) / 2.0);
            let inside_other = point_in_pts(other, mid);
            let keep_forward = match (op, is_a, inside_other) {
                (BooleanOp::Union, _, false) => true,
                (BooleanOp::Intersection, _, true) => true,
                (BooleanOp::Difference, true, false) => true,
                (BooleanOp::Xor, _, false) => true,
                _ => false,
            };
            let keep_reversed = match (op, is_a, inside_other) {
                (BooleanOp::Difference, false, true) => true,
                (BooleanOp::Xor, _, true) => true,
                _ => false,
            };
            if keep_forward {
                edges.push((from, to));
            } else if keep_reversed {
                edges.push((to, from));
            }
        }
    };
    select(&loop_a, &pb, true);
    select(&loop_b, &pa, false);
    if edges.is_empty() {
        return Some(Vec::new());
    }
    // Stitch edges into loops. At a node with several outgoing
    // edges (xor crossings), keep the result interior on the
    // left by choosing the outgoing edge next clockwise from
    // the reverse of the incoming direction.
    let mut outgoing: HashMap<usize, Vec<usize>> = HashMap::new();
    for (idx, &(from, _)) in edges.iter().enumerate() {
        outgoing.entry(from).or_default().push(idx);
    }
    let angle = |from: usize, to: usize| -> f64 {
        let (pf, pt) = (node_pt(from, &crossings), node_pt(to, &crossings));
        (pt.1 - pf.1).atan2(pt.0 - pf.0)
    };
    let mut used = vec![false; edges.len()];
    let mut loops: Vec<Vec<Pt>> = Vec::new();
    for start in 0..edges.len() {
        if used[start] {
            continue;
        }
        let mut loop_pts: Vec<Pt> = Vec::new();
        let mut current = start;
        loop {
            if used[current] {
                if current == start && loop_pts.len() >= 3 {
                    break;
                }
                return None; // stitching failed: refuse
            }
            used[current] = true;
            let (from, to) = edges[current];
            loop_pts.push(node_pt(from, &crossings));
            if loop_pts.len() > edges.len() + 1 {
                return None;
            }
            let candidates = outgoing.get(&to)?;
            let next = if candidates.len() == 1 {
                candidates[0]
            } else {
                let reverse = angle(to, from);
                // Smallest clockwise turn from `reverse`.
                let mut best: Option<(f64, usize)> = None;
                for &cand in candidates {
                    if cand == current {
                        continue;
                    }
                    let turn = (reverse - angle(edges[cand].0, edges[cand].1))
                        .rem_euclid(std::f64::consts::TAU);
                    if best.map_or(true, |(bt, _)| turn < bt) {
                        best = Some((turn, cand));
                    }
                }
                best?.1
            };
            current = next;
            if current == start {
                if loop_pts.len() >= 3 {
                    break;
                }
                return None;
            }
        }
        loops.push(loop_pts);
    }
    // Classify loops and assign holes to smallest containing outer.
    let mut outers: Vec<Vec<Pt>> = Vec::new();
    let mut holes: Vec<Vec<Pt>> = Vec::new();
    for lp in loops {
        if signed_area_pts(&lp) > 0.0 {
            outers.push(lp);
        } else {
            holes.push(lp);
        }
    }
    let mut regions: Vec<PolygonRegion> = outers
        .iter()
        .map(|o| PolygonRegion {
            outer: from_pts(o),
            holes: Vec::new(),
        })
        .collect();
    for hole in holes {
        let probe = hole[0];
        let mut best: Option<(f64, usize)> = None;
        for (i, outer) in outers.iter().enumerate() {
            if point_in_pts(outer, probe) {
                let area = signed_area_pts(outer).abs();
                if best.map_or(true, |(ba, _)| area < ba) {
                    best = Some((area, i));
                }
            }
        }
        let (_, idx) = best?;
        regions[idx].holes.push(from_pts(&hole));
    }
    Some(regions)
}

/// Net area of a region (outer minus holes). Forged regions
/// (invalid loops, holes larger than the outer) are refused.
pub fn region_area(region: &PolygonRegion) -> Option<f32> {
    if !basic_polygon_ok(&region.outer) || region.holes.len() > MAX_BOOLEAN_POINTS {
        return None;
    }
    // Self-intersecting loops have no well-defined area:
    // a bowtie outer reported 0, a bowtie hole subtracted
    // nothing (proof16).
    if !work_ok(&[region.outer.len(), region.outer.len()]) || !polygon_is_simple(&region.outer) {
        return None;
    }
    let outer_pts = to_pts(&region.outer);
    let outer = signed_area_pts(&outer_pts).abs();
    let mut net = outer;
    // Holes must lie inside the outer loop and not overlap
    // each other: a disjoint hole subtracted area it never
    // removed, overlapping holes double-subtracted
    // (proof round 14).
    let total_hole_points: usize = region.holes.iter().map(Vec::len).sum();
    if !work_ok(&[region.outer.len(), total_hole_points.max(1)])
        || !work_ok(&[total_hole_points.max(1), total_hole_points.max(1)])
    {
        return None;
    }
    for (i, hole) in region.holes.iter().enumerate() {
        if !basic_polygon_ok(hole) || !polygon_is_simple(hole) {
            return None;
        }
        let hole_pts = to_pts(hole);
        if hole_pts.iter().any(|&p| !point_in_pts(&outer_pts, p)) {
            return None;
        }
        for a in 0..hole_pts.len() {
            for b in 0..outer_pts.len() {
                if segment_intersection(
                    hole_pts[a],
                    hole_pts[(a + 1) % hole_pts.len()],
                    outer_pts[b],
                    outer_pts[(b + 1) % outer_pts.len()],
                )
                .is_some()
                {
                    return None;
                }
            }
        }
        for other in &region.holes[i + 1..] {
            if polygons_intersect(hole, other) {
                return None;
            }
        }
        net -= signed_area_pts(&hole_pts).abs();
    }
    if net < -1.0e-6 {
        return None;
    }
    Some(net.max(0.0) as f32)
}

/// Whether two simple polygons' interiors/boundaries touch or
/// overlap (edge crossing or containment either way).
pub fn polygons_intersect(a: &[(f32, f32)], b: &[(f32, f32)]) -> bool {
    if !basic_polygon_ok(a) || !basic_polygon_ok(b) || !work_ok(&[a.len(), b.len()]) {
        return false;
    }
    let (pa, pb) = (to_pts(a), to_pts(b));
    for i in 0..pa.len() {
        for j in 0..pb.len() {
            if segment_intersection(pa[i], pa[(i + 1) % pa.len()], pb[j], pb[(j + 1) % pb.len()])
                .is_some()
            {
                return true;
            }
        }
    }
    point_in_pts(&pb, pa[0]) || point_in_pts(&pa, pb[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canvas(w: u32, h: u32, fill: u32) -> Canvas {
        Canvas::new(w, h, fill)
    }

    fn noisy(w: u32, h: u32, seed: u32, amp: i32) -> Canvas {
        let mut c = canvas(w, h, 0xff80_8080);
        let mut state = seed.max(1);
        for px in &mut c.pixels {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let n = ((state >> 24) as i32 % (2 * amp + 1)) - amp;
            let v = (128 + n).clamp(0, 255) as u32;
            *px = 0xff00_0000 | (v << 16) | (v << 8) | v;
        }
        c
    }

    // -- colour -------------------------------------------------

    #[test]
    fn oklab_round_trip_and_known_values() {
        // White/black anchors and sRGB red's published OKLab.
        let white = argb_to_oklab(0xffff_ffff);
        assert!((white.l - 1.0).abs() < 0.01 && white.a.abs() < 0.01 && white.b.abs() < 0.01);
        let black = argb_to_oklab(0xff00_0000);
        assert!(black.l.abs() < 0.01);
        let red = argb_to_oklab(0xffff_0000);
        assert!((red.l - 0.628).abs() < 0.01, "{red:?}");
        assert!((red.a - 0.225).abs() < 0.01, "{red:?}");
        assert!((red.b - 0.126).abs() < 0.01, "{red:?}");
        for color in [0xffff_0000, 0xff12_34_56, 0xffab_cd_ef, 0xff00_ff_80] {
            let back = oklab_to_argb(argb_to_oklab(color), 0xff).unwrap();
            let (a, b) = (channels(color), channels(back));
            assert!(
                a.1.abs_diff(b.1) <= 1 && a.2.abs_diff(b.2) <= 1 && a.3.abs_diff(b.3) <= 1,
                "{color:08x} -> {back:08x}"
            );
        }
        assert!(oklab_to_argb(
            Oklab {
                l: f32::NAN,
                a: 0.0,
                b: 0.0
            },
            0xff
        )
        .is_none());
        assert!(delta_e_ok(white, black).unwrap() > 0.99);
        assert!(delta_e_ok(white, white).unwrap() < 1.0e-6);
    }

    #[test]
    fn oklch_gamut_map_and_interpolation() {
        let wild = Oklch {
            l: 0.7,
            c: 0.4,
            h: 30.0,
        };
        assert!(!oklch_in_gamut(wild));
        let mapped = gamut_map_oklch(wild).unwrap();
        assert!(oklch_in_gamut(mapped));
        assert!((mapped.l - 0.7).abs() < 1.0e-6 && (mapped.h - 30.0).abs() < 1.0e-4);
        assert!(mapped.c < wild.c);
        // Grey -> red keeps red's hue instead of sweeping.
        let grey = argb_to_oklch(0xff80_8080);
        let red = argb_to_oklch(0xffff_0000);
        let mid = interpolate_oklch(grey, red, 0.5).unwrap();
        assert!((mid.h - red.h).abs() < 1.0, "mid {mid:?} red {red:?}");
        // Shortest arc across 0 degrees.
        let a = Oklch {
            l: 0.6,
            c: 0.1,
            h: 350.0,
        };
        let b = Oklch {
            l: 0.6,
            c: 0.1,
            h: 10.0,
        };
        let mid = interpolate_oklch(a, b, 0.5).unwrap();
        assert!(mid.h < 1.0 || mid.h > 359.0, "{mid:?}");
        assert!(interpolate_oklch(a, b, f32::NAN).is_none());
    }

    #[test]
    fn perceptual_gradient_endpoints_and_steps() {
        let grad = perceptual_gradient(0xff00_00ff, 0xffff_ff00, 9).unwrap();
        assert_eq!(grad.len(), 9);
        assert_eq!(grad[0], 0xff00_00ff);
        assert_eq!(grad[8], 0xffff_ff00);
        // Midpoint of blue->yellow through OKLCh is not grey mud:
        // it keeps meaningful chroma.
        assert!(argb_to_oklch(grad[4]).c > 0.03, "{:08x}", grad[4]);
        assert!(perceptual_gradient(0, 0, 1).is_none());
        assert!(perceptual_gradient(0, 0, MAX_GRADIENT_STEPS + 1).is_none());
    }

    #[test]
    fn xyz_lab_adaptation_round_trips() {
        let color = 0xff3a_7c_b5;
        let xyz = argb_to_xyz(color);
        let back = xyz_to_argb(xyz, 0xff).unwrap();
        let (a, b) = (channels(color), channels(back));
        assert!(a.1.abs_diff(b.1) <= 1 && a.2.abs_diff(b.2) <= 1 && a.3.abs_diff(b.3) <= 1);
        // D65 white adapts to D50 white.
        let adapted =
            bradford_adapt(WhitePoint::D65.xyz(), WhitePoint::D65, WhitePoint::D50).unwrap();
        let d50 = WhitePoint::D50.xyz();
        assert!((adapted.x - d50.x).abs() < 0.01 && (adapted.z - d50.z).abs() < 0.01);
        // Lab round trip under D50.
        let lab = xyz_to_lab(xyz, WhitePoint::D50).unwrap();
        let xyz2 = lab_to_xyz(lab, WhitePoint::D50).unwrap();
        assert!((xyz.x - xyz2.x).abs() < 0.005 && (xyz.y - xyz2.y).abs() < 0.005);
        assert!(bradford_adapt(
            Xyz {
                x: f32::INFINITY,
                y: 0.0,
                z: 0.0
            },
            WhitePoint::D65,
            WhitePoint::D50
        )
        .is_none());
        // White balance D65->D50 warms a neutral canvas.
        let balanced =
            white_balance(&canvas(4, 4, 0xff80_8080), WhitePoint::D65, WhitePoint::D50).unwrap();
        let (_, r, _, b) = channels(balanced.pixels[0]);
        assert!(r > b, "expected warmer: r={r} b={b}");
    }

    #[test]
    fn delta_e_94_cmc_and_cct() {
        let a = Lab {
            l: 50.0,
            a: 20.0,
            b: -30.0,
        };
        assert!(delta_e_94(a, a, true).unwrap() < 1.0e-6);
        assert!(delta_e_cmc(a, a, 2.0).unwrap() < 1.0e-6);
        let b = Lab {
            l: 55.0,
            a: 25.0,
            b: -20.0,
        };
        assert!(delta_e_94(a, b, true).unwrap() > 0.0);
        assert!(delta_e_cmc(a, b, 2.0).unwrap() > 0.0);
        assert!(delta_e_94(
            Lab {
                l: f32::NAN,
                a: 0.0,
                b: 0.0
            },
            b,
            true
        )
        .is_none());
        // 6500K is near-neutral, 2856K is warm; estimate inverts.
        let daylight = cct_to_argb(6500.0).unwrap();
        let (_, r, _, bl) = channels(daylight);
        assert!(r.abs_diff(bl) < 40, "{daylight:08x}");
        let warm = cct_to_argb(2856.0).unwrap();
        let (_, r, _, bl) = channels(warm);
        assert!(r > bl + 60, "{warm:08x}");
        let est = argb_to_cct(daylight).unwrap();
        assert!((4000.0..=12000.0).contains(&est), "{est}");
        assert!(cct_to_argb(500.0).is_none());
        assert!(argb_to_cct(0xff00_0000).is_none());
    }

    #[test]
    fn perceptual_report_counts_and_hues() {
        let mut c = canvas(16, 16, 0xffff_0000);
        for px in c.pixels.iter_mut().skip(128) {
            *px = 0xff80_8080;
        }
        let report = perceptual_report(&c).unwrap();
        assert_eq!(report.counted, 256);
        assert!((report.achromatic_fraction - 0.5).abs() < 0.02);
        let hist_sum: f32 = report.hue_histogram.iter().sum();
        assert!((hist_sum - 1.0).abs() < 0.01);
        assert!(perceptual_report(&canvas(4, 4, 0x0000_0000)).is_none());
        let forged = Canvas {
            width: 4,
            height: 4,
            pixels: vec![0; 3],
        };
        assert!(perceptual_report(&forged).is_none());
    }

    // -- forensics ----------------------------------------------

    #[test]
    fn noise_report_flags_spliced_tile() {
        // Noisy host with one flat (pasted) 16x16 tile.
        let mut c = noisy(64, 64, 42, 14);
        for y in 16..32 {
            for x in 32..48 {
                c.pixels[y * 64 + x] = 0xff80_8080;
            }
        }
        let report = noise_report(&c, 16).unwrap();
        assert_eq!((report.cols, report.rows), (4, 4));
        assert_eq!(report.worst_tile, 1 * 4 + 2, "{report:?}");
        assert!(report.max_abs_z > 3.5);
        let heat = noise_heat_canvas(&report, 4).unwrap();
        assert_eq!((heat.width, heat.height), (16, 16));
        // Forged report refused.
        let mut forged = report.clone();
        forged.tile_std.pop();
        assert!(noise_heat_canvas(&forged, 4).is_none());
        assert!(noise_report(&c, 3).is_none());
        assert!(noise_report(&c, MAX_FORENSIC_BLOCK + 1).is_none());
    }

    #[test]
    fn blockiness_detects_dct_grid() {
        let smooth = {
            let mut c = canvas(64, 64, 0xff00_0000);
            for y in 0..64usize {
                for x in 0..64usize {
                    let v = ((x + y) * 255 / 126) as u32;
                    c.pixels[y * 64 + x] = 0xff00_0000 | (v << 16) | (v << 8) | v;
                }
            }
            c
        };
        let clean = blockiness_report(&smooth).unwrap();
        assert!(clean.ratio < 1.6, "{clean:?}");
        let (compressed, _) = crate::leap14::dct_round_trip(&noisy(64, 64, 7, 40), 15).unwrap();
        let blocked = blockiness_report(&compressed).unwrap();
        assert!(blocked.ratio > clean.ratio, "{blocked:?} vs {clean:?}");
        assert!(blockiness_report(&canvas(8, 8, 0xff00_0000)).is_none());
    }

    #[test]
    fn error_level_and_double_quant() {
        let c = noisy(64, 64, 99, 30);
        let (ela, mean) = error_level_canvas(&c, 90, 8.0).unwrap();
        assert_eq!((ela.width, ela.height), (64, 64));
        assert!(mean > 0.0);
        // A flat image recompresses to itself: zero error level.
        let (_, flat_mean) = error_level_canvas(&canvas(32, 32, 0xff80_8080), 90, 8.0).unwrap();
        assert!(flat_mean < 0.5, "{flat_mean}");
        assert!(error_level_canvas(&c, 0, 1.0).is_none());
        assert!(error_level_canvas(&c, 90, f32::NAN).is_none());
        let score = double_quantization_score(&c).unwrap();
        assert!((0.0..=1.0).contains(&score));
        assert!(double_quantization_score(&canvas(8, 8, 0)).is_none());
    }

    #[test]
    fn copy_move_finds_cloned_block() {
        let mut c = noisy(96, 96, 1234, 60);
        // Clone a 16x16 textured block from (8,8) to (64,64).
        let mut block = Vec::new();
        for y in 0..16usize {
            for x in 0..16usize {
                block.push(c.pixels[(8 + y) * 96 + 8 + x]);
            }
        }
        for y in 0..16usize {
            for x in 0..16usize {
                c.pixels[(64 + y) * 96 + 64 + x] = block[y * 16 + x];
            }
        }
        let pairs = copy_move_detect(&c, 16, 8, 1.0).unwrap();
        assert!(
            pairs
                .iter()
                .any(|p| p.a == (8, 8) && p.b == (64, 64) && p.mse < 1.0),
            "{pairs:?}"
        );
        // Flat canvas: no pairs, no false positives.
        assert!(copy_move_detect(&canvas(64, 64, 0xff80_8080), 16, 8, 1.0)
            .unwrap()
            .is_empty());
        assert!(copy_move_detect(&c, 4, 8, 1.0).is_none());
        assert!(copy_move_detect(&c, 16, 0, 1.0).is_none());
        assert!(copy_move_detect(&c, 16, 8, f32::NAN).is_none());
    }

    #[test]
    fn forensic_report_and_forged_validation() {
        let report = forensic_report(&noisy(64, 64, 5, 25)).unwrap();
        assert!((0.0..=1.0).contains(&report.suspicion));
        assert_eq!(forensic_suspicion(&report), Some(report.suspicion));
        let mut forged = report;
        forged.suspicion = 2.0;
        assert!(forensic_suspicion(&forged).is_none());
        assert!(forensic_report(&canvas(16, 16, 0xff00_0000)).is_none());
    }

    // -- timeline ------------------------------------------------

    #[test]
    fn easing_endpoints_and_shapes() {
        let all = [
            Easing::Linear,
            Easing::QuadIn,
            Easing::QuadOut,
            Easing::QuadInOut,
            Easing::CubicIn,
            Easing::CubicOut,
            Easing::CubicInOut,
            Easing::QuartIn,
            Easing::QuartOut,
            Easing::QuartInOut,
            Easing::SineIn,
            Easing::SineOut,
            Easing::SineInOut,
            Easing::ExpoIn,
            Easing::ExpoOut,
            Easing::ExpoInOut,
            Easing::CircIn,
            Easing::CircOut,
            Easing::CircInOut,
            Easing::BackIn,
            Easing::BackOut,
            Easing::BackInOut,
            Easing::ElasticIn,
            Easing::ElasticOut,
            Easing::ElasticInOut,
            Easing::BounceIn,
            Easing::BounceOut,
            Easing::BounceInOut,
            Easing::Steps(4),
            Easing::CubicBezier(0.42, 0.0, 0.58, 1.0),
        ];
        for e in all {
            assert!(e.is_valid());
            assert_eq!(e.apply(0.0), 0.0, "{e:?}");
            assert_eq!(e.apply(1.0), 1.0, "{e:?}");
            assert!(e.apply(0.5).is_finite(), "{e:?}");
            assert_eq!(e.apply(f32::NAN), 0.0);
        }
        assert!(Easing::QuadIn.apply(0.5) < 0.5);
        assert!(Easing::QuadOut.apply(0.5) > 0.5);
        assert!((Easing::SineInOut.apply(0.5) - 0.5).abs() < 1.0e-6);
        assert!(Easing::BackOut.apply(0.7) > 1.0, "back overshoots");
        assert_eq!(Easing::Steps(4).apply(0.3), 0.25);
        // CSS ease-in-out is symmetric.
        let bez = Easing::CubicBezier(0.42, 0.0, 0.58, 1.0);
        assert!((bez.apply(0.5) - 0.5).abs() < 0.01);
        assert!((bez.apply(0.25) + bez.apply(0.75) - 1.0).abs() < 0.01);
        assert!(!Easing::CubicBezier(1.5, 0.0, 0.5, 1.0).is_valid());
        assert!(!Easing::Steps(0).is_valid());
    }

    #[test]
    fn scalar_track_sampling_and_loops() {
        let track = ScalarTrack::new(vec![
            ScalarKey {
                time: 0.0,
                value: 0.0,
                easing: Easing::Linear,
            },
            ScalarKey {
                time: 1.0,
                value: 10.0,
                easing: Easing::QuadIn,
            },
            ScalarKey {
                time: 2.0,
                value: 20.0,
                easing: Easing::Linear,
            },
        ])
        .unwrap();
        assert_eq!(track.duration(), Some(2.0));
        assert_eq!(track.sample(0.5, TrackLoopMode::Once), Some(5.0));
        assert_eq!(track.sample(1.0, TrackLoopMode::Once), Some(10.0));
        assert!(track.sample(1.5, TrackLoopMode::Once).unwrap() < 15.0);
        assert_eq!(track.sample(99.0, TrackLoopMode::Once), Some(20.0));
        assert_eq!(track.sample(2.5, TrackLoopMode::Loop), Some(5.0));
        assert_eq!(track.sample(2.5, TrackLoopMode::PingPong), Some(12.5));
        assert_eq!(track.sample(4.5, TrackLoopMode::PingPong), Some(5.0));
        let many = track.sample_many(5, TrackLoopMode::Once).unwrap();
        assert_eq!(many.len(), 5);
        assert_eq!(many[0], 0.0);
        assert_eq!(many[4], 20.0);
        // Forged tracks refused.
        let unsorted = ScalarTrack {
            keys: vec![
                ScalarKey {
                    time: 1.0,
                    value: 0.0,
                    easing: Easing::Linear,
                },
                ScalarKey {
                    time: 0.0,
                    value: 0.0,
                    easing: Easing::Linear,
                },
            ],
        };
        assert!(unsorted.sample(0.5, TrackLoopMode::Once).is_none());
        assert!(ScalarTrack::new(vec![]).is_none());
        assert!(track.sample(f32::INFINITY, TrackLoopMode::Once).is_none());
        assert!(track
            .sample_many(MAX_GRADIENT_STEPS + 1, TrackLoopMode::Once)
            .is_none());
    }

    #[test]
    fn colour_track_and_motion_path() {
        let track = ColourTrack::new(vec![
            ColourKey {
                time: 0.0,
                color: 0xffff_0000,
                easing: Easing::Linear,
            },
            ColourKey {
                time: 1.0,
                color: 0xff00_00ff,
                easing: Easing::Linear,
            },
        ])
        .unwrap();
        assert_eq!(track.sample(0.0, TrackLoopMode::Once), Some(0xffff_0000));
        assert_eq!(track.sample(1.0, TrackLoopMode::Once), Some(0xff00_00ff));
        let mid = track.sample(0.5, TrackLoopMode::Once).unwrap();
        assert!(argb_to_oklch(mid).c > 0.05, "{mid:08x}");

        // Straight path: length and arc queries are exact-ish.
        let path = MotionPath::new(vec![(0.0, 0.0), (10.0, 0.0), (20.0, 0.0)], false).unwrap();
        assert!((path.length().unwrap() - 20.0).abs() < 0.1);
        let p = path.point_at_distance(15.0, false).unwrap();
        assert!((p.0 - 15.0).abs() < 0.1 && p.1.abs() < 0.1);
        let t = path.tangent_at_distance(10.0).unwrap();
        assert!(t.0 > 0.99 && t.1.abs() < 0.01);
        // Closed square-ish loop wraps.
        let loop_path = MotionPath::new(
            vec![(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 10.0)],
            true,
        )
        .unwrap();
        let total = loop_path.length().unwrap();
        assert!(total > 30.0 && total < 48.0, "{total}");
        let wrapped = loop_path.point_at_distance(total + 1.0, true).unwrap();
        let plain = loop_path.point_at_distance(1.0, false).unwrap();
        assert!((wrapped.0 - plain.0).abs() < 0.2 && (wrapped.1 - plain.1).abs() < 0.2);
        assert!(MotionPath::new(vec![(0.0, 0.0)], false).is_none());
        assert!(path.point_at_distance(f32::NAN, false).is_none());
    }

    #[test]
    fn frame_schedule_retime_dirty() {
        let schedule = frame_schedule(1.0, 24.0).unwrap();
        assert_eq!(schedule.len(), 24);
        assert_eq!(schedule[0], 0.0);
        assert!(frame_schedule(1.0, 0.0).is_none());
        assert!(frame_schedule(1.0e6, 1000.0).is_none());
        let retimed = retime_frames(24, 24.0, 12.0).unwrap();
        assert_eq!(retimed.len(), 12);
        assert_eq!(retimed[1], 2);
        assert!(retime_frames(0, 24.0, 12.0).is_none());

        let a = canvas(32, 32, 0xff00_0000);
        let mut b = a.clone();
        for y in 10..14 {
            for x in 20..26 {
                b.pixels[y * 32 + x] = 0xffff_ffff;
            }
        }
        let rect = dirty_rect(&a, &b, 0).unwrap();
        assert_eq!(
            (rect.x, rect.y, rect.width, rect.height, rect.changed),
            (20, 10, 6, 4, 24)
        );
        assert!(dirty_rect(&a, &a, 0).is_none());
        assert!(dirty_rect(&a, &canvas(16, 16, 0), 0).is_none());
        let tiles = dirty_tiles(&a, &b, 16, 0).unwrap();
        assert_eq!(tiles, vec![(1, 0)]);
        assert!(dirty_tiles(&a, &b, 0, 0).is_none());
    }

    // -- 3-D ------------------------------------------------------

    #[test]
    fn vec3_and_camera_projection() {
        let x = Vec3::new(1.0, 0.0, 0.0);
        let y = Vec3::new(0.0, 1.0, 0.0);
        assert_eq!(x.cross(y), Vec3::new(0.0, 0.0, 1.0));
        assert!(Vec3::ZERO.normalized().is_none());
        let rotated = x.rotate_y(90.0).unwrap();
        assert!(rotated.x.abs() < 1.0e-6 && (rotated.z + 1.0).abs() < 1.0e-6);
        let cam = Camera::looking_at(Vec3::new(0.0, 0.0, 5.0), Vec3::ZERO).unwrap();
        let (px, py, depth) = cam.project(Vec3::ZERO, 100, 100).unwrap();
        assert!((px - 50.0).abs() < 0.01 && (py - 50.0).abs() < 0.01);
        assert!((depth - 5.0).abs() < 0.01);
        // Behind the camera and forged cameras are refused.
        assert!(cam.project(Vec3::new(0.0, 0.0, 10.0), 100, 100).is_none());
        let forged = Camera {
            eye: Vec3::ZERO,
            ..cam
        };
        assert!(forged.project(Vec3::ZERO, 100, 100).is_none());
        assert!(Camera::looking_at(Vec3::ZERO, Vec3::ZERO).is_none());
    }

    #[test]
    fn mesh_primitives_and_report() {
        let cube = Mesh::cube(2.0, [0xffff_0000; 6]).unwrap();
        let report = mesh_report(&cube).unwrap();
        assert_eq!((report.vertices, report.faces), (8, 12));
        assert!((report.surface_area - 24.0).abs() < 0.01, "{report:?}");
        assert!((report.signed_volume - 8.0).abs() < 0.01, "{report:?}");
        assert_eq!(report.degenerate_faces, 0);
        let sphere = Mesh::sphere(1.0, 32, 16, 0xff00_ff00).unwrap();
        let report = mesh_report(&sphere).unwrap();
        // Area/volume approach 4pi and 4pi/3 from below.
        assert!(
            report.surface_area > 11.0 && report.surface_area < 12.6,
            "{report:?}"
        );
        assert!(
            report.signed_volume > 3.5 && report.signed_volume < 4.2,
            "{report:?}"
        );
        assert!(Mesh::torus(2.0, 0.5, 24, 12, 0xff00_00ff).is_some());
        assert!(Mesh::cylinder(1.0, 2.0, 16, 0xff00_00ff).is_some());
        let tetra = Mesh::tetrahedron(1.0, 0xff00_00ff).unwrap();
        assert!(mesh_report(&tetra).unwrap().signed_volume > 0.0);
        let torus = Mesh::torus(2.0, 0.5, 24, 12, 0xff00_00ff).unwrap();
        assert!(mesh_report(&torus).unwrap().signed_volume > 0.0);
        assert!(Mesh::sphere(1.0, 512, 512, 0).is_none(), "product cap");
        assert!(Mesh::cube(-1.0, [0; 6]).is_none());
        // Forged mesh: index out of range.
        let mut forged = cube.clone();
        forged.faces[0][0] = 999;
        assert!(mesh_report(&forged).is_none());
        let moved = cube
            .transformed(45.0, 0.0, Vec3::new(1.0, 0.0, 0.0))
            .unwrap();
        assert!((mesh_report(&moved).unwrap().signed_volume - 8.0).abs() < 0.01);
    }

    #[test]
    fn render_mesh_flat_gouraud_wireframe() {
        let cube = Mesh::cube(
            2.0,
            [
                0xffff_0000,
                0xff00_ff00,
                0xff00_00ff,
                0xffff_ff00,
                0xffff_00ff,
                0xff00_ffff,
            ],
        )
        .unwrap();
        let cam = Camera::looking_at(Vec3::new(3.0, 2.0, 5.0), Vec3::ZERO).unwrap();
        for shading in [Shading::Flat, Shading::Gouraud, Shading::Wireframe] {
            let img = render_mesh(
                &cube,
                &cam,
                96,
                96,
                RenderOptions {
                    shading,
                    ..Default::default()
                },
            )
            .unwrap();
            let background = RenderOptions::default().background;
            let drawn = img.pixels.iter().filter(|&&p| p != background).count();
            assert!(drawn > 200, "{shading:?} drew {drawn}");
            assert_eq!(img.pixels[0], background, "corner stays background");
        }
        // Sphere renders a filled disc-ish blob.
        let sphere = Mesh::sphere(1.5, 24, 16, 0xffcc_8844).unwrap();
        let img = render_mesh(
            &sphere,
            &cam,
            96,
            96,
            RenderOptions {
                shading: Shading::Gouraud,
                ..Default::default()
            },
        )
        .unwrap();
        let drawn = img
            .pixels
            .iter()
            .filter(|&&p| p != RenderOptions::default().background)
            .count();
        assert!(drawn > 1000, "{drawn}");
        // Caps: oversized render and face*pixel product refused.
        assert!(render_mesh(&cube, &cam, MAX_RENDER_DIM + 1, 10, Default::default()).is_none());
        let dense = Mesh::sphere(1.0, 128, 64, 0xff00_0000).unwrap();
        assert!(render_mesh(&dense, &cam, 2048, 2048, Default::default()).is_none());
    }

    // -- polygons --------------------------------------------------

    fn square(x: f32, y: f32, s: f32) -> Polygon18 {
        vec![(x, y), (x + s, y), (x + s, y + s), (x, y + s)]
    }

    fn total_area(regions: &[PolygonRegion]) -> f32 {
        regions.iter().map(|r| region_area(r).unwrap()).sum()
    }

    #[test]
    fn polygon_basics() {
        let sq = square(0.0, 0.0, 10.0);
        assert!(polygon_is_simple(&sq));
        assert!(polygon_is_convex(&sq));
        assert!((crate::vector_path::polygon_signed_area(&sq) - 100.0).abs() < 0.01);
        assert_eq!(polygon_centroid18(&sq), Some((5.0, 5.0)));
        assert!(polygon_contains_point(&sq, (5.0, 5.0)));
        assert!(!polygon_contains_point(&sq, (15.0, 5.0)));
        // Bow-tie is not simple; L-shape is simple, not convex.
        assert!(!polygon_is_simple(&vec![
            (0.0, 0.0),
            (10.0, 10.0),
            (10.0, 0.0),
            (0.0, 10.0)
        ]));
        let ell = vec![
            (0.0, 0.0),
            (10.0, 0.0),
            (10.0, 5.0),
            (5.0, 5.0),
            (5.0, 10.0),
            (0.0, 10.0),
        ];
        assert!(polygon_is_simple(&ell));
        assert!(!polygon_is_convex(&ell));
        assert!((crate::vector_path::polygon_signed_area(&ell) - 75.0).abs() < 0.01);
    }

    #[test]
    fn ear_clip_concave_area() {
        let ell = vec![
            (0.0, 0.0),
            (10.0, 0.0),
            (10.0, 5.0),
            (5.0, 5.0),
            (5.0, 10.0),
            (0.0, 10.0),
        ];
        let tris = ear_clip_triangulate(&ell).unwrap();
        assert_eq!(tris.len(), 4);
        let area: f32 = tris
            .iter()
            .map(|t| {
                let tri: Polygon18 = t.iter().map(|&i| ell[i]).collect();
                crate::vector_path::polygon_signed_area(&tri).abs()
            })
            .sum();
        assert!((area - 75.0).abs() < 0.01, "{area}");
        assert!(ear_clip_triangulate(&vec![(0.0, 0.0), (1.0, 1.0)]).is_none());
    }

    #[test]
    fn boolean_agrees_with_convex_clip() {
        // Convex clipping itself lives in `vector_path`; the
        // boolean intersection must agree with it here.
        let subject = square(0.0, 0.0, 10.0);
        let window = square(5.0, 5.0, 10.0);
        let clipped = crate::vector_path::clip_polygon_convex(&subject, &window);
        assert!((crate::vector_path::polygon_signed_area(&clipped).abs() - 25.0).abs() < 0.01);
        let inter = polygon_boolean(&subject, &window, BooleanOp::Intersection).unwrap();
        assert!((total_area(&inter) - 25.0).abs() < 0.01);
    }

    #[test]
    fn boolean_overlapping_squares() {
        let a = square(0.0, 0.0, 10.0);
        let b = square(5.0, 5.0, 10.0);
        let union = polygon_boolean(&a, &b, BooleanOp::Union).unwrap();
        assert_eq!(union.len(), 1);
        assert!((total_area(&union) - 175.0).abs() < 0.01, "{union:?}");
        let inter = polygon_boolean(&a, &b, BooleanOp::Intersection).unwrap();
        assert!((total_area(&inter) - 25.0).abs() < 0.01);
        let diff = polygon_boolean(&a, &b, BooleanOp::Difference).unwrap();
        assert!((total_area(&diff) - 75.0).abs() < 0.01);
        let xor = polygon_boolean(&a, &b, BooleanOp::Xor).unwrap();
        assert!((total_area(&xor) - 150.0).abs() < 0.01, "{xor:?}");
        assert!(polygons_intersect(&a, &b));
    }

    #[test]
    fn boolean_disjoint_contained_and_holes() {
        let a = square(0.0, 0.0, 10.0);
        let far = square(20.0, 20.0, 10.0);
        assert_eq!(
            polygon_boolean(&a, &far, BooleanOp::Union).unwrap().len(),
            2
        );
        assert!(polygon_boolean(&a, &far, BooleanOp::Intersection)
            .unwrap()
            .is_empty());
        assert!(
            (total_area(&polygon_boolean(&a, &far, BooleanOp::Difference).unwrap()) - 100.0).abs()
                < 0.01
        );
        assert!(!polygons_intersect(&a, &far));
        // Containment: difference makes a hole, xor likewise.
        let inner = square(2.0, 2.0, 4.0);
        let diff = polygon_boolean(&a, &inner, BooleanOp::Difference).unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].holes.len(), 1);
        assert!((total_area(&diff) - 84.0).abs() < 0.01);
        let xor = polygon_boolean(&a, &inner, BooleanOp::Xor).unwrap();
        assert!((total_area(&xor) - 84.0).abs() < 0.01);
        let inter = polygon_boolean(&a, &inner, BooleanOp::Intersection).unwrap();
        assert!((total_area(&inter) - 16.0).abs() < 0.01);
        // Degenerate contacts refused: shared edge, identical.
        let touching = square(10.0, 0.0, 10.0);
        assert!(polygon_boolean(&a, &touching, BooleanOp::Union).is_none());
        assert!(polygon_boolean(&a, &a.clone(), BooleanOp::Union).is_none());
        // Forged region refused.
        let forged = PolygonRegion {
            outer: square(0.0, 0.0, 2.0),
            holes: vec![square(0.0, 0.0, 10.0)],
        };
        assert!(region_area(&forged).is_none());
    }

    #[test]
    fn boolean_concave() {
        // L-shape unioned with a square filling its notch.
        let ell = vec![
            (0.0, 0.0),
            (10.0, 0.0),
            (10.0, 5.0),
            (5.0, 5.0),
            (5.0, 10.0),
            (0.0, 10.0),
        ];
        let notch = square(4.0, 4.0, 5.0); // overlaps both arms
        let union = polygon_boolean(&ell, &notch, BooleanOp::Union).unwrap();
        // |L|=75, |notch|=25, overlap = [4,9]x[4,5] + [4,5]x[5,9] = 5+4=9
        assert!((total_area(&union) - 91.0).abs() < 0.01, "{union:?}");
        let inter = polygon_boolean(&ell, &notch, BooleanOp::Intersection).unwrap();
        assert!((total_area(&inter) - 9.0).abs() < 0.01, "{inter:?}");
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        // Forged canvas through several entry points.
        let forged = Canvas {
            width: 65_536,
            height: 65_536,
            pixels: Vec::new(),
        };
        assert!(noise_report(&forged, 16).is_none());
        assert!(blockiness_report(&forged).is_none());
        assert!(copy_move_detect(&forged, 16, 8, 1.0).is_none());
        assert!(forensic_report(&forged).is_none());
        assert!(white_balance(&forged, WhitePoint::D65, WhitePoint::D50).is_none());
        // Extreme polygon coordinates.
        let wild = vec![(1.0e30, 0.0), (0.0, 1.0e30), (0.0, 0.0)];
        assert!(!polygon_is_simple(&wild));
        assert!(polygon_boolean(&wild, &square(0.0, 0.0, 1.0), BooleanOp::Union).is_none());
        // Oversized polygon refused by cap, not by O(n^2) work.
        let huge: Polygon18 = (0..(MAX_BOOLEAN_POINTS + 1))
            .map(|i| (i as f32, (i % 7) as f32))
            .collect();
        assert!(!polygon_is_simple(&huge));
    }
}
