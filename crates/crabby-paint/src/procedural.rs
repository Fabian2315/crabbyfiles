//! Procedural generation depth (Paint Leap-10).
//!
//! Earlier leaps can paint, filter, warp by homography and
//! dither, but nothing *generates* texture: no noise field, no
//! cellular pattern, no marble/wood/cloud synthesis. This
//! module adds deterministic, seeded procedural fields:
//!
//! - **Value noise** ([`value_noise`]) and **gradient
//!   (Perlin-style) noise** ([`gradient_noise`]) over a hashed
//!   integer lattice, both optionally tileable by wrapping the
//!   lattice at an integer period, so a generated texture can
//!   repeat seamlessly (the seam *score* in `pro_tools` can
//!   verify it).
//! - **fBm** ([`fbm`]): octave summation with lacunarity/gain,
//!   plus a ridged variant ([`ridged_fbm`]) for mountain/cloud
//!   silhouettes and domain warping ([`domain_warped_fbm`],
//!   Inigo Quilez style) for flowing, marbled fields.
//! - **Cellular / Worley noise** ([`worley`]): F1/F2 distances
//!   and the owning cell id, for cracked earth, cells, scales.
//! - **Pattern rendering** ([`render_pattern`]): clouds,
//!   marble, wood rings, checker, bricks and voronoi cells
//!   mapped through a two-colour ramp into a [`Canvas`], plus
//!   the raw scalar field ([`pattern_field`]) and its summary
//!   statistics ([`field_stats`]) for agent/GUI previews.
//!
//! Everything is a pure function of `(seed, coordinates)`:
//! the same spec always renders the same pixels, on any
//! machine (integer hashing only; no platform float hash).
//!
//! Hostile-input rules: canvas geometry is capped, octave /
//! frequency / scale parameters are sanitised to finite
//! ranges, non-finite coordinates sample as 0, and no public
//! function panics or unwraps on caller data.

use crate::canvas::Canvas;

/// Largest field/canvas side this module will generate.
pub const MAX_PROCEDURAL_DIM: u32 = 4096;
/// Largest total pixel count for a generated field.
pub const MAX_PROCEDURAL_PIXELS: u64 = 16_777_216;
/// Octave cap: beyond this, detail is sub-pixel anyway.
pub const MAX_OCTAVES: u32 = 10;
/// Lattice-period cap for tileable noise.
pub const MAX_TILE_PERIOD: i64 = 4096;

fn sane(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        fallback
    }
}

fn geometry_ok(width: u32, height: u32) -> bool {
    width >= 1
        && height >= 1
        && width <= MAX_PROCEDURAL_DIM
        && height <= MAX_PROCEDURAL_DIM
        && width as u64 * height as u64 <= MAX_PROCEDURAL_PIXELS
}

/// SplitMix64 finaliser: a strong, portable integer hash.
fn hash64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Hash a lattice point (and seed/octave salt) to `0.0..1.0`.
fn lattice_value(seed: u64, salt: u64, ix: i64, iy: i64) -> f32 {
    let h = hash64(
        seed ^ salt.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ (ix as u64).wrapping_mul(0xa24b_aed4_963e_e407)
            ^ (iy as u64).wrapping_mul(0x9fb2_1c65_1e98_df25),
    );
    // Top 24 bits -> exact f32 in [0, 1).
    (h >> 40) as f32 / 16_777_216.0
}

fn wrap_lattice(v: i64, period: Option<i64>) -> i64 {
    match period {
        Some(p) if p >= 1 => v.rem_euclid(p.min(MAX_TILE_PERIOD)),
        _ => v,
    }
}

/// A tile period must already be in range (proof18):
/// silently dropping/clamping it reported a tileable field
/// that does not tile at the requested period.
fn period_ok(period: Option<i64>) -> bool {
    period.is_none_or(|p| (1..=MAX_TILE_PERIOD).contains(&p))
}

fn smooth(t: f32) -> f32 {
    // Quintic smootherstep: zero 1st/2nd derivatives at ends.
    t * t * t * (t * (t * 6.0 - 15.0) + 10.0)
}

fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

/// Value noise at `(x, y)` in lattice units, output `0.0..1.0`.
/// With `period = Some(p)` the lattice wraps every `p` cells
/// on both axes, so the field tiles with period `p`.
pub fn value_noise(seed: u64, x: f32, y: f32, period: Option<i64>) -> f32 {
    // Coordinates past the lattice cap refuse as 0
    // instead of clamping/aliasing to the boundary
    // (proof25).
    if !x.is_finite() || !y.is_finite() || x.abs() > 1.0e7 || y.abs() > 1.0e7 || !period_ok(period)
    {
        return 0.0;
    }
    let ix = x.floor() as i64;
    let iy = y.floor() as i64;
    let fx = x - ix as f32;
    let fy = y - iy as f32;
    let v00 = lattice_value(seed, 0, wrap_lattice(ix, period), wrap_lattice(iy, period));
    let v10 = lattice_value(
        seed,
        0,
        wrap_lattice(ix + 1, period),
        wrap_lattice(iy, period),
    );
    let v01 = lattice_value(
        seed,
        0,
        wrap_lattice(ix, period),
        wrap_lattice(iy + 1, period),
    );
    let v11 = lattice_value(
        seed,
        0,
        wrap_lattice(ix + 1, period),
        wrap_lattice(iy + 1, period),
    );
    lerp(
        lerp(v00, v10, smooth(fx)),
        lerp(v01, v11, smooth(fx)),
        smooth(fy),
    )
}

/// One of 8 unit gradients chosen by the lattice hash.
fn gradient_at(seed: u64, ix: i64, iy: i64) -> (f32, f32) {
    const D: f32 = std::f32::consts::FRAC_1_SQRT_2;
    const GRADS: [(f32, f32); 8] = [
        (1.0, 0.0),
        (D, D),
        (0.0, 1.0),
        (-D, D),
        (-1.0, 0.0),
        (-D, -D),
        (0.0, -1.0),
        (D, -D),
    ];
    let h = hash64(
        seed ^ 0x51ed_270b_9e37_79b9
            ^ (ix as u64).wrapping_mul(0xa24b_aed4_963e_e407)
            ^ (iy as u64).wrapping_mul(0x9fb2_1c65_1e98_df25),
    );
    GRADS[(h & 7) as usize]
}

/// Gradient (Perlin-style) noise, output roughly `-1.0..1.0`
/// (0 at lattice points). Tileable with an integer `period`.
pub fn gradient_noise(seed: u64, x: f32, y: f32, period: Option<i64>) -> f32 {
    if !x.is_finite() || !y.is_finite() || x.abs() > 1.0e7 || y.abs() > 1.0e7 || !period_ok(period)
    {
        return 0.0;
    }
    let ix = x.floor() as i64;
    let iy = y.floor() as i64;
    let fx = x - ix as f32;
    let fy = y - iy as f32;
    let corner = |dx: i64, dy: i64| -> f32 {
        let (gx, gy) = gradient_at(
            seed,
            wrap_lattice(ix + dx, period),
            wrap_lattice(iy + dy, period),
        );
        gx * (fx - dx as f32) + gy * (fy - dy as f32)
    };
    let v = lerp(
        lerp(corner(0, 0), corner(1, 0), smooth(fx)),
        lerp(corner(0, 1), corner(1, 1), smooth(fx)),
        smooth(fy),
    );
    // Scale so typical extrema approach +-1 without clipping
    // the common case.
    (v * 1.414_213_5).clamp(-1.0, 1.0)
}

/// Which base noise an fBm stack sums.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoiseKind {
    Value,
    Gradient,
}

/// Parameters for an fBm stack. Build with [`FbmSpec::new`]
/// and adjust fields; every field is sanitised on use, so a
/// hand-built hostile spec cannot cause unbounded work.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FbmSpec {
    pub seed: u64,
    pub kind: NoiseKind,
    /// Octaves, clamped `1..=MAX_OCTAVES`.
    pub octaves: u32,
    /// Frequency multiplier per octave (sanitised 1..=8).
    pub lacunarity: f32,
    /// Amplitude multiplier per octave (sanitised 0..=1).
    pub gain: f32,
    /// Base frequency in lattice cells per input unit.
    pub frequency: f32,
    /// When set, each octave wraps at `period * lacunarity^n`
    /// rounded to an integer (exact tiling needs lacunarity 2).
    pub tile_period: Option<i64>,
}

impl FbmSpec {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            kind: NoiseKind::Gradient,
            octaves: 5,
            lacunarity: 2.0,
            gain: 0.5,
            frequency: 1.0,
            tile_period: None,
        }
    }

    fn valid(&self) -> bool {
        (1..=MAX_OCTAVES).contains(&self.octaves)
            && (1.0..=8.0).contains(&self.lacunarity)
            && (0.0..=1.0).contains(&self.gain)
            && (0.000_1..=1024.0).contains(&self.frequency)
            && period_ok(self.tile_period)
    }
}

impl Default for FbmSpec {
    fn default() -> Self {
        Self::new(0)
    }
}

fn base_noise(spec: &FbmSpec, octave: u32, x: f32, y: f32, period: Option<i64>) -> f32 {
    // Distinct salt per octave so octaves are decorrelated
    // even where their lattices coincide.
    let seed = spec.seed ^ (octave as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    match spec.kind {
        NoiseKind::Value => value_noise(seed, x, y, period) * 2.0 - 1.0,
        NoiseKind::Gradient => gradient_noise(seed, x, y, period),
    }
}

fn fbm_inner(spec: &FbmSpec, x: f32, y: f32, ridged: bool) -> f32 {
    // A forged spec is refused as 0, not sanitised into a
    // different field (proof18).
    if !x.is_finite() || !y.is_finite() || !spec.valid() {
        return 0.0;
    }
    let mut amp = 1.0f32;
    let mut freq = spec.frequency;
    let mut sum = 0.0f32;
    let mut norm = 0.0f32;
    for octave in 0..spec.octaves {
        let period = spec.tile_period.map(|p| {
            let scaled = p as f32 * freq / spec.frequency;
            // Octave period past the cap voids tiling; the
            // base-noise period check then refuses as 0
            // instead of clamping to a different period.
            scaled.round() as i64
        });
        // An octave coordinate past the noise cap voids
        // the whole sum, not one damped octave (proof25).
        if (x * freq).abs() > 1.0e7 || (y * freq).abs() > 1.0e7 {
            return 0.0;
        }
        let mut n = base_noise(spec, octave, x * freq, y * freq, period);
        if ridged {
            n = 1.0 - n.abs();
            n *= n;
            n = n * 2.0 - 1.0;
        }
        sum += amp * n;
        norm += amp;
        amp *= spec.gain;
        freq *= spec.lacunarity;
    }
    if norm > 0.0 {
        (sum / norm).clamp(-1.0, 1.0)
    } else {
        0.0
    }
}

/// Fractal Brownian motion, output `-1.0..1.0`.
pub fn fbm(spec: &FbmSpec, x: f32, y: f32) -> f32 {
    fbm_inner(spec, x, y, false)
}

/// Ridged fBm: sharp crests where the base noise crosses 0,
/// output `-1.0..1.0`. Good for mountains, lightning, veins.
pub fn ridged_fbm(spec: &FbmSpec, x: f32, y: f32) -> f32 {
    fbm_inner(spec, x, y, true)
}

/// Domain-warped fBm: the sample point is displaced by two
/// further fBm fields (`strength` in input units), producing
/// flowing, marbled structure. Output `-1.0..1.0`.
pub fn domain_warped_fbm(spec: &FbmSpec, x: f32, y: f32, strength: f32) -> f32 {
    if !x.is_finite() || !y.is_finite() || !(0.0..=64.0).contains(&strength) {
        return 0.0;
    }
    let qx = fbm(spec, x, y);
    let qy = fbm(spec, x + 5.2, y + 1.3);
    fbm(spec, x + strength * qx, y + strength * qy)
}

/// Cellular (Worley) sample: distances to the nearest and
/// second-nearest feature points, and the nearest cell's id
/// (a stable hash, usable as a per-cell colour seed).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WorleySample {
    pub f1: f32,
    pub f2: f32,
    pub cell_id: u64,
}

impl WorleySample {
    /// `f2 - f1`: near 0 at cell borders (crack lines).
    pub fn edge(&self) -> f32 {
        (self.f2 - self.f1).max(0.0)
    }
}

/// Worley noise at `(x, y)` in cell units. Feature points are
/// hashed inside each cell; the 3x3 neighbourhood is exact
/// because a point is never more than one cell away from
/// being the nearest. Tileable with an integer `period`.
pub fn worley(seed: u64, x: f32, y: f32, period: Option<i64>) -> WorleySample {
    if !x.is_finite() || !y.is_finite() || x.abs() > 1.0e6 || y.abs() > 1.0e6 || !period_ok(period)
    {
        return WorleySample {
            f1: 0.0,
            f2: 0.0,
            cell_id: 0,
        };
    }
    let cx = x.floor() as i64;
    let cy = y.floor() as i64;
    let mut f1 = f32::MAX;
    let mut f2 = f32::MAX;
    let mut cell_id = 0u64;
    for dy in -1..=1i64 {
        for dx in -1..=1i64 {
            let cell_x = cx + dx;
            let cell_y = cy + dy;
            let wx = wrap_lattice(cell_x, period);
            let wy = wrap_lattice(cell_y, period);
            // Feature point inside the (unwrapped) cell so the
            // distance is measured in continuous space; the
            // hash uses wrapped coords so tiles agree.
            let px = cell_x as f32 + lattice_value(seed, 11, wx, wy);
            let py = cell_y as f32 + lattice_value(seed, 23, wx, wy);
            let d = ((x - px) * (x - px) + (y - py) * (y - py)).sqrt();
            if d < f1 {
                f2 = f1;
                f1 = d;
                cell_id = hash64(
                    seed ^ (wx as u64).wrapping_mul(0xa24b_aed4_963e_e407)
                        ^ (wy as u64).wrapping_mul(0x9fb2_1c65_1e98_df25),
                );
            } else if d < f2 {
                f2 = d;
            }
        }
    }
    WorleySample {
        f1: f1.min(4.0),
        f2: f2.min(4.0),
        cell_id,
    }
}

/// A renderable procedural pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatternKind {
    /// Soft fBm clouds.
    Clouds,
    /// Ridged fBm (mountains / veins).
    Ridged,
    /// Domain-warped fBm (flowing marble-like field).
    Warped,
    /// Sine bands perturbed by fBm: classic marble.
    Marble,
    /// Concentric perturbed rings: wood grain.
    Wood,
    /// Two-colour checkerboard (`scale` = squares across).
    Checker,
    /// Running-bond brick courses with mortar lines.
    Bricks,
    /// Voronoi cells shaded per cell, darkened at borders.
    Cells,
    /// Cracked earth: bright cell interiors, dark F2-F1 cracks.
    Cracks,
}

impl PatternKind {
    pub fn name(&self) -> &'static str {
        match self {
            PatternKind::Clouds => "clouds",
            PatternKind::Ridged => "ridged",
            PatternKind::Warped => "warped",
            PatternKind::Marble => "marble",
            PatternKind::Wood => "wood",
            PatternKind::Checker => "checker",
            PatternKind::Bricks => "bricks",
            PatternKind::Cells => "cells",
            PatternKind::Cracks => "cracks",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "clouds" => Some(PatternKind::Clouds),
            "ridged" => Some(PatternKind::Ridged),
            "warped" => Some(PatternKind::Warped),
            "marble" => Some(PatternKind::Marble),
            "wood" => Some(PatternKind::Wood),
            "checker" => Some(PatternKind::Checker),
            "bricks" => Some(PatternKind::Bricks),
            "cells" => Some(PatternKind::Cells),
            "cracks" => Some(PatternKind::Cracks),
            _ => None,
        }
    }

    pub fn all() -> [PatternKind; 9] {
        [
            PatternKind::Clouds,
            PatternKind::Ridged,
            PatternKind::Warped,
            PatternKind::Marble,
            PatternKind::Wood,
            PatternKind::Checker,
            PatternKind::Bricks,
            PatternKind::Cells,
            PatternKind::Cracks,
        ]
    }
}

/// How to render a pattern: kind, seed, feature scale and the
/// two ramp colours (ARGB). Sanitised on use.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PatternSpec {
    pub kind: PatternKind,
    pub seed: u64,
    /// Features across the width (sanitised 0.05..=256).
    pub scale: f32,
    pub octaves: u32,
    /// Ramp colour at field value 0.
    pub color_a: u32,
    /// Ramp colour at field value 1.
    pub color_b: u32,
    /// Make noise-based kinds tile seamlessly (integer period
    /// derived from `scale`; checker/bricks always tile when
    /// `scale` is integral).
    pub tileable: bool,
}

impl PatternSpec {
    fn valid(&self) -> bool {
        if !(0.05..=256.0).contains(&self.scale) || !(1..=MAX_OCTAVES).contains(&self.octaves) {
            return false;
        }
        if self.tileable {
            // Only lattice-wrapped kinds tile, and only at
            // an integer scale: marble/wood/warped sine and
            // domain terms do not wrap, so a tileable claim
            // for them was a seam reported as seamless
            // (proof18).
            let integer_scale = self.scale.fract() == 0.0;
            let tileable_kind = matches!(
                self.kind,
                PatternKind::Clouds
                    | PatternKind::Ridged
                    | PatternKind::Checker
                    | PatternKind::Bricks
                    | PatternKind::Cells
                    | PatternKind::Cracks
            );
            if !integer_scale || !tileable_kind {
                return false;
            }
        }
        true
    }

    pub fn new(kind: PatternKind, seed: u64) -> Self {
        Self {
            kind,
            seed,
            scale: 4.0,
            octaves: 5,
            color_a: 0xff10_2030,
            color_b: 0xfff2_f5f8,
            tileable: false,
        }
    }
}

/// Scalar field value `0.0..1.0` for one normalised point
/// (`u`, `v` in `0..1` across the pattern; `aspect` = h/w so
/// features stay square on non-square canvases).
pub fn pattern_value(spec: &PatternSpec, u: f32, v: f32, aspect: f32) -> f32 {
    // The domain is u, v in 0..=1 (proof25): outside it
    // refuses as 0 instead of clamping to an alias. A
    // tileable spec also needs a positive-integer aspect:
    // y is scaled by aspect but the lattice wraps at the
    // x period, so a fractional aspect leaves a vertical
    // seam under a seamless claim.
    if !(0.0..=1.0).contains(&u)
        || !(0.0..=1.0).contains(&v)
        || !spec.valid()
        || !(0.01..=100.0).contains(&aspect)
        || (spec.tileable && (aspect < 0.999 || (aspect - aspect.round()).abs() > 1e-6))
    {
        return 0.0;
    }
    let scale = spec.scale;
    let x = u * scale;
    let y = v * scale * aspect;
    let period = if spec.tileable {
        Some((scale.round() as i64).clamp(1, MAX_TILE_PERIOD))
    } else {
        None
    };
    let fbm_spec = FbmSpec {
        seed: spec.seed,
        kind: NoiseKind::Gradient,
        octaves: spec.octaves,
        lacunarity: 2.0,
        gain: 0.5,
        frequency: 1.0,
        tile_period: period,
    };
    let value = match spec.kind {
        PatternKind::Clouds => fbm(&fbm_spec, x, y) * 0.5 + 0.5,
        PatternKind::Ridged => ridged_fbm(&fbm_spec, x, y) * 0.5 + 0.5,
        PatternKind::Warped => domain_warped_fbm(&fbm_spec, x, y, 1.5) * 0.5 + 0.5,
        PatternKind::Marble => {
            let turb = fbm(&fbm_spec, x, y);
            ((x + 2.5 * turb) * std::f32::consts::PI).sin() * 0.5 + 0.5
        }
        PatternKind::Wood => {
            let cx = x - scale * 0.5;
            let cy = y - scale * aspect * 0.5;
            let r = (cx * cx + cy * cy).sqrt();
            let turb = fbm(&fbm_spec, x, y) * 0.6;
            ((r * 2.0 + turb) * std::f32::consts::TAU).sin() * 0.5 + 0.5
        }
        PatternKind::Checker => {
            let ix = x.floor() as i64;
            let iy = y.floor() as i64;
            if (ix + iy).rem_euclid(2) == 0 {
                0.0
            } else {
                1.0
            }
        }
        PatternKind::Bricks => {
            // Brick 2 units wide, 1 tall, half-offset alternate
            // courses; mortar where either local coord is near
            // an edge.
            let row = y.floor();
            let offset = if (row as i64).rem_euclid(2) == 0 {
                0.0
            } else {
                1.0
            };
            let bx = (x + offset).rem_euclid(2.0);
            let by = y.rem_euclid(1.0);
            let mortar = bx < 0.08 || bx > 1.92 || by < 0.10 || by > 0.90;
            if mortar {
                0.0
            } else {
                // Slight per-brick tone variation.
                let id = ((x + offset) / 2.0).floor() as i64;
                0.55 + 0.45 * lattice_value(spec.seed, 7, id, row as i64)
            }
        }
        PatternKind::Cells => {
            let w = worley(spec.seed, x, y, period);
            let tone = (w.cell_id >> 40) as f32 / 16_777_216.0;
            let border = (w.edge() * 6.0).clamp(0.0, 1.0);
            (0.25 + 0.75 * tone) * (0.25 + 0.75 * border)
        }
        PatternKind::Cracks => {
            let w = worley(spec.seed, x, y, period);
            (w.edge() * 3.0).clamp(0.0, 1.0)
        }
    };
    sane(value, 0.0, 1.0, 0.0)
}

/// The raw scalar field for a `width`x`height` pattern, row
/// major, values `0.0..1.0`. `None` on hostile geometry.
pub fn pattern_field(spec: &PatternSpec, width: u32, height: u32) -> Option<Vec<f32>> {
    if !geometry_ok(width, height) || !spec.valid() {
        return None;
    }
    let aspect = height as f32 / width as f32;
    if spec.tileable && (aspect < 0.999 || (aspect - aspect.round()).abs() > 1e-6) {
        return None;
    }
    let mut out = Vec::with_capacity((width as u64 * height as u64) as usize);
    for py in 0..height {
        let v = (py as f32 + 0.5) / height as f32;
        for px in 0..width {
            let u = (px as f32 + 0.5) / width as f32;
            out.push(pattern_value(spec, u, v, aspect));
        }
    }
    Some(out)
}

/// Summary statistics of a scalar field.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FieldStats {
    pub count: usize,
    pub min: f32,
    pub max: f32,
    pub mean: f32,
    pub std_dev: f32,
    /// Fraction of samples above 0.5.
    pub coverage: f32,
}

/// Statistics over a field. `None` when any sample is
/// non-finite or the field exceeds
/// [`MAX_PROCEDURAL_PIXELS`] samples: silently summarising
/// only a subset/prefix would report min/max/mean for a
/// different field than the caller handed in (proof18).
pub fn field_stats(field: &[f32]) -> Option<FieldStats> {
    if field.len() as u64 > MAX_PROCEDURAL_PIXELS || field.iter().any(|v| !v.is_finite()) {
        return None;
    }
    let mut count = 0usize;
    let mut min = f32::MAX;
    let mut max = f32::MIN;
    let mut sum = 0.0f64;
    let mut above = 0usize;
    for &v in field.iter() {
        if !v.is_finite() {
            continue;
        }
        count += 1;
        min = min.min(v);
        max = max.max(v);
        sum += v as f64;
        if v > 0.5 {
            above += 1;
        }
    }
    if count == 0 {
        return None;
    }
    let mean = sum / count as f64;
    let mut var = 0.0f64;
    for &v in field.iter() {
        if v.is_finite() {
            var += (v as f64 - mean) * (v as f64 - mean);
        }
    }
    Some(FieldStats {
        count,
        min,
        max,
        mean: mean as f32,
        std_dev: (var / count as f64).sqrt() as f32,
        coverage: above as f32 / count as f32,
    })
}

fn ramp(a: u32, b: u32, t: f32) -> u32 {
    // Premultiplied: a transparent endpoint's stored RGB
    // must not tint the ramp (proof round 7).
    let t = sane(t, 0.0, 1.0, 0.0);
    let premult = |c: u32| {
        let alpha = (c >> 24) as f32 / 255.0;
        [
            (c >> 24) as f32,
            ((c >> 16) & 0xff) as f32 * alpha,
            ((c >> 8) & 0xff) as f32 * alpha,
            (c & 0xff) as f32 * alpha,
        ]
    };
    let (pa, pb) = (premult(a), premult(b));
    let mut out = [0f32; 4];
    for i in 0..4 {
        out[i] = pa[i] + (pb[i] - pa[i]) * t;
    }
    if out[0] < 0.5 {
        return 0;
    }
    let alpha = out[0] / 255.0;
    let chan = |v: f32| ((v / alpha).round().clamp(0.0, 255.0)) as u32;
    ((out[0].round() as u32) << 24) | (chan(out[1]) << 16) | (chan(out[2]) << 8) | chan(out[3])
}

/// Render a pattern into a canvas through the colour ramp.
/// `None` on hostile geometry.
pub fn render_pattern(spec: &PatternSpec, width: u32, height: u32) -> Option<Canvas> {
    let field = pattern_field(spec, width, height)?;
    let pixels: Vec<u32> = field
        .iter()
        .map(|&v| ramp(spec.color_a, spec.color_b, v))
        .collect();
    Canvas::from_pixels(width, height, pixels)
}

/// Normalise a field in place to `0.0..1.0` by its finite
/// min/max. A flat field becomes all 0.5. Returns the
/// original `(min, max)`, or `None` (field untouched) if
/// nothing is finite or the field is over the sample cap.
pub fn normalize_field(field: &mut [f32]) -> Option<(f32, f32)> {
    let stats = field_stats(field)?;
    // f64 span: [-3e38, 3e38] overflowed f32 span to inf
    // and wrote NaN while returning Some (proof round 7).
    let span = stats.max as f64 - stats.min as f64;
    for v in field.iter_mut() {
        *v = if span > 1.0e-9 {
            ((*v as f64 - stats.min as f64) / span) as f32
        } else {
            0.5
        };
    }
    Some((stats.min, stats.max))
}

/// Threshold a field into a two-colour canvas (values at or
/// above `threshold` take `color_b`). Useful for masks and
/// stencil-style artwork from any field above.
pub fn threshold_field(
    field: &[f32],
    width: u32,
    height: u32,
    threshold: f32,
    color_a: u32,
    color_b: u32,
) -> Option<Canvas> {
    if !geometry_ok(width, height)
        || field.len() as u64 != width as u64 * height as u64
        || !(-1.0..=2.0).contains(&threshold)
        || field.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    // Alpha-0 colours canonicalise to transparent black;
    // stored RGB must not be copied into the canvas
    // (proof18).
    let canonical = |c: u32| if c >> 24 == 0 { 0 } else { c };
    let (color_a, color_b) = (canonical(color_a), canonical(color_b));
    let pixels: Vec<u32> = field
        .iter()
        .map(|&v| if v >= threshold { color_b } else { color_a })
        .collect();
    Canvas::from_pixels(width, height, pixels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_is_deterministic_and_bounded() {
        for i in 0..200 {
            let x = i as f32 * 0.37;
            let y = i as f32 * -0.19;
            let a = value_noise(42, x, y, None);
            assert_eq!(a, value_noise(42, x, y, None));
            assert!((0.0..=1.0).contains(&a));
            let g = gradient_noise(42, x, y, None);
            assert!((-1.0..=1.0).contains(&g));
        }
        // Different seeds decorrelate.
        assert_ne!(
            value_noise(1, 0.3, 0.7, None),
            value_noise(2, 0.3, 0.7, None)
        );
        // Non-finite input is safe.
        assert_eq!(value_noise(1, f32::NAN, 0.0, None), 0.0);
        assert_eq!(gradient_noise(1, f32::INFINITY, 0.0, None), 0.0);
    }

    #[test]
    fn gradient_noise_is_zero_at_lattice_points() {
        for ix in -3..3 {
            for iy in -3..3 {
                assert!(gradient_noise(9, ix as f32, iy as f32, None).abs() < 1e-6);
            }
        }
    }

    #[test]
    fn tileable_noise_wraps_exactly() {
        for i in 0..50 {
            let x = i as f32 * 0.31;
            let y = i as f32 * 0.17;
            let a = value_noise(7, x, y, Some(4));
            let b = value_noise(7, x + 4.0, y + 8.0, Some(4));
            assert!((a - b).abs() < 1e-5, "{a} vs {b}");
            let g1 = gradient_noise(7, x, y, Some(4));
            let g2 = gradient_noise(7, x + 4.0, y, Some(4));
            assert!((g1 - g2).abs() < 1e-5);
            let w1 = worley(7, x, y, Some(4));
            let w2 = worley(7, x + 4.0, y, Some(4));
            assert!((w1.f1 - w2.f1).abs() < 1e-4);
            assert_eq!(w1.cell_id, w2.cell_id);
        }
    }

    #[test]
    fn fbm_bounded_and_octaves_clamped() {
        let mut spec = FbmSpec::new(3);
        spec.octaves = 10_000;
        spec.lacunarity = f32::NAN;
        spec.gain = 99.0;
        for i in 0..100 {
            let v = fbm(&spec, i as f32 * 0.1, i as f32 * 0.07);
            assert!((-1.0..=1.0).contains(&v));
            let r = ridged_fbm(&spec, i as f32 * 0.1, 0.0);
            assert!((-1.0..=1.0).contains(&r));
            let w = domain_warped_fbm(&spec, i as f32 * 0.1, 0.0, f32::INFINITY);
            assert!((-1.0..=1.0).contains(&w));
        }
    }

    #[test]
    fn worley_f1_never_exceeds_f2() {
        for i in 0..300 {
            let w = worley(5, i as f32 * 0.23, i as f32 * 0.11, None);
            assert!(w.f1 <= w.f2 + 1e-6);
            assert!(w.edge() >= 0.0);
        }
        let bad = worley(5, f32::NAN, 0.0, None);
        assert_eq!(bad.f1, 0.0);
    }

    #[test]
    fn patterns_render_and_differ() {
        for kind in PatternKind::all() {
            assert_eq!(PatternKind::from_name(kind.name()), Some(kind));
            let spec = PatternSpec::new(kind, 11);
            let canvas = render_pattern(&spec, 64, 48).unwrap();
            assert_eq!(canvas.pixels.len(), 64 * 48);
            let field = pattern_field(&spec, 64, 48).unwrap();
            let stats = field_stats(&field).unwrap();
            assert!(stats.min >= 0.0 && stats.max <= 1.0);
            assert!(stats.std_dev > 0.01, "{kind:?} should vary");
        }
        assert_eq!(PatternKind::from_name("nope"), None);
        assert_eq!(
            PatternKind::from_name(" Marble "),
            Some(PatternKind::Marble)
        );
    }

    #[test]
    fn checker_and_bricks_have_expected_structure() {
        let mut spec = PatternSpec::new(PatternKind::Checker, 0);
        spec.scale = 4.0;
        // Centres of adjacent squares alternate.
        assert_eq!(pattern_value(&spec, 0.125, 0.125, 1.0), 0.0);
        assert_eq!(pattern_value(&spec, 0.375, 0.125, 1.0), 1.0);
        assert_eq!(pattern_value(&spec, 0.375, 0.375, 1.0), 0.0);
        let mut bricks = PatternSpec::new(PatternKind::Bricks, 0);
        bricks.scale = 4.0;
        // On a horizontal mortar line (v at a course boundary).
        assert_eq!(pattern_value(&bricks, 0.3, 0.0, 1.0), 0.0);
        // Inside a brick.
        assert!(pattern_value(&bricks, 0.3, 0.125, 1.0) > 0.5);
    }

    #[test]
    fn tileable_pattern_seam_is_continuous() {
        let mut spec = PatternSpec::new(PatternKind::Clouds, 21);
        spec.scale = 4.0;
        spec.tileable = true;
        // u=0 and u=1 are the same lattice line when tiled.
        for i in 0..20 {
            let v = i as f32 / 20.0;
            let a = pattern_value(&spec, 0.0, v, 1.0);
            let b = pattern_value(&spec, 1.0, v, 1.0);
            assert!((a - b).abs() < 1e-4, "{a} vs {b}");
        }
    }

    #[test]
    fn hostile_geometry_and_fields_refused() {
        let spec = PatternSpec::new(PatternKind::Clouds, 1);
        assert!(render_pattern(&spec, 0, 10).is_none());
        assert!(render_pattern(&spec, MAX_PROCEDURAL_DIM + 1, 1).is_none());
        assert!(field_stats(&[]).is_none());
        assert!(field_stats(&[f32::NAN, f32::INFINITY]).is_none());
        assert!(threshold_field(&[0.5], 2, 2, 0.5, 0, 1).is_none());
    }

    #[test]
    fn normalize_and_threshold() {
        // A non-finite sample refuses whole, untouched
        // (proof18).
        let mut field = vec![2.0, 4.0, 6.0, f32::NAN];
        assert!(normalize_field(&mut field).is_none());
        assert_eq!(field[0], 2.0);
        let mut field = vec![2.0, 4.0, 6.0];
        let (min, max) = normalize_field(&mut field).unwrap();
        assert_eq!((min, max), (2.0, 6.0));
        assert_eq!(field[0], 0.0);
        assert_eq!(field[2], 1.0);
        let mut flat = vec![3.0, 3.0];
        normalize_field(&mut flat).unwrap();
        assert_eq!(flat, vec![0.5, 0.5]);
        let canvas =
            threshold_field(&[0.1, 0.9, 0.5, 0.4], 2, 2, 0.5, 0xff00_0000, 0xffff_ffff).unwrap();
        assert_eq!(
            canvas.pixels,
            vec![0xff00_0000, 0xffff_ffff, 0xffff_ffff, 0xff00_0000]
        );
    }

    #[test]
    fn field_stats_known_values() {
        let stats = field_stats(&[0.0, 0.5, 1.0]).unwrap();
        assert_eq!(stats.count, 3);
        assert!((stats.mean - 0.5).abs() < 1e-6);
        assert!((stats.coverage - 1.0 / 3.0).abs() < 1e-6);
        assert!(stats.std_dev > 0.4 && stats.std_dev < 0.42);
    }
}
