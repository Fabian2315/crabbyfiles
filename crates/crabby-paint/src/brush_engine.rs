//! Brush engine depth: deterministic jitter/scatter dynamics,
//! procedural texture stamps, named presets with a bounded
//! text interchange format, and stroke planning separated from
//! painting so a plan can be previewed, counted or replayed.
//!
//! The existing dynamics in `paint_ops` cover pressure,
//! velocity, taper and stabilizer smoothing; this module adds
//! the *randomised* side of a brush (size/opacity/hue jitter,
//! scatter, angle jitter) plus texture masks, all driven by a
//! seeded PRNG so the same preset + path + seed always paints
//! the same stroke. Pure Rust, no new dependencies.
//!
//! Honest limits: texture masks are procedural patterns, not
//! sampled bitmap tips; stamps are discs (angle jitter rotates
//! the texture, it does not squash the stamp into an ellipse);
//! hue jitter goes through HSV, so greys stay grey.

use crate::canonical::{is_invisible_name_char, parse_canonical_f32, parse_canonical_u64};
use crate::canvas::{blend_over, clamp_or, hsv_to_argb, rgb_to_hsv, Canvas};

/// Largest brush radius (pixels) a preset may carry.
pub const MAX_BRUSH_RADIUS: f32 = 512.0;
/// Most stamps one planned stroke may contain.
pub const MAX_PLANNED_STAMPS: usize = 65_536;
/// Most path points accepted for planning.
pub const MAX_PATH_POINTS: usize = 8_192;
/// Largest preset text accepted by [`BrushPreset::from_text`].
pub const MAX_PRESET_BYTES: usize = 8_192;
/// Longest preset name kept (chars).
pub const MAX_PRESET_NAME_CHARS: usize = 64;
/// Work budget for one [`apply_stamps`] batch: summed
/// clipped stamp-bbox area. Stamps (65,536) and radius
/// (at most 1,024) were capped separately, but
/// their product was ~68B pixel visits on a large canvas.
pub const MAX_BRUSH_WORK: u64 = 536_870_912;

/// Procedural texture mask applied inside a stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextureKind {
    None,
    Checker,
    Hatch,
    CrossHatch,
    Dots,
    Noise,
    Rings,
}

impl TextureKind {
    pub fn label(self) -> &'static str {
        match self {
            TextureKind::None => "none",
            TextureKind::Checker => "checker",
            TextureKind::Hatch => "hatch",
            TextureKind::CrossHatch => "cross-hatch",
            TextureKind::Dots => "dots",
            TextureKind::Noise => "noise",
            TextureKind::Rings => "rings",
        }
    }

    /// Exact label spelling only (proof round 10): the
    /// preset format writes `label()`, so a case/alias
    /// variant is a spelling no encoder emitted.
    pub fn from_label(text: &str) -> Option<Self> {
        match text {
            "none" => Some(TextureKind::None),
            "checker" => Some(TextureKind::Checker),
            "hatch" => Some(TextureKind::Hatch),
            "cross-hatch" => Some(TextureKind::CrossHatch),
            "dots" => Some(TextureKind::Dots),
            "noise" => Some(TextureKind::Noise),
            "rings" => Some(TextureKind::Rings),
            _ => None,
        }
    }

    pub fn all() -> [TextureKind; 7] {
        [
            TextureKind::None,
            TextureKind::Checker,
            TextureKind::Hatch,
            TextureKind::CrossHatch,
            TextureKind::Dots,
            TextureKind::Noise,
            TextureKind::Rings,
        ]
    }

    /// Mask value 0..=1 at stamp-local coordinates `x, y`
    /// (pixels from the stamp centre, already rotated by the
    /// stamp angle). `scale` is the pattern period in pixels
    /// (clamped 1..=256). Deterministic for every input,
    /// including non-finite coordinates (which mask to 0).
    pub fn mask(self, x: f32, y: f32, scale: f32) -> f32 {
        if !x.is_finite() || !y.is_finite() {
            return 0.0;
        }
        let s = clamp_or(scale, 1.0, 256.0, 8.0);
        match self {
            TextureKind::None => 1.0,
            TextureKind::Checker => {
                // Reduce mod 2 before adding: extreme
                // finite coordinates saturate both casts to
                // i64::MAX and cx + cy overflowed.
                let cx = ((x / s).floor() as i64).rem_euclid(2);
                let cy = ((y / s).floor() as i64).rem_euclid(2);
                if (cx + cy) % 2 == 0 {
                    1.0
                } else {
                    0.0
                }
            }
            TextureKind::Hatch => {
                let phase = ((x + y) / s).rem_euclid(1.0);
                if phase < 0.5 {
                    1.0
                } else {
                    0.0
                }
            }
            TextureKind::CrossHatch => {
                let a = ((x + y) / s).rem_euclid(1.0) < 0.5;
                let b = ((x - y) / s).rem_euclid(1.0) < 0.5;
                if a || b {
                    1.0
                } else {
                    0.0
                }
            }
            TextureKind::Dots => {
                // Distance to the nearest lattice point.
                let gx = (x / s).round() * s;
                let gy = (y / s).round() * s;
                let d = ((x - gx) * (x - gx) + (y - gy) * (y - gy)).sqrt();
                clamp_or(1.0 - d / (s * 0.5), 0.0, 1.0, 0.0)
            }
            TextureKind::Noise => {
                // Integer hash of the cell: stable across runs
                // and platforms, no PRNG state to carry.
                let cx = (x / s).floor() as i64 as u64;
                let cy = (y / s).floor() as i64 as u64;
                let mut h = cx.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(23)
                    ^ cy.wrapping_mul(0xC2B2_AE3D_27D4_EB4F);
                h ^= h >> 29;
                h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
                h ^= h >> 32;
                (h % 1000) as f32 / 999.0
            }
            TextureKind::Rings => {
                let d = (x * x + y * y).sqrt();
                let phase = (d / s).rem_euclid(1.0);
                if phase < 0.5 {
                    1.0
                } else {
                    0.0
                }
            }
        }
    }
}

/// A named brush preset: base geometry plus jitter/scatter/
/// texture dynamics. [`BrushPreset::sanitized`] clamps every
/// field for callers who explicitly want that; planning,
/// painting and serialising refuse a preset that is not
/// already sanitised instead of silently applying a
/// different brush (proof21).
#[derive(Clone, Debug, PartialEq)]
pub struct BrushPreset {
    pub name: String,
    /// Stamp radius in pixels (0.5..=MAX_BRUSH_RADIUS).
    pub radius: f32,
    /// Edge hardness 0..=1 (1 = hard rim).
    pub hardness: f32,
    /// Overall opacity multiplier 0..=1.
    pub opacity: f32,
    /// Stamp spacing as a fraction of radius (0.02..=2).
    pub spacing_frac: f32,
    /// Size jitter 0..=1: radius scales by 1 ± jitter.
    pub size_jitter: f32,
    /// Opacity jitter 0..=1: alpha scales down by up to this.
    pub opacity_jitter: f32,
    /// Hue jitter in degrees (0..=180, ±).
    pub hue_jitter_deg: f32,
    /// Scatter distance in pixels (0..=512, random direction).
    pub scatter_px: f32,
    /// Texture rotation jitter in degrees (0..=180, ±).
    pub angle_jitter_deg: f32,
    pub texture: TextureKind,
    /// Texture period in pixels (1..=256).
    pub texture_scale: f32,
    /// How strongly the texture bites 0..=1 (0 = ignore mask).
    pub texture_strength: f32,
    /// PRNG seed; same seed + path + preset = same stroke.
    pub seed: u64,
}

impl Default for BrushPreset {
    fn default() -> Self {
        Self {
            name: "Round".into(),
            radius: 12.0,
            hardness: 0.8,
            opacity: 1.0,
            spacing_frac: 0.25,
            size_jitter: 0.0,
            opacity_jitter: 0.0,
            hue_jitter_deg: 0.0,
            scatter_px: 0.0,
            angle_jitter_deg: 0.0,
            texture: TextureKind::None,
            texture_scale: 8.0,
            texture_strength: 0.0,
            seed: 1,
        }
    }
}

impl BrushPreset {
    /// Clamp every field into its legal range; non-finite
    /// values fall back to the default preset's field.
    pub fn sanitized(mut self) -> Self {
        let d = BrushPreset::default();
        self.name = sanitize_preset_name(&self.name);
        self.radius = clamp_or(self.radius, 0.5, MAX_BRUSH_RADIUS, d.radius);
        self.hardness = clamp_or(self.hardness, 0.0, 1.0, d.hardness);
        self.opacity = clamp_or(self.opacity, 0.0, 1.0, d.opacity);
        self.spacing_frac = clamp_or(self.spacing_frac, 0.02, 2.0, d.spacing_frac);
        self.size_jitter = clamp_or(self.size_jitter, 0.0, 1.0, 0.0);
        self.opacity_jitter = clamp_or(self.opacity_jitter, 0.0, 1.0, 0.0);
        self.hue_jitter_deg = clamp_or(self.hue_jitter_deg, 0.0, 180.0, 0.0);
        self.scatter_px = clamp_or(self.scatter_px, 0.0, MAX_BRUSH_RADIUS, 0.0);
        self.angle_jitter_deg = clamp_or(self.angle_jitter_deg, 0.0, 180.0, 0.0);
        self.texture_scale = clamp_or(self.texture_scale, 1.0, 256.0, d.texture_scale);
        self.texture_strength = clamp_or(self.texture_strength, 0.0, 1.0, 0.0);
        self
    }

    /// True when every field is already in its documented
    /// range and the name is already sanitised — the
    /// producer invariant consumers require (proof21).
    pub(crate) fn is_valid(&self) -> bool {
        self.clone().sanitized() == *self
    }

    /// Built-in preset shelf (all already sanitized).
    pub fn builtins() -> Vec<BrushPreset> {
        vec![
            BrushPreset::default(),
            BrushPreset {
                name: "Soft Airbrush".into(),
                radius: 32.0,
                hardness: 0.1,
                opacity: 0.35,
                spacing_frac: 0.1,
                ..BrushPreset::default()
            },
            BrushPreset {
                name: "Scatter Spray".into(),
                radius: 4.0,
                hardness: 0.9,
                spacing_frac: 0.6,
                size_jitter: 0.7,
                opacity_jitter: 0.6,
                scatter_px: 28.0,
                seed: 7,
                ..BrushPreset::default()
            },
            BrushPreset {
                name: "Canvas Grain".into(),
                radius: 18.0,
                hardness: 0.6,
                texture: TextureKind::Noise,
                texture_scale: 3.0,
                texture_strength: 0.7,
                seed: 11,
                ..BrushPreset::default()
            },
            BrushPreset {
                name: "Hatch Pen".into(),
                radius: 10.0,
                hardness: 1.0,
                texture: TextureKind::CrossHatch,
                texture_scale: 6.0,
                texture_strength: 1.0,
                angle_jitter_deg: 15.0,
                seed: 13,
                ..BrushPreset::default()
            },
            BrushPreset {
                name: "Confetti".into(),
                radius: 6.0,
                hardness: 1.0,
                spacing_frac: 0.9,
                size_jitter: 0.5,
                hue_jitter_deg: 120.0,
                scatter_px: 18.0,
                angle_jitter_deg: 180.0,
                texture: TextureKind::Dots,
                texture_scale: 5.0,
                texture_strength: 0.8,
                seed: 17,
                ..BrushPreset::default()
            },
        ]
        .into_iter()
        .map(|p| p.sanitized())
        .collect()
    }

    /// Serialize as `key=value` lines (the `.crabbybrush`
    /// interchange text). Round-trips through [`Self::from_text`].
    /// An unsanitised preset serialises to the empty string
    /// rather than a sanitised different brush (proof21).
    pub fn to_text(&self) -> String {
        if !self.is_valid() {
            return String::new();
        }
        let p = self.clone();
        format!(
            "name={}\nradius={}\nhardness={}\nopacity={}\nspacing={}\n\
             size_jitter={}\nopacity_jitter={}\nhue_jitter={}\nscatter={}\n\
             angle_jitter={}\ntexture={}\ntexture_scale={}\ntexture_strength={}\nseed={}\n",
            p.name,
            p.radius,
            p.hardness,
            p.opacity,
            p.spacing_frac,
            p.size_jitter,
            p.opacity_jitter,
            p.hue_jitter_deg,
            p.scatter_px,
            p.angle_jitter_deg,
            p.texture.label(),
            p.texture_scale,
            p.texture_strength,
            p.seed,
        )
    }

    /// Parse preset text. Bounded input, unknown keys ignored
    /// (forward compatibility), malformed numbers and unknown
    /// textures are errors naming the line. `#` starts a
    /// comment. The result is sanitized.
    pub fn from_text(text: &str) -> Result<BrushPreset, String> {
        if text.len() > MAX_PRESET_BYTES {
            return Err(format!("preset text over {MAX_PRESET_BYTES} bytes"));
        }
        let mut p = BrushPreset::default();
        let mut seen_keys: Vec<&str> = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            // A '#' glued to the name value is not a
            // comment: the parser truncated `A#B` to `A`
            // while the sanitiser deletes '#' on encode
            // (`AB`) — one name, two presets (proof 11).
            // `name=Ink # comment` stays legal.
            if let Some((k, v)) = raw.split_once('=') {
                if k.trim() == "name" {
                    if let Some(pos) = v.find('#') {
                        if pos == 0 || !v[..pos].ends_with(char::is_whitespace) {
                            return Err(format!(
                                "line {}: '#' in preset name is not a comment here",
                                i + 1
                            ));
                        }
                    }
                }
            }
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("line {}: expected key=value", i + 1))?;
            let (key, value) = (key.trim(), value.trim());
            // Canonical spelling only (proof round 9):
            // `+5`, `05`, `5.`, `.5`, `5e0`, `-0`, `NaN`
            // and `inf` are spellings `to_text` never
            // emits; refuse instead of reinterpreting.
            let num = |v: &str| -> Result<f32, String> {
                parse_canonical_f32(v).ok_or_else(|| format!("line {}: bad number {v:?}", i + 1))
            };
            // Values the sanitiser would clamp are refused,
            // not repaired into a different brush than the
            // file displays (proof round 11).
            let ranged = |v: &str, lo: f32, hi: f32| -> Result<f32, String> {
                let x = num(v)?;
                if (lo..=hi).contains(&x) {
                    Ok(x)
                } else {
                    Err(format!("line {}: value {v:?} outside {lo}..={hi}", i + 1))
                }
            };
            // Duplicate known keys refuse instead of silently
            // taking the last value (a preset could display
            // one radius and apply another); unknown keys
            // stay ignored for forward compatibility.
            const KNOWN_KEYS: [&str; 14] = [
                "name",
                "radius",
                "hardness",
                "opacity",
                "spacing",
                "size_jitter",
                "opacity_jitter",
                "hue_jitter",
                "scatter",
                "angle_jitter",
                "texture",
                "texture_scale",
                "texture_strength",
                "seed",
            ];
            if KNOWN_KEYS.contains(&key) {
                if seen_keys.contains(&key) {
                    return Err(format!("line {}: duplicate key {key:?}", i + 1));
                }
                seen_keys.push(key);
            } else if KNOWN_KEYS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(key.trim_start_matches('\u{feff}')))
            {
                // A case/BOM variant of a known key looks
                // authoritative but would be ignored as
                // unknown, leaving the default in place
                // (proof round 10). Genuinely unknown keys
                // stay forward-compatible.
                return Err(format!(
                    "line {}: key {key:?} is not the canonical spelling",
                    i + 1
                ));
            }
            match key {
                "name" => {
                    // A name the sanitiser would rewrite
                    // (empty, over-long, invisible/control
                    // characters) refuses instead of
                    // importing under a different name.
                    if sanitize_preset_name(value) != value {
                        return Err(format!("line {}: name {value:?} is not sanitised", i + 1));
                    }
                    p.name = value.to_string();
                }
                "radius" => p.radius = ranged(value, 0.5, MAX_BRUSH_RADIUS)?,
                "hardness" => p.hardness = ranged(value, 0.0, 1.0)?,
                "opacity" => p.opacity = ranged(value, 0.0, 1.0)?,
                "spacing" => p.spacing_frac = ranged(value, 0.02, 2.0)?,
                "size_jitter" => p.size_jitter = ranged(value, 0.0, 1.0)?,
                "opacity_jitter" => p.opacity_jitter = ranged(value, 0.0, 1.0)?,
                "hue_jitter" => p.hue_jitter_deg = ranged(value, 0.0, 180.0)?,
                "scatter" => p.scatter_px = ranged(value, 0.0, MAX_BRUSH_RADIUS)?,
                "angle_jitter" => p.angle_jitter_deg = ranged(value, 0.0, 180.0)?,
                "texture" => {
                    p.texture = TextureKind::from_label(value)
                        .ok_or_else(|| format!("line {}: unknown texture {value:?}", i + 1))?
                }
                "texture_scale" => p.texture_scale = ranged(value, 1.0, 256.0)?,
                "texture_strength" => p.texture_strength = ranged(value, 0.0, 1.0)?,
                "seed" => {
                    p.seed = parse_canonical_u64(value)
                        .ok_or_else(|| format!("line {}: bad seed {value:?}", i + 1))?
                }
                _ => {} // unknown key: ignore for forward compat
            }
        }
        Ok(p.sanitized())
    }
}

/// Trim, drop control characters and cap a preset name; an
/// empty result becomes "Brush".
pub fn sanitize_preset_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        // '#' starts a comment in the preset text format, so
        // it cannot survive a round-trip; drop it here rather
        // than truncating the name at parse time.
        .filter(|c| !c.is_control() && !is_invisible_name_char(*c) && *c != '#')
        .take(MAX_PRESET_NAME_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Brush".to_string()
    } else {
        trimmed.to_string()
    }
}

/// One planned stamp: where, how big, what colour (alpha
/// already includes opacity + opacity jitter), and the
/// texture rotation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Stamp {
    pub x: f32,
    pub y: f32,
    pub radius: f32,
    pub color: u32,
    pub angle_deg: f32,
}

/// xorshift64* — tiny, deterministic, no state beyond the seed.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = if self.0 == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            self.0
        };
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform in [0, 1).
    fn unit(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }
    /// Uniform in [-1, 1).
    fn signed(&mut self) -> f32 {
        self.unit() * 2.0 - 1.0
    }
}

fn hue_shifted(color: u32, deg: f32) -> u32 {
    if color >> 24 == 0 {
        // Transparent: stored RGB is not a colour to shift.
        return 0;
    }
    if deg == 0.0 {
        return color;
    }
    let (r, g, b) = ((color >> 16) & 0xff, (color >> 8) & 0xff, color & 0xff);
    let (h, s, v) = rgb_to_hsv(r, g, b);
    if s <= 0.0 {
        return color; // grey has no hue to jitter
    }
    let shifted = hsv_to_argb(h + deg, s, v);
    (color & 0xff00_0000) | (shifted & 0x00ff_ffff)
}

fn with_alpha_scale(color: u32, scale: f32) -> u32 {
    let a = ((color >> 24) & 0xff) as f32;
    let scaled = (a * clamp_or(scale, 0.0, 1.0, 0.0)).round() as u32;
    if scaled == 0 {
        // Alpha-0 stamps carry no colour: canonicalise
        // instead of leaking the hidden RGB into the plan.
        return 0;
    }
    (scaled.min(255) << 24) | (color & 0x00ff_ffff)
}

/// Plan the stamps for a stroke along `path` (polyline points
/// in canvas coordinates). The path is resampled at the
/// preset's spacing; each stamp draws jitter/scatter from the
/// seeded PRNG in a fixed order, so plans are reproducible.
/// An unsanitised preset, a path past [`MAX_PATH_POINTS`],
/// a non-finite path point, or a stroke needing more than
/// [`MAX_PLANNED_STAMPS`] stamps refuses whole (empty plan,
/// proof21) instead of truncating/skipping into a partial
/// stroke reported as the plan.
pub fn plan_stroke(preset: &BrushPreset, path: &[(f32, f32)], base_color: u32) -> Vec<Stamp> {
    if !preset.is_valid()
        || path.len() > MAX_PATH_POINTS
        || path.iter().any(|(x, y)| !x.is_finite() || !y.is_finite())
    {
        return Vec::new();
    }
    let p = preset.clone();
    let spacing = p.radius * p.spacing_frac;
    let mut rng = Rng(p.seed);
    let mut stamps: Vec<Stamp> = Vec::new();
    let mut prev: Option<(f32, f32)> = None;
    let mut carry = 0.0f32; // distance since last stamp

    // False when the plan must refuse whole: stamp cap
    // exceeded or jitter produced a non-positive radius.
    let emit = |stamps: &mut Vec<Stamp>, rng: &mut Rng, x: f32, y: f32| -> bool {
        if stamps.len() >= MAX_PLANNED_STAMPS {
            return false;
        }
        let size_factor = 1.0 + rng.signed() * p.size_jitter;
        let radius = p.radius * size_factor;
        if !(radius > 0.0 && radius <= MAX_BRUSH_RADIUS * 2.0) {
            return false;
        }
        let opacity_factor = 1.0 - rng.unit() * p.opacity_jitter;
        let hue = rng.signed() * p.hue_jitter_deg;
        let scatter_dist = rng.unit() * p.scatter_px;
        let scatter_angle = rng.unit() * std::f32::consts::TAU;
        let angle = rng.signed() * p.angle_jitter_deg;
        let color = with_alpha_scale(hue_shifted(base_color, hue), p.opacity * opacity_factor);
        stamps.push(Stamp {
            x: x + scatter_dist * scatter_angle.cos(),
            y: y + scatter_dist * scatter_angle.sin(),
            radius,
            color,
            angle_deg: angle,
        });
        true
    };

    for &(x, y) in path {
        match prev {
            None => {
                if !emit(&mut stamps, &mut rng, x, y) {
                    return Vec::new();
                }
                carry = 0.0;
            }
            Some((px, py)) => {
                let (dx, dy) = (x - px, y - py);
                let seg = (dx * dx + dy * dy).sqrt();
                if !seg.is_finite() {
                    // Extreme finite endpoints overflowed the
                    // segment length: refuse the plan rather
                    // than silently dropping the segment.
                    return Vec::new();
                }
                if seg > 0.0 {
                    let mut travelled = spacing - carry;
                    while travelled <= seg {
                        let t = travelled / seg;
                        if !emit(&mut stamps, &mut rng, px + dx * t, py + dy * t) {
                            return Vec::new();
                        }
                        travelled += spacing;
                    }
                    carry = seg - (travelled - spacing);
                }
            }
        }
        prev = Some((x, y));
    }
    stamps
}

/// Paint planned stamps onto `canvas` with the preset's
/// hardness/texture. Returns the number of pixels whose value
/// actually changed. Stamp bounding boxes are intersected
/// with the canvas, so off-canvas/huge stamps stay cheap.
/// The summed clipped bbox area is charged against
/// [`MAX_BRUSH_WORK`] before painting: an over-budget batch
/// refuses whole and unmutated rather than drawing a prefix.
pub fn apply_stamps(canvas: &mut Canvas, preset: &BrushPreset, stamps: &[Stamp]) -> usize {
    // Unsanitised preset, inconsistent canvas, over-cap
    // batch or any invalid stamp refuses whole and
    // unmutated (proof21); alpha-0 stamps are valid no-ops.
    if !preset.is_valid()
        || !canvas.is_consistent()
        || stamps.len() > MAX_PLANNED_STAMPS
        || stamps.iter().any(|stamp| {
            !stamp.x.is_finite()
                || !stamp.y.is_finite()
                || !stamp.angle_deg.is_finite()
                || !(stamp.radius > 0.0 && stamp.radius <= MAX_BRUSH_RADIUS * 2.0)
        })
    {
        return 0;
    }
    let p = preset.clone();
    // Work budget (proof round 8): stamps x bbox area was
    // uncharged. Only stamps that would actually paint are
    // charged, at their canvas-clipped bbox area.
    {
        let mut work: u64 = 0;
        for stamp in stamps {
            if stamp.color >> 24 == 0 {
                continue;
            }
            let r = stamp.radius;
            let x0 = ((stamp.x - r - 1.0).floor() as i64).max(0);
            let x1 = ((stamp.x + r + 1.0).ceil() as i64).min(canvas.width as i64 - 1);
            let y0 = ((stamp.y - r - 1.0).floor() as i64).max(0);
            let y1 = ((stamp.y + r + 1.0).ceil() as i64).min(canvas.height as i64 - 1);
            if x0 > x1 || y0 > y1 {
                continue;
            }
            let area = ((x1 - x0 + 1) as u64).saturating_mul((y1 - y0 + 1) as u64);
            work = work.saturating_add(area);
            if work > MAX_BRUSH_WORK {
                return 0;
            }
        }
    }
    let mut changed = 0usize;
    for stamp in stamps {
        let r = stamp.radius;
        let x0 = ((stamp.x - r - 1.0).floor() as i32).max(0);
        let x1 = ((stamp.x + r + 1.0).ceil() as i32).min(canvas.width as i32 - 1);
        let y0 = ((stamp.y - r - 1.0).floor() as i32).max(0);
        let y1 = ((stamp.y + r + 1.0).ceil() as i32).min(canvas.height as i32 - 1);
        if x0 > x1 || y0 > y1 {
            continue;
        }
        let (sin, cos) = stamp.angle_deg.to_radians().sin_cos();
        let base_alpha = ((stamp.color >> 24) & 0xff) as f32 / 255.0;
        if base_alpha <= 0.0 {
            continue;
        }
        for y in y0..=y1 {
            for x in x0..=x1 {
                let dx = x as f32 + 0.5 - stamp.x;
                let dy = y as f32 + 0.5 - stamp.y;
                let dist = (dx * dx + dy * dy).sqrt();
                if dist > r {
                    continue;
                }
                // Hardness falloff: full strength inside the
                // hard core, linear feather to the rim.
                let core = r * p.hardness;
                let falloff = if dist <= core {
                    1.0
                } else if r - core <= f32::EPSILON {
                    0.0
                } else {
                    1.0 - (dist - core) / (r - core)
                };
                let lx = dx * cos + dy * sin;
                let ly = -dx * sin + dy * cos;
                let mask = p.texture.mask(lx, ly, p.texture_scale);
                let tex = 1.0 - p.texture_strength * (1.0 - mask);
                let alpha = base_alpha * falloff * tex;
                if alpha <= 0.0 {
                    continue;
                }
                let a8 = (alpha * 255.0).round() as u32;
                if a8 == 0 {
                    continue;
                }
                let src = (a8.min(255) << 24) | (stamp.color & 0x00ff_ffff);
                let idx = (y as u32 * canvas.width + x as u32) as usize;
                let before = canvas.pixels[idx];
                let after = blend_over(before, src);
                if after != before {
                    canvas.pixels[idx] = after;
                    changed += 1;
                }
            }
        }
    }
    changed
}

/// Plan + paint in one call. Returns (stamps planned, pixels
/// changed).
pub fn paint_textured_stroke(
    canvas: &mut Canvas,
    preset: &BrushPreset,
    path: &[(f32, f32)],
    base_color: u32,
) -> (usize, usize) {
    let stamps = plan_stroke(preset, path, base_color);
    let changed = apply_stamps(canvas, preset, &stamps);
    (stamps.len(), changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: u32 = 0xffff_0000;
    const WHITE: u32 = 0xffff_ffff;

    #[test]
    fn sanitized_clamps_hostile_preset() {
        let p = BrushPreset {
            name: "  a\u{7}b  ".into(),
            radius: f32::INFINITY,
            hardness: f32::NAN,
            opacity: 4.0,
            spacing_frac: 0.0,
            size_jitter: -1.0,
            scatter_px: 1e9,
            hue_jitter_deg: 999.0,
            ..BrushPreset::default()
        }
        .sanitized();
        assert_eq!(p.name, "ab");
        assert_eq!(p.radius, MAX_BRUSH_RADIUS);
        assert_eq!(p.hardness, BrushPreset::default().hardness);
        assert_eq!(p.opacity, 1.0);
        assert_eq!(p.spacing_frac, 0.02);
        assert_eq!(p.size_jitter, 0.0);
        assert_eq!(p.scatter_px, MAX_BRUSH_RADIUS);
        assert_eq!(p.hue_jitter_deg, 180.0);
    }

    #[test]
    fn builtins_are_sanitized_and_named() {
        let all = BrushPreset::builtins();
        assert!(all.len() >= 5);
        for p in &all {
            assert_eq!(&p.clone().sanitized(), p);
            assert!(!p.name.is_empty());
        }
    }

    #[test]
    fn preset_text_round_trips() {
        for p in BrushPreset::builtins() {
            let parsed = BrushPreset::from_text(&p.to_text()).unwrap();
            assert_eq!(parsed, p);
        }
    }

    #[test]
    fn preset_text_rejects_garbage_and_oversize() {
        assert!(BrushPreset::from_text("radius=wide").is_err());
        assert!(BrushPreset::from_text("texture=velvet").is_err());
        assert!(BrushPreset::from_text("seed=-1").is_err());
        assert!(BrushPreset::from_text("no-equals-here").is_err());
        assert!(BrushPreset::from_text(&"x".repeat(MAX_PRESET_BYTES + 1)).is_err());
        // Unknown keys + comments are fine.
        let p = BrushPreset::from_text("# hi\nfuture_key=3\nradius=9 # px\n").unwrap();
        assert_eq!(p.radius, 9.0);
    }

    #[test]
    fn texture_masks_are_bounded_and_deterministic() {
        for kind in TextureKind::all() {
            for i in -20..20 {
                let m = kind.mask(i as f32 * 1.7, i as f32 * -0.3, 6.0);
                assert!((0.0..=1.0).contains(&m), "{kind:?} {m}");
                assert_eq!(m, kind.mask(i as f32 * 1.7, i as f32 * -0.3, 6.0));
            }
            assert_eq!(kind.mask(f32::NAN, 0.0, 6.0), 0.0);
        }
        assert_eq!(TextureKind::None.mask(100.0, -50.0, 6.0), 1.0);
        assert_ne!(
            TextureKind::Checker.mask(1.0, 1.0, 8.0),
            TextureKind::Checker.mask(9.0, 1.0, 8.0)
        );
    }

    #[test]
    fn plan_is_deterministic_per_seed() {
        let p = BrushPreset::builtins()[2].clone(); // scatter spray
        let path = [(0.0, 0.0), (100.0, 0.0), (100.0, 80.0)];
        let a = plan_stroke(&p, &path, RED);
        let b = plan_stroke(&p, &path, RED);
        assert_eq!(a, b);
        assert!(a.len() > 10);
        let mut other = p.clone();
        other.seed += 1;
        assert_ne!(a, plan_stroke(&other, &path, RED));
    }

    #[test]
    fn plan_without_jitter_is_evenly_spaced() {
        let p = BrushPreset {
            radius: 10.0,
            spacing_frac: 0.5,
            ..BrushPreset::default()
        };
        let stamps = plan_stroke(&p, &[(0.0, 0.0), (20.0, 0.0)], RED);
        // Start + every 5px: 0,5,10,15,20.
        assert_eq!(stamps.len(), 5);
        assert!(stamps.iter().all(|s| s.radius == 10.0 && s.color == RED));
        assert_eq!(stamps[4].x, 20.0);
    }

    #[test]
    fn plan_caps_and_survives_hostile_path() {
        // Over-cap and non-finite paths refuse whole
        // (empty plan, proof21), never a truncated plan.
        let p = BrushPreset {
            radius: 0.5,
            spacing_frac: 0.02,
            ..BrushPreset::default()
        };
        assert!(plan_stroke(&p, &[(0.0, 0.0), (1e7, 0.0)], RED).is_empty());
        assert!(plan_stroke(
            &p,
            &[
                (f32::NAN, 0.0),
                (5.0, 5.0),
                (f32::INFINITY, 5.0),
                (9.0, 9.0),
            ],
            RED,
        )
        .is_empty());
        assert!(plan_stroke(&p, &[], RED).is_empty());
    }

    #[test]
    fn jitter_stays_in_bounds() {
        let p = BrushPreset {
            radius: 10.0,
            size_jitter: 0.5,
            opacity_jitter: 1.0,
            hue_jitter_deg: 90.0,
            scatter_px: 5.0,
            angle_jitter_deg: 45.0,
            seed: 42,
            ..BrushPreset::default()
        };
        let stamps = plan_stroke(&p, &[(50.0, 50.0), (150.0, 50.0)], RED);
        assert!(!stamps.is_empty());
        for s in &stamps {
            assert!((5.0..=15.0).contains(&s.radius), "{}", s.radius);
            assert!((s.angle_deg).abs() <= 45.0);
            assert!((s.y - 50.0).abs() <= 5.0);
        }
    }

    #[test]
    fn hue_jitter_leaves_grey_alone() {
        assert_eq!(hue_shifted(0xff80_8080, 120.0), 0xff80_8080);
        assert_ne!(hue_shifted(RED, 120.0), RED);
        assert_eq!(hue_shifted(RED, 0.0), RED);
    }

    #[test]
    fn painting_changes_pixels_and_respects_texture() {
        let mut plain = Canvas::new(64, 64, WHITE);
        let p = BrushPreset {
            radius: 10.0,
            hardness: 1.0,
            ..BrushPreset::default()
        };
        let (n, changed) = paint_textured_stroke(&mut plain, &p, &[(32.0, 32.0)], RED);
        assert_eq!(n, 1);
        assert!(changed > 200);

        let mut hatched = Canvas::new(64, 64, WHITE);
        let hp = BrushPreset {
            texture: TextureKind::Hatch,
            texture_scale: 4.0,
            texture_strength: 1.0,
            ..p.clone()
        };
        let (_, h_changed) = paint_textured_stroke(&mut hatched, &hp, &[(32.0, 32.0)], RED);
        assert!(h_changed > 0 && h_changed < changed);
    }

    #[test]
    fn painting_off_canvas_and_inconsistent_canvas_are_noops() {
        let mut c = Canvas::new(16, 16, WHITE);
        let p = BrushPreset::default();
        let (_, changed) = paint_textured_stroke(&mut c, &p, &[(-500.0, -500.0)], RED);
        assert_eq!(changed, 0);
        let mut broken = Canvas::new(16, 16, WHITE);
        broken.pixels.truncate(3);
        assert_eq!(
            apply_stamps(&mut broken, &p, &plan_stroke(&p, &[(8.0, 8.0)], RED)),
            0
        );
    }

    #[test]
    fn transparent_colour_paints_nothing() {
        let mut c = Canvas::new(32, 32, WHITE);
        let p = BrushPreset::default();
        let (_, changed) = paint_textured_stroke(&mut c, &p, &[(16.0, 16.0)], 0x00ff_0000);
        assert_eq!(changed, 0);
        assert!(c.pixels.iter().all(|&px| px == WHITE));
    }
}
