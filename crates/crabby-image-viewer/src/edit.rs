//! Non-destructive photo editing: an [`EditStack`] describes edits
//! (crop, quarter-turn rotation, flips, straighten, tonal/color
//! adjustments, vignette) without touching the source pixels.
//! [`EditStack::render`] materializes the result on demand (preview
//! or export), [`EditHistory`] gives labeled undo/redo, and the
//! stack round-trips through a small versioned text sidecar
//! (`photo.jpg.crabbyedit`) so edits survive restarts while the
//! original file is never modified. Export writes PNG (the
//! shared crabby-suite-ui encoder, same as Crabby Paint), JPEG
//! (own baseline encoder, [`crate::jpeg_encode`], quality
//! selectable, alpha flattened onto white), PPM or BMP.
//!
//! Pipeline order is fixed and documented so previews and exports
//! agree pixel-for-pixel: crop -> quarter-turn/flips -> straighten
//! (bilinear, edge-clamped) -> pointwise adjustments -> vignette.

use render::Image;

/// Clamp with a fallback for NaN (infinities clamp to the
/// nearer bound, as usual). `f32::clamp` alone propagates NaN
/// into pixel math and panics if a bound itself becomes NaN.
pub(crate) fn clamp_finite(v: f32, min: f32, max: f32, fallback: f32) -> f32 {
    if v.is_nan() {
        fallback
    } else {
        v.clamp(min, max)
    }
}

use crate::filters::Filter;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Normalized crop rectangle (0..=1 fractions of the source).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CropRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl CropRect {
    pub const FULL: CropRect = CropRect {
        x: 0.0,
        y: 0.0,
        w: 1.0,
        h: 1.0,
    };

    /// Clamp into the unit square with a minimum size so a crop can
    /// never be empty or escape the source.
    pub fn clamped(self) -> CropRect {
        // NaN-safe: `f32::clamp` panics when a *bound* is NaN,
        // and a sidecar crop of `0 0 NaN 1` used to reach
        // `x.clamp(0.0, 1.0 - NaN)` and panic the viewer on
        // open. Non-finite sizes fall back to full-frame,
        // non-finite origins to 0.
        let w = clamp_finite(self.w, 0.02, 1.0, 1.0);
        let h = clamp_finite(self.h, 0.02, 1.0, 1.0);
        CropRect {
            x: clamp_finite(self.x, 0.0, 1.0 - w, 0.0),
            y: clamp_finite(self.y, 0.0, 1.0 - h, 0.0),
            w,
            h,
        }
    }

    pub fn is_full(&self) -> bool {
        // Semantic: a forged crop that clamps to full-frame
        // renders full-frame.
        self.clamped() == CropRect::FULL
    }

    /// Largest centered crop with the given aspect ratio (w/h) for a
    /// source of `src_w` x `src_h`. `None` ratio = full frame.
    pub fn centered_aspect(src_w: u32, src_h: u32, ratio: Option<f32>) -> CropRect {
        let Some(ratio) = ratio.filter(|r| *r > 0.0 && r.is_finite()) else {
            return CropRect::FULL;
        };
        if src_w == 0 || src_h == 0 {
            return CropRect::FULL;
        }
        let src_ratio = src_w as f32 / src_h as f32;
        let (w, h) = if ratio >= src_ratio {
            (1.0, src_ratio / ratio)
        } else {
            (ratio / src_ratio, 1.0)
        };
        CropRect {
            x: (1.0 - w) / 2.0,
            y: (1.0 - h) / 2.0,
            w,
            h,
        }
        .clamped()
    }

    /// Pixel bounds (x0, y0, x1, y1) exclusive, always non-empty for
    /// a non-empty source.
    pub fn pixel_bounds(&self, src_w: u32, src_h: u32) -> (u32, u32, u32, u32) {
        let c = self.clamped();
        // f64: src as f32 rounds down past 2^24, so a FULL
        // crop silently dropped the last column/row.
        let x0 = ((c.x as f64 * src_w as f64).floor() as u32).min(src_w.saturating_sub(1));
        let y0 = ((c.y as f64 * src_h as f64).floor() as u32).min(src_h.saturating_sub(1));
        let x1 = (((c.x as f64 + c.w as f64) * src_w as f64).ceil() as u32)
            .clamp(x0 + 1, src_w.max(x0 + 1));
        let y1 = (((c.y as f64 + c.h as f64) * src_h as f64).ceil() as u32)
            .clamp(y0 + 1, src_h.max(y0 + 1));
        (x0, y0, x1.min(src_w), y1.min(src_h))
    }
}

/// Named crop aspect presets shown in the editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AspectPreset {
    Free,
    Original,
    Square,
    FourThree,
    ThreeTwo,
    SixteenNine,
    FiveFour,
}

impl AspectPreset {
    pub const ALL: [AspectPreset; 7] = [
        AspectPreset::Free,
        AspectPreset::Original,
        AspectPreset::Square,
        AspectPreset::FourThree,
        AspectPreset::ThreeTwo,
        AspectPreset::SixteenNine,
        AspectPreset::FiveFour,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AspectPreset::Free => "Free",
            AspectPreset::Original => "Original",
            AspectPreset::Square => "1:1",
            AspectPreset::FourThree => "4:3",
            AspectPreset::ThreeTwo => "3:2",
            AspectPreset::SixteenNine => "16:9",
            AspectPreset::FiveFour => "5:4",
        }
    }

    pub fn ratio(self, src_w: u32, src_h: u32) -> Option<f32> {
        match self {
            AspectPreset::Free => None,
            AspectPreset::Original => {
                if src_w == 0 || src_h == 0 {
                    None
                } else {
                    Some(src_w as f32 / src_h as f32)
                }
            }
            AspectPreset::Square => Some(1.0),
            AspectPreset::FourThree => Some(4.0 / 3.0),
            AspectPreset::ThreeTwo => Some(3.0 / 2.0),
            AspectPreset::SixteenNine => Some(16.0 / 9.0),
            AspectPreset::FiveFour => Some(5.0 / 4.0),
        }
    }
}

/// Tonal/color adjustments. All fields are 0.0 = neutral unless
/// noted; ranges are clamped by [`Adjustments::clamped`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Adjustments {
    /// Exposure in EV stops, -3..=3 (multiplies linear-ish values).
    pub exposure_ev: f32,
    /// -1..=1 additive brightness.
    pub brightness: f32,
    /// -1..=1 contrast around mid-gray.
    pub contrast: f32,
    /// -1..=1 highlights (bright-region gain).
    pub highlights: f32,
    /// -1..=1 shadows (dark-region lift).
    pub shadows: f32,
    /// -1..=1 saturation (0 neutral, -1 grayscale).
    pub saturation: f32,
    /// -1..=1 white-balance temperature (warm positive).
    pub temperature: f32,
    /// -1..=1 white-balance tint (magenta positive).
    pub tint: f32,
    /// 0..=1 corner darkening.
    pub vignette: f32,
    /// -1..=1 black point: deepens/lifts only the darkest tones
    /// (cubic falloff, narrower than `shadows`).
    pub blacks: f32,
    /// -1..=1 white point: brightens/dims only the brightest
    /// tones (cubic falloff, narrower than `highlights`).
    pub whites: f32,
    /// Hue rotation in degrees, -180..=180 (0 neutral). Applied
    /// as a luma-preserving rotation in YIQ space.
    pub hue_degrees: f32,
    /// 0..=1 blend toward Rec.601 luma (1 = full monochrome,
    /// independent of the saturation slider).
    pub grayscale: f32,
    /// 0..=1 blend toward the classic sepia matrix.
    pub sepia: f32,
}

impl Default for Adjustments {
    fn default() -> Self {
        Adjustments {
            exposure_ev: 0.0,
            brightness: 0.0,
            contrast: 0.0,
            highlights: 0.0,
            shadows: 0.0,
            saturation: 0.0,
            temperature: 0.0,
            tint: 0.0,
            vignette: 0.0,
            blacks: 0.0,
            whites: 0.0,
            hue_degrees: 0.0,
            grayscale: 0.0,
            sepia: 0.0,
        }
    }
}

impl Adjustments {
    pub fn clamped(self) -> Adjustments {
        Adjustments {
            exposure_ev: clamp_finite(self.exposure_ev, -3.0, 3.0, 0.0),
            brightness: clamp_finite(self.brightness, -1.0, 1.0, 0.0),
            contrast: clamp_finite(self.contrast, -1.0, 1.0, 0.0),
            highlights: clamp_finite(self.highlights, -1.0, 1.0, 0.0),
            shadows: clamp_finite(self.shadows, -1.0, 1.0, 0.0),
            saturation: clamp_finite(self.saturation, -1.0, 1.0, 0.0),
            temperature: clamp_finite(self.temperature, -1.0, 1.0, 0.0),
            tint: clamp_finite(self.tint, -1.0, 1.0, 0.0),
            vignette: clamp_finite(self.vignette, 0.0, 1.0, 0.0),
            blacks: clamp_finite(self.blacks, -1.0, 1.0, 0.0),
            whites: clamp_finite(self.whites, -1.0, 1.0, 0.0),
            hue_degrees: clamp_finite(self.hue_degrees, -180.0, 180.0, 0.0),
            grayscale: clamp_finite(self.grayscale, 0.0, 1.0, 0.0),
            sepia: clamp_finite(self.sepia, 0.0, 1.0, 0.0),
        }
    }

    pub fn is_neutral(&self) -> bool {
        // Semantic: NaN/out-of-range fields that clamp to
        // neutral render neutral.
        self.clamped() == Adjustments::default()
    }

    /// Slider rows for the editor UI: (label, value, min, max).
    pub fn sliders(&self) -> [(&'static str, f32, f32, f32); 14] {
        // Report the clamped values the renderer applies,
        // not forged out-of-range fields.
        let s = self.clamped();
        [
            ("Exposure", s.exposure_ev, -3.0, 3.0),
            ("Brightness", s.brightness, -1.0, 1.0),
            ("Contrast", s.contrast, -1.0, 1.0),
            ("Highlights", s.highlights, -1.0, 1.0),
            ("Shadows", s.shadows, -1.0, 1.0),
            ("Saturation", s.saturation, -1.0, 1.0),
            ("Temperature", s.temperature, -1.0, 1.0),
            ("Tint", s.tint, -1.0, 1.0),
            ("Vignette", s.vignette, 0.0, 1.0),
            ("Blacks", s.blacks, -1.0, 1.0),
            ("Whites", s.whites, -1.0, 1.0),
            ("Hue", s.hue_degrees, -180.0, 180.0),
            ("Grayscale", s.grayscale, 0.0, 1.0),
            ("Sepia", s.sepia, 0.0, 1.0),
        ]
    }

    pub fn set_slider(&mut self, index: usize, value: f32) {
        match index {
            0 => self.exposure_ev = value,
            1 => self.brightness = value,
            2 => self.contrast = value,
            3 => self.highlights = value,
            4 => self.shadows = value,
            5 => self.saturation = value,
            6 => self.temperature = value,
            7 => self.tint = value,
            8 => self.vignette = value,
            9 => self.blacks = value,
            10 => self.whites = value,
            11 => self.hue_degrees = value,
            12 => self.grayscale = value,
            13 => self.sepia = value,
            _ => {}
        }
        *self = self.clamped();
    }
}

/// One non-destructive edit description for a photo.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EditStack {
    pub crop: CropRect,
    /// Clockwise quarter turns, 0..=3.
    pub quarter_turns: u8,
    pub flip_h: bool,
    pub flip_v: bool,
    /// Fine rotation in degrees, -15..=15 (straighten).
    pub straighten_deg: f32,
    pub adj: Adjustments,
}

impl Default for EditStack {
    fn default() -> Self {
        EditStack {
            crop: CropRect::FULL,
            quarter_turns: 0,
            flip_h: false,
            flip_v: false,
            straighten_deg: 0.0,
            adj: Adjustments::default(),
        }
    }
}

/// Filter labels the sidecar may name (the GUI filter set;
/// `tools::filter_from_label` maps them to filters). An
/// unknown label is structural corruption: it was accepted by
/// every edit verb and rejected only at export, leaving the
/// photo unexportable while edits reported success.
pub(crate) fn is_known_filter_label(label: &str) -> bool {
    matches!(
        label,
        "None"
            | "Blur"
            | "Gaussian Blur"
            | "Sharpen"
            | "Edge"
            | "Edge Detect"
            | "Emboss"
            | "Median"
            | "Median (denoise)"
            | "Pixelate"
            | "Posterize"
            | "Invert"
    )
}

/// Canonical sidecar float: `-?digits[.digits]`, the
/// shape the writer's shortest-round-trip formatting and
/// the old fixed-decimal sidecars produce. Signed,
/// exponent and shorthand spellings (`+5e-1`, `.5`, `5.`)
/// are foreign grammar, not values to reinterpret.
fn parse_sidecar_float(text: &str) -> Option<f32> {
    let body = text.strip_prefix('-').unwrap_or(text);
    let (int, frac) = match body.split_once('.') {
        Some((int, frac)) => (int, Some(frac)),
        None => (body, None),
    };
    if int.is_empty() || !int.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(frac) = frac {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    text.parse::<f32>().ok().filter(|v| v.is_finite())
}

/// The `filter <label>` line's label in a sidecar, however it
/// is whitespace-separated. The export/agent/GUI scans each
/// looked for the literal `"filter "` prefix, so a tab-form
/// line parsed as a filter here and silently vanished there.
pub fn sidecar_filter_label(text: &str) -> Option<&'static str> {
    // Same structural gate as from_sidecar: past the load
    // cap, or without the exact version header, the text is
    // not a sidecar whose filter line may be honoured.
    if text.len() as u64 > crate::safeio::MAX_EDIT_SIDECAR_BYTES {
        return None;
    }
    // The whole sidecar must parse: honouring the filter
    // from a corrupt sidecar (out-of-domain value, unknown
    // or duplicate key) applied half an edit the stack
    // parser rejects whole.
    EditStack::from_sidecar(text)?;
    let mut lines = text.lines();
    if lines.next() != Some("crabby-edit 1") {
        return None;
    }
    // Exactly one known label, whitespace-normalized:
    // duplicate/unknown lines are what `from_sidecar`
    // rejects, and first-wins here disagreed with it.
    let mut found: Option<&'static str> = None;
    for line in lines {
        let Some(rest) = line.trim().strip_prefix("filter") else {
            continue;
        };
        if !rest.starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let label = rest.split_whitespace().collect::<Vec<_>>().join(" ");
        let canonical = [
            "None",
            "Blur",
            "Gaussian Blur",
            "Sharpen",
            "Edge",
            "Edge Detect",
            "Emboss",
            "Median",
            "Median (denoise)",
            "Pixelate",
            "Posterize",
            "Invert",
        ]
        .into_iter()
        .find(|known| *known == label)?;
        if found.is_some() {
            return None;
        }
        found = Some(canonical);
    }
    found
}

impl EditStack {
    pub fn clamped(self) -> EditStack {
        EditStack {
            crop: self.crop.clamped(),
            quarter_turns: self.quarter_turns % 4,
            straighten_deg: clamp_finite(self.straighten_deg, -15.0, 15.0, 0.0),
            adj: self.adj.clamped(),
            ..self
        }
    }

    /// Render-canonical form: both flips compose to a
    /// half turn, flip_v folds to flip_h + half turn,
    /// sub-threshold straighten is skipped
    /// by render. Stored stack is untouched (the
    /// panel's flip toggles are user state).
    pub(crate) fn canonical(self) -> Self {
        let mut c = self.clamped();
        if c.flip_h && c.flip_v {
            c.quarter_turns = (c.quarter_turns + 2) % 4;
            c.flip_h = false;
            c.flip_v = false;
        } else if c.flip_v {
            // Dihedral equivalence: flip_v after the turns
            // is flip_h after a half-turn more ((1,flip_h)
            // and (3,flip_v) render pixel-identically).
            c.quarter_turns = (c.quarter_turns + 2) % 4;
            c.flip_h = true;
            c.flip_v = false;
        }
        if c.straighten_deg.abs() <= 0.001 {
            c.straighten_deg = 0.0;
        }
        c
    }

    pub fn is_identity(&self) -> bool {
        self.canonical() == EditStack::default()
    }

    pub(crate) fn render_equivalent(a: Self, b: Self) -> bool {
        a.canonical() == b.canonical()
    }

    /// Output dimensions for a source, after crop + quarter turns.
    /// Straighten keeps the canvas size (corners are edge-clamped),
    /// matching mainstream editors' "constrain crop" behavior.
    pub fn output_dims(&self, src_w: u32, src_h: u32) -> (u32, u32) {
        if src_w == 0 || src_h == 0 {
            return (0, 0);
        }
        let (x0, y0, x1, y1) = self.crop.pixel_bounds(src_w, src_h);
        let (w, h) = (x1 - x0, y1 - y0);
        if self.quarter_turns % 2 == 1 {
            (h, w)
        } else {
            (w, h)
        }
    }

    /// Materialize the edited image. The source is never mutated.
    pub fn render(&self, src: &Image) -> Image {
        // Mismatched dims/pixels overflowed crop/orient
        // capacity and index math (100000x100000 with ten
        // pixels panicked); refuse as empty instead.
        if src.width == 0
            || src.height == 0
            || src.pixels.len() as u64 != src.width as u64 * src.height as u64
        {
            return Image::new(0, 0, Vec::new());
        }
        let stack = self.clamped();
        let cropped = crop_image(src, stack.crop);
        let oriented = orient_image(&cropped, stack.quarter_turns, stack.flip_h, stack.flip_v);
        let straightened = if stack.straighten_deg.abs() > 0.001 {
            rotate_bilinear(&oriented, stack.straighten_deg)
        } else {
            oriented
        };
        apply_adjustments(&straightened, &stack.adj)
    }

    /// Versioned text sidecar. Unknown keys are ignored on parse so
    /// newer files degrade gracefully in older builds.
    pub fn to_sidecar(&self) -> String {
        let s = self.clamped();
        format!(
            // Shortest round-trip float formatting: fixed
            // decimals quantized small adjustments to zero,
            // so the applied edit differed from the reloaded
            // one while reporting success.
            "crabby-edit 1\ncrop {} {} {} {}\nturns {}\nflip {} {}\nstraighten {}\n\
             exposure {}\nbrightness {}\ncontrast {}\nhighlights {}\nshadows {}\n\
             saturation {}\ntemperature {}\ntint {}\nvignette {}\nblacks {}\nwhites {}\n\
             hue {}\ngrayscale {}\nsepia {}\n",
            s.crop.x,
            s.crop.y,
            s.crop.w,
            s.crop.h,
            s.quarter_turns,
            s.flip_h as u8,
            s.flip_v as u8,
            s.straighten_deg,
            s.adj.exposure_ev,
            s.adj.brightness,
            s.adj.contrast,
            s.adj.highlights,
            s.adj.shadows,
            s.adj.saturation,
            s.adj.temperature,
            s.adj.tint,
            s.adj.vignette,
            s.adj.blacks,
            s.adj.whites,
            s.adj.hue_degrees,
            s.adj.grayscale,
            s.adj.sepia,
        )
    }

    /// Strict structural parse (Leap-5): the header must be
    /// exactly `crabby-edit 1`, every non-empty line a known
    /// key with exact arity and finite, in-domain values, no
    /// duplicates. Anything else — a future version, an unknown
    /// key, `crop 0 0 NaN 1`, `turns 999` — is `None`, never a
    /// partial stack: callers treat a present-but-unparsable
    /// sidecar as preserved-and-blocked rather than applying
    /// half of it and overwriting the rest on the next autosave.
    /// The `filter <label>` line the GUI appends is accepted
    /// here (its label is validated by the filter owner).
    pub fn from_sidecar(text: &str) -> Option<EditStack> {
        // The load cap is 64 KiB; raw-text callers must not
        // materialize token vectors from unbounded input.
        if text.len() as u64 > crate::safeio::MAX_EDIT_SIDECAR_BYTES {
            return None;
        }
        let mut lines = text.lines();
        // Exact header, as documented: a padded header is
        // not the version line the writer emits.
        if lines.next()? != "crabby-edit 1" {
            return None;
        }
        let mut stack = EditStack::default();
        let mut seen: Vec<&str> = Vec::new();
        for line in lines {
            let line = line.trim_matches([' ', '\t', '\r']);
            if line.is_empty() {
                continue;
            }
            // Space/tab separators only: Unicode whitespace
            // (NBSP and friends) is not the writer's grammar
            // and must not smuggle a second spelling.
            let mut parts = line.split([' ', '\t']).filter(|p| !p.is_empty());
            let key = parts.next()?;
            if seen.contains(&key) {
                return None;
            }
            seen.push(key);
            let rest: Vec<&str> = parts.collect();
            let nums = |want: usize| -> Option<Vec<f32>> {
                if rest.len() != want {
                    return None;
                }
                rest.iter().map(|p| parse_sidecar_float(p)).collect()
            };
            match key {
                "crop" => {
                    let n = nums(4)?;
                    stack.crop = CropRect {
                        x: n[0],
                        y: n[1],
                        w: n[2],
                        h: n[3],
                    };
                }
                "turns" => {
                    if rest.len() != 1 {
                        return None;
                    }
                    stack.quarter_turns = match rest[0] {
                        "0" => 0,
                        "1" => 1,
                        "2" => 2,
                        "3" => 3,
                        _ => return None,
                    };
                }
                "flip" => {
                    if rest.len() != 2 || !rest.iter().all(|v| matches!(*v, "0" | "1")) {
                        return None;
                    }
                    stack.flip_h = rest[0] == "1";
                    stack.flip_v = rest[1] == "1";
                }
                "filter" => {
                    // Label may contain spaces ("Gaussian Blur").
                    // It must be a known filter: an unknown label
                    // made the sidecar corrupt-and-preserved like
                    // an unknown key, instead of a stack every
                    // edit verb accepted and export rejected.
                    if !is_known_filter_label(&rest.join(" ")) {
                        return None;
                    }
                }
                "straighten" => stack.straighten_deg = nums(1)?[0],
                "exposure" => stack.adj.exposure_ev = nums(1)?[0],
                "brightness" => stack.adj.brightness = nums(1)?[0],
                "contrast" => stack.adj.contrast = nums(1)?[0],
                "highlights" => stack.adj.highlights = nums(1)?[0],
                "shadows" => stack.adj.shadows = nums(1)?[0],
                "saturation" => stack.adj.saturation = nums(1)?[0],
                "temperature" => stack.adj.temperature = nums(1)?[0],
                "tint" => stack.adj.tint = nums(1)?[0],
                "vignette" => stack.adj.vignette = nums(1)?[0],
                "blacks" => stack.adj.blacks = nums(1)?[0],
                "whites" => stack.adj.whites = nums(1)?[0],
                "hue" => stack.adj.hue_degrees = nums(1)?[0],
                "grayscale" => stack.adj.grayscale = nums(1)?[0],
                "sepia" => stack.adj.sepia = nums(1)?[0],
                _ => return None,
            }
        }
        // In-domain, as documented: a finite but absurd
        // value (brightness 999, crop escaping the frame)
        // is a corrupt/foreign sidecar, not an edit to
        // silently clamp into a different one. Bounds are
        // the clamped() domains, with a hair of tolerance
        // for the writer's decimal rounding.
        let adj = &stack.adj;
        // A hair of tolerance for float summation in the
        // crop geometry only; 1.001 is out of domain, not
        // rounding.
        let in_range = |v: f32, lo: f32, hi: f32| v >= lo - 0.000_001 && v <= hi + 0.000_001;
        let crop = &stack.crop;
        let valid = in_range(crop.x, 0.0, 1.0)
            && in_range(crop.y, 0.0, 1.0)
            // Minimum crop size is the clamped() domain
            // floor: a zero/tiny crop clamped into a
            // different edit instead of rejecting.
            && in_range(crop.w, 0.02, 1.0)
            && in_range(crop.h, 0.02, 1.0)
            && crop.x + crop.w <= 1.000_001
            && crop.y + crop.h <= 1.000_001
            && in_range(stack.straighten_deg, -15.0, 15.0)
            && in_range(adj.exposure_ev, -3.0, 3.0)
            && in_range(adj.hue_degrees, -180.0, 180.0)
            && [
                adj.brightness,
                adj.contrast,
                adj.highlights,
                adj.shadows,
                adj.saturation,
                adj.temperature,
                adj.tint,
                adj.blacks,
                adj.whites,
            ]
            .iter()
            .all(|&v| in_range(v, -1.0, 1.0))
            && [adj.vignette, adj.grayscale, adj.sepia]
                .iter()
                .all(|&v| in_range(v, 0.0, 1.0));
        if !valid {
            return None;
        }
        Some(stack.clamped())
    }
}

/// Labeled undo/redo over [`EditStack`] snapshots plus the spatial
/// [`Filter`], which is part of the same edit: choosing a filter
/// used to bypass history entirely, so Ctrl+Z after a filter
/// change undid an earlier adjustment instead (or did nothing),
/// and Reset's filter clearing could not be undone at all.
/// Applying a new edit clears the redo branch, as in every
/// mainstream editor.
#[derive(Clone, Debug)]
pub struct EditHistory {
    past: Vec<(String, EditStack, Filter)>,
    current: EditStack,
    current_filter: Filter,
    future: Vec<(String, EditStack, Filter)>,
}

impl Default for EditHistory {
    fn default() -> Self {
        EditHistory::new(EditStack::default())
    }
}

/// History labels are shown in the panel: control/bidi
/// characters in a caller-supplied label must not inject
/// into it. Whitespace collapses; an all-forbidden label
/// still names the step.
fn sanitize_history_label(label: String) -> String {
    let cleaned: String = label
        .chars()
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{61C}' | '\u{200b}' | '\u{2060}' | '\u{00ad}' | '\u{200E}' | '\u{200F}' | '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
            {
                ' '
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let cleaned: String = cleaned.chars().take(256).collect();
    if cleaned.is_empty() {
        "Edit".to_string()
    } else {
        cleaned
    }
}

impl EditHistory {
    pub fn new(initial: EditStack) -> Self {
        EditHistory::new_with_filter(initial, Filter::None)
    }

    /// History whose starting state already carries a filter
    /// (sidecar load): the loaded filter is the baseline, not an
    /// undoable step.
    pub fn new_with_filter(initial: EditStack, filter: Filter) -> Self {
        EditHistory {
            past: Vec::new(),
            current: initial.clamped(),
            current_filter: filter.normalized(),
            future: Vec::new(),
        }
    }

    pub fn current(&self) -> EditStack {
        self.current
    }

    pub fn current_filter(&self) -> Filter {
        self.current_filter
    }

    /// Record a new stack state, keeping the current filter.
    /// No-op (returns false) when unchanged, so slider jitter at
    /// the same value does not flood history.
    pub fn apply(&mut self, label: impl Into<String>, next: EditStack) -> bool {
        self.apply_with_filter(label, next, self.current_filter)
    }

    /// Record a new stack + filter state as one undo step.
    /// A filter-only change (same stack) still records.
    pub fn apply_with_filter(
        &mut self,
        label: impl Into<String>,
        next: EditStack,
        filter: Filter,
    ) -> bool {
        let next = next.clamped();
        let filter = filter.normalized();
        if next == self.current && filter == self.current_filter {
            return false;
        }
        // Semantic identity (both flips + half turn,
        // sub-threshold straighten) renders the current
        // image: recording it flooded history with
        // no-op undo steps. Panel state still updates.
        if filter == self.current_filter
            && ((next.is_identity() && self.current.is_identity())
                || EditStack::render_equivalent(next, self.current))
        {
            self.current = next;
            // Panel state changed: the redo future no
            // longer describes a reachable state.
            self.future.clear();
            return false;
        }
        self.past.push((
            sanitize_history_label(label.into()),
            self.current,
            self.current_filter,
        ));
        // Cap history so a long session cannot grow unbounded.
        if self.past.len() > 100 {
            self.past.remove(0);
        }
        self.current = next;
        self.current_filter = filter;
        self.future.clear();
        true
    }

    pub fn undo(&mut self) -> Option<String> {
        let (label, prev, prev_filter) = self.past.pop()?;
        self.future
            .push((label.clone(), self.current, self.current_filter));
        self.current = prev;
        self.current_filter = prev_filter;
        Some(label)
    }

    pub fn redo(&mut self) -> Option<String> {
        let (label, next, next_filter) = self.future.pop()?;
        self.past
            .push((label.clone(), self.current, self.current_filter));
        self.current = next;
        self.current_filter = next_filter;
        Some(label)
    }

    pub fn can_undo(&self) -> bool {
        !self.past.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.future.is_empty()
    }

    /// Labels of applied edits, oldest first (for a history panel).
    pub fn labels(&self) -> Vec<String> {
        // `past` stores the label of the edit that moved away from
        // each snapshot; the current state's label is the last one.
        self.past.iter().map(|(l, _, _)| l.clone()).collect()
    }

    /// Live-drag support: replace the current state without
    /// recording history (slider scrubbing), then
    /// [`EditHistory::commit_from`] once on release so one drag is
    /// one undo step. The filter is untouched by slider drags.
    pub fn replace_current(&mut self, next: EditStack) {
        let next = next.clamped();
        // A live drag after undo is a new branch: redo must
        // not resurrect the undone state over it.
        if next != self.current {
            self.future.clear();
        }
        self.current = next;
    }

    pub fn commit_from(&mut self, label: impl Into<String>, start: EditStack) -> bool {
        // Semantic no-op drag (render-identity end state)
        // records nothing, like apply_with_filter; the
        // redo future still clears — the drag branched.
        if EditStack::render_equivalent(self.current, start) {
            // Exact no-movement: nothing branched (a drag
            // that moved already cleared redo in
            // replace_current), so redo survives.
            if self.current != start.clamped() {
                self.future.clear();
            }
            return false;
        }
        self.past.push((
            sanitize_history_label(label.into()),
            start.clamped(),
            self.current_filter,
        ));
        if self.past.len() > 100 {
            self.past.remove(0);
        }
        self.future.clear();
        true
    }

    /// Reset stack and filter together, as one undoable step.
    pub fn reset(&mut self) -> bool {
        self.apply_with_filter("Reset all edits", EditStack::default(), Filter::None)
    }
}

fn crop_image(src: &Image, crop: CropRect) -> Image {
    let (x0, y0, x1, y1) = crop.pixel_bounds(src.width, src.height);
    let (w, h) = (x1 - x0, y1 - y0);
    let mut pixels = Vec::with_capacity((w as u64 * h as u64) as usize);
    for y in y0..y1 {
        for x in x0..x1 {
            pixels.push(src.pixel(x, y));
        }
    }
    Image::new(w, h, pixels)
}

fn orient_image(src: &Image, turns: u8, flip_h: bool, flip_v: bool) -> Image {
    let (w, h) = (src.width, src.height);
    let (ow, oh) = if turns % 2 == 1 { (h, w) } else { (w, h) };
    let mut pixels = vec![0u32; (ow as u64 * oh as u64) as usize];
    for y in 0..h {
        for x in 0..w {
            // Quarter turns clockwise, then flips in output space.
            let (mut ox, mut oy) = match turns % 4 {
                0 => (x, y),
                1 => (h - 1 - y, x),
                2 => (w - 1 - x, h - 1 - y),
                _ => (y, w - 1 - x),
            };
            if flip_h {
                ox = ow - 1 - ox;
            }
            if flip_v {
                oy = oh - 1 - oy;
            }
            pixels[(oy as u64 * ow as u64 + ox as u64) as usize] = src.pixel(x, y);
        }
    }
    Image::new(ow, oh, pixels)
}

/// Bilinear rotation about the center, same canvas, edge-clamped
/// sampling (no transparent wedges; corners stretch edge pixels).
fn rotate_bilinear(src: &Image, deg: f32) -> Image {
    let (w, h) = (src.width, src.height);
    let rad = deg.to_radians();
    let (sin, cos) = rad.sin_cos();
    let (cx, cy) = ((w as f32 - 1.0) / 2.0, (h as f32 - 1.0) / 2.0);
    let mut pixels = Vec::with_capacity((w as u64 * h as u64) as usize);
    for y in 0..h {
        for x in 0..w {
            let (dx, dy) = (x as f32 - cx, y as f32 - cy);
            // Inverse-map output -> source (rotate by -deg).
            let sx = cx + dx * cos + dy * sin;
            let sy = cy - dx * sin + dy * cos;
            pixels.push(sample_bilinear(src, sx, sy));
        }
    }
    Image::new(w, h, pixels)
}

fn sample_bilinear(src: &Image, sx: f32, sy: f32) -> u32 {
    let max_x = (src.width - 1) as f32;
    let max_y = (src.height - 1) as f32;
    let sx = sx.clamp(0.0, max_x);
    let sy = sy.clamp(0.0, max_y);
    let x0 = sx.floor() as u32;
    let y0 = sy.floor() as u32;
    let x1 = (x0 + 1).min(src.width - 1);
    let y1 = (y0 + 1).min(src.height - 1);
    let (fx, fy) = (sx - x0 as f32, sy - y0 as f32);
    let mut out = 0u32;
    for shift in [24, 16, 8, 0] {
        let c = |px: u32| ((px >> shift) & 0xff) as f32;
        let top = c(src.pixel(x0, y0)) + (c(src.pixel(x1, y0)) - c(src.pixel(x0, y0))) * fx;
        let bot = c(src.pixel(x0, y1)) + (c(src.pixel(x1, y1)) - c(src.pixel(x0, y1))) * fx;
        let v = (top + (bot - top) * fy).round().clamp(0.0, 255.0) as u32;
        out |= v << shift;
    }
    out
}

fn apply_adjustments(src: &Image, adj: &Adjustments) -> Image {
    if adj.is_neutral() {
        return src.clone();
    }
    let (w, h) = (src.width, src.height);
    let exposure_gain = 2f32.powf(adj.exposure_ev);
    let contrast_factor = (1.0 + adj.contrast) / (1.0 - adj.contrast * 0.999);
    let (cx, cy) = ((w as f32 - 1.0) / 2.0, (h as f32 - 1.0) / 2.0);
    let max_dist = ((cx * cx + cy * cy).sqrt()).max(1.0);
    let mut pixels = Vec::with_capacity(src.pixels.len());
    for y in 0..h {
        for x in 0..w {
            let px = src.pixel(x, y);
            let a = (px >> 24) & 0xff;
            let mut rgb = [
                ((px >> 16) & 0xff) as f32 / 255.0,
                ((px >> 8) & 0xff) as f32 / 255.0,
                (px & 0xff) as f32 / 255.0,
            ];
            // White balance gains.
            rgb[0] *= 1.0 + adj.temperature * 0.18 + adj.tint * 0.06;
            rgb[1] *= 1.0 - adj.tint * 0.12;
            rgb[2] *= 1.0 - adj.temperature * 0.18 + adj.tint * 0.06;
            for c in rgb.iter_mut() {
                // Exposure + brightness.
                *c = *c * exposure_gain + adj.brightness * 0.5;
                // Highlights/shadows: smooth region-weighted lift.
                let l = *c;
                *c += adj.shadows * 0.35 * (1.0 - l.clamp(0.0, 1.0)).powi(2);
                *c += adj.highlights * 0.35 * l.clamp(0.0, 1.0).powi(2);
                // Black/white points: cubic, endpoint-weighted.
                let lc = l.clamp(0.0, 1.0);
                *c += adj.blacks * 0.30 * (1.0 - lc).powi(3);
                *c += adj.whites * 0.30 * lc.powi(3);
                // Contrast around mid-gray.
                *c = (*c - 0.5) * contrast_factor + 0.5;
            }
            // Saturation around Rec.601 luma.
            let luma = 0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2];
            for c in rgb.iter_mut() {
                *c = luma + (*c - luma) * (1.0 + adj.saturation);
            }
            // Hue rotation (luma-preserving YIQ rotation).
            if adj.hue_degrees != 0.0 {
                let angle = -adj.hue_degrees.to_radians(); // +120deg: red -> green
                let (cos, sin) = (angle.cos(), angle.sin());
                let m = [
                    [
                        0.299 + 0.701 * cos + 0.168 * sin,
                        0.587 - 0.587 * cos + 0.330 * sin,
                        0.114 - 0.114 * cos - 0.500 * sin,
                    ],
                    [
                        0.299 - 0.299 * cos - 0.328 * sin,
                        0.587 + 0.413 * cos + 0.035 * sin,
                        0.114 - 0.114 * cos + 0.292 * sin,
                    ],
                    [
                        0.299 - 0.300 * cos + 1.250 * sin,
                        0.587 - 0.588 * cos - 1.050 * sin,
                        0.114 + 0.886 * cos - 0.203 * sin,
                    ],
                ];
                rgb = [
                    m[0][0] * rgb[0] + m[0][1] * rgb[1] + m[0][2] * rgb[2],
                    m[1][0] * rgb[0] + m[1][1] * rgb[1] + m[1][2] * rgb[2],
                    m[2][0] * rgb[0] + m[2][1] * rgb[1] + m[2][2] * rgb[2],
                ];
            }
            // Grayscale blend toward luma, then sepia blend
            // (sepia after grayscale tones the monochrome).
            if adj.grayscale > 0.0 {
                let luma = 0.299 * rgb[0] + 0.587 * rgb[1] + 0.114 * rgb[2];
                for c in rgb.iter_mut() {
                    *c += (luma - *c) * adj.grayscale;
                }
            }
            if adj.sepia > 0.0 {
                let sepia = [
                    0.393 * rgb[0] + 0.769 * rgb[1] + 0.189 * rgb[2],
                    0.349 * rgb[0] + 0.686 * rgb[1] + 0.168 * rgb[2],
                    0.272 * rgb[0] + 0.534 * rgb[1] + 0.131 * rgb[2],
                ];
                for i in 0..3 {
                    rgb[i] += (sepia[i] - rgb[i]) * adj.sepia;
                }
            }
            // Vignette: radial falloff past 55% of the half-diagonal.
            if adj.vignette > 0.0 {
                let d = (((x as f32 - cx).powi(2) + (y as f32 - cy).powi(2)).sqrt()) / max_dist;
                let t = ((d - 0.55) / 0.45).clamp(0.0, 1.0);
                let gain = 1.0 - adj.vignette * 0.75 * t * t;
                for c in rgb.iter_mut() {
                    *c *= gain;
                }
            }
            let q = |v: f32| (v.clamp(0.0, 1.0) * 255.0).round() as u32;
            pixels.push((a << 24) | (q(rgb[0]) << 16) | (q(rgb[1]) << 8) | q(rgb[2]));
        }
    }
    Image::new(w, h, pixels)
}

/// Per-channel + luma histogram (256 bins each) for the editor's
/// histogram panel and auto-enhance.
#[derive(Clone, Debug, PartialEq)]
pub struct Histogram {
    pub r: [u32; 256],
    pub g: [u32; 256],
    pub b: [u32; 256],
    pub luma: [u32; 256],
    pub total: u64,
}

impl Histogram {
    pub fn compute(img: &Image) -> Histogram {
        // Mismatched dims/pixels have no visible image to
        // histogram (analyze/auto_enhance agree).
        if img.width == 0
            || img.height == 0
            || img.pixels.len() as u64 != img.width as u64 * img.height as u64
        {
            return Histogram {
                r: [0; 256],
                g: [0; 256],
                b: [0; 256],
                luma: [0; 256],
                total: 0,
            };
        }
        let mut hist = Histogram {
            r: [0; 256],
            g: [0; 256],
            b: [0; 256],
            luma: [0; 256],
            total: 0,
        };
        for px in &img.pixels {
            // Transparent pixels have no visible colour
            // (analysis agrees): counting their RGB payload
            // made auto-enhance correct an invisible image.
            // Semi-transparent counts premultiplied.
            let a = (px >> 24) & 0xff;
            if a == 0 {
                continue;
            }
            let (r, g, b) = (
                (((px >> 16) & 0xff) * a / 255) as usize,
                (((px >> 8) & 0xff) * a / 255) as usize,
                ((px & 0xff) * a / 255) as usize,
            );
            hist.r[r] += 1;
            hist.g[g] += 1;
            hist.b[b] += 1;
            let luma = (0.299 * r as f32 + 0.587 * g as f32 + 0.114 * b as f32).round() as usize;
            hist.luma[luma.min(255)] += 1;
            hist.total += 1;
        }
        hist
    }

    /// Fraction of pixels clipped at black (luma <= 2) / white
    /// (luma >= 253): the editor's clipping warnings.
    pub fn clipped(&self) -> (f32, f32) {
        // Forged bins (public fields) could sum past
        // `total` and report >100% clipped.
        let bin_total: u64 = self.luma.iter().map(|&n| n as u64).sum();
        // Forged total past the bin sum reported ~0% clipped
        // for an all-black histogram; bins are the truth.
        let total = bin_total;
        if total == 0 {
            return (0.0, 0.0);
        }
        let black: u64 = self.luma[..=2].iter().map(|&n| n as u64).sum();
        let white: u64 = self.luma[253..].iter().map(|&n| n as u64).sum();
        (
            (black as f64 / total as f64) as f32,
            (white as f64 / total as f64) as f32,
        )
    }

    /// Luma value at a percentile (0..=1), for auto-enhance.
    pub fn luma_percentile(&self, p: f32) -> u8 {
        let bin_total: u64 = self.luma.iter().map(|&n| n as u64).sum();
        let total = bin_total;
        if total == 0 || p.is_nan() {
            return 0;
        }
        // Infinities clamp like finite out-of-range
        // values; reporting black for +inf was false.
        let p = if p == f32::INFINITY {
            1.0
        } else if p == f32::NEG_INFINITY {
            0.0
        } else {
            p
        };
        let target = (total as f64 * p.clamp(0.0, 1.0) as f64) as u64;
        let mut acc = 0u64;
        for (i, &n) in self.luma.iter().enumerate() {
            acc += n as u64;
            if acc >= target.max(1) {
                return i as u8;
            }
        }
        255
    }

    /// Downsampled luma bins for drawing (max-normalized 0..=1).
    pub fn luma_bars(&self, bars: usize) -> Vec<f32> {
        Self::downsample(&self.luma, bars)
    }

    /// Downsampled R/G/B bins for drawing, normalized against a
    /// common maximum across the three channels so channel
    /// heights stay comparable (a weak blue channel must not
    /// draw as tall as a dominant red one). The panel previously
    /// drew luma only even though the per-channel bins were
    /// already computed.
    pub fn channel_bars(&self, bars: usize) -> [Vec<f32>; 3] {
        // Cap: bars is a drawing width; an absurd count was
        // an allocation attempt and `i * bars` overflow.
        let bars = bars.min(4096);
        if bars == 0 {
            return [Vec::new(), Vec::new(), Vec::new()];
        }
        let raw: [Vec<u32>; 3] = [&self.r, &self.g, &self.b].map(|bins| {
            let mut out = vec![0u32; bars];
            for (i, &n) in bins.iter().enumerate() {
                out[i * bars / 256] = out[i * bars / 256].saturating_add(n);
            }
            out
        });
        let max = raw
            .iter()
            .flat_map(|c| c.iter())
            .max()
            .copied()
            .unwrap_or(0) as f32;
        raw.map(|c| {
            c.iter()
                .map(|&n| if max > 0.0 { n as f32 / max } else { 0.0 })
                .collect()
        })
    }

    fn downsample(bins: &[u32; 256], bars: usize) -> Vec<f32> {
        let bars = bars.min(4096);
        if bars == 0 {
            return Vec::new();
        }
        let mut out = vec![0u32; bars];
        for (i, &n) in bins.iter().enumerate() {
            out[i * bars / 256] = out[i * bars / 256].saturating_add(n);
        }
        let max = *out.iter().max().unwrap_or(&1) as f32;
        out.iter()
            .map(|&n| if max > 0.0 { n as f32 / max } else { 0.0 })
            .collect()
    }

    /// Mean R/G/B values (0..=255) of the histogrammed image,
    /// for the accessible histogram summary.
    pub fn channel_means(&self) -> [f32; 3] {
        // Bins are the truth (as in clipped()): a forged
        // total of 0 must not hide real bins.
        [&self.r, &self.g, &self.b].map(|bins| {
            // Denominator at least the bin sum, so forged
            // bins cannot report a mean past 255.
            let bin_total: u64 = bins.iter().map(|&n| n as u64).sum();
            let total = bin_total.max(1) as f64;
            (bins
                .iter()
                .enumerate()
                .map(|(v, &n)| v as f64 * n as f64)
                .sum::<f64>()
                / total) as f32
        })
    }
}

/// One-click auto-enhance: percentile-based exposure/contrast/
/// saturation suggestion. Returns neutral adjustments for empty or
/// already well-exposed images rather than inventing a change.
pub fn auto_enhance(img: &Image) -> Adjustments {
    // A dims/pixels mismatch invented adjustments where
    // analyze() reports "empty".
    if img.width == 0
        || img.height == 0
        || img.pixels.len() as u64 != img.width as u64 * img.height as u64
    {
        return Adjustments::default();
    }
    let hist = Histogram::compute(img);
    if hist.total == 0 {
        return Adjustments::default();
    }
    let lo = hist.luma_percentile(0.01) as f32 / 255.0;
    let hi = hist.luma_percentile(0.99) as f32 / 255.0;
    let mid = hist.luma_percentile(0.5) as f32 / 255.0;
    let mut adj = Adjustments::default();
    // Exposure: pull the median toward 0.46.
    if mid > 0.02 {
        adj.exposure_ev = (0.46 / mid).log2().clamp(-1.2, 1.2);
        if adj.exposure_ev.abs() < 0.05 {
            adj.exposure_ev = 0.0;
        }
    }
    // Contrast: widen a narrow tonal range.
    let range = hi - lo;
    if range > 0.05 && range < 0.92 {
        adj.contrast = ((0.92 / range - 1.0) * 0.45).clamp(0.0, 0.55);
    }
    // Gentle saturation lift, the Photos-app default look.
    adj.saturation = 0.12;
    adj.shadows = if lo < 0.04 { 0.18 } else { 0.0 };
    adj.highlights = if hi > 0.97 { -0.22 } else { 0.0 };
    // Endpoint stretch when the tonal range stops short.
    adj.blacks = if lo > 0.08 { -0.35 } else { 0.0 };
    adj.whites = if hi < 0.92 { 0.35 } else { 0.0 };
    adj.clamped()
}

/// Export formats this crate encodes itself, in pure Rust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Png,
    Jpeg,
    Ppm,
    Bmp,
    Qoi,
    Gif,
    Tga,
    Pcx,
    Farbfeld,
    Pam,
    Tiff,
}

impl ExportFormat {
    /// Cycle order for the editor's format chip.
    pub fn next(self) -> ExportFormat {
        match self {
            ExportFormat::Png => ExportFormat::Jpeg,
            ExportFormat::Jpeg => ExportFormat::Ppm,
            ExportFormat::Ppm => ExportFormat::Bmp,
            ExportFormat::Bmp => ExportFormat::Qoi,
            ExportFormat::Qoi => ExportFormat::Gif,
            ExportFormat::Gif => ExportFormat::Tga,
            ExportFormat::Tga => ExportFormat::Pcx,
            ExportFormat::Pcx => ExportFormat::Farbfeld,
            ExportFormat::Farbfeld => ExportFormat::Pam,
            ExportFormat::Pam => ExportFormat::Tiff,
            ExportFormat::Tiff => ExportFormat::Png,
        }
    }
}

impl ExportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Png => "png",
            ExportFormat::Jpeg => "jpg",
            ExportFormat::Ppm => "ppm",
            ExportFormat::Bmp => "bmp",
            ExportFormat::Qoi => "qoi",
            ExportFormat::Gif => "gif",
            ExportFormat::Tga => "tga",
            ExportFormat::Pcx => "pcx",
            ExportFormat::Farbfeld => "ff",
            ExportFormat::Pam => "pam",
            ExportFormat::Tiff => "tiff",
        }
    }

    /// Encode at the default JPEG quality (ignored by the
    /// lossless formats).
    pub fn encode(self, img: &Image) -> Vec<u8> {
        self.encode_with_quality(img, crate::jpeg_encode::DEFAULT_JPEG_QUALITY)
    }

    /// Encode with a JPEG quality (1..=100, clamped; ignored by
    /// PNG/PPM/BMP). JPEG alpha is flattened onto white.
    pub fn encode_with_quality(self, img: &Image, jpeg_quality: u8) -> Vec<u8> {
        if img.width == 0
            || img.height == 0
            || img.pixels.len() as u64 != img.width as u64 * img.height as u64
        {
            return Vec::new();
        }
        match self {
            ExportFormat::Png => {
                crabby_suite_ui::png::encode_png_rgba(&img.pixels, img.width, img.height)
            }
            ExportFormat::Jpeg => crate::jpeg_encode::encode_jpeg(img, jpeg_quality),
            ExportFormat::Ppm => encode_ppm(img),
            ExportFormat::Bmp => encode_bmp(img),
            ExportFormat::Qoi => crate::formats::encode_qoi(img),
            // GIF quantizes to <=256 colours (alpha <128 is
            // transparent); TGA RLE is lossless with alpha.
            ExportFormat::Gif => crate::formats::encode_gif(img),
            ExportFormat::Tga => crate::formats::encode_tga(img),
            // PCX is 24-bit planar, alpha flattened on white.
            ExportFormat::Pcx => crate::formats::encode_pcx(img),
            // farbfeld/PAM/TIFF are lossless with alpha.
            ExportFormat::Farbfeld => crate::formats::encode_farbfeld(img),
            ExportFormat::Pam => crate::formats::encode_pam(img),
            ExportFormat::Tiff => crate::tiff::encode_tiff(img),
        }
    }
}

/// One channel flattened onto white (PPM/BMP have no alpha;
/// dropping the alpha byte exported transparent red as
/// saturated red, unlike the JPEG/PCX paths which flatten).
fn flattened_channel(px: u32, shift: u32) -> u8 {
    let a = (px >> 24) & 0xff;
    let c = (px >> shift) & 0xff;
    ((c * a + 255 * (255 - a) + 127) / 255) as u8
}

pub fn encode_ppm(img: &Image) -> Vec<u8> {
    if img.width == 0
        || img.height == 0
        || img.pixels.len() as u64 != img.width as u64 * img.height as u64
    {
        return Vec::new();
    }
    let mut out = format!("P6\n{} {}\n255\n", img.width, img.height).into_bytes();
    out.reserve(img.pixels.len() * 3);
    for px in &img.pixels {
        out.extend_from_slice(&[
            flattened_channel(*px, 16),
            flattened_channel(*px, 8),
            flattened_channel(*px, 0),
        ]);
    }
    out
}

/// 24-bit uncompressed BMP (bottom-up rows, 4-byte row padding).
pub fn encode_bmp(img: &Image) -> Vec<u8> {
    let (w, h) = (img.width, img.height);
    // BMP size fields are u32: refuse dims whose data cannot
    // fit, and mismatched pixel buffers, instead of wrapping
    // the header arithmetic or panicking in pixel().
    if w == 0
        || h == 0
        || img.pixels.len() as u64 != w as u64 * h as u64
        || (w as u64 * 3 + 3) / 4 * 4 * h as u64 > u32::MAX as u64 - 54
    {
        return Vec::new();
    }
    let row_bytes = ((w * 3 + 3) / 4) * 4;
    let data_len = row_bytes * h;
    let file_len = 54 + data_len;
    let mut out = Vec::with_capacity(file_len as usize);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&file_len.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]); // reserved
    out.extend_from_slice(&54u32.to_le_bytes()); // pixel offset
    out.extend_from_slice(&40u32.to_le_bytes()); // DIB header size
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&(h as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&24u16.to_le_bytes()); // bpp
    out.extend_from_slice(&0u32.to_le_bytes()); // no compression
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes()); // ~72 DPI
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let pad = (row_bytes - w * 3) as usize;
    for y in (0..h).rev() {
        for x in 0..w {
            let px = img.pixel(x, y);
            out.extend_from_slice(&[
                flattened_channel(px, 0),
                flattened_channel(px, 8),
                flattened_channel(px, 16),
            ]);
        }
        out.extend(std::iter::repeat(0u8).take(pad));
    }
    out
}

/// Write an exported copy without ever overwriting an existing
/// file. The desired path is tried first with `create_new`; when
/// it (or a numbered sibling) already exists, `-2`, `-3`, ...
/// is inserted before the extension. Returns the path actually
/// written, so the UI can name it honestly. This matters because
/// the default export name (`<stem>-edited.<ext>`) is predictable:
/// re-exporting after more edits used to silently clobber the
/// previous export, which may be the only copy of that edit.
/// The `n`-th export candidate name: the desired name
/// itself for n=1, `-n` inserted before the extension
/// after that. The stem is truncated (byte-exact, so a
/// non-UTF8 stem survives) so the component always fits
/// the 255-byte filename limit: a long desired name used
/// to fail ENAMETOOLONG on the numbered sibling instead
/// of exporting, and a non-UTF8 stem was lossy-mangled
/// into U+FFFD, naming a different file.
fn export_candidate(desired: &Path, n: u32) -> PathBuf {
    use std::ffi::OsString;
    let stem = desired
        .file_stem()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| OsString::from("photo"));
    let ext = desired.extension().map(|e| e.to_os_string());
    let suffix = if n == 1 {
        String::new()
    } else {
        format!("-{n}")
    };
    #[cfg(unix)]
    let (stem_bytes, ext_bytes) = {
        use std::os::unix::ffi::OsStrExt;
        (
            stem.as_os_str().as_bytes().to_vec(),
            ext.as_ref().map(|e| e.as_os_str().as_bytes().to_vec()),
        )
    };
    #[cfg(not(unix))]
    let (stem_bytes, ext_bytes) = (
        stem.to_string_lossy().into_owned().into_bytes(),
        ext.as_ref()
            .map(|e| e.to_string_lossy().into_owned().into_bytes()),
    );
    // Cap the extension too: a 300-char extension made
    // stem_cap saturate to 0 and the component still
    // exceeded 255 bytes (ENAMETOOLONG), defeating the
    // stem cap. 32 bytes matches the agent copy namer.
    let ext_bytes = ext_bytes.map(|mut e| {
        let was_utf8 = std::str::from_utf8(&e).is_ok();
        e.truncate(32);
        // Only repair a split UTF-8 sequence; a genuinely
        // non-UTF8 extension survives byte-exact (popping
        // until valid erased it: photo.\xffjpg -> photo.).
        if was_utf8 {
            while std::str::from_utf8(&e).is_err() && !e.is_empty() {
                e.pop();
            }
        }
        e
    });
    let ext_len = ext_bytes.as_ref().map_or(0, |e| e.len() + 1);
    let stem_cap = 255usize.saturating_sub(suffix.len() + ext_len);
    let mut name: Vec<u8> = stem_bytes[..stem_bytes.len().min(stem_cap)].to_vec();
    // Never split a UTF-8 sequence at the truncation point
    // when the stem was valid UTF-8.
    if std::str::from_utf8(&stem_bytes).is_ok() {
        while std::str::from_utf8(&name).is_err() && !name.is_empty() {
            name.pop();
        }
    }
    if name.is_empty() {
        name = b"photo".to_vec();
    }
    name.extend_from_slice(suffix.as_bytes());
    if let Some(ext) = &ext_bytes {
        name.push(b'.');
        name.extend_from_slice(ext);
    }
    #[cfg(unix)]
    let name = {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(name)
    };
    #[cfg(not(unix))]
    let name = OsString::from(String::from_utf8_lossy(&name).into_owned());
    desired.with_file_name(name)
}

pub fn write_export_new(desired: &Path, bytes: &[u8]) -> std::io::Result<PathBuf> {
    // An empty encode (mismatched image) written as a
    // 0-byte file reported export success for no image.
    if bytes.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "refusing to write an empty export",
        ));
    }
    if desired.file_name().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "export path has no file name",
        ));
    }
    for n in 1..=999u32 {
        let candidate = export_candidate(desired, n);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            // Exports are copies of the user's photos: private
            // by default, like the sidecars.
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(mut file) => {
                // If the write itself fails, do not leave a
                // truncated file masquerading as an export.
                if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = std::fs::remove_file(&candidate);
                    return Err(e);
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "999 numbered export copies already exist",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img(w: u32, h: u32, px: u32) -> Image {
        Image::new(w, h, vec![px; (w * h) as usize])
    }

    fn gradient(w: u32, h: u32) -> Image {
        let mut pixels = Vec::new();
        for y in 0..h {
            for x in 0..w {
                let v = ((x * 255) / w.max(1)) as u32;
                pixels.push(0xff00_0000 | (v << 16) | (v << 8) | v);
                let _ = y;
            }
        }
        Image::new(w, h, pixels)
    }

    #[test]
    fn crop_aspect_and_bounds() {
        let c = CropRect::centered_aspect(1600, 900, Some(1.0));
        assert!((c.w - 900.0 / 1600.0).abs() < 0.001);
        assert_eq!(c.h, 1.0);
        let (x0, y0, x1, y1) = c.pixel_bounds(1600, 900);
        assert_eq!((y0, y1), (0, 900));
        assert_eq!(x1 - x0, 900);
        // Degenerate crops clamp to something renderable.
        let tiny = CropRect {
            x: 5.0,
            y: -1.0,
            w: 0.0,
            h: 0.0,
        }
        .clamped();
        assert!(tiny.w >= 0.02 && tiny.x + tiny.w <= 1.0 + f32::EPSILON);
    }

    #[test]
    fn render_crop_rotate_flip() {
        let src = gradient(100, 50);
        let mut stack = EditStack::default();
        stack.crop = CropRect::centered_aspect(100, 50, Some(1.0));
        assert_eq!(stack.output_dims(100, 50), (50, 50));
        assert_eq!(stack.render(&src).width, 50);

        stack.crop = CropRect::FULL;
        stack.quarter_turns = 1;
        let out = stack.render(&src);
        assert_eq!((out.width, out.height), (50, 100));
        // Clockwise turn: source top-left lands at top-right.
        assert_eq!(out.pixel(49, 0), src.pixel(0, 0));

        stack.quarter_turns = 0;
        stack.flip_h = true;
        let out = stack.render(&src);
        assert_eq!(out.pixel(0, 0), src.pixel(99, 0));
        // Source untouched (non-destructive).
        assert_eq!(src.pixel(0, 0), 0xff00_0000);
    }

    #[test]
    fn adjustments_direction_and_grayscale() {
        let src = img(4, 4, 0xff40_80_c0);
        let mut stack = EditStack::default();
        stack.adj.exposure_ev = 1.0;
        let brighter = stack.render(&src);
        assert!(((brighter.pixel(0, 0) >> 16) & 0xff) > 0x40);

        stack.adj = Adjustments {
            saturation: -1.0,
            ..Adjustments::default()
        };
        let gray = stack.render(&src).pixel(0, 0);
        let (r, g, b) = ((gray >> 16) & 0xff, (gray >> 8) & 0xff, gray & 0xff);
        assert_eq!(r, g);
        assert_eq!(g, b);

        stack.adj = Adjustments {
            temperature: 1.0,
            ..Adjustments::default()
        };
        let warm = stack.render(&src).pixel(0, 0);
        assert!(((warm >> 16) & 0xff) > 0x40);
        assert!((warm & 0xff) < 0xc0);
    }

    #[test]
    fn vignette_darkens_corners_not_center() {
        let src = img(101, 101, 0xffc8_c8_c8);
        let mut stack = EditStack::default();
        stack.adj.vignette = 1.0;
        let out = stack.render(&src);
        assert_eq!(out.pixel(50, 50), 0xffc8_c8_c8);
        assert!((out.pixel(0, 0) & 0xff) < 0x80);
    }

    #[test]
    fn straighten_keeps_canvas_and_moves_pixels() {
        let src = gradient(64, 64);
        let mut stack = EditStack::default();
        stack.straighten_deg = 10.0;
        let out = stack.render(&src);
        assert_eq!((out.width, out.height), (64, 64));
        assert_ne!(out.pixels, src.pixels);
    }

    #[test]
    fn history_undo_redo_labels_and_branch_clear() {
        let mut hist = EditHistory::default();
        let mut s = EditStack::default();
        s.adj.brightness = 0.2;
        assert!(hist.apply("Brightness", s));
        assert!(!hist.apply("Brightness", s)); // unchanged: no-op
        s.adj.contrast = 0.3;
        assert!(hist.apply("Contrast", s));
        assert_eq!(hist.undo().as_deref(), Some("Contrast"));
        assert_eq!(hist.current().adj.contrast, 0.0);
        assert_eq!(hist.redo().as_deref(), Some("Contrast"));
        assert_eq!(hist.current().adj.contrast, 0.3);
        hist.undo();
        s.adj.saturation = 0.5;
        s.adj.contrast = 0.0;
        assert!(hist.apply("Saturation", s));
        assert!(!hist.can_redo()); // new branch clears redo
        assert!(hist.reset());
        assert!(hist.current().is_identity());
    }

    #[test]
    fn sidecar_round_trip_and_forward_compat() {
        let mut stack = EditStack::default();
        stack.crop = CropRect {
            x: 0.1,
            y: 0.2,
            w: 0.5,
            h: 0.6,
        };
        stack.quarter_turns = 3;
        stack.flip_h = true;
        stack.straighten_deg = -2.5;
        stack.adj.exposure_ev = 0.75;
        stack.adj.vignette = 0.4;
        let text = stack.to_sidecar();
        let back = EditStack::from_sidecar(&text).unwrap();
        assert_eq!(back.quarter_turns, 3);
        assert!(back.flip_h && !back.flip_v);
        assert!((back.adj.exposure_ev - 0.75).abs() < 0.001);
        assert!((back.crop.w - 0.5).abs() < 0.001);
        // Strict (Leap-5): unknown/future content is rejected
        // whole, never partially applied then overwritten.
        let future = format!("{text}future-key 1 2 3\n");
        assert!(EditStack::from_sidecar(&future).is_none());
        assert!(EditStack::from_sidecar("crabby-edit 2\nbrightness 0.1\n").is_none());
        assert!(EditStack::from_sidecar("not an edit file").is_none());
        // Hostile values that used to panic or silently warp:
        // NaN crop reached f32::clamp with a NaN bound.
        for bad in [
            "crabby-edit 1\ncrop 0 0 NaN 1\n",
            "crabby-edit 1\ncrop 0 0 inf 1\n",
            "crabby-edit 1\nturns 999\n",
            "crabby-edit 1\nturns -1\n",
            "crabby-edit 1\nturns 1.5\n",
            "crabby-edit 1\nflip 2 0\n",
            "crabby-edit 1\nbrightness NaN\n",
            "crabby-edit 1\nbrightness 0.1 0.2\n",
            "crabby-edit 1\nbrightness 0.1\nbrightness 0.2\n",
            "crabby-edit 1\nfilter\n",
        ] {
            assert!(EditStack::from_sidecar(bad).is_none(), "{bad:?}");
        }
        // The GUI's filter line still parses.
        assert!(
            EditStack::from_sidecar("crabby-edit 1\nbrightness 0.1\nfilter Gaussian Blur\n")
                .is_some()
        );
        // Direct construction with NaN clamps to neutral, no panic.
        let nan_stack = EditStack {
            crop: CropRect {
                x: f32::NAN,
                y: 0.0,
                w: f32::NAN,
                h: 1.0,
            },
            straighten_deg: f32::NAN,
            adj: Adjustments {
                brightness: f32::NAN,
                ..Adjustments::default()
            },
            ..EditStack::default()
        }
        .clamped();
        assert_eq!(nan_stack.crop, CropRect::FULL);
        assert_eq!(nan_stack.straighten_deg, 0.0);
        assert_eq!(nan_stack.adj.brightness, 0.0);
    }

    #[test]
    fn histogram_clipping_and_auto_enhance() {
        let dark = img(50, 50, 0xff10_10_10);
        let hist = Histogram::compute(&dark);
        assert_eq!(hist.total, 2500);
        assert_eq!(hist.luma_percentile(0.5), 16);
        let adj = auto_enhance(&dark);
        assert!(adj.exposure_ev > 0.5, "dark image gains exposure");

        let blown = img(10, 10, 0xffff_ffff);
        let (black, white) = Histogram::compute(&blown).clipped();
        assert_eq!((black, white), (0.0, 1.0));
        assert_eq!(Histogram::compute(&blown).luma_bars(32).len(), 32);
    }

    #[test]
    fn export_encoders_are_well_formed() {
        let src = gradient(7, 3); // odd width exercises BMP padding
        let ppm = encode_ppm(&src);
        assert!(ppm.starts_with(b"P6\n7 3\n255\n"));
        assert_eq!(ppm.len(), "P6\n7 3\n255\n".len() + 7 * 3 * 3);
        let bmp = encode_bmp(&src);
        assert!(bmp.starts_with(b"BM"));
        let declared = u32::from_le_bytes(bmp[2..6].try_into().unwrap()) as usize;
        assert_eq!(declared, bmp.len());
        assert_eq!(bmp.len(), 54 + 24 * 3); // rows padded 21 -> 24
                                            // PNG via the shared suite-ui encoder, decodable by the
                                            // engine decoder back to the same pixels.
        let png = ExportFormat::Png.encode(&src);
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G']));
        let back = render::decode_image(&png).unwrap();
        assert_eq!((back.width, back.height), (7, 3));
        assert_eq!(back.pixels, src.pixels);
        // JPEG via the own baseline encoder, decodable by the
        // engine decoder at the same dimensions.
        let jpg = ExportFormat::Jpeg.encode_with_quality(&src, 90);
        assert!(jpg.starts_with(&[0xff, 0xd8]) && jpg.ends_with(&[0xff, 0xd9]));
        assert_eq!(ExportFormat::Jpeg.extension(), "jpg");
        let back = render::decode_image(&jpg).unwrap();
        assert_eq!((back.width, back.height), (7, 3));
        assert_eq!(ExportFormat::Png.next(), ExportFormat::Jpeg);
        assert_eq!(ExportFormat::Jpeg.next(), ExportFormat::Ppm);
        assert_eq!(ExportFormat::Bmp.next(), ExportFormat::Qoi);
        assert_eq!(ExportFormat::Qoi.next(), ExportFormat::Gif);
        assert_eq!(ExportFormat::Gif.next(), ExportFormat::Tga);
        assert_eq!(ExportFormat::Tga.next(), ExportFormat::Pcx);
        assert_eq!(ExportFormat::Pcx.next(), ExportFormat::Farbfeld);
        assert_eq!(ExportFormat::Farbfeld.next(), ExportFormat::Pam);
        assert_eq!(ExportFormat::Pam.next(), ExportFormat::Tiff);
        assert_eq!(ExportFormat::Tiff.next(), ExportFormat::Png);
        let pcx = ExportFormat::Pcx.encode(&src);
        assert_eq!(crate::formats::decode_pcx(&pcx).unwrap().pixels, src.pixels);
        let qoi = ExportFormat::Qoi.encode(&src);
        assert_eq!(crate::formats::decode_qoi(&qoi).unwrap().pixels, src.pixels);
        let gif = ExportFormat::Gif.encode(&src);
        assert!(gif.starts_with(b"GIF89a"));
        assert_eq!(render::decode_image(&gif).unwrap().pixels.len(), 21);
        let tga = ExportFormat::Tga.encode(&src);
        assert_eq!(crate::formats::decode_tga(&tga).unwrap().pixels, src.pixels);
        // farbfeld/PAM/TIFF round-trip losslessly incl. alpha
        // (src carries a translucent pixel).
        let ff = ExportFormat::Farbfeld.encode(&src);
        assert_eq!(ExportFormat::Farbfeld.extension(), "ff");
        assert_eq!(
            crate::formats::decode_farbfeld(&ff).unwrap().pixels,
            src.pixels
        );
        let pam = ExportFormat::Pam.encode(&src);
        assert_eq!(crate::formats::decode_pam(&pam).unwrap().pixels, src.pixels);
        let tiff = ExportFormat::Tiff.encode(&src);
        assert_eq!(crate::tiff::decode_tiff(&tiff).unwrap().pixels, src.pixels);
        assert_eq!(crate::decode_still(&tiff).unwrap().pixels, src.pixels);
    }
    #[test]
    fn export_write_never_overwrites_existing_copy() {
        let dir =
            std::env::temp_dir().join(format!("crabby-viewer-export-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let desired = dir.join("photo-edited.png");
        // First export takes the desired name.
        assert_eq!(write_export_new(&desired, b"one").unwrap(), desired);
        // Second export must not clobber it: numbered sibling,
        // first file's bytes intact.
        let second = write_export_new(&desired, b"two").unwrap();
        assert_eq!(second, dir.join("photo-edited-2.png"));
        assert_eq!(std::fs::read(&desired).unwrap(), b"one");
        assert_eq!(std::fs::read(&second).unwrap(), b"two");
        // A pre-existing -2 is skipped too, and extensionless
        // names number the same way.
        let third = write_export_new(&desired, b"three").unwrap();
        assert_eq!(third, dir.join("photo-edited-3.png"));
        let bare = dir.join("photo-edited");
        std::fs::write(&bare, b"x").unwrap();
        assert_eq!(
            write_export_new(&bare, b"y").unwrap(),
            dir.join("photo-edited-2")
        );
        // Missing parent directory is an honest error, not a
        // silently invented path.
        assert!(write_export_new(&dir.join("nope/x.png"), b"z").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn history_filter_changes_are_undoable_steps() {
        let mut hist = EditHistory::default();
        // Filter-only change records even with an identity stack.
        assert!(hist.apply_with_filter(
            "Filter Sharpen",
            EditStack::default(),
            Filter::Sharpen {
                amount: 1.2,
                sigma: 1.0
            }
        ));
        assert!(!hist.current_filter().is_none());
        // Re-choosing the same filter is a no-op.
        assert!(!hist.apply_with_filter(
            "Filter Sharpen",
            EditStack::default(),
            Filter::Sharpen {
                amount: 1.2,
                sigma: 1.0
            }
        ));
        // A stack edit on top keeps the filter; undoing it keeps
        // the filter, undoing again removes the filter.
        let mut s = EditStack::default();
        s.adj.brightness = 0.2;
        assert!(hist.apply("Brightness", s));
        assert_eq!(hist.undo().as_deref(), Some("Brightness"));
        assert!(!hist.current_filter().is_none());
        assert_eq!(hist.undo().as_deref(), Some("Filter Sharpen"));
        assert!(hist.current_filter().is_none());
        assert_eq!(hist.redo().as_deref(), Some("Filter Sharpen"));
        assert!(!hist.current_filter().is_none());
        // Reset clears stack + filter as one undoable step.
        assert!(hist.reset());
        assert!(hist.current().is_identity() && hist.current_filter().is_none());
        assert_eq!(hist.undo().as_deref(), Some("Reset all edits"));
        assert!(!hist.current_filter().is_none());
        // Sidecar-loaded filter is the baseline, not a step.
        let loaded = EditHistory::new_with_filter(EditStack::default(), Filter::Invert);
        assert!(!loaded.can_undo());
        assert_eq!(loaded.current_filter(), Filter::Invert);
    }
    #[test]
    fn histogram_channel_bars_and_means() {
        // Pure red: R peaks at the right edge, G/B at the left,
        // means are exact.
        let red = img(20, 10, 0xffff_0000);
        let hist = Histogram::compute(&red);
        assert_eq!(hist.channel_means(), [255.0, 0.0, 0.0]);
        let [r, g, b] = hist.channel_bars(16);
        assert_eq!(r.len(), 16);
        assert_eq!(r[15], 1.0);
        assert_eq!(r[0], 0.0);
        assert_eq!(g[0], 1.0);
        assert_eq!(b[0], 1.0);
        // Common normalization: half as many blue pixels draw
        // half as tall as red, not equally tall.
        let mut pixels = vec![0xffff_0000; 100];
        pixels.extend(vec![0xff00_00ff; 50]);
        let mixed = Histogram::compute(&Image::new(150, 1, pixels));
        let [r, _, b] = mixed.channel_bars(16);
        // Common max is the shared zero bin (150 px); red's
        // peak is 100/150, blue's exactly half of red's.
        assert!((r[15] - 100.0 / 150.0).abs() < 0.001);
        assert!((b[15] - r[15] / 2.0).abs() < 0.001, "blue bar {}", b[15]);
        let means = mixed.channel_means();
        assert!((means[0] - 170.0).abs() < 0.01);
        assert_eq!(means[1], 0.0);
        assert!((means[2] - 85.0).abs() < 0.01);
        // Empty image: zeros, no panic.
        let empty = Histogram::compute(&Image::new(0, 0, Vec::new()));
        assert_eq!(empty.channel_means(), [0.0; 3]);
        assert!(empty.channel_bars(0)[0].is_empty());
    }
    #[test]
    fn blacks_whites_endpoints_and_sidecar() {
        let mut stack = EditStack::default();
        stack.adj.blacks = -1.0;
        stack.adj.whites = 1.0;
        let dark = stack.render(&img(1, 1, 0xff20_2020));
        let bright = stack.render(&img(1, 1, 0xffdf_dfdf));
        let mid = stack.render(&img(1, 1, 0xff80_8080));
        assert!((dark.pixels[0] & 0xff) < 0x20, "blacks deepen dark tones");
        assert!((bright.pixels[0] & 0xff) > 0xdf, "whites lift bright tones");
        // Mid-gray barely moves (cubic endpoint weighting).
        assert!(((mid.pixels[0] & 0xff) as i32 - 0x80).abs() <= 12);
        let back = EditStack::from_sidecar(&stack.to_sidecar()).unwrap();
        assert_eq!(back.adj.blacks, -1.0);
        assert_eq!(back.adj.whites, 1.0);
        assert_eq!(stack.adj.sliders().len(), 14);
        assert_eq!(stack.adj.sliders()[9].0, "Blacks");
        // Old sidecars without the keys still parse neutral.
        let old = EditStack::from_sidecar("crabby-edit 1\nbrightness 0.1000\n").unwrap();
        assert_eq!(old.adj.blacks, 0.0);
    }
    #[test]
    fn hue_grayscale_sepia_and_sidecar() {
        let red = img(1, 1, 0xffff_0000);
        let mut stack = EditStack::default();
        // +120 degrees rotates red toward green.
        stack.adj.hue_degrees = 120.0;
        let rotated = stack.render(&red).pixels[0];
        assert!(
            ((rotated >> 8) & 0xff) > 0x80,
            "green channel rises: {rotated:#x}"
        );
        assert!(((rotated >> 16) & 0xff) < 0x80, "red channel falls");
        // Grayscale 1.0 is exact monochrome; sepia warms it.
        stack.adj = Adjustments {
            grayscale: 1.0,
            ..Adjustments::default()
        };
        let gray = stack.render(&img(1, 1, 0xff40_80_c0)).pixels[0];
        assert_eq!((gray >> 16) & 0xff, (gray >> 8) & 0xff);
        assert_eq!((gray >> 8) & 0xff, gray & 0xff);
        stack.adj.sepia = 1.0;
        let sepia = stack.render(&img(1, 1, 0xff80_8080)).pixels[0];
        assert!(((sepia >> 16) & 0xff) > (sepia & 0xff), "sepia is warm");
        // Sidecar round-trips; old sidecars parse neutral.
        stack.adj.hue_degrees = -45.0;
        let back = EditStack::from_sidecar(&stack.to_sidecar()).unwrap();
        assert_eq!(back.adj.hue_degrees, -45.0);
        assert_eq!(back.adj.grayscale, 1.0);
        assert_eq!(back.adj.sepia, 1.0);
        let old = EditStack::from_sidecar("crabby-edit 1\nbrightness 0.1000\n").unwrap();
        assert_eq!(old.adj.hue_degrees, 0.0);
        // Slider indices 11..13 drive the new fields.
        let mut adj = Adjustments::default();
        adj.set_slider(11, 90.0);
        adj.set_slider(12, 0.5);
        adj.set_slider(13, 0.25);
        assert_eq!(
            (adj.hue_degrees, adj.grayscale, adj.sepia),
            (90.0, 0.5, 0.25)
        );
    }
}
