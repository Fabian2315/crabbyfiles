//! 3D colour LUTs and `.cube` interchange (Paint Leap-12).
//!
//! `color_mgmt` summarises ICC profiles and soft-proofs by
//! intent, and `palette` quantises to swatches — but there was
//! no look-up-table colour transform: the standard way film
//! looks, camera profiles and print simulations ship. This
//! module adds:
//!
//! - **[`Lut3d`]**: an `n x n x n` RGB lattice (red fastest,
//!   the `.cube` order) with an input domain, sampled by
//!   trilinear or tetrahedral interpolation ([`LutMethod`]).
//!   Tetrahedral is what most colour pipelines use: it never
//!   mixes across the cube diagonal, so saturated gradients
//!   stay cleaner than trilinear at the same lattice size.
//! - **[`.cube` parse/export](parse_cube)**: `TITLE`,
//!   `LUT_3D_SIZE`, `DOMAIN_MIN`/`DOMAIN_MAX`, comments, and
//!   the data block, with hostile-input caps (byte size,
//!   lattice size, finite values, exact entry count).
//! - **Composition and baking**: [`Lut3d::compose`] folds two
//!   transforms into one lattice; [`Lut3d::from_channel_luts`]
//!   bakes per-channel 1D curves (e.g. from `tone_curve`)
//!   into a 3D lattice; [`Lut3d::apply_canvas`] blends by
//!   strength so a look can be dialled in.
//! - **Diagnostics**: [`Lut3d::report`] measures how far the
//!   lattice moves colours (mean/max displacement, identity
//!   error), which is how you sanity-check an untrusted LUT
//!   before applying it to a document.
//!
//! Hostile-input rules: lattice size clamped to
//! `2..=MAX_LUT_SIZE`, entry counts checked in `u64` before
//! allocation, non-finite samples refused or sanitised to the
//! domain, pixel counts capped, no panics.

use crate::canonical::is_invisible_name_char;
use crate::canvas::Canvas;
use crate::imaging::is_consistent_canvas;

/// Largest lattice edge accepted (64^3 = 262,144 entries).
pub const MAX_LUT_SIZE: usize = 64;
/// Most bytes of `.cube` text parsed at once.
pub const MAX_CUBE_BYTES: usize = 32 * 1024 * 1024;
/// Most pixels one LUT application pass processes.
pub const MAX_LUT_PIXELS: usize = 16_777_216;
/// Longest LUT title kept from a `.cube` file.
pub const MAX_LUT_TITLE_CHARS: usize = 128;

/// How a colour between lattice points is interpolated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LutMethod {
    /// Blend all eight corners of the enclosing cell.
    Trilinear,
    /// Blend the four corners of the tetrahedron containing
    /// the colour (the diagonal follows the channel order).
    Tetrahedral,
}

fn finite_or(v: f32, fallback: f32) -> f32 {
    if v.is_finite() {
        v
    } else {
        fallback
    }
}

fn clamp01(v: f32) -> f32 {
    // Infinities clamp to the near bound (strength=inf is
    // full, not zero); only NaN falls back to 0.
    if v.is_nan() {
        0.0
    } else {
        v.clamp(0.0, 1.0)
    }
}

/// A 3D RGB look-up table. Entry `(r, g, b)` lives at
/// `data[(b * size + g) * size + r]`, matching `.cube` order
/// (red varies fastest). Values are nominally `0.0..=1.0` but
/// out-of-range entries are kept (HDR looks use them) and
/// only clamped when writing 8-bit pixels.
#[derive(Clone, Debug, PartialEq)]
pub struct Lut3d {
    size: usize,
    title: Option<String>,
    domain_min: [f32; 3],
    domain_max: [f32; 3],
    data: Vec<[f32; 3]>,
}

/// How far a LUT moves colours, for pre-flight checks.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LutReport {
    /// Lattice edge length.
    pub size: usize,
    /// Mean Euclidean displacement over lattice entries.
    pub mean_displacement: f32,
    /// Largest single-entry displacement.
    pub max_displacement: f32,
    /// Entries whose output leaves `0.0..=1.0` on any channel.
    pub out_of_range: usize,
    /// True when every entry maps (near-)exactly to itself.
    pub is_identity: bool,
}

impl Lut3d {
    /// The identity lattice of the given size (clamped to
    /// `2..=MAX_LUT_SIZE`): applying it changes nothing.
    pub fn identity(size: usize) -> Self {
        let size = size.clamp(2, MAX_LUT_SIZE);
        let mut data = Vec::with_capacity(size * size * size);
        let denom = (size - 1) as f32;
        for b in 0..size {
            for g in 0..size {
                for r in 0..size {
                    data.push([r as f32 / denom, g as f32 / denom, b as f32 / denom]);
                }
            }
        }
        Self {
            size,
            title: None,
            domain_min: [0.0; 3],
            domain_max: [1.0; 3],
            data,
        }
    }

    /// Build a lattice by evaluating `f` at every grid point
    /// (normalised `0.0..=1.0` input). Non-finite outputs are
    /// sanitised to the input colour, so a hostile closure
    /// cannot poison the table.
    pub fn from_fn(size: usize, f: impl Fn([f32; 3]) -> [f32; 3]) -> Self {
        let mut lut = Self::identity(size);
        for entry in &mut lut.data {
            let input = *entry;
            let out = f(input);
            // Cap at the parser's magnitude bound so
            // to_cube_string never emits a value
            // parse_cube refuses (proof round 11).
            *entry = [
                finite_or(out[0], input[0]).clamp(-1.0e6, 1.0e6),
                finite_or(out[1], input[1]).clamp(-1.0e6, 1.0e6),
                finite_or(out[2], input[2]).clamp(-1.0e6, 1.0e6),
            ];
        }
        lut
    }

    /// Bake per-channel 1D curves (256-entry byte LUTs, as
    /// produced by `tone_curve`) into a 3D lattice. The result
    /// is separable by construction; composing it with a
    /// non-separable look is how curve+look stacks ship.
    pub fn from_channel_luts(size: usize, channels: &[[u8; 256]; 3]) -> Self {
        Self::from_fn(size, |[r, g, b]| {
            let pick = |curve: &[u8; 256], v: f32| {
                curve[(clamp01(v) * 255.0).round() as usize] as f32 / 255.0
            };
            [
                pick(&channels[0], r),
                pick(&channels[1], g),
                pick(&channels[2], b),
            ]
        })
    }

    /// Lattice edge length.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Title from the `.cube` file, if any.
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Input domain `(min, max)` per channel.
    pub fn domain(&self) -> ([f32; 3], [f32; 3]) {
        (self.domain_min, self.domain_max)
    }

    /// Raw lattice entry at grid coordinates, if in range.
    pub fn entry(&self, r: usize, g: usize, b: usize) -> Option<[f32; 3]> {
        if r >= self.size || g >= self.size || b >= self.size {
            return None;
        }
        Some(self.data[(b * self.size + g) * self.size + r])
    }

    fn corner(&self, r: usize, g: usize, b: usize) -> [f32; 3] {
        // Callers clamp indices into the lattice first.
        self.data[(b * self.size + g) * self.size + r]
    }

    /// Map a normalised input colour through the domain into
    /// lattice coordinates: `(base indices, fractions)`.
    fn locate(&self, rgb: [f32; 3]) -> ([usize; 3], [f32; 3]) {
        let mut base = [0usize; 3];
        let mut frac = [0.0f32; 3];
        for ch in 0..3 {
            let lo = self.domain_min[ch];
            let hi = self.domain_max[ch];
            let span = hi - lo;
            let t = if span.is_finite() && span > 0.0 {
                // NaN falls back to the domain low edge;
                // infinities flow through and clamp01 pins
                // them to the near edge.
                let v = if rgb[ch].is_nan() { lo } else { rgb[ch] };
                (v - lo) / span
            } else {
                0.0
            };
            let scaled = clamp01(t) * (self.size - 1) as f32;
            let i = scaled.floor() as usize;
            base[ch] = i.min(self.size - 2);
            frac[ch] = (scaled - base[ch] as f32).clamp(0.0, 1.0);
        }
        (base, frac)
    }

    /// Sample the LUT at a normalised RGB colour. Input is
    /// mapped through the domain and clamped to the lattice;
    /// output is unclamped (see the type docs).
    pub fn sample(&self, rgb: [f32; 3], method: LutMethod) -> [f32; 3] {
        let (base, f) = self.locate(rgb);
        let [r, g, b] = base;
        match method {
            LutMethod::Trilinear => {
                let mut out = [0.0f32; 3];
                for db in 0..2 {
                    for dg in 0..2 {
                        for dr in 0..2 {
                            let w = (if dr == 1 { f[0] } else { 1.0 - f[0] })
                                * (if dg == 1 { f[1] } else { 1.0 - f[1] })
                                * (if db == 1 { f[2] } else { 1.0 - f[2] });
                            let c = self.corner(r + dr, g + dg, b + db);
                            for ch in 0..3 {
                                out[ch] += w * c[ch];
                            }
                        }
                    }
                }
                out
            }
            LutMethod::Tetrahedral => {
                // The six tetrahedra of the unit cube, split on
                // the (0,0,0)-(1,1,1) diagonal; the channel
                // order of the fractions picks one. Weights are
                // barycentric in that tetrahedron.
                let c000 = self.corner(r, g, b);
                let c111 = self.corner(r + 1, g + 1, b + 1);
                let (c_a, c_b, w) = if f[0] >= f[1] && f[1] >= f[2] {
                    (
                        self.corner(r + 1, g, b),
                        self.corner(r + 1, g + 1, b),
                        [1.0 - f[0], f[0] - f[1], f[1] - f[2], f[2]],
                    )
                } else if f[0] >= f[2] && f[2] >= f[1] {
                    (
                        self.corner(r + 1, g, b),
                        self.corner(r + 1, g, b + 1),
                        [1.0 - f[0], f[0] - f[2], f[2] - f[1], f[1]],
                    )
                } else if f[2] >= f[0] && f[0] >= f[1] {
                    (
                        self.corner(r, g, b + 1),
                        self.corner(r + 1, g, b + 1),
                        [1.0 - f[2], f[2] - f[0], f[0] - f[1], f[1]],
                    )
                } else if f[1] >= f[0] && f[0] >= f[2] {
                    (
                        self.corner(r, g + 1, b),
                        self.corner(r + 1, g + 1, b),
                        [1.0 - f[1], f[1] - f[0], f[0] - f[2], f[2]],
                    )
                } else if f[1] >= f[2] && f[2] >= f[0] {
                    (
                        self.corner(r, g + 1, b),
                        self.corner(r, g + 1, b + 1),
                        [1.0 - f[1], f[1] - f[2], f[2] - f[0], f[0]],
                    )
                } else {
                    (
                        self.corner(r, g, b + 1),
                        self.corner(r, g + 1, b + 1),
                        [1.0 - f[2], f[2] - f[1], f[1] - f[0], f[0]],
                    )
                };
                let mut out = [0.0f32; 3];
                for ch in 0..3 {
                    out[ch] = w[0] * c000[ch] + w[1] * c_a[ch] + w[2] * c_b[ch] + w[3] * c111[ch];
                }
                out
            }
        }
    }

    /// Apply the LUT to one ARGB pixel, blending toward the
    /// mapped colour by `strength` (`0.0` = unchanged,
    /// `1.0` = full look; clamped). Alpha is preserved.
    pub fn apply_pixel(&self, px: u32, strength: f32, method: LutMethod) -> u32 {
        if px >> 24 == 0 {
            // Transparent: stored RGB is not a colour to
            // transform; canonicalise instead of mapping it.
            return 0;
        }
        let strength = clamp01(strength);
        if strength == 0.0 {
            return px;
        }
        let input = [
            ((px >> 16) & 0xff) as f32 / 255.0,
            ((px >> 8) & 0xff) as f32 / 255.0,
            (px & 0xff) as f32 / 255.0,
        ];
        let mapped = self.sample(input, method);
        let mut out = px & 0xff00_0000;
        for ch in 0..3 {
            let v = input[ch] + (mapped[ch] - input[ch]) * strength;
            let byte = (clamp01(v) * 255.0).round() as u32;
            out |= byte << (16 - 8 * ch);
        }
        out
    }

    /// Apply the LUT to every pixel of `canvas` in place.
    /// Returns the number of pixels whose colour changed, or
    /// `None` for an inconsistent/oversized canvas.
    pub fn apply_canvas(
        &self,
        canvas: &mut Canvas,
        strength: f32,
        method: LutMethod,
    ) -> Option<usize> {
        if !is_consistent_canvas(canvas) || canvas.pixels.len() > MAX_LUT_PIXELS {
            return None;
        }
        let mut changed = 0usize;
        for px in &mut canvas.pixels {
            let next = self.apply_pixel(*px, strength, method);
            if next != *px {
                changed += 1;
                *px = next;
            }
        }
        Some(changed)
    }

    /// The input colour a lattice position corresponds to:
    /// grid position mapped through the domain. Identity
    /// entries, displacement and strength blending are all
    /// relative to this, not to the raw grid coordinate —
    /// with a non-default domain the two differ, and using
    /// the grid coordinate double-applies the domain.
    fn input_at(&self, grid: [f32; 3]) -> [f32; 3] {
        let mut out = [0.0f32; 3];
        for ch in 0..3 {
            out[ch] = self.domain_min[ch] + grid[ch] * (self.domain_max[ch] - self.domain_min[ch]);
        }
        out
    }

    /// Fold `self` then `other` into one lattice of `size`:
    /// `result(x) = other(self(x))`, sampled tetrahedrally.
    /// The result's domain is `self`'s domain.
    pub fn compose(&self, other: &Lut3d, size: usize) -> Lut3d {
        // `from_fn` hands us grid positions; the composed
        // lattice keeps self's domain, so evaluate at the
        // domain input for each position. Evaluating at the
        // grid position and then re-applying the domain on
        // sample would map the domain twice.
        let mut out = Lut3d::from_fn(size, |grid| {
            let rgb = self.input_at(grid);
            other.sample(
                self.sample(rgb, LutMethod::Tetrahedral),
                LutMethod::Tetrahedral,
            )
        });
        out.domain_min = self.domain_min;
        out.domain_max = self.domain_max;
        out
    }

    /// A strength-blended copy: every entry lerped toward the
    /// identity entry, so applying the copy at strength 1
    /// equals applying `self` at `strength`.
    pub fn blended(&self, strength: f32) -> Lut3d {
        let strength = clamp01(strength);
        let grid = Lut3d::identity(self.size);
        let mut out = self.clone();
        for (entry, g) in out.data.iter_mut().zip(&grid.data) {
            // Lerp toward the input colour at this lattice
            // position (domain-aware), so strength 0 is a
            // true identity look even with a custom domain.
            let id = self.input_at(*g);
            for ch in 0..3 {
                entry[ch] = id[ch] + (entry[ch] - id[ch]) * strength;
            }
        }
        out
    }

    /// Pre-flight diagnostics over the lattice entries.
    pub fn report(&self) -> LutReport {
        let grid = Lut3d::identity(self.size);
        let mut total = 0.0f64;
        let mut max = 0.0f32;
        let mut out_of_range = 0usize;
        for (entry, g) in self.data.iter().zip(&grid.data) {
            let id = self.input_at(*g);
            let d = ((entry[0] - id[0]).powi(2)
                + (entry[1] - id[1]).powi(2)
                + (entry[2] - id[2]).powi(2))
            .sqrt();
            total += d as f64;
            max = max.max(d);
            if entry.iter().any(|v| !(0.0..=1.0).contains(v)) {
                out_of_range += 1;
            }
        }
        LutReport {
            size: self.size,
            mean_displacement: (total / self.data.len() as f64) as f32,
            max_displacement: max,
            out_of_range,
            is_identity: max < 1e-6,
        }
    }

    /// Serialise as `.cube` text (title, size, domain, data
    /// at 6 decimal places). Round-trips through
    /// [`parse_cube`].
    pub fn to_cube_string(&self) -> String {
        let mut out = String::new();
        if let Some(title) = &self.title {
            let clean: String = title
                .chars()
                .filter(|c| !c.is_control() && !is_invisible_name_char(*c) && *c != '"')
                .take(MAX_LUT_TITLE_CHARS)
                .collect();
            out.push_str(&format!("TITLE \"{clean}\"\n"));
        }
        out.push_str(&format!("LUT_3D_SIZE {}\n", self.size));
        if self.domain_min != [0.0; 3] || self.domain_max != [1.0; 3] {
            out.push_str(&format!(
                "DOMAIN_MIN {} {} {}\nDOMAIN_MAX {} {} {}\n",
                self.domain_min[0],
                self.domain_min[1],
                self.domain_min[2],
                self.domain_max[0],
                self.domain_max[1],
                self.domain_max[2]
            ));
        }
        for entry in &self.data {
            // Negative zero / tiny negatives format as
            // "-0.000000", which parse_cube refuses: the
            // encoder must not emit what its parser rejects
            // (proof24).
            let fmt = |v: f32| {
                let s = format!("{v:.6}");
                if s == "-0.000000" {
                    "0.000000".to_string()
                } else {
                    s
                }
            };
            out.push_str(&format!(
                "{} {} {}\n",
                fmt(entry[0]),
                fmt(entry[1]),
                fmt(entry[2])
            ));
        }
        out
    }
}

/// A `.cube` number in the grammar writers emit: optional
/// `-`, digits, optional fraction with digits on both
/// sides, optional exponent. `+0.5`, `.5`, `5.` and `-0`
/// are silently-repaired variants (proof round 14), as
/// are values that underflow to zero (either sign).
fn parse_cube_number(token: &str) -> Option<f32> {
    let body = token.strip_prefix('-').unwrap_or(token);
    let (mantissa, exponent) = match body.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e)),
        None => (body, None),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa, None),
    };
    if int_part.is_empty()
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || (int_part.len() > 1 && int_part.starts_with('0'))
        || frac_part.is_some_and(|f| f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()))
        || exponent.is_some_and(|e| {
            let e = e.strip_prefix(['-', '+']).unwrap_or(e);
            e.is_empty() || !e.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return None;
    }
    let v: f32 = token.parse().ok()?;
    if v == 0.0 {
        // "-0" and underflow ("1e-50", "-1e-50") both
        // silently decode to a zero the file does not say
        // (proof24); a true zero mantissa is the only
        // legal zero.
        let mantissa_nonzero = mantissa.bytes().any(|b| (b'1'..=b'9').contains(&b));
        if token.starts_with('-') || mantissa_nonzero {
            return None;
        }
    }
    Some(v)
}

/// Parse `.cube` text. Accepts comments (`#`), blank lines,
/// `TITLE`, `LUT_3D_SIZE`, `DOMAIN_MIN`/`DOMAIN_MAX`, and
/// ignores unknown keywords before the data block (the spec
/// allows vendor extensions). Refuses: oversized input,
/// missing/duplicate size, size outside `2..=MAX_LUT_SIZE`,
/// non-finite or malformed numbers, and a data block whose
/// entry count is not exactly `size^3`.
pub fn parse_cube(text: &str) -> Result<Lut3d, String> {
    if text.len() > MAX_CUBE_BYTES {
        return Err("cube text too large".into());
    }
    let mut title: Option<String> = None;
    let mut size: Option<usize> = None;
    let mut domain_min = [0.0f32; 3];
    let mut domain_max = [1.0f32; 3];
    let mut data: Vec<[f32; 3]> = Vec::new();
    let mut in_data = false;
    let mut seen_domain = [false; 2];
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let head = parts.next().unwrap_or("");
        let is_number = head
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '-' || c == '+' || c == '.');
        if is_number {
            in_data = true;
            let mut entry = [0.0f32; 3];
            let mut count = 0usize;
            for token in std::iter::once(head).chain(parts) {
                if count >= 3 {
                    return Err(format!("line {}: too many values", lineno + 1));
                }
                let v: f32 = parse_cube_number(token)
                    .ok_or_else(|| format!("line {}: bad number {token:?}", lineno + 1))?;
                if !v.is_finite() || v.abs() > 1.0e6 {
                    return Err(format!("line {}: value out of range", lineno + 1));
                }
                entry[count] = v;
                count += 1;
            }
            if count != 3 {
                return Err(format!("line {}: expected 3 values", lineno + 1));
            }
            data.push(entry);
            // Early bail so a hostile file cannot grow the vec
            // past the largest legal lattice.
            if data.len() > MAX_LUT_SIZE * MAX_LUT_SIZE * MAX_LUT_SIZE {
                return Err("too many LUT entries".into());
            }
            continue;
        }
        if in_data {
            return Err(format!("line {}: keyword after data block", lineno + 1));
        }
        match head.to_ascii_uppercase().as_str() {
            "TITLE" => {
                if title.is_some() {
                    return Err("duplicate TITLE".into());
                }
                // Exactly one quoted string: unquoted
                // titles, doubled quotes and trailing junk
                // were trim-repaired into a title the file
                // does not quite say (proof round 11).
                let rest = line[head.len()..].trim();
                let inner = rest
                    .strip_prefix('"')
                    .and_then(|r| r.strip_suffix('"'))
                    .filter(|r| !r.contains('"'))
                    .ok_or("TITLE is not a single quoted string")?;
                // Title content is external text landing in
                // the UI: format/control chars strip and
                // length caps, as proof round 9 pinned.
                title = Some(
                    inner
                        .chars()
                        .filter(|c| !c.is_control() && !is_invisible_name_char(*c))
                        .take(MAX_LUT_TITLE_CHARS)
                        .collect(),
                );
            }
            "LUT_3D_SIZE" => {
                if size.is_some() {
                    return Err("duplicate LUT_3D_SIZE".into());
                }
                let n: usize = parts
                    .next()
                    .filter(|t| crate::canonical::is_canonical_unsigned(t))
                    .and_then(|t| t.parse().ok())
                    .ok_or("bad LUT_3D_SIZE")?;
                if parts.next().is_some() {
                    return Err("trailing tokens after LUT_3D_SIZE".into());
                }
                if !(2..=MAX_LUT_SIZE).contains(&n) {
                    return Err(format!("LUT_3D_SIZE {n} out of range"));
                }
                size = Some(n);
            }
            "DOMAIN_MIN" | "DOMAIN_MAX" => {
                let slot = usize::from(head.eq_ignore_ascii_case("DOMAIN_MAX"));
                if seen_domain[slot] {
                    return Err("duplicate DOMAIN_MIN/DOMAIN_MAX".into());
                }
                seen_domain[slot] = true;
                let target = if slot == 0 {
                    &mut domain_min
                } else {
                    &mut domain_max
                };
                for slot in target.iter_mut() {
                    let v: f32 = parts
                        .next()
                        .and_then(parse_cube_number)
                        .ok_or("bad domain value")?;
                    if !v.is_finite() || v.abs() > 1.0e6 {
                        return Err("domain value not finite/bounded".into());
                    }
                    *slot = v;
                }
                if parts.next().is_some() {
                    return Err("trailing tokens after DOMAIN_MIN/DOMAIN_MAX".into());
                }
            }
            // A combined 1D+3D file (or 1D-only) must not be
            // silently read as 3D-only: the 1D stage changes
            // every colour and we do not implement it.
            "LUT_1D_SIZE" | "LUT_1D_INPUT_RANGE" | "LUT_3D_INPUT_RANGE" => {
                return Err("1D/input-range LUT stages are not supported".into());
            }
            // Semantic vendor keywords change how every
            // entry is interpreted; ignoring them misrenders
            // silently (proof24), like the 1D stages.
            "LUT_3D_ORDER" | "LUT_1D_ORDER" | "GAMMA" | "COLORSPACE" | "COLOURSPACE"
            | "INPUT_COLORSPACE" | "OUTPUT_COLORSPACE" | "DOMAIN" => {
                return Err(format!(
                    "line {}: semantic LUT keyword {head:?} is not supported",
                    lineno + 1
                ));
            }
            // Vendor keywords before the data block are
            // ignored per spec, but only keyword-shaped
            // ones: `NaN 0 0` is a data row that failed to
            // parse, `GARBAGE !!!` is junk, and a near-miss
            // of a known keyword (`DOMAIN_MINX`) looks
            // authoritative while doing nothing — all were
            // silently dropped (proof round 11).
            _ => {
                const KNOWN: [&str; 7] = [
                    "TITLE",
                    "LUT_3D_SIZE",
                    "LUT_1D_SIZE",
                    "LUT_1D_INPUT_RANGE",
                    "LUT_3D_INPUT_RANGE",
                    "DOMAIN_MIN",
                    "DOMAIN_MAX",
                ];
                let upper = head.to_ascii_uppercase();
                let keyword_shaped = head.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                    && head
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
                let number_like = matches!(upper.as_str(), "NAN" | "INF" | "INFINITY");
                let near_miss = KNOWN
                    .iter()
                    .any(|k| upper.starts_with(k) || k.starts_with(&upper));
                let args_shaped = parts.all(|t| {
                    t.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | ':')
                    })
                });
                if !keyword_shaped || number_like || near_miss || !args_shaped {
                    return Err(format!(
                        "line {}: unrecognised keyword {head:?}",
                        lineno + 1
                    ));
                }
            }
        }
    }
    let size = size.ok_or("missing LUT_3D_SIZE")?;
    let expected = (size as u64).pow(3);
    if data.len() as u64 != expected {
        return Err(format!(
            "expected {expected} entries for size {size}, got {}",
            data.len()
        ));
    }
    for ch in 0..3 {
        let span = domain_max[ch] - domain_min[ch];
        if !(span > 0.0 && span.is_finite()) {
            return Err("domain max must exceed domain min by a finite span".into());
        }
    }
    Ok(Lut3d {
        size,
        title,
        domain_min,
        domain_max,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_samples_exactly_both_methods() {
        let lut = Lut3d::identity(17);
        for method in [LutMethod::Trilinear, LutMethod::Tetrahedral] {
            for rgb in [
                [0.0, 0.0, 0.0],
                [1.0, 1.0, 1.0],
                [0.3, 0.7, 0.13],
                [0.5, 0.5, 0.5],
            ] {
                let out = lut.sample(rgb, method);
                for ch in 0..3 {
                    assert!(
                        (out[ch] - rgb[ch]).abs() < 1e-6,
                        "{method:?} {rgb:?} -> {out:?}"
                    );
                }
            }
        }
        assert!(lut.report().is_identity);
    }

    #[test]
    fn swap_channels_lut_and_strength() {
        // Swap red and blue.
        let lut = Lut3d::from_fn(9, |[r, g, b]| [b, g, r]);
        assert_eq!(
            lut.apply_pixel(0xff10_2030, 1.0, LutMethod::Tetrahedral),
            0xff30_2010
        );
        assert_eq!(
            lut.apply_pixel(0xff10_2030, 0.0, LutMethod::Tetrahedral),
            0xff10_2030
        );
        // Half strength lands between (alpha preserved).
        let half = lut.apply_pixel(0x8010_2030, 0.5, LutMethod::Trilinear);
        assert_eq!(half >> 24, 0x80);
        assert_eq!((half >> 16) & 0xff, 0x20);
        // Hostile strength sanitises.
        assert_eq!(
            lut.apply_pixel(0xff10_2030, f32::NAN, LutMethod::Trilinear),
            0xff10_2030
        );
    }

    #[test]
    fn cube_round_trip() {
        let mut lut = Lut3d::from_fn(5, |[r, g, b]| [r * r, g.sqrt(), 1.0 - b]);
        lut.title = Some("Test \"Look\"".into());
        let text = lut.to_cube_string();
        let back = parse_cube(&text).unwrap();
        assert_eq!(back.size(), 5);
        assert_eq!(back.title(), Some("Test Look"));
        for (a, b) in lut.data.iter().zip(&back.data) {
            for ch in 0..3 {
                assert!((a[ch] - b[ch]).abs() < 1e-6);
            }
        }
    }

    #[test]
    fn cube_parse_with_domain_and_comments() {
        let text = "# comment\nTITLE \"x\"\nLUT_3D_SIZE 2\nDOMAIN_MIN 0 0 0\nDOMAIN_MAX 2 2 2\n\
                    0 0 0\n1 0 0\n0 1 0\n1 1 0\n0 0 1\n1 0 1\n0 1 1\n1 1 1\n";
        let lut = parse_cube(text).unwrap();
        assert_eq!(lut.domain().1, [2.0; 3]);
        // Input 1.0 is halfway through the 0..2 domain.
        let out = lut.sample([1.0, 1.0, 1.0], LutMethod::Trilinear);
        assert!((out[0] - 0.5).abs() < 1e-6);
    }

    #[test]
    fn cube_parse_refuses_hostile_input() {
        assert!(parse_cube("").is_err());
        assert!(parse_cube("LUT_3D_SIZE 999999\n").is_err());
        assert!(parse_cube("LUT_3D_SIZE 2\n0 0 0\n").is_err()); // short data
        assert!(parse_cube("LUT_3D_SIZE 2\nLUT_3D_SIZE 2\n").is_err());
        let nan = format!("LUT_3D_SIZE 2\n{}", "NaN 0 0\n".repeat(8));
        assert!(parse_cube(&nan).is_err());
        let extra = format!("LUT_3D_SIZE 2\n{}", "0 0 0\n".repeat(9));
        assert!(parse_cube(&extra).is_err());
        let keyword_late = format!("LUT_3D_SIZE 2\n{}TITLE \"x\"\n", "0 0 0\n".repeat(8));
        assert!(parse_cube(&keyword_late).is_err());
        assert!(parse_cube(&"x".repeat(MAX_CUBE_BYTES + 1)).is_err());
    }

    #[test]
    fn compose_and_blend() {
        let invert = Lut3d::from_fn(9, |[r, g, b]| [1.0 - r, 1.0 - g, 1.0 - b]);
        let twice = invert.compose(&invert, 9);
        assert!(twice.report().max_displacement < 0.02);
        let half = invert.blended(0.5);
        let px = 0xff00_0000;
        assert_eq!(
            half.apply_pixel(px, 1.0, LutMethod::Tetrahedral),
            invert.apply_pixel(px, 0.5, LutMethod::Tetrahedral)
        );
    }

    #[test]
    fn channel_luts_bake_and_canvas_apply() {
        let mut channels = [[0u8; 256]; 3];
        for i in 0..256 {
            channels[0][i] = 255 - i as u8; // invert red only
            channels[1][i] = i as u8;
            channels[2][i] = i as u8;
        }
        let lut = Lut3d::from_channel_luts(17, &channels);
        let mut canvas = Canvas::new(4, 2, 0xff10_2030);
        let changed = lut
            .apply_canvas(&mut canvas, 1.0, LutMethod::Tetrahedral)
            .unwrap();
        assert_eq!(changed, 8);
        assert_eq!(canvas.pixels[0], 0xffef_2030);
        let mut bad = Canvas::new(2, 2, 0);
        bad.pixels.pop();
        assert!(lut
            .apply_canvas(&mut bad, 1.0, LutMethod::Trilinear)
            .is_none());
    }

    #[test]
    fn report_counts_out_of_range() {
        let lut = Lut3d::from_fn(4, |[r, g, b]| [r * 2.0, g, b]);
        let report = lut.report();
        assert!(report.out_of_range > 0);
        assert!(!report.is_identity);
        assert!(report.mean_displacement > 0.0);
        // Non-finite closure output sanitised to identity entry.
        let poisoned = Lut3d::from_fn(4, |_| [f32::NAN, f32::INFINITY, 0.5]);
        assert!(poisoned
            .sample([0.2, 0.3, 0.4], LutMethod::Trilinear)
            .iter()
            .all(|v| v.is_finite()));
    }
}
