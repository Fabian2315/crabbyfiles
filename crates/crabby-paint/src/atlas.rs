//! Sprite-sheet / texture-atlas packing and batch-export
//! planning: shelf-pack named sprites into one sheet with
//! padding (optionally power-of-two), render the sheet from
//! canvases, emit/parse a text manifest of placements, and
//! plan a batch of export variants (filenames + sizes) from
//! the existing single-export presets in `studio`.
//!
//! Pure planning first: packing and batch plans are values a
//! GUI/agent can show before anything is written. No file I/O
//! here, no new dependencies.
//!
//! Honest limits: shelf packing only (no rotation, no
//! guillotine/skyline optimisation), manifest is a simple
//! line format rather than JSON, and rendering copies pixels
//! 1:1 (sprites are not resampled into the sheet).

use crate::canvas::{Canvas, MAX_CANVAS_DIM};
use crate::studio::{export_size, ExportPreset};

/// Most sprites in one atlas.
pub const MAX_SPRITES: usize = 4_096;
/// Largest atlas side accepted.
pub const MAX_ATLAS_DIM: u32 = MAX_CANVAS_DIM;
/// Largest rendered sheet (pixels): each side was capped
/// separately, so a forged 8192x8192 plan allocated a
/// 256 MiB sheet for a 1x1 sprite (proof round 13).
pub const MAX_ATLAS_PIXELS: u64 = 16_777_216;
/// Longest sprite/export name kept (chars).
pub const MAX_SPRITE_NAME_CHARS: usize = 96;
/// Largest manifest text accepted.
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// Most variants in one batch-export plan.
pub const MAX_BATCH_VARIANTS: usize = 64;

/// One sprite to pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpriteSpec {
    pub name: String,
    pub width: u32,
    pub height: u32,
}

/// Where a sprite landed in the sheet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacedSprite {
    pub name: String,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// A packed sheet: final size plus placements in the same
/// order the specs were given.
#[derive(Clone, Debug, PartialEq)]
pub struct AtlasPlan {
    pub width: u32,
    pub height: u32,
    pub padding: u32,
    pub placements: Vec<PlacedSprite>,
}

impl AtlasPlan {
    /// Producer invariants (pack/parse): sheet within caps,
    /// padding honoured, placements non-empty, in-sheet,
    /// non-overlapping, names sanitised and unique
    /// case-insensitively.
    fn honest(&self) -> bool {
        if self.width == 0
            || self.height == 0
            || self.width > MAX_ATLAS_DIM
            || self.height > MAX_ATLAS_DIM
            || self.width as u64 * self.height as u64 > MAX_ATLAS_PIXELS
            || self.padding > 256
            || self.placements.is_empty()
            || self.placements.len() > MAX_SPRITES
        {
            return false;
        }
        for (i, p) in self.placements.iter().enumerate() {
            if p.width == 0
                || p.height == 0
                || sanitize_sprite_name(&p.name) != p.name
                || p.x < self.padding
                || p.y < self.padding
                || p.x
                    .checked_add(p.width)
                    .and_then(|e| e.checked_add(self.padding))
                    .is_none_or(|e| e > self.width)
                || p.y
                    .checked_add(p.height)
                    .and_then(|e| e.checked_add(self.padding))
                    .is_none_or(|e| e > self.height)
            {
                return false;
            }
            for q in &self.placements[i + 1..] {
                // Padding is a gap claim between sprites
                // too, not only at the sheet edges: expanded
                // placements must not overlap (proof25).
                let overlap = p.x < q.x.saturating_add(q.width).saturating_add(self.padding)
                    && q.x < p.x.saturating_add(p.width).saturating_add(self.padding)
                    && p.y < q.y.saturating_add(q.height).saturating_add(self.padding)
                    && q.y < p.y.saturating_add(p.height).saturating_add(self.padding);
                if overlap || p.name.eq_ignore_ascii_case(&q.name) {
                    return false;
                }
            }
        }
        true
    }

    /// Fraction of sheet area covered by sprite pixels
    /// 0..=1. A forged plan reads NaN, not a clipped or
    /// clamped fraction (proof20).
    pub fn utilization(&self) -> f32 {
        if !self.honest() {
            return f32::NAN;
        }
        let sheet = self.width as u64 * self.height as u64;
        let used: u64 = self
            .placements
            .iter()
            .map(|p| p.width as u64 * p.height as u64)
            .sum();
        (used as f64 / sheet as f64) as f32
    }

    pub fn placement(&self, name: &str) -> Option<&PlacedSprite> {
        if !self.honest() {
            return None;
        }
        self.placements.iter().find(|p| p.name == name)
    }
}

/// Keep `[A-Za-z0-9._-]`, fold everything else to `_`, trim
/// leading dots (no hidden files), cap length; empty becomes
/// "sprite".
pub fn sanitize_sprite_name(name: &str) -> String {
    let mut out: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(MAX_SPRITE_NAME_CHARS)
        .collect();
    while out.starts_with('.') {
        out.remove(0);
    }
    // Trailing dots vanish on Windows; a reserved device
    // stem (`CON`, `COM1`, ...) is not a plain file.
    while out.ends_with('.') {
        out.pop();
    }
    if out.is_empty() {
        return "sprite".to_string();
    }
    let stem_end = out.find('.').unwrap_or(out.len());
    if crate::analyze::is_reserved_device_name(&out[..stem_end]) {
        out.insert(stem_end, '_');
    }
    // The reserved-stem insertion must not push the name
    // past the cap: a 97-char sanitised name was refused
    // by parse_manifest, so the encoder's own output did
    // not round-trip (proof round 11). Truncate after
    // insertion so sanitising is idempotent.
    while out.chars().count() > MAX_SPRITE_NAME_CHARS {
        out.pop();
    }
    while out.ends_with('.') {
        out.pop();
    }
    if out.is_empty() {
        return "sprite".to_string();
    }
    out
}

/// Smallest power of two >= `v` (at least 1), capped at
/// [`MAX_ATLAS_DIM`]; `None` past the cap.
pub fn next_power_of_two(v: u32) -> Option<u32> {
    if v == 0 {
        return Some(1);
    }
    let p = v.checked_next_power_of_two()?;
    if p > MAX_ATLAS_DIM {
        None
    } else {
        Some(p)
    }
}

/// Shelf-pack `specs` into a sheet at most `max_width` x
/// `max_height`, with `padding` pixels around/between sprites
/// (`0..=256`, else an error). Sprites are packed tallest-first for a
/// tighter sheet but placements come back in input order.
/// Names are sanitized and must be unique after sanitizing.
/// With `power_of_two`, the sheet size rounds up to powers of
/// two (still within the max bounds, else an error).
pub fn pack_sprites(
    specs: &[SpriteSpec],
    max_width: u32,
    max_height: u32,
    padding: u32,
    power_of_two: bool,
) -> Result<AtlasPlan, String> {
    if specs.is_empty() {
        return Err("no sprites to pack".into());
    }
    if specs.len() > MAX_SPRITES {
        return Err(format!("more than {MAX_SPRITES} sprites"));
    }
    if max_width == 0 || max_height == 0 || max_width > MAX_ATLAS_DIM || max_height > MAX_ATLAS_DIM
    {
        return Err("atlas bounds out of range".into());
    }
    if padding > 256 {
        return Err("atlas padding out of range".into());
    }
    let mut names: Vec<String> = Vec::with_capacity(specs.len());
    for spec in specs {
        if spec.width == 0 || spec.height == 0 {
            return Err(format!("sprite {:?} has a zero side", spec.name));
        }
        if spec.width > max_width || spec.height > max_height {
            return Err(format!(
                "sprite {:?} ({}x{}) exceeds the sheet bounds",
                spec.name, spec.width, spec.height
            ));
        }
        let name = sanitize_sprite_name(&spec.name);
        // Case-insensitive: Hero/hero collide as files on
        // default macOS/Windows filesystems, the same
        // stance plan_batch_exports takes (proof 11).
        if names.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
            return Err(format!("duplicate sprite name {name:?}"));
        }
        names.push(name);
    }

    // Pack tallest first (ties: widest, then name) — classic
    // shelf packing, deterministic for equal inputs.
    let mut order: Vec<usize> = (0..specs.len()).collect();
    order.sort_by(|&a, &b| {
        specs[b]
            .height
            .cmp(&specs[a].height)
            .then(specs[b].width.cmp(&specs[a].width))
            .then(names[a].cmp(&names[b]))
    });

    let mut placed: Vec<Option<PlacedSprite>> = vec![None; specs.len()];
    let (mut cursor_x, mut cursor_y, mut shelf_h) = (padding, padding, 0u32);
    let mut used_w = 0u32;
    for &i in &order {
        let (w, h) = (specs[i].width, specs[i].height);
        if cursor_x.saturating_add(w).saturating_add(padding) > max_width && cursor_x > padding {
            // New shelf below the tallest sprite on this one.
            cursor_y = cursor_y.saturating_add(shelf_h).saturating_add(padding);
            cursor_x = padding;
            shelf_h = 0;
        }
        if cursor_x.saturating_add(w).saturating_add(padding) > max_width
            || cursor_y.saturating_add(h).saturating_add(padding) > max_height
        {
            return Err(format!(
                "sprites do not fit in {max_width}x{max_height} (at {:?})",
                names[i]
            ));
        }
        placed[i] = Some(PlacedSprite {
            name: names[i].clone(),
            x: cursor_x,
            y: cursor_y,
            width: w,
            height: h,
        });
        used_w = used_w.max(cursor_x + w + padding);
        cursor_x += w + padding;
        shelf_h = shelf_h.max(h);
    }
    let used_h = cursor_y + shelf_h + padding;
    let (mut width, mut height) = (used_w.max(1), used_h.max(1));
    if power_of_two {
        width = next_power_of_two(width).ok_or("power-of-two width exceeds the cap")?;
        height = next_power_of_two(height).ok_or("power-of-two height exceeds the cap")?;
        if width > max_width || height > max_height {
            return Err("power-of-two sheet exceeds the bounds".into());
        }
    }
    // An Ok plan must be renderable: sheets past the
    // renderer's pixel cap were emitted (proof16).
    if width as u64 * height as u64 > MAX_ATLAS_PIXELS {
        return Err("atlas sheet exceeds the pixel cap".into());
    }
    let placements = placed
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or("internal packing gap")?;
    Ok(AtlasPlan {
        width,
        height,
        padding,
        placements,
    })
}

/// Render a packed sheet: each named canvas copied 1:1 into
/// its placement over `background`. `None` when a placement
/// has no matching canvas, a canvas size disagrees with its
/// placement, or any buffer is inconsistent.
pub fn render_atlas(
    sprites: &[(String, Canvas)],
    plan: &AtlasPlan,
    background: u32,
) -> Option<Canvas> {
    if plan.width == 0
        || plan.height == 0
        || plan.width > MAX_ATLAS_DIM
        || plan.height > MAX_ATLAS_DIM
        || plan.width as u64 * plan.height as u64 > MAX_ATLAS_PIXELS
        || plan.placements.is_empty()
        || plan.placements.len() > MAX_SPRITES
        // The source list is capped too (proof round 12):
        // the duplicate scan is quadratic in it.
        || sprites.len() > MAX_SPRITES
        // The whole plan claim, padding gaps included
        // (proof25), not only overlap/duplicate checks.
        || !plan.honest()
    {
        return None;
    }
    // Hand-built plans: overlapping or duplicate placements
    // would silently overwrite sprites; zero-size placements
    // and duplicate source names are likewise ambiguous.
    for (i, p) in plan.placements.iter().enumerate() {
        if p.width == 0 || p.height == 0 {
            return None;
        }
        for q in &plan.placements[i + 1..] {
            let overlap = p.x < q.x.saturating_add(q.width)
                && q.x < p.x.saturating_add(p.width)
                && p.y < q.y.saturating_add(q.height)
                && q.y < p.y.saturating_add(p.height);
            if overlap || p.name.eq_ignore_ascii_case(&q.name) {
                return None;
            }
        }
    }
    // Duplicate source names after sanitising are
    // ambiguous: picking the first silently drops a sprite.
    {
        let mut seen: Vec<String> = Vec::with_capacity(sprites.len());
        for (name, _) in sprites {
            let clean = sanitize_sprite_name(name);
            // Case-insensitive, matching pack/parse
            // (proof rounds 11-12).
            if seen.iter().any(|s| s.eq_ignore_ascii_case(&clean)) {
                return None;
            }
            seen.push(clean);
        }
    }
    // Alpha-0 background RGB is invisible, not a colour
    // to fill the sheet with.
    let background = if background >> 24 == 0 { 0 } else { background };
    let mut sheet = Canvas::new(plan.width, plan.height, background);
    for p in &plan.placements {
        let (_, src) = sprites
            .iter()
            .find(|(name, _)| sanitize_sprite_name(name) == p.name)?;
        if src.width != p.width
            || src.height != p.height
            || src.pixels.len() as u64 != src.width as u64 * src.height as u64
            || p.x.checked_add(p.width)? > plan.width
            || p.y.checked_add(p.height)? > plan.height
        {
            return None;
        }
        for y in 0..p.height {
            for x in 0..p.width {
                let s = (y * src.width + x) as usize;
                let d = ((p.y + y) * sheet.width + (p.x + x)) as usize;
                let px = src.pixels[s];
                sheet.pixels[d] = if px >> 24 == 0 { 0 } else { px };
            }
        }
    }
    Some(sheet)
}

/// Manifest text: a `# crabby-atlas 1 WxH padding=P` header
/// then `name x y w h` per line. A forged plan (unsanitised
/// or duplicate names, out-of-sheet/overlapping
/// placements) yields the empty refusal instead of a
/// sanitised manifest of a different plan (proof20).
pub fn manifest_text(plan: &AtlasPlan) -> String {
    if !plan.honest() {
        return String::new();
    }
    let mut out = format!(
        "# crabby-atlas 1 {}x{} padding={}\n",
        plan.width, plan.height, plan.padding
    );
    for p in &plan.placements {
        out.push_str(&format!(
            "{} {} {} {} {}\n",
            p.name, p.x, p.y, p.width, p.height
        ));
    }
    out
}

/// Parse a manifest written by [`manifest_text`]. Bounded,
/// every number checked, placements must fit inside the sheet
/// and names must be unique.
pub fn parse_manifest(text: &str) -> Result<AtlasPlan, String> {
    if text.len() > MAX_MANIFEST_BYTES {
        return Err("manifest too large".into());
    }
    // Canonical text only (proof25): exactly what
    // manifest_text emits — LF endings, a final newline,
    // no blank lines, single-space fields. Trimming and
    // whitespace-splitting repaired spellings the writer
    // never produces.
    if !text.ends_with('\n') || text.contains('\r') {
        return Err("manifest is not in canonical form".into());
    }
    let mut lines = text[..text.len() - 1].split('\n');
    let header = lines.next().ok_or("empty manifest")?;
    if header.is_empty() || header != header.trim() || header.contains("  ") {
        return Err("manifest is not in canonical form".into());
    }
    let rest = header
        .strip_prefix("# crabby-atlas 1 ")
        .ok_or("bad manifest header")?;
    let (dims, padding_part) = rest.split_once(" padding=").ok_or("bad manifest header")?;
    let (w, h) = dims.split_once('x').ok_or("bad manifest dimensions")?;
    // Canonical spelling only (proof round 9): `+64`,
    // `064`, `-0` are not spellings manifest_text emits.
    let parse_u32 = |s: &str| {
        crate::canonical::parse_canonical_u64(s)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| format!("bad number {s:?}"))
    };
    let (width, height, padding) = (parse_u32(w)?, parse_u32(h)?, parse_u32(padding_part)?);
    if width == 0 || height == 0 || width > MAX_ATLAS_DIM || height > MAX_ATLAS_DIM {
        return Err("manifest sheet size out of range".into());
    }
    if width as u64 * height as u64 > MAX_ATLAS_PIXELS {
        return Err("manifest sheet exceeds the pixel cap".into());
    }
    if padding > 256 {
        return Err("manifest padding out of range".into());
    }
    let mut placements: Vec<PlacedSprite> = Vec::new();
    for (i, line) in lines.enumerate() {
        if line.is_empty() || line != line.trim() {
            return Err("manifest is not in canonical form".into());
        }
        if placements.len() >= MAX_SPRITES {
            return Err(format!("more than {MAX_SPRITES} sprites"));
        }
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.iter().any(|f| f.is_empty()) {
            return Err("manifest is not in canonical form".into());
        }
        if fields.len() != 5 {
            return Err(format!("manifest line {}: expected 5 fields", i + 2));
        }
        let name = sanitize_sprite_name(fields[0]);
        if name != fields[0] {
            // Renaming on parse can collide two distinct
            // sprites into one identity; a manifest name
            // must already be in sanitised form, as
            // manifest_text writes it.
            return Err(format!(
                "manifest line {}: name {:?} is not sanitised",
                i + 2,
                fields[0]
            ));
        }
        if placements
            .iter()
            .any(|p: &PlacedSprite| p.name.eq_ignore_ascii_case(&name))
        {
            return Err(format!("duplicate sprite name {name:?}"));
        }
        let (x, y, pw, ph) = (
            parse_u32(fields[1])?,
            parse_u32(fields[2])?,
            parse_u32(fields[3])?,
            parse_u32(fields[4])?,
        );
        // Padding is a claim about the packing: placements
        // honour it on every side, as pack_sprites emits
        // (proof round 14).
        if pw == 0
            || ph == 0
            || x < padding
            || y < padding
            || x.checked_add(pw)
                .and_then(|e| e.checked_add(padding))
                .map(|e| e > width)
                .unwrap_or(true)
            || y.checked_add(ph)
                .and_then(|e| e.checked_add(padding))
                .map(|e| e > height)
                .unwrap_or(true)
        {
            return Err(format!("manifest line {}: placement out of sheet", i + 2));
        }
        // Overlapping placements corrupt each other's
        // sprites on render; a manifest claiming them is
        // not a valid packing.
        if placements.iter().any(|p: &PlacedSprite| {
            x < p.x + p.width && p.x < x + pw && y < p.y + p.height && p.y < y + ph
        }) {
            return Err(format!(
                "manifest line {}: placement overlaps another",
                i + 2
            ));
        }
        placements.push(PlacedSprite {
            name,
            x,
            y,
            width: pw,
            height: ph,
        });
    }
    if placements.is_empty() {
        return Err("manifest has no sprites".into());
    }
    let plan = AtlasPlan {
        width,
        height,
        padding,
        placements,
    };
    if !plan.honest() {
        return Err("manifest placements do not honour the padding".into());
    }
    Ok(plan)
}

/// One planned batch-export file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchExportItem {
    pub filename: String,
    pub width: u32,
    pub height: u32,
}

/// Plan a batch of export variants: `base_name` + per-variant
/// suffix + extension, sized by the existing [`ExportPreset`]
/// rules. Filenames are sanitized and de-duplicated with
/// `-2`, `-3`, … suffixes (case-insensitively, as common
/// filesystems compare); variants whose preset cannot size
/// the source are skipped (reported by their absence). The
/// extension must be a known image extension (empty means
/// `png`); anything else — `exe`, `png.exe` char-filtered
/// into a spoof — refuses the whole plan, as does a
/// variant list past the cap (proof round 10).
pub fn plan_batch_exports(
    base_name: &str,
    width: u32,
    height: u32,
    extension: &str,
    variants: &[(String, ExportPreset)],
) -> Vec<BatchExportItem> {
    if variants.len() > MAX_BATCH_VARIANTS {
        return Vec::new();
    }
    let base = sanitize_sprite_name(base_name);
    // Only an optional single dot plus the bare extension:
    // "..png", " png", "png." are not spellings to repair
    // into a plan (proof round 14).
    let bare = extension.strip_prefix('.').unwrap_or(extension);
    if !bare.is_empty() && !bare.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Vec::new();
    }
    let ext = bare.to_ascii_lowercase();
    let ext = if ext.is_empty() {
        if extension.is_empty() {
            "png".to_string()
        } else {
            return Vec::new();
        }
    } else if matches!(
        ext.as_str(),
        "png"
            | "bmp"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "qoi"
            | "tga"
            | "ppm"
            | "pgm"
            | "pbm"
            | "svg"
    ) {
        ext
    } else {
        return Vec::new();
    };
    let mut items: Vec<BatchExportItem> = Vec::new();
    for (suffix, preset) in variants.iter() {
        let Some((w, h)) = export_size(width, height, *preset) else {
            continue;
        };
        let suffix = sanitize_sprite_name(suffix);
        let stem = if suffix == "sprite" && suffix_is_blank(suffix.as_str()) {
            base.clone()
        } else {
            format!("{base}-{suffix}")
        };
        let mut filename = format!("{stem}.{ext}");
        let mut n = 2u32;
        while items
            .iter()
            .any(|i| i.filename.eq_ignore_ascii_case(&filename))
        {
            filename = format!("{stem}-{n}.{ext}");
            n += 1;
        }
        items.push(BatchExportItem {
            filename,
            width: w,
            height: h,
        });
    }
    items
}

fn suffix_is_blank(suffix: &str) -> bool {
    // sanitize_sprite_name maps blank to "sprite"; a variant
    // literally named "sprite" also lands here, which simply
    // means it exports under the base name — acceptable and
    // de-duplicated above if repeated.
    suffix == "sprite"
}

/// The usual responsive set: @1x/@2x/@3x plus a thumbnail.
pub fn standard_batch_variants() -> Vec<(String, ExportPreset)> {
    vec![
        ("1x".into(), ExportPreset::Original),
        ("2x".into(), ExportPreset::ScalePercent(200)),
        ("3x".into(), ExportPreset::ScalePercent(300)),
        (
            "thumb".into(),
            ExportPreset::FitWithin {
                width: 256,
                height: 256,
            },
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, w: u32, h: u32) -> SpriteSpec {
        SpriteSpec {
            name: name.into(),
            width: w,
            height: h,
        }
    }

    #[test]
    fn packs_with_padding_and_input_order() {
        let specs = vec![spec("a", 10, 10), spec("b", 20, 5), spec("c", 10, 10)];
        let plan = pack_sprites(&specs, 64, 64, 2, false).unwrap();
        assert_eq!(plan.placements.len(), 3);
        assert_eq!(plan.placements[0].name, "a");
        assert_eq!(plan.placements[1].name, "b");
        // No overlaps, all inside.
        for p in &plan.placements {
            assert!(p.x + p.width <= plan.width && p.y + p.height <= plan.height);
            assert!(p.x >= 2 && p.y >= 2);
        }
        for i in 0..3 {
            for j in i + 1..3 {
                let (a, b) = (&plan.placements[i], &plan.placements[j]);
                let overlap = a.x < b.x + b.width
                    && b.x < a.x + a.width
                    && a.y < b.y + b.height
                    && b.y < a.y + a.height;
                assert!(!overlap, "{a:?} vs {b:?}");
            }
        }
        assert!(plan.utilization() > 0.0 && plan.utilization() <= 1.0);
        assert!(plan.placement("b").is_some());
        assert!(plan.placement("nope").is_none());
    }

    #[test]
    fn wraps_to_new_shelf() {
        let specs = vec![spec("a", 30, 10), spec("b", 30, 10), spec("c", 30, 10)];
        let plan = pack_sprites(&specs, 64, 64, 0, false).unwrap();
        assert!(plan.height >= 20);
        assert!(plan.placements.iter().any(|p| p.y >= 10));
    }

    #[test]
    fn power_of_two_sheet() {
        let specs = vec![spec("a", 30, 30)];
        let plan = pack_sprites(&specs, 256, 256, 1, true).unwrap();
        assert_eq!(plan.width, 32);
        assert_eq!(plan.height, 32);
        assert_eq!(next_power_of_two(0), Some(1));
        assert_eq!(next_power_of_two(8192), Some(8192));
        assert_eq!(next_power_of_two(8193), None);
    }

    #[test]
    fn packing_refusals() {
        assert!(pack_sprites(&[], 64, 64, 0, false).is_err());
        assert!(pack_sprites(&[spec("a", 0, 5)], 64, 64, 0, false).is_err());
        assert!(pack_sprites(&[spec("a", 100, 5)], 64, 64, 0, false).is_err());
        assert!(pack_sprites(&[spec("a", 5, 5), spec("a", 5, 5)], 64, 64, 0, false).is_err());
        // Sanitized collision counts too.
        assert!(pack_sprites(&[spec("a b", 5, 5), spec("a_b", 5, 5)], 64, 64, 0, false).is_err());
        assert!(pack_sprites(&[spec("a", 60, 60), spec("b", 60, 60)], 64, 64, 0, false).is_err());
        assert!(pack_sprites(&[spec("a", 5, 5)], 0, 64, 0, false).is_err());
        assert!(pack_sprites(&[spec("a", 5, 5)], 99999, 64, 0, false).is_err());
    }

    #[test]
    fn name_sanitizing() {
        assert_eq!(sanitize_sprite_name("hero idle!.png"), "hero_idle_.png");
        assert_eq!(sanitize_sprite_name("...hidden"), "hidden");
        assert_eq!(sanitize_sprite_name("   "), "sprite");
        assert_eq!(sanitize_sprite_name("../etc"), "_etc");
        assert!(sanitize_sprite_name(&"x".repeat(500)).len() <= MAX_SPRITE_NAME_CHARS);
    }

    #[test]
    fn render_and_manifest_round_trip() {
        let red = Canvas::new(4, 4, 0xffff_0000);
        let blue = Canvas::new(2, 6, 0xff00_00ff);
        let specs = vec![spec("red", 4, 4), spec("blue", 2, 6)];
        let plan = pack_sprites(&specs, 64, 64, 1, false).unwrap();
        let sheet = render_atlas(
            &[("red".into(), red), ("blue".into(), blue)],
            &plan,
            0xff00_0000,
        )
        .unwrap();
        let rp = plan.placement("red").unwrap();
        assert_eq!(sheet.get(rp.x as i32, rp.y as i32), Some(0xffff_0000));
        let bp = plan.placement("blue").unwrap();
        assert_eq!(sheet.get(bp.x as i32, bp.y as i32), Some(0xff00_00ff));

        let parsed = parse_manifest(&manifest_text(&plan)).unwrap();
        assert_eq!(parsed, plan);
    }

    #[test]
    fn render_refuses_mismatches() {
        let plan = pack_sprites(&[spec("a", 4, 4)], 64, 64, 0, false).unwrap();
        assert!(render_atlas(&[], &plan, 0).is_none());
        assert!(render_atlas(&[("a".into(), Canvas::new(3, 4, 0))], &plan, 0).is_none());
        let mut broken = Canvas::new(4, 4, 0);
        broken.pixels.clear();
        assert!(render_atlas(&[("a".into(), broken)], &plan, 0).is_none());
    }

    #[test]
    fn manifest_refusals() {
        assert!(parse_manifest("").is_err());
        assert!(parse_manifest("# other\n").is_err());
        assert!(parse_manifest("# crabby-atlas 1 64x64 padding=1\na 60 0 8 8\n").is_err());
        assert!(parse_manifest("# crabby-atlas 1 64x64 padding=1\na 0 0 8\n").is_err());
        assert!(
            parse_manifest("# crabby-atlas 1 64x64 padding=1\na 0 0 8 8\na 9 0 8 8\n").is_err()
        );
        assert!(parse_manifest("# crabby-atlas 1 99999x64 padding=1\na 0 0 8 8\n").is_err());
        assert!(parse_manifest(&"x".repeat(MAX_MANIFEST_BYTES + 1)).is_err());
    }

    #[test]
    fn batch_export_plan_sizes_and_names() {
        let items = plan_batch_exports("My Art!", 100, 50, "PNG", &standard_batch_variants());
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].filename, "My_Art_-1x.png");
        assert_eq!((items[0].width, items[0].height), (100, 50));
        assert_eq!((items[1].width, items[1].height), (200, 100));
        assert_eq!((items[2].width, items[2].height), (300, 150));
        assert_eq!((items[3].width, items[3].height), (256, 128));
    }

    #[test]
    fn batch_export_dedupes_and_skips_impossible() {
        let variants = vec![
            ("web".into(), ExportPreset::Original),
            ("web".into(), ExportPreset::Original),
            ("huge".into(), ExportPreset::ScalePercent(800)),
        ];
        let items = plan_batch_exports("art", 4000, 4000, "", &variants);
        // 800% of 4000 exceeds the canvas cap: skipped.
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].filename, "art-web.png");
        assert_eq!(items[1].filename, "art-web-2.png");
        assert!(plan_batch_exports("art", 0, 0, "png", &standard_batch_variants()).is_empty());
    }
}
