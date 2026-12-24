//! Layered Crabby Paint project format (`.crabbypaint`): the
//! save/reopen format that preserves what PNG/BMP export flattens
//! away — layer names, order, visibility, opacity, blend modes,
//! masks, retained editable text objects, adjustment layers
//! and the active layer.
//!
//! Format v3 (all integers little-endian, no compression —
//! honest and simple; a 960x640 two-layer project is ~5 MB):
//! magic, width, height, active layer and layer count as u32s,
//! next text-object id as u64; per layer a length-prefixed
//! UTF-8 name, visibility byte, opacity in milli-units, blend
//! index, optional mask bytes, ARGB pixels, then its text
//! objects (id, position/size/bounds as f32 bits, bold,
//! colour, family + content strings, and the cropped glyph
//! raster so the project displays identically without the
//! font installed); per layer then an adjustment tag byte
//! (0 = pixel layer, 1..=19 = adjustment kind) plus its two
//! f32 parameters; then a u64 FNV-1a checksum of all before
//! it. Format v1 files (no text objects) and v2 files (no
//! adjustment layers) still decode; v3 files need a build
//! that knows adjustment layers.
//!
//! Decoding is defensive: dimensions, layer count, name length
//! and total pixels are capped before allocating, every read is
//! bounds-checked, and a checksum mismatch or trailing garbage
//! is an error, never a panic or a half-loaded document. Field
//! values this build could never have written (unknown blend
//! index, opacity above 1000 milli-units, non-boolean flag
//! bytes, non-UTF-8 layer names, duplicate/zero text ids) are
//! likewise errors rather than silent reinterpretation, and a
//! future format version is reported as such instead of being
//! fed to the image decoder as bad magic.
//!
//! Saving is the mirror image: [`try_encode_project`] refuses
//! a document the decoder would reject (or whose mask/text
//! would be silently dropped), and [`save_project_file`]
//! writes via a synced temp file + rename in the same
//! directory, so a failed or interrupted save never truncates
//! the previous project.

use crate::canonical::{is_format_control, is_invisible_name_char};
use crate::canvas::{Canvas, MAX_CANVAS_DIM};
use crate::document::{sanitize_layer_name, Adjustment, BlendMode, Document, Layer, TextObject};
use crate::text_tool::{clamp_text_size, TEXT_MAX_CHARS};

pub const PROJECT_EXTENSION: &str = "crabbypaint";
const MAGIC: &[u8] = b"CRABBYPAINT3\n";
/// Must match the canvas cap: a larger limit here let the
/// checked encoder write projects the decoder then refused
/// (Canvas::from_pixels caps at MAX_CANVAS_DIM).
const MAX_DIM: u32 = MAX_CANVAS_DIM;
const MAX_LAYERS: u32 = 64;
const MAX_NAME: usize = 256;
/// 256 megapixels across all layers (~1 GB of ARGB worst case is
/// still refused well before allocation by the byte-length check).
const MAX_TOTAL_PIXELS: u64 = 256_000_000;
/// Text-object caps on decode (per layer / per string): a
/// hand-crafted file cannot make us allocate unboundedly.
const MAX_TEXT_OBJECTS_PER_LAYER: u32 = 512;
const MAX_FAMILY_BYTES: usize = 256;
/// Bound for text geometry / raster origins on decode and in
/// the checked encoder: far beyond any canvas (MAX_DIM), far
/// from the i32 overflow a crafted raster origin could cause
/// when composited.
const MAX_GEOMETRY: f32 = 1_000_000.0;

fn fnv1a(data: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Parse a `CRABBYPAINT<version>\n` magic, returning the
/// version and the magic length. Any version matches, so a
/// project written by a newer build is routed to
/// [`decode_project`] (which reports the version honestly)
/// instead of the image decoder.
fn magic_version(bytes: &[u8]) -> Option<(u32, usize)> {
    let rest = bytes.strip_prefix(b"CRABBYPAINT")?;
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || rest.get(digits) != Some(&b'\n') {
        return None;
    }
    // Canonical spelling only (proof round 10):
    // `CRABBYPAINT03` is not a version any encoder wrote,
    // and must not be reinterpreted as v3.
    if digits > 1 && rest[0] == b'0' {
        return None;
    }
    // Saturate instead of failing: a version with more
    // digits than u32 holds is still a newer project, not
    // an image for the fallback decoder.
    let version: u32 = std::str::from_utf8(&rest[..digits])
        .ok()?
        .parse()
        .unwrap_or(u32::MAX);
    Some((version, b"CRABBYPAINT".len() + digits + 1))
}

pub fn is_project(bytes: &[u8]) -> bool {
    magic_version(bytes).is_some()
}

/// Truncate `s` to at most `max` bytes on a char boundary, so
/// a stored name/family always decodes as the UTF-8 it was
/// (a byte-wise cut could split a multibyte character and the
/// reopened project would carry a mangled name).
fn truncate_utf8(s: &str, max: usize) -> &[u8] {
    let mut len = s.len().min(max);
    while len > 0 && !s.is_char_boundary(len) {
        len -= 1;
    }
    &s.as_bytes()[..len]
}

/// Adjustment <-> (tag, param1, param2) for the v3 layer tail.
/// Unknown tags on decode are an error, never a silent pixel
/// layer: dropping an effect would change the image quietly.
fn adjustment_to_tag(adjustment: Option<Adjustment>) -> (u8, f32, f32) {
    match adjustment {
        None => (0, 0.0, 0.0),
        Some(Adjustment::Invert) => (1, 0.0, 0.0),
        Some(Adjustment::Grayscale) => (2, 0.0, 0.0),
        Some(Adjustment::Sepia) => (3, 0.0, 0.0),
        Some(Adjustment::BrightnessContrast {
            brightness,
            contrast,
        }) => (4, brightness, contrast),
        Some(Adjustment::Saturation { scale }) => (5, scale, 0.0),
        Some(Adjustment::HueShift { degrees }) => (6, degrees, 0.0),
        Some(Adjustment::Levels { black, white }) => (7, black, white),
        Some(Adjustment::Gamma { gamma }) => (8, gamma, 0.0),
        // Level counts ride in the f32 parameter slot: exact
        // for every value in 2..=255 / 0..=255.
        Some(Adjustment::Posterize { levels }) => (9, levels as f32, 0.0),
        Some(Adjustment::Threshold { level }) => (10, level as f32, 0.0),
        Some(Adjustment::Blur) => (11, 0.0, 0.0),
        Some(Adjustment::Sharpen) => (12, 0.0, 0.0),
        Some(Adjustment::Emboss) => (13, 0.0, 0.0),
        Some(Adjustment::EdgeDetect) => (14, 0.0, 0.0),
        Some(Adjustment::Pixelate { block }) => (15, block as f32, 0.0),
        Some(Adjustment::AutoLevels { clip_fraction }) => (16, clip_fraction, 0.0),
        Some(Adjustment::GaussianBlur { sigma }) => (17, sigma, 0.0),
        Some(Adjustment::Median { radius }) => (18, radius as f32, 0.0),
        Some(Adjustment::Vignette { strength, feather }) => (19, strength, feather),
    }
}

fn adjustment_from_tag(tag: u8, p1: f32, p2: f32) -> Result<Option<Adjustment>, String> {
    // Refuse, never repair (proof round 14): the encoder
    // stores sanitized parameters with unused slots exactly
    // 0.0, so a file carrying NaN/out-of-range/fractional
    // counts or nonzero unused params was not written by
    // this format — clamping it would silently load a
    // different adjustment than the file claims.
    let count = |v: f32, lo: u32, hi: u32| -> Result<u32, String> {
        if v.is_finite() && v.fract() == 0.0 && v >= lo as f32 && v <= hi as f32 {
            Ok(v as u32)
        } else {
            Err(format!(
                "project adjustment kind {tag} count {v} is not an integer in {lo}..={hi}"
            ))
        }
    };
    let unused = |v: f32| -> Result<(), String> {
        if v.to_bits() == 0 {
            Ok(())
        } else {
            Err(format!(
                "project adjustment kind {tag} carries a nonzero unused parameter"
            ))
        }
    };
    let adjustment = match tag {
        0 => {
            unused(p1)?;
            unused(p2)?;
            None
        }
        1 => {
            unused(p1)?;
            unused(p2)?;
            Some(Adjustment::Invert)
        }
        2 => {
            unused(p1)?;
            unused(p2)?;
            Some(Adjustment::Grayscale)
        }
        3 => {
            unused(p1)?;
            unused(p2)?;
            Some(Adjustment::Sepia)
        }
        4 => Some(Adjustment::BrightnessContrast {
            brightness: p1,
            contrast: p2,
        }),
        5 => {
            unused(p2)?;
            Some(Adjustment::Saturation { scale: p1 })
        }
        6 => {
            unused(p2)?;
            Some(Adjustment::HueShift { degrees: p1 })
        }
        7 => Some(Adjustment::Levels {
            black: p1,
            white: p2,
        }),
        8 => {
            unused(p2)?;
            Some(Adjustment::Gamma { gamma: p1 })
        }
        9 => {
            unused(p2)?;
            Some(Adjustment::Posterize {
                levels: count(p1, 2, 255)?,
            })
        }
        10 => {
            unused(p2)?;
            Some(Adjustment::Threshold {
                level: count(p1, 0, 255)?,
            })
        }
        11 => {
            unused(p1)?;
            unused(p2)?;
            Some(Adjustment::Blur)
        }
        12 => {
            unused(p1)?;
            unused(p2)?;
            Some(Adjustment::Sharpen)
        }
        13 => {
            unused(p1)?;
            unused(p2)?;
            Some(Adjustment::Emboss)
        }
        14 => {
            unused(p1)?;
            unused(p2)?;
            Some(Adjustment::EdgeDetect)
        }
        15 => {
            unused(p2)?;
            Some(Adjustment::Pixelate {
                block: count(p1, 2, 256)?,
            })
        }
        16 => {
            unused(p2)?;
            Some(Adjustment::AutoLevels { clip_fraction: p1 })
        }
        17 => {
            unused(p2)?;
            Some(Adjustment::GaussianBlur { sigma: p1 })
        }
        18 => {
            unused(p2)?;
            Some(Adjustment::Median {
                radius: count(p1, 1, 3)?,
            })
        }
        19 => Some(Adjustment::Vignette {
            strength: p1,
            feather: p2,
        }),
        other => {
            return Err(format!(
                "project adjustment kind {other} is not understood by this build"
            ))
        }
    };
    // Float parameters must already be in sanitized form:
    // anything sanitized() would move (NaN, out of range,
    // hue past a full turn, levels black >= white) refuses.
    if let Some(a) = adjustment {
        if a.sanitized() != a {
            return Err(format!(
                "project adjustment kind {tag} parameters are not in canonical form"
            ));
        }
    }
    Ok(adjustment)
}

/// Checked encoder: refuse a document that [`decode_project`]
/// would reject on reopen, or whose data the format would
/// silently drop (a mask whose length no longer matches its
/// canvas, text on an adjustment layer). Without this, save
/// could report success for a project that never opens again
/// — e.g. more than 512 text objects on one layer, which the
/// GUI happily accumulates. Values the format stores in a
/// narrower form (opacity milli-units) is normalized by
/// the encoder and is not an error here; values it would
/// clamp, truncate or sanitise into a different document
/// (opacity outside 0..=1, over-long or unsanitised
/// names/families, invalid adjustment parameters,
/// adjustment-layer or alpha-0 stored pixels) are refused
/// (proof rounds 10 and 24).
pub fn try_encode_project(doc: &Document) -> Result<Vec<u8>, String> {
    validate_document(doc)?;
    Ok(encode_project(doc))
}

/// Control/bidi-format characters the text entry strips on
/// input; a project carrying them would change meaning on
/// first re-edit (trojan-source style), so decode and the
/// checked encoder reject them. Newline is allowed in text
/// content only.
fn has_forbidden_chars(s: &str, allow_newline: bool) -> bool {
    // Text content: canonical format set. Names/families
    // (allow_newline == false): also variation selectors
    // and fillers, like every other name sanitizer.
    s.chars().any(|c| {
        (c.is_control() && !(allow_newline && c == '\n'))
            || is_format_control(c)
            || (!allow_newline && is_invisible_name_char(c))
    })
}

fn validate_document(doc: &Document) -> Result<(), String> {
    if doc.width == 0 || doc.height == 0 || doc.width > MAX_DIM || doc.height > MAX_DIM {
        return Err(format!(
            "document dimensions {}x{} cannot be saved as a project (limit {MAX_DIM} per side)",
            doc.width, doc.height
        ));
    }
    if doc.layers.is_empty() || doc.layers.len() > MAX_LAYERS as usize {
        return Err(format!(
            "document layer count {} cannot be saved as a project (limit {MAX_LAYERS})",
            doc.layers.len()
        ));
    }
    if doc.active >= doc.layers.len() {
        return Err(format!(
            "document active layer {} is out of range for {} layers",
            doc.active,
            doc.layers.len()
        ));
    }
    if doc.next_text_id == u64::MAX {
        return Err("document text-object id counter is exhausted".into());
    }
    let pixels_per_layer = doc.width as u64 * doc.height as u64;
    let mut total_pixels = pixels_per_layer * doc.layers.len() as u64;
    if total_pixels > MAX_TOTAL_PIXELS {
        return Err("document is too large to save as a project safely".into());
    }
    let mut seen_ids = std::collections::HashSet::new();
    let mut max_text_id = 0u64;
    for layer in &doc.layers {
        if has_forbidden_chars(&layer.name, false) {
            return Err(format!(
                "layer name {:?} carries control characters and cannot be saved",
                layer.name
            ));
        }
        // The decoder refuses names it would rewrite, and
        // the encoder truncates past MAX_NAME: refuse here
        // instead of saving a document that reopens with a
        // different layer name (proof round 10).
        if layer.name.is_empty()
            || layer.name.len() > MAX_NAME
            || sanitize_layer_name(&layer.name) != layer.name
        {
            return Err(format!(
                "layer name {:?} cannot be saved as a project name",
                layer.name
            ));
        }
        if layer.canvas.width != doc.width
            || layer.canvas.height != doc.height
            || layer.canvas.pixels.len() as u64 != pixels_per_layer
        {
            return Err(format!(
                "layer {:?} canvas does not match the document size",
                layer.name
            ));
        }
        if !layer.opacity.is_finite() || !(0.0..=1.0).contains(&layer.opacity) {
            return Err(format!(
                "layer {:?} opacity {} is outside 0..=1 and cannot be saved",
                layer.name, layer.opacity
            ));
        }
        if let Some(mask) = &layer.mask {
            if mask.len() as u64 != pixels_per_layer {
                return Err(format!(
                    "layer {:?} mask size does not match its canvas; refusing to drop it silently",
                    layer.name
                ));
            }
        }
        if layer.adjustment.is_some() && !layer.text_objects.is_empty() {
            return Err(format!(
                "adjustment layer {:?} carries text objects, which the format cannot store",
                layer.name
            ));
        }
        // The checked encoder must not sanitise an invalid
        // adjustment into a different effect (proof24; the
        // decoder already refuses non-canonical parameters,
        // and flatten refuses a visible invalid adjustment).
        if layer.adjustment.is_some_and(|a| !a.is_valid()) {
            return Err(format!(
                "adjustment layer {:?} parameters are outside their documented ranges",
                layer.name
            ));
        }
        // An adjustment layer holds no pixels: stored ones
        // are invisible in every export and would resurface
        // on conversion (proof24).
        if layer.adjustment.is_some() && layer.canvas.pixels.iter().any(|&px| px != 0) {
            return Err(format!(
                "adjustment layer {:?} carries canvas pixels",
                layer.name
            ));
        }
        // Alpha-0 stored RGB is not a colour; saving it
        // verbatim preserved invisible data every other
        // boundary canonicalises (proof24).
        if layer
            .canvas
            .pixels
            .iter()
            .any(|&px| px >> 24 == 0 && px != 0)
        {
            return Err(format!(
                "layer {:?} carries alpha-0 stored RGB pixels",
                layer.name
            ));
        }
        if layer.text_objects.len() > MAX_TEXT_OBJECTS_PER_LAYER as usize {
            return Err(format!(
                "layer {:?} has {} text objects; a project stores at most {MAX_TEXT_OBJECTS_PER_LAYER} per layer",
                layer.name,
                layer.text_objects.len()
            ));
        }
        for obj in &layer.text_objects {
            if obj.id == 0 || obj.id == u64::MAX || !seen_ids.insert(obj.id) {
                return Err(format!(
                    "text object id {} is zero, exhausted, or duplicated",
                    obj.id
                ));
            }
            max_text_id = max_text_id.max(obj.id);
            if has_forbidden_chars(&obj.text, true) || has_forbidden_chars(&obj.family, false) {
                return Err("a text object carries control characters and cannot be saved".into());
            }
            if obj.family.len() > MAX_FAMILY_BYTES {
                return Err(
                    "a text object family name is too long to save without truncation".into(),
                );
            }
            if !obj.size.is_finite() || obj.size != clamp_text_size(obj.size) {
                return Err("a text object size is out of range".into());
            }
            if obj.is_blank() {
                return Err("a blank text object cannot be saved in a project".into());
            }
            if obj.color >> 24 == 0 && obj.color != 0 {
                return Err("a text object colour carries alpha-0 stored RGB".into());
            }
            if obj.text.chars().count() > TEXT_MAX_CHARS {
                return Err(format!(
                    "a text object exceeds {TEXT_MAX_CHARS} characters and cannot be saved"
                ));
            }
            if ![obj.x, obj.y, obj.width, obj.height]
                .iter()
                .all(|v| v.is_finite() && v.abs() <= MAX_GEOMETRY)
                || obj.width < 0.0
                || obj.height < 0.0
                || obj.raster_origin_x.unsigned_abs() > MAX_GEOMETRY as u32
                || obj.raster_origin_y.unsigned_abs() > MAX_GEOMETRY as u32
            {
                return Err("a text object geometry is out of range".into());
            }
            let (rw, rh) = (obj.raster.width, obj.raster.height);
            if rw == 0 || rh == 0 || rw > MAX_DIM || rh > MAX_DIM {
                return Err("a text object raster dimensions are out of range".into());
            }
            // Raster must sit near its hit bounds: a raster
            // disjoint from the bounds paints where the user
            // cannot select or re-edit it.
            let near = (obj.raster_origin_x as f32) < obj.x + obj.width + 4096.0
                && (obj.raster_origin_x as f32 + rw as f32) > obj.x - 4096.0
                && (obj.raster_origin_y as f32) < obj.y + obj.height + 4096.0
                && (obj.raster_origin_y as f32 + rh as f32) > obj.y - 4096.0;
            if !near {
                return Err("a text object raster is disjoint from its bounds".into());
            }
            let raster_pixels = rw as u64 * rh as u64;
            if obj.raster.pixels.len() as u64 != raster_pixels {
                return Err("a text object raster size does not match its dimensions".into());
            }
            if obj.raster.pixels.iter().any(|&px| px >> 24 == 0 && px != 0) {
                return Err("a text object raster carries alpha-0 stored RGB".into());
            }
            total_pixels += raster_pixels;
            if total_pixels > MAX_TOTAL_PIXELS {
                return Err("document text rasters are too large to save safely".into());
            }
        }
    }
    // A zero counter with no text objects is fine: decode
    // normalizes it to 1, so refusing it here would make a
    // loadable document unsavable.
    if max_text_id > 0 && doc.next_text_id <= max_text_id {
        return Err("document text-object id counter would reuse an id".into());
    }
    Ok(())
}

/// Unchecked encoder kept for compatibility: it normalizes
/// what it can (char-boundary name/family truncation, clamped
/// opacity/size/active, sanitized adjustment parameters) but
/// a document [`try_encode_project`] would refuse may encode
/// to bytes [`decode_project`] rejects. Save paths should use
/// [`try_encode_project`] or [`save_project_file`].
pub fn encode_project(doc: &Document) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&doc.width.to_le_bytes());
    out.extend_from_slice(&doc.height.to_le_bytes());
    // Clamp, never wrap: `active as u32` turned 1<<32
    // into layer 0, silently reselecting a different
    // layer on decode (proof round 7).
    let active = doc.active.min(doc.layers.len().saturating_sub(1));
    out.extend_from_slice(&(active as u32).to_le_bytes());
    out.extend_from_slice(&(doc.layers.len() as u32).to_le_bytes());
    out.extend_from_slice(&doc.next_text_id.to_le_bytes());
    for layer in &doc.layers {
        let name = truncate_utf8(&layer.name, MAX_NAME);
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name);
        out.push(layer.visible as u8);
        let milli = (layer.opacity.clamp(0.0, 1.0) * 1000.0).round() as u16;
        out.extend_from_slice(&milli.to_le_bytes());
        // Blend byte is a frozen tag: values are the index
        // into BlendMode::ALL as of format v1 and must never
        // be reordered; new modes append only.
        let blend = BlendMode::ALL
            .iter()
            .position(|m| *m == layer.blend)
            .unwrap_or(0) as u8;
        out.push(blend);
        match &layer.mask {
            Some(mask) if mask.len() == layer.canvas.pixels.len() => {
                out.push(1);
                out.extend_from_slice(mask);
            }
            _ => out.push(0),
        }
        for px in &layer.canvas.pixels {
            out.extend_from_slice(&px.to_le_bytes());
        }
        out.extend_from_slice(&(layer.text_objects.len() as u32).to_le_bytes());
        for obj in &layer.text_objects {
            out.extend_from_slice(&obj.id.to_le_bytes());
            for v in [
                obj.x,
                obj.y,
                clamp_text_size(obj.size),
                obj.width,
                obj.height,
            ] {
                out.extend_from_slice(&v.to_bits().to_le_bytes());
            }
            out.push(obj.bold as u8);
            out.extend_from_slice(&obj.color.to_le_bytes());
            let family = truncate_utf8(&obj.family, MAX_FAMILY_BYTES);
            out.extend_from_slice(&(family.len() as u16).to_le_bytes());
            out.extend_from_slice(family);
            let text = obj.text.as_bytes();
            out.extend_from_slice(&(text.len() as u32).to_le_bytes());
            out.extend_from_slice(text);
            out.extend_from_slice(&obj.raster_origin_x.to_le_bytes());
            out.extend_from_slice(&obj.raster_origin_y.to_le_bytes());
            out.extend_from_slice(&obj.raster.width.to_le_bytes());
            out.extend_from_slice(&obj.raster.height.to_le_bytes());
            for px in &obj.raster.pixels {
                out.extend_from_slice(&px.to_le_bytes());
            }
        }
        // Store sanitized parameters so the file round-trips
        // to exactly what flatten already uses.
        let (tag, p1, p2) = adjustment_to_tag(layer.adjustment.map(|a| a.sanitized()));
        out.push(tag);
        out.extend_from_slice(&p1.to_le_bytes());
        out.extend_from_slice(&p2.to_le_bytes());
    }
    let sum = fnv1a(&out);
    out.extend_from_slice(&sum.to_le_bytes());
    out
}

/// Save `doc` to `path` atomically: validate/encode first
/// (an unsavable document touches nothing on disk), write a
/// temp file in the same directory, sync it, then rename
/// over the destination and best-effort sync the directory.
/// A crash or write failure therefore leaves the previous
/// project intact instead of a truncated one. Returns the
/// byte count written. Note the rename replaces the file
/// (new inode); on Unix the previous file's permissions are
/// carried over, ownership/ACLs/xattrs are not.
pub fn save_project_file(path: &std::path::Path, doc: &Document) -> Result<usize, String> {
    use std::io::Write;
    let bytes = try_encode_project(doc)?;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("cannot save project to {}", path.display()))?
        .to_string_lossy();
    // create_new with a pid+counter suffix: never clobber a
    // temp another save (or a user file) already owns.
    let mut tmp = None;
    for attempt in 0..100u32 {
        let candidate = dir.join(format!(".{file_name}.tmp{}-{attempt}", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                tmp = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "cannot create a temp file beside {}: {e}",
                    path.display()
                ))
            }
        }
    }
    let (tmp_path, mut file) = tmp.ok_or_else(|| {
        format!(
            "cannot create a temp file beside {}: name collisions",
            path.display()
        )
    })?;
    let write_result = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        if let Ok(meta) = std::fs::metadata(path) {
            let _ = file.set_permissions(meta.permissions());
        }
        file.write_all(&bytes)?;
        file.sync_all()
    })();
    drop(file);
    let result = write_result
        .and_then(|()| std::fs::rename(&tmp_path, path))
        .map_err(|e| format!("cannot write {}: {e}", path.display()));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    } else {
        // Best-effort directory sync so the rename itself is
        // durable; not all platforms allow opening a directory.
        #[cfg(unix)]
        if let Ok(dir_file) = std::fs::File::open(dir) {
            let _ = dir_file.sync_all();
        }
    }
    result.map(|()| bytes.len())
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.data.len())
            .ok_or_else(|| "project file is truncated".to_string())?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn i32(&mut self) -> Result<i32, String> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn f32(&mut self) -> Result<f32, String> {
        Ok(f32::from_bits(self.u32()?))
    }
    /// A stored boolean: only 0/1 were ever written, anything
    /// else means the file was not produced by this format.
    fn bool(&mut self, what: &str) -> Result<bool, String> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("project {what} flag {other} is not a boolean")),
        }
    }
}

pub fn decode_project(bytes: &[u8]) -> Result<Document, String> {
    let Some((version, magic_len)) = magic_version(bytes) else {
        return Err("not a Crabby Paint project (bad magic)".into());
    };
    if version > 3 {
        return Err(format!(
            "project format version {version} was written by a newer Crabby Paint; this build reads up to version 3"
        ));
    }
    if version == 0 {
        return Err("project format version 0 is not understood by this build".into());
    }
    if bytes.len() < magic_len + 8 {
        return Err("project file is truncated".into());
    }
    let (body, sum_bytes) = bytes.split_at(bytes.len() - 8);
    let stored = u64::from_le_bytes(sum_bytes.try_into().unwrap());
    if fnv1a(body) != stored {
        return Err("project file is corrupt (checksum mismatch)".into());
    }
    let v3 = version >= 3;
    let v2 = version >= 2;
    let mut r = Reader {
        data: body,
        pos: magic_len,
    };
    let width = r.u32()?;
    let height = r.u32()?;
    if width == 0 || height == 0 || width > MAX_DIM || height > MAX_DIM {
        return Err(format!("project dimensions {width}x{height} out of range"));
    }
    let active = r.u32()? as usize;
    let layer_count = r.u32()?;
    if layer_count == 0 || layer_count > MAX_LAYERS {
        return Err(format!("project layer count {layer_count} out of range"));
    }
    let pixels_per_layer = width as u64 * height as u64;
    if pixels_per_layer * layer_count as u64 > MAX_TOTAL_PIXELS {
        return Err("project is too large to load safely".into());
    }
    let next_text_id = if v2 { r.u64()?.max(1) } else { 1 };
    if next_text_id == u64::MAX {
        // The next assigned id would overflow the counter.
        return Err("project text-object id counter is exhausted".into());
    }
    let n = pixels_per_layer as usize;
    // Remaining pixel budget shared by text-object rasters:
    // layer pixels already spent count against the same cap,
    // so layers + rasters together cannot multiply the
    // allocation the cap is meant to bound.
    let mut raster_budget: u64 = MAX_TOTAL_PIXELS - pixels_per_layer * layer_count as u64;
    let mut seen_text_ids = std::collections::HashSet::new();
    let mut layers = Vec::with_capacity(layer_count as usize);
    for _ in 0..layer_count {
        let name_len = r.u16()? as usize;
        if name_len > MAX_NAME {
            return Err("project layer name too long".into());
        }
        let raw_name = String::from_utf8(r.take(name_len)?.to_vec())
            .map_err(|_| "project layer name is not UTF-8".to_string())?;
        // Refuse, never repair (proof round 10): a name
        // the sanitizer would rewrite (control/bidi chars,
        // padding, empty) is not a name any encoder wrote;
        // silently renaming can collide two layers into
        // one identity, exactly as family names are
        // already refused below.
        let name = sanitize_layer_name(&raw_name);
        if name.is_empty() || name != raw_name {
            return Err("project layer name is not in sanitised form".into());
        }
        let visible = r.bool("layer visibility")?;
        let opacity_milli = r.u16()?;
        if opacity_milli > 1000 {
            return Err(format!(
                "project layer opacity {opacity_milli} milli-units out of range"
            ));
        }
        let opacity = opacity_milli as f32 / 1000.0;
        // Unknown blend indices are an error, like unknown
        // adjustment kinds: silently falling back to Normal
        // would change the image without saying so.
        let blend_index = r.u8()?;
        let blend = BlendMode::ALL
            .get(blend_index as usize)
            .copied()
            .ok_or_else(|| {
                format!("project blend mode {blend_index} is not understood by this build")
            })?;
        let mask = if r.bool("layer mask")? {
            Some(r.take(n)?.to_vec())
        } else {
            None
        };
        let raw = r.take(n * 4)?;
        let mut pixels = Vec::with_capacity(n);
        for i in 0..n {
            pixels.push(u32::from_le_bytes(
                raw[i * 4..i * 4 + 4].try_into().unwrap(),
            ));
        }
        let canvas = Canvas::from_pixels(width, height, pixels)
            .ok_or_else(|| "project layer pixel count mismatch".to_string())?;
        let mut text_objects = Vec::new();
        if v2 {
            let count = r.u32()?;
            if count > MAX_TEXT_OBJECTS_PER_LAYER {
                return Err(format!("project text object count {count} out of range"));
            }
            for _ in 0..count {
                let id = r.u64()?;
                // Ids address objects for selection/re-edit, so
                // zero (unassigned), exhausted, or duplicated
                // ids would make that addressing ambiguous.
                if id == 0 || id == u64::MAX || !seen_text_ids.insert(id) {
                    return Err(format!(
                        "project text object id {id} is zero, exhausted, or duplicated"
                    ));
                }
                let (x, y) = (r.f32()?, r.f32()?);
                // Refuse a size the clamp would move, as
                // the checked encoder does; NaN used to
                // decode as a plausible 32px.
                let size = r.f32()?;
                if !size.is_finite() || size != clamp_text_size(size) {
                    return Err("project text object size is out of range".into());
                }
                let (bw, bh) = (r.f32()?, r.f32()?);
                if ![x, y, bw, bh]
                    .iter()
                    .all(|v| v.is_finite() && v.abs() <= MAX_GEOMETRY)
                    || bw < 0.0
                    || bh < 0.0
                {
                    return Err("project text object geometry out of range".into());
                }
                let bold = r.bool("text bold")?;
                let color = r.u32()?;
                if color >> 24 == 0 && color != 0 {
                    return Err("project text colour carries alpha-0 stored RGB".into());
                }
                let family_len = r.u16()? as usize;
                if family_len > MAX_FAMILY_BYTES {
                    return Err("project text family name too long".into());
                }
                let family = String::from_utf8(r.take(family_len)?.to_vec())
                    .map_err(|_| "project text family is not UTF-8".to_string())?;
                if has_forbidden_chars(&family, false) {
                    return Err("project text family carries control characters".into());
                }
                let text_len = r.u32()? as usize;
                // TEXT_MAX_CHARS chars, worst case 4 bytes each.
                if text_len > TEXT_MAX_CHARS * 4 {
                    return Err("project text content too long".into());
                }
                let text = String::from_utf8(r.take(text_len)?.to_vec())
                    .map_err(|_| "project text content is not UTF-8".to_string())?;
                if text.trim().is_empty() {
                    return Err("project text object is blank".into());
                }
                if has_forbidden_chars(&text, true) {
                    return Err("project text content carries control characters".into());
                }
                // The byte cap above is the allocation guard;
                // the character cap is the model invariant the
                // editor enforces, so enforce it here too.
                if text.chars().count() > TEXT_MAX_CHARS {
                    return Err("project text content too long".into());
                }
                let raster_origin_x = r.i32()?;
                let raster_origin_y = r.i32()?;
                if raster_origin_x.unsigned_abs() > MAX_GEOMETRY as u32
                    || raster_origin_y.unsigned_abs() > MAX_GEOMETRY as u32
                {
                    return Err("project text raster origin out of range".into());
                }
                let (rw, rh) = (r.u32()?, r.u32()?);
                let raster_pixels = rw as u64 * rh as u64;
                if rw == 0 || rh == 0 || rw > MAX_DIM || rh > MAX_DIM {
                    return Err("project text raster dimensions out of range".into());
                }
                raster_budget = raster_budget
                    .checked_sub(raster_pixels)
                    .ok_or_else(|| "project text rasters too large to load safely".to_string())?;
                let raw = r.take((raster_pixels * 4) as usize)?;
                let mut rpixels = Vec::with_capacity(raster_pixels as usize);
                for i in 0..raster_pixels as usize {
                    rpixels.push(u32::from_le_bytes(
                        raw[i * 4..i * 4 + 4].try_into().unwrap(),
                    ));
                }
                if rpixels.iter().any(|&px| px >> 24 == 0 && px != 0) {
                    return Err("project text raster carries alpha-0 stored RGB".into());
                }
                let near = (raster_origin_x as f32) < x + bw + 4096.0
                    && (raster_origin_x as f32 + rw as f32) > x - 4096.0
                    && (raster_origin_y as f32) < y + bh + 4096.0
                    && (raster_origin_y as f32 + rh as f32) > y - 4096.0;
                if !near {
                    return Err("project text raster is disjoint from its bounds".into());
                }
                let raster = Canvas::from_pixels(rw, rh, rpixels)
                    .ok_or_else(|| "project text raster pixel count mismatch".to_string())?;
                text_objects.push(TextObject {
                    id,
                    x,
                    y,
                    text,
                    size,
                    bold,
                    color,
                    family,
                    width: bw,
                    height: bh,
                    raster_origin_x,
                    raster_origin_y,
                    raster,
                });
            }
        }
        let adjustment = if v3 {
            let tag = r.u8()?;
            let (p1, p2) = (r.f32()?, r.f32()?);
            adjustment_from_tag(tag, p1, p2)?
        } else {
            None
        };
        if adjustment.is_some() && !text_objects.is_empty() {
            return Err("project adjustment layer carries text objects".into());
        }
        if adjustment.is_some() && canvas.pixels.iter().any(|&px| px != 0) {
            return Err("project adjustment layer carries canvas pixels".into());
        }
        if canvas.pixels.iter().any(|&px| px >> 24 == 0 && px != 0) {
            return Err("project layer carries alpha-0 stored RGB pixels".into());
        }
        layers.push(Layer {
            name,
            canvas,
            visible,
            opacity,
            blend,
            mask,
            text_objects,
            adjustment,
        });
    }
    if r.pos != body.len() {
        return Err("project file has trailing garbage".into());
    }
    // Never reuse an id that a loaded object already carries,
    // even if the stored counter was tampered down.
    let max_id = layers
        .iter()
        .flat_map(|l| l.text_objects.iter().map(|o| o.id))
        .max()
        .unwrap_or(0);
    if max_id >= u64::MAX - 1 {
        // The next assignable id would be the exhausted
        // sentinel: refuse rather than decode a document
        // that can never save or take new text.
        return Err("project text-object id counter is exhausted".into());
    }
    if active >= layers.len() {
        return Err(format!(
            "project active layer {active} is out of range for {} layers",
            layers.len()
        ));
    }
    Ok(Document {
        width,
        height,
        active,
        layers,
        next_text_id: next_text_id.max(max_id + 1).max(1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Document {
        let mut doc = Document::new(8, 6, 0xffff_ffff);
        doc.layers[0].name = "Background".into();
        doc.add_layer();
        doc.layers[1].name = "Ink \u{2014} top".into();
        doc.layers[1].opacity = 0.5;
        doc.layers[1].blend = BlendMode::Multiply;
        doc.layers[1].visible = false;
        doc.layers[1].canvas.pixels[3 * 8 + 2] = 0x80f0_6423;
        doc.layers[1].add_mask(255);
        doc.layers[1].paint_mask_stamp(2.0, 3.0, 2.0, 0, 1.0);
        doc.active = 1;
        doc
    }

    #[test]
    fn project_round_trips_layers_masks_and_blend() {
        let doc = sample();
        let bytes = encode_project(&doc);
        assert!(is_project(&bytes));
        let back = decode_project(&bytes).unwrap();
        assert_eq!(back.width, 8);
        assert_eq!(back.active, 1);
        assert_eq!(back.layers.len(), 2);
        assert_eq!(back.layers[1].name, "Ink \u{2014} top");
        assert_eq!(back.layers[1].opacity, 0.5);
        assert_eq!(back.layers[1].blend, BlendMode::Multiply);
        assert!(!back.layers[1].visible);
        assert_eq!(back.layers[1].canvas.get(2, 3), Some(0x80f0_6423));
        assert!(back.layers[1].has_mask());
        assert!(back.layers[1].mask_at(2, 3) < 255);
        assert_eq!(back.flatten().pixels, doc.flatten().pixels);
    }

    #[test]
    fn corrupt_and_truncated_projects_are_rejected() {
        let bytes = encode_project(&sample());
        assert!(decode_project(&bytes[..bytes.len() / 2]).is_err());
        let mut flipped = bytes.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0xff;
        assert!(decode_project(&flipped).unwrap_err().contains("checksum"));
        assert!(decode_project(b"PNG....").is_err());
        assert!(!is_project(b"PNG...."));
    }
    #[test]
    fn project_round_trips_editable_text_objects() {
        use crate::text_tool::{entry_from_object, make_text_object, TextEntry};
        let font = crabby_text::load_ui_font().expect("UI font loads");
        let mut doc = Document::new(320, 160, 0xffff_ffff);
        doc.add_layer();
        doc.layers[1].name = "Words".into();
        let mut e = TextEntry::new(24.0, 30.0, 44.0, true, 0xff10_243e);
        e.insert("Editable\ntext");
        e.family = "DejaVu Serif".into();
        let obj = make_text_object(&e, &font, 320, 160).unwrap();
        let id = doc.add_text_object(obj).unwrap();
        let bytes = encode_project(&doc);
        assert!(bytes.starts_with(b"CRABBYPAINT3\n"));
        let back = decode_project(&bytes).unwrap();
        assert_eq!(back.text_object_count(), 1);
        let loaded = back.text_object(1, id).expect("object survives round-trip");
        assert_eq!(loaded.text, "Editable\ntext");
        assert_eq!(loaded.family, "DejaVu Serif");
        assert_eq!((loaded.x, loaded.y, loaded.size), (24.0, 30.0, 44.0));
        assert!(loaded.bold);
        assert_eq!(loaded.color, 0xff10_243e);
        assert_eq!(
            loaded.raster.pixels,
            doc.text_object(1, id).unwrap().raster.pixels
        );
        // Export after reopen matches export before save, and
        // the object is still editable (entry round-trips).
        assert_eq!(back.flatten().pixels, doc.flatten().pixels);
        let reopened = entry_from_object(loaded);
        assert_eq!(reopened.text, "Editable\ntext");
        assert_eq!(reopened.family, "DejaVu Serif");
        // Ids are never reused after a load.
        let mut back = back;
        let obj2 = make_text_object(&e, &font, 320, 160).unwrap();
        let id2 = back.add_text_object(obj2).unwrap();
        assert_ne!(id2, id);
    }

    #[test]
    fn project_v1_files_still_decode_without_text() {
        // Hand-built v1 file: one 2x2 white layer, no text section.
        let mut out = Vec::new();
        out.extend_from_slice(b"CRABBYPAINT1\n");
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // active
        out.extend_from_slice(&1u32.to_le_bytes()); // layers
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(b"Bg");
        out.push(1); // visible
        out.extend_from_slice(&1000u16.to_le_bytes()); // opacity
        out.push(0); // blend Normal
        out.push(0); // no mask
        for _ in 0..4 {
            out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        }
        let sum = fnv1a(&out);
        out.extend_from_slice(&sum.to_le_bytes());
        assert!(is_project(&out));
        let doc = decode_project(&out).unwrap();
        assert_eq!((doc.width, doc.height, doc.layers.len()), (2, 2, 1));
        assert_eq!(doc.text_object_count(), 0);
        assert!(doc.flatten().pixels.iter().all(|px| *px == 0xffff_ffff));
    }

    #[test]
    fn project_round_trips_adjustment_layers() {
        let mut doc = Document::new(6, 4, 0xffff_0000);
        doc.add_adjustment_layer(Adjustment::HueShift { degrees: 120.0 });
        doc.layers[1].opacity = 0.75;
        doc.layers[1].add_mask(200);
        doc.add_adjustment_layer(Adjustment::BrightnessContrast {
            brightness: 0.08,
            contrast: 1.15,
        });
        doc.add_layer();
        doc.active_canvas_mut().clear(0x0000_0000);
        let bytes = encode_project(&doc);
        assert!(bytes.starts_with(b"CRABBYPAINT3\n"));
        let back = decode_project(&bytes).unwrap();
        assert_eq!(back.layers.len(), 4);
        assert_eq!(
            back.layers[1].adjustment,
            Some(Adjustment::HueShift { degrees: 120.0 })
        );
        assert_eq!(back.layers[1].opacity, 0.75);
        assert!(back.layers[1].has_mask());
        assert_eq!(
            back.layers[2].adjustment,
            Some(Adjustment::BrightnessContrast {
                brightness: 0.08,
                contrast: 1.15,
            })
        );
        assert_eq!(back.layers[3].adjustment, None);
        assert_eq!(back.flatten().pixels, doc.flatten().pixels);
        // Every kind survives the tag mapping.
        for adjustment in [
            Adjustment::Invert,
            Adjustment::Grayscale,
            Adjustment::Sepia,
            Adjustment::Saturation { scale: 1.25 },
            Adjustment::Levels {
                black: 0.1,
                white: 0.9,
            },
            Adjustment::Gamma { gamma: 1.8 },
            Adjustment::Posterize { levels: 4 },
            Adjustment::Threshold { level: 100 },
            Adjustment::Blur,
            Adjustment::Sharpen,
            Adjustment::Emboss,
            Adjustment::EdgeDetect,
            Adjustment::Pixelate { block: 8 },
            Adjustment::AutoLevels {
                clip_fraction: 0.05,
            },
            Adjustment::GaussianBlur { sigma: 2.5 },
            Adjustment::Median { radius: 2 },
            Adjustment::Vignette {
                strength: 0.6,
                feather: 0.5,
            },
        ] {
            let (tag, p1, p2) = adjustment_to_tag(Some(adjustment));
            assert_eq!(adjustment_from_tag(tag, p1, p2).unwrap(), Some(adjustment));
        }
        // Unknown kinds and poisoned parameters refuse
        // (proof round 14: refuse, never repair).
        assert!(adjustment_from_tag(99, 0.0, 0.0).is_err());
        assert!(adjustment_from_tag(5, f32::NAN, 0.0).is_err());
    }

    #[test]
    fn project_v2_files_still_decode_without_adjustments() {
        // Hand-built v2 file: one 2x2 white layer, zero text
        // objects, no adjustment tail.
        let mut out = Vec::new();
        out.extend_from_slice(b"CRABBYPAINT2\n");
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // active
        out.extend_from_slice(&1u32.to_le_bytes()); // layers
        out.extend_from_slice(&1u64.to_le_bytes()); // next text id
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(b"Bg");
        out.push(1); // visible
        out.extend_from_slice(&1000u16.to_le_bytes()); // opacity
        out.push(0); // blend Normal
        out.push(0); // no mask
        for _ in 0..4 {
            out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes()); // text objects
        let sum = fnv1a(&out);
        out.extend_from_slice(&sum.to_le_bytes());
        assert!(is_project(&out));
        let doc = decode_project(&out).unwrap();
        assert_eq!(doc.layers.len(), 1);
        assert_eq!(doc.layers[0].adjustment, None);
        assert!(doc.flatten().pixels.iter().all(|px| *px == 0xffff_ffff));
    }

    fn text_object(id: u64) -> TextObject {
        TextObject {
            id,
            x: 1.0,
            y: 2.0,
            text: "Hi".into(),
            size: 32.0,
            bold: false,
            color: 0xff00_0000,
            family: String::new(),
            width: 20.0,
            height: 30.0,
            raster_origin_x: 1,
            raster_origin_y: 2,
            raster: Canvas::new(2, 2, 0xff00_0000),
        }
    }

    /// Patch bytes and repair the checksum, so decode reaches
    /// the field validation instead of the checksum gate.
    fn patched(mut bytes: Vec<u8>, offset: usize, patch: &[u8]) -> Vec<u8> {
        bytes[offset..offset + patch.len()].copy_from_slice(patch);
        let body_len = bytes.len() - 8;
        let sum = fnv1a(&bytes[..body_len]);
        bytes[body_len..].copy_from_slice(&sum.to_le_bytes());
        bytes
    }

    #[test]
    fn long_unicode_layer_name_truncates_on_char_boundary() {
        let mut doc = sample();
        // 255 ASCII bytes + a 3-byte character straddling the
        // 256-byte cap: a byte-wise cut would split it.
        doc.layers[0].name = format!("{}\u{2014}tail", "a".repeat(255));
        // Checked encoder refuses (proof round 10: no
        // silent truncation); the unchecked encoder still
        // truncates on a char boundary.
        assert!(try_encode_project(&doc).is_err());
        let back = decode_project(&encode_project(&doc)).unwrap();
        assert_eq!(back.layers[0].name, "a".repeat(255));
    }

    #[test]
    fn try_encode_refuses_documents_that_would_not_reopen() {
        // More text objects than the format stores per layer.
        let mut doc = Document::new(8, 6, 0xffff_ffff);
        for id in 1..=(MAX_TEXT_OBJECTS_PER_LAYER as u64 + 1) {
            doc.layers[0].text_objects.push(text_object(id));
        }
        doc.next_text_id = MAX_TEXT_OBJECTS_PER_LAYER as u64 + 2;
        assert!(try_encode_project(&doc)
            .unwrap_err()
            .contains("text objects"));
        // Exactly at the cap saves and reopens.
        doc.layers[0].text_objects.pop();
        assert_eq!(
            decode_project(&try_encode_project(&doc).unwrap())
                .unwrap()
                .text_object_count(),
            MAX_TEXT_OBJECTS_PER_LAYER as usize
        );

        let mut doc = sample();
        doc.layers[1].mask = Some(vec![255; 3]); // wrong length: was silently dropped
        assert!(try_encode_project(&doc).unwrap_err().contains("mask"));

        let mut doc = sample();
        doc.layers[0].text_objects.push(text_object(7));
        doc.layers[0].text_objects.push(text_object(7)); // duplicate id
        assert!(try_encode_project(&doc).unwrap_err().contains("duplicated"));

        let mut doc = sample();
        let mut blank = text_object(1);
        blank.text = "   ".into();
        doc.layers[0].text_objects.push(blank);
        assert!(try_encode_project(&doc).unwrap_err().contains("blank"));

        let mut doc = Document::new(8, 6, 0xffff_ffff);
        doc.add_adjustment_layer(Adjustment::Invert);
        doc.layers[1].text_objects.push(text_object(1));
        assert!(try_encode_project(&doc)
            .unwrap_err()
            .contains("adjustment layer"));

        let mut doc = sample();
        doc.width = 9; // layer canvases are 8 wide
        assert!(try_encode_project(&doc)
            .unwrap_err()
            .contains("does not match"));
    }

    #[test]
    fn decode_rejects_field_values_the_encoder_never_writes() {
        let bytes = encode_project(&sample());
        // Header 37 bytes, then name len + "Background".
        let visible = 37 + 2 + 10;
        assert!(decode_project(&patched(bytes.clone(), visible, &[2]))
            .unwrap_err()
            .contains("not a boolean"));
        assert!(
            decode_project(&patched(bytes.clone(), visible + 1, &1001u16.to_le_bytes()))
                .unwrap_err()
                .contains("opacity")
        );
        assert!(decode_project(&patched(bytes.clone(), visible + 3, &[99]))
            .unwrap_err()
            .contains("blend mode"));
        assert!(decode_project(&patched(bytes, 39, &[0xff]))
            .unwrap_err()
            .contains("not UTF-8"));

        // Duplicate / zero / exhausted text ids, extreme
        // raster origin, and overlong text (by characters,
        // within the byte cap) are all refused.
        for mutate in [
            (|doc: &mut Document| doc.layers[0].text_objects[1].id = 1) as fn(&mut Document),
            |doc| doc.layers[0].text_objects[0].id = 0,
            |doc| doc.layers[0].text_objects[0].id = u64::MAX,
            |doc| doc.layers[0].text_objects[0].raster_origin_x = i32::MAX,
            |doc| doc.layers[0].text_objects[0].text = "x".repeat(TEXT_MAX_CHARS + 1),
        ] {
            let mut doc = Document::new(8, 6, 0xffff_ffff);
            doc.layers[0].text_objects = vec![text_object(1), text_object(2)];
            doc.next_text_id = 3;
            mutate(&mut doc);
            assert!(decode_project(&encode_project(&doc)).is_err());
        }
    }

    #[test]
    fn future_project_versions_are_reported_not_misread() {
        for magic in [&b"CRABBYPAINT4\n"[..], b"CRABBYPAINT10\n"] {
            let mut bytes = magic.to_vec();
            bytes.extend_from_slice(&[0u8; 64]);
            assert!(is_project(&bytes));
            assert!(decode_project(&bytes)
                .unwrap_err()
                .contains("newer Crabby Paint"));
        }
        assert!(!is_project(b"CRABBYPAINT\n"));
        assert!(!is_project(b"CRABBYPAINTX\n"));
    }

    #[test]
    fn save_project_file_is_atomic_and_checked() {
        let dir =
            std::env::temp_dir().join(format!("crabby-paint-project-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("art.crabbypaint");

        let doc = sample();
        let written = save_project_file(&path, &doc).unwrap();
        assert_eq!(written, std::fs::metadata(&path).unwrap().len() as usize);
        let back = decode_project(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(back.layers.len(), 2);
        let before = std::fs::read(&path).unwrap();

        // An unsavable document leaves the previous file
        // byte-identical and leaves no temp behind.
        let mut bad = sample();
        bad.layers[1].mask = Some(vec![0; 1]);
        assert!(save_project_file(&path, &bad).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from("art.crabbypaint")]);

        // Overwrite with a different document works.
        let mut doc2 = sample();
        doc2.layers[0].name = "Replaced".into();
        save_project_file(&path, &doc2).unwrap();
        assert_eq!(
            decode_project(&std::fs::read(&path).unwrap())
                .unwrap()
                .layers[0]
                .name,
            "Replaced"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn dimension_cap_matches_canvas_and_hostile_strings_refused() {
        // 8193-wide document: checked encoder refuses (was:
        // saved, then failed to reopen).
        let mut doc = Document::new(8, 6, 0xffff_ffff);
        doc.width = MAX_DIM + 1;
        assert!(try_encode_project(&doc).is_err());
        // Crafted header claiming 8193 width is refused at
        // decode with the dimension error, not pixel mismatch.
        let bytes = encode_project(&sample());
        let patched1 = patched(bytes, MAGIC.len(), &(MAX_DIM + 1).to_le_bytes());
        assert!(decode_project(&patched1)
            .unwrap_err()
            .contains("dimensions"));
        // Bidi override in a layer name: encoder refuses,
        // and so does the decoder for a crafted file
        // (proof round 10: refuse, never repair).
        let mut doc = sample();
        doc.layers[0].name = "Sky\u{202e}line".into();
        assert!(try_encode_project(&doc).is_err());
        let mut doc = sample();
        doc.layers[0].name = "Skyline12".into();
        let bytes = encode_project(&doc);
        let at = bytes.windows(9).position(|w| w == b"Skyline12").unwrap();
        // Replace "12" with U+202E (3 bytes) is length-changing;
        // instead patch first char to a control byte.
        let patched = patched(bytes, at, &[0x07]);
        assert!(decode_project(&patched).is_err());
        // Text size NaN / out of range refused at save.
        let mut doc = Document::new(8, 6, 0xffff_ffff);
        let mut obj = text_object(1);
        obj.size = f32::NAN;
        doc.layers[0].text_objects.push(obj);
        doc.next_text_id = 2;
        assert!(try_encode_project(&doc).is_err());
        // Raster disjoint from bounds refused at save.
        let mut doc = Document::new(8, 6, 0xffff_ffff);
        let mut obj = text_object(1);
        obj.raster_origin_x = 100_000;
        doc.layers[0].text_objects.push(obj);
        doc.next_text_id = 2;
        assert!(try_encode_project(&doc).unwrap_err().contains("disjoint"));
        // Future version with >u32 digits routes to the
        // newer-version error, not the image decoder.
        let future = b"CRABBYPAINT99999999999999999999\nrest";
        assert!(is_project(future));
        assert!(decode_project(future)
            .unwrap_err()
            .contains("newer Crabby Paint"));
    }

    // ---- proof/depth round: seeded + hostile-input tests ----

    fn proof_rng(state: &mut u64) -> u64 {
        let mut s = *state;
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *state = s;
        s
    }

    #[test]
    fn proof_decode_rejects_text_id_counter_exhaustion() {
        // A text id one below u64::MAX leaves no assignable
        // next id: decode must refuse rather than produce a
        // document that can never save or take new text.
        let mut doc = Document::new(4, 3, 0xffff_ffff);
        doc.layers[0].text_objects.push(text_object(u64::MAX - 1));
        doc.next_text_id = u64::MAX - 1;
        assert!(decode_project(&encode_project(&doc)).is_err());
    }

    #[test]
    fn proof_try_encode_accepts_zero_next_id_without_text() {
        // The decoder normalizes a stored 0 counter to 1, so
        // the checked encoder must not refuse a text-free
        // document whose counter is still 0.
        let mut doc = Document::new(4, 3, 0xffff_0000);
        doc.next_text_id = 0;
        let bytes = try_encode_project(&doc).unwrap();
        let back = decode_project(&bytes).unwrap();
        assert_eq!(back.next_text_id, 1);
        assert_eq!(back.flatten().pixels, doc.flatten().pixels);
    }

    #[test]
    fn proof_adjustment_tag_corpus_refuses_or_roundtrips() {
        let params = [
            0.0f32,
            -0.0,
            1.0,
            -1.0,
            0.5,
            2.5,
            255.0,
            256.0,
            1.0e9,
            -1.0e9,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::MIN_POSITIVE,
        ];
        for tag in 0..=255u8 {
            for &p1 in &params {
                for &p2 in &[0.0f32, f32::NAN, -3.0, 9.0] {
                    match adjustment_from_tag(tag, p1, p2) {
                        Ok(Some(adjustment)) => {
                            assert!(tag >= 1 && tag <= 19);
                            assert_eq!(
                                adjustment.sanitized(),
                                adjustment,
                                "tag {tag} p1 {p1} p2 {p2} unsanitized"
                            );
                            // Tag round-trip is a fixed point.
                            let (tag2, q1, q2) = adjustment_to_tag(Some(adjustment));
                            assert_eq!(tag2, tag);
                            assert_eq!(
                                adjustment_from_tag(tag2, q1, q2).unwrap(),
                                Some(adjustment)
                            );
                        }
                        Ok(None) => assert_eq!(tag, 0),
                        // Non-canonical parameters refuse
                        // (proof round 14).
                        Err(_) => {}
                    }
                }
            }
        }
        // Hostile in-memory adjustments encode to their
        // sanitized form and decode back to exactly that.
        for adjustment in [
            Adjustment::Posterize { levels: 0 },
            Adjustment::Posterize { levels: u32::MAX },
            Adjustment::Threshold { level: u32::MAX },
            Adjustment::Pixelate { block: 0 },
            Adjustment::Pixelate { block: u32::MAX },
            Adjustment::Median { radius: u32::MAX },
            Adjustment::GaussianBlur { sigma: f32::NAN },
            Adjustment::AutoLevels {
                clip_fraction: 99.0,
            },
            Adjustment::Vignette {
                strength: f32::NAN,
                feather: f32::INFINITY,
            },
            Adjustment::HueShift { degrees: 725.0 },
            Adjustment::Levels {
                black: 0.9,
                white: 0.1,
            },
            Adjustment::Gamma { gamma: -2.0 },
        ] {
            let (tag, p1, p2) = adjustment_to_tag(Some(adjustment.sanitized()));
            assert_eq!(
                adjustment_from_tag(tag, p1, p2).unwrap(),
                Some(adjustment.sanitized()),
                "{adjustment:?}"
            );
        }
    }

    #[test]
    fn proof_project_seeded_roundtrip() {
        let mut state = 0x5eed_5eed_5eed_5eedu64;
        let adjustments = [
            Adjustment::Invert,
            Adjustment::Blur,
            Adjustment::EdgeDetect,
            Adjustment::Pixelate { block: 5 },
            Adjustment::AutoLevels { clip_fraction: 0.1 },
            Adjustment::GaussianBlur { sigma: 2.25 },
            Adjustment::Median { radius: 3 },
            Adjustment::Vignette {
                strength: 0.4,
                feather: 0.8,
            },
            Adjustment::HueShift { degrees: 33.0 },
            Adjustment::Gamma { gamma: 0.7 },
        ];
        for round in 0..30 {
            let w = (proof_rng(&mut state) % 12 + 1) as u32;
            let h = (proof_rng(&mut state) % 10 + 1) as u32;
            let mut doc = Document::new(w, h, 0);
            for p in &mut doc.layers[0].canvas.pixels {
                *p = proof_rng(&mut state) as u32;
                if *p >> 24 == 0 {
                    *p = 0; // canonical transparent (proof24)
                }
            }
            let extra = (proof_rng(&mut state) % 4) as usize;
            for i in 0..extra {
                if proof_rng(&mut state) % 2 == 0 {
                    doc.add_layer();
                    for p in &mut doc.layers.last_mut().unwrap().canvas.pixels {
                        *p = proof_rng(&mut state) as u32;
                        if *p >> 24 == 0 {
                            *p = 0; // canonical transparent (proof24)
                        }
                    }
                } else {
                    let adjustment =
                        adjustments[(proof_rng(&mut state) as usize) % adjustments.len()];
                    doc.add_adjustment_layer(adjustment);
                }
                let layer = doc.layers.last_mut().unwrap();
                layer.blend = BlendMode::ALL[(proof_rng(&mut state) % 12) as usize];
                layer.opacity = (proof_rng(&mut state) % 1001) as f32 / 1000.0;
                layer.visible = proof_rng(&mut state) % 4 != 0;
                if proof_rng(&mut state) % 3 == 0 {
                    layer.mask = Some((0..w * h).map(|_| proof_rng(&mut state) as u8).collect());
                }
                layer.name = format!("Layer {round}-{i} ü");
            }
            doc.active = (proof_rng(&mut state) as usize) % doc.layers.len();
            let bytes = try_encode_project(&doc).unwrap();
            let back = decode_project(&bytes).unwrap();
            assert_eq!(back.layers.len(), doc.layers.len());
            assert_eq!(back.active, doc.active);
            assert_eq!((back.width, back.height), (w, h));
            for (want, got) in doc.layers.iter().zip(&back.layers) {
                assert_eq!(want.adjustment, got.adjustment);
                assert_eq!(want.blend, got.blend);
                assert_eq!(want.opacity, got.opacity);
                assert_eq!(want.visible, got.visible);
                assert_eq!(want.mask, got.mask);
                assert_eq!(want.canvas.pixels, got.canvas.pixels);
            }
            assert_eq!(back.flatten().pixels, doc.flatten().pixels);
            // Re-encoding the decoded document is byte-stable.
            assert_eq!(try_encode_project(&back).unwrap(), bytes);
        }
    }

    #[test]
    fn proof_project_mutation_corpus_never_panics_and_resaves() {
        // Seeded mutations of a real project (with and without
        // checksum repair): decode either refuses cleanly or
        // yields a document inside every cap that flattens
        // and re-saves. No mutation may panic or produce a
        // false-ready document.
        let mut doc = Document::new(6, 4, 0xff20_4060);
        doc.add_layer();
        doc.layers[1].canvas.clear(0x80ff_0000);
        doc.layers[1].add_mask(128);
        doc.layers[1].text_objects.push(text_object(1));
        doc.next_text_id = 2;
        doc.add_adjustment_layer(Adjustment::GaussianBlur { sigma: 1.5 });
        doc.layers[2].blend = BlendMode::Multiply;
        let original = encode_project(&doc);
        let mut state = 0xc0ff_ee00_1234_5678u64;
        let mut accepted = 0usize;
        for round in 0..600 {
            let mut bytes = original.clone();
            match round % 4 {
                0 => {
                    // Single-byte flip, checksum repaired so
                    // field validation is what decides.
                    let at = (proof_rng(&mut state) as usize) % (bytes.len() - 8);
                    bytes[at] ^= 1u8 << (proof_rng(&mut state) % 8);
                    let body_len = bytes.len() - 8;
                    let sum = fnv1a(&bytes[..body_len]);
                    bytes[body_len..].copy_from_slice(&sum.to_le_bytes());
                }
                1 => {
                    let keep = (proof_rng(&mut state) as usize) % bytes.len();
                    bytes.truncate(keep);
                }
                2 => {
                    bytes.push(proof_rng(&mut state) as u8);
                }
                _ => {
                    // Random word overwrite, checksum repaired.
                    let at = (proof_rng(&mut state) as usize) % (bytes.len() - 12);
                    let word = proof_rng(&mut state) as u32;
                    bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
                    let body_len = bytes.len() - 8;
                    let sum = fnv1a(&bytes[..body_len]);
                    bytes[body_len..].copy_from_slice(&sum.to_le_bytes());
                }
            }
            if let Ok(back) = decode_project(&bytes) {
                accepted += 1;
                assert!(back.width >= 1 && back.width <= MAX_DIM);
                assert!(back.height >= 1 && back.height <= MAX_DIM);
                assert!(!back.layers.is_empty());
                assert!(back.layers.len() <= MAX_LAYERS as usize);
                assert!(back.active < back.layers.len());
                let flat = back.flatten();
                assert_eq!((flat.width, flat.height), (back.width, back.height));
                assert_eq!(flat.pixels.len(), (back.width * back.height) as usize);
                assert!(
                    try_encode_project(&back).is_ok(),
                    "decoded document does not re-save (round {round})"
                );
            }
        }
        assert!(accepted > 0, "corpus never accepted; mutations too strong");
    }
}
