//! TrueType font parsing (std only).
//!
//! Supports TrueType-flavored OpenType fonts (glyf outlines), including
//! individual faces of TrueType Collections (`.ttc` / `.otc`, `ttcf`
//! header) — the packaging Windows and macOS use for their CJK fonts
//! (Microsoft YaHei, Yu Gothic, SimSun, PingFang, ...). Faces of one
//! collection share a single copy of the file bytes. CFF-flavored
//! fonts/faces (`OTTO`, e.g. the CID-keyed faces in Linux's
//! NotoSansCJK `.ttc`) parse through [`crate::cff`]; only CFF2
//! (variable) is rejected with [`FontError::UnsupportedFlavor`].

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

/// A glyph index within a font. Glyph 0 is `.notdef`.
pub type GlyphId = u16;

/// One outline point, in font units, y-axis pointing up.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    pub x: f32,
    pub y: f32,
    /// True for on-curve points, false for quadratic Bézier control points.
    pub on_curve: bool,
}

/// A closed contour of a glyph outline.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Contour {
    pub points: Vec<Point>,
}

/// A glyph outline: a set of closed contours in font units (y up).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Outline {
    pub contours: Vec<Contour>,
}

impl Outline {
    pub fn is_empty(&self) -> bool {
        self.contours.iter().all(|c| c.points.is_empty())
    }

    /// Bounding box `(x_min, y_min, x_max, y_max)` in font units, if non-empty.
    pub fn bounds(&self) -> Option<(f32, f32, f32, f32)> {
        let mut bounds: Option<(f32, f32, f32, f32)> = None;
        for contour in &self.contours {
            for p in &contour.points {
                if !p.x.is_finite() || !p.y.is_finite() {
                    continue;
                }
                bounds = Some(match bounds {
                    None => (p.x, p.y, p.x, p.y),
                    Some((x0, y0, x1, y1)) => (x0.min(p.x), y0.min(p.y), x1.max(p.x), y1.max(p.y)),
                });
            }
        }
        bounds
    }
    pub fn point_count(&self) -> usize {
        self.contours.iter().map(|c| c.points.len()).sum()
    }
    /// Translated copy.
    pub fn translated(&self, dx: f32, dy: f32) -> Outline {
        Outline {
            contours: self
                .contours
                .iter()
                .map(|c| Contour {
                    points: c
                        .points
                        .iter()
                        .map(|p| Point {
                            x: p.x + dx,
                            y: p.y + dy,
                            on_curve: p.on_curve,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
    /// Uniformly scaled copy (around the origin).
    pub fn scaled(&self, factor: f32) -> Outline {
        Outline {
            contours: self
                .contours
                .iter()
                .map(|c| Contour {
                    points: c
                        .points
                        .iter()
                        .map(|p| Point {
                            x: p.x * factor,
                            y: p.y * factor,
                            on_curve: p.on_curve,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FontError {
    /// Data ended before a required structure could be read.
    UnexpectedEof,
    /// Not a TrueType/OpenType font (bad sfnt version).
    BadMagic,
    /// Unsupported flavor (CFF2 variable fonts).
    UnsupportedFlavor,
    /// A required table is missing; payload is the table tag.
    MissingTable(&'static str),
    /// A table is present but internally inconsistent.
    Malformed(&'static str),
}

impl fmt::Display for FontError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FontError::UnexpectedEof => write!(f, "unexpected end of font data"),
            FontError::BadMagic => write!(f, "not a TrueType/OpenType font"),
            FontError::UnsupportedFlavor => {
                write!(f, "unsupported font flavor (CFF2)")
            }
            FontError::MissingTable(tag) => write!(f, "missing required table {tag}"),
            FontError::Malformed(what) => write!(f, "malformed font: {what}"),
        }
    }
}

impl std::error::Error for FontError {}

type Result<T> = std::result::Result<T, FontError>;

/// Big-endian reader over a byte slice with bounds checking.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
    fn u8(&self, off: usize) -> Result<u8> {
        self.data.get(off).copied().ok_or(FontError::UnexpectedEof)
    }
    fn i8(&self, off: usize) -> Result<i8> {
        Ok(self.u8(off)? as i8)
    }
    fn u16(&self, off: usize) -> Result<u16> {
        let b = self
            .data
            .get(off..off + 2)
            .ok_or(FontError::UnexpectedEof)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn i16(&self, off: usize) -> Result<i16> {
        Ok(self.u16(off)? as i16)
    }
    fn u32(&self, off: usize) -> Result<u32> {
        let b = self
            .data
            .get(off..off + 4)
            .ok_or(FontError::UnexpectedEof)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// F2DOT14 fixed-point value.
    fn f2dot14(&self, off: usize) -> Result<f32> {
        Ok(self.i16(off)? as f32 / 16384.0)
    }
}

/// A parsed TrueType font. Owns the font bytes, shared (`Arc`) between
/// faces unpacked from the same collection so a multi-face `.ttc` is
/// held in memory once, not once per face.
pub struct Font {
    data: Arc<Vec<u8>>,
    /// Index of this face within its collection (0 for a plain font).
    face_index: usize,
    tables: HashMap<[u8; 4], (usize, usize)>, // tag -> (offset, length)
    units_per_em: u16,
    num_glyphs: u16,
    index_to_loc_format: i16,
    num_h_metrics: u16,
    ascender: i16,
    descender: i16,
    line_gap: i16,
    /// Offset of the chosen cmap subtable.
    cmap_offset: usize,
    cmap_format: u16,
    /// Parsed CFF table when outlines are Type 2 charstrings
    /// instead of `glyf` (offsets relative to the table start).
    cff: Option<crate::cff::Cff>,
}

/// Face offsets of a TrueType Collection (`ttcf`), or `None` when the
/// bytes are a plain single font. Validates the header: version 1.x/2.x,
/// a sane face count, and every offset pointing inside the file.
/// Table offsets inside a collection are absolute (from the start of
/// the file), and faces commonly share tables, so a face parses
/// exactly like a plain font once its directory offset is known.
fn collection_offsets(bytes: &[u8]) -> Result<Option<Vec<usize>>> {
    let r = Reader::new(bytes);
    if bytes.len() < 4 || &bytes[..4] != b"ttcf" {
        return Ok(None);
    }
    let major = r.u16(4)?;
    if major != 1 && major != 2 {
        return Err(FontError::Malformed("unsupported ttcf version"));
    }
    let num_fonts = r.u32(8)? as usize;
    // Real collections hold a handful of faces (Noto CJK: 10); the cap
    // keeps a corrupt count from forcing a huge allocation.
    if num_fonts == 0 || num_fonts > 256 {
        return Err(FontError::Malformed("implausible ttcf face count"));
    }
    let mut offsets = Vec::with_capacity(num_fonts);
    for i in 0..num_fonts {
        let offset = r.u32(12 + i * 4)? as usize;
        // Each offset must leave room for an sfnt offset table.
        if offset.checked_add(12).map_or(true, |end| end > bytes.len()) {
            return Err(FontError::Malformed("ttcf face offset past end of file"));
        }
        offsets.push(offset);
    }
    Ok(Some(offsets))
}

impl Font {
    /// Parse a TrueType font from raw bytes (`.ttf`, TrueType-flavored
    /// `.otf`, or a `.ttc` collection). For a collection this loads the
    /// first face that parses; use [`Font::load_face`] /
    /// [`Font::load_faces`] to address faces explicitly.
    pub fn load(bytes: Vec<u8>) -> Result<Font> {
        let data = Arc::new(bytes);
        match collection_offsets(&data)? {
            None => Self::parse(data, 0, 0),
            Some(offsets) => {
                let mut last_err = FontError::Malformed("empty ttcf collection");
                for (index, &offset) in offsets.iter().enumerate() {
                    match Self::parse(Arc::clone(&data), offset, index) {
                        Ok(font) => return Ok(font),
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }
        }
    }

    /// Number of faces in the font bytes: the `ttcf` face count for a
    /// collection, 1 for a plain font. Errors only on a malformed
    /// collection header; individual faces may still fail to parse
    /// (e.g. CFF faces).
    pub fn face_count(bytes: &[u8]) -> Result<usize> {
        Ok(collection_offsets(bytes)?.map_or(1, |offsets| offsets.len()))
    }

    /// Parse face `index` of a collection (index 0 for a plain font).
    /// Strict: a corrupt face errors even if siblings parse.
    pub fn load_face(bytes: Vec<u8>, index: usize) -> Result<Font> {
        let data = Arc::new(bytes);
        match collection_offsets(&data)? {
            None if index == 0 => Self::parse(data, 0, 0),
            None => Err(FontError::Malformed("face index out of range")),
            Some(offsets) => {
                let &offset = offsets
                    .get(index)
                    .ok_or(FontError::Malformed("face index out of range"))?;
                Self::parse(data, offset, index)
            }
        }
    }

    /// Parse every loadable face of a collection (one face for a plain
    /// font), skipping corrupt faces and duplicate directory
    /// offsets. All returned faces share one copy of the file bytes;
    /// each keeps its collection index in [`Font::face_index`].
    pub fn load_faces(bytes: Vec<u8>) -> Vec<Font> {
        let data = Arc::new(bytes);
        let offsets = match collection_offsets(&data) {
            Ok(Some(offsets)) => offsets,
            Ok(None) => vec![0],
            Err(_) => return Vec::new(),
        };
        let mut seen = std::collections::HashSet::new();
        let mut faces = Vec::new();
        for (index, offset) in offsets.into_iter().enumerate() {
            if !seen.insert(offset) {
                continue;
            }
            if let Ok(font) = Self::parse(Arc::clone(&data), offset, index) {
                faces.push(font);
            }
        }
        faces
    }

    /// Index of this face within its collection (0 for a plain font).
    pub fn face_index(&self) -> usize {
        self.face_index
    }

    /// Parse the sfnt directory at `base` (0 for a plain font, the
    /// face's directory offset inside a collection). Table record
    /// offsets are absolute from the start of `data` in both cases.
    fn parse(data: Arc<Vec<u8>>, base: usize, face_index: usize) -> Result<Font> {
        let r = Reader::new(&data);
        let sfnt_version = r.u32(base)?;
        match sfnt_version {
            0x0001_0000 | 0x7472_7565 /* 'true' */ | 0x7479_7031 /* 'typ1' */
            | 0x4F54_544F /* 'OTTO' (CFF outlines) */ => {}
            _ => return Err(FontError::BadMagic),
        }
        let num_tables = r.u16(base + 4)? as usize;
        if num_tables > 512 {
            return Err(FontError::Malformed("implausible table count"));
        }
        let mut tables = HashMap::new();
        for i in 0..num_tables {
            let rec = base + 12 + i * 16;
            let tag = [r.u8(rec)?, r.u8(rec + 1)?, r.u8(rec + 2)?, r.u8(rec + 3)?];
            let offset = r.u32(rec + 8)? as usize;
            let length = r.u32(rec + 12)? as usize;
            if offset
                .checked_add(length)
                .map_or(true, |end| end > data.len())
            {
                return Err(FontError::Malformed("table extends past end of file"));
            }
            // Duplicate tags: first record wins (later duplicates in
            // hostile fonts must not redirect required tables).
            tables.entry(tag).or_insert((offset, length));
        }
        let table = |tag: &'static str| -> Result<(usize, usize)> {
            let key: [u8; 4] = tag.as_bytes().try_into().unwrap();
            tables
                .get(&key)
                .copied()
                .ok_or(FontError::MissingTable(tag))
        };

        // Required tables must be at least their spec minimum size;
        // otherwise field reads spill into neighbouring tables.
        let require_len = |tag: &'static str, min: usize| -> Result<(usize, usize)> {
            let (off, len) = table(tag)?;
            if len < min {
                return Err(FontError::Malformed("required table too short"));
            }
            Ok((off, len))
        };
        let (head, _) = require_len("head", 54)?;
        let units_per_em = r.u16(head + 18)?;
        if units_per_em == 0 {
            return Err(FontError::Malformed("unitsPerEm is zero"));
        }
        let index_to_loc_format = r.i16(head + 50)?;
        if index_to_loc_format != 0 && index_to_loc_format != 1 {
            return Err(FontError::Malformed("indexToLocFormat not 0/1"));
        }

        let (hhea, _) = require_len("hhea", 36)?;
        let ascender = r.i16(hhea + 4)?;
        let descender = r.i16(hhea + 6)?;
        let line_gap = r.i16(hhea + 8)?;
        let num_h_metrics = r.u16(hhea + 34)?;

        let (maxp, _) = require_len("maxp", 6)?;
        let num_glyphs = r.u16(maxp + 4)?;
        if num_glyphs == 0 {
            return Err(FontError::Malformed("numGlyphs is zero"));
        }
        if num_h_metrics == 0 || num_h_metrics > num_glyphs {
            return Err(FontError::Malformed("numberOfHMetrics out of range"));
        }

        // Validate presence of tables we rely on later. Color-bitmap fonts
        // (CBDT/CBLC, e.g. Noto Color Emoji) have no glyf outlines; they
        // still load for cmap/advance/fallback purposes and rasterize to
        // empty until CBDT decoding lands.
        require_len("hmtx", num_h_metrics as usize * 4)?;
        // Outlines come from glyf, CFF charstrings, or (color emoji)
        // CBDT bitmaps. A font with none of them cannot render.
        let cff = if tables.contains_key(b"glyf") || tables.contains_key(b"CBDT") {
            if tables.contains_key(b"glyf") {
                // glyf without loca is unusable; a CBDT font that
                // also carries a stray glyf table still loads for
                // cmap/advance, outlines empty.
                if tables.contains_key(b"loca") || !tables.contains_key(b"CBDT") {
                    let entry = if index_to_loc_format == 0 { 2 } else { 4 };
                    require_len("loca", (num_glyphs as usize + 1) * entry)?;
                }
            }
            None
        } else if let Some(&(off, len)) = tables.get(b"CFF ") {
            Some(crate::cff::Cff::parse(&data[off..off + len])?)
        } else {
            return Err(FontError::MissingTable("glyf/CFF"));
        };
        let (cmap, cmap_len) = require_len("cmap", 4)?;
        let (cmap_offset, cmap_format) = choose_cmap(&r, cmap, cmap_len)?;

        Ok(Font {
            data,
            face_index,
            tables,
            units_per_em,
            num_glyphs,
            index_to_loc_format,
            num_h_metrics,
            ascender,
            descender,
            line_gap,
            cmap_offset,
            cmap_format,
            cff,
        })
    }

    pub fn units_per_em(&self) -> u16 {
        self.units_per_em
    }
    pub fn num_glyphs(&self) -> u16 {
        self.num_glyphs
    }
    /// Typographic ascender in font units.
    pub fn ascender(&self) -> i16 {
        self.ascender
    }
    /// Typographic descender in font units (negative).
    pub fn descender(&self) -> i16 {
        self.descender
    }
    pub fn line_gap(&self) -> i16 {
        self.line_gap
    }

    /// True if the font carries the given table (e.g. `b"fvar"`, `b"CBDT"`).
    pub fn has_table(&self, tag: &[u8; 4]) -> bool {
        self.tables.contains_key(tag)
    }

    /// True for color-bitmap fonts (CBDT/CBLC) with no glyf outlines.
    pub fn is_color_bitmap(&self) -> bool {
        self.has_table(b"CBDT")
    }

    /// Raw bytes of a table by tag (GSUB/GPOS/kern for the shaping layer).
    pub(crate) fn table_data(&self, tag: &[u8; 4]) -> Option<&[u8]> {
        let (off, len) = self.tables.get(tag).copied()?;
        self.data.get(off..off + len)
    }

    fn table_offset(&self, tag: &[u8; 4]) -> usize {
        self.tables.get(tag).map(|t| t.0).unwrap_or(0)
    }

    /// Map a character to a glyph id. Returns 0 (`.notdef`) when unmapped.
    pub fn glyph_id(&self, ch: char) -> GlyphId {
        let r = Reader::new(&self.data);
        let cp = ch as u32;
        let gid = match self.cmap_format {
            4 => cmap_format4(&r, self.cmap_offset, cp),
            12 => cmap_format12(&r, self.cmap_offset, cp),
            _ => None,
        };
        match gid {
            Some(g) if g < self.num_glyphs => g,
            _ => 0,
        }
    }

    /// True if `ch` maps to a real (non-.notdef) glyph.
    pub fn has_glyph(&self, ch: char) -> bool {
        self.glyph_id(ch) != 0
    }

    /// Code-point ranges covered by the chosen cmap subtable, sorted and
    /// merged. Used by the fallback layer to pick a font without probing
    /// every character. Format 4 segments whose glyphs are all .notdef
    /// may over-report slightly; `has_glyph` is the exact check.
    pub fn coverage(&self) -> Vec<(u32, u32)> {
        let r = Reader::new(&self.data);
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        match self.cmap_format {
            4 => {
                let sub = self.cmap_offset;
                if let Ok(seg2) = r.u16(sub + 6) {
                    let seg_count = (seg2 / 2) as usize;
                    let length = r.u16(sub + 2).unwrap_or(0) as usize;
                    if seg2 % 2 != 0 || length < 16 + seg_count * 8 {
                        return Vec::new();
                    }
                    let end_codes = sub + 14;
                    let start_codes = end_codes + 2 * seg_count + 2;
                    for seg in 0..seg_count {
                        if let (Ok(end), Ok(start)) =
                            (r.u16(end_codes + seg * 2), r.u16(start_codes + seg * 2))
                        {
                            if start <= end && end != 0xFFFF {
                                push_coverage(&mut ranges, start as u32, end as u32);
                            }
                        }
                    }
                }
            }
            12 => {
                let sub = self.cmap_offset;
                if let Ok(num) = r.u32(sub + 12) {
                    // Bound by bytes actually present: a hostile
                    // group count must not loop billions of times.
                    let declared = r.u32(sub + 4).unwrap_or(0) as usize;
                    let present = declared.saturating_sub(16) / 12;
                    let num = (num as usize).min(present).min(1_000_000);
                    for i in 0..num {
                        let rec = sub + 16 + i * 12;
                        if let (Ok(start), Ok(end)) = (r.u32(rec), r.u32(rec + 4)) {
                            if start <= end && end <= 0x10FFFF {
                                push_coverage(&mut ranges, start, end);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (s, e) in ranges {
            match merged.last_mut() {
                Some(last) if s <= last.1.saturating_add(1) => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        merged
    }

    /// A `name` table string by name ID (1 = family, 2 = subfamily,
    /// 4 = full name, 6 = PostScript name, 16/17 = typographic family/
    /// subfamily, 256+ = variation axes/instances). Prefers Windows
    /// UTF-16BE English, then Unicode, then Mac Roman (ASCII subset).
    pub fn name_string(&self, name_id: u16) -> Option<String> {
        let name = self.table_data(b"name")?;
        let r = Reader::new(name);
        let count = r.u16(2).ok()? as usize;
        let storage = r.u16(4).ok()? as usize;
        let mut best: Option<(u32, String)> = None;
        for i in 0..count.min(4096) {
            let rec = 6 + i * 12;
            // One malformed record must not poison the whole table.
            let (Ok(platform), Ok(encoding), Ok(language), Ok(id), Ok(len), Ok(off)) = (
                r.u16(rec),
                r.u16(rec + 2),
                r.u16(rec + 4),
                r.u16(rec + 6),
                r.u16(rec + 8).map(|v| v as usize),
                r.u16(rec + 10).map(|v| v as usize),
            ) else {
                continue;
            };
            if id != name_id {
                continue;
            }
            let Some(bytes) = storage
                .checked_add(off)
                .and_then(|start| name.get(start..start + len))
            else {
                continue;
            };
            let (score, text) = match (platform, encoding) {
                (3, 10) | (3, 1) | (0, _) => {
                    // Odd byte count or a lone surrogate is a
                    // malformed record, not a lossy FFFD identity.
                    if bytes.len() % 2 != 0 {
                        continue;
                    }
                    let units: Vec<u16> = bytes
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                    let Ok(text) = String::from_utf16(&units) else {
                        continue;
                    };
                    let score = if platform == 3 && language == 0x0409 {
                        30
                    } else if platform == 3 {
                        20
                    } else {
                        10
                    };
                    (score, text)
                }
                (1, 0) => (5, bytes.iter().map(|&b| mac_roman_char(b)).collect()),
                _ => continue,
            };
            // Interior control/format characters are display
            // forgery in a family/full/PostScript name.
            if text
                .trim_matches('\0')
                .trim()
                .chars()
                .any(|c| c.is_control() || is_format_char(c))
            {
                continue;
            }
            if best.as_ref().map_or(true, |(s, _)| score > *s) {
                best = Some((score, text));
            }
        }
        best.map(|(_, t)| t.trim_matches('\0').trim().to_string())
            .filter(|t| !t.is_empty())
    }

    /// Typographic family name (name ID 16, falling back to 1).
    pub fn family_name(&self) -> Option<String> {
        self.name_string(16).or_else(|| self.name_string(1))
    }

    /// Full font name (name ID 4).
    pub fn full_name(&self) -> Option<String> {
        self.name_string(4)
    }
    pub fn subfamily_name(&self) -> Option<String> {
        self.name_string(17).or_else(|| self.name_string(2))
    }
    pub fn postscript_name(&self) -> Option<String> {
        self.name_string(6)
    }
    /// Sorted table tags present in this face.
    pub fn table_tags(&self) -> Vec<[u8; 4]> {
        let mut tags: Vec<[u8; 4]> = self.tables.keys().copied().collect();
        tags.sort_unstable();
        tags
    }
    /// OS/2 usWeightClass (typically 100..=900), if present and sane.
    pub fn weight_class(&self) -> Option<u16> {
        let os2 = self.table_data(b"OS/2")?;
        let w = Reader::new(os2).u16(4).ok()?;
        (1..=1000).contains(&w).then_some(w)
    }
    pub fn is_bold(&self) -> bool {
        // Any of: OS/2 fsSelection bit 5, weight class >= 700, or a
        // "Bold" subfamily token (fonts in the wild set only some).
        let sel_bold = self
            .table_data(b"OS/2")
            .and_then(|os2| Reader::new(os2).u16(62).ok())
            .map_or(false, |sel| sel & 0x20 != 0);
        sel_bold
            || self.weight_class().map_or(false, |w| w >= 700)
            || self.subfamily_name().map_or(false, |n| {
                n.to_lowercase()
                    .split(|c: char| !c.is_alphanumeric())
                    .any(|t| t == "bold")
            })
    }
    pub fn is_italic(&self) -> bool {
        let sel_italic = self
            .table_data(b"OS/2")
            .and_then(|os2| Reader::new(os2).u16(62).ok())
            .map_or(false, |sel| sel & 0x01 != 0);
        sel_italic
            || self.subfamily_name().map_or(false, |n| {
                let n = n.to_lowercase();
                n.contains("italic") || n.contains("oblique")
            })
    }
    /// post.isFixedPitch.
    pub fn is_monospace(&self) -> bool {
        self.table_data(b"post")
            .and_then(|post| Reader::new(post).u32(12).ok())
            .map_or(false, |v| v != 0)
    }
    /// Line height (ascender - descender + line gap), font units.
    pub fn line_height(&self) -> i32 {
        self.ascender as i32 - self.descender as i32 + self.line_gap as i32
    }
    /// Coverage test without probing glyph mapping.
    pub fn covers(&self, ch: char) -> bool {
        self.has_glyph(ch)
    }

    /// Horizontal advance width of a glyph, in font units.
    pub fn advance(&self, glyph: GlyphId) -> f32 {
        if glyph >= self.num_glyphs {
            return 0.0;
        }
        let r = Reader::new(&self.data);
        let hmtx = self.table_offset(b"hmtx");
        let idx = (glyph.min(self.num_h_metrics.saturating_sub(1))) as usize;
        r.u16(hmtx + idx * 4).unwrap_or(0) as f32
    }

    /// Horizontal advance width of a glyph at `pixel_size` (em size in px).
    pub fn advance_px(&self, glyph: GlyphId, pixel_size: f32) -> f32 {
        if !pixel_size.is_finite() || pixel_size <= 0.0 {
            return 0.0;
        }
        self.advance(glyph) * pixel_size / self.units_per_em as f32
    }

    /// Left side bearing of a glyph, in font units.
    pub fn left_side_bearing(&self, glyph: GlyphId) -> f32 {
        if glyph >= self.num_glyphs {
            return 0.0;
        }
        let r = Reader::new(&self.data);
        let hmtx = self.table_offset(b"hmtx");
        if glyph < self.num_h_metrics {
            r.i16(hmtx + glyph as usize * 4 + 2).unwrap_or(0) as f32
        } else {
            let extra = (glyph - self.num_h_metrics) as usize;
            let base = hmtx + self.num_h_metrics as usize * 4;
            r.i16(base + extra * 2).unwrap_or(0) as f32
        }
    }

    /// Width of a string at `pixel_size`, summing glyph advances.
    /// (Kerning and complex-script shaping belong to the shaping layer.)
    pub fn measure(&self, text: &str, pixel_size: f32) -> f32 {
        if !pixel_size.is_finite() || pixel_size <= 0.0 {
            return 0.0;
        }
        let scale = pixel_size / self.units_per_em as f32;
        text.chars()
            .map(|c| self.advance(self.glyph_id(c)) * scale)
            .sum()
    }

    fn glyph_range(&self, glyph: GlyphId) -> Option<(usize, usize)> {
        if glyph >= self.num_glyphs
            || !self.tables.contains_key(b"glyf")
            || !self.tables.contains_key(b"loca")
        {
            return None;
        }
        let r = Reader::new(&self.data);
        let loca = self.table_offset(b"loca");
        let glyf = self.table_offset(b"glyf");
        let (start, end) = if self.index_to_loc_format == 0 {
            (
                r.u16(loca + glyph as usize * 2).ok()? as usize * 2,
                r.u16(loca + (glyph as usize + 1) * 2).ok()? as usize * 2,
            )
        } else {
            (
                r.u32(loca + glyph as usize * 4).ok()? as usize,
                r.u32(loca + (glyph as usize + 1) * 4).ok()? as usize,
            )
        };
        if start >= end {
            return None; // empty glyph (e.g. space)
        }
        let glyf_len = self.tables.get(b"glyf").map(|t| t.1).unwrap_or(0);
        if end > glyf_len {
            return None;
        }
        Some((glyf + start, glyf + end))
    }

    /// The outline of a glyph in font units (y up), resolving composites.
    /// Empty glyphs (space, unmapped) return an empty outline.
    pub fn outline(&self, glyph: GlyphId) -> Outline {
        if let Some(cff) = &self.cff {
            let (off, len) = self.tables[b"CFF "];
            return cff.outline(&self.data[off..off + len], glyph);
        }
        let mut outline = Outline::default();
        // Visit budget: depth+branching caps alone still allow
        // 256^8 empty-component visits in a hostile composite tree.
        let mut budget = 4096usize;
        self.outline_into(glyph, 0, &mut outline, &mut budget);
        outline
    }

    /// True when outlines are CFF Type 2 charstrings (`.otf`,
    /// CID-keyed CJK faces) rather than TrueType `glyf`.
    pub fn is_cff(&self) -> bool {
        self.cff.is_some()
    }

    fn outline_into(&self, glyph: GlyphId, depth: u32, out: &mut Outline, budget: &mut usize) {
        if depth > 8 || *budget == 0 || out.point_count() > 65_536 || out.contours.len() > 4096 {
            return; // composite cycles / explosion in corrupt fonts
        }
        *budget -= 1;
        let Some((start, end)) = self.glyph_range(glyph) else {
            return;
        };
        if end - start < 10 {
            return; // glyph header does not fit its loca range
        }
        let r = Reader::new(&self.data);
        let Ok(num_contours) = r.i16(start) else {
            return;
        };
        if num_contours >= 0 {
            if let Some(contours) = parse_simple_glyph(&r, start, end, num_contours as usize) {
                out.contours.extend(contours);
            }
        } else {
            // Composite glyph: sequence of component records.
            let mut off = start + 10;
            let mut components = 0usize;
            loop {
                components += 1;
                if components > 256 || off + 4 > end || out.point_count() > 65_536 {
                    return;
                }
                let (Ok(flags), Ok(component)) = (r.u16(off), r.u16(off + 2)) else {
                    return;
                };
                off += 4;
                let (arg1, arg2);
                if flags & 0x0001 != 0 {
                    // ARG_1_AND_2_ARE_WORDS
                    arg1 = r.i16(off).unwrap_or(0) as i32;
                    arg2 = r.i16(off + 2).unwrap_or(0) as i32;
                    off += 4;
                } else {
                    arg1 = r.i8(off).unwrap_or(0) as i32;
                    arg2 = r.i8(off + 1).unwrap_or(0) as i32;
                    off += 2;
                }
                // ARGS_ARE_XY_VALUES: args are offsets. Point-matching
                // (args are point indices) is rare; treat offset as zero.
                let (dx, dy) = if flags & 0x0002 != 0 {
                    (arg1 as f32, arg2 as f32)
                } else {
                    (0.0, 0.0)
                };
                let (mut xs, mut ys, mut s01, mut s10) = (1.0f32, 1.0f32, 0.0f32, 0.0f32);
                if flags & 0x0008 != 0 {
                    // WE_HAVE_A_SCALE
                    let s = r.f2dot14(off).unwrap_or(1.0);
                    xs = s;
                    ys = s;
                    off += 2;
                } else if flags & 0x0040 != 0 {
                    // WE_HAVE_AN_X_AND_Y_SCALE
                    xs = r.f2dot14(off).unwrap_or(1.0);
                    ys = r.f2dot14(off + 2).unwrap_or(1.0);
                    off += 4;
                } else if flags & 0x0080 != 0 {
                    // WE_HAVE_A_TWO_BY_TWO
                    xs = r.f2dot14(off).unwrap_or(1.0);
                    s01 = r.f2dot14(off + 2).unwrap_or(0.0);
                    s10 = r.f2dot14(off + 4).unwrap_or(0.0);
                    ys = r.f2dot14(off + 6).unwrap_or(1.0);
                    off += 8;
                }

                let mut sub = Outline::default();
                self.outline_into(component, depth + 1, &mut sub, budget);
                for contour in sub.contours {
                    let points = contour
                        .points
                        .into_iter()
                        .map(|p| Point {
                            x: p.x * xs + p.y * s01 + dx,
                            y: p.x * s10 + p.y * ys + dy,
                            on_curve: p.on_curve,
                        })
                        .collect();
                    out.contours.push(Contour { points });
                }

                if flags & 0x0020 == 0 {
                    break; // no MORE_COMPONENTS
                }
            }
        }
    }
}

fn parse_simple_glyph(
    r: &Reader,
    start: usize,
    end: usize,
    num_contours: usize,
) -> Option<Vec<Contour>> {
    if num_contours == 0 {
        return Some(Vec::new());
    }
    if num_contours > 8192 || start + 10 + num_contours * 2 + 2 > end {
        return None;
    }
    let mut off = start + 10;
    let mut end_points = Vec::with_capacity(num_contours);
    for _ in 0..num_contours {
        end_points.push(r.u16(off).ok()? as usize);
        off += 2;
    }
    // End points must be non-decreasing and total bounded.
    if end_points.windows(2).any(|w| w[1] < w[0]) {
        return None;
    }
    let total_points = end_points.last().copied()? + 1;
    if total_points > 65_536 {
        return None;
    }
    let instruction_len = r.u16(off).ok()? as usize;
    off += 2 + instruction_len;
    if off > end {
        return None;
    }

    // Flags, with repeat expansion.
    let mut flags = Vec::with_capacity(total_points);
    while flags.len() < total_points {
        let flag = r.u8(off).ok()?;
        off += 1;
        flags.push(flag);
        if flag & 0x08 != 0 {
            let repeat = r.u8(off).ok()? as usize;
            off += 1;
            for _ in 0..repeat {
                flags.push(flag);
            }
        }
    }
    flags.truncate(total_points);

    // X coordinates (delta encoded).
    let mut xs = Vec::with_capacity(total_points);
    let mut x: i32 = 0;
    for &flag in &flags {
        if flag & 0x02 != 0 {
            let dx = r.u8(off).ok()? as i32;
            off += 1;
            x += if flag & 0x10 != 0 { dx } else { -dx };
        } else if flag & 0x10 == 0 {
            x += r.i16(off).ok()? as i32;
            off += 2;
        }
        xs.push(x);
    }
    // Y coordinates.
    let mut ys = Vec::with_capacity(total_points);
    let mut y: i32 = 0;
    for &flag in &flags {
        if flag & 0x04 != 0 {
            let dy = r.u8(off).ok()? as i32;
            off += 1;
            y += if flag & 0x20 != 0 { dy } else { -dy };
        } else if flag & 0x20 == 0 {
            y += r.i16(off).ok()? as i32;
            off += 2;
        }
        ys.push(y);
    }

    if off > end {
        return None; // flags/coords spilled past this glyph's range
    }
    let mut contours = Vec::with_capacity(num_contours);
    let mut first = 0usize;
    for &last in &end_points {
        let points = (first..=last)
            .map(|i| Point {
                x: xs[i] as f32,
                y: ys[i] as f32,
                on_curve: flags[i] & 0x01 != 0,
            })
            .collect();
        contours.push(Contour { points });
        first = last + 1;
    }
    Some(contours)
}

/// Mac OS Roman byte -> char (high half; ASCII is identity).
fn mac_roman_char(b: u8) -> char {
    const HIGH: [char; 128] = [
        '\u{00C4}', '\u{00C5}', '\u{00C7}', '\u{00C9}', '\u{00D1}', '\u{00D6}', '\u{00DC}',
        '\u{00E1}', '\u{00E0}', '\u{00E2}', '\u{00E4}', '\u{00E3}', '\u{00E5}', '\u{00E7}',
        '\u{00E9}', '\u{00E8}', '\u{00EA}', '\u{00EB}', '\u{00ED}', '\u{00EC}', '\u{00EE}',
        '\u{00EF}', '\u{00F1}', '\u{00F3}', '\u{00F2}', '\u{00F4}', '\u{00F6}', '\u{00F5}',
        '\u{00FA}', '\u{00F9}', '\u{00FB}', '\u{00FC}', '\u{2020}', '\u{00B0}', '\u{00A2}',
        '\u{00A3}', '\u{00A7}', '\u{2022}', '\u{00B6}', '\u{00DF}', '\u{00AE}', '\u{00A9}',
        '\u{2122}', '\u{00B4}', '\u{00A8}', '\u{2260}', '\u{00C6}', '\u{00D8}', '\u{221E}',
        '\u{00B1}', '\u{2264}', '\u{2265}', '\u{00A5}', '\u{00B5}', '\u{2202}', '\u{2211}',
        '\u{220F}', '\u{03C0}', '\u{222B}', '\u{00AA}', '\u{00BA}', '\u{03A9}', '\u{00E6}',
        '\u{00F8}', '\u{00BF}', '\u{00A1}', '\u{00AC}', '\u{221A}', '\u{0192}', '\u{2248}',
        '\u{2206}', '\u{00AB}', '\u{00BB}', '\u{2026}', '\u{00A0}', '\u{00C0}', '\u{00C3}',
        '\u{00D5}', '\u{0152}', '\u{0153}', '\u{2013}', '\u{2014}', '\u{201C}', '\u{201D}',
        '\u{2018}', '\u{2019}', '\u{00F7}', '\u{25CA}', '\u{00FF}', '\u{0178}', '\u{2044}',
        '\u{20AC}', '\u{2039}', '\u{203A}', '\u{FB01}', '\u{FB02}', '\u{2021}', '\u{00B7}',
        '\u{201A}', '\u{201E}', '\u{2030}', '\u{00C2}', '\u{00CA}', '\u{00C1}', '\u{00CB}',
        '\u{00C8}', '\u{00CD}', '\u{00CE}', '\u{00CF}', '\u{00CC}', '\u{00D3}', '\u{00D4}',
        '\u{F8FF}', '\u{00D2}', '\u{00DA}', '\u{00DB}', '\u{00D9}', '\u{0131}', '\u{02C6}',
        '\u{02DC}', '\u{00AF}', '\u{02D8}', '\u{02D9}', '\u{02DA}', '\u{00B8}', '\u{02DD}',
        '\u{02DB}', '\u{02C7}',
    ];
    if b < 0x80 {
        b as char
    } else {
        HIGH[(b - 0x80) as usize]
    }
}

/// Pick the best cmap subtable: prefer format 12 (full Unicode), then
/// format 4 (BMP). Returns (absolute offset, format).
fn choose_cmap(r: &Reader, cmap: usize, cmap_len: usize) -> Result<(usize, u16)> {
    let num = r.u16(cmap + 2)? as usize;
    if num > 256 || 4 + num * 8 > cmap_len {
        return Err(FontError::Malformed("cmap encoding records out of range"));
    }
    let mut best: Option<(u32, usize, u16)> = None; // (score, offset, format)
    for i in 0..num {
        let rec = cmap + 4 + i * 8;
        let platform = r.u16(rec)?;
        let encoding = r.u16(rec + 2)?;
        let rel = r.u32(rec + 4)? as usize;
        // Subtable must live inside the cmap table and declare a
        // length that also fits (format 4: u16 length, 12: u32).
        if rel + 2 > cmap_len {
            continue;
        }
        let offset = cmap + rel;
        let format = r.u16(offset)?;
        let declared = match format {
            4 => r.u16(offset + 2).map(|v| v as usize).unwrap_or(0),
            12 => r.u32(offset + 4).map(|v| v as usize).unwrap_or(0),
            _ => 0,
        };
        if (format == 4 || format == 12) && (declared < 14 || rel + declared > cmap_len) {
            continue;
        }
        if format != 4 && format != 12 {
            continue;
        }
        // Score: Unicode platform/encodings and format 12 preferred.
        let mut score = 0u32;
        if platform == 3 && encoding == 10 {
            score += 40;
        } else if platform == 0 {
            score += 30;
        } else if platform == 3 && encoding == 1 {
            score += 20;
        }
        if format == 12 {
            score += 10;
        }
        if best.map_or(true, |(s, _, _)| score > s) {
            best = Some((score, offset, format));
        }
    }
    best.map(|(_, off, fmt)| (off, fmt))
        .ok_or(FontError::Malformed("no format 4 or 12 cmap subtable"))
}

/// Push a coverage range, splitting out the surrogate block
/// (U+D800..=U+DFFF are not characters a font can cover).
fn push_coverage(ranges: &mut Vec<(u32, u32)>, start: u32, end: u32) {
    if start < 0xD800 {
        ranges.push((start, end.min(0xD7FF)));
    }
    if end > 0xDFFF {
        ranges.push((start.max(0xE000), end));
    }
}

fn is_format_char(c: char) -> bool {
    // Canonical extended set (proof93/94/95 parity): the narrower
    // list let Mongolian separators, Hangul fillers, deprecated
    // formats, tag chars and variation-selector supplement spoof
    // an identity past this check.
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

fn cmap_format4(r: &Reader, sub: usize, cp: u32) -> Option<GlyphId> {
    if cp > 0xFFFF {
        return None;
    }
    let cp = cp as u16;
    let seg_count_x2 = r.u16(sub + 6).ok()?;
    if seg_count_x2 % 2 != 0 {
        return None;
    }
    let seg_count = (seg_count_x2 / 2) as usize;
    // Arrays need 16 + 8*segCount bytes inside the subtable length.
    let length = r.u16(sub + 2).ok()? as usize;
    if length < 16 + seg_count * 8 {
        return None;
    }
    let end_codes = sub + 14;
    let start_codes = end_codes + 2 * seg_count + 2;
    let id_deltas = start_codes + 2 * seg_count;
    let id_range_offsets = id_deltas + 2 * seg_count;

    for seg in 0..seg_count {
        let end = r.u16(end_codes + seg * 2).ok()?;
        if cp > end {
            continue;
        }
        let start = r.u16(start_codes + seg * 2).ok()?;
        if cp < start {
            return None;
        }
        let delta = r.i16(id_deltas + seg * 2).ok()?;
        let range_offset = r.u16(id_range_offsets + seg * 2).ok()?;
        if range_offset == 0 {
            return Some(cp.wrapping_add(delta as u16));
        }
        let glyph_index_addr =
            id_range_offsets + seg * 2 + range_offset as usize + (cp - start) as usize * 2;
        if glyph_index_addr + 2 > sub + length {
            return None;
        }
        let gid = r.u16(glyph_index_addr).ok()?;
        if gid == 0 {
            return None;
        }
        return Some(gid.wrapping_add(delta as u16));
    }
    None
}

fn cmap_format12(r: &Reader, sub: usize, cp: u32) -> Option<GlyphId> {
    let declared = r.u32(sub + 4).ok()? as usize;
    if declared < 16 {
        return None;
    }
    let num_groups = (r.u32(sub + 12).ok()? as usize).min((declared - 16) / 12);
    let groups = sub + 16;
    // Binary search over groups sorted by start code point.
    let (mut lo, mut hi) = (0usize, num_groups);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let rec = groups + mid * 12;
        let start = r.u32(rec).ok()?;
        let end = r.u32(rec + 4).ok()?;
        if cp < start {
            hi = mid;
        } else if cp > end {
            lo = mid + 1;
        } else {
            let base = r.u32(rec + 8).ok()?;
            let gid = base.checked_add(cp - start)?;
            return u16::try_from(gid).ok();
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod ttc_tests {
    use super::*;

    /// One face of a synthetic collection for tests.
    pub(crate) enum FaceSpec<'a> {
        /// A whole plain font embedded in the collection, its table
        /// record offsets relocated to absolute file offsets.
        Embed(&'a [u8]),
        /// Raw bytes at the face offset (e.g. an `OTTO` CFF stub).
        Raw(&'a [u8]),
        /// A second directory whose records point at the tables of
        /// face N — how real collections share tables between faces.
        SharedDir(usize),
    }

    fn num_tables(font: &[u8]) -> usize {
        u16::from_be_bytes([font[4], font[5]]) as usize
    }

    /// Build a `ttcf` v1.0 collection from face specs.
    pub(crate) fn build_ttc(specs: &[FaceSpec]) -> Vec<u8> {
        let header = 12 + 4 * specs.len();
        let mut offsets = Vec::with_capacity(specs.len());
        let mut cursor = header;
        for spec in specs {
            cursor = (cursor + 3) & !3;
            offsets.push(cursor);
            cursor += match spec {
                FaceSpec::Embed(font) | FaceSpec::Raw(font) => font.len(),
                FaceSpec::SharedDir(of) => match &specs[*of] {
                    FaceSpec::Embed(font) => 12 + 16 * num_tables(font),
                    _ => panic!("SharedDir target must be Embed"),
                },
            };
        }
        let mut out = vec![0u8; cursor];
        out[..4].copy_from_slice(b"ttcf");
        out[4..6].copy_from_slice(&1u16.to_be_bytes()); // major
        out[8..12].copy_from_slice(&(specs.len() as u32).to_be_bytes());
        for (i, &offset) in offsets.iter().enumerate() {
            out[12 + 4 * i..16 + 4 * i].copy_from_slice(&(offset as u32).to_be_bytes());
        }
        for (spec, &offset) in specs.iter().zip(&offsets) {
            match spec {
                FaceSpec::Embed(font) => {
                    out[offset..offset + font.len()].copy_from_slice(font);
                    // Relocate table offsets to absolute file offsets.
                    for t in 0..num_tables(font) {
                        let field = offset + 12 + 16 * t + 8;
                        let rel = u32::from_be_bytes(out[field..field + 4].try_into().unwrap());
                        out[field..field + 4].copy_from_slice(&(rel + offset as u32).to_be_bytes());
                    }
                }
                FaceSpec::Raw(bytes) => {
                    out[offset..offset + bytes.len()].copy_from_slice(bytes);
                }
                FaceSpec::SharedDir(of) => {
                    let src = offsets[*of];
                    let len = 12
                        + 16 * num_tables(match &specs[*of] {
                            FaceSpec::Embed(font) => font,
                            _ => unreachable!(),
                        });
                    let dir: Vec<u8> = out[src..src + len].to_vec();
                    out[offset..offset + len].copy_from_slice(&dir);
                }
            }
        }
        out
    }

    pub(crate) fn dejavu_pair() -> Option<(Vec<u8>, Vec<u8>)> {
        let regular = std::fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf").ok()?;
        let bold = std::fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf").ok()?;
        Some((regular, bold))
    }

    #[test]
    fn unpacks_collection_faces() {
        let Some((regular, bold)) = dejavu_pair() else {
            return;
        };
        let otto = *b"OTTO\0\0\0\0\0\0\0\0\0\0\0\0";
        let ttc = build_ttc(&[
            FaceSpec::Embed(&regular),
            FaceSpec::Embed(&bold),
            FaceSpec::SharedDir(0),
            FaceSpec::Raw(&otto),
        ]);
        assert_eq!(Font::face_count(&ttc).unwrap(), 4);

        // load() takes the first loadable face.
        let first = Font::load(ttc.clone()).unwrap();
        assert_eq!(first.face_index(), 0);
        assert_eq!(first.family_name().as_deref(), Some("DejaVu Sans"));
        assert!(!first.outline(first.glyph_id('A')).is_empty());

        // Explicit faces keep their own name tables / glyphs.
        let bold_face = Font::load_face(ttc.clone(), 1).unwrap();
        assert_eq!(bold_face.face_index(), 1);
        assert!(
            bold_face.full_name().unwrap_or_default().contains("Bold"),
            "bold face full name: {:?}",
            bold_face.full_name()
        );
        assert!(bold_face.has_glyph('\u{4E2D}') == first.has_glyph('\u{4E2D}'));

        // Shared-directory face resolves through face 0's tables.
        let shared = Font::load_face(ttc.clone(), 2).unwrap();
        assert_eq!(shared.glyph_id('A'), first.glyph_id('A'));
        assert_eq!(
            shared.outline(shared.glyph_id('A')),
            first.outline(first.glyph_id('A'))
        );

        // The bare OTTO stub (no tables) errors strictly;
        // out-of-range errors too.
        assert!(Font::load_face(ttc.clone(), 3).is_err());
        assert!(Font::load_face(ttc.clone(), 4).is_err());

        // load_faces skips the stub face, keeps indices.
        let faces = Font::load_faces(ttc);
        assert_eq!(
            faces.iter().map(|f| f.face_index()).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        // Faces share one copy of the collection bytes.
        assert!(Arc::ptr_eq(&faces[0].data, &faces[1].data));
    }

    #[test]
    fn load_skips_leading_broken_face() {
        let Some((regular, _)) = dejavu_pair() else {
            return;
        };
        let otto = *b"OTTO\0\0\0\0\0\0\0\0\0\0\0\0";
        let ttc = build_ttc(&[FaceSpec::Raw(&otto), FaceSpec::Embed(&regular)]);
        let font = Font::load(ttc).unwrap();
        assert_eq!(font.face_index(), 1);
        assert_eq!(font.family_name().as_deref(), Some("DejaVu Sans"));
    }

    #[test]
    fn plain_font_is_one_face() {
        let Some((regular, _)) = dejavu_pair() else {
            return;
        };
        assert_eq!(Font::face_count(&regular).unwrap(), 1);
        assert_eq!(Font::load_face(regular.clone(), 0).unwrap().face_index(), 0);
        assert!(Font::load_face(regular.clone(), 1).is_err());
        assert_eq!(Font::load_faces(regular).len(), 1);
    }

    #[test]
    fn rejects_malformed_collections() {
        // Zero faces, implausible count, bad version, truncated
        // offset array, offset past EOF: all error, none panic.
        let mut zero = b"ttcf".to_vec();
        zero.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(Font::load(zero).is_err());

        let mut huge = b"ttcf".to_vec();
        huge.extend_from_slice(&[0, 1, 0, 0]);
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(Font::face_count(&huge).is_err());

        let mut bad_version = b"ttcf".to_vec();
        bad_version.extend_from_slice(&[0, 9, 0, 0, 0, 0, 0, 1, 0, 0, 0, 16]);
        bad_version.extend_from_slice(&[0; 16]);
        assert!(Font::load(bad_version).is_err());

        let mut truncated = b"ttcf".to_vec();
        truncated.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 20]);
        assert!(Font::load(truncated).is_err());

        let mut past_eof = b"ttcf".to_vec();
        past_eof.extend_from_slice(&[0, 2, 0, 0, 0, 0, 0, 1]);
        past_eof.extend_from_slice(&9999u32.to_be_bytes());
        assert!(Font::load(past_eof.clone()).is_err());
        assert!(Font::load_faces(past_eof).is_empty());
    }

    #[test]
    fn real_cjk_collection_faces_render_via_cff() {
        // Linux Noto CJK ships CID-keyed CFF faces in a .ttc: they
        // must load and produce real outlines (this is the font
        // Linux users actually have for CJK filenames).
        let path = "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc";
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        assert!(Font::face_count(&bytes).unwrap() >= 5);
        let faces = Font::load_faces(bytes.clone());
        assert!(faces.len() >= 5, "faces loaded: {}", faces.len());
        assert!(faces.iter().all(|f| f.is_cff()));
        let font = Font::load(bytes).unwrap();
        assert!(font.is_cff());
        for ch in ['\u{4E2D}', '\u{6587}', '\u{3042}', '\u{D55C}'] {
            let gid = font.glyph_id(ch);
            assert_ne!(gid, 0, "{ch} unmapped");
            let outline = font.outline(gid);
            assert!(!outline.is_empty(), "{ch} outline empty");
            let (x0, y0, x1, y1) = outline.bounds().unwrap();
            assert!(x1 > x0 && y1 > y0, "{ch} bounds degenerate");
            let bitmap = font.rasterize(gid, 32.0);
            assert!(!bitmap.is_empty(), "{ch} raster empty");
            assert!(
                bitmap.data.iter().filter(|&&a| a > 0).count() > 50,
                "{ch} raster nearly blank"
            );
        }
        // Space stays empty; advance is full-width-ish.
        assert!(font.outline(font.glyph_id(' ')).is_empty());
        assert!(font.advance(font.glyph_id('\u{4E2D}')) > 0.0);
    }

    #[test]
    fn real_name_keyed_otf_renders_via_cff() {
        // URW Nimbus Sans is a name-keyed CFF .otf (no FDArray).
        let path = "/usr/share/fonts/opentype/urw-base35/NimbusSans-Regular.otf";
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        let font = Font::load(bytes).unwrap();
        assert!(font.is_cff());
        for ch in ['A', 'g', 'R', '8'] {
            let gid = font.glyph_id(ch);
            assert_ne!(gid, 0, "{ch} unmapped");
            assert!(!font.outline(gid).is_empty(), "{ch} outline empty");
            assert!(!font.rasterize(gid, 32.0).is_empty(), "{ch} raster empty");
        }
        assert!(font.outline(font.glyph_id(' ')).is_empty());
    }
    #[test]
    fn hostile_font_mutations_no_panic() {
        let bytes = include_bytes!("../assets/crabby-fallback-sans.ttf").to_vec();
        let base = Font::load(bytes.clone()).unwrap();
        assert!(base.family_name().is_some());
        assert!(base
            .weight_class()
            .map_or(true, |w| (1..=1000).contains(&w)));
        let _ = (
            base.is_bold(),
            base.is_italic(),
            base.is_monospace(),
            base.table_tags(),
        );
        // Every truncation.
        for len in (0..bytes.len()).step_by(997) {
            let _ = Font::load(bytes[..len].to_vec());
            let _ = Font::face_count(&bytes[..len]);
            let _ = Font::load_faces(bytes[..len].to_vec());
        }
        // Deterministic byte mutations across header/tables.
        let mut state = 0xDEAD_BEEFu32;
        for _ in 0..300 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let mut mutated = bytes.clone();
            for _ in 0..8 {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                let pos = (state as usize) % mutated.len().min(4096);
                mutated[pos] = (state >> 16) as u8;
            }
            if let Ok(font) = Font::load(mutated) {
                for ch in ['A', 'a', '\u{4E2D}', '\u{1F600}', ' '] {
                    let gid = font.glyph_id(ch);
                    let _ = font.advance(gid);
                    let _ = font.outline(gid).bounds();
                    let _ = font.rasterize(gid, 24.0);
                    let _ = font.coverage();
                    let _ = font.family_name();
                }
            }
        }
        assert_eq!(base.advance(u16::MAX), 0.0);
        assert_eq!(base.measure("hello", f32::NAN), 0.0);
    }
}

#[cfg(test)]
mod proof40_tests {
    use super::*;
    fn synthetic(name_units: &[u16], group: (u32, u32)) -> Vec<u8> {
        let mut head = vec![0u8; 54];
        head[18..20].copy_from_slice(&1000u16.to_be_bytes());
        let mut hhea = vec![0u8; 36];
        hhea[34..36].copy_from_slice(&1u16.to_be_bytes());
        let mut maxp = vec![0u8; 6];
        maxp[4..6].copy_from_slice(&2u16.to_be_bytes());
        let hmtx = vec![0u8; 4];
        let glyf: Vec<u8> = Vec::new();
        let loca = vec![0u8; 6];
        // cmap: one (3,10) record -> format 12, one group.
        let mut cmap = Vec::new();
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&1u16.to_be_bytes());
        cmap.extend_from_slice(&3u16.to_be_bytes());
        cmap.extend_from_slice(&10u16.to_be_bytes());
        cmap.extend_from_slice(&12u32.to_be_bytes());
        cmap.extend_from_slice(&12u16.to_be_bytes());
        cmap.extend_from_slice(&0u16.to_be_bytes());
        cmap.extend_from_slice(&28u32.to_be_bytes());
        cmap.extend_from_slice(&0u32.to_be_bytes());
        cmap.extend_from_slice(&1u32.to_be_bytes());
        cmap.extend_from_slice(&group.0.to_be_bytes());
        cmap.extend_from_slice(&group.1.to_be_bytes());
        cmap.extend_from_slice(&1u32.to_be_bytes());
        // name: one Windows record id 1.
        let storage = 18u16;
        let mut name = Vec::new();
        name.extend_from_slice(&0u16.to_be_bytes());
        name.extend_from_slice(&1u16.to_be_bytes());
        name.extend_from_slice(&storage.to_be_bytes());
        for v in [3u16, 1, 0x0409, 1] {
            name.extend_from_slice(&v.to_be_bytes());
        }
        name.extend_from_slice(&((name_units.len() * 2) as u16).to_be_bytes());
        name.extend_from_slice(&0u16.to_be_bytes());
        for u in name_units {
            name.extend_from_slice(&u.to_be_bytes());
        }
        let tables: [(&[u8; 4], Vec<u8>); 8] = [
            (b"head", head),
            (b"hhea", hhea),
            (b"maxp", maxp),
            (b"hmtx", hmtx),
            (b"glyf", glyf),
            (b"loca", loca),
            (b"cmap", cmap),
            (b"name", name),
        ];
        let dir_len = 12 + 16 * tables.len();
        let mut out = vec![0u8; dir_len];
        out[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        out[4..6].copy_from_slice(&(tables.len() as u16).to_be_bytes());
        for (i, (tag, bytes)) in tables.iter().enumerate() {
            let rec = 12 + 16 * i;
            out[rec..rec + 4].copy_from_slice(*tag);
            let off = out.len() as u32;
            out[rec + 8..rec + 12].copy_from_slice(&off.to_be_bytes());
            out[rec + 12..rec + 16].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        out
    }
    #[test]
    fn proof40_name_forgery_and_surrogate_coverage_refused() {
        // Interior bidi-override in family name: record refused.
        let units: Vec<u16> = "Ev\u{202e}il".encode_utf16().collect();
        let font = Font::load(synthetic(&units, (0x41, 0x5A))).unwrap();
        assert_eq!(font.family_name(), None);
        // Lone surrogate: strict decode, no FFFD identity.
        let font = Font::load(synthetic(&[0x41, 0xD800, 0x42], (0x41, 0x5A))).unwrap();
        assert_eq!(font.family_name(), None);
        // Coverage must not claim surrogate code points.
        let units: Vec<u16> = "Ok".encode_utf16().collect();
        let font = Font::load(synthetic(&units, (0xD000, 0xE100))).unwrap();
        assert_eq!(font.family_name().as_deref(), Some("Ok"));
        assert_eq!(font.coverage(), vec![(0xD000, 0xD7FF), (0xE000, 0xE100)]);
    }
}

#[cfg(test)]
mod proof96_tests {
    use super::*;
    #[test]
    fn proof96_canonical_extended_format_set() {
        // Narrow set missed these canonical (proof93/94/95) spoof chars.
        for c in [
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{fffc}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(is_format_char(c), "{c:?} must be refused/stripped");
        }
        assert!(!is_format_char('a'));
    }
}

#[cfg(test)]
mod proof110_tests {
    use super::*;
    #[test]
    fn proof110_canonical_parity_extra_format_set() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_char(c), "{c:?}");
        }
    }
}
