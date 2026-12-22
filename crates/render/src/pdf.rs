//! PDF page rendering from the public specification (ISO 32000), std only
//! plus our own crates: DEFLATE/JPEG from this crate, TrueType glyphs from
//! `crabby-text`.
//!
//! Implemented:
//! - File structure: header, cross-reference **tables and streams**
//!   (including `/Prev` chains and hybrid `/XRefStm`, where the stream
//!   entries win over the classic table inside one revision per
//!   §7.5.8.4, and free entries shadow older revisions), **object
//!   streams**, trailer, linearized files (including first-page
//!   section recovery when the main chain never reaches it), and a
//!   scan-for-objects fallback when the xref is broken.
//! - Stream filters: FlateDecode (with PNG/TIFF predictors), LZWDecode,
//!   ASCIIHexDecode, ASCII85Decode, RunLengthDecode; DCTDecode images via
//!   the JPEG decoder. CCITT/JBIG2/JPX are reported unsupported (the image
//!   is skipped, the rest of the page still renders).
//! - Page tree with inherited MediaBox/CropBox/Resources/Rotate.
//! - Content streams: path construction/painting (fill nonzero + even-odd,
//!   stroke with caps/joins/dashes), clipping, `q`/`Q`/`cm`, gray/RGB/CMYK
//!   and Indexed/ICCBased-alternate colors, ExtGState alpha, form XObjects,
//!   inline images, image XObjects (incl. image masks and SMask alpha).
//! - Text: simple fonts (Type1/TrueType/MMType1) with WinAnsi,
//!   MacRoman, Standard, PDFDoc and MacExpert encodings, the
//!   Symbol/ZapfDingbats built-in encodings, and `/Differences`
//!   (unknown named bases mint no fallback text; a FontDescriptor
//!   Symbolic claim, a symbolic/dingbat face name with no Flags
//!   claim, an unreadable Flags/descriptor, or a FontName naming
//!   another family likewise mints no guessed fallback; a style
//!   variant of the same family is the same face),
//!   Type0/CID fonts only with an identifiable descendant
//!   (exactly one CIDFontType0/2, matching BaseFont, readable
//!   CIDSystemInfo) and a carried code-to-CID map (Identity-H,
//!   Identity-V with exact `/DW2`/`/W2` vertical metrics, or
//!   a bounded 1- to 4-byte/mixed-codespace Encoding CMap
//!   stream with cidchar/cidrange/notdef sections and
//!   agreeing WMode/CMapName identity; named predefined
//!   CMap tables are not carried and poison fail-closed) --
//!   any other descendant/encoding claim mints no glyphs or
//!   metrics, exact length-keyed `/ToUnicode` text aside --
//!   `/Widths`/`/MissingWidth` and CID `/DW`/`/W` widths,
//!   embedded TrueType (`FontFile2`) and OpenType (`FontFile3`)
//!   glyphs (a present but unusable/mismatched descriptor or
//!   font-file stream mints no substitute glyphs or guessed
//!   metrics), and system-font substitution
//!   for the Base-14 fonts. `Tj`/`TJ`/`'`/`"`, `Tc`/`Tw`/`Tz`/`TL`/`Ts`/`Tr`.
//!
//! Optional content (layers, §8.11) is evaluated under the catalog
//! default configuration (or a session configuration pushed by
//! the reader's Layers panel when an alternate `/Configs` entry
//! is selected): hidden `/OC … BDC … EMC` sequences and
//! XObjects whose `/OC` entry is hidden paint nothing (state
//! operators inside still execute, and hidden text still advances).
//!
//! Honest limits: encrypted PDFs are rejected; Type3 fonts, embedded CFF
//! (`FontFile3`) outlines, shading patterns (`sh`, pattern fills fall back
//! to gray), transparency groups/soft masks in ExtGState, and annotation
//! appearance streams are not rendered. Text is
//! drawn glyph-by-glyph (no shaping/bidi), which matches how PDF itself
//! positions glyphs.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crabby_text::Font;

use crate::image::{inflate_zlib, Image, ImageError};

type Result<T> = std::result::Result<T, ImageError>;

fn corrupt(msg: &'static str) -> ImageError {
    ImageError::Corrupt(msg)
}
fn unsupported(msg: &'static str) -> ImageError {
    ImageError::Unsupported(msg)
}

/// Maximum rendered pixels (64 MP) to bound memory on hostile files.
const MAX_PIXELS: u64 = 64 * 1024 * 1024;
/// Maximum decoded stream size.
const MAX_STREAM: usize = 256 * 1024 * 1024;

// ---------------------------------------------------------------- objects

#[derive(Clone, Debug, PartialEq)]
enum Obj {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Name(String),
    Str(Vec<u8>),
    Array(Vec<Obj>),
    Dict(Vec<(String, Obj)>),
    Stream(Vec<(String, Obj)>, Vec<u8>),
    Ref(u32, u16),
}

impl Obj {
    fn as_f32(&self) -> Option<f32> {
        // Finite is checked after the cast: a finite f64
        // past f32 range (e.g. 1e39) must not mint an
        // infinite f32 that callers then clamp or paint
        // with as if it were a plausible value.
        let value = match self {
            Obj::Int(i) => *i as f32,
            Obj::Real(r) if r.is_finite() => *r as f32,
            _ => return None,
        };
        value.is_finite().then_some(value)
    }
    fn as_i64(&self) -> Option<i64> {
        match self {
            Obj::Int(i) => Some(*i),
            Obj::Real(r) if r.is_finite() && r.abs() <= 9.0e15 => Some(*r as i64),
            _ => None,
        }
    }
    fn as_name(&self) -> Option<&str> {
        match self {
            Obj::Name(n) => Some(n),
            _ => None,
        }
    }
    fn as_dict(&self) -> Option<&Vec<(String, Obj)>> {
        match self {
            Obj::Dict(d) | Obj::Stream(d, _) => Some(d),
            _ => None,
        }
    }
}

fn dict_get<'a>(dict: &'a [(String, Obj)], key: &str) -> Option<&'a Obj> {
    dict.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

// ------------------------------------------------------------------ lexer

struct Lexer<'a> {
    data: &'a [u8],
    pos: usize,
}

fn is_ws(b: u8) -> bool {
    matches!(b, 0 | 9 | 10 | 12 | 13 | 32)
}
fn is_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

/// PDF number token: `[+-]digits[.digits]` or `[+-].digits`.
/// No exponent, no inf/NaN (those are not PDF numbers).
fn parse_pdf_number(tok: &str) -> Option<Obj> {
    let body = tok.strip_prefix(['+', '-']).unwrap_or(tok);
    if body.is_empty()
        || !body.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || body.matches('.').count() > 1
        || !body.bytes().any(|b| b.is_ascii_digit())
    {
        return None;
    }
    if body.contains('.') {
        let r: f64 = tok.parse().ok()?;
        r.is_finite().then_some(Obj::Real(r))
    } else {
        tok.parse::<i64>().ok().map(Obj::Int)
    }
}

impl<'a> Lexer<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Lexer { data, pos }
    }

    fn skip_ws(&mut self) {
        loop {
            while self.pos < self.data.len() && is_ws(self.data[self.pos]) {
                self.pos += 1;
            }
            if self.pos < self.data.len() && self.data[self.pos] == b'%' {
                // Comment to end of line (but %%EOF is also just a comment).
                while self.pos < self.data.len()
                    && self.data[self.pos] != b'\n'
                    && self.data[self.pos] != b'\r'
                {
                    self.pos += 1;
                }
                continue;
            }
            break;
        }
    }

    /// Read a bare keyword/operator token.
    fn keyword(&mut self) -> Option<String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.data.len()
            && !is_ws(self.data[self.pos])
            && !is_delim(self.data[self.pos])
        {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        Some(String::from_utf8_lossy(&self.data[start..self.pos]).into_owned())
    }

    fn parse_object(&mut self, depth: u32) -> Result<Obj> {
        if depth > 64 {
            return Err(corrupt("pdf object nesting too deep"));
        }
        self.skip_ws();
        let b = *self
            .data
            .get(self.pos)
            .ok_or(corrupt("pdf object truncated"))?;
        match b {
            b'<' => {
                if self.data.get(self.pos + 1) == Some(&b'<') {
                    self.pos += 2;
                    let mut dict = Vec::new();
                    loop {
                        self.skip_ws();
                        if self.data.get(self.pos) == Some(&b'>')
                            && self.data.get(self.pos + 1) == Some(&b'>')
                        {
                            self.pos += 2;
                            break;
                        }
                        if self.pos >= self.data.len() {
                            return Err(corrupt("pdf dict truncated"));
                        }
                        let key = match self.parse_object(depth + 1)? {
                            Obj::Name(n) => n,
                            _ => return Err(corrupt("pdf dict key not a name")),
                        };
                        let value = self.parse_object(depth + 1)?;
                        if dict.len() >= 100_000 {
                            return Err(corrupt("pdf dict too large"));
                        }
                        // Duplicate keys are ambiguous: first-
                        // wins and last-wins readers disagree
                        // on the same bytes (a second /Length,
                        // /Type or /Filter is a spoof surface).
                        if dict.iter().any(|(k, _)| *k == key) {
                            return Err(corrupt("pdf dict has a duplicate key"));
                        }
                        dict.push((key, value));
                    }
                    Ok(Obj::Dict(dict))
                } else {
                    // Hex string.
                    self.pos += 1;
                    let mut nibbles: Vec<u8> = Vec::new();
                    loop {
                        let c = *self
                            .data
                            .get(self.pos)
                            .ok_or(corrupt("pdf hex string truncated"))?;
                        self.pos += 1;
                        if c == b'>' {
                            break;
                        }
                        if is_ws(c) {
                            continue;
                        }
                        let v = (c as char)
                            .to_digit(16)
                            .ok_or(corrupt("pdf hex string has non-hex byte"))?;
                        nibbles.push(v as u8);
                    }
                    if nibbles.len() % 2 == 1 {
                        nibbles.push(0);
                    }
                    Ok(Obj::Str(
                        nibbles.chunks(2).map(|p| (p[0] << 4) | p[1]).collect(),
                    ))
                }
            }
            b'[' => {
                self.pos += 1;
                let mut arr = Vec::new();
                loop {
                    self.skip_ws();
                    match self.data.get(self.pos) {
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        None => return Err(corrupt("pdf array truncated")),
                        _ => {
                            if arr.len() >= 1_000_000 {
                                return Err(corrupt("pdf array too large"));
                            }
                            arr.push(self.parse_object(depth + 1)?)
                        }
                    }
                }
                Ok(Obj::Array(arr))
            }
            b'/' => {
                self.pos += 1;
                let mut name = Vec::new();
                while self.pos < self.data.len()
                    && !is_ws(self.data[self.pos])
                    && !is_delim(self.data[self.pos])
                {
                    if self.data[self.pos] == b'#' {
                        if !(self.pos + 2 < self.data.len()
                            && (self.data[self.pos + 1] as char).is_ascii_hexdigit()
                            && (self.data[self.pos + 2] as char).is_ascii_hexdigit())
                        {
                            return Err(corrupt("pdf name has bad # escape"));
                        }
                        let hi = (self.data[self.pos + 1] as char).to_digit(16).unwrap();
                        let lo = (self.data[self.pos + 2] as char).to_digit(16).unwrap();
                        name.push((hi * 16 + lo) as u8);
                        self.pos += 3;
                    } else {
                        name.push(self.data[self.pos]);
                        self.pos += 1;
                    }
                }
                Ok(Obj::Name(String::from_utf8_lossy(&name).into_owned()))
            }
            b'(' => {
                self.pos += 1;
                let mut out = Vec::new();
                let mut nest = 1i32;
                let mut terminated = false;
                while self.pos < self.data.len() {
                    let c = self.data[self.pos];
                    self.pos += 1;
                    match c {
                        b'\\' => {
                            let e = *self
                                .data
                                .get(self.pos)
                                .ok_or(corrupt("pdf string truncated"))?;
                            self.pos += 1;
                            match e {
                                b'n' => out.push(b'\n'),
                                b'r' => out.push(b'\r'),
                                b't' => out.push(b'\t'),
                                b'b' => out.push(8),
                                b'f' => out.push(12),
                                b'(' | b')' | b'\\' => out.push(e),
                                b'\n' => {}
                                b'\r' => {
                                    if self.data.get(self.pos) == Some(&b'\n') {
                                        self.pos += 1;
                                    }
                                }
                                b'0'..=b'7' => {
                                    let mut val = (e - b'0') as u32;
                                    for _ in 0..2 {
                                        match self.data.get(self.pos) {
                                            Some(d @ b'0'..=b'7') => {
                                                val = val * 8 + (d - b'0') as u32;
                                                self.pos += 1;
                                            }
                                            _ => break,
                                        }
                                    }
                                    out.push(val as u8);
                                }
                                other => out.push(other),
                            }
                        }
                        b'(' => {
                            nest += 1;
                            out.push(c);
                        }
                        b')' => {
                            nest -= 1;
                            if nest == 0 {
                                terminated = true;
                                break;
                            }
                            out.push(c);
                        }
                        _ => out.push(c),
                    }
                }
                if !terminated {
                    return Err(corrupt("pdf string truncated"));
                }
                Ok(Obj::Str(out))
            }
            _ => {
                // Number, boolean, null, or indirect reference "n g R".
                let tok = self.keyword().ok_or(corrupt("pdf token expected"))?;
                match tok.as_str() {
                    "true" => return Ok(Obj::Bool(true)),
                    "false" => return Ok(Obj::Bool(false)),
                    "null" => return Ok(Obj::Null),
                    _ => {}
                }
                if let Some(Obj::Int(i)) = parse_pdf_number(&tok) {
                    let save = self.pos;
                    if let Some(tok2) = self.keyword() {
                        if let Some(Obj::Int(g)) = parse_pdf_number(&tok2) {
                            let save2 = self.pos;
                            if self.keyword().as_deref() == Some("R") {
                                if !(1..=u32::MAX as i64).contains(&i)
                                    || !(0..=u16::MAX as i64).contains(&g)
                                {
                                    return Err(corrupt("pdf indirect reference out of range"));
                                }
                                return Ok(Obj::Ref(i as u32, g as u16));
                            }
                            self.pos = save2;
                        }
                    }
                    self.pos = save;
                    return Ok(Obj::Int(i));
                }
                if let Some(obj) = parse_pdf_number(&tok) {
                    return Ok(obj);
                }
                Err(corrupt("pdf token not an object"))
            }
        }
    }
}

// ---------------------------------------------------------------- document

#[derive(Clone, Copy, Debug, PartialEq)]
enum XrefEntry {
    /// Free/deleted in this revision: shadows any older entry
    /// for the same number (a newer `f`/type-0 must not let a
    /// `/Prev` section resurrect the object).
    Free,
    Normal(usize),
    Compressed(u32, u32), // object stream number, index within it
}

struct PageInfo {
    dict: Vec<(String, Obj)>,
    crop_box: [f32; 4],
    rotate: i32,
    resources: Option<Obj>,
}

/// One registered optional content group (layer), with its
/// effective on-screen visibility under the catalog default
/// configuration. See `PdfDocument::optional_content_groups`.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfOptionalContentGroup {
    pub object: u32,
    pub name: String,
    /// Raw ON/OFF state from the default configuration.
    pub on: bool,
    /// Effective visibility (intent-exempt groups are visible
    /// even when OFF).
    pub visible: bool,
    pub intents: Vec<String>,
}

#[derive(Clone, Debug)]
struct OptionalContentState {
    present: bool,
    groups: Vec<PdfOptionalContentGroup>,
    states: HashMap<u32, bool>,
    config_intents: Vec<String>,
    /// Session-only user toggles (Layers panel) by group
    /// object number, replacing the configured state.
    overrides: HashMap<u32, bool>,
    /// Session configuration (alternate `/Configs` entry
    /// selected in the Layers panel): raw ON/OFF state per
    /// group object, replacing the default configuration's
    /// states. `None` = default configuration.
    session_states: Option<HashMap<u32, bool>>,
    /// `/Intent` names of the session configuration.
    session_intents: Option<Vec<String>>,
}

impl Default for OptionalContentState {
    fn default() -> Self {
        OptionalContentState {
            present: false,
            groups: Vec::new(),
            states: HashMap::new(),
            config_intents: vec!["View".to_string()],
            overrides: HashMap::new(),
            session_states: None,
            session_intents: None,
        }
    }
}

impl OptionalContentState {
    fn intent_matches(&self, group_intents: &[String]) -> bool {
        let config_intents = self
            .session_intents
            .as_deref()
            .unwrap_or(&self.config_intents);
        if config_intents.is_empty() {
            return false;
        }
        group_intents.iter().any(|intent| {
            intent == "All"
                || config_intents
                    .iter()
                    .any(|config| config == "All" || config == intent)
        })
    }
}

/// PDF text string: UTF-16BE with BOM, else WinAnsi-ish bytes.
fn decode_pdf_text_string(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks(2)
            .map(|c| {
                if c.len() == 2 {
                    u16::from_be_bytes([c[0], c[1]])
                } else {
                    c[0] as u16
                }
            })
            .collect();
        return String::from_utf16_lossy(&units);
    }
    bytes.iter().map(|&b| winansi_char(b)).collect()
}

/// A parsed PDF document, ready to render pages.
pub struct PdfDocument {
    data: Vec<u8>,
    xref: HashMap<u32, XrefEntry>,
    trailer: Vec<(String, Obj)>,
    pages: Vec<PageInfo>,
    /// Decoded object-stream cache: objstm number -> objects by index.
    objstm_cache: std::cell::RefCell<HashMap<u32, Vec<(u32, Obj)>>>,
    version: String,
    optional_content: OptionalContentState,
    oc_warnings: std::cell::RefCell<Vec<String>>,
}

impl PdfDocument {
    /// Parse a PDF from bytes.
    pub fn open(data: &[u8]) -> Result<PdfDocument> {
        let header = find_subslice(&data[..data.len().min(1024)], b"%PDF-")
            .ok_or(corrupt("not a pdf file"))?;
        let version_bytes = data.get(header + 5..header + 8).unwrap_or(&[]);
        let version_ok = version_bytes.len() == 3
            && version_bytes[1] == b'.'
            && version_bytes[2].is_ascii_digit()
            && (version_bytes[0] == b'1' || version_bytes == b"2.0");
        if !version_ok {
            return Err(corrupt("pdf header version not recognised"));
        }
        let version = String::from_utf8_lossy(version_bytes).into_owned();
        let mut doc = PdfDocument {
            data: data.to_vec(),
            xref: HashMap::new(),
            trailer: Vec::new(),
            pages: Vec::new(),
            objstm_cache: std::cell::RefCell::new(HashMap::new()),
            version,
            optional_content: OptionalContentState::default(),
            oc_warnings: std::cell::RefCell::new(Vec::new()),
        };
        let mut ok = false;
        let mut visited = Vec::new();
        if let Some(startxref) = parse_startxref(data) {
            if doc.read_xref_chain(startxref, &mut visited).is_ok() && !doc.xref.is_empty() {
                ok = true;
            }
        }
        // Linearized file whose xref chain never reached one
        // of its two sections (missing/broken /Prev): read the
        // missing section directly, as an older section
        // filling only unclaimed numbers. The crabby-pdf scan
        // layer reports this as a warning; rendering recovers.
        for section in linearized_sections(data).into_iter().flatten() {
            if !visited.contains(&section) {
                let _ = doc.read_xref_chain(section, &mut visited);
                if !doc.xref.is_empty() && dict_get(&doc.trailer, "Root").is_some() {
                    ok = true;
                }
            }
        }
        if !ok {
            doc.scan_objects();
            doc.expand_object_streams_fallback();
        }
        if let Some(encrypt) = dict_get(&doc.trailer, "Encrypt") {
            if !matches!(doc.resolve(encrypt), Obj::Null) {
                return Err(unsupported("encrypted pdf"));
            }
        }
        let first_collect = doc.collect_pages();
        if first_collect.is_err() || doc.pages.is_empty() {
            // Partial xref that cannot reach the catalog — the
            // classic case is a hybrid file whose /XRefStm
            // companion is corrupt: the table half read fine
            // but the catalog/pages live in an object stream
            // only the companion locates. Recover the way the
            // scan layer does (plain-object scan + object-stream
            // expansion, filling only numbers the xref does not
            // claim, so Free/stale entries are never resurrected)
            // and retry once. The scan layer still reports the
            // defect; rendering recovers instead of refusing a
            // document whose objects are all present.
            if ok {
                doc.scan_objects();
                doc.expand_object_streams_fallback();
                doc.collect_pages()?;
            } else if let Err(e) = first_collect {
                return Err(e);
            }
            if doc.pages.is_empty() {
                return Err(corrupt("pdf has no pages"));
            }
        }
        let optional_content = doc.parse_optional_content();
        doc.optional_content = optional_content;
        Ok(doc)
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// Page size in points (width, height), crop box, rotation applied.
    pub fn page_size(&self, index: usize) -> Option<(f32, f32)> {
        let page = self.pages.get(index)?;
        let w = (page.crop_box[2] - page.crop_box[0]).abs();
        let h = (page.crop_box[3] - page.crop_box[1]).abs();
        if page.rotate % 180 == 0 {
            Some((w, h))
        } else {
            Some((h, w))
        }
    }

    /// Render a page at `scale` pixels per point (1.0 = 72 dpi) onto white.
    pub fn render_page(&self, index: usize, scale: f32) -> Result<Image> {
        let page = self
            .pages
            .get(index)
            .ok_or(corrupt("pdf page out of range"))?;
        let (pw, ph) = self.page_size(index).unwrap();
        if !(pw.is_finite() && ph.is_finite() && pw > 0.0 && ph > 0.0)
            || !scale.is_finite()
            || scale <= 0.0
        {
            return Err(corrupt("pdf page has no size"));
        }
        let scale = scale.min(16.0);
        let w = ((pw * scale).round() as u32).max(1);
        let h = ((ph * scale).round() as u32).max(1);
        if w as u64 * h as u64 > MAX_PIXELS {
            return Err(unsupported("pdf page too large to render"));
        }
        // Effective scale so the crop box exactly fills the image.
        let sx = w as f32 / pw;
        let sy = h as f32 / ph;
        let s = sx.min(sy);
        let [x0, y0, x1, y1] = page.crop_box;
        let ctm = match ((page.rotate % 360) + 360) % 360 {
            90 => Matrix([0.0, s, s, 0.0, -y0 * s, -x0 * s]),
            180 => Matrix([-s, 0.0, 0.0, s, x1 * s, -y0 * s]),
            270 => Matrix([0.0, -s, -s, 0.0, y1 * s, x1 * s]),
            _ => Matrix([s, 0.0, 0.0, -s, -x0 * s, y1 * s]),
        };
        let mut canvas = Canvas::new(w, h);
        canvas.fill_all(0xFF_FFFFFF);
        let mut interp = Interp::new(self, &mut canvas);
        let resources = page
            .resources
            .clone()
            .map(|r| self.resolve(&r))
            .unwrap_or(Obj::Dict(Vec::new()));
        let mut state = GState::new(ctm);
        if let Some(contents) = dict_get(&page.dict, "Contents").cloned() {
            // A present-but-corrupt content stream is not a blank
            // page: refuse rather than render white as success.
            let mut streams = Vec::new();
            match self.resolve(&contents) {
                Obj::Array(items) => {
                    if items.is_empty() {
                        return Err(corrupt("pdf page contents array is empty"));
                    }
                    for item in &items {
                        match self.resolve(item) {
                            Obj::Stream(d, raw) => streams.push((d, raw)),
                            // A freed/deleted content object is
                            // absent, not corrupt.
                            Obj::Null => {}
                            _ => return Err(corrupt("pdf page contents is not a stream")),
                        }
                    }
                }
                Obj::Stream(d, raw) => streams.push((d, raw)),
                Obj::Null => {}
                _ => return Err(corrupt("pdf page contents is not a stream")),
            }
            for (dict, raw) in streams {
                let bytes = self.decode_stream(&dict, &raw)?;
                interp.run(&bytes, &resources, &mut state, 0, 0, false);
                if interp.failed {
                    return Err(corrupt("pdf content stream is malformed or too large"));
                }
            }
        }
        Ok(Image::new(w, h, canvas.pixels))
    }

    /// Render a page scaled to fit within `max_w` x `max_h` (never above
    /// 2 px/pt, so thumbnails stay cheap).
    pub fn render_page_fit(&self, index: usize, max_w: u32, max_h: u32) -> Result<Image> {
        if max_w == 0 || max_h == 0 {
            return Err(corrupt("pdf render fit box is empty"));
        }
        let (pw, ph) = self
            .page_size(index)
            .ok_or(corrupt("pdf page out of range"))?;
        let scale = (max_w as f32 / pw).min(max_h as f32 / ph).min(2.0);
        self.render_page(index, scale.max(0.01))
    }

    // ---- xref -----------------------------------------------------------

    /// Read one xref section plus its `/XRefStm` hybrid
    /// companion and `/Prev` chain. Newer revisions win.
    ///
    /// Hybrid merge rule (ISO 32000 §7.5.8.4): inside one
    /// revision the `/XRefStm` stream entries win over the
    /// classic table, which omits compressed objects (or marks
    /// them free) for pre-1.5 readers. This section's entries are therefore
    /// buffered, the companion stream merges into the shared
    /// map first (still losing to newer revisions), and the
    /// buffered entries only fill gaps. The companion's own
    /// `/Prev` is an older revision, followed after the merge.
    /// Companion/`/Prev` failures are lenient here (the scan
    /// layer reports them); a section that cannot be read at
    /// all still errors to the caller.
    fn read_xref_chain(&mut self, offset: usize, visited: &mut Vec<usize>) -> Result<()> {
        if visited.contains(&offset) || visited.len() > 32 {
            return Ok(());
        }
        if offset >= self.data.len() {
            return Err(corrupt("cross-reference offset past end of file"));
        }
        visited.push(offset);
        let mut local: HashMap<u32, XrefEntry> = HashMap::new();
        let trailer = self.read_xref_section(offset, &mut local)?;
        self.merge_trailer(&trailer);
        let mut xref_stm = dict_get(&trailer, "XRefStm").and_then(|o| o.as_i64());
        let prev = dict_get(&trailer, "Prev").and_then(|o| o.as_i64());
        let mut companion_prev = None;
        while let Some(at) = xref_stm.take() {
            // A negative offset, a self-pointer/cycle (already
            // visited), or a pointer at a classic table instead
            // of a stream is a corrupt hybrid pointer: ignore
            // the companion rather than merging a stale table
            // with stream-wins precedence. The scan layer
            // reports the defect; rendering stays lenient.
            if at < 0 {
                break;
            }
            let at = at as usize;
            if visited.contains(&at) || visited.len() > 32 {
                break;
            }
            let mut pos = at;
            while pos < self.data.len() && self.data[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if self.data[pos.min(self.data.len())..].starts_with(b"xref") {
                break;
            }
            visited.push(at);
            // Companion entries merge into the shared map
            // before the buffered table entries below (so they
            // beat the table) but with first-wins semantics
            // (so a newer revision already in the map beats
            // them).
            let mut companion_entries: HashMap<u32, XrefEntry> = HashMap::new();
            let companion = self.read_xref_section(at, &mut companion_entries);
            match companion {
                Ok(companion) => {
                    for (num, entry) in companion_entries {
                        self.xref.entry(num).or_insert(entry);
                    }
                    self.merge_trailer(&companion);
                    xref_stm = dict_get(&companion, "XRefStm").and_then(|o| o.as_i64());
                    companion_prev = companion_prev
                        .or_else(|| dict_get(&companion, "Prev").and_then(|o| o.as_i64()));
                }
                Err(_) => break,
            }
        }
        for (num, entry) in local {
            self.xref.entry(num).or_insert(entry);
        }
        for next in [prev, companion_prev].into_iter().flatten() {
            let _ = self.read_xref_chain(next as usize, visited);
        }
        Ok(())
    }

    /// Newest trailer wins for keys it defines.
    fn merge_trailer(&mut self, trailer: &[(String, Obj)]) {
        for (k, v) in trailer {
            if dict_get(&self.trailer, k).is_none() {
                self.trailer.push((k.clone(), v.clone()));
            }
        }
    }

    /// Read a single xref section (table or stream) at
    /// `offset` into `entries` (first entry for a number
    /// wins) and return its trailer dictionary.
    fn read_xref_section(
        &mut self,
        offset: usize,
        entries: &mut HashMap<u32, XrefEntry>,
    ) -> Result<Vec<(String, Obj)>> {
        if offset >= self.data.len() {
            return Err(corrupt("cross-reference offset past end of file"));
        }
        let mut lex = Lexer::new(&self.data, offset);
        lex.skip_ws();
        let trailer = if self.data[lex.pos..].starts_with(b"xref") {
            lex.pos += 4;
            loop {
                lex.skip_ws();
                if lex.pos >= self.data.len() {
                    return Err(corrupt("xref table truncated"));
                }
                if self.data[lex.pos..].starts_with(b"trailer") {
                    lex.pos += 7;
                    break;
                }
                let first: i64 = lex
                    .keyword()
                    .and_then(|t| t.parse().ok())
                    .ok_or(corrupt("bad xref section"))?;
                let count: i64 = lex
                    .keyword()
                    .and_then(|t| t.parse().ok())
                    .ok_or(corrupt("bad xref section"))?;
                if first < 0
                    || count < 0
                    || first + count > 10_000_000
                    || count as usize > (self.data.len() - lex.pos) / 4 + 1
                {
                    return Err(corrupt("xref section range out of bounds"));
                }
                for i in 0..count {
                    lex.skip_ws();
                    let off_tok = lex.keyword().ok_or(corrupt("xref entry truncated"))?;
                    let gen_tok = lex.keyword().ok_or(corrupt("xref entry truncated"))?;
                    let kind = lex.keyword().ok_or(corrupt("xref entry truncated"))?;
                    let off: usize = off_tok
                        .parse()
                        .map_err(|_| corrupt("bad xref entry offset"))?;
                    let _gen: u32 = gen_tok
                        .parse()
                        .map_err(|_| corrupt("bad xref entry generation"))?;
                    let num = (first + i) as u32;
                    match kind.as_str() {
                        "n" => {
                            if off >= self.data.len() {
                                return Err(corrupt("xref entry offset past end of file"));
                            }
                            entries.entry(num).or_insert(XrefEntry::Normal(off));
                        }
                        // Free entries are recorded, not skipped:
                        // they shadow older revisions (and, in a
                        // hybrid table, are themselves shadowed
                        // by the companion stream's entries).
                        "f" => {
                            entries.entry(num).or_insert(XrefEntry::Free);
                        }
                        _ => return Err(corrupt("bad xref entry type")),
                    }
                }
            }
            match lex.parse_object(0)? {
                Obj::Dict(d) => d,
                _ => return Err(corrupt("bad trailer")),
            }
        } else {
            // Cross-reference stream: an indirect stream object.
            let obj = self
                .parse_indirect_at(offset, None)
                .ok_or(corrupt("bad xref stream"))?;
            let (dict, raw) = match obj {
                Obj::Stream(d, r) => (d, r),
                _ => return Err(corrupt("xref is not a stream")),
            };
            if dict_get(&dict, "Type")
                .and_then(|o| self.resolve(o).as_name().map(|n| n.to_string()))
                .as_deref()
                != Some("XRef")
            {
                return Err(corrupt("xref stream missing /Type /XRef"));
            }
            let decoded = self.decode_stream(&dict, &raw)?;
            let w = match dict_get(&dict, "W").map(|o| self.resolve(o)) {
                Some(Obj::Array(a)) if a.len() == 3 => {
                    let mut w = [0usize; 3];
                    for (i, o) in a.iter().enumerate() {
                        let v = o.as_i64().ok_or(corrupt("bad xref stream /W"))?;
                        if !(0..=8).contains(&v) {
                            return Err(corrupt("bad xref stream /W"));
                        }
                        w[i] = v as usize;
                    }
                    w
                }
                _ => return Err(corrupt("xref stream missing /W")),
            };
            let size = dict_get(&dict, "Size")
                .and_then(|o| self.resolve(o).as_i64())
                .ok_or(corrupt("xref stream missing /Size"))?;
            if !(0..=10_000_000).contains(&size) {
                return Err(corrupt("xref stream /Size out of range"));
            }
            let index = match dict_get(&dict, "Index").map(|o| self.resolve(o)) {
                None => vec![(0, size)],
                Some(Obj::Array(a)) => {
                    if a.len() % 2 != 0 {
                        return Err(corrupt("bad xref stream /Index"));
                    }
                    let mut out = Vec::with_capacity(a.len() / 2);
                    for pair in a.chunks(2) {
                        let first = pair[0].as_i64().ok_or(corrupt("bad xref stream /Index"))?;
                        let count = pair[1].as_i64().ok_or(corrupt("bad xref stream /Index"))?;
                        out.push((first, count));
                    }
                    out
                }
                Some(_) => return Err(corrupt("bad xref stream /Index")),
            };
            let entry_len = w[0] + w[1] + w[2];
            if entry_len == 0 {
                return Err(corrupt("xref stream zero-width entries"));
            }
            let mut total_entries: i64 = 0;
            let mut ranges: Vec<(i64, i64)> = Vec::new();
            for &(first, count) in &index {
                if first < 0 || count < 0 || first + count > size {
                    return Err(corrupt("xref stream /Index out of range"));
                }
                if ranges
                    .iter()
                    .any(|&(f, c)| first < f + c && f < first + count)
                {
                    return Err(corrupt("xref stream /Index ranges overlap"));
                }
                ranges.push((first, count));
                total_entries += count;
            }
            if total_entries as usize * entry_len != decoded.len() {
                return Err(corrupt("xref stream data length mismatch"));
            }
            let mut pos = 0usize;
            let read_field = |bytes: &[u8], width: usize, default: u64| -> u64 {
                if width == 0 {
                    return default;
                }
                let mut v = 0u64;
                for &b in bytes.iter().take(width) {
                    v = (v << 8) | b as u64;
                }
                v
            };
            for (first, count) in index {
                for i in 0..count {
                    let e = &decoded[pos..pos + entry_len];
                    pos += entry_len;
                    let kind = read_field(e, w[0], 1);
                    let f2 = read_field(&e[w[0]..], w[1], 0);
                    let f3 = read_field(&e[w[0] + w[1]..], w[2], 0);
                    let num = (first + i) as u32;
                    let entry = match kind {
                        0 => XrefEntry::Free,
                        1 => {
                            if f2 as usize >= self.data.len() || f3 > u16::MAX as u64 {
                                return Err(corrupt("xref stream entry out of range"));
                            }
                            XrefEntry::Normal(f2 as usize)
                        }
                        2 => {
                            if f2 == 0 || f2 > u32::MAX as u64 || f3 > 1_000_000 {
                                return Err(corrupt("xref stream entry out of range"));
                            }
                            XrefEntry::Compressed(f2 as u32, f3 as u32)
                        }
                        _ => return Err(corrupt("xref stream entry has unknown type")),
                    };
                    entries.entry(num).or_insert(entry);
                }
            }
            dict
        };
        Ok(trailer)
    }

    /// Fallback: scan for `n g obj` and take the last occurrence of each,
    /// plus the last trailer/catalog we can find.
    /// Plain-object scan fallback. Fills only numbers the xref
    /// does not claim — a claimed entry (including `Free`)
    /// always wins over a plain copy found in the bytes, so a
    /// deleted or superseded object is never resurrected.
    /// Among unclaimed plain copies, the later one wins (the
    /// newest incremental revision sits last in the file).
    fn scan_objects(&mut self) {
        let data = &self.data;
        let mut scanned: std::collections::HashSet<u32> = std::collections::HashSet::new();
        let mut i = 0usize;
        while i + 4 < data.len() {
            if &data[i..i + 4] == b" obj" || &data[i..i + 4] == b"\nobj" {
                // Walk back over "g " and "n ".
                let mut end = i;
                let mut parts: Vec<usize> = Vec::new();
                for _ in 0..2 {
                    while end > 0 && is_ws(data[end - 1]) {
                        end -= 1;
                    }
                    let start = {
                        let mut s = end;
                        while s > 0 && data[s - 1].is_ascii_digit() {
                            s -= 1;
                        }
                        s
                    };
                    if start == end {
                        break;
                    }
                    if let Ok(n) = std::str::from_utf8(&data[start..end])
                        .unwrap_or("")
                        .parse::<usize>()
                    {
                        parts.push(n);
                    }
                    end = start;
                }
                if parts.len() == 2 {
                    let num = parts[1] as u32;
                    if !self.xref.contains_key(&num) || scanned.contains(&num) {
                        self.xref.insert(num, XrefEntry::Normal(end));
                        scanned.insert(num);
                    }
                }
                i += 4;
            } else {
                i += 1;
            }
        }
        // Find a trailer dict or a catalog for /Root.
        if dict_get(&self.trailer, "Root").is_none() {
            if let Some(tpos) = rfind_subslice(data, b"trailer") {
                let mut lex = Lexer::new(data, tpos + 7);
                if let Ok(Obj::Dict(d)) = lex.parse_object(0) {
                    self.trailer = d;
                }
            }
        }
        if dict_get(&self.trailer, "Root").is_none() {
            // Search objects for /Type /Catalog.
            let nums: Vec<u32> = self.xref.keys().copied().collect();
            for num in nums {
                if let Obj::Dict(d) = self.get_object(num) {
                    if dict_get(&d, "Type").and_then(|o| o.as_name()) == Some("Catalog") {
                        self.trailer.push(("Root".into(), Obj::Ref(num, 0)));
                        break;
                    }
                }
            }
        }
    }

    /// Object-stream expansion for the scan fallback: every
    /// `/ObjStm` the xref/plain scan can see contributes its
    /// contained objects as compressed entries, filling only
    /// numbers not already claimed. This is what recovers a
    /// hybrid file whose `/XRefStm` companion is corrupt — the
    /// table locates the object stream itself, and the stream
    /// header names the catalog/pages inside it.
    fn expand_object_streams_fallback(&mut self) {
        let mut stm_nums: Vec<u32> = self
            .xref
            .iter()
            .filter(|(_, e)| matches!(e, XrefEntry::Normal(_)))
            .map(|(n, _)| *n)
            .collect();
        stm_nums.sort_unstable();
        for stm in stm_nums {
            let (dict, raw) = match self.get_object(stm) {
                Obj::Stream(d, r)
                    if dict_get(&d, "Type").and_then(|o| o.as_name()) == Some("ObjStm") =>
                {
                    (d, r)
                }
                _ => continue,
            };
            let (Some(count), Some(first)) = (
                dict_get(&dict, "N").and_then(|o| o.as_i64()),
                dict_get(&dict, "First").and_then(|o| o.as_i64()),
            ) else {
                continue;
            };
            if !(0..=1_000_000).contains(&count) || first < 0 {
                continue;
            }
            let Ok(decoded) = self.decode_stream(&dict, &raw) else {
                continue;
            };
            if (first as usize) > decoded.len() {
                continue;
            }
            let mut lex = Lexer::new(&decoded, 0);
            for index in 0..count {
                let (Some(num), Some(_off)) = (
                    lex.keyword().and_then(|t| t.parse::<u32>().ok()),
                    lex.keyword().and_then(|t| t.parse::<usize>().ok()),
                ) else {
                    break;
                };
                self.xref
                    .entry(num)
                    .or_insert(XrefEntry::Compressed(stm, index as u32));
            }
        }
    }

    /// Parse an indirect object at a byte offset (`n g obj ... endobj`).
    /// When `expected` is given, the header number (and generation,
    /// if given) must match: an xref entry pointing at a different
    /// object is not that object.
    fn parse_indirect_at(
        &self,
        offset: usize,
        expected: Option<(u32, Option<u16>)>,
    ) -> Option<Obj> {
        let mut lex = Lexer::new(&self.data, offset);
        let num: i64 = lex.keyword()?.parse().ok()?;
        let gen: i64 = lex.keyword()?.parse().ok()?;
        if num < 1 || num > u32::MAX as i64 || !(0..=u16::MAX as i64).contains(&gen) {
            return None;
        }
        if let Some((want_num, want_gen)) = expected {
            if num as u32 != want_num || want_gen.is_some_and(|g| gen as u16 != g) {
                return None;
            }
        }
        if lex.keyword().as_deref() != Some("obj") {
            return None;
        }
        let obj = lex.parse_object(0).ok()?;
        if let Obj::Dict(dict) = obj {
            lex.skip_ws();
            if self.data[lex.pos..].starts_with(b"stream")
                && matches!(self.data.get(lex.pos + 6), Some(b'\r') | Some(b'\n'))
            {
                lex.pos += 6;
                // EOL after stream keyword: CRLF or LF (a lone CR is data).
                if self.data.get(lex.pos) == Some(&b'\r')
                    && self.data.get(lex.pos + 1) == Some(&b'\n')
                {
                    lex.pos += 2;
                } else if self.data.get(lex.pos) == Some(&b'\n') {
                    lex.pos += 1;
                }
                let start = lex.pos;
                let declared = dict_get(&dict, "Length").and_then(|o| match o {
                    Obj::Int(i) if *i >= 0 => Some(*i as usize),
                    Obj::Ref(n, g) => match self.get_object_ref(*n, Some(*g)) {
                        Obj::Int(i) if i >= 0 => Some(i as usize),
                        _ => None,
                    },
                    _ => None,
                });
                // /Length is the stream's byte count, full
                // stop: a missing, non-integer or incoherent
                // Length refuses the object instead of
                // searching for endstream and silently
                // repairing the count (which swallows or
                // truncates bytes other readers honour).
                // After the declared bytes only the single
                // EOL before endstream may intervene.
                let len = declared?;
                let end = start.checked_add(len)?;
                let rest = self.data.get(end..)?;
                let endstream_at = if rest.starts_with(b"endstream") {
                    end
                } else if rest.starts_with(b"\nendstream") {
                    end + 1
                } else if rest.starts_with(b"\r\nendstream") {
                    end + 2
                } else {
                    return None;
                };
                let raw = self.data[start..end].to_vec();
                let mut tail = Lexer::new(&self.data, endstream_at + "endstream".len());
                if tail.keyword().as_deref() != Some("endobj") {
                    return None;
                }
                return Some(Obj::Stream(dict, raw));
            }
            if lex.keyword().as_deref() != Some("endobj") {
                return None;
            }
            return Some(Obj::Dict(dict));
        }
        if lex.keyword().as_deref() != Some("endobj") {
            return None;
        }
        Some(obj)
    }

    fn get_object(&self, num: u32) -> Obj {
        self.get_object_ref(num, None)
    }

    fn get_object_ref(&self, num: u32, gen: Option<u16>) -> Obj {
        match self.xref.get(&num) {
            Some(XrefEntry::Free) => Obj::Null,
            Some(XrefEntry::Normal(off)) => self
                .parse_indirect_at(*off, Some((num, gen)))
                .unwrap_or(Obj::Null),
            Some(XrefEntry::Compressed(stm, index)) => {
                // Compressed objects have generation 0.
                if gen.is_some_and(|g| g != 0) {
                    return Obj::Null;
                }
                let (stm, index) = (*stm, *index);
                if !self.objstm_cache.borrow().contains_key(&stm) {
                    // Load without holding the cache borrow: loading
                    // itself resolves objects.
                    let objects = self.load_object_stream(stm).unwrap_or_default();
                    self.objstm_cache.borrow_mut().insert(stm, objects);
                }
                let cache = self.objstm_cache.borrow();
                match cache.get(&stm).and_then(|o| o.get(index as usize)) {
                    // The object-stream header must name this object
                    // at this index.
                    Some((header_num, obj)) if *header_num == num => obj.clone(),
                    _ => Obj::Null,
                }
            }
            None => Obj::Null,
        }
    }

    fn load_object_stream(&self, num: u32) -> Option<Vec<(u32, Obj)>> {
        let (dict, raw) = match self.get_object(num) {
            Obj::Stream(d, r)
                if dict_get(&d, "Type").and_then(|o| o.as_name()) == Some("ObjStm") =>
            {
                (d, r)
            }
            _ => return None,
        };
        let decoded = self.decode_stream(&dict, &raw).ok()?;
        let count = dict_get(&dict, "N")?.as_i64()?;
        let first = dict_get(&dict, "First")?.as_i64()?;
        if !(0..=1_000_000).contains(&count) || first < 0 || first as usize > decoded.len() {
            return None;
        }
        let (count, first) = (count as usize, first as usize);
        let mut lex = Lexer::new(&decoded, 0);
        let mut header: Vec<(u32, usize)> = Vec::with_capacity(count);
        for _ in 0..count {
            let n: i64 = lex.keyword()?.parse().ok()?;
            let off: i64 = lex.keyword()?.parse().ok()?;
            if !(1..=u32::MAX as i64).contains(&n) || off < 0 {
                return None;
            }
            if header
                .last()
                .is_some_and(|&(_, prev)| (off as usize) < prev)
            {
                return None;
            }
            if first
                .checked_add(off as usize)
                .is_none_or(|at| at > decoded.len())
            {
                return None;
            }
            header.push((n as u32, off as usize));
        }
        if lex.pos > first {
            return None;
        }
        let mut objects = Vec::with_capacity(count);
        for (n, off) in header {
            let mut lex = Lexer::new(&decoded, first + off);
            objects.push((n, lex.parse_object(0).ok()?));
        }
        Some(objects)
    }

    fn resolve(&self, obj: &Obj) -> Obj {
        let mut cur = obj.clone();
        for _ in 0..16 {
            match cur {
                Obj::Ref(n, g) => cur = self.get_object_ref(n, Some(g)),
                other => return other,
            }
        }
        Obj::Null
    }

    fn dict_resolved(&self, dict: &[(String, Obj)], key: &str) -> Option<Obj> {
        dict_get(dict, key).map(|o| self.resolve(o))
    }

    // ---- pages ----------------------------------------------------------

    fn collect_pages(&mut self) -> Result<()> {
        let root = dict_get(&self.trailer, "Root")
            .cloned()
            .ok_or(corrupt("pdf trailer has no /Root"))?;
        let catalog = self.resolve(&root);
        let catalog = catalog
            .as_dict()
            .cloned()
            .ok_or(corrupt("pdf catalog missing"))?;
        if let Some(kind) = self.dict_resolved(&catalog, "Type") {
            if kind.as_name() != Some("Catalog") {
                return Err(corrupt("pdf root is not a catalog"));
            }
        }
        let pages_ref = dict_get(&catalog, "Pages")
            .cloned()
            .ok_or(corrupt("pdf catalog has no /Pages"))?;
        let mut pages = Vec::new();
        let mut visits = 0usize;
        let mut ancestors: Vec<u32> = Vec::new();
        self.walk_pages(
            &pages_ref,
            Inherited {
                media_box: None,
                crop_box: None,
                resources: None,
                rotate: 0,
            },
            &mut pages,
            0,
            &mut visits,
            &mut ancestors,
        )?;
        // The root page-tree /Count must agree with the leaves
        // actually walked; a mismatch is a truncated/extra tree,
        // not a page count to silently invent.
        if let Some(pages_dict) = self.resolve(&pages_ref).as_dict().cloned() {
            if let Some(count) = self.dict_resolved(&pages_dict, "Count") {
                if count.as_i64() != Some(pages.len() as i64) {
                    return Err(corrupt("pdf page tree /Count mismatch"));
                }
            }
        }
        self.pages = pages;
        Ok(())
    }

    fn walk_pages(
        &self,
        node: &Obj,
        inherited: Inherited,
        out: &mut Vec<PageInfo>,
        depth: u32,
        visits: &mut usize,
        ancestors: &mut Vec<u32>,
    ) -> Result<()> {
        *visits += 1;
        if *visits > 20_000 || depth > 64 {
            return Err(corrupt("pdf page tree too large or cyclic"));
        }
        let node_num = match node {
            Obj::Ref(n, _) => Some(*n),
            _ => None,
        };
        if node_num.is_some_and(|n| ancestors.contains(&n)) {
            return Err(corrupt("pdf page tree cycle"));
        }
        let resolved = self.resolve(node);
        let dict = resolved
            .as_dict()
            .cloned()
            .ok_or(corrupt("pdf page tree node missing"))?;
        let mut inh = inherited.clone();
        if let Some(b) = self.box_of(&dict, "MediaBox")? {
            inh.media_box = Some(b);
        }
        if let Some(b) = self.box_of(&dict, "CropBox")? {
            inh.crop_box = Some(b);
        }
        if let Some(r) = dict_get(&dict, "Resources") {
            if self.resolve(r).as_dict().is_none() {
                return Err(corrupt("pdf page resources not a dict"));
            }
            inh.resources = Some(r.clone());
        }
        if let Some(r) = self.dict_resolved(&dict, "Rotate") {
            let r = r
                .as_i64()
                .ok_or(corrupt("pdf page rotate not an integer"))?;
            if r % 90 != 0 {
                return Err(corrupt("pdf page rotate not a multiple of 90"));
            }
            inh.rotate = (((r % 360) + 360) % 360) as i32;
        }
        let kind = match self.dict_resolved(&dict, "Type") {
            None => None,
            Some(o) => Some(
                o.as_name()
                    .map(|s| s.to_string())
                    .ok_or(corrupt("pdf page tree /Type not a name"))?,
            ),
        };
        let is_page = match kind.as_deref() {
            Some("Page") => true,
            Some("Pages") => false,
            None => dict_get(&dict, "Contents").is_some(),
            Some(_) => return Err(corrupt("pdf page tree node has wrong /Type")),
        };
        if is_page {
            if out.len() >= 10_000 {
                return Err(corrupt("pdf has too many pages"));
            }
            let media = inh.media_box.unwrap_or([0.0, 0.0, 612.0, 792.0]);
            let mut crop = inh.crop_box.unwrap_or(media);
            // Effective crop box is its intersection with MediaBox.
            crop = [
                crop[0].max(media[0]),
                crop[1].max(media[1]),
                crop[2].min(media[2]),
                crop[3].min(media[3]),
            ];
            if crop[2] <= crop[0] || crop[3] <= crop[1] {
                return Err(corrupt("pdf page crop box is empty"));
            }
            out.push(PageInfo {
                dict,
                crop_box: crop,
                rotate: inh.rotate,
                resources: inh.resources.clone(),
            });
            return Ok(());
        }
        let kids = match self.dict_resolved(&dict, "Kids") {
            Some(Obj::Array(kids)) => kids,
            _ => return Err(corrupt("pdf page tree node has no /Kids")),
        };
        if let Some(n) = node_num {
            ancestors.push(n);
        }
        let mut result = Ok(());
        for kid in &kids {
            result = self.walk_pages(kid, inh.clone(), out, depth + 1, visits, ancestors);
            if result.is_err() {
                break;
            }
        }
        if node_num.is_some() {
            ancestors.pop();
        }
        result
    }

    fn box_of(&self, dict: &[(String, Obj)], key: &str) -> Result<Option<[f32; 4]>> {
        match self.dict_resolved(dict, key) {
            None => Ok(None),
            Some(Obj::Array(a)) if a.len() == 4 => {
                let mut v = [0f32; 4];
                for (i, o) in a.iter().enumerate() {
                    v[i] = self
                        .resolve(o)
                        .as_f32()
                        .filter(|x| x.is_finite() && x.abs() <= 100_000.0)
                        .ok_or(corrupt("pdf page box has non-number"))?;
                }
                let box_ = [
                    v[0].min(v[2]),
                    v[1].min(v[3]),
                    v[0].max(v[2]),
                    v[1].max(v[3]),
                ];
                if box_[2] <= box_[0] || box_[3] <= box_[1] {
                    return Err(corrupt("pdf page box is empty"));
                }
                Ok(Some(box_))
            }
            Some(_) => Err(corrupt("pdf page box is not a 4-number array")),
        }
    }

    // ---- optional content (layers, ISO 32000 §8.11) ---------------------
    //
    // Same rules as crabby-pdf's `optional_content` module (the
    // extraction side): catalog `/OCProperties` + default
    // configuration `/D` (`/BaseState`, `/ON`, `/OFF`, View-event
    // `/AS` View-category usage applications, `/RBGroups`),
    // intent matching against the configuration `/Intent`
    // (default `/View`; a `/Design`-only group does not hide
    // content on screen), OCMD `/P` policies and `/VE`
    // visibility expressions. Unsupported/malformed expressions
    // evaluate hidden and are reported through
    // `optional_content_warnings`; missing/deleted references
    // have no effect (visible).

    fn oc_warn(&self, message: String) {
        let mut warnings = self.oc_warnings.borrow_mut();
        if warnings.len() < 64 && !warnings.contains(&message) {
            warnings.push(message);
        }
    }

    /// True when the catalog carries `/OCProperties`.
    pub fn has_optional_content(&self) -> bool {
        self.optional_content.present
    }

    /// Registered optional content groups with their effective
    /// on-screen visibility under the default configuration.
    pub fn optional_content_groups(&self) -> &[PdfOptionalContentGroup] {
        &self.optional_content.groups
    }

    /// Set (`Some(on)`) or clear (`None`) a session-only
    /// visibility override for a registered group, as the
    /// reader's Layers panel does. Rendering after this call
    /// honours the override (membership policies and `/VE`
    /// expressions included); the file is never modified.
    /// Returns false for an unregistered group. Intent-exempt
    /// groups stay visible whatever the override says, and
    /// `/Locked`/radio-group policy is the caller's (the
    /// extraction-side model enforces both).
    pub fn set_optional_content_override(&mut self, object: u32, on: Option<bool>) -> bool {
        if !self
            .optional_content
            .groups
            .iter()
            .any(|g| g.object == object)
        {
            return false;
        }
        match on {
            Some(on) => {
                self.optional_content.overrides.insert(object, on);
            }
            None => {
                self.optional_content.overrides.remove(&object);
            }
        }
        true
    }

    /// Drop every session visibility override, back to the
    /// configured states.
    pub fn clear_optional_content_overrides(&mut self) {
        self.optional_content.overrides.clear();
    }

    /// Push a session configuration (an alternate
    /// `/Configs` entry selected in the reader's Layers
    /// panel): raw ON/OFF `states` per group object plus
    /// the configuration's `/Intent` names, replacing the
    /// default configuration's states/intents for rendering
    /// (membership policies and `/VE` expressions included).
    /// Session overrides still ride on top. `None` clears
    /// back to the default configuration. The file is never
    /// modified; configuration parsing/policy (locked,
    /// radio groups, `/BaseState`) is the caller's -- the
    /// extraction-side model owns it.
    pub fn set_optional_content_session_config(
        &mut self,
        states: Option<&[(u32, bool)]>,
        intents: &[String],
    ) {
        match states {
            Some(states) => {
                self.optional_content.session_states = Some(states.iter().copied().collect());
                self.optional_content.session_intents = Some(intents.to_vec());
            }
            None => {
                self.optional_content.session_states = None;
                self.optional_content.session_intents = None;
            }
        }
    }

    /// Effective visibility of a registered group right now
    /// (override applied), or `None` when unregistered.
    pub fn optional_content_visible(&self, object: u32) -> Option<bool> {
        let group = self
            .optional_content
            .groups
            .iter()
            .find(|g| g.object == object)?;
        if !self.optional_content.intent_matches(&group.intents) {
            // Intent-exempt in this configuration's context:
            // the group has no effect on screen.
            return Some(true);
        }
        if let Some(on) = self.optional_content.overrides.get(&object) {
            return Some(*on);
        }
        if let Some(states) = &self.optional_content.session_states {
            if let Some(on) = states.get(&object) {
                return Some(*on);
            }
        }
        Some(group.visible)
    }

    /// Warnings from optional-content parsing/evaluation
    /// (unsupported `/VE` operators, malformed memberships,
    /// unapplied `/AS` categories, …), deduplicated.
    pub fn optional_content_warnings(&self) -> Vec<String> {
        self.oc_warnings.borrow().clone()
    }

    fn oc_name_list(&self, value: &Obj) -> Option<Vec<String>> {
        match self.resolve(value) {
            Obj::Name(name) => Some(vec![name]),
            Obj::Array(items) => {
                let mut names = Vec::new();
                for item in &items {
                    match self.resolve(item) {
                        Obj::Name(name) => names.push(name),
                        _ => return None,
                    }
                }
                Some(names)
            }
            _ => None,
        }
    }

    fn oc_ref_list(&self, dict: &[(String, Obj)], key: &str) -> Vec<u32> {
        let Some(value) = dict_get(dict, key) else {
            return Vec::new();
        };
        match self.resolve(value) {
            Obj::Array(items) => items
                .iter()
                .filter_map(|item| match item {
                    Obj::Ref(num, _) => Some(*num),
                    Obj::Null => None,
                    _ => {
                        self.oc_warn(format!(
                            "/{key} entry is not an indirect reference; ignored"
                        ));
                        None
                    }
                })
                .collect(),
            Obj::Ref(num, _) => vec![num],
            Obj::Null => Vec::new(),
            _ => {
                self.oc_warn(format!("/{key} is not an array of references; ignored"));
                Vec::new()
            }
        }
    }

    fn parse_optional_content(&self) -> OptionalContentState {
        let mut state = OptionalContentState::default();
        let Some(root) = dict_get(&self.trailer, "Root").cloned() else {
            return state;
        };
        let catalog = self.resolve(&root);
        let Some(catalog) = catalog.as_dict() else {
            return state;
        };
        let Some(props_value) = dict_get(catalog, "OCProperties").cloned() else {
            return state;
        };
        state.present = true;
        let props = self.resolve(&props_value);
        let Some(props) = props.as_dict().cloned() else {
            self.oc_warn(
                "catalog /OCProperties is not a readable dictionary; \
                 optional-content visibility not applied"
                    .to_string(),
            );
            return state;
        };

        let mut group_dicts: Vec<(u32, Vec<(String, Obj)>)> = Vec::new();
        match self.dict_resolved(&props, "OCGs") {
            Some(Obj::Array(items)) => {
                let mut seen = std::collections::HashSet::new();
                for item in &items {
                    match item {
                        Obj::Ref(num, _) => {
                            if !seen.insert(*num) {
                                self.oc_warn(format!(
                                    "optional content group {num} 0 R is registered twice in /OCGs"
                                ));
                                continue;
                            }
                            match self.resolve(item).as_dict().cloned() {
                                Some(dict) => group_dicts.push((*num, dict)),
                                None => self.oc_warn(format!(
                                    "optional content group {num} 0 R in /OCGs is missing or unreadable"
                                )),
                            }
                        }
                        Obj::Null => {}
                        _ => self.oc_warn(
                            "/OCGs entry is not an indirect reference; ignored".to_string(),
                        ),
                    }
                }
            }
            Some(_) => {
                self.oc_warn("/OCProperties /OCGs is not an array; no groups registered".into())
            }
            None => self.oc_warn("/OCProperties has no /OCGs array; no groups registered".into()),
        }

        let config = match self.dict_resolved(&props, "D") {
            Some(obj) => match obj.as_dict().cloned() {
                Some(dict) => dict,
                None => {
                    self.oc_warn(
                        "/OCProperties /D is not a readable dictionary; all groups start ON".into(),
                    );
                    Vec::new()
                }
            },
            None => {
                self.oc_warn(
                    "/OCProperties has no default configuration /D; all groups start ON".into(),
                );
                Vec::new()
            }
        };

        if let Some(intent) = dict_get(&config, "Intent") {
            match self.oc_name_list(intent) {
                Some(names) if !names.is_empty() => state.config_intents = names,
                Some(_) => {
                    state.config_intents = Vec::new();
                    self.oc_warn(
                        "default configuration /Intent is empty; optional content has no effect"
                            .into(),
                    );
                }
                None => self
                    .oc_warn("default configuration /Intent is malformed; assuming /View".into()),
            }
        }

        let base_on = match self
            .dict_resolved(&config, "BaseState")
            .and_then(|o| o.as_name().map(str::to_string))
            .as_deref()
        {
            None | Some("ON") | Some("Unchanged") => true,
            Some("OFF") => false,
            Some(other) => {
                self.oc_warn(format!(
                    "default configuration /BaseState /{other} is not ON/OFF/Unchanged; assuming ON"
                ));
                true
            }
        };
        let mut on_state: HashMap<u32, bool> =
            group_dicts.iter().map(|(num, _)| (*num, base_on)).collect();
        let on_list = self.oc_ref_list(&config, "ON");
        let off_list = self.oc_ref_list(&config, "OFF");
        for num in &on_list {
            match on_state.get_mut(num) {
                Some(s) => *s = true,
                None => self.oc_warn(format!(
                    "default configuration /ON lists unregistered group {num} 0 R"
                )),
            }
        }
        for num in &off_list {
            if on_list.contains(num) {
                self.oc_warn(format!("group {num} 0 R is in both /ON and /OFF; OFF wins"));
            }
            match on_state.get_mut(num) {
                Some(s) => *s = false,
                None => self.oc_warn(format!(
                    "default configuration /OFF lists unregistered group {num} 0 R"
                )),
            }
        }

        // /AS usage applications: View event + View category.
        if let Some(Obj::Array(apps)) = self.dict_resolved(&config, "AS") {
            for app in &apps {
                self.oc_apply_usage_application(app, &group_dicts, &mut on_state);
            }
        }

        // /RBGroups radio-button exclusivity: first ON wins.
        if let Some(Obj::Array(rb_groups)) = self.dict_resolved(&config, "RBGroups") {
            for rb in &rb_groups {
                let Obj::Array(members) = self.resolve(rb) else {
                    continue;
                };
                let mut kept_on = false;
                for member in &members {
                    let Obj::Ref(num, _) = member else { continue };
                    if on_state.get(num) == Some(&true) {
                        if kept_on {
                            on_state.insert(*num, false);
                            self.oc_warn(format!(
                                "radio-button group has several ON members; {num} 0 R turned OFF"
                            ));
                        } else {
                            kept_on = true;
                        }
                    }
                }
            }
        }

        for (num, dict) in &group_dicts {
            if self
                .dict_resolved(dict, "Type")
                .and_then(|o| o.as_name().map(str::to_string))
                .as_deref()
                != Some("OCG")
            {
                self.oc_warn(format!(
                    "registered optional content object {num} 0 R has no /Type /OCG"
                ));
            }
            let name = match self.dict_resolved(dict, "Name") {
                Some(Obj::Str(bytes)) => decode_pdf_text_string(&bytes),
                _ => String::new(),
            };
            let intents = match dict_get(dict, "Intent") {
                Some(value) => self.oc_name_list(value).unwrap_or_else(|| {
                    self.oc_warn(format!(
                        "group {num} 0 R /Intent is malformed; assuming /View"
                    ));
                    vec!["View".to_string()]
                }),
                None => vec!["View".to_string()],
            };
            let on = on_state.get(num).copied().unwrap_or(true);
            let visible = !state.intent_matches(&intents) || on;
            state.states.insert(*num, visible);
            state.groups.push(PdfOptionalContentGroup {
                object: *num,
                name,
                on,
                visible,
                intents,
            });
        }
        state
    }

    fn oc_apply_usage_application(
        &self,
        app: &Obj,
        group_dicts: &[(u32, Vec<(String, Obj)>)],
        on_state: &mut HashMap<u32, bool>,
    ) {
        let app = self.resolve(app);
        let Some(app) = app.as_dict() else {
            self.oc_warn("/AS usage application is not a readable dictionary; ignored".into());
            return;
        };
        let event = self
            .dict_resolved(app, "Event")
            .and_then(|o| o.as_name().map(str::to_string));
        match event.as_deref() {
            Some("View") => {}
            Some("Print") | Some("Export") => {
                self.oc_warn(format!(
                    "/AS {} usage application is not applied to on-screen extraction/rendering",
                    event.unwrap()
                ));
                return;
            }
            other => {
                self.oc_warn(format!(
                    "/AS usage application has unsupported /Event {}; ignored",
                    other
                        .map(|n| format!("/{n}"))
                        .unwrap_or_else(|| "(missing)".into())
                ));
                return;
            }
        }
        let categories = match dict_get(app, "Category") {
            Some(value) => self.oc_name_list(value).unwrap_or_default(),
            None => Vec::new(),
        };
        for category in &categories {
            if category != "View" {
                self.oc_warn(format!(
                    "/AS View application category /{category} is not evaluated \
                     (only /View usage recommendations are applied)"
                ));
            }
        }
        if !categories.iter().any(|c| c == "View") {
            return;
        }
        let Some(Obj::Array(members)) = self.dict_resolved(app, "OCGs") else {
            self.oc_warn(
                "/AS View application lists no /OCGs; no groups automatically managed".into(),
            );
            return;
        };
        for member in &members {
            let Obj::Ref(num, _) = member else { continue };
            let Some((_, group)) = group_dicts.iter().find(|(n, _)| n == num) else {
                self.oc_warn(format!(
                    "/AS View application lists unregistered group {num} 0 R"
                ));
                continue;
            };
            let view_state = self
                .dict_resolved(group, "Usage")
                .and_then(|usage| {
                    usage
                        .as_dict()
                        .and_then(|usage| self.dict_resolved(usage, "View"))
                })
                .and_then(|view| {
                    view.as_dict()
                        .and_then(|view| self.dict_resolved(view, "ViewState"))
                })
                .and_then(|o| o.as_name().map(str::to_string));
            match view_state.as_deref() {
                Some("ON") => {
                    on_state.insert(*num, true);
                }
                Some("OFF") => {
                    on_state.insert(*num, false);
                }
                Some(other) => self.oc_warn(format!(
                    "group {num} 0 R /Usage /View /ViewState /{other} is not ON/OFF; ignored"
                )),
                None => {}
            }
        }
    }

    /// Visibility of an `/OC` value (group or membership
    /// dictionary, inline or referenced).
    fn oc_visible_value(&self, value: &Obj) -> bool {
        let mut seen = std::collections::HashSet::new();
        self.eval_oc_value(value, 0, &mut seen).unwrap_or(true)
    }

    /// Visibility named by a dictionary's `/OC` entry (Form /
    /// image XObject); absent entry = visible.
    fn oc_dict_entry_visible(&self, dict: &[(String, Obj)]) -> bool {
        match dict_get(dict, "OC") {
            Some(value) => self.oc_visible_value(value),
            None => true,
        }
    }

    /// `None` = no effect (null/deleted/not optional content).
    fn eval_oc_value(
        &self,
        value: &Obj,
        depth: usize,
        seen: &mut std::collections::HashSet<u32>,
    ) -> Option<bool> {
        if depth > 50 {
            self.oc_warn(
                "optional-content visibility expression nested too deeply; treated as hidden"
                    .into(),
            );
            return Some(false);
        }
        match value {
            Obj::Null => None,
            Obj::Ref(num, _) => {
                if let Some(visible) = self.optional_content_visible(*num) {
                    return Some(visible);
                }
                if let Some(visible) = self.optional_content.states.get(num) {
                    return Some(*visible);
                }
                if !seen.insert(*num) {
                    self.oc_warn(format!(
                        "optional-content membership reference {num} 0 R is cyclic; treated as hidden"
                    ));
                    return Some(false);
                }
                let resolved = self.get_object(*num);
                let result = match resolved.as_dict() {
                    Some(dict) => {
                        let dict = dict.clone();
                        match self.eval_oc_dict(&dict, depth + 1, seen) {
                            Some(visible) => Some(visible),
                            None => {
                                self.oc_warn(format!(
                                    "optional content group {num} 0 R is not registered in /OCProperties; treated as ON"
                                ));
                                Some(true)
                            }
                        }
                    }
                    None => {
                        if matches!(resolved, Obj::Null) {
                            None // deleted/missing: no effect
                        } else {
                            self.oc_warn(
                                "optional-content value is not a group or membership dictionary; treated as visible"
                                    .into(),
                            );
                            Some(true)
                        }
                    }
                };
                seen.remove(num);
                result
            }
            Obj::Dict(dict) | Obj::Stream(dict, _) => self.eval_oc_dict(dict, depth, seen),
            _ => {
                self.oc_warn(
                    "optional-content value is not a group or membership dictionary; treated as visible"
                        .into(),
                );
                Some(true)
            }
        }
    }

    fn eval_oc_dict(
        &self,
        dict: &[(String, Obj)],
        depth: usize,
        seen: &mut std::collections::HashSet<u32>,
    ) -> Option<bool> {
        let kind = self
            .dict_resolved(dict, "Type")
            .and_then(|o| o.as_name().map(str::to_string));
        match kind.as_deref() {
            // Inline/unregistered group: no configured state
            // can name it, so ON (intent exemption is also
            // visible).
            Some("OCG") => Some(true),
            Some("OCMD") => Some(self.eval_ocmd(dict, depth, seen)),
            _ if dict_get(dict, "OCGs").is_some() || dict_get(dict, "VE").is_some() => {
                self.oc_warn("optional content membership dictionary has no /Type /OCMD".into());
                Some(self.eval_ocmd(dict, depth, seen))
            }
            _ => None,
        }
    }

    fn eval_ocmd(
        &self,
        dict: &[(String, Obj)],
        depth: usize,
        seen: &mut std::collections::HashSet<u32>,
    ) -> bool {
        if let Some(ve) = dict_get(dict, "VE") {
            let ve = self.resolve(ve);
            return self.eval_oc_expression(&ve, depth + 1, seen);
        }
        let policy = self
            .dict_resolved(dict, "P")
            .and_then(|o| o.as_name().map(str::to_string));
        if let Some(other) = &policy {
            if !matches!(other.as_str(), "AnyOn" | "AllOn" | "AnyOff" | "AllOff") {
                self.oc_warn(format!(
                    "optional content membership /P /{other} is not a known policy; treated as hidden"
                ));
                return false;
            }
        }
        let mut states: Vec<bool> = Vec::new();
        match dict_get(dict, "OCGs") {
            Some(value) => match self.resolve(value) {
                Obj::Array(items) => {
                    for item in &items {
                        if let Some(visible) = self.eval_oc_value(item, depth + 1, seen) {
                            states.push(visible);
                        }
                    }
                }
                single => {
                    // A single dictionary/reference, or null.
                    if let Some(original) = dict_get(dict, "OCGs") {
                        let _ = single;
                        if let Some(visible) = self.eval_oc_value(original, depth + 1, seen) {
                            states.push(visible);
                        }
                    }
                }
            },
            None => {}
        }
        if states.is_empty() {
            return true; // no groups: no effect
        }
        match policy.as_deref() {
            Some("AllOn") => states.iter().all(|v| *v),
            Some("AnyOff") => states.iter().any(|v| !*v),
            Some("AllOff") => states.iter().all(|v| !*v),
            _ => states.iter().any(|v| *v), // AnyOn (default)
        }
    }

    fn eval_oc_expression(
        &self,
        value: &Obj,
        depth: usize,
        seen: &mut std::collections::HashSet<u32>,
    ) -> bool {
        if depth > 50 {
            self.oc_warn(
                "optional-content /VE expression nested too deeply; treated as hidden".into(),
            );
            return false;
        }
        let Obj::Array(items) = value else {
            self.oc_warn("optional-content /VE is not an array; treated as hidden".into());
            return false;
        };
        let operator = items
            .first()
            .map(|o| self.resolve(o))
            .and_then(|o| o.as_name().map(str::to_string));
        let Some(operator) = operator else {
            self.oc_warn(
                "optional-content /VE does not start with /And, /Or or /Not; treated as hidden"
                    .into(),
            );
            return false;
        };
        if !matches!(operator.as_str(), "And" | "Or" | "Not") {
            self.oc_warn(format!(
                "optional-content /VE operator /{operator} is unsupported; treated as hidden"
            ));
            return false;
        }
        let operands = &items[1..];
        if operands.is_empty() || (operator == "Not" && operands.len() != 1) {
            self.oc_warn(format!(
                "optional-content /VE /{operator} has {} operand(s); treated as hidden",
                operands.len()
            ));
            return false;
        }
        let mut values = Vec::with_capacity(operands.len());
        for operand in operands {
            let value = match operand {
                Obj::Array(_) => self.eval_oc_expression(operand, depth + 1, seen),
                Obj::Ref(_, _) | Obj::Dict(_) | Obj::Stream(_, _) => {
                    match self.eval_oc_value(operand, depth + 1, seen) {
                        Some(visible) => visible,
                        None => {
                            self.oc_warn(
                                "optional-content /VE operand is missing or deleted; treated as hidden"
                                    .into(),
                            );
                            return false;
                        }
                    }
                }
                _ => {
                    self.oc_warn(
                        "optional-content /VE operand is not a group, membership dictionary or nested expression; treated as hidden"
                            .into(),
                    );
                    return false;
                }
            };
            values.push(value);
        }
        match operator.as_str() {
            "And" => values.iter().all(|v| *v),
            "Or" => values.iter().any(|v| *v),
            _ => !values[0], // Not
        }
    }

    // ---- stream filters -------------------------------------------------

    fn decode_stream(&self, dict: &[(String, Obj)], raw: &[u8]) -> Result<Vec<u8>> {
        // A malformed Filter/DecodeParms entry must not silently
        // degrade to "unfiltered" or "no parameters".
        let filters: Vec<String> = match self.dict_resolved(dict, "Filter") {
            None => Vec::new(),
            Some(Obj::Name(n)) => vec![n],
            Some(Obj::Array(a)) => {
                if a.is_empty() {
                    return Err(corrupt("pdf stream filter array is empty"));
                }
                let mut out = Vec::with_capacity(a.len());
                for o in &a {
                    match self.resolve(o) {
                        Obj::Name(n) => out.push(n),
                        _ => return Err(corrupt("pdf stream filter is not a name")),
                    }
                }
                out
            }
            Some(_) => return Err(corrupt("pdf stream filter is not a name")),
        };
        let parms: Vec<Option<Vec<(String, Obj)>>> = match self
            .dict_resolved(dict, "DecodeParms")
            .or_else(|| self.dict_resolved(dict, "DP"))
        {
            None => vec![None; filters.len()],
            Some(Obj::Dict(d)) => {
                if filters.len() != 1 {
                    return Err(corrupt("pdf decode parms do not match filters"));
                }
                vec![Some(d)]
            }
            Some(Obj::Array(a)) => {
                if a.len() != filters.len() {
                    return Err(corrupt("pdf decode parms do not match filters"));
                }
                let mut out = Vec::with_capacity(a.len());
                for o in &a {
                    match self.resolve(o) {
                        Obj::Dict(d) => out.push(Some(d)),
                        Obj::Null => out.push(None),
                        _ => return Err(corrupt("pdf decode parms entry is not a dict")),
                    }
                }
                out
            }
            Some(_) => return Err(corrupt("pdf decode parms is not a dict")),
        };
        let mut data = raw.to_vec();
        for (i, filter) in filters.iter().enumerate() {
            let parm = parms.get(i).cloned().flatten();
            data = apply_filter(filter, &data, parm.as_deref())?;
            if data.len() > MAX_STREAM {
                return Err(unsupported("pdf stream too large"));
            }
        }
        Ok(data)
    }
}

#[derive(Clone)]
struct Inherited {
    media_box: Option<[f32; 4]>,
    crop_box: Option<[f32; 4]>,
    resources: Option<Obj>,
    rotate: i32,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn parse_startxref(data: &[u8]) -> Option<usize> {
    let tail_start = data.len().saturating_sub(2048);
    let pos = rfind_subslice(&data[tail_start..], b"startxref")? + tail_start;
    let mut lex = Lexer::new(data, pos + 9);
    lex.keyword()?.parse().ok()
}

/// Cross-reference section offsets of a linearized file
/// (Annex F): [first-page section, main section]. The
/// linearization dictionary is the first indirect object and
/// the first-page section immediately follows it; `/T` in the
/// dictionary locates the main table's first entry (or the
/// main xref stream object). `None` entries when the first
/// object carries no `/Linearized` entry or a section cannot
/// be located. Validation of the dictionary itself lives in
/// crabby-pdf's `linearized` module; these are only the
/// recovery offsets.
fn linearized_sections(data: &[u8]) -> [Option<usize>; 2] {
    let window = data.len().min(4096);
    let mut i = 0;
    while i < window {
        if data[i].is_ascii_digit() && (i == 0 || matches!(data[i - 1], b'\n' | b'\r')) {
            let mut lex = Lexer::new(data, i);
            let is_object = lex.keyword().and_then(|t| t.parse::<u32>().ok()).is_some()
                && lex.keyword().and_then(|t| t.parse::<u32>().ok()).is_some()
                && lex.keyword().as_deref() == Some("obj");
            if is_object {
                let Some(end) = find_subslice(&data[i..], b"endobj").map(|e| e + i) else {
                    return [None, None];
                };
                let dict = &data[i..end];
                if find_subslice(dict, b"/Linearized").is_none() {
                    return [None, None];
                }
                let mut pos = end + "endobj".len();
                while pos < data.len() && data[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                let first = if pos < data.len()
                    && (data[pos..].starts_with(b"xref") || data[pos].is_ascii_digit())
                {
                    Some(pos)
                } else {
                    None
                };
                // /T value: first integer after the /T name.
                let main = find_subslice(dict, b"/T ").and_then(|at| {
                    let mut lex = Lexer::new(dict, at + 3);
                    let t: usize = lex.keyword()?.parse().ok()?;
                    if t >= data.len() {
                        return None;
                    }
                    if data[t..].starts_with(b"xref")
                        || data[t].is_ascii_digit() && {
                            // Entry offset: an `xref` keyword with
                            // only a subsection header before it.
                            let window_start = t.saturating_sub(64);
                            match rfind_subslice(&data[window_start..t], b"xref") {
                                Some(rel) => {
                                    let between = &data[window_start + rel + 4..t];
                                    between
                                        .iter()
                                        .all(|b| b.is_ascii_whitespace() || b.is_ascii_digit())
                                }
                                None => false,
                            }
                        }
                    {
                        // Normalize an entry offset back to its
                        // section keyword; a stream object or
                        // keyword offset stands as-is.
                        let window_start = t.saturating_sub(64);
                        if data[t..].starts_with(b"xref") {
                            Some(t)
                        } else if let Some(rel) = rfind_subslice(&data[window_start..t], b"xref") {
                            Some(window_start + rel)
                        } else {
                            Some(t)
                        }
                    } else {
                        None
                    }
                });
                return [first, main];
            }
        }
        i += 1;
    }
    [None, None]
}

fn parm_int(parms: Option<&[(String, Obj)]>, key: &str, default: i64) -> Result<i64> {
    match parms.and_then(|p| dict_get(p, key)) {
        None => Ok(default),
        Some(Obj::Int(i)) => Ok(*i),
        Some(_) => Err(corrupt("pdf decode parm is not an integer")),
    }
}

fn apply_filter(filter: &str, data: &[u8], parms: Option<&[(String, Obj)]>) -> Result<Vec<u8>> {
    match filter {
        "FlateDecode" | "Fl" => {
            let out =
                inflate_zlib(data).or_else(|_| inflate_zlib(&[&[0x78, 0x9c], data].concat()))?;
            apply_predictor(out, parms)
        }
        "LZWDecode" | "LZW" => {
            let early = parm_int(parms, "EarlyChange", 1)?;
            if early != 0 && early != 1 {
                return Err(corrupt("pdf LZW EarlyChange is not 0 or 1"));
            }
            let out = lzw_decode(data, early != 0)?;
            apply_predictor(out, parms)
        }
        "ASCIIHexDecode" | "AHx" => {
            let mut nibbles = Vec::new();
            let mut ended = false;
            for &b in data {
                if ended {
                    if !is_ws(b) {
                        return Err(corrupt("data after ASCIIHex end-of-data"));
                    }
                    continue;
                }
                if b == b'>' {
                    ended = true;
                } else if is_ws(b) {
                    continue;
                } else if let Some(v) = (b as char).to_digit(16) {
                    nibbles.push(v as u8);
                } else {
                    return Err(corrupt("bad ASCIIHex data"));
                }
            }
            if nibbles.len() % 2 == 1 {
                nibbles.push(0);
            }
            Ok(nibbles.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
        }
        "ASCII85Decode" | "A85" => ascii85_decode(data),
        "RunLengthDecode" | "RL" => {
            let mut out = Vec::new();
            let mut i = 0;
            while i < data.len() {
                let len = data[i];
                i += 1;
                if len == 128 {
                    if data[i..].iter().any(|&b| !is_ws(b)) {
                        return Err(corrupt("data after RunLength end-of-data"));
                    }
                    break;
                } else if len < 128 {
                    let n = len as usize + 1;
                    if i + n > data.len() {
                        return Err(corrupt("RunLength literal run truncated"));
                    }
                    out.extend_from_slice(&data[i..i + n]);
                    i += n;
                } else {
                    let b = *data
                        .get(i)
                        .ok_or(corrupt("RunLength repeat run truncated"))?;
                    out.extend(std::iter::repeat_n(b, 257 - len as usize));
                    i += 1;
                }
                if out.len() > MAX_STREAM {
                    return Err(unsupported("pdf stream too large"));
                }
            }
            Ok(out)
        }
        "DCTDecode" | "DCT" => Err(unsupported("dct stream handled as image")),
        "CCITTFaxDecode" | "CCF" => Err(unsupported("ccitt fax pdf image")),
        "JBIG2Decode" => Err(unsupported("jbig2 pdf image")),
        "JPXDecode" => Err(unsupported("jpeg2000 pdf image")),
        "Crypt" => Err(unsupported("encrypted pdf stream")),
        _ => Err(unsupported("unknown pdf stream filter")),
    }
}

fn apply_predictor(data: Vec<u8>, parms: Option<&[(String, Obj)]>) -> Result<Vec<u8>> {
    let Some(parms) = parms else { return Ok(data) };
    let predictor = parm_int(Some(parms), "Predictor", 1)?;
    if predictor == 1 {
        return Ok(data);
    }
    if predictor != 2 && !(10..=15).contains(&predictor) {
        return Err(corrupt("unknown pdf predictor"));
    }
    let columns = parm_int(Some(parms), "Columns", 1)?;
    let colors = parm_int(Some(parms), "Colors", 1)?;
    let bpc = parm_int(Some(parms), "BitsPerComponent", 8)?;
    if !(1..=1_000_000).contains(&columns)
        || !(1..=4).contains(&colors)
        || ![1, 2, 4, 8, 16].contains(&bpc)
    {
        return Err(corrupt("pdf predictor geometry out of range"));
    }
    let (columns, colors, bpc) = (columns as usize, colors as usize, bpc as usize);
    let row_bytes = columns
        .checked_mul(colors)
        .and_then(|v| v.checked_mul(bpc))
        .map(|v| v.div_ceil(8))
        .ok_or(corrupt("pdf predictor row overflow"))?;
    if row_bytes == 0 || row_bytes > MAX_STREAM {
        return Err(corrupt("pdf predictor row too large"));
    }
    let bpp = (colors * bpc).div_ceil(8).max(1);
    if predictor == 2 {
        // TIFF horizontal differencing. Other component depths
        // are refused rather than returned still-differenced.
        if bpc != 8 {
            return Err(unsupported("TIFF predictor component depth"));
        }
        if data.len() % row_bytes != 0 {
            return Err(corrupt("pdf predictor row truncated"));
        }
        let mut out = data;
        for row in out.chunks_mut(row_bytes) {
            for i in bpp..row.len() {
                row[i] = row[i].wrapping_add(row[i - bpp]);
            }
        }
        return Ok(out);
    }
    // PNG predictors: each row prefixed with a filter byte.
    // A partial final row is truncation, not zero padding.
    if data.len() % (row_bytes + 1) != 0 {
        return Err(corrupt("pdf predictor row truncated"));
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = vec![0u8; row_bytes];
    let mut pos = 0;
    while pos < data.len() {
        let filter = data[pos];
        pos += 1;
        // Predictors 10-14 name one fixed PNG algorithm;
        // 15 allows any per row.
        let expected = match predictor {
            10 => Some(0),
            11 => Some(1),
            12 => Some(2),
            13 => Some(3),
            14 => Some(4),
            _ => None,
        };
        if expected.is_some_and(|e| e != filter) {
            return Err(corrupt("png predictor row filter mismatch"));
        }
        let mut row = data[pos..pos + row_bytes].to_vec();
        pos += row_bytes;
        match filter {
            0 => {}
            1 => {
                for i in bpp..row_bytes {
                    row[i] = row[i].wrapping_add(row[i - bpp]);
                }
            }
            2 => {
                for i in 0..row_bytes {
                    row[i] = row[i].wrapping_add(prev[i]);
                }
            }
            3 => {
                for i in 0..row_bytes {
                    let left = if i >= bpp { row[i - bpp] as u16 } else { 0 };
                    row[i] = row[i].wrapping_add(((left + prev[i] as u16) / 2) as u8);
                }
            }
            4 => {
                for i in 0..row_bytes {
                    let a = if i >= bpp { row[i - bpp] as i32 } else { 0 };
                    let b = prev[i] as i32;
                    let c = if i >= bpp { prev[i - bpp] as i32 } else { 0 };
                    let p = a + b - c;
                    let pa = (p - a).abs();
                    let pb = (p - b).abs();
                    let pc = (p - c).abs();
                    let pred = if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    };
                    row[i] = row[i].wrapping_add(pred as u8);
                }
            }
            _ => return Err(corrupt("bad png predictor filter")),
        }
        out.extend_from_slice(&row);
        prev = row;
        if out.len() > MAX_STREAM {
            return Err(unsupported("pdf stream too large"));
        }
    }
    Ok(out)
}

fn ascii85_decode(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut group: Vec<u8> = Vec::new();
    let mut i = 0;
    if data.starts_with(b"<~") {
        i = 2;
    }
    while i < data.len() {
        let b = data[i];
        i += 1;
        if is_ws(b) {
            continue;
        }
        if b == b'~' {
            if data.get(i) != Some(&b'>') {
                return Err(corrupt("bad ascii85 terminator"));
            }
            if data[i + 1..].iter().any(|&b| !is_ws(b)) {
                return Err(corrupt("data after ascii85 end-of-data"));
            }
            break;
        }
        if b == b'z' && group.is_empty() {
            out.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        if !(33..=117).contains(&b) {
            return Err(corrupt("bad ascii85 data"));
        }
        group.push(b - 33);
        if group.len() == 5 {
            let mut val: u64 = 0;
            for &g in &group {
                val = val * 85 + g as u64;
            }
            if val > u32::MAX as u64 {
                return Err(corrupt("ascii85 group overflow"));
            }
            out.extend_from_slice(&(val as u32).to_be_bytes());
            group.clear();
        }
        if out.len() > MAX_STREAM {
            return Err(unsupported("pdf stream too large"));
        }
    }
    if group.len() == 1 {
        return Err(corrupt("ascii85 final group of one character"));
    }
    if !group.is_empty() {
        let n = group.len();
        while group.len() < 5 {
            group.push(84);
        }
        let mut val: u64 = 0;
        for &g in &group {
            val = val * 85 + g as u64;
        }
        if val > u32::MAX as u64 {
            return Err(corrupt("ascii85 group overflow"));
        }
        out.extend_from_slice(&(val as u32).to_be_bytes()[..n - 1]);
    }
    Ok(out)
}

/// PDF LZWDecode (MSB-first codes, clear=256, EOD=257).
fn lzw_decode(data: &[u8], early_change: bool) -> Result<Vec<u8>> {
    let mut table: Vec<Vec<u8>> = (0..256).map(|i| vec![i as u8]).collect();
    table.push(Vec::new()); // 256 clear
    table.push(Vec::new()); // 257 EOD
    let mut code_len = 9u32;
    let mut bit_pos = 0usize;
    let total_bits = data.len() * 8;
    let mut prev: Option<Vec<u8>> = None;
    let mut out = Vec::new();
    let mut saw_eod = false;
    let read_code = |bit_pos: &mut usize, len: u32| -> Option<u32> {
        if *bit_pos + len as usize > total_bits {
            return None;
        }
        let mut v = 0u32;
        for _ in 0..len {
            let byte = data[*bit_pos / 8];
            let bit = (byte >> (7 - (*bit_pos % 8))) & 1;
            v = (v << 1) | bit as u32;
            *bit_pos += 1;
        }
        Some(v)
    };
    while let Some(code) = read_code(&mut bit_pos, code_len) {
        if code == 256 {
            table.truncate(258);
            code_len = 9;
            prev = None;
            continue;
        }
        if code == 257 {
            saw_eod = true;
            break;
        }
        let entry: Vec<u8> = if (code as usize) < table.len() && !table[code as usize].is_empty() {
            table[code as usize].clone()
        } else if code as usize == table.len() {
            let p = prev.as_ref().ok_or(corrupt("bad lzw code"))?;
            let mut e = p.clone();
            e.push(p[0]);
            e
        } else {
            return Err(corrupt("bad lzw code"));
        };
        if entry.len() > 65_536 {
            return Err(corrupt("lzw dictionary string too long"));
        }
        out.extend_from_slice(&entry);
        if out.len() > MAX_STREAM {
            return Err(unsupported("pdf stream too large"));
        }
        if let Some(p) = &prev {
            if table.len() < 4096 {
                let mut new_entry = p.clone();
                new_entry.push(entry[0]);
                table.push(new_entry);
                let limit = if early_change {
                    (1usize << code_len) - 1
                } else {
                    1usize << code_len
                };
                if table.len() >= limit && code_len < 12 {
                    code_len += 1;
                }
            }
        }
        prev = Some(entry);
    }
    if !saw_eod {
        return Err(corrupt("lzw stream ends without end-of-data"));
    }
    if bit_pos.div_ceil(8) < data.len() {
        return Err(corrupt("data after lzw end-of-data"));
    }
    Ok(out)
}

// ------------------------------------------------------------------ canvas

#[derive(Clone, Copy, Debug)]
struct Matrix([f32; 6]);

impl Matrix {
    const IDENTITY: Matrix = Matrix([1.0, 0.0, 0.0, 1.0, 0.0, 0.0]);
    fn mul(self, other: Matrix) -> Matrix {
        // self ∘ other: apply other first, then self.
        let [a1, b1, c1, d1, e1, f1] = self.0;
        let [a2, b2, c2, d2, e2, f2] = other.0;
        Matrix([
            a1 * a2 + c1 * b2,
            b1 * a2 + d1 * b2,
            a1 * c2 + c1 * d2,
            b1 * c2 + d1 * d2,
            a1 * e2 + c1 * f2 + e1,
            b1 * e2 + d1 * f2 + f1,
        ])
    }
    fn point(self, x: f32, y: f32) -> (f32, f32) {
        (
            self.0[0] * x + self.0[2] * y + self.0[4],
            self.0[1] * x + self.0[3] * y + self.0[5],
        )
    }
    fn inverse(self) -> Option<Matrix> {
        let [a, b, c, d, e, f] = self.0;
        let det = a * d - b * c;
        if det.abs() < 1e-12 {
            return None;
        }
        Some(Matrix([
            d / det,
            -b / det,
            -c / det,
            a / det,
            (c * f - d * e) / det,
            (b * e - a * f) / det,
        ]))
    }
    /// Average scale factor (for line widths / font sizes).
    fn scale(self) -> f32 {
        let sx = (self.0[0].powi(2) + self.0[1].powi(2)).sqrt();
        let sy = (self.0[2].powi(2) + self.0[3].powi(2)).sqrt();
        (sx + sy) / 2.0
    }
}

struct Canvas {
    w: u32,
    h: u32,
    pixels: Vec<u32>,
}

impl Canvas {
    fn new(w: u32, h: u32) -> Canvas {
        Canvas {
            w,
            h,
            pixels: vec![0xFF_FFFFFF; (w * h) as usize],
        }
    }
    fn fill_all(&mut self, argb: u32) {
        self.pixels.fill(argb);
    }
    /// Source-over blend `rgb` (0xRRGGBB) with coverage 0..=1.
    fn blend(&mut self, x: i32, y: i32, rgb: u32, coverage: f32, clip: Option<&[f32]>) {
        if coverage <= 0.0 || x < 0 || y < 0 || x >= self.w as i32 || y >= self.h as i32 {
            return;
        }
        let idx = (y as u32 * self.w + x as u32) as usize;
        let mut cov = coverage.clamp(0.0, 1.0);
        if let Some(clip) = clip {
            cov *= clip[idx];
            if cov <= 0.0 {
                return;
            }
        }
        let dst = self.pixels[idx];
        let blend_ch =
            |s: u32, d: u32| -> u32 { (s as f32 * cov + d as f32 * (1.0 - cov)).round() as u32 };
        let r = blend_ch((rgb >> 16) & 0xff, (dst >> 16) & 0xff);
        let g = blend_ch((rgb >> 8) & 0xff, (dst >> 8) & 0xff);
        let b = blend_ch(rgb & 0xff, dst & 0xff);
        self.pixels[idx] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
    }
}

/// One subpath: device-space points, whether closed.
type Subpath = (Vec<(f32, f32)>, bool);

fn winding_number(polys: &[Subpath], x: f32, y: f32) -> i32 {
    let mut wn = 0i32;
    for (pts, _) in polys {
        if pts.len() < 2 {
            continue;
        }
        for i in 0..pts.len() {
            let (x1, y1) = pts[i];
            let (x2, y2) = pts[(i + 1) % pts.len()];
            if y1 <= y {
                if y2 > y && is_left(x1, y1, x2, y2, x, y) > 0.0 {
                    wn += 1;
                }
            } else if y2 <= y && is_left(x1, y1, x2, y2, x, y) < 0.0 {
                wn -= 1;
            }
        }
    }
    wn
}
fn is_left(x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) -> f32 {
    (x2 - x1) * (y - y1) - (x - x1) * (y2 - y1)
}

/// Coverage of a path at each pixel in its bbox, 4x4 supersampled.
/// Returns (x0, y0, x1, y1, coverage) with coverage row-major over the bbox.
fn path_coverage(
    canvas_w: u32,
    canvas_h: u32,
    polys: &[Subpath],
    even_odd: bool,
) -> Option<(i32, i32, i32, i32, Vec<f32>)> {
    let (mut min_x, mut min_y) = (f32::INFINITY, f32::INFINITY);
    let (mut max_x, mut max_y) = (f32::NEG_INFINITY, f32::NEG_INFINITY);
    for (pts, _) in polys {
        for &(x, y) in pts {
            if x.is_finite() && y.is_finite() {
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
            }
        }
    }
    if !min_x.is_finite() {
        return None;
    }
    let x0 = (min_x.floor() as i32).max(0);
    let y0 = (min_y.floor() as i32).max(0);
    let x1 = (max_x.ceil() as i32).min(canvas_w as i32);
    let y1 = (max_y.ceil() as i32).min(canvas_h as i32);
    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    // Fast path: single axis-aligned rectangle.
    if polys.len() == 1 && polys[0].0.len() == 4 {
        let p = &polys[0].0;
        let xs: Vec<f32> = p.iter().map(|q| q.0).collect();
        let ys: Vec<f32> = p.iter().map(|q| q.1).collect();
        let (rx0, rx1) = (
            xs.iter().cloned().fold(f32::INFINITY, f32::min),
            xs.iter().cloned().fold(f32::NEG_INFINITY, f32::max),
        );
        let (ry0, ry1) = (
            ys.iter().cloned().fold(f32::INFINITY, f32::min),
            ys.iter().cloned().fold(f32::NEG_INFINITY, f32::max),
        );
        if p.iter()
            .all(|&(x, y)| (x == rx0 || x == rx1) && (y == ry0 || y == ry1))
        {
            let mut cov = vec![0f32; ((x1 - x0) * (y1 - y0)) as usize];
            for y in y0..y1 {
                let cy = ((y as f32 + 1.0).min(ry1) - (y as f32).max(ry0)).clamp(0.0, 1.0);
                for x in x0..x1 {
                    let cx = ((x as f32 + 1.0).min(rx1) - (x as f32).max(rx0)).clamp(0.0, 1.0);
                    cov[((y - y0) * (x1 - x0) + (x - x0)) as usize] = cx * cy;
                }
            }
            return Some((x0, y0, x1, y1, cov));
        }
    }
    const SS: i32 = 4;
    let mut cov = vec![0f32; ((x1 - x0) * (y1 - y0)) as usize];
    for y in y0..y1 {
        for x in x0..x1 {
            let mut hits = 0;
            for sy in 0..SS {
                for sx in 0..SS {
                    let px = x as f32 + (sx as f32 + 0.5) / SS as f32;
                    let py = y as f32 + (sy as f32 + 0.5) / SS as f32;
                    let wn = winding_number(polys, px, py);
                    let inside = if even_odd { wn % 2 != 0 } else { wn != 0 };
                    if inside {
                        hits += 1;
                    }
                }
            }
            if hits > 0 {
                cov[((y - y0) * (x1 - x0) + (x - x0)) as usize] = hits as f32 / (SS * SS) as f32;
            }
        }
    }
    Some((x0, y0, x1, y1, cov))
}

fn fill_path(
    canvas: &mut Canvas,
    polys: &[Subpath],
    even_odd: bool,
    rgb: u32,
    alpha: f32,
    clip: Option<&[f32]>,
) {
    if alpha <= 0.0 {
        return;
    }
    if let Some((x0, y0, x1, y1, cov)) = path_coverage(canvas.w, canvas.h, polys, even_odd) {
        for y in y0..y1 {
            for x in x0..x1 {
                let c = cov[((y - y0) * (x1 - x0) + (x - x0)) as usize];
                if c > 0.0 {
                    canvas.blend(x, y, rgb, c * alpha, clip);
                }
            }
        }
    }
}

/// Intersect the current clip mask with a path's coverage.
fn clip_with_path(
    canvas_w: u32,
    canvas_h: u32,
    current: Option<&Rc<Vec<f32>>>,
    polys: &[Subpath],
    even_odd: bool,
) -> Rc<Vec<f32>> {
    let mut mask = match current {
        Some(m) => (**m).clone(),
        None => vec![1.0f32; (canvas_w * canvas_h) as usize],
    };
    match path_coverage(canvas_w, canvas_h, polys, even_odd) {
        Some((x0, y0, x1, y1, cov)) => {
            for y in 0..canvas_h as i32 {
                for x in 0..canvas_w as i32 {
                    let idx = (y as u32 * canvas_w + x as u32) as usize;
                    if x >= x0 && x < x1 && y >= y0 && y < y1 {
                        mask[idx] *= cov[((y - y0) * (x1 - x0) + (x - x0)) as usize];
                    } else {
                        mask[idx] = 0.0;
                    }
                }
            }
        }
        None => mask.iter_mut().for_each(|m| *m = 0.0),
    }
    Rc::new(mask)
}

/// Stroke outline polygons for a polyline (device space).
fn stroke_outline(
    pts: &[(f32, f32)],
    closed: bool,
    width: f32,
    cap: u8,
    join: u8,
    miter_limit: f32,
) -> Vec<Subpath> {
    let half = (width / 2.0).max(0.05);
    let mut points: Vec<(f32, f32)> = Vec::new();
    for &p in pts {
        if points
            .last()
            .map(|l: &(f32, f32)| (l.0 - p.0).abs() + (l.1 - p.1).abs() > 1e-6)
            .unwrap_or(true)
        {
            points.push(p);
        }
    }
    if closed && points.len() > 1 {
        if (points[0].0 - points[points.len() - 1].0).abs() < 1e-6
            && (points[0].1 - points[points.len() - 1].1).abs() < 1e-6
        {
            points.pop();
        }
    }
    if points.is_empty() {
        return Vec::new();
    }
    if points.len() == 1 {
        // Degenerate: a dot if round/square cap.
        if cap == 1 {
            return vec![(circle_poly(points[0], half), true)];
        }
        if cap == 2 {
            let (x, y) = points[0];
            return vec![(
                vec![
                    (x - half, y - half),
                    (x + half, y - half),
                    (x + half, y + half),
                    (x - half, y + half),
                ],
                true,
            )];
        }
        return Vec::new();
    }
    let n = points.len();
    let seg_count = if closed { n } else { n - 1 };
    let dir = |i: usize| -> (f32, f32) {
        let a = points[i % n];
        let b = points[(i + 1) % n];
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let len = (dx * dx + dy * dy).sqrt().max(1e-9);
        (dx / len, dy / len)
    };
    // Build left and right offset chains.
    let mut left: Vec<(f32, f32)> = Vec::new();
    let mut right: Vec<(f32, f32)> = Vec::new();
    let join_points = |chain: &mut Vec<(f32, f32)>,
                       vertex: (f32, f32),
                       d_prev: (f32, f32),
                       d_next: (f32, f32),
                       side: f32| {
        // Normal pointing to `side` (+1 left of direction, -1 right).
        let n_prev = (-d_prev.1 * side, d_prev.0 * side);
        let n_next = (-d_next.1 * side, d_next.0 * side);
        let p_prev = (vertex.0 + n_prev.0 * half, vertex.1 + n_prev.1 * half);
        let p_next = (vertex.0 + n_next.0 * half, vertex.1 + n_next.1 * half);
        let cross = d_prev.0 * d_next.1 - d_prev.1 * d_next.0;
        // Outside of the turn needs join geometry; inside just intersects.
        let outside = cross * side < 0.0;
        if !outside {
            // Intersection of the two offset lines.
            let denom = d_prev.0 * d_next.1 - d_prev.1 * d_next.0;
            if denom.abs() > 1e-9 {
                let t =
                    ((p_next.0 - p_prev.0) * d_next.1 - (p_next.1 - p_prev.1) * d_next.0) / denom;
                chain.push((p_prev.0 + d_prev.0 * t, p_prev.1 + d_prev.1 * t));
            } else {
                chain.push(p_prev);
            }
            return;
        }
        match join {
            1 => {
                // Round join: arc from p_prev to p_next around vertex.
                chain.push(p_prev);
                let a0 = n_prev.1.atan2(n_prev.0);
                let mut a1 = n_next.1.atan2(n_next.0);
                // Sweep the short way consistent with turn direction.
                while a1 - a0 > std::f32::consts::PI {
                    a1 -= 2.0 * std::f32::consts::PI;
                }
                while a1 - a0 < -std::f32::consts::PI {
                    a1 += 2.0 * std::f32::consts::PI;
                }
                let steps = 8;
                for i in 1..steps {
                    let a = a0 + (a1 - a0) * i as f32 / steps as f32;
                    chain.push((vertex.0 + a.cos() * half, vertex.1 + a.sin() * half));
                }
                chain.push(p_next);
            }
            2 => {
                // Bevel.
                chain.push(p_prev);
                chain.push(p_next);
            }
            _ => {
                // Miter, falling back to bevel past the limit.
                let mx = n_prev.0 + n_next.0;
                let my = n_prev.1 + n_next.1;
                let mlen2 = mx * mx + my * my;
                if mlen2 > 1e-9 {
                    // miter point = vertex + m * (2*half/|m|^2) * ... derived
                    // from offset-line intersection:
                    let t = 2.0 * half / mlen2;
                    let miter = (vertex.0 + mx * t, vertex.1 + my * t);
                    let miter_len =
                        ((miter.0 - vertex.0).powi(2) + (miter.1 - vertex.1).powi(2)).sqrt();
                    if miter_len <= miter_limit.max(1.0) * half {
                        chain.push(miter);
                        return;
                    }
                }
                chain.push(p_prev);
                chain.push(p_next);
            }
        }
    };
    if closed {
        for i in 0..n {
            let d_prev = dir((i + n - 1) % n);
            let d_next = dir(i);
            join_points(&mut left, points[i], d_prev, d_next, 1.0);
            join_points(&mut right, points[i], d_prev, d_next, -1.0);
        }
        // Two loops (outer + inner); filled even-odd by the caller.
        return vec![(left, true), (right, true)];
    }
    // Open path: caps at both ends.
    let d0 = dir(0);
    let dn = dir(seg_count - 1);
    let cap_points = |vertex: (f32, f32),
                      d: (f32, f32),
                      at_start: bool,
                      left: &mut Vec<(f32, f32)>,
                      right: &mut Vec<(f32, f32)>| {
        let nrm = (-d.1, d.0);
        let ext = if cap == 2 { half } else { 0.0 };
        let sign = if at_start { -1.0 } else { 1.0 };
        let c = (vertex.0 + d.0 * ext * sign, vertex.1 + d.1 * ext * sign);
        if cap == 1 {
            // Round cap handled by caller adding a circle; butt points here.
            left.push((vertex.0 + nrm.0 * half, vertex.1 + nrm.1 * half));
            right.push((vertex.0 - nrm.0 * half, vertex.1 - nrm.1 * half));
        } else {
            left.push((c.0 + nrm.0 * half, c.1 + nrm.1 * half));
            right.push((c.0 - nrm.0 * half, c.1 - nrm.1 * half));
        }
    };
    cap_points(points[0], d0, true, &mut left, &mut right);
    for i in 1..n - 1 {
        let d_prev = dir(i - 1);
        let d_next = dir(i);
        join_points(&mut left, points[i], d_prev, d_next, 1.0);
        join_points(&mut right, points[i], d_prev, d_next, -1.0);
    }
    cap_points(points[n - 1], dn, false, &mut left, &mut right);
    let mut poly = left;
    poly.extend(right.iter().rev());
    let mut out = vec![(poly, true)];
    if cap == 1 {
        out.push((circle_poly(points[0], half), true));
        out.push((circle_poly(points[n - 1], half), true));
    }
    out
}

fn circle_poly(center: (f32, f32), r: f32) -> Vec<(f32, f32)> {
    (0..20)
        .map(|i| {
            let a = i as f32 / 20.0 * 2.0 * std::f32::consts::PI;
            (center.0 + a.cos() * r, center.1 + a.sin() * r)
        })
        .collect()
}

/// Split a polyline by a dash pattern (device units).
fn dash_split(
    pts: &[(f32, f32)],
    closed: bool,
    pattern: &[f32],
    phase: f32,
) -> Vec<(Vec<(f32, f32)>, bool)> {
    if pattern.is_empty()
        || pattern.iter().any(|&v| !v.is_finite() || v < 0.0)
        || pattern.iter().all(|&v| v <= 0.0)
        || !phase.is_finite()
    {
        return vec![(pts.to_vec(), closed)];
    }
    let total: f32 = pattern.iter().sum();
    if !total.is_finite() || total <= 0.0 {
        return vec![(pts.to_vec(), closed)];
    }
    let mut idx = 0usize;
    let mut remaining = pattern[0];
    let mut on = true;
    let mut skip = phase.rem_euclid(total);
    while skip > 0.0 {
        let take = skip.min(remaining);
        remaining -= take;
        skip -= take;
        if remaining <= 0.0 {
            idx = (idx + 1) % pattern.len();
            on = !on;
            remaining = pattern[idx];
        }
    }
    let mut segments: Vec<(Vec<(f32, f32)>, bool)> = Vec::new();
    let mut current: Vec<(f32, f32)> = Vec::new();
    let n = pts.len();
    let seg_count = if closed { n } else { n.saturating_sub(1) };
    for i in 0..seg_count {
        let a = pts[i % n];
        let b = pts[(i + 1) % n];
        let len = ((b.0 - a.0).powi(2) + (b.1 - a.1).powi(2)).sqrt();
        if len < 1e-9 {
            continue;
        }
        let dir = ((b.0 - a.0) / len, (b.1 - a.1) / len);
        let mut travelled = 0.0f32;
        let mut cursor = a;
        if on && current.is_empty() {
            current.push(cursor);
        }
        while travelled < len {
            // A tiny pattern over a long line must not explode
            // into unbounded segments; past the cap the rest of
            // the line is left undashed by the caller-visible
            // truncation of this segment list.
            if segments.len() >= 10_000 {
                return segments;
            }
            let step = remaining.min(len - travelled);
            travelled += step;
            remaining -= step;
            cursor = (a.0 + dir.0 * travelled, a.1 + dir.1 * travelled);
            if remaining <= 0.0 {
                if on {
                    current.push(cursor);
                    if current.len() > 1 {
                        segments.push((std::mem::take(&mut current), false));
                    } else {
                        current.clear();
                    }
                } else if current.is_empty() {
                    current.push(cursor);
                }
                idx = (idx + 1) % pattern.len();
                on = !on;
                remaining = pattern[idx];
                if on && current.is_empty() {
                    current.push(cursor);
                }
            }
        }
        if on && (current.last() != Some(&b)) {
            current.push(b);
        }
    }
    if current.len() > 1 {
        segments.push((current, false));
    }
    segments
}

// ------------------------------------------------------------------- color

#[derive(Clone, Debug)]
enum ColorSpace {
    Gray,
    Rgb,
    Cmyk,
    Indexed {
        base: Box<ColorSpace>,
        hival: u8,
        lookup: Vec<u8>,
    },
    /// Separation/DeviceN/Lab/Pattern etc: approximated from components.
    Approx(usize),
}

impl ColorSpace {
    fn components(&self) -> usize {
        match self {
            ColorSpace::Gray | ColorSpace::Indexed { .. } => 1,
            ColorSpace::Rgb => 3,
            ColorSpace::Cmyk => 4,
            ColorSpace::Approx(n) => *n,
        }
    }
    fn to_rgb(&self, comps: &[f32]) -> u32 {
        let c = |i: usize| comps.get(i).copied().unwrap_or(0.0).clamp(0.0, 1.0);
        let byte = |v: f32| (v.clamp(0.0, 1.0) * 255.0).round() as u32;
        match self {
            ColorSpace::Gray => {
                let g = byte(c(0));
                (g << 16) | (g << 8) | g
            }
            ColorSpace::Rgb => (byte(c(0)) << 16) | (byte(c(1)) << 8) | byte(c(2)),
            ColorSpace::Cmyk => {
                let (cy, m, y, k) = (c(0), c(1), c(2), c(3));
                let r = byte((1.0 - cy) * (1.0 - k));
                let g = byte((1.0 - m) * (1.0 - k));
                let b = byte((1.0 - y) * (1.0 - k));
                (r << 16) | (g << 8) | b
            }
            ColorSpace::Indexed {
                base,
                hival,
                lookup,
            } => {
                let idx = (c(0) * 255.0).round() as usize;
                let idx = idx.min(*hival as usize);
                let n = base.components();
                let start = idx * n;
                if start + n <= lookup.len() {
                    let comps: Vec<f32> = lookup[start..start + n]
                        .iter()
                        .map(|&v| v as f32 / 255.0)
                        .collect();
                    base.to_rgb(&comps)
                } else {
                    0
                }
            }
            ColorSpace::Approx(n) => match n {
                1 => {
                    // Tint: 0 = white, 1 = black approximation.
                    let g = byte(1.0 - c(0));
                    (g << 16) | (g << 8) | g
                }
                3 => (byte(c(0)) << 16) | (byte(c(1)) << 8) | byte(c(2)),
                4 => ColorSpace::Cmyk.to_rgb(comps),
                _ => {
                    let g = byte(c(0));
                    (g << 16) | (g << 8) | g
                }
            },
        }
    }
}

// ------------------------------------------------------------------- fonts

/// Simple-font base encoding whose table this renderer
/// carries exactly. Any other named, wrong-type or
/// duplicate-differing `/Encoding` is `Unsupported`: its
/// codes mint no fallback text (exact `/Differences` and
/// `/ToUnicode` entries still apply) instead of being
/// silently read as WinAnsi.
#[derive(Clone, Copy, PartialEq)]
enum BaseEncoding {
    WinAnsi,
    MacRoman,
    Standard,
    PdfDoc,
    MacExpert,
    Symbol,
    ZapfDingbats,
    Unsupported,
}

/// Written-code keys (proof187, 3/4-byte proof188): a
/// 2-byte code keys by its value (the established
/// keying, so Identity-H/V codes and 2-byte ToUnicode
/// sources are unchanged); a code of any other carried
/// length is a different written code from every shorter
/// or longer code with the same value, so it keys offset
/// by a per-length base in a 64-bit key (a 4-byte value
/// alone fills a `u32`, so no `u32` keying can tell
/// <00000041> from <0041> without truncation). A byte
/// that starts no code of the font (outside every
/// codespace, or a truncated final byte) keys offset by
/// `INVALID_CODE_BASE`: it mints no glyph, metric or
/// text, and splitting resynchronises at the next byte.
const ONE_BYTE_CODE_BASE: u64 = 0x1_0000;
const THREE_BYTE_CODE_BASE: u64 = 0x1_0000_0000;
const FOUR_BYTE_CODE_BASE: u64 = 0x2_0000_0000;
const INVALID_CODE_BASE: u64 = 0x3_0000_0000;

/// The key of a written code of 1 to 4 bytes, or `None`
/// for a length this renderer does not split (0, or 5+
/// bytes: fail-closed, never truncated into a code).
fn written_code_key(bytes: &[u8]) -> Option<u64> {
    let value = bytes.iter().fold(0u64, |v, &b| (v << 8) | b as u64);
    match bytes.len() {
        1 => Some(ONE_BYTE_CODE_BASE | value),
        2 => Some(value),
        3 => Some(THREE_BYTE_CODE_BASE | value),
        4 => Some(FOUR_BYTE_CODE_BASE | value),
        _ => None,
    }
}

/// The byte length a written-code key claims, or `None`
/// for an invalid/resync key or a key no written code
/// mints (the gaps between the per-length bases).
fn code_key_len(key: u64) -> Option<usize> {
    match key {
        0..=0xFFFF => Some(2),
        k if (ONE_BYTE_CODE_BASE..=ONE_BYTE_CODE_BASE | 0xFF).contains(&k) => Some(1),
        k if (THREE_BYTE_CODE_BASE..=THREE_BYTE_CODE_BASE | 0xFF_FFFF).contains(&k) => Some(3),
        k if (FOUR_BYTE_CODE_BASE..=FOUR_BYTE_CODE_BASE | 0xFFFF_FFFF).contains(&k) => Some(4),
        _ => None,
    }
}

/// The written value of a code key (its bytes as a
/// big-endian integer), for prefix arithmetic between
/// codespace ranges of different lengths.
fn code_key_value(key: u64) -> u64 {
    match code_key_len(key) {
        Some(1) => key & 0xFF,
        Some(3) => key & 0xFF_FFFF,
        Some(4) => key & 0xFFFF_FFFF,
        _ => key & 0xFFFF,
    }
}

struct FontInfo {
    base_font: String,
    /// True for Type0/CID fonts.
    cid: bool,
    /// Vertical writing mode (Identity-V, or an Encoding
    /// CMap stream declaring WMode 1): glyphs advance by
    /// their DW2/W2 vertical displacement, displaced by
    /// the W2 position vector. Horizontal metrics still
    /// describe the glyph box (and the default position
    /// vector's x), never the advance.
    vertical: bool,
    base_encoding: BaseEncoding,
    /// code -> unicode string (ToUnicode, else encoding-derived for simple).
    to_unicode: HashMap<u64, String>,
    /// Codes whose ToUnicode entry was malformed or a
    /// differing duplicate: no encoding fallback resurrects
    /// them.
    to_unicode_poisoned: HashSet<u64>,
    /// A `/ToUnicode` was present but undecodable,
    /// wrong-type, duplicate-differing or content-free:
    /// no text is minted for this font at all.
    to_unicode_unusable: bool,
    /// code -> glyph name from /Differences.
    differences: HashMap<u32, String>,
    /// Codes with differing duplicate `/Differences`
    /// names: no base-encoding fallback resurrects them.
    differences_poisoned: HashSet<u32>,
    /// Simple-font widths (1000-em units) by code.
    widths: HashMap<u32, f32>,
    /// CID widths by CID.
    cid_widths: HashMap<u32, f32>,
    default_width: f32,
    /// Simple-font `/MissingWidth` from a trusted
    /// FontDescriptor: the declared width for codes the
    /// `/Widths` array does not cover. `Some(0.0)` is also
    /// a present-but-unreadable MissingWidth, which mints
    /// no guessed metric. `None` is absent (heuristic).
    missing_width: Option<f32>,
    embedded: Option<Rc<Font>>,
    /// A FontDescriptor/font-file claim was present but
    /// unusable (mismatched or unreadable descriptor, or
    /// a FontFile/FontFile2/FontFile3 stream that is
    /// wrong-type, duplicate-differing, undecodable,
    /// length-incoherent or not a loadable single face):
    /// no system-substitute glyphs and no guessed metric
    /// are minted for it. Exact Widths/MissingWidth/CID
    /// widths and exact text still apply. A coherent
    /// Type1/CFF program we do not decode is not
    /// unusable: substitution there is the documented
    /// limit, not a hostile claim.
    embedded_unusable: bool,
    /// `None` is absent (or the Identity name, flagged
    /// separately); `Some(empty)` is a present but
    /// unusable map (odd-length, undecodable, wrong-type
    /// or duplicate-differing) that mints no glyph.
    cid_to_gid: Option<Vec<u16>>,
    cid_to_gid_identity: bool,
    /// A Type0 font whose descendant or code-to-CID map
    /// is ambiguous/unreadable (DescendantFonts not
    /// exactly one readable CIDFontType0/2 descendant
    /// with matching BaseFont and a readable
    /// CIDSystemInfo, Encoding neither Identity-H/V nor
    /// a readable bounded Encoding CMap stream, or
    /// descendant/parent placement confusion): no glyph
    /// face and no metric are minted, exact ToUnicode
    /// text still extracts.
    cid_unusable: bool,
    /// Written-code -> CID map from an Encoding CMap
    /// stream, keyed by written-code key (per-length
    /// bases, see `ONE_BYTE_CODE_BASE`). `None` is
    /// Identity-H/V (the 2-byte code is the CID).
    /// With a map, an unmapped in-codespace code is
    /// .notdef (CID 0); a code outside the declared
    /// codespace, or in `cid_map_poisoned` (malformed,
    /// differing-duplicate or past-count entry), mints
    /// no metric and no embedded glyph.
    cid_map: Option<HashMap<u64, u32>>,
    cid_map_poisoned: HashSet<u64>,
    /// Declared codespace ranges in written-code keys.
    cid_codespace: Vec<(u64, u64)>,
    /// A trusted descendant's DW or W was present but
    /// unreadable: exact W entries still apply when DW
    /// alone is unreadable, but no code falls back to a
    /// guessed default/face metric.
    cid_width_unusable: bool,
    /// DW2 vertical default `(vy, w1y)`; the spec
    /// default `[880 -1000]` when DW2 is absent. `None`
    /// is a present but unreadable DW2: no vertical
    /// fallback is minted (exact W2 claims survive).
    cid_vertical_default: Option<(f32, f32)>,
    /// Exact W2 claims `(cid_lo, cid_hi, w1y, vx, vy)`,
    /// ranges unexpanded. Differing claims covering one
    /// CID poison that CID's vertical metrics.
    cid_vertical: Vec<(u32, u32, f32, f32, f32)>,
    /// CIDs a malformed W2 entry claimed, and whether
    /// W2 grammar broke at all (its covered set is then
    /// unknown, so no unclaimed CID falls back to DW2).
    cid_vertical_poisoned: HashSet<u32>,
    cid_vertical_unusable: bool,
    /// Lazily loaded system substitute.
    system: std::cell::RefCell<Option<Option<Rc<Font>>>>,
}

impl FontInfo {
    fn glyph_font(&self) -> Option<Rc<Font>> {
        if self.cid_unusable {
            return None;
        }
        if let Some(f) = &self.embedded {
            return Some(f.clone());
        }
        if self.embedded_unusable {
            return None;
        }
        let mut slot = self.system.borrow_mut();
        if slot.is_none() {
            *slot = Some(load_system_font(&self.base_font).map(Rc::new));
        }
        slot.as_ref().unwrap().clone()
    }

    /// Split shown bytes into written-code keys. A
    /// simple font's codes are its bytes; an Identity
    /// font's are 2-byte codes; an Encoding CMap font's
    /// follow its declared codespace (1- to 4-byte or
    /// mixed -- prefix-ambiguous codespaces were refused
    /// at parse, so at most one length at each position
    /// is in the codespace and the split is
    /// deterministic). A byte starting no code, and a
    /// truncated tail of a longer code, key as invalid:
    /// they mint nothing and splitting resynchronises at
    /// the next byte, never reading a lone byte as a
    /// longer code.
    fn split_codes(&self, bytes: &[u8]) -> Vec<u64> {
        if !self.cid {
            return bytes.iter().map(|&b| b as u64).collect();
        }
        let in_codespace = |key: u64| {
            self.cid_codespace
                .iter()
                .any(|&(lo, hi)| (lo..=hi).contains(&key))
        };
        let mut codes = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let mut split = None;
            if self.cid_map.is_some() {
                for len in 1..=4usize {
                    if i + len > bytes.len() {
                        break;
                    }
                    if let Some(key) = written_code_key(&bytes[i..i + len]) {
                        if in_codespace(key) {
                            split = Some((key, len));
                            break;
                        }
                    }
                }
            } else if i + 1 < bytes.len() {
                split = written_code_key(&bytes[i..i + 2]).map(|key| (key, 2));
            }
            match split {
                Some((key, len)) => {
                    codes.push(key);
                    i += len;
                }
                None => {
                    codes.push(INVALID_CODE_BASE | bytes[i] as u64);
                    i += 1;
                }
            }
        }
        codes
    }

    /// The CID a written code indexes, if identifiable:
    /// Identity-H/V is the 2-byte code itself; an
    /// Encoding CMap map translates, an unmapped
    /// in-codespace code is .notdef (CID 0), and a
    /// poisoned, invalid or outside-codespace code
    /// indexes nothing we may mint from.
    fn cid_of(&self, code: u64) -> Option<u32> {
        if code >= INVALID_CODE_BASE || self.cid_map_poisoned.contains(&code) {
            return None;
        }
        match &self.cid_map {
            Some(map) => {
                if !self
                    .cid_codespace
                    .iter()
                    .any(|&(lo, hi)| (lo..=hi).contains(&code))
                {
                    return None;
                }
                Some(map.get(&code).copied().unwrap_or(0))
            }
            // Identity codes are 2-byte: a key of any
            // other length is not a code of this font.
            None => (code_key_len(code) == Some(2)).then_some(code as u32),
        }
    }

    /// Exact vertical metrics `(vx, vy, w1y)` for a
    /// written code: an exact W2 claim, else the DW2
    /// default position/displacement with `vx` half the
    /// horizontal width. `None` when the CID is
    /// unidentifiable, its W2 claims differ or were
    /// malformed, W2 grammar broke (covered set
    /// unknown), DW2 is unreadable, or the horizontal
    /// width the default `vx` derives from is unknown:
    /// no vertical advance is guessed.
    fn vertical_of(&self, code: u64) -> Option<(f32, f32, f32)> {
        if !self.cid || self.cid_unusable {
            return None;
        }
        let cid = self.cid_of(code)?;
        if self.cid_vertical_poisoned.contains(&cid) {
            return None;
        }
        let mut claim: Option<(f32, f32, f32)> = None;
        for &(lo, hi, w1y, vx, vy) in &self.cid_vertical {
            if (lo..=hi).contains(&cid) {
                match claim {
                    None => claim = Some((vx, vy, w1y)),
                    Some(prev) if prev == (vx, vy, w1y) => {}
                    Some(_) => return None,
                }
            }
        }
        if let Some(claim) = claim {
            return Some(claim);
        }
        if self.cid_vertical_unusable {
            return None;
        }
        let (vy, w1y) = self.cid_vertical_default?;
        let w0 = match self.cid_widths.get(&cid) {
            Some(w) => *w,
            None if self.cid_width_unusable => return None,
            None => self.default_width,
        };
        Some((w0 / 2.0, vy, w1y))
    }

    fn width_of(&self, code: u64, unicode: Option<&str>) -> f32 {
        if self.cid {
            // An unidentifiable descendant/encoding mints
            // no metric at all; a trusted descendant's
            // exact W, then its declared DW (or the spec
            // 1000 default when DW is absent), are the
            // metric -- never the glyph face's advance.
            // An unreadable DW/W (or DW2/W2 vertical claim)
            // mints no fallback metric. An unusable
            // embedded claim does not disturb these
            // declared widths. W/DW are keyed by CID, so a
            // written code is translated through the
            // Encoding map first.
            if self.cid_unusable {
                return 0.0;
            }
            let Some(cid) = self.cid_of(code) else {
                return 0.0;
            };
            if let Some(w) = self.cid_widths.get(&cid) {
                return *w;
            }
            if self.cid_width_unusable {
                return 0.0;
            }
            return self.default_width;
        }
        // Simple widths are keyed by byte code; a longer
        // key must never alias onto one by truncation.
        if code < 256 {
            if let Some(w) = self.widths.get(&(code as u32)) {
                return *w;
            }
        }
        // The descriptor's declared missing width beats
        // the glyph face's advance and the 500/600 guess,
        // the same way a Widths entry does.
        if let Some(w) = self.missing_width {
            return w;
        }
        // An unusable embedded claim mints no guessed
        // metric: uncovered simple codes advance zero.
        if self.embedded_unusable {
            return 0.0;
        }
        if let (Some(font), Some(text)) = (self.glyph_font(), unicode) {
            if let Some(ch) = text.chars().next() {
                let gid = font.glyph_id(ch);
                if gid != 0 {
                    return font.advance(gid) / font.units_per_em() as f32 * 1000.0;
                }
            }
        }
        if self.base_font.contains("Courier") {
            600.0
        } else {
            500.0
        }
    }

    /// Unicode text for a character code, if known.
    /// ToUnicode sources are length-exact (proof187,
    /// 3/4-byte proof188): a CID code keys as written
    /// (per-length bases), a simple font's 1-byte code
    /// keys its exact 1-byte source first and only then
    /// a 2-byte source claim -- a poisoned exact source
    /// is never resurrected by another length's claim,
    /// and a 3/4-byte source mints no simple-font text.
    fn unicode_of(&self, code: u64) -> Option<String> {
        if self.to_unicode_unusable {
            return None;
        }
        if self.cid {
            if code >= INVALID_CODE_BASE {
                return None;
            }
            if let Some(s) = self.to_unicode.get(&code) {
                return Some(s.clone());
            }
            return None;
        }
        if code >= 256 {
            // A simple font writes byte codes only; a
            // longer key is not one of its codes.
            return None;
        }
        let exact = ONE_BYTE_CODE_BASE | code;
        if let Some(s) = self.to_unicode.get(&exact) {
            return Some(s.clone());
        }
        if self.to_unicode_poisoned.contains(&exact) {
            return None;
        }
        if let Some(s) = self.to_unicode.get(&code) {
            return Some(s.clone());
        }
        if self.to_unicode_poisoned.contains(&code) {
            return None;
        }
        if code < 256 {
            if let Some(name) = self.differences.get(&(code as u32)) {
                return glyph_name_unicode(name);
            }
            if self.differences_poisoned.contains(&(code as u32)) {
                return None;
            }
        }
        if code < 256 {
            return base_encoding_char(self.base_encoding, code as u8).map(|c| c.to_string());
        }
        None
    }

    /// Glyph id in the glyph font for a code.
    fn glyph_id(&self, font: &Font, code: u64, unicode: Option<&str>) -> u16 {
        if self.cid && self.embedded.is_some() {
            // Glyph selection is keyed by CID: translate
            // the written code through the Encoding map
            // first. A poisoned/outside-codespace code
            // mints no embedded glyph, and a .notdef
            // (CID 0) reached through a map is exact --
            // never a unicode-preference guess.
            let Some(cid) = self.cid_of(code) else {
                return 0;
            };
            if self.cid_to_gid_identity {
                // An explicit Identity map is exact: the
                // CID itself, never a unicode guess.
                return if cid < font.num_glyphs() as u32 {
                    cid as u16
                } else {
                    0
                };
            }
            if let Some(map) = &self.cid_to_gid {
                return map.get(cid as usize).copied().unwrap_or(0);
            }
            // Identity mapping is the common case for embedded subsets.
            if cid < font.num_glyphs() as u32 {
                // Prefer unicode mapping when it resolves, since some
                // producers use non-identity CIDs with ToUnicode.
                if !(self.cid_map.is_some() && cid == 0) {
                    if let Some(ch) = unicode.and_then(|s| s.chars().next()) {
                        let gid = font.glyph_id(ch);
                        if gid != 0 {
                            return gid;
                        }
                    }
                }
                return cid as u16;
            }
        }
        match unicode.and_then(|s| s.chars().next()) {
            Some(ch) => font.glyph_id(ch),
            None => 0,
        }
    }
}

/// WinAnsiEncoding byte -> char (Latin-1 plus the 0x80..0x9F block).
fn winansi_char(b: u8) -> char {
    match b {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        _ => b as char,
    }
}

/// MacRomanEncoding byte -> char (high half; ASCII is identity).
fn macroman_char(b: u8) -> char {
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

/// StandardEncoding byte -> char (Annex D). Undefined
/// slots (controls, 0x7F..0xA0, and the gaps in the
/// typographic block) mint nothing.
fn standard_char(b: u8) -> Option<char> {
    Some(match b {
        0x20..=0x7e => match b {
            // The ASCII range differs from WinAnsi only at
            // quoteright/quoteleft.
            0x27 => '\u{2019}',
            0x60 => '\u{2018}',
            _ => b as char,
        },
        0xa1 => '\u{00a1}',
        0xa2 => '\u{00a2}',
        0xa3 => '\u{00a3}',
        0xa4 => '\u{2044}',
        0xa5 => '\u{00a5}',
        0xa6 => '\u{0192}',
        0xa7 => '\u{00a7}',
        0xa8 => '\u{00a4}',
        0xa9 => '\'',
        0xaa => '\u{201c}',
        0xab => '\u{00ab}',
        0xac => '\u{2039}',
        0xad => '\u{203a}',
        0xae => '\u{fb01}',
        0xaf => '\u{fb02}',
        0xb1 => '\u{2013}',
        0xb2 => '\u{2020}',
        0xb3 => '\u{2021}',
        0xb4 => '\u{00b7}',
        0xb6 => '\u{00b6}',
        0xb7 => '\u{2022}',
        0xb8 => '\u{201a}',
        0xb9 => '\u{201e}',
        0xba => '\u{201d}',
        0xbb => '\u{00bb}',
        0xbc => '\u{2026}',
        0xbd => '\u{2030}',
        0xbf => '\u{00bf}',
        0xc1 => '`',
        0xc2 => '\u{00b4}',
        0xc3 => '\u{02c6}',
        0xc4 => '\u{02dc}',
        0xc5 => '\u{00af}',
        0xc6 => '\u{02d8}',
        0xc7 => '\u{02d9}',
        0xc8 => '\u{00a8}',
        0xca => '\u{02da}',
        0xcb => '\u{00b8}',
        0xcd => '\u{02dd}',
        0xce => '\u{02db}',
        0xcf => '\u{02c7}',
        0xd0 => '\u{2014}',
        0xe1 => '\u{00c6}',
        0xe3 => '\u{00aa}',
        0xe8 => '\u{0141}',
        0xe9 => '\u{00d8}',
        0xea => '\u{0152}',
        0xeb => '\u{00ba}',
        0xf1 => '\u{00e6}',
        0xf5 => '\u{0131}',
        0xf8 => '\u{0142}',
        0xf9 => '\u{00f8}',
        0xfa => '\u{0153}',
        0xfb => '\u{00df}',
        _ => return None,
    })
}

/// PDFDocEncoding byte -> char (Annex D): accents at
/// 0x18..0x1F, a typographic block at 0x80..0x9E, Euro at
/// 0xA0, Latin-1 above; 0x7F, 0x9F and 0xAD undefined.
fn pdfdoc_char(b: u8) -> Option<char> {
    Some(match b {
        0x09 => '\t',
        0x0a => '\n',
        0x0d => '\r',
        0x18 => '\u{02d8}',
        0x19 => '\u{02c7}',
        0x1a => '\u{02c6}',
        0x1b => '\u{02d9}',
        0x1c => '\u{02dd}',
        0x1d => '\u{02db}',
        0x1e => '\u{02da}',
        0x1f => '\u{02dc}',
        0x20..=0x7e => b as char,
        0x80 => '\u{2022}',
        0x81 => '\u{2020}',
        0x82 => '\u{2021}',
        0x83 => '\u{2026}',
        0x84 => '\u{2014}',
        0x85 => '\u{2013}',
        0x86 => '\u{0192}',
        0x87 => '\u{2044}',
        0x88 => '\u{2039}',
        0x89 => '\u{203a}',
        0x8a => '\u{2212}',
        0x8b => '\u{2030}',
        0x8c => '\u{201e}',
        0x8d => '\u{201c}',
        0x8e => '\u{201d}',
        0x8f => '\u{2018}',
        0x90 => '\u{2019}',
        0x91 => '\u{201a}',
        0x92 => '\u{2122}',
        0x93 => '\u{fb01}',
        0x94 => '\u{fb02}',
        0x95 => '\u{0141}',
        0x96 => '\u{0152}',
        0x97 => '\u{0160}',
        0x98 => '\u{0178}',
        0x99 => '\u{017d}',
        0x9a => '\u{0131}',
        0x9b => '\u{0142}',
        0x9c => '\u{0153}',
        0x9d => '\u{0161}',
        0x9e => '\u{017e}',
        0xa0 => '\u{20ac}',
        0xa1..=0xac | 0xae..=0xff => b as char,
        _ => return None,
    })
}

/// MacExpertEncoding byte -> char (Annex D). The expert
/// glyphs are presentation variants (small capitals,
/// old-style figures, superior/inferior forms) whose
/// Adobe glyph-list values are Private Use: they map to
/// the character they are a variant of, never to PUA.
/// Glyphs with no non-PUA Unicode at all
/// (threequartersemdash, onefitted, rupiah) and undefined
/// slots mint nothing.
fn macexpert_char(b: u8) -> Option<char> {
    Some(match b {
        0x20 => ' ',
        0x21 => '!',
        0x22 => '\u{02dd}',
        0x23 => '\u{00a2}',
        0x24 | 0x25 | 0xb6 => '$',
        0x26 => '&',
        0x27 => '\u{00b4}',
        0x28 | 0x5b => '(',
        0x29 | 0x5d => ')',
        0x2a => '\u{2025}',
        0x2b => '\u{2024}',
        0x2c | 0xb2 | 0xf8 => ',',
        0x2d | 0x5f | 0xd1 => '-',
        0x2e | 0xb3 | 0xf9 => '.',
        0x2f => '\u{2044}',
        // Old-style figures are the digits.
        0x30..=0x39 => b as char,
        0x3a => ':',
        0x3b => ';',
        0x3f => '?',
        0x44 => '\u{00d0}',
        0x47 => '\u{00bc}',
        0x48 => '\u{00bd}',
        0x49 => '\u{00be}',
        0x4a => '\u{215b}',
        0x4b => '\u{215c}',
        0x4c => '\u{215d}',
        0x4d => '\u{215e}',
        0x4e => '\u{2153}',
        0x4f => '\u{2154}',
        0x56 => '\u{fb00}',
        0x57 => '\u{fb01}',
        0x58 => '\u{fb02}',
        0x59 => '\u{fb03}',
        0x5a => '\u{fb04}',
        0x5e => '\u{02c6}',
        0x60 => '`',
        // Small capitals are the capitals.
        0x61..=0x7a => (b - 0x20) as char,
        0x7b => '\u{20a1}',
        0x7e => '\u{02dc}',
        0x81 => '\u{1d43}',
        0x82 | 0xa9 => '\u{00a2}',
        0x87 => '\u{00c1}',
        0x88 => '\u{00c0}',
        0x89 => '\u{00c2}',
        0x8a => '\u{00c4}',
        0x8b => '\u{00c3}',
        0x8c => '\u{00c5}',
        0x8d => '\u{00c7}',
        0x8e => '\u{00c9}',
        0x8f => '\u{00c8}',
        0x90 => '\u{00ca}',
        0x91 => '\u{00cb}',
        0x92 => '\u{00cd}',
        0x93 => '\u{00cc}',
        0x94 => '\u{00ce}',
        0x95 => '\u{00cf}',
        0x96 => '\u{00d1}',
        0x97 => '\u{00d3}',
        0x98 => '\u{00d2}',
        0x99 => '\u{00d4}',
        0x9a => '\u{00d6}',
        0x9b => '\u{00d5}',
        0x9c => '\u{00da}',
        0x9d => '\u{00d9}',
        0x9e => '\u{00db}',
        0x9f => '\u{00dc}',
        0xa1 => '\u{2078}',
        0xa2 => '\u{2084}',
        0xa3 => '\u{2083}',
        0xa4 => '\u{2086}',
        0xa5 => '\u{2088}',
        0xa6 => '\u{2087}',
        0xa7 => '\u{0160}',
        0xaa => '\u{2082}',
        0xac => '\u{00a8}',
        0xae => '\u{02c7}',
        0xaf => '\u{1d52}',
        0xb0 => '\u{2085}',
        0xb4 => '\u{00dd}',
        0xb9 => '\u{00de}',
        0xbb => '\u{2089}',
        0xbc => '\u{2080}',
        0xbd => '\u{017d}',
        0xbe => '\u{00c6}',
        0xbf => '\u{00d8}',
        0xc0 => '\u{00bf}',
        0xc1 => '\u{2081}',
        0xc2 => '\u{0141}',
        0xc9 => '\u{00b8}',
        0xcf => '\u{0152}',
        0xd0 => '\u{2012}',
        0xd6 => '\u{00a1}',
        0xd8 => '\u{0178}',
        0xda => '\u{00b9}',
        0xdb => '\u{00b2}',
        0xdc => '\u{00b3}',
        0xdd => '\u{2074}',
        0xde => '\u{2075}',
        0xdf => '\u{2076}',
        0xe0 => '\u{2077}',
        0xe1 => '\u{2079}',
        0xe2 => '\u{2070}',
        0xe4 => '\u{1d49}',
        0xe5 => '\u{02b3}',
        0xe6 => '\u{1d57}',
        0xe9 => '\u{2071}',
        0xea => '\u{02e2}',
        0xeb => '\u{1d48}',
        0xf1 => '\u{02e1}',
        0xf2 => '\u{02db}',
        0xf3 => '\u{02d8}',
        0xf4 => '\u{00af}',
        0xf5 => '\u{1d47}',
        0xf6 => '\u{207f}',
        0xf7 => '\u{1d50}',
        0xfa => '\u{02d9}',
        0xfb => '\u{02da}',
        _ => return None,
    })
}

/// Symbol built-in encoding byte -> char (Annex D).
/// Extension pieces (radicalex, arrowvertex/horizex, the
/// paren/bracket/brace/integral parts) have no Unicode
/// and mint nothing; serif/sans variants of the
/// registered/copyright/trademark signs map to the sign.
fn symbol_char(b: u8) -> Option<char> {
    Some(match b {
        0x20 => ' ',
        0x21 => '!',
        0x22 => '\u{2200}',
        0x23 => '#',
        0x24 => '\u{2203}',
        0x25 => '%',
        0x26 => '&',
        0x27 => '\u{220b}',
        0x28 => '(',
        0x29 => ')',
        0x2a => '\u{2217}',
        0x2b => '+',
        0x2c => ',',
        0x2d => '\u{2212}',
        0x2e => '.',
        0x2f => '/',
        0x30..=0x39 => b as char,
        0x3a => ':',
        0x3b => ';',
        0x3c => '<',
        0x3d => '=',
        0x3e => '>',
        0x3f => '?',
        0x40 => '\u{2245}',
        0x41 => '\u{0391}',
        0x42 => '\u{0392}',
        0x43 => '\u{03a7}',
        0x44 => '\u{0394}',
        0x45 => '\u{0395}',
        0x46 => '\u{03a6}',
        0x47 => '\u{0393}',
        0x48 => '\u{0397}',
        0x49 => '\u{0399}',
        0x4a => '\u{03d1}',
        0x4b => '\u{039a}',
        0x4c => '\u{039b}',
        0x4d => '\u{039c}',
        0x4e => '\u{039d}',
        0x4f => '\u{039f}',
        0x50 => '\u{03a0}',
        0x51 => '\u{0398}',
        0x52 => '\u{03a1}',
        0x53 => '\u{03a3}',
        0x54 => '\u{03a4}',
        0x55 => '\u{03a5}',
        0x56 => '\u{03c2}',
        0x57 => '\u{03a9}',
        0x58 => '\u{039e}',
        0x59 => '\u{03a8}',
        0x5a => '\u{0396}',
        0x5b => '[',
        0x5c => '\u{2234}',
        0x5d => ']',
        0x5e => '\u{22a5}',
        0x5f => '_',
        0x61 => '\u{03b1}',
        0x62 => '\u{03b2}',
        0x63 => '\u{03c7}',
        0x64 => '\u{03b4}',
        0x65 => '\u{03b5}',
        0x66 => '\u{03c6}',
        0x67 => '\u{03b3}',
        0x68 => '\u{03b7}',
        0x69 => '\u{03b9}',
        0x6a => '\u{03d5}',
        0x6b => '\u{03ba}',
        0x6c => '\u{03bb}',
        0x6d => '\u{03bc}',
        0x6e => '\u{03bd}',
        0x6f => '\u{03bf}',
        0x70 => '\u{03c0}',
        0x71 => '\u{03b8}',
        0x72 => '\u{03c1}',
        0x73 => '\u{03c3}',
        0x74 => '\u{03c4}',
        0x75 => '\u{03c5}',
        0x76 => '\u{03d6}',
        0x77 => '\u{03c9}',
        0x78 => '\u{03be}',
        0x79 => '\u{03c8}',
        0x7a => '\u{03b6}',
        0x7b => '{',
        0x7c => '|',
        0x7d => '}',
        0x7e => '\u{223c}',
        0xa0 => '\u{20ac}',
        0xa1 => '\u{03d2}',
        0xa2 => '\u{2032}',
        0xa3 => '\u{2264}',
        0xa4 => '\u{2044}',
        0xa5 => '\u{221e}',
        0xa6 => '\u{0192}',
        0xa7 => '\u{2663}',
        0xa8 => '\u{2666}',
        0xa9 => '\u{2665}',
        0xaa => '\u{2660}',
        0xab => '\u{2194}',
        0xac => '\u{2190}',
        0xad => '\u{2191}',
        0xae => '\u{2192}',
        0xaf => '\u{2193}',
        0xb0 => '\u{00b0}',
        0xb1 => '\u{00b1}',
        0xb2 => '\u{2033}',
        0xb3 => '\u{2265}',
        0xb4 => '\u{00d7}',
        0xb5 => '\u{221d}',
        0xb6 => '\u{2202}',
        0xb7 => '\u{2022}',
        0xb8 => '\u{00f7}',
        0xb9 => '\u{2260}',
        0xba => '\u{2261}',
        0xbb => '\u{2248}',
        0xbc => '\u{2026}',
        0xbf => '\u{21b5}',
        0xc0 => '\u{2135}',
        0xc1 => '\u{2111}',
        0xc2 => '\u{211c}',
        0xc3 => '\u{2118}',
        0xc4 => '\u{2297}',
        0xc5 => '\u{2295}',
        0xc6 => '\u{2205}',
        0xc7 => '\u{2229}',
        0xc8 => '\u{222a}',
        0xc9 => '\u{2283}',
        0xca => '\u{2287}',
        0xcb => '\u{2284}',
        0xcc => '\u{2282}',
        0xcd => '\u{2286}',
        0xce => '\u{2208}',
        0xcf => '\u{2209}',
        0xd0 => '\u{2220}',
        0xd1 => '\u{2207}',
        0xd2 | 0xe2 => '\u{00ae}',
        0xd3 | 0xe3 => '\u{00a9}',
        0xd4 | 0xe4 => '\u{2122}',
        0xd5 => '\u{220f}',
        0xd6 => '\u{221a}',
        0xd7 => '\u{22c5}',
        0xd8 => '\u{00ac}',
        0xd9 => '\u{2227}',
        0xda => '\u{2228}',
        0xdb => '\u{21d4}',
        0xdc => '\u{21d0}',
        0xdd => '\u{21d1}',
        0xde => '\u{21d2}',
        0xdf => '\u{21d3}',
        0xe0 => '\u{25ca}',
        0xe1 => '\u{2329}',
        0xe5 => '\u{2211}',
        0xf1 => '\u{232a}',
        0xf2 => '\u{222b}',
        _ => return None,
    })
}

/// ZapfDingbats built-in encoding byte -> char (Annex D;
/// the dingbat glyphs are the Unicode Dingbats block and
/// friends). Undefined slots mint nothing.
fn zapf_char(b: u8) -> Option<char> {
    let cp: u32 = match b {
        0x20 => 0x0020,
        0x21..=0x24 => 0x2701 + (b - 0x21) as u32,
        0x25 => 0x260e,
        0x26..=0x29 => 0x2706 + (b - 0x26) as u32,
        0x2a => 0x261b,
        0x2b => 0x261e,
        0x2c..=0x3f => 0x270c + (b - 0x2c) as u32,
        0x40..=0x47 => 0x2720 + (b - 0x40) as u32,
        0x48 => 0x2605,
        0x49..=0x5f => 0x2729 + (b - 0x49) as u32,
        0x60..=0x6b => 0x2740 + (b - 0x60) as u32,
        0x6c => 0x25cf,
        0x6d => 0x274d,
        0x6e => 0x25a0,
        0x6f => 0x274f,
        0x70..=0x72 => 0x2750 + (b - 0x70) as u32,
        0x73 => 0x25b2,
        0x74 => 0x25bc,
        0x75 => 0x25c6,
        0x76 => 0x2756,
        0x77 => 0x25d7,
        0x78..=0x7e => 0x2758 + (b - 0x78) as u32,
        0x80..=0x8d => 0x2768 + (b - 0x80) as u32,
        0xa1..=0xa7 => 0x2761 + (b - 0xa1) as u32,
        0xa8 => 0x2663,
        0xa9 => 0x2666,
        0xaa => 0x2665,
        0xab => 0x2660,
        0xac..=0xb5 => 0x2460 + (b - 0xac) as u32,
        0xb6..=0xcf => 0x2776 + (b - 0xb6) as u32,
        0xd0..=0xd4 => 0x2790 + (b - 0xd0) as u32,
        0xd5 => 0x2192,
        0xd6 => 0x2194,
        0xd7 => 0x2195,
        0xd8..=0xef => 0x2798 + (b - 0xd8) as u32,
        0xf1..=0xfe => 0x27b1 + (b - 0xf1) as u32,
        _ => return None,
    };
    char::from_u32(cp)
}

/// Base-encoding byte -> char, if the table is carried
/// exactly and the slot is defined text. Undefined
/// WinAnsi slots (0x81 etc.) and control codes other
/// than tab/newline/CR mint nothing.
fn base_encoding_char(encoding: BaseEncoding, b: u8) -> Option<char> {
    let c = match encoding {
        BaseEncoding::WinAnsi => winansi_char(b),
        BaseEncoding::MacRoman => macroman_char(b),
        BaseEncoding::Standard => standard_char(b)?,
        BaseEncoding::PdfDoc => pdfdoc_char(b)?,
        BaseEncoding::MacExpert => macexpert_char(b)?,
        BaseEncoding::Symbol => symbol_char(b)?,
        BaseEncoding::ZapfDingbats => zapf_char(b)?,
        BaseEncoding::Unsupported => return None,
    };
    let clean = !is_spoofing_format(c) && (!c.is_control() || matches!(c, '\t' | '\n' | '\r'));
    clean.then_some(c)
}

fn named_base_encoding(name: &str) -> BaseEncoding {
    match name {
        "WinAnsiEncoding" => BaseEncoding::WinAnsi,
        "MacRomanEncoding" => BaseEncoding::MacRoman,
        "StandardEncoding" => BaseEncoding::Standard,
        "PDFDocEncoding" => BaseEncoding::PdfDoc,
        "MacExpertEncoding" => BaseEncoding::MacExpert,
        "SymbolEncoding" => BaseEncoding::Symbol,
        "ZapfDingbatsEncoding" => BaseEncoding::ZapfDingbats,
        _ => BaseEncoding::Unsupported,
    }
}

/// The built-in encoding of a standard Symbol/ZapfDingbats
/// face, by exact BaseFont name with an optional subset
/// tag (`ABCDEF+Symbol`). Any other name — case variants,
/// suffixes, lookalikes — claims no built-in table.
/// A font name with a well-formed subset tag
/// (`ABCDEF+Name`) stripped; any other `+` form is the
/// name itself, never stripped into a match.
fn subset_tag_stripped(name: &str) -> &str {
    match name.split_once('+') {
        Some((tag, rest)) if tag.len() == 6 && tag.bytes().all(|c| c.is_ascii_uppercase()) => rest,
        _ => name,
    }
}

/// Style tokens that name a weight/slant variant of the
/// same family (Arial-Bold, Arial,Bold, ArialBold,
/// Helvetica-BoldOblique). Width tokens (Narrow,
/// Condensed, Extended) are deliberately absent: a width
/// variant is a distinct family with distinct metrics,
/// so ArialNarrow does not match Arial.
const STYLE_TOKENS: &[&str] = &[
    "BoldItalic",
    "BoldOblique",
    "ExtraBold",
    "UltraBold",
    "SemiBold",
    "Semibold",
    "DemiBold",
    "Bold",
    "Italic",
    "Oblique",
    "Regular",
    "Medium",
    "Light",
    "Black",
    "Heavy",
    "Thin",
    "Book",
    "Roman",
    "Demi",
];

/// Vendor/foundry suffixes (ArialMT, CourierNewPS,
/// ZapfDingbatsITC, SymbolStd): same family for
/// FontName identity, but not proof of the exact
/// built-in encoding table.
const VENDOR_TOKENS: &[&str] = &["ITC", "Std", "MT", "PS"];

/// The family core of a font name: subset tag stripped,
/// then trailing style (and optionally vendor) tokens
/// stripped repeatedly, whether separator-delimited
/// (`Arial-Bold`, `Arial,Bold`, case-insensitive) or
/// concatenated CamelCase (`ArialBold`, exact token
/// after a lowercase letter, so `Highlight` keeps its
/// `light`). A token alone is its own core (`Bold`
/// matches nothing but `Bold`).
fn family_core(name: &str, vendor: bool) -> &str {
    let mut core = subset_tag_stripped(name);
    loop {
        let mut stripped = None;
        let tokens = STYLE_TOKENS
            .iter()
            .chain(if vendor { VENDOR_TOKENS } else { &[] }.iter());
        for token in tokens {
            if core.len() <= token.len() {
                continue;
            }
            let Some((head, tail)) = core
                .get(..core.len() - token.len())
                .zip(core.get(core.len() - token.len()..))
            else {
                continue;
            };
            if let Some(family) = head.strip_suffix(['-', ',']) {
                if !family.is_empty() && tail.eq_ignore_ascii_case(token) {
                    stripped = Some(family);
                    break;
                }
            } else if tail == *token
                && head
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            {
                stripped = Some(head);
                break;
            }
        }
        match stripped {
            Some(family) => core = family,
            None => return core,
        }
    }
}

/// Does this face name identify a symbolic/dingbat/icon
/// face? Known markers as substrings of the
/// alphanumeric-lowercased name (Wingdings, Webdings,
/// SymbolMT, ZapfDingbatsITC, NotoSansSymbols,
/// FontAwesome). An unknown family name alone is not a
/// symbolic indication — most are Latin, and guessing
/// otherwise would kill extraction for ordinary
/// non-Base-14 faces; that is the honest limit. An
/// explicit Encoding/Differences/ToUnicode always
/// overrides the name.
fn symbolic_named(name: &str) -> bool {
    let flat: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "symbol",
        "dingbat",
        "wingding",
        "webding",
        "fontawesome",
        "materialicons",
        "glyphicons",
        "octicons",
        "ionicons",
    ]
    .iter()
    .any(|marker| flat.contains(marker))
}

fn builtin_face_encoding(base_font: &str) -> Option<BaseEncoding> {
    // A `+` that is not a well-formed subset tag claims
    // no built-in table.
    if base_font.contains('+') && subset_tag_stripped(base_font) == base_font {
        return None;
    }
    // Style variants of the carried faces keep the exact
    // table (Symbol-Bold is still Symbol encoding);
    // vendor variants (SymbolMT, ZapfDingbatsITC) do not
    // claim it and fall to the symbolic-name refusal.
    match family_core(base_font, false) {
        "Symbol" => Some(BaseEncoding::Symbol),
        "ZapfDingbats" => Some(BaseEncoding::ZapfDingbats),
        _ => None,
    }
}

/// Bidi/format characters that must never be minted into
/// extracted text or font identity (same set the ToUnicode
/// parser neutralises, proof179).
fn is_spoofing_format(c: char) -> bool {
    matches!(c,
        '\u{061c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}'
        | '\u{206a}'..='\u{206f}' | '\u{feff}'
        | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
}

/// A PDF text string: UTF-16BE with a FE FF byte-order
/// mark, or plain bytes read as UTF-8 (the established
/// reading for the ASCII registry/ordering names).
/// A UTF-16LE mark, an odd byte count, or a lone
/// surrogate is not a text string we may mint identity
/// from. Cleanliness (non-empty, no control/format
/// characters) is the caller's check.
fn pdf_text_string(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        if rest.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).ok()
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        None
    } else {
        std::str::from_utf8(bytes).ok().map(|s| s.to_string())
    }
}

/// Adobe glyph name -> unicode (common names + uniXXXX/uXXXXX forms).
///
/// A name resolving to control or bidi/format characters
/// (e.g. `/uni202E`) mints no text at all: the glyph name
/// is an identity claim, so it is refused whole rather
/// than neutralised into a different-looking string.
fn glyph_name_unicode(name: &str) -> Option<String> {
    let text = glyph_name_unicode_raw(name)?;
    let clean = !text.is_empty()
        && text.chars().all(|c| {
            !is_spoofing_format(c) && (!c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        });
    clean.then_some(text)
}

fn glyph_name_unicode_raw(name: &str) -> Option<String> {
    let base = name.split('.').next().unwrap_or(name);
    if let Some(hex) = base.strip_prefix("uni") {
        // Bounded like a ToUnicode destination (32 units);
        // an empty or oversize hex tail is not a name.
        if !hex.is_empty()
            && hex.len() <= 128
            && hex.len() % 4 == 0
            && hex.chars().all(|c| c.is_ascii_hexdigit())
        {
            let mut s = String::new();
            for chunk in hex.as_bytes().chunks(4) {
                let v = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
                s.push(char::from_u32(v)?);
            }
            return Some(s);
        }
    }
    if let Some(hex) = base.strip_prefix('u') {
        if (4..=6).contains(&hex.len()) && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            let v = u32::from_str_radix(hex, 16).ok()?;
            return char::from_u32(v).map(|c| c.to_string());
        }
    }
    if base.len() == 1 {
        return Some(base.to_string());
    }
    let ch = match base {
        "space" => ' ',
        "exclam" => '!',
        "quotedbl" => '"',
        "numbersign" => '#',
        "dollar" => '$',
        "percent" => '%',
        "ampersand" => '&',
        "quotesingle" | "quoteright" => '\u{2019}',
        "quoteleft" => '\u{2018}',
        "parenleft" => '(',
        "parenright" => ')',
        "asterisk" => '*',
        "plus" => '+',
        "comma" => ',',
        "hyphen" => '-',
        "period" => '.',
        "slash" => '/',
        "zero" => '0',
        "one" => '1',
        "two" => '2',
        "three" => '3',
        "four" => '4',
        "five" => '5',
        "six" => '6',
        "seven" => '7',
        "eight" => '8',
        "nine" => '9',
        "colon" => ':',
        "semicolon" => ';',
        "less" => '<',
        "equal" => '=',
        "greater" => '>',
        "question" => '?',
        "at" => '@',
        "bracketleft" => '[',
        "backslash" => '\\',
        "bracketright" => ']',
        "asciicircum" => '^',
        "underscore" => '_',
        "grave" => '`',
        "braceleft" => '{',
        "bar" => '|',
        "braceright" => '}',
        "asciitilde" => '~',
        "bullet" => '\u{2022}',
        "endash" => '\u{2013}',
        "emdash" => '\u{2014}',
        "quotedblleft" => '\u{201C}',
        "quotedblright" => '\u{201D}',
        "ellipsis" => '\u{2026}',
        "Euro" => '\u{20AC}',
        "sterling" => '\u{00A3}',
        "yen" => '\u{00A5}',
        "copyright" => '\u{00A9}',
        "registered" => '\u{00AE}',
        "trademark" => '\u{2122}',
        "degree" => '\u{00B0}',
        "plusminus" => '\u{00B1}',
        "multiply" => '\u{00D7}',
        "divide" => '\u{00F7}',
        "fi" => return Some("fi".into()),
        "fl" => return Some("fl".into()),
        "ffi" => return Some("ffi".into()),
        "ffl" => return Some("ffl".into()),
        "ff" => return Some("ff".into()),
        // Standard/PDFDoc/Symbol glyph names, so an exact
        // /Differences entry naming one resolves the same
        // as the base table that carries it.
        "exclamdown" => '\u{00a1}',
        "cent" => '\u{00a2}',
        "currency" => '\u{00a4}',
        "brokenbar" => '\u{00a6}',
        "section" => '\u{00a7}',
        "dieresis" => '\u{00a8}',
        "ordfeminine" => '\u{00aa}',
        "guillemotleft" => '\u{00ab}',
        "logicalnot" => '\u{00ac}',
        "macron" => '\u{00af}',
        "acute" => '\u{00b4}',
        "mu" => '\u{00b5}',
        "paragraph" => '\u{00b6}',
        "periodcentered" => '\u{00b7}',
        "cedilla" => '\u{00b8}',
        "onesuperior" => '\u{00b9}',
        "ordmasculine" => '\u{00ba}',
        "guillemotright" => '\u{00bb}',
        "onequarter" => '\u{00bc}',
        "onehalf" => '\u{00bd}',
        "threequarters" => '\u{00be}',
        "questiondown" => '\u{00bf}',
        "florin" => '\u{0192}',
        "Scaron" => '\u{0160}',
        "scaron" => '\u{0161}',
        "Ydieresis" => '\u{0178}',
        "Zcaron" => '\u{017d}',
        "zcaron" => '\u{017e}',
        "breve" => '\u{02d8}',
        "caron" => '\u{02c7}',
        "circumflex" => '\u{02c6}',
        "dotaccent" => '\u{02d9}',
        "hungarumlaut" => '\u{02dd}',
        "ogonek" => '\u{02db}',
        "ring" => '\u{02da}',
        "tilde" => '\u{02dc}',
        "Alpha" => '\u{0391}',
        "Beta" => '\u{0392}',
        "Gamma" => '\u{0393}',
        "Delta" => '\u{0394}',
        "Epsilon" => '\u{0395}',
        "Zeta" => '\u{0396}',
        "Eta" => '\u{0397}',
        "Theta" => '\u{0398}',
        "Iota" => '\u{0399}',
        "Kappa" => '\u{039a}',
        "Lambda" => '\u{039b}',
        "Mu" => '\u{039c}',
        "Nu" => '\u{039d}',
        "Xi" => '\u{039e}',
        "Omicron" => '\u{039f}',
        "Pi" => '\u{03a0}',
        "Rho" => '\u{03a1}',
        "Sigma" => '\u{03a3}',
        "Tau" => '\u{03a4}',
        "Upsilon" => '\u{03a5}',
        "Phi" => '\u{03a6}',
        "Chi" => '\u{03a7}',
        "Psi" => '\u{03a8}',
        "Omega" => '\u{03a9}',
        "alpha" => '\u{03b1}',
        "beta" => '\u{03b2}',
        "gamma" => '\u{03b3}',
        "delta" => '\u{03b4}',
        "epsilon" => '\u{03b5}',
        "zeta" => '\u{03b6}',
        "eta" => '\u{03b7}',
        "theta" => '\u{03b8}',
        "iota" => '\u{03b9}',
        "kappa" => '\u{03ba}',
        "lambda" => '\u{03bb}',
        "nu" => '\u{03bd}',
        "xi" => '\u{03be}',
        "omicron" => '\u{03bf}',
        "pi" => '\u{03c0}',
        "rho" => '\u{03c1}',
        "sigma1" => '\u{03c2}',
        "sigma" => '\u{03c3}',
        "tau" => '\u{03c4}',
        "upsilon" => '\u{03c5}',
        "phi" => '\u{03c6}',
        "chi" => '\u{03c7}',
        "psi" => '\u{03c8}',
        "omega" => '\u{03c9}',
        "theta1" => '\u{03d1}',
        "Upsilon1" => '\u{03d2}',
        "phi1" => '\u{03d5}',
        "omega1" => '\u{03d6}',
        "universal" => '\u{2200}',
        "existential" => '\u{2203}',
        "emptyset" => '\u{2205}',
        "gradient" => '\u{2207}',
        "element" => '\u{2208}',
        "notelement" => '\u{2209}',
        "suchthat" => '\u{220b}',
        "product" => '\u{220f}',
        "summation" => '\u{2211}',
        "minus" => '\u{2212}',
        "asteriskmath" => '\u{2217}',
        "radical" => '\u{221a}',
        "proportional" => '\u{221d}',
        "infinity" => '\u{221e}',
        "angle" => '\u{2220}',
        "logicaland" => '\u{2227}',
        "logicalor" => '\u{2228}',
        "intersection" => '\u{2229}',
        "union" => '\u{222a}',
        "integral" => '\u{222b}',
        "therefore" => '\u{2234}',
        "similar" => '\u{223c}',
        "congruent" => '\u{2245}',
        "approxequal" => '\u{2248}',
        "notequal" => '\u{2260}',
        "equivalence" => '\u{2261}',
        "lessequal" => '\u{2264}',
        "greaterequal" => '\u{2265}',
        "propersubset" => '\u{2282}',
        "propersuperset" => '\u{2283}',
        "notsubset" => '\u{2284}',
        "reflexsubset" => '\u{2286}',
        "reflexsuperset" => '\u{2287}',
        "perpendicular" => '\u{22a5}',
        "dotmath" => '\u{22c5}',
        "arrowleft" => '\u{2190}',
        "arrowup" => '\u{2191}',
        "arrowright" => '\u{2192}',
        "arrowdown" => '\u{2193}',
        "arrowboth" => '\u{2194}',
        "arrowdblleft" => '\u{21d0}',
        "arrowdblup" => '\u{21d1}',
        "arrowdblright" => '\u{21d2}',
        "arrowdbldown" => '\u{21d3}',
        "arrowdblboth" => '\u{21d4}',
        "partialdiff" => '\u{2202}',
        "fraction" => '\u{2044}',
        "aleph" => '\u{2135}',
        "Ifraktur" => '\u{2111}',
        "Rfraktur" => '\u{211c}',
        "weierstrass" => '\u{2118}',
        "minute" => '\u{2032}',
        "second" => '\u{2033}',
        "guilsinglleft" => '\u{2039}',
        "guilsinglright" => '\u{203a}',
        "perthousand" => '\u{2030}',
        "dagger" => '\u{2020}',
        "daggerdbl" => '\u{2021}',
        "quotesinglbase" => '\u{201a}',
        "quotedblbase" => '\u{201e}',
        "club" => '\u{2663}',
        "diamond" => '\u{2666}',
        "heart" => '\u{2665}',
        "spade" => '\u{2660}',
        "lozenge" => '\u{25ca}',
        "carriagereturn" => '\u{21b5}',
        "angleleft" => '\u{2329}',
        "angleright" => '\u{232a}',
        "circlemultiply" => '\u{2297}',
        "circleplus" => '\u{2295}',
        _ => {
            // Accented Latin names like "eacute", "Aacute", "ntilde".
            return accented_name_unicode(base);
        }
    };
    Some(ch.to_string())
}

fn accented_name_unicode(name: &str) -> Option<String> {
    const SUFFIXES: &[(&str, char)] = &[
        ("acute", '\u{0301}'),
        ("grave", '\u{0300}'),
        ("circumflex", '\u{0302}'),
        ("tilde", '\u{0303}'),
        ("dieresis", '\u{0308}'),
        ("ring", '\u{030A}'),
        ("cedilla", '\u{0327}'),
        ("caron", '\u{030C}'),
        ("breve", '\u{0306}'),
        ("macron", '\u{0304}'),
        ("ogonek", '\u{0328}'),
        ("dotaccent", '\u{0307}'),
        ("hungarumlaut", '\u{030B}'),
    ];
    for (suffix, mark) in SUFFIXES {
        if let Some(base) = name.strip_suffix(suffix) {
            if base.len() == 1 {
                let mut s = base.to_string();
                s.push(*mark);
                // Precompose common Latin-1 via a tiny lookup is overkill;
                // combining form renders acceptably with fallback fonts.
                return Some(s);
            }
        }
    }
    match name {
        "ae" => Some("æ".into()),
        "AE" => Some("Æ".into()),
        "oe" => Some("œ".into()),
        "OE" => Some("Œ".into()),
        "ss" | "germandbls" => Some("ß".into()),
        "oslash" => Some("ø".into()),
        "Oslash" => Some("Ø".into()),
        "eth" => Some("ð".into()),
        "Eth" => Some("Ð".into()),
        "thorn" => Some("þ".into()),
        "Thorn" => Some("Þ".into()),
        "dotlessi" => Some("ı".into()),
        "lslash" => Some("ł".into()),
        "Lslash" => Some("Ł".into()),
        _ => None,
    }
}

/// System font substitution for Base-14 / non-embedded fonts.
fn load_system_font(base_font: &str) -> Option<Font> {
    let name = base_font
        .split('+')
        .last()
        .unwrap_or(base_font)
        .to_ascii_lowercase();
    let bold = name.contains("bold");
    let italic = name.contains("italic") || name.contains("oblique");
    let family = if name.contains("courier") || name.contains("mono") {
        "mono"
    } else if name.contains("times")
        || name.contains("serif")
        || name.contains("roman")
        || name.contains("georgia")
        || name.contains("garamond")
    {
        "serif"
    } else {
        "sans"
    };
    let variant = match (bold, italic) {
        (true, true) => "BoldItalic",
        (true, false) => "Bold",
        (false, true) => "Italic",
        (false, false) => "Regular",
    };
    let mut candidates: Vec<String> = Vec::new();
    let lib = match family {
        "mono" => "LiberationMono",
        "serif" => "LiberationSerif",
        _ => "LiberationSans",
    };
    candidates.push(format!(
        "/usr/share/fonts/truetype/liberation/{lib}-{variant}.ttf"
    ));
    candidates.push(format!(
        "/usr/share/fonts/truetype/liberation/{lib}-Regular.ttf"
    ));
    let dejavu = match (family, bold, italic) {
        ("mono", true, _) => "DejaVuSansMono-Bold",
        ("mono", _, true) => "DejaVuSansMono-Oblique",
        ("mono", _, _) => "DejaVuSansMono",
        ("serif", true, _) => "DejaVuSerif-Bold",
        ("serif", _, _) => "DejaVuSerif",
        (_, true, _) => "DejaVuSans-Bold",
        _ => "DejaVuSans",
    };
    candidates.push(format!("/usr/share/fonts/truetype/dejavu/{dejavu}.ttf"));
    candidates.push("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf".into());
    candidates.push("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf".into());
    // Windows locations.
    let win = match (family, bold, italic) {
        ("mono", true, true) => "courbi.ttf",
        ("mono", true, false) => "courbd.ttf",
        ("mono", false, true) => "couri.ttf",
        ("mono", false, false) => "cour.ttf",
        ("serif", true, true) => "timesbi.ttf",
        ("serif", true, false) => "timesbd.ttf",
        ("serif", false, true) => "timesi.ttf",
        ("serif", false, false) => "times.ttf",
        (_, true, true) => "arialbi.ttf",
        (_, true, false) => "arialbd.ttf",
        (_, false, true) => "ariali.ttf",
        _ => "arial.ttf",
    };
    candidates.push(format!("C:\\Windows\\Fonts\\{win}"));
    candidates.push("C:\\Windows\\Fonts\\segoeui.ttf".into());
    candidates.push("/System/Library/Fonts/Helvetica.ttc".into());
    for path in &candidates {
        if let Ok(bytes) = std::fs::read(path) {
            if let Ok(font) = Font::load(bytes) {
                return Some(font);
            }
        }
    }
    // No fixed path hit (NixOS/Nix profiles, XDG font dirs): search
    // the system font directories for the same file names, in the
    // same preference order.
    let names: Vec<&str> = candidates
        .iter()
        .filter_map(|path| path.rsplit('/').next())
        .filter(|name| name.ends_with(".ttf"))
        .collect();
    fn collect(
        dir: &std::path::Path,
        depth: usize,
        names: &[&str],
        out: &mut Vec<std::path::PathBuf>,
    ) {
        if depth == 0 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect(&path, depth - 1, names, out);
            } else if path
                .file_name()
                .is_some_and(|name| names.iter().any(|want| name == *want))
            {
                out.push(path);
            }
        }
    }
    let mut found = Vec::new();
    for dir in crabby_text::system_font_dirs() {
        collect(&dir, 4, &names, &mut found);
    }
    for name in names {
        for path in found
            .iter()
            .filter(|path| path.file_name().is_some_and(|file_name| file_name == name))
        {
            if let Ok(bytes) = std::fs::read(path) {
                if let Ok(font) = Font::load(bytes) {
                    return Some(font);
                }
            }
        }
    }
    None
}

// -------------------------------------------------------------- interpreter

#[derive(Clone)]
struct GState {
    ctm: Matrix,
    fill_space: ColorSpace,
    fill_comps: Vec<f32>,
    stroke_space: ColorSpace,
    stroke_comps: Vec<f32>,
    line_width: f32,
    cap: u8,
    join: u8,
    miter: f32,
    dash: Vec<f32>,
    dash_phase: f32,
    fill_alpha: f32,
    stroke_alpha: f32,
    clip: Option<Rc<Vec<f32>>>,
    // Text state
    font_name: String,
    font_size: f32,
    char_space: f32,
    word_space: f32,
    h_scale: f32,
    leading: f32,
    rise: f32,
    render_mode: u8,
}

impl GState {
    fn new(ctm: Matrix) -> GState {
        GState {
            ctm,
            fill_space: ColorSpace::Gray,
            fill_comps: vec![0.0],
            stroke_space: ColorSpace::Gray,
            stroke_comps: vec![0.0],
            line_width: 1.0,
            cap: 0,
            join: 0,
            miter: 10.0,
            dash: Vec::new(),
            dash_phase: 0.0,
            fill_alpha: 1.0,
            stroke_alpha: 1.0,
            clip: None,
            font_name: String::new(),
            font_size: 0.0,
            char_space: 0.0,
            word_space: 0.0,
            h_scale: 100.0,
            leading: 0.0,
            rise: 0.0,
            render_mode: 0,
        }
    }
    fn fill_rgb(&self) -> u32 {
        self.fill_space.to_rgb(&self.fill_comps)
    }
    fn stroke_rgb(&self) -> u32 {
        self.stroke_space.to_rgb(&self.stroke_comps)
    }
}

struct Interp<'a> {
    doc: &'a PdfDocument,
    canvas: &'a mut Canvas,
    fonts: HashMap<String, Rc<FontInfo>>,
    ops: u64,
    /// Marked-content visibility stack (cumulative AND),
    /// persisted across a page's Contents array pieces.
    marked: Vec<bool>,
    /// Content was malformed or exceeded a work cap: the page
    /// render must refuse instead of returning a partial image.
    failed: bool,
}

impl<'a> Interp<'a> {
    fn new(doc: &'a PdfDocument, canvas: &'a mut Canvas) -> Interp<'a> {
        Interp {
            doc,
            canvas,
            fonts: HashMap::new(),
            ops: 0,
            marked: Vec::new(),
            failed: false,
        }
    }

    fn resource_dict(&self, resources: &Obj, category: &str) -> Vec<(String, Obj)> {
        let res = self.doc.resolve(resources);
        let Some(dict) = res.as_dict() else {
            return Vec::new();
        };
        match self.doc.dict_resolved(dict, category) {
            Some(Obj::Dict(d)) => d,
            _ => Vec::new(),
        }
    }

    fn colorspace(&self, resources: &Obj, obj: &Obj, depth: u32) -> ColorSpace {
        if depth > 4 {
            return ColorSpace::Gray;
        }
        match self.doc.resolve(obj) {
            Obj::Name(n) => match n.as_str() {
                "DeviceGray" | "G" | "CalGray" => ColorSpace::Gray,
                "DeviceRGB" | "RGB" | "CalRGB" => ColorSpace::Rgb,
                "DeviceCMYK" | "CMYK" => ColorSpace::Cmyk,
                "Pattern" => ColorSpace::Approx(1),
                other => {
                    let spaces = self.resource_dict(resources, "ColorSpace");
                    match dict_get(&spaces, other) {
                        Some(cs) => {
                            let cs = cs.clone();
                            self.colorspace(resources, &cs, depth + 1)
                        }
                        None => ColorSpace::Gray,
                    }
                }
            },
            Obj::Array(a) if !a.is_empty() => {
                let family = self.doc.resolve(&a[0]).as_name().unwrap_or("").to_string();
                match family.as_str() {
                    "ICCBased" => {
                        if let Some(Obj::Stream(d, _)) = a.get(1).map(|o| self.doc.resolve(o)) {
                            if let Some(alt) = dict_get(&d, "Alternate").cloned() {
                                return self.colorspace(resources, &alt, depth + 1);
                            }
                            // ICCBased component count is 1, 3
                            // or 4; anything else (negative
                            // wrapping through usize, a real
                            // truncating) keeps the RGB guess.
                            let n = match dict_get(&d, "N") {
                                Some(Obj::Int(n @ (1 | 3 | 4))) => *n as usize,
                                _ => 3,
                            };
                            return ColorSpace::Approx(n);
                        }
                        ColorSpace::Rgb
                    }
                    "Indexed" | "I" => {
                        let base = a
                            .get(1)
                            .map(|o| self.colorspace(resources, o, depth + 1))
                            .unwrap_or(ColorSpace::Rgb);
                        let hival = a
                            .get(2)
                            .and_then(|o| self.doc.resolve(o).as_i64())
                            .unwrap_or(255)
                            .clamp(0, 255) as u8;
                        let lookup = match a.get(3).map(|o| self.doc.resolve(o)) {
                            Some(Obj::Str(s)) => s,
                            Some(Obj::Stream(d, raw)) => {
                                self.doc.decode_stream(&d, &raw).unwrap_or_default()
                            }
                            _ => Vec::new(),
                        };
                        ColorSpace::Indexed {
                            base: Box::new(base),
                            hival,
                            lookup,
                        }
                    }
                    "Separation" => ColorSpace::Approx(1),
                    "DeviceN" => {
                        let n = match a.get(1).map(|o| self.doc.resolve(o)) {
                            Some(Obj::Array(names)) => names.len(),
                            _ => 1,
                        };
                        ColorSpace::Approx(n.max(1))
                    }
                    "Lab" => ColorSpace::Approx(3),
                    "CalRGB" => ColorSpace::Rgb,
                    "CalGray" => ColorSpace::Gray,
                    "Pattern" => {
                        if let Some(base) = a.get(1) {
                            self.colorspace(resources, base, depth + 1)
                        } else {
                            ColorSpace::Approx(1)
                        }
                    }
                    _ => ColorSpace::Gray,
                }
            }
            _ => ColorSpace::Gray,
        }
    }

    fn font_info(&mut self, resources: &Obj, name: &str) -> Option<Rc<FontInfo>> {
        if let Some(f) = self.fonts.get(name) {
            return Some(f.clone());
        }
        let fonts = self.resource_dict(resources, "Font");
        let font_obj = dict_get(&fonts, name)?.clone();
        let resolved = self.doc.resolve(&font_obj);
        let dict = resolved.as_dict()?.clone();
        let info = Rc::new(self.build_font_info(&dict));
        self.fonts.insert(name.to_string(), info.clone());
        Some(info)
    }

    fn build_font_info(&self, dict: &[(String, Obj)]) -> FontInfo {
        // Differing duplicate keys are ambiguous identity:
        // the value is refused (treated as absent), never
        // last-wins. Identical duplicates keep.
        let unique = |d: &[(String, Obj)], key: &str| -> Option<Obj> {
            let mut found: Option<Obj> = None;
            for (k, v) in d {
                if k == key {
                    let resolved = self.doc.resolve(v);
                    match &found {
                        None => found = Some(resolved),
                        Some(prev) if *prev == resolved => {}
                        Some(_) => return None,
                    }
                }
            }
            found
        };
        // A font name carrying control or bidi/format
        // characters mints no identity.
        let clean_name = |o: Option<Obj>| -> String {
            o.and_then(|o| o.as_name().map(|s| s.to_string()))
                .filter(|s| {
                    !s.is_empty() && s.chars().all(|c| !c.is_control() && !is_spoofing_format(c))
                })
                .unwrap_or_default()
        };
        // Widths are finite (checked after the f32 cast,
        // which can overflow a finite f64) and non-negative.
        let valid_width = |o: &Obj| {
            self.doc
                .resolve(o)
                .as_f32()
                .filter(|w| w.is_finite() && *w >= 0.0)
        };
        let subtype = clean_name(unique(dict, "Subtype"));
        let base_font = clean_name(unique(dict, "BaseFont"));
        let cid = subtype == "Type0";
        // Type0 identity (proof185, Encoding CMap streams
        // proof186, 1-byte/mixed codespaces and vertical
        // writing proof187, 3/4-byte codespaces
        // proof188): the descendant and the
        // code-to-CID map must both be identifiable
        // before any glyph or metric is minted from them.
        // DescendantFonts names exactly one readable
        // CIDFontType0/2 descendant whose BaseFont is the
        // same family as the parent's and whose
        // CIDSystemInfo is a readable
        // Registry/Ordering/Supplement triple
        // (Registry/Ordering are PDF text strings: plain
        // or UTF-16BE-with-BOM, clean of control/format
        // characters; Supplement a bounded non-negative
        // integer); the parent BaseFont must be readable;
        // Encoding must be a carried code-to-CID map --
        // Identity-H, Identity-V, or an Encoding CMap
        // stream in the bounded grammar
        // `parse_encoding_cmap` carries (1- to 4-byte
        // or prefix-unambiguous mixed codespaces,
        // cidchar/cidrange/notdef sections, dict/content
        // WMode and CMapName claims agreeing with each
        // other and with any -H/-V name suffix, a
        // CIDSystemInfo agreeing with the descendant's
        // where either the stream dict or the CMap
        // content declares one). A named predefined CMap
        // (UniGB-UCS2-H and kin: no Adobe tables are
        // carried, so decoding one would be fabrication),
        // a stream claiming a predefined/Identity name
        // its content cannot be verified as, a
        // simple-font encoding, a wrong-type or
        // differing-duplicate Encoding leaves the CID a
        // written code indexes unknown. Descendant-only
        // entries (DW/W/DW2/W2/FontDescriptor/
        // CIDSystemInfo/CIDToGIDMap, simple-font Widths)
        // in the parent, or parent-only entries
        // (Encoding/ToUnicode/Widths) in the descendant,
        // are placement confusion about which dict
        // governs. Any failure poisons glyphs and metrics
        // whole -- never the first descendant, never
        // parent DW/W/FontDescriptor as a fallback, never
        // WinAnsi/simple guessing -- while exact
        // ToUnicode text still extracts. A present /Type
        // naming a non-font on either side is likewise
        // contradictory; an absent /Type or descendant
        // FontDescriptor keeps the established lenient
        // reading. CIDToGIDMap belongs to CIDFontType2
        // only. Vertical metrics (DW2/W2) are carried
        // exactly: DW2 defaults to the spec [880 -1000]
        // when absent, W2 claims are exact per CID, and
        // an unreadable DW2/W2 claim mints no vertical
        // or horizontal fallback metric (exact W/W2
        // survive, the DW/DW2 fallbacks do not).
        let mut descendant_dict: Option<Vec<(String, Obj)>> = None;
        let mut descendant_subtype = String::new();
        let mut cid_unusable = false;
        let mut vertical = false;
        let mut cid_map: Option<HashMap<u64, u32>> = None;
        let mut cid_map_poisoned: HashSet<u64> = HashSet::new();
        let mut cid_codespace: Vec<(u64, u64)> = Vec::new();
        let mut vertical_unusable = false;
        let mut cid_vertical_default: Option<(f32, f32)> = Some((880.0, -1000.0));
        let mut cid_vertical: Vec<(u32, u32, f32, f32, f32)> = Vec::new();
        let mut cid_vertical_poisoned: HashSet<u32> = HashSet::new();
        let mut cid_vertical_unusable = false;
        if cid {
            let type_ok = |d: &[(String, Obj)]| {
                !d.iter().any(|(k, _)| k == "Type")
                    || matches!(unique(d, "Type"), Some(Obj::Name(ref n)) if n == "Font")
            };
            // A readable CIDSystemInfo triple, or None.
            let system_info = |o: Option<Obj>| -> Option<(String, String, i64)> {
                let Some(Obj::Dict(info)) = o else {
                    return None;
                };
                let text = |key: &str| match unique(&info, key) {
                    Some(Obj::Str(bytes)) => pdf_text_string(&bytes).filter(|t| {
                        !t.is_empty()
                            && t.chars().all(|c| !c.is_control() && !is_spoofing_format(c))
                    }),
                    _ => None,
                };
                match (
                    text("Registry"),
                    text("Ordering"),
                    unique(&info, "Supplement"),
                ) {
                    (Some(r), Some(o), Some(Obj::Int(s))) if (0..=65_535).contains(&s) => {
                        Some((r, o, s))
                    }
                    _ => None,
                }
            };
            cid_unusable = !type_ok(dict)
                || base_font.is_empty()
                || dict.iter().any(|(k, _)| {
                    matches!(
                        k.as_str(),
                        "DW" | "W"
                            | "DW2"
                            | "W2"
                            | "FontDescriptor"
                            | "CIDSystemInfo"
                            | "CIDToGIDMap"
                            | "Widths"
                            | "FirstChar"
                            | "LastChar"
                    )
                });
            let descendant = match unique(dict, "DescendantFonts") {
                Some(Obj::Array(desc)) if desc.len() == 1 => match self.doc.resolve(&desc[0]) {
                    Obj::Dict(d) => Some(d),
                    _ => None,
                },
                _ => None,
            };
            let mut descendant_system: Option<(String, String, i64)> = None;
            match descendant {
                Some(d) => {
                    let d_subtype = clean_name(unique(&d, "Subtype"));
                    let d_base = clean_name(unique(&d, "BaseFont"));
                    descendant_system = system_info(unique(&d, "CIDSystemInfo"));
                    if !type_ok(&d)
                        || !matches!(d_subtype.as_str(), "CIDFontType0" | "CIDFontType2")
                        || d_base.is_empty()
                        || (!base_font.is_empty()
                            && family_core(&d_base, true) != family_core(&base_font, true))
                        || descendant_system.is_none()
                        || d.iter().any(|(k, _)| {
                            matches!(
                                k.as_str(),
                                "Encoding" | "ToUnicode" | "Widths" | "FirstChar" | "LastChar"
                            )
                        })
                        || (d_subtype == "CIDFontType0"
                            && d.iter().any(|(k, _)| k == "CIDToGIDMap"))
                    {
                        cid_unusable = true;
                    } else {
                        descendant_subtype = d_subtype;
                        // DW2/W2 vertical metrics, carried
                        // exactly (proof187). DW2 is
                        // [vy w1y]; absent keeps the spec
                        // default, present-but-unreadable
                        // (wrong-type, differing
                        // duplicate, malformed) mints no
                        // vertical fallback and no
                        // horizontal fallback metric
                        // (exact W/W2 survive). W2 claims
                        // are exact per CID/range; a
                        // malformed entry claims its CID
                        // where identifiable and breaks
                        // the grammar (the covered set is
                        // then unknown, so no unclaimed
                        // CID falls back to DW2), while
                        // exact claims already read keep.
                        let finite_num =
                            |o: &Obj| self.doc.resolve(o).as_f32().filter(|v| v.is_finite());
                        if d.iter().any(|(k, _)| k == "DW2") {
                            cid_vertical_default = match unique(&d, "DW2") {
                                Some(Obj::Array(a)) if a.len() == 2 => {
                                    match (finite_num(&a[0]), finite_num(&a[1])) {
                                        (Some(vy), Some(w1y)) => Some((vy, w1y)),
                                        _ => None,
                                    }
                                }
                                _ => None,
                            };
                            if cid_vertical_default.is_none() {
                                vertical_unusable = true;
                            }
                        }
                        if d.iter().any(|(k, _)| k == "W2") {
                            match unique(&d, "W2") {
                                Some(Obj::Array(a)) => {
                                    let cid_key = |o: &Obj| match self.doc.resolve(o) {
                                        Obj::Int(i) => u32::try_from(i).ok(),
                                        _ => None,
                                    };
                                    let mut i = 0;
                                    while i < a.len() {
                                        // Claim count is bounded
                                        // like every other font
                                        // table; past it the
                                        // covered set is unknown.
                                        if cid_vertical.len() >= MAX_FONT_ENTRIES {
                                            cid_vertical_unusable = true;
                                            vertical_unusable = true;
                                            break;
                                        }
                                        let Some(c) = cid_key(&a[i]) else {
                                            cid_vertical_unusable = true;
                                            vertical_unusable = true;
                                            break;
                                        };
                                        match a.get(i + 1).map(|o| self.doc.resolve(o)) {
                                            // c [w1y vx vy ...]
                                            Some(Obj::Array(v))
                                                if !v.is_empty() && v.len() % 3 == 0 =>
                                            {
                                                let mut ok = true;
                                                for (j, triple) in v.chunks_exact(3).enumerate() {
                                                    let vals = (
                                                        finite_num(&triple[0]),
                                                        finite_num(&triple[1]),
                                                        finite_num(&triple[2]),
                                                    );
                                                    match (c.checked_add(j as u32), vals) {
                                                        (
                                                            Some(cid),
                                                            (Some(w1y), Some(vx), Some(vy)),
                                                        ) => cid_vertical
                                                            .push((cid, cid, w1y, vx, vy)),
                                                        (Some(cid), _) => {
                                                            cid_vertical_poisoned.insert(cid);
                                                            ok = false;
                                                        }
                                                        (None, _) => ok = false,
                                                    }
                                                }
                                                if !ok {
                                                    cid_vertical_unusable = true;
                                                    vertical_unusable = true;
                                                }
                                                i += 2;
                                            }
                                            // c c_last w1y vx vy
                                            Some(Obj::Int(_)) | Some(Obj::Real(_)) => {
                                                let vals = (
                                                    a.get(i + 1).and_then(|o| cid_key(o)),
                                                    a.get(i + 2).and_then(|o| finite_num(o)),
                                                    a.get(i + 3).and_then(|o| finite_num(o)),
                                                    a.get(i + 4).and_then(|o| finite_num(o)),
                                                );
                                                match vals {
                                                    (Some(last), Some(w1y), Some(vx), Some(vy))
                                                        if last >= c =>
                                                    {
                                                        cid_vertical.push((c, last, w1y, vx, vy));
                                                    }
                                                    _ => {
                                                        cid_vertical_poisoned.insert(c);
                                                        cid_vertical_unusable = true;
                                                        vertical_unusable = true;
                                                    }
                                                }
                                                i += 5;
                                            }
                                            _ => {
                                                cid_vertical_poisoned.insert(c);
                                                cid_vertical_unusable = true;
                                                vertical_unusable = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                                _ => {
                                    cid_vertical_unusable = true;
                                    vertical_unusable = true;
                                }
                            }
                        }
                        descendant_dict = Some(d);
                    }
                }
                None => cid_unusable = true,
            }
            // The code-to-CID map. Identity-H/V are the
            // exact identity identities; every other
            // named predefined CMap poisons whole (no
            // Adobe tables carried, never guessed).
            match unique(dict, "Encoding") {
                Some(Obj::Name(ref n)) if n == "Identity-H" => {}
                Some(Obj::Name(ref n)) if n == "Identity-V" => vertical = true,
                Some(Obj::Stream(sd, raw)) => {
                    // Stream-dict identity: a present /Type
                    // names a CMap, a present /WMode is 0
                    // or 1, a present /CMapName is readable
                    // and not a predefined/Identity claim
                    // the content cannot be verified as, a
                    // present /CIDSystemInfo agrees with
                    // the descendant's, and no grammar key
                    // is a differing duplicate. Dict and
                    // content WMode/CMapName claims must
                    // agree with each other and with any
                    // -H/-V name suffix: two writing-mode
                    // or name claims are not one map.
                    let dup_ok = [
                        "Type",
                        "CMapName",
                        "WMode",
                        "CIDSystemInfo",
                        "Filter",
                        "DecodeParms",
                        "DP",
                        "Length",
                    ]
                    .iter()
                    .all(|key| !sd.iter().any(|(k, _)| k == key) || unique(&sd, key).is_some());
                    let length_ok = if sd.iter().any(|(k, _)| k == "Length") {
                        matches!(unique(&sd, "Length"), Some(Obj::Int(i))
                            if usize::try_from(i).ok() == Some(raw.len()))
                    } else {
                        true
                    };
                    let dict_wmode = if sd.iter().any(|(k, _)| k == "WMode") {
                        match unique(&sd, "WMode") {
                            Some(Obj::Int(w @ (0 | 1))) => Some(Some(w)),
                            _ => None,
                        }
                    } else {
                        Some(None)
                    };
                    let dict_name = if sd.iter().any(|(k, _)| k == "CMapName") {
                        let name = clean_name(unique(&sd, "CMapName"));
                        (!name.is_empty()).then_some(Some(name))
                    } else {
                        Some(None)
                    };
                    let dict_ok = dup_ok
                        && length_ok
                        && dict_wmode.is_some()
                        && dict_name.is_some()
                        && (!sd.iter().any(|(k, _)| k == "Type")
                            || matches!(unique(&sd, "Type"),
                                Some(Obj::Name(ref n)) if n == "CMap"))
                        && (!sd.iter().any(|(k, _)| k == "CIDSystemInfo")
                            || (system_info(unique(&sd, "CIDSystemInfo")).is_some()
                                && system_info(unique(&sd, "CIDSystemInfo")) == descendant_system));
                    let parsed = if dict_ok {
                        self.doc
                            .decode_stream(&sd, &raw)
                            .ok()
                            .and_then(|bytes| parse_encoding_cmap(&bytes))
                    } else {
                        None
                    };
                    match parsed {
                        Some(cmap)
                            if cmap
                                .system_info
                                .as_ref()
                                .map_or(true, |s| Some(s) == descendant_system.as_ref()) =>
                        {
                            let dict_wmode = dict_wmode.unwrap();
                            let dict_name = dict_name.unwrap();
                            // Writing mode: dict/content
                            // claims agree where both are
                            // present; absent both is
                            // horizontal (the CMap default).
                            let wmode = match (dict_wmode, cmap.wmode) {
                                (Some(a), Some(b)) if a != b => None,
                                (Some(a), _) => Some(a),
                                (_, Some(b)) => Some(b),
                                (None, None) => Some(0),
                            };
                            // Name identity: dict/content
                            // agree where both present; a
                            // predefined or Identity name
                            // claims a table the embedded
                            // content cannot be verified
                            // as; a -H/-V suffix agrees
                            // with the writing mode.
                            let name = match (&dict_name, &cmap.name) {
                                (Some(a), Some(b)) if a != b => None,
                                (Some(a), _) => Some(Some(a.clone())),
                                (_, Some(b)) => Some(Some(b.clone())),
                                (None, None) => Some(None),
                            };
                            let identity_ok = match (&wmode, &name) {
                                (Some(w), Some(name)) => match name {
                                    None => true,
                                    Some(name) => {
                                        // A -h/-v suffix in any
                                        // case or behind any
                                        // separator is a
                                        // writing-mode claim
                                        // (proof188, separator
                                        // variants proof189): it
                                        // must agree with the
                                        // WMode, never be read
                                        // as decoration. The
                                        // predefined check also
                                        // covers the Identity
                                        // identities and their
                                        // separator/suffix
                                        // variants.
                                        let canonical = canonical_cmap_name(name);
                                        !predefined_cmap_name(name)
                                            && !(canonical.ends_with("-h") && *w != 0)
                                            && !(canonical.ends_with("-v") && *w != 1)
                                    }
                                },
                                _ => false,
                            };
                            if identity_ok {
                                vertical = wmode == Some(1);
                                cid_map = Some(cmap.map);
                                cid_map_poisoned = cmap.poisoned;
                                cid_codespace = cmap.codespace;
                            } else {
                                cid_unusable = true;
                            }
                        }
                        _ => cid_unusable = true,
                    }
                }
                _ => cid_unusable = true,
            }
            if cid_unusable {
                descendant_dict = None;
            }
        }
        // An unusable Type0 reads DW/W/FontDescriptor from
        // nowhere: the parent dict is not a fallback
        // descendant.
        let width_source = if cid {
            descendant_dict.clone().unwrap_or_default()
        } else {
            dict.to_vec()
        };
        // A present but unusable FontDescriptor (wrong-type
        // or duplicate-differing) could be claiming a
        // symbolic face; a descriptor whose FontName names
        // a different face than BaseFont (subset tags
        // aside), or whose FontName is unreadable, belongs
        // to some other face. Either way the descriptor is
        // untrusted: its Flags, MissingWidth and embedded
        // font are not taken, and the encoding fallback
        // below is poisoned instead of guessed. An absent
        // descriptor or FontName keeps the established
        // lenient reading.
        let descriptor_present = width_source.iter().any(|(k, _)| k == "FontDescriptor");
        let (descriptor_dict, descriptor_unusable) = match unique(&width_source, "FontDescriptor") {
            Some(Obj::Dict(fd)) => (Some(fd), false),
            Some(_) => (None, true),
            None => (None, descriptor_present),
        };
        // FontName identity: subset tags aside, a style
        // variant of the same family (FontName Arial-Bold
        // over BaseFont Arial, or the reverse) is the
        // same face family and keeps the descriptor
        // trusted; a different family core (including a
        // width variant) belongs to some other face.
        let descriptor_font_name = match &descriptor_dict {
            Some(fd) if fd.iter().any(|(k, _)| k == "FontName") => {
                clean_name(unique(fd, "FontName"))
            }
            _ => String::new(),
        };
        let font_name_present = descriptor_dict
            .as_ref()
            .is_some_and(|fd| fd.iter().any(|(k, _)| k == "FontName"));
        let descriptor_mismatch = font_name_present
            && (descriptor_font_name.is_empty()
                || (!base_font.is_empty()
                    && family_core(&descriptor_font_name, true) != family_core(&base_font, true)));
        let descriptor_trusted = descriptor_dict.is_some() && !descriptor_mismatch;
        // FontDescriptor Flags: bit 3 (value 4) Symbolic,
        // bit 6 (value 32) Nonsymbolic. A present Flags
        // that is not an unsigned 32-bit integer (a real, a
        // name, a negative, a differing duplicate) could
        // be claiming Symbolic and is unreadable, never
        // "not symbolic".
        let (flags, flags_unusable) = match &descriptor_dict {
            Some(fd) if descriptor_trusted && fd.iter().any(|(k, _)| k == "Flags") => {
                match unique(fd, "Flags") {
                    Some(Obj::Int(i)) if (0..=0xFFFF_FFFF).contains(&i) => (Some(i as u32), false),
                    _ => (None, true),
                }
            }
            _ => (None, false),
        };
        // With no Encoding (or a Differences-only dict) the
        // base is the face's built-in encoding: Symbol and
        // ZapfDingbats carry theirs, other faces keep the
        // established WinAnsi fallback. A present but
        // unidentifiable BaseFont (wrong-type, spoofing or
        // duplicate-differing) could be a symbol face, so
        // it poisons the fallback instead of guessing Latin;
        // an explicit Encoding below still overrides. The
        // descriptor refines the claim: a Symbolic face
        // whose built-in table we do not carry mints no
        // guessed Latin, a Nonsymbolic claim over a
        // Symbol/ZapfDingbats face and a both-bits claim
        // are contradictions that guess neither table, and
        // an unusable descriptor/Flags claim poisons the
        // fallback. No descriptor, no Flags, or neither
        // bit keeps the lenient fallback above.
        let base_font_present = dict.iter().any(|(k, _)| k == "BaseFont");
        // Identity for the built-in/symbolic reading:
        // BaseFont, or FontName when BaseFont is absent
        // (a present but unidentifiable BaseFont claims
        // nothing and poisons below, FontName or not).
        let identity: &str = if !base_font.is_empty() {
            &base_font
        } else if !base_font_present {
            &descriptor_font_name
        } else {
            ""
        };
        let builtin = builtin_face_encoding(identity);
        // A symbolic/dingbat/icon face name with no Flags
        // claim (no descriptor, no Flags, or neither bit)
        // must not silently guess WinAnsi Latin either:
        // the name itself is the symbolic indication.
        // Only the exact carried tables mint text.
        let symbolic_name = symbolic_named(identity);
        let symbolic = flags.map_or(false, |f| f & 4 != 0);
        let nonsymbolic = flags.map_or(false, |f| f & 32 != 0);
        let default_encoding = if descriptor_unusable || descriptor_mismatch || flags_unusable {
            BaseEncoding::Unsupported
        } else if symbolic && nonsymbolic {
            BaseEncoding::Unsupported
        } else if symbolic {
            builtin.unwrap_or(BaseEncoding::Unsupported)
        } else if nonsymbolic {
            if builtin.is_some() || symbolic_name {
                BaseEncoding::Unsupported
            } else {
                BaseEncoding::WinAnsi
            }
        } else {
            match builtin {
                Some(enc) => enc,
                None if symbolic_name => BaseEncoding::Unsupported,
                None if base_font_present && base_font.is_empty() => BaseEncoding::Unsupported,
                None => BaseEncoding::WinAnsi,
            }
        };
        let mut info = FontInfo {
            base_font,
            cid,
            vertical,
            base_encoding: default_encoding,
            to_unicode: HashMap::new(),
            to_unicode_poisoned: HashSet::new(),
            to_unicode_unusable: false,
            differences: HashMap::new(),
            differences_poisoned: HashSet::new(),
            widths: HashMap::new(),
            cid_widths: HashMap::new(),
            default_width: if cid_unusable { 0.0 } else { 1000.0 },
            missing_width: None,
            embedded: None,
            embedded_unusable: false,
            cid_to_gid: None,
            cid_to_gid_identity: false,
            cid_unusable,
            cid_map,
            cid_map_poisoned,
            cid_codespace,
            cid_width_unusable: vertical_unusable,
            cid_vertical_default,
            cid_vertical,
            cid_vertical_poisoned,
            cid_vertical_unusable,
            system: std::cell::RefCell::new(None),
        };
        // Encoding: a named base, or a dict whose
        // BaseEncoding selects the table and whose
        // Differences remap codes exactly. A wrong-type,
        // unknown or duplicate-differing Encoding (or
        // BaseEncoding/Differences inside it) is not an
        // absent Encoding: the fallback is poisoned, never
        // silently read as WinAnsi.
        let encoding_present = dict.iter().any(|(k, _)| k == "Encoding");
        let encoding_dict = match unique(dict, "Encoding") {
            Some(Obj::Name(name)) => {
                info.base_encoding = named_base_encoding(&name);
                None
            }
            Some(Obj::Dict(enc)) => Some(enc),
            Some(_) => {
                info.base_encoding = BaseEncoding::Unsupported;
                None
            }
            None => {
                if encoding_present {
                    info.base_encoding = BaseEncoding::Unsupported;
                }
                None
            }
        };
        if let Some(enc) = encoding_dict {
            if enc.iter().any(|(k, _)| k == "BaseEncoding") {
                info.base_encoding = match unique(&enc, "BaseEncoding") {
                    Some(Obj::Name(name)) => named_base_encoding(&name),
                    _ => BaseEncoding::Unsupported,
                };
            }
            // Encoding differences. A simple-font code is
            // one byte: a negative, wrapping or out-of-range
            // start mints nothing (never an alias onto a
            // real code), names before the first integer
            // have no code, and a malformed element breaks
            // the run until the next integer. Differing
            // duplicate codes poison.
            if enc.iter().any(|(k, _)| k == "Differences") {
                match unique(&enc, "Differences") {
                    Some(Obj::Array(diffs)) => {
                        let mut code: Option<i64> = None;
                        let mut poisoned: HashSet<u32> = HashSet::new();
                        for item in &diffs {
                            match self.doc.resolve(item) {
                                Obj::Int(i) => {
                                    code = (0..=255).contains(&i).then_some(i);
                                }
                                Obj::Name(n) => {
                                    if let Some(c) = code {
                                        if (0..=255).contains(&c) {
                                            let c = c as u32;
                                            if !poisoned.contains(&c) {
                                                match info.differences.get(&c) {
                                                    Some(existing) if *existing == n => {}
                                                    Some(_) => {
                                                        info.differences.remove(&c);
                                                        poisoned.insert(c);
                                                    }
                                                    None => {
                                                        info.differences.insert(c, n);
                                                    }
                                                }
                                            }
                                        }
                                        code = c.checked_add(1);
                                    }
                                }
                                _ => code = None,
                            }
                        }
                        info.differences_poisoned = poisoned;
                    }
                    // Wrong-type or duplicate-differing
                    // Differences: the codes they would have
                    // remapped are unknown, so the base
                    // fallback is poisoned too.
                    _ => info.base_encoding = BaseEncoding::Unsupported,
                }
            }
        }
        // Simple widths. FirstChar must be a byte-code
        // integer (a real truncates to nothing, a missing
        // or wrapping value has no position to mint from);
        // a present LastChar must be a valid byte code at
        // or after FirstChar and bounds the array.
        let byte_code = |o: Option<Obj>| match o {
            Some(Obj::Int(i)) if (0..=255).contains(&i) => Some(i as u32),
            _ => None,
        };
        let first_char = byte_code(unique(dict, "FirstChar"));
        let last_present = dict.iter().any(|(k, _)| k == "LastChar");
        let last_char = byte_code(unique(dict, "LastChar"));
        if let (Some(first), Some(Obj::Array(widths))) = (first_char, unique(dict, "Widths")) {
            if !last_present || last_char.map_or(false, |last| last >= first) {
                let hi = last_char.unwrap_or(255);
                for (i, w) in widths.iter().enumerate() {
                    let Some(code) = u32::try_from(i).ok().and_then(|i| first.checked_add(i))
                    else {
                        break;
                    };
                    if code > hi {
                        break;
                    }
                    if let Some(w) = valid_width(w) {
                        info.widths.insert(code, w);
                    }
                }
            }
        }
        // ToUnicode CMap. A present but undecodable,
        // wrong-type, duplicate-differing or content-free
        // CMap mints no text at all: the encoding fallback
        // must not resurrect false-ready text the CMap was
        // meant to override. Per-entry malformation poisons
        // only its code.
        let to_unicode_present = dict.iter().any(|(k, _)| k == "ToUnicode");
        match unique(dict, "ToUnicode") {
            Some(Obj::Stream(d, raw)) => match self.doc.decode_stream(&d, &raw) {
                Ok(bytes) => {
                    let (map, poisoned, unusable) = parse_tounicode_full(&bytes);
                    if unusable || map.is_empty() {
                        info.to_unicode_unusable = true;
                    } else {
                        info.to_unicode = map;
                        info.to_unicode_poisoned = poisoned;
                    }
                }
                Err(_) => info.to_unicode_unusable = true,
            },
            Some(_) => info.to_unicode_unusable = true,
            None => {
                if to_unicode_present {
                    info.to_unicode_unusable = true;
                }
            }
        }
        // DW/W in a trusted descendant: absent DW keeps
        // the spec 1000 default, but a present DW/W that
        // is wrong-type, out of range or a differing
        // duplicate mints no fallback metric (exact W
        // entries survive an unreadable DW; an unreadable
        // W leaves its covered set unknown, so DW does
        // not resurrect any code).
        if width_source.iter().any(|(k, _)| k == "DW") {
            match unique(&width_source, "DW").and_then(|o| valid_width(&o)) {
                Some(dw) => info.default_width = dw,
                None if cid => {
                    info.cid_width_unusable = true;
                    info.default_width = 0.0;
                }
                None => {}
            }
        }
        if width_source.iter().any(|(k, _)| k == "W") {
            match unique(&width_source, "W") {
                Some(Obj::Array(w)) => parse_cid_widths(&w, self.doc, &mut info.cid_widths),
                _ if cid => info.cid_width_unusable = true,
                _ => {}
            }
        }
        // Only a trusted descriptor (readable, FontName
        // matching BaseFont family) contributes its
        // MissingWidth and embedded font. A present but
        // unusable/mismatched descriptor also mints no
        // substitute glyphs or guessed metric: its face
        // identity is ambiguous, so painting a system
        // face under it would be false-ready.
        if descriptor_present && !descriptor_trusted {
            info.embedded_unusable = true;
        }
        if descriptor_trusted {
            if let Some(fd) = &descriptor_dict {
                // MissingWidth: the declared width for codes
                // Widths does not cover. A present but
                // unreadable value (wrong-type, negative,
                // infinite-after-cast, differing duplicate)
                // mints no guessed metric: uncovered codes
                // advance zero, covered Widths stay exact.
                if fd.iter().any(|(k, _)| k == "MissingWidth") {
                    info.missing_width = Some(
                        unique(fd, "MissingWidth")
                            .and_then(|o| valid_width(&o))
                            .unwrap_or(0.0),
                    );
                }
                // Embedded font program: at most one of
                // FontFile (Type1), FontFile2 (TrueType),
                // FontFile3 (CFF/OpenType). A present claim
                // that is wrong-type, duplicate-differing,
                // undecodable, length-incoherent (stream
                // Length vs encoded bytes; Length1 vs
                // decoded program; Type1 Length1+2+3 vs
                // decoded program), of unknown FontFile3
                // Subtype, a collection instead of a single
                // face, or not loadable where loadable is
                // claimed, poisons glyphs/metrics instead
                // of falling back to system substitution as
                // if no embedded face had been declared.
                // A coherent Type1/CFF program keeps the
                // documented limit: outlines are not
                // decoded, substitution by name/unicode is
                // used, and exact text/widths still apply.
                let kinds: Vec<&str> = ["FontFile", "FontFile2", "FontFile3"]
                    .into_iter()
                    .filter(|kind| fd.iter().any(|(k, _)| k == kind))
                    .collect();
                if kinds.len() > 1 {
                    info.embedded_unusable = true;
                } else if let Some(kind) = kinds.first() {
                    // Declared length entry: outer None is a
                    // present but unreadable/differing
                    // value, Some(None) absent.
                    let declared = |d: &[(String, Obj)], key: &str| -> Option<Option<usize>> {
                        if !d.iter().any(|(k, _)| k == key) {
                            return Some(None);
                        }
                        match unique(d, key) {
                            Some(Obj::Int(i)) if i >= 0 => usize::try_from(i).ok().map(Some),
                            _ => None,
                        }
                    };
                    let stream = match unique(fd, kind) {
                        Some(Obj::Stream(d, raw)) => Some((d, raw)),
                        _ => None,
                    };
                    let mut loadable: Option<Vec<u8>> = None;
                    let mut coherent = false;
                    if let Some((d, raw)) = &stream {
                        // Differing duplicates of any stream
                        // grammar key are ambiguous identity,
                        // never last-wins.
                        let dup_ok = [
                            "Filter",
                            "DecodeParms",
                            "DP",
                            "Length",
                            "Length1",
                            "Length2",
                            "Length3",
                            "Subtype",
                        ]
                        .iter()
                        .all(|key| !d.iter().any(|(k, _)| k == key) || unique(d, key).is_some());
                        let length_ok = matches!(declared(d, "Length"), Some(None))
                            || declared(d, "Length") == Some(Some(raw.len()));
                        if dup_ok && length_ok {
                            if let Ok(bytes) = self.doc.decode_stream(d, raw) {
                                let l1 = declared(d, "Length1");
                                let l2 = declared(d, "Length2");
                                let l3 = declared(d, "Length3");
                                let subtype_present = d.iter().any(|(k, _)| k == "Subtype");
                                coherent = match *kind {
                                    // The program kind must be
                                    // the descendant's declared
                                    // kind: TrueType only under
                                    // CIDFontType2, no Type1
                                    // program under a CIDFont.
                                    "FontFile2" => {
                                        descendant_subtype != "CIDFontType0"
                                            && !subtype_present
                                            && l2 == Some(None)
                                            && l3 == Some(None)
                                            && (l1 == Some(None) || l1 == Some(Some(bytes.len())))
                                    }
                                    "FontFile" => {
                                        !cid && !subtype_present
                                            && match (l1, l2, l3) {
                                                (Some(Some(a)), Some(Some(b)), Some(Some(c))) => {
                                                    a > 0
                                                        && a.checked_add(b)
                                                            .and_then(|s| s.checked_add(c))
                                                            == Some(bytes.len())
                                                }
                                                _ => false,
                                            }
                                    }
                                    _ => {
                                        // FontFile3
                                        l2 == Some(None)
                                            && l3 == Some(None)
                                            && !bytes.is_empty()
                                            && (l1 == Some(None) || l1 == Some(Some(bytes.len())))
                                            && match unique(d, "Subtype") {
                                                // The program kind must
                                                // be the declared
                                                // face's kind: Type1C
                                                // a simple font's,
                                                // CIDFontType0C a
                                                // CIDFontType0
                                                // descendant's (never
                                                // a simple font's or
                                                // CIDFontType2's),
                                                // OpenType an sfnt
                                                // for a simple font
                                                // or CIDFontType2 --
                                                // under CIDFontType0
                                                // it would leak
                                                // TrueType glyph
                                                // selection into a
                                                // CFF descendant.
                                                Some(Obj::Name(name))
                                                    if (name == "Type1C" && !cid)
                                                        || (name == "CIDFontType0C"
                                                            && descendant_subtype
                                                                == "CIDFontType0") =>
                                                {
                                                    true
                                                }
                                                Some(Obj::Name(name))
                                                    if name == "OpenType"
                                                        && descendant_subtype != "CIDFontType0" =>
                                                {
                                                    loadable = Some(bytes.clone());
                                                    true
                                                }
                                                _ => false,
                                            }
                                    }
                                };
                                if coherent && *kind == "FontFile2" {
                                    loadable = Some(bytes);
                                }
                            }
                        }
                    }
                    if !coherent {
                        info.embedded_unusable = true;
                    } else if let Some(bytes) = loadable {
                        // A collection (`ttcf`) does not name
                        // which face the descriptor meant;
                        // loading the first face guesses.
                        let font = if bytes.starts_with(b"ttcf") {
                            None
                        } else {
                            Font::load(bytes).ok()
                        };
                        match font {
                            Some(font) => info.embedded = Some(Rc::new(font)),
                            None => info.embedded_unusable = true,
                        }
                    }
                }
            }
        }
        if let Some(dd) = &descendant_dict {
            // A present but unusable map (odd-length /
            // truncated stream, undecodable, wrong-type or
            // duplicate-differing) poisons glyph selection
            // as Some(empty) instead of falling back to
            // identity/unicode minting. The Identity name
            // is the one legitimate non-stream form.
            let map_present = dd.iter().any(|(k, _)| k == "CIDToGIDMap");
            match unique(dd, "CIDToGIDMap") {
                Some(Obj::Stream(d, raw)) => {
                    info.cid_to_gid = Some(match self.doc.decode_stream(&d, &raw) {
                        Ok(bytes) if bytes.len() % 2 == 0 => bytes
                            .chunks_exact(2)
                            // A 2-byte CID space has 65536
                            // codes; entries past it are
                            // unreachable and not retained.
                            .take(65_536)
                            .map(|p| ((p[0] as u16) << 8) | p[1] as u16)
                            .collect(),
                        _ => Vec::new(),
                    });
                }
                Some(Obj::Name(name)) if name == "Identity" => {
                    info.cid_to_gid_identity = true;
                }
                Some(_) => info.cid_to_gid = Some(Vec::new()),
                None => {
                    if map_present {
                        info.cid_to_gid = Some(Vec::new());
                    }
                }
            }
        }
        info
    }
}

/// Expanded-entry cap shared by the ToUnicode map and CID
/// widths (a 2-byte CID space is 65536; this leaves room for
/// several codespaces, nothing unbounded).
const MAX_FONT_ENTRIES: usize = 262_144;

fn parse_cid_widths(array: &[Obj], doc: &PdfDocument, out: &mut HashMap<u32, f32>) {
    // Differing duplicate widths are ambiguous: poison the
    // code (fall back to the default width) instead of
    // last-wins. Identical duplicates keep.
    let mut poisoned: HashSet<u32> = HashSet::new();
    let mut insert = |out: &mut HashMap<u32, f32>, code: u32, w: f32| {
        if poisoned.contains(&code) {
            return;
        }
        if out.len() >= MAX_FONT_ENTRIES && !out.contains_key(&code) {
            return;
        }
        match out.get(&code) {
            Some(existing) if *existing == w => {}
            Some(_) => {
                out.remove(&code);
                poisoned.insert(code);
            }
            None => {
                out.insert(code, w);
            }
        }
    };
    // A CID is a non-negative integer; a real truncating to
    // one, a negative wrapping to a huge code, or a value
    // past u32 is not a CID and mints nothing. Widths are
    // finite (as_f32) and non-negative.
    let cid = |o: &Obj| -> Option<u32> {
        match doc.resolve(o) {
            Obj::Int(i) => u32::try_from(i).ok(),
            _ => None,
        }
    };
    // Finite is checked after the f32 cast: a finite f64
    // past f32 range would otherwise mint an infinite width.
    let width = |o: &Obj| {
        doc.resolve(o)
            .as_f32()
            .filter(|w| w.is_finite() && *w >= 0.0)
    };
    let mut i = 0;
    while i < array.len() {
        let Some(c) = cid(&array[i]) else {
            i += 1;
            continue;
        };
        match array.get(i + 1).map(|o| doc.resolve(o)) {
            Some(Obj::Array(widths)) => {
                for (j, w) in widths.iter().enumerate() {
                    if let (Some(code), Some(w)) = (c.checked_add(j as u32), width(w)) {
                        insert(out, code, w);
                    }
                }
                i += 2;
            }
            Some(Obj::Int(_)) | Some(Obj::Real(_)) => {
                // c c_last w: all three must be in grammar; a
                // missing/invalid width mints nothing rather
                // than inventing the 1000 default.
                if let (Some(c_last), Some(w)) = (
                    array.get(i + 1).and_then(|o| cid(o)),
                    array.get(i + 2).and_then(|o| width(o)),
                ) {
                    if c_last >= c {
                        // Bounded by the entry cap in insert;
                        // stop expanding once full and past
                        // every retained code is impossible to
                        // know, so cap the span itself too.
                        let hi = c_last.min(c.saturating_add(MAX_FONT_ENTRIES as u32));
                        for code in c..=hi {
                            insert(out, code, w);
                        }
                    }
                }
                i += 3;
            }
            _ => i += 1,
        }
    }
}

/// Whether the bytes a CMap tokeniser did not reach
/// (its token cap stopped it, proof189) are only
/// whitespace and comments. Anything else is a claim
/// the cap silently dropped -- a differing duplicate,
/// a post-`endcmap` identity claim -- so the map is
/// unusable whole, never the partial prefix.
fn cmap_remainder_is_trivia(data: &[u8], mut i: usize) -> bool {
    while i < data.len() {
        match data[i] {
            b'%' => {
                while i < data.len() && !matches!(data[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            b if is_ws(b) => i += 1,
            _ => return false,
        }
    }
    true
}

/// A homoglyph of an ASCII letter or digit folded to
/// the character it spells (proof191): accented and
/// extended Latin, small-cap/modifier/subscript
/// letterforms, Greek/Cyrillic/Armenian lookalikes,
/// Cherokee H, mathematical (Latin and Greek,
/// proof192), circled, parenthesised
/// and squared letterforms, letterlike symbols and
/// Roman numerals. Folding only ever feeds identity
/// comparison: a folded name that matches no
/// predefined shape is still a custom name, decoded
/// as written.
fn homoglyph_fold(c: char) -> Option<char> {
    // Mathematical alphanumeric blocks are regular
    // 26-letter runs (some reserved holes fold to the
    // letter their slot spells, never a custom claim).
    for start in [
        0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0, 0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
        0x1d608, 0x1d63c, 0x1d670,
    ] {
        let offset = (c as u32).wrapping_sub(start);
        if offset < 26 {
            return char::from_u32('a' as u32 + offset);
        }
        if (26..52).contains(&offset) {
            return char::from_u32('a' as u32 + offset - 26);
        }
    }
    for start in [0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6] {
        let offset = (c as u32).wrapping_sub(start);
        if offset < 10 {
            return char::from_u32('0' as u32 + offset);
        }
    }
    // Mathematical Greek blocks (proof192) are regular
    // runs in each style: 25 capitals (a theta-symbol
    // slot between rho and sigma), nabla, 25 small
    // letters (final sigma included), partial
    // differential, then epsilon/theta/kappa/phi/rho/pi
    // symbols. Only the letters that look like a Latin
    // letter fold, with the same reading as their
    // ordinary Greek counterparts below (mu is u, nu
    // is v, omega is w, eta capital is h).
    const MATH_GREEK_CAPITAL: [Option<char>; 25] = [
        Some('a'),
        Some('b'),
        None,
        None,
        Some('e'),
        Some('z'),
        Some('h'),
        None,
        Some('i'),
        Some('k'),
        None,
        Some('m'),
        Some('n'),
        None,
        Some('o'),
        None,
        Some('p'),
        None,
        None,
        Some('t'),
        Some('u'),
        None,
        Some('x'),
        None,
        None,
    ];
    const MATH_GREEK_SMALL: [Option<char>; 25] = [
        Some('a'),
        None,
        None,
        None,
        Some('e'),
        None,
        None,
        None,
        Some('i'),
        Some('k'),
        None,
        Some('u'),
        Some('v'),
        None,
        Some('o'),
        None,
        Some('p'),
        None,
        None,
        Some('t'),
        Some('u'),
        None,
        Some('x'),
        None,
        Some('w'),
    ];
    for start in [0x1d6a8, 0x1d6e2, 0x1d71c, 0x1d756, 0x1d790] {
        let offset = (c as u32).wrapping_sub(start);
        let folded = match offset {
            0..=24 => MATH_GREEK_CAPITAL[offset as usize],
            26..=50 => MATH_GREEK_SMALL[(offset - 26) as usize],
            // Epsilon, kappa and rho symbols.
            52 => Some('e'),
            54 => Some('k'),
            56 => Some('p'),
            _ => None,
        };
        if let Some(folded) = folded {
            return Some(folded);
        }
    }
    // Circled, parenthesised and squared Latin.
    for (start, len) in [(0x24b6, 26), (0x24d0, 26), (0x249c, 26), (0x1f130, 26)] {
        let offset = (c as u32).wrapping_sub(start);
        if offset < len {
            return char::from_u32('a' as u32 + offset);
        }
    }
    Some(match c {
        // Accented / extended Latin, by base letter.
        '\u{00c0}'..='\u{00c5}'
        | '\u{00e0}'..='\u{00e5}'
        | '\u{0100}'..='\u{0105}'
        | '\u{01cd}'..='\u{01ce}'
        | '\u{0200}'..='\u{0203}'
        | '\u{0226}'..='\u{0227}'
        | '\u{1d00}'
        | '\u{1d43}'
        | '\u{2090}'
        | '\u{212b}'
        | '\u{1ea0}'..='\u{1eb7}'
        | '\u{1f00}'..='\u{1f0f}'
        | '\u{1f70}'..='\u{1f71}'
        | '\u{1f80}'..='\u{1f8f}'
        | '\u{1fb0}'..='\u{1fbc}' => 'a',
        '\u{1e02}'..='\u{1e07}' | '\u{0299}' | '\u{1d47}' | '\u{212c}' | '\u{03d0}' => 'b',
        '\u{00c7}'
        | '\u{00e7}'
        | '\u{0106}'..='\u{010d}'
        | '\u{1e08}'..='\u{1e09}'
        | '\u{1d04}'
        | '\u{1d9c}'
        | '\u{03f2}'
        | '\u{03f9}'
        | '\u{03fd}'..='\u{03ff}' => 'c',
        '\u{00d0}'
        | '\u{00f0}'
        | '\u{010e}'..='\u{0111}'
        | '\u{1e0a}'..='\u{1e13}'
        | '\u{1d05}'
        | '\u{1d48}'
        | '\u{216e}'
        | '\u{217e}' => 'd',
        '\u{00c8}'..='\u{00cb}'
        | '\u{00e8}'..='\u{00eb}'
        | '\u{0112}'..='\u{011b}'
        | '\u{1e14}'..='\u{1e1d}'
        | '\u{1d07}'
        | '\u{1d49}'
        | '\u{2091}'
        | '\u{212e}'
        | '\u{212f}'
        | '\u{1eb8}'..='\u{1ec7}'
        | '\u{1f10}'..='\u{1f1d}'
        | '\u{1f72}'..='\u{1f73}'
        | '\u{03f5}' => 'e',
        '\u{1e1e}'..='\u{1e1f}'
        | '\u{0192}'
        | '\u{a730}'
        | '\u{1da0}'
        | '\u{2131}'
        | '\u{03dc}'..='\u{03dd}'
        | '\u{1d7ca}'..='\u{1d7cb}' => 'f',
        '\u{011c}'..='\u{0123}' | '\u{1e20}'..='\u{1e21}' | '\u{0262}' | '\u{1d4d}' => 'g',
        '\u{0124}'..='\u{0127}'
        | '\u{1e22}'..='\u{1e2b}'
        | '\u{029c}'
        | '\u{02b0}'
        | '\u{2095}'
        | '\u{210b}'
        | '\u{210d}'
        | '\u{13bb}'
        | '\u{1f20}'..='\u{1f2f}'
        | '\u{1f74}'..='\u{1f75}'
        | '\u{1f90}'..='\u{1f9f}'
        | '\u{1fc2}'..='\u{1fc4}'
        | '\u{1fc6}'..='\u{1fc9}'
        | '\u{1fcc}' => 'h',
        '\u{00cc}'..='\u{00cf}'
        | '\u{00ec}'..='\u{00ef}'
        | '\u{0128}'..='\u{0131}'
        | '\u{1e2c}'..='\u{1e2f}'
        | '\u{026a}'
        | '\u{2071}'
        | '\u{1d62}'
        | '\u{2110}'
        | '\u{2111}'
        | '\u{2160}'
        | '\u{2170}'
        | '\u{1ec8}'..='\u{1ecb}'
        | '\u{1f30}'..='\u{1f3f}'
        | '\u{1f76}'..='\u{1f77}'
        | '\u{1fd0}'..='\u{1fdb}'
        | '\u{0390}'
        | '\u{03aa}'
        | '\u{03ca}' => 'i',
        '\u{0134}'..='\u{0135}'
        | '\u{1d0a}'
        | '\u{02b2}'
        | '\u{2c7c}'
        | '\u{03f3}'
        | '\u{0408}'
        | '\u{0458}' => 'j',
        '\u{0136}'..='\u{0138}'
        | '\u{1e30}'..='\u{1e35}'
        | '\u{1d0b}'
        | '\u{1d4f}'
        | '\u{2096}'
        | '\u{212a}'
        | '\u{03f0}' => 'k',
        '\u{0139}'..='\u{0142}'
        | '\u{1e36}'..='\u{1e3d}'
        | '\u{029f}'
        | '\u{02e1}'
        | '\u{2097}'
        | '\u{2113}'
        | '\u{216c}'
        | '\u{217c}' => 'l',
        '\u{1e3e}'..='\u{1e43}'
        | '\u{1d0d}'
        | '\u{1d50}'
        | '\u{2098}'
        | '\u{2133}'
        | '\u{216f}'
        | '\u{217f}' => 'm',
        '\u{00d1}'
        | '\u{00f1}'
        | '\u{0143}'..='\u{014b}'
        | '\u{1e44}'..='\u{1e4b}'
        | '\u{0274}'
        | '\u{207f}'
        | '\u{2099}' => 'n',
        '\u{00ba}'
        | '\u{00d2}'..='\u{00d6}'
        | '\u{00d8}'
        | '\u{00f2}'..='\u{00f6}'
        | '\u{00f8}'
        | '\u{014c}'..='\u{0151}'
        | '\u{01a0}'..='\u{01a1}'
        | '\u{1e4c}'..='\u{1e53}'
        | '\u{1d0f}'
        | '\u{1d52}'
        | '\u{2092}'
        | '\u{2126}'
        | '\u{2134}'
        | '\u{1ecc}'..='\u{1ee3}'
        | '\u{1f40}'..='\u{1f4d}'
        | '\u{1f78}'..='\u{1f79}' => 'o',
        '\u{1e54}'..='\u{1e57}'
        | '\u{1d18}'
        | '\u{1d56}'
        | '\u{209a}'
        | '\u{2118}'
        | '\u{2119}'
        | '\u{03f1}'
        | '\u{1fe4}'..='\u{1fe5}'
        | '\u{1fec}' => 'p',
        '\u{0154}'..='\u{0159}'
        | '\u{1e58}'..='\u{1e5f}'
        | '\u{0280}'
        | '\u{02b3}'
        | '\u{1d3f}'
        | '\u{1d63}'
        | '\u{211b}'
        | '\u{211c}'
        | '\u{211d}' => 'r',
        '\u{015a}'..='\u{0161}'
        | '\u{0218}'..='\u{0219}'
        | '\u{1e60}'..='\u{1e69}'
        | '\u{017f}'
        | '\u{a731}'
        | '\u{02e2}'
        | '\u{209b}' => 's',
        '\u{0162}'..='\u{0165}'
        | '\u{021a}'..='\u{021b}'
        | '\u{1e6a}'..='\u{1e71}'
        | '\u{1d1b}'
        | '\u{1d57}'
        | '\u{209c}' => 't',
        '\u{00d9}'..='\u{00dc}'
        | '\u{00f9}'..='\u{00fc}'
        | '\u{0168}'..='\u{0171}'
        | '\u{01af}'..='\u{01b0}'
        | '\u{1e72}'..='\u{1e7b}'
        | '\u{1d1c}'
        | '\u{1d58}'
        | '\u{1d64}'
        | '\u{1ee4}'..='\u{1ef1}' => 'u',
        '\u{1e7c}'..='\u{1e7f}'
        | '\u{1d20}'
        | '\u{1d5b}'
        | '\u{1d65}'
        | '\u{2c7d}'
        | '\u{2164}'
        | '\u{2174}' => 'v',
        '\u{0174}'..='\u{0175}' | '\u{1e80}'..='\u{1e85}' | '\u{1d21}' | '\u{02b7}' => 'w',
        '\u{1e8a}'..='\u{1e8d}' | '\u{02e3}' | '\u{2169}' | '\u{2179}' => 'x',
        '\u{00dd}'
        | '\u{00fd}'
        | '\u{00ff}'
        | '\u{0176}'..='\u{0178}'
        | '\u{1e8e}'..='\u{1e8f}'
        | '\u{028f}'
        | '\u{02b8}'
        | '\u{1ef2}'..='\u{1ef9}' => 'y',
        '\u{0179}'..='\u{017e}'
        | '\u{1e90}'..='\u{1e95}'
        | '\u{1d22}'
        | '\u{1dbb}'
        | '\u{2124}' => 'z',
        // Greek lookalikes.
        '\u{0391}' | '\u{03b1}' | '\u{03ac}' => 'a',
        '\u{0392}' => 'b',
        '\u{0395}' | '\u{03b5}' | '\u{03ad}' => 'e',
        '\u{0396}' => 'z',
        '\u{0397}' => 'h',
        '\u{0399}' | '\u{03b9}' | '\u{03af}' => 'i',
        '\u{039a}' | '\u{03ba}' => 'k',
        '\u{039c}' => 'm',
        '\u{039d}' => 'n',
        '\u{039f}' | '\u{03bf}' | '\u{03cc}' => 'o',
        '\u{03a1}' | '\u{03c1}' => 'p',
        '\u{03a4}' | '\u{03c4}' => 't',
        '\u{03a5}'
        | '\u{03c5}'
        | '\u{03cd}'
        | '\u{03ab}'
        | '\u{03b0}'
        | '\u{03cb}'
        | '\u{03d2}'..='\u{03d4}'
        | '\u{1f50}'..='\u{1f57}'
        | '\u{1f59}'
        | '\u{1f5b}'
        | '\u{1f5d}'
        | '\u{1f5f}'
        | '\u{1f7a}'..='\u{1f7b}'
        | '\u{1fe0}'..='\u{1fe3}'
        | '\u{1fe6}'..='\u{1feb}' => 'u',
        '\u{03a7}' | '\u{03c7}' => 'x',
        '\u{03bc}' => 'u',
        '\u{03bd}' => 'v',
        '\u{03c9}'
        | '\u{03ce}'
        | '\u{1f60}'..='\u{1f6f}'
        | '\u{1f7c}'..='\u{1f7d}'
        | '\u{1fa0}'..='\u{1faf}'
        | '\u{1ff2}'..='\u{1ff4}'
        | '\u{1ff6}'..='\u{1ff7}'
        | '\u{1ffa}'..='\u{1ffc}' => 'w',
        // Cyrillic lookalikes.
        '\u{0410}' | '\u{0430}' => 'a',
        '\u{0412}' => 'b',
        '\u{0421}' | '\u{0441}' => 'c',
        '\u{0415}' | '\u{0435}' | '\u{0404}' | '\u{0454}' => 'e',
        '\u{041d}' | '\u{04bb}' => 'h',
        '\u{0406}' | '\u{0456}' | '\u{0407}' | '\u{0457}' => 'i',
        '\u{041a}' => 'k',
        '\u{041c}' => 'm',
        '\u{041e}' | '\u{043e}' => 'o',
        '\u{0420}' | '\u{0440}' => 'p',
        '\u{0405}' | '\u{0455}' => 's',
        '\u{0422}' => 't',
        '\u{0425}' | '\u{0445}' => 'x',
        '\u{0443}' => 'y',
        // Armenian lookalikes.
        '\u{0555}' | '\u{0585}' => 'o',
        '\u{0578}' => 'n',
        '\u{057d}' => 'u',
        _ => return None,
    })
}

/// A CMap name claim canonicalised for identity
/// comparison (proof189, fullwidth letterforms
/// proof190, homoglyphs proof191): ASCII case
/// folded, fullwidth ASCII and homoglyph letterforms
/// folded to the ASCII they spell, every run of
/// non-alphanumeric separators collapsed to one `-`,
/// leading/trailing separators dropped. A separator
/// or letterform variant (`Identity_H`,
/// `UniGB.UCS2.H`, a fullwidth `Ｉdentity-H`, a
/// Cyrillic-e `Idеntity-H`) evokes the same table as
/// the canonical spelling, so identity is compared
/// in this form, never raw.
fn canonical_cmap_name(name: &str) -> String {
    let mut folded: Vec<char> = Vec::with_capacity(name.len());
    for c in name.chars() {
        match c {
            // Ligatures spell their letters.
            '\u{00c6}' | '\u{00e6}' => folded.extend(['a', 'e']),
            '\u{0152}' | '\u{0153}' => folded.extend(['o', 'e']),
            '\u{0132}' | '\u{0133}' => folded.extend(['i', 'j']),
            '\u{00df}' => folded.extend(['s', 's']),
            '\u{fb00}' => folded.extend(['f', 'f']),
            '\u{fb01}' => folded.extend(['f', 'i']),
            '\u{fb02}' => folded.extend(['f', 'l']),
            '\u{fb03}' => folded.extend(['f', 'f', 'i']),
            '\u{fb04}' => folded.extend(['f', 'f', 'l']),
            '\u{fb05}' | '\u{fb06}' => folded.extend(['s', 't']),
            _ => folded.push(homoglyph_fold(c).unwrap_or(c)),
        }
    }
    let mut out = String::with_capacity(name.len());
    let mut separator = false;
    for c in folded {
        // Fullwidth ASCII (U+FF01..=U+FF5E) is the same
        // letter/digit/punctuation in another width.
        let c = if ('\u{ff01}'..='\u{ff5e}').contains(&c) {
            char::from_u32(c as u32 - 0xff01 + 0x21).unwrap_or(c)
        } else {
            c
        };
        if c.is_ascii_alphanumeric() {
            if separator && !out.is_empty() {
                out.push('-');
            }
            separator = false;
            out.push(c.to_ascii_lowercase());
        } else {
            separator = true;
        }
    }
    out
}

/// Known Adobe predefined CMap names (proof187,
/// expanded proof188, canonical/suffix variants
/// proof189, remaining shapes proof190, homoglyph /
/// reversed-segment / confusable shapes proof191,
/// mathematical-Greek / near-miss / segment-
/// permutation shapes proof192, concatenated
/// substitution/end-edit near misses, five-plus-
/// segment permutations and arbitrary-supplement
/// family near misses proof193, split permutations
/// past the segment/squashed caps, split-and-
/// permuted family near misses, concatenated near
/// misses with a further tail and concatenated
/// family near misses with a non-supplement tail
/// proof194, split permutations past 64 segments /
/// 20 letters, interleaved custom segments, final-
/// character-substitution and exact bare Identity/Uni
/// concatenated names with a word-length tail, and
/// short Uni substitutions with a non-encoding tail
/// proof195, short tails after those shapes, a
/// prefixed bare Uni stem, two interleaved custom
/// segments in a split run, interleaved near-miss
/// segments, and a four-piece split with an
/// interleaved segment proof196, two short
/// interleaved segments, three-character bare
/// Identity/Uni tails, prefixed Uni two/three-
/// character and segmented short-following tails,
/// split short-Uni substitutions, interleaved
/// two-edited and five-character names, and a
/// many-segment perf bound proof197, bare
/// Identity/Uni two-character tails, segmented
/// prefixed Uni one following character, edited
/// four-character and three-edited interleaved
/// names, three interleaved custom split segments,
/// split Uni substitutions with a long in-segment
/// tail or in the `uni` prefix, and a
/// many-distinct-segment perf bound proof198,
/// edited three-character interleavings, four
/// interleaved custom split segments, and a
/// confusable-variant many-distinct-segment perf
/// bound proof199, five interleaved custom split
/// segments, mixed literal/transformed
/// confusable-pair readings across interleaved
/// segments, and a vv/cl confusable
/// many-distinct-segment perf bound proof200, six
/// interleaved custom split segments, mixed
/// confusable readings within a single segment
/// and across segments in the split/permuted/
/// near-miss checks, and a mask-covering
/// many-distinct-segment perf bound proof201,
/// seven interleaved custom split segments, mixed
/// confusable claims past the variant cap and in
/// long or many-occurrence segments, and a
/// mask-covering confusable
/// many-distinct-segment perf bound proof202,
/// eight interleaved custom split segments, a
/// mixed confusable claim span past twenty
/// segments, a segment past the readings budget
/// including a dense custom segment, and a
/// mid-segment claim piece with a custom tail
/// proof203, nine interleaved custom split
/// segments, a mixed confusable claim span past
/// thirty-two segments, a mid-segment claim piece
/// one edit away, shorter than four characters, a
/// family-base segment, or with fewer than three
/// characters of extra material, multiple claim
/// pieces in one segment, and a distinct-segment
/// readings-work multiplication perf bound
/// proof204, ten interleaved custom split
/// segments, a mixed confusable claim span past
/// forty-eight segments, a mid-segment claim piece
/// one edit away in a segment past thirty-two
/// characters, a short sub-segment split piece so
/// buried, a whole segment of claim pieces with
/// one piece one edit away, and a distinct-
/// segment readings-work just-under-cap perf bound
/// proof205, eleven interleaved custom split
/// segments, a mixed confusable claim span past
/// sixty-four segments, an edited short sub-segment
/// piece buried in a long segment, a short piece
/// crossing a known segment boundary so buried,
/// and extraction-budget exhaustion charged by the
/// work each substituted check repeats proof206,
/// twelve interleaved custom split segments, a
/// mixed confusable claim span past eighty
/// segments, an edited crossing-boundary piece
/// buried in a segment of at most thirty-two
/// characters, and extraction candidate-generation
/// and concatenated near-miss huge-name perf bounds
/// proof207).
/// No predefined tables are carried: a named
/// Encoding other than Identity-H/V poisons whole
/// regardless of this list, and a stream claiming
/// one of these names claims a table its embedded
/// content cannot be verified as. Matching is on
/// the canonicalised name (case, separator,
/// letterform and homoglyph variants evoke the same
/// table and are identity confusion, not a custom
/// name), the Adobe-<collection>-<supplement> and
/// Uni<collection>-<encoding> families match by
/// shape, a suffix variant of a known name
/// (`Identity-Hx`, `UniGB-UCS2-H2`, `Roman2`) claims
/// the same unverifiable table, and so does a known
/// name behind a prefix segment or concatenated
/// prefix (`Acme-Identity-H`, `AcmeIdentity-H`), or
/// with its separators moved inside a segment or
/// omitted (`Uni-GB-UCS2-H`, `UniGBUCS2H`), or with
/// its segments reversed (`H-Identity`,
/// `6-Japan1-Adobe`, `HIdentity`) or permuted in any
/// order (`UCS2-UniGB-H`, `EUC-GB-H`, `UCS2UniGBH`),
/// spelled with digit/letter confusables
/// (`Ident1ty-H`, `R0man`, `ldentity-H`), or one
/// edit (insertion, deletion, substitution or
/// adjacent transposition) away from a known name
/// (`Identty-H`, `Roamn`, `UniGBB-UCS2-H`,
/// `AcmeIdenttyH`, and concatenated behind a prefix
/// with a substitution or end edit,
/// `AcmeIdentitxH`, `AcmeIdentity`, and with a
/// further tail, `AcmeIdentitxHCustom`), split into
/// five or more segments and permuted, past eight
/// segments or 32 squashed characters and one edit
/// away (`GB-2-Uni-UCS-H`, `999-1-Japam-Ado-Be`),
/// or a family base one edit away with an arbitrary
/// supplement/encoding (`AdobeJapan2999`,
/// `UniGBBUTF99H`) or a non-supplement tail
/// (`AdobeJapam1Custom`). A custom name merely
/// containing a known word inside a longer segment
/// (`Romance-H`, `Identityish-H`) keeps. The list
/// is the common Adobe set, not claimed exhaustive
/// -- an unlisted custom name's stream content is
/// decoded as written, which is the exact map
/// either way.
/// Whether `segment` is spelled exactly as a
/// segment of a known predefined or family name
/// (proof199: such a segment is never rewritten by
/// a confusable reading).
fn known_cmap_segment(segment: &str) -> bool {
    static SEGMENTS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    SEGMENTS
        .get_or_init(|| {
            let mut segments: Vec<&'static str> = KNOWN_PREDEFINED_CMAP_NAMES
                .iter()
                .copied()
                .chain(["identity-h", "identity-v"])
                .chain(FAMILY_CMAP_BASES.iter().copied())
                .flat_map(|known| known.split('-'))
                .collect();
            segments.sort_unstable();
            segments.dedup();
            segments
        })
        .binary_search(&segment)
        .is_ok()
}

/// One confusable reading of a segment under the
/// digit (0/O, 1/I, 5/S, 8/B), l/I and letter-pair
/// (rn/m, vv/w, cl/d) flags. A segment already
/// spelled exactly as a known segment is never
/// rewritten (proof199, see `known_cmap_segment`).
fn confusable_segment_reading(segment: &str, digits: bool, ell: bool, pairs: bool) -> String {
    if known_cmap_segment(segment) {
        return segment.to_string();
    }
    let bytes = segment.as_bytes();
    let mut reading = String::with_capacity(segment.len());
    let mut i = 0;
    while i < bytes.len() {
        if pairs && i + 1 < bytes.len() {
            let pair = match (bytes[i], bytes[i + 1]) {
                (b'r', b'n') => Some('m'),
                (b'v', b'v') => Some('w'),
                (b'c', b'l') => Some('d'),
                _ => None,
            };
            if let Some(mapped) = pair {
                reading.push(mapped);
                i += 2;
                continue;
            }
        }
        reading.push(match bytes[i] {
            b'0' if digits => 'o',
            b'1' if digits => 'i',
            b'5' if digits => 's',
            b'8' if digits => 'b',
            b'l' if ell => 'i',
            other => other as char,
        });
        i += 1;
    }
    reading
}

/// Every distinct confusable reading of a segment,
/// the literal spelling included (proof200): the
/// readings are per segment, so one interleaved
/// segment may spell its pair literally while
/// another only matches under its pair reading, a
/// mixed spelling no single whole-name variant
/// (flags applied everywhere or nowhere) spells.
/// Readings are per occurrence within the segment
/// too (proof201): one occurrence may spell
/// literally while another occurrence of the same
/// flag class only matches under its confusable
/// reading (`85pcx` reading `b5pcx`, 8 read as b
/// and 5 literal), a mixed spelling no uniform
/// flag reading of the segment spells. A segment
/// with no confusable spelling, or one spelled
/// exactly as a known segment, has only its
/// literal reading. Per-occurrence readings are
/// bounded (proof202: past 24 characters and six
/// occurrences too, where proof201 kept only the
/// eight flag readings): at most twelve confusable
/// occurrences and a bounded readings-times-length
/// work product, so a hostile segment cannot
/// multiply readings without bound. A segment past
/// the budget returns `None` and its callers fail
/// closed, rather than checking only the flag
/// readings and letting a mixed spelling inside
/// such a segment escape.
fn confusable_segment_readings(segment: &str) -> Option<Vec<String>> {
    let bytes = segment.as_bytes();
    let occurrences = bytes
        .iter()
        .filter(|b| matches!(b, b'0' | b'1' | b'5' | b'8' | b'l'))
        .count()
        + bytes
            .windows(2)
            .filter(|pair| matches!(*pair, b"rn" | b"vv" | b"cl"))
            .count();
    if occurrences == 0 || known_cmap_segment(segment) {
        return Some(vec![segment.to_string()]);
    }
    if occurrences > 12 || (1usize << occurrences).saturating_mul(segment.len()) > 262_144 {
        return None;
    }
    // Deduplicated through a set, not a scan of the
    // readings already generated (proof204: a segment
    // past a thousand readings, repeated over distinct
    // segments, multiplied the scan by the readings
    // already held and the segment length they share).
    let mut readings = Vec::new();
    // A set only where the readings held would make
    // the scan quadratic; a handful of readings is
    // deduplicated by scanning them (proof204 perf).
    let mut seen = (occurrences > 6).then(std::collections::HashSet::new);
    fn extend(
        bytes: &[u8],
        index: usize,
        current: &mut String,
        readings: &mut Vec<String>,
        seen: &mut Option<std::collections::HashSet<String>>,
    ) {
        if index == bytes.len() {
            let fresh = match seen {
                Some(seen) => seen.insert(current.clone()),
                None => !readings.contains(current),
            };
            if fresh {
                readings.push(current.clone());
            }
            return;
        }
        // The pair reading of this occurrence, or the
        // pair spelled literally (the single-character
        // branch below, whose second character may
        // still take its own reading: `cl` reads `d`,
        // `ci` or `cl`).
        if index + 1 < bytes.len() {
            let pair = match (bytes[index], bytes[index + 1]) {
                (b'r', b'n') => Some('m'),
                (b'v', b'v') => Some('w'),
                (b'c', b'l') => Some('d'),
                _ => None,
            };
            if let Some(mapped) = pair {
                current.push(mapped);
                extend(bytes, index + 2, current, readings, seen);
                current.pop();
            }
        }
        let mapped = match bytes[index] {
            b'0' => Some('o'),
            b'1' => Some('i'),
            b'5' => Some('s'),
            b'8' => Some('b'),
            b'l' => Some('i'),
            _ => None,
        };
        if let Some(mapped) = mapped {
            current.push(mapped);
            extend(bytes, index + 1, current, readings, seen);
            current.pop();
        }
        current.push(bytes[index] as char);
        extend(bytes, index + 1, current, readings, seen);
        current.pop();
    }
    extend(
        bytes,
        0,
        &mut String::with_capacity(segment.len()),
        &mut readings,
        &mut seen,
    );
    Some(readings)
}

/// Whether a non-literal confusable reading of a
/// segment could spell part of a claim at all
/// (proof201 mixed variants): the reading is a
/// piece of a known/family name squashed, or such
/// a piece with one inserted character (`msx`
/// for the `ms` piece), or a known/family segment
/// or squashed name exactly or one edit away, or
/// it carries a distinctive known/family name
/// squashed inside it, however long the segment
/// carrying it is (proof202: a reading past 32
/// characters was never useful, so a mixed
/// spelling inside a longer segment escaped), or
/// a claim piece of five or more characters, or
/// such a piece with one inserted character,
/// ending a longer segment (`acme90msx` carrying
/// the `90msx` piece), or a claim piece buried
/// mid-segment with a custom tail after it
/// (proof203: a known segment of four or more
/// characters inside a longer reading, or a bare
/// Identity/Uni stem with its tail, so the
/// following segments can complete the claim the
/// piece spells; proof204: a known segment of two
/// or three characters so buried, or a piece one
/// edit away from such a segment with a custom
/// tail). A reading spelling none of
/// these cannot turn a segment into a claim
/// piece, so mixed variants are not multiplied by
/// it: a hostile many-distinct-segment name whose
/// segments read as no claim piece keeps its
/// single literal reading per segment.
fn useful_confusable_reading(reading: &str) -> bool {
    static TABLES: std::sync::OnceLock<(
        std::collections::HashSet<String>,
        Vec<(String, u64)>,
        Vec<(String, u64)>,
        Vec<(String, u64)>,
    )> = std::sync::OnceLock::new();
    let (pieces, targets, distinctive, known_segments) = TABLES.get_or_init(|| {
        let squashed: Vec<String> = KNOWN_PREDEFINED_CMAP_NAMES
            .iter()
            .copied()
            .chain(["identity-h", "identity-v"])
            .chain(FAMILY_CMAP_BASES.iter().copied())
            .map(|known| known.chars().filter(|c| *c != '-').collect())
            .collect();
        let mut pieces = std::collections::HashSet::new();
        for name in &squashed {
            for start in 0..name.len() {
                for end in start + 1..=name.len() {
                    pieces.insert(name[start..end].to_string());
                }
            }
        }
        let mut target_names: Vec<String> = KNOWN_PREDEFINED_CMAP_NAMES
            .iter()
            .copied()
            .chain(["identity-h", "identity-v"])
            .chain(FAMILY_CMAP_BASES.iter().copied())
            .flat_map(|known| known.split('-').map(str::to_string).collect::<Vec<_>>())
            .chain(squashed.iter().cloned())
            .collect();
        target_names.sort_unstable();
        target_names.dedup();
        let targets = target_names
            .into_iter()
            .map(|target| {
                let mask = alnum_mask(&target);
                (target, mask)
            })
            .collect();
        let distinctive = squashed
            .into_iter()
            .filter(|name| name.len() >= 7)
            .map(|name| {
                let mask = alnum_mask(&name);
                (name, mask)
            })
            .collect();
        let mut known_segment_names: Vec<String> = KNOWN_PREDEFINED_CMAP_NAMES
            .iter()
            .copied()
            .chain(["identity-h", "identity-v"])
            .chain(FAMILY_CMAP_BASES.iter().copied())
            .flat_map(|known| known.split('-').map(str::to_string).collect::<Vec<_>>())
            .filter(|segment| segment.len() >= 2)
            .collect();
        known_segment_names.sort_unstable();
        known_segment_names.dedup();
        let known_segments = known_segment_names
            .into_iter()
            .map(|segment| {
                let mask = alnum_mask(&segment);
                (segment, mask)
            })
            .collect();
        (pieces, targets, distinctive, known_segments)
    });
    let reading_mask = alnum_mask(reading);
    if distinctive.iter().any(|(known, known_mask)| {
        known_mask & !reading_mask == 0 && reading.contains(known.as_str())
    }) {
        return true;
    }
    // A claim piece buried mid-segment with a
    // custom tail after it (proof203), however long
    // the segment carrying it is: a known segment
    // inside a longer reading (`90ms` in
    // `acme90mscustom`), or a bare Identity/Uni
    // stem with its tail. Counting a shorter piece
    // anywhere would multiply variants for
    // mask-covering segments reading as a family
    // piece plus confusable tail (`adob` and
    // `dobei` in `adobio23`/`dobeio23` are no known
    // segment).
    if known_segments.iter().any(|(segment, segment_mask)| {
        segment.len() < reading.len()
            // A short piece buried in a long segment
            // is matched per segment by the interleaved
            // check; multiplying mixed variants by
            // every reading of such a segment, each
            // spelling the same short piece, would
            // fail a genuinely custom long segment
            // closed on enumeration alone (proof204).
            && (segment.len() >= 4 || reading.len() <= 32)
            && segment_mask & !reading_mask == 0
            && reading.contains(segment.as_str())
    }) || exact_bare_tail_segment(reading)
    {
        return true;
    }
    // A claim piece one edit away buried mid-segment
    // with a custom tail after it (proof204): a
    // window one edit from a known segment of four
    // or more characters, with at least six
    // characters of extra material around it, so a
    // mask-covering segment reading as a family
    // piece plus a short confusable tail (`adobi`
    // in `adobio23`) is no such piece. A reading
    // already spelling the segment exactly is the
    // substring case above, lenient tail included.
    if known_segments.iter().any(|(segment, segment_mask)| {
        segment.len() >= 4
            && reading.len() >= segment.len() + 6
            && (segment_mask & !reading_mask).count_ones() <= 1
            && !reading.contains(segment.as_str())
            && (segment.len() - 1..=segment.len() + 1).any(|window| {
                window <= reading.len()
                    && (0..=reading.len() - window).any(|offset| {
                        // The extra material is a custom
                        // word around the piece, not the
                        // digits of a mask-covering
                        // segment (`adobio2345`).
                        edit_distance_one(&reading[offset..offset + window], segment)
                            && reading[..offset]
                                .bytes()
                                .chain(reading[offset + window..].bytes())
                                .filter(|b| b.is_ascii_alphabetic())
                                .count()
                                >= 6
                    })
            })
    }) {
        return true;
    }
    if reading.len() > 64 {
        return false;
    }
    if pieces.contains(reading) {
        return true;
    }
    // A claim piece with one inserted character.
    if reading.len() > 1
        && reading.len() <= 24
        && (0..reading.len()).any(|index| {
            let mut piece = String::with_capacity(reading.len() - 1);
            piece.push_str(&reading[..index]);
            piece.push_str(&reading[index + 1..]);
            pieces.contains(&piece)
        })
    {
        return true;
    }
    // A claim piece ending a longer segment, exact
    // or with one inserted character (proof202):
    // the piece is segment-final, so the following
    // segments can complete the claim it spells.
    if reading.len() >= 10
        && (reading.len().saturating_sub(18)..=reading.len() - 5).any(|start| {
            let piece = &reading[start..];
            pieces.contains(piece)
                || (0..piece.len()).any(|index| {
                    let mut shorter = String::with_capacity(piece.len() - 1);
                    shorter.push_str(&piece[..index]);
                    shorter.push_str(&piece[index + 1..]);
                    pieces.contains(&shorter)
                })
        })
    {
        return true;
    }
    targets.iter().any(|(target, target_mask)| {
        target.len().abs_diff(reading.len()) <= 1
            && (target_mask & !reading_mask).count_ones() <= 1
            && (reading_mask & !target_mask).count_ones() <= 1
            && (reading == target || edit_distance_one(reading, target))
    })
}

fn predefined_cmap_name(name: &str) -> bool {
    // Buried-piece extraction checks (proof205) are
    // charged against one budget however deep the
    // extraction recurses, and fail closed past it.
    predefined_cmap_name_inner(name, &mut 64)
}

fn predefined_cmap_name_inner(name: &str, extraction_budget: &mut usize) -> bool {
    let canonical = canonical_cmap_name(name);
    let claimed = |candidate: &str| {
        predefined_canonical_name(candidate)
            || reversed_segment_predefined_name(candidate)
            || permuted_segment_predefined_name(candidate)
            || interleaved_segment_predefined_name(candidate)
            || prefixed_bare_uni_name(candidate)
            || near_miss_predefined_name(candidate)
            || family_near_miss_name(candidate)
    };
    if claimed(&canonical) {
        return true;
    }
    // Confusable spellings, checked as variants in
    // addition to (never instead of) the name as
    // written, so digits that are part of a known
    // name keep their established reading, and a
    // genuine `l` is not corrupted by the l/I
    // reading (`wp-symbol`): every combination of
    // the digit confusables (0/O, 1/I, 5/S, 8/B),
    // the l/I confusable, and the rn/m, vv/w and
    // cl/d letter pairs is a variant. A segment
    // already spelled exactly as a known segment is
    // never rewritten: its digits are the known
    // name's own (`78-custom-h` is the exact pin,
    // not an edited `7b-custom-h` claim, proof199),
    // and rewriting it could only manufacture an
    // edited reading of a segment that was exact.
    // A flag that
    // changes nothing in this name yields the same
    // variant as another combination, so variants
    // are deduplicated: a hostile name is not
    // rechecked once per flag combination that
    // happens to coincide (proof199 perf bound).
    let mut variants = Vec::new();
    for digits in [false, true] {
        for ell in [false, true] {
            for pairs in [false, true] {
                if !digits && !ell && !pairs {
                    continue;
                }
                let mut variant = String::with_capacity(canonical.len());
                for (index, segment) in canonical.split('-').enumerate() {
                    if index > 0 {
                        variant.push('-');
                    }
                    variant.push_str(&confusable_segment_reading(segment, digits, ell, pairs));
                }
                if variant != canonical && !variants.contains(&variant) {
                    variants.push(variant);
                }
            }
        }
    }
    for variant in &variants {
        if claimed(variant) {
            return true;
        }
    }
    // Mixed readings (proof201): each segment read
    // independently -- literally, or under a
    // confusable reading that could spell part of
    // a claim (`useful_confusable_reading`) -- so
    // the split, permuted, near-miss and other
    // checks see the mixed spelling the interleaved
    // check already saw per segment (proof200),
    // and a segment's own mixed per-occurrence
    // reading reaches them too. The variant count
    // is bounded in product and in total work
    // (proof202: past the product bound the mixed
    // claim no longer escapes on the uniform
    // variants alone). A name whose claim-like
    // segments multiply past the bound is checked
    // by windowed mixed enumeration -- every
    // contiguous window of at most ninety-six
    // segments (proof206 eighty, proof205
    // sixty-four: a mixed claim whose pieces sat
    // more than that many segments apart, spread by
    // interleaved custom and supplement digit
    // segments, escaped)
    // whose own product fits the bound, substituted
    // into the otherwise literal name, so a claim
    // run padded with claim-like decoys elsewhere
    // is still spelled -- under a total enumeration
    // and checking work budget that fails closed
    // when exhausted. A dense cluster of claim-like
    // segments whose twenty-segment window product
    // itself past the bound fails closed at once
    // (the dense-cluster bound stays at twenty
    // segments, so spread decoys separated by
    // custom segments keep):
    // no windowed enumeration can spell a mixed
    // claim needing that many claim-like readings
    // in one span, and such a cluster is not
    // accepted unchecked. Spread claim-like decoys
    // with no claim in any window keep. A segment
    // past the readings budget, or a name whose
    // distinct segments multiply readings past the
    // readings work budget, likewise fails closed.
    let segments: Vec<&str> = canonical.split('-').collect();
    let mut reading_cache: std::collections::HashMap<&str, Vec<String>> =
        std::collections::HashMap::new();
    let mut choices: Vec<Vec<String>> = Vec::with_capacity(segments.len());
    let mut product: usize = 1;
    let mut readings_work: usize = 0;
    for segment in &segments {
        if !reading_cache.contains_key(segment) {
            let Some(readings) = confusable_segment_readings(segment) else {
                return true;
            };
            readings_work =
                readings_work.saturating_add(readings.len().saturating_mul(segment.len()));
            if readings_work > 524_288 {
                return true;
            }
            let mut choice = vec![segment.to_string()];
            for reading in readings {
                if reading != *segment
                    && useful_confusable_reading(&reading)
                    && !choice.contains(&reading)
                {
                    choice.push(reading);
                }
            }
            reading_cache.insert(segment, choice);
        }
        let choice = &reading_cache[segment];
        product = product.saturating_mul(choice.len());
        choices.push(choice.clone());
    }
    if product > 1 && product <= 256 && product.saturating_mul(segments.len()) <= 32_768 {
        let mut mixed = vec![String::new()];
        for (index, choice) in choices.iter().enumerate() {
            let mut next = Vec::with_capacity(mixed.len() * choice.len());
            for prefix in &mixed {
                for reading in choice {
                    let mut variant = prefix.clone();
                    if index > 0 {
                        variant.push('-');
                    }
                    variant.push_str(reading);
                    next.push(variant);
                }
            }
            mixed = next;
        }
        if mixed
            .iter()
            .any(|variant| variant != &canonical && !variants.contains(variant) && claimed(variant))
        {
            return true;
        }
    }
    // Past the product bound: a dense claim-like
    // cluster fails closed, spread decoys are
    // window-checked under a work budget. A name
    // inside the bound, or with no mixed reading at
    // all, goes straight to the buried-piece
    // extraction below (proof205).
    let windowed = product > 256 || product.saturating_mul(segments.len()) > 32_768;
    for start in 0..segments.len() {
        if !windowed {
            break;
        }
        let mut window_product: usize = 1;
        for choice in &choices[start..segments.len().min(start + 20)] {
            window_product = window_product.saturating_mul(choice.len());
            if window_product > 256 {
                return true;
            }
        }
    }
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut enumerated_work: usize = 0;
    let mut checked_work: usize = 0;
    // Windows starting at a literal segment spell
    // no variant the window starting at their first
    // claim-like segment does not: that window
    // reaches at least as far, its product by the
    // original window's end is the original
    // product, and its combinations include the
    // original assignment with any further segments
    // literal (proof203). Enumerating only
    // claim-like starts, smallest window product
    // first, checks a claim window before the
    // decoy windows that multiply past it.
    let mut windows: Vec<(usize, usize, usize)> = Vec::new();
    for start in 0..segments.len() {
        if !windowed {
            break;
        }
        if choices[start].len() <= 1 {
            continue;
        }
        let mut end = start;
        let mut window_product: usize = 1;
        while end < segments.len() && end - start < 96 {
            let next_product = window_product.saturating_mul(choices[end].len());
            if next_product > 256 {
                break;
            }
            window_product = next_product;
            end += 1;
        }
        if window_product > 1 {
            windows.push((window_product, start, end));
        }
    }
    windows.sort_unstable();
    for (_, start, end) in windows {
        // Every reading combination of the window,
        // substituted into the literal name.
        let mut indices = vec![0usize; end - start];
        loop {
            enumerated_work = enumerated_work.saturating_add(canonical.len());
            if enumerated_work > 4_194_304 {
                return true;
            }
            let mut variant = String::with_capacity(canonical.len());
            for (index, segment) in segments.iter().enumerate() {
                if index > 0 {
                    variant.push('-');
                }
                if (start..end).contains(&index) {
                    variant.push_str(&choices[index][indices[index - start]]);
                } else {
                    variant.push_str(segment);
                }
            }
            if variant != canonical && !variants.contains(&variant) && seen.insert(variant.clone())
            {
                checked_work = checked_work.saturating_add(segments.len());
                if checked_work > 65_536 {
                    return true;
                }
                if claimed(&variant) {
                    return true;
                }
            }
            let mut position = indices.len();
            loop {
                if position == 0 {
                    break;
                }
                position -= 1;
                indices[position] += 1;
                if indices[position] < choices[start + position].len() {
                    break;
                }
                indices[position] = 0;
                if position == 0 {
                    position = usize::MAX;
                    break;
                }
            }
            if position == usize::MAX {
                break;
            }
        }
    }
    // A short sub-segment split piece buried in a
    // segment past twelve characters (proof205 past
    // thirty-two: `90` or `rk` inside a long custom
    // segment, the remaining split pieces following
    // it, was no segment the split run could spell
    // and no whole known segment the interleaved
    // check could match, so the claim escaped
    // however the other pieces were spelled;
    // proof207: a crossing piece so buried in a
    // segment of at most thirty-two characters
    // escaped the same way, a crossing piece being
    // no known segment the interleaved check can
    // match buried there): the segment is replaced
    // by each short claim piece it spells, literally
    // or under a confusable reading of the window
    // spelling it, and the substituted name is
    // checked whole, so the remaining pieces
    // complete the claim under the same checks.
    // Pieces are substrings of a known/family name
    // squashed, two to four characters, crossing a
    // segment boundary in the squashed name included
    // (proof206: `msrk` across `90ms-rksj` or `obec`
    // across `adobe-cns1` so buried was never
    // substituted whole, and neither exact sub-piece
    // of it completed the claim alone). A piece one
    // edit away so buried counts too (proof206:
    // `9x`, `gx` or a confusable `rnx` reading `mx`,
    // where proof205 substituted only exact pieces
    // and an edited piece shorter than a known
    // segment was no interleaved match; proof207:
    // an inserted character in the piece, `msxrk`,
    // whose five-character spelling no
    // four-character window captured). Every
    // candidate is gated on the other segments
    // spelling a further piece of a source name
    // carrying it -- a two-character substring of
    // the source outside the candidate, literally or
    // under a uniform confusable reading -- so an
    // incidental piece of a genuinely custom segment
    // (`ec` in `acmecustom`, whose substituted
    // `ec-custom-h` would itself claim as an edited
    // interleaving) with only a custom tail keeps,
    // while the remaining claim pieces spell such a
    // substring. Windows are deduplicated, so the
    // scan is bounded by the segment length, not by
    // its readings product. Candidate generation is
    // linear in the name however many long segments
    // spell no candidate at all (proof207 perf: each
    // long segment rebuilt the other segments'
    // confusable variants over the whole name and
    // compared every spelling it spelled against
    // every claim piece, and a name with no
    // candidate was charged nothing, so many long
    // custom segments multiplied that work by the
    // segment count): edited candidates come from a
    // deletion index of the pieces, the gate's
    // other-segment bigrams from per-variant counts
    // built once, and a segment spelling no candidate
    // builds neither. Each substituted check is
    // charged against the extraction budget by the
    // work it repeats over the whole name -- its
    // length and its confusable spellings past a
    // modest count (proof206: a count of substituted
    // checks alone let many long segments multiply
    // the whole-name scans by the budget) -- which
    // fails closed past it rather than accepting a
    // name whose buried pieces were not all checked.
    // Candidates whose source the other segments
    // spell most of are checked first, so a claim
    // piece is reached before incidental pieces of
    // the segment's custom words.
    static PIECES: std::sync::OnceLock<(
        std::collections::HashMap<String, Vec<String>>,
        std::collections::HashMap<String, Vec<String>>,
    )> = std::sync::OnceLock::new();
    let (pieces, pieces_by_deletion) = PIECES.get_or_init(|| {
        let mut pieces: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for known in KNOWN_PREDEFINED_CMAP_NAMES
            .iter()
            .copied()
            .chain(["identity-h", "identity-v"])
            .chain(FAMILY_CMAP_BASES.iter().copied())
        {
            let squashed: String = known.chars().filter(|c| *c != '-').collect();
            for start in 0..squashed.len() {
                for end in start + 2..=(start + 4).min(squashed.len()) {
                    let sources = pieces.entry(squashed[start..end].to_string()).or_default();
                    if !sources.contains(&squashed) {
                        sources.push(squashed.clone());
                    }
                }
            }
        }
        // Pieces by each one-character deletion of
        // them, so a spelling one edit from a piece
        // finds it through a shared deletion (or the
        // spelling itself, for an inserted character)
        // instead of a scan of every piece.
        let mut pieces_by_deletion: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        for piece in pieces.keys() {
            for index in 0..piece.len() {
                let mut deletion = String::with_capacity(piece.len() - 1);
                deletion.push_str(&piece[..index]);
                deletion.push_str(&piece[index + 1..]);
                let entry = pieces_by_deletion.entry(deletion).or_default();
                if !entry.contains(piece) {
                    entry.push(piece.clone());
                }
            }
        }
        (pieces, pieces_by_deletion)
    });
    let extraction_cost = 1
        + canonical.len() / 256
        + canonical
            .bytes()
            .filter(|b| matches!(b, b'0' | b'1' | b'5' | b'8' | b'l'))
            .count()
            .saturating_sub(16)
            / 8;
    let mut total_counts = [0u32; 36];
    for segment in &segments {
        for byte in segment.bytes() {
            total_counts[alnum_index(byte)] += 1;
        }
    }
    // Per uniform confusable variant, how many
    // segments spell each bigram inside themselves
    // and how many adjacent segment pairs spell it
    // across their boundary, with each segment's
    // own bigrams and end characters per variant:
    // the further-piece gate for one excluded
    // segment is then a count comparison, not a
    // rebuild of the other segments' variants.
    // Built only when a segment actually spells a
    // candidate piece.
    type BigramTables = (
        Box<[[u32; 1296]; 8]>,
        Box<[[u32; 1296]; 8]>,
        Vec<[Vec<u16>; 8]>,
        Vec<[(u8, u8); 8]>,
    );
    let mut bigram_tables: Option<BigramTables> = None;
    let mut source_counts: std::collections::HashMap<&str, [u32; 36]> =
        std::collections::HashMap::new();
    for (index, segment) in segments.iter().enumerate() {
        if segment.len() <= 12 {
            continue;
        }
        let mut found: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut spellings: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut windows_seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for start in 0..segment.len() - 1 {
            for end in start + 2..=(start + 5).min(segment.len()) {
                let window = &segment[start..end];
                if !windows_seen.insert(window) {
                    continue;
                }
                let Some(readings) = confusable_segment_readings(window) else {
                    continue;
                };
                for reading in &readings {
                    spellings.insert(reading.clone());
                    for piece_start in 0..reading.len() {
                        for piece_end in piece_start + 2..=(piece_start + 4).min(reading.len()) {
                            let piece = &reading[piece_start..piece_end];
                            if pieces.contains_key(piece) {
                                found.insert(piece.to_string());
                            }
                        }
                    }
                }
            }
        }
        let mut edited: std::collections::HashSet<String> = std::collections::HashSet::new();
        for spelling in &spellings {
            let mut keys: Vec<String> = Vec::with_capacity(spelling.len() + 1);
            keys.push(spelling.clone());
            for position in 0..spelling.len() {
                let mut deletion = String::with_capacity(spelling.len() - 1);
                deletion.push_str(&spelling[..position]);
                deletion.push_str(&spelling[position + 1..]);
                if pieces.contains_key(&deletion) && !found.contains(&deletion) {
                    edited.insert(deletion.clone());
                }
                keys.push(deletion);
            }
            for key in &keys {
                if let Some(candidates) = pieces_by_deletion.get(key) {
                    for piece in candidates {
                        if !found.contains(piece) && edit_distance_one(spelling, piece) {
                            edited.insert(piece.clone());
                        }
                    }
                }
            }
        }
        if found.is_empty() && edited.is_empty() {
            continue;
        }
        let (within_counts, boundary_counts, segment_bigrams, segment_ends) = bigram_tables
            .get_or_insert_with(|| {
                let mut within_counts = Box::new([[0u32; 1296]; 8]);
                let mut boundary_counts = Box::new([[0u32; 1296]; 8]);
                let mut segment_bigrams: Vec<[Vec<u16>; 8]> = Vec::with_capacity(segments.len());
                let mut segment_ends: Vec<[(u8, u8); 8]> = Vec::with_capacity(segments.len());
                for other in &segments {
                    let mut bigrams: [Vec<u16>; 8] = Default::default();
                    let mut ends = [(0u8, 0u8); 8];
                    for (variant, (digits, ell, pairs)) in [
                        (false, false, false),
                        (false, false, true),
                        (false, true, false),
                        (false, true, true),
                        (true, false, false),
                        (true, false, true),
                        (true, true, false),
                        (true, true, true),
                    ]
                    .iter()
                    .enumerate()
                    {
                        let reading = confusable_segment_reading(other, *digits, *ell, *pairs);
                        let bytes = reading.as_bytes();
                        ends[variant] = (bytes[0], bytes[bytes.len() - 1]);
                        let mut distinct: Vec<u16> = bytes
                            .windows(2)
                            .map(|pair| (u16::from(pair[0]) << 8) | u16::from(pair[1]))
                            .collect();
                        distinct.sort_unstable();
                        distinct.dedup();
                        for bigram in &distinct {
                            within_counts[variant][alnum_index((bigram >> 8) as u8) * 36
                                + alnum_index((bigram & 0xff) as u8)] += 1;
                        }
                        bigrams[variant] = distinct;
                    }
                    segment_bigrams.push(bigrams);
                    segment_ends.push(ends);
                }
                for position in 0..segments.len().saturating_sub(1) {
                    for variant in 0..8 {
                        let bigram = (u16::from(segment_ends[position][variant].1) << 8)
                            | u16::from(segment_ends[position + 1][variant].0);
                        boundary_counts[variant][alnum_index((bigram >> 8) as u8) * 36
                            + alnum_index((bigram & 0xff) as u8)] += 1;
                    }
                }
                (
                    within_counts,
                    boundary_counts,
                    segment_bigrams,
                    segment_ends,
                )
            });
        // Whether the other segments spell a bigram
        // under some uniform confusable reading,
        // inside a segment, across a boundary between
        // two of them, or across the boundary the
        // excluded segment's removal opens.
        let mut bigram_cache: std::collections::HashMap<u16, bool> =
            std::collections::HashMap::new();
        let mut other_spells = |bigram: u16| {
            if let Some(spelled) = bigram_cache.get(&bigram) {
                return *spelled;
            }
            let slot = alnum_index((bigram >> 8) as u8) * 36 + alnum_index((bigram & 0xff) as u8);
            let spelled = (0..8).any(|variant| {
                let excluded_within = u32::from(
                    segment_bigrams[index][variant]
                        .binary_search(&bigram)
                        .is_ok(),
                );
                if within_counts[variant][slot] > excluded_within {
                    return true;
                }
                let boundary = |left: usize, right: usize| {
                    (u16::from(segment_ends[left][variant].1) << 8)
                        | u16::from(segment_ends[right][variant].0)
                };
                let involving = u32::from(index > 0 && boundary(index - 1, index) == bigram)
                    + u32::from(index + 1 < segments.len() && boundary(index, index + 1) == bigram);
                boundary_counts[variant][slot] > involving
                    || (index > 0
                        && index + 1 < segments.len()
                        && boundary(index - 1, index + 1) == bigram)
            });
            bigram_cache.insert(bigram, spelled);
            spelled
        };
        let mut gated_pieces: Vec<String> = Vec::new();
        for piece in found.iter().chain(edited.iter()) {
            let gated = pieces.get(piece).is_some_and(|sources| {
                sources.iter().any(|source| {
                    (0..source.len().saturating_sub(1)).any(|start| {
                        let further = &source[start..start + 2];
                        !piece.contains(further)
                            && other_spells(
                                (u16::from(further.as_bytes()[0]) << 8)
                                    | u16::from(further.as_bytes()[1]),
                            )
                    })
                })
            });
            if gated {
                gated_pieces.push(piece.clone());
            }
        }
        // How much of a piece's source name the other
        // segments spell, by character counts: the
        // remaining claim pieces spell most of it, a
        // custom tail only incidental letters.
        let mut other_counts = total_counts;
        for byte in segment.bytes() {
            other_counts[alnum_index(byte)] -= 1;
        }
        let mut candidates: Vec<(usize, String)> = gated_pieces
            .into_iter()
            .map(|piece| {
                let score = pieces
                    .get(&piece)
                    .map(|sources| {
                        sources
                            .iter()
                            .map(|source| {
                                let mut remaining = *source_counts
                                    .entry(source.as_str())
                                    .or_insert_with(|| alnum_counts(source));
                                for byte in piece.bytes() {
                                    remaining[alnum_index(byte)] -= 1;
                                }
                                (0..36)
                                    .map(|i| remaining[i].min(other_counts[i]) as usize)
                                    .sum::<usize>()
                            })
                            .max()
                            .unwrap_or(0)
                    })
                    .unwrap_or(0);
                (score, piece)
            })
            .collect();
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (_, piece) in candidates {
            if *extraction_budget < extraction_cost {
                return true;
            }
            *extraction_budget -= extraction_cost;
            let substituted = segments
                .iter()
                .enumerate()
                .map(|(position, other)| {
                    if position == index {
                        piece.as_str()
                    } else {
                        other
                    }
                })
                .collect::<Vec<_>>()
                .join("-");
            if predefined_cmap_name_inner(&substituted, extraction_budget) {
                return true;
            }
        }
    }
    false
}

/// A reordered candidate that is exactly a known
/// predefined name, its suffix variant (trailing
/// digits, or one trailing letter then digits), or
/// one edit away from a known name (proof192: a
/// permutation of a near miss, `gb-x-euc`, claims
/// the same table as the near miss itself), a
/// family near miss with an arbitrary
/// supplement/encoding (`adobe-japam1-999`,
/// proof193), or a known/family shape squashed
/// (`unigbutf99h`).
/// Whether a segment run could spell a reordered
/// claim at all (proof199 confusable-variant perf
/// bound): every such claim -- a known name or its
/// suffix variant, a one-edit near miss, a family
/// near miss with an arbitrary tail, a known/family
/// shape squashed -- spells a known or family name
/// exactly or one edit away inside the run, so it
/// misses at most one distinct letter of that name,
/// and a known-name claim (unlike a family tail)
/// carries at most one letter past that name. An
/// Identity continuation carries arbitrary letters
/// past `identity`, so a run spelling its letters
/// is never pruned. A run failing this spells no
/// claim in any order, so its permutations are not
/// generated: a hostile many-distinct-segment name
/// whose segments carry confusables is not
/// rechecked permutation by permutation in every
/// confusable variant.
fn reordered_run_possible(letter_mask: u64, letters: u32) -> bool {
    static TABLES: std::sync::OnceLock<(u64, Vec<(u64, u32)>, Vec<(u64, u32)>)> =
        std::sync::OnceLock::new();
    let (identity_mask, family_masks, known_masks) = TABLES.get_or_init(|| {
        let letter_mask = |name: &str| alnum_mask(name) & !0x3ff;
        (
            letter_mask("identity"),
            // A family claim's letters are its base
            // plus one edit and its tail: supplement
            // digits for Adobe, an encoding and mode
            // letter for Uni (proof202 perf bound: a
            // mask-covering run far past that letter
            // count spells no family claim in any
            // order, however its mask covers the base).
            FAMILY_CMAP_BASES_SQUASHED
                .iter()
                .map(|base| {
                    let letters = base.bytes().filter(|b| b.is_ascii_alphabetic()).count() as u32;
                    (
                        letter_mask(base),
                        letters + if base.starts_with("adobe") { 1 } else { 7 },
                    )
                })
                .collect(),
            {
                let mut known_masks: Vec<(u64, u32)> = near_miss_known_names()
                    .map(|known| {
                        (
                            letter_mask(known),
                            known.bytes().filter(|b| b.is_ascii_alphabetic()).count() as u32,
                        )
                    })
                    .collect();
                known_masks.sort_by_key(|(_, letters)| std::cmp::Reverse(*letters));
                known_masks.dedup();
                known_masks
            },
        )
    });
    identity_mask & !letter_mask == 0
        || family_masks.iter().any(|(family, max_letters)| {
            letters <= *max_letters && (family & !letter_mask).count_ones() <= 1
        })
        || known_masks
            .iter()
            .take_while(|(_, known_letters)| letters <= known_letters + 1)
            .any(|(known, _)| (known & !letter_mask).count_ones() <= 1)
}

fn reordered_predefined_candidate(candidate: &str) -> bool {
    let trimmed = candidate.trim_end_matches(|c: char| c.is_ascii_digit());
    known_predefined_cmap_name(candidate)
        || known_predefined_cmap_name(trimmed)
        || trimmed
            .strip_suffix(|c: char| c.is_ascii_alphabetic())
            .is_some_and(|stripped| {
                known_predefined_cmap_name(stripped.trim_end_matches(|c: char| c.is_ascii_digit()))
            })
        || near_miss_known_name(candidate)
        || family_near_miss_name(candidate)
        || squashed_predefined_cmap_name(
            &candidate.chars().filter(|c| *c != '-').collect::<String>(),
        )
}

/// Every permutation of a slice of segments, as
/// index orders (at most four segments are ever
/// permuted: no known name has more).
fn segment_permutations(len: usize) -> Vec<Vec<usize>> {
    if len <= 1 {
        return vec![(0..len).collect()];
    }
    let mut out = Vec::new();
    for first in 0..len {
        let rest: Vec<usize> = (0..len).filter(|&i| i != first).collect();
        for tail in segment_permutations(len - 1) {
            let mut order = vec![first];
            order.extend(tail.iter().map(|&i| rest[i]));
            out.push(order);
        }
    }
    out
}

/// A split-permutation target: a known/bare name or
/// family base squashed, its letter/digit counts,
/// and its edit-one pattern, built lazily.
struct SplitTarget {
    squashed: String,
    counts: [u32; 36],
    mask: u64,
    letters: u32,
    digits: u32,
    pattern: Option<(Vec<Vec<u64>>, u64, u64, usize)>,
}

/// Whether a split run's segments can be ordered to
/// spell a target name/family shape (see
/// `permuted_segment_predefined_name`): letter/digit
/// count prefilters first, then the memoised pattern
/// search, whose node budget fails closed.
fn evaluate_split_run(
    run: &[&str],
    run_counts: &[u32; 36],
    run_letters: u32,
    run_digits: u32,
    targets: &mut [SplitTarget],
    families: &mut [SplitTarget],
    dead_runs: &mut std::collections::HashSet<(usize, std::rc::Rc<str>)>,
    budget: &mut u32,
) -> bool {
    // A run spelling a target/family base exactly or
    // one edit away, plus its tail, misses at most
    // one distinct character of that base; the
    // letter-difference check below counts that
    // missing character directly, per candidate in
    // the letter-count slice (proof206 perf: an
    // all-candidate mask scan before it multiplied
    // the eleven-skip remaining runs).
    let present_mask = (0..36).fold(0u64, |mask, i| {
        if run_counts[i] > 0 {
            mask | (1u64 << i)
        } else {
            mask
        }
    });
    // Letter/digit count differences from a target:
    // one edit plus a suffix letter adds at most two
    // letters and removes at most one; digits only
    // grow (the suffix).
    // Early exit past the tolerances: most runs are
    // nowhere near most targets, and the first excess
    // letter settles it.
    // Only letters/digits either side spells can
    // differ (proof206 perf: the eleven-skip
    // widening evaluates many more remaining runs
    // of a many-distinct-segment name, each
    // rescanning all thirty-six counts per
    // candidate).
    let letter_diffs = |needed: &[u32; 36], needed_mask: u64, max_extra: u32| {
        let (mut extra, mut missing) = (0u32, 0u32);
        let mut bits = (present_mask | needed_mask) & !0x3ff;
        while bits != 0 {
            let i = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            extra += run_counts[i].saturating_sub(needed[i]);
            missing += needed[i].saturating_sub(run_counts[i]);
            if extra > max_extra || missing > 1 {
                return None;
            }
        }
        Some(())
    };
    let digit_missing = |needed: &[u32; 36], needed_mask: u64| {
        let mut missing = 0u32;
        let mut bits = (present_mask | needed_mask) & 0x3ff;
        while bits != 0 {
            let i = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            missing += needed[i].saturating_sub(run_counts[i]);
            if missing > 1 {
                break;
            }
        }
        missing
    };
    // The sorted run key, built once however many
    // candidate patterns pass the count prefilters.
    let mut run_key: Option<std::rc::Rc<str>> = None;
    // Targets/families are sorted by letter count
    // (proof198 many-distinct-segment perf bound):
    // only the slice whose letter count can match
    // the run is scanned at all.
    let target_start = targets.partition_point(|candidate| candidate.letters + 2 < run_letters);
    let target_end = targets.partition_point(|candidate| candidate.letters <= run_letters + 1);
    for (offset, candidate) in targets[target_start..target_end].iter_mut().enumerate() {
        let index = target_start + offset;
        if run_letters > candidate.letters + 2
            || run_letters + 1 < candidate.letters
            || run_digits + 1 < candidate.digits
        {
            continue;
        }
        if (candidate.mask & !present_mask).count_ones() > 1
            || letter_diffs(&candidate.counts, candidate.mask, 2).is_none()
            || digit_missing(&candidate.counts, candidate.mask) > 1
        {
            continue;
        }
        let key = (
            index,
            run_key
                .get_or_insert_with(|| sorted_run_key(run).into())
                .clone(),
        );
        if dead_runs.contains(&key) {
            continue;
        }
        // A pattern search is the expensive step: it
        // is charged against the caller's budget, so
        // a hostile name shaped like many claims
        // fails closed, while an ordinary custom run
        // that only fails the count prefilters is
        // charged the caller's per-window unit alone
        // (proof197).
        if *budget < 64 {
            *budget = 0;
            return true;
        }
        *budget -= 64;
        let (transitions, accept, initial, base_len) = candidate.pattern.get_or_insert_with(|| {
            edit_one_pattern_transitions(&candidate.squashed, PatternTail::Suffix)
        });
        if segments_form_pattern(run, transitions, *accept, *initial, *base_len) {
            return true;
        }
        dead_runs.insert(key);
    }
    let family_offset = targets.len();
    let family_start = families.partition_point(|candidate| candidate.letters + 7 < run_letters);
    let family_end = families.partition_point(|candidate| candidate.letters <= run_letters + 1);
    for (offset, candidate) in families[family_start..family_end].iter_mut().enumerate() {
        let index = family_start + offset;
        let adobe = candidate.squashed.starts_with("adobe");
        // An Adobe tail is supplement digits; a Uni
        // tail is an encoding (at most five letters)
        // plus a writing-mode letter, so its letters
        // grow further.
        let (max_extra, min_digits) = if adobe {
            (1, candidate.digits)
        } else {
            (7, candidate.digits.saturating_sub(1))
        };
        if run_letters > candidate.letters + max_extra
            || run_letters + 1 < candidate.letters
            || run_digits < min_digits
        {
            continue;
        }
        if (candidate.mask & !present_mask).count_ones() > 1
            || letter_diffs(&candidate.counts, candidate.mask, max_extra).is_none()
            || digit_missing(&candidate.counts, candidate.mask) > 1
        {
            continue;
        }
        let key = (
            family_offset + index,
            run_key
                .get_or_insert_with(|| sorted_run_key(run).into())
                .clone(),
        );
        if dead_runs.contains(&key) {
            continue;
        }
        let tail = if adobe {
            PatternTail::Supplement
        } else {
            PatternTail::Encoding
        };
        if *budget < 64 {
            *budget = 0;
            return true;
        }
        *budget -= 64;
        let (transitions, accept, initial, base_len) = candidate
            .pattern
            .get_or_insert_with(|| edit_one_pattern_transitions(&candidate.squashed, tail));
        if segments_form_pattern(run, transitions, *accept, *initial, *base_len) {
            return true;
        }
        dead_runs.insert(key);
    }
    false
}

/// A canonicalised name with a contiguous segment
/// run that is a permutation -- any order, not only
/// reversal or rotation (proof191) -- of a known
/// predefined name or its suffix variant (proof192):
/// `ucs2-unigb-h`, `euc-gb-h`, `adobe-6-japan1`, a
/// permuted run behind custom segments. A known
/// name split into five or more segments and
/// permuted (`gb-2-uni-ucs-h`, proof193), past
/// eight segments or 32 squashed characters and
/// one edit away (proof194), its suffix variant,
/// or an Adobe/Uni family shape so split, exactly
/// or one edit away, with an arbitrary
/// supplement/encoding (`6-1-japan-ado-be`,
/// `gb-99-uni-utf-h`, `999-1-japam-ado-be`) claims
/// the same table, however many digit segments its
/// pieces are spread past, and with one custom
/// segment interleaved between its pieces
/// (`k-a-t-a-custom-k-a-n-a`, proof195), two such
/// segments, or a four-piece (and adjacent shorter
/// distinctive) split so interleaved (proof196),
/// two short interleaved segments (proof197),
/// four interleaved custom segments (proof199),
/// five (proof200), six (proof201), seven
/// (proof202), eight (proof203), nine (proof204),
/// ten (proof205), eleven (proof206), or twelve
/// (proof207).
/// The squashed shape is covered too: the whole squashed name, or
/// a distinctive known name's segments concatenated
/// in a permuted order behind a prefix
/// (`acmeucs2unigbh`). Exact segment multisets only,
/// so an ordinary custom `-h`/`-v` suffix in any
/// position claims nothing by itself.
fn permuted_segment_predefined_name(canonical: &str) -> bool {
    let segments: Vec<&str> = canonical.split('-').collect();
    // Permutations and candidate verdicts are
    // computed once (proof197 many-segment perf
    // bound): a hostile name repeating the same
    // segments does not re-check the same reordered
    // candidate at every position.
    let permutations: Vec<Vec<Vec<usize>>> = (0..=4).map(segment_permutations).collect();
    let mut candidate_cache: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    for start in 0..segments.len() {
        let (mut run_mask, mut run_letters) = (0u64, 0u32);
        for end in start + 1..=segments.len().min(start + 4) {
            let segment = segments[end - 1];
            run_mask |= alnum_mask(segment) & !0x3ff;
            run_letters += segment.bytes().filter(|b| b.is_ascii_alphabetic()).count() as u32;
            if end - start < 2 || !reordered_run_possible(run_mask, run_letters) {
                continue;
            }
            let run = &segments[start..end];
            for order in &permutations[run.len()] {
                let candidate: Vec<&str> = order.iter().map(|&i| run[i]).collect();
                let candidate = candidate.join("-");
                let claimed = *candidate_cache
                    .entry(candidate.clone())
                    .or_insert_with(|| reordered_predefined_candidate(&candidate));
                if claimed {
                    return true;
                }
            }
        }
    }
    // Split permutations (proof193 five-plus
    // segments, past eight segments / 32 squashed
    // characters and split near misses proof194, past
    // 64 segments / 20 letters and with one
    // interleaved custom segment proof195, two
    // interleaved custom segments and shorter
    // distinctive split runs proof196, two short
    // interleaved segments proof197, three
    // interleaved segments proof198, four proof199,
    // five proof200, six proof201, seven
    // proof202, eight proof203, nine proof204,
    // ten proof205, eleven proof206, twelve
    // proof207):
    // can the run's segments be ordered to spell a
    // known/bare name or a family
    // base, exactly or one edit away, plus its
    // suffix/supplement/encoding tail? A memoised
    // search over segment types against a pattern
    // automaton, not factorial permutations or a
    // subset DP: identical segments collapse to a
    // count, letter-count prefilters keep ordinary
    // custom runs out of the search, and a node budget
    // fails closed on a run already shaped like a
    // claim. There is no segment-count bound: windows
    // run between letter-bearing segments and absorb
    // the digit-only segments around them (supplement
    // material, however many segments it is split
    // into), so essential pieces spread past any
    // segment count by digit segments are still one
    // run. The letter bound is derived, not chosen: a
    // claim's letters are its base plus one edit and
    // its tail, so no pure split claim exceeds the
    // largest target's letters plus its tail; a run
    // past that bound only claims with interleaved
    // custom segments skipped, whose letters do not
    // count. A window/skip evaluation budget fails
    // closed on a hostile name rather than silently
    // accepting it unchecked.
    if segments.len() >= 3 {
        let target = |squashed: String| {
            let counts = alnum_counts(&squashed);
            SplitTarget {
                letters: counts[10..].iter().sum(),
                digits: counts[..10].iter().sum(),
                mask: alnum_mask(&squashed),
                squashed,
                counts,
                pattern: None,
            }
        };
        let mut targets: Vec<SplitTarget> = KNOWN_PREDEFINED_CMAP_NAMES
            .iter()
            .copied()
            .chain([
                "identity-h",
                "identity-v",
                "identity",
                "unicns",
                "unigb",
                "unijis",
                "unijis2004",
                "uniks",
            ])
            .filter(|known| known.len() >= 4)
            .map(|known| target(known.chars().filter(|c| *c != '-').collect()))
            .collect();
        let mut families: Vec<SplitTarget> = FAMILY_CMAP_BASES
            .iter()
            .map(|base| target(base.chars().filter(|c| *c != '-').collect()))
            .collect();
        let letter_cap = targets
            .iter()
            .map(|candidate| candidate.letters + 2)
            .chain(families.iter().map(|candidate| {
                candidate.letters
                    + if candidate.squashed.starts_with("adobe") {
                        1
                    } else {
                        7
                    }
            }))
            .max()
            .unwrap_or(0);
        targets.sort_by_key(|candidate| candidate.letters);
        families.sort_by_key(|candidate| candidate.letters);
        // Per-letter count bounds (proof198
        // many-distinct-segment perf bound): a run
        // whose count of some letter exceeds every
        // target's count of it plus its edit/suffix
        // letters, and every family's count plus its
        // edit/encoding-tail letters, cannot spell
        // any claim, so it is neither enumerated
        // further nor charged against the budget --
        // the budget bounds work that could still
        // claim, and a genuinely custom
        // many-distinct-segment name keeps instead
        // of failing closed on enumeration alone.
        let mut target_bounds = [0u32; 36];
        for candidate in &targets {
            for i in 10..36 {
                target_bounds[i] = target_bounds[i].max(candidate.counts[i] + 2);
            }
        }
        let mut encoding_tail_max = [0u32; 36];
        for encoding in ["ucs", "utf", "euc", "rksj", "johab", "uhc"] {
            for mode in ["", "h", "v"] {
                let tail = format!("{encoding}{mode}");
                let counts = alnum_counts(&tail);
                for i in 10..36 {
                    encoding_tail_max[i] = encoding_tail_max[i].max(counts[i]);
                }
            }
        }
        let mut family_bounds = [0u32; 36];
        for candidate in &families {
            let adobe = candidate.squashed.starts_with("adobe");
            for i in 10..36 {
                let tail = if adobe { 0 } else { encoding_tail_max[i] };
                family_bounds[i] = family_bounds[i].max(candidate.counts[i] + tail + 1);
            }
        }
        // The per-letter bound a remaining run must
        // meet under either count branch.
        let mut bound_max = [0u32; 36];
        for i in 10..36 {
            bound_max[i] = target_bounds[i].max(family_bounds[i]);
        }
        let counts_possible = |counts: &[u32; 36]| {
            (10..36).all(|i| counts[i] <= target_bounds[i])
                || (10..36).all(|i| counts[i] <= family_bounds[i])
        };
        // Distinct-character masks of every target and
        // family base that a remaining run of each
        // letter count could spell, for the window
        // gate below (proof200 perf bound, refined by
        // remaining letter count in proof202): a
        // remaining run's letters are its base's
        // letters, one edit and its tail -- at most
        // two past a target, one past an Adobe base,
        // seven past a Uni base -- and at least one
        // short of its base, so a mask-covering
        // window whose remaining letters fit only a
        // base its mask misses by two or more spells
        // no claim under that skip count, however its
        // mask covers some other base.
        let mut candidate_masks_by_remaining: Vec<Vec<u64>> =
            vec![Vec::new(); letter_cap as usize + 1];
        for (candidate, extra) in
            targets
                .iter()
                .map(|candidate| (candidate, 2))
                .chain(families.iter().map(|candidate| {
                    (
                        candidate,
                        if candidate.squashed.starts_with("adobe") {
                            1
                        } else {
                            7
                        },
                    )
                }))
        {
            for remaining in candidate.letters.saturating_sub(1)..=candidate.letters + extra {
                if remaining <= letter_cap {
                    candidate_masks_by_remaining[remaining as usize].push(candidate.mask);
                }
            }
        }
        for masks in &mut candidate_masks_by_remaining {
            masks.sort_unstable();
            masks.dedup();
        }
        // Each distinct candidate mask with the
        // remaining letter counts it can spell, as a
        // bitmask (proof206 perf): a window's
        // possible remaining counts are settled by
        // one scan of the distinct masks, not by
        // rescanning the candidate list at every
        // skip count.
        let mut candidate_remaining_by_mask: Vec<(u64, u64)> = Vec::new();
        for (remaining, masks) in candidate_masks_by_remaining.iter().enumerate() {
            for mask in masks {
                match candidate_remaining_by_mask
                    .iter_mut()
                    .find(|(known_mask, _)| known_mask == mask)
                {
                    Some((_, remaining_bits)) => *remaining_bits |= 1u64 << remaining,
                    None => candidate_remaining_by_mask.push((*mask, 1u64 << remaining)),
                }
            }
        }
        // Whether a remaining run's own mask can
        // spell a candidate of its letter count
        // (proof206 perf): the skip gate checks the
        // whole window's mask, a superset, so a
        // mask-covering window's remaining runs were
        // each evaluated against every candidate
        // they cannot spell.
        let remaining_possible = |counts: &[u32; 36], letters: u32| {
            if letters > letter_cap {
                return false;
            }
            let mask = (0..36).fold(0u64, |mask, i| {
                if counts[i] > 0 {
                    mask | (1u64 << i)
                } else {
                    mask
                }
            });
            candidate_masks_by_remaining[letters as usize]
                .iter()
                .any(|candidate| (candidate & !mask).count_ones() <= 1)
        };
        // Runs already searched dead for a pattern, by
        // sorted segment multiset, so a repeated window
        // in a hostile name is not searched again.
        let mut dead_runs: std::collections::HashSet<(usize, std::rc::Rc<str>)> =
            std::collections::HashSet::new();
        let digit_only = |segment: &str| segment.bytes().all(|b| b.is_ascii_digit());
        let letter_positions: Vec<usize> = segments
            .iter()
            .enumerate()
            .filter(|(_, segment)| segment.bytes().any(|b| b.is_ascii_alphabetic()))
            .map(|(index, _)| index)
            .collect();
        let segment_letters: Vec<u32> = segments
            .iter()
            .map(|segment| segment.bytes().filter(|b| b.is_ascii_alphabetic()).count() as u32)
            .collect();
        let segment_digits: Vec<u32> = segments
            .iter()
            .map(|segment| segment.bytes().filter(|b| b.is_ascii_digit()).count() as u32)
            .collect();
        // Per-segment letter counts, for the tightened
        // skip gate below (proof199 perf bound).
        let segment_letter_counts: Vec<[u32; 26]> = segments
            .iter()
            .map(|segment| {
                let mut counts = [0u32; 26];
                for b in segment.bytes() {
                    if b.is_ascii_alphabetic() {
                        counts[(b - b'a') as usize] += 1;
                    }
                }
                counts
            })
            .collect();
        // The largest per-segment count of each
        // letter in the whole name (proof206 perf):
        // an upper bound on what a skip in any
        // window can remove, computed once rather
        // than rescanning every window's segments
        // for every letter past its bound.
        let mut max_segment_letter_count = [0u32; 26];
        for counts in &segment_letter_counts {
            for i in 0..26 {
                max_segment_letter_count[i] = max_segment_letter_count[i].max(counts[i]);
            }
        }
        let mut budget: u32 = 2_000_000;
        for li in 0..letter_positions.len() {
            // The window absorbs the digit-only run
            // before its first letter segment.
            let mut start_seg = letter_positions[li];
            while start_seg > 0 && digit_only(segments[start_seg - 1]) {
                start_seg -= 1;
            }
            let mut run_counts = [0u32; 36];
            let (mut run_letters, mut run_digits) = (0u32, 0u32);
            for segment in &segments[start_seg..=letter_positions[li]] {
                for b in segment.bytes() {
                    run_counts[alnum_index(b)] += 1;
                    if b.is_ascii_digit() {
                        run_digits += 1;
                    } else {
                        run_letters += 1;
                    }
                }
            }
            let mut min_segment_letters = segment_letters[letter_positions[li]];
            // The twelve largest segment letter counts
            // in the window, descending: skipping that
            // many segments can remove at most their
            // sum, which bounds how wide the window can
            // grow before no skip count can bring its
            // remaining letters under the cap.
            let mut top_segment_letters = [0u32; 12];
            top_segment_letters[0] = segment_letters[letter_positions[li]];
            for lj in li..letter_positions.len() {
                if lj > li {
                    for segment in &segments[letter_positions[lj - 1] + 1..=letter_positions[lj]] {
                        for b in segment.bytes() {
                            run_counts[alnum_index(b)] += 1;
                            if b.is_ascii_digit() {
                                run_digits += 1;
                            } else {
                                run_letters += 1;
                            }
                        }
                    }
                    let added_letters = segment_letters[letter_positions[lj]];
                    min_segment_letters = min_segment_letters.min(added_letters);
                    if added_letters > top_segment_letters[11] {
                        let mut position = 11;
                        while position > 0 && top_segment_letters[position - 1] < added_letters {
                            top_segment_letters[position] = top_segment_letters[position - 1];
                            position -= 1;
                        }
                        top_segment_letters[position] = added_letters;
                    }
                }
                // The window absorbs the digit-only run
                // after its last letter segment too:
                // extra supplement digits never unmake
                // a claim, so maximal digit runs are
                // the only windows that need checking.
                let mut end_seg = letter_positions[lj];
                while end_seg + 1 < segments.len() && digit_only(segments[end_seg + 1]) {
                    end_seg += 1;
                }
                let mut eval_counts = run_counts;
                let mut eval_digits = run_digits;
                for segment in &segments[letter_positions[lj] + 1..=end_seg] {
                    for b in segment.bytes() {
                        eval_counts[alnum_index(b)] += 1;
                        eval_digits += 1;
                    }
                }
                let window_segments = end_seg - start_seg + 1;
                // Skipping k segments can remove at most
                // k times the largest per-segment count
                // of a letter from the window's count of
                // it; past that letter's own bound no
                // skip of that size can spell a claim, so
                // the enumeration itself is skipped
                // (proof198 perf bound, tightened from
                // the largest segment's total letters and
                // the largest bound over all letters to
                // each letter's own bound and per-segment
                // count in proof199: a window repeating
                // `l`/`r`/`n` once per segment cannot
                // shed them three at a time). The largest
                // per-segment count is taken over the
                // whole name, an upper bound on what
                // the interior skips can remove, so the
                // gate never prunes a claim (proof206
                // perf: rescanning the window for it
                // multiplied the twelve-skip widening
                // over a many-distinct-segment name).
                // Only letters past their bound can
                // gate a skip: the smallest skip count
                // that could shed every such excess
                // (proof206 perf: a scalar, not a
                // per-window list allocation).
                let min_skip_excess = (10..36)
                    .filter(|&i| eval_counts[i] > bound_max[i])
                    .map(|i| {
                        let per_segment = max_segment_letter_count[i - 10];
                        if per_segment == 0 {
                            u32::MAX
                        } else {
                            (eval_counts[i] - bound_max[i]).div_ceil(per_segment)
                        }
                    })
                    .max()
                    .unwrap_or(0);
                // A remaining run spells a target/family
                // base exactly or one edit away plus its
                // tail, so it misses at most one distinct
                // character of that base; skipping only
                // removes characters, so a window already
                // missing two or more of every base spells
                // none of them under any skip, however its
                // letter counts fit their bounds, and its
                // skip enumeration is skipped whole
                // (proof200 perf bound, widened to the
                // six-skip enumeration in proof201, the
                // seven-skip enumeration in proof202
                // the eight-skip enumeration in
                // proof203, the nine-skip enumeration
                // in proof204, the ten-skip
                // enumeration in proof205 and the
                // twelve-skip enumeration in proof207:
                // the skip
                // enumeration over a
                // hostile many-distinct-segment window
                // whose segments repeat one letter is
                // otherwise charged combination by
                // combination for runs that cannot spell
                // any claim). The gate is refined by
                // the remaining letter count a skip of
                // that size leaves (proof202): only a
                // base whose letter count fits that
                // remainder, and whose mask the window
                // misses by at most one, can be spelled.
                let window_mask = (0..36).fold(0u64, |mask, i| {
                    if eval_counts[i] > 0 {
                        mask | (1u64 << i)
                    } else {
                        mask
                    }
                });
                let possible_remaining = candidate_remaining_by_mask
                    .iter()
                    .filter(|(candidate, _)| (candidate & !window_mask).count_ones() <= 1)
                    .fold(0u64, |bits, (_, remaining_bits)| bits | remaining_bits);
                let window_claim_possible =
                    run_letters <= letter_cap && possible_remaining & (1u64 << run_letters) != 0;
                // Each skip count's gate, settled once
                // per window (proof206 perf) rather
                // than at every enumeration block.
                let mut skip_gates = [false; 13];
                for (skips, gate) in skip_gates.iter_mut().enumerate().skip(1) {
                    let skips = skips as u32;
                    let remaining_low = run_letters.saturating_sub(skips * top_segment_letters[0]);
                    let remaining_high = run_letters.saturating_sub(skips * min_segment_letters);
                    let remaining_low = remaining_low.max(3);
                    let remaining_high = remaining_high.min(letter_cap);
                    *gate = skips >= min_skip_excess
                        && remaining_low <= remaining_high
                        && possible_remaining
                            & (((1u64 << (remaining_high + 1)) - 1)
                                ^ ((1u64 << remaining_low) - 1))
                            != 0;
                }
                let skip_possible = |skips: u32| skip_gates[skips as usize];
                if window_claim_possible
                    && window_segments >= 3
                    && (3..=letter_cap).contains(&run_letters)
                    && (window_segments >= 5 || run_letters + eval_digits >= 6)
                    && counts_possible(&eval_counts)
                {
                    if budget == 0 {
                        // Fail closed (see above).
                        return true;
                    }
                    budget -= 1;
                    let run = &segments[start_seg..=end_seg];
                    if evaluate_split_run(
                        run,
                        &eval_counts,
                        run_letters,
                        eval_digits,
                        &mut targets,
                        &mut families,
                        &mut dead_runs,
                        &mut budget,
                    ) {
                        return true;
                    }
                }
                // Skippable letter positions: the
                // interior positions, plus an edge
                // letter segment when a digit-only piece
                // sits beyond it in the window, so the
                // custom segment still has claim pieces
                // on both sides (proof202: a digit piece
                // before the first custom segment,
                // `90-xx-...-h`, could not skip that
                // segment at any skip count).
                let skip_start = if start_seg < letter_positions[li] {
                    li
                } else {
                    li + 1
                };
                let skip_end = if end_seg > letter_positions[lj] {
                    lj + 1
                } else {
                    lj
                };
                // Interleaved custom segments skipped,
                // one (proof195) through twelve
                // (proof207: eleven in proof206, so a
                // split claim with twelve custom
                // segments interleaved between its
                // pieces, one of them edited or the
                // pieces read under a mixed confusable
                // spelling, escaped), adjacent or
                // separated, with claim pieces on both
                // sides of each: the remaining pieces
                // form the split claim. A short
                // remaining run (fewer than five pieces,
                // proof196: a four-piece split with an
                // interleaved segment, and the adjacent
                // three/two-piece shapes) must still
                // spell a distinctive name, so the
                // EUC/Uni-Custom pins, whose remaining
                // pieces are the ordinary `euc-h`/`uni-h`
                // shapes, keep. Skip enumeration over a
                // hostile many-segment name is gated by
                // the per-letter count bound and the
                // window-mask gate above and charged one
                // budget unit per evaluation that passes
                // them, and a pattern search inside an
                // evaluation is charged sixty-four (see
                // `evaluate_split_run`), so such a name
                // fails closed on the budget rather than
                // being accepted unchecked, while a
                // genuinely custom many-distinct-segment
                // name whose runs only fail the count
                // bounds keeps (proof198). The skip
                // combinations are generated in the same
                // order the nested per-count enumerations
                // generated them, so the budget charges
                // the same evaluations in the same order.
                for skips in 1..=12usize {
                    if window_segments < skips + 2 || !skip_possible(skips as u32) {
                        continue;
                    }
                    let span = skip_end - skip_start;
                    if span < skips {
                        continue;
                    }
                    let mut combo: Vec<usize> = (0..skips).collect();
                    'combos: loop {
                        let remaining_letters = run_letters
                            - combo
                                .iter()
                                .map(|offset| {
                                    segment_letters[letter_positions[skip_start + offset]]
                                })
                                .sum::<u32>();
                        let remaining_digits = eval_digits
                            - combo
                                .iter()
                                .map(|offset| segment_digits[letter_positions[skip_start + offset]])
                                .sum::<u32>();
                        if (3..=letter_cap).contains(&remaining_letters)
                            && !(window_segments - skips < 5
                                && remaining_letters + remaining_digits < 6)
                        {
                            let mut remaining_counts = eval_counts;
                            for offset in &combo {
                                for byte in segments[letter_positions[skip_start + offset]].bytes()
                                {
                                    remaining_counts[alnum_index(byte)] -= 1;
                                }
                            }
                            if counts_possible(&remaining_counts)
                                && remaining_possible(&remaining_counts, remaining_letters)
                            {
                                if budget == 0 {
                                    return true;
                                }
                                budget -= 1;
                                let skipped: Vec<usize> = combo
                                    .iter()
                                    .map(|offset| letter_positions[skip_start + offset])
                                    .collect();
                                let run: Vec<&str> = segments[start_seg..=end_seg]
                                    .iter()
                                    .enumerate()
                                    .filter(|(offset, _)| !skipped.contains(&(start_seg + offset)))
                                    .map(|(_, segment)| *segment)
                                    .collect();
                                if evaluate_split_run(
                                    &run,
                                    &remaining_counts,
                                    remaining_letters,
                                    remaining_digits,
                                    &mut targets,
                                    &mut families,
                                    &mut dead_runs,
                                    &mut budget,
                                ) {
                                    return true;
                                }
                            }
                        }
                        let mut position = skips;
                        loop {
                            if position == 0 {
                                break 'combos;
                            }
                            position -= 1;
                            if combo[position] < span - skips + position {
                                combo[position] += 1;
                                for next in position + 1..skips {
                                    combo[next] = combo[next - 1] + 1;
                                }
                                break;
                            }
                            if position == 0 {
                                break 'combos;
                            }
                        }
                    }
                }
                // Even skipping the twelve largest
                // segments, a wider window's remaining
                // letters only grow past the cap.
                if run_letters.saturating_sub(top_segment_letters.iter().sum::<u32>()) > letter_cap
                {
                    break;
                }
            }
        }
    }
    let squashed: String = canonical.chars().filter(|c| *c != '-').collect();
    KNOWN_PREDEFINED_CMAP_NAMES
        .iter()
        .copied()
        .chain(["identity-h", "identity-v"])
        .any(|known| {
            let known_segments: Vec<&str> = known.split('-').collect();
            if known_segments.len() < 2 {
                return false;
            }
            let known_len: usize = known_segments.iter().map(|s| s.len()).sum();
            segment_permutations(known_segments.len())
                .iter()
                .any(|order| {
                    let concat: String = order.iter().map(|&i| known_segments[i]).collect();
                    squashed == concat || (known_len >= 7 && squashed.contains(&concat))
                })
        })
}

/// The Adobe/Uni family bases in canonical form
/// (proof193): a member is the base plus an
/// arbitrary supplement (Adobe) or encoding (Uni),
/// so a near miss of the base with any such tail
/// claims the family table.
const FAMILY_CMAP_BASES: &[&str] = &[
    "adobe-cns1",
    "adobe-gb1",
    "adobe-japan1",
    "adobe-korea1",
    "adobe-identity",
    "unicns",
    "unigb",
    "unijis",
    "unijis2004",
    "uniks",
];

/// The family bases squashed, in the same order,
/// so the many-segment scans compare against them
/// without allocating per candidate (proof197).
const FAMILY_CMAP_BASES_SQUASHED: &[&str] = &[
    "adobecns1",
    "adobegb1",
    "adobejapan1",
    "adobekorea1",
    "adobeidentity",
    "unicns",
    "unigb",
    "unijis",
    "unijis2004",
    "uniks",
];

/// Index of a canonical alphanumeric byte: digits
/// 0..10, letters 10..36.
fn alnum_index(b: u8) -> usize {
    if b.is_ascii_digit() {
        (b - b'0') as usize
    } else {
        10 + (b - b'a') as usize
    }
}

fn alnum_counts(s: &str) -> [u32; 36] {
    let mut counts = [0u32; 36];
    for b in s.bytes() {
        counts[alnum_index(b)] += 1;
    }
    counts
}

/// The set of alphanumeric characters in `s` as a
/// mask (proof198 perf bound): a one-edit reading
/// of a family base misses at most one of the
/// base's distinct characters, so a candidate
/// missing two or more spells no such base.
fn alnum_mask(s: &str) -> u64 {
    s.bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .fold(0u64, |mask, b| mask | (1u64 << alnum_index(b)))
}

/// The family bases' distinct-character masks, in
/// `FAMILY_CMAP_BASES_SQUASHED` order.
fn family_base_masks() -> &'static [u64; 10] {
    static MASKS: std::sync::OnceLock<[u64; 10]> = std::sync::OnceLock::new();
    MASKS.get_or_init(|| {
        let mut masks = [0u64; 10];
        for (mask, base) in masks.iter_mut().zip(FAMILY_CMAP_BASES_SQUASHED) {
            *mask = alnum_mask(base);
        }
        masks
    })
}

/// A run's segment multiset as a sorted key, for
/// memoising dead split-permutation searches.
fn sorted_run_key(run: &[&str]) -> String {
    let mut sorted: Vec<&str> = run.to_vec();
    sorted.sort_unstable();
    sorted.join("-")
}

/// Whether `run`'s segments can be ordered to spell
/// a string the pattern accepts (proof194): a
/// memoised search whose state is the pattern-state
/// mask plus the remaining count of each distinct
/// segment, so identical segments collapse and no
/// factorial/subset enumeration happens on hostile
/// input. Letter-bearing segments are tried before
/// digit segments (the supplement/suffix), which
/// keeps the search on the constrained pieces. A
/// node budget fails closed: a run that passed the
/// letter-count prefilters is already shaped like a
/// claim, and refusing it is the safe reading.
fn segments_form_pattern(
    run: &[&str],
    transitions: &[Vec<u64>],
    accept: u64,
    initial: u64,
    base_len: usize,
) -> bool {
    let mut types: Vec<(&str, u16)> = Vec::new();
    let mut sorted: Vec<&str> = run.to_vec();
    sorted.sort_unstable();
    for segment in sorted {
        match types.last_mut() {
            Some((last, count)) if *last == segment => *count += 1,
            _ => types.push((segment, 1)),
        }
    }
    types.sort_by_key(|(segment, _)| {
        (
            segment.bytes().all(|b| b.is_ascii_digit()),
            std::cmp::Reverse(segment.len()),
        )
    });
    fn search(
        types: &[(&str, u16)],
        counts: &mut [u16],
        mask: u64,
        transitions: &[Vec<u64>],
        accept: u64,
        base_len: usize,
        dead: &mut std::collections::HashSet<(u64, Box<[u16]>)>,
        budget: &mut u32,
    ) -> bool {
        if counts.iter().all(|count| *count == 0) {
            return mask & accept != 0;
        }
        if mask == 0 {
            return false;
        }
        if *budget == 0 {
            // Fail closed (see the function doc).
            return true;
        }
        *budget -= 1;
        let key = (mask, counts.to_vec().into_boxed_slice());
        if dead.contains(&key) {
            return false;
        }
        for index in 0..types.len() {
            if counts[index] == 0 {
                continue;
            }
            let mut current = mask;
            for b in types[index].0.bytes() {
                let mut next = 0u64;
                let mut rest = current;
                while rest != 0 {
                    let state = rest.trailing_zeros() as usize;
                    next |= transitions[state][alnum_index(b)];
                    rest &= rest - 1;
                }
                current = epsilon_closure(next, base_len);
                if current == 0 {
                    break;
                }
            }
            if current == 0 {
                continue;
            }
            counts[index] -= 1;
            let formed = search(
                types,
                counts,
                current,
                transitions,
                accept,
                base_len,
                dead,
                budget,
            );
            counts[index] += 1;
            if formed {
                return true;
            }
            if *budget == 0 {
                return true;
            }
        }
        dead.insert(key);
        false
    }
    let mut counts: Vec<u16> = types.iter().map(|(_, count)| *count).collect();
    let mut dead = std::collections::HashSet::new();
    let mut budget = 60_000u32;
    search(
        &types,
        &mut counts,
        initial,
        transitions,
        accept,
        base_len,
        &mut dead,
        &mut budget,
    )
}

/// The one epsilon move of an edit-one pattern: from
/// an exact-prefix state, deleting the next base
/// character is the one edit. Exact states are
/// `0..=len`, edited states `len + 1..=2 * len + 1`.
fn epsilon_closure(mask: u64, len: usize) -> u64 {
    let mut closed = mask;
    for i in 0..len {
        if mask & (1 << i) != 0 {
            closed |= 1 << (len + 1 + i + 1);
        }
    }
    closed
}

/// The tail a split-permutation pattern accepts
/// after its base: a suffix variant (trailing
/// digits, or one trailing letter then digits), an
/// Adobe supplement (digits), or a Uni encoding
/// (`ucs`/`utf`/`euc`/`rksj`/`johab`/`uhc`, digits,
/// an optional writing-mode letter).
#[derive(Clone, Copy)]
enum PatternTail {
    Suffix,
    Supplement,
    Encoding,
}

/// Pattern transitions spelling `base` exactly or
/// one edit away -- insertion, deletion,
/// substitution or adjacent transposition
/// (proof194) -- then its tail. States: exact prefix
/// `0..=len`, edited prefix `len + 1..=2 * len + 1`,
/// transposition-pending states, then tail states.
/// At most 51 states for the
/// bases used, inside the `u64` mask.
fn edit_one_pattern_transitions(base: &str, tail: PatternTail) -> (Vec<Vec<u64>>, u64, u64, usize) {
    let len = base.len();
    let edited = |i: usize| len + 1 + i;
    let pending = |i: usize| 2 * len + 2 + i;
    let base_states = 3 * len + 1;
    let mut transitions = vec![vec![0u64; 36]; base_states];
    for i in 0..len {
        let want = alnum_index(base.as_bytes()[i]);
        for c in 0..36 {
            // Insertion: consume a character, stay.
            transitions[i][c] |= 1 << edited(i);
            if c == want {
                transitions[i][c] |= 1 << (i + 1);
            } else {
                // Substitution.
                transitions[i][c] |= 1 << edited(i + 1);
            }
        }
        if i + 1 < len && base.as_bytes()[i] != base.as_bytes()[i + 1] {
            transitions[i][alnum_index(base.as_bytes()[i + 1])] |= 1 << pending(i);
            transitions[pending(i)][want] = 1 << edited(i + 2);
        }
        transitions[edited(i)][want] = 1 << edited(i + 1);
    }
    for c in 0..36 {
        // Insertion past the end of the base.
        transitions[len][c] |= 1 << edited(len);
    }
    let accept_base = (1 << len) | (1 << edited(len));
    let accept = match tail {
        PatternTail::Suffix => {
            let (letter, digits) = (base_states, base_states + 1);
            transitions.resize(base_states + 2, vec![0u64; 36]);
            for state in [len, edited(len)] {
                for d in 0..10 {
                    transitions[state][d] = 1 << digits;
                }
                for l in 10..36 {
                    transitions[state][l] = 1 << letter;
                }
            }
            for d in 0..10 {
                transitions[letter][d] = 1 << digits;
                transitions[digits][d] = 1 << digits;
            }
            accept_base | (1 << letter) | (1 << digits)
        }
        PatternTail::Supplement => {
            let supplement = base_states;
            transitions.resize(base_states + 1, vec![0u64; 36]);
            for state in [len, edited(len)] {
                for d in 0..10 {
                    transitions[state][d] = 1 << supplement;
                }
            }
            for d in 0..10 {
                transitions[supplement][d] = 1 << supplement;
            }
            1 << supplement
        }
        PatternTail::Encoding => {
            let encodings = ["ucs", "utf", "euc", "rksj", "johab", "uhc"];
            let mut partial: Vec<(usize, usize)> = Vec::new();
            for (e, encoding) in encodings.iter().enumerate() {
                for position in 1..encoding.len() {
                    partial.push((e, position));
                }
            }
            let done = base_states + partial.len();
            let (digits, writing_mode) = (done + 1, done + 2);
            transitions.resize(writing_mode + 1, vec![0u64; 36]);
            for (e, encoding) in encodings.iter().enumerate() {
                let first = partial
                    .iter()
                    .position(|&(enc, position)| enc == e && position == 1)
                    .map(|i| base_states + i)
                    .unwrap_or(done);
                for state in [len, edited(len)] {
                    transitions[state][alnum_index(encoding.as_bytes()[0])] |= 1 << first;
                }
            }
            for (i, &(e, position)) in partial.iter().enumerate() {
                let encoding = encodings[e];
                let next = if position + 1 == encoding.len() {
                    done
                } else {
                    base_states
                        + partial
                            .iter()
                            .position(|&(enc, pos)| enc == e && pos == position + 1)
                            .unwrap_or(0)
                };
                transitions[base_states + i][alnum_index(encoding.as_bytes()[position])] =
                    1 << next;
            }
            for d in 0..10 {
                transitions[done][d] = 1 << digits;
                transitions[digits][d] = 1 << digits;
            }
            for letter in [b'h', b'v'] {
                transitions[done][alnum_index(letter)] = 1 << writing_mode;
                transitions[digits][alnum_index(letter)] = 1 << writing_mode;
            }
            (1 << done) | (1 << digits) | (1 << writing_mode)
        }
    };
    let initial = epsilon_closure(1, len);
    (transitions, accept, initial, len)
}

/// Exactly one edit -- insertion, deletion,
/// substitution or adjacent transposition -- apart.
/// Canonical names are ASCII, so bytes are chars.
fn edit_distance_one(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() == b.len() {
        let mut diffs = [0usize; 2];
        let mut count = 0usize;
        for i in 0..a.len() {
            if a[i] != b[i] {
                if count == 2 {
                    return false;
                }
                diffs[count] = i;
                count += 1;
            }
        }
        match count {
            1 => true,
            2 => {
                let (i, j) = (diffs[0], diffs[1]);
                j == i + 1 && a[i] == b[j] && a[j] == b[i]
            }
            _ => false,
        }
    } else if a.len().abs_diff(b.len()) == 1 {
        let (short, long) = if a.len() < b.len() { (a, b) } else { (b, a) };
        let mut i = 0;
        while i < short.len() && short[i] == long[i] {
            i += 1;
        }
        short[i..] == long[i + 1..]
    } else {
        false
    }
}

/// The known names a near miss is measured against:
/// the table plus the Identity and bare Uni
/// identities. The one-letter `h`/`v` names are
/// excluded by the length floor at each use: a
/// custom name one edit from `h` is every short
/// custom name, not a claim.
fn near_miss_known_names() -> impl Iterator<Item = &'static str> {
    KNOWN_PREDEFINED_CMAP_NAMES.iter().copied().chain([
        "identity",
        "identity-h",
        "identity-v",
        "unicns",
        "unigb",
        "unijis",
        "unijis2004",
        "uniks",
    ])
}

/// The near-miss known names squashed, with their
/// distinct-character masks, built once (proof199
/// perf bound): the concatenated scans run per
/// segment, so rebuilding each squashed name there
/// allocated once per known name per segment of a
/// hostile many-distinct-segment name, and the mask
/// settles most known names before any substring
/// scan -- a one-edit reading misses at most one
/// distinct character of the known name.
fn near_miss_known_squashed() -> &'static [(String, u64)] {
    static TABLE: std::sync::OnceLock<Vec<(String, u64)>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        near_miss_known_names()
            .map(|known| {
                let squashed: String = known.chars().filter(|c| *c != '-').collect();
                let mask = alnum_mask(&squashed);
                (squashed, mask)
            })
            .collect()
    })
}

/// A candidate exactly one edit from a known name.
/// Known names are grouped by length once
/// (proof198 many-distinct-segment perf bound):
/// a one-edit reading only ever compares against
/// the three neighbouring lengths.
fn near_miss_known_name(candidate: &str) -> bool {
    if !(3..=19).contains(&candidate.len()) {
        return false;
    }
    static BY_LENGTH: std::sync::OnceLock<Vec<Vec<(&'static str, u64)>>> =
        std::sync::OnceLock::new();
    let by_length = BY_LENGTH.get_or_init(|| {
        let mut grouped: Vec<Vec<(&'static str, u64)>> = vec![Vec::new(); 20];
        for known in near_miss_known_names() {
            if known.len() >= 4 && known.len() < grouped.len() {
                grouped[known.len()].push((known, alnum_mask(known)));
            }
        }
        grouped
    });
    // A one-edit reading misses at most one distinct
    // character of the known name, and adds at most
    // one of its own (proof198 perf bound). The `-`
    // separator is outside the mask, which only
    // weakens the bound, never breaks it.
    let candidate_mask = alnum_mask(candidate);
    (candidate.len().saturating_sub(1)..=candidate.len() + 1)
        .filter_map(|len| by_length.get(len))
        .flatten()
        .any(|(known, known_mask)| {
            (known_mask & !candidate_mask).count_ones() <= 1
                && (candidate_mask & !known_mask).count_ones() <= 1
                && edit_distance_one(candidate, known)
        })
}

/// A canonicalised name one edit from a known
/// predefined name (proof192): the whole name, a
/// contiguous segment run behind or before custom
/// segments (`acme-identty-h`), the squashed shape
/// (`identtyh`), or a distinctive known name
/// concatenated behind a prefix with one internal
/// edit (`acmeidenttyh`), or ending the squashed
/// name or a segment behind a prefix with any one
/// edit, substitution and end edits included
/// (`acmeidentitxh`, `acmedentityh`,
/// `acmeidentity`, proof193; the exact Identity /
/// bare-Uni identity so concatenated claims too),
/// or with a further tail after such a near miss
/// (`acmeidentitxhcustom`, proof194), a word-length
/// tail after a final-character substitution
/// (`acmehankakxcustom`), or the exact bare
/// Identity/Uni identity with a word-length tail in
/// one segment (`identitycustom`, `unicustom`,
/// proof195). The internal
/// shape still takes no substitution or end edit,
/// and a longer custom segment
/// that merely starts with a known word
/// (`identityish-h`, `acmeidentityishh`,
/// `romance-h`) keeps, exactly as the exact
/// substring shape already keeps it.
/// Distance is measured to the known names
/// themselves, never to their suffix-variant
/// equivalence classes, which would refuse
/// `romance-h` at two edits from `roman`.
fn near_miss_predefined_name(canonical: &str) -> bool {
    if near_miss_known_name(canonical) {
        return true;
    }
    // Segment runs, bounded by the longest known name
    // plus one edit so long custom names stay cheap.
    let segments: Vec<&str> = canonical.split('-').collect();
    for start in 0..segments.len() {
        let mut joined = String::new();
        for segment in &segments[start..] {
            if !joined.is_empty() {
                joined.push('-');
            }
            joined.push_str(segment);
            if joined.len() > 19 {
                break;
            }
            if near_miss_known_name(&joined) {
                return true;
            }
        }
    }
    let squashed: String = canonical.chars().filter(|c| *c != '-').collect();
    let present_mask = alnum_mask(&squashed);
    if squashed.len() >= 3
        && near_miss_known_squashed()
            .iter()
            .any(|(known_squashed, known_mask)| {
                known_squashed.len() >= 4
                    && squashed.len().abs_diff(known_squashed.len()) <= 1
                    && (known_mask & !present_mask).count_ones() <= 1
                    && edit_distance_one(&squashed, known_squashed)
            })
    {
        return true;
    }
    // Concatenated behind a prefix: a substring one
    // internal edit from a distinctive known name
    // squashed. An internal edit keeps the first and
    // last characters, which bounds the scan.
    near_miss_known_squashed()
        .iter()
        .any(|(known_squashed, known_mask)| {
            let known_len = known_squashed.len();
            if known_len < 7
                || squashed.len() <= known_len
                || (known_mask & !present_mask).count_ones() > 1
            {
                return false;
            }
            let (first, last) = (
                known_squashed.as_bytes()[0],
                known_squashed.as_bytes()[known_len - 1],
            );
            (known_len - 1..=known_len + 1).any(|sub_len| {
                squashed.len() >= sub_len
                    && (0..=squashed.len() - sub_len).any(|start| {
                        let sub = &squashed[start..start + sub_len];
                        sub.as_bytes()[0] == first
                            && sub.as_bytes()[sub_len - 1] == last
                            && internal_edit_distance_one(sub, known_squashed)
                    })
            })
        })
        || concatenated_near_miss(&squashed)
        || {
            // Per distinct segment (proof206 perf):
            // a hostile name repeating the same long
            // segment does not rescan it segment by
            // segment in every variant check.
            let mut segment_cache: std::collections::HashMap<&str, bool> =
                std::collections::HashMap::new();
            segments.iter().any(|segment| {
                *segment_cache.entry(segment).or_insert_with(|| {
                    concatenated_near_miss(segment) || exact_bare_tail_segment(segment)
                })
            })
        }
}

/// A suffix-variant tail: trailing digits, or one
/// trailing letter then digits (`2`, `x`, `x2`).
fn suffix_tail_shape(tail: &str) -> bool {
    let bytes = tail.as_bytes();
    !bytes.is_empty()
        && (bytes.iter().all(|b| b.is_ascii_digit())
            || (bytes[0].is_ascii_alphabetic() && bytes[1..].iter().all(|b| b.is_ascii_digit())))
}

/// A distinctive known name one edit away -- any
/// edit, substitution and end edits included --
/// concatenated behind a prefix (proof193), with a
/// further tail (proof194): a suffix-variant tail
/// after any such near miss, or any tail after a
/// near miss whose final character is intact, or
/// the exact Identity / bare-Uni identity so
/// concatenated with a suffix-variant tail. A
/// longer custom word merely starting with a known
/// word (`identityish`, `romance`, `unigbee`) is no
/// claim: its tail is no suffix variant and the
/// near-miss reading of it ends in a substituted
/// final character.
fn concatenated_near_miss(candidate: &str) -> bool {
    // Exact identity bases by substring search, not
    // a starts-with scan at every offset (proof207
    // perf: a huge candidate was scanned once per
    // base, offset by offset).
    for base in [
        "identity",
        "unicns",
        "unigb",
        "unijis",
        "unijis2004",
        "uniks",
    ] {
        for (offset, _) in candidate.match_indices(base) {
            let tail = &candidate[offset + base.len()..];
            if (offset > 0 && tail.is_empty()) || suffix_tail_shape(tail) {
                return true;
            }
        }
    }
    let present_mask = alnum_mask(candidate);
    // Anchor-bigram offset lists and their merges,
    // shared by known names spelling the same
    // bigrams (`identity`, `identity-h` and
    // `identity-v` squashed), so a huge candidate
    // is not rescanned for each of them.
    type OffsetList = std::rc::Rc<Vec<usize>>;
    let mut anchor_cache: std::collections::HashMap<(&str, &str), (OffsetList, OffsetList)> =
        std::collections::HashMap::new();
    let mut merged_cache: std::collections::HashMap<(&str, &str, usize), OffsetList> =
        std::collections::HashMap::new();
    near_miss_known_squashed()
        .iter()
        .any(|(known_squashed, known_mask)| {
            let known_len = known_squashed.len();
            if known_len < 7
                || candidate.len() < known_len - 1
                || (known_mask & !present_mask).count_ones() > 1
            {
                return false;
            }
            let known_bytes = known_squashed.as_bytes();
            // Candidate offsets from exact anchor
            // bigrams, not every offset (proof207
            // perf: each anchored window of a huge
            // candidate was compared against each known
            // name it anchored on): a one-edit substring
            // spells the known name's opening bigram at
            // its offset or its middle bigram at the
            // offset the edit shifts it to, since one
            // edit cannot disturb both bigrams -- the
            // opening one is disturbed only by an edit
            // in the first two characters, the middle
            // one only by an edit at or before it, and
            // an insertion or deletion before it shifts
            // it by one. The last window's edit verdict
            // is kept, so a huge candidate spelling the
            // same window at consecutive anchor offsets
            // is not rechecked at every offset.
            let last_edit: std::cell::Cell<Option<(&str, bool)>> = std::cell::Cell::new(None);
            let anchors = (&known_squashed[..2], &known_squashed[3..5]);
            let (prefix_offsets, middle_offsets) = anchor_cache
                .entry(anchors)
                .or_insert_with(|| {
                    (
                        std::rc::Rc::new(
                            candidate
                                .match_indices(anchors.0)
                                .map(|(offset, _)| offset)
                                .collect(),
                        ),
                        std::rc::Rc::new(
                            candidate
                                .match_indices(anchors.1)
                                .map(|(offset, _)| offset)
                                .collect(),
                        ),
                    )
                })
                .clone();
            (known_len - 1..=known_len + 1).any(|sub_len| {
                if candidate.len() < sub_len {
                    return false;
                }
                let middle_shift = match sub_len.cmp(&known_len) {
                    std::cmp::Ordering::Less => 2,
                    std::cmp::Ordering::Equal => 3,
                    std::cmp::Ordering::Greater => 4,
                };
                // Merge the two sorted offset lists,
                // deduplicated.
                let offsets = merged_cache
                    .entry((anchors.0, anchors.1, middle_shift))
                    .or_insert_with(|| {
                        let mut offsets: Vec<usize> =
                            Vec::with_capacity(prefix_offsets.len() + middle_offsets.len());
                        let (mut prefix, mut middle) = (0usize, 0usize);
                        while middle_offsets
                            .get(middle)
                            .is_some_and(|offset| *offset < middle_shift)
                        {
                            middle += 1;
                        }
                        loop {
                            let next_prefix = prefix_offsets.get(prefix).copied();
                            let next_middle = middle_offsets
                                .get(middle)
                                .and_then(|offset| offset.checked_sub(middle_shift));
                            let next = match (next_prefix, next_middle) {
                                (Some(a), Some(b)) => a.min(b),
                                (Some(a), None) => a,
                                (None, Some(b)) => b,
                                (None, None) => break,
                            };
                            if next_prefix == Some(next) {
                                prefix += 1;
                            }
                            if next_middle == Some(next) {
                                middle += 1;
                            }
                            if offsets.last() != Some(&next) {
                                offsets.push(next);
                            }
                            if prefix >= prefix_offsets.len() && middle >= middle_offsets.len() {
                                break;
                            }
                        }
                        std::rc::Rc::new(offsets)
                    })
                    .clone();
                offsets.iter().any(|&offset| {
                    if offset + sub_len > candidate.len() {
                        return false;
                    }
                    let sub = &candidate[offset..offset + sub_len];
                    let tail = &candidate[offset + sub_len..];
                    // A near miss at the very start with
                    // no tail is the whole-name near
                    // miss, already covered; here it
                    // needs a prefix or a tail.
                    if offset == 0 && tail.is_empty() {
                        return false;
                    }
                    let edited = match last_edit.get() {
                        Some((last_sub, edited)) if last_sub == sub => edited,
                        _ => {
                            let edited = edit_distance_one(sub, known_squashed);
                            last_edit.set(Some((sub, edited)));
                            edited
                        }
                    };
                    if !edited {
                        return false;
                    }
                    // A shifted reading of an exact
                    // occurrence (`dentity` inside
                    // `identityish`, `xidentity` before
                    // a custom tail) is the exact name
                    // plus its tail, governed by the
                    // exact rules, not a near miss.
                    let shifted_exact = (offset > 0
                        && candidate[offset - 1..].starts_with(known_squashed.as_str()))
                        || (sub_len == known_len + 1 && sub[1..] == *known_squashed);
                    !shifted_exact
                        && (tail.is_empty()
                            || suffix_tail_shape(tail)
                            || sub.as_bytes()[sub_len - 1] == known_bytes[known_len - 1]
                            // A further tail after a near
                            // miss whose final character is
                            // substituted (proof195 word-
                            // length tail, proof196 two/
                            // three-character tail; a one-
                            // character tail is already a
                            // suffix variant above). The
                            // Identityish pins keep: their
                            // final-substitution reading
                            // (`identiti`/`identityi` plus
                            // `sh`/`shh`) spells the exact
                            // lenient `ish`/`ishh`
                            // continuation, not a further
                            // appended tail.
                            || (tail.len() >= 2
                                && sub_len == known_len
                                && sub[..sub_len - 1] == known_squashed[..known_len - 1]
                                && sub.as_bytes()[sub_len - 1]
                                    != known_bytes[known_len - 1]
                                && !(known_squashed.starts_with("identity")
                                    && sub.as_bytes()[sub_len - 1] == b'i'
                                    && matches!(tail, "sh" | "shh"))))
                })
            })
        })
}
/// The exact bare Identity / Uni identity
/// concatenated with a further tail in one segment
/// (proof195 word-length tail, proof196 four-
/// character tail and a prefixed bare Uni stem,
/// proof197 three-character tail and a prefixed
/// Uni stem with a two-character tail, proof198 a
/// bare Uni stem with a two-character tail):
/// `identitycustom`, `identityacme`,
/// `acmeidentityacme`, `unicustom`, `uniacme`,
/// `acmeunicustom`, `acmeuniacme`, `unixyz`,
/// `acmeuniab`, `unixy`, and a bare Uni stem ending a
/// segment behind a prefix or with a suffix-variant
/// tail (`acmeuni`, `acmeunih`, `unih`).
/// Segment-level only, so segmented
/// `uni-custom-h` keeps -- the claim is the
/// concatenated segment. The `identityish` /
/// `acmeidentityishh` / `unigbee` pins keep: their
/// tails (`ish`, `ishh`, `gbee`) are the exact
/// lenient continuations those pins spell, not a
/// further appended tail, and `community`/`unity`
/// keep: `ty` is the exact lenient continuation
/// those pins spell after a prefixed `uni` stem.
fn exact_bare_tail_segment(segment: &str) -> bool {
    if segment.match_indices("uni").any(|(offset, _)| {
        let tail = &segment[offset + 3..];
        (tail.len() >= 3 && tail != "gbee" && tail != "gbe")
            || (tail.len() == 2 && tail != "ty")
            || suffix_tail_shape(tail)
            || (tail.is_empty() && offset > 0)
    }) {
        return true;
    }
    [
        "identity",
        "unicns",
        "unigb",
        "unijis2004",
        "unijis",
        "uniks",
    ]
    .iter()
    .any(|base| {
        segment.match_indices(base).any(|(offset, _)| {
            let tail = &segment[offset + base.len()..];
            tail.len() >= 3 && !(*base == "identity" && matches!(tail, "ish" | "ishh"))
        })
    })
}

/// A bare Uni stem as its own segment behind a
/// prefix segment, with a further tail segment
/// (proof196 four or more following characters,
/// proof197 two or more, proof198 a single
/// following character that is no writing-mode
/// tail): `acme-uni-custom-h`,
/// `acme-uni-acme-h`, `acme-uni-x-y`, `acme-uni-a`. The
/// `uni-custom-h` pin keeps
/// (no prefix segment), as does a prefixed stem
/// with only the ordinary writing-mode tail
/// (`custom-uni-h`, `acme-uni-h`): the claim is the
/// prefixed stem plus a further appended tail.
fn prefixed_bare_uni_name(canonical: &str) -> bool {
    let segments: Vec<&str> = canonical.split('-').collect();
    segments.iter().enumerate().any(|(index, segment)| {
        if index == 0 || *segment != "uni" {
            return false;
        }
        let following = &segments[index + 1..];
        let following_len: usize = following.iter().map(|tail| tail.len()).sum();
        following_len >= 2 || (following_len == 1 && !matches!(following[0], "h" | "v"))
    })
}

/// A canonicalised name whose family base is one
/// edit away with an arbitrary supplement/encoding
/// tail (proof193): a segment run spelling a
/// near-miss base before arbitrary tail segments
/// (`adobe-japam1-999`, `unigbb-utf99-h`), a
/// segment run spelling the base squashed, exactly
/// or one edit away, however its pieces are split
/// (`uni-gb-custom-h`, `uni-gx-ab`,
/// `u-n-i-g-x-ab`, proof197), a short Uni
/// substitution split across segments with its
/// tail in the segment carrying the substituted
/// character (`uni-gxab`, proof197), or the
/// squashed shape, behind a prefix or not
/// (`adobejapan2999`, `acmeunigbbutf99h`), where
/// the tail must spell a supplement (digits) or an
/// encoding so a custom word merely containing a
/// family word (`unigbee-h`, `adobe-custom-999`)
/// keeps. The squashed scan is linear in the name
/// (proof194: no 128-character bound), and a
/// concatenated near miss with a
/// non-supplement/encoding tail claims too, as the
/// segment form already did with any tail segment.
fn family_near_miss_name(canonical: &str) -> bool {
    // Every family claim spells a family base
    // exactly or one edit away inside the name (a
    // substituted short Uni base included), so it
    // misses at most one distinct letter of that
    // base; a name missing two or more letters of
    // every base spells none of them, however many
    // distinct confusable-variant segments it
    // carries (proof199 perf bound).
    let present_mask = alnum_mask(canonical);
    if family_base_masks()
        .iter()
        .all(|family_mask| ((family_mask & !present_mask) & !0x3ff).count_ones() > 1)
    {
        return false;
    }
    let segments: Vec<&str> = canonical.split('-').collect();
    for start in 0..segments.len() {
        // The base run squashed, bounded by the
        // longest family base plus one edit, so a
        // many-segment name stays linear here.
        let mut base = String::new();
        let mut base_mask = 0u64;
        for (offset, segment) in segments[start..].iter().enumerate() {
            if base.len() + segment.len() > 14 {
                break;
            }
            base.push_str(segment);
            base_mask |= alnum_mask(segment);
            if start + offset + 1 >= segments.len() {
                break;
            }
            if FAMILY_CMAP_BASES_SQUASHED
                .iter()
                .zip(family_base_masks())
                .any(|(family, family_mask)| {
                    base == *family
                        // Anchor and distinct-character
                        // bound (proof198 perf bound): a
                        // one-edit reading shares its
                        // first or second character with
                        // the family's first or second,
                        // and misses at most one of its
                        // distinct characters.
                        || ((family_mask & !base_mask).count_ones() <= 1
                            && (base.as_bytes()[0] == family.as_bytes()[0]
                                || base.as_bytes()[0] == family.as_bytes()[1]
                                || (base.len() > 1
                                    && (base.as_bytes()[1] == family.as_bytes()[0]
                                        || base.as_bytes()[1] == family.as_bytes()[1])))
                            && edit_distance_one(&base, family))
                })
            {
                return true;
            }
        }
    }
    if split_short_uni_substitution(&segments) {
        return true;
    }
    let squashed: String = canonical.chars().filter(|c| *c != '-').collect();
    squashed_family_near_miss(&squashed, 5)
        // A short Uni substitution with a tail of four
        // characters or fewer in one segment
        // (proof196: `unigxab`, `acmeunigxacme`).
        // Segment-level only, so segmented
        // `uni-custom-h` keeps: no segment spells the
        // substitution, and its squashed reading
        // `unicus` plus `tomh` stays under the
        // squashed word-length threshold above.
        // Per distinct segment (proof206 perf), as
        // in the near-miss check.
        || {
            let mut segment_cache: std::collections::HashMap<&str, bool> =
                std::collections::HashMap::new();
            segments.iter().any(|segment| {
                *segment_cache
                    .entry(segment)
                    .or_insert_with(|| squashed_family_near_miss(segment, 1))
            })
        }
}

/// A short Uni family base with one substitution,
/// split across segments, with its tail in the
/// segment carrying the substituted character
/// (proof197 one to four tail characters in that
/// segment, proof198 any number, none included --
/// the substitution in the `uni` prefix behind a
/// concatenated prefix, `acmeumi-gb-ab`, or a
/// substituted base ending the name,
/// `acme-uni-gx`): `uni-gxab`, `acme-uni-gxab`,
/// `uni-cn-xab`. A segment boundary falls inside
/// the substituted base. The
/// `uni-custom-h` pin keeps: its substitution
/// reading (`unicus` for `unicns`) ends in the
/// exact lenient `custom` segment, not a further
/// appended tail, and `unigbee` keeps: its base
/// reading is exact, not a substitution.
fn split_short_uni_substitution(segments: &[&str]) -> bool {
    // A substituted Uni base keeps at least two of
    // its `uni` letters (proof198 perf bound): a
    // candidate without them spells no such base,
    // however many distinct segments it carries.
    let uni_letters = [b'u', b'n', b'i']
        .iter()
        .filter(|letter| {
            segments
                .iter()
                .any(|segment| segment.bytes().any(|b| b == **letter))
        })
        .count();
    if uni_letters < 2 {
        return false;
    }
    // A substituted base misses at most one distinct
    // character of the base (proof199 perf bound).
    let present_mask = segments
        .iter()
        .fold(0u64, |mask, segment| mask | alnum_mask(segment));
    if ["unicns", "unigb", "unijis", "uniks"]
        .iter()
        .all(|base| (alnum_mask(base) & !present_mask).count_ones() > 1)
    {
        return false;
    }
    let mut starts: Vec<usize> = Vec::with_capacity(segments.len());
    let mut squashed = String::new();
    for segment in segments {
        starts.push(squashed.len());
        squashed.push_str(segment);
    }
    ["unicns", "unigb", "unijis", "uniks"].iter().any(|base| {
        squashed.len() > base.len()
            && (0..=squashed.len() - base.len() - 1).any(|offset| {
                let candidate = &squashed[offset..offset + base.len()];
                candidate
                    .bytes()
                    .zip(base.bytes())
                    .filter(|(a, b)| a != b)
                    .count()
                    == 1
                    && starts
                        .iter()
                        .any(|start| *start > offset && *start < offset + base.len())
                    && segments
                        .iter()
                        .zip(&starts)
                        .find(|(segment, start)| {
                            **start <= offset + base.len() - 1
                                && offset + base.len() - 1 < **start + segment.len()
                        })
                        .is_some_and(|(segment, _start)| *segment != "custom")
            })
    })
}

/// The squashed family near miss: a substring one
/// edit from a family base squashed, or a Uni base
/// stem with an arbitrary digit tail
/// (`unijis20055utf8h`), followed by a
/// supplement/encoding tail to the end, or -- the
/// segment form already refused any tail segment --
/// a non-supplement/encoding tail after a near miss
/// of a long base, or after a near miss whose final
/// character is intact (proof194; `unigbee` keeps:
/// its near-miss reading ends in a substituted
/// final character). An exact long base so tailed,
/// and an exact short Uni base with an arbitrary
/// encoding tail, claim the same table.
fn squashed_family_near_miss(squashed: &str, substitution_tail_min: usize) -> bool {
    if squashed.len() < 5 {
        // The shortest family base is five characters;
        // no exact, digit-tail or one-edit reading of
        // it fits in fewer (proof198 perf bound).
        return false;
    }
    let present_mask = alnum_mask(squashed);
    FAMILY_CMAP_BASES
        .iter()
        .zip(FAMILY_CMAP_BASES_SQUASHED)
        .zip(family_base_masks())
        .any(|((family, base), base_mask)| {
            let base = *base;
            // A one-edit reading misses at most one
            // distinct base character (proof198 perf
            // bound); the exact and digit-tail
            // readings below are not so bounded.
            let absent_mask = base_mask & !present_mask;
            let edit_possible = absent_mask.count_ones() <= 1;
            if absent_mask.count_ones() >= 2 && absent_mask & !0x3ff != 0 {
                // No exact or one-edit reading, and the
                // digit-tail reading needs the base stem
                // spelled whole: absent letters settle
                // all three (proof198 perf bound).
                return false;
            }
            let stem = base.trim_end_matches(|c: char| c.is_ascii_digit());
            (0..squashed.len()).any(|offset| {
                let rest = &squashed[offset..];
                if let Some(tail) = rest.strip_prefix(&base) {
                    if !tail.is_empty() && (base.len() >= 9 || family_tail_shape(family, tail)) {
                        return true;
                    }
                }
                let digit_tail = !family.starts_with("adobe")
                    && rest.strip_prefix(stem).is_some_and(|after_stem| {
                        let digits = after_stem
                            .bytes()
                            .take_while(|b| b.is_ascii_digit())
                            .count();
                        digits > 0 && family_tail_shape(family, &after_stem[digits..])
                    });
                digit_tail
                    // Anchor (proof198 perf bound), as in
                    // the segment-run family check: a
                    // one-edit reading shares its first
                    // or second character with the base's
                    // first or second, which bounds the
                    // scan on many-distinct-segment names.
                    || (edit_possible
                        && (rest.as_bytes()[0] == base.as_bytes()[0]
                        || rest.as_bytes()[0] == base.as_bytes()[1]
                        || (rest.len() > 1
                            && (rest.as_bytes()[1] == base.as_bytes()[0]
                                || rest.as_bytes()[1] == base.as_bytes()[1])))
                        && (base.len() - 1..=base.len() + 1).any(|prefix_len| {
                        offset + prefix_len < squashed.len()
                        && edit_distance_one(&squashed[offset..offset + prefix_len], &base)
                        // A shifted reading of an exact
                        // occurrence (`nigb` inside
                        // `unigbee`, `hunigb` before a
                        // custom tail) is the exact base
                        // plus its tail, not a near miss.
                        && !(offset > 0 && squashed[offset - 1..].starts_with(&base))
                        && !(prefix_len == base.len() + 1
                            && squashed[offset + 1..offset + prefix_len] == *base)
                        && (base.len() >= 9
                            || family_tail_shape(family, &squashed[offset + prefix_len..])
                            // A short base with a
                            // non-supplement tail: an
                            // insertion/deletion near miss
                            // whose final character is
                            // intact (`unigbbcustom`). A
                            // substitution reading with a
                            // short tail (`unicus` in
                            // segmented `uni-custom-h`,
                            // `unigbe` in `unigbee`) keeps;
                            // a word-length tail claims
                            // (proof195, below).
                            || (prefix_len != base.len()
                                && squashed.as_bytes()[offset + prefix_len - 1]
                                    == base.as_bytes()[base.len() - 1])
                            // A substitution near miss of
                            // a short Uni base with a
                            // non-encoding tail (proof195
                            // word-length tail squashed,
                            // proof196 any tail in one
                            // segment; `unicustomh` keeps
                            // squashed: its substitution
                            // reading `unicus` leaves the
                            // short tail `tomh`, and
                            // `unigbee` keeps in a segment:
                            // its substitution reading
                            // leaves `e` after an exact
                            // `unigb` plus the lenient `ee`
                            // continuation).
                            || (prefix_len == base.len()
                                && squashed.len() - (offset + prefix_len)
                                    >= substitution_tail_min
                                && rest.strip_prefix(&base) != Some("ee")))
                    }))
            })
        })
}

/// Whether `tail` spells a family tail: supplement
/// digits for an Adobe base, or an encoding with
/// optional digits and writing-mode letter for a
/// Uni base.
fn family_tail_shape(family: &str, tail: &str) -> bool {
    if family.starts_with("adobe") {
        return !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit());
    }
    ["ucs", "utf", "euc", "rksj", "johab", "uhc"]
        .iter()
        .any(|encoding| {
            tail.strip_prefix(encoding).is_some_and(|rest| {
                let rest = rest
                    .strip_suffix('h')
                    .or_else(|| rest.strip_suffix('v'))
                    .unwrap_or(rest);
                rest.bytes().all(|b| b.is_ascii_digit())
            })
        })
}

/// Exactly one internal edit apart: an adjacent
/// transposition, a deletion of a non-end character
/// of `known`, or an insertion at a non-end position
/// of `candidate`. Substitutions and end edits are
/// excluded (see `near_miss_predefined_name`).
fn internal_edit_distance_one(candidate: &str, known: &str) -> bool {
    let (candidate, known) = (candidate.as_bytes(), known.as_bytes());
    if candidate.len() == known.len() {
        let diffs: Vec<usize> = (0..candidate.len())
            .filter(|&i| candidate[i] != known[i])
            .collect();
        diffs.len() == 2
            && diffs[1] == diffs[0] + 1
            && candidate[diffs[0]] == known[diffs[1]]
            && candidate[diffs[1]] == known[diffs[0]]
    } else if candidate.len() + 1 == known.len() {
        // One internal character of `known` deleted.
        let mut i = 0;
        while i < candidate.len() && candidate[i] == known[i] {
            i += 1;
        }
        i > 0 && i < candidate.len() && candidate[i..] == known[i + 1..]
    } else if candidate.len() == known.len() + 1 {
        // One character inserted at a non-end position.
        let mut i = 0;
        while i < known.len() && known[i] == candidate[i] {
            i += 1;
        }
        i > 0 && i < known.len() && known[i..] == candidate[i + 1..]
    } else {
        false
    }
}

/// A known predefined name whose segments appear as
/// a subsequence with another segment interleaved
/// between them (proof195), in any segment order,
/// with one segment one edit away (proof196), two
/// segments one edit away each (proof197), or
/// three (proof198): `gbk2k-custom-h`,
/// `gbk2x-custom-h`, `gbk2x-custom-x`,
/// `wp-custom-symbo`, `symbo-custom-wp`,
/// `b5-custom-hkscs-h`, `b5pc-custom-h`,
/// `gbx-custom-eux-x`. Only distinctive names (at
/// least two segments, at least five squashed
/// characters, proof197) count exactly, and a
/// four-character name counts with a segment one
/// edit away (proof198: `eux-custom-h`,
/// `euc-custom-x`), and so does a three-character
/// name (proof199: `79-custom-h`, `78-custom-x`),
/// so the exact `euc-custom-h` and `78-custom-h`
/// pins keep: those names alone are the ordinary
/// custom writing-mode shape, and no distinctive
/// or edited name is interleaved there. Segment
/// matches are taken over every confusable reading
/// of the segment (proof200): one edited segment
/// may spell its pair literally (`83vv`, one edit
/// from `83pv`) while another only matches under
/// its pair reading (`rkscl` reading `rksd`, one
/// edit from `rksj`), a mixed spelling no single
/// whole-name confusable variant spells. A known
/// segment buried mid-segment with a custom tail
/// after it, or a custom prefix before it, counts
/// too (proof203: `90mscustom-rksj-h`,
/// `acme90ms-rksjcustom-h`): the extra material
/// inside the segment is the gap, where it falls
/// between claim pieces. Only a known segment of
/// four or more characters with at least three
/// characters of extra material counts, so the
/// `identityish-h` and `symbolic-wp` pins keep:
/// `ish` is the exact lenient continuation the
/// former spells, and `ic` is under the extra-
/// material bound. A contiguous run is the
/// permuted-segment check's claim, not this one's. The search is a subset DP
/// over the known name's segments (at most three):
/// state is the matched-segment mask, how many of
/// the two edits are spent, and whether a gap has
/// opened
/// inside the span, keeping only the earliest last
/// position per state, which dominates any later
/// one (the edit count is part of the state, so an
/// exact four-character path never masks an edited
/// one). Segment-to-known-segment matches are cached
/// by distinct segment, so a hostile many-segment
/// name costs one match computation per distinct
/// segment against the known-segment vocabulary.
fn interleaved_segment_predefined_name(canonical: &str) -> bool {
    let segments: Vec<&str> = canonical.split('-').collect();
    if segments.len() < 2 {
        return false;
    }
    let eligible: Vec<(Vec<&str>, usize)> = KNOWN_PREDEFINED_CMAP_NAMES
        .iter()
        .copied()
        .chain(["identity-h", "identity-v"])
        // The Adobe family bases too (proof204): a
        // family segment no known name carries as a
        // segment (`cns1`, `gb1`) buried mid-segment
        // completes the family claim its other piece
        // spells.
        .chain([
            "adobe-cns1",
            "adobe-gb1",
            "adobe-japan1",
            "adobe-korea1",
            "adobe-identity",
        ])
        .map(|known| {
            let known_segments: Vec<&str> = known.split('-').collect();
            let squashed_len = known_segments.iter().map(|segment| segment.len()).sum();
            (known_segments, squashed_len)
        })
        .filter(|(known_segments, squashed_len)| known_segments.len() >= 2 && *squashed_len >= 3)
        .collect();
    // The known-segment vocabulary, and each distinct
    // candidate segment's exact/near matches in it.
    let mut vocabulary: Vec<&str> = Vec::new();
    for (known_segments, _) in &eligible {
        for segment in known_segments {
            if !vocabulary.contains(segment) {
                vocabulary.push(segment);
            }
        }
    }
    // Sorted by length, so a candidate segment is
    // only compared against the vocabulary segments
    // an exact or one-edit match could spell
    // (proof199 perf bound).
    vocabulary.sort_by_key(|segment| segment.len());
    // Vocabulary segments that count buried inside a
    // longer segment (proof203 four or more
    // characters, proof204 two or three too, and a
    // writing-mode letter at a segment end), with
    // their masks, so a reading missing a segment's
    // characters is not scanned for it.
    let substring_vocabulary: Vec<(&str, u64)> = vocabulary
        .iter()
        .copied()
        .filter(|segment| segment.len() >= 2)
        .map(|segment| (segment, alnum_mask(segment)))
        .collect();
    // A match is a known segment, whether it is
    // edited, whether extra material inside the
    // candidate segment opens a gap before or after
    // the piece (proof203), and -- when the reading
    // carrying it spells a further piece in the same
    // segment (proof204) -- which reading it is and
    // the piece's span in it, so two pieces at one
    // segment position combine only when one reading
    // spells both, in non-overlapping spans.
    type SegmentMatch<'a> = (&'a str, bool, bool, bool, Option<usize>, (usize, usize));
    let mut match_cache: std::collections::HashMap<&str, Vec<SegmentMatch>> =
        std::collections::HashMap::new();
    let mut readings_work: usize = 0;
    let mut segment_matches: Vec<Vec<SegmentMatch>> = Vec::with_capacity(segments.len());
    for segment in &segments {
        if !match_cache.contains_key(segment) {
            let matches = {
                // Every confusable reading of the
                // segment (proof200 mixed readings),
                // however long the segment is (proof203:
                // a long segment can carry a claim piece
                // mid-segment, where proof202 generated
                // no readings for it here); an exact
                // reading dominates an edited one for
                // the same known segment. A segment past
                // the readings budget, or distinct
                // segments multiplying readings past the
                // work budget -- charged by the segment
                // length each reading is checked over
                // (proof204) -- fails closed (proof202).
                let Some(readings) = confusable_segment_readings(segment) else {
                    return true;
                };
                readings_work =
                    readings_work.saturating_add(readings.len().saturating_mul(segment.len()));
                if readings_work > 524_288 {
                    return true;
                }
                let mut matches: Vec<SegmentMatch> = Vec::new();
                for (reading_index, reading) in readings.iter().enumerate() {
                    // The pieces this reading spells
                    // buried inside it, before they are
                    // merged into the segment's matches:
                    // whether the reading spells more
                    // than one distinct piece decides if
                    // their spans are kept (proof204).
                    let mut buried: Vec<SegmentMatch> = Vec::new();
                    let reading_mask = alnum_mask(reading);
                    for (known_segment, known_mask) in &substring_vocabulary {
                        if reading.len() <= known_segment.len() {
                            continue;
                        }
                        for (offset, _) in if known_mask & !reading_mask == 0 {
                            reading.match_indices(known_segment).collect::<Vec<_>>()
                        } else {
                            Vec::new()
                        } {
                            let tail = &reading[offset + known_segment.len()..];
                            // The exact lenient
                            // continuations the pins spell
                            // are no custom tail
                            // (proof203 `identityish`,
                            // proof204 `symbolic`): a
                            // shorter extra tail, or any
                            // other, is the gap.
                            if (*known_segment == "identity" && matches!(tail, "ish" | "ishh"))
                                || (*known_segment == "symbol" && tail == "ic")
                            {
                                continue;
                            }
                            let extra = reading.len() - known_segment.len();
                            // A two-character piece needs
                            // a word of extra material
                            // around it, so a short custom
                            // segment merely containing it
                            // is no gap (proof204).
                            if known_segment.len() == 2 && extra < 3 {
                                continue;
                            }
                            buried.push((
                                known_segment,
                                true,
                                offset > 0,
                                !tail.is_empty(),
                                Some(reading_index),
                                (offset, offset + known_segment.len()),
                            ));
                        }
                    }
                    // A writing-mode letter at a segment
                    // end with a word of extra material
                    // before or after it (proof204:
                    // `b5pccustomh`, `hcustom` before
                    // its other piece), so a segment
                    // spelling two pieces, the mode
                    // letter one of them, combines.
                    if reading.len() >= 4 {
                        for (offset, mode) in [
                            (0, &reading[..1]),
                            (reading.len() - 1, &reading[reading.len() - 1..]),
                        ] {
                            if matches!(mode, "h" | "v") {
                                buried.push((
                                    if mode == "h" { "h" } else { "v" },
                                    true,
                                    offset > 0,
                                    offset == 0,
                                    Some(reading_index),
                                    (offset, offset + 1),
                                ));
                            }
                        }
                    }
                    // The exact pieces this reading
                    // spells, whose spans cover the extra
                    // material around an edited piece in
                    // a whole segment of claim pieces
                    // (proof205 `gbeuxh`: the extra
                    // material around `eux` is the `gb`
                    // and `h` pieces, not a custom word,
                    // so the custom-word extra bound
                    // does not apply to it).
                    // Coverage can only matter where the
                    // extra material could fall short of
                    // its bound, a short reading; a
                    // longer reading's extra material
                    // always meets it (proof205 perf).
                    let exact_spans: Vec<(usize, usize)> = if reading.len() < 13 {
                        buried.iter().map(|(_, _, _, _, _, span)| *span).collect()
                    } else {
                        Vec::new()
                    };
                    for (known_segment, known_mask) in &substring_vocabulary {
                        if reading.len() <= known_segment.len() {
                            continue;
                        }
                        // A piece one edit away buried
                        // mid-segment (proof204), where
                        // the reading spells no exact
                        // occurrence of the segment: a
                        // shifted window of an exact
                        // occurrence (`dentit` in
                        // `identityish`, `symbo` in
                        // `symbolic`) is that occurrence
                        // and its lenient tail, not a
                        // further edited piece. The extra
                        // material around an edited piece
                        // is a custom word, scaled by the
                        // piece length, so a short custom
                        // segment merely containing a
                        // near window (`cus` in `custom`,
                        // `symbo` in `symbolic`) is no
                        // piece.
                        if known_segment.len() >= 3
                            // An edited piece in a segment
                            // past thirty-two characters
                            // counts too (proof205: it was
                            // counted only in a shorter
                            // segment, so a piece buried
                            // with a long custom head and
                            // tail escaped), except a
                            // three-character piece spelled
                            // by an adjacent transposition
                            // there: that window is a near
                            // window of the segment's custom
                            // words (`ecu` in a repeated
                            // `acmecustomextra`), not a
                            // claim piece, and the long
                            // custom segment spelling it
                            // keeps. A deletion window
                            // shorter than the piece there
                            // is likewise a near window of
                            // its custom words (`ec` for
                            // `euc` in `acmecustom`), so an
                            // edited piece so buried spells
                            // the piece's full length.
                            && (known_mask & !reading_mask).count_ones() <= 1
                            && !reading.contains(known_segment)
                        {
                            for window in known_segment.len() - 1..=known_segment.len() + 1 {
                                if window == 0 || window >= reading.len() {
                                    continue;
                                }
                                for offset in 0..=reading.len() - window {
                                    let extra = reading.len() - window;
                                    let extra_min = match known_segment.len() {
                                        3 => 6,
                                        4 => 2,
                                        _ => 4,
                                    };
                                    let piece = &reading[offset..offset + window];
                                    let transposed = reading.len() > 32
                                        && known_segment.len() == 3
                                        && window == 3
                                        && ((piece.as_bytes()[0] == known_segment.as_bytes()[1]
                                            && piece.as_bytes()[1] == known_segment.as_bytes()[0]
                                            && piece.as_bytes()[2] == known_segment.as_bytes()[2])
                                            || (piece.as_bytes()[0]
                                                == known_segment.as_bytes()[0]
                                                && piece.as_bytes()[1]
                                                    == known_segment.as_bytes()[2]
                                                && piece.as_bytes()[2]
                                                    == known_segment.as_bytes()[1]));
                                    if !(reading.len() > 32 && window < known_segment.len())
                                        && !transposed
                                        && (extra >= extra_min
                                            || (0..reading.len()).all(|index| {
                                                (offset..offset + window).contains(&index)
                                                    || exact_spans.iter().any(|span| {
                                                        span.0 <= index && index < span.1
                                                    })
                                            }))
                                        && edit_distance_one(piece, known_segment)
                                    {
                                        buried.push((
                                            known_segment,
                                            true,
                                            offset > 0,
                                            offset + window < reading.len(),
                                            Some(reading_index),
                                            (offset, offset + window),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    let distinct_pieces: std::collections::HashSet<&str> =
                        buried.iter().map(|(known, ..)| *known).collect();
                    let keep_spans = distinct_pieces.len() >= 2;
                    for (known_segment, edited, prefix_gap, tail_gap, _, span) in buried {
                        let entry = (
                            known_segment,
                            edited,
                            prefix_gap,
                            tail_gap,
                            keep_spans.then_some(reading_index),
                            span,
                        );
                        match matches.iter_mut().find(|existing| {
                            existing.0 == entry.0
                                && existing.4 == entry.4
                                && (entry.4.is_none() || existing.5 == entry.5)
                        }) {
                            Some((_, known_edited, known_prefix, known_tail, _, _)) => {
                                *known_edited &= edited;
                                *known_prefix |= prefix_gap;
                                *known_tail |= tail_gap;
                            }
                            None => matches.push(entry),
                        }
                    }
                    let start = vocabulary.partition_point(|known| known.len() + 1 < reading.len());
                    let end = vocabulary.partition_point(|known| known.len() <= reading.len() + 1);
                    for known_segment in &vocabulary[start..end] {
                        let edited = if reading == *known_segment {
                            false
                        } else if reading.len().abs_diff(known_segment.len()) <= 1
                            // The writing-mode letters are
                            // exact siblings, not edits of
                            // each other: `euc-custom-h`
                            // is the exact pin, not an
                            // edited `euc-v` interleaving
                            // (proof198).
                            && !(matches!(reading.as_str(), "h" | "v")
                                && matches!(*known_segment, "h" | "v"))
                            && edit_distance_one(reading, known_segment)
                        {
                            true
                        } else {
                            continue;
                        };
                        match matches.iter_mut().find(|(known, _, _, _, reading_id, _)| {
                            known == known_segment && reading_id.is_none()
                        }) {
                            Some((_, known_edited, _, _, _, _)) => *known_edited &= edited,
                            None => matches.push((
                                known_segment,
                                edited,
                                false,
                                false,
                                None,
                                (0, reading.len()),
                            )),
                        }
                    }
                }
                matches
            };
            match_cache.insert(segment, matches);
        }
        segment_matches.push(match_cache[segment].clone());
    }
    // The known segments some candidate segment
    // matches at all (proof199 perf bound): a known
    // name with an unmatched segment cannot be
    // interleaved here, so its positions are not
    // scanned -- a hostile many-distinct-segment
    // name matching no vocabulary segment costs one
    // match computation per distinct segment, not
    // one position scan per known name.
    let matched_vocabulary: std::collections::HashSet<&str> = match_cache
        .values()
        .flat_map(|matches| {
            matches
                .iter()
                .map(|(known_segment, _, _, _, _, _)| *known_segment)
        })
        .collect();
    eligible.iter().any(|(known_segments, squashed_len)| {
        if known_segments
            .iter()
            .any(|segment| !matched_vocabulary.contains(segment))
        {
            return false;
        }
        // Relevant positions: candidate segments that
        // match a known segment exactly or one edit
        // away, with the known indices they match,
        // ordered by segment position and piece span
        // so pieces in one segment combine in span
        // order (proof204).
        let mut relevant: Vec<(
            usize,
            usize,
            bool,
            bool,
            bool,
            Option<usize>,
            (usize, usize),
        )> = Vec::new();
        let mut matched_counts = vec![0usize; known_segments.len()];
        for (position, matches) in segment_matches.iter().enumerate() {
            for (known_segment, edited, prefix_gap, tail_gap, reading_id, span) in matches {
                for (index, candidate) in known_segments.iter().enumerate() {
                    if candidate == known_segment {
                        relevant.push((
                            position,
                            index,
                            *edited,
                            *prefix_gap,
                            *tail_gap,
                            *reading_id,
                            *span,
                        ));
                        matched_counts[index] += 1;
                    }
                }
            }
        }
        if matched_counts.iter().any(|count| *count == 0) {
            return false;
        }
        relevant.sort_by_key(|(position, _, _, _, _, _, span)| (*position, span.0, span.1));
        let full_mask = (1usize << known_segments.len()) - 1;
        // State (mask, edits spent, gap opened) -> the
        // frontier of last matched pieces reaching it:
        // the earliest position, which dominates any
        // later one across segments, and the pieces at
        // the latest position, which a further piece
        // in that same segment may still combine with
        // (proof204; the edit count is part of the
        // state, so an exact four-character path never
        // masks an edited one).
        type Frontier = Vec<(usize, Option<usize>, (usize, usize))>;
        let mut states: Vec<Frontier> = vec![Vec::new(); (full_mask + 1) * 8];
        let state_index =
            |mask: usize, edits: usize, gap: bool| (mask * 4 + edits) * 2 + usize::from(gap);
        fn insert_state(
            states: &mut [Vec<(usize, Option<usize>, (usize, usize))>],
            slot: usize,
            entry: (usize, Option<usize>, (usize, usize)),
        ) {
            let frontier = &mut states[slot];
            if frontier.contains(&entry) {
                return;
            }
            frontier.push(entry);
            let earliest = frontier
                .iter()
                .map(|(position, ..)| *position)
                .min()
                .unwrap();
            let latest = frontier
                .iter()
                .map(|(position, ..)| *position)
                .max()
                .unwrap();
            let mut kept_earliest = false;
            frontier.retain(|(position, ..)| {
                if *position == latest {
                    true
                } else if *position == earliest && !kept_earliest {
                    kept_earliest = true;
                    true
                } else {
                    false
                }
            });
        }
        for (position, index, edited, prefix_gap, tail_gap, reading_id, span) in &relevant {
            let mask = 1usize << index;
            // Extra material after this piece is a
            // gap once a further piece follows it;
            // extra material before the first piece
            // is outside the span (proof203).
            insert_state(
                &mut states,
                state_index(mask, usize::from(*edited), *tail_gap),
                (*position, *reading_id, *span),
            );
            for prev_mask in 1..=full_mask {
                if prev_mask & mask != 0 {
                    continue;
                }
                for prev_edits in 0..=3usize {
                    let new_edits = prev_edits + usize::from(*edited);
                    if new_edits > 3 {
                        continue;
                    }
                    for prev_gap in [false, true] {
                        let frontier = states[state_index(prev_mask, prev_edits, prev_gap)].clone();
                        for (last, last_reading, last_span) in frontier {
                            let new_gap = if last == *position {
                                // Two pieces in one segment
                                // combine only in one
                                // reading, in
                                // non-overlapping spans,
                                // and the custom material
                                // between them is the gap
                                // (proof204).
                                if last_reading.is_none()
                                    || last_reading != *reading_id
                                    || (last_span.0 < span.1 && span.0 < last_span.1)
                                {
                                    continue;
                                }
                                let between = if last_span.1 <= span.0 {
                                    span.0 - last_span.1
                                } else {
                                    last_span.0 - span.1
                                };
                                prev_gap || between > 0
                            } else if last < *position {
                                prev_gap || last + 1 < *position || *prefix_gap
                            } else {
                                continue;
                            };
                            let new_mask = prev_mask | mask;
                            if new_mask == full_mask
                                && new_gap
                                && (*squashed_len >= 5 || new_edits >= 1)
                            {
                                return true;
                            }
                            insert_state(
                                &mut states,
                                state_index(new_mask, new_edits, new_gap || *tail_gap),
                                (*position, *reading_id, *span),
                            );
                        }
                    }
                }
            }
        }
        false
    })
}

/// A canonicalised name whose contiguous segment
/// run, reversed or rotated, is exactly a known
/// predefined name (or its suffix variant):
/// `h-identity`, `6-japan1-adobe`, `japan1-6-adobe`,
/// a reordered run behind custom segments. Exact
/// only -- no trailing-segment stripping, so an
/// ordinary custom `-h`/`-v` suffix moved to the
/// front claims nothing by itself.
fn reversed_segment_predefined_name(canonical: &str) -> bool {
    let segments: Vec<&str> = canonical.split('-').collect();
    // Candidate verdicts are memoised (proof197
    // many-segment perf bound), as in the permuted
    // check.
    let mut candidate_cache: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    for start in 0..segments.len() {
        let (mut run_mask, mut run_letters) = (0u64, 0u32);
        for end in start + 1..=segments.len().min(start + 6) {
            let segment = segments[end - 1];
            run_mask |= alnum_mask(segment) & !0x3ff;
            run_letters += segment.bytes().filter(|b| b.is_ascii_alphabetic()).count() as u32;
            if end - start < 2 || !reordered_run_possible(run_mask, run_letters) {
                continue;
            }
            let run = &segments[start..end];
            let mut candidates: Vec<Vec<&str>> = vec![run.iter().rev().copied().collect()];
            for shift in 1..run.len() {
                candidates.push(
                    run[shift..]
                        .iter()
                        .chain(run[..shift].iter())
                        .copied()
                        .collect(),
                );
            }
            for candidate in candidates {
                let candidate = candidate.join("-");
                let claimed = *candidate_cache
                    .entry(candidate.clone())
                    .or_insert_with(|| reordered_predefined_candidate(&candidate));
                if claimed {
                    return true;
                }
            }
        }
    }
    false
}

fn predefined_canonical_name(canonical: &str) -> bool {
    if predefined_name_variant(canonical) {
        return true;
    }
    // A known name as a contiguous run of segments
    // behind (or before) custom segments:
    // `acme-identity-h`, `acme-roman-h`. A lone `h`/`v`
    // segment is the ordinary custom-name writing-mode
    // suffix, never a predefined claim by itself.
    // A multi-segment run past 32 characters is not
    // built (proof197 many-segment perf bound): a
    // variant claim on such a run strips trailing
    // segments to a known name (at most 18
    // characters), a family base, or an Identity
    // continuation, each of which a shorter run from
    // the same start already claims, so bounding the
    // run loses no claim and keeps a hostile
    // many-segment name linear here. A single
    // segment is always checked whole.
    let segments: Vec<&str> = canonical.split('-').collect();
    for start in 0..segments.len() {
        let mut joined = String::new();
        for segment in &segments[start..] {
            if !joined.is_empty() {
                if joined.len() + 1 + segment.len() > 32 {
                    break;
                }
                joined.push('-');
            }
            joined.push_str(segment);
            if joined != "h" && joined != "v" && predefined_name_variant(&joined) {
                return true;
            }
        }
    }
    // The squashed shape: separators moved inside a
    // segment or omitted altogether spell the same
    // name (`uni-gb-ucs2-h`, `unigbucs2h`,
    // `i-dentity-h`), and a distinctive known name
    // concatenated behind a prefix (`acmeidentityh`)
    // still claims its table. Short known names are
    // not substring-matched: `roman` inside `romance`
    // is a longer segment, not a claim.
    let squashed: String = canonical.chars().filter(|c| *c != '-').collect();
    if squashed_predefined_cmap_name(&squashed)
        || squashed.contains("identityh")
        || squashed.contains("identityv")
        // The reversed-segment squashed shape
        // (`hidentity`, `hucs2unigb`, proof191).
        || squashed.contains("hidentity")
        || squashed.contains("videntity")
    {
        return true;
    }
    let present_mask = alnum_mask(&squashed);
    KNOWN_PREDEFINED_CMAP_NAMES.iter().any(|known| {
        // An exact squashed substring spells every
        // distinct character of the known name
        // (proof199 perf bound).
        if alnum_mask(known) & !present_mask != 0 {
            return false;
        }
        let known_squashed: String = known.chars().filter(|c| *c != '-').collect();
        // A distinctive known name squashed, or its
        // segments reversed then squashed
        // (`japan1adobe`, `hucs2unigb`), concatenated
        // behind a prefix still claims its table.
        let reversed_squashed: String = known
            .split('-')
            .rev()
            .collect::<Vec<_>>()
            .join("")
            .chars()
            .filter(|c| *c != '-')
            .collect();
        (known_squashed.len() >= 7
            || (known_squashed.len() == 6 && (known.ends_with("-h") || known.ends_with("-v"))))
            && (squashed.contains(&known_squashed) || squashed.contains(&reversed_squashed))
    })
}

/// A canonicalised candidate, then the candidate with
/// trailing name segments stripped (`identity-h-0`
/// and `roman-custom` still claim the known table),
/// each also as a suffix variant: trailing digits
/// (`roman2`, `h2`), or one trailing letter then
/// digits (`hankakux`).
fn predefined_name_variant(candidate: &str) -> bool {
    let mut candidate = candidate;
    loop {
        if known_predefined_cmap_name(candidate) {
            return true;
        }
        let trimmed = candidate.trim_end_matches(|c: char| c.is_ascii_digit());
        if known_predefined_cmap_name(trimmed) {
            return true;
        }
        if let Some(stripped) = trimmed.strip_suffix(|c: char| c.is_ascii_alphabetic()) {
            if known_predefined_cmap_name(stripped.trim_end_matches(|c: char| c.is_ascii_digit())) {
                return true;
            }
        }
        match candidate.rfind('-') {
            Some(idx) if idx > 0 => candidate = &candidate[..idx],
            _ => return false,
        }
    }
}

/// A separator-free name that is exactly a known
/// predefined name squashed, an Identity continuation,
/// or a family shape squashed (`adobejapan16`,
/// `unigbutf32h`), each also as a suffix variant.
fn squashed_predefined_cmap_name(squashed: &str) -> bool {
    let exact = |candidate: &str| {
        candidate == "identity"
            || candidate.starts_with("identityh")
            || candidate.starts_with("identityv")
            || matches!(
                candidate,
                "unicns" | "unigb" | "unijis" | "unijis2004" | "uniks"
            )
            || (candidate.len() <= 16 && {
                // Known names squashed and segment-
                // reversed squashed (`heuc`,
                // `hucs2unigb`, proof191), built once
                // (proof198 many-distinct-segment perf
                // bound): comparing whole strings
                // rejects on length first, where the
                // character-iterator form rescanned
                // every known name per candidate.
                static SQUASHED: std::sync::OnceLock<Vec<String>> =
                    std::sync::OnceLock::new();
                let squashed_known = SQUASHED.get_or_init(|| {
                    let mut squashed: Vec<String> = KNOWN_PREDEFINED_CMAP_NAMES
                        .iter()
                        .flat_map(|known| {
                            [
                                known.chars().filter(|c| *c != '-').collect::<String>(),
                                known
                                    .split('-')
                                    .rev()
                                    .flat_map(|segment| segment.chars())
                                    .collect::<String>(),
                            ]
                        })
                        .collect();
                    squashed.sort_unstable();
                    squashed.dedup();
                    squashed
                });
                squashed_known
                    .binary_search_by(|known| known.as_str().cmp(candidate))
                    .is_ok()
            })
            || matches!(candidate, "hidentity" | "videntity")
            // Adobe-<collection>-<supplement> squashed:
            // the supplement is the trailing digits.
            || [
                "adobecns1",
                "adobegb1",
                "adobejapan1",
                "adobekorea1",
                "adobeidentity",
            ]
            .iter()
            .any(|prefix| {
                candidate
                    .strip_prefix(prefix)
                    .is_some_and(|rest| {
                        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
                    })
            })
            // Uni<collection>-<encoding> squashed: a
            // known encoding follows the collection.
            || ["unicns", "unigb", "unijis2004", "unijis", "uniks"]
                .iter()
                .any(|prefix| {
                    candidate.strip_prefix(prefix).is_some_and(|rest| {
                        ["ucs2", "utf8", "utf16", "utf32"]
                            .iter()
                            .any(|encoding| rest.starts_with(encoding))
                    })
                })
    };
    if exact(squashed) {
        return true;
    }
    let trimmed = squashed.trim_end_matches(|c: char| c.is_ascii_digit());
    if exact(trimmed) {
        return true;
    }
    match trimmed.strip_suffix(|c: char| c.is_ascii_alphabetic()) {
        Some(stripped) => exact(stripped.trim_end_matches(|c: char| c.is_ascii_digit())),
        None => false,
    }
}

/// The known predefined names in canonical form, kept
/// as a table so the squashed (separator-free) shape
/// can be compared against the same names (proof190).
const KNOWN_PREDEFINED_CMAP_NAMES: &[&str] = &[
    "adobe-cns1",
    "adobe-gb1",
    "adobe-japan1",
    "adobe-korea1",
    "adobe-identity",
    "b5pc-h",
    "b5pc-v",
    "cns-euc-h",
    "cns-euc-v",
    "eten-b5-h",
    "eten-b5-v",
    "etenms-b5-h",
    "etenms-b5-v",
    "hkdla-b5-h",
    "hkdla-b5-v",
    "hkdlb-b5-h",
    "hkdlb-b5-v",
    "hkgccs-b5-h",
    "hkgccs-b5-v",
    "hkm314-b5-h",
    "hkm314-b5-v",
    "hkm471-b5-h",
    "hkm471-b5-v",
    "hkscs-b5-h",
    "hkscs-b5-v",
    "unicns-ucs2-h",
    "unicns-ucs2-v",
    "unicns-utf8-h",
    "unicns-utf8-v",
    "unicns-utf16-h",
    "unicns-utf16-v",
    "unicns-utf32-h",
    "unicns-utf32-v",
    "gb-euc-h",
    "gb-euc-v",
    "gbpc-euc-h",
    "gbpc-euc-v",
    "gbk-euc-h",
    "gbk-euc-v",
    "gbkp-euc-h",
    "gbkp-euc-v",
    "gbt-euc-h",
    "gbt-euc-v",
    "gbtpc-euc-h",
    "gbtpc-euc-v",
    "gbk2k-h",
    "gbk2k-v",
    "unigb-ucs2-h",
    "unigb-ucs2-v",
    "unigb-utf8-h",
    "unigb-utf8-v",
    "unigb-utf16-h",
    "unigb-utf16-v",
    "unigb-utf32-h",
    "unigb-utf32-v",
    "h",
    "v",
    "78-euc-h",
    "78-euc-v",
    "78-h",
    "78-v",
    "78-rksj-h",
    "78-rksj-v",
    "78ms-rksj-h",
    "78ms-rksj-v",
    "83pv-rksj-h",
    "90ms-rksj-h",
    "90ms-rksj-v",
    "90msp-rksj-h",
    "90msp-rksj-v",
    "90pv-rksj-h",
    "90pv-rksj-v",
    "add-rksj-h",
    "add-rksj-v",
    "euc-h",
    "euc-v",
    "ext-rksj-h",
    "ext-rksj-v",
    "hankaku",
    "hiragana",
    "katakana",
    "roman",
    "wp-symbol",
    "unijis-ucs2-h",
    "unijis-ucs2-v",
    "unijis-utf8-h",
    "unijis-utf8-v",
    "unijis-utf16-h",
    "unijis-utf16-v",
    "unijis-utf32-h",
    "unijis-utf32-v",
    "unijis2004-utf8-h",
    "unijis2004-utf8-v",
    "unijis2004-utf16-h",
    "unijis2004-utf16-v",
    "unijis2004-utf32-h",
    "unijis2004-utf32-v",
    "ksc-euc-h",
    "ksc-euc-v",
    "ksc-h",
    "ksc-v",
    "ksc-johab-h",
    "ksc-johab-v",
    "kscms-uhc-h",
    "kscms-uhc-v",
    "kscms-uhc-hw-h",
    "kscms-uhc-hw-v",
    "kscpc-euc-h",
    "kscpc-euc-v",
    "uniks-ucs2-h",
    "uniks-ucs2-v",
    "uniks-utf8-h",
    "uniks-utf8-v",
    "uniks-utf16-h",
    "uniks-utf16-v",
    "uniks-utf32-h",
    "uniks-utf32-v",
];

/// A canonicalised name that is exactly a known
/// predefined (or Identity) CMap name, or a member of
/// a known family shape.
fn known_predefined_cmap_name(canonical: &str) -> bool {
    // The Identity identities and their continuations
    // (`identity-hx`, `identity-horizontal`): a stream
    // cannot be verified as the identity table.
    if canonical == "identity"
        || canonical.starts_with("identity-h")
        || canonical.starts_with("identity-v")
        || matches!(
            canonical,
            "unicns" | "unigb" | "unijis" | "unijis2004" | "uniks"
        )
    {
        return true;
    }
    // Family shapes: adobe-japan1-6, adobe-identity-0,
    // unigb-utf32-h and kin.
    for prefix in [
        "adobe-cns1-",
        "adobe-gb1-",
        "adobe-japan1-",
        "adobe-korea1-",
        "adobe-identity-",
        "unicns-",
        "unigb-",
        "unijis-",
        "unijis2004-",
        "uniks-",
    ] {
        if let Some(rest) = canonical.strip_prefix(prefix) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return true;
            }
        }
    }
    canonical.len() <= 18 && {
        // The known-name set, built once (proof198
        // many-distinct-segment perf bound).
        static KNOWN: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
        KNOWN
            .get_or_init(|| {
                let mut known: Vec<&'static str> =
                    KNOWN_PREDEFINED_CMAP_NAMES.iter().copied().collect();
                known.sort_unstable();
                known
            })
            .binary_search(&canonical)
            .is_ok()
    }
}

/// A decoded Encoding CMap: written code (keyed by
/// length, see `ONE_BYTE_CODE_BASE`) -> CID, the codes
/// poisoned by malformed/differing-duplicate/past-count
/// entries, the declared codespace, and the
/// CIDSystemInfo, WMode and CMapName the CMap content
/// declares, if any.
struct EncodingCmap {
    map: HashMap<u64, u32>,
    poisoned: HashSet<u64>,
    codespace: Vec<(u64, u64)>,
    system_info: Option<(String, String, i64)>,
    wmode: Option<i64>,
    name: Option<String>,
}

/// Parse an Encoding CMap stream in the bounded grammar
/// this renderer carries (proof186, 1-byte/mixed
/// codespaces and WMode 1 proof187, 3/4-byte codespaces
/// proof188), with the same
/// discipline as the ToUnicode parser (proof178/179):
/// the count prefix is section grammar (`n begincidchar`)
/// -- a missing/malformed count, an unterminated or
/// short section, a bfchar/bfrange (unicode) section, a
/// `usecmap` inheritance, a `/WMode` other than 0/1 or
/// claimed differing, a differing `/CMapName` claim, a
/// non-1 `/CMapType`, an identity claim without its
/// `def` or after `endcmap`, or a missing
/// begincmap/endcmap frame makes the whole map unusable
/// (`None`), never a partial decode. 1- to 4-byte and
/// mixed codespaces are carried; a 5+-byte code, a
/// range whose bounds differ in length, a
/// prefix-ambiguous codespace set (a shorter code that
/// is also the prefix of a longer code, so splitting
/// would be a guess), or a map whose retained
/// mapped/poisoned codes would pass the entry cap (a
/// partial map whose remainder fell through to .notdef
/// would be fabrication) is unusable whole. Entries past the declared count
/// mint nothing and claim their code; malformed
/// destinations and differing duplicates poison only
/// their claimed code(s); an unidentifiable source code
/// claims an unknown code, so the whole map is
/// unusable. `beginnotdefchar`/`beginnotdefrange` are
/// exact mapping claims for their codes (an overlap
/// with a differing cidchar/cidrange claim poisons the
/// code); unmapped in-codespace codes fall through to
/// .notdef (CID 0) at lookup. A content-free map (no
/// codespace, or no surviving mapping) mints nothing.
/// Name `#xx` escapes are decoded before identity is
/// compared (proof190); a malformed escape is an
/// unreadable name claim and makes the map unusable.
fn parse_encoding_cmap(data: &[u8]) -> Option<EncodingCmap> {
    #[derive(Clone, Debug, PartialEq)]
    enum Tok {
        /// Decoded hex bytes; `None` is malformed/oversize.
        Hex(Option<Vec<u8>>),
        /// Literal-string bytes; `None` is oversize.
        Str(Option<Vec<u8>>),
        Word(String),
        OpenDict,
        CloseDict,
        OpenArray,
        CloseArray,
    }
    const MAX_TOKENS: usize = 1_200_000;

    let mut toks: Vec<Tok> = Vec::new();
    let mut malformed_name = false;
    let mut i = 0;
    while i < data.len() && toks.len() < MAX_TOKENS {
        match data[i] {
            b'%' => {
                while i < data.len() && !matches!(data[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            b'<' if data.get(i + 1) == Some(&b'<') => {
                toks.push(Tok::OpenDict);
                i += 2;
            }
            b'>' if data.get(i + 1) == Some(&b'>') => {
                toks.push(Tok::CloseDict);
                i += 2;
            }
            b'<' => {
                let close = data[i..].iter().position(|&c| c == b'>').map(|e| i + e);
                let end = close.unwrap_or(data.len());
                let raw = &data[i + 1..end];
                let digits = raw.iter().filter(|b| b.is_ascii_hexdigit()).count();
                let junk = !raw.iter().all(|b| b.is_ascii_hexdigit() || is_ws(*b));
                toks.push(Tok::Hex(if close.is_none() || junk || digits > 16 {
                    None
                } else {
                    // Odd digit count pads a trailing zero.
                    let mut nibbles = raw
                        .iter()
                        .filter(|b| b.is_ascii_hexdigit())
                        .map(|b| (*b as char).to_digit(16).unwrap_or(0) as u8);
                    let mut bytes = Vec::with_capacity(digits.div_ceil(2));
                    while let Some(hi) = nibbles.next() {
                        bytes.push(hi * 16 + nibbles.next().unwrap_or(0));
                    }
                    Some(bytes)
                }));
                i = (end + 1).min(data.len());
            }
            b'(' => {
                // Literal string, decoded whole (escapes
                // and nesting) so keywords inside it
                // cannot open a section; the bytes are
                // kept for a CIDSystemInfo claim.
                let mut depth = 1usize;
                let mut bytes: Vec<u8> = Vec::new();
                let mut oversize = false;
                i += 1;
                while i < data.len() && depth > 0 {
                    match data[i] {
                        b'\\' => {
                            i += 1;
                            if i >= data.len() {
                                break;
                            }
                            let esc = match data[i] {
                                b'n' => Some(b'\n'),
                                b'r' => Some(b'\r'),
                                b't' => Some(b'\t'),
                                b'b' => Some(8),
                                b'f' => Some(12),
                                b'(' | b')' | b'\\' => Some(data[i]),
                                b'\n' => None,
                                b'\r' => {
                                    if data.get(i + 1) == Some(&b'\n') {
                                        i += 1;
                                    }
                                    None
                                }
                                b'0'..=b'7' => {
                                    let mut v = (data[i] - b'0') as u32;
                                    for _ in 0..2 {
                                        match data.get(i + 1) {
                                            Some(&c) if (b'0'..=b'7').contains(&c) => {
                                                v = v * 8 + (c - b'0') as u32;
                                                i += 1;
                                            }
                                            _ => break,
                                        }
                                    }
                                    Some((v & 0xFF) as u8)
                                }
                                c => Some(c),
                            };
                            if let Some(b) = esc {
                                if bytes.len() < 1024 {
                                    bytes.push(b);
                                } else {
                                    oversize = true;
                                }
                            }
                            i += 1;
                        }
                        b'(' => {
                            depth += 1;
                            if bytes.len() < 1024 {
                                bytes.push(b'(');
                            } else {
                                oversize = true;
                            }
                            i += 1;
                        }
                        b')' => {
                            depth -= 1;
                            if depth > 0 {
                                if bytes.len() < 1024 {
                                    bytes.push(b')');
                                } else {
                                    oversize = true;
                                }
                            }
                            i += 1;
                        }
                        c => {
                            if bytes.len() < 1024 {
                                bytes.push(c);
                            } else {
                                oversize = true;
                            }
                            i += 1;
                        }
                    }
                }
                toks.push(Tok::Str((!oversize && depth == 0).then_some(bytes)));
            }
            b'[' => {
                toks.push(Tok::OpenArray);
                i += 1;
            }
            b']' => {
                toks.push(Tok::CloseArray);
                i += 1;
            }
            b if is_ws(b) => i += 1,
            _ => {
                let start = i;
                if data[i] == b'/' {
                    i += 1;
                }
                while i < data.len() && !is_ws(data[i]) && !is_delim(data[i]) {
                    i += 1;
                }
                if start == i {
                    // Stray delimiter byte: a one-byte
                    // word, never a keyword.
                    toks.push(Tok::Word(
                        String::from_utf8_lossy(&data[i..i + 1]).into_owned(),
                    ));
                    i += 1;
                } else if data[start] == b'/' {
                    // A name token, decoded whole
                    // (proof189) with its `#xx` escapes
                    // resolved (proof190): `/Identit#79-H`
                    // and `/W#4Dode` are the identity
                    // claims they spell, agreeing with a
                    // dict spelling of the same name. A
                    // malformed escape is an unreadable
                    // name claim, never a different
                    // custom name.
                    let mut name = vec![b'/'];
                    let mut j = start + 1;
                    while j < i {
                        if data[j] == b'#' {
                            let hex = |k: usize| {
                                data.get(k)
                                    .filter(|_| k < i)
                                    .and_then(|b| (*b as char).to_digit(16))
                            };
                            match (hex(j + 1), hex(j + 2)) {
                                (Some(hi), Some(lo)) => {
                                    name.push((hi * 16 + lo) as u8);
                                    j += 3;
                                }
                                _ => {
                                    malformed_name = true;
                                    name.push(data[j]);
                                    j += 1;
                                }
                            }
                        } else {
                            name.push(data[j]);
                            j += 1;
                        }
                    }
                    toks.push(Tok::Word(String::from_utf8_lossy(&name).into_owned()));
                } else {
                    // The word whole, never truncated
                    // (proof189): a truncated CMapName
                    // claim is a different claim -- its
                    // -H/-V suffix or its differing tail
                    // would fall off the bound.
                    toks.push(Tok::Word(
                        String::from_utf8_lossy(&data[start..i]).into_owned(),
                    ));
                }
            }
        }
    }
    if malformed_name || (toks.len() >= MAX_TOKENS && !cmap_remainder_is_trivia(data, i)) {
        return None;
    }

    // A written code keyed by length (per-length
    // bases); any other length claims an unknown code.
    fn code_of(tok: Option<&Tok>) -> Option<u64> {
        match tok {
            Some(Tok::Hex(Some(bytes))) => written_code_key(bytes),
            _ => None,
        }
    }
    fn count_of(tok: Option<&Tok>) -> Option<u64> {
        match tok {
            Some(Tok::Word(w)) if !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()) => {
                Some(w.bytes().fold(0u64, |v, b| {
                    v.saturating_mul(10).saturating_add((b - b'0') as u64)
                }))
            }
            _ => None,
        }
    }
    // A CID destination: a decimal integer in the 2-byte
    // CID space. Anything else is a malformed claim.
    fn cid_of(tok: Option<&Tok>) -> Option<u32> {
        count_of(tok)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v <= 65_535)
    }

    let mut map: HashMap<u64, u32> = HashMap::new();
    let mut poisoned: HashSet<u64> = HashSet::new();
    let mut codespace: Vec<(u64, u64)> = Vec::new();
    let mut system_info: Option<(String, String, i64)> = None;
    let mut wmode: Option<i64> = None;
    let mut cmap_name: Option<String> = None;
    let mut seen_begin = false;
    let mut seen_end = false;
    // Total range-expansion work bound (overlapping
    // ranges must not each iterate a full codespace).
    let mut expansion_budget = MAX_FONT_ENTRIES * 4;

    // Retained mapped+poisoned codes are capped like
    // every other font table: a claim past the cap makes
    // the whole map unusable (`false`), never a partial
    // map whose unretained codes fall through to
    // .notdef. With 1/2-byte codes the cap is
    // unreachable; 3/4-byte ranges reach it.
    let insert =
        |map: &mut HashMap<u64, u32>, poisoned: &mut HashSet<u64>, code: u64, cid: u32| -> bool {
            if poisoned.contains(&code) {
                return true;
            }
            match map.get(&code) {
                Some(existing) if *existing == cid => true,
                Some(_) => {
                    map.remove(&code);
                    poisoned.insert(code);
                    true
                }
                None => {
                    if map.len() + poisoned.len() >= MAX_FONT_ENTRIES {
                        return false;
                    }
                    map.insert(code, cid);
                    true
                }
            }
        };
    let poison = |map: &mut HashMap<u64, u32>, poisoned: &mut HashSet<u64>, code: u64| -> bool {
        if poisoned.contains(&code) {
            return true;
        }
        if map.remove(&code).is_none() && map.len() + poisoned.len() >= MAX_FONT_ENTRIES {
            return false;
        }
        poisoned.insert(code);
        true
    };

    let mut i = 0;
    while i < toks.len() {
        let word = match &toks[i] {
            Tok::Word(w) => w.clone(),
            _ => {
                i += 1;
                continue;
            }
        };
        match word.as_str() {
            "begincmap" => {
                if seen_begin || seen_end {
                    return None;
                }
                seen_begin = true;
                i += 1;
            }
            "endcmap" => {
                if !seen_begin || seen_end {
                    return None;
                }
                seen_end = true;
                i += 1;
            }
            // Constructs outside the bounded grammar.
            "usecmap" | "beginbfchar" | "beginbfrange" => return None,
            "/WMode" | "/CMapType" => {
                // Code-to-CID only (CMapType 1); WMode 0
                // horizontal or 1 vertical, claimed once
                // exactly, in grammar (`/WMode 1 def`)
                // and inside the frame -- a differing
                // duplicate, a claim without its `def`, or
                // a claim after `endcmap` is ambiguous
                // writing-mode identity (proof188).
                if seen_end || toks.get(i + 2) != Some(&Tok::Word("def".into())) {
                    return None;
                }
                let value = count_of(toks.get(i + 1));
                if word == "/CMapType" {
                    if value != Some(1) {
                        return None;
                    }
                } else {
                    let claim = match value {
                        Some(w @ (0 | 1)) => w as i64,
                        _ => return None,
                    };
                    if wmode.is_some_and(|prev| prev != claim) {
                        return None;
                    }
                    wmode = Some(claim);
                }
                i += 3;
            }
            "/CMapName" => {
                // The content's name claim: a readable
                // name, claimed once exactly, in grammar
                // and inside the frame (proof188).
                // Agreement with the stream dict and the
                // writing mode is the caller's identity
                // check.
                if seen_end || toks.get(i + 2) != Some(&Tok::Word("def".into())) {
                    return None;
                }
                let claim = match toks.get(i + 1) {
                    Some(Tok::Word(w))
                        if w.len() > 1
                            && w.starts_with('/')
                            && w[1..]
                                .chars()
                                .all(|c| !c.is_control() && !is_spoofing_format(c)) =>
                    {
                        w[1..].to_string()
                    }
                    _ => return None,
                };
                if cmap_name.as_ref().is_some_and(|prev| *prev != claim) {
                    return None;
                }
                cmap_name = Some(claim);
                i += 3;
            }
            "/CIDSystemInfo" => {
                // << /Registry (Adobe) /Ordering
                // (Identity) /Supplement 0 >> def -- the
                // collection the CIDs index; a differing
                // duplicate, an unreadable value, a claim
                // without its `def`, or a claim after
                // `endcmap` is an ambiguous claim
                // (proof188).
                if seen_end || toks.get(i + 1) != Some(&Tok::OpenDict) {
                    return None;
                }
                let mut registry: Option<String> = None;
                let mut ordering: Option<String> = None;
                let mut supplement: Option<i64> = None;
                let mut j = i + 2;
                loop {
                    match toks.get(j) {
                        Some(Tok::CloseDict) => {
                            j += 1;
                            break;
                        }
                        Some(Tok::Word(key)) if key == "/Registry" || key == "/Ordering" => {
                            let value = match toks.get(j + 1) {
                                Some(Tok::Str(Some(bytes))) | Some(Tok::Hex(Some(bytes))) => {
                                    pdf_text_string(bytes).filter(|t| {
                                        !t.is_empty()
                                            && t.chars()
                                                .all(|c| !c.is_control() && !is_spoofing_format(c))
                                    })
                                }
                                _ => None,
                            };
                            let slot = if key == "/Registry" {
                                &mut registry
                            } else {
                                &mut ordering
                            };
                            match (slot.as_ref(), value) {
                                (_, None) => return None,
                                (Some(prev), Some(v)) if *prev != v => return None,
                                (_, Some(v)) => *slot = Some(v),
                            }
                            j += 2;
                        }
                        Some(Tok::Word(key)) if key == "/Supplement" => {
                            let value = count_of(toks.get(j + 1))
                                .and_then(|v| i64::try_from(v).ok())
                                .filter(|v| *v <= 65_535);
                            match (supplement, value) {
                                (_, None) => return None,
                                (Some(prev), Some(v)) if prev != v => return None,
                                (_, Some(v)) => supplement = Some(v),
                            }
                            j += 2;
                        }
                        _ => return None,
                    }
                }
                let claim = match (registry, ordering, supplement) {
                    (Some(r), Some(o), Some(s)) => (r, o, s),
                    _ => return None,
                };
                if system_info.as_ref().is_some_and(|prev| *prev != claim) {
                    return None;
                }
                if toks.get(j) != Some(&Tok::Word("def".into())) {
                    return None;
                }
                system_info = Some(claim);
                i = j + 1;
            }
            "begincodespacerange"
            | "begincidchar"
            | "begincidrange"
            | "beginnotdefchar"
            | "beginnotdefrange" => {
                if !seen_begin || seen_end {
                    return None;
                }
                let end_word = match word.as_str() {
                    "begincodespacerange" => "endcodespacerange",
                    "begincidchar" => "endcidchar",
                    "begincidrange" => "endcidrange",
                    "beginnotdefchar" => "endnotdefchar",
                    _ => "endnotdefrange",
                };
                let is_range = matches!(
                    word.as_str(),
                    "begincodespacerange" | "begincidrange" | "beginnotdefrange"
                );
                let is_codespace = word == "begincodespacerange";
                // Count-prefix grammar: no readable count,
                // no section.
                let count = count_of(i.checked_sub(1).and_then(|p| toks.get(p)))?;
                i += 1;
                let mut seen: u64 = 0;
                loop {
                    match toks.get(i) {
                        Some(Tok::Word(w)) if w == end_word => {
                            i += 1;
                            break;
                        }
                        None => return None,
                        _ => {}
                    }
                    // Source code(s): an unidentifiable
                    // source claims an unknown code.
                    let lo = code_of(toks.get(i))?;
                    i += 1;
                    let hi = if is_range {
                        let hi = code_of(toks.get(i))?;
                        i += 1;
                        hi
                    } else {
                        lo
                    };
                    // A range whose bounds differ in
                    // length claims an unidentifiable
                    // span: no section we may read.
                    if is_range && code_key_len(lo) != code_key_len(hi) {
                        return None;
                    }
                    seen += 1;
                    let within = seen <= count;
                    if is_codespace {
                        // The codespace is identity: a
                        // reversed or past-count range is
                        // not a codespace we may read, and
                        // the range count is bounded (real
                        // codespaces declare a handful;
                        // lookup is per shown code).
                        if hi < lo || !within || codespace.len() >= 1024 {
                            return None;
                        }
                        codespace.push((lo, hi));
                        continue;
                    }
                    // Destination CID, unless the section
                    // ends where it should be.
                    let dst = match toks.get(i) {
                        Some(Tok::Word(w)) if w == end_word => None,
                        Some(tok) => {
                            let dst = cid_of(Some(tok));
                            i += 1;
                            dst
                        }
                        None => return None,
                    };
                    if hi < lo {
                        // A reversed range still claims
                        // its span, within the same
                        // expansion budget as a forward
                        // range (many reversed full-span
                        // ranges must not each iterate the
                        // codespace).
                        let span = (lo - hi) as usize + 1;
                        if expansion_budget < span {
                            return None;
                        }
                        expansion_budget -= span;
                        for code in hi..=lo {
                            if !poison(&mut map, &mut poisoned, code) {
                                return None;
                            }
                        }
                        continue;
                    }
                    let span = (hi - lo) as usize + 1;
                    if expansion_budget < span {
                        return None;
                    }
                    expansion_budget -= span;
                    for (offset, code) in (lo..=hi).enumerate() {
                        let retained = match (within, dst) {
                            (true, Some(cid)) => {
                                match cid.checked_add(offset as u32) {
                                    Some(cid) if cid <= 65_535 => {
                                        insert(&mut map, &mut poisoned, code, cid)
                                    }
                                    // Past the CID space:
                                    // claimed, not minted.
                                    _ => poison(&mut map, &mut poisoned, code),
                                }
                            }
                            // Past-count or malformed
                            // destination: claimed, never
                            // .notdef/identity.
                            _ => poison(&mut map, &mut poisoned, code),
                        };
                        if !retained {
                            return None;
                        }
                    }
                }
                if seen < count {
                    // A short section is not the section
                    // its count declared.
                    return None;
                }
            }
            _ => i += 1,
        }
    }
    if !seen_begin || !seen_end || codespace.is_empty() {
        return None;
    }
    // Prefix ambiguity: a shorter code that is also
    // the prefix of a longer codespace code cannot be
    // split deterministically, so the map is unusable
    // whole rather than longest/shortest-match guessed.
    // Interval arithmetic per range pair (never
    // iterating a 3/4-byte span): the shorter range
    // scaled up by the length difference must not
    // intersect the longer range.
    for &(lo_a, hi_a) in &codespace {
        for &(lo_b, hi_b) in &codespace {
            let (Some(len_a), Some(len_b)) = (code_key_len(lo_a), code_key_len(lo_b)) else {
                return None;
            };
            if len_a >= len_b {
                continue;
            }
            let shift = 8 * (len_b - len_a) as u32;
            let scaled_lo = code_key_value(lo_a) << shift;
            let scaled_hi = ((code_key_value(hi_a) + 1) << shift) - 1;
            if scaled_lo <= code_key_value(hi_b) && code_key_value(lo_b) <= scaled_hi {
                return None;
            }
        }
    }
    // Entries claiming codes outside the declared
    // codespace mint nothing; those codes are poisoned,
    // not .notdef.
    let outside: Vec<u64> = map
        .keys()
        .filter(|code| !codespace.iter().any(|&(lo, hi)| (lo..=hi).contains(code)))
        .copied()
        .collect();
    for code in outside {
        map.remove(&code);
        poisoned.insert(code);
    }
    if map.is_empty() {
        return None;
    }
    Some(EncodingCmap {
        map,
        poisoned,
        codespace,
        system_info,
        wmode,
        name: cmap_name,
    })
}

/// Parse a ToUnicode CMap (bfchar / bfrange sections).
///
/// Parity with `crabby-pdf`'s CMap parser (proof178): the
/// count prefix is section grammar (`n beginbfchar`) — a
/// missing/malformed count drops the section, entries past
/// the declared count mint nothing, and a huge count
/// saturates as budget without allocating. Keywords are
/// exact tokens (no substring/comment/Unicode-whitespace
/// spoofing), malformed hex mints nothing, destinations are
/// bounded UTF-16BE with control/bidi/format characters
/// neutralised, differing duplicates poison the code, and
/// total expanded entries are capped. A declared codespace
/// is identity (proof189): a 5+-byte, mixed-length,
/// reversed, malformed, count-less, short/past-count or
/// unterminated codespace section, or a stream past the
/// token cap, makes the whole CMap unusable. It also
/// gates its source codes (proof190): a bfchar/bfrange
/// source outside the declared ranges, or of a length
/// no declared range carries, is poisoned rather than
/// minted or resurrected by a fallback, wherever the
/// codespace section sits; the declared range count is
/// bounded like the Encoding parser's.
#[cfg(test)]
fn parse_tounicode(data: &[u8]) -> HashMap<u64, String> {
    parse_tounicode_full(data).0
}

/// Full parse: the map, the codes poisoned by malformed
/// or differing-duplicate entries (no encoding fallback
/// may resurrect them), and whether malformation claimed
/// more codes than can be poisoned selectively — or a
/// src code that cannot be identified at all, which
/// could be any code — making the whole CMap unusable.
fn parse_tounicode_full(data: &[u8]) -> (HashMap<u64, String>, HashSet<u64>, bool) {
    #[derive(Clone, Debug, PartialEq)]
    enum Tok {
        /// Decoded hex bytes; `None` is a malformed or
        /// oversize hex string, dropped downstream and never
        /// filtered/truncated into a valid-looking mapping.
        Hex(Option<Vec<u8>>),
        Word(String),
        OpenArray,
        CloseArray,
    }
    const MAX_TOKENS: usize = 1_200_000;
    const MAX_TOKEN_BYTES: usize = 128;
    const MAX_DST_UNITS: usize = 32;

    let mut toks: Vec<Tok> = Vec::new();
    let mut i = 0;
    while i < data.len() && toks.len() < MAX_TOKENS {
        match data[i] {
            b'%' => {
                while i < data.len() && !matches!(data[i], b'\n' | b'\r') {
                    i += 1;
                }
            }
            b'<' if data.get(i + 1) == Some(&b'<') => {
                toks.push(Tok::Word("<<".into()));
                i += 2;
            }
            b'>' if data.get(i + 1) == Some(&b'>') => {
                toks.push(Tok::Word(">>".into()));
                i += 2;
            }
            b'<' => {
                let close = data[i..].iter().position(|&c| c == b'>').map(|e| i + e);
                let end = close.unwrap_or(data.len());
                let raw = &data[i + 1..end];
                let digits = raw.iter().filter(|b| b.is_ascii_hexdigit()).count();
                let junk = !raw.iter().all(|b| b.is_ascii_hexdigit() || is_ws(*b));
                toks.push(Tok::Hex(
                    if close.is_none() || junk || digits > MAX_TOKEN_BYTES * 2 {
                        None
                    } else {
                        // Odd digit count pads a trailing
                        // zero (PDF 7.3.4.1).
                        let mut nibbles = raw
                            .iter()
                            .filter(|b| b.is_ascii_hexdigit())
                            .map(|b| (*b as char).to_digit(16).unwrap_or(0) as u8);
                        let mut bytes = Vec::with_capacity(digits.div_ceil(2));
                        while let Some(hi) = nibbles.next() {
                            bytes.push(hi * 16 + nibbles.next().unwrap_or(0));
                        }
                        Some(bytes)
                    },
                ));
                i = (end + 1).min(data.len());
            }
            b'(' => {
                // Literal string: not CMap destination
                // grammar here, but skip it whole (escapes
                // and nesting) so keywords inside it cannot
                // open a section.
                let mut depth = 1usize;
                i += 1;
                while i < data.len() && depth > 0 {
                    match data[i] {
                        b'\\' => i += 1,
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                toks.push(Tok::Word("()".into()));
            }
            b'[' => {
                toks.push(Tok::OpenArray);
                i += 1;
            }
            b']' => {
                toks.push(Tok::CloseArray);
                i += 1;
            }
            b if is_ws(b) => i += 1,
            _ => {
                let start = i;
                while i < data.len() && !is_ws(data[i]) && !is_delim(data[i]) {
                    i += 1;
                }
                if start == i {
                    // Stray delimiter byte (/ name, {, }, >):
                    // a one-byte word, never a keyword.
                    toks.push(Tok::Word(
                        String::from_utf8_lossy(&data[i..i + 1]).into_owned(),
                    ));
                    i += 1;
                    // A name token runs to the next delimiter.
                    if data[start] == b'/' {
                        while i < data.len() && !is_ws(data[i]) && !is_delim(data[i]) {
                            i += 1;
                        }
                    }
                } else {
                    // The word whole, never truncated
                    // (proof189, as in the Encoding
                    // parser).
                    toks.push(Tok::Word(
                        String::from_utf8_lossy(&data[start..i]).into_owned(),
                    ));
                }
            }
        }
    }
    // Past the token cap the remainder is a claim the
    // cap dropped: the whole CMap is unusable, never
    // the partial prefix (proof189).
    let truncated = toks.len() >= MAX_TOKENS && !cmap_remainder_is_trivia(data, i);

    // Source codes key by length (proof187, 3/4-byte
    // proof188): <41>, <0041>, <000041> and <00000041>
    // are different written codes. A 5+-byte source
    // claims a code no carried font writes, so it is
    // unidentifiable, like an oversize source.
    fn code_value(bytes: &[u8]) -> Option<u64> {
        written_code_key(bytes)
    }
    /// UTF-16BE bytes -> units; odd byte count is not
    /// UTF-16BE and yields empty (rejected downstream).
    fn utf16_units(bytes: &[u8]) -> Vec<u16> {
        if bytes.len() % 2 != 0 {
            return Vec::new();
        }
        bytes
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    }
    /// Sequential bfrange destination plus offset, carry
    /// propagating left (<00FF> + 1 is <0100>).
    fn dst_plus(base: &[u16], offset: u32) -> Vec<u16> {
        let mut units = base.to_vec();
        let mut carry = offset;
        for unit in units.iter_mut().rev() {
            let sum = *unit as u32 + (carry & 0xffff);
            *unit = (sum & 0xffff) as u16;
            carry = (carry >> 16) + (sum >> 16);
            if carry == 0 {
                break;
            }
        }
        units
    }

    let mut map: HashMap<u64, String> = HashMap::new();
    let mut poisoned: HashSet<u64> = HashSet::new();
    // Codes/ranges claimed by malformed entries whose
    // destination never reached `insert`, merged at the
    // end so order cannot resurrect them.
    let mut extra_poison: Vec<u64> = Vec::new();
    let mut extra_poison_ranges: Vec<(u64, u64)> = Vec::new();
    // Declared codespace ranges in written-code keys,
    // retained to gate source codes (proof190).
    let mut codespace: Vec<(u64, u64)> = Vec::new();
    let mut unusable = truncated;
    let mut insert = |map: &mut HashMap<u64, String>, code: u64, units: &[u16]| {
        if units.is_empty() || units.len() > MAX_DST_UNITS {
            // An empty/odd/oversize destination is a
            // malformed claim on this code, not an absent
            // mapping the encoding fallback may fill.
            map.remove(&code);
            poisoned.insert(code);
            return;
        }
        if poisoned.contains(&code) {
            return;
        }
        if map.len() >= MAX_FONT_ENTRIES && !map.contains_key(&code) {
            // Claimed but unretainable: poison rather than
            // let the encoding fallback fill it.
            poisoned.insert(code);
            return;
        }
        // A producer-supplied destination must not inject
        // control or bidi/format spoofing characters into
        // extracted text; tab/newline/CR and ZWNJ/ZWJ are
        // legitimate text.
        let text: String = String::from_utf16_lossy(units)
            .chars()
            .map(|c| {
                let spoofing_format = matches!(c,
                    '\u{061c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
                    | '\u{202a}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}'
                    | '\u{206a}'..='\u{206f}' | '\u{feff}'
                    | '\u{e0001}' | '\u{e0020}'..='\u{e007f}');
                if spoofing_format || (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) {
                    '\u{fffd}'
                } else {
                    c
                }
            })
            .collect();
        match map.get(&code) {
            Some(existing) if *existing == text => {}
            Some(_) => {
                map.remove(&code);
                poisoned.insert(code);
            }
            None => {
                map.insert(code, text);
            }
        }
    };
    let skip_destination = |toks: &[Tok], mut i: usize| -> usize {
        match toks.get(i) {
            Some(Tok::Hex(_)) => i + 1,
            Some(Tok::OpenArray) => {
                i += 1;
                while i < toks.len() && toks[i] != Tok::CloseArray {
                    i += 1;
                }
                (i + 1).min(toks.len())
            }
            _ => i,
        }
    };

    // Claim a malformed entry's range for poisoning,
    // bounded in total; a claim past the bound makes the
    // whole CMap unusable rather than selectively
    // resurrecting the overflow.
    let mut claimed_poison = 0usize;
    let claim_range = |lo_v: u64,
                       hi_v: u64,
                       ranges: &mut Vec<(u64, u64)>,
                       claimed: &mut usize,
                       unusable: &mut bool| {
        if hi_v >= lo_v {
            // u64 arithmetic: a 4-byte span does not fit
            // the entry cap, and must not wrap into it.
            let size = hi_v - lo_v + 1;
            if size > MAX_FONT_ENTRIES as u64 || *claimed as u64 + size > MAX_FONT_ENTRIES as u64 {
                *unusable = true;
            } else {
                *claimed += size as usize;
                ranges.push((lo_v, hi_v));
            }
        }
    };
    // Total sequential-range expansion work: the entry cap
    // bounds distinct codes, but overwriting ranges must not
    // each iterate a full codespace.
    let mut expansion_budget = MAX_FONT_ENTRIES * 4;
    let mut i = 0;
    while i < toks.len() {
        let section = match &toks[i] {
            Tok::Word(w) => w.as_str(),
            _ => {
                i += 1;
                continue;
            }
        };
        let end_word = match section {
            "begincodespacerange" => "endcodespacerange",
            "beginbfchar" => "endbfchar",
            "beginbfrange" => "endbfrange",
            _ => {
                i += 1;
                continue;
            }
        };
        let mut budget = match i.checked_sub(1).and_then(|p| toks.get(p)) {
            Some(Tok::Word(w)) if !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()) => {
                w.bytes().fold(0u64, |v, b| {
                    v.saturating_mul(10).saturating_add((b - b'0') as u64)
                })
            }
            _ => {
                // A codespace section without its count
                // is a codespace claim we cannot read
                // (proof189): the whole CMap is unusable,
                // unlike a dropped bfchar/bfrange section
                // whose entries simply do not mint.
                if section == "begincodespacerange" {
                    unusable = true;
                }
                i += 1;
                while i < toks.len() && !matches!(&toks[i], Tok::Word(w) if w == end_word) {
                    i += 1;
                }
                i = (i + 1).min(toks.len());
                continue;
            }
        };
        i += 1;
        let mut closed = false;
        while i < toks.len() {
            if matches!(&toks[i], Tok::Word(w) if w == end_word) {
                // A codespace section short of its
                // declared count is not the codespace it
                // declared (proof189).
                if section == "begincodespacerange" && budget > 0 {
                    unusable = true;
                }
                closed = true;
                i += 1;
                break;
            }
            match section {
                // The codespace is identity (proof189),
                // validated like the Encoding parser's:
                // each declared range is a pair of
                // same-length 1- to 4-byte bounds, lo not
                // past hi, within the declared count. A
                // 5+-byte, mixed-length, reversed,
                // malformed or past-count range makes
                // the whole CMap unusable rather than
                // being consumed token by token while
                // bfchar neighbours mint. The readable
                // ranges are retained (bounded, like the
                // Encoding parser's) and gate every
                // source code below (proof190).
                "begincodespacerange" => match (toks.get(i), toks.get(i + 1)) {
                    (Some(Tok::Hex(lo)), Some(Tok::Hex(hi))) => {
                        let range = match (lo, hi) {
                            (Some(lo), Some(hi)) if lo.len() == hi.len() && lo <= hi => {
                                match (code_value(lo), code_value(hi)) {
                                    (Some(lo), Some(hi)) => Some((lo, hi)),
                                    _ => None,
                                }
                            }
                            _ => None,
                        };
                        match range {
                            Some(range) if budget > 0 => {
                                budget -= 1;
                                if codespace.len() >= 1024 {
                                    // Past the bound the
                                    // declaration cannot be
                                    // retained whole, so
                                    // no partial prefix of
                                    // it may gate sources.
                                    unusable = true;
                                } else {
                                    codespace.push(range);
                                }
                            }
                            _ => unusable = true,
                        }
                        i += 2;
                    }
                    _ => {
                        unusable = true;
                        i += 1;
                    }
                },
                "beginbfchar" => {
                    if let (Some(Tok::Hex(src)), Some(Tok::Hex(dst))) =
                        (toks.get(i), toks.get(i + 1))
                    {
                        let src_code = src.as_deref().and_then(code_value);
                        if budget > 0 {
                            budget -= 1;
                            match (src_code, dst) {
                                (Some(code), Some(dst)) => {
                                    let units = utf16_units(dst);
                                    insert(&mut map, code, &units);
                                }
                                // Malformed destination: the
                                // code is claimed, not absent.
                                (Some(code), None) => extra_poison.push(code),
                                // Unidentifiable src: the
                                // claimed code could be any
                                // code, so no fallback is safe
                                // for this font at all.
                                (None, _) => unusable = true,
                            }
                        } else {
                            match src_code {
                                // Past the declared count: not
                                // a mapping, and not a code the
                                // encoding fallback may fill.
                                Some(code) => extra_poison.push(code),
                                None => unusable = true,
                            }
                        }
                        i += 2;
                    } else if let Some(Tok::Hex(src)) = toks.get(i) {
                        // Identifiable src with a missing or
                        // wrong-type destination claims its
                        // code; an unidentifiable one claims
                        // an unknown code.
                        match src.as_deref().and_then(code_value) {
                            Some(code) => extra_poison.push(code),
                            None => unusable = true,
                        }
                        if budget > 0 {
                            budget -= 1;
                        }
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
                _ => {
                    let (Some(Tok::Hex(lo)), Some(Tok::Hex(hi))) = (toks.get(i), toks.get(i + 1))
                    else {
                        i += 1;
                        continue;
                    };
                    let (lo, hi) = (lo.clone(), hi.clone());
                    i += 2;
                    if budget == 0 {
                        // Past the declared count the range
                        // is still claimed; an unidentifiable
                        // bound claims unknown codes.
                        match (
                            lo.as_deref().and_then(code_value),
                            hi.as_deref().and_then(code_value),
                        ) {
                            (Some(a), Some(b)) if code_key_len(a) == code_key_len(b) => {
                                claim_range(
                                    a.min(b),
                                    a.max(b),
                                    &mut extra_poison_ranges,
                                    &mut claimed_poison,
                                    &mut unusable,
                                );
                            }
                            _ => unusable = true,
                        }
                        i = skip_destination(&toks, i);
                        continue;
                    }
                    budget -= 1;
                    let (Some(lo), Some(hi)) = (lo, hi) else {
                        // Unidentifiable bound: the claimed
                        // codes are unknown, so no fallback
                        // is safe for this font at all.
                        unusable = true;
                        i = skip_destination(&toks, i);
                        continue;
                    };
                    let (Some(lo_v), Some(hi_v)) = (code_value(&lo), code_value(&hi)) else {
                        unusable = true;
                        i = skip_destination(&toks, i);
                        continue;
                    };
                    if lo.len() != hi.len() {
                        // Bounds of different lengths claim
                        // an unidentifiable span.
                        unusable = true;
                        i = skip_destination(&toks, i);
                        continue;
                    }
                    match toks.get(i) {
                        Some(Tok::Hex(dst)) => {
                            let base = dst.as_deref().map(utf16_units);
                            i += 1;
                            let Some(base) = base else {
                                claim_range(
                                    lo_v,
                                    hi_v,
                                    &mut extra_poison_ranges,
                                    &mut claimed_poison,
                                    &mut unusable,
                                );
                                continue;
                            };
                            if hi_v < lo_v {
                                // A reversed range still
                                // claims its span.
                                claim_range(
                                    hi_v,
                                    lo_v,
                                    &mut extra_poison_ranges,
                                    &mut claimed_poison,
                                    &mut unusable,
                                );
                                continue;
                            }
                            if base.is_empty() || base.len() > MAX_DST_UNITS {
                                claim_range(
                                    lo_v,
                                    hi_v,
                                    &mut extra_poison_ranges,
                                    &mut claimed_poison,
                                    &mut unusable,
                                );
                                continue;
                            }
                            let count = (hi_v - lo_v) as u64 + 1;
                            let room = MAX_FONT_ENTRIES.saturating_sub(map.len()) as u64;
                            let take = count.min(room).min(expansion_budget as u64);
                            expansion_budget -= take as usize;
                            for offset in 0..take {
                                insert(&mut map, lo_v + offset, &dst_plus(&base, offset as u32));
                            }
                            if take < count {
                                // Claimed but unexpanded
                                // remainder must not fall back.
                                claim_range(
                                    lo_v + take,
                                    hi_v,
                                    &mut extra_poison_ranges,
                                    &mut claimed_poison,
                                    &mut unusable,
                                );
                            }
                        }
                        Some(Tok::OpenArray) => {
                            i += 1;
                            if hi_v < lo_v {
                                claim_range(
                                    hi_v,
                                    lo_v,
                                    &mut extra_poison_ranges,
                                    &mut claimed_poison,
                                    &mut unusable,
                                );
                            }
                            let mut code = lo_v;
                            while i < toks.len() {
                                match &toks[i] {
                                    Tok::Hex(dst) => {
                                        if code <= hi_v {
                                            match dst {
                                                Some(dst) => {
                                                    let units = utf16_units(dst);
                                                    insert(&mut map, code, &units);
                                                }
                                                None => extra_poison.push(code),
                                            }
                                        }
                                        code += 1;
                                        i += 1;
                                    }
                                    Tok::CloseArray => {
                                        i += 1;
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                            if code <= hi_v {
                                // Array shorter than its
                                // range: the remainder is
                                // claimed, not absent.
                                claim_range(
                                    code,
                                    hi_v,
                                    &mut extra_poison_ranges,
                                    &mut claimed_poison,
                                    &mut unusable,
                                );
                            }
                        }
                        _ => claim_range(
                            lo_v,
                            hi_v,
                            &mut extra_poison_ranges,
                            &mut claimed_poison,
                            &mut unusable,
                        ),
                    }
                }
            }
        }
        // An unterminated codespace section is not a
        // codespace we may read past (proof189).
        if section == "begincodespacerange" && !closed {
            unusable = true;
        }
    }
    for code in extra_poison {
        map.remove(&code);
        poisoned.insert(code);
    }
    for (lo, hi) in extra_poison_ranges {
        for code in lo..=hi {
            map.remove(&code);
            poisoned.insert(code);
        }
    }
    // A declared codespace gates its source codes
    // (proof190), applied after the whole stream is
    // read so section order cannot bypass it: a source
    // outside every declared range -- including a
    // length no declared range carries, since keys are
    // length-exact -- is poisoned, never minted and
    // never resurrected by the encoding fallback,
    // while in-codespace neighbours keep. No declared
    // codespace keeps the established reading.
    if !codespace.is_empty() {
        let outside: Vec<u64> = map
            .keys()
            .filter(|code| !codespace.iter().any(|&(lo, hi)| (lo..=hi).contains(code)))
            .copied()
            .collect();
        for code in outside {
            map.remove(&code);
            poisoned.insert(code);
        }
    }
    (map, poisoned, unusable)
}

// -------------------------------------------------------- content streams

/// A path under construction, in user space (transformed at paint time so
/// `cm` after path construction behaves per spec: coordinates are fixed
/// when the path is constructed, so we transform immediately).
#[derive(Default)]
struct PathBuilder {
    subpaths: Vec<Subpath>,
    current: Vec<(f32, f32)>,
    current_closed: bool,
    start: Option<(f32, f32)>,
    last: Option<(f32, f32)>,
}

impl PathBuilder {
    fn finish_subpath(&mut self) {
        if self.current.len() > 1 {
            self.subpaths
                .push((std::mem::take(&mut self.current), self.current_closed));
        } else {
            self.current.clear();
        }
        self.current_closed = false;
    }
    fn move_to(&mut self, p: (f32, f32)) {
        self.finish_subpath();
        self.current = vec![p];
        self.start = Some(p);
        self.last = Some(p);
    }
    fn line_to(&mut self, p: (f32, f32)) {
        if self.current.is_empty() {
            self.move_to(p);
            return;
        }
        self.current.push(p);
        self.last = Some(p);
    }
    fn curve_to(&mut self, c1: (f32, f32), c2: (f32, f32), end: (f32, f32)) {
        let Some(p0) = self.last else {
            self.move_to(end);
            return;
        };
        // Adaptive-ish flattening: fixed 24 segments is smooth at preview
        // scales and bounded.
        let approx_len = ((end.0 - p0.0).powi(2) + (end.1 - p0.1).powi(2)).sqrt();
        let steps = ((approx_len / 4.0) as usize).clamp(4, 48);
        for i in 1..=steps {
            let t = i as f32 / steps as f32;
            let mt = 1.0 - t;
            let x = mt.powi(3) * p0.0
                + 3.0 * mt.powi(2) * t * c1.0
                + 3.0 * mt * t.powi(2) * c2.0
                + t.powi(3) * end.0;
            let y = mt.powi(3) * p0.1
                + 3.0 * mt.powi(2) * t * c1.1
                + 3.0 * mt * t.powi(2) * c2.1
                + t.powi(3) * end.1;
            self.current.push((x, y));
        }
        self.last = Some(end);
    }
    fn close(&mut self) {
        if let Some(start) = self.start {
            self.current_closed = true;
            self.last = Some(start);
        }
    }
    fn take(&mut self) -> Vec<Subpath> {
        self.finish_subpath();
        self.start = None;
        self.last = None;
        std::mem::take(&mut self.subpaths)
    }
}

impl<'a> Interp<'a> {
    /// `marked_floor`: an `EMC` in this stream may not pop
    /// below this depth (a form's marked content is its own).
    /// `restore_marked`: truncate the stack back to the floor
    /// on exit (forms; a page's Contents pieces share one
    /// logical stream, so they do not restore).
    fn run(
        &mut self,
        content: &[u8],
        resources: &Obj,
        state: &mut GState,
        depth: u32,
        marked_floor: usize,
        restore_marked: bool,
    ) {
        if depth > 12 {
            self.failed = true;
            return;
        }
        let mut lex = Lexer::new(content, 0);
        let mut stack: Vec<Obj> = Vec::new();
        let mut path = PathBuilder::default();
        let mut saved: Vec<GState> = Vec::new();
        let mut text_matrix = Matrix::IDENTITY;
        let mut line_matrix = Matrix::IDENTITY;
        let mut in_text = false;
        let mut pending_clip: Option<bool> = None; // Some(even_odd)

        loop {
            self.ops += 1;
            if self.ops > 4_000_000 {
                self.failed = true;
                return;
            }
            lex.skip_ws();
            if lex.pos >= content.len() {
                break;
            }
            let b = content[lex.pos];
            // Operands: numbers, names, strings, arrays, dicts, booleans.
            if b == b'/' || b == b'(' || b == b'[' || b == b'<' {
                match lex.parse_object(0) {
                    Ok(obj) => {
                        if stack.len() >= 10_000 {
                            self.failed = true;
                            return;
                        }
                        stack.push(obj)
                    }
                    Err(_) => {
                        self.failed = true;
                        return;
                    }
                }
                continue;
            }
            let Some(op) = lex.keyword() else {
                lex.pos += 1;
                continue;
            };
            // Numeric operand?
            if let Some(obj) = parse_pdf_number(&op) {
                stack.push(obj);
                continue;
            }
            if op == "true" || op == "false" {
                stack.push(Obj::Bool(op == "true"));
                continue;
            }
            // All-or-nothing numeric operands: a missing,
            // wrong-type or overflow operand mints nothing
            // (the operator keeps prior state) instead of
            // becoming a plausible finite 0.
            let nums = |stack: &[Obj], n: usize| -> Option<Vec<f32>> {
                if stack.len() < n {
                    return None;
                }
                stack[stack.len() - n..]
                    .iter()
                    .map(|o| o.as_f32())
                    .collect()
            };
            let int_in = |stack: &[Obj], range: std::ops::RangeInclusive<i64>| -> Option<u8> {
                match stack.last() {
                    Some(Obj::Int(i)) if range.contains(i) => Some(*i as u8),
                    _ => None,
                }
            };
            // Optional-content visibility for this operator:
            // state/path operators still execute when hidden,
            // painting operators are suppressed.
            let visible = self.marked.last().copied().unwrap_or(true);
            match op.as_str() {
                // ---- graphics state
                "q" => {
                    if saved.len() >= 1024 {
                        self.failed = true;
                        return;
                    }
                    saved.push(state.clone())
                }
                "Q" => {
                    if let Some(s) = saved.pop() {
                        *state = s;
                    }
                }
                "cm" => {
                    if let Some(v) = nums(&stack, 6) {
                        state.ctm = state.ctm.mul(Matrix([v[0], v[1], v[2], v[3], v[4], v[5]]));
                    }
                }
                "w" => {
                    if let Some(v) = nums(&stack, 1) {
                        state.line_width = v[0];
                    }
                }
                "J" => {
                    if let Some(v) = int_in(&stack, 0..=2) {
                        state.cap = v;
                    }
                }
                "j" => {
                    if let Some(v) = int_in(&stack, 0..=2) {
                        state.join = v;
                    }
                }
                "M" => {
                    if let Some(v) = nums(&stack, 1) {
                        state.miter = v[0];
                    }
                }
                "d" => {
                    // All-or-nothing: a bad element must not
                    // shift dash on/off parity by being
                    // dropped, and a bad phase mints nothing.
                    if stack.len() >= 2 {
                        if let Obj::Array(a) = &stack[stack.len() - 2] {
                            let pattern: Option<Vec<f32>> = a.iter().map(|o| o.as_f32()).collect();
                            if let (Some(pattern), Some(phase)) =
                                (pattern, stack[stack.len() - 1].as_f32())
                            {
                                state.dash = pattern;
                                state.dash_phase = phase;
                            }
                        }
                    }
                }
                "gs" => {
                    if let Some(Obj::Name(name)) = stack.last().cloned() {
                        self.apply_ext_gstate(resources, &name, state);
                    }
                }
                "ri" | "i" => {}
                // ---- color
                "g" => {
                    if let Some(v) = nums(&stack, 1) {
                        state.fill_space = ColorSpace::Gray;
                        state.fill_comps = v;
                    }
                }
                "G" => {
                    if let Some(v) = nums(&stack, 1) {
                        state.stroke_space = ColorSpace::Gray;
                        state.stroke_comps = v;
                    }
                }
                "rg" => {
                    if let Some(v) = nums(&stack, 3) {
                        state.fill_space = ColorSpace::Rgb;
                        state.fill_comps = v;
                    }
                }
                "RG" => {
                    if let Some(v) = nums(&stack, 3) {
                        state.stroke_space = ColorSpace::Rgb;
                        state.stroke_comps = v;
                    }
                }
                "k" => {
                    if let Some(v) = nums(&stack, 4) {
                        state.fill_space = ColorSpace::Cmyk;
                        state.fill_comps = v;
                    }
                }
                "K" => {
                    if let Some(v) = nums(&stack, 4) {
                        state.stroke_space = ColorSpace::Cmyk;
                        state.stroke_comps = v;
                    }
                }
                "cs" => {
                    if let Some(obj) = stack.last().cloned() {
                        state.fill_space = self.colorspace(resources, &obj, 0);
                    }
                }
                "CS" => {
                    if let Some(obj) = stack.last().cloned() {
                        state.stroke_space = self.colorspace(resources, &obj, 0);
                    }
                }
                "sc" | "scn" => {
                    let n = state.fill_space.components();
                    if n > 0 {
                        if let Some(v) = nums(&stack, n) {
                            state.fill_comps = v;
                        }
                    }
                }
                "SC" | "SCN" => {
                    let n = state.stroke_space.components();
                    if n > 0 {
                        if let Some(v) = nums(&stack, n) {
                            state.stroke_comps = v;
                        }
                    }
                }
                // ---- path construction (device space immediately)
                "m" => {
                    if let Some(v) = nums(&stack, 2) {
                        path.move_to(state.ctm.point(v[0], v[1]));
                    }
                }
                "l" => {
                    if let Some(v) = nums(&stack, 2) {
                        path.line_to(state.ctm.point(v[0], v[1]));
                    }
                }
                "c" => {
                    if let Some(v) = nums(&stack, 6) {
                        path.curve_to(
                            state.ctm.point(v[0], v[1]),
                            state.ctm.point(v[2], v[3]),
                            state.ctm.point(v[4], v[5]),
                        );
                    }
                }
                "v" => {
                    if let Some(v) = nums(&stack, 4) {
                        if let Some(last_user) = path.last {
                            path.curve_to(
                                last_user,
                                state.ctm.point(v[0], v[1]),
                                state.ctm.point(v[2], v[3]),
                            );
                        }
                    }
                }
                "y" => {
                    if let Some(v) = nums(&stack, 4) {
                        let end = state.ctm.point(v[2], v[3]);
                        path.curve_to(state.ctm.point(v[0], v[1]), end, end);
                    }
                }
                "h" => path.close(),
                "re" => {
                    if let Some(v) = nums(&stack, 4) {
                        let (x, y, w, h) = (v[0], v[1], v[2], v[3]);
                        path.move_to(state.ctm.point(x, y));
                        path.line_to(state.ctm.point(x + w, y));
                        path.line_to(state.ctm.point(x + w, y + h));
                        path.line_to(state.ctm.point(x, y + h));
                        path.close();
                    }
                }
                // ---- clipping
                "W" => pending_clip = Some(false),
                "W*" => pending_clip = Some(true),
                // ---- painting
                "f" | "F" | "f*" | "S" | "s" | "B" | "B*" | "b" | "b*" | "n" => {
                    let polys = path.take();
                    if !visible {
                        // Hidden painting (including its clip
                        // modification) is suppressed; the path
                        // is still consumed.
                        pending_clip = None;
                    } else if let Some(even_odd) = pending_clip.take() {
                        state.clip = Some(clip_with_path(
                            self.canvas.w,
                            self.canvas.h,
                            state.clip.as_ref(),
                            &polys,
                            even_odd,
                        ));
                    }
                    let clip = state.clip.as_deref().map(|v| &**v);
                    let do_fill = matches!(op.as_str(), "f" | "F" | "f*" | "B" | "B*" | "b" | "b*");
                    let do_stroke = matches!(op.as_str(), "S" | "s" | "B" | "B*" | "b" | "b*");
                    let close_first = matches!(op.as_str(), "s" | "b" | "b*");
                    let even_odd = op.ends_with('*');
                    if visible && do_fill {
                        fill_path(
                            self.canvas,
                            &polys,
                            even_odd,
                            state.fill_rgb(),
                            state.fill_alpha,
                            clip,
                        );
                    }
                    if visible && do_stroke {
                        self.stroke_path(&polys, close_first, state);
                    }
                }
                // ---- text
                "BT" => {
                    in_text = true;
                    text_matrix = Matrix::IDENTITY;
                    line_matrix = Matrix::IDENTITY;
                }
                "ET" => in_text = false,
                "Tc" => {
                    if let Some(v) = nums(&stack, 1) {
                        state.char_space = v[0];
                    }
                }
                "Tw" => {
                    if let Some(v) = nums(&stack, 1) {
                        state.word_space = v[0];
                    }
                }
                "Tz" => {
                    if let Some(v) = nums(&stack, 1) {
                        state.h_scale = v[0];
                    }
                }
                "TL" => {
                    if let Some(v) = nums(&stack, 1) {
                        state.leading = v[0];
                    }
                }
                "Ts" => {
                    if let Some(v) = nums(&stack, 1) {
                        state.rise = v[0];
                    }
                }
                "Tr" => {
                    if let Some(v) = int_in(&stack, 0..=7) {
                        state.render_mode = v;
                    }
                }
                "Tf" => {
                    // Both operands or neither: a malformed
                    // size must not pair a new font name with
                    // an invented size.
                    if stack.len() >= 2 {
                        if let (Obj::Name(name), Some(size)) =
                            (&stack[stack.len() - 2], stack[stack.len() - 1].as_f32())
                        {
                            state.font_name = name.clone();
                            state.font_size = size;
                        }
                    }
                }
                "Td" | "TD" => {
                    if let Some(v) = nums(&stack, 2) {
                        if op == "TD" {
                            state.leading = -v[1];
                        }
                        let t = Matrix([1.0, 0.0, 0.0, 1.0, v[0], v[1]]);
                        line_matrix = t.mul(line_matrix);
                        text_matrix = line_matrix;
                    }
                }
                "Tm" => {
                    if let Some(v) = nums(&stack, 6) {
                        text_matrix = Matrix([v[0], v[1], v[2], v[3], v[4], v[5]]);
                        line_matrix = text_matrix;
                    }
                }
                "T*" => {
                    let t = Matrix([1.0, 0.0, 0.0, 1.0, 0.0, -state.leading]);
                    line_matrix = t.mul(line_matrix);
                    text_matrix = line_matrix;
                }
                "Tj" => {
                    if let Some(Obj::Str(bytes)) = stack.last().cloned() {
                        self.show_text(resources, state, &bytes, &mut text_matrix, visible);
                    }
                }
                "TJ" => {
                    if let Some(Obj::Array(items)) = stack.last().cloned() {
                        for item in &items {
                            match item {
                                Obj::Str(bytes) => {
                                    self.show_text(
                                        resources,
                                        state,
                                        bytes,
                                        &mut text_matrix,
                                        visible,
                                    );
                                }
                                other => {
                                    if let Some(adj) = other.as_f32() {
                                        // TJ numbers are in thousandths of em,
                                        // subtracted from the current
                                        // horizontal or vertical coordinate
                                        // (ISO 32000 9.4.3, audited
                                        // proof190): a positive adjustment
                                        // moves the next glyph left in
                                        // horizontal writing and down --
                                        // a smaller vertical coordinate,
                                        // the vertical writing direction --
                                        // in vertical writing. Horizontal
                                        // scaling applies horizontally only.
                                        let vertical = self
                                            .font_info(resources, &state.font_name.clone())
                                            .is_some_and(|f| f.vertical);
                                        if vertical {
                                            let ty = -adj / 1000.0 * state.font_size;
                                            text_matrix = Matrix([1.0, 0.0, 0.0, 1.0, 0.0, ty])
                                                .mul(text_matrix);
                                        } else {
                                            let tx =
                                                -adj / 1000.0 * state.font_size * state.h_scale
                                                    / 100.0;
                                            text_matrix = Matrix([1.0, 0.0, 0.0, 1.0, tx, 0.0])
                                                .mul(text_matrix);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                "'" | "\"" => {
                    // Move to next line and show; " also sets Tw/Tc first.
                    let bytes = match stack.last().cloned() {
                        Some(Obj::Str(b)) => Some(b),
                        _ => None,
                    };
                    if op == "\"" && stack.len() >= 3 {
                        if let (Some(word), Some(char_space)) = (
                            stack[stack.len() - 3].as_f32(),
                            stack[stack.len() - 2].as_f32(),
                        ) {
                            state.word_space = word;
                            state.char_space = char_space;
                        }
                    }
                    let t = Matrix([1.0, 0.0, 0.0, 1.0, 0.0, -state.leading]);
                    line_matrix = t.mul(line_matrix);
                    text_matrix = line_matrix;
                    if let Some(bytes) = bytes {
                        self.show_text(resources, state, &bytes, &mut text_matrix, visible);
                    }
                }
                // ---- XObjects and inline images
                "Do" => {
                    if visible {
                        if let Some(Obj::Name(name)) = stack.last().cloned() {
                            self.do_xobject(resources, &name, state, depth);
                        }
                    }
                }
                "BI" => {
                    // Always parsed/consumed; drawn only when visible.
                    self.inline_image(&mut lex, resources, state, visible);
                }
                "sh" => {
                    // Shading patterns are not rendered (documented limit).
                }
                "BDC" => {
                    let own = self.marked_content_visible(resources, &stack);
                    if self.marked.len() < 1024 {
                        self.marked.push(visible && own);
                    }
                }
                "BMC" => {
                    if self.marked.len() < 1024 {
                        self.marked.push(visible);
                    }
                }
                "EMC" => {
                    if self.marked.len() > marked_floor {
                        self.marked.pop();
                    } else {
                        self.doc
                            .oc_warn("unmatched EMC in content stream".to_string());
                    }
                }
                "MP" | "DP" | "BX" | "EX" => {}
                _ => {}
            }
            stack.clear();
            let _ = in_text;
        }
        if restore_marked {
            self.marked.truncate(marked_floor);
        }
    }

    /// Visibility verdict of a `BDC` operand pair: `/OC /name`
    /// (a `/Properties` entry), `/OC <<dict>>` (inline group /
    /// membership), or another tag whose property dictionary
    /// carries an `/OC` entry. Anything else is visible.
    fn marked_content_visible(&self, resources: &Obj, stack: &[Obj]) -> bool {
        match stack {
            [Obj::Name(tag), Obj::Name(name)] if tag == "OC" => {
                let properties = self.resource_dict(resources, "Properties");
                match dict_get(&properties, name) {
                    Some(value) => self.doc.oc_visible_value(value),
                    None => {
                        self.doc.oc_warn(format!(
                            "marked content /OC /{name} has no /Properties entry; treated as visible"
                        ));
                        true
                    }
                }
            }
            [Obj::Name(tag), value] if tag == "OC" => self.doc.oc_visible_value(value),
            [Obj::Name(_), Obj::Dict(dict)] => match dict_get(dict, "OC") {
                Some(value) => self.doc.oc_visible_value(value),
                None => true,
            },
            _ => true,
        }
    }

    fn stroke_path(&mut self, polys: &[Subpath], close_first: bool, state: &GState) {
        let width = state.line_width * state.ctm.scale();
        let dash: Vec<f32> = state.dash.iter().map(|d| d * state.ctm.scale()).collect();
        let phase = state.dash_phase * state.ctm.scale();
        let clip = state.clip.as_deref().map(|v| &**v);
        for (pts, closed) in polys {
            let closed = *closed || close_first;
            for (segment, seg_closed) in dash_split(pts, closed, &dash, phase) {
                let outline = stroke_outline(
                    &segment,
                    seg_closed,
                    width,
                    state.cap,
                    state.join,
                    state.miter,
                );
                fill_path(
                    self.canvas,
                    &outline,
                    seg_closed,
                    state.stroke_rgb(),
                    state.stroke_alpha,
                    clip,
                );
            }
        }
    }

    fn apply_ext_gstate(&mut self, resources: &Obj, name: &str, state: &mut GState) {
        let gstates = self.resource_dict(resources, "ExtGState");
        let Some(gs_obj) = dict_get(&gstates, name).cloned() else {
            return;
        };
        let resolved = self.doc.resolve(&gs_obj);
        let Some(dict) = resolved.as_dict() else {
            return;
        };
        if let Some(v) = self.doc.dict_resolved(dict, "ca").and_then(|o| o.as_f32()) {
            state.fill_alpha = v.clamp(0.0, 1.0);
        }
        if let Some(v) = self.doc.dict_resolved(dict, "CA").and_then(|o| o.as_f32()) {
            state.stroke_alpha = v.clamp(0.0, 1.0);
        }
        if let Some(v) = self.doc.dict_resolved(dict, "LW").and_then(|o| o.as_f32()) {
            state.line_width = v;
        }
        // Cap/join are small integers: a real truncating
        // to one or a value wrapping through u8 mints
        // nothing and keeps prior state.
        if let Some(Obj::Int(v)) = self.doc.dict_resolved(dict, "LC") {
            if (0..=2).contains(&v) {
                state.cap = v as u8;
            }
        }
        if let Some(Obj::Int(v)) = self.doc.dict_resolved(dict, "LJ") {
            if (0..=2).contains(&v) {
                state.join = v as u8;
            }
        }
        if let Some(v) = self.doc.dict_resolved(dict, "ML").and_then(|o| o.as_f32()) {
            state.miter = v;
        }
        if let Some(Obj::Array(d)) = self.doc.dict_resolved(dict, "D") {
            // All-or-nothing, as with the `d` operator: a
            // bad element or phase keeps prior dash state
            // instead of shifting on/off parity.
            if let Some(Obj::Array(pattern)) = d.first().map(|o| self.doc.resolve(o)) {
                let pattern: Option<Vec<f32>> = pattern
                    .iter()
                    .map(|o| self.doc.resolve(o).as_f32())
                    .collect();
                let phase = d.get(1).and_then(|o| self.doc.resolve(o).as_f32());
                if let (Some(pattern), Some(phase)) = (pattern, phase) {
                    state.dash = pattern;
                    state.dash_phase = phase;
                }
            }
        }
    }

    /// Show a string of character codes, advancing `text_matrix`.
    fn show_text(
        &mut self,
        resources: &Obj,
        state: &GState,
        bytes: &[u8],
        text_matrix: &mut Matrix,
        visible: bool,
    ) {
        if state.font_size == 0.0 || state.render_mode == 3 {
            // Still advance for invisible text.
            if state.font_size == 0.0 {
                return;
            }
        }
        let Some(font) = self.font_info(resources, &state.font_name.clone()) else {
            return;
        };
        // Written codes follow the font's codespace
        // (1- to 4-byte or mixed; proof187/188), never a
        // fixed 2-byte chunking that would read a lone
        // trailing byte as a code.
        let codes = font.split_codes(bytes);
        let glyph_font = font.glyph_font();
        for code in codes {
            let unicode = font.unicode_of(code);
            let width1000 = font.width_of(code, unicode.as_deref());
            // Text rendering matrix: glyph space (1000-em units are scaled
            // by font size) -> text space -> user space -> device.
            // Vertical writing displaces the glyph origin
            // by the exact W2/DW2 position vector (vx, vy);
            // an unknown vertical metric draws at the
            // undisplaced origin and advances only by char
            // spacing, never a guessed displacement. Text
            // rise applies to the vertical coordinate in
            // text space regardless of the writing mode
            // (ISO 32000 9.3.7, proof191): in vertical
            // writing it shifts the glyph up the column,
            // never sideways, and horizontal scaling does
            // not scale it.
            let fs = state.font_size;
            let vertical = if font.vertical {
                font.vertical_of(code)
            } else {
                None
            };
            let text_space = if font.vertical {
                let (vx, vy) = vertical.map_or((0.0, 0.0), |(vx, vy, _)| (vx, vy));
                Matrix([
                    fs * state.h_scale / 100.0,
                    0.0,
                    0.0,
                    fs,
                    vx / 1000.0 * fs,
                    vy / 1000.0 * fs + state.rise,
                ])
            } else {
                Matrix([fs * state.h_scale / 100.0, 0.0, 0.0, fs, 0.0, state.rise])
            };
            let render_matrix = state.ctm.mul(text_matrix.mul(text_space));
            // Hidden optional content still advances the text
            // matrix below; only painting is suppressed.
            if visible && state.render_mode != 3 {
                if let Some(gf) = &glyph_font {
                    let gid = font.glyph_id(gf, code, unicode.as_deref());
                    if gid != 0 {
                        let outline = gf.outline(gid);
                        let upem = gf.units_per_em() as f32;
                        let polys: Vec<Subpath> = outline
                            .contours
                            .iter()
                            .map(|contour| {
                                (flatten_contour(&contour.points, upem, render_matrix), true)
                            })
                            .filter(|(pts, _)| pts.len() > 2)
                            .collect();
                        let clip = state.clip.as_deref().map(|v| &**v);
                        if matches!(state.render_mode, 0 | 2 | 4 | 6) {
                            fill_path(
                                self.canvas,
                                &polys,
                                false,
                                state.fill_rgb(),
                                state.fill_alpha,
                                clip,
                            );
                        }
                        if matches!(state.render_mode, 1 | 2 | 5 | 6) {
                            // Stroke glyph outlines with a hairline.
                            let mut stroke_state = state.clone();
                            stroke_state.line_width = 1.0 / state.ctm.scale().max(0.01);
                            self.stroke_path(&polys, true, &stroke_state);
                        }
                    }
                } else {
                    // No font available anywhere: placeholder box so the
                    // text position is at least visible.
                    let w = width1000 / 1000.0;
                    let corners = [(0.0, 0.0), (w, 0.0), (w, 0.7), (0.0, 0.7)];
                    let poly: Vec<(f32, f32)> = corners
                        .iter()
                        .map(|&(x, y)| render_matrix.point(x, y))
                        .collect();
                    let clip = state.clip.as_deref().map(|v| &**v);
                    fill_path(
                        self.canvas,
                        &[(poly, true)],
                        false,
                        state.fill_rgb(),
                        state.fill_alpha * 0.35,
                        clip,
                    );
                }
            }
            // Word spacing applies to every single-byte
            // code 32 (proof189): a simple font's byte
            // 32, or a composite font that defines code
            // 32 as a single-byte code (its 1-byte key,
            // never the 2-byte key <0020> whose second
            // byte happens to be 32).
            let word_space =
                if (!font.cid && code == 32) || (font.cid && code == ONE_BYTE_CODE_BASE | 32) {
                    state.word_space
                } else {
                    0.0
                };
            if font.vertical {
                // Advance by the exact vertical
                // displacement w1y (typically negative,
                // downward). Tc and Tw are added to the
                // vertical component of the displacement
                // (proof189), so a positive value
                // decreases the spacing; horizontal
                // scaling does not apply vertically.
                let w1y = vertical.map_or(0.0, |(_, _, w1y)| w1y);
                let advance_y = w1y / 1000.0 * fs + state.char_space + word_space;
                *text_matrix = Matrix([1.0, 0.0, 0.0, 1.0, 0.0, advance_y]).mul(*text_matrix);
            } else {
                let mut advance = width1000 / 1000.0 * fs + state.char_space + word_space;
                advance *= state.h_scale / 100.0;
                *text_matrix = Matrix([1.0, 0.0, 0.0, 1.0, advance, 0.0]).mul(*text_matrix);
            }
        }
    }

    fn do_xobject(&mut self, resources: &Obj, name: &str, state: &mut GState, depth: u32) {
        let xobjects = self.resource_dict(resources, "XObject");
        let Some(obj) = dict_get(&xobjects, name).cloned() else {
            return;
        };
        let resolved = self.doc.resolve(&obj);
        let Obj::Stream(dict, raw) = resolved else {
            return;
        };
        // An XObject whose own /OC entry is hidden paints
        // nothing (image or form alike).
        if !self.doc.oc_dict_entry_visible(&dict) {
            return;
        }
        let subtype = self
            .doc
            .dict_resolved(&dict, "Subtype")
            .and_then(|o| o.as_name().map(|s| s.to_string()))
            .unwrap_or_default();
        match subtype.as_str() {
            "Image" => self.draw_image(&dict, &raw, resources, state),
            "Form" => {
                let Ok(bytes) = self.doc.decode_stream(&dict, &raw) else {
                    self.failed = true;
                    return;
                };
                let mut form_state = state.clone();
                // A present-but-malformed Matrix/BBox (wrong
                // type, wrong length, non-finite or overflow
                // element) paints nothing instead of painting
                // at an invented transform/clip.
                let finite_array = |key: &str, len: usize| -> Option<Option<Vec<f32>>> {
                    match self.doc.dict_resolved(&dict, key) {
                        None => Some(None),
                        Some(Obj::Array(a)) if a.len() == len => a
                            .iter()
                            .map(|o| self.doc.resolve(o).as_f32())
                            .collect::<Option<Vec<f32>>>()
                            .map(Some),
                        Some(_) => None,
                    }
                };
                let (Some(matrix), Some(bbox)) =
                    (finite_array("Matrix", 6), finite_array("BBox", 4))
                else {
                    self.failed = true;
                    return;
                };
                if let Some(v) = matrix {
                    form_state.ctm = form_state
                        .ctm
                        .mul(Matrix([v[0], v[1], v[2], v[3], v[4], v[5]]));
                }
                if let Some(v) = bbox {
                    let corners = [
                        form_state.ctm.point(v[0], v[1]),
                        form_state.ctm.point(v[2], v[1]),
                        form_state.ctm.point(v[2], v[3]),
                        form_state.ctm.point(v[0], v[3]),
                    ];
                    form_state.clip = Some(clip_with_path(
                        self.canvas.w,
                        self.canvas.h,
                        form_state.clip.as_ref(),
                        &[(corners.to_vec(), true)],
                        false,
                    ));
                }
                let form_resources = self
                    .doc
                    .dict_resolved(&dict, "Resources")
                    .unwrap_or_else(|| resources.clone());
                let floor = self.marked.len();
                self.run(
                    &bytes,
                    &form_resources,
                    &mut form_state,
                    depth + 1,
                    floor,
                    true,
                );
            }
            _ => {}
        }
    }

    fn inline_image(
        &mut self,
        lex: &mut Lexer,
        resources: &Obj,
        state: &mut GState,
        visible: bool,
    ) {
        // BI key value ... ID <data> EI ; abbreviations per spec table.
        let mut dict: Vec<(String, Obj)> = Vec::new();
        loop {
            lex.skip_ws();
            if lex.pos >= lex.data.len() {
                return;
            }
            if lex.data[lex.pos..].starts_with(b"ID") {
                lex.pos += 2;
                // Single whitespace byte after ID is part of the syntax.
                if lex.pos < lex.data.len() && is_ws(lex.data[lex.pos]) {
                    lex.pos += 1;
                }
                break;
            }
            let Ok(key) = lex.parse_object(0) else { return };
            let Obj::Name(key) = key else { return };
            let Ok(value) = lex.parse_object(0) else {
                return;
            };
            let full_key = match key.as_str() {
                "W" => "Width",
                "H" => "Height",
                "BPC" => "BitsPerComponent",
                "CS" => "ColorSpace",
                "F" => "Filter",
                "DP" => "DecodeParms",
                "D" => "Decode",
                "IM" => "ImageMask",
                "I" => "Interpolate",
                other => other,
            };
            let value = match (full_key, &value) {
                ("ColorSpace", Obj::Name(n)) => Obj::Name(match n.as_str() {
                    "G" => "DeviceGray".into(),
                    "RGB" => "DeviceRGB".into(),
                    "CMYK" => "DeviceCMYK".into(),
                    "I" => "Indexed".into(),
                    other => other.to_string(),
                }),
                ("Filter", Obj::Name(n)) => Obj::Name(match n.as_str() {
                    "AHx" => "ASCIIHexDecode".into(),
                    "A85" => "ASCII85Decode".into(),
                    "LZW" => "LZWDecode".into(),
                    "Fl" => "FlateDecode".into(),
                    "RL" => "RunLengthDecode".into(),
                    "CCF" => "CCITTFaxDecode".into(),
                    "DCT" => "DCTDecode".into(),
                    other => other.to_string(),
                }),
                _ => value,
            };
            dict.push((full_key.to_string(), value));
        }
        // Data runs to whitespace + EI + delimiter.
        let start = lex.pos;
        let mut end = lex.data.len();
        let mut i = start;
        while i + 2 < lex.data.len() {
            if is_ws(lex.data[i])
                && &lex.data[i + 1..i + 3] == b"EI"
                && (i + 3 >= lex.data.len() || is_ws(lex.data[i + 3]) || is_delim(lex.data[i + 3]))
            {
                end = i;
                lex.pos = i + 3;
                break;
            }
            i += 1;
        }
        if end == lex.data.len() {
            lex.pos = lex.data.len();
        }
        if end == lex.data.len() {
            // No EI terminator: the image data is truncated.
            self.failed = true;
            return;
        }
        let raw = lex.data[start..end].to_vec();
        if visible {
            self.draw_image(&dict, &raw, resources, state);
        }
    }

    /// Draw an image XObject / inline image into the unit square under CTM.
    fn draw_image(&mut self, dict: &[(String, Obj)], raw: &[u8], resources: &Obj, state: &GState) {
        let width = self
            .doc
            .dict_resolved(dict, "Width")
            .and_then(|o| o.as_i64())
            .unwrap_or(0);
        let height = self
            .doc
            .dict_resolved(dict, "Height")
            .and_then(|o| o.as_i64())
            .unwrap_or(0);
        if width <= 0
            || height <= 0
            || width > 16384
            || height > 16384
            || width as u64 * height as u64 > MAX_PIXELS
        {
            return;
        }
        let (width, height) = (width as u32, height as u32);
        let is_mask = matches!(
            self.doc.dict_resolved(dict, "ImageMask"),
            Some(Obj::Bool(true))
        );
        let filters: Vec<String> = match self.doc.dict_resolved(dict, "Filter") {
            Some(Obj::Name(n)) => vec![n],
            Some(Obj::Array(a)) => a
                .iter()
                .filter_map(|o| self.doc.resolve(o).as_name().map(|s| s.to_string()))
                .collect(),
            _ => Vec::new(),
        };
        // Decode to RGBA pixels (alpha 255 unless mask/SMask).
        let pixels: Option<Vec<u32>> =
            if filters.len() == 1 && (filters[0] == "DCTDecode" || filters[0] == "DCT") {
                // The JPEG's own dimensions must match the image dict;
                // otherwise pixels would be silently cropped/padded.
                crate::jpeg::decode_jpeg(raw).ok().and_then(|img| {
                    (img.width == width && img.height == height).then_some(img.pixels)
                })
            } else {
                match self.doc.decode_stream(dict, raw) {
                    Ok(samples) => self.samples_to_pixels(
                        dict, &samples, width, height, is_mask, resources, state,
                    ),
                    Err(_) => None,
                }
            };
        let Some(mut pixels) = pixels else { return };
        if pixels.len() != (width * height) as usize {
            return;
        }
        // SMask alpha.
        if let Some(Obj::Stream(sdict, sraw)) = self.doc.dict_resolved(dict, "SMask") {
            if let Some(alpha) = self.decode_gray_image(&sdict, &sraw) {
                let (aw, ah, alpha) = alpha;
                for y in 0..height {
                    for x in 0..width {
                        let ax = (x as u64 * aw as u64 / width as u64) as u32;
                        let ay = (y as u64 * ah as u64 / height as u64) as u32;
                        let a = alpha[(ay * aw + ax) as usize];
                        let idx = (y * width + x) as usize;
                        pixels[idx] = (pixels[idx] & 0x00FF_FFFF) | ((a as u32) << 24);
                    }
                }
            }
        }
        // Rasterize the transformed unit square with inverse mapping.
        let corners = [
            state.ctm.point(0.0, 0.0),
            state.ctm.point(1.0, 0.0),
            state.ctm.point(1.0, 1.0),
            state.ctm.point(0.0, 1.0),
        ];
        let min_x = corners.iter().map(|c| c.0).fold(f32::INFINITY, f32::min);
        let max_x = corners
            .iter()
            .map(|c| c.0)
            .fold(f32::NEG_INFINITY, f32::max);
        let min_y = corners.iter().map(|c| c.1).fold(f32::INFINITY, f32::min);
        let max_y = corners
            .iter()
            .map(|c| c.1)
            .fold(f32::NEG_INFINITY, f32::max);
        let x0 = (min_x.floor() as i32).max(0);
        let y0 = (min_y.floor() as i32).max(0);
        let x1 = (max_x.ceil() as i32).min(self.canvas.w as i32);
        let y1 = (max_y.ceil() as i32).min(self.canvas.h as i32);
        let Some(inverse) = state.ctm.inverse() else {
            return;
        };
        let clip = state.clip.as_deref().map(|v| &**v);
        for y in y0..y1 {
            for x in x0..x1 {
                let (u, v) = inverse.point(x as f32 + 0.5, y as f32 + 0.5);
                if !(0.0..1.0).contains(&u) || !(0.0..1.0).contains(&v) {
                    continue;
                }
                // First sample row is at the top of the unit square.
                let sx = ((u * width as f32) as u32).min(width - 1);
                let sy = (((1.0 - v) * height as f32) as u32).min(height - 1);
                let px = pixels[(sy * width + sx) as usize];
                let alpha = ((px >> 24) & 0xff) as f32 / 255.0;
                self.canvas
                    .blend(x, y, px & 0x00FF_FFFF, alpha * state.fill_alpha, clip);
            }
        }
    }

    fn decode_gray_image(&self, dict: &[(String, Obj)], raw: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
        let width = self.doc.dict_resolved(dict, "Width")?.as_i64()?;
        let height = self.doc.dict_resolved(dict, "Height")?.as_i64()?;
        if width <= 0
            || height <= 0
            || width > 16384
            || height > 16384
            || width as u64 * height as u64 > MAX_PIXELS
        {
            return None;
        }
        let (width, height) = (width as u32, height as u32);
        let bpc = match self.doc.dict_resolved(dict, "BitsPerComponent") {
            None => 8,
            Some(o) => o.as_i64()?,
        };
        if ![1, 2, 4, 8, 16].contains(&bpc) {
            return None;
        }
        let bpc = bpc as u32;
        let samples = self.doc.decode_stream(dict, raw).ok()?;
        let row_bytes = (width as usize * bpc as usize).div_ceil(8);
        if samples.len() < row_bytes * height as usize {
            return None;
        }
        let mut out = Vec::with_capacity((width * height) as usize);
        let mut reader = SampleReader::new(&samples, bpc);
        for _y in 0..height {
            reader.align_row(width as usize);
            for _x in 0..width {
                out.push(reader.next_scaled());
            }
        }
        Some((width, height, out))
    }

    fn samples_to_pixels(
        &self,
        dict: &[(String, Obj)],
        samples: &[u8],
        width: u32,
        height: u32,
        is_mask: bool,
        resources: &Obj,
        state: &GState,
    ) -> Option<Vec<u32>> {
        let bpc = match self.doc.dict_resolved(dict, "BitsPerComponent") {
            None => {
                if is_mask {
                    1
                } else {
                    8
                }
            }
            Some(o) => o.as_i64()?,
        };
        if is_mask {
            if bpc != 1 {
                return None;
            }
        } else if ![1, 2, 4, 8, 16].contains(&bpc) {
            return None;
        }
        let bpc = bpc as u32;
        let decode: Vec<f32> = match self.doc.dict_resolved(dict, "Decode") {
            None => Vec::new(),
            Some(Obj::Array(a)) => {
                let mut out = Vec::with_capacity(a.len());
                for o in &a {
                    out.push(self.doc.resolve(o).as_f32().filter(|v| v.is_finite())?);
                }
                out
            }
            Some(_) => return None,
        };
        if width as u64 * height as u64 > MAX_PIXELS {
            return None;
        }
        if is_mask {
            if !decode.is_empty() && decode.len() != 2 {
                return None;
            }
            if samples.len() < (width as usize).div_ceil(8) * height as usize {
                return None;
            }
            // Stencil: sample 1 (or Decode [1 0] inverted) paints fill color.
            let invert = decode.first().copied().unwrap_or(0.0) > 0.5;
            let rgb = state.fill_rgb();
            let mut reader = SampleReader::new(samples, 1);
            let row_bits = width as usize;
            let mut out = Vec::with_capacity((width * height) as usize);
            for _y in 0..height {
                reader.align_row(row_bits);
                for _x in 0..width {
                    let bit = reader.next_raw() != 0;
                    let paint = bit ^ invert;
                    out.push(if paint { 0xFF00_0000 | rgb } else { 0 });
                }
            }
            return Some(out);
        }
        let space = match self.doc.dict_resolved(dict, "ColorSpace") {
            Some(cs) => self.colorspace(resources, &cs, 0),
            None => ColorSpace::Gray,
        };
        let components = space.components();
        if !decode.is_empty() && decode.len() != components * 2 {
            return None;
        }
        let row_bytes = (width as usize * components * bpc as usize).div_ceil(8);
        if samples.len() < row_bytes * height as usize {
            return None;
        }
        let mut reader = SampleReader::new(samples, bpc);
        let row_samples = width as usize * components;
        let mut out = Vec::with_capacity((width * height) as usize);
        for _y in 0..height {
            reader.align_row(row_samples);
            for _x in 0..width {
                let mut comps = Vec::with_capacity(components);
                for c in 0..components {
                    let raw = reader.next_raw();
                    let max = ((1u64 << bpc) - 1) as f32;
                    let mut v = raw as f32 / max;
                    if decode.len() >= (c + 1) * 2 {
                        let (dmin, dmax) = (decode[c * 2], decode[c * 2 + 1]);
                        v = dmin + v * (dmax - dmin);
                    }
                    // Indexed colorspace wants the raw index, not scaled.
                    if matches!(space, ColorSpace::Indexed { .. }) {
                        v = raw as f32 / 255.0;
                    }
                    comps.push(v);
                }
                out.push(0xFF00_0000 | space.to_rgb(&comps));
            }
        }
        Some(out)
    }
}

/// Bit-packed sample reader with per-row byte alignment.
struct SampleReader<'a> {
    data: &'a [u8],
    bpc: u32,
    bit_pos: usize,
    row_start_bit: usize,
    row_samples: usize,
    in_row: usize,
}

impl<'a> SampleReader<'a> {
    fn new(data: &'a [u8], bpc: u32) -> SampleReader<'a> {
        SampleReader {
            data,
            bpc: bpc.clamp(1, 16),
            bit_pos: 0,
            row_start_bit: 0,
            row_samples: 0,
            in_row: 0,
        }
    }
    fn align_row(&mut self, row_samples: usize) {
        if self.row_samples != 0 {
            // Advance to the next byte boundary after the previous row.
            let row_bits = self.row_samples * self.bpc as usize;
            let next = self.row_start_bit + row_bits.div_ceil(8) * 8;
            self.bit_pos = next;
        }
        self.row_start_bit = self.bit_pos;
        self.row_samples = row_samples;
        self.in_row = 0;
    }
    fn next_raw(&mut self) -> u32 {
        let mut v = 0u32;
        for _ in 0..self.bpc {
            let byte = self.data.get(self.bit_pos / 8).copied().unwrap_or(0);
            let bit = (byte >> (7 - (self.bit_pos % 8))) & 1;
            v = (v << 1) | bit as u32;
            self.bit_pos += 1;
        }
        self.in_row += 1;
        v
    }
    fn next_scaled(&mut self) -> u8 {
        let raw = self.next_raw();
        let max = ((1u64 << self.bpc) - 1) as u32;
        (raw * 255 / max.max(1)) as u8
    }
}

/// Flatten a TrueType contour (quadratic, implied on-curve midpoints) into
/// device-space polygon points. Glyph units are divided by `upem` first,
/// then `matrix` (glyph em space -> device) is applied.
fn flatten_contour(points: &[crabby_text::Point], upem: f32, matrix: Matrix) -> Vec<(f32, f32)> {
    if points.is_empty() {
        return Vec::new();
    }
    // Expand to an explicit on/off-curve sequence.
    let mut seq: Vec<(f32, f32, bool)> = Vec::new();
    for p in points {
        seq.push((p.x / upem, p.y / upem, p.on_curve));
    }
    // Determine start point.
    let (start, start_idx) = if seq[0].2 {
        ((seq[0].0, seq[0].1), 1)
    } else if seq[seq.len() - 1].2 {
        let last = seq[seq.len() - 1];
        ((last.0, last.1), 0)
    } else {
        (
            (
                (seq[0].0 + seq[seq.len() - 1].0) / 2.0,
                (seq[0].1 + seq[seq.len() - 1].1) / 2.0,
            ),
            0,
        )
    };
    let mut out = vec![matrix.point(start.0, start.1)];
    let mut current = start;
    let n = seq.len();
    let mut i = start_idx;
    let mut visited = 0;
    while visited < n {
        let p = seq[i % n];
        visited += 1;
        i += 1;
        if p.2 {
            out.push(matrix.point(p.0, p.1));
            current = (p.0, p.1);
        } else {
            // Quadratic control point; end is next on-curve or midpoint.
            let next = seq[i % n];
            let end = if next.2 {
                (next.0, next.1)
            } else {
                ((p.0 + next.0) / 2.0, (p.1 + next.1) / 2.0)
            };
            if next.2 {
                visited += 1;
                i += 1;
            }
            let steps = 10;
            for s in 1..=steps {
                let t = s as f32 / steps as f32;
                let mt = 1.0 - t;
                let x = mt * mt * current.0 + 2.0 * mt * t * p.0 + t * t * end.0;
                let y = mt * mt * current.1 + 2.0 * mt * t * p.1 + t * t * end.1;
                out.push(matrix.point(x, y));
            }
            current = end;
        }
    }
    out
}

/// Convenience: render the first page of a PDF to fit `max_w` x `max_h`.
pub fn render_pdf_first_page(data: &[u8], max_w: u32, max_h: u32) -> Result<Image> {
    let doc = PdfDocument::open(data)?;
    doc.render_page_fit(0, max_w, max_h)
}

/// True if the bytes look like a PDF.
pub fn is_pdf(data: &[u8]) -> bool {
    match find_subslice(&data[..data.len().min(1024)], b"%PDF-") {
        Some(header) => {
            let v = data.get(header + 5..header + 8).unwrap_or(&[]);
            v.len() == 3 && v[1] == b'.' && v[2].is_ascii_digit() && (v[0] == b'1' || v == b"2.0")
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }
    fn basic() -> Vec<u8> {
        fixture(include_str!("pdf_fixture_basic.hex").trim())
    }
    fn px(img: &Image, x: u32, y: u32) -> (u32, u32, u32) {
        let p = img.pixel(x, y);
        ((p >> 16) & 0xff, (p >> 8) & 0xff, p & 0xff)
    }
    fn dark_count(img: &Image, x0: u32, y0: u32, x1: u32, y1: u32) -> usize {
        let mut n = 0;
        for y in y0..y1.min(img.height) {
            for x in x0..x1.min(img.width) {
                let (r, g, b) = px(img, x, y);
                if r < 100 && g < 100 && b < 100 {
                    n += 1;
                }
            }
        }
        n
    }

    #[test]
    fn basic_pages_and_vector() {
        let doc = PdfDocument::open(&basic()).unwrap();
        assert_eq!(doc.page_count(), 2);
        assert_eq!(doc.page_size(0), Some((612.0, 792.0)));
        assert_eq!(doc.page_size(1), Some((792.0, 612.0))); // rotated
        let img = doc.render_page(0, 1.0).unwrap();
        assert_eq!((img.width, img.height), (612, 792));
        // Red rect 40..240 x, 700..760 y (PDF) -> device y 32..92.
        assert_eq!(px(&img, 100, 60), (255, 0, 0));
        // Blue stroked rect interior is white, border blue.
        assert_eq!(px(&img, 140, 140), (255, 255, 255));
        assert_eq!(px(&img, 40, 140), (0, 0, 255));
        // Green curve blob around (450, 700) PDF -> device (450, 92).
        let (r, g, b) = px(&img, 455, 100);
        assert!(g > 100 && r < 80 && b < 80, "curve fill {r},{g},{b}");
        // Orange clipped band at bottom (PDF y<200 -> device y>592),
        // but yellow rect drawn after clip restore at PDF (500..580,100..180).
        assert_eq!(px(&img, 100, 700), (255, 128, 0));
        assert_eq!(px(&img, 540, 650), (255, 255, 0));
        // Above the clip band, background stays white.
        assert_eq!(px(&img, 100, 300), (255, 255, 255));
    }

    #[test]
    fn basic_text_renders() {
        let doc = PdfDocument::open(&basic()).unwrap();
        let img = doc.render_page(0, 1.0).unwrap();
        // "Hello PDF!" 36pt at PDF (40,540): device y ~ 792-540-36=216..252.
        let dark = dark_count(&img, 35, 210, 320, 260);
        assert!(dark > 300, "headline glyphs dark pixels: {dark}");
        // Times-Bold blue line at y=500: blue-ish pixels present.
        let mut blue = 0;
        for y in 265..300 {
            for x in 35..320 {
                let (r, _g, b) = px(&img, x, y);
                if b > 120 && r < 110 {
                    blue += 1;
                }
            }
        }
        assert!(blue > 100, "blue text pixels: {blue}");
        // Courier + WinAnsi lines.
        assert!(dark_count(&img, 35, 315, 320, 345) > 80);
        assert!(dark_count(&img, 35, 355, 320, 380) > 60);
    }

    #[test]
    fn rotated_second_page() {
        let doc = PdfDocument::open(&basic()).unwrap();
        let img = doc.render_page(1, 1.0).unwrap();
        assert_eq!((img.width, img.height), (792, 612));
        // Red 300x300 square at PDF origin; rotated 90 CW it lands at
        // device x 0..300, y 0..300 (top-left).
        assert_eq!(px(&img, 100, 100), (255, 0, 0));
        assert_eq!(px(&img, 700, 500), (255, 255, 255));
        assert!(dark_count(&img, 0, 0, 792, 612) > 200, "page two text");
    }

    #[test]
    fn xref_stream_and_object_stream() {
        let data = fixture(include_str!("pdf_fixture_objstm.hex").trim());
        let doc = PdfDocument::open(&data).unwrap();
        assert_eq!(doc.page_count(), 1);
        let img = doc.render_page(0, 1.0).unwrap();
        // Green rect PDF (50..350, 600..700) -> device y 92..192.
        assert_eq!(px(&img, 60, 100), (0, 128, 0));
        // White text inside: some near-white pixels in the text band that
        // are surrounded by green (count white in band).
        let mut white = 0;
        for y in 130..165 {
            for x in 65..330 {
                if px(&img, x, y) == (255, 255, 255) {
                    white += 1;
                }
            }
        }
        assert!(white > 200, "white glyph pixels: {white}");
    }

    /// zlib stream of stored DEFLATE blocks (test fixture
    /// FlateDecode payload without a compressor).
    fn zlib_stored(data: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x01];
        for (idx, chunk) in data.chunks(65535).enumerate() {
            let last = (idx + 1) * 65535 >= data.len();
            out.push(u8::from(last));
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in data {
            a = (a + byte as u32) % 65521;
            b = (b + a) % 65521;
        }
        out.extend_from_slice(&((b << 16) | a).to_be_bytes());
        out
    }

    /// Hybrid-reference fixture (ISO 32000 §7.5.8.4) with
    /// conflicting entries: the classic table covers only
    /// plain objects, points object 5 at a stale decoy content
    /// stream and object 13 at a plain dict; the `/XRefStm`
    /// stream locates the compressed objects, points 5 at the
    /// real content and frees 13. Returns the bytes and the
    /// table offset (for incremental updates).
    fn hybrid_fixture() -> (Vec<u8>, usize) {
        let contained: Vec<(u32, &str)> = vec![
            (1, "<< /Type /Catalog /Pages 2 0 R >>"),
            (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
            (3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 5 0 R >>"),
            (7, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"),
            (10, "<< /Title (Hybrid) >>"),
        ];
        let mut header = String::new();
        let mut bodies = String::new();
        for (num, body) in &contained {
            header.push_str(&format!("{num} {} ", bodies.len()));
            bodies.push_str(body);
            bodies.push('\n');
        }
        let objstm_data = zlib_stored(format!("{header}{bodies}").as_bytes());
        let mut pdf: Vec<u8> = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".to_vec();
        let mut offsets: HashMap<u32, usize> = HashMap::new();
        let stale = "BT /F1 24 Tf 56 700 Td (Stale) Tj ET\n";
        let decoy5 = pdf.len();
        pdf.extend_from_slice(
            format!(
                "5 0 obj\n<< /Length {} >>\nstream\n{stale}endstream\nendobj\n",
                stale.len()
            )
            .as_bytes(),
        );
        let content =
            "0 0 0 rg 50 600 200 100 re f\nBT /F1 24 Tf 1 1 1 rg 56 640 Td (Hybrid) Tj ET\n";
        offsets.insert(5, pdf.len());
        pdf.extend_from_slice(
            format!(
                "5 0 obj\n<< /Length {} >>\nstream\n{content}endstream\nendobj\n",
                content.len()
            )
            .as_bytes(),
        );
        offsets.insert(11, pdf.len());
        pdf.extend_from_slice(
            format!(
                "11 0 obj\n<< /Type /ObjStm /N {} /First {} /Length {} /Filter /FlateDecode >>\nstream\n",
                contained.len(),
                header.len(),
                objstm_data.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&objstm_data);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let extra13 = pdf.len();
        pdf.extend_from_slice(b"13 0 obj\n<< /Title (Deleted by stream) >>\nendobj\n");
        offsets.insert(12, pdf.len());
        let contained_index: HashMap<u32, u32> = contained
            .iter()
            .enumerate()
            .map(|(i, (num, _))| (*num, i as u32))
            .collect();
        let mut rows: Vec<u8> = Vec::new();
        for num in 0..14u32 {
            match (contained_index.get(&num), offsets.get(&num)) {
                (Some(index), _) => {
                    rows.push(2);
                    rows.extend_from_slice(&11u32.to_be_bytes());
                    rows.extend_from_slice(&(*index as u16).to_be_bytes());
                }
                // Plain objects, except 13 which the stream
                // frees while the table marks it in use.
                (None, Some(offset)) if num != 13 => {
                    rows.push(1);
                    rows.extend_from_slice(&(*offset as u32).to_be_bytes());
                    rows.extend_from_slice(&0u16.to_be_bytes());
                }
                _ => rows.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff]),
            }
        }
        let xref_data = zlib_stored(&rows);
        pdf.extend_from_slice(
            format!(
                "12 0 obj\n<< /Type /XRef /Size 14 /Root 1 0 R /Info 10 0 R \
                 /W [1 4 2] /Index [0 14] /Length {} /Filter /FlateDecode >>\nstream\n",
                xref_data.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&xref_data);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        // Table subsections cover only plain objects (the
        // canonical hybrid split); 5 and 13 are the conflicts.
        let table_at = pdf.len();
        pdf.extend_from_slice(b"xref\n0 1\n0000000000 65535 f \n5 1\n");
        pdf.extend_from_slice(format!("{decoy5:010} 00000 n \n").as_bytes());
        pdf.extend_from_slice(b"11 3\n");
        for num in [11u32, 12] {
            pdf.extend_from_slice(format!("{:010} 00000 n \n", offsets[&num]).as_bytes());
        }
        pdf.extend_from_slice(format!("{extra13:010} 00000 n \n").as_bytes());
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size 14 /Root 1 0 R /Info 10 0 R /XRefStm {} >>\n\
                 startxref\n{table_at}\n%%EOF\n",
                offsets[&12]
            )
            .as_bytes(),
        );
        (pdf, table_at)
    }

    #[test]
    fn hybrid_reference_stream_wins_over_table() {
        let (data, _) = hybrid_fixture();
        let doc = PdfDocument::open(&data).unwrap();
        assert_eq!(doc.page_count(), 1);
        assert!(
            matches!(doc.xref.get(&1), Some(XrefEntry::Compressed(11, _))),
            "catalog must resolve through the stream: {:?}",
            doc.xref.get(&1)
        );
        assert_eq!(doc.xref.get(&13), Some(&XrefEntry::Free));
        assert!(matches!(doc.get_object(13), Obj::Null));
        match doc.get_object(5) {
            Obj::Stream(_, raw) => {
                let text = String::from_utf8_lossy(&raw);
                assert!(text.contains("Hybrid"), "{text}");
                assert!(!text.contains("Stale"), "table decoy won: {text}");
            }
            other => panic!("content object is not a stream: {other:?}"),
        }
        let img = doc.render_page(0, 1.0).unwrap();
        assert!(
            dark_count(&img, 50, 92, 250, 192) > 1000,
            "black rect rendered"
        );
    }

    #[test]
    fn hybrid_corrupt_xref_stm_recovers_via_object_stream_scan() {
        // Corrupt companion pointers (past EOF, negative, at a
        // stale classic table appended after %%EOF): the table
        // half alone cannot reach the compressed catalog, so
        // open must recover via plain scan + object-stream
        // expansion instead of refusing — and the stale table
        // must not merge with stream-wins precedence (its
        // free entry for the object stream would lose the
        // catalog again). The crabby-pdf scan layer reports
        // the defect; rendering recovers.
        let (data, table_at) = hybrid_fixture();
        let with_value = |bytes: &[u8], value: &str| -> Vec<u8> {
            let at = bytes.windows(9).position(|w| w == b"/XRefStm ").unwrap() + 9;
            let digits = bytes[at..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let mut out = bytes[..at].to_vec();
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(&bytes[at + digits..]);
            out
        };
        let mut stale = data.clone();
        let stale_at = stale.len();
        stale.extend_from_slice(
            b"xref\n11 1\n0000000000 65535 f \n\
              trailer\n<< /Size 14 /Root 1 0 R /Info 10 0 R >>\n",
        );
        let stale = with_value(&stale, &stale_at.to_string());

        for (name, bytes) in [
            ("past end of file", with_value(&data, "999999")),
            ("negative offset", with_value(&data, "-5")),
            ("self-pointer", with_value(&data, &table_at.to_string())),
            ("stale classic table", stale),
        ] {
            let doc = PdfDocument::open(&bytes)
                .unwrap_or_else(|e| panic!("{name}: corrupt /XRefStm must recover: {e:?}"));
            assert_eq!(doc.page_count(), 1, "{name}");
            assert!(
                matches!(doc.xref.get(&1), Some(XrefEntry::Compressed(11, _))),
                "{name}: catalog recovered from object stream: {:?}",
                doc.xref.get(&1)
            );
            assert!(
                matches!(doc.xref.get(&11), Some(XrefEntry::Normal(_))),
                "{name}: object stream itself not freed by stale table: {:?}",
                doc.xref.get(&11)
            );
        }
    }

    #[test]
    fn incremental_free_entry_shadows_older_revision() {
        // Update section frees the content object (5): the
        // hybrid stream's type-1 entry in the older revision
        // must not resurrect it.
        let (mut data, table_at) = hybrid_fixture();
        let xref_at = data.len();
        data.extend_from_slice(
            format!(
                "xref\n5 1\n0000000000 65535 f \n\
                 trailer\n<< /Size 14 /Root 1 0 R /Info 10 0 R /Prev {table_at} >>\n\
                 startxref\n{xref_at}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let doc = PdfDocument::open(&data).unwrap();
        assert_eq!(doc.page_count(), 1);
        assert_eq!(doc.xref.get(&5), Some(&XrefEntry::Free));
        assert!(matches!(doc.get_object(5), Obj::Null));
        let img = doc.render_page(0, 1.0).unwrap();
        assert_eq!(
            dark_count(&img, 50, 92, 250, 192),
            0,
            "freed content not drawn"
        );
    }

    #[test]
    fn images_dct_flate_mask_inline() {
        let data = fixture(include_str!("pdf_fixture_images.hex").trim());
        let doc = PdfDocument::open(&data).unwrap();
        let img = doc.render_page(0, 1.0).unwrap();
        // JPEG at PDF (40..240, 550..700) -> device y 92..242; gradient
        // blue channel ~128, red increases with x.
        let (r1, _g1, b1) = px(&img, 60, 150);
        let (r2, _g2, _b2) = px(&img, 220, 150);
        assert!(b1 > 90 && b1 < 170, "jpeg blue {b1}");
        assert!(r2 > r1 + 60, "jpeg red gradient {r1} -> {r2}");
        // Flate RGB image PDF (300..500, 500..700): red=255, green grows
        // downward in image rows (top row green 0).
        let (r, g, b) = px(&img, 400, 110);
        assert!(r > 240 && g < 60 && b < 30, "flate top {r},{g},{b}");
        let (r, g, _b) = px(&img, 400, 280);
        assert!(r > 240 && g > 150, "flate bottom {r},{g}");
        // Image mask blue checker PDF (40..200, 300..460) -> device
        // y 332..492: both blue and white present.
        let mut blue = 0;
        let mut white = 0;
        for y in 340..485 {
            for x in 45..195 {
                match px(&img, x, y) {
                    (0, 0, 255) => blue += 1,
                    (255, 255, 255) => white += 1,
                    _ => {}
                }
            }
        }
        assert!(blue > 1000 && white > 1000, "mask checker {blue}/{white}");
        // Inline 2x2 image PDF (400..500, 200..300) -> device y 492..592.
        // Top-left red, top-right green, bottom-left blue, bottom-right yellow.
        assert_eq!(px(&img, 425, 517), (255, 0, 0));
        assert_eq!(px(&img, 475, 517), (0, 255, 0));
        assert_eq!(px(&img, 425, 567), (0, 0, 255));
        assert_eq!(px(&img, 475, 567), (255, 255, 0));
    }

    #[test]
    fn fit_and_first_page_helper() {
        let img = render_pdf_first_page(&basic(), 306, 396).unwrap();
        assert_eq!((img.width, img.height), (306, 396));
        assert!(is_pdf(&basic()));
        assert!(!is_pdf(b"not a pdf"));
    }

    #[test]
    fn optional_content_hidden_layers_do_not_paint() {
        // Synthetic spec-built fixture (ISO 32000 \u{00a7}8.11),
        // cross-checked with Poppler pdftoppm: the OFF layer's
        // red rect and the hidden form's magenta rect are
        // absent, the ON layer's green rect and the /VE
        // membership's blue rect paint. (Poppler diverges on
        // /Design intent and /AS usage applications, which it
        // ignores; those are covered on the extraction side.)
        fn make_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
            let mut pdf = b"%PDF-1.6\n".to_vec();
            let mut offsets = Vec::new();
            for (i, body) in objects.iter().enumerate() {
                offsets.push(pdf.len());
                pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
                pdf.extend_from_slice(body);
                pdf.extend_from_slice(b"\nendobj\n");
            }
            let xref = pdf.len();
            pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
            pdf.extend_from_slice(b"0000000000 65535 f \n");
            for off in &offsets {
                pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            pdf.extend_from_slice(
                format!(
                    "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                    objects.len() + 1
                )
                .as_bytes(),
            );
            pdf
        }
        fn stream_obj(dict_extra: &str, data: &[u8]) -> Vec<u8> {
            let mut out =
                format!("<< /Length {} {dict_extra} >>\nstream\n", data.len()).into_bytes();
            out.extend_from_slice(data);
            out.extend_from_slice(b"\nendstream");
            out
        }
        let content = b"1 0 0 rg /OC /Off BDC 72 650 100 40 re f EMC \
            0 1 0 rg /OC /On BDC 72 590 100 40 re f EMC \
            0 0 1 rg /OC /VE BDC 72 530 100 40 re f EMC \
            /OC /On BDC /OC /Off BDC 1 0 1 rg 72 470 100 40 re f EMC EMC \
            /HiddenForm Do /VisibleForm Do \
            0 0 0 rg /OC /BadVE BDC 72 290 100 40 re f EMC";
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R /OCProperties << /OCGs [6 0 R 7 0 R] \
               /D << /BaseState /ON /OFF [7 0 R] >> >> >>"
                .to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
               /Resources << /Properties << /On 6 0 R /Off 7 0 R /VE 8 0 R /BadVE 9 0 R >> \
                             /XObject << /HiddenForm 10 0 R /VisibleForm 11 0 R >> >> \
               /Contents 4 0 R >>"
                .to_vec(),
            stream_obj("", content),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
            b"<< /Type /OCG /Name (On layer) >>".to_vec(),
            b"<< /Type /OCG /Name (Off layer) >>".to_vec(),
            b"<< /Type /OCMD /VE [/And 6 0 R [/Not 7 0 R]] >>".to_vec(),
            b"<< /Type /OCMD /VE [/Xor 6 0 R 7 0 R] >>".to_vec(),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 612 792] /OC 7 0 R",
                b"1 0 1 rg 72 410 100 40 re f",
            ),
            stream_obj(
                "/Type /XObject /Subtype /Form /BBox [0 0 612 792] /OC 6 0 R",
                b"1 1 0 rg 72 350 100 40 re f",
            ),
        ];
        let mut doc = PdfDocument::open(&make_pdf(&objects)).unwrap();
        let groups = doc.optional_content_groups();
        assert_eq!(groups.len(), 2);
        assert!(groups[0].visible && !groups[1].visible);
        assert_eq!(groups[1].name, "Off layer");
        let img = doc.render_page(0, 1.0).unwrap();
        // Rect centres: PDF y -> device y = 792 - y.
        assert_eq!(
            px(&img, 120, 792 - 670),
            (255, 255, 255),
            "OFF layer red hidden"
        );
        assert_eq!(
            px(&img, 120, 792 - 610),
            (0, 255, 0),
            "ON layer green paints"
        );
        assert_eq!(
            px(&img, 120, 792 - 550),
            (0, 0, 255),
            "VE membership blue paints"
        );
        assert_eq!(
            px(&img, 120, 792 - 490),
            (255, 255, 255),
            "nested hidden magenta"
        );
        assert_eq!(
            px(&img, 120, 792 - 430),
            (255, 255, 255),
            "hidden form magenta"
        );
        assert_eq!(
            px(&img, 120, 792 - 370),
            (255, 255, 0),
            "visible form yellow"
        );
        assert_eq!(
            px(&img, 120, 792 - 310),
            (255, 255, 255),
            "unsupported VE black hidden"
        );
        assert!(
            doc.optional_content_warnings()
                .iter()
                .any(|w| w.contains("/Xor")),
            "{:?}",
            doc.optional_content_warnings()
        );

        // Session override (Layers panel): OFF layer on paints
        // red, and the /VE And(On, Not(Off)) membership flips
        // hidden; clearing restores the default rendering.
        assert!(!doc.set_optional_content_override(99, Some(true)));
        assert!(doc.set_optional_content_override(7, Some(true)));
        assert_eq!(doc.optional_content_visible(7), Some(true));
        assert_eq!(doc.optional_content_visible(99), None);
        let img = doc.render_page(0, 1.0).unwrap();
        assert_eq!(px(&img, 120, 792 - 670), (255, 0, 0), "override paints red");
        assert_eq!(
            px(&img, 120, 792 - 550),
            (255, 255, 255),
            "VE membership follows override"
        );
        doc.clear_optional_content_overrides();
        assert_eq!(doc.optional_content_visible(7), Some(false));
        let img = doc.render_page(0, 1.0).unwrap();
        assert_eq!(
            px(&img, 120, 792 - 670),
            (255, 255, 255),
            "default restored"
        );
        assert_eq!(px(&img, 120, 792 - 550), (0, 0, 255), "VE blue back");

        // Session configuration (alternate /Configs entry):
        // raw states flip both layers; the /VE membership
        // follows. An intent list that exempts both groups
        // makes them visible regardless of state. Clearing
        // restores the default configuration exactly.
        doc.set_optional_content_session_config(
            Some(&[(6, false), (7, true)]),
            &["View".to_string()],
        );
        assert_eq!(doc.optional_content_visible(6), Some(false));
        assert_eq!(doc.optional_content_visible(7), Some(true));
        let img = doc.render_page(0, 1.0).unwrap();
        assert_eq!(px(&img, 120, 792 - 670), (255, 0, 0), "session config red");
        assert_eq!(
            px(&img, 120, 792 - 610),
            (255, 255, 255),
            "session config hides green"
        );
        doc.set_optional_content_session_config(
            Some(&[(6, false), (7, false)]),
            &["Design".to_string()],
        );
        assert_eq!(
            doc.optional_content_visible(6),
            Some(true),
            "intent-exempt under session config"
        );
        doc.set_optional_content_session_config(None, &[]);
        assert_eq!(doc.optional_content_visible(6), Some(true));
        assert_eq!(doc.optional_content_visible(7), Some(false));
        let img = doc.render_page(0, 1.0).unwrap();
        assert_eq!(px(&img, 120, 792 - 610), (0, 255, 0), "default green back");
    }

    #[test]
    fn garbage_and_encrypted_rejected() {
        assert!(PdfDocument::open(b"hello world").is_err());
        assert!(PdfDocument::open(b"%PDF-1.7 garbage").is_err());
        // Truncations/mutations must not panic.
        let data = basic();
        for cut in (0..data.len()).step_by(37) {
            let _ = PdfDocument::open(&data[..cut]).map(|d| d.render_page(0, 0.25));
        }
        let mut mutated = data.clone();
        for i in (0..mutated.len()).step_by(13) {
            mutated[i] ^= 0xFF;
            let _ = PdfDocument::open(&mutated).map(|d| d.render_page(0, 0.25));
            mutated[i] ^= 0xFF;
        }
    }

    #[test]
    fn filters_ascii85_runlength_lzw() {
        assert_eq!(
            apply_filter("ASCII85Decode", b"87cURDZ", None).unwrap(),
            b"Hello"
        );
        assert_eq!(
            apply_filter(
                "RunLengthDecode",
                &[2, b'a', b'b', b'c', 254, b'x', 128],
                None
            )
            .unwrap(),
            b"abcxxx"
        );
        assert_eq!(
            apply_filter("ASCIIHexDecode", b"48656c6c6f>", None).unwrap(),
            b"Hello"
        );
        // LZW: encode "abababab" by hand via a tiny encoder in-test is
        // overkill; verify clear/EOD handling and literal codes.
        // Codes (9-bit): 256, 'a'(97), 'b'(98), 257.
        let codes = [256u32, 97, 98, 257];
        let mut bits: Vec<bool> = Vec::new();
        for c in codes {
            for i in (0..9).rev() {
                bits.push((c >> i) & 1 == 1);
            }
        }
        while bits.len() % 8 != 0 {
            bits.push(false);
        }
        let bytes: Vec<u8> = bits
            .chunks(8)
            .map(|chunk| chunk.iter().fold(0u8, |acc, &b| (acc << 1) | b as u8))
            .collect();
        assert_eq!(apply_filter("LZWDecode", &bytes, None).unwrap(), b"ab");
    }

    #[test]
    fn tounicode_and_glyph_names() {
        // Count prefixes are section grammar (proof179).
        let cmap = b"2 beginbfchar\n<0001> <0041>\n<0002> <00660069>\nendbfchar\n\
                     1 beginbfrange\n<0010> <0012> <0030>\nendbfrange";
        let map = parse_tounicode(cmap);
        assert_eq!(map.get(&1).map(|s| s.as_str()), Some("A"));
        assert_eq!(map.get(&2).map(|s| s.as_str()), Some("fi"));
        assert_eq!(map.get(&0x10).map(|s| s.as_str()), Some("0"));
        assert_eq!(map.get(&0x12).map(|s| s.as_str()), Some("2"));
        assert_eq!(glyph_name_unicode("A"), Some("A".into()));
        assert_eq!(glyph_name_unicode("uni20AC"), Some("€".into()));
        assert_eq!(
            glyph_name_unicode("eacute").map(|s| s.chars().count()),
            Some(2)
        );
        assert_eq!(winansi_char(0x93), '\u{201C}');
        assert_eq!(winansi_char(0xE9), 'é');
    }

    #[test]
    fn proof87_pdf_hostile_false_ready() {
        let mut fails: Vec<String> = Vec::new();
        macro_rules! check {
            ($cond:expr, $msg:expr) => {
                if !($cond) {
                    fails.push(format!($msg));
                }
            };
        }
        fn replace_once(data: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
            assert_eq!(from.len(), to.len());
            let at = data
                .windows(from.len())
                .position(|w| w == from)
                .expect("fixture pattern");
            let mut out = data.to_vec();
            out[at..at + from.len()].copy_from_slice(to);
            out
        }
        // Lexer: invalid/unterminated strings, non-PDF numbers,
        // overflowing indirect references.
        for bad in [
            &b"<zz>"[..],
            b"<4142",
            b"(abc",
            b"1e5",
            b"inf",
            b"NaN",
            b"4294967297 0 R",
            b"1 65536 R",
            b"/A#zz",
        ] {
            let mut lex = Lexer::new(bad, 0);
            check!(lex.parse_object(0).is_err(), "lexer accepts {bad:?}");
        }
        // Stream filters: invalid chars, trailing data after EOD,
        // overflow, truncated runs, missing LZW end-of-data.
        for (filter, data, label) in [
            ("ASCIIHexDecode", &b"41zz42>"[..], "hex invalid char"),
            ("ASCIIHexDecode", b"41>42", "hex trailing data"),
            ("ASCII85Decode", b"uuuuu", "ascii85 overflow"),
            ("ASCII85Decode", b"!", "ascii85 single-char group"),
            ("ASCII85Decode", b"87cUR~x", "ascii85 bad terminator"),
            ("ASCII85Decode", b"87cUR~>junk", "ascii85 trailing data"),
            (
                "RunLengthDecode",
                &[5u8, b'a'][..],
                "runlength truncated literal",
            ),
            (
                "RunLengthDecode",
                &[254u8][..],
                "runlength truncated repeat",
            ),
            (
                "RunLengthDecode",
                &[128u8, b'x'][..],
                "runlength trailing data",
            ),
        ] {
            check!(apply_filter(filter, data, None).is_err(), "{label}");
        }
        // LZW codes 256, 'a', 'b' with no 257 end-of-data.
        let mut bits: Vec<bool> = Vec::new();
        for c in [256u32, 97, 98] {
            for i in (0..9).rev() {
                bits.push((c >> i) & 1 == 1);
            }
        }
        while bits.len() % 8 != 0 {
            bits.push(false);
        }
        let lzw: Vec<u8> = bits
            .chunks(8)
            .map(|chunk| chunk.iter().fold(0u8, |acc, &b| (acc << 1) | b as u8))
            .collect();
        check!(
            apply_filter("LZWDecode", &lzw, None).is_err(),
            "lzw missing EOD"
        );
        // Predictor parameters: unknown predictor, overflowing/huge
        // row geometry, truncated PNG row, unsupported TIFF depth
        // must not silently produce wrong bytes.
        let parms = |pairs: &[(&str, i64)]| -> Vec<(String, Obj)> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), Obj::Int(*v)))
                .collect()
        };
        check!(
            apply_predictor(
                vec![0, 1],
                Some(&parms(&[("Predictor", 99), ("Columns", 1)]))
            )
            .is_err(),
            "predictor 99"
        );
        check!(
            std::panic::catch_unwind(|| {
                apply_predictor(
                    vec![0, 1],
                    Some(&parms(&[
                        ("Predictor", 15),
                        ("Columns", i64::MAX),
                        ("Colors", 4),
                        ("BitsPerComponent", 16),
                    ])),
                )
            })
            .map(|r| r.is_err())
            .unwrap_or(false),
            "predictor row overflow"
        );
        check!(
            apply_predictor(
                vec![0, 1, 2],
                Some(&parms(&[("Predictor", 15), ("Columns", 4)]))
            )
            .is_err(),
            "predictor truncated row"
        );
        check!(
            apply_predictor(
                vec![1, 2, 3, 4],
                Some(&parms(&[
                    ("Predictor", 2),
                    ("Columns", 2),
                    ("BitsPerComponent", 16),
                ]))
            )
            .is_err(),
            "tiff predictor bpc 16 unprocessed"
        );
        // Filter array with a non-name entry is not "no filter".
        let doc = PdfDocument::open(&basic()).unwrap();
        let dict = vec![("Filter".to_string(), Obj::Array(vec![Obj::Int(123)]))];
        check!(doc.decode_stream(&dict, b"hi").is_err(), "non-name filter");
        // Header version, object number/generation identity, page
        // rotation and MediaBox coherence.
        check!(
            PdfDocument::open(&replace_once(&basic(), b"%PDF-1.7", b"%PDF-XYZ")).is_err(),
            "bogus pdf version"
        );
        check!(
            PdfDocument::open(&replace_once(&basic(), b"1 0 obj", b"9 0 obj")).is_err(),
            "object number mismatch"
        );
        check!(
            PdfDocument::open(&replace_once(&basic(), b"1 0 obj", b"1 7 obj")).is_err(),
            "object generation mismatch"
        );
        check!(
            PdfDocument::open(&replace_once(&basic(), b"/Rotate 90", b"/Rotate 45")).is_err(),
            "rotate not multiple of 90"
        );
        check!(
            PdfDocument::open(&replace_once(&basic(), b"[0 0 ", b"[/A  ")).is_err(),
            "mediabox non-number"
        );
        // Corrupt content stream must not render as a blank page.
        let bad_content = replace_once(&basic(), b"/FlateDecode", b"/FlateDecodX");
        let doc = PdfDocument::open(&bad_content).unwrap();
        check!(
            doc.render_page(0, 0.25).is_err(),
            "corrupt contents blank page"
        );
        check!(doc.render_page_fit(0, 0, 0).is_err(), "fit into zero box");
        // More pages than the cap must refuse, not silently truncate.
        let mut many = String::from(
            "%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [",
        );
        for _ in 0..10_002 {
            many.push_str("3 0 R ");
        }
        many.push_str(
            "] /Count 10002 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
        );
        check!(
            PdfDocument::open(many.as_bytes()).is_err(),
            "page cap truncation"
        );
        // Image samples: truncated data and invalid bit depth are
        // not zero-padded into a picture; SMask geometry is checked.
        let doc = PdfDocument::open(&basic()).unwrap();
        let mut canvas = Canvas::new(4, 4);
        let interp = Interp::new(&doc, &mut canvas);
        let img_dict = vec![
            ("Width".to_string(), Obj::Int(2)),
            ("Height".to_string(), Obj::Int(2)),
            ("BitsPerComponent".to_string(), Obj::Int(8)),
            ("ColorSpace".to_string(), Obj::Name("DeviceRGB".into())),
        ];
        let state = GState::new(Matrix::IDENTITY);
        check!(
            interp
                .samples_to_pixels(
                    &img_dict,
                    &[0u8],
                    2,
                    2,
                    false,
                    &Obj::Dict(Vec::new()),
                    &state
                )
                .is_none(),
            "truncated image samples"
        );
        let mut bad_bpc = img_dict.clone();
        bad_bpc[2].1 = Obj::Int(3);
        check!(
            interp
                .samples_to_pixels(
                    &bad_bpc,
                    &[0u8; 64],
                    2,
                    2,
                    false,
                    &Obj::Dict(Vec::new()),
                    &state
                )
                .is_none(),
            "image bpc 3"
        );
        let gray_dict = vec![
            ("Width".to_string(), Obj::Int(-2)),
            ("Height".to_string(), Obj::Int(-2)),
        ];
        check!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                interp.decode_gray_image(&gray_dict, &[0u8; 4])
            }))
            .map(|r| r.is_none())
            .unwrap_or(false),
            "smask negative geometry"
        );
        // Tiny dash pattern must not explode into unbounded segments.
        let segs = dash_split(&[(0.0, 0.0), (100.0, 0.0)], false, &[0.001], 0.0);
        check!(segs.len() <= 10_000, "dash segment explosion");
        assert!(fails.is_empty(), "proof87 failures: {fails:?}");
    }

    #[test]
    fn proof91_pdf_dup_keys_and_stream_length() {
        let mut fails: Vec<String> = Vec::new();
        macro_rules! check {
            ($cond:expr, $msg:expr) => {
                if !($cond) {
                    fails.push(format!($msg));
                }
            };
        }
        // Duplicate dict keys: first-wins and last-wins readers
        // disagree on the same bytes, so the dict is ambiguous
        // (including via a #xx-escaped spelling of the key).
        for bad in [
            &b"<< /Type /Catalog /Type /Page >>"[..],
            b"<< /Length 5 /Length 9 >>",
            b"<< /Type /Catalog /Ty#70e /Page >>",
            b"<< /A << /B 1 /B 2 >> >>",
        ] {
            let mut lex = Lexer::new(bad, 0);
            check!(lex.parse_object(0).is_err(), "duplicate dict key {bad:?}");
        }
        fn make_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
            let mut pdf = b"%PDF-1.6\n".to_vec();
            let mut offsets = Vec::new();
            for (i, body) in objects.iter().enumerate() {
                offsets.push(pdf.len());
                pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
                pdf.extend_from_slice(body);
                pdf.extend_from_slice(b"\nendobj\n");
            }
            let xref = pdf.len();
            pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
            pdf.extend_from_slice(b"0000000000 65535 f \n");
            for off in &offsets {
                pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            pdf.extend_from_slice(
                format!(
                    "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                    objects.len() + 1
                )
                .as_bytes(),
            );
            pdf
        }
        let content = b"1 0 0 rg 72 650 100 40 re f";
        let with_stream = |stream_obj: Vec<u8>| {
            make_pdf(&[
                b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>".to_vec(),
                stream_obj,
                format!("{}", content.len()).into_bytes(),
            ])
        };
        let good = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        let mut good_obj = good.clone();
        good_obj.extend_from_slice(content);
        good_obj.extend_from_slice(b"\nendstream");
        let doc = PdfDocument::open(&with_stream(good_obj)).unwrap();
        check!(
            matches!(doc.get_object(4), Obj::Stream(_, ref raw) if raw == content),
            "coherent stream Length"
        );
        // Indirect Length naming the exact byte count is fine.
        let mut ref_obj = b"<< /Length 5 0 R >>\nstream\n".to_vec();
        ref_obj.extend_from_slice(content);
        ref_obj.extend_from_slice(b"\nendstream");
        let doc = PdfDocument::open(&with_stream(ref_obj)).unwrap();
        check!(
            matches!(doc.get_object(4), Obj::Stream(_, ref raw) if raw == content),
            "indirect stream Length"
        );
        // Every incoherent Length shape must refuse the stream
        // object outright, never fall back to searching for
        // endstream and silently repairing the byte count.
        let mut cases: Vec<(Vec<u8>, &str)> = Vec::new();
        for (dict, label) in [
            (
                format!("<< /Length {} >>", content.len() - 1),
                "Length short",
            ),
            (
                // +8 reaches past endstream: no EOL-counting
                // reading makes this Length coherent.
                format!("<< /Length {} >>", content.len() + 8),
                "Length long",
            ),
            ("<< >>".to_string(), "Length missing"),
            ("<< /Length -1 >>".to_string(), "Length negative"),
            ("<< /Length /Name >>".to_string(), "Length not a number"),
            ("<< /Length 1.5 >>".to_string(), "Length real"),
            ("<< /Length 3 0 R >>".to_string(), "Length ref to dict"),
            (
                format!("<< /Length {} /Length {} >>", content.len(), content.len()),
                "Length duplicated",
            ),
        ] {
            let mut obj = format!("{dict}\nstream\n").into_bytes();
            obj.extend_from_slice(content);
            obj.extend_from_slice(b"\nendstream");
            cases.push((obj, label));
        }
        // Junk (more than the single EOL) between the declared
        // stream bytes and endstream.
        let mut junk = good.clone();
        junk.extend_from_slice(content);
        junk.extend_from_slice(b"  \nendstream");
        cases.push((junk, "junk before endstream"));
        // A second endstream hiding in the gap the fallback
        // search would have swallowed as stream data.
        let mut nested = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        nested.extend_from_slice(content);
        nested.extend_from_slice(b"\nendstream\nstream\njunk\nendstream");
        cases.push((nested, "trailing second stream"));
        for (obj, label) in cases {
            match PdfDocument::open(&with_stream(obj)) {
                Ok(doc) => check!(
                    matches!(doc.get_object(4), Obj::Null),
                    "{label}: stream object accepted"
                ),
                Err(_) => {}
            }
        }
        assert!(fails.is_empty(), "proof91 failures: {fails:?}");
    }
    #[test]
    fn proof179_cmap_count_prefix_is_section_grammar() {
        // Missing / malformed count drops the section (parity
        // with crabby-pdf proof178); a count is not decoration.
        for bad in [
            &b"beginbfchar\n<0001> <0041>\nendbfchar"[..],
            b"0 beginbfchar\n<0001> <0041>\nendbfchar",
            b"-1 beginbfchar\n<0001> <0041>\nendbfchar",
            b"+1 beginbfchar\n<0001> <0041>\nendbfchar",
            b"1.0 beginbfchar\n<0001> <0041>\nendbfchar",
            b"NaN beginbfchar\n<0001> <0041>\nendbfchar",
            b"1e3 beginbfchar\n<0001> <0041>\nendbfchar",
            b"beginbfrange\n<0010> <0012> <0030>\nendbfrange",
            b"0 beginbfrange\n<0010> <0012> <0030>\nendbfrange",
        ] {
            assert!(parse_tounicode(bad).is_empty(), "minted from {bad:?}");
        }
        // Entries past the declared count mint nothing.
        let map = parse_tounicode(
            b"1 beginbfchar\n<0001> <0041>\n<0002> <0042>\nendbfchar \
              1 beginbfrange\n<0010> <0011> <0030>\n<0020> <0021> <0040>\nendbfrange",
        );
        assert_eq!(map.get(&1).map(String::as_str), Some("A"));
        assert!(!map.contains_key(&2), "bfchar past count minted");
        assert_eq!(map.get(&0x10).map(String::as_str), Some("0"));
        assert!(!map.contains_key(&0x20), "bfrange past count minted");
        // Huge count saturates as budget: entries mint, no
        // allocation/iteration from the declared number.
        let map = parse_tounicode(
            b"9999999999999999999999999999999999999999 beginbfchar\n<0001> <0041>\nendbfchar",
        );
        assert_eq!(map.get(&1).map(String::as_str), Some("A"));
        // A dropped section does not poison the next one.
        let map = parse_tounicode(
            b"beginbfchar\n<0001> <0041>\nendbfchar 1 beginbfchar\n<0002> <0042>\nendbfchar",
        );
        assert!(!map.contains_key(&1));
        assert_eq!(map.get(&2).map(String::as_str), Some("B"));
    }

    #[test]
    fn proof179_cmap_keyword_spoofing_and_unicode_ws() {
        // Keywords are exact tokens, not substrings; comments
        // and glued words open no section.
        for bad in [
            &b"1 xbeginbfchar\n<0001> <0041>\nendbfchar"[..],
            b"1 beginbfcharX\n<0001> <0041>\nendbfchar",
            b"% 1 beginbfchar\n<0001> <0041>\nendbfchar",
            b"1 BEGINBFCHAR <0001> <0041> ENDBFCHAR",
            "1\u{a0}beginbfchar\n<0001> <0041>\nendbfchar".as_bytes(),
            "1 beginbfchar\n<0001>\u{a0}<0041>\nendbfchar".as_bytes(),
        ] {
            assert!(parse_tounicode(bad).is_empty(), "minted from {bad:?}");
        }
        // A spoofed end keyword does not close the section.
        let map =
            parse_tounicode(b"2 beginbfchar\n<0001> <0041>\nendbfcharX\n<0002> <0042>\nendbfchar");
        assert_eq!(map.get(&1).map(String::as_str), Some("A"));
        assert_eq!(map.get(&2).map(String::as_str), Some("B"));
        // CRLF / tab are ordinary PDF whitespace and still work.
        let map = parse_tounicode(b"1\tbeginbfchar\r\n<0001>\t<0041>\r\nendbfchar");
        assert_eq!(map.get(&1).map(String::as_str), Some("A"));
    }

    #[test]
    fn proof179_cmap_malformed_hex_mints_nothing() {
        for bad in [
            &b"1 beginbfchar\n0001 0041\nendbfchar"[..],
            b"1 beginbfchar\n<<0001>> <0041>\nendbfchar",
            b"1 beginbfchar\n<0001> <<0041>>\nendbfchar",
            b"1 beginbfchar\n<0001> <00ZZ41>\nendbfchar",
            b"1 beginbfchar\n<00ZZ01> <0041>\nendbfchar",
            b"1 beginbfchar\n<0001> <41>\nendbfchar",
            b"1 beginbfchar\n<0001> <>\nendbfchar",
            b"1 beginbfchar\n<> <0041>\nendbfchar",
            b"1 beginbfchar\n<0000000001> <0041>\nendbfchar",
            b"1 beginbfchar\n<0001> <0041",
        ] {
            assert!(parse_tounicode(bad).is_empty(), "minted from {bad:?}");
        }
        // Oversize destination (>32 UTF-16 units) is rejected
        // whole, not retained or truncated into a mapping.
        let mut data = b"1 beginbfchar\n<0001> <".to_vec();
        data.extend(std::iter::repeat(b'0').take(200));
        data.extend_from_slice(b"41>\nendbfchar");
        assert!(parse_tounicode(&data).is_empty());
        // Odd hex digit count pads a trailing zero (PDF
        // 7.3.4.1): <004> is the UTF-16BE unit U+0040.
        let map = parse_tounicode(b"1 beginbfchar\n<0001> <004>\nendbfchar");
        assert_eq!(map.get(&1).map(String::as_str), Some("@"));
        // Whitespace inside a hex string is PDF grammar.
        let map = parse_tounicode(b"1 beginbfchar\n<00 01> <00 41>\nendbfchar");
        assert_eq!(map.get(&1).map(String::as_str), Some("A"));
    }

    #[test]
    fn proof179_cmap_duplicate_differing_poisons() {
        // Identical duplicate keeps; differing duplicate
        // poisons and a later entry never remints.
        let map = parse_tounicode(b"2 beginbfchar\n<0001> <0041>\n<0001> <0041>\nendbfchar");
        assert_eq!(map.get(&1).map(String::as_str), Some("A"));
        let map = parse_tounicode(
            b"3 beginbfchar\n<0001> <0041>\n<0001> <0042>\n<0001> <0041>\nendbfchar",
        );
        assert!(
            !map.contains_key(&1),
            "differing duplicate last-won: {map:?}"
        );
        // Overlap across bfchar/bfrange poisons too.
        let map = parse_tounicode(
            b"1 beginbfchar\n<0010> <0041>\nendbfchar \
              1 beginbfrange\n<0010> <0011> <0030>\nendbfrange",
        );
        assert!(!map.contains_key(&0x10));
        assert_eq!(map.get(&0x11).map(String::as_str), Some("1"));
    }

    #[test]
    fn proof179_cmap_destination_spoofing_and_range_bounds() {
        // Control / bidi / format destinations cannot inject
        // spoofing characters into extracted text; tab and
        // newline are legitimate text.
        let map = parse_tounicode(
            b"1 beginbfchar\n<0001> <001B0000202E0041>\nendbfchar \
              1 beginbfchar\n<0002> <0009000A>\nendbfchar",
        );
        let text = map.get(&1).cloned().unwrap_or_default();
        assert!(
            !text.contains('\u{1b}') && !text.contains('\0') && !text.contains('\u{202e}'),
            "spoofing destination survived: {text:?}"
        );
        assert!(text.ends_with('A'), "{text:?}");
        assert_eq!(map.get(&2).map(String::as_str), Some("\t\n"));
        // Array destinations past hi mint nothing; lo > hi
        // mints nothing in either form (and since proof182
        // poisons its claimed span, so the reversed spans
        // here do not overlap the valid array mapping).
        let map = parse_tounicode(
            b"1 beginbfrange\n<0010> <0011> [<0041> <0042> <0043>]\nendbfrange \
              1 beginbfrange\n<0030> <0020> <0030>\nendbfrange \
              1 beginbfrange\n<0050> <0040> [<0041>]\nendbfrange",
        );
        assert_eq!(map.get(&0x10).map(String::as_str), Some("A"));
        assert_eq!(map.get(&0x11).map(String::as_str), Some("B"));
        assert!(!map.contains_key(&0x12), "array past hi minted");
        assert!(!map.contains_key(&0x20) && !map.contains_key(&0x30));
        assert!(!map.contains_key(&0x40) && !map.contains_key(&0x50));
        // Sequential destination increments with carry.
        let map = parse_tounicode(b"1 beginbfrange\n<0001> <0002> <00FF>\nendbfrange");
        assert_eq!(map.get(&1).map(String::as_str), Some("\u{ff}"));
        assert_eq!(map.get(&2).map(String::as_str), Some("\u{100}"));
        // A 4-byte source is a length-exact code of its
        // own (carried since proof188, replacing the
        // unidentifiable pin): it keys apart from every
        // 1/2-byte code with the same value, never
        // colliding or truncating. A 5-byte source still
        // claims a code no carried font writes and mints
        // nothing.
        let map = parse_tounicode(b"1 beginbfrange\n<FFFFFFFE> <FFFFFFFF> <0041>\nendbfrange");
        assert_eq!(map.len(), 2, "4-byte source: {map:?}");
        assert!(
            !map.contains_key(&0xFFFE) && !map.contains_key(&0xFFFF),
            "4-byte source collided with 2-byte keys: {map:?}"
        );
        let map = parse_tounicode(b"1 beginbfchar\n<0000000041> <0041>\nendbfchar");
        assert!(map.is_empty(), "5-byte source minted: {map:?}");
        // Total expanded entries are capped across sections.
        let mut data = String::from("5 beginbfrange ");
        for _ in 0..5 {
            data.push_str("<0000> <FFFF> <0041> ");
        }
        data.push_str("endbfrange");
        let map = parse_tounicode(data.as_bytes());
        assert!(map.len() <= 262_144, "uncapped expansion: {}", map.len());
    }

    #[test]
    fn proof179_cid_widths_hostile() {
        let doc = PdfDocument {
            data: Vec::new(),
            xref: HashMap::new(),
            trailer: Vec::new(),
            pages: Vec::new(),
            objstm_cache: std::cell::RefCell::new(HashMap::new()),
            version: String::new(),
            optional_content: OptionalContentState::default(),
            oc_warnings: std::cell::RefCell::new(Vec::new()),
        };
        let run = |array: Vec<Obj>| {
            let mut out = HashMap::new();
            parse_cid_widths(&array, &doc, &mut out);
            out
        };
        // Well-formed forms still work.
        let out = run(vec![
            Obj::Int(10),
            Obj::Array(vec![Obj::Int(500), Obj::Real(600.5)]),
            Obj::Int(20),
            Obj::Int(22),
            Obj::Int(700),
        ]);
        assert_eq!(out.get(&10), Some(&500.0));
        assert_eq!(out.get(&11), Some(&600.5));
        assert_eq!(out.get(&22), Some(&700.0));
        // Negative / reversed / overflowing CIDs mint nothing
        // (no wrapping cast to a huge code).
        let out = run(vec![
            Obj::Int(-5),
            Obj::Array(vec![Obj::Int(500)]),
            Obj::Int(30),
            Obj::Int(20),
            Obj::Int(700),
            Obj::Int(i64::MAX),
            Obj::Int(i64::MAX),
            Obj::Int(700),
        ]);
        assert!(out.is_empty(), "hostile CID minted: {out:?}");
        // A real CID truncates in as_i64; it is not a CID.
        let out = run(vec![Obj::Real(40.5), Obj::Array(vec![Obj::Int(500)])]);
        assert!(out.is_empty(), "real CID minted: {out:?}");
        // Negative widths mint nothing.
        let out = run(vec![
            Obj::Int(10),
            Obj::Array(vec![Obj::Int(-500), Obj::Int(600)]),
            Obj::Int(20),
            Obj::Int(21),
            Obj::Int(-700),
        ]);
        assert!(!out.contains_key(&10));
        assert_eq!(out.get(&11), Some(&600.0));
        assert!(!out.contains_key(&20) && !out.contains_key(&21));
        // Differing duplicate width poisons; identical keeps.
        let out = run(vec![
            Obj::Int(10),
            Obj::Array(vec![Obj::Int(500)]),
            Obj::Int(10),
            Obj::Array(vec![Obj::Int(500)]),
            Obj::Int(11),
            Obj::Array(vec![Obj::Int(500)]),
            Obj::Int(11),
            Obj::Array(vec![Obj::Int(600)]),
            Obj::Int(11),
            Obj::Array(vec![Obj::Int(500)]),
        ]);
        assert_eq!(out.get(&10), Some(&500.0));
        assert!(!out.contains_key(&11), "differing width last-won");
        // Range expansion is capped in total.
        let mut array = Vec::new();
        for i in 0..5i64 {
            array.push(Obj::Int(i * 0x10000));
            array.push(Obj::Int(i * 0x10000 + 0xffff));
            array.push(Obj::Int(500));
        }
        let out = run(array);
        assert!(out.len() <= 262_144, "uncapped widths: {}", out.len());
    }

    fn proof180_font(dict: Vec<(String, Obj)>) -> FontInfo {
        let doc = PdfDocument {
            data: Vec::new(),
            xref: HashMap::new(),
            trailer: Vec::new(),
            pages: Vec::new(),
            objstm_cache: std::cell::RefCell::new(HashMap::new()),
            version: String::new(),
            optional_content: OptionalContentState::default(),
            oc_warnings: std::cell::RefCell::new(Vec::new()),
        };
        let mut canvas = Canvas::new(4, 4);
        let interp = Interp::new(&doc, &mut canvas);
        interp.build_font_info(&dict)
    }

    fn proof180_kv(key: &str, value: Obj) -> (String, Obj) {
        (key.to_string(), value)
    }

    fn proof180_diffs(items: Vec<Obj>) -> FontInfo {
        proof180_font(vec![proof180_kv(
            "Encoding",
            Obj::Dict(vec![proof180_kv("Differences", Obj::Array(items))]),
        )])
    }

    #[test]
    fn proof180_differences_code_bounds() {
        // Well-formed differences still work.
        let info = proof180_diffs(vec![
            Obj::Int(65),
            Obj::Name("A".into()),
            Obj::Name("B".into()),
            Obj::Int(97),
            Obj::Name("a".into()),
        ]);
        assert_eq!(info.differences.get(&65).map(String::as_str), Some("A"));
        assert_eq!(info.differences.get(&66).map(String::as_str), Some("B"));
        assert_eq!(info.differences.get(&97).map(String::as_str), Some("a"));
        // Negative / wrapping / out-of-byte codes mint nothing:
        // a simple font code is one byte, never an alias.
        for bad in [-1i64, 256, 4_294_967_361, i64::MAX, i64::MIN] {
            let info = proof180_diffs(vec![Obj::Int(bad), Obj::Name("A".into())]);
            assert!(
                info.differences.is_empty(),
                "code {bad} minted {:?}",
                info.differences
            );
        }
        // Running past 255 drops the tail, keeps the prefix.
        let info = proof180_diffs(vec![
            Obj::Int(255),
            Obj::Name("A".into()),
            Obj::Name("B".into()),
        ]);
        assert_eq!(info.differences.len(), 1);
        assert!(info.differences.contains_key(&255));
        // Names before the first code integer have no code;
        // they are not minted from an invented zero.
        let info = proof180_diffs(vec![
            Obj::Name("A".into()),
            Obj::Int(66),
            Obj::Name("B".into()),
        ]);
        assert!(!info.differences.contains_key(&0));
        assert_eq!(info.differences.get(&66).map(String::as_str), Some("B"));
        // A real is not a code (no truncation), and a
        // malformed element breaks the run: following names
        // have unknown codes until the next integer.
        let info = proof180_diffs(vec![Obj::Real(65.9), Obj::Name("A".into())]);
        assert!(info.differences.is_empty(), "{:?}", info.differences);
        let info = proof180_diffs(vec![
            Obj::Int(65),
            Obj::Name("A".into()),
            Obj::Str(b"junk".to_vec()),
            Obj::Name("B".into()),
            Obj::Int(67),
            Obj::Name("C".into()),
        ]);
        assert_eq!(info.differences.get(&65).map(String::as_str), Some("A"));
        assert!(
            !info.differences.contains_key(&66),
            "name after malformed element minted at stale code"
        );
        assert_eq!(info.differences.get(&67).map(String::as_str), Some("C"));
        // Differing duplicate code poisons; identical keeps;
        // a later entry never remints a poisoned code.
        let info = proof180_diffs(vec![
            Obj::Int(65),
            Obj::Name("A".into()),
            Obj::Int(65),
            Obj::Name("A".into()),
            Obj::Int(66),
            Obj::Name("B".into()),
            Obj::Int(66),
            Obj::Name("C".into()),
            Obj::Int(66),
            Obj::Name("B".into()),
        ]);
        assert_eq!(info.differences.get(&65).map(String::as_str), Some("A"));
        assert!(
            !info.differences.contains_key(&66),
            "differing duplicate last-won: {:?}",
            info.differences
        );
    }

    #[test]
    fn proof180_widths_first_last_bounds() {
        let widths = |pairs: Vec<(String, Obj)>| proof180_font(pairs).widths;
        // Well-formed widths still work, malformed entries
        // keep their position and mint nothing.
        let w = widths(vec![
            proof180_kv("FirstChar", Obj::Int(65)),
            proof180_kv("LastChar", Obj::Int(67)),
            proof180_kv(
                "Widths",
                Obj::Array(vec![Obj::Int(500), Obj::Name("x".into()), Obj::Real(600.5)]),
            ),
        ]);
        assert_eq!(w.get(&65), Some(&500.0));
        assert!(!w.contains_key(&66));
        assert_eq!(w.get(&67), Some(&600.5));
        // Negative / wrapping / real FirstChar mints nothing
        // (no alias onto a real code, no truncation).
        for first in [Obj::Int(-1), Obj::Int(4_294_967_361), Obj::Real(65.9)] {
            let w = widths(vec![
                proof180_kv("FirstChar", first),
                proof180_kv("Widths", Obj::Array(vec![Obj::Int(500)])),
            ]);
            assert!(w.is_empty(), "hostile FirstChar minted {w:?}");
        }
        // Widths without FirstChar have unknown position.
        let w = widths(vec![proof180_kv("Widths", Obj::Array(vec![Obj::Int(500)]))]);
        assert!(w.is_empty(), "widths minted from invented zero: {w:?}");
        // LastChar bounds the array; an invalid or reversed
        // LastChar makes the widths untrusted.
        let w = widths(vec![
            proof180_kv("FirstChar", Obj::Int(65)),
            proof180_kv("LastChar", Obj::Int(65)),
            proof180_kv("Widths", Obj::Array(vec![Obj::Int(500), Obj::Int(600)])),
        ]);
        assert_eq!(w.len(), 1);
        assert_eq!(w.get(&65), Some(&500.0));
        for last in [Obj::Int(64), Obj::Int(256), Obj::Int(-1), Obj::Real(66.5)] {
            let w = widths(vec![
                proof180_kv("FirstChar", Obj::Int(65)),
                proof180_kv("LastChar", last),
                proof180_kv("Widths", Obj::Array(vec![Obj::Int(500)])),
            ]);
            assert!(w.is_empty(), "hostile LastChar minted {w:?}");
        }
        // No LastChar: the byte-code cap still applies.
        let w = widths(vec![
            proof180_kv("FirstChar", Obj::Int(254)),
            proof180_kv(
                "Widths",
                Obj::Array(vec![Obj::Int(500), Obj::Int(600), Obj::Int(700)]),
            ),
        ]);
        assert_eq!(w.len(), 2);
        assert!(!w.contains_key(&256));
        // Negative and non-finite-after-cast widths mint
        // nothing; neighbours keep.
        let w = widths(vec![
            proof180_kv("FirstChar", Obj::Int(65)),
            proof180_kv(
                "Widths",
                Obj::Array(vec![Obj::Int(-500), Obj::Real(1e39), Obj::Int(600)]),
            ),
        ]);
        assert!(!w.contains_key(&65), "negative width minted: {w:?}");
        assert!(!w.contains_key(&66), "infinite width minted: {w:?}");
        assert_eq!(w.get(&67), Some(&600.0));
        // Same cast overflow in CID widths (proof179 surface).
        let doc = PdfDocument {
            data: Vec::new(),
            xref: HashMap::new(),
            trailer: Vec::new(),
            pages: Vec::new(),
            objstm_cache: std::cell::RefCell::new(HashMap::new()),
            version: String::new(),
            optional_content: OptionalContentState::default(),
            oc_warnings: std::cell::RefCell::new(Vec::new()),
        };
        let mut out = HashMap::new();
        parse_cid_widths(
            &[
                Obj::Int(10),
                Obj::Array(vec![Obj::Real(1e39), Obj::Int(600)]),
            ],
            &doc,
            &mut out,
        );
        assert!(!out.contains_key(&10), "infinite CID width minted");
        assert_eq!(out.get(&11), Some(&600.0));
    }

    #[test]
    fn proof180_duplicate_differing_font_keys() {
        // Differing duplicate keys are ambiguous: the value
        // is refused, never last-wins. Identical duplicates
        // keep.
        let info = proof180_font(vec![
            proof180_kv("FirstChar", Obj::Int(65)),
            proof180_kv("Widths", Obj::Array(vec![Obj::Int(500)])),
            proof180_kv("Widths", Obj::Array(vec![Obj::Int(600)])),
        ]);
        assert!(info.widths.is_empty(), "duplicate Widths last-won");
        let info = proof180_font(vec![
            proof180_kv("FirstChar", Obj::Int(65)),
            proof180_kv("FirstChar", Obj::Int(66)),
            proof180_kv("Widths", Obj::Array(vec![Obj::Int(500)])),
        ]);
        assert!(info.widths.is_empty(), "duplicate FirstChar last-won");
        let info = proof180_font(vec![
            proof180_kv("FirstChar", Obj::Int(65)),
            proof180_kv("FirstChar", Obj::Int(65)),
            proof180_kv("Widths", Obj::Array(vec![Obj::Int(500)])),
        ]);
        assert_eq!(info.widths.get(&65), Some(&500.0));
        let enc = |name: &str| {
            Obj::Dict(vec![proof180_kv(
                "Differences",
                Obj::Array(vec![Obj::Int(65), Obj::Name(name.into())]),
            )])
        };
        let info = proof180_font(vec![
            proof180_kv("Encoding", enc("A")),
            proof180_kv("Encoding", enc("B")),
        ]);
        assert!(
            info.differences.is_empty(),
            "duplicate Encoding last-won: {:?}",
            info.differences
        );
        // Duplicate Differences inside one Encoding dict.
        let info = proof180_font(vec![proof180_kv(
            "Encoding",
            Obj::Dict(vec![
                proof180_kv(
                    "Differences",
                    Obj::Array(vec![Obj::Int(65), Obj::Name("A".into())]),
                ),
                proof180_kv(
                    "Differences",
                    Obj::Array(vec![Obj::Int(65), Obj::Name("B".into())]),
                ),
            ]),
        )]);
        assert!(
            info.differences.is_empty(),
            "duplicate Differences last-won"
        );
        // Identity keys: differing Subtype/BaseFont mint no
        // identity at all.
        let info = proof180_font(vec![
            proof180_kv("Subtype", Obj::Name("Type1".into())),
            proof180_kv("Subtype", Obj::Name("Type0".into())),
            proof180_kv("BaseFont", Obj::Name("Courier".into())),
            proof180_kv("BaseFont", Obj::Name("Helvetica".into())),
        ]);
        assert!(!info.cid, "duplicate Subtype minted CID identity");
        assert!(info.base_font.is_empty(), "duplicate BaseFont last-won");
        // DW: differing duplicates, negative and
        // infinite-after-cast values keep the default.
        for dw in [
            vec![
                proof180_kv("DW", Obj::Int(500)),
                proof180_kv("DW", Obj::Int(600)),
            ],
            vec![proof180_kv("DW", Obj::Int(-500))],
            vec![proof180_kv("DW", Obj::Real(1e39))],
        ] {
            let info = proof180_font(dw);
            assert_eq!(info.default_width, 1000.0, "hostile DW accepted");
        }
        let info = proof180_font(vec![proof180_kv("DW", Obj::Int(500))]);
        assert_eq!(info.default_width, 500.0);
        // DescendantFonts must name exactly one descendant;
        // a second entry makes the descendant untrusted.
        let descendant = Obj::Dict(vec![proof180_kv("DW", Obj::Int(500))]);
        let info = proof180_font(vec![
            proof180_kv("Subtype", Obj::Name("Type0".into())),
            proof180_kv(
                "DescendantFonts",
                Obj::Array(vec![descendant.clone(), descendant]),
            ),
        ]);
        // proof185: an ambiguous descendant mints no
        // metric at all, not even the spec DW default.
        assert_eq!(
            info.default_width, 0.0,
            "multi-descendant font trusted first entry"
        );
        assert_eq!(info.width_of(65, None), 0.0);
        assert!(info.glyph_font().is_none());
    }

    #[test]
    fn proof180_glyph_name_spoofing() {
        // Control / bidi / format glyph names mint no text
        // (parity with ToUnicode destination handling).
        for bad in [
            "uni202E",
            "uni0000",
            "uni001B",
            "uni0041202E",
            "u202E",
            "u0000",
            "uni",
            "\u{1b}",
            "\u{202e}",
            "\u{200b}",
        ] {
            assert_eq!(
                glyph_name_unicode(bad),
                None,
                "spoofing glyph name {bad:?} minted text"
            );
        }
        // Legitimate names still resolve.
        assert_eq!(glyph_name_unicode("A"), Some("A".into()));
        assert_eq!(glyph_name_unicode("uni20AC"), Some("€".into()));
        assert_eq!(glyph_name_unicode("u1F600"), Some("\u{1f600}".into()));
        // Through Differences: no spoofing text is extracted.
        let info = proof180_diffs(vec![Obj::Int(65), Obj::Name("uni202E".into())]);
        assert_eq!(info.unicode_of(65), None);
        // A BaseFont carrying spoofing characters mints no
        // font identity.
        let info = proof180_font(vec![proof180_kv(
            "BaseFont",
            Obj::Name("Courier\u{202e}evil".into()),
        )]);
        assert!(info.base_font.is_empty(), "spoofing BaseFont kept");
    }

    fn proof181_stream(raw: &[u8]) -> Obj {
        Obj::Stream(Vec::new(), raw.to_vec())
    }

    fn proof181_bad_stream(raw: &[u8]) -> Obj {
        Obj::Stream(
            vec![proof180_kv("Filter", Obj::Name("BogusDecode".into()))],
            raw.to_vec(),
        )
    }

    #[test]
    fn proof181_named_encoding_fallback() {
        let named =
            |name: &str| proof180_font(vec![proof180_kv("Encoding", Obj::Name(name.into()))]);
        // Known named encodings map by their own table,
        // never by WinAnsi.
        let info = named("WinAnsiEncoding");
        assert_eq!(info.unicode_of(0x80).as_deref(), Some("\u{20ac}"));
        assert_eq!(info.unicode_of(65).as_deref(), Some("A"));
        let info = named("MacRomanEncoding");
        assert_eq!(info.unicode_of(0x80).as_deref(), Some("\u{00c4}"));
        assert_eq!(info.unicode_of(0x8e).as_deref(), Some("\u{00e9}"));
        assert_eq!(info.unicode_of(0xf0).as_deref(), Some("\u{f8ff}"));
        assert_eq!(info.unicode_of(65).as_deref(), Some("A"));
        // Named bases we do not carry exactly, and unknown
        // names, mint no fallback text at all. (Standard,
        // PDFDoc and MacExpert are carried since proof182.)
        for name in ["Identity-H", "FooEncoding", ""] {
            let info = named(name);
            assert_eq!(info.unicode_of(65), None, "{name} fabricated ASCII");
            assert_eq!(info.unicode_of(0x80), None, "{name} fabricated 0x80");
        }
        // Wrong-type Encoding is not an absent Encoding.
        for bad in [
            Obj::Int(65),
            Obj::Str(b"WinAnsiEncoding".to_vec()),
            Obj::Array(vec![Obj::Name("WinAnsiEncoding".into())]),
            Obj::Bool(true),
            Obj::Null,
        ] {
            let info = proof180_font(vec![proof180_kv("Encoding", bad)]);
            assert_eq!(info.unicode_of(65), None, "wrong-type Encoding fell back");
        }
        // Differing duplicate Encoding poisons the fallback;
        // identical duplicates keep.
        let info = proof180_font(vec![
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
            proof180_kv("Encoding", Obj::Name("MacRomanEncoding".into())),
        ]);
        assert_eq!(info.unicode_of(0x80), None, "duplicate Encoding fell back");
        let info = proof180_font(vec![
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
        ]);
        assert_eq!(info.unicode_of(0x80).as_deref(), Some("\u{20ac}"));
        // Dict form: BaseEncoding selects the table and
        // Differences stay exact on top of it.
        let dict_enc = |base: Vec<(String, Obj)>| {
            let mut enc = base;
            enc.push(proof180_kv(
                "Differences",
                Obj::Array(vec![Obj::Int(65), Obj::Name("B".into())]),
            ));
            proof180_font(vec![proof180_kv("Encoding", Obj::Dict(enc))])
        };
        let info = dict_enc(vec![proof180_kv(
            "BaseEncoding",
            Obj::Name("MacRomanEncoding".into()),
        )]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("B"));
        assert_eq!(info.unicode_of(0x80).as_deref(), Some("\u{00c4}"));
        for base in [
            vec![proof180_kv("BaseEncoding", Obj::Name("FooEncoding".into()))],
            vec![proof180_kv("BaseEncoding", Obj::Int(1))],
            vec![
                proof180_kv("BaseEncoding", Obj::Name("WinAnsiEncoding".into())),
                proof180_kv("BaseEncoding", Obj::Name("MacRomanEncoding".into())),
            ],
        ] {
            let info = dict_enc(base);
            assert_eq!(info.unicode_of(65).as_deref(), Some("B"));
            assert_eq!(
                info.unicode_of(0x80),
                None,
                "untrusted BaseEncoding fell back to WinAnsi"
            );
        }
        // Malformed Differences (wrong type or differing
        // duplicates) poison the base fallback: the codes
        // they would have remapped are unknown.
        let info = proof180_font(vec![proof180_kv(
            "Encoding",
            Obj::Dict(vec![
                proof180_kv("BaseEncoding", Obj::Name("WinAnsiEncoding".into())),
                proof180_kv("Differences", Obj::Name("B".into())),
            ]),
        )]);
        assert_eq!(
            info.unicode_of(65),
            None,
            "wrong-type Differences fell back"
        );
        let info = proof180_font(vec![proof180_kv(
            "Encoding",
            Obj::Dict(vec![
                proof180_kv(
                    "Differences",
                    Obj::Array(vec![Obj::Int(65), Obj::Name("B".into())]),
                ),
                proof180_kv(
                    "Differences",
                    Obj::Array(vec![Obj::Int(65), Obj::Name("C".into())]),
                ),
            ]),
        )]);
        assert_eq!(info.unicode_of(65), None, "duplicate Differences fell back");
        // A differing duplicate Differences code is poisoned
        // in unicode_of too, not resurrected by the base.
        let info = proof180_diffs(vec![
            Obj::Int(65),
            Obj::Name("B".into()),
            Obj::Int(65),
            Obj::Name("C".into()),
            Obj::Int(67),
            Obj::Name("D".into()),
        ]);
        assert_eq!(info.unicode_of(65), None, "poisoned difference resurrected");
        assert_eq!(info.unicode_of(67).as_deref(), Some("D"));
        // Undefined WinAnsi slots and control codes mint no
        // text; tab is legitimate.
        let info = named("WinAnsiEncoding");
        for code in [0x00u64, 0x1b, 0x81, 0x8d, 0x8f, 0x90, 0x9d] {
            assert_eq!(info.unicode_of(code), None, "code {code:#x} minted");
        }
        assert_eq!(info.unicode_of(0x09).as_deref(), Some("\t"));
        // Absent Encoding and Differences-only dicts keep the
        // established WinAnsi fallback.
        let info = proof180_font(Vec::new());
        assert_eq!(info.unicode_of(0x80).as_deref(), Some("\u{20ac}"));
        let info = proof180_diffs(vec![Obj::Int(65), Obj::Name("B".into())]);
        assert_eq!(info.unicode_of(0x80).as_deref(), Some("\u{20ac}"));
    }

    #[test]
    fn proof181_tounicode_undecodable_fallback() {
        let cmap = b"1 beginbfchar\n<41> <03B1>\nendbfchar";
        let with_tu = |tu: Obj| {
            proof180_font(vec![
                proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
                proof180_kv("ToUnicode", tu),
            ])
        };
        // Valid ToUnicode wins; unmapped codes keep the
        // encoding fallback.
        let info = with_tu(proof181_stream(cmap));
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(66).as_deref(), Some("B"));
        // Undecodable, wrong-type, duplicate-differing and
        // content-free ToUnicode mint no text at all: the
        // encoding fallback must not resurrect false-ready
        // text the CMap was meant to override.
        for bad in [
            proof181_bad_stream(cmap),
            Obj::Name("Identity-H".into()),
            Obj::Int(1),
            Obj::Dict(Vec::new()),
            proof181_stream(b"not a cmap at all"),
            proof181_stream(b""),
            proof181_stream(b"0 beginbfchar\nendbfchar"),
        ] {
            let info = with_tu(bad);
            assert_eq!(info.unicode_of(65), None, "unusable ToUnicode fell back");
            assert_eq!(info.unicode_of(66), None, "unusable ToUnicode fell back");
        }
        let info = proof180_font(vec![
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
            proof180_kv("ToUnicode", proof181_stream(cmap)),
            proof180_kv(
                "ToUnicode",
                proof181_stream(b"1 beginbfchar\n<41> <0042>\nendbfchar"),
            ),
        ]);
        assert_eq!(info.unicode_of(65), None, "duplicate ToUnicode fell back");
        let info = proof180_font(vec![
            proof180_kv("ToUnicode", proof181_stream(cmap)),
            proof180_kv("ToUnicode", proof181_stream(cmap)),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        // Even exact Differences do not resurrect text when
        // the ToUnicode identity is unusable.
        let info = proof180_font(vec![
            proof180_kv(
                "Encoding",
                Obj::Dict(vec![proof180_kv(
                    "Differences",
                    Obj::Array(vec![Obj::Int(65), Obj::Name("B".into())]),
                )]),
            ),
            proof180_kv("ToUnicode", proof181_bad_stream(cmap)),
        ]);
        assert_eq!(info.unicode_of(65), None);
        // Per-entry malformation poisons that code only;
        // neighbours keep their exact mapping and unmapped
        // codes keep the encoding fallback.
        for (data, poisoned) in [
            (
                &b"2 beginbfchar\n<41> <ZZZZ>\n<42> <0042>\nendbfchar"[..],
                65u64,
            ),
            (b"2 beginbfchar\n<41> <41>\n<42> <0042>\nendbfchar", 65),
            (
                b"3 beginbfchar\n<41> <0043>\n<41> <0044>\n<42> <0042>\nendbfchar",
                65,
            ),
            (b"1 beginbfchar\n<41> <0041>\n<42> <0042>\nendbfchar", 66),
        ] {
            let info = with_tu(proof181_stream(data));
            assert_eq!(
                info.unicode_of(poisoned),
                None,
                "malformed entry resurrected by fallback: {data:?}"
            );
        }
        let info = with_tu(proof181_stream(
            b"2 beginbfchar\n<41> <ZZZZ>\n<42> <03B2>\nendbfchar",
        ));
        assert_eq!(info.unicode_of(66).as_deref(), Some("\u{03b2}"));
        assert_eq!(info.unicode_of(67).as_deref(), Some("C"));
        // Oversize destination poisons its code.
        let mut data = b"2 beginbfchar\n<41> <".to_vec();
        data.extend(std::iter::repeat(b'0').take(200));
        data.extend_from_slice(b"41>\n<42> <0042>\nendbfchar");
        let info = with_tu(proof181_stream(&data));
        assert_eq!(info.unicode_of(65), None, "oversize dst resurrected");
        // Malformed bfrange destinations poison their range.
        let info = with_tu(proof181_stream(
            b"1 beginbfrange\n<41> <43> <ZZZZ>\nendbfrange \
              1 beginbfchar\n<44> <0394>\nendbfchar",
        ));
        for code in [65u64, 66, 67] {
            assert_eq!(info.unicode_of(code), None, "bfrange dst resurrected");
        }
        assert_eq!(info.unicode_of(68).as_deref(), Some("\u{0394}"));
        let info = with_tu(proof181_stream(
            b"1 beginbfrange\n<41> <43> [<0041> <ZZZZ> <0043>]\nendbfrange",
        ));
        assert_eq!(info.unicode_of(65).as_deref(), Some("A"));
        assert_eq!(info.unicode_of(66), None, "array dst resurrected");
        assert_eq!(info.unicode_of(67).as_deref(), Some("C"));
    }

    fn proof182_named(name: &str) -> FontInfo {
        proof180_font(vec![proof180_kv("Encoding", Obj::Name(name.into()))])
    }

    fn proof182_base(base_font: &str) -> FontInfo {
        proof180_font(vec![proof180_kv("BaseFont", Obj::Name(base_font.into()))])
    }

    #[test]
    fn proof182_standard_pdfdoc_encodings() {
        // StandardEncoding maps by its own Annex D table:
        // quoteright/quoteleft in the ASCII range, the
        // A1..FB typographic block, accents and ligatures.
        let info = proof182_named("StandardEncoding");
        for (code, want) in [
            (0x20u64, " "),
            (0x27, "\u{2019}"),
            (0x41, "A"),
            (0x60, "\u{2018}"),
            (0x61, "a"),
            (0xa1, "\u{00a1}"),
            (0xa4, "\u{2044}"),
            (0xa6, "\u{0192}"),
            (0xa9, "'"),
            (0xae, "\u{fb01}"),
            (0xb1, "\u{2013}"),
            (0xb4, "\u{00b7}"),
            (0xbc, "\u{2026}"),
            (0xc1, "`"),
            (0xc2, "\u{00b4}"),
            (0xc6, "\u{02d8}"),
            (0xd0, "\u{2014}"),
            (0xe1, "\u{00c6}"),
            (0xe8, "\u{0141}"),
            (0xea, "\u{0152}"),
            (0xf1, "\u{00e6}"),
            (0xf5, "\u{0131}"),
            (0xf8, "\u{0142}"),
            (0xfb, "\u{00df}"),
        ] {
            assert_eq!(
                info.unicode_of(code).as_deref(),
                Some(want),
                "StandardEncoding {code:#x}"
            );
        }
        // Undefined and control slots mint nothing.
        for code in [
            0x00u64, 0x09, 0x1b, 0x7f, 0x80, 0xa0, 0xb0, 0xb5, 0xbe, 0xc0, 0xc9, 0xcc, 0xd1, 0xe0,
            0xe2, 0xf0, 0xf6, 0xfc, 0xff, 0x100,
        ] {
            assert_eq!(info.unicode_of(code), None, "Standard {code:#x} minted");
        }
        // PDFDocEncoding: accents at 18..1F, typographic
        // block at 80..9E, Euro at A0, Latin-1 above.
        let info = proof182_named("PDFDocEncoding");
        for (code, want) in [
            (0x09u64, "\t"),
            (0x18, "\u{02d8}"),
            (0x19, "\u{02c7}"),
            (0x1f, "\u{02dc}"),
            (0x27, "'"),
            (0x41, "A"),
            (0x60, "`"),
            (0x80, "\u{2022}"),
            (0x84, "\u{2014}"),
            (0x87, "\u{2044}"),
            (0x8a, "\u{2212}"),
            (0x93, "\u{fb01}"),
            (0x95, "\u{0141}"),
            (0x97, "\u{0160}"),
            (0x9a, "\u{0131}"),
            (0x9e, "\u{017e}"),
            (0xa0, "\u{20ac}"),
            (0xa1, "\u{00a1}"),
            (0xc4, "\u{00c4}"),
            (0xff, "\u{00ff}"),
        ] {
            assert_eq!(
                info.unicode_of(code).as_deref(),
                Some(want),
                "PDFDocEncoding {code:#x}"
            );
        }
        for code in [0x00u64, 0x17, 0x7f, 0x9f, 0xad, 0x100] {
            assert_eq!(info.unicode_of(code), None, "PDFDoc {code:#x} minted");
        }
    }

    #[test]
    fn proof182_macexpert_encoding() {
        // MacExpertEncoding: old-style figures and small
        // capitals map to the letter/digit they are,
        // fractions and ligatures to their code points,
        // superior/inferior figures to super/subscripts.
        let info = proof182_named("MacExpertEncoding");
        for (code, want) in [
            (0x20u64, " "),
            (0x21, "!"),
            (0x23, "\u{00a2}"),
            (0x24, "$"),
            (0x2c, ","),
            (0x2f, "\u{2044}"),
            (0x30, "0"),
            (0x39, "9"),
            (0x3a, ":"),
            (0x44, "\u{00d0}"),
            (0x47, "\u{00bc}"),
            (0x48, "\u{00bd}"),
            (0x4a, "\u{215b}"),
            (0x4e, "\u{2153}"),
            (0x56, "\u{fb00}"),
            (0x57, "\u{fb01}"),
            (0x59, "\u{fb03}"),
            (0x61, "A"),
            (0x7a, "Z"),
            (0x7b, "\u{20a1}"),
            (0x81, "\u{1d43}"),
            (0x87, "\u{00c1}"),
            (0x8d, "\u{00c7}"),
            (0x96, "\u{00d1}"),
            (0xa1, "\u{2078}"),
            (0xa2, "\u{2084}"),
            (0xa7, "\u{0160}"),
            (0xaa, "\u{2082}"),
            (0xb4, "\u{00dd}"),
            (0xb9, "\u{00de}"),
            (0xbc, "\u{2080}"),
            (0xbe, "\u{00c6}"),
            (0xcf, "\u{0152}"),
            (0xd0, "\u{2012}"),
            (0xda, "\u{00b9}"),
            (0xdb, "\u{00b2}"),
            (0xdd, "\u{2074}"),
            (0xe1, "\u{2079}"),
            (0xe2, "\u{2070}"),
            (0xe9, "\u{2071}"),
            (0xf2, "\u{02db}"),
        ] {
            assert_eq!(
                info.unicode_of(code).as_deref(),
                Some(want),
                "MacExpertEncoding {code:#x}"
            );
        }
        // Undefined slots, and glyphs with no non-PUA
        // Unicode (threequartersemdash, onefitted, rupiah),
        // mint nothing rather than a guess.
        for code in [
            0x00u64, 0x09, 0x3c, 0x3d, 0x3e, 0x40, 0x45, 0x50, 0x55, 0x5c, 0x7c, 0x7d, 0x7f, 0x80,
            0x83, 0xa8, 0xab, 0xb1, 0xc3, 0xd2, 0xe3, 0xfc, 0xff, 0x100,
        ] {
            assert_eq!(info.unicode_of(code), None, "MacExpert {code:#x} minted");
        }
    }

    #[test]
    fn proof182_symbol_zapf_builtin() {
        // Symbol with no /Encoding uses its built-in table,
        // never WinAnsi: A is Alpha, a is alpha.
        let info = proof182_base("Symbol");
        for (code, want) in [
            (0x20u64, " "),
            (0x22, "\u{2200}"),
            (0x24, "\u{2203}"),
            (0x27, "\u{220b}"),
            (0x2a, "\u{2217}"),
            (0x2d, "\u{2212}"),
            (0x30, "0"),
            (0x40, "\u{2245}"),
            (0x41, "\u{0391}"),
            (0x44, "\u{0394}"),
            (0x46, "\u{03a6}"),
            (0x4a, "\u{03d1}"),
            (0x56, "\u{03c2}"),
            (0x57, "\u{03a9}"),
            (0x5c, "\u{2234}"),
            (0x61, "\u{03b1}"),
            (0x6a, "\u{03d5}"),
            (0x70, "\u{03c0}"),
            (0x76, "\u{03d6}"),
            (0x77, "\u{03c9}"),
            (0xa0, "\u{20ac}"),
            (0xa1, "\u{03d2}"),
            (0xa7, "\u{2663}"),
            (0xab, "\u{2194}"),
            (0xb9, "\u{2260}"),
            (0xc0, "\u{2135}"),
            (0xc1, "\u{2111}"),
            (0xc6, "\u{2205}"),
            (0xce, "\u{2208}"),
            (0xd2, "\u{00ae}"),
            (0xd5, "\u{220f}"),
            (0xe5, "\u{2211}"),
            (0xf2, "\u{222b}"),
        ] {
            assert_eq!(
                info.unicode_of(code).as_deref(),
                Some(want),
                "Symbol {code:#x}"
            );
        }
        // Extension pieces and undefined slots have no
        // Unicode: mint nothing.
        for code in [
            0x00u64, 0x09, 0x60, 0x7f, 0x80, 0x9f, 0xbd, 0xbe, 0xe6, 0xef, 0xf0, 0xf3, 0xff, 0x100,
        ] {
            assert_eq!(info.unicode_of(code), None, "Symbol {code:#x} minted");
        }
        // A subset tag does not change the face identity.
        let info = proof182_base("ABCDEF+Symbol");
        assert_eq!(info.unicode_of(0x61).as_deref(), Some("\u{03b1}"));
        // ZapfDingbats likewise: ! is scissors, 3 a check.
        let info = proof182_base("ZapfDingbats");
        for (code, want) in [
            (0x20u64, " "),
            (0x21, "\u{2701}"),
            (0x22, "\u{2702}"),
            (0x25, "\u{260e}"),
            (0x2a, "\u{261b}"),
            (0x33, "\u{2713}"),
            (0x34, "\u{2714}"),
            (0x48, "\u{2605}"),
            (0x6c, "\u{25cf}"),
            (0x6e, "\u{25a0}"),
            (0x73, "\u{25b2}"),
            (0x80, "\u{2768}"),
            (0x8d, "\u{2775}"),
            (0xa1, "\u{2761}"),
            (0xa4, "\u{2764}"),
            (0xa8, "\u{2663}"),
            (0xab, "\u{2660}"),
            (0xac, "\u{2460}"),
            (0xb6, "\u{2776}"),
            (0xc0, "\u{2780}"),
            (0xd4, "\u{2794}"),
            (0xd5, "\u{2192}"),
            (0xd6, "\u{2194}"),
            (0xe0, "\u{27a0}"),
            (0xf1, "\u{27b1}"),
            (0xfe, "\u{27be}"),
        ] {
            assert_eq!(
                info.unicode_of(code).as_deref(),
                Some(want),
                "ZapfDingbats {code:#x}"
            );
        }
        for code in [
            0x00u64, 0x09, 0x7f, 0x8e, 0x8f, 0x90, 0x9f, 0xa0, 0xf0, 0xff, 0x100,
        ] {
            assert_eq!(info.unicode_of(code), None, "Zapf {code:#x} minted");
        }
        let info = proof182_base("ABCDEF+ZapfDingbats");
        assert_eq!(info.unicode_of(0x33).as_deref(), Some("\u{2713}"));
        // Named forms select the same tables explicitly.
        assert_eq!(
            proof182_named("SymbolEncoding").unicode_of(0x61).as_deref(),
            Some("\u{03b1}")
        );
        assert_eq!(
            proof182_named("ZapfDingbatsEncoding")
                .unicode_of(0x33)
                .as_deref(),
            Some("\u{2713}")
        );
    }

    #[test]
    fn proof182_encoding_hostile_and_overrides() {
        // Exact Differences and ToUnicode still override a
        // newly carried base; neighbours keep the base.
        let info = proof180_font(vec![proof180_kv(
            "Encoding",
            Obj::Dict(vec![
                proof180_kv("BaseEncoding", Obj::Name("StandardEncoding".into())),
                proof180_kv(
                    "Differences",
                    Obj::Array(vec![
                        Obj::Int(65),
                        Obj::Name("Alpha".into()),
                        Obj::Name("uni202E".into()),
                    ]),
                ),
            ]),
        )]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{0391}"));
        // A spoofing glyph name mints nothing and does not
        // fall back to the base table.
        assert_eq!(info.unicode_of(66), None);
        assert_eq!(info.unicode_of(0xa6).as_deref(), Some("\u{0192}"));
        let info = proof180_font(vec![
            proof180_kv("Encoding", Obj::Name("PDFDocEncoding".into())),
            proof180_kv(
                "ToUnicode",
                proof181_stream(b"1 beginbfchar\n<41> <03B1>\nendbfchar"),
            ),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(66).as_deref(), Some("B"));
        // Duplicate-differing and wrong-type encodings stay
        // poisoned even when one side names a carried table.
        let info = proof180_font(vec![
            proof180_kv("Encoding", Obj::Name("StandardEncoding".into())),
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
        ]);
        assert_eq!(info.unicode_of(65), None, "duplicate Encoding fell back");
        let info = proof180_font(vec![proof180_kv(
            "Encoding",
            Obj::Dict(vec![
                proof180_kv("BaseEncoding", Obj::Name("MacExpertEncoding".into())),
                proof180_kv("BaseEncoding", Obj::Name("StandardEncoding".into())),
            ]),
        )]);
        assert_eq!(
            info.unicode_of(0x61),
            None,
            "duplicate BaseEncoding fell back"
        );
        // An explicit Encoding wins over the built-in face
        // table; a Differences-only dict is differences from
        // the built-in encoding.
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Symbol".into())),
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
        ]);
        assert_eq!(info.unicode_of(0x61).as_deref(), Some("a"));
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("ZapfDingbats".into())),
            proof180_kv(
                "Encoding",
                Obj::Dict(vec![proof180_kv(
                    "Differences",
                    Obj::Array(vec![Obj::Int(0x21), Obj::Name("B".into())]),
                )]),
            ),
        ]);
        assert_eq!(info.unicode_of(0x21).as_deref(), Some("B"));
        assert_eq!(info.unicode_of(0x33).as_deref(), Some("\u{2713}"));
        // Spoofed or unknown face identity mints no built-in
        // table: only the exact face name (optionally
        // subset-tagged) counts, and a present but
        // unidentifiable BaseFont with no Encoding poisons
        // the WinAnsi fallback instead of guessing Latin.
        for bad in [
            "symbol",
            "Symbol ",
            "SymbolMT",
            "ABCDE+Symbol",
            "ZapfDingbats-Bold",
        ] {
            let info = proof182_base(bad);
            assert_ne!(
                info.unicode_of(0x61).as_deref(),
                Some("\u{03b1}"),
                "{bad} claimed Symbol table"
            );
        }
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Symbol".into())),
            proof180_kv("BaseFont", Obj::Name("Helvetica".into())),
        ]);
        assert_eq!(
            info.unicode_of(65),
            None,
            "duplicate BaseFont guessed Latin"
        );
        let info = proof180_font(vec![proof180_kv("BaseFont", Obj::Int(1))]);
        assert_eq!(
            info.unicode_of(65),
            None,
            "wrong-type BaseFont guessed Latin"
        );
        // ...but an explicit named Encoding is exact
        // regardless of the face identity claim.
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Int(1)),
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("A"));
    }

    #[test]
    fn proof182_tounicode_unidentifiable_src() {
        let with_tu = |tu: Obj| {
            proof180_font(vec![
                proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
                proof180_kv("ToUnicode", tu),
            ])
        };
        // A malformed src claims an unknown code: no code
        // may fall back, because the intended code could be
        // any of them. The whole CMap is unusable.
        for data in [
            &b"2 beginbfchar\n<ZZ> <03B1>\n<42> <03B2>\nendbfchar"[..],
            b"2 beginbfchar\n<> <03B1>\n<42> <03B2>\nendbfchar",
            b"2 beginbfchar\n<0000000041> <03B1>\n<42> <03B2>\nendbfchar",
            b"1 beginbfrange\n<ZZ> <43> <03B1>\nendbfrange \
              1 beginbfchar\n<44> <0394>\nendbfchar",
            b"1 beginbfrange\n<41> <ZZ> <03B1>\nendbfrange \
              1 beginbfchar\n<44> <0394>\nendbfchar",
        ] {
            let info = with_tu(proof181_stream(data));
            assert_eq!(
                info.unicode_of(65),
                None,
                "unidentifiable src fell back: {data:?}"
            );
            assert_eq!(
                info.unicode_of(66),
                None,
                "unidentifiable src fell back: {data:?}"
            );
            assert_eq!(
                info.unicode_of(68),
                None,
                "unidentifiable src fell back: {data:?}"
            );
        }
        // Identifiable src with a missing destination
        // poisons that code only.
        let info = with_tu(proof181_stream(
            b"2 beginbfchar\n<42> <03B2>\n<41>\nendbfchar",
        ));
        assert_eq!(info.unicode_of(65), None, "missing dst resurrected");
        assert_eq!(info.unicode_of(66).as_deref(), Some("\u{03b2}"));
        assert_eq!(info.unicode_of(67).as_deref(), Some("C"));
        // A reversed range claims its span; an array
        // destination shorter than its range claims the
        // remainder. Neither falls back to the encoding.
        let info = with_tu(proof181_stream(
            b"1 beginbfrange\n<43> <41> <03B1>\nendbfrange \
              1 beginbfchar\n<44> <0394>\nendbfchar",
        ));
        for code in [65u64, 66, 67] {
            assert_eq!(info.unicode_of(code), None, "reversed range resurrected");
        }
        assert_eq!(info.unicode_of(68).as_deref(), Some("\u{0394}"));
        let info = with_tu(proof181_stream(
            b"1 beginbfrange\n<41> <43> [<03B1>]\nendbfrange",
        ));
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(66), None, "short array resurrected");
        assert_eq!(info.unicode_of(67), None, "short array resurrected");
        assert_eq!(info.unicode_of(68).as_deref(), Some("D"));
    }

    fn proof183_fd(entries: Vec<(String, Obj)>) -> Obj {
        Obj::Dict(entries)
    }

    fn proof183_font(base_font: &str, descriptor: Obj) -> FontInfo {
        proof180_font(vec![
            proof180_kv("Subtype", Obj::Name("Type1".into())),
            proof180_kv("BaseFont", Obj::Name(base_font.into())),
            proof180_kv("FontDescriptor", descriptor),
        ])
    }

    fn proof183_flags(base_font: &str, flags: Obj) -> FontInfo {
        proof183_font(base_font, proof183_fd(vec![proof180_kv("Flags", flags)]))
    }

    #[test]
    fn proof183_symbolic_flag_no_winansi_guess() {
        // Flags bit 3 (value 4) is Symbolic: with no
        // /Encoding the codes are the face's built-in
        // encoding, which we do not carry for an arbitrary
        // face. Guessing WinAnsi mints Latin text the
        // glyphs never said.
        let info = proof183_flags("Wingdings", Obj::Int(4));
        assert_eq!(info.unicode_of(0x61), None, "symbolic guessed WinAnsi");
        assert_eq!(info.unicode_of(0x41), None, "symbolic guessed WinAnsi");
        // Other flag bits alongside Symbolic do not change it.
        let info = proof183_flags("CustomIcons", Obj::Int(4 | 2 | 64));
        assert_eq!(info.unicode_of(0x61), None, "symbolic+bits guessed");
        // The two faces whose built-in table we carry stay
        // exact when the descriptor agrees they are symbolic.
        let info = proof183_flags("Symbol", Obj::Int(4));
        assert_eq!(info.unicode_of(0x61).as_deref(), Some("\u{03b1}"));
        let info = proof183_flags("ABCDEF+ZapfDingbats", Obj::Int(4));
        assert_eq!(info.unicode_of(0x33).as_deref(), Some("\u{2713}"));
        // No descriptor / no Flags / neither bit keeps the
        // established fallback (standard faces routinely
        // omit the descriptor, and producers set Flags 0).
        assert_eq!(
            proof182_base("Helvetica").unicode_of(0x61).as_deref(),
            Some("a")
        );
        let info = proof183_font("Helvetica", proof183_fd(Vec::new()));
        assert_eq!(info.unicode_of(0x61).as_deref(), Some("a"));
        for flags in [0, 2, 64] {
            let info = proof183_flags("Helvetica", Obj::Int(flags));
            assert_eq!(
                info.unicode_of(0x61).as_deref(),
                Some("a"),
                "Flags {flags} broke the lenient fallback"
            );
        }
    }

    #[test]
    fn proof183_nonsymbolic_and_contradictory_flags() {
        // Bit 6 (value 32) is Nonsymbolic: the WinAnsi-ish
        // fallback is the declared reading for a Latin face.
        let info = proof183_flags("Helvetica", Obj::Int(32));
        assert_eq!(info.unicode_of(0x61).as_deref(), Some("a"));
        assert_eq!(info.unicode_of(0x80).as_deref(), Some("\u{20ac}"));
        // But a Symbol/ZapfDingbats face declared
        // nonsymbolic is a contradiction: neither its
        // built-in table nor WinAnsi may be guessed.
        for base in ["Symbol", "ZapfDingbats", "ABCDEF+Symbol"] {
            let info = proof183_flags(base, Obj::Int(32));
            assert_eq!(
                info.unicode_of(0x61),
                None,
                "{base} nonsymbolic guessed a table"
            );
        }
        // Both bits set is contradictory for any face.
        for base in ["Helvetica", "Symbol", "Wingdings"] {
            let info = proof183_flags(base, Obj::Int(4 | 32));
            assert_eq!(info.unicode_of(0x61), None, "{base} both-bits guessed");
            assert_eq!(info.unicode_of(0x41), None, "{base} both-bits guessed");
        }
    }

    #[test]
    fn proof183_flags_wrong_type_and_duplicates() {
        // A present Flags that cannot be read as the
        // unsigned integer it is declared to be could be
        // claiming Symbolic: the fallback is poisoned,
        // never read as "not symbolic".
        for bad in [
            Obj::Real(4.0),
            Obj::Real(32.0),
            Obj::Str(b"4".to_vec()),
            Obj::Name("Symbolic".into()),
            Obj::Bool(true),
            Obj::Null,
            Obj::Array(vec![Obj::Int(4)]),
            Obj::Dict(Vec::new()),
            Obj::Int(-4),
            Obj::Int(-32),
            Obj::Int(0x1_0000_0000),
        ] {
            let info = proof183_flags("Helvetica", bad);
            assert_eq!(info.unicode_of(0x61), None, "unreadable Flags guessed");
        }
        // Differing duplicate Flags are ambiguous identity;
        // identical duplicates keep.
        let info = proof183_font(
            "Helvetica",
            proof183_fd(vec![
                proof180_kv("Flags", Obj::Int(32)),
                proof180_kv("Flags", Obj::Int(4)),
            ]),
        );
        assert_eq!(info.unicode_of(0x61), None, "duplicate Flags last-won");
        let info = proof183_font(
            "Helvetica",
            proof183_fd(vec![
                proof180_kv("Flags", Obj::Int(32)),
                proof180_kv("Flags", Obj::Int(32)),
            ]),
        );
        assert_eq!(info.unicode_of(0x61).as_deref(), Some("a"));
        // An explicit Encoding is still exact over an
        // unreadable Flags claim.
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Helvetica".into())),
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
            proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![proof180_kv("Flags", Obj::Real(4.0))]),
            ),
        ]);
        assert_eq!(info.unicode_of(0x61).as_deref(), Some("a"));
    }

    #[test]
    fn proof183_fontdescriptor_unusable_and_fontname_mismatch() {
        // A present but unusable FontDescriptor could be
        // claiming Symbolic for another face: no guessed
        // Latin, and no embedded font is taken from it.
        for bad in [
            Obj::Int(4),
            Obj::Name("Symbolic".into()),
            Obj::Str(b"Symbolic".to_vec()),
            Obj::Bool(true),
            Obj::Null,
            Obj::Array(vec![Obj::Int(4)]),
            Obj::Stream(vec![proof180_kv("Flags", Obj::Int(32))], Vec::new()),
        ] {
            let info = proof183_font("Helvetica", bad);
            assert_eq!(
                info.unicode_of(0x61),
                None,
                "unusable FontDescriptor guessed"
            );
        }
        // Differing duplicate descriptors: one symbolic,
        // one not. Neither may win.
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Helvetica".into())),
            proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![proof180_kv("Flags", Obj::Int(4))]),
            ),
            proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![proof180_kv("Flags", Obj::Int(32))]),
            ),
        ]);
        assert_eq!(info.unicode_of(0x61), None, "duplicate descriptor won");
        // FontName naming a different face than BaseFont:
        // the descriptor (its Flags, its embedded font)
        // belongs to some other face, so the identity is
        // ambiguous and nothing is guessed from either.
        let embedded =
            || proof181_stream(include_bytes!("../../text/assets/crabby-fallback-sans.ttf"));
        let info = proof183_font(
            "Helvetica",
            proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("Symbol".into())),
                proof180_kv("Flags", Obj::Int(32)),
                proof180_kv("FontFile2", embedded()),
            ]),
        );
        assert_eq!(info.unicode_of(0x61), None, "FontName mismatch guessed");
        assert!(info.embedded.is_none(), "mismatched FontFile2 loaded");
        let info = proof183_font(
            "Symbol",
            proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("Helvetica".into())),
                proof180_kv("Flags", Obj::Int(4)),
            ]),
        );
        assert_eq!(
            info.unicode_of(0x61),
            None,
            "mismatch claimed the Symbol table"
        );
        // An unreadable FontName (wrong-type, differing
        // duplicate, spoofing) is a mismatch claim too.
        for fd in [
            proof183_fd(vec![proof180_kv("FontName", Obj::Int(1))]),
            proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("Helvetica".into())),
                proof180_kv("FontName", Obj::Name("Symbol".into())),
            ]),
            proof183_fd(vec![proof180_kv(
                "FontName",
                Obj::Name("Helvetica\u{202e}evil".into()),
            )]),
        ] {
            let info = proof183_font("Helvetica", fd);
            assert_eq!(info.unicode_of(0x61), None, "unreadable FontName kept");
        }
        // Matching FontName, with the subset tag on either
        // side or both, keeps the descriptor trusted,
        // embedded font included.
        for (base, font_name) in [
            ("Helvetica", "Helvetica"),
            ("ABCDEF+Helvetica", "Helvetica"),
            ("Helvetica", "ABCDEF+Helvetica"),
            ("ABCDEF+Helvetica", "ABCDEF+Helvetica"),
        ] {
            let info = proof183_font(
                base,
                proof183_fd(vec![
                    proof180_kv("FontName", Obj::Name(font_name.into())),
                    proof180_kv("Flags", Obj::Int(32)),
                    proof180_kv("FontFile2", embedded()),
                ]),
            );
            assert_eq!(
                info.unicode_of(0x61).as_deref(),
                Some("a"),
                "{base} / {font_name} should match"
            );
            assert!(info.embedded.is_some(), "{base} embedded refused");
        }
        // A bad subset tag is not stripped into a match.
        let info = proof183_font(
            "Helvetica",
            proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("ABCDE+Helvetica".into())),
                proof180_kv("Flags", Obj::Int(32)),
            ]),
        );
        assert_eq!(info.unicode_of(0x61), None, "bad tag stripped to match");
    }

    #[test]
    fn proof183_missing_width_metrics() {
        // MissingWidth is the declared width for codes the
        // Widths array does not cover; dropping it for the
        // 500/600 guess lays text out at invented metrics.
        let info = proof183_font(
            "Helvetica",
            proof183_fd(vec![
                proof180_kv("Flags", Obj::Int(32)),
                proof180_kv("MissingWidth", Obj::Int(250)),
            ]),
        );
        assert_eq!(info.width_of(0x61, None), 250.0);
        // A declared zero is exact, not "absent".
        let info = proof183_font(
            "Courier",
            proof183_fd(vec![proof180_kv("MissingWidth", Obj::Int(0))]),
        );
        assert_eq!(info.width_of(0x61, None), 0.0);
        // Widths entries still win over MissingWidth; codes
        // outside FirstChar..LastChar and codes whose Widths
        // entry was invalid fall to MissingWidth.
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Helvetica".into())),
            proof180_kv("FirstChar", Obj::Int(65)),
            proof180_kv("LastChar", Obj::Int(67)),
            proof180_kv(
                "Widths",
                Obj::Array(vec![Obj::Int(700), Obj::Int(-5), Obj::Real(1e39)]),
            ),
            proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![proof180_kv("MissingWidth", Obj::Int(250))]),
            ),
        ]);
        assert_eq!(info.width_of(65, None), 700.0);
        assert_eq!(info.width_of(66, None), 250.0, "invalid Widths entry");
        assert_eq!(info.width_of(67, None), 250.0, "infinite Widths entry");
        assert_eq!(info.width_of(68, None), 250.0, "past LastChar");
        assert_eq!(info.width_of(64, None), 250.0, "before FirstChar");
        // MissingWidth beats the embedded face's advance:
        // the descriptor metric is the layout claim, the
        // same way a Widths entry beats it.
        let info = proof183_font(
            "Helvetica",
            proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("Helvetica".into())),
                proof180_kv("MissingWidth", Obj::Int(123)),
                proof180_kv(
                    "FontFile2",
                    proof181_stream(include_bytes!("../../text/assets/crabby-fallback-sans.ttf")),
                ),
            ]),
        );
        assert!(info.embedded.is_some());
        assert_eq!(info.width_of(0x61, Some("a")), 123.0);
        // A present but unreadable MissingWidth (wrong-type,
        // negative, infinite-after-cast, differing
        // duplicate) mints no guessed metric: uncovered
        // codes advance zero rather than an invented 500,
        // while covered Widths entries stay exact.
        for bad in [
            Obj::Int(-250),
            Obj::Real(1e39),
            Obj::Str(b"250".to_vec()),
            Obj::Name("Wide".into()),
            Obj::Bool(true),
            Obj::Null,
        ] {
            let info = proof183_font(
                "Helvetica",
                proof183_fd(vec![proof180_kv("MissingWidth", bad)]),
            );
            assert_eq!(info.width_of(0x61, None), 0.0, "hostile MissingWidth");
        }
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Helvetica".into())),
            proof180_kv("FirstChar", Obj::Int(65)),
            proof180_kv("Widths", Obj::Array(vec![Obj::Int(700)])),
            proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![
                    proof180_kv("MissingWidth", Obj::Int(250)),
                    proof180_kv("MissingWidth", Obj::Int(900)),
                ]),
            ),
        ]);
        assert_eq!(info.width_of(65, None), 700.0);
        assert_eq!(info.width_of(66, None), 0.0, "duplicate MissingWidth won");
        // Identical duplicates keep; absent MissingWidth
        // keeps the established heuristic.
        let info = proof183_font(
            "Helvetica",
            proof183_fd(vec![
                proof180_kv("MissingWidth", Obj::Int(250)),
                proof180_kv("MissingWidth", Obj::Int(250)),
            ]),
        );
        assert_eq!(info.width_of(0x61, None), 250.0);
        assert_eq!(proof182_base("Helvetica").width_of(0x61, None), 500.0);
        assert_eq!(proof182_base("Courier").width_of(0x61, None), 600.0);
    }

    #[test]
    fn proof183_symbolic_explicit_overrides_still_work() {
        // Exact claims still apply over a symbolic face
        // whose built-in table we do not carry: Differences
        // entries, ToUnicode entries, and an explicit named
        // Encoding. Neighbours of the exact entries mint
        // nothing instead of falling back to WinAnsi.
        let symbolic_fd = || proof183_fd(vec![proof180_kv("Flags", Obj::Int(4))]);
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Wingdings".into())),
            proof180_kv("FontDescriptor", symbolic_fd()),
            proof180_kv(
                "Encoding",
                Obj::Dict(vec![proof180_kv(
                    "Differences",
                    Obj::Array(vec![Obj::Int(65), Obj::Name("Alpha".into())]),
                )]),
            ),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{0391}"));
        assert_eq!(info.unicode_of(66), None, "symbolic neighbour guessed");
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Wingdings".into())),
            proof180_kv("FontDescriptor", symbolic_fd()),
            proof180_kv(
                "ToUnicode",
                proof181_stream(b"1 beginbfchar\n<41> <03B1>\nendbfchar"),
            ),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(66), None, "symbolic neighbour guessed");
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Wingdings".into())),
            proof180_kv("FontDescriptor", symbolic_fd()),
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
        ]);
        assert_eq!(info.unicode_of(0x61).as_deref(), Some("a"));
        // A Differences-only dict over a nonsymbolic Symbol
        // claim does not resurrect the Symbol table for
        // neighbours.
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Symbol".into())),
            proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![proof180_kv("Flags", Obj::Int(32))]),
            ),
            proof180_kv(
                "Encoding",
                Obj::Dict(vec![proof180_kv(
                    "Differences",
                    Obj::Array(vec![Obj::Int(65), Obj::Name("B".into())]),
                )]),
            ),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("B"));
        assert_eq!(info.unicode_of(0x61), None, "Symbol table resurrected");
        // CID fonts: Flags live in the descendant descriptor
        // and do not gate ToUnicode text, but a descendant
        // FontName naming another face still refuses the
        // embedded font.
        let descendant = |fd: Obj| {
            proof180_font(vec![
                proof180_kv("Subtype", Obj::Name("Type0".into())),
                proof180_kv("BaseFont", Obj::Name("ABCDEF+Custom".into())),
                proof180_kv("Encoding", Obj::Name("Identity-H".into())),
                proof180_kv(
                    "ToUnicode",
                    proof181_stream(b"1 beginbfchar\n<0041> <03B1>\nendbfchar"),
                ),
                proof180_kv(
                    "DescendantFonts",
                    Obj::Array(vec![Obj::Dict(vec![
                        proof180_kv("Subtype", Obj::Name("CIDFontType2".into())),
                        proof180_kv("BaseFont", Obj::Name("ABCDEF+Custom".into())),
                        proof180_kv("CIDSystemInfo", proof185_cid_system_info()),
                        proof180_kv("FontDescriptor", fd),
                    ])]),
                ),
            ])
        };
        let info = descendant(proof183_fd(vec![proof180_kv("Flags", Obj::Int(4))]));
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        let info = descendant(proof183_fd(vec![
            proof180_kv("FontName", Obj::Name("Other".into())),
            proof180_kv(
                "FontFile2",
                proof181_stream(include_bytes!("../../text/assets/crabby-fallback-sans.ttf")),
            ),
        ]));
        assert!(info.embedded.is_none(), "CID mismatched FontFile2 loaded");
        let info = descendant(proof183_fd(vec![
            proof180_kv("FontName", Obj::Name("Custom".into())),
            proof180_kv(
                "FontFile2",
                proof181_stream(include_bytes!("../../text/assets/crabby-fallback-sans.ttf")),
            ),
        ]));
        assert!(info.embedded.is_some(), "CID matching FontFile2 refused");
    }

    fn proof184_ttf() -> &'static [u8] {
        include_bytes!("../../text/assets/crabby-fallback-sans.ttf")
    }

    fn proof184_font_with_fd(fd: Vec<(String, Obj)>) -> FontInfo {
        proof183_font("Helvetica", proof183_fd(fd))
    }

    /// A present but unusable embedded font must mint no
    /// substitute glyphs and no guessed metric: exact
    /// text/widths still apply, everything else is zero.
    fn proof184_assert_poisoned(info: &FontInfo, what: &str) {
        assert!(info.embedded.is_none(), "{what}: embedded loaded");
        assert!(info.glyph_font().is_none(), "{what}: substitute glyphs");
        assert_eq!(
            info.width_of(0x61, Some("a")),
            0.0,
            "{what}: guessed metric"
        );
    }

    #[test]
    fn proof184_fontfile2_unusable_no_substitution() {
        // Valid embedded TrueType keeps loading; identical
        // duplicates keep.
        let info = proof184_font_with_fd(vec![proof180_kv(
            "FontFile2",
            proof181_stream(proof184_ttf()),
        )]);
        assert!(info.embedded.is_some(), "valid FontFile2 refused");
        let info = proof184_font_with_fd(vec![
            proof180_kv("FontFile2", proof181_stream(proof184_ttf())),
            proof180_kv("FontFile2", proof181_stream(proof184_ttf())),
        ]);
        assert!(info.embedded.is_some(), "identical duplicate refused");
        // Wrong-type, undecodable, garbage, truncated,
        // empty and differing-duplicate FontFile2 streams
        // are a declared embedded face we cannot read:
        // system substitution must not mint its glyphs or
        // metrics as if it were that face. Exact encoding
        // text still extracts.
        let mut padded = proof184_ttf().to_vec();
        padded.push(0);
        for (what, fd) in [
            (
                "wrong-type name",
                vec![proof180_kv("FontFile2", Obj::Name("Helvetica".into()))],
            ),
            (
                "wrong-type dict",
                vec![proof180_kv("FontFile2", Obj::Dict(Vec::new()))],
            ),
            (
                "wrong-type string",
                vec![proof180_kv("FontFile2", Obj::Str(proof184_ttf().to_vec()))],
            ),
            ("null", vec![proof180_kv("FontFile2", Obj::Null)]),
            (
                "undecodable",
                vec![proof180_kv(
                    "FontFile2",
                    proof181_bad_stream(proof184_ttf()),
                )],
            ),
            (
                "garbage",
                vec![proof180_kv(
                    "FontFile2",
                    proof181_stream(b"not a font at all"),
                )],
            ),
            (
                "truncated",
                vec![proof180_kv(
                    "FontFile2",
                    proof181_stream(&proof184_ttf()[..100]),
                )],
            ),
            (
                "empty",
                vec![proof180_kv("FontFile2", proof181_stream(&[]))],
            ),
            (
                "differing duplicate",
                vec![
                    proof180_kv("FontFile2", proof181_stream(proof184_ttf())),
                    proof180_kv("FontFile2", proof181_stream(&padded)),
                ],
            ),
        ] {
            let info = proof184_font_with_fd(fd);
            proof184_assert_poisoned(&info, what);
            assert_eq!(
                info.unicode_of(0x61).as_deref(),
                Some("a"),
                "{what}: exact text lost"
            );
        }
        // A TrueType Collection is not a single embedded
        // face: loading its first face guesses which face
        // the descriptor meant.
        let ttf = proof184_ttf();
        let shift = 16u32;
        let mut ttc = Vec::new();
        ttc.extend_from_slice(b"ttcf");
        ttc.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        ttc.extend_from_slice(&1u32.to_be_bytes());
        ttc.extend_from_slice(&shift.to_be_bytes());
        let mut face = ttf.to_vec();
        let num_tables = u16::from_be_bytes([face[4], face[5]]) as usize;
        for i in 0..num_tables {
            let at = 12 + i * 16 + 8;
            let off = u32::from_be_bytes(face[at..at + 4].try_into().unwrap());
            face[at..at + 4].copy_from_slice(&(off + shift).to_be_bytes());
        }
        ttc.extend_from_slice(&face);
        let info = proof184_font_with_fd(vec![proof180_kv("FontFile2", proof181_stream(&ttc))]);
        proof184_assert_poisoned(&info, "ttcf collection");
        // Exact Widths/MissingWidth still win over the
        // poison; only guessed metrics are refused.
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Helvetica".into())),
            proof180_kv("FirstChar", Obj::Int(65)),
            proof180_kv("Widths", Obj::Array(vec![Obj::Int(700)])),
            proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![
                    proof180_kv("MissingWidth", Obj::Int(250)),
                    proof180_kv("FontFile2", proof181_stream(b"garbage")),
                ]),
            ),
        ]);
        assert_eq!(info.width_of(65, Some("A")), 700.0);
        assert_eq!(info.width_of(66, Some("B")), 250.0);
    }

    #[test]
    fn proof184_fontfile_lengths_and_kinds() {
        let ttf = proof184_ttf();
        let stream_with = |dict: Vec<(String, Obj)>, raw: &[u8]| Obj::Stream(dict, raw.to_vec());
        // Length1 is the decoded font-program length for
        // FontFile2: exact keeps, anything else (off by
        // one, zero, negative, real, name, differing
        // duplicate) is a truncated/padded program.
        let info = proof184_font_with_fd(vec![proof180_kv(
            "FontFile2",
            stream_with(
                vec![proof180_kv("Length1", Obj::Int(ttf.len() as i64))],
                ttf,
            ),
        )]);
        assert!(info.embedded.is_some(), "exact Length1 refused");
        for (what, dict) in [
            (
                "Length1 short",
                vec![proof180_kv("Length1", Obj::Int(ttf.len() as i64 - 1))],
            ),
            (
                "Length1 long",
                vec![proof180_kv("Length1", Obj::Int(ttf.len() as i64 + 1))],
            ),
            ("Length1 zero", vec![proof180_kv("Length1", Obj::Int(0))]),
            (
                "Length1 negative",
                vec![proof180_kv("Length1", Obj::Int(-1))],
            ),
            (
                "Length1 real",
                vec![proof180_kv("Length1", Obj::Real(ttf.len() as f64))],
            ),
            (
                "Length1 name",
                vec![proof180_kv("Length1", Obj::Name("Long".into()))],
            ),
            (
                "Length1 duplicate",
                vec![
                    proof180_kv("Length1", Obj::Int(ttf.len() as i64)),
                    proof180_kv("Length1", Obj::Int(1)),
                ],
            ),
            // Length2/Length3 and Subtype belong to other
            // font-file kinds; on FontFile2 they make the
            // stream grammar ambiguous.
            (
                "Length2 on FontFile2",
                vec![proof180_kv("Length2", Obj::Int(1))],
            ),
            (
                "Length3 on FontFile2",
                vec![proof180_kv("Length3", Obj::Int(512))],
            ),
            (
                "Subtype on FontFile2",
                vec![proof180_kv("Subtype", Obj::Name("OpenType".into()))],
            ),
            // The stream /Length is the encoded byte count.
            (
                "Length mismatch",
                vec![proof180_kv("Length", Obj::Int(ttf.len() as i64 - 1))],
            ),
            (
                "Length duplicate",
                vec![
                    proof180_kv("Length", Obj::Int(ttf.len() as i64)),
                    proof180_kv("Length", Obj::Int(1)),
                ],
            ),
        ] {
            let info =
                proof184_font_with_fd(vec![proof180_kv("FontFile2", stream_with(dict, ttf))]);
            proof184_assert_poisoned(&info, what);
        }
        let info = proof184_font_with_fd(vec![proof180_kv(
            "FontFile2",
            stream_with(vec![proof180_kv("Length", Obj::Int(ttf.len() as i64))], ttf),
        )]);
        assert!(info.embedded.is_some(), "exact Length refused");

        // FontFile (Type1): Length1+Length2+Length3 must
        // account for every decoded byte. A coherent
        // program keeps the documented substitution limit
        // (no Type1 outlines decoded); an incoherent one
        // poisons glyphs/metrics instead.
        let type1 = vec![b'x'; 527];
        let type1_stream = |l1: i64, l2: i64, l3: i64| {
            stream_with(
                vec![
                    proof180_kv("Length1", Obj::Int(l1)),
                    proof180_kv("Length2", Obj::Int(l2)),
                    proof180_kv("Length3", Obj::Int(l3)),
                ],
                &type1,
            )
        };
        let info = proof184_font_with_fd(vec![proof180_kv("FontFile", type1_stream(10, 5, 512))]);
        assert!(info.embedded.is_none(), "Type1 outlines claimed");
        assert_eq!(info.width_of(0x61, None), 500.0, "coherent Type1 poisoned");
        for (what, fd) in [
            (
                "Type1 length sum short",
                vec![proof180_kv("FontFile", type1_stream(10, 5, 511))],
            ),
            (
                "Type1 length sum long",
                vec![proof180_kv("FontFile", type1_stream(10, 5, 513))],
            ),
            (
                "Type1 missing Length2",
                vec![proof180_kv(
                    "FontFile",
                    stream_with(
                        vec![
                            proof180_kv("Length1", Obj::Int(15)),
                            proof180_kv("Length3", Obj::Int(512)),
                        ],
                        &type1,
                    ),
                )],
            ),
            (
                "Type1 wrong-type",
                vec![proof180_kv("FontFile", Obj::Name("Type1".into()))],
            ),
            (
                "Type1 undecodable",
                vec![proof180_kv("FontFile", proof181_bad_stream(&type1))],
            ),
            (
                "Type1 differing duplicate",
                vec![
                    proof180_kv("FontFile", type1_stream(10, 5, 512)),
                    proof180_kv("FontFile", type1_stream(11, 4, 512)),
                ],
            ),
        ] {
            let info = proof184_font_with_fd(fd);
            proof184_assert_poisoned(&info, what);
        }

        // FontFile3: Subtype names the program kind.
        // Type1C keeps the documented substitution limit
        // when coherent in a simple font (CIDFontType0C
        // there is not that face's program -- proof186
        // tightened this pin); OpenType is a loadable
        // sfnt and must actually load.
        for subtype in ["Type1C"] {
            let info = proof184_font_with_fd(vec![proof180_kv(
                "FontFile3",
                stream_with(
                    vec![proof180_kv("Subtype", Obj::Name(subtype.into()))],
                    b"bare-cff-bytes",
                ),
            )]);
            assert!(info.embedded.is_none(), "{subtype} outlines claimed");
            assert_eq!(
                info.width_of(0x61, None),
                500.0,
                "coherent {subtype} poisoned"
            );
        }
        let info = proof184_font_with_fd(vec![proof180_kv(
            "FontFile3",
            stream_with(
                vec![
                    proof180_kv("Subtype", Obj::Name("OpenType".into())),
                    proof180_kv("Length1", Obj::Int(ttf.len() as i64)),
                ],
                ttf,
            ),
        )]);
        assert!(info.embedded.is_some(), "OpenType FontFile3 refused");
        for (what, stream) in [
            (
                "FontFile3 no Subtype",
                stream_with(Vec::new(), b"bare-cff-bytes"),
            ),
            (
                "FontFile3 unknown Subtype",
                stream_with(
                    vec![proof180_kv("Subtype", Obj::Name("Foo".into()))],
                    b"bare-cff-bytes",
                ),
            ),
            (
                "FontFile3 wrong-type Subtype",
                stream_with(vec![proof180_kv("Subtype", Obj::Int(1))], b"bare-cff"),
            ),
            (
                "FontFile3 duplicate Subtype",
                stream_with(
                    vec![
                        proof180_kv("Subtype", Obj::Name("Type1C".into())),
                        proof180_kv("Subtype", Obj::Name("OpenType".into())),
                    ],
                    ttf,
                ),
            ),
            (
                "FontFile3 Length1 mismatch",
                stream_with(
                    vec![
                        proof180_kv("Subtype", Obj::Name("Type1C".into())),
                        proof180_kv("Length1", Obj::Int(1)),
                    ],
                    b"bare-cff-bytes",
                ),
            ),
            (
                "FontFile3 Length2",
                stream_with(
                    vec![
                        proof180_kv("Subtype", Obj::Name("Type1C".into())),
                        proof180_kv("Length2", Obj::Int(1)),
                    ],
                    b"bare-cff-bytes",
                ),
            ),
            (
                "OpenType garbage",
                stream_with(
                    vec![proof180_kv("Subtype", Obj::Name("OpenType".into()))],
                    b"not a font",
                ),
            ),
            ("FontFile3 wrong-type", Obj::Name("CFF".into())),
            (
                "FontFile3 undecodable",
                proof181_bad_stream(b"bare-cff-bytes"),
            ),
        ] {
            let info = proof184_font_with_fd(vec![proof180_kv("FontFile3", stream)]);
            proof184_assert_poisoned(&info, what);
        }
        // Two font-file kinds at once claim two different
        // embedded programs: neither may win.
        let info = proof184_font_with_fd(vec![
            proof180_kv("FontFile2", proof181_stream(ttf)),
            proof180_kv(
                "FontFile3",
                stream_with(
                    vec![proof180_kv("Subtype", Obj::Name("Type1C".into()))],
                    b"bare-cff-bytes",
                ),
            ),
        ]);
        proof184_assert_poisoned(&info, "FontFile2+FontFile3");
        let info = proof184_font_with_fd(vec![
            proof180_kv("FontFile", type1_stream(10, 5, 512)),
            proof180_kv("FontFile2", proof181_stream(ttf)),
        ]);
        proof184_assert_poisoned(&info, "FontFile+FontFile2");
    }

    #[test]
    fn proof184_untrusted_descriptor_no_glyphs_metrics() {
        // A mismatched/unusable descriptor already mints
        // no guessed text (proof183); it must also mint
        // no substitute glyphs and no guessed metric.
        let info = proof183_font(
            "Helvetica",
            proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("Symbol".into())),
                proof180_kv("FontFile2", proof181_stream(proof184_ttf())),
            ]),
        );
        proof184_assert_poisoned(&info, "FontName mismatch");
        for bad in [Obj::Int(4), Obj::Name("Symbolic".into()), Obj::Null] {
            let info = proof183_font("Helvetica", bad);
            proof184_assert_poisoned(&info, "unusable descriptor");
        }
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Helvetica".into())),
            proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![proof180_kv("Flags", Obj::Int(4))]),
            ),
            proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![proof180_kv("Flags", Obj::Int(32))]),
            ),
        ]);
        proof184_assert_poisoned(&info, "differing duplicate descriptor");
        // CID: ToUnicode text stays exact under a
        // mismatched descendant descriptor, but no glyph
        // face is minted for it.
        let info = proof180_font(vec![
            proof180_kv("Subtype", Obj::Name("Type0".into())),
            proof180_kv("BaseFont", Obj::Name("ABCDEF+Custom".into())),
            proof180_kv("Encoding", Obj::Name("Identity-H".into())),
            proof180_kv(
                "ToUnicode",
                proof181_stream(b"1 beginbfchar\n<0041> <03B1>\nendbfchar"),
            ),
            proof180_kv(
                "DescendantFonts",
                Obj::Array(vec![Obj::Dict(vec![
                    proof180_kv("Subtype", Obj::Name("CIDFontType2".into())),
                    proof180_kv("BaseFont", Obj::Name("ABCDEF+Custom".into())),
                    proof180_kv("CIDSystemInfo", proof185_cid_system_info()),
                    proof180_kv(
                        "FontDescriptor",
                        proof183_fd(vec![
                            proof180_kv("FontName", Obj::Name("Other".into())),
                            proof180_kv("FontFile2", proof181_stream(proof184_ttf())),
                        ]),
                    ),
                ])]),
            ),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        assert!(info.embedded.is_none(), "CID mismatch embedded");
        assert!(info.glyph_font().is_none(), "CID mismatch substitute");
        // Absent descriptor / trusted descriptor without a
        // font file keep established substitution metrics.
        assert_eq!(proof182_base("Helvetica").width_of(0x61, None), 500.0);
        let info = proof184_font_with_fd(vec![proof180_kv("Flags", Obj::Int(32))]);
        assert_eq!(info.width_of(0x61, None), 500.0);
    }

    #[test]
    fn proof184_symbolic_name_no_flags() {
        // A face whose name identifies it as symbolic /
        // dingbat / icon, with no Flags claim at all, must
        // not silently guess WinAnsi Latin. (Symbol and
        // ZapfDingbats themselves carry exact tables.)
        for base in [
            "Wingdings",
            "Wingdings2",
            "Webdings",
            "ABCDEF+Wingdings",
            "SymbolMT",
            "ZapfDingbatsITC",
            "ITCZapfDingbats",
            "NotoSansSymbols",
            "SegoeUISymbol",
            "FontAwesome",
            "MaterialIcons",
        ] {
            assert_eq!(
                proof182_base(base).unicode_of(0x61),
                None,
                "{base} no-Flags guessed WinAnsi"
            );
            // Descriptor present but no Flags, and Flags
            // with neither symbolic bit, say no more.
            let info = proof183_font(base, proof183_fd(Vec::new()));
            assert_eq!(info.unicode_of(0x61), None, "{base} empty fd guessed");
            for flags in [0, 2, 64] {
                let info = proof183_flags(base, Obj::Int(flags));
                assert_eq!(info.unicode_of(0x61), None, "{base} Flags {flags} guessed");
            }
            // A Nonsymbolic claim over a symbolic-named
            // face is the same contradiction as over
            // Symbol itself (proof183): guess neither.
            let info = proof183_flags(base, Obj::Int(32));
            assert_eq!(info.unicode_of(0x61), None, "{base} nonsymbolic guessed");
        }
        // Style variants of the two carried faces keep
        // their exact built-in tables.
        for base in ["Symbol-Bold", "Symbol,Bold", "ABCDEF+Symbol-Italic"] {
            assert_eq!(
                proof182_base(base).unicode_of(0x61).as_deref(),
                Some("\u{03b1}"),
                "{base} lost Symbol table"
            );
        }
        assert_eq!(
            proof182_base("ZapfDingbats-Bold")
                .unicode_of(0x33)
                .as_deref(),
            Some("\u{2713}")
        );
        // Explicit claims still override the name: named
        // Encoding, Differences and ToUnicode are exact,
        // and their neighbours mint nothing.
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Wingdings".into())),
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
        ]);
        assert_eq!(info.unicode_of(0x61).as_deref(), Some("a"));
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Wingdings".into())),
            proof180_kv(
                "Encoding",
                Obj::Dict(vec![proof180_kv(
                    "Differences",
                    Obj::Array(vec![Obj::Int(65), Obj::Name("Alpha".into())]),
                )]),
            ),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{0391}"));
        assert_eq!(info.unicode_of(66), None, "Wingdings neighbour guessed");
        let info = proof180_font(vec![
            proof180_kv("BaseFont", Obj::Name("Wingdings".into())),
            proof180_kv(
                "ToUnicode",
                proof181_stream(b"1 beginbfchar\n<41> <03B1>\nendbfchar"),
            ),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(66), None, "Wingdings neighbour guessed");
        // FontName is the identity when BaseFont is absent.
        for (font_name, want) in [
            ("Wingdings", None),
            ("Symbol", Some("\u{03b1}")),
            ("Helvetica", Some("a")),
        ] {
            let info = proof180_font(vec![proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![proof180_kv("FontName", Obj::Name(font_name.into()))]),
            )]);
            assert_eq!(
                info.unicode_of(0x61).as_deref(),
                want,
                "FontName {font_name} identity"
            );
        }
        // An unknown Latin family name alone is not a
        // symbolic indication: the established fallback
        // keeps (honest limit, documented in code).
        for base in ["Arial", "Calibri", "ABCDEF+CustomSans", "HelveticaNeue"] {
            assert_eq!(
                proof182_base(base).unicode_of(0x61).as_deref(),
                Some("a"),
                "{base} lost lenient fallback"
            );
        }
    }

    #[test]
    fn proof184_fontname_style_variants() {
        // Same family, different style claim: the
        // descriptor is the same face family, so its
        // MissingWidth and embedded font are trusted.
        for (base, font_name) in [
            ("Arial", "Arial-Bold"),
            ("Arial-Bold", "Arial"),
            ("Arial", "Arial,Bold"),
            ("Arial-BoldMT", "Arial"),
            ("Arial", "ArialMT"),
            ("Helvetica", "Helvetica-BoldOblique"),
            ("TimesNewRoman", "TimesNewRoman,BoldItalic"),
            ("CourierNew", "CourierNewPS-BoldMT"),
            ("ABCDEF+Arial", "Arial-Bold"),
            ("Arial-Bold", "ABCDEF+Arial-Italic"),
            ("Arial", "Arial-Light"),
            ("Arial", "Arial-Black"),
        ] {
            let info = proof183_font(
                base,
                proof183_fd(vec![
                    proof180_kv("FontName", Obj::Name(font_name.into())),
                    proof180_kv("Flags", Obj::Int(32)),
                    proof180_kv("MissingWidth", Obj::Int(250)),
                    proof180_kv("FontFile2", proof181_stream(proof184_ttf())),
                ]),
            );
            assert_eq!(
                info.unicode_of(0x61).as_deref(),
                Some("a"),
                "{base} / {font_name} style variant poisoned text"
            );
            assert!(
                info.embedded.is_some(),
                "{base} / {font_name} embedded refused"
            );
            assert_eq!(
                info.width_of(0x61, None),
                250.0,
                "{base} / {font_name} MissingWidth refused"
            );
        }
        // A genuinely different family (including a width
        // variant, which is a distinct family) still
        // poisons, style suffix or not.
        for (base, font_name) in [
            ("Arial", "Helvetica-Bold"),
            ("Arial", "ArialNarrow-Bold"),
            ("ArialNarrow", "Arial-Bold"),
            ("TimesNewRoman", "Times-Roman"),
            ("Symbol", "Helvetica-Bold"),
            ("Arial", "Arial-BoldX"),
            ("Arial", "Bold"),
        ] {
            let info = proof183_font(
                base,
                proof183_fd(vec![
                    proof180_kv("FontName", Obj::Name(font_name.into())),
                    proof180_kv("Flags", Obj::Int(32)),
                    proof180_kv("FontFile2", proof181_stream(proof184_ttf())),
                ]),
            );
            assert_eq!(
                info.unicode_of(0x61),
                None,
                "{base} / {font_name} different family guessed"
            );
            proof184_assert_poisoned(&info, "different family");
        }
        // Style variants of a symbolic face match too:
        // text keeps the exact Symbol table, and a
        // Wingdings descriptor's embedded font loads even
        // though its codes mint no guessed text.
        let info = proof183_font(
            "Symbol",
            proof183_fd(vec![proof180_kv(
                "FontName",
                Obj::Name("Symbol-Bold".into()),
            )]),
        );
        assert_eq!(info.unicode_of(0x61).as_deref(), Some("\u{03b1}"));
        let info = proof183_font(
            "Wingdings",
            proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("Wingdings-Bold".into())),
                proof180_kv("FontFile2", proof181_stream(proof184_ttf())),
            ]),
        );
        assert_eq!(info.unicode_of(0x61), None);
        assert!(info.embedded.is_some(), "Wingdings embedded refused");
    }

    fn proof185_cid_system_info() -> Obj {
        Obj::Dict(vec![
            proof180_kv("Registry", Obj::Str(b"Adobe".to_vec())),
            proof180_kv("Ordering", Obj::Str(b"Identity".to_vec())),
            proof180_kv("Supplement", Obj::Int(0)),
        ])
    }

    fn proof185_descendant_entries() -> Vec<(String, Obj)> {
        vec![
            proof180_kv("Subtype", Obj::Name("CIDFontType2".into())),
            proof180_kv("BaseFont", Obj::Name("ABCDEF+Custom".into())),
            proof180_kv("CIDSystemInfo", proof185_cid_system_info()),
            proof180_kv("DW", Obj::Int(500)),
            proof180_kv(
                "W",
                Obj::Array(vec![Obj::Int(65), Obj::Array(vec![Obj::Int(600)])]),
            ),
            proof180_kv(
                "FontDescriptor",
                proof183_fd(vec![
                    proof180_kv("FontName", Obj::Name("Custom".into())),
                    proof180_kv("Flags", Obj::Int(32)),
                    proof180_kv("FontFile2", proof181_stream(proof184_ttf())),
                ]),
            ),
        ]
    }

    fn proof185_parent_entries() -> Vec<(String, Obj)> {
        vec![
            proof180_kv("Subtype", Obj::Name("Type0".into())),
            proof180_kv("BaseFont", Obj::Name("ABCDEF+Custom".into())),
            proof180_kv("Encoding", Obj::Name("Identity-H".into())),
            proof180_kv(
                "ToUnicode",
                proof181_stream(b"1 beginbfchar\n<0041> <03B1>\nendbfchar"),
            ),
            proof180_kv(
                "DescendantFonts",
                Obj::Array(vec![Obj::Dict(proof185_descendant_entries())]),
            ),
        ]
    }

    /// Replace (or, with `None`, remove) every entry for
    /// `key`, so a variant differs from the valid font in
    /// exactly the named claim.
    fn proof185_set(
        mut entries: Vec<(String, Obj)>,
        key: &str,
        value: Option<Obj>,
    ) -> Vec<(String, Obj)> {
        entries.retain(|(k, _)| k != key);
        if let Some(value) = value {
            entries.push(proof180_kv(key, value));
        }
        entries
    }

    fn proof185_with_descendant(descendant: Vec<(String, Obj)>) -> FontInfo {
        proof180_font(proof185_set(
            proof185_parent_entries(),
            "DescendantFonts",
            Some(Obj::Array(vec![Obj::Dict(descendant)])),
        ))
    }

    /// An ambiguous/unreadable descendant (or code-to-CID
    /// map) mints no glyph face and no metric, exact W/DW
    /// included: those numbers belong to a descendant we
    /// cannot identify. Exact ToUnicode text, which maps
    /// the written code directly, still extracts; nothing
    /// else is guessed.
    fn proof185_assert_poisoned(info: &FontInfo, what: &str) {
        assert!(info.cid, "{what}: not CID");
        assert!(info.embedded.is_none(), "{what}: embedded loaded");
        assert!(info.glyph_font().is_none(), "{what}: substitute glyphs");
        assert_eq!(info.width_of(65, Some("\u{03b1}")), 0.0, "{what}: W metric");
        assert_eq!(info.width_of(66, None), 0.0, "{what}: DW metric");
        assert_eq!(
            info.unicode_of(65).as_deref(),
            Some("\u{03b1}"),
            "{what}: exact ToUnicode lost"
        );
        assert_eq!(info.unicode_of(66), None, "{what}: guessed text");
    }

    #[test]
    fn proof185_valid_type0_identity_keeps() {
        // Spec-complete Type0/Identity-H/CIDFontType2 keeps
        // embedded glyphs, exact W, declared DW (never the
        // face advance) and exact ToUnicode.
        let info = proof180_font(proof185_parent_entries());
        assert!(info.embedded.is_some(), "valid descendant refused");
        assert!(info.glyph_font().is_some());
        assert_eq!(info.width_of(65, Some("\u{03b1}")), 600.0, "exact W");
        assert_eq!(info.width_of(66, Some("b")), 500.0, "declared DW");
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(66), None);
        // Identical duplicates of the identity claims keep.
        let mut parent = proof185_parent_entries();
        parent.push(proof180_kv("Encoding", Obj::Name("Identity-H".into())));
        let descendant = Obj::Array(vec![Obj::Dict(proof185_descendant_entries())]);
        parent.push(proof180_kv("DescendantFonts", descendant));
        let info = proof180_font(parent);
        assert!(info.embedded.is_some(), "identical duplicates refused");
        assert_eq!(info.width_of(65, None), 600.0);
        // A style variant of the same family in the
        // descendant BaseFont is the same face.
        let info = proof185_with_descendant(proof185_set(
            proof185_descendant_entries(),
            "BaseFont",
            Some(Obj::Name("ABCDEF+Custom-Bold".into())),
        ));
        assert!(info.embedded.is_some(), "style-variant descendant refused");
        // CIDFontType0 with a coherent CIDFontType0C program
        // keeps the documented no-decode limit: substitution
        // glyphs and exact widths, no embedded face.
        let mut descendant = proof185_set(
            proof185_descendant_entries(),
            "Subtype",
            Some(Obj::Name("CIDFontType0".into())),
        );
        descendant = proof185_set(
            descendant,
            "FontDescriptor",
            Some(proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("Custom".into())),
                proof180_kv("Flags", Obj::Int(32)),
                proof180_kv(
                    "FontFile3",
                    Obj::Stream(
                        vec![proof180_kv("Subtype", Obj::Name("CIDFontType0C".into()))],
                        b"coherent cff program".to_vec(),
                    ),
                ),
            ])),
        );
        let info = proof185_with_descendant(descendant);
        assert!(info.embedded.is_none());
        assert!(info.glyph_font().is_some(), "CIDFontType0 refused");
        assert_eq!(info.width_of(65, None), 600.0);
        assert_eq!(info.width_of(66, None), 500.0);
    }

    #[test]
    fn proof185_descendant_count_and_type() {
        // Missing DescendantFonts: DW/W/FontDescriptor
        // planted in the Type0 parent (where they do not
        // belong) must not be read as the descendant's.
        let mut parent = proof185_set(proof185_parent_entries(), "DescendantFonts", None);
        parent.push(proof180_kv("DW", Obj::Int(250)));
        parent.push(proof180_kv(
            "W",
            Obj::Array(vec![Obj::Int(65), Obj::Array(vec![Obj::Int(250)])]),
        ));
        parent.push(proof180_kv(
            "FontDescriptor",
            proof183_fd(vec![proof180_kv(
                "FontFile2",
                proof181_stream(proof184_ttf()),
            )]),
        ));
        proof185_assert_poisoned(&proof180_font(parent), "missing DescendantFonts");
        // Empty, multiple (never silently the first),
        // wrong-type and differing-duplicate arrays.
        let valid = Obj::Dict(proof185_descendant_entries());
        let mut other = proof185_set(proof185_descendant_entries(), "DW", Some(Obj::Int(250)));
        other = proof185_set(
            other,
            "W",
            Some(Obj::Array(vec![
                Obj::Int(65),
                Obj::Array(vec![Obj::Int(250)]),
            ])),
        );
        for (what, value) in [
            ("empty", Obj::Array(Vec::new())),
            (
                "multiple",
                Obj::Array(vec![valid.clone(), Obj::Dict(other.clone())]),
            ),
            ("wrong-type name", Obj::Name("Custom".into())),
            ("wrong-type dict", valid.clone()),
            ("wrong-type int", Obj::Int(1)),
            ("null", Obj::Null),
        ] {
            let info = proof180_font(proof185_set(
                proof185_parent_entries(),
                "DescendantFonts",
                Some(value),
            ));
            proof185_assert_poisoned(&info, what);
        }
        let mut parent = proof185_parent_entries();
        parent.push(proof180_kv(
            "DescendantFonts",
            Obj::Array(vec![Obj::Dict(other)]),
        ));
        proof185_assert_poisoned(&proof180_font(parent), "differing duplicate");
        // Non-dict entries and a broken indirect reference:
        // the one named descendant cannot be read.
        for (what, entry) in [
            ("name entry", Obj::Name("Custom".into())),
            ("int entry", Obj::Int(1)),
            ("null entry", Obj::Null),
            ("array entry", Obj::Array(vec![valid.clone()])),
            (
                "stream entry",
                Obj::Stream(proof185_descendant_entries(), Vec::new()),
            ),
            ("broken ref entry", Obj::Ref(999, 0)),
        ] {
            let info = proof180_font(proof185_set(
                proof185_parent_entries(),
                "DescendantFonts",
                Some(Obj::Array(vec![entry])),
            ));
            proof185_assert_poisoned(&info, what);
        }
    }

    #[test]
    fn proof185_descendant_identity() {
        // Descendant Subtype must name a CIDFont type:
        // absent, another font type, a lookalike,
        // wrong-type and differing duplicates are all an
        // unidentifiable descendant.
        for (what, subtype) in [
            ("subtype absent", None),
            ("subtype Type1", Some(Obj::Name("Type1".into()))),
            ("subtype TrueType", Some(Obj::Name("TrueType".into()))),
            ("subtype Type0", Some(Obj::Name("Type0".into()))),
            ("subtype lookalike", Some(Obj::Name("CIDFontType2x".into()))),
            ("subtype wrong-type", Some(Obj::Int(2))),
        ] {
            let info = proof185_with_descendant(proof185_set(
                proof185_descendant_entries(),
                "Subtype",
                subtype,
            ));
            proof185_assert_poisoned(&info, what);
        }
        let mut descendant = proof185_descendant_entries();
        descendant.push(proof180_kv("Subtype", Obj::Name("CIDFontType0".into())));
        proof185_assert_poisoned(
            &proof185_with_descendant(descendant),
            "subtype differing duplicate",
        );
        // BaseFont: required on both sides, readable, and
        // the same family. A descendant naming another
        // face is not this font's descendant.
        for (what, base) in [
            ("descendant BaseFont absent", None),
            (
                "descendant BaseFont mismatch",
                Some(Obj::Name("ABCDEF+Other".into())),
            ),
            ("descendant BaseFont wrong-type", Some(Obj::Int(1))),
            (
                "descendant BaseFont spoofing",
                Some(Obj::Name("Custom\u{202e}".into())),
            ),
        ] {
            let info = proof185_with_descendant(proof185_set(
                proof185_descendant_entries(),
                "BaseFont",
                base,
            ));
            proof185_assert_poisoned(&info, what);
        }
        let mut descendant = proof185_descendant_entries();
        descendant.push(proof180_kv("BaseFont", Obj::Name("ABCDEF+Other".into())));
        proof185_assert_poisoned(
            &proof185_with_descendant(descendant),
            "descendant BaseFont differing duplicate",
        );
        for (what, base) in [
            ("parent BaseFont absent", None),
            ("parent BaseFont wrong-type", Some(Obj::Int(1))),
        ] {
            let info = proof180_font(proof185_set(proof185_parent_entries(), "BaseFont", base));
            proof185_assert_poisoned(&info, what);
        }
        // A present /Type naming something other than a
        // font, on either side, is a contradictory claim.
        let info = proof185_with_descendant({
            let mut d = proof185_descendant_entries();
            d.push(proof180_kv("Type", Obj::Name("XObject".into())));
            d
        });
        proof185_assert_poisoned(&info, "descendant Type XObject");
        let info = proof180_font({
            let mut p = proof185_parent_entries();
            p.push(proof180_kv("Type", Obj::Name("XObject".into())));
            p
        });
        proof185_assert_poisoned(&info, "parent Type XObject");
        // CIDSystemInfo: required, a dict, and a readable
        // Registry/Ordering/Supplement triple. Without it
        // the CID collection the codes index is unknown.
        for (what, value) in [
            ("CIDSystemInfo absent", None),
            ("CIDSystemInfo wrong-type", Some(Obj::Name("Adobe".into()))),
            (
                "CIDSystemInfo stream",
                Some(Obj::Stream(
                    vec![
                        proof180_kv("Registry", Obj::Str(b"Adobe".to_vec())),
                        proof180_kv("Ordering", Obj::Str(b"Identity".to_vec())),
                        proof180_kv("Supplement", Obj::Int(0)),
                    ],
                    Vec::new(),
                )),
            ),
            ("CIDSystemInfo empty dict", Some(Obj::Dict(Vec::new()))),
        ] {
            let info = proof185_with_descendant(proof185_set(
                proof185_descendant_entries(),
                "CIDSystemInfo",
                value,
            ));
            proof185_assert_poisoned(&info, what);
        }
        let mut descendant = proof185_descendant_entries();
        descendant.push(proof180_kv(
            "CIDSystemInfo",
            Obj::Dict(vec![
                proof180_kv("Registry", Obj::Str(b"Adobe".to_vec())),
                proof180_kv("Ordering", Obj::Str(b"Japan1".to_vec())),
                proof180_kv("Supplement", Obj::Int(0)),
            ]),
        ));
        proof185_assert_poisoned(
            &proof185_with_descendant(descendant),
            "CIDSystemInfo differing duplicate",
        );
        // Subkey claims inside a present CIDSystemInfo.
        let info_with = |entries: Vec<(String, Obj)>| {
            proof185_with_descendant(proof185_set(
                proof185_descendant_entries(),
                "CIDSystemInfo",
                Some(Obj::Dict(entries)),
            ))
        };
        let triple = |registry: Obj, ordering: Obj, supplement: Obj| {
            vec![
                proof180_kv("Registry", registry),
                proof180_kv("Ordering", ordering),
                proof180_kv("Supplement", supplement),
            ]
        };
        let (reg, ord, sup) = (
            Obj::Str(b"Adobe".to_vec()),
            Obj::Str(b"Identity".to_vec()),
            Obj::Int(0),
        );
        for (what, entries) in [
            (
                "Registry absent",
                vec![
                    proof180_kv("Ordering", ord.clone()),
                    proof180_kv("Supplement", sup.clone()),
                ],
            ),
            (
                "Ordering absent",
                vec![
                    proof180_kv("Registry", reg.clone()),
                    proof180_kv("Supplement", sup.clone()),
                ],
            ),
            (
                "Supplement absent",
                vec![
                    proof180_kv("Registry", reg.clone()),
                    proof180_kv("Ordering", ord.clone()),
                ],
            ),
            (
                "Registry name",
                triple(Obj::Name("Adobe".into()), ord.clone(), sup.clone()),
            ),
            (
                "Registry empty",
                triple(Obj::Str(Vec::new()), ord.clone(), sup.clone()),
            ),
            (
                "Ordering spoofing",
                triple(
                    reg.clone(),
                    Obj::Str("Identity\u{202e}".as_bytes().to_vec()),
                    sup.clone(),
                ),
            ),
            (
                "Supplement negative",
                triple(reg.clone(), ord.clone(), Obj::Int(-1)),
            ),
            (
                "Supplement real",
                triple(reg.clone(), ord.clone(), Obj::Real(0.0)),
            ),
        ] {
            proof185_assert_poisoned(&info_with(entries), what);
        }
        let mut entries = triple(reg, ord, sup);
        entries.push(proof180_kv("Supplement", Obj::Int(7)));
        proof185_assert_poisoned(&info_with(entries), "Supplement differing duplicate");
    }

    #[test]
    fn proof185_encoding_code_to_cid() {
        // Identity-H is a carried code-to-CID map (code
        // is the CID); Identity-V and a bounded Encoding
        // CMap stream are the others (proof186/187). A
        // named predefined CMap, an Encoding stream
        // outside that grammar (this one has no
        // codespace/frame), a simple-font encoding, a
        // Differences dict, a wrong-type or a
        // differing-duplicate Encoding all leave the CID
        // a written code indexes unknown: descendant
        // widths/glyphs must not be minted by reading the
        // code as a CID. Exact ToUnicode still extracts.
        for (what, encoding) in [
            ("Encoding absent", None),
            ("named CMap", Some(Obj::Name("UniGB-UCS2-H".into()))),
            ("unknown name", Some(Obj::Name("FooEncoding".into()))),
            ("WinAnsi", Some(Obj::Name("WinAnsiEncoding".into()))),
            (
                "Differences dict",
                Some(Obj::Dict(vec![proof180_kv(
                    "Differences",
                    Obj::Array(vec![Obj::Int(65), Obj::Name("A".into())]),
                )])),
            ),
            (
                "Encoding stream",
                Some(proof181_stream(b"1 begincidchar\n<0041> 65\nendcidchar")),
            ),
            ("Encoding wrong-type", Some(Obj::Int(1))),
            ("Encoding null", Some(Obj::Null)),
        ] {
            let info = proof180_font(proof185_set(
                proof185_parent_entries(),
                "Encoding",
                encoding,
            ));
            proof185_assert_poisoned(&info, what);
        }
        let mut parent = proof185_parent_entries();
        parent.push(proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())));
        proof185_assert_poisoned(&proof180_font(parent), "Encoding differing duplicate");
        // Without ToUnicode an unidentifiable encoding
        // mints no text at all (never WinAnsi/simple
        // guessing over 2-byte codes).
        let parent = proof185_set(
            proof185_set(
                proof185_parent_entries(),
                "Encoding",
                Some(Obj::Name("WinAnsiEncoding".into())),
            ),
            "ToUnicode",
            None,
        );
        let info = proof180_font(parent);
        assert_eq!(info.unicode_of(65), None, "WinAnsi text guessed");
        assert_eq!(info.unicode_of(0x4161), None, "simple text guessed");
        assert!(info.glyph_font().is_none());
        assert_eq!(info.width_of(65, None), 0.0);
    }

    #[test]
    fn proof185_dw_w_malformed_and_placement() {
        // DW present but unreadable: uncovered codes mint
        // no metric (not the 1000 spec default, not the
        // face advance); exact W and embedded glyphs,
        // whose identity is not in doubt, still apply.
        for (what, dw) in [
            ("DW wrong-type", Some(Obj::Name("500".into()))),
            ("DW negative", Some(Obj::Int(-500))),
            ("DW infinite-after-cast", Some(Obj::Real(1e39))),
        ] {
            let info =
                proof185_with_descendant(proof185_set(proof185_descendant_entries(), "DW", dw));
            assert!(info.embedded.is_some(), "{what}: glyphs poisoned");
            assert_eq!(info.width_of(65, None), 600.0, "{what}: exact W lost");
            assert_eq!(info.width_of(66, Some("b")), 0.0, "{what}: guessed DW");
        }
        let mut descendant = proof185_descendant_entries();
        descendant.push(proof180_kv("DW", Obj::Int(250)));
        let info = proof185_with_descendant(descendant);
        assert_eq!(info.width_of(66, None), 0.0, "DW differing duplicate");
        assert_eq!(info.width_of(65, None), 600.0);
        // DW absent keeps the spec default of 1000.
        let info =
            proof185_with_descendant(proof185_set(proof185_descendant_entries(), "DW", None));
        assert_eq!(info.width_of(66, Some("b")), 1000.0, "spec DW default");
        assert_eq!(info.width_of(65, None), 600.0);
        // W present but unreadable: which codes it covered
        // is unknown, so no code falls back to DW either.
        for (what, w) in [
            ("W wrong-type", Some(Obj::Name("600".into()))),
            ("W dict", Some(Obj::Dict(Vec::new()))),
            ("W null", Some(Obj::Null)),
        ] {
            let info =
                proof185_with_descendant(proof185_set(proof185_descendant_entries(), "W", w));
            assert!(info.embedded.is_some(), "{what}: glyphs poisoned");
            assert_eq!(info.width_of(65, None), 0.0, "{what}: DW fallback");
            assert_eq!(info.width_of(66, None), 0.0, "{what}: DW fallback");
        }
        let mut descendant = proof185_descendant_entries();
        descendant.push(proof180_kv(
            "W",
            Obj::Array(vec![Obj::Int(65), Obj::Array(vec![Obj::Int(250)])]),
        ));
        let info = proof185_with_descendant(descendant);
        assert_eq!(info.width_of(65, None), 0.0, "W differing duplicate");
        assert_eq!(info.width_of(66, None), 0.0, "W differing duplicate DW");
        // Placement confusion: DW/W/FontDescriptor in the
        // Type0 parent, or Encoding/ToUnicode in the
        // descendant, alongside a valid counterpart is an
        // ambiguous claim about which dict governs.
        for (what, key, value) in [
            ("parent DW", "DW", Obj::Int(250)),
            (
                "parent W",
                "W",
                Obj::Array(vec![Obj::Int(65), Obj::Array(vec![Obj::Int(250)])]),
            ),
            (
                "parent FontDescriptor",
                "FontDescriptor",
                proof183_fd(vec![proof180_kv("Flags", Obj::Int(4))]),
            ),
            (
                "parent CIDSystemInfo",
                "CIDSystemInfo",
                proof185_cid_system_info(),
            ),
            (
                "parent CIDToGIDMap",
                "CIDToGIDMap",
                Obj::Name("Identity".into()),
            ),
            ("parent Widths", "Widths", Obj::Array(vec![Obj::Int(250)])),
        ] {
            let mut parent = proof185_parent_entries();
            parent.push(proof180_kv(key, value));
            proof185_assert_poisoned(&proof180_font(parent), what);
        }
        for (what, key, value) in [
            (
                "descendant Encoding",
                "Encoding",
                Obj::Name("Identity-H".into()),
            ),
            (
                "descendant ToUnicode",
                "ToUnicode",
                proof181_stream(b"1 beginbfchar\n<0041> <0042>\nendbfchar"),
            ),
            (
                "descendant Widths",
                "Widths",
                Obj::Array(vec![Obj::Int(250)]),
            ),
        ] {
            let mut descendant = proof185_descendant_entries();
            descendant.push(proof180_kv(key, value));
            proof185_assert_poisoned(&proof185_with_descendant(descendant), what);
        }
        // CIDToGIDMap belongs to CIDFontType2 only; in a
        // CIDFontType0 descendant it is a contradictory
        // glyph-selection claim.
        let mut descendant = proof185_set(
            proof185_descendant_entries(),
            "Subtype",
            Some(Obj::Name("CIDFontType0".into())),
        );
        descendant.push(proof180_kv("CIDToGIDMap", proof181_stream(&[0, 5, 0, 7])));
        proof185_assert_poisoned(&proof185_with_descendant(descendant), "Type0 CIDToGIDMap");
        // A TrueType program (FontFile2) under a
        // CIDFontType0 descendant, or a Type1C program
        // under CIDFontType2, is not the declared face:
        // no glyphs, but exact descendant widths stand.
        let descendant = proof185_set(
            proof185_descendant_entries(),
            "Subtype",
            Some(Obj::Name("CIDFontType0".into())),
        );
        let info = proof185_with_descendant(descendant);
        assert!(info.embedded.is_none(), "FontFile2 in CIDFontType0 loaded");
        assert!(
            info.glyph_font().is_none(),
            "FontFile2 in CIDFontType0 glyphs"
        );
        assert_eq!(info.width_of(65, None), 600.0, "exact W lost");
        assert_eq!(info.width_of(66, None), 500.0, "declared DW lost");
        let descendant = proof185_set(
            proof185_descendant_entries(),
            "FontDescriptor",
            Some(proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("Custom".into())),
                proof180_kv("Flags", Obj::Int(32)),
                proof180_kv(
                    "FontFile3",
                    Obj::Stream(
                        vec![proof180_kv("Subtype", Obj::Name("Type1C".into()))],
                        b"coherent type1c program".to_vec(),
                    ),
                ),
            ])),
        );
        let info = proof185_with_descendant(descendant);
        assert!(info.glyph_font().is_none(), "Type1C in CIDFontType2 glyphs");
        assert_eq!(info.width_of(65, None), 600.0, "exact W lost");
    }

    /// proof186: a Type0 parent whose descendant declares
    /// W for CID 0 (111, the .notdef width) and CID 65
    /// (600) over DW 500, so a code-to-CID translation, a
    /// .notdef fallthrough and a poisoned code are three
    /// distinguishable metrics.
    fn proof186_parent(encoding: Obj) -> Vec<(String, Obj)> {
        let descendant = proof185_set(
            proof185_descendant_entries(),
            "W",
            Some(Obj::Array(vec![
                Obj::Int(0),
                Obj::Array(vec![Obj::Int(111)]),
                Obj::Int(65),
                Obj::Array(vec![Obj::Int(600)]),
            ])),
        );
        let parent = proof185_set(
            proof185_parent_entries(),
            "DescendantFonts",
            Some(Obj::Array(vec![Obj::Dict(descendant)])),
        );
        proof185_set(parent, "Encoding", Some(encoding))
    }

    fn proof186_cmap(body: &str) -> Obj {
        proof181_stream(body.as_bytes())
    }

    const PROOF186_CMAP: &str = "/CIDInit /ProcSet findresource begin\n\
        12 dict begin\n\
        begincmap\n\
        /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> def\n\
        /CMapName /Custom-H def\n\
        /CMapType 1 def\n\
        1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
        2 begincidchar\n<0041> 2\n<0042> 65\nendcidchar\n\
        1 begincidrange\n<0050> <0052> 64\nendcidrange\n\
        endcmap\nend\nend";

    #[test]
    fn proof186_encoding_stream_cmap_decodes() {
        // A bounded, spec-shaped Encoding CMap stream is a
        // carried code-to-CID map: written codes index the
        // descendant through the map, never as the CID
        // itself. Stream-dict identity (Type/CMapName/
        // WMode 0/CIDSystemInfo matching the descendant)
        // keeps.
        let stream = Obj::Stream(
            vec![
                proof180_kv("Type", Obj::Name("CMap".into())),
                proof180_kv("CMapName", Obj::Name("Custom-H".into())),
                proof180_kv("WMode", Obj::Int(0)),
                proof180_kv("CIDSystemInfo", proof185_cid_system_info()),
            ],
            PROOF186_CMAP.as_bytes().to_vec(),
        );
        let info = proof180_font(proof186_parent(stream));
        assert!(info.embedded.is_some(), "Encoding CMap refused");
        assert!(info.glyph_font().is_some());
        // <0041> -> CID 2 (no W: DW), <0042> -> CID 65 (W).
        assert_eq!(info.width_of(0x41, None), 500.0, "cidchar DW");
        assert_eq!(info.width_of(0x42, None), 600.0, "cidchar W");
        // cidrange <0050>..<0052> -> CID 64, 65, 66.
        assert_eq!(info.width_of(0x50, None), 500.0, "cidrange lo");
        assert_eq!(info.width_of(0x51, None), 600.0, "cidrange mid");
        assert_eq!(info.width_of(0x52, None), 500.0, "cidrange hi");
        // An unmapped in-codespace code is .notdef (CID 0):
        // its declared W, and no glyph minted from the
        // written code or a unicode guess.
        assert_eq!(info.width_of(0x43, None), 111.0, "notdef W");
        let font = info.embedded.clone().expect("embedded font");
        assert_eq!(info.glyph_id(&font, 0x41, None), 2, "mapped glyph");
        assert_eq!(
            info.glyph_id(&font, 0x43, Some("\u{03b1}")),
            0,
            "notdef glyph"
        );
        // Exact ToUnicode still keys the written code.
        assert_eq!(info.unicode_of(0x41).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(0x42), None);
        // The same map over a CIDFontType0 descendant:
        // substitution glyphs and translated widths, no
        // embedded face claimed.
        let mut parent = proof186_parent(proof186_cmap(PROOF186_CMAP));
        let descendant = proof185_set(
            proof185_set(
                proof185_descendant_entries(),
                "Subtype",
                Some(Obj::Name("CIDFontType0".into())),
            ),
            "FontDescriptor",
            Some(proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("Custom".into())),
                proof180_kv("Flags", Obj::Int(32)),
                proof180_kv(
                    "FontFile3",
                    Obj::Stream(
                        vec![proof180_kv("Subtype", Obj::Name("CIDFontType0C".into()))],
                        b"coherent cff program".to_vec(),
                    ),
                ),
            ])),
        );
        let descendant = proof185_set(
            descendant,
            "W",
            Some(Obj::Array(vec![
                Obj::Int(0),
                Obj::Array(vec![Obj::Int(111)]),
                Obj::Int(65),
                Obj::Array(vec![Obj::Int(600)]),
            ])),
        );
        parent = proof185_set(
            parent,
            "DescendantFonts",
            Some(Obj::Array(vec![Obj::Dict(descendant)])),
        );
        let info = proof180_font(parent);
        assert!(info.embedded.is_none());
        assert!(info.glyph_font().is_some(), "Type0 CMap refused");
        assert_eq!(info.width_of(0x42, None), 600.0);
        assert_eq!(info.width_of(0x43, None), 111.0);
    }

    #[test]
    fn proof186_encoding_stream_malformed_poison() {
        // A stream that cannot be read whole as the
        // bounded CMap grammar mints no glyph/metric at
        // all (never a partial map, never identity):
        // exact ToUnicode alone extracts.
        let body = |inner: &str| {
            format!(
                "begincmap\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n{inner}\nendcmap"
            )
        };
        for (what, encoding) in [
            // No codespace: which written codes are even
            // codes is unknown.
            (
                "no codespace",
                proof186_cmap("begincmap\n1 begincidchar\n<0041> 65\nendcidchar\nendcmap"),
            ),
            // A 5-byte codespace is not a splitting this
            // renderer carries (1- to 4-byte are,
            // proof187/188; the 3-byte pin this replaces
            // is carried since proof188).
            (
                "5-byte codespace",
                proof186_cmap(
                    "begincmap\n1 begincodespacerange\n<0000000000> <FFFFFFFFFF>\n\
                     endcodespacerange\n\
                     1 begincidchar\n<0000000041> 65\nendcidchar\nendcmap",
                ),
            ),
            (
                "codespace reversed",
                proof186_cmap(
                    "begincmap\n1 begincodespacerange\n<FFFF> <0000>\nendcodespacerange\n\
                     1 begincidchar\n<0041> 65\nendcidchar\nendcmap",
                ),
            ),
            // Count-prefix grammar: a section without its
            // declared count is not a section we may read
            // entries from, and its codes must not fall
            // through to .notdef.
            (
                "cidchar no count",
                proof186_cmap(&body("begincidchar\n<0041> 65\nendcidchar")),
            ),
            (
                "cidchar bad count",
                proof186_cmap(&body("x begincidchar\n<0041> 65\nendcidchar")),
            ),
            (
                "codespace no count",
                proof186_cmap(
                    "begincmap\nbegincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0041> 65\nendcidchar\nendcmap",
                ),
            ),
            // Sections/constructs outside the bounded
            // grammar: a bfchar (ToUnicode) section, a
            // usecmap inheritance we cannot resolve, a
            // missing begincmap/endcmap frame.
            (
                "bfchar section",
                proof186_cmap(&body("1 beginbfchar\n<0041> <03B1>\nendbfchar")),
            ),
            (
                "usecmap",
                proof186_cmap(&body(
                    "/Other-H usecmap\n1 begincidchar\n<0041> 65\nendcidchar",
                )),
            ),
            (
                "no begincmap",
                proof186_cmap(
                    "1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0041> 65\nendcidchar",
                ),
            ),
            (
                "no endcmap",
                proof186_cmap(
                    "begincmap\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0041> 65\nendcidchar",
                ),
            ),
            // Content-free: a codespace with no mapping
            // claims every code is .notdef; that is not a
            // map we mint from.
            ("no mappings", proof186_cmap(&body(""))),
            // Undecodable stream bytes.
            ("undecodable", proof181_bad_stream(PROOF186_CMAP.as_bytes())),
            // In-content writing-mode / unicode-CMap
            // claims outside the carried grammar (WMode 1
            // itself is carried, proof187).
            (
                "content WMode 2",
                proof186_cmap(&body("/WMode 2 def\n1 begincidchar\n<0041> 65\nendcidchar")),
            ),
            (
                "content WMode differing duplicate",
                proof186_cmap(&body(
                    "/WMode 0 def /WMode 1 def\n1 begincidchar\n<0041> 65\nendcidchar",
                )),
            ),
            (
                "content CMapType 2",
                proof186_cmap(&body(
                    "/CMapType 2 def\n1 begincidchar\n<0041> 65\nendcidchar",
                )),
            ),
            // In-content CIDSystemInfo naming another
            // collection than the descendant's: the CIDs
            // index a different registry/ordering.
            (
                "content CIDSystemInfo mismatch",
                proof186_cmap(
                    "begincmap\n/CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) \
                     /Supplement 0 >> def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0041> 65\nendcidchar\nendcmap",
                ),
            ),
        ] {
            let info = proof180_font(proof186_parent(encoding));
            proof185_assert_poisoned(&info, what);
        }
        // Stream-dict identity claims: a dict WMode 1
        // contradicting the content's /Custom-H name, a
        // wrong-type/differing-duplicate WMode, a non-CMap
        // /Type, and a stream CIDSystemInfo naming another
        // collection are all unreadable maps (agreeing
        // WMode 1 is carried, proof187).
        let stream_with =
            |dict: Vec<(String, Obj)>| Obj::Stream(dict, PROOF186_CMAP.as_bytes().to_vec());
        for (what, dict) in [
            (
                "WMode 1 vs content -H name",
                vec![proof180_kv("WMode", Obj::Int(1))],
            ),
            (
                "WMode name",
                vec![proof180_kv("WMode", Obj::Name("V".into()))],
            ),
            (
                "WMode differing duplicate",
                vec![
                    proof180_kv("WMode", Obj::Int(0)),
                    proof180_kv("WMode", Obj::Int(1)),
                ],
            ),
            (
                "Type XObject",
                vec![proof180_kv("Type", Obj::Name("XObject".into()))],
            ),
            (
                "stream CIDSystemInfo mismatch",
                vec![proof180_kv(
                    "CIDSystemInfo",
                    Obj::Dict(vec![
                        proof180_kv("Registry", Obj::Str(b"Adobe".to_vec())),
                        proof180_kv("Ordering", Obj::Str(b"Japan1".to_vec())),
                        proof180_kv("Supplement", Obj::Int(0)),
                    ]),
                )],
            ),
            (
                "stream CIDSystemInfo unreadable",
                vec![proof180_kv("CIDSystemInfo", Obj::Name("Adobe".into()))],
            ),
        ] {
            let info = proof180_font(proof186_parent(stream_with(dict)));
            proof185_assert_poisoned(&info, what);
        }
        // A differing-duplicate Encoding stream beside the
        // valid one is ambiguous, never first/last-wins.
        let mut parent = proof186_parent(proof186_cmap(PROOF186_CMAP));
        parent.push(proof180_kv(
            "Encoding",
            proof186_cmap(&body("1 begincidchar\n<0041> 66\nendcidchar")),
        ));
        proof185_assert_poisoned(&proof180_font(parent), "Encoding stream duplicate");
    }

    #[test]
    fn proof186_encoding_stream_per_code_poison() {
        // Per-entry malformation poisons only its claimed
        // code(s): no .notdef/identity resurrection, while
        // exact neighbouring mappings keep.
        let with = |inner: &str| {
            proof180_font(proof186_parent(proof186_cmap(&format!(
                "begincmap\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 {inner}\nendcmap"
            ))))
        };
        // Differing duplicate: <0041> claimed as CID 65 and
        // CID 66. Identical duplicate keeps.
        let info = with("3 begincidchar\n<0041> 65\n<0041> 66\n<0042> 65\nendcidchar");
        assert!(info.embedded.is_some(), "per-code poison refused whole");
        assert_eq!(info.width_of(0x41, None), 0.0, "differing duplicate");
        assert_eq!(info.width_of(0x42, None), 600.0, "neighbour lost");
        assert_eq!(info.unicode_of(0x41).as_deref(), Some("\u{03b1}"));
        let info = with("2 begincidchar\n<0041> 65\n<0041> 65\nendcidchar");
        assert_eq!(info.width_of(0x41, None), 600.0, "identical duplicate");
        // Entries past the declared count mint nothing and
        // claim their code (not .notdef).
        let info = with("1 begincidchar\n<0041> 65\n<0042> 65\nendcidchar");
        assert_eq!(info.width_of(0x41, None), 600.0);
        assert_eq!(info.width_of(0x42, None), 0.0, "past-count entry");
        // Malformed CID destinations claim their code:
        // negative, past the 2-byte CID space, a name, a
        // hex string (bfchar grammar), a real.
        for dst in ["-1", "65536", "/A", "<0041>", "65.0"] {
            let info = with(&format!(
                "2 begincidchar\n<0041> {dst}\n<0042> 65\nendcidchar"
            ));
            assert_eq!(info.width_of(0x41, None), 0.0, "malformed CID {dst}");
            assert_eq!(info.width_of(0x42, None), 600.0, "neighbour {dst}");
        }
        // A cidrange overlapping a cidchar with a differing
        // CID poisons the overlapped code only.
        let info = with(
            "1 begincidchar\n<0051> 2\nendcidchar\n\
             1 begincidrange\n<0050> <0052> 64\nendcidrange",
        );
        assert_eq!(info.width_of(0x50, None), 500.0, "range lo");
        assert_eq!(info.width_of(0x51, None), 0.0, "overlap differing");
        assert_eq!(info.width_of(0x52, None), 500.0, "range hi");
        // A reversed cidrange claims its span.
        let info = with(
            "1 begincidrange\n<0052> <0050> 64\nendcidrange\n\
             1 begincidchar\n<0042> 65\nendcidchar",
        );
        assert_eq!(info.width_of(0x51, None), 0.0, "reversed range");
        assert_eq!(info.width_of(0x42, None), 600.0, "neighbour kept");
        // beginnotdefchar/range name the .notdef CID for
        // their codes exactly; other unmapped codes keep
        // CID 0.
        let info = with(
            "1 begincidchar\n<0042> 2\nendcidchar\n\
             1 beginnotdefchar\n<0043> 65\nendnotdefchar\n\
             1 beginnotdefrange\n<0060> <0061> 65\nendnotdefrange",
        );
        assert_eq!(info.width_of(0x43, None), 600.0, "notdefchar");
        assert_eq!(info.width_of(0x60, None), 600.0, "notdefrange");
        assert_eq!(info.width_of(0x44, None), 111.0, "unmapped notdef");
        // Codes outside the declared codespace are not
        // codes at all: no .notdef metric, and an entry
        // claiming one poisons it rather than minting.
        let info = proof180_font(proof186_parent(proof186_cmap(
            "begincmap\n1 begincodespacerange\n<0000> <00FF>\nendcodespacerange\n\
             2 begincidchar\n<0041> 65\n<0141> 65\nendcidchar\nendcmap",
        )));
        assert!(info.embedded.is_some());
        assert_eq!(info.width_of(0x41, None), 600.0, "in codespace");
        assert_eq!(info.width_of(0x141, None), 0.0, "entry outside codespace");
        assert_eq!(info.width_of(0x142, None), 0.0, "code outside codespace");
        assert_eq!(info.width_of(0x43, None), 111.0, "in-codespace notdef");
    }

    #[test]
    fn proof186_dw2_w2_vertical_metrics() {
        // DW2/W2 are the descendant's vertical metrics.
        // A readable DW2/W2 beside Identity-H does not
        // disturb the exact
        // horizontal metrics -- but a present DW2/W2 that
        // is unreadable is a vertical claim we cannot
        // read, and no horizontal fallback metric is
        // fabricated over it: exact W survives, the DW
        // fallback does not (the DW-unreadable rule).
        let with = |key: &str, value: Obj| {
            proof185_with_descendant(proof185_set(
                proof185_descendant_entries(),
                key,
                Some(value),
            ))
        };
        for (what, key, value) in [
            (
                "valid DW2",
                "DW2",
                Obj::Array(vec![Obj::Int(880), Obj::Int(-1000)]),
            ),
            (
                "valid W2 array form",
                "W2",
                Obj::Array(vec![
                    Obj::Int(65),
                    Obj::Array(vec![Obj::Int(-1000), Obj::Int(500), Obj::Int(880)]),
                ]),
            ),
            (
                "valid W2 range form",
                "W2",
                Obj::Array(vec![
                    Obj::Int(65),
                    Obj::Int(66),
                    Obj::Int(-1000),
                    Obj::Int(500),
                    Obj::Int(880),
                ]),
            ),
        ] {
            let info = with(key, value);
            assert!(info.embedded.is_some(), "{what}: glyphs poisoned");
            assert_eq!(info.width_of(65, None), 600.0, "{what}: exact W lost");
            assert_eq!(info.width_of(66, None), 500.0, "{what}: DW lost");
        }
        for (what, key, value) in [
            ("DW2 name", "DW2", Obj::Name("880".into())),
            ("DW2 short", "DW2", Obj::Array(vec![Obj::Int(880)])),
            (
                "DW2 long",
                "DW2",
                Obj::Array(vec![Obj::Int(880), Obj::Int(-1000), Obj::Int(0)]),
            ),
            (
                "DW2 non-number",
                "DW2",
                Obj::Array(vec![Obj::Int(880), Obj::Name("x".into())]),
            ),
            (
                "DW2 infinite-after-cast",
                "DW2",
                Obj::Array(vec![Obj::Real(1e39), Obj::Int(-1000)]),
            ),
            ("W2 name", "W2", Obj::Name("x".into())),
            (
                "W2 incomplete triple",
                "W2",
                Obj::Array(vec![
                    Obj::Int(65),
                    Obj::Array(vec![Obj::Int(-1000), Obj::Int(500)]),
                ]),
            ),
            (
                "W2 truncated range form",
                "W2",
                Obj::Array(vec![Obj::Int(65), Obj::Int(66), Obj::Int(-1000)]),
            ),
            (
                "W2 negative CID",
                "W2",
                Obj::Array(vec![
                    Obj::Int(-1),
                    Obj::Array(vec![Obj::Int(-1000), Obj::Int(500), Obj::Int(880)]),
                ]),
            ),
            (
                "W2 reversed range",
                "W2",
                Obj::Array(vec![
                    Obj::Int(66),
                    Obj::Int(65),
                    Obj::Int(-1000),
                    Obj::Int(500),
                    Obj::Int(880),
                ]),
            ),
        ] {
            let info = with(key, value);
            assert!(info.embedded.is_some(), "{what}: glyphs poisoned");
            assert_eq!(info.width_of(65, None), 600.0, "{what}: exact W lost");
            assert_eq!(info.width_of(66, None), 0.0, "{what}: DW fallback minted");
        }
        // Differing duplicates of DW2/W2 are unreadable.
        for key in ["DW2", "W2"] {
            let mut descendant = proof185_descendant_entries();
            let value = if key == "DW2" {
                Obj::Array(vec![Obj::Int(880), Obj::Int(-1000)])
            } else {
                Obj::Array(vec![
                    Obj::Int(65),
                    Obj::Array(vec![Obj::Int(-1000), Obj::Int(500), Obj::Int(880)]),
                ])
            };
            descendant.push(proof180_kv(key, value.clone()));
            descendant.push(proof180_kv(key, Obj::Array(vec![Obj::Int(0), Obj::Int(0)])));
            let info = proof185_with_descendant(descendant);
            assert_eq!(info.width_of(66, None), 0.0, "{key} differing duplicate");
            assert_eq!(info.width_of(65, None), 600.0, "{key} duplicate exact W");
        }
        // DW2/W2 in the Type0 parent is placement
        // confusion, like DW/W (proof185).
        for (what, key, value) in [
            (
                "parent DW2",
                "DW2",
                Obj::Array(vec![Obj::Int(880), Obj::Int(-1000)]),
            ),
            (
                "parent W2",
                "W2",
                Obj::Array(vec![
                    Obj::Int(65),
                    Obj::Array(vec![Obj::Int(-1000), Obj::Int(500), Obj::Int(880)]),
                ]),
            ),
        ] {
            let mut parent = proof185_parent_entries();
            parent.push(proof180_kv(key, value));
            proof185_assert_poisoned(&proof180_font(parent), what);
        }
        // Identity-V with perfectly readable vertical
        // metrics keeps (proof187): vertical advance is
        // carried from DW2/W2, never the horizontal
        // metric silently rendered in its place.
        let mut descendant = proof185_descendant_entries();
        descendant.push(proof180_kv(
            "DW2",
            Obj::Array(vec![Obj::Int(880), Obj::Int(-1000)]),
        ));
        let parent = proof185_set(
            proof185_set(
                proof185_parent_entries(),
                "Encoding",
                Some(Obj::Name("Identity-V".into())),
            ),
            "DescendantFonts",
            Some(Obj::Array(vec![Obj::Dict(descendant)])),
        );
        let info = proof180_font(parent);
        assert!(info.embedded.is_some(), "Identity-V with DW2 refused");
        assert_eq!(info.width_of(65, None), 600.0, "Identity-V exact W");
        assert_eq!(
            info.vertical_of(65),
            Some((300.0, 880.0, -1000.0)),
            "Identity-V DW2 default position/displacement"
        );
    }

    #[test]
    fn proof186_cidfonttype0_embedded_kind() {
        // The embedded program kind must be the
        // descendant's declared kind. CIDFontType0 is
        // CFF-based: its program is CIDFontType0C (the
        // documented no-decode substitution limit). An
        // OpenType (sfnt) program under CIDFontType0 is a
        // TrueType-flavoured claim whose glyph selection
        // would leak CIDFontType2 assumptions (CID as
        // GID); a CIDFontType0C program under a simple
        // font or CIDFontType2 is likewise not that
        // face's program. No glyphs, exact widths stand.
        let type0_with_fd = |fd: Vec<(String, Obj)>| {
            let descendant = proof185_set(
                proof185_set(
                    proof185_descendant_entries(),
                    "Subtype",
                    Some(Obj::Name("CIDFontType0".into())),
                ),
                "FontDescriptor",
                Some(proof183_fd(fd)),
            );
            proof185_with_descendant(descendant)
        };
        let ff3 = |subtype: &str, bytes: &[u8]| {
            proof180_kv(
                "FontFile3",
                Obj::Stream(
                    vec![proof180_kv("Subtype", Obj::Name(subtype.into()))],
                    bytes.to_vec(),
                ),
            )
        };
        let info = type0_with_fd(vec![
            proof180_kv("FontName", Obj::Name("Custom".into())),
            ff3("OpenType", proof184_ttf()),
        ]);
        assert!(info.embedded.is_none(), "OpenType in CIDFontType0 loaded");
        assert!(
            info.glyph_font().is_none(),
            "OpenType in CIDFontType0 glyphs"
        );
        assert_eq!(info.width_of(65, None), 600.0, "exact W lost");
        assert_eq!(info.width_of(66, None), 500.0, "declared DW lost");
        // Type1C under CIDFontType0 is a simple-font CFF,
        // not a CIDFont program.
        let info = type0_with_fd(vec![
            proof180_kv("FontName", Obj::Name("Custom".into())),
            ff3("Type1C", b"bare-cff-bytes"),
        ]);
        assert!(info.glyph_font().is_none(), "Type1C in CIDFontType0 glyphs");
        assert_eq!(info.width_of(65, None), 600.0);
        // CIDFontType0C under a simple font: not that
        // face's program (tightens the proof184 lenient
        // pin, which read any coherent CFF as the
        // documented substitution limit).
        let info = proof184_font_with_fd(vec![ff3("CIDFontType0C", b"bare-cff-bytes")]);
        assert!(info.embedded.is_none());
        assert!(
            info.glyph_font().is_none(),
            "CIDFontType0C in simple glyphs"
        );
        assert_eq!(
            info.width_of(0x61, None),
            0.0,
            "CIDFontType0C simple metric"
        );
        // The matching kinds keep: OpenType under
        // CIDFontType2 loads, CIDFontType0C under
        // CIDFontType0 keeps substitution (proof185).
        let descendant = proof185_set(
            proof185_descendant_entries(),
            "FontDescriptor",
            Some(proof183_fd(vec![
                proof180_kv("FontName", Obj::Name("Custom".into())),
                ff3("OpenType", proof184_ttf()),
            ])),
        );
        let info = proof185_with_descendant(descendant);
        assert!(info.embedded.is_some(), "OpenType in CIDFontType2 refused");
        assert_eq!(info.width_of(65, None), 600.0);
    }

    #[test]
    fn proof186_cid_system_info_utf16() {
        // Registry/Ordering are PDF text strings: the
        // UTF-16BE-with-BOM form is spec-correct and
        // keeps; spoofed/malformed forms (odd length,
        // lone surrogates, control/format characters, a
        // UTF-16LE BOM, an empty string) mint no
        // collection identity. Supplement is a bounded
        // non-negative integer.
        let utf16 = |text: &str| {
            let mut bytes = vec![0xFE, 0xFF];
            for unit in text.encode_utf16() {
                bytes.extend_from_slice(&unit.to_be_bytes());
            }
            Obj::Str(bytes)
        };
        let info_with = |registry: Obj, ordering: Obj, supplement: Obj| {
            proof185_with_descendant(proof185_set(
                proof185_descendant_entries(),
                "CIDSystemInfo",
                Some(Obj::Dict(vec![
                    proof180_kv("Registry", registry),
                    proof180_kv("Ordering", ordering),
                    proof180_kv("Supplement", supplement),
                ])),
            ))
        };
        let (reg, ord) = (Obj::Str(b"Adobe".to_vec()), Obj::Str(b"Identity".to_vec()));
        for (what, registry, ordering) in [
            ("both UTF-16BE", utf16("Adobe"), utf16("Identity")),
            ("registry UTF-16BE", utf16("Adobe"), ord.clone()),
            ("ordering UTF-16BE", reg.clone(), utf16("Identity")),
            (
                "UTF-16BE non-ASCII",
                utf16("Adobe"),
                utf16("Identity\u{00e9}"),
            ),
        ] {
            let info = info_with(registry, ordering, Obj::Int(0));
            assert!(info.embedded.is_some(), "{what} refused");
            assert_eq!(info.width_of(65, None), 600.0, "{what} W");
            assert_eq!(info.width_of(66, None), 500.0, "{what} DW");
        }
        let info = info_with(reg.clone(), ord.clone(), Obj::Int(7));
        assert!(info.embedded.is_some(), "Supplement 7 refused");
        for (what, registry, ordering, supplement) in [
            (
                "UTF-16BE odd length",
                Obj::Str(vec![0xFE, 0xFF, 0x00]),
                ord.clone(),
                Obj::Int(0),
            ),
            (
                "UTF-16BE lone high surrogate",
                Obj::Str(vec![0xFE, 0xFF, 0xD8, 0x00, 0x00, 0x41]),
                ord.clone(),
                Obj::Int(0),
            ),
            (
                "UTF-16BE lone low surrogate",
                Obj::Str(vec![0xFE, 0xFF, 0xDC, 0x00]),
                ord.clone(),
                Obj::Int(0),
            ),
            (
                "UTF-16BE empty",
                Obj::Str(vec![0xFE, 0xFF]),
                ord.clone(),
                Obj::Int(0),
            ),
            (
                "UTF-16LE BOM",
                Obj::Str(vec![0xFF, 0xFE, 0x41, 0x00]),
                ord.clone(),
                Obj::Int(0),
            ),
            (
                "UTF-16BE control",
                utf16("Adobe\u{0001}"),
                ord.clone(),
                Obj::Int(0),
            ),
            (
                "UTF-16BE bidi format",
                utf16("Adobe\u{202e}"),
                ord.clone(),
                Obj::Int(0),
            ),
            (
                "UTF-16BE second BOM",
                utf16("\u{feff}Adobe"),
                ord.clone(),
                Obj::Int(0),
            ),
            (
                "Supplement unbounded",
                reg.clone(),
                ord.clone(),
                Obj::Int(i64::MAX),
            ),
        ] {
            proof185_assert_poisoned(&info_with(registry, ordering, supplement), what);
        }
        // Differing duplicates of a UTF-16BE Registry are
        // ambiguous even when both forms decode cleanly.
        let mut descendant = proof185_descendant_entries();
        descendant = proof185_set(
            descendant,
            "CIDSystemInfo",
            Some(Obj::Dict(vec![
                proof180_kv("Registry", utf16("Adobe")),
                proof180_kv("Registry", utf16("Other")),
                proof180_kv("Ordering", ord),
                proof180_kv("Supplement", Obj::Int(0)),
            ])),
        );
        proof185_assert_poisoned(
            &proof185_with_descendant(descendant),
            "Registry UTF-16BE differing duplicate",
        );
    }

    /// proof187: a written 1-byte code's key. A 2-byte
    /// code keys by its value (the established keying);
    /// a 1-byte code is a different code from the 2-byte
    /// code with the same value, so it keys offset.
    const PROOF187_1BYTE: u64 = 0x1_0000;

    #[test]
    fn proof187_one_byte_codespace_decodes() {
        // A 1-byte codespace Encoding CMap is a carried
        // code-to-CID map (proof186 owed): <41> indexes
        // the descendant through the map, and is not the
        // 2-byte code <0041>.
        let info = proof180_font(proof186_parent(proof186_cmap(
            "begincmap\n1 begincodespacerange\n<00> <FF>\nendcodespacerange\n\
             2 begincidchar\n<41> 65\n<42> 2\nendcidchar\nendcmap",
        )));
        assert!(info.embedded.is_some(), "1-byte codespace refused");
        assert!(info.glyph_font().is_some());
        assert_eq!(
            info.width_of(PROOF187_1BYTE | 0x41, None),
            600.0,
            "1-byte W"
        );
        assert_eq!(
            info.width_of(PROOF187_1BYTE | 0x42, None),
            500.0,
            "1-byte DW"
        );
        // Unmapped in-codespace 1-byte code is .notdef.
        assert_eq!(
            info.width_of(PROOF187_1BYTE | 0x43, None),
            111.0,
            "1-byte notdef"
        );
        // The 2-byte code <0041> is not a code of this
        // font at all: no metric minted from the value.
        assert_eq!(info.width_of(0x41, None), 0.0, "2-byte code in 1-byte font");
        let font = info.embedded.clone().expect("embedded font");
        assert_eq!(
            info.glyph_id(&font, PROOF187_1BYTE | 0x41, None),
            65,
            "1-byte mapped glyph"
        );
        assert_eq!(info.glyph_id(&font, 0x41, None), 0, "2-byte glyph minted");
        // Splitting follows the codespace: each byte is
        // a 1-byte code, never paired into a 2-byte code.
        assert_eq!(
            info.split_codes(&[0x41, 0x42, 0x43]),
            vec![
                PROOF187_1BYTE | 0x41,
                PROOF187_1BYTE | 0x42,
                PROOF187_1BYTE | 0x43
            ]
        );
    }

    #[test]
    fn proof187_mixed_width_codespace_decodes() {
        // Mixed 1-byte + 2-byte codespaces (the EUC-style
        // shape): each length's codes map exactly, ranges
        // expand within their length, and a code of the
        // wrong length/outside both spaces mints nothing.
        let info = proof180_font(proof186_parent(proof186_cmap(
            "begincmap\n2 begincodespacerange\n<00> <7F>\n<8140> <FEFE>\n\
             endcodespacerange\n\
             2 begincidchar\n<41> 65\n<8141> 2\nendcidchar\n\
             1 begincidrange\n<50> <52> 64\nendcidrange\nendcmap",
        )));
        assert!(info.embedded.is_some(), "mixed codespace refused");
        assert_eq!(
            info.width_of(PROOF187_1BYTE | 0x41, None),
            600.0,
            "mixed 1-byte"
        );
        assert_eq!(info.width_of(0x8141, None), 500.0, "mixed 2-byte DW");
        // 1-byte cidrange <50>..<52> -> CID 64, 65, 66.
        assert_eq!(
            info.width_of(PROOF187_1BYTE | 0x50, None),
            500.0,
            "range lo"
        );
        assert_eq!(
            info.width_of(PROOF187_1BYTE | 0x51, None),
            600.0,
            "range mid"
        );
        assert_eq!(
            info.width_of(PROOF187_1BYTE | 0x52, None),
            500.0,
            "range hi"
        );
        // Unmapped codes of either length are .notdef.
        assert_eq!(
            info.width_of(PROOF187_1BYTE | 0x44, None),
            111.0,
            "1-byte notdef"
        );
        assert_eq!(info.width_of(0x8142, None), 111.0, "2-byte notdef");
        // Outside both spaces: the 1-byte code <80> and
        // the 2-byte code <7F41> are not codes here.
        assert_eq!(
            info.width_of(PROOF187_1BYTE | 0x80, None),
            0.0,
            "outside 1-byte"
        );
        assert_eq!(info.width_of(0x7F41, None), 0.0, "outside 2-byte");
        // Splitting is codespace-driven and resynchronises:
        // a byte starting no code (0x80, and 0x81 not
        // followed by a valid second byte) and a truncated
        // final byte key invalid -- minting no glyph,
        // metric or text -- and the next byte is read
        // afresh, never paired across the invalid byte.
        assert_eq!(
            info.split_codes(&[0x41, 0x81, 0x41, 0x42]),
            vec![PROOF187_1BYTE | 0x41, 0x8141, PROOF187_1BYTE | 0x42]
        );
        let codes = info.split_codes(&[0x80, 0x41, 0x81, 0x20, 0x81]);
        assert_eq!(codes[1], PROOF187_1BYTE | 0x41, "resync after invalid");
        assert_eq!(codes[3], PROOF187_1BYTE | 0x20, "resync after bad pair");
        for (i, code) in codes.iter().enumerate() {
            if ![1, 3].contains(&i) {
                assert_eq!(info.width_of(*code, None), 0.0, "invalid code {i} metric");
                assert_eq!(info.unicode_of(*code), None, "invalid code {i} text");
            }
        }
        // Identity fonts split 2-byte and a lone trailing
        // byte is truncated, not a code.
        let identity = proof180_font(proof185_parent_entries());
        let codes = identity.split_codes(&[0x00, 0x41, 0x42]);
        assert_eq!(codes[0], 0x41);
        assert_eq!(
            identity.width_of(codes[1], None),
            0.0,
            "truncated byte metric"
        );
        assert_eq!(identity.unicode_of(codes[1]), None, "truncated byte text");
        // Prefix-ambiguous codespaces (a 1-byte code that
        // is also the first byte of a 2-byte code) cannot
        // be split deterministically: unusable whole,
        // never a guessed longest/shortest match.
        for (what, body) in [
            (
                "1-byte full + 2-byte",
                "begincmap\n2 begincodespacerange\n<00> <FF>\n<8140> <FEFE>\n\
                 endcodespacerange\n1 begincidchar\n<41> 65\nendcidchar\nendcmap",
            ),
            (
                "1-byte overlaps 2-byte prefix",
                "begincmap\n2 begincodespacerange\n<00> <9F>\n<8140> <FEFE>\n\
                 endcodespacerange\n1 begincidchar\n<41> 65\nendcidchar\nendcmap",
            ),
            // A range whose bounds are different lengths
            // claims an unidentifiable span.
            (
                "cidrange mixed lengths",
                "begincmap\n2 begincodespacerange\n<00> <7F>\n<8140> <FEFE>\n\
                 endcodespacerange\n1 begincidrange\n<41> <8142> 65\n\
                 endcidrange\nendcmap",
            ),
            (
                "codespace mixed lengths",
                "begincmap\n1 begincodespacerange\n<00> <7FFF>\n\
                 endcodespacerange\n1 begincidchar\n<41> 65\nendcidchar\nendcmap",
            ),
            // 5-byte codespaces stay uncarried (fail-closed
            // pin): no splitting we perform reads them
            // (3/4-byte are carried since proof188).
            (
                "5-byte codespace",
                "begincmap\n1 begincodespacerange\n<0000000000> <FFFFFFFFFF>\n\
                 endcodespacerange\n1 begincidchar\n<0000000041> 65\n\
                 endcidchar\nendcmap",
            ),
        ] {
            let info = proof180_font(proof186_parent(proof186_cmap(body)));
            proof185_assert_poisoned(&info, what);
        }
    }

    #[test]
    fn proof187_identity_v_vertical_metrics() {
        // Identity-V is a carried code-to-CID map with
        // vertical advance (proof186 owed): the code is
        // the CID, glyphs and horizontal metrics are the
        // descendant's exact claims, and DW2/W2 are the
        // vertical metrics -- no longer a whole-font
        // poison.
        let mut parent = proof186_parent(Obj::Name("Identity-V".into()));
        let descendant = proof185_set(
            proof185_set(
                proof185_descendant_entries(),
                "W",
                Some(Obj::Array(vec![
                    Obj::Int(0),
                    Obj::Array(vec![Obj::Int(111)]),
                    Obj::Int(65),
                    Obj::Array(vec![Obj::Int(600)]),
                ])),
            ),
            "DW2",
            Some(Obj::Array(vec![Obj::Int(880), Obj::Int(-1000)])),
        );
        let descendant = proof185_set(
            descendant,
            "W2",
            Some(Obj::Array(vec![
                Obj::Int(65),
                Obj::Array(vec![Obj::Int(-900), Obj::Int(300), Obj::Int(800)]),
            ])),
        );
        parent = proof185_set(
            parent,
            "DescendantFonts",
            Some(Obj::Array(vec![Obj::Dict(descendant)])),
        );
        let info = proof180_font(parent);
        assert!(info.embedded.is_some(), "Identity-V refused");
        assert!(info.glyph_font().is_some(), "Identity-V glyphs refused");
        assert_eq!(info.width_of(65, None), 600.0, "Identity-V exact W");
        assert_eq!(info.width_of(66, None), 500.0, "Identity-V declared DW");
        assert_eq!(
            info.unicode_of(65).as_deref(),
            Some("\u{03b1}"),
            "Identity-V ToUnicode"
        );
        let font = info.embedded.clone().expect("embedded font");
        assert_eq!(info.glyph_id(&font, 65, None), 65, "Identity-V glyph");
        assert!(info.vertical, "Identity-V not vertical");
        // Exact W2 claim for CID 65 (w1y vx vy), DW2
        // default for CID 66 with vx half its DW width.
        assert_eq!(
            info.vertical_of(65),
            Some((300.0, 800.0, -900.0)),
            "W2 exact"
        );
        assert_eq!(
            info.vertical_of(66),
            Some((250.0, 880.0, -1000.0)),
            "DW2 default"
        );
        // DW2 absent keeps the spec default [880 -1000];
        // W2 range form claims its whole span exactly.
        let with_vertical = |dw2: Option<Obj>, w2: Option<Obj>| {
            let mut descendant = proof185_descendant_entries();
            if let Some(dw2) = dw2 {
                descendant.push(proof180_kv("DW2", dw2));
            }
            if let Some(w2) = w2 {
                descendant.push(proof180_kv("W2", w2));
            }
            proof180_font(proof185_set(
                proof185_set(
                    proof185_parent_entries(),
                    "Encoding",
                    Some(Obj::Name("Identity-V".into())),
                ),
                "DescendantFonts",
                Some(Obj::Array(vec![Obj::Dict(descendant)])),
            ))
        };
        let info = with_vertical(
            None,
            Some(Obj::Array(vec![
                Obj::Int(65),
                Obj::Int(66),
                Obj::Int(-950),
                Obj::Int(310),
                Obj::Int(810),
            ])),
        );
        assert_eq!(
            info.vertical_of(65),
            Some((310.0, 810.0, -950.0)),
            "W2 range"
        );
        assert_eq!(
            info.vertical_of(66),
            Some((310.0, 810.0, -950.0)),
            "W2 range hi"
        );
        assert_eq!(
            info.vertical_of(67),
            Some((250.0, 880.0, -1000.0)),
            "spec DW2 default"
        );
        // Differing W2 claims covering one CID poison
        // that CID only; identical duplicates keep.
        let claim = |w1y: i64| {
            Obj::Array(vec![
                Obj::Int(65),
                Obj::Array(vec![Obj::Int(w1y), Obj::Int(300), Obj::Int(800)]),
                Obj::Int(65),
                Obj::Array(vec![Obj::Int(-900), Obj::Int(300), Obj::Int(800)]),
            ])
        };
        let info = with_vertical(None, Some(claim(-800)));
        assert_eq!(info.vertical_of(65), None, "differing W2 duplicate");
        assert_eq!(
            info.vertical_of(66),
            Some((250.0, 880.0, -1000.0)),
            "neighbour fallback lost"
        );
        assert!(info.embedded.is_some(), "W2 duplicate poisoned glyphs");
        let info = with_vertical(None, Some(claim(-900)));
        assert_eq!(
            info.vertical_of(65),
            Some((300.0, 800.0, -900.0)),
            "identical W2 duplicate"
        );
        // Unreadable DW2: exact W2 survives, no vertical
        // fallback is guessed, glyphs keep.
        let info = with_vertical(
            Some(Obj::Name("880".into())),
            Some(Obj::Array(vec![
                Obj::Int(65),
                Obj::Array(vec![Obj::Int(-900), Obj::Int(300), Obj::Int(800)]),
            ])),
        );
        assert_eq!(
            info.vertical_of(65),
            Some((300.0, 800.0, -900.0)),
            "exact W2"
        );
        assert_eq!(info.vertical_of(66), None, "unreadable DW2 fallback");
        assert!(info.embedded.is_some());
        // Malformed W2 entry claims its CID and breaks
        // the covered set: exact claims read before it
        // keep, unclaimed CIDs get no DW2 fallback.
        let info = with_vertical(
            None,
            Some(Obj::Array(vec![
                Obj::Int(65),
                Obj::Array(vec![Obj::Int(-900), Obj::Int(300), Obj::Int(800)]),
                Obj::Int(66),
                Obj::Array(vec![Obj::Int(-900), Obj::Int(300)]),
            ])),
        );
        assert_eq!(
            info.vertical_of(65),
            Some((300.0, 800.0, -900.0)),
            "exact kept"
        );
        assert_eq!(info.vertical_of(66), None, "malformed W2 claim");
        assert_eq!(info.vertical_of(67), None, "broken W2 fallback");
    }

    #[test]
    fn proof187_wmode1_cmap_stream_vertical() {
        // An Encoding CMap stream declaring WMode 1 (dict
        // and content agreeing) is a vertical map, carried
        // like Identity-V; disagreeing WMode claims, or a
        // -H/-V name suffix contradicting the WMode, are
        // ambiguous writing-mode identity.
        let body = |wmode: u8| {
            format!(
                "begincmap\n/WMode {wmode} def\n\
                 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
            )
        };
        let stream =
            |dict: Vec<(String, Obj)>, body: &str| Obj::Stream(dict, body.as_bytes().to_vec());
        let info = proof180_font(proof186_parent(stream(
            vec![proof180_kv("WMode", Obj::Int(1))],
            &body(1),
        )));
        assert!(info.embedded.is_some(), "WMode 1 stream refused");
        assert_eq!(info.width_of(0x42, None), 600.0, "WMode 1 mapped W");
        assert_eq!(info.width_of(0x43, None), 111.0, "WMode 1 notdef");
        assert!(info.vertical, "WMode 1 stream not vertical");
        // Mapped CID 65 has exact W 600, so the DW2-spec
        // default position is (300, 880), displacement
        // -1000.
        assert_eq!(
            info.vertical_of(0x42),
            Some((300.0, 880.0, -1000.0)),
            "WMode 1 vertical default"
        );
        for (what, dict, text) in [
            (
                "dict WMode 1, content 0",
                vec![proof180_kv("WMode", Obj::Int(1))],
                body(0),
            ),
            (
                "dict WMode 0, content 1",
                vec![proof180_kv("WMode", Obj::Int(0))],
                body(1),
            ),
            (
                "CMapName -V with WMode 0",
                vec![
                    proof180_kv("WMode", Obj::Int(0)),
                    proof180_kv("CMapName", Obj::Name("Custom-V".into())),
                ],
                body(0),
            ),
            (
                "CMapName -H with WMode 1",
                vec![
                    proof180_kv("WMode", Obj::Int(1)),
                    proof180_kv("CMapName", Obj::Name("Custom-H".into())),
                ],
                body(1),
            ),
            ("WMode 2", vec![proof180_kv("WMode", Obj::Int(2))], body(1)),
        ] {
            let info = proof180_font(proof186_parent(stream(dict, &text)));
            proof185_assert_poisoned(&info, what);
        }
    }

    #[test]
    fn proof187_predefined_cmap_identity_fail_closed() {
        // Named predefined CMaps: no Adobe tables are
        // carried, so every named map except the exact
        // Identity-H/Identity-V identities poisons whole
        // (fail-closed pin, never a guessed table) --
        // including near-miss spellings of Identity.
        for name in [
            "UniGB-UCS2-H",
            "UniGB-UCS2-V",
            "UniJIS-UTF16-V",
            "UniKS-UCS2-H",
            "GB-EUC-H",
            "90ms-RKSJ-V",
            "Identity",
            "Identity-h",
            "Identity-Hx",
            "Identity-V2",
        ] {
            let info = proof180_font(proof186_parent(Obj::Name(name.into())));
            proof185_assert_poisoned(&info, name);
        }
        // A stream whose dict or content CMapName claims
        // a predefined table, or whose two name claims
        // disagree, is identity confusion: the content
        // cannot be verified as the named table, and two
        // names are not one map. A custom name agreeing
        // in dict and content keeps.
        let named = |content_name: &str| {
            format!(
                "begincmap\n/CMapName /{content_name} def\n\
                 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
            )
        };
        for (what, dict_name, content_name) in [
            ("dict predefined name", "UniGB-UCS2-H", "UniGB-UCS2-H"),
            ("content predefined name", "Custom-H", "UniGB-UCS2-H"),
            ("dict/content name mismatch", "Custom-H", "Other-H"),
            ("content Identity-H claim", "Custom-H", "Identity-H"),
        ] {
            let stream = Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(dict_name.into()))],
                named(content_name).into_bytes(),
            );
            let info = proof180_font(proof186_parent(stream));
            proof185_assert_poisoned(&info, what);
        }
        let stream = Obj::Stream(
            vec![proof180_kv("CMapName", Obj::Name("Custom-H".into()))],
            named("Custom-H").into_bytes(),
        );
        let info = proof180_font(proof186_parent(stream));
        assert!(info.embedded.is_some(), "agreeing custom name refused");
        assert_eq!(info.width_of(0x42, None), 600.0);
        // Differing-duplicate or unreadable content
        // CMapName claims are ambiguous identity too.
        for (what, content) in [
            (
                "content CMapName differing duplicate",
                "begincmap\n/CMapName /Custom-H def\n/CMapName /Other-H def\n\
                 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0042> 65\nendcidchar\nendcmap",
            ),
            (
                "content CMapName unreadable",
                "begincmap\n/CMapName 42 def\n\
                 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0042> 65\nendcidchar\nendcmap",
            ),
        ] {
            let info = proof180_font(proof186_parent(proof186_cmap(content)));
            proof185_assert_poisoned(&info, what);
        }
    }

    #[test]
    fn proof187_tounicode_code_length_identity() {
        // ToUnicode source codes are length-exact: <41>,
        // <0041> and <8141> are three different written
        // codes. Conflating them by value poisons or
        // fabricates text for mixed-width fonts.
        let mut parent = proof186_parent(proof186_cmap(
            "begincmap\n2 begincodespacerange\n<00> <7F>\n<8140> <FEFE>\n\
             endcodespacerange\n1 begincidchar\n<41> 65\nendcidchar\nendcmap",
        ));
        parent = proof185_set(
            parent,
            "ToUnicode",
            Some(proof181_stream(
                b"3 beginbfchar\n<41> <03B1>\n<8141> <03B2>\n<0041> <03B3>\nendbfchar",
            )),
        );
        let info = proof180_font(parent);
        assert_eq!(
            info.unicode_of(PROOF187_1BYTE | 0x41).as_deref(),
            Some("\u{03b1}"),
            "1-byte ToUnicode"
        );
        assert_eq!(
            info.unicode_of(0x8141).as_deref(),
            Some("\u{03b2}"),
            "2-byte ToUnicode"
        );
        assert_eq!(
            info.unicode_of(0x41).as_deref(),
            Some("\u{03b3}"),
            "0041 ToUnicode distinct"
        );
        // A simple font's codes are 1-byte: the exact
        // <41> entry wins over a <0041> claim, neither
        // poisons the other.
        let info = proof180_font(vec![
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
            proof180_kv(
                "ToUnicode",
                proof181_stream(b"2 beginbfchar\n<41> <03B1>\n<0041> <03B2>\nendbfchar"),
            ),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        // Identity-H codes are 2-byte: a lone <41>
        // ToUnicode entry claims a code this font does
        // not write and mints no text for <0041>.
        let parent = proof185_set(
            proof185_parent_entries(),
            "ToUnicode",
            Some(proof181_stream(b"1 beginbfchar\n<41> <03B1>\nendbfchar")),
        );
        let info = proof180_font(parent);
        assert_eq!(
            info.unicode_of(65),
            None,
            "1-byte ToUnicode over Identity-H"
        );
        assert_eq!(info.width_of(65, None), 600.0, "exact W lost");
        // A 3-byte ToUnicode source is a length-exact
        // claim on a code a simple font does not write
        // (carried since proof188, replacing the
        // whole-unusable pin): it mints no text for
        // <41> -- the encoding fallback stands -- and
        // exact neighbours keep.
        let info = proof180_font(vec![
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
            proof180_kv(
                "ToUnicode",
                proof181_stream(b"2 beginbfchar\n<000041> <03B1>\n<42> <03B2>\nendbfchar"),
            ),
        ]);
        assert_eq!(
            info.unicode_of(65).as_deref(),
            Some("A"),
            "3-byte ToUnicode minted"
        );
        assert_eq!(
            info.unicode_of(66).as_deref(),
            Some("\u{03b2}"),
            "3-byte ToUnicode neighbour lost"
        );
    }

    #[test]
    fn proof188_three_byte_codespace_decodes() {
        // A 3-byte codespace Encoding CMap is a carried
        // code-to-CID map (proof187 owed): <000041> indexes
        // the descendant through the map and is neither
        // the 1-byte <41> nor the 2-byte <0041>. Keys are
        // derived through split_codes, never assumed.
        let key = |info: &FontInfo, bytes: &[u8]| {
            let codes = info.split_codes(bytes);
            assert_eq!(codes.len(), 1, "split of {bytes:02X?}");
            codes[0]
        };
        let info = proof180_font(proof186_parent(proof186_cmap(
            "begincmap\n1 begincodespacerange\n<000000> <FFFFFF>\nendcodespacerange\n\
             2 begincidchar\n<000041> 65\n<010203> 2\nendcidchar\n\
             1 begincidrange\n<000050> <000052> 64\nendcidrange\nendcmap",
        )));
        assert!(info.embedded.is_some(), "3-byte codespace refused");
        assert!(info.glyph_font().is_some());
        let a = key(&info, &[0x00, 0x00, 0x41]);
        assert_ne!(a, 0x41, "3-byte key conflated with 2-byte");
        assert_ne!(a, 0x1_0000 | 0x41, "3-byte key conflated with 1-byte");
        assert_eq!(info.width_of(a, None), 600.0, "3-byte W");
        assert_eq!(
            info.width_of(key(&info, &[0x01, 0x02, 0x03]), None),
            500.0,
            "3-byte DW"
        );
        // cidrange <000050>..<000052> -> CID 64, 65, 66.
        assert_eq!(info.width_of(key(&info, &[0, 0, 0x50]), None), 500.0);
        assert_eq!(info.width_of(key(&info, &[0, 0, 0x51]), None), 600.0);
        assert_eq!(info.width_of(key(&info, &[0, 0, 0x52]), None), 500.0);
        // Unmapped in-codespace 3-byte code is .notdef;
        // 1/2-byte codes are not codes of this font.
        assert_eq!(
            info.width_of(key(&info, &[0, 0, 0x43]), None),
            111.0,
            "3-byte notdef"
        );
        assert_eq!(info.width_of(0x41, None), 0.0, "2-byte code in 3-byte font");
        assert_eq!(
            info.width_of(0x1_0000 | 0x41, None),
            0.0,
            "1-byte code in 3-byte font"
        );
        let font = info.embedded.clone().expect("embedded font");
        assert_eq!(info.glyph_id(&font, a, None), 65, "3-byte mapped glyph");
        assert_eq!(info.glyph_id(&font, 0x41, None), 0, "2-byte glyph minted");
        // Splitting is codespace-driven; a truncated tail
        // (1 or 2 bytes of a 3-byte code) keys invalid,
        // minting nothing, never a shorter code.
        assert_eq!(
            info.split_codes(&[0, 0, 0x41, 0x01, 0x02, 0x03]),
            vec![a, key(&info, &[0x01, 0x02, 0x03])]
        );
        for tail in [&[0x42][..], &[0x00, 0x42][..]] {
            let mut bytes = vec![0, 0, 0x41];
            bytes.extend_from_slice(tail);
            let codes = info.split_codes(&bytes);
            assert_eq!(codes[0], a, "valid code before truncated tail");
            for code in &codes[1..] {
                assert_eq!(info.width_of(*code, None), 0.0, "truncated metric");
                assert_eq!(info.unicode_of(*code), None, "truncated text");
            }
        }
        // Mixed 1-byte + 3-byte and 2-byte + 3-byte
        // codespaces whose shorter codes are no prefix of
        // a longer code split deterministically.
        let info = proof180_font(proof186_parent(proof186_cmap(
            "begincmap\n2 begincodespacerange\n<00> <7F>\n<814000> <FEFEFE>\n\
             endcodespacerange\n\
             2 begincidchar\n<41> 65\n<814041> 2\nendcidchar\nendcmap",
        )));
        assert!(info.embedded.is_some(), "1+3-byte codespace refused");
        assert_eq!(
            info.split_codes(&[0x41, 0x81, 0x40, 0x41, 0x42]),
            vec![
                0x1_0000 | 0x41,
                key(&info, &[0x81, 0x40, 0x41]),
                0x1_0000 | 0x42
            ]
        );
        assert_eq!(info.width_of(0x1_0000 | 0x41, None), 600.0, "mixed 1-byte");
        assert_eq!(
            info.width_of(key(&info, &[0x81, 0x40, 0x41]), None),
            500.0,
            "mixed 3-byte"
        );
        // A byte starting no code resynchronises at the
        // next byte, never consuming a would-be code.
        let codes = info.split_codes(&[0x80, 0x41, 0x81, 0x20, 0x41]);
        assert_eq!(codes[1], 0x1_0000 | 0x41, "resync after invalid");
        assert_eq!(info.width_of(codes[0], None), 0.0, "invalid metric");
        let info = proof180_font(proof186_parent(proof186_cmap(
            "begincmap\n2 begincodespacerange\n<8140> <FEFE>\n<010203> <0102FF>\n\
             endcodespacerange\n\
             2 begincidchar\n<8141> 65\n<010241> 2\nendcidchar\nendcmap",
        )));
        assert!(info.embedded.is_some(), "2+3-byte codespace refused");
        assert_eq!(info.width_of(0x8141, None), 600.0, "mixed 2-byte");
        assert_eq!(
            info.width_of(key(&info, &[0x01, 0x02, 0x41]), None),
            500.0,
            "mixed 3-byte beside 2-byte"
        );
        // Prefix-ambiguous length mixes (a shorter code
        // that is also the prefix of a longer code) cannot
        // be split deterministically: unusable whole,
        // never a guessed longest/shortest match. A range
        // whose bounds differ in length likewise.
        for (what, body) in [
            (
                "1-byte prefix of 3-byte",
                "begincmap\n2 begincodespacerange\n<00> <FF>\n<814000> <FEFEFE>\n\
                 endcodespacerange\n1 begincidchar\n<41> 65\nendcidchar\nendcmap",
            ),
            (
                "2-byte prefix of 3-byte",
                "begincmap\n2 begincodespacerange\n<8140> <FEFE>\n<814000> <FEFEFE>\n\
                 endcodespacerange\n1 begincidchar\n<8141> 65\nendcidchar\nendcmap",
            ),
            (
                "3-byte prefix of 4-byte",
                "begincmap\n2 begincodespacerange\n<000000> <FFFFFF>\n\
                 <00000000> <FFFFFFFF>\nendcodespacerange\n\
                 1 begincidchar\n<000041> 65\nendcidchar\nendcmap",
            ),
            (
                "codespace bounds differ in length",
                "begincmap\n1 begincodespacerange\n<0000> <FFFFFF>\n\
                 endcodespacerange\n1 begincidchar\n<000041> 65\nendcidchar\nendcmap",
            ),
            (
                "cidrange bounds differ in length",
                "begincmap\n1 begincodespacerange\n<000000> <FFFFFF>\n\
                 endcodespacerange\n1 begincidrange\n<000041> <42> 65\n\
                 endcidrange\nendcmap",
            ),
            // 5-byte codespaces stay uncarried
            // (fail-closed pin): no splitting we perform
            // reads them, and they are never truncated
            // into a 4-byte code.
            (
                "5-byte codespace",
                "begincmap\n1 begincodespacerange\n<0000000000> <FFFFFFFFFF>\n\
                 endcodespacerange\n1 begincidchar\n<0000000041> 65\n\
                 endcidchar\nendcmap",
            ),
        ] {
            let info = proof180_font(proof186_parent(proof186_cmap(body)));
            proof185_assert_poisoned(&info, what);
        }
    }

    #[test]
    fn proof188_four_byte_codespace_decodes() {
        // A 4-byte codespace (the UTF-32 shape, and the
        // full 32-bit space) is a carried code-to-CID
        // map: values are never truncated into a shorter
        // code's key.
        let key = |info: &FontInfo, bytes: &[u8]| {
            let codes = info.split_codes(bytes);
            assert_eq!(codes.len(), 1, "split of {bytes:02X?}");
            codes[0]
        };
        let info = proof180_font(proof186_parent(proof186_cmap(
            "begincmap\n1 begincodespacerange\n<00000000> <0010FFFF>\n\
             endcodespacerange\n\
             2 begincidchar\n<00000041> 65\n<0001F600> 2\nendcidchar\n\
             1 begincidrange\n<00000050> <00000052> 64\nendcidrange\nendcmap",
        )));
        assert!(info.embedded.is_some(), "4-byte codespace refused");
        let a = key(&info, &[0, 0, 0, 0x41]);
        assert_ne!(a, 0x41, "4-byte key conflated with 2-byte");
        assert_eq!(info.width_of(a, None), 600.0, "4-byte W");
        assert_eq!(
            info.width_of(key(&info, &[0, 0x01, 0xF6, 0x00]), None),
            500.0,
            "4-byte DW"
        );
        assert_eq!(info.width_of(key(&info, &[0, 0, 0, 0x51]), None), 600.0);
        assert_eq!(
            info.width_of(key(&info, &[0, 0, 0, 0x43]), None),
            111.0,
            "4-byte notdef"
        );
        assert_eq!(info.width_of(0x41, None), 0.0, "2-byte code in 4-byte font");
        let font = info.embedded.clone().expect("embedded font");
        assert_eq!(info.glyph_id(&font, a, None), 65, "4-byte mapped glyph");
        // Outside the codespace and truncated tails key
        // invalid and resynchronise byte by byte; a valid
        // code after an invalid byte is read afresh.
        let codes = info.split_codes(&[0xFF, 0, 0, 0, 0x41]);
        assert_eq!(codes.len(), 2, "invalid byte then 4-byte code");
        assert_eq!(info.width_of(codes[0], None), 0.0, "invalid metric");
        assert_eq!(codes[1], a, "resync into 4-byte code");
        for tail in [&[0x42][..], &[0, 0x42][..], &[0, 0, 0x42][..]] {
            let mut bytes = vec![0, 0, 0, 0x41];
            bytes.extend_from_slice(tail);
            let codes = info.split_codes(&bytes);
            assert_eq!(codes[0], a, "valid code before truncated tail");
            for code in &codes[1..] {
                assert_eq!(info.width_of(*code, None), 0.0, "truncated metric");
                assert_eq!(info.unicode_of(*code), None, "truncated text");
            }
        }
        // The full 32-bit codespace: <FFFFFFFF> is its
        // own code, not a truncated or wrapped key.
        let info = proof180_font(proof186_parent(proof186_cmap(
            "begincmap\n1 begincodespacerange\n<00000000> <FFFFFFFF>\n\
             endcodespacerange\n\
             2 begincidchar\n<FFFFFFFF> 65\n<00000041> 2\nendcidchar\nendcmap",
        )));
        assert!(info.embedded.is_some(), "full 4-byte codespace refused");
        assert_eq!(
            info.width_of(key(&info, &[0xFF, 0xFF, 0xFF, 0xFF]), None),
            600.0,
            "FFFFFFFF W"
        );
        assert_eq!(info.width_of(key(&info, &[0, 0, 0, 0x41]), None), 500.0);
        assert_ne!(
            key(&info, &[0xFF, 0xFF, 0xFF, 0xFF]),
            key(&info, &[0, 0, 0, 0x41]),
            "4-byte keys collide"
        );
        // Mixed 1-byte + 4-byte, prefix-unambiguous.
        let info = proof180_font(proof186_parent(proof186_cmap(
            "begincmap\n2 begincodespacerange\n<00> <7F>\n<81000000> <FEFFFFFF>\n\
             endcodespacerange\n\
             2 begincidchar\n<41> 65\n<81000041> 2\nendcidchar\nendcmap",
        )));
        assert!(info.embedded.is_some(), "1+4-byte codespace refused");
        assert_eq!(info.width_of(0x1_0000 | 0x41, None), 600.0, "mixed 1-byte");
        assert_eq!(
            info.width_of(key(&info, &[0x81, 0, 0, 0x41]), None),
            500.0,
            "mixed 4-byte"
        );
        // Per-entry malformation in a 3/4-byte map poisons
        // only its claimed code: differing duplicates,
        // past-count and malformed destinations never fall
        // through to .notdef, neighbours keep.
        let with = |inner: &str| {
            proof180_font(proof186_parent(proof186_cmap(&format!(
                "begincmap\n1 begincodespacerange\n<000000> <FFFFFF>\n\
                 endcodespacerange\n{inner}\nendcmap"
            ))))
        };
        let info = with("3 begincidchar\n<000041> 65\n<000041> 66\n<000042> 65\nendcidchar");
        assert!(info.embedded.is_some(), "per-code poison refused whole");
        assert_eq!(
            info.width_of(key(&info, &[0, 0, 0x41]), None),
            0.0,
            "differing duplicate"
        );
        assert_eq!(
            info.width_of(key(&info, &[0, 0, 0x42]), None),
            600.0,
            "neighbour lost"
        );
        let info = with("1 begincidchar\n<000041> 65\n<000042> 65\nendcidchar");
        assert_eq!(
            info.width_of(key(&info, &[0, 0, 0x42]), None),
            0.0,
            "past-count entry"
        );
        let info = with("2 begincidchar\n<000041> 65536\n<000042> 65\nendcidchar");
        assert_eq!(
            info.width_of(key(&info, &[0, 0, 0x41]), None),
            0.0,
            "malformed CID"
        );
        // A range expansion past the retained-entry cap
        // is not a partial map whose remainder falls
        // through to .notdef: the whole map is unusable.
        for (what, body) in [
            (
                "3-byte full-span cidrange",
                "begincmap\n1 begincodespacerange\n<000000> <FFFFFF>\n\
                 endcodespacerange\n1 begincidrange\n<000000> <FFFFFF> 0\n\
                 endcidrange\nendcmap",
            ),
            (
                "4-byte cidrange past entry cap",
                "begincmap\n1 begincodespacerange\n<00000000> <FFFFFFFF>\n\
                 endcodespacerange\n1 begincidrange\n<00000000> <0007FFFF> 0\n\
                 endcidrange\nendcmap",
            ),
        ] {
            let info = proof180_font(proof186_parent(proof186_cmap(body)));
            proof185_assert_poisoned(&info, what);
        }
    }

    #[test]
    fn proof188_tounicode_three_four_byte_identity() {
        // ToUnicode sources are length-exact at every
        // carried length: <41>, <0041>, <000041> and
        // <00000041> are four different written codes.
        let key = |info: &FontInfo, bytes: &[u8]| {
            let codes = info.split_codes(bytes);
            assert_eq!(codes.len(), 1, "split of {bytes:02X?}");
            codes[0]
        };
        let tounicode = proof181_stream(
            b"4 beginbfchar\n<41> <03B1>\n<0041> <03B2>\n<000041> <03B3>\n\
              <00000041> <03B4>\nendbfchar\n\
              1 beginbfrange\n<000050> <000052> <0391>\nendbfrange\n\
              1 beginbfrange\n<00000060> <00000061> <03A9>\nendbfrange",
        );
        let mut parent = proof186_parent(proof186_cmap(
            "begincmap\n1 begincodespacerange\n<000000> <FFFFFF>\n\
             endcodespacerange\n1 begincidchar\n<000041> 65\nendcidchar\nendcmap",
        ));
        parent = proof185_set(parent, "ToUnicode", Some(tounicode.clone()));
        let info = proof180_font(parent);
        assert_eq!(
            info.unicode_of(key(&info, &[0, 0, 0x41])).as_deref(),
            Some("\u{03b3}"),
            "3-byte ToUnicode"
        );
        assert_eq!(
            info.unicode_of(key(&info, &[0, 0, 0x51])).as_deref(),
            Some("\u{0392}"),
            "3-byte bfrange sequential"
        );
        let mut parent = proof186_parent(proof186_cmap(
            "begincmap\n1 begincodespacerange\n<00000000> <0010FFFF>\n\
             endcodespacerange\n1 begincidchar\n<00000041> 65\nendcidchar\nendcmap",
        ));
        parent = proof185_set(parent, "ToUnicode", Some(tounicode));
        let info = proof180_font(parent);
        assert_eq!(
            info.unicode_of(key(&info, &[0, 0, 0, 0x41])).as_deref(),
            Some("\u{03b4}"),
            "4-byte ToUnicode"
        );
        assert_eq!(
            info.unicode_of(key(&info, &[0, 0, 0, 0x61])).as_deref(),
            Some("\u{03aa}"),
            "4-byte bfrange sequential"
        );
        // A simple font writes 1-byte codes: 3/4-byte
        // ToUnicode entries claim codes it does not write
        // and mint no text for <41>, but they are now
        // identifiable claims, so exact neighbours keep
        // (tightens the proof187 whole-unusable pin).
        let info = proof180_font(vec![
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
            proof180_kv(
                "ToUnicode",
                proof181_stream(
                    b"3 beginbfchar\n<000041> <03B1>\n<00000042> <03B2>\n\
                      <43> <03B3>\nendbfchar",
                ),
            ),
        ]);
        assert_eq!(info.unicode_of(65).as_deref(), Some("A"), "3-byte minted");
        assert_eq!(info.unicode_of(66).as_deref(), Some("B"), "4-byte minted");
        assert_eq!(
            info.unicode_of(67).as_deref(),
            Some("\u{03b3}"),
            "neighbour lost"
        );
        // A 5-byte source still claims a code no carried
        // font writes: the whole CMap is unusable and
        // neighbours do not fall back (fail-closed pin).
        // A bfrange whose bounds differ in length claims
        // an unidentifiable span, likewise whole.
        for (what, body) in [
            (
                "5-byte source",
                &b"2 beginbfchar\n<0000000041> <03B1>\n<42> <03B2>\nendbfchar"[..],
            ),
            (
                "bfrange mixed lengths",
                &b"1 beginbfrange\n<000050> <52> <0391>\nendbfrange\n\
                   1 beginbfchar\n<42> <03B2>\nendbfchar"[..],
            ),
        ] {
            let info = proof180_font(vec![
                proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
                proof180_kv("ToUnicode", proof181_stream(body)),
            ]);
            assert_eq!(info.unicode_of(65), None, "{what} minted");
            assert_eq!(info.unicode_of(66), None, "{what} neighbour fell back");
        }
    }

    #[test]
    fn proof188_predefined_cmap_identity_tables() {
        // Named predefined CMaps beyond the proof187 list
        // (single-letter, 78/KSC/HK families, the
        // Adobe-<collection>-<supplement> identities):
        // no Adobe tables are carried, so a named
        // Encoding poisons whole (fail-closed pin) and a
        // stream claiming one of these names claims a
        // table its embedded content cannot be verified
        // as, however exact that content is.
        for name in [
            "H",
            "V",
            "78-RKSJ-H",
            "78-EUC-V",
            "78-H",
            "78ms-RKSJ-V",
            "KSC-H",
            "KSC-Johab-V",
            "KSCpc-EUC-V",
            "HKdla-B5-H",
            "HKgccs-B5-V",
            "HKm471-B5-H",
            "Adobe-Japan1-6",
            "Adobe-GB1-5",
            "Adobe-CNS1-7",
            "Adobe-Korea1-2",
            "Adobe-Identity-0",
        ] {
            let info = proof180_font(proof186_parent(Obj::Name(name.into())));
            proof185_assert_poisoned(&info, name);
            let stream = Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            );
            let info = proof180_font(proof186_parent(stream));
            proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
        }
        // Case-variant spellings of a predefined or
        // Identity name are identity confusion too, not
        // a custom name: the content cannot be verified
        // as the table the spelling evokes.
        for name in ["unigb-ucs2-h", "UNIGB-UCS2-H", "identity-h", "Identity-v"] {
            let stream = Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n/WMode 0 def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            );
            let info = proof180_font(proof186_parent(stream));
            proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
        }
        // A genuinely custom name agreeing in dict and
        // content keeps (pin).
        let stream = Obj::Stream(
            vec![proof180_kv("CMapName", Obj::Name("Acme-Custom-H".into()))],
            b"begincmap\n/CMapName /Acme-Custom-H def\n\
              1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
              1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                .to_vec(),
        );
        let info = proof180_font(proof186_parent(stream));
        assert!(info.embedded.is_some(), "custom name refused");
        assert_eq!(info.width_of(0x42, None), 600.0);
    }

    #[test]
    fn proof188_vertical_identity_edges() {
        // Writing-mode identity is claimed exactly once,
        // in grammar, inside the CMap frame: a claim
        // after endcmap, a claim without its `def`, or a
        // lowercase -h/-v name suffix contradicting the
        // WMode is ambiguous identity, never a vertical
        // (or horizontal) guess.
        let key = |info: &FontInfo, bytes: &[u8]| {
            let codes = info.split_codes(bytes);
            assert_eq!(codes.len(), 1, "split of {bytes:02X?}");
            codes[0]
        };
        let body = |inner: &str| {
            format!(
                "begincmap\n{inner}\n\
                 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
            )
        };
        for (what, text) in [
            (
                "WMode after endcmap",
                format!("{}\n/WMode 1 def", body("/WMode 0 def")),
            ),
            (
                "CMapName after endcmap",
                format!("{}\n/CMapName /Custom-V def", body("/WMode 0 def")),
            ),
            (
                "WMode repeated after endcmap",
                format!("{}\n/WMode 1 def", body("/WMode 1 def")),
            ),
            (
                "CMapName repeated after endcmap",
                format!(
                    "{}\n/CMapName /Custom-V def",
                    body("/CMapName /Custom-V def\n/WMode 1 def")
                ),
            ),
            ("WMode without def", body("/WMode 1")),
            ("CMapName without def", body("/CMapName /Custom-V")),
            ("CMapType without def", body("/CMapType 1")),
            (
                "CIDSystemInfo without def",
                body(
                    "/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) \
                     /Supplement 0 >>",
                ),
            ),
            (
                "lowercase -v with WMode 0",
                body("/CMapName /Custom-v def\n/WMode 0 def"),
            ),
            (
                "lowercase -h with WMode 1",
                body("/CMapName /Custom-h def\n/WMode 1 def"),
            ),
        ] {
            let info = proof180_font(proof186_parent(proof186_cmap(&text)));
            proof185_assert_poisoned(&info, what);
        }
        // The dict-side lowercase suffix is checked too.
        let stream = Obj::Stream(
            vec![
                proof180_kv("WMode", Obj::Int(0)),
                proof180_kv("CMapName", Obj::Name("Custom-v".into())),
            ],
            body("/WMode 0 def").into_bytes(),
        );
        proof185_assert_poisoned(
            &proof180_font(proof186_parent(stream)),
            "dict lowercase -v with WMode 0",
        );
        // Agreeing lowercase suffix and WMode keep, as
        // does an in-grammar claim before begincmap (the
        // enclosing-dict shape real CMaps use).
        let info = proof180_font(proof186_parent(proof186_cmap(&body(
            "/CMapName /Custom-v def\n/WMode 1 def",
        ))));
        assert!(info.embedded.is_some(), "agreeing -v/WMode 1 refused");
        assert!(info.vertical, "agreeing -v not vertical");
        let info = proof180_font(proof186_parent(proof186_cmap(&format!(
            "/WMode 1 def\n{}",
            body("")
        ))));
        assert!(info.embedded.is_some(), "pre-begincmap WMode refused");
        assert!(info.vertical, "pre-begincmap WMode not vertical");
        // Vertical advance over a 3-byte codespace: the
        // mapped code and the .notdef code take the DW2
        // default position/displacement, a poisoned code
        // mints no vertical metric.
        let info = proof180_font(proof186_parent(proof186_cmap(
            "begincmap\n/WMode 1 def\n\
             1 begincodespacerange\n<000000> <FFFFFF>\nendcodespacerange\n\
             2 begincidchar\n<000042> 65\n<000043> 65\nendcidchar\n\
             1 begincidchar\n<000043> 66\nendcidchar\nendcmap",
        )));
        assert!(info.embedded.is_some(), "WMode 1 3-byte refused");
        assert!(info.vertical, "WMode 1 3-byte not vertical");
        assert_eq!(
            info.vertical_of(key(&info, &[0, 0, 0x42])),
            Some((300.0, 880.0, -1000.0)),
            "3-byte vertical default"
        );
        // .notdef CID 0 has exact W 111, so vx is half it.
        assert_eq!(
            info.vertical_of(key(&info, &[0, 0, 0x44])),
            Some((55.5, 880.0, -1000.0)),
            "3-byte notdef vertical"
        );
        assert_eq!(
            info.vertical_of(key(&info, &[0, 0, 0x43])),
            None,
            "poisoned code vertical minted"
        );
        // Identity-V: an exact W2 claim for CID 0 is the
        // .notdef code's vertical metric, not the DW2
        // default.
        let mut descendant = proof185_descendant_entries();
        descendant.push(proof180_kv(
            "W2",
            Obj::Array(vec![
                Obj::Int(0),
                Obj::Array(vec![Obj::Int(-700), Obj::Int(55), Obj::Int(600)]),
            ]),
        ));
        let info = proof180_font(proof185_set(
            proof185_set(
                proof185_parent_entries(),
                "Encoding",
                Some(Obj::Name("Identity-V".into())),
            ),
            "DescendantFonts",
            Some(Obj::Array(vec![Obj::Dict(descendant)])),
        ));
        assert_eq!(
            info.vertical_of(0),
            Some((55.0, 600.0, -700.0)),
            "Identity-V CID 0 W2"
        );
    }

    #[test]
    fn proof189_five_byte_encoding_codespace_fail_closed() {
        // 5+-byte codespaces stay uncarried (proof188
        // owed audit): a mixed carried + 5-byte codespace
        // set, a 5-byte entry inside a carried codespace,
        // and an oversize hex bound poison whole, never
        // silently truncate to the carried part.
        for (what, body) in [
            (
                "mixed 2-byte + 5-byte codespaces",
                "begincmap\n2 begincodespacerange\n<0000> <FFFF>\n\
                 <0000000000> <FFFFFFFFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0041> 65\nendcidchar\nendcmap",
            ),
            (
                "5-byte codespace declared second",
                "begincmap\n1 begincodespacerange\n<00> <FF>\nendcodespacerange\n\
                 1 begincodespacerange\n<0000000000> <FFFFFFFFFF>\n\
                 endcodespacerange\n1 begincidchar\n<41> 65\nendcidchar\nendcmap",
            ),
            (
                "5-byte cidchar in 2-byte codespace",
                "begincmap\n1 begincodespacerange\n<0000> <FFFF>\n\
                 endcodespacerange\n2 begincidchar\n<0041> 65\n\
                 <0000000042> 65\nendcidchar\nendcmap",
            ),
            (
                "5-byte notdefrange",
                "begincmap\n1 begincodespacerange\n<0000> <FFFF>\n\
                 endcodespacerange\n1 beginnotdefrange\n<0000000000> \
                 <00000000FF> 65\nendnotdefrange\n\
                 1 begincidchar\n<0041> 65\nendcidchar\nendcmap",
            ),
            (
                "9-byte codespace bound",
                "begincmap\n1 begincodespacerange\n<000000000000000000> \
                 <FFFFFFFFFFFFFFFFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0041> 65\nendcidchar\nendcmap",
            ),
            (
                "codespace bounds 4-byte and 5-byte",
                "begincmap\n1 begincodespacerange\n<00000000> <FFFFFFFFFF>\n\
                 endcodespacerange\n1 begincidchar\n<00000041> 65\n\
                 endcidchar\nendcmap",
            ),
        ] {
            let info = proof180_font(proof186_parent(proof186_cmap(body)));
            proof185_assert_poisoned(&info, what);
        }
    }

    #[test]
    fn proof189_tounicode_codespace_identity() {
        // A ToUnicode codespace section is identity, not
        // decoration to consume token by token: a 5-byte,
        // mixed-length, reversed, past-count, short-count
        // or count-less codespace declaration makes the
        // whole CMap unusable, so exact neighbours do not
        // mint from a partially consumed declaration. A
        // readable 1- to 4-byte codespace keeps (its
        // source length matching the declaration;
        // proof190 gates a mismatched source).
        let font_with = |body: &str| {
            proof180_font(vec![
                proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
                proof180_kv("ToUnicode", proof181_stream(body.as_bytes())),
            ])
        };
        let info = font_with(
            "1 begincodespacerange\n<00> <FF>\nendcodespacerange\n\
             1 beginbfchar\n<41> <03B1>\nendbfchar",
        );
        assert_eq!(
            info.unicode_of(65).as_deref(),
            Some("\u{03b1}"),
            "readable codespace refused"
        );
        for (what, body) in [
            (
                "5-byte codespace",
                "1 begincodespacerange\n<0000000000> <FFFFFFFFFF>\n\
                 endcodespacerange\n1 beginbfchar\n<41> <03B1>\nendbfchar",
            ),
            (
                "mixed 2-byte + 5-byte codespaces",
                "2 begincodespacerange\n<0000> <FFFF>\n<0000000000> \
                 <FFFFFFFFFF>\nendcodespacerange\n\
                 1 beginbfchar\n<41> <03B1>\nendbfchar",
            ),
            (
                "codespace bounds differ in length",
                "1 begincodespacerange\n<00> <FFFF>\nendcodespacerange\n\
                 1 beginbfchar\n<41> <03B1>\nendbfchar",
            ),
            (
                "codespace reversed",
                "1 begincodespacerange\n<FFFF> <0000>\nendcodespacerange\n\
                 1 beginbfchar\n<41> <03B1>\nendbfchar",
            ),
            (
                "codespace past declared count",
                "1 begincodespacerange\n<0000> <FFFF>\n<0000> <00FF>\n\
                 endcodespacerange\n1 beginbfchar\n<41> <03B1>\nendbfchar",
            ),
            (
                "codespace short of declared count",
                "2 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 beginbfchar\n<41> <03B1>\nendbfchar",
            ),
            (
                "codespace without count",
                "begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 beginbfchar\n<41> <03B1>\nendbfchar",
            ),
            (
                "codespace malformed bound",
                "1 begincodespacerange\n<0000> 42\nendcodespacerange\n\
                 1 beginbfchar\n<41> <03B1>\nendbfchar",
            ),
        ] {
            let info = font_with(body);
            assert_eq!(info.unicode_of(65), None, "{what} minted");
            assert_eq!(info.unicode_of(66), None, "{what} neighbour fell back");
        }
    }

    #[test]
    fn proof189_predefined_cmap_name_variants() {
        // Separator/suffix variants of a predefined or
        // Identity name claim the same unverifiable table:
        // Identity_H, Identity-Hx, UniGB_UCS2_H and kin
        // are identity confusion, not custom names. A
        // genuinely custom name keeps.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        for name in [
            "Identity-Hx",
            "Identity-H2",
            "Identity_H",
            "Identity.H",
            "IdentityH",
            "Identity--H",
            "Identity-H-0",
            "Identity",
            "UniGB_UCS2_H",
            "UniGB-UCS2-H2",
            "UniGB",
            "Adobe-Japan1_6",
            "H2",
            "Roman2",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
        }
        // Dict-only separator variant (content silent).
        let stream = Obj::Stream(
            vec![proof180_kv("CMapName", Obj::Name("Identity_V".into()))],
            b"begincmap\n1 begincodespacerange\n<0000> <FFFF>\n\
              endcodespacerange\n1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                .to_vec(),
        );
        proof185_assert_poisoned(
            &proof180_font(proof186_parent(stream)),
            "dict-only Identity_V",
        );
        // A -H/-V writing-mode suffix behind another
        // separator still contradicts the WMode.
        for name in ["Custom_V", "Custom.V", "Custom--V"] {
            let stream = Obj::Stream(
                vec![
                    proof180_kv("WMode", Obj::Int(0)),
                    proof180_kv("CMapName", Obj::Name(name.into())),
                ],
                format!(
                    "begincmap\n/CMapName /{name} def\n/WMode 0 def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            );
            let info = proof180_font(proof186_parent(stream));
            proof185_assert_poisoned(&info, &format!("{name} with WMode 0"));
        }
        // Genuinely custom names keep, separator or not.
        for name in ["Acme-Custom-H", "Acme_Custom-H", "Romance-H"] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof189_oversize_cmap_name_claim() {
        // A CMapName claim is read whole, never truncated
        // into a different claim: a -V suffix past any
        // token bound still contradicts WMode 0, differing
        // duplicates differing only in the tail are still
        // differing, and a long custom name agreeing in
        // dict and content keeps.
        let long_v = format!("Custom-{}-V", "a".repeat(200));
        let stream = Obj::Stream(
            vec![
                proof180_kv("WMode", Obj::Int(0)),
                proof180_kv("CMapName", Obj::Name(long_v.clone())),
            ],
            format!(
                "begincmap\n/CMapName /{long_v} def\n/WMode 0 def\n\
                 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
            )
            .into_bytes(),
        );
        proof185_assert_poisoned(
            &proof180_font(proof186_parent(stream)),
            "long -V name with WMode 0",
        );
        let tail = "a".repeat(200);
        let info = proof180_font(proof186_parent(proof186_cmap(&format!(
            "begincmap\n/CMapName /Custom-{tail}-H def\n\
             /CMapName /Custom-{tail}-X def\n\
             1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
             1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
        ))));
        proof185_assert_poisoned(&info, "long differing CMapName duplicate");
        let long_h = format!("Custom-{}-H", "a".repeat(200));
        let stream = Obj::Stream(
            vec![proof180_kv("CMapName", Obj::Name(long_h.clone()))],
            format!(
                "begincmap\n/CMapName /{long_h} def\n\
                 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
            )
            .into_bytes(),
        );
        let info = proof180_font(proof186_parent(stream));
        assert!(info.embedded.is_some(), "long agreeing custom name refused");
        assert_eq!(info.width_of(0x42, None), 600.0);
    }

    #[test]
    fn proof189_word_spacing_single_byte_code32() {
        // Tw applies to every single-byte code 32 -- a
        // simple font's byte, and a composite font that
        // defines code 32 as a single-byte code -- and
        // never to byte 32 inside a multiple-byte code.
        // Vertically Tc/Tw are added to the vertical
        // displacement component (a positive value
        // decreases the spacing), never subtracted.
        let advance = |parent: Vec<(String, Obj)>, bytes: &[u8]| -> (f32, f32) {
            let doc = PdfDocument {
                data: Vec::new(),
                xref: HashMap::new(),
                trailer: Vec::new(),
                pages: Vec::new(),
                objstm_cache: std::cell::RefCell::new(HashMap::new()),
                version: String::new(),
                optional_content: OptionalContentState::default(),
                oc_warnings: std::cell::RefCell::new(Vec::new()),
            };
            let resources = Obj::Dict(vec![proof180_kv(
                "Font",
                Obj::Dict(vec![proof180_kv("F1", Obj::Dict(parent))]),
            )]);
            let mut state = GState::new(Matrix::IDENTITY);
            state.font_name = "F1".into();
            state.font_size = 10.0;
            state.char_space = 1.0;
            state.word_space = 3.0;
            let mut canvas = Canvas::new(4, 4);
            let mut interp = Interp::new(&doc, &mut canvas);
            let mut tm = Matrix::IDENTITY;
            interp.show_text(&resources, &state, bytes, &mut tm, false);
            (tm.0[4], tm.0[5])
        };
        // Horizontal 1-byte codespace: <20> maps to CID 65
        // (W 600), so advance is 6 + Tc 1 + Tw 3.
        let one_byte = |wmode: u8| {
            proof186_parent(proof186_cmap(&format!(
                "begincmap\n/WMode {wmode} def\n\
                 1 begincodespacerange\n<00> <FF>\nendcodespacerange\n\
                 2 begincidchar\n<20> 65\n<41> 65\nendcidchar\nendcmap"
            )))
        };
        assert_eq!(
            advance(one_byte(0), &[0x20]),
            (10.0, 0.0),
            "horizontal CID single-byte 32 Tw"
        );
        // A non-space single-byte code takes Tc only.
        assert_eq!(
            advance(one_byte(0), &[0x41]),
            (7.0, 0.0),
            "horizontal CID non-space Tw minted"
        );
        // Vertical 1-byte codespace: DW2 displacement
        // -1000 at size 10, plus Tc and Tw added to the
        // vertical component.
        assert_eq!(
            advance(one_byte(1), &[0x20]),
            (0.0, -6.0),
            "vertical CID single-byte 32 Tw/Tc"
        );
        assert_eq!(
            advance(one_byte(1), &[0x41]),
            (0.0, -9.0),
            "vertical CID non-space Tw minted"
        );
        // Identity-V: <0020> is a multiple-byte code whose
        // second byte is 32 -- no Tw, Tc still added.
        let identity_v = proof185_set(
            proof185_parent_entries(),
            "Encoding",
            Some(Obj::Name("Identity-V".into())),
        );
        assert_eq!(
            advance(identity_v, &[0x00, 0x20]),
            (0.0, -9.0),
            "vertical multiple-byte 32 Tw minted"
        );
        // Identity-H: <0020> likewise takes no Tw
        // (CID 32 falls to DW 500: 5 + Tc 1).
        assert_eq!(
            advance(proof185_parent_entries(), &[0x00, 0x20]),
            (6.0, 0.0),
            "horizontal multiple-byte 32 Tw minted"
        );
        // Simple font byte 32 keeps Tw (pin).
        let simple = vec![
            proof180_kv("Subtype", Obj::Name("Type1".into())),
            proof180_kv("BaseFont", Obj::Name("Helvetica".into())),
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
        ];
        let (x, y) = advance(simple, &[0x20]);
        assert_eq!(y, 0.0);
        assert!(x > 4.0, "simple-font Tw lost: advance {x}");
    }

    #[test]
    fn proof189_cmap_token_cap_not_partial() {
        // A CMap past the token cap is unusable whole,
        // never a partial map whose tail (a differing
        // duplicate, a post-endcmap claim) fell off the
        // cap and was silently ignored.
        let padding = "x ".repeat(1_200_000);
        let encoding = format!(
            "begincmap\n1 begincodespacerange\n<0000> <FFFF>\n\
             endcodespacerange\n1 begincidchar\n<0042> 65\nendcidchar\n\
             endcmap\n{padding}\n/WMode 1 def"
        );
        let info = proof180_font(proof186_parent(proof186_cmap(&encoding)));
        proof185_assert_poisoned(&info, "Encoding CMap past token cap");
        let tounicode = format!(
            "1 beginbfchar\n<41> <03B1>\nendbfchar\n{padding}\n\
             1 beginbfchar\n<41> <03B2>\nendbfchar"
        );
        let info = proof180_font(vec![
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
            proof180_kv("ToUnicode", proof181_stream(tounicode.as_bytes())),
        ]);
        assert_eq!(info.unicode_of(65), None, "ToUnicode past token cap minted");
        assert_eq!(
            info.unicode_of(66),
            None,
            "ToUnicode past token cap neighbour fell back"
        );
    }

    #[test]
    fn proof190_tounicode_src_outside_declared_codespace() {
        // A declared ToUnicode codespace gates its source
        // codes (proof189 owed): a bfchar source outside
        // the declared ranges, or of a length no declared
        // range carries, is poisoned -- never minted, and
        // never resurrected by the encoding fallback --
        // while in-codespace neighbours keep. The gate
        // applies wherever the codespace section sits and
        // over the union of its ranges. No declared
        // codespace keeps the established reading (pin).
        let font_with = |body: &str| {
            proof180_font(vec![
                proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
                proof180_kv("ToUnicode", proof181_stream(body.as_bytes())),
            ])
        };
        // Range gate: <80> is outside <00>..<7F>.
        let info = font_with(
            "1 begincodespacerange\n<00> <7F>\nendcodespacerange\n\
             2 beginbfchar\n<41> <03B1>\n<80> <03B2>\nendbfchar",
        );
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"), "in range");
        assert_eq!(info.unicode_of(128), None, "outside range minted/fell back");
        // Length gate, both ways: a 1-byte source under a
        // 2-byte codespace, and a 2-byte source under a
        // 1-byte codespace, claim codes the declaration
        // does not carry.
        let info = font_with(
            "1 begincodespacerange\n<0000> <00FF>\nendcodespacerange\n\
             2 beginbfchar\n<41> <03B1>\n<0042> <03B2>\nendbfchar",
        );
        assert_eq!(info.unicode_of(65), None, "1-byte src, 2-byte codespace");
        assert_eq!(
            info.unicode_of(66).as_deref(),
            Some("\u{03b2}"),
            "2-byte src"
        );
        let info = font_with(
            "1 begincodespacerange\n<00> <FF>\nendcodespacerange\n\
             2 beginbfchar\n<0041> <03B1>\n<42> <03B2>\nendbfchar",
        );
        assert_eq!(info.unicode_of(65), None, "2-byte src, 1-byte codespace");
        assert_eq!(
            info.unicode_of(66).as_deref(),
            Some("\u{03b2}"),
            "1-byte src"
        );
        // Codespace declared after the bfchar section
        // still gates it: section order is not a bypass.
        let info = font_with(
            "2 beginbfchar\n<41> <03B1>\n<80> <03B2>\nendbfchar\n\
             1 begincodespacerange\n<00> <7F>\nendcodespacerange",
        );
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(128), None, "late codespace did not gate");
        // Union of ranges: the gap between them is outside.
        let info = font_with(
            "2 begincodespacerange\n<00> <3F>\n<80> <BF>\nendcodespacerange\n\
             3 beginbfchar\n<41> <03B1>\n<80> <03B2>\n<20> <03B3>\nendbfchar",
        );
        assert_eq!(info.unicode_of(65), None, "codespace gap minted");
        assert_eq!(
            info.unicode_of(128).as_deref(),
            Some("\u{03b2}"),
            "second range"
        );
        assert_eq!(
            info.unicode_of(32).as_deref(),
            Some("\u{03b3}"),
            "first range"
        );
        // No declared codespace: established reading keeps.
        let info = font_with("1 beginbfchar\n<80> <03B2>\nendbfchar");
        assert_eq!(
            info.unicode_of(128).as_deref(),
            Some("\u{03b2}"),
            "no codespace"
        );
    }

    #[test]
    fn proof190_tounicode_bfrange_crossing_declared_codespace() {
        // A bfrange span crossing the declared codespace
        // boundary mints only its in-codespace part; the
        // outside part is poisoned, in sequential and
        // array destination forms alike.
        let font_with = |body: &str| {
            proof180_font(vec![
                proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
                proof180_kv("ToUnicode", proof181_stream(body.as_bytes())),
            ])
        };
        let info = font_with(
            "1 begincodespacerange\n<00> <7F>\nendcodespacerange\n\
             1 beginbfrange\n<7E> <82> <03B1>\nendbfrange",
        );
        assert_eq!(info.unicode_of(126).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(127).as_deref(), Some("\u{03b2}"));
        assert_eq!(
            info.unicode_of(128),
            None,
            "sequential span crossed codespace"
        );
        assert_eq!(
            info.unicode_of(130),
            None,
            "sequential span crossed codespace"
        );
        assert_eq!(
            info.unicode_of(65).as_deref(),
            Some("A"),
            "unmapped fallback"
        );
        let info = font_with(
            "1 begincodespacerange\n<00> <7F>\nendcodespacerange\n\
             1 beginbfrange\n<7F> <81> [<03B1> <03B2> <03B3>]\nendbfrange",
        );
        assert_eq!(info.unicode_of(127).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(128), None, "array span crossed codespace");
        assert_eq!(info.unicode_of(129), None, "array span crossed codespace");
        // A span wholly outside, beside an in-range entry.
        let info = font_with(
            "1 begincodespacerange\n<0000> <007F>\nendcodespacerange\n\
             1 beginbfchar\n<0041> <03B1>\nendbfchar\n\
             1 beginbfrange\n<0080> <0082> <03B2>\nendbfrange",
        );
        assert_eq!(info.unicode_of(65).as_deref(), Some("\u{03b1}"));
        assert_eq!(info.unicode_of(128), None, "outside span minted");
    }

    #[test]
    fn proof190_tounicode_codespace_range_cap() {
        // The declared codespace is retained to gate
        // sources, so its range count is bounded like the
        // Encoding parser's: past the bound the whole
        // CMap is unusable, never gated by a partial
        // prefix of its declaration.
        let ranges = "<00> <FF>\n".repeat(1025);
        let body = format!(
            "1025 begincodespacerange\n{ranges}endcodespacerange\n\
             1 beginbfchar\n<41> <03B1>\nendbfchar"
        );
        let info = proof180_font(vec![
            proof180_kv("Encoding", Obj::Name("WinAnsiEncoding".into())),
            proof180_kv("ToUnicode", proof181_stream(body.as_bytes())),
        ]);
        assert_eq!(info.unicode_of(65), None, "oversize codespace minted");
        assert_eq!(info.unicode_of(66), None, "oversize codespace fell back");
    }

    #[test]
    fn proof190_vertical_tj_adjustment_sign() {
        // TJ numbers are subtracted from the current
        // horizontal or vertical coordinate (ISO 32000
        // 9.4.3): a positive adjustment moves the next
        // glyph left in horizontal writing and down --
        // the vertical writing direction, a smaller
        // vertical coordinate -- in vertical writing.
        // Horizontal scaling applies to the horizontal
        // adjustment only, never the vertical one.
        let bbox = |parent: Vec<(String, Obj)>, content: &str| -> (i32, i32, i32, i32) {
            let doc = PdfDocument {
                data: Vec::new(),
                xref: HashMap::new(),
                trailer: Vec::new(),
                pages: Vec::new(),
                objstm_cache: std::cell::RefCell::new(HashMap::new()),
                version: String::new(),
                optional_content: OptionalContentState::default(),
                oc_warnings: std::cell::RefCell::new(Vec::new()),
            };
            let resources = Obj::Dict(vec![proof180_kv(
                "Font",
                Obj::Dict(vec![proof180_kv("F1", Obj::Dict(parent))]),
            )]);
            let mut state = GState::new(Matrix::IDENTITY);
            let mut canvas = Canvas::new(200, 200);
            {
                let mut interp = Interp::new(&doc, &mut canvas);
                interp.run(content.as_bytes(), &resources, &mut state, 0, 0, false);
            }
            let mut box_ = (i32::MAX, i32::MAX, i32::MIN, i32::MIN);
            for (idx, pixel) in canvas.pixels.iter().enumerate() {
                if *pixel != 0xFF_FF_FFFF {
                    let x = (idx as u32 % canvas.w) as i32;
                    let y = (idx as u32 / canvas.w) as i32;
                    box_.0 = box_.0.min(x);
                    box_.1 = box_.1.min(y);
                    box_.2 = box_.2.max(x);
                    box_.3 = box_.3.max(y);
                }
            }
            assert!(box_.0 != i32::MAX, "nothing painted for {content}");
            box_
        };
        let vertical = || {
            proof185_set(
                proof185_parent_entries(),
                "Encoding",
                Some(Obj::Name("Identity-V".into())),
            )
        };
        let show =
            |tz: u32, adj: i32| format!("0 g BT /F1 10 Tf {tz} Tz 50 100 Td [{adj} <0042>] TJ ET");
        let base = bbox(vertical(), &show(100, 0));
        let down = bbox(vertical(), &show(100, 1000));
        let up = bbox(vertical(), &show(100, -1000));
        assert_eq!(down.0, base.0, "vertical TJ moved glyph horizontally");
        assert!(
            (-11..=-9).contains(&(down.1 - base.1)),
            "positive vertical TJ did not move down: base {base:?} down {down:?}"
        );
        assert!(
            (9..=11).contains(&(up.1 - base.1)),
            "negative vertical TJ did not move up: base {base:?} up {up:?}"
        );
        // Tz scales the horizontal coordinate only: the
        // vertical adjustment is unscaled at 50 Tz.
        let scaled = bbox(vertical(), &show(50, 1000));
        assert!(
            (-11..=-9).contains(&(scaled.1 - base.1)),
            "vertical TJ scaled by Tz: base {base:?} scaled {scaled:?}"
        );
        // Horizontal pin: positive moves left, Tz scales.
        let h_base = bbox(proof185_parent_entries(), &show(100, 0));
        let h_left = bbox(proof185_parent_entries(), &show(100, 1000));
        assert!(
            (-11..=-9).contains(&(h_left.0 - h_base.0)),
            "positive horizontal TJ did not move left: {h_base:?} {h_left:?}"
        );
        assert_eq!(h_left.1, h_base.1, "horizontal TJ moved glyph vertically");
        let h_scaled = bbox(proof185_parent_entries(), &show(50, 1000));
        assert!(
            (-6..=-4).contains(&(h_scaled.0 - h_base.0)),
            "horizontal TJ not scaled by Tz: {h_base:?} {h_scaled:?}"
        );
    }

    #[test]
    fn proof190_predefined_cmap_name_remaining_shapes() {
        // Remaining predefined/Identity name shapes claim
        // the same unverifiable table (proof189 owed):
        // separator placement inside a segment or omitted
        // entirely, a known name behind a custom prefix
        // segment or concatenated prefix, and fullwidth
        // letterforms. Genuinely custom names -- including
        // ones merely containing a known word as part of
        // a longer segment -- keep.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        for name in [
            "Uni-GB-UCS2-H",
            "UniGBUCS2H",
            "Adobe-Japan-1-6",
            "I-dentity-H",
            "Ident-ity-V",
            "GB-EU-C-H",
            "Acme-Identity-H",
            "Acme-UniGB-UCS2-H",
            "Acme-Roman",
            "Acme-Roman-H",
            "Acme-Hankaku",
            "AcmeIdentity-H",
            "AcmeUniGBUCS2H",
            "\u{ff29}dentity-H",
            "Uni\u{ff27}B-UCS2-H",
            "Custom-\u{ff36}",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
        }
        for name in [
            "Acme-Custom-H",
            "Romance-H",
            "Acme-Romance-H",
            "Identityish-H",
            "Unigbee-H",
            "Acme-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof190_cmap_name_hex_escapes() {
        // PDF name #xx escapes in CMap content are name
        // grammar, decoded before identity is compared:
        // an escaped predefined name or identity key is
        // the claim it spells, an escaped custom name
        // agrees with its dict spelling, and a malformed
        // escape is an unreadable claim, never a
        // different custom name.
        let body = |inner: &str| {
            format!(
                "begincmap\n{inner}\n\
                 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
            )
        };
        for (what, inner) in [
            ("escaped Identity", "/CMapName /Identit#79-H def"),
            ("escaped UniGB", "/CMapName /UniG#42-UCS2-H def"),
            ("escaped CMapName key", "/CMap#4Eame /Identity-H def"),
            ("malformed escape", "/CMapName /Custom#2GH def"),
            ("truncated escape", "/CMapName /Custom#2 def"),
        ] {
            let info = proof180_font(proof186_parent(proof186_cmap(&body(inner))));
            proof185_assert_poisoned(&info, what);
        }
        // An escaped /WMode key is the writing-mode claim
        // it spells: WMode 1 agreeing with a -V name is
        // vertical, not a horizontal map contradicting it.
        let info = proof180_font(proof186_parent(proof186_cmap(&body(
            "/CMapName /Custom-V def\n/W#4Dode 1 def",
        ))));
        assert!(info.embedded.is_some(), "escaped WMode key refused");
        assert!(info.vertical, "escaped WMode key not vertical");
        assert_eq!(info.width_of(0x42, None), 600.0);
        // An escaped custom name agrees with the dict
        // spelling of the same name.
        let stream = Obj::Stream(
            vec![proof180_kv("CMapName", Obj::Name("Custom-H".into()))],
            body("/CMapName /Custom#2DH def").into_bytes(),
        );
        let info = proof180_font(proof186_parent(stream));
        assert!(info.embedded.is_some(), "escaped custom name refused");
        assert_eq!(info.width_of(0x42, None), 600.0);
    }

    #[test]
    fn proof191_homoglyph_predefined_cmap_names() {
        // Homoglyph spellings of a predefined/Identity
        // name (proof190 owed) claim the same
        // unverifiable table: Cyrillic/Greek/Armenian/
        // Cherokee lookalikes, accented Latin,
        // mathematical/circled/small-cap letterforms and
        // Roman numerals are identity confusion, not
        // custom names. A homoglyph spelling of a
        // genuinely custom name keeps.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        for name in [
            "Id\u{0435}ntity-H",
            "\u{0406}dentity-H",
            "\u{0399}dentity-V",
            "GB-EUC-\u{041d}",
            "GB-EUC-\u{0397}",
            "EUC-\u{029c}",
            "R\u{043e}m\u{0430}n",
            "Acme-R\u{043e}man",
            "R\u{0585}man",
            "H\u{03b1}nkaku",
            "\u{00cd}dentity-H",
            "Acme-R\u{00f3}man",
            "\u{00dc}niGB-UCS2-H",
            "\u{1d408}dentity-H",
            "\u{24be}dentity-H",
            "\u{026a}dentity-H",
            "\u{2160}dentity-H",
            "GB-EUC-\u{13bb}",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
        }
        for name in [
            "\u{0410}cme-Custom-H",
            "R\u{043e}mance-H",
            "Acme-Custom-\u{0397}",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof191_reversed_segment_predefined_cmap_names() {
        // A predefined/Identity name with its segments
        // reversed (proof190 owed) -- whole, behind or
        // before custom segments, or with the separators
        // omitted -- claims the same unverifiable table.
        // A custom name whose segments merely contain a
        // known segment and an -H segment apart keeps.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        for name in [
            "H-Identity",
            "V-Identity",
            "H-UCS2-UniGB",
            "V-UCS2-UniCNS",
            "H-EUC-GB",
            "6-Japan1-Adobe",
            "Acme-H-Identity",
            "H-Identity-Acme",
            "HIdentity",
            "HUCS2UniGB",
            "AcmeHIdentity",
            "Japan1-Adobe",
            "2-GB1-Adobe",
            // Segment rotations of a known name claim
            // the same table.
            "UCS2-H-UniGB",
            "Japan1-6-Adobe",
            // Pins: already refused on the base code, a
            // known name as a prefix segment.
            "H-Custom",
            "Custom-H-Acme",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
        }
        for name in ["EUC-Custom-H", "Acme-Custom-H"] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof191_confusable_predefined_cmap_names() {
        // Digit/letter confusables inside a predefined
        // or Identity name (1 for I, 0 for O, l for I,
        // 5 for S, 8 for B, rn for m, vv for w) claim
        // the same unverifiable table. The same
        // confusables inside a genuinely custom name, or
        // a longer segment containing a known word, keep:
        // digits that are part of a known name keep
        // their established reading either way.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        for name in [
            "Ident1ty-H",
            "1dentity-H",
            "ldentity-H",
            "R0man",
            "Acme-R0man",
            "Rornan",
            "Wp-5ymbol",
            "G8-EUC-H",
            "VVP-Symbol",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
        }
        for name in ["Cust0m-H", "R0mance-H", "Acme-Cust0m-H", "VVP-Custom-H"] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof191_homoglyph_writing_mode_suffix() {
        // A homoglyph -H/-V suffix is the writing-mode
        // claim it spells: it must agree with the WMode,
        // never be dropped as decoration. Agreeing
        // homoglyph suffixes keep (pins).
        let stream = |name: &str, wmode: i64| {
            Obj::Stream(
                vec![
                    proof180_kv("WMode", Obj::Int(wmode)),
                    proof180_kv("CMapName", Obj::Name(name.into())),
                ],
                format!(
                    "begincmap\n/CMapName /{name} def\n/WMode {wmode} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        for (name, wmode) in [
            ("Custom-\u{0397}", 1),
            ("Custom-\u{03bd}", 0),
            ("Custom-\u{029c}", 1),
            ("Custom-\u{1d65}", 0),
        ] {
            let info = proof180_font(proof186_parent(stream(name, wmode)));
            proof185_assert_poisoned(&info, &format!("{name} with WMode {wmode}"));
        }
        let info = proof180_font(proof186_parent(stream("Custom-\u{0397}", 0)));
        assert!(info.embedded.is_some(), "agreeing homoglyph -H refused");
        assert!(!info.vertical, "homoglyph -H read vertical");
        let info = proof180_font(proof186_parent(stream("Custom-\u{03bd}", 1)));
        assert!(info.embedded.is_some(), "agreeing homoglyph -V refused");
        assert!(info.vertical, "homoglyph -V with WMode 1 not vertical");
        assert_eq!(info.width_of(0x42, None), 600.0);
    }

    #[test]
    fn proof191_vertical_text_rise_axis() {
        // Text rise applies to the vertical coordinate
        // in text space regardless of the writing mode
        // (ISO 32000 9.3.7): in vertical writing a
        // positive Ts moves the glyph up the column,
        // never sideways, and horizontal scaling does
        // not scale it. Horizontal rise, the advance
        // (rise never moves the text matrix), and
        // leading (also the vertical coordinate
        // regardless of writing mode, 9.3.5) are pins.
        let bbox = |parent: Vec<(String, Obj)>, content: &str| -> (i32, i32, i32, i32) {
            let doc = PdfDocument {
                data: Vec::new(),
                xref: HashMap::new(),
                trailer: Vec::new(),
                pages: Vec::new(),
                objstm_cache: std::cell::RefCell::new(HashMap::new()),
                version: String::new(),
                optional_content: OptionalContentState::default(),
                oc_warnings: std::cell::RefCell::new(Vec::new()),
            };
            let resources = Obj::Dict(vec![proof180_kv(
                "Font",
                Obj::Dict(vec![proof180_kv("F1", Obj::Dict(parent))]),
            )]);
            let mut state = GState::new(Matrix::IDENTITY);
            let mut canvas = Canvas::new(200, 200);
            {
                let mut interp = Interp::new(&doc, &mut canvas);
                interp.run(content.as_bytes(), &resources, &mut state, 0, 0, false);
            }
            let mut box_ = (i32::MAX, i32::MAX, i32::MIN, i32::MIN);
            for (idx, pixel) in canvas.pixels.iter().enumerate() {
                if *pixel != 0xFF_FF_FFFF {
                    let x = (idx as u32 % canvas.w) as i32;
                    let y = (idx as u32 / canvas.w) as i32;
                    box_.0 = box_.0.min(x);
                    box_.1 = box_.1.min(y);
                    box_.2 = box_.2.max(x);
                    box_.3 = box_.3.max(y);
                }
            }
            assert!(box_.0 != i32::MAX, "nothing painted for {content}");
            box_
        };
        let vertical = || {
            proof185_set(
                proof185_parent_entries(),
                "Encoding",
                Some(Obj::Name("Identity-V".into())),
            )
        };
        let show = |tz: u32, rise: i32| {
            format!("0 g BT /F1 10 Tf {tz} Tz {rise} Ts 50 100 Td <0042> Tj ET")
        };
        let base = bbox(vertical(), &show(100, 0));
        let up = bbox(vertical(), &show(100, 10));
        let down = bbox(vertical(), &show(100, -10));
        assert_eq!(up.0, base.0, "vertical Ts moved glyph horizontally");
        assert!(
            (9..=11).contains(&(up.1 - base.1)),
            "positive vertical Ts did not move up: base {base:?} up {up:?}"
        );
        assert_eq!(down.0, base.0, "negative vertical Ts moved horizontally");
        assert!(
            (-11..=-9).contains(&(down.1 - base.1)),
            "negative vertical Ts did not move down: base {base:?} down {down:?}"
        );
        // Tz scales the horizontal coordinate only: the
        // vertical rise is unscaled at 50 Tz.
        let scaled = bbox(vertical(), &show(50, 10));
        assert!(
            (9..=11).contains(&(scaled.1 - base.1)),
            "vertical Ts scaled by Tz: base {base:?} scaled {scaled:?}"
        );
        // Horizontal pin: positive rise moves up only.
        let h_base = bbox(proof185_parent_entries(), &show(100, 0));
        let h_up = bbox(proof185_parent_entries(), &show(100, 10));
        assert_eq!(h_up.0, h_base.0, "horizontal Ts moved glyph sideways");
        assert!(
            (9..=11).contains(&(h_up.1 - h_base.1)),
            "positive horizontal Ts did not move up: {h_base:?} {h_up:?}"
        );
        // Leading pin: T* in vertical writing still
        // moves by the leading on the vertical
        // coordinate, never sideways into a new column.
        let lead = bbox(
            vertical(),
            "0 g BT /F1 10 Tf 12 TL 50 100 Td <0042> Tj T* <0042> Tj ET",
        );
        assert_eq!(lead.0, base.0, "vertical T* moved glyph horizontally");
        assert!(
            (-13..=-11).contains(&(lead.1 - base.1)),
            "vertical T* leading axis: base {base:?} lead {lead:?}"
        );
        // Advance pin: rise is a rendering offset only;
        // the text matrix after a vertical glyph is the
        // same with and without it.
        let advance = |rise: f32| -> (f32, f32) {
            let doc = PdfDocument {
                data: Vec::new(),
                xref: HashMap::new(),
                trailer: Vec::new(),
                pages: Vec::new(),
                objstm_cache: std::cell::RefCell::new(HashMap::new()),
                version: String::new(),
                optional_content: OptionalContentState::default(),
                oc_warnings: std::cell::RefCell::new(Vec::new()),
            };
            let resources = Obj::Dict(vec![proof180_kv(
                "Font",
                Obj::Dict(vec![proof180_kv("F1", Obj::Dict(vertical()))]),
            )]);
            let mut state = GState::new(Matrix::IDENTITY);
            state.font_name = "F1".into();
            state.font_size = 10.0;
            state.rise = rise;
            let mut canvas = Canvas::new(4, 4);
            let mut interp = Interp::new(&doc, &mut canvas);
            let mut tm = Matrix::IDENTITY;
            interp.show_text(&resources, &state, &[0x00, 0x42], &mut tm, false);
            (tm.0[4], tm.0[5])
        };
        assert_eq!(advance(10.0), advance(0.0), "vertical Ts moved advance");
    }

    #[test]
    fn proof192_mathematical_greek_predefined_cmap_names() {
        // Mathematical Greek letterforms (proof191 owed)
        // spell the Latin letter they look like, in every
        // mathematical style (bold, italic, sans-serif
        // bold/italic), as do the Greek symbol variants
        // (kappa/rho/beta/lunate-epsilon symbols) and
        // polytonic vowel forms: a predefined name so
        // spelled claims the same unverifiable table. A
        // mathematical-Greek spelling of a genuinely
        // custom name keeps.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        for name in [
            "\u{1d6b0}dentity-H",
            "Id\u{1d6c6}ntity-H",
            "Iden\u{1d6d5}ity-H",
            "R\u{1d6d0}m\u{1d6c2}n",
            "Ro\u{1d6b3}an",
            "Roma\u{1d6b4}",
            "\u{1d6ae}ankaku",
            "Hankak\u{1d6d6}",
            "Hankak\u{1d6cd}",
            "GB-EUC-\u{1d6ae}",
            "\u{1d6ac}UC-H",
            "UniGB-UCS2-\u{1d6ae}",
            "\u{1d6bc}niGB-UCS2-H",
            "\u{1d6da}p-Symbol",
            "E\u{1d6d8}t-RKSJ-H",
            // Italic and sans-serif mathematical styles.
            "\u{1d704}dentity-H",
            "GB-EUC-\u{1d75c}",
            "H\u{1d7aa}nkaku",
            // Greek symbol variants and polytonic forms.
            "Han\u{03f0}aku",
            "W\u{03f1}-Symbol",
            "Id\u{03f5}ntity-H",
            "G\u{03d0}-EUC-H",
            "H\u{1f00}nkaku",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
        }
        for name in [
            "\u{1d6a8}cme-Custom-H",
            "R\u{1d6d0}mance-H",
            "Acme-Custom-\u{1d6ae}",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof192_near_miss_predefined_cmap_names() {
        // A name one edit (insertion, deletion,
        // substitution or adjacent transposition) from a
        // known predefined/Identity name (proof191 owed)
        // is not a custom usable CMap: whole, as a
        // segment run behind custom segments, squashed,
        // or concatenated behind a prefix. Names two or
        // more edits away that existing pins keep --
        // Romance-H, Identityish-H, Unigbee-H,
        // EUC-Custom-H, Acme-Custom-H -- keep.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        for name in [
            // Deletion, insertion, substitution,
            // transposition from Identity-H / Roman.
            "Identty-H",
            "Idnetity-H",
            "Identoty-H",
            "Roamn",
            "Romn",
            "Romam",
            "Hankak",
            "Hankakku",
            "Katakna",
            "Wp-Symbo",
            // Near misses of family/table names.
            "UniGBB-UCS2-H",
            "UniJIS2005-UTF8-H",
            "GB-EUC-X",
            "EUC-X",
            "Adobe-Japn1-6",
            "Adobe-Japan2-6",
            // Segment run and squashed/concatenated forms.
            "Acme-Identty-H",
            "Acme-Roamn",
            "IdenttyH",
            "AcmeIdenttyH",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
        }
        for name in [
            "Acme-Custom-H",
            "Romance-H",
            "Acme-Romance-H",
            "Identityish-H",
            "Unigbee-H",
            "EUC-Custom-H",
            "Acme-H",
            "Identish-H",
            "Custom-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof192_segment_permutation_predefined_cmap_names() {
        // Any permutation of a predefined name's
        // segments (proof191 owed), not only reversal or
        // rotation -- whole, behind custom segments,
        // with a suffix variant, or squashed -- claims
        // the same unverifiable table. A custom name
        // whose segments are no permutation of a known
        // name keeps.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        for name in [
            "UCS2-UniGB-H",
            "GB-H-EUC",
            "EUC-GB-H",
            "H-GB-EUC",
            "UTF16-UniJIS2004-V",
            "Adobe-6-Japan1",
            "HW-UHC-KSCms-H",
            "Acme-UCS2-UniGB-H",
            "UCS2-UniGB-Hx",
            "UCS2-UniGB-H2",
            "UCS2UniGBH",
            "AcmeUCS2UniGBH",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
        }
        for name in ["Acme-Custom-H", "EUC-Custom-H", "Romance-H"] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof192_mathematical_greek_writing_mode_suffix() {
        // A mathematical-Greek -H/-V suffix (eta/nu) is
        // the writing-mode claim it spells: it must agree
        // with the WMode, never be dropped as decoration.
        // Agreeing suffixes keep.
        let stream = |name: &str, wmode: i64| {
            Obj::Stream(
                vec![
                    proof180_kv("WMode", Obj::Int(wmode)),
                    proof180_kv("CMapName", Obj::Name(name.into())),
                ],
                format!(
                    "begincmap\n/CMapName /{name} def\n/WMode {wmode} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        for (name, wmode) in [("Custom-\u{1d6ae}", 1), ("Custom-\u{1d7b6}", 0)] {
            let info = proof180_font(proof186_parent(stream(name, wmode)));
            proof185_assert_poisoned(&info, &format!("{name} with WMode {wmode}"));
        }
        let info = proof180_font(proof186_parent(stream("Custom-\u{1d6ae}", 0)));
        assert!(info.embedded.is_some(), "agreeing math-Greek -H refused");
        assert!(!info.vertical, "math-Greek -H read vertical");
        let info = proof180_font(proof186_parent(stream("Custom-\u{1d7b6}", 1)));
        assert!(info.embedded.is_some(), "agreeing math-Greek -V refused");
        assert!(info.vertical, "math-Greek -V with WMode 1 not vertical");
        assert_eq!(info.width_of(0x42, None), 600.0);
    }

    #[test]
    fn proof193_concatenated_substitution_end_edit_near_miss_cmap_names() {
        // A predefined name concatenated behind a prefix
        // with one substitution or end edit (proof192
        // owed: its concatenated scan took internal
        // deletions/insertions/transpositions only), or
        // the exact Identity/bare-Uni identity so
        // concatenated, claims the same unverifiable
        // table. Custom names the existing pins keep --
        // Identityish-H and its concatenated form,
        // Romance-H, Unigbee-H, Identish-H -- keep: the
        // near miss must end the segment/name, so a
        // longer custom word merely starting with a
        // known word is not a claim.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut escaped = Vec::new();
        for name in [
            // Substitution: internal, first and last.
            "AcmeIdentitxH",
            "AcmeXdentityH",
            "AcmeIdentityX",
            "AcmeUniGBUCS2X",
            "AcmeXniGBUCS2H",
            "AcmeHankakx",
            "AcmeXankaku",
            // End deletion: first and last character.
            "AcmeDentityH",
            "AcmeIdentity",
            "AcmeNiGBUCS2H",
            "AcmeUniGBUCS2",
            "AcmeAnkaku",
            "AcmeHankak",
            // Exact bare identities concatenated, a
            // concatenated near miss before a custom
            // segment, and a confusable substitution.
            "AcmeUniJIS2004",
            "AcmeUniGB",
            "AcmeIdentitxH-Custom",
            "AcmeIdent1txH",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name);
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in [
            "Identityish-H",
            "AcmeIdentityishH",
            "Acme-Identityish-H",
            "Romance-H",
            "Acme-Romance-H",
            "Unigbee-H",
            "Identish-H",
            "Acme-Custom-H",
            "EUC-Custom-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof193_five_plus_segment_permutation_predefined_cmap_names() {
        // A predefined name split into five or more
        // segments and permuted (proof192 owed: its
        // permutation runs capped at four segments),
        // including a suffix-variant segment and the
        // Adobe/Uni family shapes with an arbitrary
        // supplement/encoding, claims the same
        // unverifiable table. Custom multi-segment
        // names whose segments form no known name keep.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut escaped = Vec::new();
        for name in [
            "GB-2-Uni-UCS-H",
            "JIS2004-16-Uni-UTF-H",
            "EN-MS-B5-ET-H",
            "TY-ID-EN-TI-H",
            "BG-2-IN-CU-U-S-H",
            "Acme-Custom-GB-2-Uni-UCS-H",
            // Suffix-variant segments in the permutation.
            "X-GB-2-Uni-UCS-H",
            "2-GB-2-Uni-UCS-H",
            // Family shapes split and permuted, with an
            // arbitrary supplement/encoding.
            "6-1-Japan-Ado-Be",
            "GB-99-Uni-UTF-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name);
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in [
            "Acme-Custom-H",
            "EUC-Custom-H",
            "Romance-H",
            "Custom-Acme-Extra-Name-H",
            "Adobe-Custom-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof193_arbitrary_supplement_family_near_miss_cmap_names() {
        // A family base one edit away with an arbitrary
        // supplement/encoding (proof192 owed: its near
        // miss was measured to the listed names, so a
        // supplement past the listed ones escaped when
        // concatenated or permuted) claims the same
        // unverifiable table, squashed, behind a prefix,
        // or permuted. Custom names merely containing a
        // family word keep.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut escaped = Vec::new();
        for name in [
            "AdobeJapam1999",
            "AdobeJapan2999",
            "AdobeKorea2999",
            "AdobeCNS2999",
            "AdobeGB2999",
            "AdobeIdentitx0999",
            "AcmeAdobeJapam1999",
            "Japam1-999-Adobe",
            "Koream1-777-Adobe",
            "UniGBBUTF99H",
            "UniJIS20055UTF8H",
            "UniKSXUCS9V",
            "AcmeAdobeJapan2999",
            "UTF99-GBB-Uni-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name);
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in [
            "Unigbee-H",
            "Adobe-Custom-H",
            "Adobe-Custom-999",
            "Uni-Custom-H",
            "Acme-Custom-H",
            "Romance-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof194_split_permutation_past_caps_cmap_names() {
        // A predefined name split into more than eight
        // segments and permuted, or split/permuted past
        // 32 squashed characters by a long supplement /
        // suffix-digit segment (proof193 owed: its split
        // runs capped at eight segments and 32 squashed
        // characters), claims the same unverifiable
        // table. Custom multi-segment and many-segment
        // names whose pieces form no known name keep.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut refused: Vec<String> = [
            "HXY-Y-T-I-T-N-E-D-I",
            "A-N-A-K-9-A-T-A-K",
            "Acme-HXYY-Y-T-I-T-N-E-D-I",
            "6-1-F-T-U-B-G-I-N-UH",
            "X-HXYY-Y-T-I-T-N-E-D-I",
            "9-9-9-HXYY-Y-T-I-T-N-E-D-I",
            // Confusable split spelling (1 for I).
            "HXY-Y-T-1-T-N-E-D-1",
        ]
        .iter()
        .map(|name| name.to_string())
        .collect();
        refused.push(format!("{}-1-Japan-Ado-Be", "9".repeat(25)));
        refused.push(format!("GB-{}-Uni-UTF-H", "9".repeat(25)));
        refused.push(format!("{}-HXYY-Y-T-I-T-N-E-D-I", "9".repeat(25)));
        refused.push(format!("{}-HXYY-Y-T-I-T-N-E-D-I", vec!["9"; 20].join("-")));
        let mut escaped = Vec::new();
        for name in &refused {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name.clone());
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        let mut custom: Vec<String> = [
            "Acme-Custom-Extra-Name-H",
            "Custom-Alpha-Beta-Gamma-Delta-H",
            "Custom-Alpha-Beta-Gamma-Delta-H",
            "Romance-H",
            "Identityish-H",
        ]
        .iter()
        .map(|name| name.to_string())
        .collect();
        custom.push(format!("{}-H", vec!["Custom"; 50].join("-")));
        custom.push(format!("Custom-{}-Custom-H", vec!["9"; 100].join("-")));
        for name in &custom {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof194_squashed_family_scan_past_128_cmap_names() {
        // A squashed family near miss past 128 squashed
        // characters, behind a long prefix or with a
        // long supplement (proof193 owed: its squashed
        // family scan stopped at 128 characters), claims
        // the same unverifiable table. A long genuinely
        // custom name keeps.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let refused = [
            format!("{}AdobeJapan2999", "a".repeat(130)),
            format!("AdobeJapan2{}", "9".repeat(130)),
            format!("{}UniGBBUTF99H", "a".repeat(130)),
            format!("Acme{}AdobeJapam1999", "x".repeat(120)),
            format!("{}-AdobeJapan2999", "a".repeat(130)),
        ];
        let mut escaped = Vec::new();
        for name in &refused {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name.clone());
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        let custom = [
            format!("Custom-{}-H", "a".repeat(200)),
            format!("{}AdobeCustom999", "a".repeat(130)),
            "Unigbee-H".to_string(),
            "Adobe-Custom-999".to_string(),
        ];
        for name in &custom {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof194_split_permuted_family_near_miss_cmap_names() {
        // A family base one edit away, split into five
        // or more segments and permuted with an arbitrary
        // supplement/encoding, and a known name one edit
        // away so split and permuted (proof193 owed: its
        // split-permutation patterns spelled the exact
        // base/name only), claim the same unverifiable
        // table. Custom multi-segment names keep.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut refused: Vec<String> = [
            "999-1-Japam-Ado-Be",
            "H-99-UTF-GBB-Uni",
            "99-H-UTF-B-GB-Uni",
            "Acme-999-1-Japam-Ado-Be",
            "777-1-Koream-Ado-Be",
            "H-T-TIX-IDEN-T",
            "X-K-KA-HAN-K",
        ]
        .iter()
        .map(|name| name.to_string())
        .collect();
        refused.push(format!("{}-1-Japam-Ado-Be", "9".repeat(25)));
        let mut escaped = Vec::new();
        for name in &refused {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name.clone());
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in [
            "Adobe-Custom-H",
            "Custom-Acme-Extra-Name-H",
            "Unigbee-H",
            "Romance-H",
            "Identityish-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof194_concatenated_near_miss_further_tail_cmap_names() {
        // A predefined name concatenated behind a prefix
        // with one edit and a further tail -- a suffix
        // variant or a custom tail after a near miss
        // whose final character is intact, or a digit /
        // writing-mode tail after the exact bare
        // Identity/Uni identity (proof193 owed: its
        // concatenated near miss had to end the
        // segment/name) -- claims the same unverifiable
        // table. The Identityish/Romance/Unigbee pins
        // keep: a longer custom word merely starting
        // with a known word is not a claim.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut escaped = Vec::new();
        for name in [
            "AcmeIdentitxHCustom",
            "AcmeIdentitxH2",
            "AcmeIdentitxH99",
            "AcmeIdentitxHX",
            "AcmeIdentitxHX2",
            "AcmeXdentityHCustom",
            "AcmeHankakuuCustom",
            "AcmeXniGBUCS2HCustom",
            "AcmeIdentity2",
            "AcmeUniGB2",
            "AcmeUniGBH2",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name);
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in [
            "Identityish-H",
            "AcmeIdentityishH",
            "Romance-H",
            "Unigbee-H",
            "Identish-H",
            "Acme-Custom-H",
            "EUC-Custom-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof194_concatenated_family_near_miss_tail_cmap_names() {
        // A concatenated family near miss with a
        // non-supplement/encoding tail (proof193 owed:
        // its squashed family tail had to spell a
        // supplement or encoding, while the segment form
        // already refused any tail segment), an exact
        // long family base so tailed, and an exact short
        // Uni base with an arbitrary encoding, claim the
        // same unverifiable table. The Unigbee and
        // Adobe-Custom pins keep.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut escaped = Vec::new();
        for name in [
            "AdobeJapam1Custom",
            "AdobeJapan2Custom",
            "AcmeAdobeJapam1Custom",
            "AdobeKoream1Custom",
            "UniGBBCustom",
            "UniGBBCustomH",
            "UniGBBH",
            "AdobeJapan1Custom",
            "UniJIS2004Custom",
            "UniGBUTF99H",
            "UniGBJohab99H",
            "AcmeAdobeJapan16",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name);
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in [
            "Unigbee-H",
            "Adobe-Custom-999",
            "Adobe-Custom-H",
            "Uni-Custom-H",
            "Romance-H",
            "Identityish-H",
            "Acme-Custom-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof195_split_permutation_past_64_segments_cmap_names() {
        // A predefined name split and permuted with its
        // essential pieces spread past 64 segments by
        // supplement-digit segments (proof194 owed: its
        // split runs capped at 64 segments, so no window
        // held two essential pieces) claims the same
        // unverifiable table. Many-segment genuinely
        // custom names keep.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let digits = vec!["9"; 70].join("-");
        let refused = [
            format!("A-{digits}-D-{digits}-OBE-JAPAN-1"),
            format!("I-{digits}-D-{digits}-ENTITY-H"),
            format!("Uni-{digits}-GB-{digits}-UTF-16-H"),
            format!("HA-{digits}-NK-{digits}-AKU"),
        ];
        let mut escaped = Vec::new();
        for name in &refused {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name.clone());
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        let custom = [
            format!("Custom-{}-Custom-H", vec!["9"; 100].join("-")),
            format!("{}-H", vec!["Custom"; 50].join("-")),
            "Acme-Custom-Extra-Name-H".to_string(),
            "Identityish-H".to_string(),
        ];
        for name in &custom {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof195_interleaved_custom_segment_cmap_names() {
        // A predefined name with a custom segment
        // interleaved between its segments, or between
        // its split pieces -- including a long custom
        // segment taking the run past 20 letters
        // (proof194 owed) -- claims the same
        // unverifiable table. The EUC-Custom-H,
        // Uni-Custom-H and Adobe-Custom-H pins keep: no
        // distinctive known name is interleaved there.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut escaped = Vec::new();
        for name in [
            "Adobe-Custom-Japan1-6",
            "Japan1-Custom-Adobe-6",
            "HKSCS-Custom-B5-H",
            "GBK2K-Custom-H",
            "WP-Custom-Symbol",
            "I-D-Custom-E-N-T-I-T-Y-H",
            "GB-2-Custom-Uni-UCS-H",
            "I-D-Customcustomcustomcu-E-N-T-I-T-Y-H",
            "Symbol-Custom-WP",
            "B5-Custom-HKSCS-H",
            "H-Custom-GBK2K",
            "78MS-Custom-RKSJ-H",
            "Add-Custom-RKSJ-H",
            "H-A-Custom-N-K-A-K-U",
            "K-A-T-A-Custom-K-A-N-A",
            "R-O-Custom-M-A-N",
            "W-P-Custom-S-Y-M-B-O-L",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name);
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in [
            "EUC-Custom-H",
            "Uni-Custom-H",
            "Adobe-Custom-H",
            "Acme-Custom-H",
            "Custom-Acme-Extra-Name-H",
            "Identityish-H",
            "Unigbee-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof195_concatenated_final_substitution_tail_cmap_names() {
        // A concatenated near miss whose final character
        // is substituted, with a further word-length
        // tail (proof194 owed: its further-tail rule
        // took a suffix variant, or any tail only after
        // a near miss whose final character was intact),
        // claims the same unverifiable table. The
        // Identityish/Unigbee/Romance pins keep: their
        // near-miss reading's tail is a short word
        // continuation, not a further appended word.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut escaped = Vec::new();
        for name in [
            "AcmeHankakxCustom",
            "AcmeIdentityXCustom",
            "AcmeKatakanxCustom",
            "AcmeUniGBUCS2XCustom",
            "AcmeHankakxAcme",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name);
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in [
            "Identityish-H",
            "AcmeIdentityishH",
            "Unigbee-H",
            "Romance-H",
            "Acme-Custom-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof195_exact_bare_identity_uni_tail_cmap_names() {
        // The exact bare Identity / Uni identity
        // concatenated with a further word-length tail
        // in one segment (proof194 owed: its exact
        // concatenated rule took a suffix-variant tail
        // only) claims the same unverifiable table. The
        // Identityish/Unigbee pins keep (short word
        // continuations), as does segmented Uni-Custom-H:
        // the claim is the concatenated segment.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut escaped = Vec::new();
        for name in [
            "IdentityCustom-H",
            "AcmeIdentityCustom",
            "UniCustom-H",
            "UniJapanCustom",
            "UniGBCustom-H",
            "UniJISCustom",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name);
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in [
            "Identityish-H",
            "AcmeIdentityishH",
            "Unigbee-H",
            "Uni-Custom-H",
            "Romance-H",
            "Acme-Custom-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof195_short_uni_substitution_tail_cmap_names() {
        // A short Uni family base with one substitution
        // and a non-supplement/encoding word-length tail
        // (proof194 owed: its short-base non-supplement
        // rule took an insertion/deletion near miss
        // whose final character was intact, never a
        // substitution) claims the same unverifiable
        // table. The Uni-Custom-H pin keeps: its
        // substitution reading's tail is short, and the
        // segmented name claims no Uni table.
        let named = |name: &str| {
            Obj::Stream(
                vec![proof180_kv("CMapName", Obj::Name(name.into()))],
                format!(
                    "begincmap\n/CMapName /{name} def\n\
                     1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                     1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
                )
                .into_bytes(),
            )
        };
        let mut escaped = Vec::new();
        for name in [
            "UniGXCustom-H",
            "AcmeUniGXCustom",
            "UniJIXCustom",
            "UniCNXCustom",
            "UniKXCustom",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            if info.embedded.is_some() {
                escaped.push(name);
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in [
            "Uni-Custom-H",
            "Unigbee-H",
            "Identityish-H",
            "Adobe-Custom-H",
            "Acme-Custom-H",
        ] {
            let info = proof180_font(proof186_parent(named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    fn proof196_named(name: &str) -> Obj {
        Obj::Stream(
            vec![proof180_kv("CMapName", Obj::Name(name.into()))],
            format!(
                "begincmap\n/CMapName /{name} def\n\
                 1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
                 1 begincidchar\n<0042> 65\nendcidchar\nendcmap"
            )
            .into_bytes(),
        )
    }

    fn proof196_assert_refused(refused: &[&str], keep: &[&str]) {
        let mut escaped = Vec::new();
        for name in refused {
            let info = proof180_font(proof186_parent(proof196_named(name)));
            if info.embedded.is_some() {
                escaped.push(*name);
            } else {
                proof185_assert_poisoned(&info, &format!("stream claiming {name}"));
            }
        }
        assert!(escaped.is_empty(), "predefined names escaped: {escaped:?}");
        for name in keep {
            let info = proof180_font(proof186_parent(proof196_named(name)));
            assert!(info.embedded.is_some(), "custom {name} refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom {name} W");
        }
    }

    #[test]
    fn proof196_short_tail_final_substitution_exact_bare_cmap_names() {
        // A concatenated final-character-substitution
        // near miss with a two/three-character tail
        // (proof195 owed: its further-tail rule took a
        // word-length tail; a one-character tail is
        // already a suffix variant), and the exact bare
        // Identity/Uni identity with a four-character
        // tail (proof195 owed: its exact-tail rule took
        // five or more), claim the same unverifiable
        // table. The Identityish/Unigbee pins keep:
        // `ish`/`ishh` and `gbee` are the exact lenient
        // continuations those pins spell, not a further
        // appended tail.
        proof196_assert_refused(
            &[
                "AcmeHankakxAb",
                "AcmeHankakxAbc",
                "HankakxAb",
                "HankakxAbc",
                "AcmeWpSymboxAb",
                "IdentityAcme",
                "AcmeIdentityAcme",
                "UniAcme",
                "AcmeUniGBAcme",
            ],
            &[
                "Identityish-H",
                "AcmeIdentityishH",
                "Identityish",
                "Unigbee-H",
                "Uni-Custom-H",
                "Romance-H",
                "Community-H",
                "Acme-Custom-H",
            ],
        );
    }

    #[test]
    fn proof196_short_uni_substitution_tail_cmap_names() {
        // A short Uni family base with one substitution
        // and a tail of four characters or fewer
        // (proof195 owed: its squashed substitution
        // rule took a word-length tail, so the short
        // tail escaped whenever the bare-Uni tail rule
        // did not already reach it), in one segment,
        // claims the same unverifiable table. The
        // segmented Uni-Custom-H pin keeps (no segment
        // spells the substitution), as does Unigbee:
        // its substitution reading leaves one character
        // after an exact `unigb` plus the lenient `ee`
        // continuation.
        proof196_assert_refused(
            &[
                "UniGXA",
                "UniGXAb",
                "AcmeUniGXAbc",
                "AcmeUniGXAcme",
                "AcmeUniJIXAcme",
                "AcmeUniCNXAb",
                "AcmeUniKXAbc",
            ],
            &[
                "Uni-Custom-H",
                "Unigbee-H",
                "AcmeUniGBee",
                "Identityish-H",
                "Community-H",
                "Acme-Custom-H",
            ],
        );
    }

    #[test]
    fn proof196_prefixed_bare_uni_cmap_names() {
        // A bare Uni stem behind a prefix, concatenated
        // or as its own segment with a further tail
        // segment (proof195 owed: its exact bare-Uni
        // rule matched `uni` at a segment start only,
        // so a prefixed stem escaped), claims the same
        // unverifiable table. The Uni-Custom-H pin
        // keeps (no prefix segment), as does Community:
        // `uni` inside a longer word with a
        // two-character continuation is no family stem.
        proof196_assert_refused(
            &[
                "AcmeUniCustom",
                "AcmeUniAcme",
                "Foo-Uni-Extra-H",
                "Acme-Uni-Acme-H",
                "AcmeUni-Custom-H",
            ],
            &[
                "Uni-Custom-H",
                "Community-H",
                "Custom-Uni-H",
                "Acme-Uni-H",
                "Unigbee-H",
                "AcmeUniGBee",
                "Acme-Custom-H",
            ],
        );
    }

    #[test]
    fn proof196_two_interleaved_custom_split_cmap_names() {
        // A split predefined name with two custom
        // segments interleaved between its pieces
        // (proof195 owed: its split run skipped one
        // interleaved segment only), adjacent or
        // separated, permuted or not, claims the same
        // unverifiable table. Genuinely custom
        // multi-segment names keep.
        proof196_assert_refused(
            &[
                "K-A-Custom-T-A-Extra-K-A-N-A",
                "W-P-Custom-S-Y-Extra-M-B-O-L",
                "R-O-Custom-M-A-Extra-N",
                "NA-KA-Custom-TA-Extra-KA",
                "K-A-T-A-Custom-K-A-Extra-N-A",
            ],
            &[
                "Custom-Acme-Extra-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
                "Acme-Custom-H",
            ],
        );
    }

    #[test]
    fn proof196_interleaved_near_miss_segment_cmap_names() {
        // A distinctive predefined name with one
        // segment one edit away and a custom segment
        // interleaved between its segments (proof195
        // owed: its interleaved-segment rule matched
        // the known segments exactly), in any segment
        // order, claims the same unverifiable table.
        // The EUC/Uni/Adobe-Custom pins keep: no
        // distinctive known name is interleaved there,
        // exactly or one edit away.
        proof196_assert_refused(
            &[
                "GBK2X-Custom-H",
                "WP-Custom-Symbo",
                "Symbo-Custom-WP",
                "GBK2K-Custom-X",
                "Add-Custom-RKSX-H",
                "KSC-Custom-Johax-H",
                "B5-Custom-HKSCX-H",
            ],
            &[
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Adobe-Custom-H",
                "Adobe-Custom-999",
                "Acme-Custom-H",
                "Custom-Acme-Extra-Name-H",
                "Identityish-H",
                "Unigbee-H",
                "Community-H",
            ],
        );
    }

    #[test]
    fn proof196_four_piece_split_interleaved_cmap_names() {
        // A predefined name split into four pieces with
        // a custom segment interleaved between them
        // (proof195 owed: its split run took five or
        // more pieces, six segments with the interleaved
        // custom segment), and the adjacent shorter
        // split shapes -- three pieces, two pieces, and
        // a permuted near-miss split -- claim the same
        // unverifiable table. The EUC/Uni-Custom pins
        // keep: their remaining pieces spell no
        // distinctive name.
        proof196_assert_refused(
            &[
                "KA-TA-Custom-KA-NA",
                "KA-TA-Custom-KA-NX",
                "WP-SY-Custom-MB-OL",
                "GB-K2-Custom-K-X",
                "NA-KA-Custom-TA-KA",
                "AD-OB-Custom-E-JAPAN1",
                "KA-Custom-TAKANA",
                "KATA-Custom-KANA",
                "NX-KA-TA-KA",
                "KANX-KA-TA",
            ],
            &[
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Adobe-Custom-H",
                "Acme-Custom-Extra-H",
                "Custom-Acme-Name-H",
                "Identityish-H",
                "Unigbee-H",
                "Community-H",
            ],
        );
    }

    #[test]
    fn proof197_two_interleaved_short_custom_split_cmap_names() {
        // A split predefined name with two short
        // (two-letter) custom segments interleaved
        // between its pieces (proof196 owed: its
        // two-skip run took word-length skipped
        // segments only, so a repeated-letter pair
        // that no edit/suffix reading absorbs
        // escaped), adjacent or separated,
        // permuted or not, claims the same
        // unverifiable table. Genuinely custom
        // short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-NA",
                "NA-Xx-KA-Yy-TA-KA",
                "KA-Xx-Yy-TA-KA-NA",
                "K-A-X-T-A-Y-K-A-N-A",
                "W-P-Ab-S-Y-Cd-M-B-O-L",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Custom-Ab-Cd-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
            ],
        );
    }

    #[test]
    fn proof197_bare_identity_uni_three_char_tail_cmap_names() {
        // The exact bare Identity/Uni identity with a
        // three-character tail in one segment
        // (proof196 owed: its exact-tail rule took
        // four or more), bare or behind a prefix,
        // claims the same unverifiable table. The
        // Identityish/Unigbee pins keep: `ish` and
        // `gbee` are the exact lenient
        // continuations those pins spell (a
        // two-character bare tail is proof198).
        proof196_assert_refused(
            &[
                "IdentityAbc",
                "UniAbc",
                "AcmeIdentityAbc",
                "AcmeUniAbc",
                "UniGBAbc",
                "IdentityXyz-H",
                "UniAbc-H",
                "UniXyz",
                "AcmeUniXyz",
                "UniPqr-H",
            ],
            &[
                "Identityish-H",
                "Identityish",
                "Unigbee-H",
                "Uni-Custom-H",
                "Community-H",
                "Romance-H",
            ],
        );
    }

    #[test]
    fn proof197_prefixed_uni_two_three_char_tail_cmap_names() {
        // A prefixed Uni stem with a two/three-
        // character non-suffix tail (proof196 owed:
        // its prefixed bare-Uni rule took a
        // four-character tail, and a suffix-variant
        // tail only in one segment), concatenated or
        // at a segment start behind a prefix segment,
        // claims the same unverifiable table. The
        // Community/Unity pins keep: `ty` is the
        // exact lenient continuation those pins
        // spell.
        proof196_assert_refused(
            &[
                "AcmeUniAb",
                "Foo-UniAb-H",
                "Acme-UniAb",
                "Acme-UniAbc-H",
                "CustomUniXy",
            ],
            &[
                "Community-H",
                "Unity-H",
                "Opportunity-H",
                "Uni-Custom-H",
                "Custom-Uni-H",
                "Unigbee-H",
                "Acme-Custom-H",
            ],
        );
    }

    #[test]
    fn proof197_segmented_prefixed_uni_short_following_cmap_names() {
        // A bare Uni stem as its own segment behind a
        // prefix segment, with fewer than four
        // following characters (proof196 owed: its
        // segmented prefixed rule took four or more
        // following), claims the same unverifiable
        // table. A prefixed stem with only the
        // ordinary writing-mode tail keeps, as does
        // an unprefixed stem with a short following
        // segment.
        proof196_assert_refused(
            &[
                "Acme-Uni-Ab-H",
                "Acme-Uni-Abc",
                "Foo-Uni-A-H",
                "Acme-Uni-X-Y",
                "Foo-Uni-P-Q",
                "Acme-Uni-XY-Z",
                "Custom-Uni-Ab",
            ],
            &[
                "Uni-Custom-H",
                "Custom-Uni-H",
                "Acme-Uni-H",
                "Identityish-H",
                "Unigbee-H",
                "Community-H",
            ],
        );
    }

    #[test]
    fn proof197_split_short_uni_substitution_cmap_names() {
        // A short Uni family base with one
        // substitution, split across segments
        // (proof196 owed: its short-Uni substitution
        // rule took the substitution in one segment
        // only), with the tail in its own segment or
        // in the segment carrying the substituted
        // character, claims the same unverifiable
        // table. The Uni-Custom-H/Unigbee pins keep:
        // no split substitution is spelled there.
        proof196_assert_refused(
            &[
                "Uni-GX-Ab",
                "Uni-GXAb",
                "Acme-Uni-GX-Ab",
                "Acme-Uni-GXAb",
                "U-N-I-G-X-Ab",
                "Uni-G-X-Ab",
                "UniCN-X-Ab",
                "Uni-CN-XAb",
                "Uni-KX-Ab",
                "Uni-JIX-Ab",
                "Uni-GXAb-Custom-H",
            ],
            &[
                "Uni-Custom-H",
                "Unigbee-H",
                "Adobe-Custom-999",
                "EUC-Custom-H",
                "Identityish-H",
                "Community-H",
                "Acme-Custom-H",
            ],
        );
    }

    #[test]
    fn proof197_interleaved_two_edited_non_distinctive_cmap_names() {
        // A predefined name with two segments one
        // edit away and a custom segment interleaved
        // between its segments (proof196 owed: its
        // interleaved near-miss rule took one edited
        // segment), and a five-character
        // non-distinctive name so interleaved
        // (proof196 owed: its interleaved rule took
        // six or more squashed characters), claim
        // the same unverifiable table. The
        // EUC/Uni/Adobe-Custom pins keep, as do the
        // four-character KSC/78 interleavings: no
        // distinctive-enough name is interleaved
        // there.
        proof196_assert_refused(
            &[
                "GBK2X-Custom-X",
                "WQ-Custom-Symbo",
                "Symbo-Custom-WQ",
                "KSX-Custom-Johax-H",
                "Adobx-Custom-CNS2",
                "HKSCX-Custom-B5-X",
                "B5PC-Custom-H",
                "B5PC-Custom-X",
            ],
            &[
                "EUC-Custom-H",
                "KSC-Custom-H",
                "78-Custom-H",
                "Uni-Custom-H",
                "Adobe-Custom-H",
                "Adobe-Custom-999",
                "Acme-Custom-H",
                "Custom-Acme-Extra-Name-H",
                "Identityish-H",
                "Unigbee-H",
                "Community-H",
            ],
        );
    }

    #[test]
    fn proof197_many_segment_perf_bound_cmap_names() {
        // A hostile many-segment custom name is
        // checked in bounded time and keeps: the
        // segment-run scans must not be quadratic in
        // the segment count, and the split-run pair
        // enumeration must not fail a genuinely
        // custom short-segment name closed on its
        // budget alone.
        let started = std::time::Instant::now();
        let many_custom = format!("{}-H", vec!["Custom"; 2000].join("-"));
        let many_short = vec!["A"; 500].join("-");
        for name in [&many_custom, &many_short] {
            let info = proof180_font(proof186_parent(proof196_named(name)));
            assert!(info.embedded.is_some(), "custom many-segment name refused");
            assert_eq!(info.width_of(0x42, None), 600.0, "custom many-segment W");
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "many-segment check unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof198_bare_identity_uni_two_char_tail_cmap_names() {
        // The exact bare Identity/Uni identity with a
        // two-character tail in one segment (proof197
        // owed: its exact-tail rule took three or
        // more, so the `UniXy-H` shape kept), bare or
        // behind a prefix, claims the same
        // unverifiable table. The Identityish/Unigbee
        // pins keep, as do Community/Unity: `ty` is
        // the exact lenient continuation those pins
        // spell after a `uni` stem.
        proof196_assert_refused(
            &[
                "IdentityAb",
                "UniAb",
                "IdentityXy-H",
                "UniXy-H",
                "AcmeIdentityAb",
                "IdentityPq",
                "UniPq-H",
            ],
            &[
                "Identityish-H",
                "Identityish",
                "Unigbee-H",
                "Unity-H",
                "Community-H",
                "Uni-Custom-H",
                "Acme-Custom-H",
            ],
        );
    }

    #[test]
    fn proof198_segmented_prefixed_uni_one_following_cmap_names() {
        // A bare Uni stem as its own segment behind a
        // prefix segment, with a single following
        // character that is no writing-mode tail
        // (proof197 owed: its segmented prefixed rule
        // took two or more following characters),
        // claims the same unverifiable table. A
        // prefixed stem with only the ordinary
        // writing-mode tail keeps, as does the
        // unprefixed stem pin.
        proof196_assert_refused(
            &[
                "Acme-Uni-A",
                "Foo-Uni-X",
                "Custom-Uni-Q",
                "Acme-Uni-Z",
                "Acme-Uni-2",
            ],
            &[
                "Uni-Custom-H",
                "Custom-Uni-H",
                "Acme-Uni-H",
                "Identityish-H",
                "Unigbee-H",
                "Community-H",
            ],
        );
    }

    #[test]
    fn proof198_interleaved_edited_four_char_cmap_names() {
        // A four-character predefined name with one
        // segment one edit away and a custom segment
        // interleaved between its segments (proof197
        // owed: its interleaved rule took five or
        // more squashed characters), claims the same
        // unverifiable table. The exact
        // EUC/KSC/78-Custom pins keep: no edited
        // distinctive name is interleaved there.
        proof196_assert_refused(
            &[
                "EUX-Custom-H",
                "KSX-Custom-H",
                "EUC-Custom-X",
                "KSC-Custom-X",
                "EUX-Custom-V",
            ],
            &[
                "EUC-Custom-H",
                "KSC-Custom-H",
                "78-Custom-H",
                "Uni-Custom-H",
                "Adobe-Custom-H",
                "Acme-Custom-H",
                "Identityish-H",
            ],
        );
    }

    #[test]
    fn proof198_interleaved_three_edited_cmap_names() {
        // A predefined name with three segments one
        // edit away each and a custom segment
        // interleaved between its segments (proof197
        // owed: its interleaved rule took two edited
        // segments), claims the same unverifiable
        // table. The EUC/Uni/Adobe-Custom pins keep.
        proof196_assert_refused(
            &[
                "Adobx-Custom-Japan2-X",
                "Gbx-Custom-Eux-X",
                "Ksx-Custom-Johax-X",
                "Etex-Custom-B6-X",
            ],
            &[
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Adobe-Custom-H",
                "Adobe-Custom-999",
                "Acme-Custom-Extra-H",
                "Identityish-H",
                "Unigbee-H",
            ],
        );
    }

    #[test]
    fn proof198_three_interleaved_custom_split_cmap_names() {
        // A split predefined name with three custom
        // segments interleaved between its pieces
        // (proof197 owed: its split run skipped two
        // interleaved segments), short or one-letter,
        // adjacent or separated, claims the same
        // unverifiable table. Genuinely custom
        // short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-Zz-NA",
                "NA-Xx-KA-Yy-TA-Zz-KA",
                "KA-X-TA-Y-KA-Z-NA",
                "W-P-Ab-S-Y-Cd-M-Ef-B-O-L",
                "KA-Xx-Yy-TA-Zz-KA-NA",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Custom-Ab-Cd-Ef-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
            ],
        );
    }

    #[test]
    fn proof198_split_uni_substitution_long_tail_prefix_cmap_names() {
        // A short Uni family base with one
        // substitution, split across segments, with
        // more than four tail characters in the
        // segment carrying the substituted character
        // (proof197 owed: its split rule took one to
        // four), or with the substitution in the
        // `uni` prefix behind a concatenated prefix
        // and its tail in a following segment, or no
        // tail segment at all, claims the same
        // unverifiable table. The Uni-Custom-H /
        // Unigbee pins keep: no split substitution
        // is spelled there.
        proof196_assert_refused(
            &[
                "Uni-GXCustom-H",
                "Uni-GXAbcde",
                "Acme-Uni-GXCustom",
                "Uni-CN-XCustom",
                "U-N-I-G-XCustom-H",
                "AcmeUmi-GB-Ab",
                "AcmeXni-GB-Ab",
                "FooUxi-KS-Ab",
                "Acme-Uni-GX",
            ],
            &[
                "Uni-Custom-H",
                "Unigbee-H",
                "Adobe-Custom-999",
                "EUC-Custom-H",
                "Identityish-H",
                "Community-H",
                "Acme-Custom-H",
            ],
        );
    }

    #[test]
    fn proof198_many_distinct_segment_perf_bound_cmap_names() {
        // A hostile many-distinct-segment custom name
        // is checked in bounded time and keeps: the
        // segment-run scans must not be quadratic (or
        // worse) in the segment count when no segment
        // repeats, so the memoisation caches cannot
        // collapse the work, and the split-run skip
        // enumeration must not fail a genuinely
        // custom name closed on its budget alone.
        // The digits avoid the confusable spellings
        // and the segments carry no `l`/`rn`/`vv`/`cl`,
        // so no confusable variant multiplies the
        // check either.
        let started = std::time::Instant::now();
        let many_distinct = (0..4000)
            .map(|i| {
                let mut segment = String::from("a");
                let mut rest = i;
                loop {
                    segment.push(['2', '3', '4', '6', '7', '9'][rest % 6]);
                    rest /= 6;
                    if rest == 0 {
                        break;
                    }
                }
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let info = proof180_font(proof186_parent(proof196_named(&many_distinct)));
        assert!(
            info.embedded.is_some(),
            "custom many-distinct-segment name refused"
        );
        assert_eq!(
            info.width_of(0x42, None),
            600.0,
            "custom many-distinct-segment W"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "many-distinct-segment check unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof199_interleaved_edited_three_char_cmap_names() {
        // A three-character predefined name (`78-h` /
        // `78-v`) with a segment one edit away and a
        // custom segment interleaved between its
        // segments (proof198 owed: its interleaved
        // rule took four or more squashed characters),
        // in any segment order, claims the same
        // unverifiable table. The exact
        // `78-Custom-H` pin keeps, as do genuinely
        // custom short names whose segments are no
        // one-edit reading of `78`/`h`/`v`: the edit
        // is the distinction, exactly as for the
        // four-character `EUC-Custom-H` pin.
        proof196_assert_refused(
            &[
                "79-Custom-H",
                "78-Custom-X",
                "79-Custom-X",
                "X8-Custom-H",
                "87-Custom-H",
                "7-Custom-H",
                "788-Custom-H",
                "X-Custom-78",
                "78-Custom-Y",
                "77-Custom-H",
                "78-Custom-Z",
                "7A-Custom-H",
                "78-Extra-X",
                "79-Extra-H",
                "79-Custom-Custom-H",
                "X-Extra-78",
                "78-Extra-Y",
            ],
            &[
                "78-Custom-H",
                "78-Extra-H",
                "Ab-Custom-H",
                "12-Custom-H",
                "X-Custom-H",
                "EUC-Custom-H",
                "KSC-Custom-H",
                "Acme-Custom-H",
                "Identityish-H",
            ],
        );
    }

    #[test]
    fn proof199_four_interleaved_custom_split_cmap_names() {
        // A split predefined name with four custom
        // segments interleaved between its pieces
        // (proof198 owed: its split run skipped three
        // interleaved segments), adjacent or separated,
        // permuted
        // or with a piece one edit away, claims the
        // same unverifiable table. Genuinely custom
        // short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-Zz-Ww-NA",
                "NA-Xx-KA-Yy-TA-Zz-Ww-KA",
                "KA-Xx-Yy-TA-Zz-KA-Ww-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-NX",
                "KA-Xx-TA-Yy-Zz-KA-Ww-NA",
                "NA-Ww-KA-Zz-TA-Yy-Xx-KA",
                "KA-Qq-TA-Rr-KA-Ss-Tt-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-NB",
                "KB-Xx-TA-Yy-KA-Zz-Ww-NA",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Custom-Ab-Cd-Ef-Gh-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
                "78-Custom-H",
            ],
        );
    }

    #[test]
    fn proof199_confusable_many_distinct_segment_perf_bound_cmap_names() {
        // A hostile many-distinct-segment custom name
        // whose segments carry every confusable
        // spelling at once -- `l`, `0` and `rn`, so
        // all seven confusable variants differ from
        // the name as written and from each other --
        // is checked in bounded time and keeps: the
        // variant checks must not multiply the
        // segment scans past the bound, and no
        // variant may fail a genuinely custom name
        // closed on its budget alone. The encoding
        // digits avoid the confusable spellings, so
        // no segment repeats in any variant either
        // and the memoisation caches cannot collapse
        // the work (proof198 owed: its perf seed
        // avoided the confusables entirely).
        let started = std::time::Instant::now();
        let many_distinct = (0..4000)
            .map(|i| {
                let mut segment = String::from("l0rn");
                let mut rest = i;
                loop {
                    segment.push(['2', '3', '4', '6', '7', '9'][rest % 6]);
                    rest /= 6;
                    if rest == 0 {
                        break;
                    }
                }
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let info = proof180_font(proof186_parent(proof196_named(&many_distinct)));
        assert!(
            info.embedded.is_some(),
            "custom confusable many-distinct-segment name refused"
        );
        assert_eq!(
            info.width_of(0x42, None),
            600.0,
            "custom confusable many-distinct-segment W"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "confusable many-distinct-segment check unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof200_five_interleaved_custom_split_cmap_names() {
        // A split predefined name with five custom
        // segments interleaved between its pieces
        // (proof199 owed: its split run skipped four
        // interleaved segments), adjacent or separated,
        // permuted or with a piece one edit away, claims
        // the same unverifiable table. Genuinely custom
        // short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-NA",
                "NA-Xx-KA-Yy-TA-Zz-Ww-Uu-KA",
                "KA-Xx-Yy-TA-Zz-KA-Ww-Uu-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-NX",
                "KB-Xx-TA-Yy-KA-Zz-Ww-Uu-NA",
                "KA-Qq-TA-Rr-KA-Ss-Tt-Uu-NA",
                "NA-Uu-KA-Tt-TA-Ss-KA-Rr-Qq-KA",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Custom-Ab-Cd-Ef-Gh-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
                "78-Custom-H",
            ],
        );
    }

    #[test]
    fn proof200_confusable_pair_interleaved_cmap_names() {
        // A confusable pair inside an edited segment of
        // an interleaved three-character name
        // (`7cl-custom-h`, `78-custom-vv`) already
        // refuses on the whole-name confusable variants
        // (proof199 owed seed, checked first). The
        // genuine escape is the mixed reading: one
        // edited segment spells its pair literally
        // (`83vv`, one edit from `83pv`, whose `vv`/`w`
        // reading is two edits away) while another
        // edited segment only matches under its pair
        // reading (`rkscl`/`rksvv`/`rksrn`, reading
        // `rksd`/`rksw`/`rksm`, one edit from `rksj`),
        // so no single whole-name variant -- pairs read
        // everywhere or nowhere -- spells the
        // interleaved `83pv-rksj-h` claim. Confusable
        // readings are per segment, so the mixed
        // spelling claims the same table. The exact
        // `78-Custom-H` / `EUC-Custom-H` pins keep: an
        // exactly spelled known segment is never
        // rewritten by a confusable reading.
        proof196_assert_refused(
            &[
                "7cl-Custom-H",
                "Cl8-Custom-H",
                "78-Custom-Cl",
                "78-Custom-Vv",
                "78-Custom-Rn",
                "83vv-Custom-Rkscl-H",
                "90vv-Custom-Rkscl-H",
                "83vv-Extra-Rkscl-H",
                "83vv-Custom-Custom-Rkscl-H",
                "83vv-Rkscl-Custom-H",
                "83vv-Custom-Rkscl-V",
                "83vv-Custom-Rksvv-H",
                "83vv-Custom-Rksrn-H",
                "90vv-Custom-Rksvv-H",
                "Rkscl-Custom-83vv-H",
            ],
            &[
                "78-Custom-H",
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Acme-Custom-H",
                "Identityish-H",
                "Ab-Custom-H",
                "12-Custom-H",
            ],
        );
    }

    #[test]
    fn proof200_vv_cl_confusable_many_distinct_segment_perf_bound_cmap_names() {
        // A hostile many-distinct-segment custom name
        // whose segments carry both letter-pair
        // confusables at once -- `vv` and `cl`, so the
        // pair reading (`wd`), the `l`/`I` reading
        // (`vvci`) and the name as written all differ
        // -- is checked in bounded time and keeps
        // (proof199 owed: its perf seed carried
        // `l`/`0`/`rn`, not the `vv`/`cl` pairs). The
        // encoding digits avoid the confusable
        // spellings, so no segment repeats in any
        // variant either and the memoisation caches
        // cannot collapse the work.
        let started = std::time::Instant::now();
        let many_distinct = (0..4000)
            .map(|i| {
                let mut segment = String::from("vvcl");
                let mut rest = i;
                loop {
                    segment.push(['2', '3', '4', '6', '7', '9'][rest % 6]);
                    rest /= 6;
                    if rest == 0 {
                        break;
                    }
                }
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let info = proof180_font(proof186_parent(proof196_named(&many_distinct)));
        assert!(
            info.embedded.is_some(),
            "custom vv/cl confusable many-distinct-segment name refused"
        );
        assert_eq!(
            info.width_of(0x42, None),
            600.0,
            "custom vv/cl confusable many-distinct-segment W"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "vv/cl confusable many-distinct-segment check unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof201_six_interleaved_custom_split_cmap_names() {
        // A split predefined name with six custom
        // segments interleaved between its pieces
        // (proof200 owed: its split run skipped five
        // interleaved segments), adjacent or separated,
        // permuted or with a piece one edit away, claims
        // the same unverifiable table. Genuinely custom
        // short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-NA",
                "NA-Xx-KA-Yy-TA-Zz-Ww-Uu-Qq-KA",
                "KA-Xx-Yy-TA-Zz-KA-Ww-Uu-Qq-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-NX",
                "KB-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-NA",
                "KA-Qq-TA-Rr-KA-Ss-Tt-Uu-Pp-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-NB",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Ab-Cd-Ef-Gh-Ij-Kl-H",
                "Custom-Ab-Cd-Ef-Gh-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
                "78-Custom-H",
            ],
        );
    }

    #[test]
    fn proof201_mixed_confusable_single_segment_cmap_names() {
        // Mixed confusable readings within a single
        // segment (proof200 owed: its mixed readings
        // were across interleaved segments, each
        // segment still read under one flag
        // combination): one occurrence in the segment
        // spells literally while another occurrence
        // of the same flag class only matches under
        // its confusable reading, so no uniform
        // reading of the segment is within one edit
        // of the known segment it claims. `85pcx`
        // reads `b5pcx` (8 read as b, 5 literal, one
        // edit from `b5pc`); the uniform digit
        // reading `bspcx` and the literal spelling
        // are each two edits away. `90rn5x` reads
        // `90msx` (0 literal, rn read as m, 5 read
        // as s), and `78rn5x` reads `78msx` (8
        // literal, rn/5 read as m/s).
        // The exact `78-Custom-H` / `EUC-Custom-H`
        // pins keep: an exactly spelled known
        // segment is never rewritten.
        proof196_assert_refused(
            &[
                "85pcx-Custom-H",
                "85pcx-Extra-H",
                "90rn5x-Custom-Rksj-H",
                "90rn5x-Extra-Rksj-H",
                "78rn5x-Custom-Rksj-H",
            ],
            &[
                "78-Custom-H",
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Acme-Custom-H",
                "Identityish-H",
                "Vvcl-Custom-H",
                "Cl-Custom-H",
                "Ab-Custom-H",
            ],
        );
    }

    #[test]
    fn proof201_mixed_confusable_split_permuted_near_miss_cmap_names() {
        // Mixed confusable readings in the split,
        // permuted and near-miss checks (proof200
        // owed: its per-segment readings reached the
        // interleaved check only; the other checks
        // saw only whole-name flag variants, which
        // read every segment under one flag
        // combination). Permuted: `rksj-78rn5x-h`
        // is `78ms-rksj-h` permuted under the mixed
        // reading `78msx` (8 literal, rn/5 read as
        // m/s), one edit from the known name; every
        // uniform variant is two edits away. Split:
        // `90-rn5x-5j-rk-h` pieces spell
        // `90ms-rksj-h` split and permuted under the
        // mixed reading (90 literal, rn5x read as
        // msx, 5j read as sj), one edit from the
        // known name, with a custom segment
        // interleaved too; the uniform digit/pair
        // variant corrupts the 0 as well, two edits
        // away. Near miss: `90rn5-rksj-x` reads
        // `90ms-rksj-x`, one edit from
        // `90ms-rksj-h`; `85pcx-h` reads `b5pcx-h`;
        // the squashed single segments
        // `90rn5rksjx` / `85pcxh` read one edit from
        // the squashed known names. The exact pins
        // keep.
        proof196_assert_refused(
            &[
                "Rksj-78rn5x-H",
                "90-Rn5x-5j-Rk-H",
                "90-Rn5x-Qq-5j-Rk-H",
                "90rn5-Rksj-X",
                "85pcx-H",
                "Custom-85pcx-H",
                "90rn5rksjx",
                "85pcxh",
            ],
            &[
                "78-Custom-H",
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Acme-Custom-H",
                "Identityish-H",
                "Vvcl-Custom-H",
                "Ab-Cd-Ef-Gh-H",
            ],
        );
    }

    #[test]
    fn proof201_mask_covering_many_distinct_segment_perf_bound_cmap_names() {
        // A hostile many-distinct-segment custom name
        // whose segments cover the split window mask
        // (proof200 owed: its perf seed's segments
        // repeated one letter, so the window-mask
        // gate pruned the skip enumeration whole;
        // here every wide window's letters cover
        // the `adobe-japan1` family mask missing
        // only its digit, so the
        // window gate passes and the six-skip
        // enumeration actually runs) is checked in
        // bounded time and keeps: the widening to
        // six skips stays bounded by the count
        // gates and the evaluation budget, and no
        // window fails a genuinely custom name
        // closed on enumeration alone. The encoding
        // digits avoid the confusable spellings, so
        // no segment repeats and the memoisation
        // caches cannot collapse the work.
        let started = std::time::Instant::now();
        let cycle = ['a', 'd', 'o', 'b', 'e', 'j', 'p', 'n'];
        let many_distinct = (0..4000)
            .map(|i| {
                let mut segment: String = (0..4).map(|offset| cycle[(i + offset) % 8]).collect();
                let mut rest = i;
                loop {
                    segment.push(['2', '3', '4', '6', '7', '9'][rest % 6]);
                    rest /= 6;
                    if rest == 0 {
                        break;
                    }
                }
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let info = proof180_font(proof186_parent(proof196_named(&many_distinct)));
        assert!(
            info.embedded.is_some(),
            "custom mask-covering many-distinct-segment name refused"
        );
        assert_eq!(
            info.width_of(0x42, None),
            600.0,
            "custom mask-covering many-distinct-segment W"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "mask-covering many-distinct-segment check unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof202_seven_interleaved_custom_split_cmap_names() {
        // A split predefined name with seven custom
        // segments interleaved between its pieces
        // (proof201 owed: its split run skipped six
        // interleaved segments), adjacent or separated,
        // permuted or with a piece one edit away, claims
        // the same unverifiable table, as does a mixed
        // confusable split claim so interleaved.
        // Genuinely custom short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-NA",
                "NA-Xx-KA-Yy-TA-Zz-Ww-Uu-Qq-Pp-KA",
                "KA-Xx-Yy-TA-Zz-KA-Ww-Uu-Qq-Pp-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-NX",
                "KB-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-NA",
                "KA-Qq-TA-Rr-KA-Ss-Tt-Uu-Pp-Oo-NA",
                "90-Xx-Rn5x-Yy-5j-Zz-Rk-Ww-Uu-Qq-Pp-H",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Ab-Cd-Ef-Gh-Ij-Kl-Mn-H",
                "Custom-Ab-Cd-Ef-Gh-Ij-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
                "78-Custom-H",
            ],
        );
    }

    #[test]
    fn proof202_mixed_confusable_past_variant_cap_cmap_names() {
        // A mixed confusable claim whose claim-like
        // decoy segments multiply the mixed-variant
        // product past the enumeration cap (proof201
        // owed: past the cap only the uniform variants
        // were checked, so the mixed claim escaped).
        // Spread decoys are checked by windowed mixed
        // enumeration; a dense cluster of claim-like
        // segments past the cap fails closed. Spread
        // decoys with no claim keep, as do the exact
        // pins.
        let spread = vec!["Custom"; 25].join("-");
        let decoys = vec!["L0"; 4].join("-");
        let refused = [
            format!("{decoys}-{spread}-90-Rn5x-5j-Rk-H"),
            format!("{}-90-Rn5x-5j-Rk-H", vec!["L0"; 5].join("-")),
            format!("{decoys}-{spread}-Rksj-78rn5x-H"),
        ];
        let keep = [
            format!("{decoys}-{spread}-{decoys}"),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
            "Uni-Custom-H".to_string(),
            "Acme-Custom-H".to_string(),
            "Identityish-H".to_string(),
        ];
        proof196_assert_refused(
            &refused.iter().map(String::as_str).collect::<Vec<_>>(),
            &keep.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn proof202_mixed_confusable_long_many_occurrence_segment_cmap_names() {
        // Mixed confusable spellings in a segment past
        // 24 characters, past 32 characters, or with
        // more than six confusable occurrences
        // (proof201 owed: such a segment kept only its
        // eight flag readings, and a reading past 32
        // characters was never useful, so the mixed
        // spelling `90rn5x` reading `90msx`, one edit
        // from the `90ms` segment, inside a longer
        // segment escaped: every uniform flag reading
        // is two edits from the claim). A segment past
        // the readings budget fails closed. Long or
        // many-occurrence custom segments with no claim
        // keep, as do the exact pins.
        proof196_assert_refused(
            &[
                "Acmecustomextraacme90rn5x-Rksj-H",
                "Acmecustomextraacmecustomextra90rn5x-Rksj-H",
                "11111190rn5x-Rksj-H",
                "L1111190rn5x-Rksj-H",
                "1111111111111-Custom-H",
            ],
            &[
                "Acmecustomlongsegmentname",
                "L0l0l0l0custom",
                "111111111111-Custom-H",
                "78-Custom-H",
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Acme-Custom-H",
                "Identityish-H",
            ],
        );
    }

    #[test]
    fn proof202_mask_covering_confusable_many_distinct_segment_perf_bound_cmap_names() {
        // A hostile mask-covering many-distinct-segment
        // custom name (proof201 perf seed) whose
        // segments also carry confusable spellings
        // (`l` and `0`, so every confusable variant
        // differs and per-segment readings multiply)
        // is checked in bounded time and keeps at the
        // seven-skip widening: the window-mask gate,
        // count gates and evaluation budget stay
        // bounded, and no window or variant fails a
        // genuinely custom name closed on enumeration
        // alone. The encoding digits avoid the
        // confusable spellings, so no segment repeats
        // and the memoisation caches cannot collapse
        // the work.
        let started = std::time::Instant::now();
        let cycle = ['a', 'd', 'o', 'b', 'e', 'j', 'p', 'n'];
        let many_distinct = (0..4000)
            .map(|i| {
                let mut segment: String = (0..4).map(|offset| cycle[(i + offset) % 8]).collect();
                segment.push_str("l0");
                let mut rest = i;
                loop {
                    segment.push(['2', '3', '4', '6', '7', '9'][rest % 6]);
                    rest /= 6;
                    if rest == 0 {
                        break;
                    }
                }
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let info = proof180_font(proof186_parent(proof196_named(&many_distinct)));
        assert!(
            info.embedded.is_some(),
            "custom mask-covering confusable many-distinct-segment name refused"
        );
        assert_eq!(
            info.width_of(0x42, None),
            600.0,
            "custom mask-covering confusable many-distinct-segment W"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "mask-covering confusable many-distinct-segment check unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof203_eight_interleaved_custom_split_cmap_names() {
        // A split predefined name with eight custom
        // segments interleaved between its pieces
        // (proof202 owed: its split run skipped seven
        // interleaved segments), adjacent or separated,
        // permuted or with a piece one edit away, claims
        // the same unverifiable table, as does a mixed
        // confusable split claim so interleaved.
        // Genuinely custom short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-NA",
                "NA-Xx-KA-Yy-TA-Zz-Ww-Uu-Qq-Pp-Oo-KA",
                "KA-Xx-Yy-TA-Zz-KA-Ww-Uu-Qq-Pp-Oo-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-NX",
                "KB-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-NA",
                "KA-Qq-TA-Rr-KA-Ss-Tt-Uu-Pp-Oo-Nn-NA",
                "90-Xx-Rn5x-Yy-5j-Zz-Rk-Ww-Uu-Qq-Pp-Oo-H",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Ab-Cd-Ef-Gh-Ij-Kl-Mn-Op-H",
                "Custom-Ab-Cd-Ef-Gh-Ij-Kl-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
                "78-Custom-H",
            ],
        );
    }

    #[test]
    fn proof203_mixed_confusable_claim_span_past_twenty_segments_cmap_names() {
        // A mixed confusable split claim whose two
        // mixed-reading pieces sit more than twenty
        // segments apart -- eight interleaved custom
        // segments and a run of supplement digit
        // segments between them, which the split check
        // absorbs however many there are -- with
        // claim-like decoys spread before it multiplying
        // the mixed-variant product past the enumeration
        // cap (proof202 owed: its windowed mixed
        // enumeration substituted only windows of at
        // most twenty segments, so no window spelled
        // both mixed readings at once and the claim
        // escaped; either reading alone is two edits
        // from the known name, as is every uniform
        // variant). Spread decoys with no claim keep, as
        // do the exact pins.
        let spread = vec!["Custom"; 6].join("-");
        let decoys = format!("L0-{spread}-L0-{spread}-L0-{spread}-L0-{spread}");
        let digits = vec!["2"; 18].join("-");
        let claim = format!("90-Xx-Rn5x-Yy-{digits}-Zz-5j-Ww-Uu-Qq-Pp-Oo-Rk-H");
        let refused = [format!("{decoys}-{claim}"), claim.clone()];
        let keep = [
            format!("{decoys}-{}", vec!["Custom"; 25].join("-")),
            vec!["Custom"; 40].join("-"),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
            "Acme-Custom-H".to_string(),
            "Identityish-H".to_string(),
        ];
        proof196_assert_refused(
            &refused.iter().map(String::as_str).collect::<Vec<_>>(),
            &keep.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn proof203_segment_past_readings_budget_dense_custom_cmap_names() {
        // A segment past the confusable readings budget
        // fails closed (proof202 owed seed): more than
        // twelve confusable occurrences, a dense custom
        // segment of `l`/`0` or `cl` spellings with no
        // claim in it, or a long segment whose readings
        // times its length pass the work product. A
        // segment just inside the budget keeps, as do
        // the exact pins.
        proof196_assert_refused(
            &[
                "1111111111111-Custom-H",
                "L0l0l0l0l0l0l0-Custom-H",
                "Clclclclclclcl-Custom-H",
                "Acmecustomextraacmecustomextraacmecustomextraacmecustomextraacme111111111111-Custom-H",
                "90rn5x111111111111-Rksj-H",
            ],
            &[
                "111111111111-Custom-H",
                "L0l0l0l0l0l0-Custom-H",
                "Acmecustomextraacmecustomextraacmecustomextraacmecustomextraacme11111111111-Custom-H",
                "78-Custom-H",
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Acme-Custom-H",
                "Identityish-H",
            ],
        );
    }

    #[test]
    fn proof203_mid_segment_claim_piece_custom_tail_cmap_names() {
        // A claim piece buried mid-segment with a custom
        // tail after it in the same segment, the
        // remaining claim segments following it
        // (proof202 owed: a segment-final piece was
        // counted, a mid-segment piece was not, so the
        // mixed reading carrying it was never
        // enumerated and the claim escaped; the literal
        // spelling escaped too, no check matching a
        // known segment inside a longer segment). The
        // piece spelled literally, under a mixed
        // confusable reading, or with a custom prefix
        // before it claims the same table. The
        // Identityish and Symbolic-Wp pins keep: `ish`
        // and `ic` are the exact lenient continuations
        // those pins spell, not a custom tail, and the
        // exact pins keep.
        proof196_assert_refused(
            &[
                "90mscustom-Rksj-H",
                "90rn5custom-Rksj-H",
                "Acme90mscustom-Rksj-H",
                "Acme90rn5custom-Rksj-H",
                "90msrksjcustom-H",
                "90rn5rksjcustom-H",
                "AcmeAdobejapam1custom-H",
                "AcmeAd0bejapam1custom-H",
                "Acme90msx-Rksj-H",
                "Acme90rn5x-Rksj-H",
                "Acme90ms-Rksjcustom-H",
                "Acme90rn5-Rksjcustom-H",
                "B5pccustom-H",
                "85pcxcustom-H",
                "Acme78mscustom-Rksj-H",
                "Acme78rn5custom-Rksj-H",
            ],
            &[
                "Identityish-H",
                "AcmeIdentityish-H",
                "Symbolic-Wp",
                "78-Custom-H",
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Acme-Custom-H",
                "Romance-H",
            ],
        );
    }

    #[test]
    fn proof203_mask_covering_confusable_many_distinct_segment_perf_bound_cmap_names() {
        // A hostile mask-covering confusable
        // many-distinct-segment custom name (proof202
        // perf seed) is checked in bounded time and
        // keeps at the eight-skip widening and the
        // widened mixed-enumeration window: the
        // window-mask gate, count gates and evaluation
        // budget stay bounded, and no window or variant
        // fails a genuinely custom name closed on
        // enumeration alone. The encoding digits avoid
        // the confusable spellings, so no segment
        // repeats and the memoisation caches cannot
        // collapse the work.
        let started = std::time::Instant::now();
        let cycle = ['a', 'd', 'o', 'b', 'e', 'j', 'p', 'n'];
        let many_distinct = (0..4000)
            .map(|i| {
                let mut segment: String = (0..4).map(|offset| cycle[(i + offset) % 8]).collect();
                segment.push_str("l0");
                let mut rest = i;
                loop {
                    segment.push(['2', '3', '4', '6', '7', '9'][rest % 6]);
                    rest /= 6;
                    if rest == 0 {
                        break;
                    }
                }
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let info = proof180_font(proof186_parent(proof196_named(&many_distinct)));
        assert!(
            info.embedded.is_some(),
            "custom mask-covering confusable many-distinct-segment name refused"
        );
        assert_eq!(
            info.width_of(0x42, None),
            600.0,
            "custom mask-covering confusable many-distinct-segment W"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "mask-covering confusable many-distinct-segment check unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof204_nine_interleaved_custom_split_cmap_names() {
        // A split predefined name with nine custom
        // segments interleaved between its pieces
        // (proof203 owed: its split run skipped eight
        // interleaved segments), adjacent or separated,
        // permuted or with a piece one edit away, claims
        // the same unverifiable table, as does a mixed
        // confusable split claim so interleaved.
        // Genuinely custom short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-NA",
                "NA-Xx-KA-Yy-TA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-KA",
                "KA-Xx-Yy-TA-Zz-KA-Ww-Uu-Qq-Pp-Oo-Nn-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-NX",
                "KB-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-NA",
                "KA-Qq-TA-Rr-KA-Ss-Tt-Uu-Pp-Oo-Nn-Qq-NA",
                "90-Xx-Rn5x-Yy-5j-Zz-Rk-Ww-Uu-Qq-Pp-Oo-Nn-H",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Ab-Cd-Ef-Gh-Ij-Kl-Mn-Op-Qr-H",
                "Custom-Ab-Cd-Ef-Gh-Ij-Kl-Mn-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
                "78-Custom-H",
            ],
        );
    }

    #[test]
    fn proof204_mixed_confusable_claim_span_past_thirty_two_segments_cmap_names() {
        // A mixed confusable split claim whose two
        // mixed-reading pieces sit more than thirty-two
        // segments apart -- nine interleaved custom
        // segments and a run of supplement digit
        // segments between them, which the split check
        // absorbs however many there are -- with
        // claim-like decoys spread before it
        // (proof203 owed: its windowed mixed
        // enumeration substituted only windows of at
        // most thirty-two segments, so no window spelled
        // both mixed readings at once and the claim
        // escaped; either reading alone is two edits
        // from the known name, as is every uniform
        // variant). Spread decoys with no claim keep, as
        // do the exact pins.
        let spread = vec!["Custom"; 6].join("-");
        let decoys = format!("L0-{spread}-L0-{spread}-L0-{spread}-L0-{spread}");
        let digits = vec!["2"; 30].join("-");
        let claim = format!("90-Xx-Rn5x-Yy-{digits}-Zz-5j-Ww-Uu-Qq-Pp-Oo-Nn-Rk-H");
        let refused = [format!("{decoys}-{claim}"), claim.clone()];
        let keep = [
            format!("{decoys}-{}", vec!["Custom"; 33].join("-")),
            vec!["Custom"; 48].join("-"),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
            "Acme-Custom-H".to_string(),
            "Identityish-H".to_string(),
        ];
        proof196_assert_refused(
            &refused.iter().map(String::as_str).collect::<Vec<_>>(),
            &keep.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn proof204_mid_segment_edited_short_piece_cmap_names() {
        // A claim piece buried mid-segment in the
        // shapes proof203 left: one edit away from the
        // known segment (substituted, transposed,
        // inserted or deleted, literally or under a
        // mixed confusable reading), a known segment
        // shorter than four characters, a family-base
        // segment no known name carries as a segment,
        // or a piece with fewer than three characters
        // of extra material around it, the remaining
        // claim segments following it. The Identityish
        // and Symbolic-Wp pins keep: `ish` and `ic` are
        // the exact lenient continuations those pins
        // spell, not a custom tail, and the exact pins
        // keep.
        proof196_assert_refused(
            &[
                "90mxcustom-Rksj-H",
                "90smcustom-Rksj-H",
                "90msxcustom-Rksj-H",
                "90mcustom-Rksj-H",
                "Acme90mxcustom-Rksj-H",
                "90rnxcustom-Rksj-H",
                "Rksxcustom-90ms-H",
                "Japancustom-Adobe-6",
                "Euxcustom-H",
                "EuCustom-H",
                "AcmeEucCustom-H",
                "EucCustom-V",
                "GbCustom-Euc-H",
                "AcmeGbCustom-Euc-H",
                "KscCustom-Euc-H",
                "78Custom-Rksj-H",
                "Acme78Custom-Rksj-H",
                "WpCustom-Symbol",
                "Adobecustom-Cns1custom-999",
                "Adobecustom-Gb1custom-999",
                "AcmeAdobecustom-Cns1custom-999",
                "90msxy-Rksj-H",
                "X90msy-Rksj-H",
                "90ms-Rksjxy-H",
                "B5pcxy-H",
                "Identityxy-H",
                "AcmeIdentityxy-H",
                "Symbolxy-Wp",
                "90mxxy-Rksj-H",
                "Eucxy-H",
            ],
            &[
                "Identityish-H",
                "AcmeIdentityish-H",
                "Symbolic-Wp",
                "78-Custom-H",
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Acme-Custom-H",
                "Romance-H",
                "Community-H",
                "Unigbee-H",
            ],
        );
    }

    #[test]
    fn proof204_multiple_claim_pieces_one_segment_cmap_names() {
        // Two or more claim pieces buried in one
        // segment with custom material between them,
        // the remaining claim segment following it
        // (proof203 owed: each piece was matched at the
        // same segment position, but no two pieces at
        // one position could be combined, so the claim
        // escaped), spelled literally, in reverse
        // order, or under a mixed confusable reading.
        // The lenient pins keep.
        proof196_assert_refused(
            &[
                "90mscustomrksj-H",
                "90mscustomrksjcustom-H",
                "Custom90msCustomRksj-H",
                "Rksjcustom90ms-H",
                "90rn5customrk5j-H",
                "Acme90mscustomrksjcustom-H",
                "90mscustomrksjcustomh-Custom",
                "B5pccustomh-Custom",
                "Euccustomh-Custom",
                "Identitycustomh-Custom",
            ],
            &[
                "Identityish-H",
                "AcmeIdentityish-H",
                "Symbolic-Wp",
                "78-Custom-H",
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Acme-Custom-H",
                "Romance-H",
            ],
        );
    }

    #[test]
    fn proof204_distinct_segment_readings_work_perf_bound_cmap_names() {
        // Distinct segments each multiplying
        // confusable readings (twelve `1` spellings in
        // a thirty-two-character segment, so four
        // thousand readings a segment) past the
        // readings work budget fail closed in bounded
        // time (proof203 owed: the budget counted
        // readings alone, not the segment length each
        // reading is generated and checked over, so
        // distinct such segments multiplied the work
        // segment by segment), while the genuinely
        // custom mask-covering confusable
        // many-distinct-segment name (proof203 perf
        // seed) keeps at the nine-skip widening and
        // the widened mixed-enumeration window. The
        // encoding letters avoid claim pieces, so no
        // segment repeats and the memoisation caches
        // cannot collapse the work.
        let started = std::time::Instant::now();
        let cycle = ['q', 'x', 'z', 'w', 'y', 'v', 't', 'r'];
        let multiplying = (0..8)
            .map(|i| {
                let mut segment: String = (0..4)
                    .map(|offset| cycle[(i >> (offset * 3)) % 8])
                    .collect();
                segment.push_str(&"q".repeat(16));
                segment.push_str("111111111111");
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let info = proof180_font(proof186_parent(proof196_named(&multiplying)));
        assert!(
            info.embedded.is_none(),
            "distinct-segment readings multiplication accepted"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "distinct-segment readings multiplication unbounded: {:?}",
            started.elapsed()
        );
        let started = std::time::Instant::now();
        let cycle = ['a', 'd', 'o', 'b', 'e', 'j', 'p', 'n'];
        let many_distinct = (0..4000)
            .map(|i| {
                let mut segment: String = (0..4).map(|offset| cycle[(i + offset) % 8]).collect();
                segment.push_str("l0");
                let mut rest = i;
                loop {
                    segment.push(['2', '3', '4', '6', '7', '9'][rest % 6]);
                    rest /= 6;
                    if rest == 0 {
                        break;
                    }
                }
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let info = proof180_font(proof186_parent(proof196_named(&many_distinct)));
        assert!(
            info.embedded.is_some(),
            "custom mask-covering confusable many-distinct-segment name refused"
        );
        assert_eq!(
            info.width_of(0x42, None),
            600.0,
            "custom mask-covering confusable many-distinct-segment W"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "mask-covering confusable many-distinct-segment check unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof205_ten_interleaved_custom_split_cmap_names() {
        // A split predefined name with ten custom
        // segments interleaved between its pieces
        // (proof204 owed: its split run skipped nine
        // interleaved segments), adjacent or separated,
        // at the edges of the piece run, permuted or
        // with a piece one edit away, claims the same
        // unverifiable table, as does a mixed
        // confusable split claim so interleaved.
        // Genuinely custom short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-NA",
                "NA-Xx-KA-Yy-TA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-KA",
                "KA-Xx-Yy-TA-Zz-KA-Ww-Uu-Qq-Pp-Oo-Nn-Tt-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-NX",
                "KB-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-NA",
                "KA-Qq-TA-Rr-KA-Ss-Tt-Uu-Pp-Oo-Nn-Qq-Rr-NA",
                "90-Xx-Rn5x-Yy-5j-Zz-Rk-Ww-Uu-Qq-Pp-Oo-Nn-Tt-H",
                "KA-TA-Xx-Yy-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-KA-NA",
                "KA-Xx-Yy-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-TA-KA-NA",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Ab-Cd-Ef-Gh-Ij-Kl-Mn-Op-Qr-St-H",
                "Custom-Ab-Cd-Ef-Gh-Ij-Kl-Mn-Op-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
                "78-Custom-H",
            ],
        );
    }

    #[test]
    fn proof205_mixed_confusable_claim_span_past_forty_eight_segments_cmap_names() {
        // A mixed confusable split claim whose two
        // mixed-reading pieces sit more than
        // forty-eight segments apart -- ten
        // interleaved custom segments and a run of
        // supplement digit segments between them,
        // which the split check absorbs however many
        // there are, dense or spread among the custom
        // segments -- with claim-like decoys spread
        // before it (proof204 owed: its windowed mixed
        // enumeration substituted only windows of at
        // most forty-eight segments, so no window
        // spelled both mixed readings at once and the
        // claim escaped; either reading alone is two
        // edits from the known name, as is every
        // uniform variant). Spread decoys with no
        // claim keep, as do the exact pins.
        let spread = vec!["Custom"; 6].join("-");
        let decoys = format!("L0-{spread}-L0-{spread}-L0-{spread}-L0-{spread}");
        let digits = vec!["2"; 38].join("-");
        let claim = format!("90-Xx-Rn5x-Yy-{digits}-Zz-5j-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Rk-H");
        let digits = vec!["2"; 52].join("-");
        let wide = format!("90-Xx-Rn5x-Yy-{digits}-Zz-5j-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Rk-H");
        let sparse = vec!["2-2-2-2-Custom"; 10].join("-");
        let sparse = format!("90-Rn5x-{sparse}-5j-Rk-H");
        let refused = [
            format!("{decoys}-{claim}"),
            claim,
            wide,
            sparse.clone(),
            format!("{decoys}-{sparse}"),
        ];
        let keep = [
            format!("{decoys}-{}", vec!["Custom"; 49].join("-")),
            vec!["Custom"; 64].join("-"),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
            "Acme-Custom-H".to_string(),
            "Identityish-H".to_string(),
        ];
        proof196_assert_refused(
            &refused.iter().map(String::as_str).collect::<Vec<_>>(),
            &keep.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn proof205_mid_segment_edited_piece_long_segment_cmap_names() {
        // A claim piece one edit away buried in a
        // segment past thirty-two characters, with a
        // long custom head and tail around it
        // (proof204 owed: an edited piece was counted
        // only in a segment of at most thirty-two
        // characters, so the claim escaped however
        // the piece was edited, literally or under a
        // mixed confusable reading), the remaining
        // claim segments following it. A long custom
        // segment spelling no claim piece keeps, as
        // do the Identityish and Symbolic-Wp pins.
        let head = "Acmecustomextraacme";
        let tail = "customextraacme";
        let refused = [
            format!("{head}90mx{tail}-Rksj-H"),
            format!("{head}90sm{tail}-Rksj-H"),
            format!("{head}90m{tail}-Rksj-H"),
            format!("{head}90rnx{tail}-Rksj-H"),
            format!("90ms-{head}rksx{tail}-H"),
            format!("90ms-{head}rk5x{tail}-H"),
            format!("{head}identitx{tail}-H"),
            format!("{head}adobecnsx{tail}-999"),
            format!("{head}eux{tail}-H"),
            format!("Gb-{head}eux{tail}-H"),
        ];
        let keep = [
            format!("{head}{tail}-Custom-H"),
            "Acmecustomextraacmecustomextraacmecustomextraacmecustomextraacme11111111111-Custom-H"
                .to_string(),
            "Identityish-H".to_string(),
            "AcmeIdentityish-H".to_string(),
            "Symbolic-Wp".to_string(),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
            "Uni-Custom-H".to_string(),
            "Acme-Custom-H".to_string(),
            "Romance-H".to_string(),
        ];
        proof196_assert_refused(
            &refused.iter().map(String::as_str).collect::<Vec<_>>(),
            &keep.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn proof205_short_piece_long_segment_cmap_names() {
        // A short claim piece -- shorter than four
        // characters, or with fewer than three
        // characters of extra material in its own
        // segment -- buried in a long segment or
        // mixed with the other claim pieces
        // (proof204 owed: a short piece in a segment
        // past thirty-two characters multiplied no
        // mixed variant, and a sub-segment split
        // piece so buried was no segment the split
        // run could spell), spelled literally or
        // under a confusable reading, the remaining
        // claim pieces following it. The lenient pins
        // keep.
        let head = "Acmecustomextraacme";
        let tail = "customextraacme";
        let refused = [
            format!("{head}gb{tail}-Euc-H"),
            format!("{head}g8{tail}-Euc-H"),
            format!("Gb-{head}euc{tail}-H"),
            format!("{head}78{tail}-Rksj-H"),
            format!("{head}vvp{tail}-Symbol"),
            format!("{head}wp{tail}-5ymbol"),
            format!("{head}un1{tail}-Gb-Ucs2-H"),
            format!("{head}90{tail}-Rn5x-5j-Rk-H"),
            format!("90-{head}rn5{tail}-5j-Rk-H"),
            format!("90-Rn5x-{head}5j{tail}-Rk-H"),
            format!("90-Rn5x-5j-{head}rk{tail}-H"),
            "Gbxy-Euc-H".to_string(),
            "Gbx-Euc-H".to_string(),
            format!("{head}gbxy{tail}-Euc-H"),
        ];
        let keep = [
            format!("{head}{tail}-Custom-H"),
            "Identityish-H".to_string(),
            "AcmeIdentityish-H".to_string(),
            "Symbolic-Wp".to_string(),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
            "Uni-Custom-H".to_string(),
            "Acme-Custom-H".to_string(),
            "Romance-H".to_string(),
            "Community-H".to_string(),
        ];
        proof196_assert_refused(
            &refused.iter().map(String::as_str).collect::<Vec<_>>(),
            &keep.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn proof205_whole_segment_multiple_claim_pieces_cmap_names() {
        // A segment entirely composed of multiple
        // claim pieces, with no custom filler between
        // or around them (proof204 owed: pieces in
        // one segment combined through the custom
        // material between them, so a whole-segment
        // spelling in a permuted or edited shape
        // escaped), spelled literally, in reverse
        // order, one piece one edit away, or under a
        // mixed confusable reading. The lenient pins
        // keep.
        proof196_assert_refused(
            &[
                "90msrksjh-Custom",
                "Rksj90msh-Custom",
                "H90msrksj-Custom",
                "90mxrksjh-Custom",
                "90msrksxh-Custom",
                "90rn5rk5jh-Custom",
                "Euch-Custom",
                "Gbeuch-Custom",
                "Gbeuxh-Custom",
                "Euxh-Custom",
                "Hgbeux-Custom",
                "B5pch-Custom",
                "Wpsymbol-Custom",
                "Symbolwp-Custom",
                "Identityh-Custom",
                "Adobecns1999-Custom",
                "Unigbucs2h-Custom",
                "90msrksjv-Custom",
            ],
            &[
                "Identityish-H",
                "AcmeIdentityish-H",
                "Symbolic-Wp",
                "78-Custom-H",
                "EUC-Custom-H",
                "Uni-Custom-H",
                "Acme-Custom-H",
                "Romance-H",
            ],
        );
    }

    #[test]
    fn proof205_distinct_segment_readings_work_just_under_cap_perf_bound_cmap_names() {
        // Distinct segments each multiplying
        // confusable readings just under the readings
        // work budget -- four thirty-two-character
        // segments, or two sixty-four-character
        // segments, each with twelve `1` spellings, so
        // four thousand readings a segment and the
        // work product at the budget -- are checked
        // in bounded time (proof204 owed: the budget
        // counted readings times length, not the
        // per-reading claim-piece scans each reading
        // is checked over, so distinct such segments
        // just under the budget multiplied that scan
        // segment by segment), while the genuinely
        // custom mask-covering confusable
        // many-distinct-segment name (proof203 perf
        // seed) keeps at the ten-skip widening and
        // the widened mixed-enumeration window. The
        // encoding letters avoid claim pieces, so no
        // segment repeats and the memoisation caches
        // cannot collapse the work.
        for (count, letters) in [(4usize, 20usize), (2, 52)] {
            let started = std::time::Instant::now();
            let cycle = ['q', 'x', 'z', 'w', 'y', 'v', 't', 'r'];
            let multiplying = (0..count)
                .map(|i| {
                    let mut segment: String = (0..letters)
                        .map(|offset| {
                            if offset < 4 {
                                cycle[(i >> (offset * 3)) % 8]
                            } else {
                                cycle[offset % 8]
                            }
                        })
                        .collect();
                    segment.push_str("111111111111");
                    segment
                })
                .collect::<Vec<_>>()
                .join("-");
            let info = proof180_font(proof186_parent(proof196_named(&multiplying)));
            if info.embedded.is_some() {
                assert_eq!(
                    info.width_of(0x42, None),
                    600.0,
                    "custom distinct-segment readings name W"
                );
            }
            assert!(
                started.elapsed() < std::time::Duration::from_secs(20),
                "distinct-segment readings just under cap unbounded: {:?}",
                started.elapsed()
            );
        }
        let started = std::time::Instant::now();
        let cycle = ['a', 'd', 'o', 'b', 'e', 'j', 'p', 'n'];
        let many_distinct = (0..4000)
            .map(|i| {
                let mut segment: String = (0..4).map(|offset| cycle[(i + offset) % 8]).collect();
                segment.push_str("l0");
                let mut rest = i;
                loop {
                    segment.push(['2', '3', '4', '6', '7', '9'][rest % 6]);
                    rest /= 6;
                    if rest == 0 {
                        break;
                    }
                }
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let info = proof180_font(proof186_parent(proof196_named(&many_distinct)));
        assert!(
            info.embedded.is_some(),
            "custom mask-covering confusable many-distinct-segment name refused"
        );
        assert_eq!(
            info.width_of(0x42, None),
            600.0,
            "custom mask-covering confusable many-distinct-segment W"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "mask-covering confusable many-distinct-segment check unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof206_eleven_interleaved_custom_split_cmap_names() {
        // A split predefined name with eleven custom
        // segments interleaved between its pieces
        // (proof205 owed: its split run skipped ten
        // interleaved segments), adjacent or separated,
        // at the edges of the piece run, permuted or
        // with a piece one edit away, claims the same
        // unverifiable table, as does a mixed
        // confusable split claim so interleaved.
        // Genuinely custom short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-NA",
                "NA-Xx-KA-Yy-TA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-KA",
                "KA-Xx-Yy-TA-Zz-KA-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-NX",
                "KB-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-NA",
                "KA-Qq-TA-Rr-KA-Ss-Tt-Uu-Pp-Oo-Nn-Qq-Rr-Ss-NA",
                "90-Xx-Rn5x-Yy-5j-Zz-Rk-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-H",
                "KA-TA-Xx-Yy-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-KA-NA",
                "KA-Xx-Yy-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-TA-KA-NA",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Ab-Cd-Ef-Gh-Ij-Kl-Mn-Op-Qr-St-Uv-H",
                "Custom-Ab-Cd-Ef-Gh-Ij-Kl-Mn-Op-Qr-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
                "78-Custom-H",
            ],
        );
    }

    #[test]
    fn proof206_mixed_confusable_claim_span_past_sixty_four_segments_cmap_names() {
        // A mixed confusable split claim whose two
        // mixed-reading pieces sit more than
        // sixty-four segments apart -- ten
        // interleaved custom segments and a run of
        // supplement digit segments between them,
        // which the split check absorbs however many
        // there are, dense or spread among the custom
        // segments -- with claim-like decoys spread
        // before it (proof205 owed: its windowed mixed
        // enumeration substituted only windows of at
        // most sixty-four segments, so no window
        // spelled both mixed readings at once and the
        // claim escaped; either reading alone is two
        // edits from the known name, as is every
        // uniform variant). Spread decoys with no
        // claim keep, as do the exact pins.
        let spread = vec!["Custom"; 6].join("-");
        let decoys = format!("L0-{spread}-L0-{spread}-L0-{spread}-L0-{spread}");
        let digits = vec!["2"; 62].join("-");
        let claim = format!("90-Xx-Rn5x-Yy-{digits}-Zz-5j-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Rk-H");
        let digits = vec!["2"; 70].join("-");
        let wide = format!("90-Xx-Rn5x-Yy-{digits}-Zz-5j-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Rk-H");
        let sparse = vec!["2-2-2-2-2-2-Custom"; 10].join("-");
        let sparse = format!("90-Rn5x-{sparse}-5j-Rk-H");
        let refused = [
            format!("{decoys}-{claim}"),
            claim,
            wide,
            sparse.clone(),
            format!("{decoys}-{sparse}"),
        ];
        let keep = [
            format!("{decoys}-{}", vec!["Custom"; 65].join("-")),
            vec!["Custom"; 80].join("-"),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
            "Acme-Custom-H".to_string(),
            "Identityish-H".to_string(),
        ];
        proof196_assert_refused(
            &refused.iter().map(String::as_str).collect::<Vec<_>>(),
            &keep.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn proof206_edited_short_piece_long_segment_cmap_names() {
        // A short claim piece one edit away buried in
        // a segment past thirty-two characters, with
        // a long custom head and tail around it
        // (proof205 owed: its buried-piece extraction
        // substituted only exact short pieces, and an
        // edited piece shorter than a known segment
        // was no piece the interleaved check could
        // match, so the claim escaped however the
        // piece was edited, literally or under a
        // confusable reading), the remaining claim
        // pieces following it. The same edited
        // spelling with no remaining claim pieces is
        // a genuinely custom long segment and keeps,
        // as do the Identityish and Symbolic-Wp pins.
        let head = "Acmecustomextraacme";
        let tail = "customextraacme";
        let refused = [
            format!("{head}9x{tail}-Rn5x-5j-Rk-H"),
            format!("{head}09{tail}-Rn5x-5j-Rk-H"),
            format!("90-{head}mx{tail}-5j-Rk-H"),
            format!("90-Rn5x-{head}5x{tail}-Rk-H"),
            format!("90-Rn5x-5j-{head}rx{tail}-H"),
            format!("{head}rnx{tail}-90-5j-Rk-H"),
            format!("{head}gx{tail}-Euc-H"),
            format!("{head}bg{tail}-Euc-H"),
            format!("{head}wx{tail}-Symbol"),
            format!("{head}kx{tail}-Ta-Ka-Na"),
        ];
        let keep = [
            format!("{head}{tail}-Custom-H"),
            format!("{head}9x{tail}-Custom-H"),
            format!("{head}gx{tail}-Custom-H"),
            format!("{head}kx{tail}-Custom"),
            "Identityish-H".to_string(),
            "AcmeIdentityish-H".to_string(),
            "Symbolic-Wp".to_string(),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
            "Uni-Custom-H".to_string(),
            "Acme-Custom-H".to_string(),
            "Romance-H".to_string(),
        ];
        proof196_assert_refused(
            &refused.iter().map(String::as_str).collect::<Vec<_>>(),
            &keep.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn proof206_crossing_boundary_piece_long_segment_cmap_names() {
        // A short claim piece crossing a known
        // segment boundary in the squashed name
        // (`msrk` across `90ms-rksj`, `obec` across
        // `adobe-cns1`) buried in a segment past
        // thirty-two characters, the remaining split
        // pieces following it (proof205 owed: its
        // buried-piece extraction substituted only
        // pieces inside one known segment, so a
        // crossing piece was never substituted whole
        // and the claim escaped). The same crossing
        // spelling with no remaining claim pieces
        // keeps, as do the lenient pins.
        let head = "Acmecustomextraacme";
        let tail = "customextraacme";
        let refused = [
            format!("{head}msrk{tail}-90-Sj-H"),
            format!("{head}obec{tail}-Ad-Ns1-999"),
            format!("{head}nsuc{tail}-Uni-S2-H"),
            format!("{head}csb5{tail}-Hks-H"),
            format!("{head}msuh{tail}-Ksc-C-H"),
            format!("90-{head}msrk{tail}-Sj-H"),
        ];
        let keep = [
            format!("{head}{tail}-Custom-H"),
            format!("{head}msrk{tail}-Custom-H"),
            format!("{head}obec{tail}-Custom"),
            "Identityish-H".to_string(),
            "AcmeIdentityish-H".to_string(),
            "Symbolic-Wp".to_string(),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
            "Uni-Custom-H".to_string(),
            "Acme-Custom-H".to_string(),
            "Romance-H".to_string(),
        ];
        proof196_assert_refused(
            &refused.iter().map(String::as_str).collect::<Vec<_>>(),
            &keep.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn proof206_distinct_segment_readings_work_just_under_cap_perf_bound_cmap_names() {
        // Distinct segments each multiplying
        // confusable readings just under the readings
        // work budget in stronger shapes than
        // proof205: longer segments carrying the
        // twelve spellings, so each reading is
        // scanned over more characters, and more
        // segments carrying fewer spellings each, so
        // the per-segment scans multiply -- are
        // checked in bounded time, while the
        // genuinely custom mask-covering confusable
        // many-distinct-segment name keeps at the
        // eleven-skip widening and the widened
        // mixed-enumeration window. The encoding
        // letters avoid claim pieces, so no segment
        // repeats and the memoisation caches cannot
        // collapse the work.
        for (count, letters, ones) in [
            (1usize, 52usize, 12usize),
            (2, 116, 11),
            (8, 54, 10),
            (16, 23, 9),
        ] {
            let started = std::time::Instant::now();
            let cycle = ['q', 'x', 'z', 'w', 'y', 'v', 't', 'r'];
            let multiplying = (0..count)
                .map(|i| {
                    let mut segment: String = (0..letters)
                        .map(|offset| {
                            if offset < 4 {
                                cycle[(i >> (offset * 3)) % 8]
                            } else {
                                cycle[offset % 8]
                            }
                        })
                        .collect();
                    segment.push_str(&"1".repeat(ones));
                    segment
                })
                .collect::<Vec<_>>()
                .join("-");
            let info = proof180_font(proof186_parent(proof196_named(&multiplying)));
            if info.embedded.is_some() {
                assert_eq!(
                    info.width_of(0x42, None),
                    600.0,
                    "custom distinct-segment readings name W"
                );
            }
            assert!(
                started.elapsed() < std::time::Duration::from_secs(20),
                "distinct-segment readings just under cap unbounded: {:?}",
                started.elapsed()
            );
        }
        let started = std::time::Instant::now();
        let cycle = ['a', 'd', 'o', 'b', 'e', 'j', 'p', 'n'];
        let many_distinct = (0..4000)
            .map(|i| {
                let mut segment: String = (0..4).map(|offset| cycle[(i + offset) % 8]).collect();
                segment.push_str("l0");
                let mut rest = i;
                loop {
                    segment.push(['2', '3', '4', '6', '7', '9'][rest % 6]);
                    rest /= 6;
                    if rest == 0 {
                        break;
                    }
                }
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let info = proof180_font(proof186_parent(proof196_named(&many_distinct)));
        assert!(
            info.embedded.is_some(),
            "custom mask-covering confusable many-distinct-segment name refused"
        );
        assert_eq!(
            info.width_of(0x42, None),
            600.0,
            "custom mask-covering confusable many-distinct-segment W"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "mask-covering confusable many-distinct-segment check unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof206_extraction_budget_exhaustion_cmap_names() {
        // Buried-piece extraction past its budget:
        // many long segments each spelling many exact
        // short pieces, with a buried claim piece in
        // a later segment, fail closed in bounded
        // time rather than accepting a name whose
        // buried pieces were not all checked
        // (proof205 owed: the extraction budget was
        // a count of substituted checks, not of the
        // work each substituted check repeats over
        // the whole name, so a name of many long
        // segments multiplied that work by the
        // budget). A single long custom segment with
        // a modest custom tail keeps.
        let soup = "bcdfghjkmnpqrstvwxyzbcdfghjkmnpqrstvwxyz\
                    bcdfghjkmnpqrstvwxyzbcdfghjkmnpqrstvwxyz";
        let head = "Acmecustomextraacme";
        let tail = "customextraacme";
        let started = std::time::Instant::now();
        let many_long = (0..220)
            .map(|i| format!("{soup}{}", ["q", "x", "z", "w"][i % 4]))
            .collect::<Vec<_>>()
            .join("-");
        let name = format!("{many_long}-{head}90{tail}-Rn5x-5j-Rk-H");
        let info = proof180_font(proof186_parent(proof196_named(&name)));
        assert!(
            info.embedded.is_none(),
            "extraction-budget exhaustion accepted"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "extraction-budget exhaustion unbounded: {:?}",
            started.elapsed()
        );
        let keep = [
            format!("{head}{tail}-Custom-H"),
            format!("{}-Custom-H", vec!["Custom"; 20].join("-")),
            "Identityish-H".to_string(),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
        ];
        proof196_assert_refused(&[], &keep.iter().map(String::as_str).collect::<Vec<_>>());
    }

    #[test]
    fn proof207_twelve_interleaved_custom_split_cmap_names() {
        // A split predefined name with twelve custom
        // segments interleaved between its pieces
        // (proof206 owed: its split run skipped eleven
        // interleaved segments), adjacent or separated,
        // at the edges of the piece run, permuted or
        // with a piece one edit away, claims the same
        // unverifiable table, as does a mixed
        // confusable split claim so interleaved.
        // Genuinely custom short-segment names keep.
        proof196_assert_refused(
            &[
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-Rr-NA",
                "NA-Xx-KA-Yy-TA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-Rr-KA",
                "KA-Xx-Yy-TA-Zz-KA-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-Rr-NA",
                "KA-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-Rr-NX",
                "KB-Xx-TA-Yy-KA-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-Rr-NA",
                "KA-Qq-TA-Rr-KA-Ss-Tt-Uu-Pp-Oo-Nn-Qq-Rr-Ss-Tt-NA",
                "90-Xx-Rn5x-Yy-5j-Zz-Rk-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-Rr-H",
                "KA-TA-Xx-Yy-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-Rr-KA-NA",
                "KA-Xx-Yy-Zz-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Ss-Rr-TA-KA-NA",
            ],
            &[
                "Ab-Cd-Ef-Gh-H",
                "Ab-Cd-Ef-Gh-Ij-Kl-Mn-Op-Qr-St-Uv-Wx-H",
                "Custom-Ab-Cd-Ef-Gh-Ij-Kl-Mn-Op-Qr-St-Name-H",
                "Acme-Custom-Extra-Name-H",
                "Identityish-H",
                "Uni-Custom-H",
                "EUC-Custom-H",
                "78-Custom-H",
            ],
        );
    }

    #[test]
    fn proof207_mixed_confusable_claim_span_past_eighty_segments_cmap_names() {
        // A mixed confusable split claim whose two
        // mixed-reading pieces sit more than eighty
        // segments apart -- twelve interleaved custom
        // segments and a run of supplement digit
        // segments between them, which the split check
        // absorbs however many there are, dense or
        // spread among the custom segments -- with
        // claim-like decoys spread before it (proof206
        // owed: its windowed mixed enumeration
        // substituted only windows of at most eighty
        // segments, so no window spelled both mixed
        // readings at once and the claim escaped;
        // either reading alone is two edits from the
        // known name, as is every uniform variant).
        // Spread decoys with no claim keep, as do the
        // exact pins.
        let spread = vec!["Custom"; 6].join("-");
        let decoys = format!("L0-{spread}-L0-{spread}-L0-{spread}-L0-{spread}");
        let digits = vec!["2"; 78].join("-");
        let claim = format!("90-Xx-Rn5x-Yy-{digits}-Zz-5j-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Rk-H");
        let digits = vec!["2"; 86].join("-");
        let wide = format!("90-Xx-Rn5x-Yy-{digits}-Zz-5j-Ww-Uu-Qq-Pp-Oo-Nn-Tt-Rk-H");
        let sparse = vec!["2-2-2-2-2-2-2-2-Custom"; 10].join("-");
        let sparse = format!("90-Rn5x-{sparse}-5j-Rk-H");
        let refused = [
            format!("{decoys}-{claim}"),
            claim,
            wide,
            sparse.clone(),
            format!("{decoys}-{sparse}"),
        ];
        let keep = [
            format!("{decoys}-{}", vec!["Custom"; 81].join("-")),
            vec!["Custom"; 96].join("-"),
            "78-Custom-H".to_string(),
            "EUC-Custom-H".to_string(),
            "Acme-Custom-H".to_string(),
            "Identityish-H".to_string(),
        ];
        proof196_assert_refused(
            &refused.iter().map(String::as_str).collect::<Vec<_>>(),
            &keep.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn proof207_edited_crossing_boundary_piece_long_segment_cmap_names() {
        // A short claim piece crossing a known
        // segment boundary in the squashed name
        // (`msrk` across `90ms-rksj`, `obec` across
        // `adobe-cns1`), exact or one edit away --
        // substitution or an inserted character --
        // buried in a long segment of at most
        // thirty-two characters, the remaining split
        // pieces following it (proof206 owed: its
        // buried-piece extraction substituted only
        // pieces buried in a segment past thirty-two
        // characters, and a crossing piece is no
        // known segment the interleaved check can
        // match buried in a shorter segment, so the
        // claim escaped however long the custom head
        // and tail around the piece were, up to that
        // bound). The same buried spelling with no
        // remaining claim pieces keeps, as do the
        // lenient pins.
        let refused = [
            "QxzqxzMsrxQxzqxz-90-Sj-H",
            "QxzqxzqxMsrxQxzqxzqx-90-Sj-H",
            "QxzqxzqxzqMsrxQxzqxzqxzq-90-Sj-H",
            "QxzqxzMsxrkQxzqxz-90-Sj-H",
            "QxzqxzqxMsrkQxzqxzqx-90-Sj-H",
            "AcmemsrxCustom-90-Sj-H",
            "QxzqxzObexcQxzqxz-Ad-Ns1-999",
            "QxzqxzqxObexcQxzqxzqx-Ad-Ns1-999",
            "QxzqxzNsxucQxzqxz-Uni-S2-H",
            "QxzqxzCsxb5Qxzqxz-Hks-H",
            "90-QxzqxzMsrxQxzqxz-Sj-H",
        ];
        let keep = [
            "QxzqxzMsrxQxzqxz-Custom-H",
            "QxzqxzMsxrkQxzqxz-Custom-H",
            "AcmemsrxCustom-Custom-H",
            "Identityish-H",
            "AcmeIdentityish-H",
            "Symbolic-Wp",
            "78-Custom-H",
            "EUC-Custom-H",
            "Uni-Custom-H",
            "Acme-Custom-H",
            "Romance-H",
        ];
        proof196_assert_refused(&refused, &keep);
    }

    #[test]
    fn proof207_extraction_candidate_generation_perf_bound_cmap_names() {
        // Buried-piece extraction candidate generation
        // over many long segments spelling no claim
        // piece at all: the generation work is linear
        // in the name, not charged only when a
        // candidate is substituted (proof206 owed:
        // each long segment rebuilt the other segments'
        // confusable variants over the whole name and
        // compared every spelling it spelled against
        // every claim piece, and a name with no
        // candidate was charged nothing, so many long
        // custom segments multiplied that work by the
        // segment count). The genuinely custom name
        // keeps, in bounded time.
        let cycle = ['q', 'x', 'z'];
        let many_long = (0..200)
            .map(|i| {
                let mut segment: String = (0..200)
                    .map(|offset| {
                        if offset < 8 {
                            cycle[(i / 3usize.pow(offset as u32)) % 3]
                        } else {
                            cycle[offset % 3]
                        }
                    })
                    .collect();
                segment.replace_range(8..9, "q");
                segment
            })
            .collect::<Vec<_>>()
            .join("-");
        let started = std::time::Instant::now();
        let info = proof180_font(proof186_parent(proof196_named(&many_long)));
        assert!(
            info.embedded.is_some(),
            "custom many-long-segment name refused"
        );
        assert_eq!(
            info.width_of(0x42, None),
            600.0,
            "custom many-long-segment W"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "extraction candidate generation unbounded: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn proof207_concatenated_near_miss_huge_name_perf_bound_cmap_names() {
        // A huge candidate whose every window is
        // anchored on a known name's opening letters
        // but spells no near miss: the concatenated
        // near-miss scan is bounded by the distinct
        // windows it spells and the exact identity
        // bases it contains, not by rescanning every
        // window against every known name (proof206
        // owed: the scan compared each anchored window
        // of a huge name against each known name it
        // anchored on, and scanned the whole name once
        // per exact identity base). A huge candidate
        // actually spelling a concatenated near miss
        // still claims.
        let huge = "identxyh".repeat(120_000);
        let started = std::time::Instant::now();
        assert!(
            !concatenated_near_miss(&huge),
            "custom huge candidate claimed"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_millis(1500),
            "concatenated near-miss huge-name scan unbounded: {:?}",
            started.elapsed()
        );
        let claiming = format!("{}identitxhcustom", "identxyh".repeat(10_000));
        assert!(
            concatenated_near_miss(&claiming),
            "huge concatenated near miss escaped"
        );
    }

    fn proof181_cid_font(map: Option<Obj>) -> FontInfo {
        // Spec-complete Type0/CIDFontType2 identity
        // (proof185); the map under test is the only
        // variable claim.
        let mut descendant = vec![
            proof180_kv("Subtype", Obj::Name("CIDFontType2".into())),
            proof180_kv("BaseFont", Obj::Name("ABCDEF+Custom".into())),
            proof180_kv("CIDSystemInfo", proof185_cid_system_info()),
            proof180_kv(
                "FontDescriptor",
                Obj::Dict(vec![proof180_kv(
                    "FontFile2",
                    proof181_stream(include_bytes!("../../text/assets/crabby-fallback-sans.ttf")),
                )]),
            ),
        ];
        if let Some(map) = map {
            descendant.push(proof180_kv("CIDToGIDMap", map));
        }
        proof180_font(vec![
            proof180_kv("Subtype", Obj::Name("Type0".into())),
            proof180_kv("BaseFont", Obj::Name("ABCDEF+Custom".into())),
            proof180_kv("Encoding", Obj::Name("Identity-H".into())),
            proof180_kv("DescendantFonts", Obj::Array(vec![Obj::Dict(descendant)])),
        ])
    }

    #[test]
    fn proof181_cidtogidmap_odd_and_unusable() {
        // Well-formed even map and absent map keep working.
        let info = proof181_cid_font(Some(proof181_stream(&[0, 5, 0, 7])));
        assert_eq!(info.cid_to_gid.as_deref(), Some(&[5u16, 7][..]));
        let info = proof181_cid_font(None);
        assert_eq!(info.cid_to_gid, None);
        // An odd-length stream is truncated: the whole map
        // is untrusted, no glyph is minted from a partial
        // pair and earlier pairs do not survive either.
        for raw in [&[0u8, 5, 0][..], &[5][..], &[0, 5, 0, 7, 9][..]] {
            let info = proof181_cid_font(Some(proof181_stream(raw)));
            assert_eq!(
                info.cid_to_gid.as_deref(),
                Some(&[][..]),
                "odd CIDToGIDMap kept: {raw:?}"
            );
            let font = info.embedded.clone().expect("embedded font");
            assert_eq!(info.glyph_id(&font, 0, Some("A")), 0);
            assert_eq!(info.glyph_id(&font, 1, Some("A")), 0);
        }
        // Undecodable, wrong-type and duplicate-differing
        // maps poison glyph selection instead of falling
        // back to identity/unicode minting.
        for bad in [
            proof181_bad_stream(&[0, 5]),
            Obj::Int(1),
            Obj::Name("Foo".into()),
            Obj::Array(vec![Obj::Int(5)]),
            Obj::Dict(Vec::new()),
        ] {
            let info = proof181_cid_font(Some(bad));
            assert_eq!(info.cid_to_gid.as_deref(), Some(&[][..]));
            let font = info.embedded.clone().expect("embedded font");
            assert_eq!(info.glyph_id(&font, 0, Some("A")), 0);
        }
        let mut descendant = vec![
            proof180_kv("Subtype", Obj::Name("CIDFontType2".into())),
            proof180_kv("BaseFont", Obj::Name("ABCDEF+Custom".into())),
            proof180_kv("CIDSystemInfo", proof185_cid_system_info()),
            proof180_kv("CIDToGIDMap", proof181_stream(&[0, 5])),
        ];
        descendant.push(proof180_kv("CIDToGIDMap", proof181_stream(&[0, 7])));
        let info = proof180_font(vec![
            proof180_kv("Subtype", Obj::Name("Type0".into())),
            proof180_kv("BaseFont", Obj::Name("ABCDEF+Custom".into())),
            proof180_kv("Encoding", Obj::Name("Identity-H".into())),
            proof180_kv("DescendantFonts", Obj::Array(vec![Obj::Dict(descendant)])),
        ]);
        assert_eq!(info.cid_to_gid.as_deref(), Some(&[][..]));
        // The Identity name is the one legitimate non-stream
        // form: glyph selection is the code itself, never a
        // unicode-preference guess.
        let info = proof181_cid_font(Some(Obj::Name("Identity".into())));
        assert_eq!(info.cid_to_gid, None);
        let font = info.embedded.clone().expect("embedded font");
        assert_eq!(info.glyph_id(&font, 1, Some("A")), 1);
        // A map past the 2-byte CID space is capped, not
        // retained whole.
        let info = proof181_cid_font(Some(proof181_stream(&vec![0u8; 200_000])));
        let map = info.cid_to_gid.expect("map present");
        assert!(map.len() <= 65_536, "uncapped CIDToGIDMap: {}", map.len());
    }

    fn proof181_run(content: &[u8], resources: Obj, mut state: GState) -> (GState, Canvas) {
        let doc = PdfDocument {
            data: Vec::new(),
            xref: HashMap::new(),
            trailer: Vec::new(),
            pages: Vec::new(),
            objstm_cache: std::cell::RefCell::new(HashMap::new()),
            version: String::new(),
            optional_content: OptionalContentState::default(),
            oc_warnings: std::cell::RefCell::new(Vec::new()),
        };
        let mut canvas = Canvas::new(20, 20);
        {
            let mut interp = Interp::new(&doc, &mut canvas);
            interp.run(content, &resources, &mut state, 0, 0, false);
        }
        (state, canvas)
    }

    #[test]
    fn proof181_as_f32_overflow_callers() {
        // A finite f64 past f32 range is not a plausible
        // finite f32, and wrong types are not numbers.
        assert_eq!(Obj::Real(1e39).as_f32(), None);
        assert_eq!(Obj::Real(-1e39).as_f32(), None);
        assert_eq!(Obj::Real(f64::NAN).as_f32(), None);
        assert_eq!(Obj::Real(f64::INFINITY).as_f32(), None);
        assert!(Obj::Real(1e38).as_f32().is_some_and(|v| v.is_finite()));
        assert!(Obj::Int(i64::MAX).as_f32().is_some_and(|v| v.is_finite()));
        for bad in [
            Obj::Null,
            Obj::Bool(true),
            Obj::Name("1".into()),
            Obj::Str(b"1".to_vec()),
            Obj::Array(vec![Obj::Int(1)]),
            Obj::Dict(Vec::new()),
        ] {
            assert_eq!(bad.as_f32(), None);
        }
        // Content operators: overflow (written out, PDF
        // numbers have no exponent), wrong-type and missing
        // operands mint nothing and keep prior state.
        let big = format!("1{}.0", "0".repeat(39));
        let empty = Obj::Dict(Vec::new());
        let run = |content: String| {
            proof181_run(
                content.as_bytes(),
                empty.clone(),
                GState::new(Matrix::IDENTITY),
            )
            .0
        };
        let state = run(format!("2 w {big} w"));
        assert_eq!(state.line_width, 2.0, "overflow w accepted");
        let state = run("2 w /Name w".into());
        assert_eq!(state.line_width, 2.0, "wrong-type w accepted");
        let state = run("2 w w".into());
        assert_eq!(state.line_width, 2.0, "missing w operand reset state");
        let state = run(format!("{big} 0 0 1 0 0 cm"));
        assert_eq!(state.ctm.0, Matrix::IDENTITY.0, "overflow cm accepted");
        let state = run("1 0 0 rg /X 0 0 rg".into());
        assert_eq!(state.fill_comps, vec![1.0, 0.0, 0.0]);
        let state = run(format!("1 0 0 rg {big} 0 0 rg"));
        assert_eq!(state.fill_comps, vec![1.0, 0.0, 0.0]);
        // Dash patterns are all-or-nothing: a bad element
        // must not shift on/off parity by being dropped.
        let state = run("[3 2] 1 d [4 /X 5] 0 d".into());
        assert_eq!(state.dash, vec![3.0, 2.0]);
        assert_eq!(state.dash_phase, 1.0);
        let state = run(format!("[3 2] 1 d [4 {big}] 0 d"));
        assert_eq!(state.dash, vec![3.0, 2.0]);
        let state = run(format!("[3 2] 1 d [4 5] {big} d"));
        assert_eq!(state.dash, vec![3.0, 2.0]);
        assert_eq!(state.dash_phase, 1.0);
        // Text state: malformed Tf keeps font and size;
        // spacing/scale operators keep prior values.
        let state = run(format!("/F1 12 Tf /F2 {big} Tf"));
        assert_eq!(state.font_name, "F1");
        assert_eq!(state.font_size, 12.0);
        let state = run(format!(
            "2 Tc 3 Tw 50 Tz 4 TL 5 Ts {big} Tc {big} Tw {big} Tz {big} TL {big} Ts"
        ));
        assert_eq!(
            (
                state.char_space,
                state.word_space,
                state.h_scale,
                state.leading,
                state.rise
            ),
            (2.0, 3.0, 50.0, 4.0, 5.0)
        );
        // Integer-valued operators do not wrap or truncate.
        let state = run("1 J 2 j 3 Tr 257 J 257 j 257 Tr".into());
        assert_eq!((state.cap, state.join, state.render_mode), (1, 2, 3));
        let state = run("1 J 2 j 3 Tr 1.9 J 1.9 j 1.9 Tr".into());
        assert_eq!((state.cap, state.join, state.render_mode), (1, 2, 3));
        // A malformed path operand paints nothing instead of
        // a rectangle from an invented origin.
        let (_, canvas) = proof181_run(
            b"1 0 0 rg /X 0 10 10 re f",
            empty.clone(),
            GState::new(Matrix::IDENTITY),
        );
        assert_eq!(canvas.pixels[5 * 20 + 5], 0xFF_FF_FFFF);
        let (_, canvas) = proof181_run(
            b"1 0 0 rg 0 0 10 10 re f",
            empty.clone(),
            GState::new(Matrix::IDENTITY),
        );
        assert_eq!(canvas.pixels[5 * 20 + 5], 0xFF_FF_0000);
        // ExtGState: overflow/wrong-type values keep prior
        // state instead of clamping to plausible values.
        let gs = Obj::Dict(vec![proof180_kv(
            "ExtGState",
            Obj::Dict(vec![proof180_kv(
                "GS1",
                Obj::Dict(vec![
                    proof180_kv("ca", Obj::Real(1e39)),
                    proof180_kv("CA", Obj::Real(-1e39)),
                    proof180_kv("LW", Obj::Real(1e39)),
                    proof180_kv("ML", Obj::Name("x".into())),
                    proof180_kv("LC", Obj::Int(257)),
                    proof180_kv("LJ", Obj::Real(1.9)),
                    proof180_kv(
                        "D",
                        Obj::Array(vec![
                            Obj::Array(vec![Obj::Int(4), Obj::Name("x".into())]),
                            Obj::Int(0),
                        ]),
                    ),
                ]),
            )]),
        )]);
        let mut preset = GState::new(Matrix::IDENTITY);
        preset.fill_alpha = 0.5;
        preset.stroke_alpha = 0.6;
        preset.line_width = 2.0;
        preset.miter = 5.0;
        preset.cap = 1;
        preset.join = 2;
        preset.dash = vec![7.0];
        preset.dash_phase = 1.0;
        let (state, _) = proof181_run(b"/GS1 gs", gs, preset);
        assert_eq!(state.fill_alpha, 0.5, "overflow ca clamped");
        assert_eq!(state.stroke_alpha, 0.6, "overflow CA clamped");
        assert_eq!(state.line_width, 2.0);
        assert_eq!(state.miter, 5.0);
        assert_eq!((state.cap, state.join), (1, 2));
        assert_eq!(state.dash, vec![7.0]);
        assert_eq!(state.dash_phase, 1.0);
        // Form XObjects with present-but-malformed Matrix or
        // BBox paint nothing instead of painting at an
        // invented transform/clip.
        let form = |extra: Vec<(String, Obj)>| {
            let mut dict = vec![proof180_kv("Subtype", Obj::Name("Form".into()))];
            dict.extend(extra);
            Obj::Dict(vec![proof180_kv(
                "XObject",
                Obj::Dict(vec![proof180_kv(
                    "Fm",
                    Obj::Stream(dict, b"1 0 0 rg 0 0 10 10 re f".to_vec()),
                )]),
            )])
        };
        for extra in [
            vec![proof180_kv(
                "Matrix",
                Obj::Array(vec![
                    Obj::Int(1),
                    Obj::Int(0),
                    Obj::Int(0),
                    Obj::Int(1),
                    Obj::Name("x".into()),
                    Obj::Int(0),
                ]),
            )],
            vec![proof180_kv(
                "Matrix",
                Obj::Array(vec![Obj::Int(1), Obj::Int(0), Obj::Int(0)]),
            )],
            vec![proof180_kv(
                "BBox",
                Obj::Array(vec![Obj::Int(0), Obj::Int(0), Obj::Int(10)]),
            )],
            vec![proof180_kv("Matrix", Obj::Name("x".into()))],
        ] {
            let (_, canvas) = proof181_run(b"/Fm Do", form(extra), GState::new(Matrix::IDENTITY));
            assert_eq!(
                canvas.pixels[5 * 20 + 5],
                0xFF_FF_FFFF,
                "malformed form painted"
            );
        }
        let (_, canvas) = proof181_run(
            b"/Fm Do",
            form(vec![
                proof180_kv(
                    "Matrix",
                    Obj::Array(vec![
                        Obj::Int(1),
                        Obj::Int(0),
                        Obj::Int(0),
                        Obj::Int(1),
                        Obj::Int(0),
                        Obj::Int(0),
                    ]),
                ),
                proof180_kv(
                    "BBox",
                    Obj::Array(vec![Obj::Int(0), Obj::Int(0), Obj::Int(10), Obj::Int(10)]),
                ),
            ]),
            GState::new(Matrix::IDENTITY),
        );
        assert_eq!(canvas.pixels[5 * 20 + 5], 0xFF_FF_0000);
    }
}
