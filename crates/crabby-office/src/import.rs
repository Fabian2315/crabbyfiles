//! Read-only OOXML / ODF import for Crabby Office.
//!
//! Supported, into the existing Writer / Sheets / Slides models:
//! `.docx`, `.xlsx`, `.pptx` (OOXML) and `.odt`, `.ods`, `.odp`
//! (ODF), including the macro-enabled and template variants of
//! those packages (macros are never run and are reported as a
//! warning). This is import only: nothing here writes OOXML or
//! ODF, and saving still uses the Crabby own formats. Legacy OLE
//! binaries (`.doc` / `.xls` / `.ppt`, and password-encrypted
//! OOXML, which is also an OLE container) are refused with an
//! honest [`ImportError::Unsupported`].
//!
//! The ZIP container is read with `crabby-core`'s own reader
//! (`list_zip` / `read_zip_entry`: CRC-checked, inflate-capped,
//! decompression-budgeted); XML is parsed by the small
//! namespace-agnostic parser in this module. No external
//! dependencies, no C, no network, no external entity or
//! relationship resolution: relationship targets that leave the
//! package, `<!ENTITY` declarations and external links are
//! refused or reported, never fetched.
//!
//! Fidelity is deliberately bounded and reported, not faked:
//! text, paragraph styles, run formatting, lists, tables,
//! spreadsheet values/formulas (including shared-formula
//! translation and Excel serial dates), slide shapes/geometry,
//! fills and speaker notes are imported; images, charts,
//! SmartArt/diagrams, embedded objects, headers/footers,
//! footnotes/comments, transitions/animations and similar parts
//! produce entries in [`ImportReport::warnings`] instead of
//! placeholder content pretending to be the real thing (slide
//! pictures get a labelled placeholder shape so layout survives).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

use crabby_core::archive::{list_zip, read_zip_entry, ArchiveError, ZipEntry};

use crate::sheet::{
    cf_icon_count, format_number, recalc_workbook, AutoFilter, Cell, CellAddr, CellFormat, CfKind,
    CfOp, CfRule, CfStyle, CfTextOp, CfThreshold, CfThresholdKind, ColourFilter, ColumnFilter,
    CustomCriterion, DvErrorStyle, DvKind, DvRule, DynamicFilter, DynamicFilterKind, FilterOp,
    NumFmt, Sheet, TopFilter, CF_TIME_PERIODS,
};
use crate::slides::{Deck, Layout, Shape, ShapeKind, Slide, TextAlign, CANVAS_H, CANVAS_W};
use crate::writer::{
    Align, Block, CharStyle, Document, ListKind, ParaStyle, Paragraph, Run, Table,
};

/// Caps that keep a hostile or corrupt package from exhausting
/// memory. Exceeding one is an honest error, not a truncation.
const MAX_ENTRIES: usize = 8_192;
const MAX_PART_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_XML_DEPTH: usize = 256;
const MAX_XML_NODES: usize = 1_000_000;
const MAX_BLOCKS: usize = 200_000;
const MAX_CELLS: usize = 1_000_000;
const MAX_SHEETS: usize = 256;
const MAX_SLIDES: usize = 2_000;
const MAX_SHAPES_PER_SLIDE: usize = 4_000;
const MAX_TABLE_CELLS: usize = 100_000;
const MAX_WARNINGS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportKind {
    Docx,
    Xlsx,
    Pptx,
    Odt,
    Ods,
    Odp,
}

impl ImportKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Docx => "Word document (.docx)",
            Self::Xlsx => "Excel workbook (.xlsx)",
            Self::Pptx => "PowerPoint presentation (.pptx)",
            Self::Odt => "OpenDocument text (.odt)",
            Self::Ods => "OpenDocument spreadsheet (.ods)",
            Self::Odp => "OpenDocument presentation (.odp)",
        }
    }
    pub fn extension(self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
            Self::Odt => "odt",
            Self::Ods => "ods",
            Self::Odp => "odp",
        }
    }
    pub fn is_spreadsheet(self) -> bool {
        matches!(self, Self::Xlsx | Self::Ods)
    }
    pub fn is_presentation(self) -> bool {
        matches!(self, Self::Pptx | Self::Odp)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    /// Not a ZIP package at all, or a corrupt one.
    InvalidPackage(String),
    /// A real format/feature this importer does not handle
    /// (legacy OLE binaries, encryption, unknown packages...).
    Unsupported(String),
    /// The package claims a kind but a required part is absent.
    MissingPart(String),
    /// A part is not well-formed XML, or uses a refused
    /// construct (external entities, unknown encoding...).
    InvalidXml {
        part: String,
        message: String,
    },
    /// A size/count cap above was exceeded.
    TooLarge(String),
    Io(String),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPackage(m) => write!(f, "invalid Office package: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::MissingPart(m) => write!(f, "missing package part: {m}"),
            Self::InvalidXml { part, message } => {
                write!(f, "invalid XML in {part}: {message}")
            }
            Self::TooLarge(m) => write!(f, "package too large: {m}"),
            Self::Io(m) => write!(f, "io error: {m}"),
        }
    }
}
impl std::error::Error for ImportError {}

pub type Result<T> = std::result::Result<T, ImportError>;

/// What was imported, and what was knowingly left behind.
#[derive(Clone, Debug)]
pub struct ImportReport {
    pub kind: ImportKind,
    /// Document title from core properties / ODF meta, if any.
    pub title: Option<String>,
    /// Unsupported or approximated features encountered, in the
    /// order first seen, de-duplicated. Empty means everything
    /// the importer looked at was represented in the model.
    pub warnings: Vec<String>,
    /// Index of the active sheet for workbooks (0 otherwise).
    pub active_sheet: usize,
    /// Number of package parts (ZIP entries) seen.
    pub part_count: usize,
}

impl ImportReport {
    pub fn summary(&self) -> String {
        let mut s = format!("Imported {}", self.kind.label());
        if let Some(t) = &self.title {
            s.push_str(&format!(" \"{t}\""));
        }
        if self.warnings.is_empty() {
            s.push_str(". No unsupported features found.");
        } else {
            s.push_str(&format!(
                ". {} unsupported feature(s) not imported: {}",
                self.warnings.len(),
                self.warnings.join("; ")
            ));
        }
        s
    }
}

/// One imported file, already converted to a Crabby model.
#[derive(Clone, Debug)]
pub enum ImportedOffice {
    Writer {
        document: Document,
        report: ImportReport,
    },
    Sheets {
        sheets: Vec<Sheet>,
        report: ImportReport,
    },
    Slides {
        deck: Deck,
        report: ImportReport,
    },
}

impl ImportedOffice {
    pub fn report(&self) -> &ImportReport {
        match self {
            Self::Writer { report, .. }
            | Self::Sheets { report, .. }
            | Self::Slides { report, .. } => report,
        }
    }
    pub fn kind(&self) -> ImportKind {
        self.report().kind
    }
}

/// De-duplicating warning sink with a cap, so a document with
/// ten thousand images yields one warning, not ten thousand.
#[derive(Default)]
struct Warnings {
    list: Vec<String>,
    seen: HashSet<String>,
    suppressed: usize,
}

impl Warnings {
    fn push(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if !self.seen.insert(msg.clone()) {
            return;
        }
        if self.list.len() >= MAX_WARNINGS {
            self.suppressed += 1;
            return;
        }
        self.list.push(msg);
    }
    fn finish(mut self) -> Vec<String> {
        if self.suppressed > 0 {
            self.list.push(format!(
                "and {} more unsupported feature(s)",
                self.suppressed
            ));
        }
        self.list
    }
}

// ---------------- ZIP package ----------------

struct Package<'a> {
    data: &'a [u8],
    entries: Vec<ZipEntry>,
    by_name: HashMap<String, usize>,
}

impl<'a> Package<'a> {
    fn open(data: &'a [u8]) -> Result<Self> {
        // OLE2 compound file: legacy .doc/.xls/.ppt and encrypted
        // OOXML both live in this container. Say so plainly.
        if data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
            return Err(ImportError::Unsupported(
                "legacy binary Office format (.doc/.xls/.ppt) or password-encrypted \
                 document; only OOXML (.docx/.xlsx/.pptx) and ODF (.odt/.ods/.odp) \
                 packages can be imported"
                    .into(),
            ));
        }
        let entries = list_zip(data).map_err(|e| match e {
            ArchiveError::Unsupported(m) => ImportError::Unsupported(format!("ZIP container: {m}")),
            other => ImportError::InvalidPackage(other.to_string()),
        })?;
        if entries.len() > MAX_ENTRIES {
            return Err(ImportError::TooLarge(format!(
                "{} package parts (limit {MAX_ENTRIES})",
                entries.len()
            )));
        }
        let mut total: u64 = 0;
        let mut by_name = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            total = total.saturating_add(e.uncompressed_size);
            if total > MAX_TOTAL_BYTES {
                return Err(ImportError::TooLarge(format!(
                    "parts expand past {} MiB",
                    MAX_TOTAL_BYTES / (1024 * 1024)
                )));
            }
            if e.is_dir {
                continue;
            }
            // A duplicated part name makes the package ambiguous
            // (which word/document.xml is real?); refuse it.
            if by_name.insert(e.name.clone(), i).is_some() {
                return Err(ImportError::InvalidPackage(format!(
                    "duplicate package part {:?}",
                    e.name
                )));
            }
        }
        Ok(Self {
            data,
            entries,
            by_name,
        })
    }

    fn has(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.name.as_str())
    }

    fn read(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let Some(&i) = self.by_name.get(name) else {
            return Ok(None);
        };
        let entry = &self.entries[i];
        if entry.uncompressed_size > MAX_PART_BYTES {
            return Err(ImportError::TooLarge(format!(
                "part {name} expands to {} MiB (limit {} MiB)",
                entry.uncompressed_size / (1024 * 1024),
                MAX_PART_BYTES / (1024 * 1024)
            )));
        }
        let bytes = read_zip_entry(self.data, entry).map_err(|e| match e {
            ArchiveError::Unsupported(m) => ImportError::Unsupported(format!(
                "part {name} uses unsupported compression/encryption ({m})"
            )),
            ArchiveError::LimitExceeded(m) => ImportError::TooLarge(m),
            other => ImportError::InvalidPackage(format!("part {name}: {other}")),
        })?;
        Ok(Some(bytes))
    }

    fn read_required(&self, name: &str) -> Result<Vec<u8>> {
        self.read(name)?
            .ok_or_else(|| ImportError::MissingPart(name.to_string()))
    }

    fn xml(&self, name: &str) -> Result<Option<Xml>> {
        match self.read(name)? {
            Some(bytes) => Ok(Some(parse_xml(&bytes, name)?)),
            None => Ok(None),
        }
    }

    fn xml_required(&self, name: &str) -> Result<Xml> {
        let bytes = self.read_required(name)?;
        parse_xml(&bytes, name)
    }

    /// Warn once per class of part we knowingly do not import.
    fn warn_unimported_parts(&self, w: &mut Warnings) {
        let checks: &[(&str, &str)] = &[
            ("vbaProject", "macros (never run, not imported)"),
            ("/media/", "embedded media files"),
            ("/embeddings/", "embedded OLE objects"),
            ("/charts/", "charts"),
            ("/diagrams/", "SmartArt/diagrams"),
            ("customXml/", "custom XML parts"),
            ("externalLinks/", "external workbook links"),
            ("word/header", "headers"),
            ("word/footer", "footers"),
            ("word/footnotes", "footnotes"),
            ("word/endnotes", "endnotes"),
            ("word/comments", "comments"),
            ("Pictures/", "embedded pictures"),
        ];
        for (needle, label) in checks {
            if self.names().any(|n| n.contains(needle)) {
                w.push(format!("{label} not imported"));
            }
        }
    }
}

// ---------------- minimal XML ----------------

#[derive(Clone, Debug)]
enum XmlChild {
    El(Xml),
    Text(String),
}

/// One XML element. Names are kept whole (`w:p`) and matched by
/// local name (`p`), so prefix choices in the file do not matter.
#[derive(Clone, Debug)]
struct Xml {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlChild>,
}

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

impl Xml {
    fn local(&self) -> &str {
        local_name(&self.name)
    }
    /// Attribute by local name (`w:val` and `val` both match "val").
    fn attr(&self, local: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| local_name(n) == local)
            .map(|(_, v)| v.as_str())
    }
    /// Attribute with an exact prefix (`r:id`), falling back to
    /// the local name. Needed where a plain `id` attribute and
    /// `r:id` coexist (PPTX `p:sldId`).
    fn attr_prefixed(&self, prefix: &str, local: &str) -> Option<&str> {
        let full = format!("{prefix}:{local}");
        self.attrs
            .iter()
            .find(|(n, _)| n == &full)
            .or_else(|| self.attrs.iter().find(|(n, _)| local_name(n) == local))
            .map(|(_, v)| v.as_str())
    }
    fn elements(&self) -> impl Iterator<Item = &Xml> {
        self.children.iter().filter_map(|c| match c {
            XmlChild::El(e) => Some(e),
            XmlChild::Text(_) => None,
        })
    }
    fn child(&self, local: &str) -> Option<&Xml> {
        self.elements().find(|e| e.local() == local)
    }
    fn children_named<'a>(&'a self, local: &'a str) -> impl Iterator<Item = &'a Xml> + 'a {
        self.elements().filter(move |e| e.local() == local)
    }
    fn has_descendant(&self, local: &str) -> bool {
        self.elements()
            .any(|e| e.local() == local || e.has_descendant(local))
    }
    /// All descendant text, in document order.
    fn text_all(&self) -> String {
        let mut out = String::new();
        self.push_text(&mut out, None);
        out
    }
    /// Descendant text, skipping subtrees with the given local
    /// name (e.g. phonetic guides `rPh` in shared strings).
    fn text_excluding(&self, skip_local: &str) -> String {
        let mut out = String::new();
        self.push_text(&mut out, Some(skip_local));
        out
    }
    fn push_text(&self, out: &mut String, skip: Option<&str>) {
        for c in &self.children {
            match c {
                XmlChild::Text(t) => out.push_str(t),
                XmlChild::El(e) => {
                    if Some(e.local()) != skip {
                        e.push_text(out, skip);
                    }
                }
            }
        }
    }
    /// First descendant (depth-first, self excluded) with local name.
    fn find_descendant(&self, local: &str) -> Option<&Xml> {
        for e in self.elements() {
            if e.local() == local {
                return Some(e);
            }
            if let Some(found) = e.find_descendant(local) {
                return Some(found);
            }
        }
        None
    }
}

fn is_xml_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// Validate an XML declaration at offset 0, if present: pseudo-
/// attributes in order (`version`, then `encoding`, then
/// `standalone`), no duplicates, version 1.0, and an encoding
/// that matches the bytes actually decoded. A second, ignored
/// `encoding=` must not contradict the first, and UTF-16 bytes
/// must not declare UTF-8 (or vice versa).
fn validate_xml_decl(text: &str, utf16_source: bool, part: &str) -> Result<()> {
    let err = |m: &str| ImportError::InvalidXml {
        part: part.to_string(),
        message: m.to_string(),
    };
    let Some(rest) = text.strip_prefix("<?xml") else {
        return Ok(());
    };
    // `<?xml-stylesheet ...?>` / `<?xmlfoo?>` are processing
    // instructions, not a declaration.
    match rest.chars().next() {
        Some(c) if is_xml_ws(c) || c == '?' => {}
        _ => return Ok(()),
    }
    let end = rest
        .find("?>")
        .ok_or_else(|| err("unterminated XML declaration"))?;
    let inner = &rest[..end];
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0usize;
    let mut last_order: Option<usize> = None;
    let mut seen_version = false;
    while i < chars.len() {
        let ws_start = i;
        while i < chars.len() && is_xml_ws(chars[i]) {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if i == ws_start {
            return Err(err("XML declaration attributes need whitespace separation"));
        }
        let name_start = i;
        while i < chars.len() && chars[i].is_ascii_lowercase() {
            i += 1;
        }
        let name: String = chars[name_start..i].iter().collect();
        let order = match name.as_str() {
            "version" => 0,
            "encoding" => 1,
            "standalone" => 2,
            _ => return Err(err("unknown XML declaration attribute")),
        };
        if last_order.is_some_and(|last| order <= last) {
            return Err(err("XML declaration attributes out of order or duplicated"));
        }
        last_order = Some(order);
        while i < chars.len() && is_xml_ws(chars[i]) {
            i += 1;
        }
        if chars.get(i) != Some(&'=') {
            return Err(err("XML declaration attribute without '='"));
        }
        i += 1;
        while i < chars.len() && is_xml_ws(chars[i]) {
            i += 1;
        }
        let quote = *chars
            .get(i)
            .filter(|c| **c == '"' || **c == '\'')
            .ok_or_else(|| err("XML declaration value is not quoted"))?;
        i += 1;
        let value_start = i;
        while i < chars.len() && chars[i] != quote {
            if chars[i] == '<' {
                return Err(err("'<' in XML declaration value"));
            }
            i += 1;
        }
        if i >= chars.len() {
            return Err(err("unterminated XML declaration value"));
        }
        let value: String = chars[value_start..i].iter().collect();
        i += 1;
        match name.as_str() {
            "version" => {
                seen_version = true;
                if value != "1.0" {
                    return Err(ImportError::Unsupported(format!(
                        "XML version {value:?} in {part} (only 1.0 is decoded)"
                    )));
                }
            }
            "encoding" => {
                let enc = value.to_ascii_lowercase();
                if value.is_empty()
                    || !value
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                {
                    return Err(err("bad XML encoding name"));
                }
                if utf16_source {
                    if !matches!(enc.as_str(), "utf-16" | "utf16" | "utf-16le" | "utf-16be") {
                        return Err(err(
                            "XML declaration encoding does not match the UTF-16 bytes",
                        ));
                    }
                } else if enc == "us-ascii" {
                    if !text.is_ascii() {
                        return Err(err("part declares us-ascii but holds non-ASCII bytes"));
                    }
                } else if matches!(enc.as_str(), "utf-16" | "utf16" | "utf-16le" | "utf-16be") {
                    return Err(err(
                        "XML declaration encoding does not match the UTF-8 bytes",
                    ));
                } else if enc != "utf-8" && enc != "utf8" {
                    return Err(ImportError::Unsupported(format!(
                        "XML encoding {value:?} in {part} (only UTF-8/UTF-16 are decoded)"
                    )));
                }
            }
            _ => {
                if value != "yes" && value != "no" {
                    return Err(err("standalone must be \"yes\" or \"no\""));
                }
            }
        }
    }
    if !seen_version {
        return Err(err("XML declaration without a version"));
    }
    Ok(())
}

fn decode_xml_bytes(bytes: &[u8], part: &str) -> Result<String> {
    let err = |m: &str| ImportError::InvalidXml {
        part: part.to_string(),
        message: m.to_string(),
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let text = decode_utf16(rest, true).ok_or_else(|| err("truncated UTF-16LE text"))?;
        validate_xml_decl(&text, true, part)?;
        return Ok(text);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let text = decode_utf16(rest, false).ok_or_else(|| err("truncated UTF-16BE text"))?;
        validate_xml_decl(&text, true, part)?;
        return Ok(text);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = std::str::from_utf8(bytes).map_err(|_| err("part is not valid UTF-8"))?;
    validate_xml_decl(text, false, part)?;
    Ok(text.to_string())
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| {
            if little_endian {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    String::from_utf16(&units).ok()
}

fn xml_unescape(s: &str, part: &str) -> Result<String> {
    if !s.contains('&') {
        return Ok(s.to_string());
    }
    let err = |m: String| ImportError::InvalidXml {
        part: part.to_string(),
        message: m,
    };
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after
            .find(';')
            .ok_or_else(|| err("unterminated entity reference".into()))?;
        if semi > 12 {
            return Err(err("entity reference too long".into()));
        }
        let ent = &after[..semi];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                if ent.len() == 2 || !ent[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(err(format!("bad character reference &{ent};")));
                }
                let n = u32::from_str_radix(&ent[2..], 16)
                    .map_err(|_| err(format!("bad character reference &{ent};")))?;
                out.push(checked_char(n).ok_or_else(|| {
                    err(format!(
                        "character reference &{ent}; is not a valid XML character"
                    ))
                })?);
            }
            _ if ent.starts_with('#') => {
                if ent.len() == 1 || !ent[1..].bytes().all(|b| b.is_ascii_digit()) {
                    return Err(err(format!("bad character reference &{ent};")));
                }
                let n: u32 = ent[1..]
                    .parse()
                    .map_err(|_| err(format!("bad character reference &{ent};")))?;
                out.push(checked_char(n).ok_or_else(|| {
                    err(format!(
                        "character reference &{ent}; is not a valid XML character"
                    ))
                })?);
            }
            // No DTD is ever read, so no other entity can be
            // defined. Refusing is the XXE-safe answer.
            _ => {
                return Err(err(format!(
                    "undefined entity &{ent}; (external entities are never resolved)"
                )))
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn checked_char(n: u32) -> Option<char> {
    let c = char::from_u32(n)?;
    // XML 1.0 Char production (proof54): tab/LF/CR, then
    // #x20..#xD7FF / #xE000..#xFFFD / supplementary planes.
    // NUL, other C0 controls and #xFFFE/#xFFFF are not XML
    // characters however they are spelled.
    if matches!(c, '\t' | '\n' | '\r')
        || ('\u{20}'..='\u{d7ff}').contains(&c)
        || ('\u{e000}'..='\u{fffd}').contains(&c)
        || c >= '\u{10000}'
    {
        Some(c)
    } else {
        None
    }
}

fn valid_xml_name(name: &str) -> bool {
    // Namespace-aware-ish Name: at most one colon, neither
    // leading/trailing; start alphabetic or '_', then
    // alphanumeric / '.' / '-' / '_' / ':'.
    if name.is_empty() || name.matches(':').count() > 1 {
        return false;
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    if name.ends_with(':') {
        return false;
    }
    chars.all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

/// Parse one XML part. Comments, processing instructions and a
/// plain `<!DOCTYPE>` are skipped; `<!ENTITY` is refused.
fn parse_xml(bytes: &[u8], part: &str) -> Result<Xml> {
    let text = decode_xml_bytes(bytes, part)?;
    let err = |m: &str| ImportError::InvalidXml {
        part: part.to_string(),
        message: m.to_string(),
    };
    if text.chars().any(|c| checked_char(c as u32).is_none()) {
        return Err(err("part holds a character that is not valid XML"));
    }
    let b = text.as_bytes();
    let mut pos = 0usize;
    let mut stack: Vec<Xml> = Vec::new();
    let mut root: Option<Xml> = None;
    let mut nodes = 0usize;
    let mut seen_doctype = false;
    let mut doctype_name: Option<String> = None;

    let push_node = |stack: &mut Vec<Xml>, root: &mut Option<Xml>, node: Xml| -> Result<()> {
        if let Some(parent) = stack.last_mut() {
            parent.children.push(XmlChild::El(node));
            Ok(())
        } else if root.is_none() {
            *root = Some(node);
            Ok(())
        } else {
            Err(err("multiple root elements"))
        }
    };

    while pos < b.len() {
        if b[pos] != b'<' {
            // Text run up to the next markup.
            let start = pos;
            while pos < b.len() && b[pos] != b'<' {
                pos += 1;
            }
            let raw = &text[start..pos];
            if raw.contains("]]>") {
                return Err(err("']]>' in character data"));
            }
            if let Some(parent) = stack.last_mut() {
                let decoded = xml_unescape(raw, part)?;
                if !decoded.is_empty() {
                    parent.children.push(XmlChild::Text(decoded));
                }
            } else if !raw.chars().all(is_xml_ws) {
                // Only XML whitespace may surround the root; a
                // no-break/ideographic space is character data.
                return Err(err("text outside the root element"));
            }
            continue;
        }
        // Markup.
        if text[pos..].starts_with("<!--") {
            let end = text[pos + 4..]
                .find("-->")
                .ok_or_else(|| err("unterminated comment"))?;
            let content = &text[pos + 4..pos + 4 + end];
            if content.contains("--") || content.ends_with('-') {
                return Err(err("comment holds '--'"));
            }
            pos += 4 + end + 3;
        } else if text[pos..].starts_with("<![CDATA[") {
            let end = text[pos + 9..]
                .find("]]>")
                .ok_or_else(|| err("unterminated CDATA section"))?;
            let raw = &text[pos + 9..pos + 9 + end];
            match stack.last_mut() {
                Some(parent) => parent.children.push(XmlChild::Text(raw.to_string())),
                None => return Err(err("CDATA outside the root element")),
            }
            pos += 9 + end + 3;
        } else if text[pos..].starts_with("<?") {
            let end = text[pos + 2..]
                .find("?>")
                .ok_or_else(|| err("unterminated processing instruction"))?;
            let target = text[pos + 2..pos + 2 + end]
                .split(is_xml_ws)
                .next()
                .unwrap_or("");
            // `xml` is reserved for the declaration, which is
            // only a declaration at offset 0.
            if !valid_xml_name(target) || (target.eq_ignore_ascii_case("xml") && pos != 0) {
                return Err(err("bad processing-instruction target"));
            }
            pos += 2 + end + 2;
        } else if text[pos..].starts_with("<!") {
            // DOCTYPE or another declaration. An internal subset
            // may carry ENTITY declarations: refuse those
            // outright, skip a plain DOCTYPE.
            // Only a plain DOCTYPE before the root, once. Any
            // other `<!...>` declaration, an internal subset
            // (which can carry ENTITY/ATTLIST defaults), or a
            // second/late DOCTYPE is refused, not skipped.
            if !text[pos..].starts_with("<!DOCTYPE")
                || seen_doctype
                || root.is_some()
                || !stack.is_empty()
            {
                return Err(err("unexpected markup declaration"));
            }
            seen_doctype = true;
            let mut i = pos;
            let mut closed = false;
            let mut quote = 0u8;
            while i < b.len() {
                match b[i] {
                    q @ (b'"' | b'\'') if quote == 0 => quote = q,
                    q if q == quote => quote = 0,
                    b'[' if quote == 0 => {
                        return Err(ImportError::Unsupported(format!(
                            "XML internal subset in {part} is refused (XXE protection)"
                        )));
                    }
                    b'>' if quote == 0 => {
                        closed = true;
                        break;
                    }
                    _ => {}
                }
                i += 1;
            }
            if !closed {
                return Err(err("unterminated declaration"));
            }
            // Grammar: `<!DOCTYPE Name (SYSTEM "lit" |
            // PUBLIC "lit" "lit")?>`. The external subset is
            // never fetched; anything else trailing the name
            // is junk, not a plain DOCTYPE to skip.
            let decl = &text[pos + "<!DOCTYPE".len()..i];
            let mut rest = decl;
            if !rest.starts_with(is_xml_ws) {
                return Err(err("DOCTYPE without a name"));
            }
            rest = rest.trim_start_matches(is_xml_ws);
            let name_end = rest.find(is_xml_ws).unwrap_or(rest.len());
            let (name, tail) = rest.split_at(name_end);
            if !valid_xml_name(name) {
                return Err(err("bad DOCTYPE name"));
            }
            doctype_name = Some(name.to_string());
            let mut tail = tail.trim_matches(is_xml_ws);
            if !tail.is_empty() {
                fn quoted<'a>(t: &'a str) -> Option<&'a str> {
                    let t = t.trim_start_matches(is_xml_ws);
                    let quote = t.chars().next().filter(|c| *c == '"' || *c == '\'')?;
                    let after = &t[quote.len_utf8()..];
                    let close = after.find(quote)?;
                    Some(&after[close + quote.len_utf8()..])
                }
                if let Some(after) = tail.strip_prefix("SYSTEM") {
                    if !after.starts_with(is_xml_ws) {
                        return Err(err("bad DOCTYPE external id"));
                    }
                    tail = quoted(after).ok_or_else(|| err("bad DOCTYPE external id"))?;
                } else if let Some(after) = tail.strip_prefix("PUBLIC") {
                    if !after.starts_with(is_xml_ws) {
                        return Err(err("bad DOCTYPE external id"));
                    }
                    let after = quoted(after).ok_or_else(|| err("bad DOCTYPE external id"))?;
                    tail = quoted(after).ok_or_else(|| err("bad DOCTYPE external id"))?;
                } else {
                    return Err(err("junk after DOCTYPE name"));
                }
                if !tail.trim_matches(is_xml_ws).is_empty() {
                    return Err(err("junk after DOCTYPE external id"));
                }
            }
            pos = i + 1;
        } else if text[pos..].starts_with("</") {
            let end = text[pos..]
                .find('>')
                .ok_or_else(|| err("unterminated end tag"))?;
            let raw_name = &text[pos + 2..pos + end];
            let name = raw_name.trim_end_matches(is_xml_ws);
            if !valid_xml_name(name) {
                return Err(err("bad end-tag name"));
            }
            let node = stack
                .pop()
                .ok_or_else(|| err("end tag without a start tag"))?;
            if node.name != name {
                return Err(err("mismatched end tag"));
            }
            push_node(&mut stack, &mut root, node)?;
            pos += end + 1;
        } else {
            // Start tag (possibly self-closing).
            nodes += 1;
            if nodes > MAX_XML_NODES {
                return Err(ImportError::TooLarge(format!(
                    "{part} has more than {MAX_XML_NODES} elements"
                )));
            }
            if stack.len() >= MAX_XML_DEPTH {
                return Err(ImportError::TooLarge(format!(
                    "{part} nests deeper than {MAX_XML_DEPTH} elements"
                )));
            }
            let (node, self_closing, next) = parse_start_tag(&text, pos, part)?;
            pos = next;
            if self_closing {
                push_node(&mut stack, &mut root, node)?;
            } else {
                stack.push(node);
            }
        }
    }
    if !stack.is_empty() {
        return Err(err("unterminated element"));
    }
    let root = root.ok_or_else(|| err("no root element"))?;
    if let Some(name) = &doctype_name {
        if name != &root.name {
            return Err(err("DOCTYPE name does not match the root element"));
        }
    }
    Ok(root)
}

/// Parse `<name attr="v" ...>` or `<name .../>` at `pos`.
/// Returns the element, whether it self-closed, and the offset
/// just past `>`.
fn parse_start_tag(text: &str, pos: usize, part: &str) -> Result<(Xml, bool, usize)> {
    let err = |m: &str| ImportError::InvalidXml {
        part: part.to_string(),
        message: m.to_string(),
    };
    let b = text.as_bytes();
    let mut i = pos + 1;
    let name_start = i;
    while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' && b[i] != b'/' {
        i += 1;
    }
    if i == name_start {
        return Err(err("empty element name"));
    }
    let name = text[name_start..i].to_string();
    if !valid_xml_name(&name) {
        return Err(err("bad element name"));
    }
    let mut attrs: Vec<(String, String)> = Vec::new();
    loop {
        let ws_start = i;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let had_ws = i > ws_start;
        if i >= b.len() {
            return Err(err("unterminated start tag"));
        }
        if b[i] == b'>' {
            return Ok((
                Xml {
                    name,
                    attrs,
                    children: Vec::new(),
                },
                false,
                i + 1,
            ));
        }
        if b[i] == b'/' {
            if b.get(i + 1) == Some(&b'>') {
                return Ok((
                    Xml {
                        name,
                        attrs,
                        children: Vec::new(),
                    },
                    true,
                    i + 2,
                ));
            }
            return Err(err("stray '/' in start tag"));
        }
        // Attributes are whitespace-separated: `x="1"y="2"`
        // is not two attributes.
        if !had_ws {
            return Err(err("attributes need whitespace separation"));
        }
        // Attribute name.
        let a_start = i;
        while i < b.len()
            && !b[i].is_ascii_whitespace()
            && b[i] != b'='
            && b[i] != b'>'
            && b[i] != b'/'
        {
            i += 1;
        }
        if i == a_start {
            return Err(err("bad attribute"));
        }
        let a_name = text[a_start..i].to_string();
        if !valid_xml_name(&a_name) {
            return Err(err("bad attribute name"));
        }
        if attrs.iter().any(|(n, _)| n == &a_name) {
            return Err(err("duplicate attribute"));
        }
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            return Err(err("attribute without a value"));
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let quote = *b.get(i).ok_or_else(|| err("unterminated attribute"))?;
        if quote != b'"' && quote != b'\'' {
            return Err(err("attribute value is not quoted"));
        }
        i += 1;
        let v_start = i;
        while i < b.len() && b[i] != quote {
            if b[i] == b'<' {
                return Err(err("'<' in attribute value"));
            }
            i += 1;
        }
        if i >= b.len() {
            return Err(err("unterminated attribute value"));
        }
        let raw = &text[v_start..i];
        i += 1;
        // Attribute-value normalisation for literal whitespace,
        // then entity expansion (character references survive
        // because they are not literal whitespace).
        let normalised: String = raw
            .chars()
            .map(|c| {
                if matches!(c, '\t' | '\n' | '\r') {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        let value = xml_unescape(&normalised, part)?;
        attrs.push((a_name, value));
    }
}

// ---------------- shared helpers ----------------

/// `RRGGBB`, `#RRGGBB` or `AARRGGBB` to 0xRRGGBB. `auto` and
/// theme references return `None` (theme ink).
fn parse_color(s: &str) -> Option<u32> {
    let s = s.trim();
    let s = s.strip_prefix('#').unwrap_or(s);
    if s.eq_ignore_ascii_case("auto") || s.is_empty() {
        return None;
    }
    // Hex digits only: `+F0000`/`##FF0000` are not colours.
    if !matches!(s.len(), 6 | 8) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let v = u32::from_str_radix(s, 16).ok()?;
    match s.len() {
        6 => Some(v),
        _ => Some(v & 0x00FF_FFFF),
    }
}

/// OOXML on/off element: `<w:b/>` is true, `<w:b w:val="0"/>` false.
fn on_off(el: Option<&Xml>) -> bool {
    match el {
        None => false,
        Some(e) => match e.attr("val") {
            None => true,
            // Unknown spellings fail closed, not true.
            Some(v) => matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "on" | "yes"
            ),
        },
    }
}

fn attr_f64(el: &Xml, local: &str) -> Option<f64> {
    el.attr(local)
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|n| n.is_finite())
}
fn attr_i64(el: &Xml, local: &str) -> Option<i64> {
    el.attr(local).and_then(|v| v.trim().parse().ok())
}

/// Length with an ODF/CSS unit, returned in points.
/// Bare numbers are points. Percentages return `None`.
fn length_pt(s: &str) -> Option<f64> {
    let s = s.trim();
    let split = s
        .find(|c: char| c.is_ascii_alphabetic() || c == '%')
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: f64 = num.trim().parse().ok()?;
    let factor = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "pt" => 1.0,
        "in" => 72.0,
        "cm" => 72.0 / 2.54,
        "mm" => 72.0 / 25.4,
        "pc" => 12.0,
        "px" => 0.75,
        _ => return None,
    };
    let out = n * factor;
    out.is_finite().then_some(out)
}

/// Resolve a relationship target against its source part's
/// directory. Targets that escape the package root, or are
/// absolute URIs, return `None` (never fetched).
fn resolve_target(base_dir: &str, target: &str) -> Option<String> {
    let target = target.trim();
    // Any scheme (`file:`, `data:`, `C:`...), backslash
    // separator, fragment/query, protocol-relative `//host`,
    // or control/format character is not a package part.
    if target.is_empty()
        || target.starts_with("//")
        || target.contains('\\')
        || target.contains('#')
        || target.contains('?')
        || target.chars().any(|c| c.is_control())
        || target
            .split('/')
            .next()
            .is_some_and(|first| first.contains(':'))
    {
        return None;
    }
    let decoded = percent_decode(target)?;
    if decoded.contains('\\')
        || decoded.chars().any(|c| c.is_control())
        || decoded
            .split('/')
            .next()
            .is_some_and(|first| first.contains(':'))
    {
        return None;
    }
    let joined = if let Some(abs) = decoded.strip_prefix('/') {
        abs.to_string()
    } else if base_dir.is_empty() {
        decoded.clone()
    } else {
        format!("{base_dir}/{decoded}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn percent_decode(s: &str) -> Option<String> {
    // Strict: a malformed escape or non-UTF-8 result must not
    // lossy-alias a different package part.
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len()
                || !(b[i + 1] as char).is_ascii_hexdigit()
                || !(b[i + 2] as char).is_ascii_hexdigit()
            {
                return None;
            }
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Relationship id -> (resolved target, type) for a `.rels` part.
fn read_rels(
    pkg: &Package,
    rels_part: &str,
    base_dir: &str,
) -> Result<HashMap<String, (String, String)>> {
    let mut map = HashMap::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    if let Some(root) = pkg.xml(rels_part)? {
        for rel in root.children_named("Relationship") {
            let (Some(id), Some(target)) = (rel.attr("Id"), rel.attr("Target")) else {
                continue;
            };
            // A duplicate Id is a spliced .rels: the second
            // entry must not redirect the first one's target.
            if !seen_ids.insert(id.to_string()) {
                return Err(ImportError::InvalidXml {
                    part: rels_part.to_string(),
                    message: format!("duplicate relationship id {id:?}"),
                });
            }
            if rel
                .attr("TargetMode")
                .is_some_and(|m| !m.eq_ignore_ascii_case("Internal"))
            {
                continue;
            }
            if let Some(resolved) = resolve_target(base_dir, target) {
                map.insert(
                    id.to_string(),
                    (resolved, rel.attr("Type").unwrap_or("").to_string()),
                );
            }
        }
    }
    Ok(map)
}

/// Core-properties / ODF-meta title, if present.
fn package_title(pkg: &Package) -> Result<Option<String>> {
    for part in ["docProps/core.xml", "meta.xml"] {
        if let Some(root) = pkg.xml(part)? {
            if let Some(t) = root.find_descendant("title") {
                let title = t.text_all().trim().to_string();
                if !title.is_empty() {
                    return Ok(Some(title));
                }
            }
        }
    }
    Ok(None)
}

/// Cell input that preserves a string cell as text even when it
/// looks like a number/boolean/formula (leading-apostrophe text
/// marker, as in Excel; see `sheet::literal_value`).
fn text_cell_input(s: &str) -> String {
    let t = s.trim();
    let looks_typed = s.starts_with('=')
        || s.starts_with('\'')
        || t.eq_ignore_ascii_case("true")
        || t.eq_ignore_ascii_case("false")
        || t.parse::<f64>().is_ok()
        || t.strip_prefix('$')
            .map(|r| r.replace(',', "").parse::<f64>().is_ok())
            .unwrap_or(false)
        || t.strip_suffix('%')
            .map(|r| r.parse::<f64>().is_ok())
            .unwrap_or(false);
    if looks_typed {
        format!("'{s}")
    } else {
        s.to_string()
    }
}

fn finish_document(title: String, mut blocks: Vec<Block>) -> Document {
    if blocks.is_empty() {
        blocks.push(Block::Para(Paragraph::new("")));
    }
    let mut doc = Document::new(title);
    doc.blocks = blocks;
    doc.dirty = false;
    doc
}

// ---------------- detection + public API ----------------

/// Exact OOXML main-part content types: (kind, macro-enabled,
/// template). Substring matches are not kinds: a type that
/// merely contains `wordprocessingml.document` is a spoof, and
/// the macro-enabled spellings (`ms-word...macroEnabled`) do
/// not contain the plain ones at all.
fn main_content_kind(ct: &str) -> Option<(ImportKind, bool, bool)> {
    use ImportKind::{Docx, Pptx, Xlsx};
    Some(match ct {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml" => {
            (Docx, false, false)
        }
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml" => {
            (Docx, false, true)
        }
        "application/vnd.ms-word.document.macroEnabled.main+xml" => (Docx, true, false),
        "application/vnd.ms-word.template.macroEnabledTemplate.main+xml" => (Docx, true, true),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml" => {
            (Xlsx, false, false)
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml" => {
            (Xlsx, false, true)
        }
        "application/vnd.ms-excel.sheet.macroEnabled.main+xml" => (Xlsx, true, false),
        "application/vnd.ms-excel.template.macroEnabled.main+xml" => (Xlsx, true, true),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml" => {
            (Pptx, false, false)
        }
        "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml" => {
            (Pptx, false, true)
        }
        "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml" => {
            (Pptx, false, false)
        }
        "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml" => (Pptx, true, false),
        "application/vnd.ms-powerpoint.template.macroEnabled.main+xml" => (Pptx, true, true),
        "application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml" => (Pptx, true, false),
        _ => return None,
    })
}

fn canonical_main_part(kind: ImportKind) -> Option<&'static str> {
    match kind {
        ImportKind::Docx => Some("word/document.xml"),
        ImportKind::Xlsx => Some("xl/workbook.xml"),
        ImportKind::Pptx => Some("ppt/presentation.xml"),
        _ => None,
    }
}

fn detect_in_package(pkg: &Package, w: &mut Warnings) -> Result<ImportKind> {
    // Every signal is collected and cross-checked: a package
    // carrying two documents (spliced parts, two main content
    // types, an ODF mimetype beside OOXML parts) is refused
    // instead of silently importing one and dropping the rest.
    let present_mains: Vec<ImportKind> = [
        (ImportKind::Docx, "word/document.xml"),
        (ImportKind::Xlsx, "xl/workbook.xml"),
        (ImportKind::Pptx, "ppt/presentation.xml"),
    ]
    .into_iter()
    .filter(|(_, part)| pkg.has(part))
    .map(|(kind, _)| kind)
    .collect();
    if present_mains.len() > 1 {
        return Err(ImportError::InvalidPackage(
            "package carries more than one OOXML main part".into(),
        ));
    }

    // ODF: the `mimetype` part names the document type. It is
    // exact ASCII, not lossy-decoded or Unicode-trimmed, and an
    // unrecognised mimetype is not a cue to guess from parts.
    let mut odf_kind = None;
    if let Some(mime_bytes) = pkg.read("mimetype")? {
        let mime = std::str::from_utf8(&mime_bytes)
            .map_err(|_| ImportError::InvalidPackage("mimetype part is not valid UTF-8".into()))?;
        let mime = mime.trim_matches(|c: char| c.is_ascii_whitespace());
        let kind = match mime {
            "application/vnd.oasis.opendocument.text" => Some((ImportKind::Odt, false)),
            "application/vnd.oasis.opendocument.text-template" => Some((ImportKind::Odt, true)),
            "application/vnd.oasis.opendocument.spreadsheet" => Some((ImportKind::Ods, false)),
            "application/vnd.oasis.opendocument.spreadsheet-template" => {
                Some((ImportKind::Ods, true))
            }
            "application/vnd.oasis.opendocument.presentation" => Some((ImportKind::Odp, false)),
            "application/vnd.oasis.opendocument.presentation-template" => {
                Some((ImportKind::Odp, true))
            }
            _ => None,
        };
        match kind {
            Some((kind, template)) => {
                if template {
                    w.push("template package imported as a document");
                }
                odf_kind = Some(kind);
            }
            None if mime.starts_with("application/vnd.oasis.opendocument.") => {
                return Err(ImportError::Unsupported(format!(
                    "OpenDocument type {mime:?} (only text, spreadsheet and presentation are imported)"
                )));
            }
            None if mime == "application/epub+zip" => {
                return Err(ImportError::Unsupported(
                    "EPUB ebook package, not an Office document".into(),
                ));
            }
            None => {
                return Err(ImportError::Unsupported(format!(
                    "package mimetype {mime:?} is not a recognised Office document"
                )));
            }
        }
    }

    // OOXML: [Content_Types].xml names the main part type.
    // Only an `Override` for the canonical main part with an
    // exact main content type declares a kind; a main type on
    // any other part, a bogus type on the main part, a
    // duplicate Override, or two declared kinds are splices.
    let mut declared: Option<ImportKind> = None;
    if let Some(root) = pkg.xml("[Content_Types].xml")? {
        let mut seen_parts: HashSet<String> = HashSet::new();
        for el in root.elements() {
            if el.local() != "Override" {
                continue;
            }
            let Some(part_name) = el.attr("PartName") else {
                continue;
            };
            if !seen_parts.insert(part_name.to_ascii_lowercase()) {
                return Err(ImportError::InvalidPackage(format!(
                    "duplicate [Content_Types] Override for {part_name:?}"
                )));
            }
            let Some(ct) = el.attr("ContentType") else {
                continue;
            };
            match main_content_kind(ct) {
                Some((kind, macro_enabled, template)) => {
                    let canonical = canonical_main_part(kind).unwrap();
                    if part_name != format!("/{canonical}") {
                        return Err(ImportError::InvalidPackage(format!(
                            "main content type declared for {part_name:?}, not /{canonical}"
                        )));
                    }
                    if declared.is_some_and(|d| d != kind) {
                        return Err(ImportError::InvalidPackage(
                            "package declares more than one OOXML main content type".into(),
                        ));
                    }
                    declared = Some(kind);
                    if macro_enabled {
                        w.push("macro-enabled package: macros are never run and were not imported");
                    }
                    if template {
                        w.push("template package imported as a document");
                    }
                }
                None => {
                    // A non-main type on a canonical main part
                    // contradicts the part that is actually there.
                    for kind in [ImportKind::Docx, ImportKind::Xlsx, ImportKind::Pptx] {
                        if part_name == format!("/{}", canonical_main_part(kind).unwrap()) {
                            return Err(ImportError::InvalidPackage(format!(
                                "main part {part_name:?} declares non-main content type {ct:?}"
                            )));
                        }
                    }
                }
            }
        }
    }

    if let Some(kind) = odf_kind {
        if declared.is_some() || !present_mains.is_empty() {
            return Err(ImportError::InvalidPackage(
                "package carries both an ODF mimetype and OOXML main parts".into(),
            ));
        }
        return Ok(kind);
    }
    if let Some(kind) = declared {
        if present_mains.iter().any(|present| *present != kind) {
            return Err(ImportError::InvalidPackage(
                "declared main content type does not match the main part present".into(),
            ));
        }
        return Ok(kind);
    }
    // Fall back to the main part's presence (some generators
    // write a minimal or missing [Content_Types].xml).
    if let Some(kind) = present_mains.first() {
        return Ok(*kind);
    }
    if let Some(content) = pkg.xml("content.xml")? {
        if let Some(body) = content.child("body") {
            for el in body.elements() {
                match el.local() {
                    "text" => return Ok(ImportKind::Odt),
                    "spreadsheet" => return Ok(ImportKind::Ods),
                    "presentation" => return Ok(ImportKind::Odp),
                    _ => {}
                }
            }
        }
    }
    Err(ImportError::Unsupported(
        "ZIP package is not a recognised OOXML (.docx/.xlsx/.pptx) or ODF \
         (.odt/.ods/.odp) document"
            .into(),
    ))
}

/// Detect the kind of an Office package without importing it.
pub fn detect_kind(bytes: &[u8]) -> Result<ImportKind> {
    let pkg = Package::open(bytes)?;
    let mut w = Warnings::default();
    detect_in_package(&pkg, &mut w)
}

/// Import any supported package, dispatching on its content
/// (not on a file name).
pub fn import_office(bytes: &[u8]) -> Result<ImportedOffice> {
    let pkg = Package::open(bytes)?;
    let mut w = Warnings::default();
    let kind = detect_in_package(&pkg, &mut w)?;
    import_from_package(&pkg, kind, w)
}

/// Read and import a file from disk. The title falls back to
/// the file name stem when the package carries none.
pub fn import_path(path: &Path) -> Result<ImportedOffice> {
    let bytes =
        std::fs::read(path).map_err(|e| ImportError::Io(format!("{}: {e}", path.display())))?;
    let mut imported = import_office(&bytes)?;
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty());
    if let Some(stem) = stem {
        match &mut imported {
            ImportedOffice::Writer { document, report } => {
                if report.title.is_none() {
                    document.title = stem;
                }
            }
            ImportedOffice::Slides { deck, report } => {
                if report.title.is_none() {
                    deck.title = stem;
                }
            }
            ImportedOffice::Sheets { .. } => {}
        }
    }
    Ok(imported)
}

fn import_from_package(pkg: &Package, kind: ImportKind, mut w: Warnings) -> Result<ImportedOffice> {
    pkg.warn_unimported_parts(&mut w);
    let title = package_title(pkg)?;
    let mut report = ImportReport {
        kind,
        title: title.clone(),
        warnings: Vec::new(),
        active_sheet: 0,
        part_count: pkg.entries.len(),
    };
    let imported = match kind {
        ImportKind::Docx => {
            let doc = import_docx(pkg, title.as_deref(), &mut w)?;
            ImportedOffice::Writer {
                document: doc,
                report: report.clone(),
            }
        }
        ImportKind::Odt => {
            let doc = import_odt(pkg, title.as_deref(), &mut w)?;
            ImportedOffice::Writer {
                document: doc,
                report: report.clone(),
            }
        }
        ImportKind::Xlsx => {
            let (sheets, active) = import_xlsx(pkg, &mut w)?;
            report.active_sheet = active;
            ImportedOffice::Sheets {
                sheets,
                report: report.clone(),
            }
        }
        ImportKind::Ods => {
            let sheets = import_ods(pkg, &mut w)?;
            ImportedOffice::Sheets {
                sheets,
                report: report.clone(),
            }
        }
        ImportKind::Pptx => {
            let deck = import_pptx(pkg, title.as_deref(), &mut w)?;
            ImportedOffice::Slides {
                deck,
                report: report.clone(),
            }
        }
        ImportKind::Odp => {
            let deck = import_odp(pkg, title.as_deref(), &mut w)?;
            ImportedOffice::Slides {
                deck,
                report: report.clone(),
            }
        }
    };
    // Attach the final warning list (importers appended to `w`
    // after the report shell was built).
    let warnings = w.finish();
    Ok(match imported {
        ImportedOffice::Writer {
            document,
            mut report,
        } => {
            report.warnings = warnings;
            ImportedOffice::Writer { document, report }
        }
        ImportedOffice::Sheets { sheets, mut report } => {
            report.warnings = warnings;
            ImportedOffice::Sheets { sheets, report }
        }
        ImportedOffice::Slides { deck, mut report } => {
            report.warnings = warnings;
            ImportedOffice::Slides { deck, report }
        }
    })
}

fn expect_kind(bytes: &[u8], want: ImportKind) -> Result<(Package<'_>, Warnings)> {
    let pkg = Package::open(bytes)?;
    let mut w = Warnings::default();
    let kind = detect_in_package(&pkg, &mut w)?;
    if kind != want {
        return Err(ImportError::Unsupported(format!(
            "package is a {}, not a {}",
            kind.label(),
            want.label()
        )));
    }
    pkg.warn_unimported_parts(&mut w);
    Ok((pkg, w))
}

fn report_for(pkg: &Package, kind: ImportKind, title: Option<String>, w: Warnings) -> ImportReport {
    ImportReport {
        kind,
        title,
        warnings: w.finish(),
        active_sheet: 0,
        part_count: pkg.entries.len(),
    }
}

/// Import a `.docx` package into a Writer document.
pub fn import_docx_bytes(bytes: &[u8]) -> Result<(Document, ImportReport)> {
    let (pkg, mut w) = expect_kind(bytes, ImportKind::Docx)?;
    let title = package_title(&pkg)?;
    let doc = import_docx(&pkg, title.as_deref(), &mut w)?;
    Ok((doc, report_for(&pkg, ImportKind::Docx, title, w)))
}

/// Import an `.odt` package into a Writer document.
pub fn import_odt_bytes(bytes: &[u8]) -> Result<(Document, ImportReport)> {
    let (pkg, mut w) = expect_kind(bytes, ImportKind::Odt)?;
    let title = package_title(&pkg)?;
    let doc = import_odt(&pkg, title.as_deref(), &mut w)?;
    Ok((doc, report_for(&pkg, ImportKind::Odt, title, w)))
}

/// Import an `.xlsx` package into Sheets (all worksheets;
/// `report.active_sheet` is the workbook's active tab).
pub fn import_xlsx_bytes(bytes: &[u8]) -> Result<(Vec<Sheet>, ImportReport)> {
    let (pkg, mut w) = expect_kind(bytes, ImportKind::Xlsx)?;
    let title = package_title(&pkg)?;
    let (sheets, active) = import_xlsx(&pkg, &mut w)?;
    let mut report = report_for(&pkg, ImportKind::Xlsx, title, w);
    report.active_sheet = active;
    Ok((sheets, report))
}

/// Import an `.ods` package into Sheets (all tables).
pub fn import_ods_bytes(bytes: &[u8]) -> Result<(Vec<Sheet>, ImportReport)> {
    let (pkg, mut w) = expect_kind(bytes, ImportKind::Ods)?;
    let title = package_title(&pkg)?;
    let sheets = import_ods(&pkg, &mut w)?;
    Ok((sheets, report_for(&pkg, ImportKind::Ods, title, w)))
}

/// Import a `.pptx` package into a Slides deck.
pub fn import_pptx_bytes(bytes: &[u8]) -> Result<(Deck, ImportReport)> {
    let (pkg, mut w) = expect_kind(bytes, ImportKind::Pptx)?;
    let title = package_title(&pkg)?;
    let deck = import_pptx(&pkg, title.as_deref(), &mut w)?;
    Ok((deck, report_for(&pkg, ImportKind::Pptx, title, w)))
}

/// Import an `.odp` package into a Slides deck.
pub fn import_odp_bytes(bytes: &[u8]) -> Result<(Deck, ImportReport)> {
    let (pkg, mut w) = expect_kind(bytes, ImportKind::Odp)?;
    let title = package_title(&pkg)?;
    let deck = import_odp(&pkg, title.as_deref(), &mut w)?;
    Ok((deck, report_for(&pkg, ImportKind::Odp, title, w)))
}

// ---------------- DOCX ----------------

struct DocxStyles {
    /// styleId -> display name ("Heading 1").
    names: HashMap<String, String>,
    /// numId -> abstractNumId.
    num_to_abstract: HashMap<String, String>,
    /// abstractNumId -> ilvl -> numFmt ("bullet", "decimal"...).
    abstract_formats: HashMap<String, HashMap<i64, String>>,
}

fn docx_styles(pkg: &Package) -> Result<DocxStyles> {
    let mut styles = DocxStyles {
        names: HashMap::new(),
        num_to_abstract: HashMap::new(),
        abstract_formats: HashMap::new(),
    };
    if let Some(root) = pkg.xml("word/styles.xml")? {
        for st in root.children_named("style") {
            if let (Some(id), Some(name)) = (
                st.attr("styleId"),
                st.child("name").and_then(|n| n.attr("val")),
            ) {
                styles.names.insert(id.to_string(), name.to_string());
            }
        }
    }
    if let Some(root) = pkg.xml("word/numbering.xml")? {
        for abs in root.children_named("abstractNum") {
            let Some(id) = abs.attr("abstractNumId") else {
                continue;
            };
            let mut levels = HashMap::new();
            for lvl in abs.children_named("lvl") {
                let ilvl = attr_i64(lvl, "ilvl").unwrap_or(0);
                if let Some(fmt) = lvl.child("numFmt").and_then(|n| n.attr("val")) {
                    levels.insert(ilvl, fmt.to_string());
                }
            }
            styles.abstract_formats.insert(id.to_string(), levels);
        }
        for num in root.children_named("num") {
            if let (Some(id), Some(abs)) = (
                num.attr("numId"),
                num.child("abstractNumId").and_then(|n| n.attr("val")),
            ) {
                styles
                    .num_to_abstract
                    .insert(id.to_string(), abs.to_string());
            }
        }
    }
    Ok(styles)
}

fn para_style_from_name(name: &str) -> Option<ParaStyle> {
    let key: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    Some(match key.as_str() {
        "title" => ParaStyle::Title,
        "heading1" => ParaStyle::Heading1,
        "heading2" | "subtitle" => ParaStyle::Heading2,
        "heading3" | "heading4" | "heading5" | "heading6" => ParaStyle::Heading3,
        "quote" | "intensequote" | "blocktext" => ParaStyle::Quote,
        "caption" => ParaStyle::Caption,
        _ => return None,
    })
}

fn docx_run_style(rpr: Option<&Xml>, base: CharStyle) -> CharStyle {
    let mut style = base;
    let Some(rpr) = rpr else { return style };
    if rpr.child("b").is_some() {
        style.bold = on_off(rpr.child("b"));
    }
    if rpr.child("i").is_some() {
        style.italic = on_off(rpr.child("i"));
    }
    if let Some(u) = rpr.child("u") {
        style.underline = u.attr("val") != Some("none");
    }
    if rpr.child("strike").is_some() || rpr.child("dstrike").is_some() {
        style.strike = on_off(rpr.child("strike").or_else(|| rpr.child("dstrike")));
    }
    if let Some(sz) = rpr.child("sz").and_then(|e| attr_f64(e, "val")) {
        // w:sz is in half-points.
        style.size_pt = (sz / 2.0).clamp(4.0, 96.0) as f32;
    }
    if let Some(color) = rpr.child("color").and_then(|e| e.attr("val")) {
        style.color = parse_color(color);
    }
    style
}

/// Collect runs from a paragraph-level container, descending
/// through hyperlinks, smart tags, insertions and alternate
/// content; deletions are skipped (and reported).
fn docx_collect_runs(el: &Xml, base: CharStyle, out: &mut Vec<Run>, w: &mut Warnings) {
    for child in el.elements() {
        match child.local() {
            "r" => {
                let style = docx_run_style(child.child("rPr"), base);
                let mut text = String::new();
                for rc in child.elements() {
                    match rc.local() {
                        "t" | "instrText" => {
                            if rc.local() == "t" {
                                text.push_str(&rc.text_all());
                            } else {
                                w.push("field instructions not imported (cached result kept)");
                            }
                        }
                        "tab" => text.push('\t'),
                        "br" | "cr" => text.push('\n'),
                        "noBreakHyphen" => text.push('\u{2011}'),
                        "softHyphen" => text.push('\u{00ad}'),
                        "drawing" | "pict" | "object" => {
                            w.push("images/embedded objects in the document body not imported")
                        }
                        "footnoteReference" | "endnoteReference" | "commentReference" => {
                            w.push("footnote/endnote/comment references not imported")
                        }
                        "sym" => w.push("symbol-font characters not imported"),
                        _ => {}
                    }
                }
                if !text.is_empty() {
                    out.push(Run::styled(text, style));
                }
            }
            "hyperlink" => {
                w.push("hyperlink targets not imported (link text kept)");
                docx_collect_runs(child, base, out, w);
            }
            "ins" => {
                w.push("tracked insertions imported as plain text");
                docx_collect_runs(child, base, out, w);
            }
            "del" => w.push("tracked deletions not imported"),
            "smartTag" | "sdt" | "customXml" => {
                // sdt wraps its content in sdtContent; the other
                // two wrap runs directly. Recursing handles both.
                docx_collect_runs(child, base, out, w);
            }
            "sdtContent" => docx_collect_runs(child, base, out, w),
            "AlternateContent" => {
                if let Some(choice) = child.child("Choice") {
                    docx_collect_runs(choice, base, out, w);
                }
            }
            "bookmarkStart" | "bookmarkEnd" | "proofErr" | "pPr" | "rPr" => {}
            _ => {}
        }
    }
}

fn docx_paragraph(p: &Xml, styles: &DocxStyles, w: &mut Warnings) -> Paragraph {
    let ppr = p.child("pPr");
    let mut style = ParaStyle::Normal;
    let mut align = Align::Left;
    let mut list = ListKind::None;
    let mut level = 0u8;
    let mut space_after = 6.0f32;
    if let Some(ppr) = ppr {
        if let Some(style_id) = ppr.child("pStyle").and_then(|e| e.attr("val")) {
            let name = styles
                .names
                .get(style_id)
                .map(|s| s.as_str())
                .unwrap_or(style_id);
            if let Some(s) = para_style_from_name(name) {
                style = s;
            }
        }
        if let Some(jc) = ppr.child("jc").and_then(|e| e.attr("val")) {
            align = match jc {
                "center" => Align::Center,
                "right" | "end" => Align::Right,
                "both" | "distribute" => Align::Justify,
                _ => Align::Left,
            };
        }
        if let Some(num_pr) = ppr.child("numPr") {
            let ilvl = num_pr
                .child("ilvl")
                .and_then(|e| attr_i64(e, "val"))
                .unwrap_or(0);
            level = ilvl.clamp(0, 4) as u8;
            let fmt = num_pr
                .child("numId")
                .and_then(|e| e.attr("val"))
                .and_then(|num_id| styles.num_to_abstract.get(num_id))
                .and_then(|abs| styles.abstract_formats.get(abs))
                .and_then(|levels| levels.get(&ilvl).or_else(|| levels.get(&0)));
            list = match fmt.map(|s| s.as_str()) {
                Some("bullet") => ListKind::Bullet,
                Some("none") => ListKind::None,
                Some(_) => ListKind::Numbered,
                None => {
                    w.push("list numbering definition missing; imported as bullets");
                    ListKind::Bullet
                }
            };
        }
        if let Some(after) = ppr.child("spacing").and_then(|e| attr_f64(e, "after")) {
            // w:after is in twentieths of a point.
            space_after = (after / 20.0).clamp(0.0, 72.0) as f32;
        }
    }
    let (size, bold) = style.defaults();
    let base = CharStyle {
        bold,
        size_pt: size,
        ..Default::default()
    };
    let mut runs = Vec::new();
    docx_collect_runs(p, base, &mut runs, w);
    let mut para = Paragraph::from_runs(runs, style);
    para.align = align;
    para.list = list;
    para.level = level;
    para.space_after_pt = space_after;
    para.normalize();
    para
}

fn docx_table(tbl: &Xml, styles: &DocxStyles, w: &mut Warnings) -> Result<Table> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut header_row = false;
    for (ri, tr) in tbl.children_named("tr").enumerate() {
        if ri == 0
            && tr
                .child("trPr")
                .map(|pr| pr.child("tblHeader").is_some())
                .unwrap_or(false)
        {
            header_row = true;
        }
        let mut row: Vec<String> = Vec::new();
        for tc in tr.children_named("tc") {
            let tc_pr = tc.child("tcPr");
            if tc_pr
                .map(|pr| pr.child("vMerge").is_some() || pr.child("gridSpan").is_some())
                .unwrap_or(false)
            {
                w.push("merged table cells imported unmerged");
            }
            let span = tc_pr
                .and_then(|pr| pr.child("gridSpan"))
                .and_then(|e| attr_i64(e, "val"))
                .unwrap_or(1)
                .clamp(1, 64) as usize;
            let mut cell_blocks = Vec::new();
            docx_blocks(tc, styles, w, &mut cell_blocks)?;
            let text = cell_blocks
                .iter()
                .map(|b| b.plain_text())
                .collect::<Vec<_>>()
                .join("\n");
            row.push(text);
            for _ in 1..span {
                row.push(String::new());
            }
            if rows.len() * row.len().max(1) > MAX_TABLE_CELLS {
                return Err(ImportError::TooLarge("table cell count".into()));
            }
        }
        rows.push(row);
    }
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0).max(1);
    for row in &mut rows {
        row.resize(cols, String::new());
    }
    if rows.is_empty() {
        rows.push(vec![String::new(); cols]);
    }
    let mut weights = vec![1.0f32; cols];
    if let Some(grid) = tbl.child("tblGrid") {
        for (i, gc) in grid.children_named("gridCol").enumerate() {
            if i >= cols {
                break;
            }
            if let Some(twips) = attr_f64(gc, "w") {
                if twips > 0.0 {
                    weights[i] = (twips / 1440.0) as f32;
                }
            }
        }
    }
    Ok(Table {
        cells: rows,
        header_row,
        repeat_header: header_row,
        col_weights: weights,
    })
}

fn docx_blocks(
    container: &Xml,
    styles: &DocxStyles,
    w: &mut Warnings,
    out: &mut Vec<Block>,
) -> Result<()> {
    for child in container.elements() {
        if out.len() > MAX_BLOCKS {
            return Err(ImportError::TooLarge(format!(
                "more than {MAX_BLOCKS} document blocks"
            )));
        }
        match child.local() {
            "p" => out.push(Block::Para(docx_paragraph(child, styles, w))),
            "tbl" => out.push(Block::Table(docx_table(child, styles, w)?)),
            "sdt" => {
                if let Some(content) = child.child("sdtContent") {
                    docx_blocks(content, styles, w, out)?;
                }
            }
            "customXml" | "ins" => docx_blocks(child, styles, w, out)?,
            "sectPr" => {
                if child.has_descendant("headerReference")
                    || child.has_descendant("footerReference")
                {
                    w.push("headers/footers not imported");
                }
            }
            "bookmarkStart" | "bookmarkEnd" | "proofErr" => {}
            _ => {}
        }
    }
    Ok(())
}

fn import_docx(pkg: &Package, title: Option<&str>, w: &mut Warnings) -> Result<Document> {
    let root = pkg.xml_required("word/document.xml")?;
    let styles = docx_styles(pkg)?;
    let body = root.child("body").ok_or_else(|| ImportError::InvalidXml {
        part: "word/document.xml".into(),
        message: "no w:body element".into(),
    })?;
    let mut blocks = Vec::new();
    docx_blocks(body, &styles, w, &mut blocks)?;
    // A trailing section-properties-only tail can leave the doc
    // with a single empty paragraph; that is a real empty doc.
    Ok(finish_document(
        title.unwrap_or("Imported document").to_string(),
        blocks,
    ))
}

// ---------------- XLSX ----------------

struct XlsxStyles {
    /// cellXfs entries resolved to Crabby cell formats, plus a
    /// flag for date/time number formats (serial conversion).
    formats: Vec<(CellFormat, bool)>,
    /// Differential formats (`<dxfs>`): the conditional-
    /// formatting style plus the colour-filter reading
    /// ((colour, is_font); `None` when the dxf carries no
    /// colour a colour filter can use).
    dxfs: Vec<(CfStyle, Option<(Option<u32>, bool)>)>,
}

fn builtin_num_fmt(id: i64) -> (NumFmt, bool) {
    // (format, is_date_or_time) for the ECMA-376 built-in ids.
    match id {
        9 | 10 => (NumFmt::Percent, false),
        11 | 48 => (NumFmt::General, false), // scientific: general display
        12..=13 => (NumFmt::General, false), // fractions
        14..=22 | 27..=36 | 45..=47 | 50 | 57 => (NumFmt::General, true),
        37..=40 => (NumFmt::Thousands, false),
        44 => (NumFmt::Currency, false),
        49 => (NumFmt::General, false), // text
        2 | 4 => (NumFmt::Fixed2, false),
        3 => (NumFmt::Thousands, false),
        _ => (NumFmt::General, false),
    }
}

fn custom_num_fmt(code: &str) -> (NumFmt, bool) {
    let lower = code.to_ascii_lowercase();
    // Strip quoted literals and [bracketed] sections before
    // sniffing for date tokens.
    let mut scrubbed = String::new();
    let mut chars = lower.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                for c2 in chars.by_ref() {
                    if c2 == '"' {
                        break;
                    }
                }
            }
            '[' => {
                for c2 in chars.by_ref() {
                    if c2 == ']' {
                        break;
                    }
                }
            }
            _ => scrubbed.push(c),
        }
    }
    let is_date = scrubbed.contains("yyyy")
        || scrubbed.contains("yy")
        || (scrubbed.contains('d') && scrubbed.contains('m'))
        || (scrubbed.contains('h') && scrubbed.contains('s'));
    if is_date {
        return (NumFmt::General, true);
    }
    if scrubbed.contains('%') {
        (NumFmt::Percent, false)
    } else if code.contains('$') || code.contains('€') || code.contains('£') {
        (NumFmt::Currency, false)
    } else if scrubbed.contains("#,##0") {
        (NumFmt::Thousands, false)
    } else if scrubbed.contains("0.00") {
        (NumFmt::Fixed2, false)
    } else {
        (NumFmt::General, false)
    }
}

fn xlsx_styles(pkg: &Package) -> Result<XlsxStyles> {
    let mut out = XlsxStyles {
        formats: Vec::new(),
        dxfs: Vec::new(),
    };
    let Some(root) = pkg.xml("xl/styles.xml")? else {
        return Ok(out);
    };
    let mut custom: HashMap<i64, String> = HashMap::new();
    if let Some(num_fmts) = root.child("numFmts") {
        for nf in num_fmts.children_named("numFmt") {
            if let (Some(id), Some(code)) = (attr_i64(nf, "numFmtId"), nf.attr("formatCode")) {
                custom.insert(id, code.to_string());
            }
        }
    }
    // Fonts: bold/italic/colour/size (size has no cell-model home).
    let mut fonts: Vec<(bool, bool, Option<u32>)> = Vec::new();
    if let Some(fonts_el) = root.child("fonts") {
        for font in fonts_el.children_named("font") {
            let color = font
                .child("color")
                .and_then(|c| c.attr("rgb"))
                .and_then(parse_color);
            fonts.push((
                font.child("b").is_some() && on_off(font.child("b")),
                font.child("i").is_some() && on_off(font.child("i")),
                color,
            ));
        }
    }
    // Fills: patternFill fgColor (bgColor for solid in some files).
    let mut fills: Vec<Option<u32>> = Vec::new();
    if let Some(fills_el) = root.child("fills") {
        for fill in fills_el.children_named("fill") {
            let color = fill
                .child("patternFill")
                .and_then(|pf| pf.child("fgColor").or_else(|| pf.child("bgColor")))
                .and_then(|c| c.attr("rgb"))
                .and_then(parse_color);
            fills.push(color);
        }
    }
    if let Some(xfs) = root.child("cellXfs") {
        for xf in xfs.children_named("xf") {
            let num_fmt_id = attr_i64(xf, "numFmtId").unwrap_or(0);
            let (num_fmt, is_date) = match custom.get(&num_fmt_id) {
                Some(code) => custom_num_fmt(code),
                None => builtin_num_fmt(num_fmt_id),
            };
            let (bold, italic, ink) = attr_i64(xf, "fontId")
                .and_then(|i| fonts.get(i as usize).copied())
                .unwrap_or((false, false, None));
            let fill = attr_i64(xf, "fillId")
                .and_then(|i| fills.get(i as usize).copied())
                .flatten();
            let align_right = xf
                .child("alignment")
                .and_then(|a| a.attr("horizontal"))
                .map(|h| h == "right")
                .unwrap_or(false);
            out.formats.push((
                CellFormat {
                    bold,
                    italic,
                    fill,
                    ink,
                    align_right,
                    num_fmt,
                },
                is_date,
            ));
        }
    }
    // Differential formats (colour filters Leap-18,
    // conditional formatting Leap-20): font bold/italic/
    // colour, fill bgColor/fgColor (Excel writes the dxf
    // fill in bgColor), plus the explicit no-fill/automatic
    // sentinel a colour filter needs.
    if let Some(dxfs) = root.child("dxfs") {
        for dxf in dxfs.children_named("dxf").take(10_000) {
            let font = dxf.child("font");
            let font_colour = font
                .and_then(|f| f.child("color"))
                .and_then(|c| c.attr("rgb"))
                .and_then(parse_color);
            let pattern = dxf.child("fill").and_then(|f| f.child("patternFill"));
            let fill_colour = pattern
                .and_then(|pf| pf.child("bgColor").or_else(|| pf.child("fgColor")))
                .and_then(|c| c.attr("rgb"))
                .and_then(parse_color);
            let style = CfStyle {
                fill: fill_colour,
                ink: font_colour,
                bold: font.and_then(|f| f.child("b")).map(|b| on_off(Some(b))),
                italic: font.and_then(|f| f.child("i")).map(|i| on_off(Some(i))),
            };
            let colour = match (font_colour, fill_colour) {
                (Some(c), _) => Some((Some(c), true)),
                (None, Some(c)) => Some((Some(c), false)),
                (None, None) => {
                    let no_fill = pattern.and_then(|pf| pf.attr("patternType")) == Some("none");
                    let auto_font = font.and_then(|f| f.child("color")).is_some();
                    if no_fill {
                        Some((None, false))
                    } else if auto_font {
                        Some((None, true))
                    } else {
                        None
                    }
                }
            };
            out.dxfs.push((style, colour));
        }
    }
    Ok(out)
}

/// One `<cfvo>` threshold element (Leap-21 visual CF).
fn parse_cfvo(el: &Xml) -> Option<CfThreshold> {
    let kind = CfThresholdKind::from_token(el.attr("type")?)?;
    let value = el.attr("val").map(str::to_string);
    let threshold = CfThreshold { kind, value };
    threshold.is_valid().then_some(threshold)
}

/// Excel serial date to ISO text. Handles the 1900 leap-year
/// bug (serial 60 is the fictitious 1900-02-29) and the 1904
/// date system. Time fractions become `HH:MM:SS`.
fn excel_serial_to_iso(serial: f64, date1904: bool) -> String {
    if !serial.is_finite() || serial < 0.0 {
        return format_number(serial);
    }
    let days = serial.floor() as i64;
    let frac = serial - days as f64;
    // Days since 1970-01-01 for the serial's calendar date.
    let epoch_days = if date1904 {
        // 1904-01-01 is 24107 days before the Unix epoch.
        days - 24_107
    } else if days == 60 {
        // The fictitious leap day: keep it visible as written.
        return if frac > 0.0 {
            format!("1900-02-29 {}", frac_to_time(frac))
        } else {
            "1900-02-29".to_string()
        };
    } else {
        // 1899-12-31 is 25568 days before the Unix epoch; serials
        // after the fictitious day shift back by one.
        let adjusted = if days > 60 { days - 1 } else { days };
        adjusted - 25_568
    };
    let (y, m, d) = civil_from_days(epoch_days);
    if days == 0 && frac > 0.0 {
        return frac_to_time(frac);
    }
    if frac > 0.0 {
        format!("{y:04}-{m:02}-{d:02} {}", frac_to_time(frac))
    } else {
        format!("{y:04}-{m:02}-{d:02}")
    }
}

fn frac_to_time(frac: f64) -> String {
    let secs = (frac * 86_400.0).round() as i64 % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Howard Hinnant's civil-from-days algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Translate a shared-formula master's relative references by
/// the offset to a follower cell. Quoted strings are untouched;
/// `$` anchors hold their axis; out-of-grid refs become #REF!.
fn translate_formula(formula: &str, from: CellAddr, to: CellAddr) -> String {
    let dcol = to.col as i64 - from.col as i64;
    let drow = to.row as i64 - from.row as i64;
    let chars: Vec<char> = formula.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' {
            // Copy the string literal verbatim ("" is an escape).
            out.push(c);
            i += 1;
            while i < chars.len() {
                out.push(chars[i]);
                if chars[i] == '"' {
                    if chars.get(i + 1) == Some(&'"') {
                        out.push('"');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Try to read a reference: [$]LETTERS[$]DIGITS, not a
        // function call (next char '(') and not part of a name.
        let prev_ok = i == 0
            || !(chars[i - 1].is_ascii_alphanumeric()
                || chars[i - 1] == '_'
                || chars[i - 1] == '.');
        if prev_ok && (c == '$' || c.is_ascii_alphabetic()) {
            let mut j = i;
            let col_abs = chars[j] == '$';
            if col_abs {
                j += 1;
            }
            let letters_start = j;
            while j < chars.len() && chars[j].is_ascii_alphabetic() {
                j += 1;
            }
            let letters = j - letters_start;
            if (1..=3).contains(&letters) {
                let row_abs = chars.get(j) == Some(&'$');
                let digits_start = if row_abs { j + 1 } else { j };
                let mut k = digits_start;
                while k < chars.len() && chars[k].is_ascii_digit() {
                    k += 1;
                }
                if k > digits_start && chars.get(k) != Some(&'(') {
                    let col_letters: String = chars[letters_start..j].iter().collect();
                    let row_digits: String = chars[digits_start..k].iter().collect();
                    if let Some(addr) = CellAddr::parse(&format!("{col_letters}{row_digits}")) {
                        let new_col = if col_abs {
                            addr.col as i64
                        } else {
                            addr.col as i64 + dcol
                        };
                        let new_row = if row_abs {
                            addr.row as i64
                        } else {
                            addr.row as i64 + drow
                        };
                        if new_col < 0 || new_row < 0 || new_col > 16_383 || new_row > 1_048_575 {
                            out.push_str("#REF!");
                        } else {
                            if col_abs {
                                out.push('$');
                            }
                            out.push_str(&CellAddr::col_letters(new_col as u32));
                            if row_abs {
                                out.push('$');
                            }
                            out.push_str(&(new_row + 1).to_string());
                        }
                        i = k;
                        continue;
                    }
                }
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Excel sheet-name rules (the exporter sanitises to the same
/// rules): 1..=31 chars, none of `[]:*?/\`, no control/format
/// characters, no leading/trailing space or apostrophe, and
/// not the reserved name `History`.
fn valid_xlsx_sheet_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 31
        && name.trim() == name
        && !name.starts_with('\'')
        && !name.ends_with('\'')
        && !name.eq_ignore_ascii_case("History")
        && name.chars().all(|c| {
            !matches!(c, '[' | ']' | ':' | '*' | '?' | '/' | '\\')
                && !c.is_control()
                && !matches!(
                    c,
                    '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'
                        | '\u{feff}'
                )
        })
}

/// Canonical non-negative integer (`0`, `7`, `42`): no sign,
/// no leading zero, no surrounding junk.
fn canonical_usize(v: &str) -> Option<usize> {
    let v = v.trim();
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) || (v.len() > 1 && v.starts_with('0'))
    {
        return None;
    }
    v.parse().ok()
}

fn import_xlsx(pkg: &Package, w: &mut Warnings) -> Result<(Vec<Sheet>, usize)> {
    let workbook = pkg.xml_required("xl/workbook.xml")?;
    let rels = read_rels(pkg, "xl/_rels/workbook.xml.rels", "xl")?;
    let date1904 = workbook
        .child("workbookPr")
        .and_then(|pr| pr.attr("date1904"))
        .map(|v| matches!(v, "1" | "true"))
        .unwrap_or(false);
    // Defined names (Leap-3): sheet-local and workbook-scope
    // names whose target is one plain range on one sheet are
    // imported onto that sheet; anything else (multi-area,
    // external, formula targets, print titles) is warned about,
    // never faked. Applied after the sheets are built.
    let mut defined_names: Vec<(String, Option<usize>, String)> = Vec::new();
    if let Some(names_el) = workbook.child("definedNames") {
        for dn in names_el.children_named("definedName") {
            let Some(name) = dn.attr("name") else {
                continue;
            };
            if name.starts_with("_xlnm.") {
                w.push(format!("built-in defined name {name:?} not imported"));
                continue;
            }
            let local = dn
                .attr("localSheetId")
                .and_then(|v| v.parse::<usize>().ok());
            defined_names.push((name.to_string(), local, dn.text_all()));
            if defined_names.len() > 4096 {
                return Err(ImportError::TooLarge("defined name count".into()));
            }
        }
    }
    let active = workbook
        .child("bookViews")
        .and_then(|bv| bv.child("workbookView"))
        .and_then(|v| attr_i64(v, "activeTab"))
        .unwrap_or(0)
        .max(0) as usize;

    // Shared strings.
    let mut shared: Vec<String> = Vec::new();
    if let Some(root) = pkg.xml("xl/sharedStrings.xml")? {
        for si in root.children_named("si") {
            shared.push(si.text_excluding("rPh"));
            if shared.len() > MAX_CELLS {
                return Err(ImportError::TooLarge("shared string count".into()));
            }
        }
    }
    let styles = xlsx_styles(pkg)?;

    let sheets_el = workbook
        .child("sheets")
        .ok_or_else(|| ImportError::InvalidXml {
            part: "xl/workbook.xml".into(),
            message: "no sheets element".into(),
        })?;
    let mut sheets = Vec::new();
    let mut total_cells = 0usize;
    let mut seen_sheet_names: HashSet<String> = HashSet::new();
    let mut seen_rids: HashSet<String> = HashSet::new();
    let mut seen_sheet_parts: HashSet<String> = HashSet::new();
    for sheet_el in sheets_el.children_named("sheet") {
        if sheets.len() >= MAX_SHEETS {
            return Err(ImportError::TooLarge(format!(
                "more than {MAX_SHEETS} sheets"
            )));
        }
        // A missing/invalid/duplicate sheet name makes every
        // sheet-qualified reference ambiguous; refuse it
        // instead of inventing "Sheet" or shadowing a sibling.
        let name = sheet_el.attr("name").unwrap_or("").to_string();
        if !valid_xlsx_sheet_name(&name) || !seen_sheet_names.insert(name.to_ascii_lowercase()) {
            return Err(ImportError::InvalidXml {
                part: "xl/workbook.xml".into(),
                message: format!("invalid or duplicate sheet name {name:?}"),
            });
        }
        if let Some(state) = sheet_el.attr("state") {
            if state != "visible" {
                w.push(format!("hidden sheet {name:?} imported as visible"));
            }
        }
        // r:id lives in the relationships namespace; the local
        // name "id" is distinct from "sheetId" here.
        let rid = sheet_el.attr_prefixed("r", "id").unwrap_or("");
        if !rid.is_empty() && !seen_rids.insert(rid.to_string()) {
            return Err(ImportError::InvalidXml {
                part: "xl/workbook.xml".into(),
                message: format!("duplicate sheet relationship id {rid:?}"),
            });
        }
        let part = match rels.get(rid) {
            Some((target, _)) => target.clone(),
            // A named relationship that the .rels part does not
            // define must not fall back to a positional guess
            // and import the wrong sheet. (No .rels at all is
            // the minimal-generator case the fallback exists for.)
            None if !rid.is_empty() && !rels.is_empty() => {
                return Err(ImportError::InvalidXml {
                    part: "xl/workbook.xml".into(),
                    message: format!("sheet {name:?} references unknown relationship {rid:?}"),
                });
            }
            None => format!("xl/worksheets/sheet{}.xml", sheets.len() + 1),
        };
        if !seen_sheet_parts.insert(part.clone()) {
            return Err(ImportError::InvalidXml {
                part: "xl/workbook.xml".into(),
                message: format!("two sheets resolve to the same part {part:?}"),
            });
        }
        let root = pkg.xml_required(&part)?;
        let sheet = xlsx_sheet(&root, name, &shared, &styles, date1904, w, &mut total_cells)?;
        sheets.push(sheet);
    }
    if sheets.is_empty() {
        return Err(ImportError::InvalidXml {
            part: "xl/workbook.xml".into(),
            message: "workbook declares no sheets".into(),
        });
    }
    for (name, local, target) in &defined_names {
        match parse_defined_name_target(target, &sheets) {
            Some((sheet_idx, lo, hi)) => {
                // A sheet-local name belongs to its sheet even if
                // the target text names another; trust the scope.
                let idx = local.filter(|i| *i < sheets.len()).unwrap_or(sheet_idx);
                if !sheets[idx].add_name(name, lo, hi) {
                    w.push(format!("defined name {name:?} is not a valid name; skipped"));
                }
            }
            None => w.push(format!(
                "defined name {name:?} target {target:?} not imported (only single plain ranges are)"
            )),
        }
    }
    // Cross-sheet formulas resolve against the whole workbook.
    recalc_workbook(&mut sheets);
    for sheet in &mut sheets {
        sheet.dirty = false;
    }
    let active = active.min(sheets.len() - 1);
    Ok((sheets, active))
}

/// Parse a defined-name target like `'My Sheet'!$A$1:$B$9` or
/// `Sheet1!$A$1` into (sheet index, lo, hi). `None` for
/// multi-area, external, 3-D or formula targets.
fn parse_defined_name_target(
    target: &str,
    sheets: &[Sheet],
) -> Option<(usize, CellAddr, CellAddr)> {
    let target = target.trim();
    if target.contains([',', '[', ']', '(', ')']) {
        return None;
    }
    let (sheet_part, range_part) = target.rsplit_once('!')?;
    let sheet_name = if let Some(quoted) = sheet_part
        .strip_prefix('\'')
        .and_then(|t| t.strip_suffix('\''))
    {
        quoted.replace("''", "'")
    } else {
        sheet_part.to_string()
    };
    if sheet_name.contains(':') {
        return None; // 3-D reference
    }
    let sheet_idx = sheets.iter().position(|s| s.name == sheet_name)?;
    let mut ends = range_part.split(':');
    let lo = CellAddr::parse(ends.next()?)?;
    let hi = match ends.next() {
        Some(end) => CellAddr::parse(end)?,
        None => lo,
    };
    if ends.next().is_some() {
        return None;
    }
    Some((sheet_idx, lo, hi))
}

fn xlsx_sheet(
    root: &Xml,
    name: String,
    shared: &[String],
    styles: &XlsxStyles,
    date1904: bool,
    w: &mut Warnings,
    total_cells: &mut usize,
) -> Result<Sheet> {
    for (local, label) in [
        ("hyperlinks", "cell hyperlinks not imported (values kept)"),
        ("drawing", "drawings/charts on sheets not imported"),
        (
            "tableParts",
            "Excel table definitions not imported (values kept)",
        ),
    ] {
        if root.child(local).is_some() {
            w.push(label);
        }
    }
    let mut sheet = Sheet::new(name);
    if let Some(cols) = root.child("cols") {
        for col in cols.children_named("col") {
            let min = attr_i64(col, "min").unwrap_or(1).max(1) as u32;
            let max = attr_i64(col, "max").unwrap_or(min as i64).max(1) as u32;
            if let Some(width) = attr_f64(col, "width") {
                // Excel width units are ~7px of the default font.
                let px = (width * 7.0 + 5.0).clamp(24.0, 480.0) as f32;
                for c in (min - 1)..=(max - 1).min(min + 255) {
                    sheet.col_widths.insert(c, px);
                }
            }
        }
    }
    let empty_data;
    let data = match root.child("sheetData") {
        Some(data) => data,
        None => {
            // A sheet can still carry merges (and column widths)
            // with no cell data.
            empty_data = Xml {
                name: "sheetData".into(),
                attrs: Vec::new(),
                children: Vec::new(),
            };
            &empty_data
        }
    };
    let part_label = format!("worksheet {:?}", sheet.name);
    let cell_err = |message: String| ImportError::InvalidXml {
        part: part_label.clone(),
        message,
    };
    // Shared-formula masters: si -> (formula, master address).
    let mut shared_formulas: HashMap<String, (String, CellAddr)> = HashMap::new();
    let mut seen_rows: HashSet<u32> = HashSet::new();
    let mut seen_cells: HashSet<CellAddr> = HashSet::new();
    let mut next_row: u32 = 0;
    for row_el in data.children_named("row") {
        // A present-but-invalid row reference must not relocate
        // the row to a sequential position.
        let explicit_row = match row_el.attr("r") {
            Some(r) => Some(
                canonical_usize(r)
                    .filter(|r| (1..=1_048_576).contains(r))
                    .ok_or_else(|| cell_err(format!("invalid row reference {r:?}")))?
                    as u32
                    - 1,
            ),
            None => None,
        };
        let row_idx = explicit_row.unwrap_or(next_row);
        next_row = row_idx + 1;
        if row_idx > 1_048_575 {
            return Err(ImportError::TooLarge(format!(
                "row {} is past the spreadsheet grid",
                row_idx + 1
            )));
        }
        if !seen_rows.insert(row_idx) {
            return Err(cell_err(format!("duplicate row {}", row_idx + 1)));
        }
        let mut next_col: u32 = 0;
        for c in row_el.children_named("c") {
            let addr = match c.attr("r") {
                Some(r) => {
                    let addr = CellAddr::parse(r)
                        .filter(|_| !r.contains('$') && r.trim() == r)
                        .ok_or_else(|| cell_err(format!("invalid cell reference {r:?}")))?;
                    addr
                }
                None => CellAddr::new(next_col, row_idx),
            };
            if !seen_cells.insert(addr) {
                return Err(cell_err(format!("duplicate cell {}", addr.name())));
            }
            next_col = addr.col + 1;
            if addr.col > 16_383 || addr.row > 1_048_575 {
                return Err(ImportError::TooLarge(format!(
                    "cell {} is past the spreadsheet grid",
                    addr.name()
                )));
            }
            *total_cells += 1;
            if *total_cells > MAX_CELLS {
                return Err(ImportError::TooLarge(format!(
                    "more than {MAX_CELLS} cells in the workbook"
                )));
            }
            let (format, is_date) = attr_i64(c, "s")
                .and_then(|i| styles.formats.get(i as usize).copied())
                .unwrap_or_default();
            let cell_type = c.attr("t").unwrap_or("n");
            if !matches!(cell_type, "n" | "s" | "inlineStr" | "str" | "b" | "e" | "d") {
                return Err(cell_err(format!(
                    "unknown cell type {cell_type:?} at {}",
                    addr.name()
                )));
            }
            let value_el = c.child("v");
            let cached = value_el.map(|v| v.text_all());
            let formula_el = c.child("f");
            let input: Option<String>;

            if let Some(f) = formula_el {
                let f_type = f.attr("t").unwrap_or("normal");
                let f_text = f.text_all();
                if f_type == "array" {
                    w.push("array formulas imported as ordinary formulas");
                }
                if f_type == "shared" {
                    if let Some(si) = f.attr("si") {
                        if !f_text.trim().is_empty() {
                            shared_formulas.insert(si.to_string(), (f_text.clone(), addr));
                        }
                    }
                }
                let formula = if !f_text.trim().is_empty() {
                    Some(f_text)
                } else if f_type == "shared" {
                    f.attr("si")
                        .and_then(|si| shared_formulas.get(si))
                        .map(|(master, master_addr)| translate_formula(master, *master_addr, addr))
                } else {
                    None
                };
                match formula {
                    Some(formula) => {
                        let formula = formula.trim().trim_start_matches('=').to_string();
                        let normalized = normalize_xlsx_formula(&formula);
                        if normalized.is_none() {
                            // Future/external functions the Crabby
                            // evaluator cannot run: keep the cached
                            // result, and say so.
                            w.push(
                                "formulas using newer/external Excel functions imported \
                                 as their cached values",
                            );
                            input = match cached.as_deref() {
                                Some(v) => Some(xlsx_cached_input(
                                    v,
                                    cell_type,
                                    shared,
                                    is_date,
                                    date1904,
                                    w,
                                    &part_label,
                                )?),
                                None => None,
                            };
                        } else {
                            input = Some(format!("={}", normalized.unwrap()));
                        }
                    }
                    None => {
                        input = match cached.as_deref() {
                            Some(v) => Some(xlsx_cached_input(
                                v,
                                cell_type,
                                shared,
                                is_date,
                                date1904,
                                w,
                                &part_label,
                            )?),
                            None => None,
                        };
                    }
                }
            } else if cell_type == "inlineStr" {
                input = c
                    .child("is")
                    .map(|is| text_cell_input(&is.text_excluding("rPh")));
            } else {
                input = match cached.as_deref() {
                    Some(v) => Some(xlsx_cached_input(
                        v,
                        cell_type,
                        shared,
                        is_date,
                        date1904,
                        w,
                        &part_label,
                    )?),
                    None => None,
                };
            }
            match input {
                Some(input) => {
                    if !input.is_empty() || format != CellFormat::default() {
                        sheet.cells.insert(addr, Cell { input, format });
                    }
                }
                // Style-only cell (formatting, no value): keep
                // it so the formatting survives a round-trip.
                None if format != CellFormat::default() => {
                    sheet.cells.insert(
                        addr,
                        Cell {
                            input: String::new(),
                            format,
                        },
                    );
                }
                None => {}
            }
        }
    }
    // Merged ranges: <mergeCells><mergeCell ref="A1:C2"/></...>.
    // Only the top-left anchor holds a value in Excel, so any
    // value a covered cell carries is dropped (formatting is
    // kept) and reported; invalid, single-cell, out-of-grid or
    // overlapping ranges are skipped and reported, never faked.
    if let Some(merged) = root.child("mergeCells") {
        let mut skipped = false;
        let mut dropped_values = false;
        for mc in merged.children_named("mergeCell") {
            let range = mc.attr("ref").and_then(|r| {
                let (a, b) = r.split_once(':')?;
                Some((CellAddr::parse(a.trim())?, CellAddr::parse(b.trim())?))
            });
            let Some((a, b)) = range else {
                skipped = true;
                continue;
            };
            let lo = CellAddr::new(a.col.min(b.col), a.row.min(b.row));
            let hi = CellAddr::new(a.col.max(b.col), a.row.max(b.row));
            if hi.col > 16_383 || hi.row > 1_048_575 || !sheet.add_merge(lo, hi) {
                skipped = true;
                continue;
            }
            for (addr, cell) in sheet.cells.iter_mut() {
                if *addr != lo
                    && addr.col >= lo.col
                    && addr.col <= hi.col
                    && addr.row >= lo.row
                    && addr.row <= hi.row
                    && !cell.input.is_empty()
                {
                    cell.input.clear();
                    dropped_values = true;
                }
            }
        }
        if skipped {
            w.push("some merged ranges were invalid or overlapping and were skipped");
        }
        if dropped_values {
            w.push("values in cells covered by a merge were dropped (anchor kept)");
        }
    }
    // Frozen panes: <sheetViews><sheetView><pane state="frozen">.
    if let Some(pane) = root
        .child("sheetViews")
        .and_then(|v| v.child("sheetView"))
        .and_then(|v| v.child("pane"))
    {
        if pane.attr("state") == Some("frozen") {
            let fc = pane
                .attr("xSplit")
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(0.0);
            let fr = pane
                .attr("ySplit")
                .and_then(|v| v.parse::<f64>().ok())
                .unwrap_or(0.0);
            if fc >= 0.0 && fr >= 0.0 && (fc > 0.0 || fr > 0.0) {
                sheet.set_freeze(fc as u32, fr as u32);
            }
        }
    }
    // AutoFilter: checkbox criteria, comparison/custom
    // criteria (Leap-17) and top10/dynamic/colour filters
    // (Leap-18). Dynamic date kinds keep Excel's computed
    // val/maxVal bounds (the model has no clock to
    // re-anchor "today" with); unknown forms are reported,
    // not faked.
    if let Some(af) = root.child("autoFilter") {
        let range = af.attr("ref").and_then(|r| {
            let (a, b) = r.split_once(':')?;
            Some((CellAddr::parse(a.trim())?, CellAddr::parse(b.trim())?))
        });
        if let Some((a, b)) = range {
            let lo = CellAddr::new(a.col.min(b.col), a.row.min(b.row));
            let hi = CellAddr::new(a.col.max(b.col), a.row.max(b.row));
            let mut filter = AutoFilter {
                lo,
                hi,
                criteria: std::collections::BTreeMap::new(),
            };
            let mut unsupported = false;
            for fc in af.children_named("filterColumn") {
                let Some(col_id) = fc.attr("colId").and_then(|v| v.parse::<u32>().ok()) else {
                    unsupported = true;
                    continue;
                };
                if let Some(top10) = fc.child("top10") {
                    let count = top10
                        .attr("val")
                        .and_then(|v| v.parse::<f64>().ok())
                        .filter(|v| v.is_finite() && *v >= 1.0)
                        .map(|v| v as u32);
                    let percent = matches!(top10.attr("percent"), Some("1") | Some("true"));
                    let bottom = matches!(top10.attr("top"), Some("0") | Some("false"));
                    match count.and_then(|c| TopFilter::new(c, percent, bottom)) {
                        Some(top) => {
                            filter
                                .criteria
                                .insert(lo.col + col_id, ColumnFilter::top(top));
                        }
                        None => unsupported = true,
                    }
                    continue;
                }
                if let Some(color) = fc.child("colorFilter") {
                    let dxf = color
                        .attr("dxfId")
                        .and_then(|v| v.parse::<usize>().ok())
                        .and_then(|i| styles.dxfs.get(i).copied())
                        .and_then(|(_, colour)| colour);
                    match dxf {
                        Some((colour, dxf_font)) => {
                            // cellColor="0" means font colour;
                            // absent/1 means cell (fill)
                            // colour. The dxf itself says which
                            // it carries; cellColor wins when
                            // explicit.
                            let font = match color.attr("cellColor") {
                                Some("0") | Some("false") => true,
                                Some("1") | Some("true") => false,
                                _ => dxf_font,
                            };
                            filter.criteria.insert(
                                lo.col + col_id,
                                ColumnFilter::colour(ColourFilter { colour, font }),
                            );
                        }
                        None => unsupported = true,
                    }
                    continue;
                }
                if let Some(dynamic) = fc.child("dynamicFilter") {
                    let kind = dynamic
                        .attr("type")
                        .and_then(DynamicFilterKind::from_xlsx_type);
                    let val = dynamic
                        .attr("val")
                        .and_then(|v| v.parse::<f64>().ok())
                        .filter(|v| v.is_finite());
                    let max_val = dynamic
                        .attr("maxVal")
                        .and_then(|v| v.parse::<f64>().ok())
                        .filter(|v| v.is_finite());
                    match kind {
                        Some(kind) if !kind.needs_reference() || val.is_some() => {
                            filter.criteria.insert(
                                lo.col + col_id,
                                ColumnFilter::dynamic(DynamicFilter {
                                    kind,
                                    reference_serial: None,
                                    val,
                                    max_val,
                                }),
                            );
                        }
                        _ => unsupported = true,
                    }
                    continue;
                }
                if let Some(custom) = fc.child("customFilters") {
                    let mut criteria = Vec::new();
                    for c in custom.children_named("customFilter").take(8) {
                        match (c.attr("operator"), c.attr("val")) {
                            (Some(op), Some(val)) => match CustomCriterion::from_xlsx(op, val) {
                                Some(crit) => criteria.push(crit),
                                None => unsupported = true,
                            },
                            _ => unsupported = true,
                        }
                    }
                    if !criteria.is_empty() {
                        let and = custom.attr("and") == Some("1");
                        filter
                            .criteria
                            .insert(lo.col + col_id, ColumnFilter::custom(criteria, and));
                    }
                    continue;
                }
                if let Some(filters) = fc.child("filters") {
                    let allowed: Vec<String> = filters
                        .children_named("filter")
                        .filter_map(|f| f.attr("val").map(str::to_string))
                        .take(10_000)
                        .collect();
                    let blanks = filters.attr("blank") == Some("1");
                    filter
                        .criteria
                        .insert(lo.col + col_id, ColumnFilter::values(allowed, blanks));
                }
            }
            if unsupported {
                w.push("some AutoFilter criteria were not imported");
            }
            sheet.set_filter(filter);
        }
    }

    // Conditional formatting (Leap-20, visual/time Leap-21):
    // cellIs, text, duplicate/unique, top10, above/below-
    // average, expression, colour scales, data bars, icon
    // sets and time-period rules, priority-ordered. Other
    // rule types are reported, not approximated. Imported
    // time-period rules carry no anchor (Excel evaluates
    // against today; this model has no clock) and match
    // nothing until re-anchored in the UI.
    {
        let mut rules: Vec<(i64, CfRule)> = Vec::new();
        let mut unsupported: Vec<String> = Vec::new();
        for cf in root.children_named("conditionalFormatting") {
            let Some(sqref) = cf.attr("sqref") else {
                continue;
            };
            let ranges: Vec<(CellAddr, CellAddr)> = sqref
                .split_whitespace()
                .filter_map(|part| {
                    let (a, b) = match part.split_once(':') {
                        Some((a, b)) => (CellAddr::parse(a)?, CellAddr::parse(b)?),
                        None => {
                            let a = CellAddr::parse(part)?;
                            (a, a)
                        }
                    };
                    Some((
                        CellAddr::new(a.col.min(b.col), a.row.min(b.row)),
                        CellAddr::new(a.col.max(b.col), a.row.max(b.row)),
                    ))
                })
                .collect();
            if ranges.is_empty() {
                unsupported.push("conditional formatting with an unreadable range".into());
                continue;
            }
            for rule_el in cf.children_named("cfRule") {
                let priority = attr_i64(rule_el, "priority").unwrap_or(i64::MAX);
                let style = rule_el
                    .attr("dxfId")
                    .and_then(|v| v.parse::<usize>().ok())
                    .and_then(|i| styles.dxfs.get(i).copied())
                    .map(|(style, _)| style)
                    .unwrap_or_default();
                let stop_if_true = matches!(rule_el.attr("stopIfTrue"), Some("1") | Some("true"));
                let formulas: Vec<String> = rule_el
                    .children_named("formula")
                    .map(|f| {
                        let text = f.text_all();
                        let text = text.trim().trim_start_matches('=');
                        normalize_xlsx_formula(text).unwrap_or_else(|| text.to_string())
                    })
                    .collect();
                let kind = match rule_el.attr("type").unwrap_or_default() {
                    "cellIs" => rule_el
                        .attr("operator")
                        .and_then(CfOp::from_token)
                        .and_then(|op| {
                            formulas.first().map(|value| CfKind::CellIs {
                                op,
                                value: value.clone(),
                                value2: formulas.get(1).cloned(),
                            })
                        }),
                    "containsText" => {
                        rule_el
                            .attr("operator")
                            .and_then(CfTextOp::from_token)
                            .map(|op| CfKind::Text {
                                op,
                                text: rule_el.attr("text").unwrap_or_default().to_string(),
                            })
                    }
                    "duplicateValues" => Some(CfKind::Duplicate { unique: false }),
                    "uniqueValues" => Some(CfKind::Duplicate { unique: true }),
                    "top10" => {
                        let count = attr_i64(rule_el, "rank")
                            .filter(|v| *v >= 1)
                            .map(|v| v as u32);
                        let percent = matches!(rule_el.attr("percent"), Some("1") | Some("true"));
                        let bottom = matches!(rule_el.attr("bottom"), Some("1") | Some("true"));
                        count
                            .filter(|c| TopFilter::new(*c, percent, bottom).is_some())
                            .map(|count| CfKind::Top {
                                count,
                                percent,
                                bottom,
                            })
                    }
                    "aboveAverage" => Some(CfKind::AboveAverage {
                        below: matches!(rule_el.attr("aboveAverage"), Some("0") | Some("false")),
                        equal: matches!(rule_el.attr("equalAverage"), Some("1") | Some("true")),
                    }),
                    "expression" => formulas
                        .first()
                        .filter(|f| !f.is_empty())
                        .map(|f| CfKind::Formula(f.clone())),
                    "colorScale" => (|| {
                        let el = rule_el.child("colorScale")?;
                        let thresholds: Vec<CfThreshold> = el
                            .children_named("cfvo")
                            .map(parse_cfvo)
                            .collect::<Option<Vec<_>>>()?;
                        let colours: Vec<u32> = el
                            .children_named("color")
                            .map(|c| c.attr("rgb").and_then(parse_color))
                            .collect::<Option<Vec<_>>>()?;
                        if thresholds.len() != colours.len() || !(2..=3).contains(&thresholds.len())
                        {
                            return None;
                        }
                        Some(CfKind::ColorScale {
                            stops: thresholds.into_iter().zip(colours).collect(),
                        })
                    })(),
                    "dataBar" => (|| {
                        let el = rule_el.child("dataBar")?;
                        let thresholds: Vec<CfThreshold> = el
                            .children_named("cfvo")
                            .map(parse_cfvo)
                            .collect::<Option<Vec<_>>>()?;
                        if thresholds.len() != 2 {
                            return None;
                        }
                        let colour = el
                            .child("color")
                            .and_then(|c| c.attr("rgb"))
                            .and_then(parse_color)?;
                        let mut it = thresholds.into_iter();
                        Some(CfKind::DataBar {
                            min: it.next()?,
                            max: it.next()?,
                            colour,
                            show_value: !matches!(el.attr("showValue"), Some("0") | Some("false")),
                        })
                    })(),
                    "iconSet" => (|| {
                        let el = rule_el.child("iconSet")?;
                        let set = el.attr("iconSet").unwrap_or("3TrafficLights1").to_string();
                        let count = cf_icon_count(&set)?;
                        let thresholds: Vec<CfThreshold> = el
                            .children_named("cfvo")
                            .map(parse_cfvo)
                            .collect::<Option<Vec<_>>>()?;
                        if thresholds.len() != count {
                            return None;
                        }
                        Some(CfKind::IconSet {
                            set,
                            thresholds,
                            reverse: matches!(el.attr("reverse"), Some("1") | Some("true")),
                            show_value: !matches!(el.attr("showValue"), Some("0") | Some("false")),
                        })
                    })(),
                    "timePeriod" => rule_el
                        .attr("timePeriod")
                        .filter(|period| CF_TIME_PERIODS.contains(period))
                        .map(|period| CfKind::TimePeriod {
                            period: period.to_string(),
                            reference_serial: None,
                        }),
                    other => {
                        unsupported.push(format!(
                            "conditional formatting rule type {other:?} not imported"
                        ));
                        None
                    }
                };
                let Some(kind) = kind else {
                    if rule_el.attr("type").is_some_and(|t| {
                        matches!(
                            t,
                            "cellIs"
                                | "containsText"
                                | "duplicateValues"
                                | "uniqueValues"
                                | "top10"
                                | "aboveAverage"
                                | "expression"
                        )
                    }) {
                        unsupported
                            .push("a conditional formatting rule was malformed and skipped".into());
                    }
                    continue;
                };
                for (lo, hi) in &ranges {
                    rules.push((
                        priority,
                        CfRule {
                            lo: *lo,
                            hi: *hi,
                            kind: kind.clone(),
                            style,
                            stop_if_true,
                        },
                    ));
                }
            }
        }
        rules.sort_by_key(|(priority, _)| *priority);
        let mut dropped = false;
        for (_, rule) in rules {
            if !sheet.add_cf_rule_quiet(rule) {
                dropped = true;
            }
        }
        if dropped {
            unsupported
                .push("conditional formatting rules past the model caps were skipped".into());
        }
        for warning in unsupported {
            w.push(warning);
        }
    }

    // Data validation (Leap-22): whole/decimal/date/time/
    // textLength/list/custom rules with error/prompt text.
    // OOXML showDropDown is inverted (1 = hide); flip it.
    // Cross-sheet list sources and `any` rules are reported,
    // not approximated.
    if let Some(validations) = root.child("dataValidations") {
        let mut unsupported: Vec<String> = Vec::new();
        for el in validations.children_named("dataValidation") {
            let Some(sqref) = el.attr("sqref") else {
                continue;
            };
            let ranges: Vec<(CellAddr, CellAddr)> = sqref
                .split_whitespace()
                .filter_map(|part| {
                    let (a, b) = match part.split_once(':') {
                        Some((a, b)) => (CellAddr::parse(a)?, CellAddr::parse(b)?),
                        None => {
                            let a = CellAddr::parse(part)?;
                            (a, a)
                        }
                    };
                    Some((
                        CellAddr::new(a.col.min(b.col), a.row.min(b.row)),
                        CellAddr::new(a.col.max(b.col), a.row.max(b.row)),
                    ))
                })
                .collect();
            if ranges.is_empty() {
                unsupported.push("data validation with an unreadable range".into());
                continue;
            }
            let formula = |name: &str| -> Option<String> {
                el.child(name).map(|f| {
                    let text = f.text_all();
                    let text = text.trim().trim_start_matches('=');
                    normalize_xlsx_formula(text).unwrap_or_else(|| text.to_string())
                })
            };
            let formula1 = formula("formula1").unwrap_or_default();
            let formula2 = formula("formula2");
            let op = el
                .attr("operator")
                .and_then(CfOp::from_token)
                .unwrap_or(CfOp::Between);
            let kind = match el.attr("type").unwrap_or("none") {
                "whole" => Some(DvKind::Whole {
                    op,
                    formula1,
                    formula2,
                }),
                "decimal" => Some(DvKind::Decimal {
                    op,
                    formula1,
                    formula2,
                }),
                "date" => Some(DvKind::Date {
                    op,
                    formula1,
                    formula2,
                }),
                "time" => Some(DvKind::Time {
                    op,
                    formula1,
                    formula2,
                }),
                "textLength" => Some(DvKind::TextLength {
                    op,
                    formula1,
                    formula2,
                }),
                "custom" => Some(DvKind::Custom { formula: formula1 }),
                "list" => {
                    let f = formula1.trim();
                    if let Some(quoted) = f.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
                        let items: Vec<String> = quoted
                            .split(',')
                            .map(|i| i.trim().to_string())
                            .filter(|i| !i.is_empty())
                            .collect();
                        (!items.is_empty()).then_some(DvKind::List { items })
                    } else {
                        // Range source, optionally sheet-qualified.
                        let range_part = match f.rsplit_once('!') {
                            Some((sheet_part, rest)) => {
                                let sheet_name = sheet_part.trim_matches('\'').replace("''", "'");
                                if sheet_name == sheet.name {
                                    Some(rest)
                                } else {
                                    unsupported.push(format!(
                                        "data validation list source on sheet {sheet_name:?} not imported (cross-sheet lists are not modelled)"
                                    ));
                                    None
                                }
                            }
                            None => Some(f),
                        };
                        range_part.and_then(|rest| {
                            let (a, b) = match rest.split_once(':') {
                                Some((a, b)) => (CellAddr::parse(a)?, CellAddr::parse(b)?),
                                None => {
                                    let a = CellAddr::parse(rest)?;
                                    (a, a)
                                }
                            };
                            Some(DvKind::ListRange {
                                lo: CellAddr::new(a.col.min(b.col), a.row.min(b.row)),
                                hi: CellAddr::new(a.col.max(b.col), a.row.max(b.row)),
                            })
                        })
                    }
                }
                "none" => None,
                other => {
                    unsupported.push(format!("data validation type {other:?} not imported"));
                    None
                }
            };
            let Some(kind) = kind else { continue };
            let flag = |name: &str, default: bool| match el.attr(name) {
                Some("1") | Some("true") => true,
                Some("0") | Some("false") => false,
                _ => default,
            };
            for (lo, hi) in &ranges {
                let rule = DvRule {
                    lo: *lo,
                    hi: *hi,
                    kind: kind.clone(),
                    allow_blank: flag("allowBlank", false),
                    show_dropdown: !flag("showDropDown", false),
                    error_style: el
                        .attr("errorStyle")
                        .and_then(DvErrorStyle::from_token)
                        .unwrap_or_default(),
                    show_error: flag("showErrorMessage", true),
                    error_title: el.attr("errorTitle").unwrap_or_default().to_string(),
                    error_message: el.attr("error").unwrap_or_default().to_string(),
                    show_prompt: flag("showInputMessage", false),
                    prompt_title: el.attr("promptTitle").unwrap_or_default().to_string(),
                    prompt_message: el.attr("prompt").unwrap_or_default().to_string(),
                };
                if !sheet.add_dv_rule_quiet(rule) {
                    unsupported
                        .push("a data validation rule past the model caps was skipped".into());
                }
            }
        }
        for warning in unsupported {
            w.push(warning);
        }
    }
    sheet.recalc();
    sheet.dirty = false;
    Ok(sheet)
}

/// Cached `<v>` of a formula cell, as a literal input.
/// Normalise an XLSX formula for the Crabby evaluator, or
/// `None` when it uses a function/reference the evaluator
/// cannot run (the caller then keeps the cached value and
/// warns). Excel stores newer functions with the `_xlfn.`
/// future-function prefix; XLOOKUP, XMATCH and MAXIFS/MINIFS are
/// implemented, so their prefix is stripped (also the
/// `_xlfn._xlws.` dynamic-array spelling). Any other
/// `_xlfn.` function, or an external
/// `[Book]` reference outside a string literal, refuses.
/// Prefix-looking text inside a string literal is data.
fn normalize_xlsx_formula(formula: &str) -> Option<String> {
    let chars: Vec<char> = formula.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    let starts_ci = |i: usize, pat: &str| -> bool {
        let pat: Vec<char> = pat.chars().collect();
        i + pat.len() <= chars.len()
            && chars[i..i + pat.len()]
                .iter()
                .zip(&pat)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    };
    while i < chars.len() {
        match chars[i] {
            '"' => {
                out.push('"');
                i += 1;
                while i < chars.len() {
                    out.push(chars[i]);
                    if chars[i] == '"' {
                        i += 1;
                        if chars.get(i) == Some(&'"') {
                            out.push('"');
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
            }
            '[' => {
                // Optional LAMBDA parameter `[x]` (Leap-50)
                // in argument position copies verbatim; any
                // other bracket is an external/structured
                // reference the evaluator cannot run.
                let mut j = i + 1;
                while j < chars.len()
                    && (chars[j].is_ascii_alphanumeric() || matches!(chars[j], '_' | '.'))
                {
                    j += 1;
                }
                let prev_ok = out
                    .chars()
                    .rev()
                    .find(|c| !c.is_whitespace())
                    .is_some_and(|c| c == '(' || c == ',');
                if j > i + 1
                    && chars.get(j) == Some(&']')
                    && prev_ok
                    && matches!(chars.get(j + 1), Some(',') | Some(')'))
                {
                    out.extend(&chars[i..=j]);
                    i = j + 1;
                } else {
                    return None;
                }
            }
            // Excel's file spellings for the implicit-
            // intersection operator and the spill-range
            // reference: `_xlfn.SINGLE(x)` is `@x` and
            // `_xlfn.ANCHORARRAY(A1)` is `A1#` (Leap-26).
            '_' if starts_ci(i, "_xlfn.single(") => {
                out.push_str("@(");
                i += "_xlfn.single(".len();
            }
            '_' if starts_ci(i, "_xlfn.anchorarray(") => {
                let start = i + "_xlfn.anchorarray(".len();
                let mut j = start;
                let mut depth = 1usize;
                while j < chars.len() && depth > 0 {
                    match chars[j] {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    if depth > 0 {
                        j += 1;
                    }
                }
                if depth != 0 {
                    return None;
                }
                let inner: String = chars[start..j].iter().collect();
                out.push_str(inner.trim());
                out.push('#');
                i = j + 1;
            }
            '_' if starts_ci(i, "_xlfn.") => {
                let mut j = i + "_xlfn.".len();
                if starts_ci(j, "_xlws.") {
                    j += "_xlws.".len();
                }
                let implemented = [
                    "XLOOKUP",
                    "XMATCH",
                    "MAXIFS",
                    "MINIFS",
                    "TEXTJOIN",
                    "IFS",
                    "IFNA",
                    "ISOWEEKNUM",
                    "DAYS",
                    "NETWORKDAYS.INTL",
                    "WORKDAY.INTL",
                    "MODE.SNGL",
                    "MODE.MULT",
                    "UNICHAR",
                    "UNICODE",
                    "PERCENTILE.INC",
                    "PERCENTILE.EXC",
                    "QUARTILE.INC",
                    "QUARTILE.EXC",
                    "RANK.EQ",
                    "RANK.AVG",
                    "COVARIANCE.P",
                    "COVARIANCE.S",
                    "STDEV.S",
                    "STDEV.P",
                    "VAR.S",
                    "VAR.P",
                    "FORECAST.LINEAR",
                    "SWITCH",
                    "XOR",
                    "CEILING.MATH",
                    "FLOOR.MATH",
                    "ISFORMULA",
                    "FORMULATEXT",
                    "CONCAT",
                    // Leap-25 dynamic-array family (SORT etc.
                    // arrive as _xlfn._xlws.*, stripped above).
                    "SORT",
                    "SORTBY",
                    "UNIQUE",
                    "FILTER",
                    "SEQUENCE",
                    "TAKE",
                    "DROP",
                    "HSTACK",
                    "VSTACK",
                    "TOCOL",
                    "TOROW",
                    "WRAPROWS",
                    "WRAPCOLS",
                    "EXPAND",
                    "CHOOSECOLS",
                    "CHOOSEROWS",
                    "TEXTSPLIT",
                    "RANDARRAY",
                    "TEXTBEFORE",
                    "TEXTAFTER",
                    "VALUETOTEXT",
                    "ARRAYTOTEXT",
                    "REGEXTEST",
                    "REGEXEXTRACT",
                    "REGEXREPLACE",
                    "GROUPBY",
                    "PIVOTBY",
                    "PERCENTOF",
                    "LET",
                    "LAMBDA",
                    "MAP",
                    "REDUCE",
                    "SCAN",
                    "BYROW",
                    "BYCOL",
                    "MAKEARRAY",
                    "ISOMITTED",
                    "NORM.DIST",
                    "NORM.S.DIST",
                    "NORM.INV",
                    "NORM.S.INV",
                    "LOGNORM.DIST",
                    "LOGNORM.INV",
                    "EXPON.DIST",
                    "WEIBULL.DIST",
                    "BINOM.DIST",
                    "BINOM.INV",
                    "BINOM.DIST.RANGE",
                    "POISSON.DIST",
                    "HYPGEOM.DIST",
                    "NEGBINOM.DIST",
                    "GAMMA.DIST",
                    "GAMMA.INV",
                    "GAMMALN.PRECISE",
                    "BETA.DIST",
                    "BETA.INV",
                    "CHISQ.DIST",
                    "CHISQ.DIST.RT",
                    "CHISQ.INV",
                    "CHISQ.INV.RT",
                    "F.DIST",
                    "F.DIST.RT",
                    "F.INV",
                    "F.INV.RT",
                    "T.DIST",
                    "T.DIST.2T",
                    "T.DIST.RT",
                    "T.INV",
                    "T.INV.2T",
                    "CONFIDENCE.NORM",
                    "CONFIDENCE.T",
                    "ERF.PRECISE",
                    "ERFC.PRECISE",
                    "T.TEST",
                    "F.TEST",
                    "CHISQ.TEST",
                    "Z.TEST",
                    "BITAND",
                    "BITOR",
                    "BITXOR",
                    "BITLSHIFT",
                    "BITRSHIFT",
                    "ACOT",
                    "ACOTH",
                    "COT",
                    "COTH",
                    "CSC",
                    "CSCH",
                    "SEC",
                    "SECH",
                    "BASE",
                    "DECIMAL",
                    "FLOOR.PRECISE",
                    "CEILING.PRECISE",
                    "ISO.CEILING",
                    "ARABIC",
                    "COMBINA",
                    "PERMUTATIONA",
                    "AGGREGATE",
                    "MUNIT",
                    "NUMBERVALUE",
                    "SHEET",
                    "SHEETS",
                ]
                .into_iter()
                .find(|name| starts_ci(j, name) && chars.get(j + name.len()) == Some(&'('));
                if let Some(name) = implemented {
                    out.push_str(name);
                    i = j + name.len();
                } else {
                    return None;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

/// A cached/plain cell value, validated against its declared
/// type: a shared-string index must be canonical and in range,
/// a boolean must spell a boolean, and a number must be a
/// finite number. Anything else is corrupt, not a value to
/// drop, coerce to FALSE, or render as text.
fn xlsx_cached_input(
    v: &str,
    cell_type: &str,
    shared: &[String],
    is_date: bool,
    date1904: bool,
    w: &mut Warnings,
    part: &str,
) -> Result<String> {
    let err = |message: String| ImportError::InvalidXml {
        part: part.to_string(),
        message,
    };
    Ok(match cell_type {
        "s" => {
            let index = canonical_usize(v)
                .ok_or_else(|| err(format!("invalid shared-string index {v:?}")))?;
            let text = shared.get(index).ok_or_else(|| {
                err(format!(
                    "shared-string index {index} past {} strings",
                    shared.len()
                ))
            })?;
            text_cell_input(text)
        }
        "str" | "e" => text_cell_input(v),
        "d" => text_cell_input(v.trim()),
        "b" => match v.trim() {
            "1" | "true" | "TRUE" => "TRUE".into(),
            "0" | "false" | "FALSE" => "FALSE".into(),
            other => return Err(err(format!("invalid boolean cell value {other:?}"))),
        },
        _ => {
            let n: f64 = v
                .trim()
                .parse()
                .ok()
                .filter(|n: &f64| n.is_finite())
                .ok_or_else(|| err(format!("invalid numeric cell value {v:?}")))?;
            if is_date {
                w.push("date/time cells imported as ISO text (no date type in Sheets yet)");
                text_cell_input(&excel_serial_to_iso(n, date1904))
            } else {
                format_number(n)
            }
        }
    })
}

// ---------------- PPTX ----------------

/// DrawingML colour: first `srgbClr` under a fill element.
/// Theme/system colours return `None` (theme ink/fill).
fn dml_color(fill_el: Option<&Xml>) -> Option<u32> {
    fill_el?
        .find_descendant("srgbClr")
        .and_then(|c| c.attr("val"))
        .and_then(parse_color)
}

struct PptxText {
    text: String,
    font_pt: f32,
    bold: bool,
    align: TextAlign,
    ink: Option<u32>,
}

/// Text body (`a:txBody` / `p:txBody`): paragraphs joined with
/// newlines, bullet levels indented, first run's style wins
/// (the Slides shape model carries one style per shape).
fn pptx_text_body(tx_body: &Xml, w: &mut Warnings) -> PptxText {
    let mut lines: Vec<String> = Vec::new();
    let mut font_pt: Option<f32> = None;
    let mut bold = false;
    let mut align = TextAlign::Left;
    let mut ink = None;
    for p in tx_body.children_named("p") {
        let ppr = p.child("pPr");
        let level = ppr
            .and_then(|pr| attr_i64(pr, "lvl"))
            .unwrap_or(0)
            .clamp(0, 8) as usize;
        if lines.is_empty() {
            if let Some(algn) = ppr.and_then(|pr| pr.attr("algn")) {
                align = match algn {
                    "ctr" => TextAlign::Center,
                    "r" => TextAlign::Right,
                    _ => TextAlign::Left,
                };
            }
        }
        let has_bullet = ppr
            .map(|pr| pr.child("buChar").is_some() || pr.child("buAutoNum").is_some())
            .unwrap_or(false);
        let mut line = String::new();
        if level > 0 || has_bullet {
            line.push_str(&"  ".repeat(level));
            if has_bullet || level > 0 {
                line.push_str("• ");
            }
        }
        for child in p.elements() {
            match child.local() {
                "r" | "fld" => {
                    if let Some(rpr) = child.child("rPr") {
                        if font_pt.is_none() {
                            if let Some(sz) = attr_f64(rpr, "sz") {
                                // DrawingML sz is in hundredths of a point.
                                font_pt = Some((sz / 100.0).clamp(6.0, 120.0) as f32);
                            }
                            bold = matches!(rpr.attr("b"), Some("1") | Some("true"));
                            ink = dml_color(rpr.child("solidFill"));
                        }
                    }
                    if let Some(t) = child.child("t") {
                        line.push_str(&t.text_all());
                    }
                }
                "br" => line.push('\n'),
                _ => {}
            }
        }
        lines.push(line);
    }
    while lines.last().map(|l| l.is_empty()).unwrap_or(false) {
        lines.pop();
    }
    if tx_body.has_descendant("hlinkClick") {
        w.push("hyperlink targets on slides not imported (text kept)");
    }
    PptxText {
        text: lines.join("\n"),
        font_pt: font_pt.unwrap_or(18.0),
        bold,
        align,
        ink,
    }
}

/// Geometry from `p:spPr/a:xfrm` scaled into canvas space.
fn pptx_geometry(sp_pr: Option<&Xml>, scale_x: f64, scale_y: f64) -> (f32, f32, f32, f32) {
    let xfrm = sp_pr.and_then(|pr| pr.child("xfrm"));
    let off = xfrm.and_then(|x| x.child("off"));
    let ext = xfrm.and_then(|x| x.child("ext"));
    let x = off.and_then(|o| attr_f64(o, "x")).unwrap_or(0.0) * scale_x;
    let y = off.and_then(|o| attr_f64(o, "y")).unwrap_or(0.0) * scale_y;
    let w = ext.and_then(|e| attr_f64(e, "cx")).unwrap_or(0.0) * scale_x;
    let h = ext.and_then(|e| attr_f64(e, "cy")).unwrap_or(0.0) * scale_y;
    (
        x as f32,
        y as f32,
        if w > 0.0 { w as f32 } else { 320.0 },
        if h > 0.0 { h as f32 } else { 80.0 },
    )
}

fn pptx_shape_kind(sp_pr: Option<&Xml>, is_placeholder: bool) -> ShapeKind {
    let prst = sp_pr
        .and_then(|pr| pr.child("prstGeom"))
        .and_then(|g| g.attr("prst"))
        .unwrap_or("");
    match prst {
        "roundRect" => ShapeKind::RoundedRect,
        "ellipse" | "oval" => ShapeKind::Ellipse,
        "triangle" | "rtTriangle" | "isoscelesTriangle" => ShapeKind::Triangle,
        "line" | "straightConnector1" => ShapeKind::Line,
        "rightArrow" | "leftArrow" | "upArrow" | "downArrow" => ShapeKind::Arrow,
        "rect" => {
            if is_placeholder {
                ShapeKind::TextBox
            } else {
                ShapeKind::Rect
            }
        }
        "" => ShapeKind::TextBox,
        _ => ShapeKind::Rect,
    }
}

#[allow(clippy::too_many_arguments)]
fn pptx_shapes(
    container: &Xml,
    scale_x: f64,
    scale_y: f64,
    next_id: &mut u64,
    out: &mut Vec<Shape>,
    w: &mut Warnings,
) -> Result<()> {
    for child in container.elements() {
        if out.len() > MAX_SHAPES_PER_SLIDE {
            return Err(ImportError::TooLarge(format!(
                "more than {MAX_SHAPES_PER_SLIDE} shapes on one slide"
            )));
        }
        match child.local() {
            "sp" | "cxnSp" => {
                let nv = child.child("nvSpPr").or_else(|| child.child("nvCxnSpPr"));
                let ph_type = nv
                    .and_then(|n| n.child("nvPr"))
                    .and_then(|n| n.child("ph"))
                    .and_then(|ph| ph.attr("type"))
                    .unwrap_or("");
                // A `txBox="1"` shape is a text box even without
                // a placeholder (its preset geometry is `rect`).
                let is_text_box = nv
                    .and_then(|n| n.child("cNvSpPr"))
                    .map(|n| matches!(n.attr("txBox"), Some("1") | Some("true")))
                    .unwrap_or(false);
                let is_placeholder = !ph_type.is_empty() || is_text_box;
                let sp_pr = child.child("spPr");
                let (x, y, sw, sh) = pptx_geometry(sp_pr, scale_x, scale_y);
                let kind = if child.local() == "cxnSp" {
                    ShapeKind::Line
                } else {
                    pptx_shape_kind(sp_pr, is_placeholder)
                };
                let fill = dml_color(sp_pr.and_then(|pr| pr.child("solidFill")));
                let ln = sp_pr.and_then(|pr| pr.child("ln"));
                let stroke = dml_color(ln.and_then(|l| l.child("solidFill")));
                let stroke_w = ln
                    .and_then(|l| attr_f64(l, "w"))
                    .map(|emu| (emu / 12_700.0).clamp(0.5, 12.0) as f32)
                    .unwrap_or(1.5);
                let text = child
                    .child("txBody")
                    .map(|tx| pptx_text_body(tx, w))
                    .unwrap_or(PptxText {
                        text: String::new(),
                        font_pt: 18.0,
                        bold: false,
                        align: TextAlign::Left,
                        ink: None,
                    });
                // Only a truly empty, unfilled, unstroked
                // placeholder is dropped: whitespace-only text
                // and stroked empty boxes are real shapes and
                // must survive a round-trip (chief lane 4).
                if kind == ShapeKind::TextBox
                    && text.text.is_empty()
                    && fill.is_none()
                    && stroke.is_none()
                {
                    continue; // empty placeholder: nothing to show
                }
                let is_title = matches!(ph_type, "title" | "ctrTitle");
                *next_id += 1;
                let mut shape = Shape {
                    id: *next_id,
                    kind,
                    x,
                    y,
                    w: sw,
                    h: sh,
                    fill: if kind == ShapeKind::TextBox {
                        fill
                    } else {
                        Some(fill.unwrap_or(0x2f6db3))
                    },
                    stroke,
                    stroke_w,
                    text: text.text,
                    font_pt: if is_title && text.font_pt < 28.0 {
                        40.0
                    } else {
                        text.font_pt
                    },
                    bold: text.bold || is_title,
                    align: text.align,
                    ink: text.ink,
                    chart: Vec::new(),
                };
                shape.clamp_to_canvas();
                out.push(shape);
            }
            "pic" => {
                w.push("slide pictures imported as labelled placeholders");
                let sp_pr = child.child("spPr");
                let (x, y, sw, sh) = pptx_geometry(sp_pr, scale_x, scale_y);
                let name = child
                    .child("nvPicPr")
                    .and_then(|n| n.child("cNvPr"))
                    .and_then(|n| n.attr("name"))
                    .unwrap_or("Picture")
                    .to_string();
                *next_id += 1;
                let mut shape = Shape::shape(*next_id, ShapeKind::Rect, x, y, sw, sh, 0xd8dee8);
                shape.text = format!("[Image: {name}]");
                shape.font_pt = 14.0;
                shape.clamp_to_canvas();
                out.push(shape);
            }
            "graphicFrame" => {
                // Tables become a text shape with tab-joined rows;
                // charts/diagrams are reported, not faked.
                if let Some(tbl) = child.find_descendant("tbl") {
                    w.push("slide tables imported as text");
                    let (x, y, sw, sh) = {
                        let xfrm = child.child("xfrm");
                        let off = xfrm.and_then(|x| x.child("off"));
                        let ext = xfrm.and_then(|x| x.child("ext"));
                        (
                            off.and_then(|o| attr_f64(o, "x")).unwrap_or(0.0) as f32
                                * scale_x as f32,
                            off.and_then(|o| attr_f64(o, "y")).unwrap_or(0.0) as f32
                                * scale_y as f32,
                            ext.and_then(|e| attr_f64(e, "cx")).unwrap_or(0.0) as f32
                                * scale_x as f32,
                            ext.and_then(|e| attr_f64(e, "cy")).unwrap_or(0.0) as f32
                                * scale_y as f32,
                        )
                    };
                    let rows: Vec<String> = tbl
                        .children_named("tr")
                        .map(|tr| {
                            tr.children_named("tc")
                                .map(|tc| {
                                    tc.child("txBody")
                                        .map(|tx| pptx_text_body(tx, w).text.replace('\n', " "))
                                        .unwrap_or_default()
                                })
                                .collect::<Vec<_>>()
                                .join("\t")
                        })
                        .collect();
                    *next_id += 1;
                    let mut shape = Shape::text_box(
                        *next_id,
                        x,
                        y,
                        if sw > 0.0 { sw } else { 800.0 },
                        if sh > 0.0 { sh } else { 200.0 },
                        rows.join("\n"),
                        16.0,
                        false,
                    );
                    shape.clamp_to_canvas();
                    out.push(shape);
                } else {
                    w.push("charts/diagrams on slides not imported");
                }
            }
            "grpSp" => {
                w.push("grouped shapes imported ungrouped (group transform approximated)");
                pptx_shapes(child, scale_x, scale_y, next_id, out, w)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn import_pptx(pkg: &Package, title: Option<&str>, w: &mut Warnings) -> Result<Deck> {
    let presentation = pkg.xml_required("ppt/presentation.xml")?;
    let rels = read_rels(pkg, "ppt/_rels/presentation.xml.rels", "ppt")?;
    // Slide size in EMU; scale into the 1280x720 canvas.
    let (slide_cx, slide_cy) = presentation
        .child("sldSz")
        .map(|sz| {
            (
                attr_f64(sz, "cx").unwrap_or(12_192_000.0),
                attr_f64(sz, "cy").unwrap_or(6_858_000.0),
            )
        })
        .unwrap_or((12_192_000.0, 6_858_000.0));
    let scale_x = CANVAS_W as f64 / slide_cx.max(1.0);
    let scale_y = CANVAS_H as f64 / slide_cy.max(1.0);

    // Slide order from sldIdLst via relationships; fall back to
    // numbered slide parts in numeric order.
    let mut slide_parts: Vec<String> = Vec::new();
    if let Some(lst) = presentation.child("sldIdLst") {
        for sld_id in lst.children_named("sldId") {
            if let Some(rid) = sld_id.attr_prefixed("r", "id") {
                if let Some((target, _)) = rels.get(rid) {
                    slide_parts.push(target.clone());
                }
            }
        }
    }
    if slide_parts.is_empty() {
        let mut numbered: Vec<(u64, String)> = pkg
            .names()
            .filter_map(|n| {
                let rest = n.strip_prefix("ppt/slides/slide")?.strip_suffix(".xml")?;
                rest.parse::<u64>().ok().map(|num| (num, n.to_string()))
            })
            .collect();
        numbered.sort();
        slide_parts = numbered.into_iter().map(|(_, n)| n).collect();
    }
    if slide_parts.is_empty() {
        return Err(ImportError::MissingPart(
            "ppt/slides/slide1.xml (presentation declares no slides)".into(),
        ));
    }
    if slide_parts.len() > MAX_SLIDES {
        return Err(ImportError::TooLarge(format!(
            "more than {MAX_SLIDES} slides"
        )));
    }

    let mut slides = Vec::new();
    let mut next_id = 0u64;
    for part in &slide_parts {
        let root = pkg.xml_required(part)?;
        if root.child("transition").is_some() || root.child("timing").is_some() {
            w.push("slide transitions/animations not imported");
        }
        let c_sld = root.child("cSld");
        let background = c_sld
            .and_then(|c| c.child("bg"))
            .and_then(|bg| bg.child("bgPr"))
            .and_then(|pr| dml_color(pr.child("solidFill")));
        let mut shapes = Vec::new();
        if let Some(tree) = c_sld.and_then(|c| c.child("spTree")) {
            pptx_shapes(tree, scale_x, scale_y, &mut next_id, &mut shapes, w)?;
        }
        // Speaker notes via the slide's own relationships.
        let mut notes = String::new();
        if let Some(file) = part.rsplit('/').next() {
            let dir = part.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            let rels_part = format!("{dir}/_rels/{file}.rels");
            let slide_rels = read_rels(pkg, &rels_part, dir)?;
            for (target, rel_type) in slide_rels.values() {
                if rel_type.ends_with("/notesSlide") {
                    if let Some(notes_root) = pkg.xml(target)? {
                        let mut texts = Vec::new();
                        collect_notes_text(&notes_root, &mut texts, w);
                        notes = texts.join("\n");
                    }
                }
            }
        }
        let layout = if shapes.iter().any(|s| s.font_pt >= 32.0 && s.bold) {
            if shapes.len() <= 2 {
                Layout::Title
            } else {
                Layout::TitleContent
            }
        } else if shapes.is_empty() {
            Layout::Blank
        } else {
            Layout::TitleContent
        };
        slides.push(Slide {
            layout,
            background,
            shapes,
            notes,
        });
    }
    Ok(Deck::from_imported(
        title.unwrap_or("Imported presentation").to_string(),
        slides,
    ))
}

/// Notes text: every text body except the slide-number
/// placeholder, in document order.
fn collect_notes_text(el: &Xml, out: &mut Vec<String>, w: &mut Warnings) {
    for child in el.elements() {
        if child.local() == "sp" {
            let ph_type = child
                .child("nvSpPr")
                .and_then(|n| n.child("nvPr"))
                .and_then(|n| n.child("ph"))
                .and_then(|ph| ph.attr("type"))
                .unwrap_or("");
            if ph_type == "sldNum" {
                continue;
            }
            if let Some(tx) = child.child("txBody") {
                let text = pptx_text_body(tx, w).text;
                if !text.trim().is_empty() {
                    out.push(text);
                }
            }
        } else {
            collect_notes_text(child, out, w);
        }
    }
}

// ---------------- ODF shared ----------------

#[derive(Clone, Default)]
struct OdfStyle {
    parent: Option<String>,
    data_style: Option<String>,
    /// Property attributes by local name, merged across the
    /// style's `*-properties` children.
    props: HashMap<String, String>,
    /// Leap-24 `style:map` conditions: (condition, applied
    /// style name, base cell address).
    maps: Vec<(String, String, String)>,
}

#[derive(Default)]
struct OdfStyles {
    styles: HashMap<String, OdfStyle>,
    /// list style name -> level (1-based) -> numbered?
    list_styles: HashMap<String, HashMap<i64, bool>>,
    /// data style name -> number format guess.
    data_styles: HashMap<String, NumFmt>,
    /// page layout name -> (width_pt, height_pt).
    page_layouts: HashMap<String, (f64, f64)>,
    /// master page name -> page layout name.
    master_pages: HashMap<String, String>,
}

impl OdfStyles {
    fn collect_from(&mut self, root: &Xml) {
        // Styles may sit under office:styles, office:automatic-
        // styles and office:master-styles at any depth we care
        // about; walk the whole tree for the elements we know.
        fn walk(el: &Xml, out: &mut OdfStyles) {
            match el.local() {
                "style" => {
                    if let Some(name) = el.attr("name") {
                        let mut style = OdfStyle {
                            parent: el.attr("parent-style-name").map(|s| s.to_string()),
                            data_style: el.attr("data-style-name").map(|s| s.to_string()),
                            props: HashMap::new(),
                            maps: Vec::new(),
                        };
                        for props_el in el.elements() {
                            if props_el.local().ends_with("-properties") {
                                for (n, v) in &props_el.attrs {
                                    style.props.insert(local_name(n).to_string(), v.clone());
                                }
                            } else if props_el.local() == "map" {
                                if let (Some(condition), Some(apply)) = (
                                    props_el.attr("condition"),
                                    props_el.attr("apply-style-name"),
                                ) {
                                    style.maps.push((
                                        condition.to_string(),
                                        apply.to_string(),
                                        props_el
                                            .attr("base-cell-address")
                                            .unwrap_or("")
                                            .to_string(),
                                    ));
                                }
                            }
                        }
                        out.styles.insert(name.to_string(), style);
                    }
                }
                "list-style" => {
                    if let Some(name) = el.attr("name") {
                        let mut levels = HashMap::new();
                        for lvl in el.elements() {
                            let level = attr_i64(lvl, "level").unwrap_or(1);
                            match lvl.local() {
                                "list-level-style-number" => {
                                    levels.insert(level, true);
                                }
                                "list-level-style-bullet" => {
                                    levels.insert(level, false);
                                }
                                _ => {}
                            }
                        }
                        out.list_styles.insert(name.to_string(), levels);
                    }
                }
                "percentage-style" => {
                    if let Some(name) = el.attr("name") {
                        out.data_styles.insert(name.to_string(), NumFmt::Percent);
                    }
                }
                "currency-style" => {
                    if let Some(name) = el.attr("name") {
                        out.data_styles.insert(name.to_string(), NumFmt::Currency);
                    }
                }
                "number-style" => {
                    if let Some(name) = el.attr("name") {
                        let number_el = el.find_descendant("number");
                        let decimals = number_el
                            .and_then(|n| attr_i64(n, "decimal-places"))
                            .unwrap_or(0);
                        let grouping = number_el
                            .and_then(|n| n.attr("grouping"))
                            .is_some_and(|g| g == "true");
                        let fmt = if decimals >= 2 {
                            NumFmt::Fixed2
                        } else if grouping {
                            NumFmt::Thousands
                        } else {
                            NumFmt::General
                        };
                        out.data_styles.insert(name.to_string(), fmt);
                    }
                }
                "page-layout" => {
                    if let (Some(name), Some(props)) =
                        (el.attr("name"), el.child("page-layout-properties"))
                    {
                        let w = props.attr("page-width").and_then(length_pt);
                        let h = props.attr("page-height").and_then(length_pt);
                        if let (Some(w), Some(h)) = (w, h) {
                            out.page_layouts.insert(name.to_string(), (w, h));
                        }
                    }
                }
                "master-page" => {
                    if let (Some(name), Some(layout)) =
                        (el.attr("name"), el.attr("page-layout-name"))
                    {
                        out.master_pages
                            .insert(name.to_string(), layout.to_string());
                    }
                }
                _ => {}
            }
            for child in el.elements() {
                walk(child, out);
            }
        }
        walk(root, self);
    }

    /// Property lookup walking the parent-style chain.
    fn prop<'a>(&'a self, style_name: Option<&str>, prop: &str) -> Option<&'a str> {
        let mut current = style_name;
        let mut guard = 0;
        while let Some(name) = current {
            guard += 1;
            if guard > 32 {
                return None; // parent cycle
            }
            let style = self.styles.get(name)?;
            if let Some(v) = style.props.get(prop) {
                return Some(v.as_str());
            }
            current = style.parent.as_deref();
        }
        None
    }

    /// style:map conditions on a style (Leap-24), walking the
    /// parent chain like `prop`.
    fn maps(&self, style_name: Option<&str>) -> Vec<(String, String, String)> {
        let mut current = style_name;
        let mut guard = 0;
        while let Some(name) = current {
            guard += 1;
            if guard > 32 {
                return Vec::new();
            }
            let Some(style) = self.styles.get(name) else {
                return Vec::new();
            };
            if !style.maps.is_empty() {
                return style.maps.clone();
            }
            current = style.parent.as_deref();
        }
        Vec::new()
    }

    fn char_style(&self, style_name: Option<&str>, base: CharStyle) -> CharStyle {
        let mut style = base;
        if let Some(weight) = self.prop(style_name, "font-weight") {
            style.bold =
                weight == "bold" || weight.parse::<i64>().map(|n| n >= 600).unwrap_or(false);
        }
        if let Some(fs) = self.prop(style_name, "font-style") {
            style.italic = fs == "italic" || fs == "oblique";
        }
        if let Some(under) = self.prop(style_name, "text-underline-style") {
            style.underline = under != "none";
        }
        if let Some(strike) = self.prop(style_name, "text-line-through-style") {
            style.strike = strike != "none";
        }
        if let Some(size) = self.prop(style_name, "font-size").and_then(length_pt) {
            style.size_pt = size.clamp(4.0, 96.0) as f32;
        }
        if let Some(color) = self.prop(style_name, "color") {
            style.color = parse_color(color);
        }
        style
    }

    fn align(&self, style_name: Option<&str>) -> Align {
        match self.prop(style_name, "text-align") {
            Some("center") => Align::Center,
            Some("end") | Some("right") => Align::Right,
            Some("justify") => Align::Justify,
            _ => Align::Left,
        }
    }

    fn num_fmt(&self, style_name: Option<&str>) -> NumFmt {
        let mut current = style_name;
        let mut guard = 0;
        while let Some(name) = current {
            guard += 1;
            if guard > 32 {
                break;
            }
            let Some(style) = self.styles.get(name) else {
                break;
            };
            if let Some(data) = &style.data_style {
                if let Some(fmt) = self.data_styles.get(data) {
                    return *fmt;
                }
            }
            current = style.parent.as_deref();
        }
        NumFmt::General
    }
}

fn odf_styles(pkg: &Package, content: &Xml) -> Result<OdfStyles> {
    let mut styles = OdfStyles::default();
    if let Some(styles_xml) = pkg.xml("styles.xml")? {
        styles.collect_from(&styles_xml);
    }
    // Automatic styles in content.xml override/augment.
    styles.collect_from(content);
    Ok(styles)
}

fn odf_body<'a>(content: &'a Xml, local: &str) -> Result<&'a Xml> {
    content
        .child("body")
        .and_then(|b| b.child(local))
        .ok_or_else(|| ImportError::InvalidXml {
            part: "content.xml".into(),
            message: format!("no office:{local} body"),
        })
}

/// Inline ODF content (`text:span`, `text:a`, `text:s`, ...)
/// into styled runs.
fn odf_collect_runs(
    el: &Xml,
    styles: &OdfStyles,
    base: CharStyle,
    out: &mut Vec<Run>,
    w: &mut Warnings,
) {
    for child in &el.children {
        match child {
            XmlChild::Text(t) => {
                if !t.is_empty() {
                    out.push(Run::styled(t.clone(), base));
                }
            }
            XmlChild::El(e) => match e.local() {
                "span" => {
                    let style = styles.char_style(e.attr("style-name"), base);
                    odf_collect_runs(e, styles, style, out, w);
                }
                "a" => {
                    w.push("hyperlink targets not imported (link text kept)");
                    odf_collect_runs(e, styles, base, out, w);
                }
                "s" => {
                    let count = attr_i64(e, "c").unwrap_or(1).clamp(1, 256) as usize;
                    out.push(Run::styled(" ".repeat(count), base));
                }
                "tab" => out.push(Run::styled("\t", base)),
                "line-break" => out.push(Run::styled("\n", base)),
                "note" => w.push("footnotes/endnotes not imported"),
                "bookmark" | "bookmark-start" | "bookmark-end" | "reference-mark" => {}
                "frame" => w.push("images/frames in the document body not imported"),
                _ => odf_collect_runs(e, styles, base, out, w),
            },
        }
    }
}

fn odf_paragraph(
    p: &Xml,
    styles: &OdfStyles,
    para_style: ParaStyle,
    list: ListKind,
    level: u8,
    w: &mut Warnings,
) -> Paragraph {
    let style_name = p.attr("style-name");
    let (size, bold) = para_style.defaults();
    let base = styles.char_style(
        style_name,
        CharStyle {
            bold,
            size_pt: size,
            ..Default::default()
        },
    );
    let mut runs = Vec::new();
    odf_collect_runs(p, styles, base, &mut runs, w);
    let mut para = Paragraph::from_runs(runs, para_style);
    para.align = styles.align(style_name);
    para.list = list;
    para.level = level;
    if let Some(after) = styles.prop(style_name, "margin-bottom").and_then(length_pt) {
        para.space_after_pt = after.clamp(0.0, 72.0) as f32;
    }
    para.normalize();
    para
}

/// Named paragraph style ("Heading_20_1", "Title", "Quotations")
/// to a Crabby paragraph style. ODF encodes spaces as `_20_`.
fn odf_para_style(style_name: Option<&str>, styles: &OdfStyles) -> ParaStyle {
    let mut current = style_name;
    let mut guard = 0;
    while let Some(name) = current {
        guard += 1;
        if guard > 32 {
            break;
        }
        let decoded = name.replace("_20_", " ").replace('_', " ");
        if let Some(s) = para_style_from_name(&decoded) {
            return s;
        }
        if decoded.eq_ignore_ascii_case("quotations") {
            return ParaStyle::Quote;
        }
        current = styles.styles.get(name).and_then(|s| s.parent.as_deref());
    }
    ParaStyle::Normal
}

fn odf_table(tbl: &Xml, styles: &OdfStyles, w: &mut Warnings) -> Result<Table> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut header_row = false;
    fn collect_rows(
        container: &Xml,
        styles: &OdfStyles,
        w: &mut Warnings,
        rows: &mut Vec<Vec<String>>,
        header: bool,
        header_row: &mut bool,
    ) -> Result<()> {
        for child in container.elements() {
            match child.local() {
                "table-header-rows" => {
                    *header_row = true;
                    collect_rows(child, styles, w, rows, true, header_row)?;
                }
                "table-rows" | "table-row-group" => {
                    collect_rows(child, styles, w, rows, header, header_row)?;
                }
                "table-row" => {
                    let repeated = attr_i64(child, "number-rows-repeated")
                        .unwrap_or(1)
                        .clamp(1, 1024) as usize;
                    let mut row: Vec<String> = Vec::new();
                    for cell in child.elements() {
                        match cell.local() {
                            "table-cell" | "covered-table-cell" => {
                                if cell.local() == "covered-table-cell" {
                                    w.push("merged table cells imported unmerged");
                                }
                                let span = attr_i64(cell, "number-columns-spanned")
                                    .unwrap_or(1)
                                    .clamp(1, 64)
                                    as usize;
                                let repeat = attr_i64(cell, "number-columns-repeated")
                                    .unwrap_or(1)
                                    .clamp(1, 256)
                                    as usize;
                                let mut blocks = Vec::new();
                                odf_blocks(cell, styles, w, &mut blocks, ListKind::None, 0)?;
                                let text = blocks
                                    .iter()
                                    .map(|b| b.plain_text())
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                for _ in 0..repeat {
                                    row.push(text.clone());
                                    for _ in 1..span {
                                        row.push(String::new());
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    if rows.len() * row.len().max(1) > MAX_TABLE_CELLS {
                        return Err(ImportError::TooLarge("table cell count".into()));
                    }
                    for _ in 0..repeated {
                        rows.push(row.clone());
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    collect_rows(tbl, styles, w, &mut rows, false, &mut header_row)?;
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0).max(1);
    for row in &mut rows {
        row.resize(cols, String::new());
    }
    if rows.is_empty() {
        rows.push(vec![String::new(); cols]);
    }
    // Column weights from `table:table-column` widths (inches,
    // as the DOCX importer stores grid widths); columns with
    // no declared width keep the default weight.
    let mut col_weights = vec![1.0f32; cols];
    let mut col = 0usize;
    for child in tbl.elements() {
        if child.local() != "table-column" {
            continue;
        }
        let repeated = attr_i64(child, "number-columns-repeated")
            .unwrap_or(1)
            .clamp(1, 256) as usize;
        if let Some(pt) = styles
            .prop(child.attr("style-name"), "column-width")
            .and_then(length_pt)
        {
            if pt > 0.0 {
                for k in 0..repeated {
                    if col + k < cols {
                        col_weights[col + k] = (pt / 72.0) as f32;
                    }
                }
            }
        }
        col = col.saturating_add(repeated);
        if col >= cols {
            break;
        }
    }
    Ok(Table {
        cells: rows,
        header_row,
        repeat_header: header_row,
        col_weights,
    })
}

fn odf_blocks(
    container: &Xml,
    styles: &OdfStyles,
    w: &mut Warnings,
    out: &mut Vec<Block>,
    list: ListKind,
    level: u8,
) -> Result<()> {
    for child in container.elements() {
        if out.len() > MAX_BLOCKS {
            return Err(ImportError::TooLarge(format!(
                "more than {MAX_BLOCKS} document blocks"
            )));
        }
        match child.local() {
            "p" => {
                let style = odf_para_style(child.attr("style-name"), styles);
                out.push(Block::Para(odf_paragraph(
                    child, styles, style, list, level, w,
                )));
            }
            "h" => {
                let outline = attr_i64(child, "outline-level").unwrap_or(1);
                let style = match outline {
                    1 => ParaStyle::Heading1,
                    2 => ParaStyle::Heading2,
                    _ => ParaStyle::Heading3,
                };
                out.push(Block::Para(odf_paragraph(
                    child,
                    styles,
                    style,
                    ListKind::None,
                    0,
                    w,
                )));
            }
            "list" => {
                // A list encountered while already inside a list
                // item is one level deeper than its parent list.
                let effective_level = if list != ListKind::None {
                    (level + 1).min(4)
                } else {
                    level
                };
                let style_name = child.attr("style-name");
                let numbered = style_name
                    .and_then(|n| styles.list_styles.get(n))
                    .and_then(|levels| levels.get(&(effective_level as i64 + 1)))
                    .copied();
                let kind = match numbered {
                    Some(true) => ListKind::Numbered,
                    Some(false) => ListKind::Bullet,
                    None => ListKind::Bullet,
                };
                for item in child.children_named("list-item") {
                    odf_blocks(item, styles, w, out, kind, effective_level)?;
                }
            }
            "table" => out.push(Block::Table(odf_table(child, styles, w)?)),
            "section" => odf_blocks(child, styles, w, out, list, level)?,
            "tracked-changes" => w.push("tracked changes not imported"),
            "index" | "table-of-content" | "bibliography" => {
                w.push("generated indexes/tables of contents not imported")
            }
            "frame" => w.push("images/frames in the document body not imported"),
            _ => {}
        }
    }
    Ok(())
}

fn import_odt(pkg: &Package, title: Option<&str>, w: &mut Warnings) -> Result<Document> {
    let content = pkg.xml_required("content.xml")?;
    let styles = odf_styles(pkg, &content)?;
    let body = odf_body(&content, "text")?;
    let mut blocks = Vec::new();
    odf_blocks(body, &styles, w, &mut blocks, ListKind::None, 0)?;
    Ok(finish_document(
        title.unwrap_or("Imported document").to_string(),
        blocks,
    ))
}

// ---------------- ODS ----------------

/// Convert an ODF `table:formula` (`of:=SUM([.A1:.A3])`,
/// `oooc:=A1+B1`) to a Crabby formula, or `None` when it uses
/// constructs the evaluator cannot run (external references
/// ...). Array constants convert (`{1|2;3|4}` OpenFormula to
/// `{1,2;3,4}`); cross-sheet refs convert to
/// `Sheet!A1` form (Leap-23). Callers keep the cached cell
/// value and warn on `None`.
fn odf_formula_to_crabby(formula: &str) -> Option<String> {
    // Strip the namespace prefix: of:, oooc:, m:, com.sun.star...
    let body = match formula.split_once(":=") {
        Some((_, rest)) => rest,
        None => formula.strip_prefix('=')?,
    };
    let mut out = String::new();
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    // Inside `{...}`: `|` is the column separator and `;` the
    // row separator (outside, `;` separates arguments).
    let mut array_depth = 0usize;
    while i < chars.len() {
        match chars[i] {
            '"' => {
                // Copy string literal verbatim.
                out.push('"');
                i += 1;
                while i < chars.len() {
                    out.push(chars[i]);
                    if chars[i] == '"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            '[' if array_depth > 0 => return None, // no refs in a constant
            '[' => {
                // Optional LAMBDA parameter `[x]` (Leap-50)
                // in argument position copies verbatim
                // (a bracketed reference always carries a
                // `.`/`$`/quote sheet part, never a bare
                // identifier between `(`/`;` and `;`/`)`).
                let end = chars[i..].iter().position(|c| *c == ']')? + i;
                let inner: String = chars[i + 1..end].iter().collect();
                let prev_ok = out
                    .chars()
                    .rev()
                    .find(|c| !c.is_whitespace())
                    .is_some_and(|c| c == '(' || c == ',');
                if inner
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    && inner
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
                    && prev_ok
                    && matches!(chars.get(end + 1), Some(';') | Some(')'))
                {
                    out.push('[');
                    out.push_str(&inner);
                    out.push(']');
                    i = end + 1;
                    continue;
                }
                // Bracketed reference: [.A1], [$Sheet1.$A$1],
                // [.A1:.A3], ['My Sheet'.A1]...
                let converted = convert_odf_ref(&inner)?;
                out.push_str(&converted);
                i = end + 1;
            }
            ';' => {
                out.push(if array_depth > 0 { ';' } else { ',' });
                i += 1;
            }
            '|' if array_depth > 0 => {
                out.push(',');
                i += 1;
            }
            '|' => return None,
            ',' if array_depth > 0 => return None,
            '{' => {
                if array_depth > 0 {
                    return None; // nested array constant
                }
                array_depth += 1;
                out.push('{');
                i += 1;
            }
            '}' => {
                if array_depth == 0 {
                    return None;
                }
                array_depth -= 1;
                out.push('}');
                i += 1;
            }
            c if c.is_ascii_alphabetic() => {
                // Bare identifier: a function name (refs are
                // bracketed). LibreOffice writes MAXIFS/MINIFS
                // with the COM.MICROSOFT. prefix; map those two
                // back, copy everything else verbatim.
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '.'))
                {
                    i += 1;
                }
                let ident: String = chars[start..i].iter().collect();
                if array_depth > 0
                    && (ident.eq_ignore_ascii_case("TRUE") || ident.eq_ignore_ascii_case("FALSE"))
                    && chars.get(i) == Some(&'(')
                    && chars.get(i + 1) == Some(&')')
                {
                    // A boolean constant, however the writer
                    // spelled it; Crabby constants are bare.
                    out.push_str(&ident.to_ascii_uppercase());
                    i += 2;
                    continue;
                }
                // Implemented COM.MICROSOFT.* spellings map
                // back to the bare Crabby name; anything else
                // copies verbatim (and keeps its cached value
                // if the evaluator cannot run it).
                let bare = [
                    "MAXIFS",
                    "MINIFS",
                    "XMATCH",
                    "MODE.SNGL",
                    "MODE.MULT",
                    "UNICHAR",
                    "UNICODE",
                    "PERCENTILE.INC",
                    "PERCENTILE.EXC",
                    "QUARTILE.INC",
                    "QUARTILE.EXC",
                    "RANK.EQ",
                    "RANK.AVG",
                    "COVARIANCE.P",
                    "COVARIANCE.S",
                    "STDEV.S",
                    "STDEV.P",
                    "VAR.S",
                    "VAR.P",
                    "FORECAST.LINEAR",
                    "SORT",
                    "SORTBY",
                    "UNIQUE",
                    "FILTER",
                    "SEQUENCE",
                    "TAKE",
                    "DROP",
                    "HSTACK",
                    "VSTACK",
                    "TOCOL",
                    "TOROW",
                    "WRAPROWS",
                    "WRAPCOLS",
                    "EXPAND",
                    "CHOOSECOLS",
                    "CHOOSEROWS",
                    "TEXTSPLIT",
                    "RANDARRAY",
                    "TEXTBEFORE",
                    "TEXTAFTER",
                    "VALUETOTEXT",
                    "ARRAYTOTEXT",
                    "REGEXTEST",
                    "REGEXEXTRACT",
                    "REGEXREPLACE",
                    "GROUPBY",
                    "PIVOTBY",
                    "PERCENTOF",
                    "LET",
                    "LAMBDA",
                    "MAP",
                    "REDUCE",
                    "SCAN",
                    "BYROW",
                    "BYCOL",
                    "MAKEARRAY",
                    "ISOMITTED",
                    "NORM.DIST",
                    "NORM.S.DIST",
                    "NORM.INV",
                    "NORM.S.INV",
                    "LOGNORM.DIST",
                    "LOGNORM.INV",
                    "EXPON.DIST",
                    "WEIBULL.DIST",
                    "BINOM.DIST",
                    "BINOM.INV",
                    "BINOM.DIST.RANGE",
                    "POISSON.DIST",
                    "HYPGEOM.DIST",
                    "NEGBINOM.DIST",
                    "GAMMA.DIST",
                    "GAMMA.INV",
                    "GAMMALN.PRECISE",
                    "BETA.DIST",
                    "BETA.INV",
                    "CHISQ.DIST",
                    "CHISQ.DIST.RT",
                    "CHISQ.INV",
                    "CHISQ.INV.RT",
                    "F.DIST",
                    "F.DIST.RT",
                    "F.INV",
                    "F.INV.RT",
                    "T.DIST",
                    "T.DIST.2T",
                    "T.DIST.RT",
                    "T.INV",
                    "T.INV.2T",
                    "CONFIDENCE.NORM",
                    "CONFIDENCE.T",
                    "ERF.PRECISE",
                    "ERFC.PRECISE",
                    "T.TEST",
                    "F.TEST",
                    "CHISQ.TEST",
                    "Z.TEST",
                    "BITAND",
                    "BITOR",
                    "BITXOR",
                    "BITLSHIFT",
                    "BITRSHIFT",
                    "ACOT",
                    "ACOTH",
                    "COT",
                    "COTH",
                    "CSC",
                    "CSCH",
                    "SEC",
                    "SECH",
                    "BASE",
                    "DECIMAL",
                    "FLOOR.PRECISE",
                    "CEILING.PRECISE",
                    "ISO.CEILING",
                    "ARABIC",
                    "COMBINA",
                    "PERMUTATIONA",
                    "AGGREGATE",
                    "MUNIT",
                    "NUMBERVALUE",
                    "SHEET",
                    "SHEETS",
                ]
                .into_iter()
                .find(|name| {
                    chars.get(i) == Some(&'(')
                        && ident.eq_ignore_ascii_case(&format!("COM.MICROSOFT.{name}"))
                });
                match bare {
                    Some(name) => out.push_str(name),
                    None => out.push_str(&ident),
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    if array_depth != 0 {
        return None;
    }
    Some(out)
}

/// `[.A1:.A3]` inner text to `A1:A3`; `[$Sheet1.$A$1]` to
/// `Sheet1!$A$1`, `['My Sheet'.A1:.B2]` to `'My Sheet'!A1:B2`,
/// and a 3-D `[$Sheet1.A1:$Sheet3.A1]` to `Sheet1:Sheet3!A1`
/// (Leap-23). External refs (file URLs, `$$` sheet anchors
/// naming another document) refuse.
fn convert_odf_ref(inner: &str) -> Option<String> {
    // Split a range on ':' outside quoted sheet names.
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                cur.push(c);
                loop {
                    let c = chars.next()?;
                    cur.push(c);
                    if c == '\'' {
                        if chars.peek() == Some(&'\'') {
                            cur.push(chars.next().unwrap());
                            continue;
                        }
                        break;
                    }
                }
            }
            ':' => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    if parts.len() > 2 {
        return None;
    }
    let parsed: Vec<(Option<String>, String)> = parts
        .iter()
        .map(|part| parse_odf_ref_part(part.trim()))
        .collect::<Option<Vec<_>>>()?;
    let quote = |name: &str| -> String {
        let bare = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
            && !name.chars().next().unwrap().is_ascii_digit()
            && CellAddr::parse(name).is_none();
        if bare {
            name.to_string()
        } else {
            format!("'{}'", name.replace('\'', "''"))
        }
    };
    match parsed.as_slice() {
        [(None, cell)] => Some(cell.clone()),
        [(Some(sheet), cell)] => Some(format!("{}!{cell}", quote(sheet))),
        [(None, a), (None, b)] => Some(format!("{a}:{b}")),
        [(Some(sheet), a), (None, b)] => Some(format!("{}!{a}:{b}", quote(sheet))),
        [(Some(s1), a), (Some(s2), b)] if s1.eq_ignore_ascii_case(s2) => {
            Some(format!("{}!{a}:{b}", quote(s1)))
        }
        // Different sheets on the two ends: a 3-D range only
        // when the rectangle matches; otherwise refuse rather
        // than approximate.
        [(Some(s1), a), (Some(s2), b)] if a == b => {
            Some(format!("{}:{}!{a}", quote(s1), quote(s2)))
        }
        _ => None,
    }
}

/// One ODF reference part: `.A1`, `$Sheet1.$A$1`,
/// `'My Sheet'.A1`, `Sheet1.A1` -> (sheet, cell).
fn parse_odf_ref_part(part: &str) -> Option<(Option<String>, String)> {
    if part.contains("://") || part.starts_with("$$") {
        return None; // external document reference
    }
    let (sheet, cell): (Option<String>, String) = if let Some(rest) = part.strip_prefix('.') {
        (None, rest.to_string())
    } else if let Some(rest) = part.strip_prefix('\'') {
        // 'My Sheet'.A1 with '' escape
        let mut name = String::new();
        let mut chars = rest.chars().peekable();
        loop {
            match chars.next()? {
                '\'' if chars.peek() == Some(&'\'') => {
                    chars.next();
                    name.push('\'');
                }
                '\'' => break,
                c => name.push(c),
            }
        }
        let rest: String = chars.collect();
        let cell = rest.strip_prefix('.')?.to_string();
        (Some(name), cell)
    } else {
        let (sheet, cell) = part.rsplit_once('.')?;
        let sheet = sheet.strip_prefix('$').unwrap_or(sheet);
        if sheet.is_empty() {
            return None;
        }
        (Some(sheet.to_string()), cell.to_string())
    };
    if cell.is_empty() || !cell.chars().all(|c| c.is_ascii_alphanumeric() || c == '$') {
        return None;
    }
    CellAddr::parse(&cell)?;
    Some((sheet, cell))
}

/// Map an ODF error display (`Err:502`, `#DIV/0!`) to a Crabby
/// error code.
fn odf_error_code(text: &str) -> &'static str {
    match text {
        "#DIV/0!" => "#DIV/0!",
        "#VALUE!" => "#VALUE!",
        "#REF!" => "#REF!",
        "#NAME?" => "#NAME?",
        "#NUM!" => "#NUM!",
        "#N/A" => "#N/A",
        "#NULL!" => "#NULL!",
        "Err:503" => "#NUM!",
        "Err:522" => "#CYCLE!",
        "Err:524" => "#REF!",
        "Err:525" => "#NAME?",
        _ if text.contains("/0") => "#DIV/0!",
        _ => "#VALUE!",
    }
}

/// One ODF `table:filter-condition` as a custom criterion
/// (Leap-17). `match`/`not-match` carry regular expressions;
/// only the anchored shapes the exporter writes (and
/// LibreOffice's contains/begins/ends forms) decode back to
/// text tests, with regex escapes undone. Anything else is
/// `None` (reported, not faked).
fn ods_filter_criterion(cond: &Xml) -> Option<CustomCriterion> {
    let value = cond.attr("value").unwrap_or("");
    let regex_unesc = |v: &str| -> String {
        let mut out = String::new();
        let mut chars = v.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        out
    };
    // A decoded literal must not still contain unescaped
    // regex metacharacters (that would be a real pattern we
    // cannot represent as a text test).
    let literal = |v: &str| -> Option<String> {
        let mut chars = v.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' => {
                    return None
                }
                _ => {}
            }
        }
        Some(regex_unesc(v))
    };
    Some(match cond.attr("operator")? {
        "=" => CustomCriterion::new(FilterOp::Equal, value),
        "!=" | "<>" => CustomCriterion::new(FilterOp::NotEqual, value),
        ">" => CustomCriterion::new(FilterOp::GreaterThan, value),
        ">=" => CustomCriterion::new(FilterOp::GreaterOrEqual, value),
        "<" => CustomCriterion::new(FilterOp::LessThan, value),
        "<=" => CustomCriterion::new(FilterOp::LessOrEqual, value),
        "match" | "not-match" => {
            let not = cond.attr("operator") == Some("not-match");
            if let Some(mid) = value.strip_prefix(".*").and_then(|v| v.strip_suffix(".*")) {
                CustomCriterion::new(
                    if not {
                        FilterOp::NotContains
                    } else {
                        FilterOp::Contains
                    },
                    literal(mid)?,
                )
            } else if not {
                return None;
            } else if let Some(rest) = value.strip_suffix(".*") {
                CustomCriterion::new(FilterOp::BeginsWith, literal(rest)?)
            } else if let Some(rest) = value.strip_prefix(".*") {
                CustomCriterion::new(FilterOp::EndsWith, literal(rest)?)
            } else {
                return None;
            }
        }
        _ => return None,
    })
}

// ---------------- ODS conditional formatting + validation (Leap-24) ----------------
//
// Reads what the exporter writes and what LibreOffice writes
// (syntax inspected from LO conversion output 2026-12-18):
// calcext:conditional-formats for every CF kind, standard
// style:map conditions when no calcext block exists, and
// table:content-validations referenced by cell. Unparseable
// conditions are reported in warnings, never approximated.

/// Per-sheet cell marks collected while reading table rows:
/// validation references and style:map conditions, in
/// encounter order (priority order for style:map rules).
#[derive(Default)]
struct OdsSheetMarks {
    validations: Vec<(String, CellAddr)>,
    maps: Vec<((String, String, String), CellAddr)>,
    truncated: bool,
}

const MAX_ODS_MARKS: usize = 1_000_000;

/// `Data.A1:Data.A4` / `'My Sheet'.A1:'My Sheet'.A4` /
/// `Data.A1` -> (sheet, lo, hi).
fn parse_ods_address_range(text: &str) -> Option<(String, CellAddr, CellAddr)> {
    // Split on ':' outside quoted sheet names.
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                cur.push(c);
                loop {
                    let c = chars.next()?;
                    cur.push(c);
                    if c == '\'' {
                        if chars.peek() == Some(&'\'') {
                            cur.push(chars.next().unwrap());
                            continue;
                        }
                        break;
                    }
                }
            }
            ':' => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    let parse_side = |side: &str| -> Option<(String, CellAddr)> {
        let (sheet, cell) = parse_odf_ref_part(side.trim())?;
        Some((sheet?, CellAddr::parse(&cell)?))
    };
    match parts.as_slice() {
        [one] => {
            let (sheet, addr) = parse_side(one)?;
            Some((sheet, addr, addr))
        }
        [a, b] => {
            let (sheet, lo) = parse_side(a)?;
            let (sheet2, hi) = parse_side(b)?;
            if !sheet.eq_ignore_ascii_case(&sheet2) {
                return None;
            }
            Some((
                sheet,
                CellAddr::new(lo.col.min(hi.col), lo.row.min(hi.row)),
                CellAddr::new(lo.col.max(hi.col), lo.row.max(hi.row)),
            ))
        }
        _ => None,
    }
}

/// Differential style from an applied-style name.
fn ods_cf_style(styles: &OdfStyles, name: Option<&str>) -> CfStyle {
    let bold = styles
        .prop(name, "font-weight")
        .map(|w| w == "bold" || w.parse::<i64>().map(|n| n >= 600).unwrap_or(false));
    let italic = styles
        .prop(name, "font-style")
        .map(|f| f == "italic" || f == "oblique");
    CfStyle {
        fill: styles.prop(name, "background-color").and_then(parse_color),
        ink: styles.prop(name, "color").and_then(parse_color),
        bold,
        italic,
    }
}

/// Split on a separator at paren/bracket depth 0, outside
/// double-quoted strings (with `""` escapes).
fn split_top_level(text: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                cur.push(c);
                loop {
                    match chars.next() {
                        Some('"') => {
                            cur.push('"');
                            if chars.peek() == Some(&'"') {
                                cur.push(chars.next().unwrap());
                                continue;
                            }
                            break;
                        }
                        Some(other) => cur.push(other),
                        None => break,
                    }
                }
            }
            '(' | '[' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' => {
                depth -= 1;
                cur.push(c);
            }
            c if c == sep && depth == 0 => parts.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    parts.push(cur);
    parts
}

/// Inner text of `name(...)` when the whole string is that call.
fn call_inner<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.strip_prefix(name)?
        .strip_prefix('(')?
        .strip_suffix(')')
}

/// ODF operand (number, `[.$B$1]`, formula with `;`) to
/// Crabby formula operand text.
fn odf_operand_to_crabby(operand: &str) -> Option<String> {
    let t = operand.trim();
    if t.is_empty() {
        return None;
    }
    if t.contains('[') || t.contains(';') {
        odf_formula_to_crabby(&format!("of:={t}"))
    } else {
        Some(t.to_string())
    }
}

fn cf_op_from_symbol(sym: &str) -> Option<CfOp> {
    Some(match sym {
        "=" => CfOp::Equal,
        "<>" | "!=" => CfOp::NotEqual,
        ">" => CfOp::GreaterThan,
        ">=" => CfOp::GreaterEqual,
        "<" => CfOp::LessThan,
        "<=" => CfOp::LessEqual,
        _ => return None,
    })
}

/// Leading comparison operator of `>100` / `>= [.$B$1]`.
fn split_leading_op(text: &str) -> Option<(CfOp, &str)> {
    for sym in [">=", "<=", "<>", "!=", ">", "<", "="] {
        if let Some(rest) = text.strip_prefix(sym) {
            return Some((cf_op_from_symbol(sym)?, rest.trim()));
        }
    }
    None
}

fn parse_between_operands(inner: &str) -> Option<(String, String)> {
    // LibreOffice writes between(5,50) with a comma in both
    // style:map and calcext; accept `;` too.
    let parts = split_top_level(inner, ',');
    let parts = if parts.len() == 2 {
        parts
    } else {
        split_top_level(inner, ';')
    };
    if parts.len() != 2 {
        return None;
    }
    Some((
        odf_operand_to_crabby(&parts[0])?,
        odf_operand_to_crabby(&parts[1])?,
    ))
}

/// calcext:condition value -> CF kind.
fn parse_calcext_value(value: &str) -> Option<CfKind> {
    let v = value.trim();
    for (name, op) in [
        ("contains-text", CfTextOp::Contains),
        ("not-contains-text", CfTextOp::NotContains),
        ("begins-with", CfTextOp::BeginsWith),
        ("ends-with", CfTextOp::EndsWith),
        ("equal-text", CfTextOp::Equal),
    ] {
        if let Some(inner) = call_inner(v, name) {
            let text = parse_odf_quoted(inner.trim())?;
            return Some(CfKind::Text { op, text });
        }
    }
    if let Some(inner) = call_inner(v, "between") {
        let (a, b) = parse_between_operands(inner)?;
        return Some(CfKind::CellIs {
            op: CfOp::Between,
            value: a,
            value2: Some(b),
        });
    }
    if let Some(inner) = call_inner(v, "not-between") {
        let (a, b) = parse_between_operands(inner)?;
        return Some(CfKind::CellIs {
            op: CfOp::NotBetween,
            value: a,
            value2: Some(b),
        });
    }
    if let Some(inner) = call_inner(v, "formula-is") {
        return Some(CfKind::Formula(odf_operand_to_crabby(inner)?));
    }
    for (name, percent, bottom) in [
        ("top-elements", false, false),
        ("bottom-elements", false, true),
        ("top-percent", true, false),
        ("bottom-percent", true, true),
    ] {
        if let Some(inner) = call_inner(v, name) {
            let count: u32 = inner.trim().parse().ok()?;
            TopFilter::new(count, percent, bottom)?;
            return Some(CfKind::Top {
                count,
                percent,
                bottom,
            });
        }
    }
    match v {
        "duplicate" => return Some(CfKind::Duplicate { unique: false }),
        "unique" => return Some(CfKind::Duplicate { unique: true }),
        "above-average" => {
            return Some(CfKind::AboveAverage {
                below: false,
                equal: false,
            })
        }
        "below-average" => {
            return Some(CfKind::AboveAverage {
                below: true,
                equal: false,
            })
        }
        "above-equal-average" => {
            return Some(CfKind::AboveAverage {
                below: false,
                equal: true,
            })
        }
        "below-equal-average" => {
            return Some(CfKind::AboveAverage {
                below: true,
                equal: true,
            })
        }
        _ => {}
    }
    let (op, operand) = split_leading_op(v)?;
    Some(CfKind::CellIs {
        op,
        value: odf_operand_to_crabby(operand)?,
        value2: None,
    })
}

/// `"text"` with `""` escapes -> text.
fn parse_odf_quoted(text: &str) -> Option<String> {
    let inner = text.strip_prefix('"')?.strip_suffix('"')?;
    Some(inner.replace("\"\"", "\""))
}

/// Standard style:map condition -> CF kind.
fn parse_style_map_condition(condition: &str) -> Option<CfKind> {
    let v = condition.trim();
    if let Some(inner) = call_inner(v, "cell-content-is-between") {
        let (a, b) = parse_between_operands(inner)?;
        return Some(CfKind::CellIs {
            op: CfOp::Between,
            value: a,
            value2: Some(b),
        });
    }
    if let Some(inner) = call_inner(v, "cell-content-is-not-between") {
        let (a, b) = parse_between_operands(inner)?;
        return Some(CfKind::CellIs {
            op: CfOp::NotBetween,
            value: a,
            value2: Some(b),
        });
    }
    if let Some(inner) = call_inner(v, "is-true-formula") {
        return Some(CfKind::Formula(odf_operand_to_crabby(inner)?));
    }
    let rest = v.strip_prefix("cell-content()")?;
    let (op, operand) = split_leading_op(rest.trim())?;
    Some(CfKind::CellIs {
        op,
        value: odf_operand_to_crabby(operand)?,
        value2: None,
    })
}

fn ods_threshold(entry: &Xml) -> Option<CfThreshold> {
    let kind = match entry.attr("type")? {
        "minimum" | "min" => CfThresholdKind::Min,
        "maximum" | "max" => CfThresholdKind::Max,
        "number" | "num" => CfThresholdKind::Num,
        "percent" => CfThresholdKind::Percent,
        "percentile" => CfThresholdKind::Percentile,
        "formula" => CfThresholdKind::Formula,
        _ => return None,
    };
    let value = match kind {
        CfThresholdKind::Min | CfThresholdKind::Max => None,
        CfThresholdKind::Formula => Some(odf_operand_to_crabby(entry.attr("value")?)?),
        _ => Some(entry.attr("value")?.trim().to_string()),
    };
    let t = CfThreshold { kind, value };
    t.is_valid().then_some(t)
}

/// Import calcext conditional formats (preferred) or, when
/// absent, standard style:map conditions grouped by the
/// cells carrying them. Returns rules added.
fn import_ods_cf(
    body: &Xml,
    styles: &OdfStyles,
    sheets: &mut [Sheet],
    marks: &[OdsSheetMarks],
    w: &mut Warnings,
) -> usize {
    let mut added = 0usize;
    let mut skipped = 0usize;
    // LibreOffice nests calcext:conditional-formats inside
    // each table:table; accept spreadsheet level too.
    let formats_blocks: Vec<&Xml> = body
        .children_named("conditional-formats")
        .chain(
            body.children_named("table")
                .flat_map(|t| t.children_named("conditional-formats")),
        )
        .collect();
    if !formats_blocks.is_empty() {
        for format in formats_blocks
            .iter()
            .flat_map(|b| b.children_named("conditional-format"))
        {
            let Some((sheet_name, lo, hi)) = format
                .attr("target-range-address")
                .and_then(parse_ods_address_range)
            else {
                skipped += 1;
                continue;
            };
            let Some(sheet_idx) = sheets
                .iter()
                .position(|sh| sh.name.eq_ignore_ascii_case(&sheet_name))
            else {
                skipped += 1;
                continue;
            };
            for child in format.elements() {
                let kind_style: Option<(CfKind, CfStyle)> = match child.local() {
                    "condition" => child
                        .attr("value")
                        .and_then(parse_calcext_value)
                        .map(|kind| (kind, ods_cf_style(styles, child.attr("apply-style-name")))),
                    "color-scale" => {
                        let stops: Option<Vec<(CfThreshold, u32)>> = child
                            .children_named("color-scale-entry")
                            .map(|e| Some((ods_threshold(e)?, parse_color(e.attr("color")?)?)))
                            .collect();
                        stops
                            .filter(|stops| (2..=3).contains(&stops.len()))
                            .map(|stops| (CfKind::ColorScale { stops }, CfStyle::default()))
                    }
                    "data-bar" => {
                        let entries: Vec<&Xml> = child.children_named("formatting-entry").collect();
                        if entries.len() == 2 {
                            match (ods_threshold(entries[0]), ods_threshold(entries[1])) {
                                (Some(min), Some(max)) => Some((
                                    CfKind::DataBar {
                                        min,
                                        max,
                                        colour: child
                                            .attr("positive-color")
                                            .and_then(parse_color)
                                            .unwrap_or(0x638EC6),
                                        show_value: child.attr("show-value") != Some("false"),
                                    },
                                    CfStyle::default(),
                                )),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    }
                    "icon-set" => {
                        let set = child.attr("icon-set-type").unwrap_or("").to_string();
                        let entries: Vec<&Xml> = child.children_named("formatting-entry").collect();
                        let thresholds: Option<Vec<CfThreshold>> =
                            entries.iter().map(|e| ods_threshold(e)).collect();
                        match thresholds {
                            Some(thresholds)
                                if cf_icon_count(&set).is_some_and(|n| thresholds.len() == n) =>
                            {
                                Some((
                                    CfKind::IconSet {
                                        set,
                                        thresholds,
                                        reverse: child.attr("reverse") == Some("true"),
                                        show_value: entries
                                            .first()
                                            .and_then(|e| e.attr("show-value"))
                                            != Some("false"),
                                    },
                                    CfStyle::default(),
                                ))
                            }
                            _ => None,
                        }
                    }
                    "date-is" => {
                        let period = match child.attr("date").unwrap_or("") {
                            "today" => Some("today"),
                            "yesterday" => Some("yesterday"),
                            "tomorrow" => Some("tomorrow"),
                            "last-7-days" => Some("last7Days"),
                            "this-week" => Some("thisWeek"),
                            "last-week" => Some("lastWeek"),
                            "next-week" => Some("nextWeek"),
                            "this-month" => Some("thisMonth"),
                            "last-month" => Some("lastMonth"),
                            "next-month" => Some("nextMonth"),
                            _ => None,
                        };
                        period.map(|period| {
                            (
                                CfKind::TimePeriod {
                                    period: period.to_string(),
                                    // No anchor in ODF; re-anchor
                                    // before it evaluates.
                                    reference_serial: None,
                                },
                                ods_cf_style(styles, child.attr("style")),
                            )
                        })
                    }
                    _ => None,
                };
                match kind_style {
                    Some((kind, style)) => {
                        let rule = CfRule {
                            lo,
                            hi,
                            kind,
                            style,
                            stop_if_true: false,
                        };
                        if sheets[sheet_idx].add_cf_rule_quiet(rule) {
                            added += 1;
                        } else {
                            skipped += 1;
                        }
                    }
                    None => skipped += 1,
                }
            }
        }
    } else {
        // Standard style:map only: group identical conditions
        // by bounding box of the cells carrying them, in
        // first-encounter (priority) order.
        for (sheet_idx, sheet_marks) in marks.iter().enumerate() {
            let mut groups: Vec<((String, String, String), CellAddr, CellAddr)> = Vec::new();
            for (key, addr) in &sheet_marks.maps {
                match groups.iter_mut().find(|(k, _, _)| k == key) {
                    Some((_, lo, hi)) => {
                        lo.col = lo.col.min(addr.col);
                        lo.row = lo.row.min(addr.row);
                        hi.col = hi.col.max(addr.col);
                        hi.row = hi.row.max(addr.row);
                    }
                    None => groups.push((key.clone(), *addr, *addr)),
                }
            }
            for ((condition, apply, _base), lo, hi) in groups {
                match parse_style_map_condition(&condition) {
                    Some(kind) => {
                        let rule = CfRule {
                            lo,
                            hi,
                            kind,
                            style: ods_cf_style(styles, Some(&apply)),
                            stop_if_true: false,
                        };
                        if sheets[sheet_idx].add_cf_rule_quiet(rule) {
                            added += 1;
                        } else {
                            skipped += 1;
                        }
                    }
                    None => skipped += 1,
                }
            }
        }
    }
    if skipped > 0 {
        w.push(format!(
            "{skipped} conditional formatting rule(s) were not imported (unsupported condition or range)"
        ));
    }
    added
}

/// Date operand back: `2026-1-1` -> `2026-01-01`, formula
/// operands convert, anything else passes through.
fn odf_date_operand_to_crabby(operand: &str) -> Option<String> {
    let t = operand.trim();
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() == 3
        && parts[0].len() == 4
        && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        let (y, m, d) = (
            parts[0].parse::<i64>().ok()?,
            parts[1].parse::<u32>().ok()?,
            parts[2].parse::<u32>().ok()?,
        );
        return Some(format!("{y:04}-{m:02}-{d:02}"));
    }
    odf_operand_to_crabby(t)
}

/// Time operand back: `9:0` -> `09:00`, `9:0:30` -> `09:00:30`.
fn odf_time_operand_to_crabby(operand: &str) -> Option<String> {
    let t = operand.trim();
    let parts: Vec<&str> = t.split(':').collect();
    if (2..=3).contains(&parts.len()) && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
    {
        let nums: Vec<u32> = parts.iter().filter_map(|p| p.parse().ok()).collect();
        if nums.len() == parts.len() {
            return Some(
                nums.iter()
                    .map(|n| format!("{n:02}"))
                    .collect::<Vec<_>>()
                    .join(":"),
            );
        }
    }
    odf_operand_to_crabby(t)
}

/// Comparison tail of a validation condition -> (op, f1, f2).
fn parse_dv_comparison(
    text: &str,
    operand: fn(&str) -> Option<String>,
) -> Option<(CfOp, String, Option<String>)> {
    let v = text.trim();
    if let Some(inner) = call_inner(v, "cell-content-is-between") {
        let parts = split_top_level(inner, ',');
        let parts = if parts.len() == 2 {
            parts
        } else {
            split_top_level(inner, ';')
        };
        if parts.len() != 2 {
            return None;
        }
        return Some((
            CfOp::Between,
            operand(&parts[0])?,
            Some(operand(&parts[1])?),
        ));
    }
    if let Some(inner) = call_inner(v, "cell-content-is-not-between") {
        let parts = split_top_level(inner, ',');
        let parts = if parts.len() == 2 {
            parts
        } else {
            split_top_level(inner, ';')
        };
        if parts.len() != 2 {
            return None;
        }
        return Some((
            CfOp::NotBetween,
            operand(&parts[0])?,
            Some(operand(&parts[1])?),
        ));
    }
    let rest = v.strip_prefix("cell-content()")?;
    let (op, operand_text) = split_leading_op(rest.trim())?;
    Some((op, operand(operand_text)?, None))
}

/// ODF validation condition -> DV kind. `sheet_name` is the
/// sheet the referencing cells live on (list ranges must be
/// same-sheet, as in the XLSX importer).
fn parse_dv_condition(condition: &str, sheet_name: &str) -> Option<DvKind> {
    let v = condition
        .trim()
        .strip_prefix("of:")
        .unwrap_or(condition.trim())
        .trim();
    if let Some(inner) = call_inner(v, "cell-content-is-in-list") {
        let inner = inner.trim();
        if inner.starts_with('[') {
            // Range form: [.$F$1:.$F$2] or [$Sheet.$F$1:.$F$2]
            let converted = odf_formula_to_crabby(&format!("of:={inner}"))?;
            let (range_sheet, range) = match converted.split_once('!') {
                Some((sheet, range)) => (
                    Some(sheet.trim_matches('\'').replace("''", "'")),
                    range.to_string(),
                ),
                None => (None, converted),
            };
            if let Some(sheet) = &range_sheet {
                if !sheet.eq_ignore_ascii_case(sheet_name) {
                    return None; // cross-sheet list: reported by caller
                }
            }
            let (a, b) = range.split_once(':')?;
            let lo = CellAddr::parse(a)?;
            let hi = CellAddr::parse(b)?;
            return Some(DvKind::ListRange {
                lo: CellAddr::new(lo.col.min(hi.col), lo.row.min(hi.row)),
                hi: CellAddr::new(lo.col.max(hi.col), lo.row.max(hi.row)),
            });
        }
        let items: Option<Vec<String>> = split_top_level(inner, ';')
            .iter()
            .map(|item| parse_odf_quoted(item.trim()))
            .collect();
        let items = items?;
        if items.is_empty() {
            return None;
        }
        return Some(DvKind::List { items });
    }
    if let Some(inner) = call_inner(v, "is-true-formula") {
        return Some(DvKind::Custom {
            formula: odf_operand_to_crabby(inner)?,
        });
    }
    for (prefix, make) in [
        ("cell-content-is-whole-number() and ", 0u8),
        ("cell-content-is-decimal-number() and ", 1u8),
        ("cell-content-is-date() and ", 2u8),
        ("cell-content-is-time() and ", 3u8),
    ] {
        if let Some(rest) = v.strip_prefix(prefix) {
            let operand: fn(&str) -> Option<String> = match make {
                2 => odf_date_operand_to_crabby,
                3 => odf_time_operand_to_crabby,
                _ => odf_operand_to_crabby,
            };
            let (op, formula1, formula2) = parse_dv_comparison(rest, operand)?;
            return Some(match make {
                0 => DvKind::Whole {
                    op,
                    formula1,
                    formula2,
                },
                1 => DvKind::Decimal {
                    op,
                    formula1,
                    formula2,
                },
                2 => DvKind::Date {
                    op,
                    formula1,
                    formula2,
                },
                _ => DvKind::Time {
                    op,
                    formula1,
                    formula2,
                },
            });
        }
    }
    if v.starts_with("cell-content-text-length()") {
        // Single comparison, or the and/or between forms.
        if let Some((a, b)) = v.split_once(" and cell-content-text-length()<=") {
            let f1 = a.strip_prefix("cell-content-text-length()>=")?;
            return Some(DvKind::TextLength {
                op: CfOp::Between,
                formula1: odf_operand_to_crabby(f1)?,
                formula2: Some(odf_operand_to_crabby(b)?),
            });
        }
        if let Some((a, b)) = v.split_once(" or cell-content-text-length()>") {
            let f1 = a.strip_prefix("cell-content-text-length()<")?;
            return Some(DvKind::TextLength {
                op: CfOp::NotBetween,
                formula1: odf_operand_to_crabby(f1)?,
                formula2: Some(odf_operand_to_crabby(b)?),
            });
        }
        let rest = v.strip_prefix("cell-content-text-length()")?;
        let (op, operand) = split_leading_op(rest.trim())?;
        return Some(DvKind::TextLength {
            op,
            formula1: odf_operand_to_crabby(operand)?,
            formula2: None,
        });
    }
    None
}

/// Import content validations: definitions joined with the
/// bounding box of cells referencing each name.
fn import_ods_dv(
    body: &Xml,
    sheets: &mut [Sheet],
    marks: &[OdsSheetMarks],
    w: &mut Warnings,
) -> usize {
    let Some(validations) = body.child("content-validations") else {
        return 0;
    };
    let mut added = 0usize;
    let mut skipped = 0usize;
    // name -> (sheet idx, lo, hi) from referencing cells.
    let mut refs: Vec<(String, usize, CellAddr, CellAddr)> = Vec::new();
    for (sheet_idx, sheet_marks) in marks.iter().enumerate() {
        for (name, addr) in &sheet_marks.validations {
            match refs
                .iter_mut()
                .find(|(n, idx, _, _)| n == name && *idx == sheet_idx)
            {
                Some((_, _, lo, hi)) => {
                    lo.col = lo.col.min(addr.col);
                    lo.row = lo.row.min(addr.row);
                    hi.col = hi.col.max(addr.col);
                    hi.row = hi.row.max(addr.row);
                }
                None => refs.push((name.clone(), sheet_idx, *addr, *addr)),
            }
        }
    }
    for el in validations.children_named("content-validation") {
        let Some(name) = el.attr("name") else {
            skipped += 1;
            continue;
        };
        let Some((_, sheet_idx, lo, hi)) = refs.iter().find(|(n, _, _, _)| n == name) else {
            skipped += 1;
            continue;
        };
        let (sheet_idx, lo, hi) = (*sheet_idx, *lo, *hi);
        let Some(kind) = el
            .attr("condition")
            .and_then(|c| parse_dv_condition(c, &sheets[sheet_idx].name.clone()))
        else {
            skipped += 1;
            continue;
        };
        let mut rule = DvRule {
            lo,
            hi,
            kind,
            allow_blank: el.attr("allow-empty-cell") != Some("false"),
            show_dropdown: !matches!(el.attr("display-list"), Some("no") | Some("none")),
            ..Default::default()
        };
        if let Some(help) = el.child("help-message") {
            rule.show_prompt = help.attr("display") != Some("false");
            rule.prompt_title = help.attr("title").unwrap_or("").to_string();
            rule.prompt_message = help.text_all().trim().to_string();
        } else {
            rule.show_prompt = false;
        }
        if let Some(error) = el.child("error-message") {
            rule.show_error = error.attr("display") != Some("false");
            rule.error_style = match error.attr("message-type") {
                Some("warning") => DvErrorStyle::Warning,
                Some("information") => DvErrorStyle::Information,
                _ => DvErrorStyle::Stop,
            };
            rule.error_title = error.attr("title").unwrap_or("").to_string();
            rule.error_message = error.text_all().trim().to_string();
        } else {
            rule.show_error = false;
        }
        if sheets[sheet_idx].add_dv_rule_quiet(rule) {
            added += 1;
        } else {
            skipped += 1;
        }
    }
    if skipped > 0 {
        w.push(format!(
            "{skipped} data validation rule(s) were not imported (unsupported condition, cross-sheet list, or no referencing cells)"
        ));
    }
    added
}

fn import_ods(pkg: &Package, w: &mut Warnings) -> Result<Vec<Sheet>> {
    let content = pkg.xml_required("content.xml")?;
    let styles = odf_styles(pkg, &content)?;
    let body = odf_body(&content, "spreadsheet")?;
    // Criteria semantics the evaluator does not reproduce:
    // regular-expression search criteria and case-sensitive
    // matching. Crabby evaluates COUNTIF-family patterns as
    // case-insensitive wildcards, so say so instead of
    // silently miscomputing a regex-pattern workbook.
    for settings in body.children_named("calculation-settings") {
        if settings.attr("use-regular-expressions") == Some("true") {
            w.push(
                "workbook uses regular-expression search criteria; \
                 COUNTIF-family patterns are evaluated as wildcards",
            );
        }
        if settings.attr("case-sensitive") == Some("true") {
            w.push(
                "workbook search criteria are case-sensitive; \
                 Crabby criteria matching is case-insensitive",
            );
        }
    }
    let mut sheets = Vec::new();
    let mut seen_table_names: HashSet<String> = HashSet::new();
    let mut all_marks: Vec<OdsSheetMarks> = Vec::new();
    let mut total_cells = 0usize;
    for table in body.children_named("table") {
        if sheets.len() >= MAX_SHEETS {
            return Err(ImportError::TooLarge(format!(
                "more than {MAX_SHEETS} sheets"
            )));
        }
        // Same ambiguity rule as XLSX: a missing or duplicate
        // table name shadows sheet-qualified references.
        let name = table.attr("name").unwrap_or("").to_string();
        if name.trim().is_empty()
            || name.chars().any(|c| c.is_control())
            || !seen_table_names.insert(name.to_ascii_lowercase())
        {
            return Err(ImportError::InvalidXml {
                part: "content.xml".into(),
                message: format!("invalid or duplicate table name {name:?}"),
            });
        }
        let mut sheet = Sheet::new(name);
        let mut marks = OdsSheetMarks::default();
        // Column widths from table:table-column styles
        // (style:column-width in cm/in/pt -> px at 96 dpi).
        fn collect_columns<'a>(el: &'a Xml, out: &mut Vec<&'a Xml>) {
            for child in el.elements() {
                match child.local() {
                    "table-column" => out.push(child),
                    "table-column-group" => collect_columns(child, out),
                    _ => {}
                }
            }
        }
        let mut column_els = Vec::new();
        collect_columns(table, &mut column_els);
        let mut width_col: u32 = 0;
        for col_el in column_els {
            let repeated = attr_i64(col_el, "number-columns-repeated")
                .unwrap_or(1)
                .clamp(1, 16_384) as u32;
            if let Some(px) = styles
                .prop(col_el.attr("style-name"), "column-width")
                .and_then(length_pt)
                .map(|pt| (pt * 96.0 / 72.0) as f32)
            {
                for k in 0..repeated {
                    if width_col + k <= 16_383 {
                        sheet
                            .col_widths
                            .insert(width_col + k, px.clamp(16.0, 800.0));
                    }
                }
            }
            width_col = width_col.saturating_add(repeated);
            if width_col > 16_384 {
                break;
            }
        }
        let mut row_idx: u32 = 0;
        for row_el in table.elements() {
            if row_el.local() != "table-row" {
                continue;
            }
            let rows_repeated = attr_i64(row_el, "number-rows-repeated")
                .unwrap_or(1)
                .clamp(1, 1_048_576) as u32;
            // Materialise the row once, then repeat it if it
            // holds anything; empty repeated rows only advance
            // the cursor (ODF writers emit millions of them).
            let mut cells: Vec<(u32, Cell)> = Vec::new();
            // Leap-24 marks for this row template:
            // (col, validation name, style:map conditions).
            let mut row_marks: Vec<(u32, Option<String>, Vec<(String, String, String)>)> =
                Vec::new();
            let mut col_idx: u32 = 0;
            for cell_el in row_el.elements() {
                if !matches!(cell_el.local(), "table-cell" | "covered-table-cell") {
                    continue;
                }
                let cols_repeated = attr_i64(cell_el, "number-columns-repeated")
                    .unwrap_or(1)
                    .clamp(1, 16_384) as u32;
                // Merged range anchor: record the span; the
                // covered cells that follow carry no value.
                let span_cols = attr_i64(cell_el, "number-columns-spanned")
                    .unwrap_or(1)
                    .clamp(1, 16_384) as u32;
                let span_rows = attr_i64(cell_el, "number-rows-spanned")
                    .unwrap_or(1)
                    .clamp(1, 1_048_576) as u32;
                if (span_cols > 1 || span_rows > 1)
                    && cell_el.local() == "table-cell"
                    && rows_repeated == 1
                {
                    sheet.add_merge(
                        CellAddr::new(col_idx, row_idx),
                        CellAddr::new(
                            col_idx.saturating_add(span_cols - 1),
                            row_idx.saturating_add(span_rows - 1),
                        ),
                    );
                }
                if cell_el.local() == "table-cell" {
                    let validation = cell_el
                        .attr("content-validation-name")
                        .map(|v| v.to_string());
                    let maps = styles.maps(cell_el.attr("style-name"));
                    if validation.is_some() || !maps.is_empty() {
                        for k in 0..cols_repeated {
                            if col_idx + k <= 16_383 {
                                row_marks.push((col_idx + k, validation.clone(), maps.clone()));
                            }
                        }
                    }
                }
                let input = if cell_el.local() == "covered-table-cell" {
                    None
                } else {
                    ods_cell_input(cell_el, &styles, w)
                };
                if let Some((input, format)) = input {
                    for k in 0..cols_repeated {
                        cells.push((
                            col_idx + k,
                            Cell {
                                input: input.clone(),
                                format,
                            },
                        ));
                    }
                }
                col_idx = col_idx.saturating_add(cols_repeated);
                if col_idx > 16_384 {
                    break;
                }
            }
            // Expand marks over repeated rows (bounded; a
            // hostile repeat count truncates with a warning
            // rather than materialising millions of marks).
            for r in 0..rows_repeated {
                let row = row_idx.saturating_add(r);
                if row > 1_048_575 {
                    break;
                }
                for (col, validation, maps) in &row_marks {
                    if marks.validations.len() + marks.maps.len() >= MAX_ODS_MARKS {
                        marks.truncated = true;
                        break;
                    }
                    let addr = CellAddr::new(*col, row);
                    if let Some(name) = validation {
                        marks.validations.push((name.clone(), addr));
                    }
                    for map in maps {
                        marks.maps.push((map.clone(), addr));
                    }
                }
                if marks.truncated {
                    break;
                }
            }
            if cells.is_empty() {
                row_idx = row_idx.saturating_add(rows_repeated);
                continue;
            }
            for r in 0..rows_repeated {
                let row = row_idx + r;
                if row > 1_048_575 {
                    return Err(ImportError::TooLarge(
                        "row past the spreadsheet grid".into(),
                    ));
                }
                for (col, cell) in &cells {
                    if *col > 16_383 {
                        return Err(ImportError::TooLarge(
                            "column past the spreadsheet grid".into(),
                        ));
                    }
                    total_cells += 1;
                    if total_cells > MAX_CELLS {
                        return Err(ImportError::TooLarge(format!(
                            "more than {MAX_CELLS} cells in the workbook"
                        )));
                    }
                    sheet.cells.insert(CellAddr::new(*col, row), cell.clone());
                }
            }
            row_idx = row_idx.saturating_add(rows_repeated);
        }
        if body.has_descendant("named-range") || body.has_descendant("named-expressions") {
            w.push("defined names not imported");
        }
        sheet.recalc();
        sheet.dirty = false;
        sheets.push(sheet);
        all_marks.push(marks);
    }
    // Leap-24: conditional formatting (calcext preferred,
    // style:map fallback) and data validations.
    if all_marks.iter().any(|m| m.truncated) {
        w.push("conditional formatting / validation cell marks were truncated at the import cap");
    }
    import_ods_cf(body, &styles, &mut sheets, &all_marks, w);
    import_ods_dv(body, &mut sheets, &all_marks, w);
    for sheet in &mut sheets {
        sheet.dirty = false;
    }
    // AutoFilter database ranges (Leap-16 checkbox, Leap-17
    // comparison/custom): filter-and of per-column groups.
    // A group of `=`/`empty` conditions is the checkbox form;
    // comparison operators and match/not-match text tests
    // become custom criteria joined by the group's and/or.
    // Other operators are reported, not faked.
    if let Some(ranges) = body.child("database-ranges") {
        for range in ranges.children_named("database-range") {
            let Some(target) = range.attr("target-range-address") else {
                continue;
            };
            // Sheet.A1:Sheet.C5 (sheet name may be quoted).
            let Some((a, b)) = target.split_once(':') else {
                continue;
            };
            let parse_side = |side: &str| -> Option<(String, CellAddr)> {
                let (name, addr) = side.rsplit_once('.')?;
                Some((
                    name.trim_matches('\'').replace("''", "'"),
                    CellAddr::parse(addr.trim().trim_start_matches('$'))?,
                ))
            };
            let (Some((name, lo)), Some((_, hi))) = (parse_side(a), parse_side(b)) else {
                continue;
            };
            let Some(sheet) = sheets.iter_mut().find(|sh| sh.name == name) else {
                continue;
            };
            let mut filter = AutoFilter {
                lo,
                hi,
                criteria: std::collections::BTreeMap::new(),
            };
            let mut unsupported = false;
            // (join-with-and, conditions) groups: children of a
            // top filter-and are groups; a bare condition under
            // it is its own AND group; a top filter-or is one
            // OR group (single-column custom/checkbox form).
            fn collect_conditions<'a>(el: &'a Xml, out: &mut Vec<&'a Xml>) {
                for child in el.elements() {
                    if child.local() == "filter-condition" {
                        out.push(child);
                    } else {
                        collect_conditions(child, out);
                    }
                }
            }
            let mut groups: Vec<(bool, Vec<&Xml>)> = Vec::new();
            if let Some(f) = range.child("filter") {
                for child in f.elements() {
                    match child.local() {
                        "filter-and" => {
                            for sub in child.elements() {
                                match sub.local() {
                                    "filter-or" | "filter-and" => {
                                        let mut conds = Vec::new();
                                        collect_conditions(sub, &mut conds);
                                        groups.push((sub.local() == "filter-and", conds));
                                    }
                                    "filter-condition" => {
                                        groups.push((true, vec![sub]));
                                    }
                                    _ => unsupported = true,
                                }
                            }
                        }
                        "filter-or" => {
                            let mut conds = Vec::new();
                            collect_conditions(child, &mut conds);
                            groups.push((false, conds));
                        }
                        "filter-condition" => groups.push((true, vec![child])),
                        _ => unsupported = true,
                    }
                }
            }
            // Merge groups per column: checkbox groups union
            // their values; custom groups append criteria.
            for (and, conds) in groups {
                // Group conditions by field first.
                let mut by_field: std::collections::BTreeMap<u32, Vec<&Xml>> =
                    std::collections::BTreeMap::new();
                for cond in conds {
                    match cond
                        .attr("field-number")
                        .and_then(|v| v.parse::<u32>().ok())
                    {
                        Some(field) => by_field.entry(field).or_default().push(cond),
                        None => unsupported = true,
                    }
                }
                for (field, conds) in by_field {
                    let col = lo.col + field;
                    // Top/bottom values/percent (Leap-18):
                    // a lone such condition is the column's
                    // whole criterion.
                    if conds.len() == 1 {
                        let top = match conds[0].attr("operator") {
                            Some("top values") => Some((false, false)),
                            Some("bottom values") => Some((true, false)),
                            Some("top percent") => Some((false, true)),
                            Some("bottom percent") => Some((true, true)),
                            _ => None,
                        };
                        if let Some((bottom, percent)) = top {
                            let count = conds[0]
                                .attr("value")
                                .and_then(|v| v.parse::<f64>().ok())
                                .filter(|v| v.is_finite() && *v >= 1.0)
                                .map(|v| v as u32);
                            match count.and_then(|c| TopFilter::new(c, percent, bottom)) {
                                Some(top) => {
                                    if filter.criteria.contains_key(&col) {
                                        unsupported = true;
                                    } else {
                                        filter.criteria.insert(col, ColumnFilter::top(top));
                                    }
                                }
                                None => unsupported = true,
                            }
                            continue;
                        }
                    }
                    let checkbox = conds
                        .iter()
                        .all(|c| matches!(c.attr("operator"), Some("=") | Some("empty")));
                    if checkbox {
                        let entry = filter
                            .criteria
                            .entry(col)
                            .or_insert_with(|| ColumnFilter::values(Vec::new(), false));
                        if entry.is_custom() {
                            unsupported = true;
                            continue;
                        }
                        for cond in conds {
                            match cond.attr("operator") {
                                Some("=") => {
                                    if let Some(v) = cond.attr("value") {
                                        if entry.allowed.len() < 10_000 {
                                            entry.allowed.push(v.to_string());
                                        }
                                    }
                                }
                                Some("empty") => entry.include_blanks = true,
                                _ => unsupported = true,
                            }
                        }
                    } else {
                        let mut criteria = Vec::new();
                        for cond in conds {
                            match ods_filter_criterion(cond) {
                                Some(crit) => criteria.push(crit),
                                None => unsupported = true,
                            }
                        }
                        if criteria.is_empty() {
                            continue;
                        }
                        match filter.criteria.get_mut(&col) {
                            Some(entry) if entry.is_custom() => {
                                if entry.custom.len() + criteria.len() <= 8 {
                                    entry.custom.extend(criteria);
                                    entry.custom_and = and;
                                } else {
                                    unsupported = true;
                                }
                            }
                            Some(_) => unsupported = true,
                            None => {
                                filter
                                    .criteria
                                    .insert(col, ColumnFilter::custom(criteria, and));
                            }
                        }
                    }
                }
            }
            if unsupported {
                w.push("some database-range filter conditions were not imported");
            }
            sheet.set_filter(filter);
            sheet.dirty = false;
        }
    }
    // Frozen panes (Leap-17): settings.xml view config, the
    // LibreOffice split form the exporter writes. Mode 2 is
    // frozen; mode 1 (movable split) is not a freeze and is
    // reported rather than approximated.
    if let Ok(Some(settings)) = pkg.xml("settings.xml") {
        fn find_tables<'a>(el: &'a Xml, out: &mut Vec<&'a Xml>) {
            for child in el.elements() {
                if child.local() == "config-item-map-named" && child.attr("name") == Some("Tables")
                {
                    out.push(child);
                } else {
                    find_tables(child, out);
                }
            }
        }
        let mut tables = Vec::new();
        find_tables(&settings, &mut tables);
        for tables in tables {
            for entry in tables.children_named("config-item-map-entry") {
                let Some(name) = entry.attr("name") else {
                    continue;
                };
                let item = |key: &str| -> Option<i64> {
                    entry
                        .children_named("config-item")
                        .find(|i| i.attr("name") == Some(key))
                        .and_then(|i| i.text_all().trim().parse::<i64>().ok())
                };
                let h_mode = item("HorizontalSplitMode").unwrap_or(0);
                let v_mode = item("VerticalSplitMode").unwrap_or(0);
                if h_mode == 1 || v_mode == 1 {
                    w.push("movable split panes were not imported as frozen panes");
                    continue;
                }
                let fc = if h_mode == 2 {
                    item("HorizontalSplitPosition").unwrap_or(0)
                } else {
                    0
                };
                let fr = if v_mode == 2 {
                    item("VerticalSplitPosition").unwrap_or(0)
                } else {
                    0
                };
                if fc < 0 || fr < 0 || fc > 16_384 || fr > 1_048_576 {
                    w.push("out-of-range frozen pane position was not imported");
                    continue;
                }
                if fc > 0 || fr > 0 {
                    if let Some(sheet) = sheets.iter_mut().find(|sh| sh.name == name) {
                        sheet.set_freeze(fc as u32, fr as u32);
                        sheet.dirty = false;
                    }
                }
            }
        }
    }
    if sheets.is_empty() {
        return Err(ImportError::InvalidXml {
            part: "content.xml".into(),
            message: "spreadsheet declares no tables".into(),
        });
    }
    recalc_workbook(&mut sheets);
    for sheet in &mut sheets {
        sheet.dirty = false;
    }
    Ok(sheets)
}

/// One ODS cell as (input, format), or `None` when empty.
fn ods_cell_input(
    cell: &Xml,
    styles: &OdfStyles,
    w: &mut Warnings,
) -> Option<(String, CellFormat)> {
    let style_name = cell.attr("style-name");
    let char = styles.char_style(style_name, CharStyle::default());
    let format = CellFormat {
        bold: char.bold,
        italic: char.italic,
        fill: styles
            .prop(style_name, "background-color")
            .and_then(parse_color),
        ink: char.color,
        align_right: matches!(
            styles.prop(style_name, "text-align"),
            Some("end") | Some("right")
        ),
        num_fmt: styles.num_fmt(style_name),
    };
    if cell.has_descendant("annotation") {
        w.push("cell annotations/comments not imported");
    }
    let value_type = cell.attr("value-type").unwrap_or("");
    let cached: Option<String> = match value_type {
        "float" | "percentage" | "currency" => cell
            .attr("value")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .map(format_number),
        "boolean" => cell.attr("boolean-value").map(|v| {
            if v == "true" {
                "TRUE".to_string()
            } else {
                "FALSE".to_string()
            }
        }),
        // Error cells (LibreOffice writes office:value-type=
        // "error" with Err:nnn / #CODE text): keep as an error
        // literal formula so the value, not just text, survives.
        "error" => {
            let text = cell
                .children_named("p")
                .map(|p| p.text_all())
                .collect::<Vec<_>>()
                .join("");
            Some(format!("={}", odf_error_code(text.trim())))
        }
        "date" => cell.attr("date-value").map(|v| text_cell_input(v.trim())),
        "time" => cell.attr("time-value").map(|v| text_cell_input(v.trim())),
        "string" => {
            let text = cell
                .children_named("p")
                .map(|p| {
                    let mut runs = Vec::new();
                    odf_collect_runs(p, styles, CharStyle::default(), &mut runs, w);
                    runs.iter().map(|r| r.text.as_str()).collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("\n");
            if text.is_empty() {
                None
            } else {
                Some(text_cell_input(&text))
            }
        }
        _ => None,
    };
    if let Some(formula) = cell.attr("formula") {
        match odf_formula_to_crabby(formula) {
            Some(converted) if !converted.trim().is_empty() => {
                return Some((format!("={converted}"), format));
            }
            _ => {
                w.push(
                    "formulas using external or unsupported references imported as \
                     their cached values",
                );
            }
        }
    }
    match cached {
        Some(input) => Some((input, format)),
        // Style-only empty cell: keep the formatting (as the
        // XLSX importer does) so styled blanks round-trip.
        None if format != CellFormat::default() => Some((String::new(), format)),
        None => None,
    }
}

// ---------------- ODP ----------------

struct OdpText {
    text: String,
    font_pt: f32,
    bold: bool,
    align: TextAlign,
    ink: Option<u32>,
}

/// Text paragraphs inside an ODP shape/frame, first styled run
/// wins for the shape-level style (same model limit as PPTX).
fn odp_text(container: &Xml, styles: &OdfStyles, w: &mut Warnings) -> OdpText {
    let mut lines = Vec::new();
    let mut font_pt: Option<f32> = None;
    let mut bold = false;
    let mut align = TextAlign::Left;
    let mut ink = None;
    fn collect_paras<'a>(el: &'a Xml, out: &mut Vec<&'a Xml>) {
        for child in el.elements() {
            match child.local() {
                "p" | "h" => out.push(child),
                // Frames/text-boxes wrap paragraphs on notes
                // pages; lists wrap them in outlines.
                _ => collect_paras(child, out),
            }
        }
    }
    let mut paras = Vec::new();
    collect_paras(container, &mut paras);
    for p in paras {
        if lines.is_empty() {
            align = match styles.align(p.attr("style-name")) {
                Align::Center => TextAlign::Center,
                Align::Right => TextAlign::Right,
                _ => TextAlign::Left,
            };
        }
        let base = styles.char_style(p.attr("style-name"), CharStyle::default());
        let mut runs = Vec::new();
        odf_collect_runs(p, styles, base, &mut runs, w);
        if font_pt.is_none() {
            if let Some(run) = runs.iter().find(|r| !r.text.trim().is_empty()) {
                font_pt = Some(run.style.size_pt);
                bold = run.style.bold;
                ink = run.style.color;
            }
        }
        lines.push(runs.iter().map(|r| r.text.as_str()).collect::<String>());
    }
    while lines.last().map(|l| l.is_empty()).unwrap_or(false) {
        lines.pop();
    }
    OdpText {
        text: lines.join("\n"),
        font_pt: font_pt.unwrap_or(18.0),
        bold,
        align,
        ink,
    }
}

#[allow(clippy::too_many_arguments)]
fn odp_shapes(
    container: &Xml,
    styles: &OdfStyles,
    scale_x: f64,
    scale_y: f64,
    offset_x: f64,
    offset_y: f64,
    next_id: &mut u64,
    out: &mut Vec<Shape>,
    w: &mut Warnings,
) -> Result<()> {
    for child in container.elements() {
        if out.len() > MAX_SHAPES_PER_SLIDE {
            return Err(ImportError::TooLarge(format!(
                "more than {MAX_SHAPES_PER_SLIDE} shapes on one slide"
            )));
        }
        let local = child.local();
        if local == "notes" {
            continue; // handled by the caller
        }
        if local == "g" {
            odp_shapes(
                child, styles, scale_x, scale_y, offset_x, offset_y, next_id, out, w,
            )?;
            continue;
        }
        let is_frame = local == "frame";
        let is_shape = matches!(
            local,
            "rect"
                | "ellipse"
                | "circle"
                | "line"
                | "connector"
                | "custom-shape"
                | "polygon"
                | "polyline"
                | "path"
        );
        if !is_frame && !is_shape {
            continue;
        }
        let geom = |name: &str| child.attr(name).and_then(length_pt).unwrap_or(0.0);
        // Lines/connectors carry endpoints (svg:x1/y1/x2/y2),
        // not x/y/width/height; normalise to the bounding box.
        let (gx, gy, gw, gh) =
            if matches!(local, "line" | "connector") && child.attr("x1").is_some() {
                let (x1, y1, x2, y2) = (geom("x1"), geom("y1"), geom("x2"), geom("y2"));
                (x1.min(x2), y1.min(y2), (x2 - x1).abs(), (y2 - y1).abs())
            } else {
                (geom("x"), geom("y"), geom("width"), geom("height"))
            };
        let x = ((gx + offset_x) * scale_x) as f32;
        let y = ((gy + offset_y) * scale_y) as f32;
        let sw = (gw * scale_x) as f32;
        let sh = (gh * scale_y) as f32;
        let style_name = child.attr("style-name");
        // A style may keep a fill/stroke colour while switching
        // the paint off (`draw:fill="none"`); honour the switch.
        let fill = if styles.prop(style_name, "fill") == Some("none") {
            None
        } else {
            styles.prop(style_name, "fill-color").and_then(parse_color)
        };
        let stroke = if styles.prop(style_name, "stroke") == Some("none") {
            None
        } else {
            styles
                .prop(style_name, "stroke-color")
                .and_then(parse_color)
        };
        let stroke_w = styles
            .prop(style_name, "stroke-width")
            .and_then(length_pt)
            .map(|pt| (pt as f32).clamp(0.25, 20.0))
            .unwrap_or(1.5);
        let presentation_class = child.attr("class").unwrap_or("");
        let is_title = presentation_class == "title";
        let is_placeholder_text = matches!(
            presentation_class,
            "title" | "subtitle" | "outline" | "text" | "notes"
        );

        if is_frame && child.child("image").is_some() {
            w.push("slide pictures imported as labelled placeholders");
            let name = child.attr("name").unwrap_or("Picture").to_string();
            *next_id += 1;
            let mut shape = Shape::shape(
                *next_id,
                ShapeKind::Rect,
                x,
                y,
                if sw > 0.0 { sw } else { 320.0 },
                if sh > 0.0 { sh } else { 200.0 },
                0xd8dee8,
            );
            shape.text = format!("[Image: {name}]");
            shape.font_pt = 14.0;
            shape.clamp_to_canvas();
            out.push(shape);
            continue;
        }
        if is_frame {
            if let Some(tbl) = child.child("table") {
                w.push("slide tables imported as text");
                let table = odf_table(tbl, styles, w)?;
                *next_id += 1;
                let mut shape = Shape::text_box(
                    *next_id,
                    x,
                    y,
                    if sw > 0.0 { sw } else { 800.0 },
                    if sh > 0.0 { sh } else { 200.0 },
                    table
                        .cells
                        .iter()
                        .map(|row| row.join("\t"))
                        .collect::<Vec<_>>()
                        .join("\n"),
                    16.0,
                    false,
                );
                shape.clamp_to_canvas();
                out.push(shape);
                continue;
            }
            if child.child("object").is_some() || child.child("object-ole").is_some() {
                w.push("embedded objects on slides not imported");
                continue;
            }
        }
        // Text-bearing frame or drawn shape.
        let text_container = if is_frame {
            child.child("text-box").unwrap_or(child)
        } else {
            child
        };
        let text = odp_text(text_container, styles, w);
        let kind = match local {
            "ellipse" | "circle" => ShapeKind::Ellipse,
            "line" | "connector" => ShapeKind::Line,
            "custom-shape" => {
                let geom_type = child
                    .find_descendant("enhanced-geometry")
                    .and_then(|g| g.attr("type"))
                    .unwrap_or("");
                if geom_type.contains("ellipse") || geom_type.contains("oval") {
                    ShapeKind::Ellipse
                } else if geom_type.contains("triangle") {
                    ShapeKind::Triangle
                } else if geom_type.contains("arrow") {
                    ShapeKind::Arrow
                } else if geom_type.contains("round") {
                    ShapeKind::RoundedRect
                } else if is_placeholder_text || fill.is_none() {
                    ShapeKind::TextBox
                } else {
                    ShapeKind::Rect
                }
            }
            "rect" => {
                if is_placeholder_text {
                    ShapeKind::TextBox
                } else if child
                    .attr("corner-radius")
                    .and_then(length_pt)
                    .is_some_and(|r| r > 0.0)
                {
                    ShapeKind::RoundedRect
                } else {
                    ShapeKind::Rect
                }
            }
            _ => {
                if is_placeholder_text || fill.is_none() {
                    ShapeKind::TextBox
                } else {
                    ShapeKind::Rect
                }
            }
        };
        // Whitespace-only text is real content; only a truly
        // empty unfilled text box is dropped (chief lane 4).
        if kind == ShapeKind::TextBox && text.text.is_empty() && fill.is_none() {
            continue;
        }
        *next_id += 1;
        let mut shape = Shape {
            id: *next_id,
            kind,
            x,
            y,
            w: if sw > 0.0 { sw } else { 320.0 },
            h: if sh > 0.0 { sh } else { 80.0 },
            fill: if kind == ShapeKind::TextBox {
                fill
            } else {
                Some(fill.unwrap_or(0x2f6db3))
            },
            stroke,
            stroke_w,
            text: text.text,
            font_pt: if is_title && text.font_pt < 28.0 {
                40.0
            } else {
                text.font_pt
            },
            bold: text.bold || is_title,
            align: text.align,
            ink: text.ink,
            chart: Vec::new(),
        };
        shape.clamp_to_canvas();
        out.push(shape);
    }
    Ok(())
}

fn import_odp(pkg: &Package, title: Option<&str>, w: &mut Warnings) -> Result<Deck> {
    let content = pkg.xml_required("content.xml")?;
    let styles = odf_styles(pkg, &content)?;
    let body = odf_body(&content, "presentation")?;
    let mut slides = Vec::new();
    let mut next_id = 0u64;
    for page in body.children_named("page") {
        if slides.len() >= MAX_SLIDES {
            return Err(ImportError::TooLarge(format!(
                "more than {MAX_SLIDES} slides"
            )));
        }
        // Page size via master page -> page layout; default is
        // the common 28 x 15.87 cm 16:9 layout.
        let (page_w_pt, page_h_pt) = page
            .attr("master-page-name")
            .and_then(|m| styles.master_pages.get(m))
            .and_then(|layout| styles.page_layouts.get(layout))
            .copied()
            .or_else(|| styles.page_layouts.values().next().copied())
            .unwrap_or((28.0 * 72.0 / 2.54, 15.87 * 72.0 / 2.54));
        let scale_x = CANVAS_W as f64 / page_w_pt.max(1.0);
        let scale_y = CANVAS_H as f64 / page_h_pt.max(1.0);
        let mut shapes = Vec::new();
        odp_shapes(
            page,
            &styles,
            scale_x,
            scale_y,
            0.0,
            0.0,
            &mut next_id,
            &mut shapes,
            w,
        )?;
        let notes = page
            .child("notes")
            .map(|n| odp_text(n, &styles, w).text)
            .unwrap_or_default();
        let layout = if shapes.iter().any(|s| s.font_pt >= 32.0 && s.bold) {
            if shapes.len() <= 2 {
                Layout::Title
            } else {
                Layout::TitleContent
            }
        } else if shapes.is_empty() {
            Layout::Blank
        } else {
            Layout::TitleContent
        };
        // Slide background from the page's drawing-page style
        // (`draw:fill="solid"` + `draw:fill-color`); a master
        // background is not applied to every slide.
        let page_style = page.attr("style-name");
        let background = if styles.prop(page_style, "fill") == Some("none") {
            None
        } else {
            styles.prop(page_style, "fill-color").and_then(parse_color)
        };
        slides.push(Slide {
            layout,
            background,
            shapes,
            notes,
        });
    }
    if slides.is_empty() {
        return Err(ImportError::InvalidXml {
            part: "content.xml".into(),
            message: "presentation declares no pages".into(),
        });
    }
    Ok(Deck::from_imported(
        title.unwrap_or("Imported presentation").to_string(),
        slides,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sheet::CellValue;
    use crabby_core::archive::ZipWriter;

    /// Synthetic package fixture, generated in-test with the
    /// workspace's own ZIP writer (stored and deflated parts).
    fn zip(parts: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = ZipWriter::new();
        for (i, (name, body)) in parts.iter().enumerate() {
            writer.add_file(name, body.as_bytes(), i % 2 == 0);
        }
        writer.finish()
    }

    const DOCX_TYPES: &str = r#"<?xml version="1.0"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;

    #[test]
    fn xml_parser_entities_cdata_and_refusals() {
        let root = parse_xml(
            b"<a x='1 &amp; 2'><b>hi &lt;there&gt; &#65;&#x42;</b><![CDATA[<raw>]]><!-- c --><c/></a>",
            "t.xml",
        )
        .unwrap();
        assert_eq!(root.attr("x"), Some("1 & 2"));
        assert_eq!(root.child("b").unwrap().text_all(), "hi <there> AB");
        assert_eq!(root.text_all(), "hi <there> AB<raw>");
        // Mismatched tags, undefined entities and ENTITY
        // declarations are refused, never resolved.
        assert!(parse_xml(b"<a></b>", "t.xml").is_err());
        assert!(parse_xml(b"<a>&xxe;</a>", "t.xml").is_err());
        let doctype = b"<!DOCTYPE a [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><a>&x;</a>";
        assert!(matches!(
            parse_xml(doctype, "t.xml"),
            Err(ImportError::Unsupported(_))
        ));
        // UTF-16LE with BOM (some Word generators emit it).
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in "<a>caf\u{e9}</a>".encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(parse_xml(&utf16, "t.xml").unwrap().text_all(), "café");
    }

    #[test]
    fn detection_and_honest_refusals() {
        // Legacy OLE binary.
        let ole = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0];
        assert!(matches!(
            import_office(&ole),
            Err(ImportError::Unsupported(_))
        ));
        // A plain ZIP is not an Office document.
        let plain = zip(&[("hello.txt", "hi")]);
        assert!(matches!(
            import_office(&plain),
            Err(ImportError::Unsupported(_))
        ));
        // Garbage is invalid, not unsupported.
        assert!(matches!(
            import_office(b"not a zip at all"),
            Err(ImportError::InvalidPackage(_))
        ));
        // Duplicate part names are ambiguous and refused.
        let dup = zip(&[
            ("word/document.xml", "<w:document/>"),
            ("word/document.xml", "<w:document/>"),
        ]);
        assert!(matches!(
            import_office(&dup),
            Err(ImportError::InvalidPackage(_))
        ));
        // Wrong-kind convenience importers say what it actually is.
        let docx = zip(&[
            ("[Content_Types].xml", DOCX_TYPES),
            (
                "word/document.xml",
                r#"<w:document xmlns:w="urn:x"><w:body><w:p><w:r><w:t>Hi</w:t></w:r></w:p></w:body></w:document>"#,
            ),
        ]);
        assert_eq!(detect_kind(&docx).unwrap(), ImportKind::Docx);
        let err = import_xlsx_bytes(&docx).unwrap_err();
        assert!(err.to_string().contains("Word document"), "{err}");
    }

    #[test]
    fn docx_styles_runs_lists_table_and_warnings() {
        let document = r#"<?xml version="1.0"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<w:body>
<w:p><w:pPr><w:pStyle w:val="Title"/><w:jc w:val="center"/></w:pPr>
  <w:r><w:t>Quarterly &amp; Plan</w:t></w:r></w:p>
<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Results</w:t></w:r></w:p>
<w:p><w:r><w:t xml:space="preserve">Revenue grew </w:t></w:r>
  <w:r><w:rPr><w:b/><w:sz w:val="28"/><w:color w:val="C00000"/></w:rPr><w:t>12%</w:t></w:r>
  <w:hyperlink r:id="rId9"><w:r><w:rPr><w:u w:val="single"/></w:rPr><w:t>details</w:t></w:r></w:hyperlink>
  <w:r><w:drawing/></w:r></w:p>
<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr></w:pPr>
  <w:r><w:t>First</w:t></w:r></w:p>
<w:p><w:pPr><w:numPr><w:ilvl w:val="1"/><w:numId w:val="1"/></w:numPr></w:pPr>
  <w:r><w:t>Nested</w:t></w:r></w:p>
<w:tbl><w:tblGrid><w:gridCol w:w="2880"/><w:gridCol w:w="1440"/></w:tblGrid>
<w:tr><w:trPr><w:tblHeader/></w:trPr>
  <w:tc><w:p><w:r><w:t>Region</w:t></w:r></w:p></w:tc>
  <w:tc><w:p><w:r><w:t>Sales</w:t></w:r></w:p></w:tc></w:tr>
<w:tr><w:tc><w:p><w:r><w:t>North</w:t></w:r></w:p></w:tc>
  <w:tc><w:p><w:r><w:t>42</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
<w:sectPr><w:headerReference w:type="default" r:id="rId10"/></w:sectPr>
</w:body></w:document>"#;
        let styles = r#"<w:styles xmlns:w="urn:x">
<w:style w:styleId="Title"><w:name w:val="Title"/></w:style>
<w:style w:styleId="Heading1"><w:name w:val="heading 1"/></w:style></w:styles>"#;
        let numbering = r#"<w:numbering xmlns:w="urn:x">
<w:abstractNum w:abstractNumId="7">
<w:lvl w:ilvl="0"><w:numFmt w:val="decimal"/></w:lvl>
<w:lvl w:ilvl="1"><w:numFmt w:val="lowerLetter"/></w:lvl></w:abstractNum>
<w:num w:numId="1"><w:abstractNumId w:val="7"/></w:num></w:numbering>"#;
        let core = r#"<cp:coreProperties xmlns:cp="urn:x" xmlns:dc="urn:y">
<dc:title>Q3 Plan</dc:title></cp:coreProperties>"#;
        let bytes = zip(&[
            ("[Content_Types].xml", DOCX_TYPES),
            ("word/document.xml", document),
            ("word/styles.xml", styles),
            ("word/numbering.xml", numbering),
            ("docProps/core.xml", core),
            ("word/header1.xml", "<w:hdr xmlns:w=\"urn:x\"/>"),
        ]);
        let (doc, report) = import_docx_bytes(&bytes).unwrap();
        assert_eq!(report.title.as_deref(), Some("Q3 Plan"));
        assert_eq!(doc.title, "Q3 Plan");
        let title = doc.para(0).unwrap();
        assert_eq!(title.style, ParaStyle::Title);
        assert_eq!(title.align, Align::Center);
        assert_eq!(title.text(), "Quarterly & Plan");
        assert_eq!(doc.para(1).unwrap().style, ParaStyle::Heading1);
        let body = doc.para(2).unwrap();
        let bold_run = body.runs.iter().find(|r| r.text == "12%").unwrap();
        assert!(bold_run.style.bold);
        assert_eq!(bold_run.style.size_pt, 14.0);
        assert_eq!(bold_run.style.color, Some(0xC00000));
        assert!(body
            .runs
            .iter()
            .any(|r| r.text == "details" && r.style.underline));
        assert_eq!(doc.para(3).unwrap().list, ListKind::Numbered);
        assert_eq!(doc.para(4).unwrap().level, 1);
        assert_eq!(doc.list_number(3), Some(1));
        match &doc.blocks[5] {
            Block::Table(t) => {
                assert!(t.header_row);
                assert_eq!(t.get(0, 0), Some("Region"));
                assert_eq!(t.get(1, 1), Some("42"));
                assert!((t.col_weights[0] - 2.0).abs() < 0.01);
            }
            other => panic!("expected table, got {other:?}"),
        }
        assert!(
            report.warnings.iter().any(|w| w.contains("headers")),
            "{:?}",
            report.warnings
        );
        assert!(
            report.warnings.iter().any(|w| w.contains("images")),
            "{:?}",
            report.warnings
        );
        assert!(
            report.warnings.iter().any(|w| w.contains("hyperlink")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn xlsx_xlookup_future_prefix_normalised_others_refused() {
        assert_eq!(
            normalize_xlsx_formula("_xlfn.XLOOKUP(A1,B1:B3,C1:C3)").as_deref(),
            Some("XLOOKUP(A1,B1:B3,C1:C3)")
        );
        assert_eq!(
            normalize_xlsx_formula("_xlfn._xlws.XLOOKUP(A1,B1:B3,C1:C3)").as_deref(),
            Some("XLOOKUP(A1,B1:B3,C1:C3)")
        );
        assert_eq!(
            normalize_xlsx_formula("SUM(A1:A3)").as_deref(),
            Some("SUM(A1:A3)")
        );
        // Prefix / bracket text inside a string literal is data.
        assert_eq!(
            normalize_xlsx_formula("CONCAT(\"_xlfn.XLOOKUP(\",\"[x]\")").as_deref(),
            Some("CONCAT(\"_xlfn.XLOOKUP(\",\"[x]\")")
        );
        // Other future functions and external references refuse
        // (caller keeps the cached value and warns).
        // MAXIFS/MINIFS are implemented too; COUNTIFS/SUMIFS
        // arrive bare (native to the format).
        assert_eq!(
            normalize_xlsx_formula("_xlfn.MAXIFS(B1:B3,A1:A3,\"x\")").as_deref(),
            Some("MAXIFS(B1:B3,A1:A3,\"x\")")
        );
        assert_eq!(
            normalize_xlsx_formula("_xlfn.MINIFS(B1:B3,A1:A3,\"x\")").as_deref(),
            Some("MINIFS(B1:B3,A1:A3,\"x\")")
        );
        assert_eq!(
            normalize_xlsx_formula("_xlfn.XMATCH(\"pear\",A1:A3,0,-1)").as_deref(),
            Some("XMATCH(\"pear\",A1:A3,0,-1)")
        );
        assert_eq!(
            normalize_xlsx_formula("_xlfn.PERCENTILE.INC(A1:A5,0.5)+_xlfn.RANK.AVG(A1,A1:A5)")
                .as_deref(),
            Some("PERCENTILE.INC(A1:A5,0.5)+RANK.AVG(A1,A1:A5)")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.MODE.SNGL([.A1:.A5])").as_deref(),
            Some("MODE.SNGL(A1:A5)")
        );
        // Leap-6 dotted spellings strip back to live functions.
        assert_eq!(
            normalize_xlsx_formula("_xlfn.COVARIANCE.P(A1:A5,B1:B5)+_xlfn.STDEV.S(A1:A5)")
                .as_deref(),
            Some("COVARIANCE.P(A1:A5,B1:B5)+STDEV.S(A1:A5)")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.FORECAST.LINEAR(6;[.B1:.B5];[.A1:.A5])")
                .as_deref(),
            Some("FORECAST.LINEAR(6,B1:B5,A1:A5)")
        );
        // Hypothesis-test dotted spellings (chief lane 4,
        // 2026-12-23) strip back to live functions.
        assert_eq!(
            normalize_xlsx_formula(
                "_xlfn.T.TEST(A1:A5,B1:B5,2,1)+_xlfn.CHISQ.TEST(A1:B2,C1:D2)+_xlfn.Z.TEST(A1:A5,4)"
            )
            .as_deref(),
            Some("T.TEST(A1:A5,B1:B5,2,1)+CHISQ.TEST(A1:B2,C1:D2)+Z.TEST(A1:A5,4)")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.F.TEST([.A1:.A5];[.B1:.B5])").as_deref(),
            Some("F.TEST(A1:A5,B1:B5)")
        );
        // MODE.MULT / UNICHAR / UNICODE are implemented, so
        // Excel's _xlfn. spelling strips to a live formula
        // instead of refusing to the cached value; the ODS
        // COM.MICROSOFT. spelling maps back the same way.
        assert_eq!(
            normalize_xlsx_formula("_xlfn.MODE.MULT(A1:A4)+_xlfn.UNICHAR(65)+_xlfn.UNICODE(\"A\")")
                .as_deref(),
            Some("MODE.MULT(A1:A4)+UNICHAR(65)+UNICODE(\"A\")")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.MODE.MULT([.A1:.A4])").as_deref(),
            Some("MODE.MULT(A1:A4)")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.UNICHAR(65)").as_deref(),
            Some("UNICHAR(65)")
        );
        // Leap-48 text family strips back to live functions
        // from both spellings.
        assert_eq!(
            normalize_xlsx_formula("_xlfn.TEXTBEFORE(A1,\"-\")+_xlfn.TEXTAFTER(A1,\"-\")")
                .as_deref(),
            Some("TEXTBEFORE(A1,\"-\")+TEXTAFTER(A1,\"-\")")
        );
        assert_eq!(
            normalize_xlsx_formula("_xlfn.VALUETOTEXT(A1,1)&_xlfn.ARRAYTOTEXT(A1:B2,1)").as_deref(),
            Some("VALUETOTEXT(A1,1)&ARRAYTOTEXT(A1:B2,1)")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.TEXTBEFORE([.A1];\"-\")").as_deref(),
            Some("TEXTBEFORE(A1,\"-\")")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.ARRAYTOTEXT([.A1:.B2];1)").as_deref(),
            Some("ARRAYTOTEXT(A1:B2,1)")
        );
        // Regex family strips back to live functions from
        // both spellings.
        assert_eq!(
            normalize_xlsx_formula(
                "_xlfn.REGEXTEST(A1,\"\\d+\")&_xlfn.REGEXREPLACE(A1,\"\\d\",\"#\")"
            )
            .as_deref(),
            Some("REGEXTEST(A1,\"\\d+\")&REGEXREPLACE(A1,\"\\d\",\"#\")")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.REGEXEXTRACT([.A1];\"\\d+\";1)").as_deref(),
            Some("REGEXEXTRACT(A1,\"\\d+\",1)")
        );
        // Securities/bond family imports bare from both
        // formats.
        assert_eq!(
            normalize_xlsx_formula("PRICE(A1,B1,0.05,0.06,100,2)+DAYS360(A1,B1)").as_deref(),
            Some("PRICE(A1,B1,0.05,0.06,100,2)+DAYS360(A1,B1)")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COUPNUM([.A1];[.B1];2;1)").as_deref(),
            Some("COUPNUM(A1,B1,2,1)")
        );
        // GROUPBY/PIVOTBY/PERCENTOF strip back to live
        // functions from both spellings (Leap-50).
        assert_eq!(
            normalize_xlsx_formula(
                "_xlfn.GROUPBY(A1:A6,C1:C6,SUM,3)+_xlfn.PERCENTOF(C2,C2:C6)"
            )
            .as_deref(),
            Some("GROUPBY(A1:A6,C1:C6,SUM,3)+PERCENTOF(C2,C2:C6)")
        );
        assert_eq!(
            odf_formula_to_crabby(
                "of:=COM.MICROSOFT.PIVOTBY([.A1:.A6];[.B1:.B6];[.C1:.C6];SUM;0)"
            )
            .as_deref(),
            Some("PIVOTBY(A1:A6,B1:B6,C1:C6,SUM,0)")
        );
        // Leap-50 LET/LAMBDA family strips back to live
        // functions from both spellings.
        assert_eq!(
            normalize_xlsx_formula("_xlfn.LET(x,5,_xlfn.LAMBDA(y,x+y)(2))").as_deref(),
            Some("LET(x,5,LAMBDA(y,x+y)(2))")
        );
        assert_eq!(
            normalize_xlsx_formula(
                "_xlfn.MAP(A1:A3,_xlfn.LAMBDA(x,x*x))+_xlfn.REDUCE(0,A1:A3,_xlfn.LAMBDA(a,v,a+v))"
            )
            .as_deref(),
            Some("MAP(A1:A3,LAMBDA(x,x*x))+REDUCE(0,A1:A3,LAMBDA(a,v,a+v))")
        );
        assert_eq!(
            normalize_xlsx_formula("_xlfn.LAMBDA([x],_xlfn.ISOMITTED(x))()").as_deref(),
            Some("LAMBDA([x],ISOMITTED(x))()")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.LET(x;5;x*2)").as_deref(),
            Some("LET(x,5,x*2)")
        );
        assert_eq!(
            odf_formula_to_crabby(
                "of:=COM.MICROSOFT.SCAN(0;[.A1:.A3];COM.MICROSOFT.LAMBDA(a;v;a+v))"
            )
            .as_deref(),
            Some("SCAN(0,A1:A3,LAMBDA(a,v,a+v))")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.LAMBDA([x];COM.MICROSOFT.ISOMITTED(x))()")
                .as_deref(),
            Some("LAMBDA([x],ISOMITTED(x))()")
        );
        // Complex family imports bare from both formats.
        assert_eq!(
            normalize_xlsx_formula("IMABS(COMPLEX(3,4))").as_deref(),
            Some("IMABS(COMPLEX(3,4))")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=IMSUM([.A1];\"1+i\")").as_deref(),
            Some("IMSUM(A1,\"1+i\")")
        );
        // Engineering convert family imports bare from
        // both formats.
        assert_eq!(
            normalize_xlsx_formula("BIN2DEC(A1)+CONVERT(1,\"mi\",\"km\")").as_deref(),
            Some("BIN2DEC(A1)+CONVERT(1,\"mi\",\"km\")")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=DEC2HEX([.A1];4)").as_deref(),
            Some("DEC2HEX(A1,4)")
        );
        assert_eq!(normalize_xlsx_formula("_xlfn.XMATCHX(A1)"), None);
        assert_eq!(
            normalize_xlsx_formula("_xlfn._xlws.SORT(A1:A3)").as_deref(),
            Some("SORT(A1:A3)")
        );
        assert_eq!(
            normalize_xlsx_formula("_xlfn.TEXTSPLIT(A1,\",\")").as_deref(),
            Some("TEXTSPLIT(A1,\",\")")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.SORT([.A1:.A3])").as_deref(),
            Some("SORT(A1:A3)")
        );
        // Array constants: OpenFormula `{1|2;3|4}` converts,
        // argument `;` still becomes `,`, boolean constants
        // normalise to bare TRUE/FALSE, and malformed arrays
        // (nested, ref element, comma separator, unclosed)
        // refuse so the caller keeps the cached value.
        assert_eq!(
            odf_formula_to_crabby("of:=SUM({1|2;3|4};[.A1])").as_deref(),
            Some("SUM({1,2;3,4},A1)")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=INDEX({TRUE()|FALSE};1)").as_deref(),
            Some("INDEX({TRUE,FALSE},1)")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=CONCAT({\"a|b;c\"};[.A1])").as_deref(),
            Some("CONCAT({\"a|b;c\"},A1)")
        );
        assert_eq!(odf_formula_to_crabby("of:=SUM({{1|2}})"), None);
        assert_eq!(odf_formula_to_crabby("of:=SUM({[.A1]|2})"), None);
        assert_eq!(odf_formula_to_crabby("of:=SUM({1,2})"), None);
        assert_eq!(odf_formula_to_crabby("of:=SUM({1|2)"), None);
        assert_eq!(odf_formula_to_crabby("of:=SUM(A1|B1)"), None);
        assert_eq!(normalize_xlsx_formula("_xlfn.XLOOKUPX(A1)"), None);
        assert_eq!(normalize_xlsx_formula("_xlfn.MAXIFSX(A1)"), None);
        // LibreOffice ODS spelling maps back; the prefix text
        // inside a string literal is data.
        assert_eq!(
            odf_formula_to_crabby("of:=COM.MICROSOFT.MAXIFS([.B1:.B3];[.A1:.A3];\"ap*\")")
                .as_deref(),
            Some("MAXIFS(B1:B3,A1:A3,\"ap*\")")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=CONCAT(\"COM.MICROSOFT.MAXIFS(\")").as_deref(),
            Some("CONCAT(\"COM.MICROSOFT.MAXIFS(\")")
        );
        assert_eq!(normalize_xlsx_formula("[Book1]Sheet1!A1"), None);
        // Leap-23 cross-sheet refs pass through / convert.
        assert_eq!(
            normalize_xlsx_formula("SUM(Data!A1:A3)+'My Sheet'!B2").as_deref(),
            Some("SUM(Data!A1:A3)+'My Sheet'!B2")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=SUM([$Data.$A$1:$Data.$A$3])").as_deref(),
            Some("SUM(Data!$A$1:$A$3)")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=['My Sheet'.A1]+[.B1]").as_deref(),
            Some("'My Sheet'!A1+B1")
        );
        assert_eq!(
            odf_formula_to_crabby("of:=SUM([$Jan.A1:$Feb.A1])").as_deref(),
            Some("SUM(Jan:Feb!A1)")
        );
        assert_eq!(
            normalize_xlsx_formula("_xlfn.XLOOKUP(A1,B1:B3,C1:C3)+_xlfn._xlws.SORT(A1:A3)")
                .as_deref(),
            Some("XLOOKUP(A1,B1:B3,C1:C3)+SORT(A1:A3)")
        );
        assert_eq!(
            normalize_xlsx_formula("_xlfn.RANDARRAY(3)"),
            Some("RANDARRAY(3)".into())
        );
    }

    #[test]
    fn xlsx_shared_strings_formulas_shared_formula_and_dates() {
        let workbook = r#"<workbook xmlns="urn:x" xmlns:r="urn:r">
<bookViews><workbookView activeTab="1"/></bookViews>
<sheets><sheet name="Data" sheetId="1" r:id="rId1"/>
<sheet name="Second" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
        let rels = r#"<Relationships xmlns="urn:x">
<Relationship Id="rId1" Type="urn:worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="urn:worksheet" Target="/xl/worksheets/sheet2.xml"/>
</Relationships>"#;
        let shared = r#"<sst xmlns="urn:x">
<si><t>Item</t></si><si><r><t>Pri</t></r><r><t>ce</t></r><rPh><t>phonetic</t></rPh></si>
<si><t>=not a formula</t></si></sst>"#;
        let styles = r#"<styleSheet xmlns="urn:x">
<numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy-mm-dd"/></numFmts>
<fonts count="2"><font/><font><b/></font></fonts>
<fills count="2"><fill/><fill><patternFill><fgColor rgb="FFFF00"/></patternFill></fill></fills>
<cellXfs count="3">
<xf numFmtId="0" fontId="0" fillId="0"/>
<xf numFmtId="10" fontId="1" fillId="1" applyNumberFormat="1"/>
<xf numFmtId="164" fontId="0" fillId="0" applyNumberFormat="1"/>
</cellXfs></styleSheet>"#;
        // A1/B1 headers, A2 text-that-looks-like-a-formula,
        // B2/B3 numbers, C2 formula, C3 shared-formula follower,
        // D2 percent+bold+fill, E2 Excel serial date, F2 bool,
        // G2 inline string, H2 error.
        let sheet1 = r#"<worksheet xmlns="urn:x">
<cols><col min="1" max="1" width="20"/></cols>
<sheetData>
<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
<row r="2">
<c r="A2" t="s"><v>2</v></c>
<c r="B2"><v>10</v></c>
<c r="C2"><f t="shared" ref="C2:C3" si="0">B2*2</f><v>20</v></c>
<c r="D2" s="1"><v>0.25</v></c>
<c r="E2" s="2"><v>44927</v></c>
<c r="F2" t="b"><v>1</v></c>
<c r="G2" t="inlineStr"><is><t>inline</t></is></c>
<c r="H2" t="e"><v>#DIV/0!</v></c>
</row>
<row r="3"><c r="B3"><v>7</v></c><c r="C3"><f t="shared" si="0"/><v>14</v></c></row>
</sheetData></worksheet>"#;
        let sheet2 = r#"<worksheet xmlns="urn:x"><sheetData>
<row r="1"><c r="A1"><f>SUM(B1:B2)</f><v>3</v></c>
<c r="B1"><v>1</v></c><c r="B2"><v>2</v></c></row>
</sheetData></worksheet>"#;
        let bytes = zip(&[
            (
                "[Content_Types].xml",
                r#"<Types xmlns="urn:x"><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>"#,
            ),
            ("xl/workbook.xml", workbook),
            ("xl/_rels/workbook.xml.rels", rels),
            ("xl/sharedStrings.xml", shared),
            ("xl/styles.xml", styles),
            ("xl/worksheets/sheet1.xml", sheet1),
            ("xl/worksheets/sheet2.xml", sheet2),
        ]);
        let (sheets, report) = import_xlsx_bytes(&bytes).unwrap();
        assert_eq!(sheets.len(), 2);
        assert_eq!(report.active_sheet, 1);
        let s = &sheets[0];
        assert_eq!(s.name, "Data");
        assert_eq!(s.display(CellAddr::parse("A1").unwrap()), "Item");
        assert_eq!(s.display(CellAddr::parse("B1").unwrap()), "Price");
        // String cell that looks like a formula stays text.
        assert_eq!(
            s.value(CellAddr::parse("A2").unwrap()),
            CellValue::Text("=not a formula".into())
        );
        assert_eq!(
            s.value(CellAddr::parse("C2").unwrap()),
            CellValue::Number(20.0)
        );
        // Shared formula translated B2*2 -> B3*2 for the follower.
        assert_eq!(s.input(CellAddr::parse("C3").unwrap()), "=B3*2");
        assert_eq!(
            s.value(CellAddr::parse("C3").unwrap()),
            CellValue::Number(14.0)
        );
        let d2 = CellAddr::parse("D2").unwrap();
        assert_eq!(s.format(d2).num_fmt, NumFmt::Percent);
        assert!(s.format(d2).bold);
        assert_eq!(s.format(d2).fill, Some(0xFFFF00));
        assert_eq!(s.display(d2), "25.0%");
        // Serial 44927 is 2023-01-01.
        assert_eq!(s.display(CellAddr::parse("E2").unwrap()), "2023-01-01");
        assert_eq!(
            s.value(CellAddr::parse("F2").unwrap()),
            CellValue::Bool(true)
        );
        assert_eq!(s.display(CellAddr::parse("G2").unwrap()), "inline");
        assert_eq!(s.display(CellAddr::parse("H2").unwrap()), "#DIV/0!");
        assert!(s.col_width(0) > 100.0);
        assert_eq!(
            sheets[1].value(CellAddr::parse("A1").unwrap()),
            CellValue::Number(3.0)
        );
        assert!(
            report.warnings.iter().any(|w| w.contains("date/time")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn xlsx_merged_cells_import_with_honest_warnings() {
        let workbook = r#"<workbook xmlns="urn:x" xmlns:r="urn:r">
<sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
        let rels = r#"<Relationships xmlns="urn:x">
<Relationship Id="rId1" Type="urn:worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
        // A1:C1 valid (B1 carries a covered value), B1:D2
        // overlaps it, E1:E1 single-cell, F1 bogus ref,
        // G2:H3 valid. Second sheet shape: merges, no sheetData.
        let sheet1 = r#"<worksheet xmlns="urn:x"><sheetData>
<row r="1"><c r="A1" t="inlineStr"><is><t>Title</t></is></c>
<c r="B1"><v>99</v></c></row>
<row r="2"><c r="G2"><v>1</v></c></row>
</sheetData>
<mergeCells count="5">
<mergeCell ref="A1:C1"/><mergeCell ref="B1:D2"/>
<mergeCell ref="E1:E1"/><mergeCell ref="bogus"/>
<mergeCell ref="H3:G2"/>
</mergeCells></worksheet>"#;
        let bytes = zip(&[
            (
                "[Content_Types].xml",
                r#"<Types xmlns="urn:x"><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>"#,
            ),
            ("xl/workbook.xml", workbook),
            ("xl/_rels/workbook.xml.rels", rels),
            ("xl/worksheets/sheet1.xml", sheet1),
        ]);
        let (sheets, report) = import_xlsx_bytes(&bytes).unwrap();
        assert_eq!(
            sheets[0].merges,
            vec![
                (CellAddr::new(0, 0), CellAddr::new(2, 0)),
                (CellAddr::new(6, 1), CellAddr::new(7, 2)),
            ],
            "valid merges kept, reversed ref normalized"
        );
        assert_eq!(
            sheets[0].value(CellAddr::new(0, 0)),
            CellValue::Text("Title".into())
        );
        assert_eq!(
            sheets[0].value(CellAddr::new(1, 0)),
            CellValue::Empty,
            "covered value dropped"
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("invalid or overlapping")),
            "{:?}",
            report.warnings
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("covered by a merge")),
            "{:?}",
            report.warnings
        );
        assert!(
            !report.warnings.iter().any(|w| w.contains("unmerged")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn excel_serial_dates() {
        assert_eq!(excel_serial_to_iso(1.0, false), "1900-01-01");
        assert_eq!(excel_serial_to_iso(59.0, false), "1900-02-28");
        assert_eq!(excel_serial_to_iso(60.0, false), "1900-02-29");
        assert_eq!(excel_serial_to_iso(61.0, false), "1900-03-01");
        assert_eq!(excel_serial_to_iso(44927.5, false), "2023-01-01 12:00:00");
        assert_eq!(excel_serial_to_iso(0.0, true), "1904-01-01");
    }

    #[test]
    fn shared_formula_translation() {
        let from = CellAddr::parse("C2").unwrap();
        let to = CellAddr::parse("D5").unwrap();
        assert_eq!(
            translate_formula("B2+$B2+B$2+$B$2+\"A1\"+SUM(B2:B9)", from, to),
            "C5+$B5+C$2+$B$2+\"A1\"+SUM(C5:C12)"
        );
        assert_eq!(
            translate_formula(
                "A1",
                CellAddr::parse("B2").unwrap(),
                CellAddr::parse("A1").unwrap()
            ),
            "#REF!"
        );
    }

    #[test]
    fn pptx_slide_order_shapes_and_notes() {
        let presentation = r#"<p:presentation xmlns:p="urn:p" xmlns:r="urn:r">
<p:sldSz cx="12192000" cy="6858000"/>
<p:sldIdLst><p:sldId id="256" r:id="rId2"/><p:sldId id="257" r:id="rId1"/></p:sldIdLst>
</p:presentation>"#;
        let rels = r#"<Relationships xmlns="urn:x">
<Relationship Id="rId1" Type="urn:slide" Target="slides/slide1.xml"/>
<Relationship Id="rId2" Type="urn:slide" Target="slides/slide2.xml"/>
</Relationships>"#;
        // slide2.xml is shown first (rId2 leads the list).
        let slide_a = r#"<p:sld xmlns:p="urn:p" xmlns:a="urn:a"><p:cSld>
<p:bg><p:bgPr><a:solidFill><a:srgbClr val="122A47"/></a:solidFill></p:bgPr></p:bg>
<p:spTree>
<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:nvPr><p:ph type="ctrTitle"/></p:nvPr></p:nvSpPr>
<p:spPr><a:xfrm><a:off x="914400" y="1828800"/><a:ext cx="10363200" cy="1371600"/></a:xfrm></p:spPr>
<p:txBody><a:bodyPr/><a:p><a:pPr algn="ctr"/><a:r><a:rPr lang="en" sz="4400" b="1">
<a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:rPr><a:t>Launch</a:t></a:r></a:p></p:txBody></p:sp>
<p:pic><p:nvPicPr><p:cNvPr id="3" name="Hero image"/></p:nvPicPr>
<p:spPr><a:xfrm><a:off x="914400" y="3657600"/><a:ext cx="4572000" cy="2286000"/></a:xfrm></p:spPr></p:pic>
</p:spTree></p:cSld></p:sld>"#;
        let slide_b = r#"<p:sld xmlns:p="urn:p" xmlns:a="urn:a"><p:cSld><p:spTree>
<p:sp><p:nvSpPr><p:cNvPr id="2" name="Box"/></p:nvSpPr>
<p:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="6096000" cy="3429000"/></a:xfrm>
<a:prstGeom prst="ellipse"/><a:solidFill><a:srgbClr val="F06423"/></a:solidFill></p:spPr>
<p:txBody><a:p><a:r><a:t>Round</a:t></a:r></a:p></p:txBody></p:sp>
</p:spTree></p:cSld><p:transition/></p:sld>"#;
        let slide_a_rels = r#"<Relationships xmlns="urn:x">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide1.xml"/>
</Relationships>"#;
        let notes = r#"<p:notes xmlns:p="urn:p" xmlns:a="urn:a"><p:cSld><p:spTree>
<p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:nvPr><p:ph type="body"/></p:nvPr></p:nvSpPr>
<p:txBody><a:p><a:r><a:t>Remember the demo.</a:t></a:r></a:p></p:txBody></p:sp>
<p:sp><p:nvSpPr><p:cNvPr id="3" name="Num"/><p:nvPr><p:ph type="sldNum"/></p:nvPr></p:nvSpPr>
<p:txBody><a:p><a:r><a:t>1</a:t></a:r></a:p></p:txBody></p:sp>
</p:spTree></p:cSld></p:notes>"#;
        let bytes = zip(&[
            (
                "[Content_Types].xml",
                r#"<Types xmlns="urn:x"><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#,
            ),
            ("ppt/presentation.xml", presentation),
            ("ppt/_rels/presentation.xml.rels", rels),
            ("ppt/slides/slide1.xml", slide_b),
            ("ppt/slides/slide2.xml", slide_a),
            ("ppt/slides/_rels/slide2.xml.rels", slide_a_rels),
            ("ppt/notesSlides/notesSlide1.xml", notes),
        ]);
        let (deck, report) = import_pptx_bytes(&bytes).unwrap();
        assert_eq!(deck.slides.len(), 2);
        // First shown slide is slide2.xml ("Launch").
        assert_eq!(deck.slides[0].title(), "Launch");
        assert_eq!(deck.slides[0].background, Some(0x122A47));
        let title_shape = &deck.slides[0].shapes[0];
        assert!(title_shape.bold);
        assert_eq!(title_shape.font_pt, 44.0);
        assert_eq!(title_shape.ink, Some(0xFFFFFF));
        assert!((title_shape.x - 96.0).abs() < 1.0, "x={}", title_shape.x);
        assert!(deck.slides[0]
            .shapes
            .iter()
            .any(|s| s.text.contains("[Image: Hero image]")));
        assert_eq!(deck.slides[0].notes, "Remember the demo.");
        assert_eq!(deck.slides[1].shapes[0].kind, ShapeKind::Ellipse);
        assert_eq!(deck.slides[1].shapes[0].fill, Some(0xF06423));
        assert!(
            report.warnings.iter().any(|w| w.contains("pictures")),
            "{:?}",
            report.warnings
        );
        assert!(
            report.warnings.iter().any(|w| w.contains("transitions")),
            "{:?}",
            report.warnings
        );
        // Imported shape ids must not collide with new shapes.
        let mut deck = deck;
        let new_id = deck.add_shape(Shape::shape(0, ShapeKind::Rect, 0.0, 0.0, 10.0, 10.0, 0));
        let ids: Vec<u64> = deck.slides[0].shapes.iter().map(|s| s.id).collect();
        assert_eq!(ids.iter().filter(|id| **id == new_id).count(), 1);
    }

    const ODT_MIME: &str = "application/vnd.oasis.opendocument.text";
    const ODS_MIME: &str = "application/vnd.oasis.opendocument.spreadsheet";
    const ODP_MIME: &str = "application/vnd.oasis.opendocument.presentation";

    #[test]
    fn odt_headings_spans_lists_table() {
        let content = r##"<?xml version="1.0"?>
<office:document-content xmlns:office="urn:o" xmlns:text="urn:t"
  xmlns:style="urn:s" xmlns:fo="urn:fo" xmlns:table="urn:tb">
<office:automatic-styles>
<style:style style:name="P1" style:family="paragraph">
<style:paragraph-properties fo:text-align="center"/></style:style>
<style:style style:name="T1" style:family="text">
<style:text-properties fo:font-weight="bold" fo:color="#C00000" fo:font-size="14pt"/></style:style>
<text:list-style style:name="L1">
<text:list-level-style-number text:level="1"/>
<text:list-level-style-bullet text:level="2"/></text:list-style>
</office:automatic-styles>
<office:body><office:text>
<text:h text:outline-level="1">Report</text:h>
<text:p text:style-name="P1">Sales <text:span text:style-name="T1">rose</text:span><text:s text:c="2"/>fast</text:p>
<text:list text:style-name="L1">
<text:list-item><text:p>One</text:p>
<text:list><text:list-item><text:p>Sub</text:p></text:list-item></text:list>
</text:list-item>
<text:list-item><text:p>Two</text:p></text:list-item>
</text:list>
<table:table>
<table:table-header-rows><table:table-row>
<table:table-cell><text:p>Name</text:p></table:table-cell>
<table:table-cell><text:p>Qty</text:p></table:table-cell>
</table:table-row></table:table-header-rows>
<table:table-row>
<table:table-cell><text:p>Apples</text:p></table:table-cell>
<table:table-cell><text:p>3</text:p></table:table-cell>
</table:table-row></table:table>
</office:text></office:body></office:document-content>"##;
        let bytes = zip(&[("mimetype", ODT_MIME), ("content.xml", content)]);
        let (doc, report) = import_odt_bytes(&bytes).unwrap();
        assert_eq!(report.kind, ImportKind::Odt);
        assert_eq!(doc.para(0).unwrap().style, ParaStyle::Heading1);
        assert_eq!(doc.para(0).unwrap().text(), "Report");
        let p = doc.para(1).unwrap();
        assert_eq!(p.align, Align::Center);
        assert_eq!(p.text(), "Sales rose  fast");
        let rose = p.runs.iter().find(|r| r.text == "rose").unwrap();
        assert!(rose.style.bold);
        assert_eq!(rose.style.color, Some(0xC00000));
        assert_eq!(rose.style.size_pt, 14.0);
        assert_eq!(doc.para(2).unwrap().list, ListKind::Numbered);
        assert_eq!(doc.para(2).unwrap().level, 0);
        assert_eq!(doc.para(3).unwrap().text(), "Sub");
        assert_eq!(doc.para(3).unwrap().list, ListKind::Bullet);
        assert_eq!(doc.para(3).unwrap().level, 1);
        match &doc.blocks[5] {
            Block::Table(t) => {
                assert!(t.header_row);
                assert_eq!(t.get(1, 0), Some("Apples"));
            }
            other => panic!("expected table, got {other:?}"),
        }
    }

    #[test]
    fn ods_values_formulas_repeats_and_percent() {
        let content = r#"<?xml version="1.0"?>
<office:document-content xmlns:office="urn:o" xmlns:text="urn:t"
  xmlns:style="urn:s" xmlns:table="urn:tb" xmlns:number="urn:n">
<office:automatic-styles>
<number:percentage-style style:name="Pct"><number:number number:decimal-places="1"/><number:text>%</number:text></number:percentage-style>
<style:style style:name="Ce1" style:family="table-cell" style:data-style-name="Pct"/>
</office:automatic-styles>
<office:body><office:spreadsheet>
<table:table table:name="Budget">
<table:table-row>
<table:table-cell office:value-type="string"><text:p>Rent</text:p></table:table-cell>
<table:table-cell office:value-type="float" office:value="1200"><text:p>1200</text:p></table:table-cell>
<table:table-cell table:formula="of:=SUM([.B1:.B2])" office:value-type="float" office:value="1500"><text:p>1500</text:p></table:table-cell>
</table:table-row>
<table:table-row>
<table:table-cell office:value-type="string"><text:p>Food</text:p></table:table-cell>
<table:table-cell office:value-type="float" office:value="300"/>
<table:table-cell office:value-type="percentage" office:value="0.25" table:style-name="Ce1"/>
</table:table-row>
<table:table-row table:number-rows-repeated="5">
<table:table-cell table:number-columns-repeated="3"/>
</table:table-row>
<table:table-row>
<table:table-cell office:value-type="date" office:date-value="2026-12-16"/>
<table:table-cell office:value-type="boolean" office:boolean-value="true"/>
<table:table-cell table:formula="of:=['Other'.A1]" office:value-type="float" office:value="9"/>
</table:table-row>
</table:table>
</office:spreadsheet></office:body></office:document-content>"#;
        let bytes = zip(&[("mimetype", ODS_MIME), ("content.xml", content)]);
        let (sheets, report) = import_ods_bytes(&bytes).unwrap();
        assert_eq!(sheets.len(), 1);
        let s = &sheets[0];
        assert_eq!(s.name, "Budget");
        assert_eq!(s.display(CellAddr::parse("A1").unwrap()), "Rent");
        assert_eq!(
            s.value(CellAddr::parse("B1").unwrap()),
            CellValue::Number(1200.0)
        );
        assert_eq!(s.input(CellAddr::parse("C1").unwrap()), "=SUM(B1:B2)");
        assert_eq!(
            s.value(CellAddr::parse("C1").unwrap()),
            CellValue::Number(1500.0)
        );
        let c2 = CellAddr::parse("C2").unwrap();
        assert_eq!(s.format(c2).num_fmt, NumFmt::Percent);
        assert_eq!(s.display(c2), "25.0%");
        // Five empty repeated rows advance the cursor: the date
        // row is row 8, not row 3.
        assert_eq!(s.display(CellAddr::parse("A8").unwrap()), "2026-12-16");
        assert_eq!(
            s.value(CellAddr::parse("B8").unwrap()),
            CellValue::Bool(true)
        );
        // Leap-23: cross-sheet formula imports as a formula;
        // the absent 'Other' sheet makes it an honest #REF!
        // (adding a sheet named Other resolves it), rather
        // than silently freezing the cached 9.
        assert_eq!(s.input(CellAddr::parse("C8").unwrap()), "=Other!A1");
        assert_eq!(
            s.value(CellAddr::parse("C8").unwrap()),
            CellValue::Error("#REF!".into())
        );
        let _ = &report;
    }

    #[test]
    fn odp_pages_shapes_and_notes() {
        let content = r##"<?xml version="1.0"?>
<office:document-content xmlns:office="urn:o" xmlns:text="urn:t"
  xmlns:style="urn:s" xmlns:draw="urn:d" xmlns:presentation="urn:pr"
  xmlns:svg="urn:svg" xmlns:fo="urn:fo">
<office:automatic-styles>
<style:page-layout style:name="PM1">
<style:page-layout-properties fo:page-width="28cm" fo:page-height="15.87cm"/>
</style:page-layout>
<style:style style:name="gr1" style:family="graphic">
<style:graphic-properties draw:fill-color="#F06423"/></style:style>
</office:automatic-styles>
<office:master-styles>
<style:master-page style:name="Default" style:page-layout-name="PM1"/>
</office:master-styles>
<office:body><office:presentation>
<draw:page draw:name="page1" draw:master-page-name="Default">
<draw:frame presentation:class="title" svg:x="2cm" svg:y="1cm" svg:width="24cm" svg:height="2cm">
<draw:text-box><text:p>Quarterly review</text:p></draw:text-box></draw:frame>
<draw:frame presentation:class="outline" svg:x="2cm" svg:y="4cm" svg:width="20cm" svg:height="8cm">
<draw:text-box><text:p>Revenue up</text:p><text:p>Costs down</text:p></draw:text-box></draw:frame>
<draw:ellipse draw:style-name="gr1" svg:x="24cm" svg:y="11cm" svg:width="3cm" svg:height="3cm"/>
<presentation:notes><draw:frame svg:x="2cm" svg:y="12cm" svg:width="20cm" svg:height="3cm">
<draw:text-box><text:p>Open with revenue.</text:p></draw:text-box></draw:frame></presentation:notes>
</draw:page>
</office:presentation></office:body></office:document-content>"##;
        let bytes = zip(&[("mimetype", ODP_MIME), ("content.xml", content)]);
        let (deck, report) = import_odp_bytes(&bytes).unwrap();
        assert_eq!(report.kind, ImportKind::Odp);
        assert_eq!(deck.slides.len(), 1);
        let slide = &deck.slides[0];
        assert_eq!(slide.title(), "Quarterly review");
        assert!(slide.shapes.iter().any(|s| s.text.contains("Revenue up")));
        let ellipse = slide
            .shapes
            .iter()
            .find(|s| s.kind == ShapeKind::Ellipse)
            .unwrap();
        assert_eq!(ellipse.fill, Some(0xF06423));
        assert_eq!(slide.notes, "Open with revenue.");
    }

    #[test]
    fn missing_main_part_is_an_honest_error() {
        let bytes = zip(&[("[Content_Types].xml", DOCX_TYPES)]);
        assert!(matches!(
            import_office(&bytes),
            Err(ImportError::MissingPart(_))
        ));
    }

    #[test]
    fn import_path_uses_file_stem_as_title() {
        let bytes = zip(&[
            ("[Content_Types].xml", DOCX_TYPES),
            (
                "word/document.xml",
                r#"<w:document xmlns:w="urn:x"><w:body><w:p><w:r><w:t>Hi</w:t></w:r></w:p></w:body></w:document>"#,
            ),
        ]);
        let path = std::env::temp_dir().join(format!(
            "crabby-office-import-test-{}.docx",
            std::process::id()
        ));
        std::fs::write(&path, &bytes).unwrap();
        let imported = import_path(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        match imported {
            ImportedOffice::Writer { document, report } => {
                assert!(document.title.contains("crabby-office-import-test"));
                assert_eq!(report.kind, ImportKind::Docx);
            }
            other => panic!("expected writer import, got {:?}", other.kind()),
        }
    }

    #[test]
    fn proof54_xml_and_rels_hostile() {
        for bad in [
            "<a x=\"1\" x=\"2\"/>",
            "<a<b/>",
            "<a>\u{0}</a>",
            "<a x=\"\u{1}\"/>",
            "<a></ a>",
            "<a><!-- x -- y --></a>",
            "<a><![CDATA[\u{0}]]></a>",
            "<a>&#xFFFE;</a>",
            "<a>&#0;</a>",
        ] {
            assert!(parse_xml(bad.as_bytes(), "t.xml").is_err(), "{bad:?}");
        }
        assert!(parse_xml(b"<a x=\"1\">t</a>", "t.xml").is_ok());
        // External rels in any case, duplicate ids, scheme/backslash/fragment targets.
        assert_eq!(resolve_target("word", "file:///etc/passwd"), None);
        assert_eq!(resolve_target("word", "..\\secret.xml"), None);
        assert_eq!(resolve_target("word", "document.xml#frag"), None);
        assert_eq!(resolve_target("word", "doc%zz.xml"), None);
        assert_eq!(resolve_target("word", "doc%ff.xml"), None);
        assert_eq!(resolve_target("word", "//host/document.xml"), None);
        assert_eq!(parse_color("+F0000"), None);
        assert_eq!(parse_color("##FF0000"), None);
        assert_eq!(parse_color("#FF0000"), Some(0xFF0000));
        let el = parse_xml(b"<a val=\"banana\"/>", "t.xml").unwrap();
        assert!(!on_off(Some(&el)));
        let el = parse_xml(b"<a val=\"1\"/>", "t.xml").unwrap();
        assert!(on_off(Some(&el)));
        let el = parse_xml(b"<a n=\"NaN\"/>", "t.xml").unwrap();
        assert_eq!(attr_f64(&el, "n"), None);
        assert_eq!(length_pt("infpt"), None);
        assert_eq!(length_pt("12pt"), Some(12.0));
    }

    #[test]
    fn proof68_xml_package_and_xlsx_hostile() {
        // XML well-formedness the proof54 round did not cover:
        // attribute separation, `]]>` in character data, non-XML
        // whitespace outside the root / in an end tag, DOCTYPE
        // shape, and the XML declaration itself.
        for bad in [
            "<a x=\"1\"y=\"2\"/>",
            "<a>]]></a>",
            "\u{a0}<a/>",
            "<a/>\u{3000}",
            "<a></a\u{a0}>",
            "<!DOCTYPE><a/>",
            "<!DOCTYPEa><a/>",
            "<!DOCTYPE a junk><a/>",
            "<!DOCTYPE b><a/>",
            "<?xml?><a/>",
            "<?xml encoding=\"utf-8\"?><a/>",
            "<?xml version=\"1.0\" encoding=\"utf-8\" encoding=\"windows-1252\"?><a/>",
            "<?xml version=\"2.0\"?><a/>",
            "<?xml version=\"1.0\" standalone=\"maybe\"?><a/>",
            "<?xml version=\"1.0\" version=\"1.0\"?><a/>",
        ] {
            assert!(parse_xml(bad.as_bytes(), "t.xml").is_err(), "{bad:?}");
        }
        // UTF-16 bytes whose declaration claims UTF-8.
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in "<?xml version=\"1.0\" encoding=\"utf-8\"?><a/>".encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        assert!(parse_xml(&utf16, "t.xml").is_err());
        for good in [
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><a x=\"1\" y=\"2\"/>",
            "<!DOCTYPE a><a/>",
            "<!DOCTYPE a PUBLIC \"-//X//DTD//EN\" \"a.dtd\"><a/>",
            "  <!-- c -->\n<a>t</a>\n",
        ] {
            assert!(parse_xml(good.as_bytes(), "t.xml").is_ok(), "{good:?}");
        }

        // Spliced / spoofed packages: a main content type on the
        // wrong part, a bogus type on the main part, two main
        // kinds at once, duplicate Override part names, an ODF
        // mimetype beside OOXML parts, or a garbage mimetype
        // must not silently pick one document and drop the rest.
        let doc = "<w:document xmlns:w=\"urn:x\"><w:body/></w:document>";
        let types = |inner: &str| format!("<Types xmlns=\"urn:x\">{inner}</Types>");
        let docx_ct = "application/vnd.openxmlformats-officedocument.\
                       wordprocessingml.document.main+xml";
        let xlsx_ct = "application/vnd.openxmlformats-officedocument.\
                       spreadsheetml.sheet.main+xml";
        let spliced: Vec<Vec<u8>> = vec![
            zip(&[
                (
                    "[Content_Types].xml",
                    &types(&format!(
                        "<Override PartName=\"/evil.xml\" ContentType=\"{docx_ct}\"/>"
                    )),
                ),
                ("word/document.xml", doc),
            ]),
            zip(&[
                (
                    "[Content_Types].xml",
                    &types(
                        "<Override PartName=\"/word/document.xml\" \
                         ContentType=\"application/x-wordprocessingml.document.main+xml-evil\"/>",
                    ),
                ),
                ("word/document.xml", doc),
            ]),
            zip(&[
                (
                    "[Content_Types].xml",
                    &types(&format!(
                        "<Override PartName=\"/word/document.xml\" ContentType=\"{docx_ct}\"/>\
                         <Override PartName=\"/xl/workbook.xml\" ContentType=\"{xlsx_ct}\"/>"
                    )),
                ),
                ("word/document.xml", doc),
                ("xl/workbook.xml", "<workbook/>"),
            ]),
            zip(&[
                (
                    "[Content_Types].xml",
                    &types(&format!(
                        "<Override PartName=\"/word/document.xml\" ContentType=\"{docx_ct}\"/>\
                         <Override PartName=\"/word/document.xml\" ContentType=\"application/xml\"/>"
                    )),
                ),
                ("word/document.xml", doc),
            ]),
            zip(&[("word/document.xml", doc), ("xl/workbook.xml", "<workbook/>")]),
            zip(&[
                ("mimetype", "application/vnd.oasis.opendocument.text"),
                ("content.xml", "<office:document-content xmlns:office=\"urn:o\"/>"),
                ("word/document.xml", doc),
            ]),
            zip(&[
                ("mimetype", "not-a-real-mimetype"),
                (
                    "content.xml",
                    "<office:document-content xmlns:office=\"urn:o\">\
                     <office:body><office:spreadsheet/></office:body>\
                     </office:document-content>",
                ),
            ]),
            zip(&[
                (
                    "mimetype",
                    "\u{a0}application/vnd.oasis.opendocument.text\u{a0}",
                ),
                ("content.xml", "<office:document-content xmlns:office=\"urn:o\"/>"),
            ]),
        ];
        for (i, bytes) in spliced.iter().enumerate() {
            assert!(detect_kind(bytes).is_err(), "spliced case {i}");
            assert!(import_office(bytes).is_err(), "spliced case {i}");
        }
        // Macro-enabled main types are real kinds (docs promise
        // them) and must carry the macro warning, not fall back
        // to part-presence detection with no warning.
        let docm = zip(&[
            (
                "[Content_Types].xml",
                &types(
                    "<Override PartName=\"/word/document.xml\" \
                     ContentType=\"application/vnd.ms-word.document.macroEnabled.main+xml\"/>",
                ),
            ),
            ("word/document.xml", doc),
        ]);
        let (_, report) = import_docx_bytes(&docm).unwrap();
        assert!(
            report.warnings.iter().any(|w| w.contains("macro")),
            "{:?}",
            report.warnings
        );

        // XLSX ambiguity / false-ready cells.
        let xlsx = |sheets: &str, rels: &str, sheet1: &str| -> Vec<u8> {
            zip(&[
                (
                    "[Content_Types].xml",
                    &types(&format!(
                        "<Override PartName=\"/xl/workbook.xml\" ContentType=\"{xlsx_ct}\"/>"
                    )),
                ),
                (
                    "xl/workbook.xml",
                    &format!("<workbook xmlns:r=\"urn:r\"><sheets>{sheets}</sheets></workbook>"),
                ),
                (
                    "xl/_rels/workbook.xml.rels",
                    &format!("<Relationships xmlns=\"urn:x\">{rels}</Relationships>"),
                ),
                ("xl/worksheets/sheet1.xml", sheet1),
                ("xl/worksheets/sheet2.xml", sheet1),
                (
                    "xl/sharedStrings.xml",
                    "<sst xmlns=\"urn:x\"><si><t>one</t></si></sst>",
                ),
            ])
        };
        let rel1 = "<Relationship Id=\"rId1\" Type=\"urn:ws\" Target=\"worksheets/sheet1.xml\"/>";
        let rel2 = "<Relationship Id=\"rId2\" Type=\"urn:ws\" Target=\"worksheets/sheet2.xml\"/>";
        let data = |inner: &str| {
            format!("<worksheet xmlns=\"urn:x\"><sheetData>{inner}</sheetData></worksheet>")
        };
        let one_sheet = "<sheet name=\"Data\" sheetId=\"1\" r:id=\"rId1\"/>";
        let good = xlsx(
            one_sheet,
            rel1,
            &data("<row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c></row>"),
        );
        assert!(import_xlsx_bytes(&good).is_ok());
        let bad_books: Vec<Vec<u8>> = vec![
            // Duplicate sheet names (Excel compares case-insensitively).
            xlsx(
                "<sheet name=\"Data\" sheetId=\"1\" r:id=\"rId1\"/>\
                 <sheet name=\"data\" sheetId=\"2\" r:id=\"rId2\"/>",
                &format!("{rel1}{rel2}"),
                &data(""),
            ),
            // Two sheets sharing one relationship id.
            xlsx(
                "<sheet name=\"A\" sheetId=\"1\" r:id=\"rId1\"/>\
                 <sheet name=\"B\" sheetId=\"2\" r:id=\"rId1\"/>",
                rel1,
                &data(""),
            ),
            // Two sheets resolving to the same part.
            xlsx(
                "<sheet name=\"A\" sheetId=\"1\" r:id=\"rId1\"/>\
                 <sheet name=\"B\" sheetId=\"2\" r:id=\"rId2\"/>",
                &format!(
                    "{rel1}<Relationship Id=\"rId2\" Type=\"urn:ws\" \
                     Target=\"worksheets/sheet1.xml\"/>"
                ),
                &data(""),
            ),
            // Missing / invalid sheet names.
            xlsx("<sheet sheetId=\"1\" r:id=\"rId1\"/>", rel1, &data("")),
            xlsx(
                "<sheet name=\"Bad/Name\" sheetId=\"1\" r:id=\"rId1\"/>",
                rel1,
                &data(""),
            ),
            xlsx(
                "<sheet name=\"History\" sheetId=\"1\" r:id=\"rId1\"/>",
                rel1,
                &data(""),
            ),
            // Duplicate cell address: second value must not
            // silently overwrite the first.
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"1\"><c r=\"A1\"><v>1</v></c><c r=\"A1\"><v>2</v></c></row>"),
            ),
            // Present-but-invalid cell/row references must not
            // relocate the value to a sequential position.
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"1\"><c r=\"bogus\"><v>1</v></c></row>"),
            ),
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"1\"><c r=\"A0\"><v>1</v></c></row>"),
            ),
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"0\"><c r=\"A1\"><v>1</v></c></row>"),
            ),
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"banana\"><c><v>1</v></c></row>"),
            ),
            // Shared-string index out of range / non-canonical.
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"1\"><c r=\"A1\" t=\"s\"><v>9</v></c></row>"),
            ),
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"1\"><c r=\"A1\" t=\"s\"><v>+0</v></c></row>"),
            ),
            // Boolean / numeric / unknown-type values that are
            // not what the type claims.
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"1\"><c r=\"A1\" t=\"b\"><v>banana</v></c></row>"),
            ),
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"1\"><c r=\"A1\"><v>NaN</v></c></row>"),
            ),
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"1\"><c r=\"A1\"><v>1,000</v></c></row>"),
            ),
            xlsx(
                one_sheet,
                rel1,
                &data("<row r=\"1\"><c r=\"A1\" t=\"banana\"><v>1</v></c></row>"),
            ),
        ];
        for (i, bytes) in bad_books.iter().enumerate() {
            assert!(import_xlsx_bytes(bytes).is_err(), "xlsx case {i}");
        }
    }
}
