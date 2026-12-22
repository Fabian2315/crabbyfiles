//! Page organization (Leap-3): reorder, delete, duplicate,
//! rotate-in-file, insert blank pages and extract a subset,
//! written as a PDF **incremental update** (ISO 32000 §7.5.6)
//! exactly like [`crate::bake`]: the original bytes stay a
//! strict prefix, a new flat `/Pages` root plus rewritten
//! page/catalog dictionaries are appended, and the new trailer
//! chains to the old one via `/Prev`. The original file is
//! never modified; callers write the returned bytes to a copy.
//!
//! Why flatten: the plan is an arbitrary sequence (repeats
//! included), so the new root's `/Kids` is exactly the plan.
//! Attributes pages may inherit from `/Pages` ancestors
//! (`/MediaBox`, `/CropBox`, `/Resources`, `/Rotate`) are
//! materialized onto each rewritten page dictionary first, so
//! flattening cannot silently drop a shared resource dict or
//! page box. Duplicates clone the page dictionary as a new
//! object sharing `/Contents`/`/Resources`/`/Annots` refs.
//!
//! Honest scope, refused loudly rather than guessed:
//! - encrypted PDFs (`/Encrypt` in trailer) — decryption is
//!   read-only in memory, as with bake/sign;
//! - signed PDFs (a `/Sig` dictionary with `/ByteRange`):
//!   reorganizing would leave the signature covering only the
//!   old revision, which readers report as modified — refused
//!   instead of silently invalidating it;
//! - documents whose scan is incomplete (corrupt xref/object
//!   stream): the page list cannot be trusted;
//! - empty plans, out-of-range pages, non-multiple-of-90
//!   rotations, blank sizes outside 36..=14400 pt, and plans
//!   over [`MAX_PLAN_PAGES`] entries.
//!
//! Known limits of the written copy (reported as warnings):
//! `/PageLabels` are dropped (ranges are index-keyed and would
//! lie after a reorder); outline entries, named destinations,
//! link annotations and form widgets that pointed at removed
//! pages stay in the file but no longer resolve to a page in
//! the tree; duplicated pages share annotation objects, so
//! editing an annotation on one copy is visible on the other
//! in readers that render `/Annots`; the annotation sidecar
//! is not part of the PDF — callers remap it with
//! [`PagePlan::remap_annotations`].

use std::collections::BTreeMap;
use std::fmt;

use crate::annotations::AnnotationStore;
use crate::bake::{
    dict_ref, parse_objects, parse_ref, prev_xref, trailer_carry_forward, trailer_value,
};
use crate::scan::scan;

/// Hard cap on plan entries (a hostile plan must not make the
/// writer emit an unbounded Kids array).
pub const MAX_PLAN_PAGES: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageError(pub String);
impl fmt::Display for PageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PDF pages: {}", self.0)
    }
}
impl std::error::Error for PageError {}
type Result<T> = std::result::Result<T, PageError>;
fn err<T>(m: impl Into<String>) -> Result<T> {
    Err(PageError(m.into()))
}

/// One entry of the organized document, in output order.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PageEntry {
    /// An existing page (zero-based) with an additional
    /// clockwise rotation delta in degrees (multiple of 90,
    /// may be negative; normalized against the page's own
    /// effective `/Rotate` when written).
    Source { page: usize, rotate_delta: i32 },
    /// A new blank page of `width` x `height` points.
    Blank {
        width: f32,
        height: f32,
        rotate: i32,
    },
}

impl PageEntry {
    pub fn source(page: usize) -> PageEntry {
        PageEntry::Source {
            page,
            rotate_delta: 0,
        }
    }
    pub fn blank(width: f32, height: f32) -> PageEntry {
        PageEntry::Blank {
            width,
            height,
            rotate: 0,
        }
    }
    /// Rotation this entry adds (delta for source pages,
    /// absolute for blanks), normalized to 0/90/180/270.
    pub fn rotation(&self) -> i32 {
        let r = match self {
            PageEntry::Source { rotate_delta, .. } => *rotate_delta,
            PageEntry::Blank { rotate, .. } => *rotate,
        };
        normalize_rotation(r)
    }
}

pub fn normalize_rotation(degrees: i32) -> i32 {
    ((degrees % 360) + 360) % 360
}

/// An ordered page plan: the whole output document.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PagePlan {
    pub entries: Vec<PageEntry>,
}

/// What a plan does relative to the source document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlanSummary {
    pub output_pages: usize,
    /// Distinct source pages kept at least once.
    pub kept: usize,
    /// Source pages not present in the plan.
    pub removed: usize,
    /// Extra copies beyond the first of a source page.
    pub duplicates: usize,
    pub blanks: usize,
    /// Entries whose rotation delta/absolute value is non-zero.
    pub rotated: usize,
}

impl PagePlan {
    pub fn identity(page_count: usize) -> PagePlan {
        // Past the plan cap an identity plan cannot exist:
        // return an empty (invalid) plan rather than a
        // truncated one validate() would accept, which would
        // silently drop the pages past the cap on organize.
        if page_count > MAX_PLAN_PAGES {
            return PagePlan::default();
        }
        PagePlan {
            entries: (0..page_count).map(PageEntry::source).collect(),
        }
    }

    /// Extract a subset (in the given order) — the plan form
    /// of "save these pages as a new document".
    pub fn extract(pages: &[usize]) -> PagePlan {
        if pages.len() > MAX_PLAN_PAGES {
            return PagePlan::default();
        }
        PagePlan {
            entries: pages.iter().map(|p| PageEntry::source(*p)).collect(),
        }
    }

    pub fn is_identity(&self, page_count: usize) -> bool {
        self.entries.len() == page_count
            && self
                .entries
                .iter()
                .enumerate()
                .all(|(i, e)| *e == PageEntry::source(i))
    }

    pub fn validate(&self, page_count: usize) -> Result<()> {
        if self.entries.is_empty() {
            return err("page plan is empty: a document needs at least one page");
        }
        if self.entries.len() > MAX_PLAN_PAGES {
            return err(format!(
                "page plan has {} entries, over the {MAX_PLAN_PAGES} cap",
                self.entries.len()
            ));
        }
        for entry in &self.entries {
            match *entry {
                PageEntry::Source { page, rotate_delta } => {
                    if page >= page_count {
                        return err(format!(
                            "page {} is out of range (document has {page_count} pages)",
                            page.saturating_add(1)
                        ));
                    }
                    if rotate_delta % 90 != 0 {
                        return err(format!(
                            "rotation {rotate_delta} is not a multiple of 90 degrees"
                        ));
                    }
                }
                PageEntry::Blank {
                    width,
                    height,
                    rotate,
                } => {
                    if !width.is_finite()
                        || !height.is_finite()
                        || !(36.0..=14400.0).contains(&width)
                        || !(36.0..=14400.0).contains(&height)
                    {
                        return err(format!(
                            "blank page size {width}x{height}pt is outside 36..=14400pt"
                        ));
                    }
                    if rotate % 90 != 0 {
                        return err(format!("rotation {rotate} is not a multiple of 90 degrees"));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn summary(&self, page_count: usize) -> PlanSummary {
        // Set of kept pages, not a bool per page: a forged
        // page_count must not force a giant allocation.
        let mut seen = std::collections::HashSet::new();
        let mut s = PlanSummary {
            output_pages: self.entries.len(),
            ..PlanSummary::default()
        };
        for entry in &self.entries {
            match *entry {
                PageEntry::Source { page, .. } => {
                    if page < page_count {
                        if seen.contains(&page) {
                            s.duplicates += 1;
                        } else {
                            seen.insert(page);
                            s.kept += 1;
                        }
                    }
                }
                PageEntry::Blank { .. } => s.blanks += 1,
            }
            if entry.rotation() != 0 {
                s.rotated += 1;
            }
        }
        s.removed = page_count.saturating_sub(s.kept);
        s
    }

    // -- GUI/agent editing operations (index = plan position) --

    pub fn move_entry(&mut self, index: usize, delta: isize) -> Option<usize> {
        if index >= self.entries.len() {
            return None;
        }
        // i128: index + isize::MAX must not overflow.
        let target = index as i128 + delta as i128;
        if target < 0 || target >= self.entries.len() as i128 {
            return None;
        }
        let target = target as usize;
        let entry = self.entries.remove(index);
        self.entries.insert(target, entry);
        Some(target)
    }

    pub fn rotate_entry(&mut self, index: usize, delta: i32) -> bool {
        // A non-right-angle delta would make the plan invalid
        // at organize time; refuse it here instead of
        // reporting success. i64 math: current + i32::MAX
        // must not overflow.
        if delta % 90 != 0 {
            return false;
        }
        let rotate = |current: i32| {
            let sum = current as i64 + delta as i64;
            (((sum % 360) + 360) % 360) as i32
        };
        match self.entries.get_mut(index) {
            Some(PageEntry::Source { rotate_delta, .. }) => {
                *rotate_delta = rotate(*rotate_delta);
                true
            }
            Some(PageEntry::Blank { rotate: r, .. }) => {
                *r = rotate(*r);
                true
            }
            None => false,
        }
    }

    pub fn duplicate_entry(&mut self, index: usize) -> Option<usize> {
        let entry = *self.entries.get(index)?;
        if self.entries.len() >= MAX_PLAN_PAGES {
            return None;
        }
        self.entries.insert(index + 1, entry);
        Some(index + 1)
    }

    /// Remove one entry; refuses to remove the last page.
    pub fn remove_entry(&mut self, index: usize) -> bool {
        if self.entries.len() <= 1 || index >= self.entries.len() {
            return false;
        }
        self.entries.remove(index);
        true
    }

    pub fn insert_blank_after(&mut self, index: usize, width: f32, height: f32) -> Option<usize> {
        // Same size rule validate() enforces, checked here so
        // success never means "plan is now invalid".
        if index >= self.entries.len()
            || self.entries.len() >= MAX_PLAN_PAGES
            || !width.is_finite()
            || !height.is_finite()
            || !(36.0..=14400.0).contains(&width)
            || !(36.0..=14400.0).contains(&height)
        {
            return None;
        }
        self.entries
            .insert(index + 1, PageEntry::blank(width, height));
        Some(index + 1)
    }

    /// Remap an annotation sidecar store onto the organized
    /// document: annotations on kept pages follow them (one
    /// copy per plan occurrence, fresh ids), annotations on
    /// removed pages are dropped and counted. Returns
    /// (remapped store, dropped count).
    pub fn remap_annotations(&self, store: &AnnotationStore) -> (AnnotationStore, usize) {
        if self.entries.len() > MAX_PLAN_PAGES {
            // Invalid plan: nothing remaps, everything counts
            // dropped, and the entry flood is not walked.
            return (AnnotationStore::new(), store.items.len());
        }
        // Group kept-page annotations once and stop producing
        // copies at the store cap: a plan repeating one page
        // 100x over a full store would otherwise clone 100x
        // the cap (with full annotation text) before
        // `from_items` truncated it. Dropped still counts
        // every would-be copy past the cap, plus annotations
        // on removed pages (once each).
        let kept: std::collections::HashSet<usize> = self
            .entries
            .iter()
            .filter_map(|e| match e {
                PageEntry::Source { page, .. } => Some(*page),
                PageEntry::Blank { .. } => None,
            })
            .collect();
        let mut by_page: std::collections::HashMap<usize, Vec<&crate::annotations::Annotation>> =
            std::collections::HashMap::new();
        let mut dropped = 0usize;
        for ann in &store.items {
            if kept.contains(&ann.page) {
                by_page.entry(ann.page).or_default().push(ann);
            } else {
                dropped += 1;
            }
        }
        let cap = crate::annotations::MAX_ANNOTATIONS;
        let mut items = Vec::new();
        let mut would_be = 0usize;
        let mut next_id = 1u64;
        for (new_page, entry) in self.entries.iter().enumerate() {
            let PageEntry::Source { page, .. } = *entry else {
                continue;
            };
            let Some(anns) = by_page.get(&page) else {
                continue;
            };
            would_be = would_be.saturating_add(anns.len());
            for ann in anns {
                if items.len() >= cap {
                    break;
                }
                let mut copy = (*ann).clone();
                copy.id = next_id;
                next_id += 1;
                copy.page = new_page;
                items.push(copy);
            }
        }
        let produced = items.len();
        let remapped = AnnotationStore::from_items(items);
        dropped += would_be - remapped.items.len().min(produced);
        (remapped, dropped)
    }
}

/// Result of [`organize_pages`]: new bytes plus honest warnings
/// about what the copy does not preserve.
#[derive(Clone, Debug)]
pub struct OrganizeOutcome {
    pub bytes: Vec<u8>,
    pub warnings: Vec<String>,
    pub summary: PlanSummary,
}

// ------------------------------------------------- dict entry surgery
//
// Top-level `<< /Key value ... >>` entry spans. Values may be
// nested dicts/arrays, literal/hex strings (which may contain
// `>>`/`]` bytes), names, numbers, booleans, null, or indirect
// references (`12 0 R`). This is the piece bake's ad-hoc
// /Annots stripper could not generalize; it is unit-tested
// against hostile shapes below.

/// Byte spans of each top-level entry: (key, entry_start,
/// entry_end) where the span covers `/Key value`.
/// Deepest dict/array nesting accepted in dict surgery.
/// Real page/catalog dicts nest a handful deep; unbounded
/// recursion on a planted `<< /A << /A << ...` dict is a
/// stack-overflow abort, not an error.
const MAX_DICT_DEPTH: usize = 64;

fn dict_entries(dict: &str) -> Result<Vec<(String, usize, usize)>> {
    dict_entries_depth(dict, 0)
}

fn dict_entries_depth(dict: &str, depth: usize) -> Result<Vec<(String, usize, usize)>> {
    if depth > MAX_DICT_DEPTH {
        return err("dictionary nesting too deep");
    }
    let bytes = dict.as_bytes();
    let mut i = skip_ws_comments(bytes, 0);
    if !dict[i..].starts_with("<<") {
        return err("dictionary does not start with <<");
    }
    i += 2;
    let mut out = Vec::new();
    loop {
        i = skip_ws_comments(bytes, i);
        if i >= bytes.len() {
            return err("unterminated dictionary");
        }
        if dict[i..].starts_with(">>") {
            return Ok(out);
        }
        if bytes[i] != b'/' {
            return err(format!("expected /Key in dictionary at byte {i}"));
        }
        let start = i;
        i += 1;
        let key_start = i;
        while i < bytes.len() && !is_delimiter(bytes[i]) {
            i += 1;
        }
        // Keys compare unescaped: /K#69ds is /Kids.
        let key = crate::scan::unescape_name(&dict[key_start..i]);
        i = skip_ws_comments(bytes, i);
        let value_end = value_span_depth(dict, i, depth)?;
        out.push((key, start, value_end));
        i = value_end;
    }
}

fn is_delimiter(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t'
            | b'\r'
            | b'\n'
            | 0
            | 12
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
    )
}

fn skip_ws_comments(bytes: &[u8], mut i: usize) -> usize {
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | 0 | 12) {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'%' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        return i;
    }
}

/// End byte (exclusive) of the PDF value starting at `i`.
fn value_span_depth(dict: &str, i: usize, depth: usize) -> Result<usize> {
    if depth > MAX_DICT_DEPTH {
        return err("dictionary nesting too deep");
    }
    let bytes = dict.as_bytes();
    if i >= bytes.len() {
        return err("missing dictionary value");
    }
    match bytes[i] {
        b'<' if dict[i..].starts_with("<<") => {
            // Nested dict: walk its entries recursively.
            let entries = dict_entries_depth(&dict[i..], depth + 1)?;
            let mut end = entries.last().map(|(_, _, e)| i + e).unwrap_or(i + 2);
            end = skip_ws_comments(bytes, end);
            if dict[end..].starts_with(">>") {
                Ok(end + 2)
            } else {
                err("unterminated nested dictionary")
            }
        }
        b'<' => {
            // Hex string.
            match dict[i..].find('>') {
                Some(at) => Ok(i + at + 1),
                None => err("unterminated hex string"),
            }
        }
        b'(' => {
            // Literal string with escapes and balanced parens.
            let mut depth = 1usize;
            let mut j = i + 1;
            while j < bytes.len() {
                match bytes[j] {
                    b'\\' => j += 2,
                    b'(' => {
                        depth += 1;
                        j += 1;
                    }
                    b')' => {
                        depth -= 1;
                        j += 1;
                        if depth == 0 {
                            return Ok(j);
                        }
                    }
                    _ => j += 1,
                }
            }
            err("unterminated literal string")
        }
        b'[' => {
            let mut j = i + 1;
            loop {
                j = skip_ws_comments(bytes, j);
                if j >= bytes.len() {
                    return err("unterminated array");
                }
                if bytes[j] == b']' {
                    return Ok(j + 1);
                }
                j = value_span_depth(dict, j, depth + 1)?;
            }
        }
        b'/' => {
            let mut j = i + 1;
            while j < bytes.len() && !is_delimiter(bytes[j]) {
                j += 1;
            }
            Ok(j)
        }
        _ => {
            // Number / keyword, possibly an indirect reference
            // `num gen R`: three tokens when the third is R.
            let first_end = token_end(bytes, i);
            let second_start = skip_ws_comments(bytes, first_end);
            if second_start < bytes.len() && (bytes[second_start].is_ascii_digit()) {
                let second_end = token_end(bytes, second_start);
                let third_start = skip_ws_comments(bytes, second_end);
                if third_start < bytes.len()
                    && bytes[third_start] == b'R'
                    && (third_start + 1 >= bytes.len() || is_delimiter(bytes[third_start + 1]))
                    && dict[i..first_end].chars().all(|c| c.is_ascii_digit())
                {
                    return Ok(third_start + 1);
                }
            }
            Ok(first_end)
        }
    }
}

fn token_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !is_delimiter(bytes[i]) {
        i += 1;
    }
    i
}

/// Top-level value text for `key`, if present.
pub(crate) fn dict_value(dict: &str, key: &str) -> Option<String> {
    let entries = dict_entries(dict).ok()?;
    let (_, start, end) = entries.iter().find(|(k, _, _)| k == key)?;
    let entry = &dict[*start..*end];
    // Skip the actual name token: an escaped spelling is
    // longer than the plain key.
    let token_end = entry[1..]
        .find(|c: char| c.is_whitespace() || matches!(c, '/' | '<' | '>' | '[' | ']' | '(' | ')'))
        .map(|at| at + 1)
        .unwrap_or(entry.len());
    Some(entry[token_end..].trim().to_string())
}

/// Rebuild `dict` with `key` set to `value` (replacing any
/// existing top-level entry, else appending). Other entries
/// keep their exact original text.
pub(crate) fn dict_set(dict: &str, key: &str, value: &str) -> Result<String> {
    let entries = dict_entries(dict)?;
    let mut parts: Vec<String> = Vec::new();
    let mut replaced = false;
    for (k, start, end) in &entries {
        if k == key {
            if !replaced {
                parts.push(format!("/{key} {value}"));
                replaced = true;
            }
            // Duplicate keys: later ones are dropped so the
            // written dict is unambiguous.
        } else {
            parts.push(dict[*start..*end].to_string());
        }
    }
    if !replaced {
        parts.push(format!("/{key} {value}"));
    }
    Ok(format!("<< {} >>", parts.join(" ")))
}

/// Rebuild `dict` without `key`; returns (new dict, was present).
pub(crate) fn dict_remove(dict: &str, key: &str) -> Result<(String, bool)> {
    let entries = dict_entries(dict)?;
    let mut parts: Vec<String> = Vec::new();
    let mut present = false;
    for (k, start, end) in &entries {
        if k == key {
            present = true;
        } else {
            parts.push(dict[*start..*end].to_string());
        }
    }
    Ok((format!("<< {} >>", parts.join(" ")), present))
}

// ------------------------------------------------------------ organize

/// Inherited page attribute: nearest definition walking the
/// `/Parent` chain from the page itself upward.
fn inherited_value(page_obj: u32, objects: &BTreeMap<u32, String>, key: &str) -> Option<String> {
    let mut current = Some(page_obj);
    let mut hops = 0;
    while let Some(num) = current {
        hops += 1;
        if hops > 64 {
            return None;
        }
        let dict = objects.get(&num)?;
        if let Some(v) = dict_value(dict, key) {
            return Some(v);
        }
        current = dict_ref(dict, "Parent");
    }
    None
}

fn fmt_pt(v: f32) -> String {
    if v == v.trunc() {
        format!("{}", v as i64)
    } else {
        format!("{v:.2}")
    }
}

/// Write the organized document as an incremental update.
/// See module docs for refusals and warnings. An identity
/// plan returns the input bytes unchanged (no fake update).
pub fn organize_pages(data: &[u8], plan: &PagePlan) -> Result<OrganizeOutcome> {
    if !data.starts_with(b"%PDF-") {
        return err("not a PDF file");
    }
    if trailer_value(data, "Encrypt").is_some() {
        return err("encrypted PDF: refusing to reorganize (decryption is read-only)");
    }
    let scanned = scan(data);
    if scanned.page_objects.is_empty() {
        return err("no page objects found — cannot organize pages");
    }
    if let Some(error) = &scanned.error {
        return err(format!(
            "document scan is incomplete ({error}); refusing to reorganize"
        ));
    }
    let page_count = scanned.page_objects.len();
    plan.validate(page_count)?;
    let summary = plan.summary(page_count);
    if plan.is_identity(page_count) {
        return Ok(OrganizeOutcome {
            bytes: data.to_vec(),
            warnings: vec!["plan is unchanged; no copy written".into()],
            summary,
        });
    }
    let objects = parse_objects(data);
    // Signed documents: a signature dictionary anywhere in the
    // object map refuses the whole operation (see module docs).
    for dict in objects.values() {
        // Name tokens, not substrings (escaped spellings count,
        // string mentions do not).
        if crate::scan::has_name_token(dict, "ByteRange")
            && crate::scan::has_name_token(dict, "Sig")
        {
            return err("signed PDF: reorganizing would invalidate the signature; refusing");
        }
    }
    let prev_xref: u64 =
        prev_xref(data).ok_or_else(|| PageError("no usable startxref found".into()))?;
    let root = trailer_value(data, "Root")
        .and_then(|v| parse_ref(&v))
        .ok_or_else(|| PageError("no /Root in trailer".into()))?;
    let catalog = objects
        .get(&root)
        .ok_or_else(|| PageError(format!("catalog object {root} not visible")))?
        .clone();
    let size: u32 = trailer_value(data, "Size")
        .and_then(|v| v.split_whitespace().next().and_then(|n| n.parse().ok()))
        .unwrap_or_else(|| objects.keys().max().copied().unwrap_or(0).saturating_add(1));
    let mut next_obj = size.max(objects.keys().max().copied().unwrap_or(0).saturating_add(1));
    // A trailer claiming /Size near u32::MAX would make the
    // incremental writer wrap and reuse existing object
    // numbers, forging replacements for unrelated objects.
    if next_obj > u32::MAX - 1_000_000 {
        return err("object-number space exhausted; refusing to append");
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut out = data.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut written: Vec<(u32, usize)> = Vec::new();
    let mut write_obj = |out: &mut Vec<u8>, num: u32, body: &str| {
        written.push((num, out.len()));
        out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        // Dict text from object_set is latin-1; write it back
        // byte-for-byte instead of UTF-8-expanding high bytes.
        out.extend_from_slice(&crate::scan::latin1_bytes(body));
        out.extend_from_slice(b"\nendobj\n");
    };

    // New flat Pages root; its number is allocated first so
    // page dicts can point /Parent at it.
    let pages_root = next_obj;
    next_obj += 1;

    let mut kids: Vec<u32> = Vec::with_capacity(plan.entries.len());
    let mut seen_source: Vec<bool> = vec![false; page_count];
    for entry in &plan.entries {
        match *entry {
            PageEntry::Blank {
                width,
                height,
                rotate,
            } => {
                let num = next_obj;
                next_obj += 1;
                let rot = normalize_rotation(rotate);
                let rot_part = if rot == 0 {
                    String::new()
                } else {
                    format!(" /Rotate {rot}")
                };
                write_obj(
                    &mut out,
                    num,
                    &format!(
                        "<< /Type /Page /Parent {pages_root} 0 R /MediaBox [0 0 {} {}]{rot_part} >>",
                        fmt_pt(width),
                        fmt_pt(height)
                    ),
                );
                kids.push(num);
            }
            PageEntry::Source { page, rotate_delta } => {
                let page_obj = scanned.page_objects[page];
                let dict = objects
                    .get(&page_obj)
                    .ok_or_else(|| PageError(format!("page object {page_obj} not visible")))?
                    .clone();
                // Materialize inherited attributes before the
                // page leaves its old /Pages ancestors.
                let mut new_dict = dict.clone();
                for key in ["MediaBox", "CropBox", "Resources"] {
                    if dict_value(&new_dict, key).is_none() {
                        if let Some(v) = inherited_value(page_obj, &objects, key) {
                            new_dict = dict_set(&new_dict, key, &v)?;
                        }
                    }
                }
                if dict_value(&new_dict, "MediaBox").is_none() {
                    // No box anywhere: US Letter fallback, named.
                    new_dict = dict_set(&new_dict, "MediaBox", "[0 0 612 792]")?;
                    warnings.push(format!(
                        "page {} had no /MediaBox anywhere; wrote US Letter",
                        page + 1
                    ));
                }
                let base_rotate = inherited_value(page_obj, &objects, "Rotate")
                    .and_then(|v| v.trim().parse::<i32>().ok())
                    .unwrap_or(0);
                // i64 math: a hostile /Rotate near i32::MAX
                // plus a delta overflowed i32 (panic/wrap).
                let rot = normalize_rotation(
                    (base_rotate as i64 + rotate_delta as i64).rem_euclid(360) as i32,
                );
                new_dict = dict_set(&new_dict, "Parent", &format!("{pages_root} 0 R"))?;
                new_dict = if rot == 0 {
                    dict_remove(&new_dict, "Rotate")?.0
                } else {
                    dict_set(&new_dict, "Rotate", &rot.to_string())?
                };
                if seen_source[page] {
                    // Duplicate: clone as a fresh object sharing
                    // contents/resources/annotations refs.
                    let num = next_obj;
                    next_obj += 1;
                    write_obj(&mut out, num, &new_dict);
                    kids.push(num);
                } else {
                    seen_source[page] = true;
                    write_obj(&mut out, page_obj, &new_dict);
                    kids.push(page_obj);
                }
            }
        }
    }

    let kids_text = kids
        .iter()
        .map(|n| format!("{n} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");
    write_obj(
        &mut out,
        pages_root,
        &format!(
            "<< /Type /Pages /Kids [{kids_text}] /Count {} >>",
            kids.len()
        ),
    );

    // Catalog: point at the new root; drop index-keyed labels.
    let mut new_catalog = dict_set(&catalog, "Pages", &format!("{pages_root} 0 R"))?;
    let (stripped, had_labels) = dict_remove(&new_catalog, "PageLabels")?;
    if had_labels {
        new_catalog = stripped;
        warnings.push(
            "page labels (/PageLabels) dropped: label ranges are index-keyed and would lie after reorganizing"
                .into(),
        );
    }
    write_obj(&mut out, root, &new_catalog);

    if summary.removed > 0 {
        warnings.push(format!(
            "{} page(s) removed: outline entries, named destinations, links and form widgets that pointed at them no longer resolve",
            summary.removed
        ));
    }
    if summary.duplicates > 0 {
        warnings.push("duplicated pages share annotation objects with their source page".into());
    }

    // Xref section: contiguous runs (same writer shape as bake).
    written.sort_by_key(|(n, _)| *n);
    // A page object written once is fine; duplicates are new
    // numbers, so no number is written twice.
    let xref_at = out.len();
    let mut xref = String::from("xref\n");
    let mut i = 0;
    while i < written.len() {
        let start = written[i].0;
        let mut j = i;
        while j + 1 < written.len() && written[j + 1].0 == written[j].0 + 1 {
            j += 1;
        }
        xref.push_str(&format!("{} {}\n", start, j - i + 1));
        for (_, offset) in &written[i..=j] {
            xref.push_str(&format!("{offset:010} 00000 n \n"));
        }
        i = j + 1;
    }
    let new_size = next_obj.max(size);
    xref.push_str(&format!(
        "trailer\n<< /Size {new_size} /Root {root} 0 R /Prev {prev_xref}{} >>\nstartxref\n{xref_at}\n%%EOF\n",
        trailer_carry_forward(data)
    ));
    out.extend_from_slice(xref.as_bytes());
    Ok(OrganizeOutcome {
        bytes: out,
        warnings,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::{compressed_sample_pdf, links_sample_pdf, sample_pdf};
    use crate::Document;

    fn texts(bytes: &[u8]) -> Vec<String> {
        scan(bytes).page_texts
    }

    #[test]
    fn dict_surgery_handles_nested_and_hostile_values() {
        let dict = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
                    /Resources << /Font << /F1 7 0 R >> /Note (a >> b [c]) >> \
                    /Annots [13 0 R] /Title <FEFF0041> /Rotate 90 >>";
        assert_eq!(dict_value(dict, "Parent").as_deref(), Some("2 0 R"));
        assert_eq!(
            dict_value(dict, "MediaBox").as_deref(),
            Some("[0 0 612 792]")
        );
        assert!(dict_value(dict, "Resources")
            .unwrap()
            .contains("(a >> b [c])"));
        assert_eq!(dict_value(dict, "Rotate").as_deref(), Some("90"));
        let set = dict_set(dict, "Rotate", "180").unwrap();
        assert_eq!(dict_value(&set, "Rotate").as_deref(), Some("180"));
        assert!(set.contains("(a >> b [c])"), "string preserved: {set}");
        let set = dict_set(&set, "Parent", "99 0 R").unwrap();
        assert_eq!(dict_value(&set, "Parent").as_deref(), Some("99 0 R"));
        let (removed, present) = dict_remove(&set, "Annots").unwrap();
        assert!(present);
        assert_eq!(dict_value(&removed, "Annots"), None);
        let (_, present) = dict_remove(&removed, "Annots").unwrap();
        assert!(!present);
        // Name values and keywords do not swallow following keys.
        let d2 = "<< /Type /Catalog /NeedAppearances true /Pages 2 0 R >>";
        assert_eq!(dict_value(d2, "Type").as_deref(), Some("/Catalog"));
        assert_eq!(dict_value(d2, "NeedAppearances").as_deref(), Some("true"));
        // Two numbers that are not a reference stay one value
        // only when followed by R; a bare pair is not valid
        // dict syntax and the parser must not panic on it.
        assert!(dict_entries("<< /A 1 2 >>").is_err());
        assert!(dict_entries("not a dict").is_err());
        assert!(dict_entries("<< /A (unterminated >>").is_err());
    }

    #[test]
    fn plan_editing_operations() {
        let mut plan = PagePlan::identity(3);
        assert!(plan.is_identity(3));
        assert_eq!(plan.move_entry(2, -2), Some(0));
        assert_eq!(plan.move_entry(0, -1), None);
        assert!(plan.rotate_entry(0, 90));
        assert!(plan.rotate_entry(0, 90));
        assert_eq!(plan.entries[0].rotation(), 180);
        assert_eq!(plan.duplicate_entry(1), Some(2));
        assert_eq!(plan.insert_blank_after(0, 612.0, 792.0), Some(1));
        assert!(plan.remove_entry(1));
        let s = plan.summary(3);
        assert_eq!(s.output_pages, 4);
        assert_eq!(s.duplicates, 1);
        assert_eq!(s.rotated, 1);
        // Last page cannot be removed.
        let mut one = PagePlan::extract(&[0]);
        assert!(!one.remove_entry(0));
        // Validation refusals.
        assert!(PagePlan::default().validate(3).is_err());
        assert!(PagePlan::extract(&[3]).validate(3).is_err());
        let mut bad = PagePlan::identity(1);
        bad.entries[0] = PageEntry::Source {
            page: 0,
            rotate_delta: 45,
        };
        assert!(bad.validate(1).is_err());
        assert!(PagePlan {
            entries: vec![PageEntry::blank(1.0, 792.0)]
        }
        .validate(1)
        .is_err());
    }

    #[test]
    fn reorder_delete_rotate_blank_duplicate_round_trip() {
        let pdf = sample_pdf();
        let before = texts(&pdf);
        assert_eq!(before.len(), 3);
        // Output: page 3, blank, page 1 rotated 90, page 1 again.
        let plan = PagePlan {
            entries: vec![
                PageEntry::source(2),
                PageEntry::blank(595.0, 842.0),
                PageEntry::Source {
                    page: 0,
                    rotate_delta: 90,
                },
                PageEntry::source(0),
            ],
        };
        let out = organize_pages(&pdf, &plan).unwrap();
        assert!(out.bytes.starts_with(&pdf), "incremental prefix");
        assert_eq!(out.summary.output_pages, 4);
        assert_eq!(out.summary.removed, 1);
        assert_eq!(out.summary.duplicates, 1);
        assert_eq!(out.summary.blanks, 1);
        assert!(out.warnings.iter().any(|w| w.contains("removed")));
        let after = texts(&out.bytes);
        assert_eq!(after.len(), 4, "{after:?}");
        assert_eq!(after[0], before[2]);
        assert!(after[1].trim().is_empty(), "blank page: {:?}", after[1]);
        assert_eq!(after[2], before[0]);
        assert_eq!(after[3], before[0], "duplicate shares contents");
        // Opens in the render engine with the planned geometry:
        // blank is A4, rotated page reports swapped size.
        let doc = Document::open_bytes(&out.bytes).unwrap();
        assert_eq!(doc.page_count(), 4);
        assert_eq!(doc.page_size(1), Some((595.0, 842.0)));
        let (w, h) = doc.page_size(2).unwrap();
        assert!(w > h, "rotated page is landscape: {w}x{h}");
        let (w, h) = doc.page_size(3).unwrap();
        assert!(h > w, "unrotated duplicate stays portrait");
        // Organizing the organized copy again works (chained
        // incremental updates).
        let again = organize_pages(&out.bytes, &PagePlan::extract(&[3, 0])).unwrap();
        assert_eq!(
            texts(&again.bytes),
            vec![before[0].clone(), before[2].clone()]
        );
    }

    #[test]
    fn identity_is_a_no_op_and_extract_keeps_subset() {
        let pdf = sample_pdf();
        let out = organize_pages(&pdf, &PagePlan::identity(3)).unwrap();
        assert_eq!(out.bytes, pdf);
        let before = texts(&pdf);
        let out = organize_pages(&pdf, &PagePlan::extract(&[1])).unwrap();
        assert_eq!(texts(&out.bytes), vec![before[1].clone()]);
        assert_eq!(out.summary.removed, 2);
    }

    #[test]
    fn page_labels_dropped_with_warning() {
        let pdf = links_sample_pdf();
        assert!(!scan(&pdf).page_label_ranges.is_empty());
        let out = organize_pages(&pdf, &PagePlan::extract(&[2, 1, 0])).unwrap();
        assert!(scan(&out.bytes).page_label_ranges.is_empty());
        assert!(out.warnings.iter().any(|w| w.contains("PageLabels")));
        // Links still scan (targets may dangle, never crash).
        let _ = scan(&out.bytes).links.len();
    }

    #[test]
    fn object_stream_document_organizes() {
        let pdf = compressed_sample_pdf();
        let before = texts(&pdf);
        assert_eq!(before.len(), 2);
        let out = organize_pages(&pdf, &PagePlan::extract(&[1, 0])).unwrap();
        assert!(out.bytes.starts_with(&pdf));
        assert_eq!(
            texts(&out.bytes),
            vec![before[1].clone(), before[0].clone()]
        );
        let doc = Document::open_bytes(&out.bytes).unwrap();
        assert_eq!(doc.page_count(), 2);
    }

    /// Minimal PDF builder (same shape as forms tests) for a
    /// nested page tree with inherited box/resources/rotation.
    fn make_pdf(objects: &[&str]) -> Vec<u8> {
        let mut pdf = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
        }
        let xref = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
        );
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

    #[test]
    fn inherited_attributes_materialize_on_flatten() {
        // MediaBox/Resources/Rotate live on the intermediate
        // /Pages node only; pages carry none of them.
        let content = "BT /F1 24 Tf 72 700 Td (Inherited page) Tj ET";
        let pdf = make_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Pages /Parent 2 0 R /Kids [4 0 R] /Count 1 \
             /MediaBox [0 0 300 400] /Rotate 90 \
             /Resources << /Font << /F1 6 0 R >> >> >>",
            "<< /Type /Page /Parent 3 0 R /Contents 5 0 R >>",
            &format!(
                "<< /Length {} >>\nstream\n{content}\nendstream",
                content.len()
            ),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        ]);
        // Rotate the single page by -90: effective 90-90=0, and
        // the inherited box/resources must survive flattening.
        let plan = PagePlan {
            entries: vec![PageEntry::Source {
                page: 0,
                rotate_delta: -90,
            }],
        };
        let out = organize_pages(&pdf, &plan).unwrap();
        let doc = Document::open_bytes(&out.bytes).unwrap();
        assert_eq!(doc.page_count(), 1);
        assert_eq!(doc.page_size(0), Some((300.0, 400.0)));
        assert!(doc.page_text(0).contains("Inherited page"));
    }

    #[test]
    fn refusals_are_loud() {
        assert!(organize_pages(b"not a pdf", &PagePlan::identity(1)).is_err());
        let pdf = sample_pdf();
        assert!(organize_pages(&pdf, &PagePlan::default()).is_err());
        assert!(organize_pages(&pdf, &PagePlan::extract(&[9])).is_err());
        // Encrypted trailer refuses.
        let text = String::from_utf8_lossy(&pdf).into_owned();
        let at = text.rfind("/Root").unwrap();
        let mut encrypted = pdf[..at].to_vec();
        encrypted.extend_from_slice(b"/Encrypt 99 0 R ");
        encrypted.extend_from_slice(&pdf[at..]);
        let e = organize_pages(&encrypted, &PagePlan::extract(&[0])).unwrap_err();
        assert!(e.0.contains("encrypted"), "{e}");
        // Signed document refuses.
        let signed = make_pdf(&[
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [4 0 R] >>",
            "<< /Type /Annot /Subtype /Widget /FT /Sig /T (sig) /V 5 0 R >>",
            "<< /Type /Sig /Filter /Adobe.PPKLite /ByteRange [0 100 200 300] /Contents <00> >>",
        ]);
        let e = organize_pages(
            &signed,
            &PagePlan {
                entries: vec![PageEntry::blank(612.0, 792.0), PageEntry::source(0)],
            },
        )
        .unwrap_err();
        assert!(e.0.contains("signed"), "{e}");
    }

    #[test]
    fn annotation_remap_follows_pages_and_counts_drops() {
        let mut store = AnnotationStore::new();
        store.add_note(0, (10.0, 10.0), "on one".into(), 1);
        store.add_note(1, (10.0, 10.0), "on two".into(), 2);
        store.add_note(2, (10.0, 10.0), "on three".into(), 3);
        // Output: page 3, blank, page 1, page 1 again.
        let plan = PagePlan {
            entries: vec![
                PageEntry::source(2),
                PageEntry::blank(612.0, 792.0),
                PageEntry::source(0),
                PageEntry::source(0),
            ],
        };
        let (remapped, dropped) = plan.remap_annotations(&store);
        assert_eq!(dropped, 1, "page 2 note dropped");
        let pages: Vec<usize> = remapped.items.iter().map(|a| a.page).collect();
        assert_eq!(pages, vec![0, 2, 3]);
        let ids: Vec<u64> = remapped.items.iter().map(|a| a.id).collect();
        assert_eq!(ids, vec![1, 2, 3], "fresh unique ids");
        assert_eq!(remapped.items[0].label(), "on three");
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_dict_nesting_depth_is_refused_not_stack_overflow() {
        // Hostile nested dicts/arrays recurse in value_span:
        // past a sane depth this must be an error, never a
        // stack-overflow abort on a planted page dict.
        let mut dict = String::from("<< /A ");
        for _ in 0..100_000 {
            dict.push_str("<< /A ");
        }
        dict.push('1');
        for _ in 0..100_001 {
            dict.push_str(" >>");
        }
        assert!(dict_entries(&dict).is_err(), "deep dict accepted");
        let mut arr = String::from("<< /A ");
        for _ in 0..100_000 {
            arr.push('[');
        }
        arr.push('1');
        for _ in 0..100_000 {
            arr.push(']');
        }
        arr.push_str(" >>");
        assert!(dict_entries(&arr).is_err(), "deep array accepted");
        // Ordinary nesting still parses.
        assert!(dict_entries("<< /A << /B [1 [2 [3]]] >> >>").is_ok());
    }

    #[test]
    fn proof13_remap_annotations_cap_production_and_count_drops() {
        // Every plan entry repeats page 0, which carries a
        // full store: would-be copies are 100x the store cap.
        // Production must stop at the cap while the dropped
        // count still names every lost copy.
        let mut store = AnnotationStore::new();
        for i in 0..crate::annotations::MAX_ANNOTATIONS {
            store.add_note(0, (0.0, 0.0), format!("n{i}"), i as u64);
        }
        assert_eq!(store.items.len(), crate::annotations::MAX_ANNOTATIONS);
        let plan = PagePlan::extract(&vec![0usize; 100]);
        let (remapped, dropped) = plan.remap_annotations(&store);
        assert_eq!(remapped.items.len(), crate::annotations::MAX_ANNOTATIONS);
        assert_eq!(
            dropped,
            100 * crate::annotations::MAX_ANNOTATIONS - crate::annotations::MAX_ANNOTATIONS
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    #[test]
    fn proof15_plan_editing_rejects_invalid_and_never_overflows() {
        let mut plan = PagePlan::identity(3);
        assert_eq!(plan.move_entry(0, isize::MAX), None);
        assert_eq!(plan.move_entry(2, isize::MIN), None);
        assert!(
            !plan.rotate_entry(0, 45),
            "non-right-angle rotation accepted"
        );
        assert!(!plan.rotate_entry(0, i32::MAX));
        assert!(plan.rotate_entry(0, 90));
        assert_eq!(plan.insert_blank_after(0, f32::NAN, 100.0), None);
        assert_eq!(plan.insert_blank_after(0, 10.0, 100.0), None);
        assert!(plan.validate(3).is_ok(), "{:?}", plan.validate(3));
        // Out-of-range page at usize::MAX: error, not overflow.
        let plan = PagePlan {
            entries: vec![PageEntry::source(usize::MAX)],
        };
        assert!(plan.validate(3).is_err());
        // Identity/extract past the cap yield an invalid plan,
        // not a silently truncated valid one.
        assert!(PagePlan::identity(MAX_PLAN_PAGES + 1)
            .validate(MAX_PLAN_PAGES + 1)
            .is_err());
        let many: Vec<usize> = (0..MAX_PLAN_PAGES + 1).collect();
        assert!(PagePlan::extract(&many)
            .validate(MAX_PLAN_PAGES + 1)
            .is_err());
        // Summary over a forged huge page count allocates nothing.
        let plan = PagePlan::identity(2);
        let s = plan.summary(usize::MAX);
        assert_eq!(s.kept, 2);
        assert_eq!(s.removed, usize::MAX - 2);
    }
}
