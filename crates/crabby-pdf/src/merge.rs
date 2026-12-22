//! Multi-document merge and split.
//!
//! [`crate::pages`] reorganizes one document; this module is
//! the other half of everyday page work: combine several PDFs
//! into one (whole documents or selected pages of each, in
//! order) and split one PDF into several by page-range groups
//! (`"1-3, 5, 8-10"` style, one output per comma group or one
//! output per page).
//!
//! Merge writes a brand-new file (not an incremental update):
//! every indirect object of every source is copied with a
//! fresh object number, indirect references outside stream
//! bodies and literal/hex strings are rewritten through the
//! per-document renumbering map, inherited page attributes
//! (`/MediaBox`, `/CropBox`, `/Resources`, `/Rotate`) are
//! materialized onto each page, and a new flat `/Pages` root
//! plus catalog are emitted with a plain xref table. Stream
//! bytes are copied verbatim, so compressed content, images
//! and embedded fonts survive byte-for-byte.
//!
//! Honest scope, refused loudly rather than guessed:
//! - encrypted sources (`/Encrypt`): decryption is read-only;
//! - signed sources (`/Sig` + `/ByteRange`): merging would
//!   invalidate the signature;
//! - sources whose needed objects live only inside object
//!   streams (no plain `n g obj` body to copy): named, refused;
//! - incomplete scans, empty selections, out-of-range pages,
//!   and totals over the caps below.
//!
//! Known limits (returned as warnings): outlines, named
//! destinations, `/PageLabels`, form field trees and layer
//! (`/OCProperties`) configuration from source catalogs are
//! not carried into the merged catalog; link/annotation
//! objects are copied and still point at their (renumbered)
//! pages. Split outputs go through [`crate::pages`] and carry
//! its warnings.

use std::collections::BTreeMap;
use std::fmt;

use crate::bake::{dict_ref, parse_objects, parse_ref, trailer_value};
use crate::pages::{dict_remove, dict_set, dict_value, organize_pages, PagePlan};
use crate::scan::scan;

pub const MAX_MERGE_DOCUMENTS: usize = 64;
pub const MAX_MERGE_PAGES: usize = 10_000;
pub const MAX_MERGE_OBJECTS: usize = 200_000;
pub const MAX_SPLIT_OUTPUTS: usize = 1_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeError(pub String);
impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PDF merge: {}", self.0)
    }
}
impl std::error::Error for MergeError {}
type Result<T> = std::result::Result<T, MergeError>;
fn err<T>(m: impl Into<String>) -> Result<T> {
    Err(MergeError(m.into()))
}

/// One source document plus the pages to take (zero-based, in
/// output order, repeats allowed). Empty `pages` = all pages.
#[derive(Clone, Copy, Debug)]
pub struct MergeSource<'a> {
    pub data: &'a [u8],
    pub pages: &'a [usize],
}

#[derive(Clone, Debug)]
pub struct MergeOutcome {
    pub bytes: Vec<u8>,
    pub warnings: Vec<String>,
    pub documents: usize,
    pub pages: usize,
    pub objects_copied: usize,
}

/// Merge whole documents in order.
pub fn merge_pdfs(documents: &[&[u8]]) -> Result<MergeOutcome> {
    let sources: Vec<MergeSource> = documents
        .iter()
        .map(|data| MergeSource { data, pages: &[] })
        .collect();
    merge_selected(&sources)
}

/// Merge selected pages from several documents.
pub fn merge_selected(sources: &[MergeSource]) -> Result<MergeOutcome> {
    if sources.is_empty() {
        return err("no documents to merge");
    }
    if sources.len() > MAX_MERGE_DOCUMENTS {
        return err(format!(
            "{} documents exceeds the {MAX_MERGE_DOCUMENTS} document cap",
            sources.len()
        ));
    }
    // Reserve 1 = catalog, 2 = Pages root.
    let mut next_obj: u32 = 3;
    let mut copied: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut kids: Vec<u32> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut total_pages = 0usize;

    for (index, source) in sources.iter().enumerate() {
        let label = format!("document {}", index + 1);
        let data = source.data;
        if !data.starts_with(b"%PDF-") {
            return err(format!("{label} is not a PDF file"));
        }
        if trailer_value(data, "Encrypt").is_some() {
            return err(format!(
                "{label} is encrypted; refusing to merge (decryption is read-only)"
            ));
        }
        let scanned = scan(data);
        if scanned.page_objects.is_empty() {
            return err(format!("{label} has no page objects"));
        }
        if let Some(error) = &scanned.error {
            return err(format!("{label} scan is incomplete ({error}); refusing"));
        }
        let page_count = scanned.page_objects.len();
        let wanted: Vec<usize> = if source.pages.is_empty() {
            (0..page_count).collect()
        } else {
            source.pages.to_vec()
        };
        if wanted.iter().any(|p| *p >= page_count) {
            return err(format!(
                "{label} page selection out of range (document has {page_count} pages)"
            ));
        }
        total_pages += wanted.len();
        if total_pages > MAX_MERGE_PAGES {
            return err(format!("merged page count exceeds {MAX_MERGE_PAGES}"));
        }

        let raw = raw_objects(data);
        let dicts = parse_objects(data);
        for dict in dicts.values() {
            // Name tokens, not substrings: an escaped
            // /Byte#52ange or /S#69g is still a signature, and
            // a string mentioning them is not.
            if crate::scan::has_name_token(dict, "ByteRange")
                && crate::scan::has_name_token(dict, "Sig")
            {
                return err(format!(
                    "{label} is signed; merging would invalidate the signature"
                ));
            }
        }
        let root = trailer_value(data, "Root").and_then(|v| parse_ref(&v));
        let pages_root = root
            .and_then(|r| dicts.get(&r))
            .and_then(|catalog| dict_ref(catalog, "Pages"));

        // Renumber every plain object except the source catalog
        // and xref/object streams; refs to the catalog or to
        // intermediate /Pages nodes land on the new catalog /
        // Pages root instead of dangling.
        let mut map: BTreeMap<u32, u32> = BTreeMap::new();
        for (num, body) in &raw {
            if Some(*num) == root {
                map.insert(*num, 1);
                continue;
            }
            // Exact /Type value: /Type /ObjStmEvil is an
            // ordinary object to copy, not an object stream
            // to skip (dropping it dangles its references).
            let head = String::from_utf8_lossy(&body[..body.len().min(512)]);
            if crate::scan::has_type(&head, "XRef") || crate::scan::has_type(&head, "ObjStm") {
                continue;
            }
            if copied.len() + map.len() > MAX_MERGE_OBJECTS {
                return err(format!("merged object count exceeds {MAX_MERGE_OBJECTS}"));
            }
            map.insert(*num, next_obj);
            next_obj = next_obj
                .checked_add(1)
                .ok_or_else(|| MergeError("object-number space exhausted".into()))?;
        }
        if let Some(pr) = pages_root {
            map.entry(pr).or_insert(2);
        }
        // Every selected page must have a plain body to copy.
        for page in &wanted {
            let obj = scanned.page_objects[*page];
            if !raw.contains_key(&obj) {
                return err(format!(
                    "{label} page {} lives in an object stream; merge needs plain objects",
                    page + 1
                ));
            }
        }
        // Referenced-but-absent objects would dangle in the
        // output; refuse instead of writing a broken file.
        for (num, body) in &raw {
            if !map.contains_key(num) {
                continue;
            }
            for target in referenced_objects(body) {
                if !map.contains_key(&target) && !raw.contains_key(&target) {
                    return err(format!(
                        "{label} object {num} references missing object {target} \
                         (object-stream resident?); refusing"
                    ));
                }
            }
        }

        let page_set: std::collections::HashSet<u32> =
            scanned.page_objects.iter().copied().collect();
        for (num, body) in &raw {
            let Some(&new_num) = map.get(num) else {
                continue;
            };
            if new_num <= 2 {
                continue; // catalog / pages root are rebuilt below
            }
            let mut rewritten = rewrite_refs(body, &map);
            if page_set.contains(num) {
                rewritten = materialize_page(&rewritten, *num, &dicts, &map)?;
            }
            copied.push((new_num, rewritten));
        }
        for page in &wanted {
            let obj = scanned.page_objects[*page];
            kids.push(map[&obj]);
        }
        if dicts.get(&root.unwrap_or(0)).is_some_and(|c| {
            crate::scan::has_name_token(c, "Outlines")
                || crate::scan::has_name_token(c, "OCProperties")
        }) {
            warnings.push(format!(
                "{label}: outline/layer configuration not carried into the merged catalog"
            ));
        }
    }

    // Assemble: header, catalog, pages root, copied objects,
    // xref table, trailer.
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n");
    let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();
    let mut write_obj = |out: &mut Vec<u8>, num: u32, body: &[u8]| {
        offsets.insert(num, out.len());
        out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        if !body.ends_with(b"\n") {
            out.push(b'\n');
        }
        out.extend_from_slice(b"endobj\n");
    };
    write_obj(&mut out, 1, b"<< /Type /Catalog /Pages 2 0 R >>");
    let kids_text = kids
        .iter()
        .map(|k| format!("{k} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");
    write_obj(
        &mut out,
        2,
        format!(
            "<< /Type /Pages /Kids [{kids_text}] /Count {} >>",
            kids.len()
        )
        .as_bytes(),
    );
    copied.sort_by_key(|(num, _)| *num);
    let objects_copied = copied.len();
    for (num, body) in &copied {
        write_obj(&mut out, *num, body);
    }
    let xref_at = out.len();
    let size = next_obj;
    out.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for num in 1..size {
        match offsets.get(&num) {
            Some(at) => out.extend_from_slice(format!("{at:010} 00000 n \n").as_bytes()),
            None => out.extend_from_slice(b"0000000000 65535 f \n"),
        }
    }
    out.extend_from_slice(
        format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n")
            .as_bytes(),
    );
    Ok(MergeOutcome {
        bytes: out,
        warnings,
        documents: sources.len(),
        pages: total_pages,
        objects_copied,
    })
}

/// Plain indirect objects: number -> body bytes between
/// `n g obj` and `endobj`, newest revision wins. Stream
/// bodies are kept verbatim (the scan for `endobj` starts
/// after `endstream` when a stream is present).
fn raw_objects(data: &[u8]) -> BTreeMap<u32, Vec<u8>> {
    let mut out: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut i = 0usize;
    while i < data.len() {
        // Object headers start a line: `12 0 obj`.
        let line_start = i == 0 || data[i - 1] == b'\n' || data[i - 1] == b'\r';
        if line_start && data[i].is_ascii_digit() {
            if let Some((num, body_start)) = parse_obj_header(data, i) {
                match find_endobj(data, body_start) {
                    Some(body_end) => {
                        let body = trim_ws(&data[body_start..body_end]).to_vec();
                        if num > 0 {
                            out.insert(num, body);
                        }
                        i = body_end + 6;
                        continue;
                    }
                    // No endobj/endstream completes this object:
                    // later headers sit inside its unterminated
                    // body, and rescanning to EOF for each one
                    // is quadratic on a hostile file.
                    None => break,
                }
            }
        }
        i += 1;
    }
    out
}

fn parse_obj_header(data: &[u8], at: usize) -> Option<(u32, usize)> {
    let mut i = at;
    let mut num: u64 = 0;
    while i < data.len() && data[i].is_ascii_digit() {
        num = num.checked_mul(10)?.checked_add((data[i] - b'0') as u64)?;
        i += 1;
    }
    if num == 0 || num > u32::MAX as u64 {
        return None;
    }
    // generation
    let gen_start = skip_ws(data, i);
    if gen_start == i {
        return None;
    }
    let mut j = gen_start;
    while j < data.len() && data[j].is_ascii_digit() {
        j += 1;
    }
    if j == gen_start {
        return None;
    }
    let kw = skip_ws(data, j);
    if data[kw..].starts_with(b"obj") && data.get(kw + 3).is_none_or(|b| is_delimiter(*b)) {
        Some((num as u32, kw + 3))
    } else {
        None
    }
}

fn find_endobj(data: &[u8], from: usize) -> Option<usize> {
    // Token-aware scan: literal/hex strings and comments are
    // data, so a title mentioning `stream`/`endobj` cannot
    // truncate the object (or fabricate a stream), and each
    // body is scanned once instead of searching for `stream`
    // to EOF per object (quadratic on streamless files).
    let mut i = from;
    let mut seen_stream = false;
    while i < data.len() {
        match data[i] {
            b'(' => i = skip_literal_string(data, i),
            b'%' => {
                while i < data.len() && data[i] != b'\n' && data[i] != b'\r' {
                    i += 1;
                }
            }
            b'<' if data.get(i + 1) == Some(&b'<') => i += 2,
            b'<' => {
                // Hex string.
                while i < data.len() && data[i] != b'>' {
                    i += 1;
                }
                i = (i + 1).min(data.len());
            }
            b's' if !seen_stream
                && data[i..].starts_with(b"stream")
                && i > from
                && matches!(data[i - 1], b' ' | b'\t' | b'\r' | b'\n')
                && data.get(i + 6).is_some_and(|b| matches!(b, b'\n' | b'\r')) =>
            {
                // `stream` must be the keyword after the dict:
                // the preceding non-whitespace byte is `>>`.
                let mut before = i;
                while before > from && matches!(data[before - 1], b' ' | b'\t' | b'\r' | b'\n') {
                    before -= 1;
                }
                if before > from && data[before - 1] == b'>' {
                    seen_stream = true;
                    let after = i + 6;
                    let endstream = find_subslice(&data[after..], b"endstream")? + after;
                    i = endstream + 9;
                    continue;
                }
                i += 6;
            }
            b'e' if data[i..].starts_with(b"endobj")
                && (i == from || (is_delimiter(data[i - 1]) && data[i - 1] != b'/'))
                && data.get(i + 6).is_none_or(|b| is_delimiter(*b)) =>
            {
                return Some(i);
            }
            _ => i += 1,
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn skip_ws(data: &[u8], mut i: usize) -> usize {
    while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\r' | b'\n' | 0 | 12) {
        i += 1;
    }
    i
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

fn trim_ws(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && matches!(bytes[start], b' ' | b'\t' | b'\r' | b'\n') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    &bytes[start..end]
}

/// Indirect reference targets named outside stream bodies and
/// literal/hex strings.
fn referenced_objects(body: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    scan_refs(body, |num, _span| out.push(num));
    out
}

/// Rewrite `n g R` references through `map`; unmapped targets
/// (already refused by the caller when truly missing) pass
/// through unchanged. Stream bytes and string contents are
/// never touched: a content stream saying `3 0 R` as text, or
/// a title containing it, must survive verbatim.
fn rewrite_refs(body: &[u8], map: &BTreeMap<u32, u32>) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 64);
    let mut last = 0usize;
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    scan_refs(body, |num, span| {
        if let Some(new) = map.get(&num) {
            replacements.push((span.0, span.1, format!("{new} 0 R")));
        }
    });
    for (start, end, text) in replacements {
        out.extend_from_slice(&body[last..start]);
        out.extend_from_slice(text.as_bytes());
        last = end;
    }
    out.extend_from_slice(&body[last..]);
    out
}

/// Walk `body` outside streams/strings, calling `f` for each
/// `num gen R` reference with its byte span.
fn scan_refs(body: &[u8], mut f: impl FnMut(u32, (usize, usize))) {
    let mut i = 0usize;
    while i < body.len() {
        match body[i] {
            b'/' => {
                // Name token: consume it whole. `/stream` is a
                // name, not the stream keyword, and `/3 0 R`
                // is a name `3` followed by numbers, not a
                // reference to rewrite.
                i += 1;
                while i < body.len() && !is_delimiter(body[i]) {
                    i += 1;
                }
            }
            b'(' => i = skip_literal_string(body, i),
            b'<' if body.get(i + 1) == Some(&b'<') => i += 2,
            b'<' => {
                // Hex string.
                while i < body.len() && body[i] != b'>' {
                    i += 1;
                }
                i = (i + 1).min(body.len());
            }
            b'%' => {
                while i < body.len() && body[i] != b'\n' {
                    i += 1;
                }
            }
            b's' if body[i..].starts_with(b"stream")
                && (i == 0 || is_delimiter(body[i - 1]))
                && body.get(i + 6).is_some_and(|b| matches!(b, b'\n' | b'\r')) =>
            {
                // Skip to endstream: stream bytes are opaque.
                match find_subslice(&body[i..], b"endstream") {
                    Some(at) => i += at + 9,
                    None => return,
                }
            }
            b if b.is_ascii_digit() && (i == 0 || is_delimiter(body[i - 1])) => {
                if let Some((num, end)) = parse_ref_at(body, i) {
                    f(num, (i, end));
                    i = end;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
}

fn skip_literal_string(body: &[u8], start: usize) -> usize {
    let mut depth = 1usize;
    let mut i = start + 1;
    while i < body.len() {
        match body[i] {
            b'\\' => i += 2,
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => i += 1,
        }
    }
    body.len()
}

fn parse_ref_at(body: &[u8], at: usize) -> Option<(u32, usize)> {
    let mut i = at;
    let mut num: u64 = 0;
    while i < body.len() && body[i].is_ascii_digit() {
        num = num.checked_mul(10)?.checked_add((body[i] - b'0') as u64)?;
        i += 1;
    }
    if num == 0 || num > u32::MAX as u64 {
        return None;
    }
    let gen_start = skip_ws(body, i);
    if gen_start == i {
        return None;
    }
    let mut j = gen_start;
    while j < body.len() && body[j].is_ascii_digit() {
        j += 1;
    }
    if j == gen_start {
        return None;
    }
    let kw = skip_ws(body, j);
    if body.get(kw) == Some(&b'R') && body.get(kw + 1).is_none_or(|b| is_delimiter(*b)) {
        Some((num as u32, kw + 1))
    } else {
        None
    }
}

/// Page dict surgery on the already-renumbered body: point
/// `/Parent` at the new Pages root and materialize inherited
/// attributes (values taken from the source dicts, refs in
/// them renumbered through `map`).
fn materialize_page(
    body: &[u8],
    source_page: u32,
    dicts: &BTreeMap<u32, String>,
    map: &BTreeMap<u32, u32>,
) -> Result<Vec<u8>> {
    // Latin-1, not lossy UTF-8: dictionary bytes that are not
    // valid UTF-8 (a name or string byte >= 0x80) must survive
    // the rewrite byte-for-byte.
    let text = crate::scan::latin1(body);
    // Only the dict part (before any stream) is surgery-safe;
    // page objects rarely carry streams, but never guess.
    let (dict_part, rest) = match text.find("\nstream") {
        Some(at) => (&text[..at], &text[at..]),
        None => (&text[..], ""),
    };
    if !dict_part.trim_start().starts_with("<<") {
        return Ok(body.to_vec());
    }
    let mut dict = dict_part.to_string();
    for key in ["MediaBox", "CropBox", "Resources", "Rotate"] {
        if dict_value(&dict, key).is_none() {
            if let Some(inherited) = inherited_value(source_page, dicts, key) {
                let renumbered =
                    crate::scan::latin1(&rewrite_refs(&crate::scan::latin1_bytes(&inherited), map));
                dict = dict_set(&dict, key, &renumbered).map_err(|e| MergeError(e.0))?;
            }
        }
    }
    dict = dict_set(&dict, "Parent", "2 0 R").map_err(|e| MergeError(e.0))?;
    Ok(crate::scan::latin1_bytes(&format!("{dict}{rest}")))
}

fn inherited_value(page: u32, dicts: &BTreeMap<u32, String>, key: &str) -> Option<String> {
    let mut current = Some(page);
    for _ in 0..64 {
        let num = current?;
        let dict = dicts.get(&num)?;
        if let Some(v) = dict_value(dict, key) {
            return Some(v);
        }
        current = dict_ref(dict, "Parent");
    }
    None
}

// ------------------------------------------------------------ split

/// Parse `"1-3, 5, 8-10"` (1-based) into groups of zero-based
/// pages, one group per comma term. Ranges may be reversed
/// (`"5-3"` = 5,4,3, matching print-range behaviour users
/// expect from Acrobat). Bounded and validated.
pub fn parse_page_groups(text: &str, page_count: usize) -> Result<Vec<Vec<usize>>> {
    if page_count == 0 {
        return err("document has no pages");
    }
    // A range typed in a dialog is short (same cap as the
    // print range): a flood must not be split/trimmed term
    // by term, and errors must not echo unbounded input.
    const MAX_RANGE_TEXT: usize = 8192;
    if text.len() > MAX_RANGE_TEXT {
        return err("page range is too long");
    }
    let mut groups = Vec::new();
    // Aggregate selected pages across all groups: per-group
    // and per-output caps alone still allow 1000 groups of
    // 10000 repeated pages from a short range string, and
    // split would build every one of those outputs.
    let mut total_selected = 0usize;
    for term in text.split(',') {
        let term = term.trim();
        if term.is_empty() {
            continue;
        }
        if groups.len() >= MAX_SPLIT_OUTPUTS {
            return err(format!("more than {MAX_SPLIT_OUTPUTS} split outputs"));
        }
        let group: Vec<usize> = if let Some((a, b)) = term.split_once('-') {
            let a: usize = a
                .trim()
                .parse()
                .map_err(|_| MergeError("bad page range".into()))?;
            let b: usize = b
                .trim()
                .parse()
                .map_err(|_| MergeError("bad page range".into()))?;
            if a == 0 || b == 0 || a > page_count || b > page_count {
                return err(format!("page range outside 1..={page_count}"));
            }
            let count = a.abs_diff(b) + 1;
            total_selected = total_selected.saturating_add(count);
            if total_selected > MAX_MERGE_PAGES {
                return err(format!(
                    "split selection exceeds {MAX_MERGE_PAGES} total pages"
                ));
            }
            if a <= b {
                (a - 1..b).collect()
            } else {
                (b - 1..a).rev().collect()
            }
        } else {
            let p: usize = term
                .parse()
                .map_err(|_| MergeError("bad page number".into()))?;
            if p == 0 || p > page_count {
                return err(format!("page {p} outside 1..={page_count}"));
            }
            total_selected = total_selected.saturating_add(1);
            if total_selected > MAX_MERGE_PAGES {
                return err(format!(
                    "split selection exceeds {MAX_MERGE_PAGES} total pages"
                ));
            }
            vec![p - 1]
        };
        if group.len() > MAX_MERGE_PAGES {
            return err("split group too large");
        }
        groups.push(group);
    }
    if groups.is_empty() {
        return err("no page ranges given");
    }
    Ok(groups)
}

#[derive(Clone, Debug)]
pub struct SplitOutcome {
    /// One PDF per group, in group order.
    pub outputs: Vec<Vec<u8>>,
    pub warnings: Vec<String>,
}

/// Split into one PDF per page-range group (`"1-3, 4-6"`).
pub fn split_pdf(data: &[u8], ranges: &str) -> Result<SplitOutcome> {
    let scanned = scan(data);
    let groups = parse_page_groups(ranges, scanned.page_objects.len())?;
    split_groups(data, &groups)
}

/// Split into one single-page PDF per page.
pub fn split_every_page(data: &[u8]) -> Result<SplitOutcome> {
    let scanned = scan(data);
    if scanned.page_objects.is_empty() {
        return err("document has no pages");
    }
    if scanned.page_objects.len() > MAX_SPLIT_OUTPUTS {
        return err(format!(
            "{} pages exceeds the {MAX_SPLIT_OUTPUTS} output cap",
            scanned.page_objects.len()
        ));
    }
    let groups: Vec<Vec<usize>> = (0..scanned.page_objects.len()).map(|p| vec![p]).collect();
    split_groups(data, &groups)
}

fn split_groups(data: &[u8], groups: &[Vec<usize>]) -> Result<SplitOutcome> {
    let mut outputs = Vec::with_capacity(groups.len());
    let mut warnings = Vec::new();
    for group in groups {
        let plan = PagePlan::extract(group);
        let outcome = organize_pages(data, &plan).map_err(|e| MergeError(e.0))?;
        for w in outcome.warnings {
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
        outputs.push(outcome.bytes);
    }
    Ok(SplitOutcome { outputs, warnings })
}

/// Remove `/Parent`-style helper kept for dict surgery parity
/// with pages (used by tests to verify output dicts).
#[allow(dead_code)]
fn strip_key(dict: &str, key: &str) -> String {
    dict_remove(dict, key)
        .map(|(d, _)| d)
        .unwrap_or_else(|_| dict.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::{outline_sample_pdf, sample_pdf};

    #[test]
    fn merge_two_documents_keeps_pages_and_text() {
        let a = sample_pdf();
        let b = outline_sample_pdf();
        let pages_a = scan(&a).page_objects.len();
        let pages_b = scan(&b).page_objects.len();
        let outcome = merge_pdfs(&[&a, &b]).unwrap();
        assert_eq!(outcome.pages, pages_a + pages_b);
        assert_eq!(outcome.documents, 2);
        let merged = scan(&outcome.bytes);
        assert_eq!(merged.page_objects.len(), pages_a + pages_b);
        assert!(merged.error.is_none(), "{:?}", merged.error);
        let all_text = merged.page_texts.join("\n");
        assert!(all_text.contains("Crabby PDF"), "{all_text}");
        // Both copies present: title count doubles vs one doc.
        let single = scan(&a).page_texts.join("\n");
        assert_eq!(
            all_text.matches("Crabby PDF").count(),
            2 * single.matches("Crabby PDF").count()
        );
    }

    #[test]
    fn merge_selected_pages_in_order_with_repeats() {
        let a = sample_pdf();
        let outcome = merge_selected(&[
            MergeSource {
                data: &a,
                pages: &[2, 0],
            },
            MergeSource {
                data: &a,
                pages: &[0],
            },
        ])
        .unwrap();
        assert_eq!(outcome.pages, 3);
        let merged = scan(&outcome.bytes);
        assert_eq!(merged.page_objects.len(), 3);
        assert!(merged.page_texts[1].contains("Crabby PDF"));
        assert!(merged.page_texts[2].contains("Crabby PDF"));
    }

    #[test]
    fn merge_refuses_bad_inputs() {
        assert!(merge_pdfs(&[]).is_err());
        assert!(merge_pdfs(&[b"not a pdf"]).is_err());
        let a = sample_pdf();
        assert!(merge_selected(&[MergeSource {
            data: &a,
            pages: &[99]
        }])
        .is_err());
        let encrypted = crate::sample::encrypted_sample_pdf();
        let e = merge_pdfs(&[&encrypted]).unwrap_err();
        assert!(e.0.contains("encrypted"), "{e}");
    }

    #[test]
    fn split_by_ranges_and_every_page() {
        let a = sample_pdf();
        let n = scan(&a).page_objects.len();
        assert!(n >= 3);
        let outcome = split_pdf(&a, "1-2, 3").unwrap();
        assert_eq!(outcome.outputs.len(), 2);
        assert_eq!(scan(&outcome.outputs[0]).page_objects.len(), 2);
        assert_eq!(scan(&outcome.outputs[1]).page_objects.len(), 1);
        let every = split_every_page(&a).unwrap();
        assert_eq!(every.outputs.len(), n);
        for out in &every.outputs {
            assert_eq!(scan(out).page_objects.len(), 1);
        }
        // Split then re-merge round-trips the page count.
        let refs: Vec<&[u8]> = every.outputs.iter().map(|v| v.as_slice()).collect();
        assert_eq!(merge_pdfs(&refs).unwrap().pages, n);
    }

    #[test]
    fn page_groups_parse_and_validate() {
        assert_eq!(
            parse_page_groups("1-3, 5, 4-2", 6).unwrap(),
            vec![vec![0, 1, 2], vec![4], vec![3, 2, 1]]
        );
        assert!(parse_page_groups("0", 6).is_err());
        assert!(parse_page_groups("7", 6).is_err());
        assert!(parse_page_groups("x", 6).is_err());
        assert!(parse_page_groups("", 6).is_err());
    }

    #[test]
    fn refs_inside_strings_and_streams_are_not_rewritten() {
        let body = b"<< /Title (see 3 0 R) /Next 3 0 R >> stream\n3 0 R\nendstream";
        let mut map = BTreeMap::new();
        map.insert(3, 9);
        let out = String::from_utf8_lossy(&rewrite_refs(body, &map)).into_owned();
        assert!(out.contains("(see 3 0 R)"), "{out}");
        assert!(out.contains("/Next 9 0 R"), "{out}");
        assert!(out.contains("stream\n3 0 R\nendstream"), "{out}");
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;

    #[test]
    fn proof5_split_groups_aggregate_page_cap() {
        // Each group is individually at the per-group cap, but
        // repeating it multiplies selected pages (and split
        // output work) far past any single-document bound.
        let text = vec!["1-10000"; 20].join(",");
        assert!(
            parse_page_groups(&text, 10_000).is_err(),
            "aggregate split selection unbounded"
        );
        // A legitimate full split at the cap still parses.
        assert!(parse_page_groups("1-5000,5001-10000", 10_000).is_ok());
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_raw_objects_string_keywords_do_not_truncate() {
        // A literal string mentioning the stream/endobj
        // keywords is data, not structure: the object body
        // must be copied whole, not cut at the string's fake
        // endstream/endobj.
        let data = b"%PDF-1.7\n\
            1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
            3 0 obj\n<< /Title (x >> stream\nfake\nendstream\nendobj) /Next 1 0 R >>\nendobj\n\
            4 0 obj\n<< /Length 3 >>\nstream\nabc\nendstream\nendobj\n";
        let raw = raw_objects(data);
        let body = String::from_utf8_lossy(&raw[&3]).into_owned();
        assert!(body.contains("/Next 1 0 R"), "body truncated: {body}");
        assert!(raw.contains_key(&4), "following object lost: {raw:?}");
        // A comment mentioning endobj likewise.
        let data = b"%PDF-1.7\n5 0 obj\n<< /A 1 >> % endobj stream\nendobj\n";
        let raw = raw_objects(data);
        assert!(String::from_utf8_lossy(&raw[&5]).contains("/A 1"));
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    #[test]
    fn proof17_split_range_text_and_error_echo_bounded() {
        let err = parse_page_groups(&"x".repeat(100_000), 10).unwrap_err();
        assert!(err.0.len() < 200, "error echoes input: {}", err.0.len());
        let term = format!("{}-2", "9".repeat(5_000));
        let err = parse_page_groups(&term, 10).unwrap_err();
        assert!(err.0.len() < 200, "error echoes term: {}", err.0.len());
        assert!(parse_page_groups(&"1,".repeat(10_000), 10).is_err());
        assert_eq!(
            parse_page_groups("1-3,5", 10).unwrap(),
            vec![vec![0, 1, 2], vec![4]]
        );
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    #[test]
    fn proof34_name_tokens_are_not_refs_or_stream() {
        let map: BTreeMap<u32, u32> = [(3, 9), (4, 10)].into_iter().collect();
        let out = rewrite_refs(b"<< /X /3 0 R /Annots [4 0 R] >>", &map);
        assert_eq!(out, b"<< /X /3 0 R /Annots [10 0 R] >>".to_vec());
        let out = rewrite_refs(b"<< /X /stream\n/Annots [4 0 R] >>", &map);
        assert_eq!(out, b"<< /X /stream\n/Annots [10 0 R] >>".to_vec());
    }
}
