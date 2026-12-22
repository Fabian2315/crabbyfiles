//! Bake annotations into the PDF itself, and read existing
//! `/Annots` back into the editable model.
//!
//! Writing uses a PDF **incremental update** (ISO 32000 §7.5.6):
//! the original bytes are preserved verbatim as a prefix, new
//! annotation objects plus rewritten page dictionaries are
//! appended, and a new xref section + trailer chain to the old one
//! via `/Prev`. That means signatures over the original revision
//! stay verifiable, a crash mid-write cannot corrupt the original,
//! and "undo" is truncating back to the original length. Highlights
//! become `/Subtype /Highlight` with `/QuadPoints`, notes become
//! `/Subtype /Text`; coordinates convert from the model's
//! top-left-origin points to PDF bottom-left using each page's
//! MediaBox (inherited through `/Parent`).
//!
//! Honest scope, refused loudly rather than guessed:
//! - encrypted PDFs (`/Encrypt` in trailer),
//! - page dicts whose existing `/Annots` is neither an array of
//!   refs nor a single ref,
//! - `/Size` and `/Root` must be recoverable from a trailer
//!   dict or the xref stream dict text.
//!
//! Page/catalog dictionaries inside object streams are fine:
//! they resolve through [`crate::scan`]'s object map, and the
//! incremental update appends a plain replacement dictionary
//! that shadows the compressed copy (the new trailer's `/Prev`
//! may point at an xref stream).
//!
//! Reading (`import_pdf_annotations`) parses
//! Highlight/Underline/StrikeOut/FreeText/Text annotation objects
//! into the sidecar model so
//! annotations made by other tools can be edited here; baking
//! with [`BakeMode::ReplaceExisting`] then swaps the page's
//! `/Annots` to exactly the edited set instead of duplicating.
//!
//! Every baked annotation carries an `/AP` normal appearance
//! stream, and the incremental trailer carries `/Info` and
//! `/ID` forward from the previous trailer (ISO 32000
//! §7.5.6). Both were missing until the 2026-12-17
//! third-party-reader check: poppler/Ghostscript/LibreOffice
//! read the update, but poppler showed no Title/Author for a
//! baked file (latest trailer had no `/Info`), and markup /
//! free-text rendering depended on each reader generating
//! its own appearance. Appearance streams are drawn in page
//! coordinates with `/BBox` equal to the annotation `/Rect`.

use std::collections::BTreeMap;
use std::fmt;

use crate::annotations::{AnnotationKind, AnnotationStore, HighlightColor, PageRect};
use crate::scan::{decode_pdf_string, object_set, scan};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BakeError(pub String);
impl fmt::Display for BakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PDF annotations: {}", self.0)
    }
}
impl std::error::Error for BakeError {}
type Result<T> = std::result::Result<T, BakeError>;
fn err<T>(m: impl Into<String>) -> Result<T> {
    Err(BakeError(m.into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BakeMode {
    /// Keep existing /Annots, append ours.
    Append,
    /// Page /Annots becomes exactly our set (edit round-trip).
    ReplaceExisting,
}

// ------------------------------------------------------------ parsing

/// Indirect object dictionaries, resolved through the scan
/// layer so object-stream-contained dictionaries are included
/// (newest revision wins): num -> dict/body text, stream
/// bodies excluded.
pub(crate) fn parse_objects(data: &[u8]) -> BTreeMap<u32, String> {
    object_set(data).dicts
}

/// Value text for `/key` inside one trailer/xref-stream
/// dictionary, or `None` when absent or explicitly `null`
/// (`/Encrypt null` / `/Root null` mean "none", not a value
/// to act on). Name tokens are compared after `#xx`
/// unescaping, so `/Encry#70t` is recognised as `/Encrypt`
/// instead of slipping past encryption refusal. Only the
/// dictionary's top level is searched: a same-named key
/// inside a nested dict or a literal string is not a
/// trailer entry.
pub(crate) fn trailer_dict_value(dict: &str, key: &str) -> Option<String> {
    let bytes = dict.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    // Duplicate keys: last wins (matching the decrypt lexer's
    // dict_get), except /Encrypt, where any non-null entry
    // wins -- a planted `/Encrypt null` must not mask a real
    // encryption dictionary later (or earlier) in the trailer.
    let mut found: Option<String> = None;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                let (_, used) = crate::scan::read_literal(bytes, i + 1);
                i += 1 + used;
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                depth += 1;
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                depth = depth.saturating_sub(1);
                i += 2;
            }
            b'<' => {
                // Hex string: skip to its closing '>'.
                while i < bytes.len() && bytes[i] != b'>' {
                    i += 1;
                }
                i += 1;
            }
            b'%' => {
                // Comment to end of line: a key spelled in a
                // comment is not a trailer entry.
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if depth == 1 => {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && !bytes[end].is_ascii_whitespace()
                    && !matches!(
                        bytes[end],
                        b'/' | b'<' | b'>' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'%'
                    )
                {
                    end += 1;
                }
                if crate::scan::unescape_name(&dict[start..end]) == key {
                    let value = dict[end..].trim_start();
                    // Any PDF delimiter ends the keyword:
                    // null] / null%comment / null) are null.
                    let is_null = value == "null"
                        || value.strip_prefix("null").is_some_and(|r| {
                            r.starts_with(|c: char| {
                                c.is_whitespace()
                                    || matches!(
                                        c,
                                        '/' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | '%'
                                    )
                            })
                        });
                    if is_null {
                        if key != "Encrypt" {
                            found = None;
                        }
                    } else if key != "Encrypt" || found.is_none() {
                        found = Some(value.to_string());
                    }
                }
                i = end.max(i + 1);
            }
            _ => i += 1,
        }
    }
    found
}

/// Trailer entry from the document's actual trailer /
/// xref-stream dictionaries (newest first). Never a
/// whole-file token search: `/Encrypt`, `/Root` or `/Size`
/// appearing in page content, metadata or an embedded file
/// are content, and must neither refuse an unencrypted
/// document nor forge the entries an incremental update
/// chains to. The returned value is bounded by the trailer
/// dictionary itself, not the rest of the file.
pub(crate) fn trailer_value(data: &[u8], key: &str) -> Option<String> {
    crate::scan::trailer_dicts(data)
        .iter()
        .find_map(|dict| trailer_dict_value(dict, key))
}

/// `/Prev` target for an incremental update: the newest
/// startxref that points at a real xref section (see
/// [`crate::scan::prev_xref_offset`]).
pub(crate) fn prev_xref(data: &[u8]) -> Option<u64> {
    crate::scan::prev_xref_offset(data)
}

pub(crate) fn parse_ref(s: &str) -> Option<u32> {
    // Shared with scan: producers may write `47 0 R/Resources`
    // with no whitespace after the `R` keyword.
    crate::scan::parse_ref(s)
}

/// Trailer entries an incremental update must carry forward
/// so the newest trailer alone still identifies the document:
/// `/Info` (metadata; readers such as poppler do not fall
/// back through `/Prev` for it) and `/ID` (document identity,
/// also the encryption key seed on encrypted files, which
/// we refuse to update anyway). Returns a ` /Info .. /ID ..`
/// suffix (possibly empty) for the new trailer dict. Shared
/// by bake and sign.
pub(crate) fn trailer_carry_forward(data: &[u8]) -> String {
    let mut suffix = String::new();
    if let Some(info) = trailer_value(data, "Info").and_then(|v| parse_ref(&v)) {
        suffix.push_str(&format!(" /Info {info} 0 R"));
    }
    if let Some(id) = trailer_value(data, "ID") {
        let id = id.trim_start();
        if id.starts_with('[') {
            if let Some(close) = id.find(']') {
                suffix.push_str(&format!(" /ID {}", &id[..=close]));
            }
        }
    }
    suffix
}

pub(crate) fn dict_ref(dict: &str, key: &str) -> Option<u32> {
    parse_ref(crate::scan::key_value_rest(dict, key)?.trim_start())
}

/// Strict PDF number token (no exponent/NaN/inf spellings,
/// which Rust's float parser would otherwise accept as
/// geometry), finite and page-space bounded.
fn parse_number_token(token: &str) -> Option<f32> {
    let digits = token.strip_prefix(['+', '-']).unwrap_or(token);
    let (int, frac) = match digits.split_once('.') {
        Some((int, frac)) => (int, Some(frac)),
        None => (digits, None),
    };
    if int.is_empty() && frac.is_none_or(|f| f.is_empty()) {
        return None;
    }
    if !int.bytes().all(|b| b.is_ascii_digit())
        || frac.is_some_and(|f| !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let value: f32 = token.parse().ok()?;
    (value.is_finite() && value.abs() <= 100_000.0).then_some(value)
}

/// Numbers of an array at the very start of `text`
/// (`[1 2 3]`, trailing dict entries allowed). Anchored:
/// searching forward for the first `[` would borrow a
/// later key's array for an indirect or non-array value.
/// Every token must be a strict PDF number or an indirect
/// reference to a number object; one bad token poisons
/// the whole array instead of being dropped and shifting
/// the rest into fabricated geometry. Past the token cap
/// the array is refused whole, not truncated silently.
fn parse_numbers_array(text: &str, objects: Option<&BTreeMap<u32, String>>) -> Option<Vec<f32>> {
    let inner = text.trim_start().strip_prefix('[')?;
    let close = inner.find(']')?;
    let inner = &inner[..close];
    if inner.contains('[') {
        return None;
    }
    let tokens: Vec<&str> = inner.split_whitespace().collect();
    if tokens.len() > 8192 {
        return None;
    }
    let mut nums = Vec::with_capacity(tokens.len().min(1024));
    let mut i = 0;
    while i < tokens.len() {
        if i + 2 < tokens.len()
            && tokens[i + 2] == "R"
            && tokens[i].bytes().all(|b| b.is_ascii_digit())
            && tokens[i + 1].bytes().all(|b| b.is_ascii_digit())
        {
            let num: u32 = tokens[i].parse().ok()?;
            let body = objects?.get(&num)?;
            nums.push(parse_number_token(body.trim())?);
            i += 3;
        } else {
            nums.push(parse_number_token(tokens[i])?);
            i += 1;
        }
    }
    Some(nums)
}

/// Anchored inline-array form; production callers use
/// `dict_numbers_resolved`, this stays for tests.
#[cfg(test)]
pub(crate) fn dict_numbers(dict: &str, key: &str) -> Option<Vec<f32>> {
    let after = crate::scan::key_value_rest(dict, key)?;
    parse_numbers_array(after, None)
}

/// `dict_numbers` plus indirect resolution: a value that
/// is a reference resolves to the array object it names,
/// and array elements may be number objects. An
/// unresolvable reference is `None`, never the next
/// array in the dictionary.
pub(crate) fn dict_numbers_resolved(
    dict: &str,
    key: &str,
    objects: &BTreeMap<u32, String>,
) -> Option<Vec<f32>> {
    let after = crate::scan::key_value_rest(dict, key)?.trim_start();
    if let Some(num) = parse_ref(after) {
        // Only a bare reference resolves; `9 0 R [1 2]`
        // trailing junk is not an array value.
        let tokens: Vec<&str> = after.split_whitespace().collect();
        if tokens.len() >= 3 && tokens[2] == "R" {
            let body = objects.get(&num)?;
            return parse_numbers_array(body, Some(objects));
        }
    }
    parse_numbers_array(after, Some(objects))
}

pub(crate) fn page_height(page: u32, objects: &BTreeMap<u32, String>) -> f32 {
    let mut current = Some(page);
    let mut hops = 0;
    while let Some(num) = current {
        hops += 1;
        if hops > 32 {
            break;
        }
        let Some(dict) = objects.get(&num) else { break };
        if let Some(mb) = dict_numbers_resolved(dict, "MediaBox", objects) {
            if mb.len() == 4 {
                return (mb[3] - mb[1]).abs().clamp(1.0, 100_000.0);
            }
        }
        current = dict_ref(dict, "Parent");
    }
    792.0 // US Letter fallback, labelled in docs.
}

/// Existing /Annots refs on a page dict (array or single ref).
pub(crate) fn existing_annots(dict: &str) -> Result<Vec<u32>> {
    let Some(rest) = crate::scan::key_value_rest(dict, "Annots") else {
        return Ok(Vec::new());
    };
    let after = rest.trim_start();
    if let Some(arr) = after.strip_prefix('[') {
        let Some(close) = arr.find(']') else {
            return err("unterminated /Annots array");
        };
        // Every entry must be an indirect reference. A
        // direct-dict annotation or a malformed token was
        // silently dropped here, so import lost it and a
        // replace-bake (which strips /Annots) deleted it
        // from the document. Refuse to rewrite instead.
        // Comments are whitespace.
        let mut cleaned = String::with_capacity(close);
        let mut chars = arr[..close].chars();
        while let Some(c) = chars.next() {
            if c == '%' {
                for c in chars.by_ref() {
                    if c == '\n' || c == '\r' {
                        cleaned.push('\n');
                        break;
                    }
                }
            } else {
                cleaned.push(c);
            }
        }
        let tokens: Vec<&str> = cleaned.split_whitespace().collect();
        if tokens.len() % 3 != 0 {
            return err("existing /Annots array holds a non-reference entry; refusing to rewrite");
        }
        let mut refs: Vec<u32> = Vec::new();
        for triple in tokens.chunks_exact(3) {
            let (Ok(n), Ok(_gen)) = (triple[0].parse::<u32>(), triple[1].parse::<u32>()) else {
                return err(
                    "existing /Annots array holds a non-reference entry; refusing to rewrite",
                );
            };
            if triple[2] != "R" || n == 0 {
                return err(
                    "existing /Annots array holds a non-reference entry; refusing to rewrite",
                );
            }
            if !refs.contains(&n) {
                refs.push(n);
            }
            if refs.len() > 100_000 {
                return err("existing /Annots array is implausibly large; refusing to rewrite");
            }
        }
        Ok(refs)
    } else if let Some(r) = parse_ref(after) {
        Ok(vec![r])
    } else {
        err("existing /Annots is neither an array nor a reference; refusing to rewrite")
    }
}

/// Remove the /Annots entry (array or ref form) from a page dict.
pub(crate) fn strip_annots(dict: &str) -> Result<String> {
    let Some((at, after_start)) = crate::scan::find_key_span(dict, "/Annots") else {
        return Ok(dict.to_string());
    };
    let after = dict[after_start..].trim_start();
    let skipped_ws = dict[after_start..].len() - after.len();
    let value_end = if let Some(arr) = after.strip_prefix('[') {
        let close = arr
            .find(']')
            .ok_or_else(|| BakeError("unterminated /Annots".into()))?;
        after_start + skipped_ws + 1 + close + 1
    } else {
        // "<num> <gen> R"
        let mut end = after_start + skipped_ws;
        for token in after.split_whitespace().take(3) {
            end = dict[end..]
                .find(token)
                .map(|i| end + i + token.len())
                .unwrap_or(end);
        }
        end
    };
    Ok(format!("{}{}", &dict[..at], &dict[value_end..]))
}

pub(crate) fn pdf_string(s: &str) -> String {
    // UTF-16BE with BOM when non-ASCII, else escaped literal.
    if s.is_ascii() {
        let mut out = String::from("(");
        for c in s.chars() {
            match c {
                '(' | ')' | '\\' => {
                    out.push('\\');
                    out.push(c);
                }
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\{:03o}", c as u32)),
                c => out.push(c),
            }
        }
        out.push(')');
        out
    } else {
        let mut out = String::from("<FEFF");
        for unit in s.encode_utf16() {
            out.push_str(&format!("{unit:04X}"));
        }
        out.push('>');
        out
    }
}

fn parse_pdf_string_value(dict: &str, key: &str) -> Option<String> {
    // Whole-name token outside strings/comments (any #xx
    // spelling), via the shared dict primitive: a raw
    // substring search reads a `/Contents` mentioned inside
    // an earlier string value as the annotation text.
    let after = crate::scan::key_value_rest(dict, key)?.trim_start();
    if let Some(hex) = after.strip_prefix('<') {
        if hex.starts_with('<') {
            return None; // a dict, not a string
        }
        let close = hex.find('>')?;
        // Strict hex: filtering garbage out fabricates a
        // different string than the producer wrote. An odd
        // final nibble pads with 0 (ISO 32000 7.3.4.1).
        let mut digits: Vec<u8> = Vec::new();
        for b in hex[..close].bytes() {
            if b.is_ascii_hexdigit() {
                digits.push(b);
            } else if !b.is_ascii_whitespace() {
                return None;
            }
        }
        if digits.len() % 2 != 0 {
            digits.push(b'0');
        }
        let mut bytes = Vec::with_capacity(digits.len() / 2);
        for pair in digits.chunks_exact(2) {
            bytes.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
        }
        Some(decode_pdf_string(&bytes))
    } else if after.starts_with('(') {
        // Literal string with the full escape set: \n \r \t
        // \b \f \( \) \\, up-to-3-digit octal, and a
        // backslash-newline line continuation. An
        // unterminated literal is not a partial string.
        let mut bytes = Vec::new();
        let mut chars = after[1..].chars().peekable();
        let mut depth = 1usize;
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some('n') => bytes.push(b'\n'),
                    Some('r') => bytes.push(b'\r'),
                    Some('t') => bytes.push(b'\t'),
                    Some('b') => bytes.push(0x08),
                    Some('f') => bytes.push(0x0c),
                    Some('\n') => {}
                    Some('\r') => {
                        if chars.peek() == Some(&'\n') {
                            chars.next();
                        }
                    }
                    Some(d @ '0'..='7') => {
                        let mut value = d as u32 - '0' as u32;
                        for _ in 0..2 {
                            match chars.peek() {
                                Some(d @ '0'..='7') => {
                                    value = value * 8 + (*d as u32 - '0' as u32);
                                    chars.next();
                                }
                                _ => break,
                            }
                        }
                        bytes.push(value as u8);
                    }
                    Some(other) => {
                        let mut buf = [0u8; 4];
                        bytes.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                    }
                    None => return None,
                },
                '(' => {
                    depth += 1;
                    bytes.push(b'(');
                }
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(decode_pdf_string(&bytes));
                    }
                    bytes.push(b')');
                }
                c => {
                    let mut buf = [0u8; 4];
                    bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
            }
        }
        None
    } else {
        None
    }
}

// -------------------------------------------------------------- import

/// The annotation `/Subtype` name value, as a whole name
/// token with `#xx` escapes decoded: `/HighlightX` is not a
/// highlight, `/High#6cight` is, and a subtype mentioned
/// inside a `/Contents` string is not a subtype at all.
fn annot_subtype(adict: &str) -> Option<String> {
    let rest = crate::scan::key_value_rest(adict, "Subtype")?.trim_start();
    let name = rest.strip_prefix('/')?;
    let token: String = name
        .chars()
        .take_while(|c| {
            !c.is_whitespace()
                && !matches!(c, '(' | ')' | '<' | '>' | '[' | ']' | '{' | '}' | '/' | '%')
        })
        .collect();
    if token.is_empty() {
        return None;
    }
    Some(crate::scan::unescape_name(&token))
}

/// Read existing Highlight/Text annotations into the editable
/// model. Other subtypes are skipped (counted in the returned
/// store's absence, not silently converted).
pub fn import_pdf_annotations(data: &[u8]) -> Result<AnnotationStore> {
    if !data.starts_with(b"%PDF-") {
        return err("not a PDF file");
    }
    let objects = parse_objects(data);
    let scanned = scan(data);
    if scanned.page_objects.is_empty() {
        return err("no page objects found — cannot import annotations");
    }
    let mut store = AnnotationStore::new();
    for (page_idx, page_obj) in scanned.page_objects.iter().enumerate() {
        if store.is_full() {
            break;
        }
        let Some(dict) = objects.get(page_obj) else {
            continue;
        };
        let height = page_height(*page_obj, &objects);
        for annot_ref in existing_annots(dict)? {
            if store.is_full() {
                break;
            }
            let Some(adict) = objects.get(&annot_ref) else {
                continue;
            };
            let subtype = annot_subtype(adict);
            let Some(subtype) = subtype.as_deref().filter(|name| {
                matches!(
                    *name,
                    "Highlight" | "Underline" | "StrikeOut" | "FreeText" | "Text"
                )
            }) else {
                continue;
            };
            let rect = dict_numbers_resolved(adict, "Rect", &objects).unwrap_or_default();
            if rect.len() != 4 {
                continue;
            }
            let contents = parse_pdf_string_value(adict, "Contents").unwrap_or_default();
            let author = parse_pdf_string_value(adict, "T");
            let resolved = crate::scan::key_value_rest(adict, "CrabbyResolved")
                .is_some_and(|v| v.trim_start().starts_with("true"));
            if subtype == "Text" {
                let x = rect[0].min(rect[2]);
                let top = height - rect[1].max(rect[3]);
                let id = store.add_note(page_idx, (x, top), contents, 0);
                store.set_author(id, author);
                if resolved {
                    store.set_resolved(id, true, 0);
                }
            } else if subtype == "FreeText" {
                let x0 = rect[0].min(rect[2]);
                let x1 = rect[0].max(rect[2]);
                let y1 = rect[1].max(rect[3]);
                let y0 = rect[1].min(rect[3]);
                let color = nearest_color(dict_numbers_resolved(adict, "C", &objects));
                let id = store.add_freetext(
                    page_idx,
                    PageRect::new(x0, height - y1, x1 - x0, y1 - y0),
                    contents,
                    color,
                    0,
                );
                store.set_author(id, author);
                if resolved {
                    store.set_resolved(id, true, 0);
                }
            } else {
                // QuadPoints present but malformed (bad
                // token, remainder past whole quads) is not
                // a licence to substitute the /Rect: the
                // highlight geometry the file declares is
                // unreadable, so the annotation is skipped
                // rather than imported at invented geometry.
                let quads = match dict_numbers_resolved(adict, "QuadPoints", &objects) {
                    Some(q) if !q.is_empty() && q.len() % 8 == 0 => q,
                    Some(_) => continue,
                    None if crate::scan::key_value_rest(adict, "QuadPoints").is_some() => continue,
                    None => Vec::new(),
                };
                let mut rects = Vec::new();
                for quad in quads.chunks_exact(8) {
                    let xs = [quad[0], quad[2], quad[4], quad[6]];
                    let ys = [quad[1], quad[3], quad[5], quad[7]];
                    let x0 = xs.iter().cloned().fold(f32::MAX, f32::min);
                    let x1 = xs.iter().cloned().fold(f32::MIN, f32::max);
                    let y0 = ys.iter().cloned().fold(f32::MAX, f32::min);
                    let y1 = ys.iter().cloned().fold(f32::MIN, f32::max);
                    rects.push(PageRect::new(x0, height - y1, x1 - x0, y1 - y0));
                }
                if rects.is_empty() {
                    let x0 = rect[0].min(rect[2]);
                    let x1 = rect[0].max(rect[2]);
                    let y1 = rect[1].max(rect[3]);
                    let y0 = rect[1].min(rect[3]);
                    rects.push(PageRect::new(x0, height - y1, x1 - x0, y1 - y0));
                }
                let color = nearest_color(dict_numbers_resolved(adict, "C", &objects));
                let quote = (!contents.is_empty()).then_some(contents);
                let kind = match subtype {
                    "Underline" => AnnotationKind::Underline { rects, color },
                    "StrikeOut" => AnnotationKind::Strikeout { rects, color },
                    _ => AnnotationKind::Highlight { rects, color },
                };
                let id = store.add_markup(page_idx, kind, quote, 0);
                store.set_author(id, author);
                if resolved {
                    store.set_resolved(id, true, 0);
                }
            }
        }
    }
    Ok(store)
}

fn nearest_color(c: Option<Vec<f32>>) -> HighlightColor {
    let Some(c) = c.filter(|v| v.len() == 3) else {
        return HighlightColor::Yellow;
    };
    let mut best = HighlightColor::Yellow;
    let mut best_dist = f32::MAX;
    for candidate in [
        HighlightColor::Yellow,
        HighlightColor::Green,
        HighlightColor::Blue,
        HighlightColor::Pink,
        HighlightColor::Orange,
    ] {
        let (r, g, b) = candidate.rgb();
        let d = (c[0] - r as f32 / 255.0).powi(2)
            + (c[1] - g as f32 / 255.0).powi(2)
            + (c[2] - b as f32 / 255.0).powi(2);
        if d < best_dist {
            best_dist = d;
            best = candidate;
        }
    }
    best
}

// ---------------------------------------------------------------- bake

pub(crate) fn fmt_num(v: f32) -> String {
    // Never emit `inf`/`NaN`/astronomical coordinates into a
    // PDF content stream or dict: they are invalid numbers
    // there and poison downstream readers.
    let v = if v.is_finite() {
        v.clamp(-1_000_000.0, 1_000_000.0)
    } else {
        0.0
    };
    if v == v.trunc() {
        format!("{}", v as i64)
    } else {
        format!("{v:.2}")
    }
}

/// Append annotations as an incremental update. Returns the new
/// full PDF bytes; the input is a strict prefix of the output.
/// Normal appearance stream body for one annotation, drawn
/// in page coordinates (`/BBox` = annotation `/Rect`, identity
/// matrix): `(resources_dict, content_stream)`. Readers that
/// generate their own markup appearance (poppler) render the
/// same shapes; readers that do not (or print pipelines)
/// previously showed nothing for free text and notes.
fn appearance(kind: &AnnotationKind, height: f32) -> (String, String) {
    fn col(c: HighlightColor) -> String {
        let (r, g, b) = c.rgb();
        format!(
            "{:.3} {:.3} {:.3}",
            r as f32 / 255.0,
            g as f32 / 255.0,
            b as f32 / 255.0
        )
    }
    match kind {
        AnnotationKind::Highlight { rects, color } => {
            let mut content = format!("q /GS0 gs {} rg\n", col(*color));
            for rect in rects {
                content.push_str(&format!(
                    "{} {} {} {} re f\n",
                    fmt_num(rect.x),
                    fmt_num(height - (rect.y + rect.h)),
                    fmt_num(rect.w),
                    fmt_num(rect.h)
                ));
            }
            content.push_str("Q\n");
            (
                "<< /ExtGState << /GS0 << /Type /ExtGState /BM /Multiply /CA 0.45 /ca 0.45 >> >> >>"
                    .to_string(),
                content,
            )
        }
        AnnotationKind::Underline { rects, color } | AnnotationKind::Strikeout { rects, color } => {
            let strike = matches!(kind, AnnotationKind::Strikeout { .. });
            let mut content = format!("q {} RG 1.5 w\n", col(*color));
            for rect in rects {
                let y = if strike {
                    height - (rect.y + rect.h / 2.0)
                } else {
                    height - (rect.y + rect.h) + 1.0
                };
                content.push_str(&format!(
                    "{} {} m {} {} l S\n",
                    fmt_num(rect.x),
                    fmt_num(y),
                    fmt_num(rect.x + rect.w),
                    fmt_num(y)
                ));
            }
            content.push_str("Q\n");
            ("<< >>".to_string(), content)
        }
        AnnotationKind::FreeText { rect, text, color } => {
            let bottom = height - (rect.y + rect.h);
            let mut content = format!(
                "q {} rg {} {} {} {} re f 0 0 0 RG 0.75 w {} {} {} {} re S\n",
                col(*color),
                fmt_num(rect.x),
                fmt_num(bottom),
                fmt_num(rect.w),
                fmt_num(rect.h),
                fmt_num(rect.x),
                fmt_num(bottom),
                fmt_num(rect.w),
                fmt_num(rect.h)
            );
            // Helvetica 11pt, naive wrap at ~0.5em average glyph
            // width; text that does not fit is clipped by the
            // rect, matching /Contents remaining authoritative.
            let max_chars = (((rect.w - 8.0) / 5.5) as usize).max(1);
            let mut lines: Vec<String> = Vec::new();
            for para in text.lines() {
                let mut line = String::new();
                for word in para.split_whitespace() {
                    if !line.is_empty()
                        && line.chars().count() + 1 + word.chars().count() > max_chars
                    {
                        lines.push(std::mem::take(&mut line));
                    }
                    if !line.is_empty() {
                        line.push(' ');
                    }
                    line.push_str(word);
                }
                lines.push(line);
            }
            lines.truncate(1000);
            content.push_str(&format!(
                "BT /F1 11 Tf 0 0 0 rg {} {} Td 13 TL\n",
                fmt_num(rect.x + 4.0),
                fmt_num(height - rect.y - 14.0)
            ));
            for (i, line) in lines.iter().enumerate() {
                if i > 0 {
                    content.push_str("T*\n");
                }
                content.push_str(&format!("{} Tj\n", pdf_string(line)));
            }
            content.push_str("ET Q\n");
            (
                "<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >> >> >>"
                    .to_string(),
                content,
            )
        }
        AnnotationKind::Note { at, .. } => {
            let top = height - at.1;
            let content = format!(
                "q 1 0.85 0.3 rg {} {} 20 20 re f 0.6 0.45 0 RG 0.75 w {} {} 20 20 re S \
                 0.35 0.28 0 rg {} {} 12 1.5 re f {} {} 12 1.5 re f {} {} 8 1.5 re f Q\n",
                fmt_num(at.0),
                fmt_num(top - 20.0),
                fmt_num(at.0),
                fmt_num(top - 20.0),
                fmt_num(at.0 + 4.0),
                fmt_num(top - 7.0),
                fmt_num(at.0 + 4.0),
                fmt_num(top - 11.0),
                fmt_num(at.0 + 4.0),
                fmt_num(top - 15.0)
            );
            ("<< >>".to_string(), content)
        }
    }
}

pub fn bake_annotations(data: &[u8], store: &AnnotationStore, mode: BakeMode) -> Result<Vec<u8>> {
    if store.items.len() > crate::annotations::MAX_ANNOTATIONS {
        return err("annotation store exceeds the annotation cap; refusing to bake");
    }
    if !data.starts_with(b"%PDF-") {
        return err("not a PDF file");
    }
    if trailer_value(data, "Encrypt").is_some() {
        return err("encrypted PDF: refusing to append annotations");
    }
    let prev_xref: u64 =
        prev_xref(data).ok_or_else(|| BakeError("no usable startxref found".into()))?;
    let root = trailer_value(data, "Root")
        .and_then(|v| parse_ref(&v))
        .ok_or_else(|| BakeError("no /Root in trailer".into()))?;
    let objects = parse_objects(data);
    let scanned = scan(data);
    if scanned.page_objects.is_empty() {
        return err("no page objects found — cannot bake annotations");
    }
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

    // Group annotations by page, validate range first.
    let mut by_page: BTreeMap<usize, Vec<&crate::annotations::Annotation>> = BTreeMap::new();
    for ann in &store.items {
        if ann.page >= scanned.page_objects.len() {
            return err(format!(
                "annotation {} is on page {} but the document has {} pages",
                ann.id,
                ann.page + 1,
                scanned.page_objects.len()
            ));
        }
        by_page.entry(ann.page).or_default().push(ann);
    }
    if by_page.is_empty() && mode == BakeMode::Append {
        return Ok(data.to_vec());
    }

    let mut out = data.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut written: Vec<(u32, usize)> = Vec::new(); // (obj num, offset)
    let mut write_obj = |out: &mut Vec<u8>, num: u32, body: &str| {
        written.push((num, out.len()));
        out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        // Dict text from object_set is latin-1; write it back
        // byte-for-byte instead of UTF-8-expanding high bytes.
        out.extend_from_slice(&crate::scan::latin1_bytes(body));
        out.extend_from_slice(b"\nendobj\n");
    };

    for (page_idx, page_obj) in scanned.page_objects.iter().enumerate() {
        let anns = by_page.get(&page_idx);
        if anns.is_none() && mode == BakeMode::Append {
            continue;
        }
        let dict = objects
            .get(page_obj)
            .ok_or_else(|| BakeError(format!("page object {page_obj} not visible")))?
            .clone();
        let height = page_height(*page_obj, &objects);
        let mut refs: Vec<u32> = match mode {
            BakeMode::Append => existing_annots(&dict)?,
            BakeMode::ReplaceExisting => Vec::new(),
        };
        if let Some(anns) = anns {
            for ann in anns {
                let num = next_obj;
                next_obj += 1;
                let ap_num = next_obj;
                next_obj += 1;
                let author = ann.author.as_deref().unwrap_or("Crabby PDF");
                let resolved = if ann.resolved {
                    " /CrabbyResolved true"
                } else {
                    ""
                };
                let body = match &ann.kind {
                    AnnotationKind::Highlight { rects, color }
                    | AnnotationKind::Underline { rects, color }
                    | AnnotationKind::Strikeout { rects, color } => {
                        let subtype = match &ann.kind {
                            AnnotationKind::Underline { .. } => "Underline",
                            AnnotationKind::Strikeout { .. } => "StrikeOut",
                            _ => "Highlight",
                        };
                        let (r, g, b) = color.rgb();
                        let mut quads = String::new();
                        let (mut x0, mut y0, mut x1, mut y1) =
                            (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
                        for rect in rects {
                            // Model top-left -> PDF bottom-left.
                            let (left, right) = (rect.x, rect.x + rect.w);
                            let top = height - rect.y;
                            let bottom = height - (rect.y + rect.h);
                            quads.push_str(&format!(
                                "{} {} {} {} {} {} {} {} ",
                                fmt_num(left),
                                fmt_num(top),
                                fmt_num(right),
                                fmt_num(top),
                                fmt_num(left),
                                fmt_num(bottom),
                                fmt_num(right),
                                fmt_num(bottom)
                            ));
                            x0 = x0.min(left);
                            x1 = x1.max(right);
                            y0 = y0.min(bottom);
                            y1 = y1.max(top);
                        }
                        if rects.is_empty() {
                            x0 = 0.0;
                            y0 = 0.0;
                            x1 = 0.0;
                            y1 = 0.0;
                        }
                        format!(
                            "<< /Type /Annot /Subtype /{subtype} /Rect [{} {} {} {}] \
                             /QuadPoints [{}] /C [{:.3} {:.3} {:.3}] /CA 0.45 /F 4 \
                             /Contents {} /T {}{resolved} /AP << /N {ap_num} 0 R >> >>",
                            fmt_num(x0),
                            fmt_num(y0),
                            fmt_num(x1),
                            fmt_num(y1),
                            quads.trim(),
                            r as f32 / 255.0,
                            g as f32 / 255.0,
                            b as f32 / 255.0,
                            pdf_string(ann.quote.as_deref().unwrap_or("")),
                            pdf_string(author),
                        )
                    }
                    AnnotationKind::FreeText { rect, text, color } => {
                        let (r, g, b) = color.rgb();
                        let top = height - rect.y;
                        let bottom = height - (rect.y + rect.h);
                        format!(
                            "<< /Type /Annot /Subtype /FreeText /Rect [{} {} {} {}] \
                             /Contents {} /T {}{resolved} /DA (0 0 0 rg /Helv 11 Tf) \
                             /C [{:.3} {:.3} {:.3}] /F 4 /AP << /N {ap_num} 0 R >> >>",
                            fmt_num(rect.x),
                            fmt_num(bottom),
                            fmt_num(rect.x + rect.w),
                            fmt_num(top),
                            pdf_string(text),
                            pdf_string(author),
                            r as f32 / 255.0,
                            g as f32 / 255.0,
                            b as f32 / 255.0,
                        )
                    }
                    AnnotationKind::Note { at, text } => {
                        let top = height - at.1;
                        format!(
                            "<< /Type /Annot /Subtype /Text /Rect [{} {} {} {}] \
                             /Contents {} /T {}{resolved} /Name /Comment /F 4 /AP << /N {ap_num} 0 R >> >>",
                            fmt_num(at.0),
                            fmt_num(top - 20.0),
                            fmt_num(at.0 + 20.0),
                            fmt_num(top),
                            pdf_string(text),
                            pdf_string(author),
                        )
                    }
                };
                write_obj(&mut out, num, &body);
                let (resources, content) = appearance(&ann.kind, height);
                let bbox = match &ann.kind {
                    AnnotationKind::Highlight { rects, .. }
                    | AnnotationKind::Underline { rects, .. }
                    | AnnotationKind::Strikeout { rects, .. } => {
                        let (mut x0, mut y0, mut x1, mut y1) =
                            (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
                        for rect in rects {
                            x0 = x0.min(rect.x);
                            x1 = x1.max(rect.x + rect.w);
                            y0 = y0.min(height - (rect.y + rect.h));
                            y1 = y1.max(height - rect.y);
                        }
                        if rects.is_empty() {
                            (0.0, 0.0, 0.0, 0.0)
                        } else {
                            (x0, y0, x1, y1)
                        }
                    }
                    AnnotationKind::FreeText { rect, .. } => (
                        rect.x,
                        height - (rect.y + rect.h),
                        rect.x + rect.w,
                        height - rect.y,
                    ),
                    AnnotationKind::Note { at, .. } => {
                        (at.0, height - at.1 - 20.0, at.0 + 20.0, height - at.1)
                    }
                };
                let ap_body = format!(
                    "<< /Type /XObject /Subtype /Form /BBox [{} {} {} {}] \
                     /Resources {} /Length {} >>\nstream\n{}\nendstream",
                    fmt_num(bbox.0),
                    fmt_num(bbox.1),
                    fmt_num(bbox.2),
                    fmt_num(bbox.3),
                    resources,
                    content.len(),
                    content.trim_end()
                );
                write_obj(&mut out, ap_num, &ap_body);
                refs.push(num);
            }
        }
        // Rewrite the page dict with the new /Annots.
        let stripped = strip_annots(&dict)?;
        let annots = refs
            .iter()
            .map(|n| format!("{n} 0 R"))
            .collect::<Vec<_>>()
            .join(" ");
        let new_dict = match stripped.rfind(">>") {
            Some(at) => format!(
                "{} /Annots [{}] {}",
                stripped[..at].trim_end(),
                annots,
                &stripped[at..]
            ),
            None => return err("page dictionary is not a << >> dict"),
        };
        write_obj(&mut out, *page_obj, &new_dict);
    }

    // Xref section: contiguous runs of written object numbers.
    written.sort_by_key(|(n, _)| *n);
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
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::sample_pdf;

    fn demo_store() -> AnnotationStore {
        let mut store = AnnotationStore::new();
        store.add_highlight(
            0,
            vec![PageRect::new(56.0, 258.0, 500.0, 64.0)],
            HighlightColor::Yellow,
            Some("Highlighted passage".into()),
            100,
        );
        store.add_note(1, (72.0, 100.0), "Check this (carefully) \\ ok".into(), 101);
        let under = store.add_markup(
            0,
            AnnotationKind::Underline {
                rects: vec![PageRect::new(56.0, 340.0, 200.0, 14.0)],
                color: HighlightColor::Blue,
            },
            Some("underlined".into()),
            102,
        );
        store.set_author(under, Some("Roshan".into()));
        store.set_resolved(under, true, 103);
        store.add_freetext(
            2,
            PageRect::new(72.0, 72.0, 180.0, 40.0),
            "Margin thought".into(),
            HighlightColor::Pink,
            104,
        );
        store
    }

    #[test]
    fn proof10_dict_numbers_never_borrow_a_later_array() {
        // dict_numbers used to search forward for the first
        // '[' after the key, so an indirect /Rect imported
        // the following /QuadPoints as its geometry, and an
        // indirect /MediaBox borrowed /CropBox's height.
        assert_eq!(
            dict_numbers(
                "<< /Rect 9 0 R /QuadPoints [0 0 10 0 0 10 10 10] >>",
                "Rect"
            ),
            None
        );
        assert_eq!(
            dict_numbers("<< /MediaBox 9 0 R /CropBox [0 0 100 200] >>", "MediaBox"),
            None
        );
        assert_eq!(
            dict_numbers("<< /Rect /Widget /QuadPoints [1 2 3 4] >>", "Rect"),
            None
        );
        // Non-numeric / exponent / NaN tokens poison the whole
        // array instead of being dropped or float-parsed.
        for bad in [
            "<< /Rect [72 /Foo 300 722] >>",
            "<< /Rect [72 700 1e2 722] >>",
            "<< /Rect [NaN 700 300 722] >>",
            "<< /Rect [72 700 300 722] >>",
        ] {
            let got = dict_numbers(bad, "Rect");
            if bad.contains("72 700 300") {
                assert_eq!(got, Some(vec![72.0, 700.0, 300.0, 722.0]));
            } else {
                assert_eq!(got, None, "{bad}");
            }
        }
        // A legitimate indirect MediaBox resolves through the
        // object map; without the target it falls back to the
        // labelled Letter height, never to /CropBox.
        let mut objects: BTreeMap<u32, String> = BTreeMap::new();
        objects.insert(
            4,
            "<< /Type /Page /MediaBox 9 0 R /CropBox [0 0 100 200] >>".into(),
        );
        objects.insert(9, "[0 0 612 1000]".into());
        assert_eq!(page_height(4, &objects), 1000.0);
        objects.remove(&9);
        assert_eq!(page_height(4, &objects), 792.0);
    }

    #[test]
    fn bake_trailer_carries_info_and_id_and_annotations_have_appearances() {
        // Third-party-reader regression (2026-12-17): poppler
        // reads metadata from the newest trailer only, so an
        // incremental trailer without /Info stripped the
        // Title/Author from baked files; annotations without
        // /AP rendered only where the reader generated its
        // own appearance.
        let pdf = sample_pdf();
        let baked = bake_annotations(&pdf, &demo_store(), BakeMode::Append).unwrap();
        let text = String::from_utf8_lossy(&baked);
        let trailer = &text[text.rfind("trailer").unwrap()..];
        assert!(trailer.contains("/Info 10 0 R"), "{trailer}");
        assert_eq!(scan(&baked).title.as_deref(), Some("Crabby PDF Sample"));
        // demo_store: highlight, note, underline, freetext.
        assert_eq!(text.matches("/AP << /N ").count(), 4);
        assert!(
            text.contains("/BM /Multiply"),
            "highlight appearance blends"
        );
        assert!(
            text.contains("/Subtype /Form"),
            "appearance is a form XObject"
        );

        // /ID carries forward too when the source has one.
        let with_id = String::from_utf8_lossy(&pdf)
            .replacen("/Info 10 0 R >>", "/Info 10 0 R /ID [<abcd><ef01>] >>", 1)
            .into_bytes();
        let baked = bake_annotations(&with_id, &demo_store(), BakeMode::Append).unwrap();
        let text = String::from_utf8_lossy(&baked);
        let trailer = &text[text.rfind("trailer").unwrap()..];
        assert!(trailer.contains("/ID [<abcd><ef01>]"), "{trailer}");
    }

    #[test]
    fn bake_appends_incremental_update_and_reimports() {
        let pdf = sample_pdf();
        let baked = bake_annotations(&pdf, &demo_store(), BakeMode::Append).unwrap();
        // Original revision is a strict prefix.
        assert!(baked.starts_with(&pdf));
        let text = String::from_utf8_lossy(&baked);
        assert!(text.contains("/Subtype /Highlight"));
        assert!(text.contains("/QuadPoints"));
        assert!(text.contains("/Subtype /Text"));
        assert!(text.contains("/Prev "));
        // Still scans as the same 3 pages, and annotations import back.
        assert_eq!(scan(&baked).page_objects.len(), 3);
        let imported = import_pdf_annotations(&baked).unwrap();
        assert_eq!(imported.items.len(), 4);
        let under = imported
            .items
            .iter()
            .find(|a| matches!(a.kind, AnnotationKind::Underline { .. }))
            .expect("underline round-trips");
        assert_eq!(under.author.as_deref(), Some("Roshan"));
        assert!(under.resolved);
        assert_eq!(imported.open_count(None), 3);
        assert!(imported
            .items
            .iter()
            .any(|a| matches!(a.kind, AnnotationKind::FreeText { .. })));
        let hl: Vec<_> = imported
            .for_page(0)
            .into_iter()
            .filter(|a| a.is_highlight())
            .collect();
        assert_eq!(hl.len(), 1);
        assert_eq!(hl[0].quote.as_deref(), Some("Highlighted passage"));
        match &hl[0].kind {
            AnnotationKind::Highlight { rects, .. } => {
                assert_eq!(rects[0], PageRect::new(56.0, 258.0, 500.0, 64.0));
            }
            _ => panic!("expected highlight"),
        }
        assert_eq!(
            imported.for_page(1)[0].label(),
            "Check this (carefully) \\ ok"
        );
    }

    #[test]
    fn replace_existing_is_edit_round_trip() {
        let pdf = sample_pdf();
        let baked = bake_annotations(&pdf, &demo_store(), BakeMode::Append).unwrap();
        // Edit: import, delete the note, recolor, bake replacing.
        let mut edited = import_pdf_annotations(&baked).unwrap();
        let note_id = edited.for_page(1)[0].id;
        assert!(edited.remove(note_id));
        let rebaked = bake_annotations(&baked, &edited, BakeMode::ReplaceExisting).unwrap();
        let reimported = import_pdf_annotations(&rebaked).unwrap();
        assert_eq!(
            reimported.items.len(),
            3,
            "note deleted, other annotations kept once"
        );
        assert!(reimported.for_page(1).is_empty());
    }

    #[test]
    fn bake_onto_object_stream_pdf() {
        // Page dicts live in the ObjStm; the incremental update
        // appends a plain replacement page dict shadowing it.
        let pdf = crate::sample::compressed_sample_pdf();
        let mut store = AnnotationStore::new();
        store.add_note(0, (100.0, 100.0), "Compressed note".into(), 0);
        let baked = bake_annotations(&pdf, &store, BakeMode::Append).unwrap();
        assert!(baked.starts_with(&pdf));
        let scanned = scan(&baked);
        assert_eq!(scanned.error, None);
        assert_eq!(scanned.page_objects, vec![3, 4]);
        assert!(scanned.page_texts[0].contains("quokka"));
        let imported = import_pdf_annotations(&baked).unwrap();
        assert_eq!(imported.items.len(), 1);
        assert_eq!(imported.items[0].label(), "Compressed note");
        // The form field that shared the page's /Annots survives.
        let form = crate::forms::parse_form(&baked).unwrap();
        assert!(form.field("full_name").is_some());
    }

    #[test]
    fn proof11_import_subtype_is_a_name_token_not_a_substring() {
        // The highlight's /Contents text mentions a subtype
        // and its real /Subtype is /Link: substring matching
        // imported it as an editable highlight anyway. The
        // escaped spelling of a real subtype is the same
        // name and must still import.
        let baked = bake_annotations(&sample_pdf(), &demo_store(), BakeMode::Append).unwrap();
        let text = String::from_utf8_lossy(&baked).into_owned();
        let forged = text
            .replacen("/Subtype /Highlight", "/Subtype /Link     ", 1)
            .replacen("(Highlighted passage)", "(/Subtype /Highlight)", 1);
        assert_eq!(forged.len(), text.len());
        let imported = import_pdf_annotations(forged.as_bytes()).unwrap();
        assert!(
            !imported.items.iter().any(|a| a.is_highlight()),
            "{:?}",
            imported.items.iter().map(|a| a.label()).collect::<Vec<_>>()
        );
        assert_eq!(imported.items.len(), 3);
        // /High#6cight is /Highlight (name #xx escapes).
        // Same-length splice so xref offsets stay true.
        let escaped = text.replacen(
            "/Type /Annot /Subtype /Highlight",
            "/Type/Annot/Subtype/High#6cight ",
            1,
        );
        assert_eq!(escaped.len(), text.len());
        let imported = import_pdf_annotations(escaped.as_bytes()).unwrap();
        assert_eq!(
            imported.items.iter().filter(|a| a.is_highlight()).count(),
            1
        );
        // A lookalike longer name is not the subtype.
        let lookalike = text.replacen("/Subtype /Highlight", "/Subtype/HighlightX", 1);
        assert_eq!(lookalike.len(), text.len());
        let imported = import_pdf_annotations(lookalike.as_bytes()).unwrap();
        assert!(!imported.items.iter().any(|a| a.is_highlight()));
    }

    #[test]
    fn refusals_are_loud() {
        assert!(bake_annotations(b"not a pdf", &demo_store(), BakeMode::Append).is_err());
        let mut store = AnnotationStore::new();
        store.add_note(99, (0.0, 0.0), "nowhere".into(), 0);
        assert!(bake_annotations(&sample_pdf(), &store, BakeMode::Append).is_err());
        // Empty append is a no-op returning identical bytes.
        let pdf = sample_pdf();
        assert_eq!(
            bake_annotations(&pdf, &AnnotationStore::new(), BakeMode::Append).unwrap(),
            pdf
        );
    }

    #[test]
    fn proof12_annot_string_and_annots_strictness() {
        // /Contents mentioned inside an earlier string value
        // is not the annotation text; the real /Contents
        // (here #xx-spelled key, octal escape, odd hex) wins.
        let dict = "<< /Subtype /Text /T (/Contents (fake)) \
                    /Cont#65nts (real \\053 text) >>";
        assert_eq!(
            parse_pdf_string_value(dict, "Contents").as_deref(),
            Some("real + text")
        );
        // Hex garbage is refused, not filtered into a
        // different string; an odd final nibble pads (spec).
        assert_eq!(
            parse_pdf_string_value("<< /Contents <4G1> >>", "Contents"),
            None
        );
        assert_eq!(
            parse_pdf_string_value("<< /Contents <41> >>", "Contents").as_deref(),
            Some("A")
        );
        assert_eq!(
            parse_pdf_string_value("<< /Contents <4> >>", "Contents").as_deref(),
            Some("@")
        );
        // Unterminated literal is not a partial string.
        assert_eq!(
            parse_pdf_string_value("<< /Contents (open >>", "Contents"),
            None
        );
        // Direct-dict / malformed /Annots entries were
        // silently dropped, so a replace-bake would delete
        // annotations it never imported. Refuse instead.
        for dict in [
            "<< /Annots [5 0 R << /Subtype /Text >>] >>",
            "<< /Annots [5 0 R junk] >>",
            "<< /Annots [5 0] >>",
            "<< /Annots [(note)] >>",
        ] {
            assert!(existing_annots(dict).is_err(), "{dict}");
        }
        assert_eq!(
            existing_annots("<< /Annots [5 0 R 6 2 R] >>").unwrap(),
            vec![5, 6]
        );
        assert!(existing_annots("<< /Annots [] >>").unwrap().is_empty());
    }
}

#[cfg(test)]
mod proof30_tests {
    use super::*;
    #[test]
    fn proof30_trailer_comment_and_null_delimiters() {
        assert_eq!(
            trailer_dict_value("<< /Root 1 0 R % /Encrypt 2 0 R\n >>", "Encrypt"),
            None,
            "commented-out key read as trailer entry"
        );
        assert_eq!(trailer_dict_value("<< /Encrypt null] >>", "Encrypt"), None);
        assert_eq!(
            trailer_dict_value("<< /Encrypt null%note\n >>", "Encrypt"),
            None
        );
        assert!(trailer_dict_value("<< /Encrypt 2 0 R >>", "Encrypt").is_some());
    }
}
