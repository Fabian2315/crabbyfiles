//! Structured-data conversions for clipboard payloads:
//! CSV/TSV/semicolon/pipe tables (dialect detection,
//! RFC 4180 quoting), CSV <-> JSON, Markdown tables
//! <-> CSV/JSON, a safe XML pretty-printer/minifier, and
//! INI/.env <-> JSON.
//!
//! Honest limits: this is a clipboard convenience layer,
//! not a full parser suite. XML handling validates tag
//! balance and attribute quoting but does not resolve
//! entities beyond the five predefined ones, namespaces
//! are treated as plain names, and DTDs are refused
//! outright (no entity-expansion surface). INI support is
//! sections + `key=value`/`key: value` with `;`/`#`
//! comments; values stay strings. JSON input for
//! table conversion must be an array of flat objects
//! (nested values are refused, not stringified silently).
//!
//! Every entry point caps input bytes, rows, columns and
//! output bytes with named constants and returns errors
//! on hostile input instead of panicking. Sensitive
//! entries are refused at the `*_entry` wrappers, and a
//! conversion whose output looks sensitive is refused
//! too, so structured conversion cannot launder a secret.

use crate::model::{looks_sensitive, Entry};

/// Cap on structured-conversion input bytes.
pub const MAX_STRUCTURED_INPUT_BYTES: usize = 1_048_576;
/// Cap on structured-conversion output bytes.
pub const MAX_STRUCTURED_OUTPUT_BYTES: usize = 4_194_304;
/// Cap on table rows (header included).
pub const MAX_TABLE_ROWS: usize = 10_000;
/// Cap on table columns.
pub const MAX_TABLE_COLUMNS: usize = 256;
/// Cap on XML nesting depth.
pub const MAX_XML_DEPTH: usize = 128;

fn check_input(text: &str) -> Result<(), String> {
    if text.len() > MAX_STRUCTURED_INPUT_BYTES {
        return Err(format!(
            "structured input too large: {} bytes (cap {MAX_STRUCTURED_INPUT_BYTES})",
            text.len()
        ));
    }
    Ok(())
}

fn check_output(text: &str) -> Result<String, String> {
    if text.len() > MAX_STRUCTURED_OUTPUT_BYTES {
        return Err(format!(
            "structured output too large: {} bytes (cap {MAX_STRUCTURED_OUTPUT_BYTES})",
            text.len()
        ));
    }
    if looks_sensitive(text) {
        return Err("refused: conversion output looks sensitive".into());
    }
    Ok(text.to_string())
}

fn refuse_sensitive_entry(entry: &Entry) -> Result<(), String> {
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are not converted".into());
    }
    Ok(())
}

/// A parsed table: header row plus data rows, all cells
/// strings (no type guessing — clipboard data round-trips
/// exactly).
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for Table {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Table")
            .field("columns", &self.header.len())
            .field("rows", &self.rows.len())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Table {
    pub header: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl Table {
    fn validate(&self) -> Result<(), String> {
        if self.header.is_empty() {
            return Err("table has no columns".into());
        }
        if self.header.len() > MAX_TABLE_COLUMNS {
            return Err(format!("table exceeds {MAX_TABLE_COLUMNS} columns"));
        }
        if self.rows.len() + 1 > MAX_TABLE_ROWS {
            return Err(format!("table exceeds {MAX_TABLE_ROWS} rows"));
        }
        // Cell bytes are bounded in validation, from
        // lengths alone: a hand-built table must not
        // materialise gigabytes in a serializer before
        // the output cap is consulted.
        let mut total = 0usize;
        for cell in self.header.iter().chain(self.rows.iter().flatten()) {
            total = total.saturating_add(cell.len());
            if total > MAX_STRUCTURED_OUTPUT_BYTES {
                return Err(format!(
                    "table cells exceed {MAX_STRUCTURED_OUTPUT_BYTES} bytes"
                ));
            }
        }
        for (i, row) in self.rows.iter().enumerate() {
            if row.len() != self.header.len() {
                return Err(format!(
                    "row {} has {} cells, header has {}",
                    i + 2,
                    row.len(),
                    self.header.len()
                ));
            }
        }
        Ok(())
    }
}

/// Delimiters considered by dialect detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delimiter {
    Comma,
    Tab,
    Semicolon,
    Pipe,
}

impl Delimiter {
    pub fn ch(self) -> char {
        match self {
            Delimiter::Comma => ',',
            Delimiter::Tab => '\t',
            Delimiter::Semicolon => ';',
            Delimiter::Pipe => '|',
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Delimiter::Comma => "comma",
            Delimiter::Tab => "tab",
            Delimiter::Semicolon => "semicolon",
            Delimiter::Pipe => "pipe",
        }
    }
}

/// Guess the delimiter: the candidate whose first
/// non-empty line splits into the most fields (quoted
/// delimiters do not count), ties broken comma > tab >
/// semicolon > pipe. A single-column input is comma.
pub fn detect_delimiter(text: &str) -> Delimiter {
    let first = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let mut best = Delimiter::Comma;
    let mut best_count = 0usize;
    for cand in [
        Delimiter::Comma,
        Delimiter::Tab,
        Delimiter::Semicolon,
        Delimiter::Pipe,
    ] {
        let mut count = 0usize;
        let mut in_quotes = false;
        let mut chars = first.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    if in_quotes && chars.peek() == Some(&'"') {
                        chars.next();
                    } else {
                        in_quotes = !in_quotes;
                    }
                }
                c if c == cand.ch() && !in_quotes => count += 1,
                _ => {}
            }
        }
        if count > best_count {
            best_count = count;
            best = cand;
        }
    }
    best
}

/// Parse delimited text (RFC 4180 quoting: `"`-quoted
/// fields may contain the delimiter, newlines and `""`).
/// The first row is the header. Ragged rows, unterminated
/// quotes and stray quotes are errors.
pub fn parse_delimited(text: &str, delimiter: Delimiter) -> Result<Table, String> {
    check_input(text)?;
    // A UTF-8 BOM is an encoding marker, not part of the
    // first header cell (it also hid a `password` header
    // from secret-column detection).
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let delim = delimiter.ch();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    let mut field_quoted = false;
    let mut field_started = false;
    let mut line_has_content = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if !field_started => {
                in_quotes = true;
                field_quoted = true;
                field_started = true;
                line_has_content = true;
            }
            '"' => return Err("stray quote in unquoted field".into()),
            c if c == delim => {
                row.push(std::mem::take(&mut field));
                field_quoted = false;
                field_started = false;
                line_has_content = true;
                if row.len() > MAX_TABLE_COLUMNS {
                    return Err(format!("table exceeds {MAX_TABLE_COLUMNS} columns"));
                }
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                field_quoted = false;
                field_started = false;
                line_has_content = false;
                if rows.len() > MAX_TABLE_ROWS {
                    return Err(format!("table exceeds {MAX_TABLE_ROWS} rows"));
                }
            }
            '\n' => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                field_quoted = false;
                field_started = false;
                line_has_content = false;
                if rows.len() > MAX_TABLE_ROWS {
                    return Err(format!("table exceeds {MAX_TABLE_ROWS} rows"));
                }
            }
            c => {
                if field_quoted {
                    return Err("characters after closing quote".into());
                }
                field.push(c);
                field_started = true;
                line_has_content = true;
            }
        }
    }
    if in_quotes {
        return Err("unterminated quoted field".into());
    }
    if line_has_content || !row.is_empty() || field_started {
        row.push(field);
        rows.push(row);
    }
    // Drop fully-empty trailing rows (blank lines at EOF).
    while rows.len() > 1 && rows.last().is_some_and(|r| r.len() == 1 && r[0].is_empty()) {
        rows.pop();
    }
    if rows.is_empty() {
        return Err("empty table input".into());
    }
    let header = rows.remove(0);
    let table = Table { header, rows };
    table.validate()?;
    Ok(table)
}

/// Parse delimited text with dialect detection.
pub fn parse_table(text: &str) -> Result<(Table, Delimiter), String> {
    let delimiter = detect_delimiter(text);
    Ok((parse_delimited(text, delimiter)?, delimiter))
}

/// Spreadsheet formula injection: a cell a spreadsheet
/// would evaluate (`=cmd|...`, `+2+2`, `-2+2`, `@SUM(...)`,
/// optionally after tab/CR/space padding) is prefixed with
/// a single quote so it opens as text. Plain signed
/// numbers (`-2`, `+3.5`) are data, not formulas, and
/// round-trip untouched. Mirrors the exchange export
/// guard; the structured table export was missing it.
pub(crate) fn formula_guard(field: &str) -> String {
    // Spreadsheet importers also trim Unicode spaces and
    // line breaks before deciding a cell is a formula.
    let trimmed = field.trim_start_matches(|c: char| {
        c.is_whitespace() || matches!(c, '\u{feff}' | '\u{200b}' | '\u{2060}')
    });
    let plain_number = {
        let body = trimmed.strip_prefix(['+', '-']).unwrap_or(trimmed);
        !body.is_empty()
            && body
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '+' | '-'))
            && body.parse::<f64>().is_ok()
    };
    // `|` starts a formula in some spreadsheet imports,
    // and fullwidth ＝＋－＠ are normalised to their ASCII
    // forms by others: guard them all.
    let dangerous = !plain_number
        && trimmed.chars().next().is_some_and(|c| {
            matches!(
                c,
                '=' | '+'
                    | '-'
                    | '@'
                    | '|'
                    | '\u{ff1d}'
                    | '\u{ff0b}'
                    | '\u{ff0d}'
                    | '\u{ff20}'
                    | '\u{ff5c}'
            )
        });
    // Also guard an already-guarded cell so a second export
    // does not strip the protection by ambiguity.
    let already = field.starts_with('\'')
        && field[1..]
            .trim_start_matches([' ', '\t', '\r', '\u{b}', '\u{c}', '\u{feff}'])
            .chars()
            .next()
            .is_some_and(|c| {
                matches!(
                    c,
                    '=' | '+' | '-' | '@' | '|' | '\u{ff1d}' | '\u{ff0b}' | '\u{ff0d}' | '\u{ff20}'
                )
            });
    if dangerous || already {
        format!("'{field}")
    } else {
        field.to_string()
    }
}

fn csv_escape(field: &str, delimiter: char) -> String {
    let guarded = formula_guard(field);
    let field = guarded.as_str();
    if field.contains(delimiter)
        || field.contains('"')
        || field.contains('\n')
        || field.contains('\r')
    {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// Serialise a table as delimited text (CRLF-free, `\n`
/// line endings; quoting only where needed).
pub fn table_to_delimited(table: &Table, delimiter: Delimiter) -> Result<String, String> {
    table.validate()?;
    let d = delimiter.ch();
    let mut out = String::new();
    fn write_row(out: &mut String, row: &[String], d: char) {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                out.push(d);
            }
            out.push_str(&csv_escape(cell, d));
        }
        out.push('\n');
    }
    write_row(&mut out, &table.header, d);
    for row in &table.rows {
        write_row(&mut out, row, d);
        if out.len() > MAX_STRUCTURED_OUTPUT_BYTES {
            return Err("structured output too large".into());
        }
    }
    check_output(&out)
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Table -> JSON array of objects (header = keys, values
/// stay strings; duplicate header names are an error
/// rather than silently overwriting).
pub fn table_to_json(table: &Table) -> Result<String, String> {
    table.validate()?;
    for (i, name) in table.header.iter().enumerate() {
        if table.header[..i].contains(name) {
            return Err(format!("duplicate column name {name:?}"));
        }
    }
    let mut out = String::from("[\n");
    for (ri, row) in table.rows.iter().enumerate() {
        out.push_str("  {");
        for (ci, (key, value)) in table.header.iter().zip(row).enumerate() {
            if ci > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_escape(key));
            out.push_str(": ");
            out.push_str(&json_escape(value));
        }
        out.push('}');
        if ri + 1 < table.rows.len() {
            out.push(',');
        }
        out.push('\n');
        if out.len() > MAX_STRUCTURED_OUTPUT_BYTES {
            return Err("structured output too large".into());
        }
    }
    out.push_str("]\n");
    check_output(&out)
}

// Minimal JSON reader for flat-object arrays. Values may
// be string/number/bool/null; numbers/bools/null are
// rendered in their source spelling, nested values are
// refused.
struct JsonReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonReader<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.bytes.get(self.pos).copied()
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!(
                "expected {:?} in JSON at byte {}",
                b as char, self.pos
            ))
        }
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or("unterminated JSON string")?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.bytes.get(self.pos).ok_or("unterminated JSON escape")?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or("truncated \\u escape")?;
                            let s = std::str::from_utf8(hex).map_err(|_| "bad \\u escape")?;
                            let mut unit =
                                u32::from_str_radix(s, 16).map_err(|_| "bad \\u escape")?;
                            self.pos += 4;
                            if (0xD800..0xDC00).contains(&unit) {
                                // Surrogate pair.
                                if self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u") {
                                    let hex2 = self
                                        .bytes
                                        .get(self.pos + 2..self.pos + 6)
                                        .ok_or("truncated surrogate pair")?;
                                    let s2 = std::str::from_utf8(hex2)
                                        .map_err(|_| "bad surrogate pair")?;
                                    let low = u32::from_str_radix(s2, 16)
                                        .map_err(|_| "bad surrogate pair")?;
                                    if !(0xDC00..0xE000).contains(&low) {
                                        return Err("unpaired surrogate in JSON".into());
                                    }
                                    unit = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                                    self.pos += 6;
                                } else {
                                    return Err("unpaired surrogate in JSON".into());
                                }
                            }
                            out.push(char::from_u32(unit).ok_or("invalid \\u escape")?);
                        }
                        _ => return Err("invalid JSON escape".into()),
                    }
                }
                0x00..=0x1F => return Err("control character in JSON string".into()),
                _ => {
                    // Copy the full UTF-8 sequence, decoding
                    // only its bounded bytes: validating the
                    // whole remaining suffix per character
                    // made multibyte strings quadratic.
                    let start = self.pos - 1;
                    let lead = self.bytes[start];
                    let width = if lead >= 0xF0 {
                        4
                    } else if lead >= 0xE0 {
                        3
                    } else if lead >= 0xC0 {
                        2
                    } else {
                        1
                    };
                    let end = (start + width).min(self.bytes.len());
                    let rest = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| "invalid UTF-8 in JSON")?;
                    let c = rest.chars().next().ok_or("invalid UTF-8 in JSON")?;
                    out.push(c);
                    self.pos = start + c.len_utf8();
                }
            }
            if out.len() > MAX_STRUCTURED_INPUT_BYTES {
                return Err("JSON string too large".into());
            }
        }
    }
    fn scalar(&mut self) -> Result<String, String> {
        self.ws();
        match self.bytes.get(self.pos) {
            Some(b'"') => self.string(),
            Some(b'{') | Some(b'[') => {
                Err("nested JSON values are not supported in table conversion".into())
            }
            Some(_) => {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && !matches!(self.bytes[self.pos], b',' | b'}' | b']')
                    && !self.bytes[self.pos].is_ascii_whitespace()
                {
                    self.pos += 1;
                }
                let tok = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid JSON token")?;
                if tok == "null" {
                    return Ok(String::new());
                }
                if tok == "true" || tok == "false" || is_json_number(tok) {
                    return Ok(tok.to_string());
                }
                Err(format!("invalid JSON value {tok:?}"))
            }
            None => Err("unexpected end of JSON".into()),
        }
    }
}

/// Strict JSON number grammar:
/// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
/// `f64::from_str` also accepts `inf`, `01`, `1.`, `-.5`
/// and friends, none of which is JSON; emitting them
/// would produce a CSV cell no JSON parser accepts.
fn is_json_number(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    let mut i = 0;
    if bytes.get(i) == Some(&b'-') {
        i += 1;
    }
    match bytes.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
                i += 1;
            }
        }
        _ => return false,
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        if !bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
            return false;
        }
        while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
            i += 1;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
            return false;
        }
        while bytes.get(i).is_some_and(|b| b.is_ascii_digit()) {
            i += 1;
        }
    }
    i == bytes.len()
}

/// JSON array of flat objects -> table. Header is the
/// union of keys in first-seen order; missing keys become
/// empty cells, `null` becomes empty.
pub fn json_to_table(text: &str) -> Result<Table, String> {
    check_input(text)?;
    let mut r = JsonReader {
        bytes: text.as_bytes(),
        pos: 0,
    };
    r.expect(b'[')?;
    let mut header: Vec<String> = Vec::new();
    let mut raw_rows: Vec<Vec<(String, String)>> = Vec::new();
    if r.peek() == Some(b']') {
        r.pos += 1;
    } else {
        loop {
            r.expect(b'{')?;
            let mut pairs: Vec<(String, String)> = Vec::new();
            if r.peek() == Some(b'}') {
                r.pos += 1;
            } else {
                loop {
                    let key = r.string()?;
                    if pairs.iter().any(|(k, _)| *k == key) {
                        return Err(format!("duplicate key {key:?} in JSON object"));
                    }
                    r.expect(b':')?;
                    let value = r.scalar()?;
                    if !header.contains(&key) {
                        header.push(key.clone());
                        if header.len() > MAX_TABLE_COLUMNS {
                            return Err(format!("table exceeds {MAX_TABLE_COLUMNS} columns"));
                        }
                    }
                    pairs.push((key, value));
                    match r.peek() {
                        Some(b',') => r.pos += 1,
                        Some(b'}') => {
                            r.pos += 1;
                            break;
                        }
                        _ => return Err("expected ',' or '}' in JSON object".into()),
                    }
                }
            }
            raw_rows.push(pairs);
            if raw_rows.len() > MAX_TABLE_ROWS {
                return Err(format!("table exceeds {MAX_TABLE_ROWS} rows"));
            }
            match r.peek() {
                Some(b',') => r.pos += 1,
                Some(b']') => {
                    r.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or ']' in JSON array".into()),
            }
        }
    }
    r.ws();
    if r.pos != r.bytes.len() {
        return Err("trailing characters after JSON array".into());
    }
    if header.is_empty() {
        return Err("JSON array contains no objects with keys".into());
    }
    let rows = raw_rows
        .iter()
        .map(|pairs| {
            header
                .iter()
                .map(|h| {
                    pairs
                        .iter()
                        .find(|(k, _)| k == h)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default()
                })
                .collect()
        })
        .collect();
    let table = Table { header, rows };
    table.validate()?;
    Ok(table)
}

/// CSV/TSV/etc. text -> JSON array of objects.
pub fn delimited_to_json(text: &str) -> Result<String, String> {
    let (table, _) = parse_table(text)?;
    table_to_json(&table)
}

/// JSON array of flat objects -> CSV text.
pub fn json_to_csv(text: &str) -> Result<String, String> {
    table_to_delimited(&json_to_table(text)?, Delimiter::Comma)
}

// ---------------------------------------------------------- Markdown table

/// Table -> GitHub-flavoured Markdown table. Pipes and
/// newlines in cells are escaped/flattened (documented
/// lossy step: a literal `|` becomes `\|`).
pub fn table_to_markdown(table: &Table) -> Result<String, String> {
    table.validate()?;
    let cell = |s: &str| s.replace('|', "\\|").replace(['\n', '\r'], " ");
    let mut out = String::new();
    out.push_str("| ");
    out.push_str(
        &table
            .header
            .iter()
            .map(|h| cell(h))
            .collect::<Vec<_>>()
            .join(" | "),
    );
    out.push_str(" |\n|");
    for _ in &table.header {
        out.push_str(" --- |");
    }
    out.push('\n');
    for row in &table.rows {
        out.push_str("| ");
        out.push_str(&row.iter().map(|c| cell(c)).collect::<Vec<_>>().join(" | "));
        out.push_str(" |\n");
        if out.len() > MAX_STRUCTURED_OUTPUT_BYTES {
            return Err("structured output too large".into());
        }
    }
    check_output(&out)
}

fn split_markdown_row(line: &str) -> Vec<String> {
    let trimmed = line.trim().trim_start_matches('|').trim_end_matches('|');
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'|') => {
                cur.push('|');
                chars.next();
            }
            '|' => {
                cells.push(cur.trim().to_string());
                cur = String::new();
            }
            c => cur.push(c),
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

/// Parse a Markdown table (header, `---` separator row,
/// data rows). Alignment colons in the separator are
/// accepted and discarded.
pub fn markdown_to_table(text: &str) -> Result<Table, String> {
    check_input(text)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() < 2 {
        return Err("markdown table needs a header and separator row".into());
    }
    let header = split_markdown_row(lines[0]);
    let sep = split_markdown_row(lines[1]);
    if sep.len() != header.len()
        || !sep.iter().all(|s| {
            let t = s.trim_matches(':');
            t.len() >= 1 && t.chars().all(|c| c == '-')
        })
    {
        return Err("second row is not a markdown table separator".into());
    }
    if lines.len() - 1 > MAX_TABLE_ROWS {
        return Err(format!("table exceeds {MAX_TABLE_ROWS} rows"));
    }
    let rows = lines[2..].iter().map(|l| split_markdown_row(l)).collect();
    let table = Table { header, rows };
    table.validate()?;
    Ok(table)
}

/// Markdown table -> CSV.
pub fn markdown_to_csv(text: &str) -> Result<String, String> {
    table_to_delimited(&markdown_to_table(text)?, Delimiter::Comma)
}

/// CSV/TSV/etc. -> Markdown table.
pub fn delimited_to_markdown(text: &str) -> Result<String, String> {
    let (table, _) = parse_table(text)?;
    table_to_markdown(&table)
}

// ---------------------------------------------------------------------- XML

fn xml_escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[derive(Debug)]
enum XmlNode {
    Element {
        name: String,
        attrs: String,
        children: Vec<XmlNode>,
    },
    Text(String),
    Comment(String),
    Pi(String),
    CData(String),
}

fn parse_xml(text: &str) -> Result<Vec<XmlNode>, String> {
    check_input(text)?;
    if text.to_ascii_lowercase().contains("<!doctype") {
        return Err("XML DOCTYPE is refused (no entity expansion)".into());
    }
    fn parse_nodes(
        text: &str,
        pos: &mut usize,
        depth: usize,
        closing: Option<&str>,
    ) -> Result<Vec<XmlNode>, String> {
        if depth > MAX_XML_DEPTH {
            return Err(format!("XML nested deeper than {MAX_XML_DEPTH} levels"));
        }
        let bytes = text.as_bytes();
        let mut nodes = Vec::new();
        loop {
            if *pos >= bytes.len() {
                if let Some(name) = closing {
                    return Err(format!("unclosed XML element <{name}>"));
                }
                return Ok(nodes);
            }
            if text[*pos..].starts_with("</") {
                let end = text[*pos..]
                    .find('>')
                    .map(|e| *pos + e)
                    .ok_or("unterminated closing tag")?;
                let name = text[*pos + 2..end].trim();
                match closing {
                    Some(expected) if name == expected => {
                        *pos = end + 1;
                        return Ok(nodes);
                    }
                    _ => return Err(format!("mismatched closing tag </{name}>")),
                }
            } else if text[*pos..].starts_with("<!--") {
                let end = text[*pos + 4..]
                    .find("-->")
                    .map(|e| *pos + 4 + e)
                    .ok_or("unterminated XML comment")?;
                nodes.push(XmlNode::Comment(text[*pos + 4..end].to_string()));
                *pos = end + 3;
            } else if text[*pos..].starts_with("<![CDATA[") {
                let end = text[*pos + 9..]
                    .find("]]>")
                    .map(|e| *pos + 9 + e)
                    .ok_or("unterminated CDATA section")?;
                nodes.push(XmlNode::CData(text[*pos + 9..end].to_string()));
                *pos = end + 3;
            } else if text[*pos..].starts_with("<?") {
                let end = text[*pos + 2..]
                    .find("?>")
                    .map(|e| *pos + 2 + e)
                    .ok_or("unterminated processing instruction")?;
                nodes.push(XmlNode::Pi(text[*pos + 2..end].trim().to_string()));
                *pos = end + 2;
            } else if bytes[*pos] == b'<' {
                // Opening or self-closing tag; scan respecting quotes.
                let mut i = *pos + 1;
                let mut quote: Option<u8> = None;
                while i < bytes.len() {
                    match (quote, bytes[i]) {
                        (Some(q), b) if b == q => quote = None,
                        (None, b'"') => quote = Some(b'"'),
                        (None, b'\'') => quote = Some(b'\''),
                        (None, b'>') => break,
                        (None, b'<') => return Err("'<' inside XML tag".into()),
                        _ => {}
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err("unterminated XML tag".into());
                }
                let inner = text[*pos + 1..i].trim();
                if inner.is_empty() {
                    return Err("empty XML tag".into());
                }
                let (inner, self_closing) = match inner.strip_suffix('/') {
                    Some(stripped) => (stripped.trim_end(), true),
                    None => (inner, false),
                };
                let name_end = inner
                    .find(|c: char| c.is_whitespace())
                    .unwrap_or(inner.len());
                let name = &inner[..name_end];
                if name.is_empty()
                    || !name
                        .chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
                    || name.chars().next().is_some_and(|c| c.is_numeric())
                {
                    return Err(format!("invalid XML element name {name:?}"));
                }
                let attrs = inner[name_end..].trim().to_string();
                validate_attrs(&attrs)?;
                *pos = i + 1;
                let children = if self_closing {
                    Vec::new()
                } else {
                    parse_nodes(text, pos, depth + 1, Some(name))?
                };
                nodes.push(XmlNode::Element {
                    name: name.to_string(),
                    attrs,
                    children,
                });
            } else {
                let end = text[*pos..]
                    .find('<')
                    .map(|e| *pos + e)
                    .unwrap_or(bytes.len());
                let raw = &text[*pos..end];
                if raw.contains("]]>") {
                    return Err("']]>' in XML text".into());
                }
                nodes.push(XmlNode::Text(unescape_xml(raw)?));
                *pos = end;
            }
            if nodes.len() > MAX_TABLE_ROWS * 10 {
                return Err("too many XML nodes".into());
            }
        }
    }
    fn validate_attrs(attrs: &str) -> Result<(), String> {
        // name="value" / name='value' pairs only.
        // Duplicate attribute names are not well-formed
        // XML, and a name must not start with a digit,
        // '-' or '.'.
        let mut seen: Vec<&str> = Vec::new();
        let mut rest = attrs.trim();
        while !rest.is_empty() {
            let eq = rest.find('=').ok_or("XML attribute without '='")?;
            let name = rest[..eq].trim();
            if name.is_empty()
                || !name
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic() || matches!(c, '_' | ':'))
                || !name
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
            {
                return Err(format!("invalid XML attribute name {name:?}"));
            }
            if seen.contains(&name) {
                return Err(format!("duplicate XML attribute {name:?}"));
            }
            seen.push(name);
            rest = rest[eq + 1..].trim_start();
            let quote = rest.chars().next().ok_or("missing XML attribute value")?;
            if quote != '"' && quote != '\'' {
                return Err("XML attribute values must be quoted".into());
            }
            let end = rest[1..]
                .find(quote)
                .ok_or("unterminated XML attribute value")?;
            let value = &rest[1..1 + end];
            if value.contains('<') {
                return Err("'<' in XML attribute value".into());
            }
            unescape_xml(value)?;
            rest = rest[1 + end + 1..].trim_start();
        }
        Ok(())
    }
    fn unescape_xml(raw: &str) -> Result<String, String> {
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(pos) = rest.find('&') {
            out.push_str(&rest[..pos]);
            let tail = &rest[pos + 1..];
            let semi = tail
                .find(';')
                .filter(|&s| s <= 10)
                .ok_or("unterminated XML entity")?;
            let body = &tail[..semi];
            let c = match body {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ if body.starts_with('#') => {
                    let num = &body[1..];
                    let value = if let Some(hex) = num.strip_prefix(['x', 'X']) {
                        u32::from_str_radix(hex, 16)
                    } else {
                        num.parse::<u32>()
                    }
                    .map_err(|_| format!("invalid XML entity &{body};"))?;
                    char::from_u32(value)
                        .filter(|c| *c != '\0')
                        .ok_or_else(|| format!("invalid XML entity &{body};"))?
                }
                _ => {
                    return Err(format!(
                        "unknown XML entity &{body}; (DTD entities refused)"
                    ))
                }
            };
            out.push(c);
            rest = &tail[semi + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }
    let mut pos = 0;
    let nodes = parse_nodes(text, &mut pos, 0, None)?;
    let elements = nodes
        .iter()
        .filter(|n| matches!(n, XmlNode::Element { .. }))
        .count();
    if elements != 1 {
        return Err(format!(
            "XML document must have exactly one root element (found {elements})"
        ));
    }
    if nodes
        .iter()
        .any(|n| matches!(n, XmlNode::Text(t) if !t.trim().is_empty()))
    {
        return Err("text outside the XML root element".into());
    }
    Ok(nodes)
}

fn render_xml(nodes: &[XmlNode], depth: usize, pretty: bool, out: &mut String) {
    for node in nodes {
        match node {
            XmlNode::Text(t) => {
                if pretty {
                    let trimmed = t.trim();
                    if !trimmed.is_empty() {
                        out.push_str(&"  ".repeat(depth));
                        out.push_str(&xml_escape_text(trimmed));
                        out.push('\n');
                    }
                } else {
                    out.push_str(&xml_escape_text(t));
                }
            }
            XmlNode::Comment(c) => {
                if pretty {
                    out.push_str(&"  ".repeat(depth));
                }
                out.push_str("<!--");
                out.push_str(c);
                out.push_str("-->");
                if pretty {
                    out.push('\n');
                }
            }
            XmlNode::Pi(p) => {
                if pretty {
                    out.push_str(&"  ".repeat(depth));
                }
                out.push_str("<?");
                out.push_str(p);
                out.push_str("?>");
                if pretty {
                    out.push('\n');
                }
            }
            XmlNode::CData(c) => {
                if pretty {
                    out.push_str(&"  ".repeat(depth));
                }
                out.push_str("<![CDATA[");
                out.push_str(c);
                out.push_str("]]>");
                if pretty {
                    out.push('\n');
                }
            }
            XmlNode::Element {
                name,
                attrs,
                children,
            } => {
                if pretty {
                    out.push_str(&"  ".repeat(depth));
                }
                out.push('<');
                out.push_str(name);
                if !attrs.is_empty() {
                    out.push(' ');
                    out.push_str(attrs);
                }
                let only_text = children.len() == 1
                    && matches!(&children[0], XmlNode::Text(t) if !t.contains('\n'));
                if children.is_empty() {
                    out.push_str("/>");
                    if pretty {
                        out.push('\n');
                    }
                } else if only_text {
                    out.push('>');
                    if let XmlNode::Text(t) = &children[0] {
                        out.push_str(&xml_escape_text(t.trim()));
                    }
                    out.push_str("</");
                    out.push_str(name);
                    out.push('>');
                    if pretty {
                        out.push('\n');
                    }
                } else {
                    out.push('>');
                    if pretty {
                        out.push('\n');
                    }
                    render_xml(children, depth + 1, pretty, out);
                    if pretty {
                        out.push_str(&"  ".repeat(depth));
                    }
                    out.push_str("</");
                    out.push_str(name);
                    out.push('>');
                    if pretty {
                        out.push('\n');
                    }
                }
            }
        }
    }
}

/// Validate + pretty-print XML (2-space indent; text-only
/// elements stay on one line). DTDs refused.
pub fn xml_pretty(text: &str) -> Result<String, String> {
    let nodes = parse_xml(text)?;
    let mut out = String::new();
    render_xml(&nodes, 0, true, &mut out);
    check_output(out.trim_end())
}

/// Validate + minify XML (inter-element whitespace text
/// nodes dropped; significant text preserved).
pub fn xml_minify(text: &str) -> Result<String, String> {
    fn strip_ws(nodes: Vec<XmlNode>) -> Vec<XmlNode> {
        nodes
            .into_iter()
            .filter_map(|n| match n {
                XmlNode::Text(t) if t.trim().is_empty() => None,
                XmlNode::Element {
                    name,
                    attrs,
                    children,
                } => Some(XmlNode::Element {
                    name,
                    attrs,
                    children: strip_ws(children),
                }),
                other => Some(other),
            })
            .collect()
    }
    let nodes = strip_ws(parse_xml(text)?);
    let mut out = String::new();
    render_xml(&nodes, 0, false, &mut out);
    check_output(&out)
}

// ------------------------------------------------------------------ INI/env

/// Parse INI/.env text into (section, key, value) triples.
/// Section is "" for top-level keys. `export KEY=value`
/// and quoted values are accepted; duplicate keys within a
/// section are an error.
pub fn parse_ini(text: &str) -> Result<Vec<(String, String, String)>, String> {
    check_input(text)?;
    let mut out: Vec<(String, String, String)> = Vec::new();
    let mut section = String::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let name = rest
                .strip_suffix(']')
                .ok_or_else(|| format!("line {}: unterminated section header", lineno + 1))?;
            section = name.trim().to_string();
            if section.is_empty() {
                return Err(format!("line {}: empty section name", lineno + 1));
            }
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (key, value) = match line.find(['=', ':']) {
            Some(pos) => (&line[..pos], &line[pos + 1..]),
            None => return Err(format!("line {}: expected key=value", lineno + 1)),
        };
        let key = key.trim().to_string();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!("line {}: invalid key {key:?}", lineno + 1));
        }
        let mut value = value.trim().to_string();
        // A value that opens a quote must close it:
        // `key="unterminated` is malformed, not a literal.
        if (value.starts_with('"') || value.starts_with('\''))
            && !(value.len() >= 2
                && ((value.starts_with('"') && value.ends_with('"'))
                    || (value.starts_with('\'') && value.ends_with('\''))))
        {
            return Err(format!("line {}: unterminated quoted value", lineno + 1));
        }
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            value = value[1..value.len() - 1].to_string();
        }
        if out.iter().any(|(s, k, _)| *s == section && *k == key) {
            return Err(format!("duplicate key {key:?} in section {section:?}"));
        }
        out.push((section.clone(), key, value));
        if out.len() > MAX_TABLE_ROWS {
            return Err(format!("INI input exceeds {MAX_TABLE_ROWS} entries"));
        }
    }
    if out.is_empty() {
        // Empty/comment-only input is not a config that
        // parsed clean; it is no config at all.
        return Err("INI input has no entries".into());
    }
    Ok(out)
}

/// INI/.env -> JSON object (sections become nested
/// objects, top-level keys stay at the root).
pub fn ini_to_json(text: &str) -> Result<String, String> {
    let entries = parse_ini(text)?;
    // Top-level keys and section names share one JSON
    // object namespace: `a=1` plus `[a]` would emit a
    // duplicate `"a"` key, and downstream parsers would
    // silently keep only one (shadowing).
    for (section, key, _) in &entries {
        if section.is_empty() && entries.iter().any(|(s, _, _)| !s.is_empty() && s == key) {
            return Err(format!(
                "top-level key {key:?} collides with section [{key}]"
            ));
        }
    }
    let mut sections: Vec<String> = Vec::new();
    for (section, _, _) in &entries {
        if !sections.contains(section) {
            sections.push(section.clone());
        }
    }
    let mut out = String::from("{\n");
    let mut first_block = true;
    for section in &sections {
        if !first_block {
            out.push_str(",\n");
        }
        first_block = false;
        let items: Vec<&(String, String, String)> =
            entries.iter().filter(|(s, _, _)| s == section).collect();
        if section.is_empty() {
            for (i, (_, k, v)) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str(&format!("  {}: {}", json_escape(k), json_escape(v)));
            }
        } else {
            out.push_str(&format!("  {}: {{\n", json_escape(section)));
            for (i, (_, k, v)) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str(&format!("    {}: {}", json_escape(k), json_escape(v)));
            }
            out.push_str("\n  }");
        }
    }
    out.push_str("\n}\n");
    check_output(&out)
}

// ------------------------------------------------------------ entry wrappers

/// Entry-gated CSV/TSV/etc. -> JSON (sensitive refused).
pub fn entry_delimited_to_json(entry: &Entry) -> Result<String, String> {
    refuse_sensitive_entry(entry)?;
    delimited_to_json(&entry.text)
}
/// Entry-gated JSON -> CSV (sensitive refused).
pub fn entry_json_to_csv(entry: &Entry) -> Result<String, String> {
    refuse_sensitive_entry(entry)?;
    json_to_csv(&entry.text)
}
/// Entry-gated XML pretty-print (sensitive refused).
pub fn entry_xml_pretty(entry: &Entry) -> Result<String, String> {
    refuse_sensitive_entry(entry)?;
    xml_pretty(&entry.text)
}
/// Entry-gated INI/.env -> JSON (sensitive refused; note
/// `.env` files often *are* sensitive and will be refused
/// by detection before conversion).
pub fn entry_ini_to_json(entry: &Entry) -> Result<String, String> {
    refuse_sensitive_entry(entry)?;
    ini_to_json(&entry.text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn entry(text: &str) -> Entry {
        Entry {
            id: 1,
            text: text.into(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive: false,
            copy_count: 0,
        }
    }

    #[test]
    fn csv_quoting_and_dialects() {
        let (t, d) =
            parse_table("name,note\n\"Ada, A.\",\"said \"\"hi\"\"\"\nBob,plain\n").unwrap();
        assert_eq!(d, Delimiter::Comma);
        assert_eq!(t.rows[0], vec!["Ada, A.", "said \"hi\""]);
        let (t, d) = parse_table("a\tb\n1\t2\n").unwrap();
        assert_eq!(d, Delimiter::Tab);
        assert_eq!(t.header, vec!["a", "b"]);
        assert_eq!(detect_delimiter("a;b;c"), Delimiter::Semicolon);
        assert_eq!(detect_delimiter("a|b|c"), Delimiter::Pipe);
        assert_eq!(detect_delimiter("\"a,b\",c"), Delimiter::Comma);
        assert_eq!(detect_delimiter("single"), Delimiter::Comma);
        // Multiline quoted field.
        let (t, _) = parse_table("a,b\n\"line1\nline2\",x\n").unwrap();
        assert_eq!(t.rows[0][0], "line1\nline2");
    }

    #[test]
    fn csv_errors() {
        assert!(parse_table("a,b\n1\n").is_err()); // ragged
        assert!(parse_table("a,b\n\"unterminated,2\n").is_err());
        assert!(parse_table("a,b\nx\"y,2\n").is_err()); // stray quote
        assert!(parse_table("a,b\n\"x\"y,2\n").is_err()); // after quote
        assert!(parse_table("").is_err());
    }

    #[test]
    fn csv_json_roundtrip() {
        let json = delimited_to_json("name,age\nAda,36\nBob,41\n").unwrap();
        assert!(json.contains("\"name\": \"Ada\""));
        let csv = json_to_csv(&json).unwrap();
        assert_eq!(csv, "name,age\nAda,36\nBob,41\n");
        // Union of keys, null, numbers, bools.
        let csv = json_to_csv(r#"[{"a":1,"b":true},{"a":2,"c":null}]"#).unwrap();
        assert_eq!(csv, "a,b,c\n1,true,\n2,,\n");
        assert!(json_to_csv(r#"[{"a":{"nested":1}}]"#).is_err());
        assert!(json_to_csv(r#"{"a":1}"#).is_err());
        assert!(json_to_csv(r#"[{"a":1,"a":2}]"#).is_err());
        assert!(delimited_to_json("a,a\n1,2\n").is_err()); // dup header
    }

    #[test]
    fn markdown_roundtrip() {
        let md = delimited_to_markdown("name,note\nAda,uses | pipes\n").unwrap();
        assert!(md.contains("| name | note |"));
        assert!(md.contains("uses \\| pipes"));
        let csv = markdown_to_csv(&md).unwrap();
        assert_eq!(csv, "name,note\nAda,uses | pipes\n");
        assert!(markdown_to_csv("| a |\n| nope |\n| 1 |\n").is_err());
        let t = markdown_to_table("| a | b |\n|:--|--:|\n| 1 | 2 |\n").unwrap();
        assert_eq!(t.rows[0], vec!["1", "2"]);
    }

    #[test]
    fn xml_pretty_and_minify() {
        let xml = "<root a=\"1\"><item>hi &amp; bye</item><empty/><sub><x>1</x></sub></root>";
        let pretty = xml_pretty(xml).unwrap();
        assert!(pretty.contains("<item>hi &amp; bye</item>"));
        assert!(pretty.contains("  <sub>"));
        assert_eq!(
            xml_minify(&pretty).unwrap(),
            xml.replace("<empty/>", "<empty/>")
        );
        assert!(xml_pretty("<!DOCTYPE r [<!ENTITY x \"y\">]><r>&x;</r>").is_err());
        assert!(xml_pretty("<a><b></a></b>").is_err());
        assert!(xml_pretty("<a>&nosuch;</a>").is_err());
        assert!(xml_pretty("<a b=c>x</a>").is_err());
        assert!(xml_pretty("<a/><b/>").is_err()); // two roots
        assert!(xml_pretty("text<a/>").is_err());
        assert!(xml_pretty(&format!("{}x{}", "<a>".repeat(200), "</a>".repeat(200))).is_err());
        let cdata = xml_pretty("<r><![CDATA[<not>markup]]></r>").unwrap();
        assert!(cdata.contains("<![CDATA[<not>markup]]>"));
    }

    #[test]
    fn ini_conversion() {
        let json =
            ini_to_json("# comment\ntop=1\n[server]\nhost = example.com\nport: 8080\n").unwrap();
        assert!(json.contains("\"top\": \"1\""));
        assert!(json.contains("\"server\": {"));
        assert!(json.contains("\"port\": \"8080\""));
        let env = parse_ini("export FOO=\"bar baz\"\n").unwrap();
        assert_eq!(env[0].2, "bar baz");
        assert!(parse_ini("a=1\na=2\n").is_err());
        assert!(parse_ini("[unclosed\na=1\n").is_err());
        assert!(parse_ini("no separator here\n").is_err());
    }

    #[test]
    fn sensitive_refused() {
        let secret = entry("ghp_1234567890abcdefghij");
        assert!(entry_delimited_to_json(&secret).is_err());
        assert!(entry_xml_pretty(&secret).is_err());
        assert!(entry_ini_to_json(&entry("DB_PASSWORD=hunter2hunter2")).is_err());
        // Output-side: a table cell that assembles a secret.
        assert!(delimited_to_json("k\nghp_1234567890abcdefghij\n").is_err());
    }

    #[test]
    fn caps() {
        let big = "a\n".repeat(MAX_TABLE_ROWS + 2);
        assert!(parse_table(&big).is_err());
        let wide = (0..MAX_TABLE_COLUMNS + 1)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_table(&wide).is_err());
    }
}
