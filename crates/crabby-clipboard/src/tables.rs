//! Leap-14 rich-table depth: HTML tables/lists and RTF
//! tables pasted from browsers, spreadsheets and word
//! processors, converted to a plain grid, Markdown or CSV.
//!
//! `rich` sanitises HTML and flattens RTF to text, but
//! flattening destroys the row/column structure a paste
//! into a spreadsheet or note actually needs. This module
//! keeps it:
//!
//! * HTML `<table>` extraction with `colspan`/`rowspan`
//!   expansion, header detection (`<th>` / `<thead>`),
//!   caption capture, nested-table flattening (inner text
//!   joins the host cell), entity decoding and `<br>` /
//!   block boundaries as cell line breaks;
//! * HTML list extraction (`<ul>`/`<ol>`, nested, `start`
//!   attribute) to indented Markdown / plain text;
//! * RTF table extraction (`\intbl`, `\cell`, `\row`,
//!   `\cellx` column boundaries) to the same grid;
//! * grid rendering to Markdown (pipe-escaped, alignment
//!   row) and RFC-4180 CSV (quoted where needed).
//!
//! Privacy: sensitive inputs/entries are refused before
//! any parsing; a sensitive-looking cell refuses the whole
//! conversion so secrets cannot ride out cell by cell.
//! Hostile-input caps everywhere; no panics, all slicing
//! on char boundaries found by scanning, never assumed.

use crate::model::{looks_sensitive, secret_key_strength, Entry, SecretKeyStrength};
use crate::structured::formula_guard;

/// Input byte cap for table/list conversion.
pub const MAX_TABLE_INPUT_BYTES: usize = 512 * 1024;
/// Rows kept per table.
pub const MAX_TABLE_ROWS: usize = 1_000;
/// Columns kept per table (after span expansion).
pub const MAX_TABLE_COLS: usize = 64;
/// Characters kept per cell.
pub const MAX_CELL_CHARS: usize = 4_096;
/// Tables extracted per document.
pub const MAX_TABLES: usize = 16;
/// List items extracted per document.
pub const MAX_LIST_ITEMS: usize = 2_000;
/// List nesting depth honoured.
pub const MAX_LIST_DEPTH: usize = 12;
/// Span value honoured (hostile colspan=999999 clamps).
pub const MAX_SPAN: usize = 64;

/// One extracted table: a rectangular grid (short rows
/// padded with empty cells) plus provenance counts.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for ExtractedTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtractedTable")
            .field("caption_bytes", &self.caption.as_ref().map(|c| c.len()))
            .field("columns", &self.header.as_ref().map(|h| h.len()))
            .field("rows", &self.rows.len())
            .field("truncated_cells", &self.truncated_cells)
            .field("truncated_rows", &self.truncated_rows)
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct ExtractedTable {
    pub caption: Option<String>,
    pub header: Option<Vec<String>>,
    pub rows: Vec<Vec<String>>,
    /// Cells dropped because a cap was hit.
    pub truncated_cells: usize,
    /// Rows dropped because a cap was hit.
    pub truncated_rows: usize,
}

impl ExtractedTable {
    pub fn cols(&self) -> usize {
        self.header
            .as_ref()
            .map(|h| h.len())
            .unwrap_or(0)
            .max(self.rows.iter().map(|r| r.len()).max().unwrap_or(0))
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty() && self.header.is_none()
    }

    /// Counts-only summary; never contains cell text.
    pub fn summary(&self) -> String {
        format!(
            "table {}x{}{}",
            self.rows.len(),
            self.cols(),
            if self.header.is_some() {
                " with header"
            } else {
                ""
            }
        )
    }

    /// Render guard: fields are pub, so a hand-built grid
    /// gets the same caps and sensitive re-check as an
    /// extracted one. Over-cap grids are refused, never
    /// silently truncated.
    fn guard_render(&self) -> Result<(), String> {
        if self.rows.len() > MAX_TABLE_ROWS || self.cols() > MAX_TABLE_COLS {
            return Err("table exceeds render caps".into());
        }
        let cell_ok = |c: &String| c.chars().take(MAX_CELL_CHARS + 1).count() <= MAX_CELL_CHARS;
        if self.caption.as_ref().is_some_and(|c| !cell_ok(c))
            || self
                .header
                .as_ref()
                .is_some_and(|h| h.iter().any(|c| !cell_ok(c)))
            || self.rows.iter().flatten().any(|c| !cell_ok(c))
        {
            return Err("cell exceeds render cap".into());
        }
        guard_cells(self)
    }

    /// Markdown pipe table. The header (or a synthesised
    /// `Column N` header) is always emitted because
    /// Markdown tables require one.
    pub fn to_markdown(&self) -> Result<String, String> {
        self.guard_render()?;
        let cols = self.cols().max(1);
        let header: Vec<String> = match &self.header {
            Some(h) => (0..cols)
                .map(|i| h.get(i).cloned().unwrap_or_default())
                .collect(),
            None => (0..cols).map(|i| format!("Column {}", i + 1)).collect(),
        };
        let mut out = String::new();
        if let Some(cap) = &self.caption {
            out.push_str(&format!("**{}**\n\n", md_escape(cap)));
        }
        out.push_str(&md_row(&header));
        out.push('\n');
        out.push_str(&format!("|{}|\n", vec![" --- "; cols].join("|")));
        for row in &self.rows {
            let cells: Vec<String> = (0..cols)
                .map(|i| row.get(i).cloned().unwrap_or_default())
                .collect();
            out.push_str(&md_row(&cells));
            out.push('\n');
        }
        Ok(out)
    }

    /// RFC-4180 CSV: CRLF rows, fields quoted when they
    /// contain a comma, quote or line break; quotes doubled.
    pub fn to_csv(&self) -> Result<String, String> {
        self.guard_render()?;
        let cols = self.cols();
        let mut out = String::new();
        if let Some(h) = &self.header {
            out.push_str(&csv_row(h, cols));
        }
        for row in &self.rows {
            out.push_str(&csv_row(row, cols));
        }
        Ok(out)
    }

    /// Tab-separated text for spreadsheet paste.
    pub fn to_tsv(&self) -> Result<String, String> {
        self.guard_render()?;
        let cols = self.cols();
        let mut out = String::new();
        let push = |row: &[String], out: &mut String| {
            let cells: Vec<String> = (0..cols)
                .map(|i| {
                    row.get(i)
                        .map(|c| formula_guard(&c.replace(['\t', '\n', '\r'], " ")))
                        .unwrap_or_default()
                })
                .collect();
            out.push_str(&cells.join("\t"));
            out.push('\n');
        };
        if let Some(h) = &self.header {
            push(h, &mut out);
        }
        for row in &self.rows {
            push(row, &mut out);
        }
        Ok(out)
    }
}

fn md_escape(cell: &str) -> String {
    cell.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\n', '\r'], "<br>")
}

fn md_row(cells: &[String]) -> String {
    let parts: Vec<String> = cells
        .iter()
        .map(|c| format!(" {} ", md_escape(c)))
        .collect();
    format!("|{}|", parts.join("|"))
}

fn csv_row(cells: &[String], cols: usize) -> String {
    let parts: Vec<String> = (0..cols)
        .map(|i| {
            // Spreadsheet formula guard, as in structured
            // CSV export: a cell starting `=`/`+`/`-`/`@`
            // must not evaluate when the CSV is opened.
            let guarded = formula_guard(cells.get(i).map(|s| s.as_str()).unwrap_or(""));
            let c = guarded.as_str();
            if c.contains([',', '"', '\n', '\r']) {
                format!("\"{}\"", c.replace('"', "\"\""))
            } else {
                c.to_string()
            }
        })
        .collect();
    format!("{}\r\n", parts.join(","))
}

fn guard_input(input: &str) -> Result<(), String> {
    if input.len() > MAX_TABLE_INPUT_BYTES {
        return Err(format!(
            "input is {} bytes; the limit is {}",
            input.len(),
            MAX_TABLE_INPUT_BYTES
        ));
    }
    if looks_sensitive(input) {
        return Err("sensitive content is refused".into());
    }
    Ok(())
}

fn guard_cells(table: &ExtractedTable) -> Result<(), String> {
    let check = |c: &str| looks_sensitive(c);
    if table.caption.as_deref().is_some_and(check)
        || table
            .header
            .as_ref()
            .is_some_and(|h| h.iter().any(|c| check(c)))
        || table.rows.iter().flatten().any(|c| check(c))
    {
        return Err("sensitive cell content is refused".into());
    }
    // Whole-render shapes the per-cell check cannot see:
    // a header naming a secret column over a filled row
    // (`user,password` / `alice,hunter2`) is a credential
    // dump, and a key/value row (`password | hunter2…`)
    // is an assignment split across cells. Either refuses
    // the whole conversion, per the module privacy rule.
    if let Some(header) = &table.header {
        let header_line = header.join(",");
        for row in &table.rows {
            if looks_sensitive(&format!("{header_line}\n{}", row.join(","))) {
                return Err("sensitive table content is refused".into());
            }
        }
        // Column-wise, so a ragged row shorter than the
        // header (or a plain value the joined-line
        // detector waves through) still pairs the secret
        // column with the cell under it.
        for (col, name) in header.iter().enumerate() {
            let Some(strength) = secret_key_strength(name.trim()) else {
                continue;
            };
            if table
                .rows
                .iter()
                .filter_map(|row| row.get(col))
                .any(|value| secret_cell_value(strength, value))
            {
                return Err("sensitive table content is refused".into());
            }
        }
    }
    // A caption naming the secret (`password` over a
    // one-cell grid) labels every filled cell under it.
    if let Some(caption) = &table.caption {
        if let Some(strength) = secret_key_strength(caption.trim()) {
            if table
                .rows
                .iter()
                .flatten()
                .any(|value| secret_cell_value(strength, value))
            {
                return Err("sensitive table content is refused".into());
            }
        }
    }
    for row in &table.rows {
        // Any key/value pair in the row, not just the
        // first two cells, and empty spacer cells between
        // key and value do not break the pairing
        // (`password |  | huntertwo`).
        for (i, key) in row.iter().enumerate() {
            let Some(strength) = secret_key_strength(key.trim()) else {
                continue;
            };
            if let Some(value) = row[i + 1..].iter().find(|c| !c.trim().is_empty()) {
                if secret_cell_value(strength, value) {
                    return Err("sensitive table content is refused".into());
                }
            }
        }
    }
    // Vertical key/value: the label cell sits above its
    // value (`password` / `huntertwo` in one column),
    // again skipping blank spacer rows.
    for (i, row) in table.rows.iter().enumerate() {
        for (col, key) in row.iter().enumerate() {
            let Some(strength) = secret_key_strength(key.trim()) else {
                continue;
            };
            let value = table.rows[i + 1..]
                .iter()
                .filter_map(|r| r.get(col))
                .find(|c| !c.trim().is_empty());
            if let Some(value) = value {
                if secret_cell_value(strength, value) {
                    return Err("sensitive table content is refused".into());
                }
            }
        }
    }
    Ok(())
}

/// Is `value` a plausible secret for a key cell of this
/// strength? A strong key (`password`, `api_key`) refuses
/// with any short non-placeholder value: a plain
/// alphabetic password (`sunny`, `huntertwo`) is still a
/// password. Medium keys (`pwd`, `pass`, `auth`) are also
/// ordinary words, so they need a longer or
/// credential-shaped value; code keys (`pin`, `otp`)
/// refuse on a short digit code, the shape those values
/// actually take; a cookie key needs a `name=value` pair
/// or a long token.
fn secret_cell_value(strength: SecretKeyStrength, value: &str) -> bool {
    let value = value.trim();
    if value.is_empty()
        || matches!(
            value.to_ascii_lowercase().as_str(),
            "null"
                | "none"
                | "nil"
                | "true"
                | "false"
                | "yes"
                | "no"
                | "redacted"
                | "<redacted>"
                | "***"
                | "n/a"
                | "-"
        )
    {
        return false;
    }
    let credential_shaped = value.len() >= 8
        && (value.bytes().any(|b| b.is_ascii_digit())
            || value.bytes().any(|b| !b.is_ascii_alphanumeric())
            || (value.bytes().any(|b| b.is_ascii_lowercase())
                && value.bytes().any(|b| b.is_ascii_uppercase()))
            || value.len() >= 16);
    match strength {
        SecretKeyStrength::Strong => {
            credential_shaped || (value.len() >= 4 && !value.contains(char::is_whitespace))
        }
        SecretKeyStrength::Medium => {
            credential_shaped || (value.len() >= 8 && !value.contains(char::is_whitespace))
        }
        SecretKeyStrength::Code => {
            credential_shaped
                || ((3..=8).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit()))
        }
        SecretKeyStrength::Cookie => {
            credential_shaped
                || (value.contains('=') && value.len() >= 8)
                || (value.len() >= 16 && !value.contains(char::is_whitespace))
        }
    }
}

/// Find a real close tag `</name` at or after `from`: the
/// name must be followed by tag whitespace, `/` or `>`,
/// so a fake `</scriptx>` inside a script body does not
/// end the skip and leak the rest. Byte scan, linear in
/// the remaining input (lowercasing the tail per script
/// tag was quadratic).
fn find_close_tag(input: &str, from: usize, name: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    let name = name.as_bytes();
    let mut i = from;
    while i + 2 + name.len() <= bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + 2 + name.len()].eq_ignore_ascii_case(name)
        {
            let after = bytes.get(i + 2 + name.len());
            if after.is_none_or(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'/' | b'>'))
            {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Decode the small entity set clipboard HTML actually
/// carries: named basics plus decimal/hex numeric refs.
/// Unknown entities pass through untouched; invalid code
/// points become U+FFFD. Bounded by the input cap.
pub fn decode_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        // Entity bodies are short; only look a little way.
        let window: String = tail.chars().take(12).collect();
        if let Some(semi) = window.find(';') {
            let body = &window[1..semi];
            let decoded = match body {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some('\u{00a0}'),
                "copy" => Some('©'),
                "reg" => Some('®'),
                "trade" => Some('™'),
                "hellip" => Some('…'),
                "mdash" => Some('—'),
                "ndash" => Some('–'),
                "lsquo" => Some('\u{2018}'),
                "rsquo" => Some('\u{2019}'),
                "ldquo" => Some('\u{201c}'),
                "rdquo" => Some('\u{201d}'),
                _ => {
                    let num = if let Some(hex) =
                        body.strip_prefix("#x").or_else(|| body.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16).ok()
                    } else if let Some(dec) = body.strip_prefix('#') {
                        dec.parse::<u32>().ok()
                    } else {
                        None
                    };
                    num.map(|n| char::from_u32(n).unwrap_or('\u{fffd}'))
                }
            };
            if let Some(c) = decoded {
                out.push(c);
                rest = &tail[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = &tail[1..];
    }
    out.push_str(rest);
    out
}

/// Collapse runs of ASCII whitespace to one space and trim,
/// preserving deliberate `\n` cell breaks.
fn normalise_cell(raw: &str) -> String {
    let mut out = String::new();
    for line in raw.split('\n') {
        let collapsed: Vec<&str> = line.split_whitespace().collect();
        let joined = collapsed.join(" ");
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&joined);
    }
    let trimmed = out.trim_matches('\n').trim().to_string();
    trimmed.chars().take(MAX_CELL_CHARS).collect()
}

/// A parsed tag: lowercased name, closing flag, raw attrs.
struct Tag {
    name: String,
    closing: bool,
    attrs: String,
    end: usize, // byte index just past '>'
}

/// Parse a tag at `s[start] == '<'`. Returns None for a
/// stray '<' that is really text (e.g. "a < b").
fn parse_tag(s: &str, start: usize) -> Option<Tag> {
    let bytes = s.as_bytes();
    let mut i = start + 1;
    let closing = if bytes.get(i) == Some(&b'/') {
        i += 1;
        true
    } else {
        false
    };
    if bytes.get(i) == Some(&b'!') || bytes.get(i) == Some(&b'?') {
        // Comment / doctype / PI: skip to '>' (or '-->').
        let tail = &s[start..];
        let end = if tail.starts_with("<!--") {
            tail.find("-->").map(|p| start + p + 3)?
        } else {
            tail.find('>').map(|p| start + p + 1)?
        };
        return Some(Tag {
            name: String::new(),
            closing: true,
            attrs: String::new(),
            end,
        });
    }
    let name_start = i;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
        i += 1;
    }
    if i == name_start {
        return None;
    }
    let name = s[name_start..i].to_ascii_lowercase();
    // Scan to '>' respecting quoted attribute values.
    let mut quote: Option<u8> = None;
    let attr_start = i;
    while i < bytes.len() {
        match (quote, bytes[i]) {
            (Some(q), b) if b == q => quote = None,
            (None, b'"' | b'\'') => quote = Some(bytes[i]),
            (None, b'>') => break,
            _ => {}
        }
        i += 1;
    }
    if i >= bytes.len() {
        return None; // unterminated tag: treat as text end
    }
    Some(Tag {
        name,
        closing,
        attrs: s[attr_start..i].to_string(),
        end: i + 1,
    })
}

fn attr_usize(attrs: &str, name: &str) -> Option<usize> {
    let lower = attrs.to_ascii_lowercase();
    let pos = lower.find(name)?;
    let tail = lower[pos + name.len()..].trim_start();
    let tail = tail.strip_prefix('=')?.trim_start();
    let tail = tail.trim_start_matches(['"', '\'']);
    let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn attr_i64(attrs: &str, name: &str) -> Option<i64> {
    let lower = attrs.to_ascii_lowercase();
    let pos = lower.find(name)?;
    let tail = lower[pos + name.len()..].trim_start();
    let tail = tail.strip_prefix('=')?.trim_start();
    let tail = tail.trim_start_matches(['"', '\'']);
    let num: String = tail
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    num.parse().ok()
}

/// Span-expansion state: cells carried down by rowspan.
struct SpanCarry {
    /// (column, remaining rows including current, text)
    active: Vec<(usize, usize, String)>,
}

impl SpanCarry {
    fn take_for_row(&mut self) -> Vec<(usize, String)> {
        let mut out = Vec::new();
        self.active.retain_mut(|(col, left, text)| {
            if *left > 0 {
                out.push((*col, text.clone()));
                *left -= 1;
                *left > 0
            } else {
                false
            }
        });
        out
    }
}

/// Extract every top-level HTML table (nested tables fold
/// into their host cell as text). Sensitive input refused.
pub fn extract_html_tables(input: &str) -> Result<Vec<ExtractedTable>, String> {
    guard_input(input)?;
    let mut tables = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() && tables.len() < MAX_TABLES {
        let Some(rel) = input[pos..].find('<') else {
            break;
        };
        let at = pos + rel;
        let Some(tag) = parse_tag(input, at) else {
            pos = at + 1;
            continue;
        };
        if tag.name == "table" && !tag.closing {
            let (table, next) = parse_one_table(input, tag.end);
            if !table.is_empty() {
                guard_cells(&table)?;
                tables.push(table);
            }
            pos = next.max(tag.end);
        } else {
            pos = tag.end;
        }
    }
    Ok(tables)
}

fn parse_one_table(input: &str, mut pos: usize) -> (ExtractedTable, usize) {
    let mut caption: Option<String> = None;
    let mut header: Option<Vec<String>> = None;
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut truncated_cells = 0usize;
    let mut truncated_rows = 0usize;
    let mut carry = SpanCarry { active: Vec::new() };

    // Current row/cell assembly. `cur_occupied` marks
    // columns already claimed in the current row (by a
    // real cell or a rowspan carry seeded at its column);
    // unmarked slots are placeholders a real cell fills,
    // so a carry in column 2 does not push the row's own
    // cells to columns 3+.
    let mut cur_row: Option<Vec<String>> = None;
    let mut cur_occupied: Vec<bool> = Vec::new();
    let mut cur_row_header = false;
    let mut cur_cell: Option<String> = None;
    let mut cur_colspan = 1usize;
    let mut cur_rowspan = 1usize;
    let mut in_thead = false;
    let mut in_caption = false;
    let mut caption_buf = String::new();
    let mut depth = 1usize; // nested <table> depth

    let finish_cell = |cur_cell: &mut Option<String>,
                       cur_row: &mut Option<Vec<String>>,
                       occupied: &mut Vec<bool>,
                       colspan: usize,
                       rowspan: usize,
                       truncated: &mut usize,
                       carry: &mut SpanCarry| {
        if let Some(raw) = cur_cell.take() {
            let text = normalise_cell(&decode_entities(&raw));
            let row = cur_row.get_or_insert_with(Vec::new);
            for k in 0..colspan.max(1) {
                occupied.resize(row.len(), false);
                // First unclaimed column, else append.
                let col = match occupied.iter().position(|claimed| !claimed) {
                    Some(col) => col,
                    None if row.len() < MAX_TABLE_COLS => {
                        row.push(String::new());
                        occupied.push(false);
                        row.len() - 1
                    }
                    None => {
                        *truncated += 1;
                        continue;
                    }
                };
                occupied[col] = true;
                row[col] = if k == 0 { text.clone() } else { String::new() };
                if rowspan > 1 {
                    carry.active.push((
                        col,
                        rowspan - 1,
                        if k == 0 { text.clone() } else { String::new() },
                    ));
                }
            }
        }
    };

    while pos < input.len() {
        let Some(rel) = input[pos..].find('<') else {
            let text = &input[pos..];
            if let Some(cell) = &mut cur_cell {
                cell.push_str(text);
            } else if in_caption {
                caption_buf.push_str(text);
            }
            pos = input.len();
            break;
        };
        let at = pos + rel;
        let text = &input[pos..at];
        if let Some(cell) = &mut cur_cell {
            cell.push_str(text);
        } else if in_caption {
            caption_buf.push_str(text);
        }
        let Some(tag) = parse_tag(input, at) else {
            if let Some(cell) = &mut cur_cell {
                cell.push('<');
            }
            pos = at + 1;
            continue;
        };
        pos = tag.end;
        match (tag.name.as_str(), tag.closing) {
            ("table", false) => {
                depth += 1;
                if let Some(cell) = &mut cur_cell {
                    cell.push(' ');
                }
            }
            ("table", true) => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                if let Some(cell) = &mut cur_cell {
                    cell.push(' ');
                }
            }
            // Script/style bodies are skipped at any
            // depth: nesting a table must not turn raw
            // script text into host-cell content.
            ("script" | "style", false) => {
                pos = find_close_tag(input, pos, &tag.name).unwrap_or(input.len());
            }
            _ if depth > 1 => {
                // Nested table internals: text already routed
                // to the host cell; cell boundaries become
                // spaces so words do not fuse.
                if matches!(tag.name.as_str(), "td" | "th" | "tr" | "br") {
                    if let Some(cell) = &mut cur_cell {
                        cell.push(' ');
                    }
                }
            }
            ("caption", false) => in_caption = true,
            ("caption", true) => {
                in_caption = false;
                let text = normalise_cell(&decode_entities(&caption_buf));
                if !text.is_empty() {
                    caption = Some(text);
                }
                caption_buf.clear();
            }
            ("thead", false) => in_thead = true,
            ("thead", true) => in_thead = false,
            ("tr", false) => {
                // Implicitly close any dangling row.
                finish_cell(
                    &mut cur_cell,
                    &mut cur_row,
                    &mut cur_occupied,
                    cur_colspan,
                    cur_rowspan,
                    &mut truncated_cells,
                    &mut carry,
                );
                if let Some(row) = cur_row.take() {
                    push_row(
                        row,
                        cur_row_header,
                        &mut header,
                        &mut rows,
                        &mut truncated_rows,
                    );
                }
                // Seed rowspan carry cells at their columns,
                // claimed; the placeholder slots before them
                // stay free for this row's own cells.
                let mut seeded: Vec<String> = Vec::new();
                cur_occupied = Vec::new();
                for (col, text) in carry.take_for_row() {
                    if seeded.len() <= col {
                        seeded.resize(col + 1, String::new());
                        cur_occupied.resize(col + 1, false);
                    }
                    seeded[col] = text;
                    cur_occupied[col] = true;
                }
                cur_row = Some(seeded);
                cur_row_header = in_thead;
            }
            ("tr", true) => {
                finish_cell(
                    &mut cur_cell,
                    &mut cur_row,
                    &mut cur_occupied,
                    cur_colspan,
                    cur_rowspan,
                    &mut truncated_cells,
                    &mut carry,
                );
                cur_occupied = Vec::new();
                if let Some(row) = cur_row.take() {
                    push_row(
                        row,
                        cur_row_header,
                        &mut header,
                        &mut rows,
                        &mut truncated_rows,
                    );
                }
            }
            ("td" | "th", false) => {
                finish_cell(
                    &mut cur_cell,
                    &mut cur_row,
                    &mut cur_occupied,
                    cur_colspan,
                    cur_rowspan,
                    &mut truncated_cells,
                    &mut carry,
                );
                if cur_row.is_none() {
                    cur_row = Some(Vec::new());
                    cur_occupied = Vec::new();
                }
                cur_cell = Some(String::new());
                if tag.name == "th" {
                    cur_row_header = true;
                }
                cur_colspan = attr_usize(&tag.attrs, "colspan")
                    .unwrap_or(1)
                    .clamp(1, MAX_SPAN);
                cur_rowspan = attr_usize(&tag.attrs, "rowspan")
                    .unwrap_or(1)
                    .clamp(1, MAX_SPAN);
            }
            ("td" | "th", true) => {
                finish_cell(
                    &mut cur_cell,
                    &mut cur_row,
                    &mut cur_occupied,
                    cur_colspan,
                    cur_rowspan,
                    &mut truncated_cells,
                    &mut carry,
                );
                cur_colspan = 1;
                cur_rowspan = 1;
            }
            ("br", _) => {
                if let Some(cell) = &mut cur_cell {
                    cell.push('\n');
                }
            }
            ("p" | "div" | "li", true) => {
                if let Some(cell) = &mut cur_cell {
                    cell.push('\n');
                }
            }
            _ => {}
        }
    }
    finish_cell(
        &mut cur_cell,
        &mut cur_row,
        &mut cur_occupied,
        cur_colspan,
        cur_rowspan,
        &mut truncated_cells,
        &mut carry,
    );
    if let Some(row) = cur_row.take() {
        push_row(
            row,
            cur_row_header,
            &mut header,
            &mut rows,
            &mut truncated_rows,
        );
    }
    // Rectangularise.
    let cols = header
        .as_ref()
        .map(|h| h.len())
        .unwrap_or(0)
        .max(rows.iter().map(|r| r.len()).max().unwrap_or(0))
        .min(MAX_TABLE_COLS);
    if let Some(h) = &mut header {
        h.resize(cols, String::new());
    }
    for row in &mut rows {
        row.resize(cols, String::new());
    }
    (
        ExtractedTable {
            caption,
            header,
            rows,
            truncated_cells,
            truncated_rows,
        },
        pos,
    )
}

fn push_row(
    row: Vec<String>,
    is_header: bool,
    header: &mut Option<Vec<String>>,
    rows: &mut Vec<Vec<String>>,
    truncated_rows: &mut usize,
) {
    if row.iter().all(|c| c.is_empty()) && !is_header {
        return; // spacer row
    }
    if is_header && header.is_none() && rows.is_empty() {
        *header = Some(row);
    } else if rows.len() < MAX_TABLE_ROWS {
        rows.push(row);
    } else {
        *truncated_rows += 1;
    }
}

/// One extracted list item.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for ListItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListItem")
            .field("depth", &self.depth)
            .field("ordered", &self.ordered)
            .field("number", &self.number)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct ListItem {
    pub depth: usize,
    pub ordered: bool,
    /// 1-based number for ordered items, else 0.
    pub number: i64,
    pub text: String,
}

/// Extract HTML lists (nested) in document order.
pub fn extract_html_list(input: &str) -> Result<Vec<ListItem>, String> {
    guard_input(input)?;
    let mut items: Vec<ListItem> = Vec::new();
    // Stack of (ordered, next_number).
    let mut stack: Vec<(bool, i64)> = Vec::new();
    let mut cur: Option<String> = None;
    let mut cur_meta: Option<(usize, bool, i64)> = None;
    let mut pos = 0usize;

    let finish = |cur: &mut Option<String>,
                  meta: &mut Option<(usize, bool, i64)>,
                  items: &mut Vec<ListItem>| {
        if let (Some(raw), Some((depth, ordered, number))) = (cur.take(), meta.take()) {
            let text = normalise_cell(&decode_entities(&raw));
            if items.len() < MAX_LIST_ITEMS {
                items.push(ListItem {
                    depth,
                    ordered,
                    number,
                    text,
                });
            }
        }
    };

    while pos < input.len() {
        let Some(rel) = input[pos..].find('<') else {
            if let Some(buf) = &mut cur {
                buf.push_str(&input[pos..]);
            }
            break;
        };
        let at = pos + rel;
        if let Some(buf) = &mut cur {
            buf.push_str(&input[pos..at]);
        }
        let Some(tag) = parse_tag(input, at) else {
            if let Some(buf) = &mut cur {
                buf.push('<');
            }
            pos = at + 1;
            continue;
        };
        pos = tag.end;
        match (tag.name.as_str(), tag.closing) {
            ("ul" | "ol", false) => {
                if stack.len() < MAX_LIST_DEPTH {
                    let start = attr_i64(&tag.attrs, "start").unwrap_or(1);
                    stack.push((tag.name == "ol", start));
                }
            }
            ("ul" | "ol", true) => {
                finish(&mut cur, &mut cur_meta, &mut items);
                stack.pop();
            }
            ("li", false) => {
                finish(&mut cur, &mut cur_meta, &mut items);
                let depth = stack.len().saturating_sub(1);
                if let Some((ordered, next)) = stack.last_mut() {
                    let number = if *ordered {
                        let n = attr_i64(&tag.attrs, "value").unwrap_or(*next);
                        *next = n.saturating_add(1);
                        n
                    } else {
                        0
                    };
                    cur_meta = Some((depth, *ordered, number));
                    cur = Some(String::new());
                }
            }
            ("li", true) => finish(&mut cur, &mut cur_meta, &mut items),
            ("br", _) => {
                if let Some(buf) = &mut cur {
                    buf.push('\n');
                }
            }
            ("script" | "style", false) => {
                pos = find_close_tag(input, pos, &tag.name).unwrap_or(input.len());
            }
            _ => {}
        }
    }
    finish(&mut cur, &mut cur_meta, &mut items);
    if items.iter().any(|i| looks_sensitive(&i.text)) {
        return Err("sensitive list content is refused".into());
    }
    Ok(items)
}

/// Render list items as indented Markdown. Hand-built
/// items get the same caps and sensitive re-check as
/// extracted ones; over-cap input is refused.
pub fn list_to_markdown(items: &[ListItem]) -> Result<String, String> {
    if items.len() > MAX_LIST_ITEMS {
        return Err("list exceeds render cap".into());
    }
    if items.iter().any(|i| {
        i.text.chars().take(MAX_CELL_CHARS + 1).count() > MAX_CELL_CHARS || looks_sensitive(&i.text)
    }) {
        return Err("sensitive or over-cap list content is refused".into());
    }
    let mut out = String::new();
    for item in items {
        let indent = "  ".repeat(item.depth.min(MAX_LIST_DEPTH));
        let marker = if item.ordered {
            format!("{}. ", item.number)
        } else {
            "- ".to_string()
        };
        let text = item.text.replace('\n', " ");
        // A list item starting with a formula marker must
        // not render bare: downstream spreadsheet/markdown
        // consumers may evaluate it. Backslash-escape the
        // leading marker so it renders as literal text.
        let text = if text
            .trim_start()
            .starts_with(['=', '+', '-', '@', '|', '\u{ff1d}'])
        {
            let lead = text.len() - text.trim_start().len();
            format!("{}\\{}", &text[..lead], &text[lead..])
        } else {
            text
        };
        out.push_str(&format!("{indent}{marker}{text}\n"));
    }
    Ok(out)
}

/// Append to the RTF cell under construction, honouring
/// the per-cell char cap in O(1) via the running count.
fn push_cell_char(cell: &mut String, count: &mut usize, c: char) {
    if *count < MAX_CELL_CHARS {
        cell.push(c);
        *count += 1;
    }
}

/// Extract a table from RTF: rows end at `\row`, cells at
/// `\cell`, cell text is the `\intbl` run. Formatting
/// groups (font tables, colour tables, `\*` destinations)
/// are skipped; `\'hh` and `\uN` escapes decode.
pub fn extract_rtf_table(input: &str) -> Result<ExtractedTable, String> {
    guard_input(input)?;
    if !input.trim_start().starts_with("{\\rtf") {
        return Err("input is not RTF".into());
    }
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut cur_row: Vec<String> = Vec::new();
    let mut cur_cell = String::new();
    // Incremental char count: recounting the cell per
    // input char is quadratic over the input cap.
    let mut cur_cell_chars = 0usize;
    let mut in_table = false;
    let mut truncated_rows = 0usize;
    let mut truncated_cells = 0usize;

    let chars: Vec<char> = input.chars().take(MAX_TABLE_INPUT_BYTES).collect();
    let mut i = 0usize;
    let mut skip_depth: Option<usize> = None;
    let mut depth = 0usize;
    // Destination groups whose text is not document text.
    const SKIP_DEST: &[&str] = &[
        "fonttbl",
        "colortbl",
        "stylesheet",
        "info",
        "pict",
        "object",
        "header",
        "footer",
        "footnote",
        "annotation",
        "generator",
        "themedata",
        "colorschememapping",
    ];

    while i < chars.len() {
        let c = chars[i];
        match c {
            '{' => {
                depth += 1;
                i += 1;
            }
            '}' => {
                if skip_depth == Some(depth) {
                    skip_depth = None;
                }
                depth = depth.saturating_sub(1);
                i += 1;
            }
            '\\' => {
                i += 1;
                if i >= chars.len() {
                    break;
                }
                let c2 = chars[i];
                if c2 == '\'' {
                    // \'hh hex byte (cp1252-ish; map high bytes
                    // through Latin-1, close enough for cells).
                    let hex: String = chars[i + 1..].iter().take(2).collect();
                    if let Ok(n) = u8::from_str_radix(&hex, 16) {
                        if skip_depth.is_none() && in_table {
                            push_cell_char(&mut cur_cell, &mut cur_cell_chars, n as char);
                        }
                        i += 3;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if !c2.is_ascii_alphabetic() {
                    // Control symbol: \{ \} \\ \~ \- \_ \*
                    if skip_depth.is_none() && in_table {
                        match c2 {
                            '{' | '}' | '\\' => {
                                push_cell_char(&mut cur_cell, &mut cur_cell_chars, c2)
                            }
                            '~' => push_cell_char(&mut cur_cell, &mut cur_cell_chars, '\u{00a0}'),
                            '-' => {}
                            '_' => push_cell_char(&mut cur_cell, &mut cur_cell_chars, '-'),
                            _ => {}
                        }
                    }
                    if c2 == '*' {
                        // \* marks an ignorable destination.
                        skip_depth = Some(depth);
                    }
                    i += 1;
                    continue;
                }
                // Control word: letters, optional signed
                // number, optional single space delimiter.
                let start = i;
                while i < chars.len() && chars[i].is_ascii_alphabetic() {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                let num_start = i;
                if i < chars.len() && chars[i] == '-' {
                    i += 1;
                }
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                let num: Option<i64> = if i > num_start {
                    chars[num_start..i].iter().collect::<String>().parse().ok()
                } else {
                    None
                };
                if i < chars.len() && chars[i] == ' ' {
                    i += 1;
                }
                if SKIP_DEST.contains(&word.as_str()) && skip_depth.is_none() {
                    skip_depth = Some(depth);
                    continue;
                }
                if skip_depth.is_some() {
                    continue;
                }
                match word.as_str() {
                    "intbl" => in_table = true,
                    "cell" => {
                        if in_table {
                            if cur_row.len() < MAX_TABLE_COLS {
                                cur_row.push(normalise_cell(&cur_cell));
                            } else {
                                truncated_cells += 1;
                            }
                            cur_cell.clear();
                            cur_cell_chars = 0;
                        }
                    }
                    "row" => {
                        if in_table {
                            // A trailing cell without \cell.
                            if !cur_cell.trim().is_empty() {
                                if cur_row.len() < MAX_TABLE_COLS {
                                    cur_row.push(normalise_cell(&cur_cell));
                                } else {
                                    truncated_cells += 1;
                                }
                            }
                            cur_cell.clear();
                            cur_cell_chars = 0;
                            if !cur_row.is_empty() {
                                if rows.len() < MAX_TABLE_ROWS {
                                    rows.push(std::mem::take(&mut cur_row));
                                } else {
                                    truncated_rows += 1;
                                    cur_row.clear();
                                }
                            }
                            in_table = false;
                        }
                    }
                    "par" | "line" => {
                        if in_table {
                            push_cell_char(&mut cur_cell, &mut cur_cell_chars, '\n');
                        }
                    }
                    "tab" => {
                        if in_table {
                            push_cell_char(&mut cur_cell, &mut cur_cell_chars, ' ');
                        }
                    }
                    "u" => {
                        if in_table {
                            if let Some(n) = num {
                                let code = if n < 0 { n + 65536 } else { n };
                                if let Some(ch) = u32::try_from(code).ok().and_then(char::from_u32)
                                {
                                    push_cell_char(&mut cur_cell, &mut cur_cell_chars, ch);
                                }
                            }
                            // Skip the fallback character.
                            if i < chars.len() && chars[i] != '\\' && chars[i] != '{' {
                                i += 1;
                            }
                        }
                    }
                    _ => {}
                }
            }
            '\r' | '\n' => i += 1,
            _ => {
                if skip_depth.is_none() && in_table {
                    push_cell_char(&mut cur_cell, &mut cur_cell_chars, c);
                }
                i += 1;
            }
        }
    }
    if rows.is_empty() {
        return Err("no RTF table found".into());
    }
    let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
    for row in &mut rows {
        row.resize(cols, String::new());
    }
    let table = ExtractedTable {
        caption: None,
        header: None,
        rows,
        truncated_cells,
        truncated_rows,
    };
    guard_cells(&table)?;
    Ok(table)
}

/// Entry wrapper: sensitive entries refused (re-detected).
pub fn entry_tables(entry: &Entry) -> Result<Vec<ExtractedTable>, String> {
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    if entry.text.trim_start().starts_with("{\\rtf") {
        return Ok(vec![extract_rtf_table(&entry.text)?]);
    }
    extract_html_tables(&entry.text)
}

/// Counts-only report for agent/audit use.
#[derive(Clone, Debug, PartialEq)]
pub struct TableReport {
    pub tables: usize,
    pub total_rows: usize,
    pub max_cols: usize,
    pub list_items: usize,
}

pub fn table_report(input: &str) -> Result<TableReport, String> {
    let tables = if input.trim_start().starts_with("{\\rtf") {
        vec![extract_rtf_table(input)?]
    } else {
        extract_html_tables(input)?
    };
    let list_items = if input.trim_start().starts_with("{\\rtf") {
        0
    } else {
        extract_html_list(input)?.len()
    };
    Ok(TableReport {
        tables: tables.len(),
        total_rows: tables.iter().map(|t| t.rows.len()).sum(),
        max_cols: tables.iter().map(|t| t.cols()).max().unwrap_or(0),
        list_items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Source};

    fn entry(text: &str, sensitive: bool) -> Entry {
        Entry {
            id: 1,
            text: text.into(),
            kind: classify(text),
            pinned: false,
            created_unix: 0,
            source: Source::Manual,
            sensitive,
            copy_count: 0,
        }
    }

    #[test]
    fn html_table_with_header_and_entities() {
        let html = "<table><caption>Sales &amp; Costs</caption>\
            <tr><th>Name</th><th>Qty</th></tr>\
            <tr><td>Apples</td><td>3</td></tr>\
            <tr><td>Pears &lt;ripe&gt;</td><td>5</td></tr></table>";
        let tables = extract_html_tables(html).unwrap();
        assert_eq!(tables.len(), 1);
        let t = &tables[0];
        assert_eq!(t.caption.as_deref(), Some("Sales & Costs"));
        assert_eq!(t.header.as_ref().unwrap(), &vec!["Name", "Qty"]);
        assert_eq!(t.rows[1][0], "Pears <ripe>");
        let md = t.to_markdown().unwrap();
        assert!(md.contains("| Name | Qty |"));
        assert!(md.contains("| Apples | 3 |"));
        let csv = t.to_csv().unwrap();
        assert!(csv.starts_with("Name,Qty\r\n"));
        assert!(csv.contains("Apples,3\r\n"));
    }

    #[test]
    fn colspan_rowspan_expand() {
        let html = "<table><tr><td colspan=\"2\">wide</td><td>c</td></tr>\
            <tr><td rowspan=\"2\">tall</td><td>x</td><td>y</td></tr>\
            <tr><td>p</td><td>q</td></tr></table>";
        let t = &extract_html_tables(html).unwrap()[0];
        assert_eq!(t.rows[0], vec!["wide", "", "c"]);
        assert_eq!(t.rows[1], vec!["tall", "x", "y"]);
        assert_eq!(t.rows[2], vec!["tall", "p", "q"]);
    }

    #[test]
    fn csv_quoting_and_md_escaping() {
        let t = ExtractedTable {
            caption: None,
            header: Some(vec!["a|b".into(), "c,d".into()]),
            rows: vec![vec!["say \"hi\"".into(), "line1\nline2".into()]],
            truncated_cells: 0,
            truncated_rows: 0,
        };
        assert!(t.to_markdown().unwrap().contains("a\\|b"));
        let csv = t.to_csv().unwrap();
        assert!(csv.contains("\"c,d\""));
        assert!(csv.contains("\"say \"\"hi\"\"\""));
        assert!(csv.contains("\"line1\nline2\""));
        assert!(t.to_tsv().unwrap().contains("line1 line2"));
    }

    #[test]
    fn nested_table_folds_into_cell_and_script_skipped() {
        let html = "<table><tr><td>outer <table><tr><td>inner1</td>\
            <td>inner2</td></tr></table></td><td>b</td></tr></table>\
            <script>alert(1)</script>";
        let tables = extract_html_tables(html).unwrap();
        assert_eq!(tables.len(), 1);
        assert!(tables[0].rows[0][0].contains("inner1"));
        assert!(tables[0].rows[0][0].contains("inner2"));
        assert!(!tables[0].rows[0][0].contains("alert"));
    }

    #[test]
    fn lists_nested_ordered_start() {
        let html = "<ol start=\"3\"><li>three</li><li>four<ul><li>sub</li>\
            </ul></li><li>five</li></ol>";
        let items = extract_html_list(html).unwrap();
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].number, 3);
        assert_eq!(items[2].depth, 1);
        assert!(!items[2].ordered);
        let md = list_to_markdown(&items).unwrap();
        assert!(md.contains("3. three"));
        assert!(md.contains("  - sub"));
        assert!(md.contains("5. five"));
    }

    #[test]
    fn rtf_table_extraction() {
        let rtf = "{\\rtf1\\ansi {\\fonttbl {\\f0 Arial;}}\
            \\trowd \\cellx2000 \\cellx4000 \\intbl Name\\cell Qty\\cell\\row\
            \\trowd \\cellx2000 \\cellx4000 \\intbl Apples\\cell 3\\cell\\row}";
        let t = extract_rtf_table(rtf).unwrap();
        assert_eq!(t.rows.len(), 2);
        assert_eq!(t.rows[0], vec!["Name", "Qty"]);
        assert_eq!(t.rows[1], vec!["Apples", "3"]);
        assert!(extract_rtf_table("plain").is_err());
        assert!(extract_rtf_table("{\\rtf1 no table}").is_err());
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        for s in [
            "<table><tr><td colspan=\"999999999\">x",
            "<table><tr><td rowspan=\"-5\">x</td>",
            "<table><td>unclosed",
            "<><><table",
            "<table><tr><td title=\"a>b\">x</td></tr></table>",
            "&amp;&#xZZ;&#99999999999;&unknown;",
            "{\\rtf1 \\intbl \\cell\\row",
            "{\\rtf1 \\'zz \\u-99999? \\intbl a\\cell\\row}",
            "<ul><li>".repeat(500).as_str(),
            "<table>".repeat(200).as_str(),
        ] {
            let _ = extract_html_tables(s);
            let _ = extract_html_list(s);
            let _ = extract_rtf_table(s);
            let _ = decode_entities(s);
        }
        let big = format!("<table>{}</table>", "<tr><td>x</td></tr>".repeat(5_000));
        let t = extract_html_tables(&big).unwrap();
        assert!(t[0].rows.len() <= MAX_TABLE_ROWS);
        assert!(t[0].truncated_rows > 0);
    }

    #[test]
    fn sensitive_refused_everywhere() {
        let secret = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
        assert!(
            extract_html_tables(&format!("<table><tr><td>{secret}</td></tr></table>")).is_err()
        );
        assert!(entry_tables(&entry(secret, false)).is_err()); // flag cleared, re-detected
        assert!(entry_tables(&entry("<table><tr><td>x</td></tr></table>", true)).is_err());
        assert!(extract_html_list(&format!("<ul><li>{secret}</li></ul>")).is_err());
    }

    #[test]
    fn report_is_counts_only() {
        let r = table_report("<table><tr><td>a</td><td>b</td></tr></table><ul><li>x</li></ul>")
            .unwrap();
        assert_eq!(r.tables, 1);
        assert_eq!(r.total_rows, 1);
        assert_eq!(r.max_cols, 2);
        assert_eq!(r.list_items, 1);
    }

    #[test]
    fn handbuilt_render_refuses_sensitive_and_overcap() {
        let secret = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
        let t = ExtractedTable {
            caption: None,
            header: None,
            rows: vec![vec![secret.into()]],
            truncated_cells: 0,
            truncated_rows: 0,
        };
        assert!(t.to_markdown().is_err());
        assert!(t.to_csv().is_err());
        assert!(t.to_tsv().is_err());
        let big_cell = ExtractedTable {
            caption: None,
            header: None,
            rows: vec![vec!["x".repeat(MAX_CELL_CHARS + 1)]],
            truncated_cells: 0,
            truncated_rows: 0,
        };
        assert!(big_cell.to_markdown().is_err());
        let many_rows = ExtractedTable {
            caption: None,
            header: None,
            rows: vec![vec!["x".into()]; MAX_TABLE_ROWS + 1],
            truncated_cells: 0,
            truncated_rows: 0,
        };
        assert!(many_rows.to_csv().is_err());
        let items = vec![ListItem {
            depth: 0,
            ordered: false,
            number: 0,
            text: secret.into(),
        }];
        assert!(list_to_markdown(&items).is_err());
    }

    #[test]
    fn rtf_huge_cell_capped() {
        // One cell far past MAX_CELL_CHARS via plain text
        // and via \'hh escapes: both paths cap.
        let body = "a".repeat(MAX_CELL_CHARS * 3);
        let rtf = format!("{{\\rtf1 \\intbl {body}\\cell\\row}}");
        let t = extract_rtf_table(&rtf).unwrap();
        assert!(t.rows[0][0].chars().count() <= MAX_CELL_CHARS);
        let esc = "\\'61".repeat(MAX_CELL_CHARS * 3);
        let rtf2 = format!("{{\\rtf1 \\intbl {esc}\\cell\\row}}");
        let t2 = extract_rtf_table(&rtf2).unwrap();
        assert!(t2.rows[0][0].chars().count() <= MAX_CELL_CHARS);
    }
}
