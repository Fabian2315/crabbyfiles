//! History interchange: export to and import from JSON, CSV
//! and plain text, so a history can move between machines,
//! be inspected in a spreadsheet, or be seeded from a file
//! without going through the on-disk store format.
//!
//! Privacy stance, same as persistence: sensitive entries
//! (stored flag OR re-detection) are **never exported**, in
//! any format, and sensitive-looking candidates are **never
//! imported** — an import file must not become a way to plant
//! a secret into history (or to probe whether one is already
//! there: a sensitive candidate is counted as skipped
//! whether or not it duplicates an existing entry). Counts
//! are reported; contents never are.
//!
//! Formats:
//! - JSON export is an object
//!   `{"format":"crabby-clipboard-export","version":1,
//!   "entries":[{text,pinned,created_unix,copy_count,source,
//!   kind}, ...]}`, newest first. Import also accepts a bare
//!   array of strings and a bare array of objects with a
//!   `text` field (the other fields optional), which covers
//!   exports from other clipboard tools.
//! - CSV export has the header
//!   `text,pinned,created_unix,copy_count,source,kind` with
//!   RFC 4180 quoting. A text cell that a spreadsheet would
//!   read as a formula (leading `=`, `+`, `-`, `@`, tab or
//!   CR, or `'` followed by one of those) is prefixed with
//!   `'` on export and the prefix is stripped on import, so
//!   the round trip is exact and opening the file in a
//!   spreadsheet cannot execute entry text. Import maps
//!   columns by header name when a header row naming a
//!   `text` column is present, and otherwise reads the
//!   first column as text.
//! - Text export joins entries with a line containing only
//!   `---`. Import splits on such lines; a file with none
//!   is a single entry. Honest limit: an entry that itself
//!   contains a `---`-only line does not survive a text
//!   round trip as one entry — use JSON for exactness.
//!
//! Import is bounded ([`MAX_IMPORT_BYTES`],
//! [`MAX_IMPORT_ENTRIES`]), depth-capped for JSON, and every
//! candidate passes the model's own validation (non-empty,
//! size cap, dedupe, history cap/byte budget) via
//! `History::add`, so a hostile file cannot break the
//! invariants the rest of the model relies on. Imported
//! timestamps in the future or before the epoch are clamped
//! to the import time; unknown sources become
//! [`Source::Manual`]. Entries are applied oldest-first so
//! the newest-first export order is preserved in history.

use crate::model::{looks_sensitive, AddOutcome, History, Source, MAX_ENTRY_BYTES};

/// Largest import file accepted, in bytes. A full history
/// (200 unpinned x 256 KiB, plus pinned) exports well inside
/// this; anything bigger is not a clipboard export.
pub const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
/// Most candidates a single import will consider; further
/// candidates are counted in [`ImportReport::truncated`]
/// instead of being applied.
pub const MAX_IMPORT_ENTRIES: usize = 5_000;
/// Byte budget for one export: entry text charged before
/// the sensitivity scan (flag-set sensitive entries are
/// O(1) and charged nothing), so a forged history cannot
/// make export scan or materialise unbounded text. Equal
/// to the import cap so a genuine export round-trips;
/// entries past the budget are counted in
/// [`ExportOutcome::truncated`], never silently dropped.
pub const MAX_EXPORT_BYTES: usize = MAX_IMPORT_BYTES;
/// JSON nesting cap for import parsing (exports nest 3 deep).
const JSON_MAX_DEPTH: usize = 64;
/// Total JSON values accepted in one import, so a small file
/// of `[[[[...` or millions of `null`s cannot expand into
/// unbounded memory. 5,000 entries x ~8 values fits easily.
const JSON_MAX_VALUES: usize = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
    Text,
}

impl ExportFormat {
    pub fn token(self) -> &'static str {
        match self {
            ExportFormat::Json => "json",
            ExportFormat::Csv => "csv",
            ExportFormat::Text => "text",
        }
    }
    pub fn from_token(token: &str) -> Option<ExportFormat> {
        match token.to_ascii_lowercase().as_str() {
            "json" => Some(ExportFormat::Json),
            "csv" => Some(ExportFormat::Csv),
            "text" | "txt" => Some(ExportFormat::Text),
            _ => None,
        }
    }
    /// Sniff an import file's format: JSON if the first
    /// non-whitespace byte opens an object/array, CSV if the
    /// first line is a header naming a `text` column or
    /// carries the export header, plain text otherwise.
    /// Sniffing is a convenience for `--import`; callers who
    /// know the format should pass it explicitly.
    pub fn detect(text: &str) -> ExportFormat {
        let trimmed = text.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            return ExportFormat::Json;
        }
        // Stream the cells: a hostile first line of a
        // million commas must not allocate a String per
        // comma just to sniff the format.
        let first_line = trimmed.lines().next().unwrap_or("");
        let mut cells = 0usize;
        let mut has_text = false;
        for cell in first_line.split(',') {
            cells += 1;
            if cell.trim().trim_matches('"').eq_ignore_ascii_case("text") {
                has_text = true;
            }
            if has_text && cells > 1 {
                return ExportFormat::Csv;
            }
        }
        ExportFormat::Text
    }
}

/// Result of an export: the serialised text plus exactly
/// what was included and what privacy withheld.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportOutcome {
    pub text: String,
    pub exported: usize,
    /// Sensitive entries withheld (never exported).
    pub withheld_sensitive: usize,
    /// Entries not exported for non-privacy reasons:
    /// past the examined cap or the scan/output byte
    /// budget (the export is then a prefix of the
    /// history), or empty/whitespace/duplicate-text
    /// entries import could never round-trip. Never
    /// silently partial: exported + withheld_sensitive
    /// + truncated accounts for every entry examined
    /// or skipped by a cap.
    pub truncated: usize,
}

/// Hand-written `Debug`: export text is clipboard content
/// and must not ride a `{:?}` into logs.
impl std::fmt::Debug for ExportOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportOutcome")
            .field("text_bytes", &self.text.len())
            .field("exported", &self.exported)
            .field("withheld_sensitive", &self.withheld_sensitive)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Export history newest-first. Sensitive entries are
/// withheld in every format, as are empty/whitespace
/// and duplicate-text entries (counted in `truncated`),
/// so `exported` is exactly what an import round-trip
/// adds; see module docs.
pub fn export_history(history: &History, format: ExportFormat) -> ExportOutcome {
    let mut exported = 0usize;
    let mut withheld_sensitive = 0usize;
    let mut truncated = 0usize;
    // Framing is output too: JSON field names/numbers,
    // CSV columns and text separators were uncharged, so
    // a full-budget export exceeded the import cap while
    // reporting truncated=0 and could not round-trip.
    // Charge a worst-case per-entry framing plus the
    // format header up front.
    let (mut charged, framing) = match format {
        ExportFormat::Json => (128usize, 192usize),
        ExportFormat::Csv => (64usize, 96usize),
        ExportFormat::Text => (0usize, 8usize),
    };
    let mut visible = Vec::new();
    // Texts already exported: a duplicate-text entry
    // would import as a duplicate, not a new entry, so
    // exporting it would overstate the round-trip count.
    let mut exported_texts: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Examined cap: flagged-sensitive entries skip the
    // byte charge, so a forged history of them must
    // still stop somewhere and report truncation.
    const MAX_EXPORT_EXAMINED: usize = 10_000;
    for (index, entry) in history.entries.iter().enumerate() {
        if index >= MAX_EXPORT_EXAMINED {
            truncated += history.entries.len() - index;
            break;
        }
        if entry.sensitive {
            withheld_sensitive += 1;
            continue;
        }
        // Length first: an over-cap hand-built entry is
        // truncated from its size alone, never scanned.
        if entry.text.len() > MAX_ENTRY_BYTES {
            truncated += history.entries.len() - index;
            break;
        }
        // Empty/whitespace and duplicate-text entries
        // cannot round-trip (import refuses the first,
        // dedupes the second), so they are withheld and
        // counted in `truncated`, not `exported` — and
        // charged no output budget. A duplicate of an
        // exported text is non-sensitive by construction.
        if entry.text.trim().is_empty() || exported_texts.contains(entry.text.as_str()) {
            truncated += 1;
            continue;
        }
        // The charge estimates escaped output size so a
        // history of control characters cannot amplify
        // past the budget in JSON/CSV form.
        let escape_extra = entry
            .text
            .bytes()
            .filter(|b| *b < 0x20 || matches!(b, b'"' | b'\\'))
            .count()
            .saturating_mul(5);
        let cost = entry
            .text
            .len()
            .saturating_add(escape_extra)
            .saturating_add(framing);
        if charged.saturating_add(cost) > MAX_EXPORT_BYTES {
            truncated += history.entries.len() - index;
            break;
        }
        charged = charged.saturating_add(cost);
        if entry.is_sensitive() {
            withheld_sensitive += 1;
        } else {
            exported += 1;
            exported_texts.insert(entry.text.as_str());
            visible.push(entry);
        }
    }
    let text = match format {
        ExportFormat::Json => export_json(&visible),
        ExportFormat::Csv => export_csv(&visible),
        ExportFormat::Text => visible
            .iter()
            .map(|e| e.text.as_str())
            .collect::<Vec<_>>()
            .join("\n---\n"),
    };
    ExportOutcome {
        text,
        exported,
        withheld_sensitive,
        truncated,
    }
}

fn export_json(entries: &[&crate::model::Entry]) -> String {
    let mut out =
        String::from("{\"format\":\"crabby-clipboard-export\",\"version\":1,\"entries\":[");
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"text\":");
        push_json_string(&mut out, &e.text);
        out.push_str(&format!(
            ",\"pinned\":{},\"created_unix\":{},\"copy_count\":{},\"source\":",
            e.pinned, e.created_unix, e.copy_count
        ));
        push_json_string(&mut out, e.source.token());
        out.push_str(",\"kind\":");
        push_json_string(&mut out, e.kind.label());
        out.push('}');
    }
    out.push_str("]}");
    out
}

/// Append `text` as a JSON string literal. Control
/// characters are `\u00XX`-escaped so the export is valid
/// JSON for any entry the model can hold.
pub(crate) fn push_json_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn export_csv(entries: &[&crate::model::Entry]) -> String {
    let mut out = String::from("text,pinned,created_unix,copy_count,source,kind\n");
    for e in entries {
        push_csv_cell(&mut out, &formula_guard(&e.text));
        out.push_str(&format!(
            ",{},{},{},",
            if e.pinned { 1 } else { 0 },
            e.created_unix,
            e.copy_count
        ));
        push_csv_cell(&mut out, e.source.token());
        out.push(',');
        push_csv_cell(&mut out, e.kind.label());
        out.push('\n');
    }
    out
}

/// Prefix a leading `'` when a spreadsheet would treat the
/// cell as a formula (or when it already looks like a
/// guarded formula, so unguarding on import stays exact).
/// Would a spreadsheet evaluate this cell? Padding a
/// spreadsheet strips (space/tab/CR/VT/FF/BOM) before the
/// formula sigil does not make it text (` =cmd`,
/// `\u{feff}=cmd` still evaluate in some importers).
fn formula_dangerous(text: &str) -> bool {
    text.trim_start_matches([' ', '\t', '\r', '\u{b}', '\u{c}', '\u{feff}'])
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@'))
}

fn formula_guard(text: &str) -> String {
    // Also guard an already-guarded cell so unguarding on
    // import stays exact.
    let needs = formula_dangerous(text) || text.strip_prefix('\'').is_some_and(formula_dangerous);
    if needs {
        format!("'{text}")
    } else {
        text.to_string()
    }
}

fn formula_unguard(text: &str) -> &str {
    // Inverse of `formula_guard`: strip one leading `'`
    // when what follows is formula-dangerous (padding
    // included), or is itself a guarded formula.
    let Some(rest) = text.strip_prefix('\'') else {
        return text;
    };
    if formula_dangerous(rest) || rest.strip_prefix('\'').is_some_and(formula_dangerous) {
        rest
    } else {
        text
    }
}

fn push_csv_cell(out: &mut String, cell: &str) {
    if cell.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for c in cell.chars() {
            if c == '"' {
                out.push_str("\"\"");
            } else {
                out.push(c);
            }
        }
        out.push('"');
    } else {
        out.push_str(cell);
    }
}

/// Outcome of an import: counts only, never contents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// New entries that landed in history.
    pub added: usize,
    /// Candidates already present (pin/copy count absorbed).
    pub duplicates: usize,
    /// Sensitive-looking candidates refused, always.
    pub skipped_sensitive: usize,
    /// Empty/oversized/malformed candidates, and candidates
    /// the history cap evicted before they could land.
    pub skipped_invalid: usize,
    /// Candidates past [`MAX_IMPORT_ENTRIES`], not applied.
    pub truncated: usize,
    /// Pre-existing entries the history cap evicted during
    /// the import. Importing into a full history is not
    /// free, and the report must say so.
    pub evicted_existing: usize,
}

impl ImportReport {
    pub fn summary(&self) -> String {
        format!(
            "imported {} new, {} duplicate, {} sensitive refused, {} invalid, {} over the import limit, {} existing evicted",
            self.added,
            self.duplicates,
            self.skipped_sensitive,
            self.skipped_invalid,
            self.truncated,
            self.evicted_existing
        )
    }
}

struct Candidate {
    text: String,
    pinned: bool,
    created_unix: Option<i64>,
    copy_count: u32,
    source: Source,
}

/// Import `text` in `format` into `history`. The whole file
/// is parsed before anything is applied, so a malformed
/// file changes nothing; individual invalid candidates are
/// counted in the report rather than failing the import.
pub fn import_into(
    history: &mut History,
    text: &str,
    format: ExportFormat,
    now_unix: i64,
) -> Result<ImportReport, String> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(format!(
            "import is {} bytes; the limit is {MAX_IMPORT_BYTES}",
            text.len()
        ));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // Parsers materialise at most the entry cap and
    // count the rest: a 16 MiB file of separators or
    // commas must not allocate millions of candidates
    // before the cap is applied.
    let (mut candidates, counted_truncated) = match format {
        ExportFormat::Json => parse_json_candidates(text)?,
        ExportFormat::Csv => parse_csv_candidates(text)?,
        ExportFormat::Text => parse_text_candidates(text),
    };
    let mut report = ImportReport::default();
    report.truncated = counted_truncated;
    if candidates.len() > MAX_IMPORT_ENTRIES {
        report.truncated += candidates.len() - MAX_IMPORT_ENTRIES;
        candidates.truncate(MAX_IMPORT_ENTRIES);
    }
    let pre_existing_ids: std::collections::HashSet<u64> =
        history.entries.iter().map(|e| e.id).collect();
    let mut added_ids: Vec<u64> = Vec::new();
    // Candidates arrive newest-first (export order); apply
    // oldest-first so `add` leaves the newest at the front.
    for candidate in candidates.into_iter().rev() {
        if candidate.text.trim().is_empty() || candidate.text.len() > MAX_ENTRY_BYTES {
            report.skipped_invalid += 1;
            continue;
        }
        // Refused before the duplicate check, so the report
        // cannot confirm a secret is already in history.
        if looks_sensitive(&candidate.text) {
            report.skipped_sensitive += 1;
            continue;
        }
        if let Some(existing) = history
            .entries
            .iter_mut()
            .find(|e| e.text == candidate.text)
        {
            if existing.is_sensitive() {
                // A hand-built sensitive entry with innocuous
                // text: absorbing pin/copies would confirm
                // its presence. Count it as a plain duplicate
                // and change nothing.
                report.duplicates += 1;
                continue;
            }
            existing.pinned |= candidate.pinned;
            existing.copy_count = existing.copy_count.max(candidate.copy_count);
            report.duplicates += 1;
            continue;
        }
        let created = match candidate.created_unix {
            Some(t) if t >= 0 && t <= now_unix => t,
            _ => now_unix,
        };
        match history.add(&candidate.text, candidate.source, created) {
            AddOutcome::Added(id) => {
                // The cap may evict the new entry at once
                // (all-pinned history); only count what landed.
                if history.get(id).is_none() {
                    report.skipped_invalid += 1;
                    continue;
                }
                if let Some(e) = history.entries.iter_mut().find(|e| e.id == id) {
                    e.pinned = candidate.pinned;
                    e.copy_count = candidate.copy_count;
                }
                added_ids.push(id);
                report.added += 1;
            }
            AddOutcome::Deduped(_) => report.duplicates += 1,
            AddOutcome::Rejected(_) => report.skipped_invalid += 1,
        }
    }
    // Later imports can evict earlier ones (and
    // pre-existing entries) under the cap: `added` counts
    // only what is still retained at the end.
    let retained = added_ids
        .iter()
        .filter(|id| history.get(**id).is_some())
        .count();
    report.skipped_invalid += report.added - retained;
    report.added = retained;
    report.evicted_existing = pre_existing_ids
        .iter()
        .filter(|id| history.get(**id).is_none())
        .count();
    Ok(report)
}

fn parse_text_candidates(text: &str) -> (Vec<Candidate>, usize) {
    let mut blocks: Vec<String> = vec![String::new()];
    let mut truncated = 0usize;
    for line in text.lines() {
        if line.trim() == "---" {
            if blocks.len() < MAX_IMPORT_ENTRIES {
                blocks.push(String::new());
            } else {
                // Past the cap: count the block, do not
                // materialise it or its lines.
                truncated += 1;
            }
        } else if truncated == 0 {
            let block = blocks.last_mut().expect("blocks never empty");
            if !block.is_empty() {
                block.push('\n');
            }
            block.push_str(line);
        }
    }
    (
        blocks
            .into_iter()
            .map(|text| Candidate {
                text,
                pinned: false,
                created_unix: None,
                copy_count: 0,
                source: Source::Manual,
            })
            .collect(),
        truncated,
    )
}

/// Total CSV fields materialised across the whole file.
/// Rows are capped by the entry limit, but one row of
/// millions of commas previously allocated a `String`
/// per field before any cap applied.
const MAX_CSV_FIELDS: usize = 200_000;
/// Fields stored per row; later columns are scanned and
/// discarded (import columns sit at the front).
const MAX_CSV_FIELDS_PER_ROW: usize = 1_024;

/// RFC 4180 rows: quoted fields may contain commas, quotes
/// (doubled) and newlines; both LF and CRLF end a row. A
/// quote only opens a quoted field at the field start, as
/// spreadsheets write it; elsewhere it is literal text.
/// Returns the stored rows plus the count of rows past the
/// entry cap (counted, not materialised).
// The final `push_field!` increment of the field budget
// is accounting only; earlier increments gate storage.
#[allow(unused_assignments)]
fn parse_csv_rows(text: &str) -> Result<(Vec<Vec<String>>, usize), String> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut extra_rows = 0usize;
    let mut stored_fields = 0usize;
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;
    // Store a finished field if budgets allow; otherwise
    // discard its contents (the scan continues so row
    // boundaries and quoting stay exact).
    macro_rules! push_field {
        () => {
            if row.len() < MAX_CSV_FIELDS_PER_ROW && stored_fields < MAX_CSV_FIELDS {
                row.push(std::mem::take(&mut field));
                stored_fields += 1;
            } else {
                field.clear();
            }
        };
    }
    macro_rules! push_row {
        () => {
            if row.is_empty() {
                // No field could be stored: the global
                // field budget was already spent when this
                // row began. It is truncated by the budget,
                // not an invalid (empty) candidate.
                extra_rows += 1;
            } else if rows.len() <= MAX_IMPORT_ENTRIES {
                rows.push(std::mem::take(&mut row));
            } else {
                extra_rows += 1;
                row.clear();
            }
        };
    }
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    if row.len() < MAX_CSV_FIELDS_PER_ROW && stored_fields < MAX_CSV_FIELDS {
                        field.push('"');
                    }
                } else {
                    in_quotes = false;
                }
            } else if row.len() < MAX_CSV_FIELDS_PER_ROW && stored_fields < MAX_CSV_FIELDS {
                // Discarded fields are scanned, not stored.
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if !field_started => {
                in_quotes = true;
                field_started = true;
            }
            ',' => {
                push_field!();
                field_started = false;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                push_field!();
                field_started = false;
                push_row!();
            }
            '\n' => {
                push_field!();
                field_started = false;
                push_row!();
            }
            c => {
                // Once field budgets are exhausted the
                // contents are discarded anyway; do not
                // accumulate a giant field either. A
                // single field is still bounded by the
                // import byte cap when budgets allow it.
                if stored_fields < MAX_CSV_FIELDS {
                    field.push(c);
                }
                field_started = true;
            }
        }
    }
    if in_quotes {
        // EOF inside a quoted field: the file is truncated,
        // not a candidate with a short tail.
        return Err("CSV import ends inside a quoted field".into());
    }
    if field_started || !field.is_empty() || !row.is_empty() {
        push_field!();
        push_row!();
    }
    Ok((rows, extra_rows))
}

fn parse_csv_candidates(text: &str) -> Result<(Vec<Candidate>, usize), String> {
    let (rows, extra_rows) = parse_csv_rows(text)?;
    let mut rows = rows.into_iter();
    let Some(first) = rows.next() else {
        return Ok((Vec::new(), extra_rows));
    };
    let header: Vec<String> = first
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .collect();
    let column = |name: &str| header.iter().position(|c| c == name);
    let (text_col, rest): (usize, Vec<Vec<String>>) = match column("text") {
        Some(col) if header.len() > 1 => (col, rows.collect()),
        _ => {
            let mut all = vec![first];
            all.extend(rows);
            (0, all)
        }
    };
    let pinned_col = column("pinned");
    let created_col = column("created_unix");
    let copies_col = column("copy_count");
    let source_col = column("source");
    let candidates = rest
        .into_iter()
        .map(|row| {
            let get = |col: Option<usize>| col.and_then(|c| row.get(c)).map(|s| s.as_str());
            Candidate {
                text: formula_unguard(row.get(text_col).map(|s| s.as_str()).unwrap_or(""))
                    .to_string(),
                pinned: matches!(
                    get(pinned_col)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .as_deref(),
                    Some("1" | "true" | "yes")
                ),
                created_unix: get(created_col).and_then(|s| s.trim().parse().ok()),
                copy_count: get(copies_col)
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0),
                source: get(source_col)
                    .and_then(Source::from_token)
                    .unwrap_or(Source::Manual),
            }
        })
        .collect();
    Ok((candidates, extra_rows))
}

// ---------- minimal bounded JSON value parser ----------

enum Json {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get<'a>(&'a self, key: &str) -> Option<&'a Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    values: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Result<u8, String> {
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected end of JSON import".to_string())
    }
    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > JSON_MAX_DEPTH {
            return Err(format!(
                "JSON import nested deeper than {JSON_MAX_DEPTH} levels"
            ));
        }
        self.values += 1;
        if self.values > JSON_MAX_VALUES {
            return Err("JSON import has too many values".into());
        }
        self.skip_ws();
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut pairs = Vec::new();
                let mut seen_keys: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                self.skip_ws();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(pairs));
                }
                loop {
                    self.skip_ws();
                    if self.peek()? != b'"' {
                        return Err("JSON object key must be a string".into());
                    }
                    let key = self.string()?;
                    // Duplicate keys are ambiguous (first-
                    // vs last-wins differs across parsers);
                    // refuse rather than pick one.
                    if !seen_keys.insert(key.clone()) {
                        return Err("duplicate key in JSON import object".into());
                    }
                    self.skip_ws();
                    if self.peek()? != b':' {
                        return Err("expected ':' in JSON object".into());
                    }
                    self.pos += 1;
                    let value = self.value(depth + 1)?;
                    pairs.push((key, value));
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(pairs));
                        }
                        _ => return Err("expected ',' or '}' in JSON object".into()),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err("expected ',' or ']' in JSON array".into()),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.literal("true", Json::Bool(true)),
            b'f' => self.literal("false", Json::Bool(false)),
            b'n' => self.literal("null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            other => Err(format!(
                "unexpected character {:?} in JSON import",
                other as char
            )),
        }
    }
    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("invalid JSON literal, expected {word}"))
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek()? == b'-' {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".into()),
        }
        let mut integer = true;
        if self.bytes.get(self.pos) == Some(&b'.') {
            integer = false;
            self.pos += 1;
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err("invalid JSON number: fraction needs a digit".into());
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            integer = false;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                return Err("invalid JSON number: exponent needs a digit".into());
            }
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let token = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or_default();
        // Only integer fields (timestamps, counts) are read;
        // anything else saturates instead of failing the file.
        let value = if integer {
            token.parse::<i64>().unwrap_or(if token.starts_with('-') {
                i64::MIN
            } else {
                i64::MAX
            })
        } else {
            token.parse::<f64>().map(|f| f as i64).unwrap_or(0)
        };
        Ok(Json::Num(value))
    }
    fn string(&mut self) -> Result<String, String> {
        // Caller checked the opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let b = self
                .peek()
                .map_err(|_| "unterminated JSON string".to_string())?;
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .map_err(|_| "unterminated JSON string".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.hex4()?;
                            if (0xD800..0xDC00).contains(&unit) {
                                if self.bytes.get(self.pos) == Some(&b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let low = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&low) {
                                        return Err("unpaired surrogate in JSON \\u escape".into());
                                    }
                                    let scalar = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                                    out.push(
                                        char::from_u32(scalar).ok_or("invalid JSON \\u escape")?,
                                    );
                                } else {
                                    return Err("unpaired surrogate in JSON \\u escape".into());
                                }
                            } else if (0xDC00..0xE000).contains(&unit) {
                                return Err("unpaired surrogate in JSON \\u escape".into());
                            } else {
                                out.push(char::from_u32(unit).ok_or("invalid JSON \\u escape")?);
                            }
                        }
                        _ => return Err("invalid escape in JSON string".into()),
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in JSON string".into()),
                _ => {
                    // Copy one whole UTF-8 char: input is &str,
                    // so the sequence at pos is valid; its
                    // length comes from the lead byte.
                    let len = if b < 0x80 {
                        1
                    } else if b >= 0xF0 {
                        4
                    } else if b >= 0xE0 {
                        3
                    } else {
                        2
                    };
                    let end = (self.pos + len).min(self.bytes.len());
                    out.push_str(
                        std::str::from_utf8(&self.bytes[self.pos..end]).unwrap_or_default(),
                    );
                    self.pos = end;
                }
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let mut value = 0u32;
        for _ in 0..4 {
            let b = self
                .peek()
                .map_err(|_| "truncated JSON \\u escape".to_string())?;
            let digit = (b as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in JSON \\u escape".to_string())?;
            value = value * 16 + digit;
            self.pos += 1;
        }
        Ok(value)
    }
}

/// Parse a JSON array whose every element is a string
/// (the `LinesToJsonArray` transform's inverse). Bounded
/// exactly like import parsing.
pub(crate) fn json_string_array(text: &str) -> Result<Vec<String>, String> {
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
        values: 0,
    };
    let root = parser.value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing content after JSON array".into());
    }
    match root {
        Json::Arr(items) => items
            .into_iter()
            .map(|item| match item {
                Json::Str(s) => Ok(s),
                _ => Err("JSON array element is not a string".into()),
            })
            .collect(),
        _ => Err("input is not a JSON array".into()),
    }
}

fn parse_json_candidates(text: &str) -> Result<(Vec<Candidate>, usize), String> {
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
        values: 0,
    };
    let root = parser.value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err("trailing content after JSON import".into());
    }
    if let Json::Obj(_) = &root {
        // A declared format/version that is not ours is a
        // different file wearing our shape; refuse it
        // rather than importing its entries under our
        // rules. Absent fields stay lenient (bare
        // `{"entries": [...]}` from other tools).
        if let Some(format) = root.get("format") {
            if format.as_str() != Some("crabby-clipboard-export") {
                return Err("JSON import format is not crabby-clipboard-export".into());
            }
        }
        if let Some(version) = root.get("version") {
            if !matches!(version, Json::Num(1)) {
                return Err("unsupported JSON import version".into());
            }
        }
    }
    let items = match &root {
        Json::Arr(items) => items,
        Json::Obj(_) => match root.get("entries") {
            Some(Json::Arr(items)) => items,
            _ => return Err("JSON import object has no \"entries\" array".into()),
        },
        _ => return Err("JSON import must be an array or an export object".into()),
    };
    let mut candidates = Vec::new();
    let mut truncated = 0usize;
    for item in items {
        if candidates.len() >= MAX_IMPORT_ENTRIES {
            // Count the excess exactly without cloning
            // candidate text past the cap (the report
            // previously claimed a single truncated entry
            // however many were dropped).
            truncated += 1;
            continue;
        }
        match item {
            Json::Str(text) => candidates.push(Candidate {
                text: text.clone(),
                pinned: false,
                created_unix: None,
                copy_count: 0,
                source: Source::Manual,
            }),
            Json::Obj(_) => {
                let Some(text) = item.get("text").and_then(Json::as_str) else {
                    // Counted invalid by the caller via an
                    // empty candidate, not silently dropped.
                    candidates.push(Candidate {
                        text: String::new(),
                        pinned: false,
                        created_unix: None,
                        copy_count: 0,
                        source: Source::Manual,
                    });
                    continue;
                };
                candidates.push(Candidate {
                    text: text.to_string(),
                    pinned: matches!(item.get("pinned"), Some(Json::Bool(true))),
                    created_unix: match item.get("created_unix") {
                        Some(Json::Num(n)) => Some(*n),
                        _ => None,
                    },
                    copy_count: match item.get("copy_count") {
                        Some(Json::Num(n)) => (*n).clamp(0, u32::MAX as i64) as u32,
                        _ => 0,
                    },
                    source: item
                        .get("source")
                        .and_then(Json::as_str)
                        .and_then(Source::from_token)
                        .unwrap_or(Source::Manual),
                });
            }
            _ => candidates.push(Candidate {
                text: String::new(),
                pinned: false,
                created_unix: None,
                copy_count: 0,
                source: Source::Manual,
            }),
        }
    }
    Ok((candidates, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_history;

    fn sample() -> History {
        let mut h = History::new(50);
        h.add("hello, \"world\"\nsecond line", Source::Manual, 100);
        h.add("https://example.com/x", Source::Captured, 200);
        h.add("=2+2 formula bait", Source::Manual, 300);
        // Sensitive-looking: must never export, in any format.
        h.add(
            "ghp_1234567890abcdefghij1234567890abcd",
            Source::Captured,
            400,
        );
        if let Some(e) = h.entries.iter_mut().find(|e| e.created_unix == 200) {
            e.pinned = true;
            e.copy_count = 7;
        }
        h
    }

    #[test]
    fn json_roundtrip_preserves_entries_and_withholds_secrets() {
        let h = sample();
        let out = export_history(&h, ExportFormat::Json);
        assert_eq!(out.exported, 3);
        assert_eq!(out.withheld_sensitive, 1);
        assert!(!out.text.contains("ghp_"), "secret leaked: {}", out.text);
        let mut restored = History::new(50);
        let report = import_into(&mut restored, &out.text, ExportFormat::Json, 1_000).unwrap();
        assert_eq!(report.added, 3);
        assert_eq!(report.skipped_sensitive, 0);
        // Newest first, metadata intact.
        assert_eq!(restored.entries[0].text, "=2+2 formula bait");
        let url = restored
            .entries
            .iter()
            .find(|e| e.text.starts_with("https://"))
            .unwrap();
        assert!(url.pinned);
        assert_eq!(url.copy_count, 7);
        assert_eq!(url.created_unix, 200);
        assert_eq!(url.source, Source::Captured);
        // Re-import is all duplicates.
        let again = import_into(&mut restored, &out.text, ExportFormat::Json, 1_000).unwrap();
        assert_eq!(again.added, 0);
        assert_eq!(again.duplicates, 3);
    }

    #[test]
    fn csv_roundtrip_quoting_and_formula_guard() {
        let h = sample();
        let out = export_history(&h, ExportFormat::Csv);
        assert!(!out.text.contains("ghp_"));
        // Formula bait is guarded for spreadsheets.
        assert!(out.text.contains("'=2+2"), "{}", out.text);
        let mut restored = History::new(50);
        let report = import_into(&mut restored, &out.text, ExportFormat::Csv, 1_000).unwrap();
        assert_eq!(report.added, 3);
        let texts: Vec<&str> = restored.entries.iter().map(|e| e.text.as_str()).collect();
        assert!(
            texts.contains(&"hello, \"world\"\nsecond line"),
            "{texts:?}"
        );
        assert!(texts.contains(&"=2+2 formula bait"), "{texts:?}");
        // A guarded-looking original round-trips exactly too.
        let mut h2 = History::new(10);
        h2.add("'=already quoted", Source::Manual, 10);
        let out2 = export_history(&h2, ExportFormat::Csv);
        let mut r2 = History::new(10);
        import_into(&mut r2, &out2.text, ExportFormat::Csv, 100).unwrap();
        assert_eq!(r2.entries[0].text, "'=already quoted");
    }

    #[test]
    fn text_roundtrip_and_single_entry_file() {
        let h = sample();
        let out = export_history(&h, ExportFormat::Text);
        assert!(!out.text.contains("ghp_"));
        let mut restored = History::new(50);
        let report = import_into(&mut restored, &out.text, ExportFormat::Text, 1_000).unwrap();
        assert_eq!(report.added, 3);
        // No separator: the whole file is one entry.
        let mut h2 = History::new(10);
        let report = import_into(
            &mut h2,
            "just some notes\nacross lines\n",
            ExportFormat::Text,
            50,
        )
        .unwrap();
        assert_eq!(report.added, 1);
        assert_eq!(h2.entries[0].text, "just some notes\nacross lines");
    }

    #[test]
    fn import_refuses_secrets_and_counts_invalid() {
        let mut h = History::new(50);
        let json = r#"["fine entry", "ghp_1234567890abcdefghij1234567890abcd", "", 42, {"nope": true}, {"text": "also fine", "pinned": true}]"#;
        let report = import_into(&mut h, json, ExportFormat::Json, 500).unwrap();
        assert_eq!(report.added, 2);
        assert_eq!(report.skipped_sensitive, 1);
        assert_eq!(report.skipped_invalid, 3);
        assert!(h.entries.iter().all(|e| !e.text.contains("ghp_")));
        assert!(h.entries.iter().any(|e| e.text == "also fine" && e.pinned));
    }

    #[test]
    fn hostile_json_is_refused_without_partial_apply() {
        let mut h = History::new(50);
        h.add("keep me", Source::Manual, 1);
        for bad in [
            "[\"ok\",",
            "{\"entries\": \"nope\"}",
            "\"just a string\"",
            "[\"\\ud800 lone surrogate\"]",
            "[\"bad \\x escape\"]",
            "[] trailing",
            "[01]",
        ] {
            assert!(
                import_into(&mut h, bad, ExportFormat::Json, 10).is_err(),
                "{bad:?} must be refused"
            );
            assert_eq!(h.entries.len(), 1, "partial apply on {bad:?}");
        }
        // Deep nesting is refused, not a stack overflow.
        let deep = "[".repeat(500) + &"]".repeat(500);
        assert!(import_into(&mut h, &deep, ExportFormat::Json, 10).is_err());
        // Oversized import refused up front.
        let big = "x".repeat(MAX_IMPORT_BYTES + 1);
        assert!(import_into(&mut h, &big, ExportFormat::Text, 10).is_err());
    }

    #[test]
    fn json_unicode_escapes_and_future_timestamps() {
        let mut h = History::new(50);
        let json = r#"[{"text": "crab \ud83e\udd80 caf\u00e9", "created_unix": 99999999999, "copy_count": -3, "source": "bogus"}]"#;
        let report = import_into(&mut h, json, ExportFormat::Json, 1_000).unwrap();
        assert_eq!(report.added, 1);
        assert_eq!(h.entries[0].text, "crab 🦀 café");
        // Future timestamp clamped to import time; negative
        // copies clamped; unknown source becomes Manual.
        assert_eq!(h.entries[0].created_unix, 1_000);
        assert_eq!(h.entries[0].copy_count, 0);
        assert_eq!(h.entries[0].source, Source::Manual);
    }

    #[test]
    fn csv_without_header_and_crlf() {
        let mut h = History::new(50);
        let csv = "first entry,ignored\r\n\"quoted, with comma\",x\r\n";
        let report = import_into(&mut h, csv, ExportFormat::Csv, 10).unwrap();
        assert_eq!(report.added, 2);
        assert!(h.entries.iter().any(|e| e.text == "quoted, with comma"));
    }

    #[test]
    fn format_detection() {
        assert_eq!(ExportFormat::detect("  [1]"), ExportFormat::Json);
        assert_eq!(
            ExportFormat::detect("\u{feff}{\"a\":1}"),
            ExportFormat::Json
        );
        assert_eq!(
            ExportFormat::detect("text,pinned,created_unix\na,1,2"),
            ExportFormat::Csv
        );
        assert_eq!(
            ExportFormat::detect("dear diary\n---\nmore"),
            ExportFormat::Text
        );
        assert_eq!(ExportFormat::from_token("JSON"), Some(ExportFormat::Json));
        assert_eq!(ExportFormat::from_token("yaml"), None);
    }

    #[test]
    fn demo_export_withholds_the_fake_token() {
        let h = demo_history(1_797_372_330);
        for format in [ExportFormat::Json, ExportFormat::Csv, ExportFormat::Text] {
            let out = export_history(&h, format);
            assert_eq!(out.withheld_sensitive, 1, "{format:?}");
            assert!(!out.text.contains("ghp_"), "{format:?} leaked");
        }
    }
}
