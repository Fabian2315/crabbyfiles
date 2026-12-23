//! Grid depth over parsed tables (Clipboard Leap-9).
//!
//! `structured` parses delimited text and converts between
//! CSV/TSV/JSON/Markdown. It deliberately does no type
//! guessing and offers no HTML or aligned-text rendering, no
//! column profiling, and no reshaping (sort/select/transpose/
//! dedupe). This module adds exactly that layer on top of
//! [`crate::structured::Table`], so a copied spreadsheet range
//! can be profiled ("price: decimal, 2 empty, min 9.5"),
//! sorted numerically, reduced to the columns that matter,
//! and rendered for a document, a web page or a terminal.
//!
//! Privacy matches `structured`: entry wrappers refuse
//! sensitive entries (effective sensitivity), and any
//! rendered output that would look sensitive is refused, so
//! reshaping cannot launder a secret. Profiles are
//! content-free apart from header names the caller supplied.

use crate::model::{looks_sensitive, Entry};
use crate::structured::{
    parse_table, Table, MAX_STRUCTURED_OUTPUT_BYTES, MAX_TABLE_COLUMNS, MAX_TABLE_ROWS,
};

/// Rendered output cap (shared with `structured`).
pub const MAX_GRID_OUTPUT_BYTES: usize = MAX_STRUCTURED_OUTPUT_BYTES;

/// Output shapes beyond the `structured` conversions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GridFormat {
    Html,
    AlignedText,
    JsonRecords,
    Markdown,
    Csv,
    Tsv,
}

impl GridFormat {
    pub const ALL: [GridFormat; 6] = [
        GridFormat::Html,
        GridFormat::AlignedText,
        GridFormat::JsonRecords,
        GridFormat::Markdown,
        GridFormat::Csv,
        GridFormat::Tsv,
    ];

    pub fn label(self) -> &'static str {
        match self {
            GridFormat::Html => "HTML table",
            GridFormat::AlignedText => "aligned text",
            GridFormat::JsonRecords => "JSON records",
            GridFormat::Markdown => "Markdown table",
            GridFormat::Csv => "CSV",
            GridFormat::Tsv => "TSV",
        }
    }

    pub fn token(self) -> &'static str {
        match self {
            GridFormat::Html => "html",
            GridFormat::AlignedText => "aligned",
            GridFormat::JsonRecords => "json",
            GridFormat::Markdown => "markdown",
            GridFormat::Csv => "csv",
            GridFormat::Tsv => "tsv",
        }
    }

    pub fn from_token(token: &str) -> Option<GridFormat> {
        match token.trim().to_ascii_lowercase().as_str() {
            "html" => Some(GridFormat::Html),
            "aligned" | "text" => Some(GridFormat::AlignedText),
            "json" | "json-records" => Some(GridFormat::JsonRecords),
            "markdown" | "md" => Some(GridFormat::Markdown),
            "csv" => Some(GridFormat::Csv),
            "tsv" => Some(GridFormat::Tsv),
            _ => None,
        }
    }
}

fn check_output(rendered: String) -> Result<String, String> {
    if rendered.len() > MAX_GRID_OUTPUT_BYTES {
        return Err(format!(
            "rendered grid is {} bytes; the limit is {MAX_GRID_OUTPUT_BYTES}",
            rendered.len()
        ));
    }
    if looks_sensitive(&rendered) {
        return Err("refused: rendered grid looks sensitive".into());
    }
    Ok(rendered)
}

fn validate_grid(table: &Table) -> Result<(), String> {
    if table.header.is_empty() {
        return Err("table has no columns".into());
    }
    if table.header.len() > MAX_TABLE_COLUMNS {
        return Err(format!("table exceeds {MAX_TABLE_COLUMNS} columns"));
    }
    // Hand-built tables bypass the parser's caps: bound
    // rows and total cell bytes before any rendering
    // allocates (the output cap alone was checked only
    // after the full escaped string existed).
    if table.rows.len() + 1 > MAX_TABLE_ROWS {
        return Err(format!("table exceeds {MAX_TABLE_ROWS} rows"));
    }
    let mut cell_bytes = 0usize;
    for cell in table.header.iter().chain(table.rows.iter().flatten()) {
        cell_bytes = cell_bytes.saturating_add(cell.len());
        if cell_bytes > MAX_GRID_OUTPUT_BYTES {
            return Err(format!(
                "table cells exceed {MAX_GRID_OUTPUT_BYTES} bytes in total"
            ));
        }
    }
    for (i, row) in table.rows.iter().enumerate() {
        if row.len() != table.header.len() {
            return Err(format!(
                "row {} has {} cells, header has {}",
                i + 2,
                row.len(),
                table.header.len()
            ));
        }
    }
    Ok(())
}

/// Minimal, fully-escaped HTML table. Cell text is escaped,
/// never interpreted, so markup in a cell stays inert.
pub fn grid_to_html(table: &Table) -> Result<String, String> {
    validate_grid(table)?;
    fn esc(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#39;"),
                _ => out.push(c),
            }
        }
        out
    }
    let mut out = String::from("<table>\n<thead><tr>");
    for header in &table.header {
        out.push_str("<th>");
        out.push_str(&esc(header));
        out.push_str("</th>");
    }
    out.push_str("</tr></thead>\n<tbody>\n");
    for row in &table.rows {
        out.push_str("<tr>");
        for cell in row {
            out.push_str("<td>");
            out.push_str(&esc(cell));
            out.push_str("</td>");
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody>\n</table>\n");
    check_output(out)
}

/// Fixed-width plain text for terminals and logs. Column
/// widths are capped so one huge cell cannot push the table
/// off-screen; long cells truncate with an ellipsis in this
/// rendering only.
pub fn grid_to_aligned_text(table: &Table) -> Result<String, String> {
    validate_grid(table)?;
    const MAX_WIDTH: usize = 40;
    let cols = table.header.len();
    let display = |text: &str| -> String {
        let flat: String = text
            .chars()
            .map(|c| {
                // Terminal/bidi controls never ride into
                // aligned text meant for terminals and logs.
                if c.is_control()
                    || matches!(
                        c,
                        '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
                            | '\u{2066}'..='\u{2069}' | '\u{61c}' | '\u{feff}'
                    )
                {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        if flat.chars().count() > MAX_WIDTH {
            let mut cut: String = flat.chars().take(MAX_WIDTH - 1).collect();
            cut.push('…');
            cut
        } else {
            flat
        }
    };
    let mut widths = vec![0usize; cols];
    for (i, header) in table.header.iter().enumerate() {
        widths[i] = widths[i].max(display(header).chars().count());
    }
    for row in &table.rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(display(cell).chars().count());
        }
    }
    let render_row = |cells: &[String]| -> String {
        let mut line = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            let text = display(cell);
            line.push_str(&text);
            if i + 1 < cells.len() {
                for _ in text.chars().count()..widths[i] {
                    line.push(' ');
                }
            }
        }
        line.trim_end().to_string()
    };
    let mut out = render_row(&table.header);
    out.push('\n');
    out.push_str(
        &widths
            .iter()
            .map(|w| "-".repeat((*w).max(1)))
            .collect::<Vec<_>>()
            .join("  "),
    );
    out.push('\n');
    for row in &table.rows {
        out.push_str(&render_row(row));
        out.push('\n');
    }
    check_output(out)
}

fn unique_keys(headers: &[String]) -> Vec<String> {
    let mut keys: Vec<String> = Vec::with_capacity(headers.len());
    for (i, header) in headers.iter().enumerate() {
        let base = if header.trim().is_empty() {
            format!("column_{}", i + 1)
        } else {
            header.trim().to_string()
        };
        let mut key = base.clone();
        let mut suffix = 2usize;
        while keys.contains(&key) {
            key = format!("{base}_{suffix}");
            suffix += 1;
        }
        keys.push(key);
    }
    keys
}

fn json_string(text: &str) -> String {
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

/// JSON array of objects keyed by header. Duplicate or
/// empty headers refuse (as in `structured::table_to_json`)
/// instead of being silently renamed to `a_2`/`column_3`:
/// the consumer would key on names that were never in the
/// source. Values stay strings: typing is the consumer's
/// decision, and a leading-zero code must not become a
/// number by accident.
pub fn grid_to_json_records(table: &Table) -> Result<String, String> {
    validate_grid(table)?;
    let mut seen: Vec<&str> = Vec::with_capacity(table.header.len());
    for header in &table.header {
        let key = header.trim();
        if key.is_empty() {
            return Err("grid JSON records need non-empty headers".into());
        }
        if seen.contains(&key) {
            return Err(format!("duplicate column name {key:?}"));
        }
        seen.push(key);
    }
    let keys: Vec<String> = table.header.iter().map(|h| h.trim().to_string()).collect();
    let mut out = String::from("[\n");
    for (r, row) in table.rows.iter().enumerate() {
        out.push_str("  {");
        for (i, key) in keys.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_string(key));
            out.push_str(": ");
            out.push_str(&json_string(&row[i]));
        }
        out.push('}');
        if r + 1 < table.rows.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("]\n");
    check_output(out)
}

/// Render a grid in any supported format; Markdown/CSV/TSV
/// delegate to `structured` so there is one implementation
/// of each dialect.
pub fn render_grid(table: &Table, format: GridFormat) -> Result<String, String> {
    match format {
        GridFormat::Html => grid_to_html(table),
        GridFormat::AlignedText => grid_to_aligned_text(table),
        GridFormat::JsonRecords => grid_to_json_records(table),
        GridFormat::Markdown => crate::structured::table_to_markdown(table),
        GridFormat::Csv => {
            crate::structured::table_to_delimited(table, crate::structured::Delimiter::Comma)
        }
        GridFormat::Tsv => {
            crate::structured::table_to_delimited(table, crate::structured::Delimiter::Tab)
        }
    }
}

/// Parse a plain decimal number, tolerating thousands commas
/// and a trailing percent sign. Stricter than `f64::from_str`:
/// no `inf`, `NaN` or hex, so identifiers stay text.
pub fn parse_grid_number(cell: &str) -> Option<f64> {
    let t = cell.trim().trim_end_matches('%').trim();
    if t.is_empty() || t.len() > 40 {
        return None;
    }
    // Commas are thousands separators only, in strict
    // 1-3/3/3 grouping in the integer part. `1,00`,
    // `12,34` and `1.000,5` are ambiguous (decimal comma
    // in much of the world) and must not be silently
    // reinterpreted as 100 / 1234 / 1.0005.
    if t.contains(',') {
        let unsigned = t.strip_prefix(['-', '+']).unwrap_or(t);
        let int_part = unsigned.split(['.', 'e', 'E']).next().unwrap_or(unsigned);
        let groups: Vec<&str> = int_part.split(',').collect();
        let grouping_ok = groups.len() >= 2
            && (1..=3).contains(&groups[0].len())
            && groups[0].bytes().all(|b| b.is_ascii_digit())
            && groups[1..]
                .iter()
                .all(|g| g.len() == 3 && g.bytes().all(|b| b.is_ascii_digit()))
            && !unsigned[int_part.len()..].contains(',');
        if !grouping_ok {
            return None;
        }
    }
    let cleaned: String = t.chars().filter(|c| *c != ',').collect();
    let body = cleaned
        .strip_prefix('-')
        .or_else(|| cleaned.strip_prefix('+'))
        .unwrap_or(&cleaned);
    if body.is_empty()
        || !body
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | 'E' | '-' | '+'))
        || !body
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '.')
    {
        return None;
    }
    cleaned.parse::<f64>().ok().filter(|v| v.is_finite())
}

/// Inferred shape of a column's non-empty cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GridColumnType {
    Empty,
    Integer,
    Decimal,
    Boolean,
    Date,
    Url,
    Email,
    Text,
}

impl GridColumnType {
    pub fn label(self) -> &'static str {
        match self {
            GridColumnType::Empty => "empty",
            GridColumnType::Integer => "integer",
            GridColumnType::Decimal => "decimal",
            GridColumnType::Boolean => "boolean",
            GridColumnType::Date => "date",
            GridColumnType::Url => "URL",
            GridColumnType::Email => "email",
            GridColumnType::Text => "text",
        }
    }
}

fn cell_type(cell: &str) -> GridColumnType {
    let t = cell.trim();
    if t.is_empty() {
        return GridColumnType::Empty;
    }
    if matches!(
        t.to_ascii_lowercase().as_str(),
        "true" | "false" | "yes" | "no"
    ) {
        return GridColumnType::Boolean;
    }
    if let Some(value) = parse_grid_number(t) {
        let digits = t.trim_start_matches(['-', '+']);
        if digits.len() > 1 && digits.starts_with('0') && digits.chars().all(|c| c.is_ascii_digit())
        {
            return GridColumnType::Text;
        }
        return if value.fract() == 0.0 && !t.contains(['.', 'e', 'E', '%']) {
            GridColumnType::Integer
        } else {
            GridColumnType::Decimal
        };
    }
    if is_date_like(t) {
        return GridColumnType::Date;
    }
    if (t.starts_with("https://") || t.starts_with("http://")) && !t.contains(char::is_whitespace) {
        return GridColumnType::Url;
    }
    if t.matches('@').count() == 1
        && !t.contains(char::is_whitespace)
        && t.rsplit_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
    {
        return GridColumnType::Email;
    }
    GridColumnType::Text
}

fn is_date_like(t: &str) -> bool {
    let date_part = t.split([' ', 'T']).next().unwrap_or(t);
    for sep in ['-', '/'] {
        let parts: Vec<&str> = date_part.split(sep).collect();
        if parts.len() == 3
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 4 && p.chars().all(|c| c.is_ascii_digit()))
        {
            let nums: Vec<u32> = parts.iter().filter_map(|p| p.parse().ok()).collect();
            if nums.len() == 3 {
                let (month, day) = if parts[0].len() == 4 {
                    (nums[1], nums[2])
                } else if parts[2].len() == 4 {
                    (nums[1], nums[0])
                } else {
                    continue;
                };
                // The day must exist in that month/year:
                // 2026-02-31 is not a date.
                let year = if parts[0].len() == 4 {
                    nums[0]
                } else {
                    nums[2]
                };
                let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
                let days_in_month = match month {
                    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                    4 | 6 | 9 | 11 => 30,
                    2 if leap => 29,
                    2 => 28,
                    _ => 0,
                };
                if (1..=12).contains(&month) && day >= 1 && day <= days_in_month {
                    return true;
                }
            }
        }
    }
    false
}

/// Per-column profile: inferred type, fill, distinct count
/// (capped) and numeric range where applicable.
#[derive(Clone, Debug, PartialEq)]
pub struct GridColumnProfile {
    pub name: String,
    pub column_type: GridColumnType,
    pub non_empty: usize,
    pub empty: usize,
    pub distinct: usize,
    pub max_cell_chars: usize,
    pub numeric_min: Option<f64>,
    pub numeric_max: Option<f64>,
    pub numeric_sum: Option<f64>,
}

impl GridColumnProfile {
    pub fn summary(&self) -> String {
        let mut out = format!(
            "{}: {} ({} filled, {} empty, {} distinct)",
            self.name,
            self.column_type.label(),
            self.non_empty,
            self.empty,
            self.distinct
        );
        if let (Some(min), Some(max), Some(sum)) =
            (self.numeric_min, self.numeric_max, self.numeric_sum)
        {
            out.push_str(&format!("; min {min}, max {max}, sum {sum}"));
        }
        out
    }
}

pub fn profile_grid(table: &Table) -> Vec<GridColumnProfile> {
    let mut profiles = Vec::with_capacity(table.header.len());
    for (col, name) in table.header.iter().enumerate() {
        let mut kinds: Vec<GridColumnType> = Vec::new();
        let mut distinct: std::collections::HashSet<String> = std::collections::HashSet::new();
        let (mut non_empty, mut empty, mut max_cell_chars) = (0usize, 0usize, 0usize);
        let (mut min, mut max, mut sum) = (None::<f64>, None::<f64>, 0.0f64);
        let mut numeric_cells = 0usize;
        for row in &table.rows {
            let cell = row.get(col).map(String::as_str).unwrap_or("");
            max_cell_chars = max_cell_chars.max(cell.chars().count());
            if cell.trim().is_empty() {
                empty += 1;
                continue;
            }
            non_empty += 1;
            let kind = cell_type(cell);
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
            if distinct.len() < 1_024 {
                distinct.insert(cell.trim().to_string());
            }
            if matches!(kind, GridColumnType::Integer | GridColumnType::Decimal) {
                if let Some(value) = parse_grid_number(cell) {
                    numeric_cells += 1;
                    sum += value;
                    min = Some(min.map_or(value, |m: f64| m.min(value)));
                    max = Some(max.map_or(value, |m: f64| m.max(value)));
                }
            }
        }
        let column_type = match kinds.as_slice() {
            [] => GridColumnType::Empty,
            [only] => *only,
            kinds
                if kinds
                    .iter()
                    .all(|k| matches!(k, GridColumnType::Integer | GridColumnType::Decimal)) =>
            {
                GridColumnType::Decimal
            }
            _ => GridColumnType::Text,
        };
        let numeric = numeric_cells > 0
            && matches!(
                column_type,
                GridColumnType::Integer | GridColumnType::Decimal
            );
        profiles.push(GridColumnProfile {
            name: name.clone(),
            column_type,
            non_empty,
            empty,
            distinct: distinct.len(),
            max_cell_chars,
            numeric_min: if numeric { min } else { None },
            numeric_max: if numeric { max } else { None },
            // Finite cells can still overflow the sum to
            // inf/NaN; report no sum rather than a
            // non-finite one.
            numeric_sum: if numeric && sum.is_finite() {
                Some(sum)
            } else {
                None
            },
        });
    }
    profiles
}

/// Rows sorted by one column, numeric-aware when every
/// non-empty cell parses as a number (`9` before `10`);
/// empty cells sort last in both directions. Stable.
pub fn sort_grid(table: &Table, column: usize, ascending: bool) -> Result<Table, String> {
    validate_grid(table)?;
    if column >= table.header.len() {
        return Err(format!(
            "column {column} is out of range ({} columns)",
            table.header.len()
        ));
    }
    let numeric = table.rows.iter().all(|row| {
        let cell = row[column].trim();
        cell.is_empty() || parse_grid_number(cell).is_some()
    });
    let mut rows = table.rows.clone();
    rows.sort_by(|a, b| {
        let av = a[column].trim();
        let bv = b[column].trim();
        let ord = match (av.is_empty(), bv.is_empty()) {
            (true, true) => std::cmp::Ordering::Equal,
            (true, false) => return std::cmp::Ordering::Greater,
            (false, true) => return std::cmp::Ordering::Less,
            (false, false) => {
                if numeric {
                    parse_grid_number(av)
                        .unwrap_or(0.0)
                        .partial_cmp(&parse_grid_number(bv).unwrap_or(0.0))
                        .unwrap_or(std::cmp::Ordering::Equal)
                } else {
                    av.to_lowercase().cmp(&bv.to_lowercase())
                }
            }
        };
        if ascending {
            ord
        } else {
            ord.reverse()
        }
    });
    Ok(Table {
        header: table.header.clone(),
        rows,
    })
}

/// Drop exact duplicate rows, keeping first occurrences.
/// Returns the new table and how many rows were removed.
pub fn dedupe_grid(table: &Table) -> (Table, usize) {
    let mut seen: std::collections::HashSet<&Vec<String>> = std::collections::HashSet::new();
    let mut rows = Vec::new();
    for row in &table.rows {
        if seen.insert(row) {
            rows.push(row.clone());
        }
    }
    let removed = table.rows.len() - rows.len();
    (
        Table {
            header: table.header.clone(),
            rows,
        },
        removed,
    )
}

/// Transpose header+rows. Refused when the result would
/// exceed the column cap (a tall table transposes wide).
pub fn transpose_grid(table: &Table) -> Result<Table, String> {
    validate_grid(table)?;
    let new_cols = table.rows.len() + 1;
    if new_cols > MAX_TABLE_COLUMNS {
        return Err(format!(
            "transposing {} rows would need {new_cols} columns; the limit is {MAX_TABLE_COLUMNS}",
            table.rows.len()
        ));
    }
    let mut header = vec![String::new()];
    for i in 0..table.rows.len() {
        header.push(format!("row_{}", i + 1));
    }
    let mut rows = Vec::new();
    for (col, name) in table.header.iter().enumerate() {
        let mut row = vec![name.clone()];
        for r in &table.rows {
            row.push(r[col].clone());
        }
        rows.push(row);
    }
    Ok(Table { header, rows })
}

/// Keep only the named columns (case-insensitive, first
/// match wins), in the order requested.
pub fn select_grid_columns(table: &Table, names: &[&str]) -> Result<Table, String> {
    validate_grid(table)?;
    if names.is_empty() {
        return Err("no columns selected".into());
    }
    if names.len() > MAX_TABLE_COLUMNS {
        return Err(format!(
            "too many columns selected; the limit is {MAX_TABLE_COLUMNS}"
        ));
    }
    let mut indexes: Vec<usize> = Vec::new();
    for name in names {
        match table
            .header
            .iter()
            .position(|h| h.eq_ignore_ascii_case(name.trim()))
        {
            Some(i) => {
                if indexes.contains(&i) {
                    return Err(format!("column {name:?} selected twice"));
                }
                indexes.push(i)
            }
            None => return Err(format!("no column named {name:?}")),
        }
    }
    Ok(Table {
        header: indexes.iter().map(|&i| table.header[i].clone()).collect(),
        rows: table
            .rows
            .iter()
            .map(|row| indexes.iter().map(|&i| row[i].clone()).collect())
            .collect(),
    })
}

/// Result of converting one entry's table, with profiles and
/// warnings a UI should surface alongside the output.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for GridConversion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GridConversion")
            .field("output_bytes", &self.output.len())
            .field("format", &self.format)
            .field("rows", &self.rows)
            .field("columns", &self.columns)
            .field("delimiter_label", &self.delimiter_label)
            .field("profiles", &self.profiles.len())
            .field("warnings", &self.warnings.len())
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct GridConversion {
    pub output: String,
    pub format: GridFormat,
    pub rows: usize,
    pub columns: usize,
    pub delimiter_label: &'static str,
    pub profiles: Vec<GridColumnProfile>,
    pub warnings: Vec<String>,
}

impl GridConversion {
    pub fn summary(&self) -> String {
        format!(
            "{} rows x {} columns ({}) as {}; {} warning(s)",
            self.rows,
            self.columns,
            self.delimiter_label,
            self.format.label(),
            self.warnings.len()
        )
    }
}

/// Convert one history entry's delimited text. Sensitive
/// entries are refused: a converted grid is a bulk-readable
/// surface, like export.
pub fn convert_entry_grid(entry: &Entry, format: GridFormat) -> Result<GridConversion, String> {
    if entry.is_sensitive() {
        return Err("refused: sensitive entries are never converted".into());
    }
    let (table, delimiter) = parse_table(&entry.text)?;
    let output = render_grid(&table, format)?;
    let mut warnings = Vec::new();
    if table.rows.is_empty() {
        warnings.push("no data rows; header only".into());
    }
    // unique_keys always yields one key per header, so a
    // length comparison can never fire; compare content.
    if unique_keys(&table.header) != table.header {
        warnings.push("duplicate or empty headers were made unique".into());
    }
    let empty_columns = profile_grid(&table)
        .iter()
        .filter(|p| p.column_type == GridColumnType::Empty)
        .count();
    if empty_columns > 0 {
        warnings.push(format!("{empty_columns} column(s) are entirely empty"));
    }
    Ok(GridConversion {
        output,
        format,
        rows: table.rows.len(),
        columns: table.header.len(),
        delimiter_label: delimiter.label(),
        profiles: profile_grid(&table),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EntryKind, Source};

    fn entry(text: &str, sensitive: bool) -> Entry {
        Entry {
            id: 7,
            text: text.to_string(),
            kind: EntryKind::Text,
            pinned: false,
            created_unix: 1_700_000_000,
            source: Source::Manual,
            sensitive,
            copy_count: 0,
        }
    }

    const CSV: &str = "name,age,city\nAda,36,London\nGrace,85,\"New York, NY\"\nAlan,,London\n";

    #[test]
    fn renders_html_aligned_json() {
        let (table, _) = parse_table(CSV).unwrap();
        let html = grid_to_html(&table).unwrap();
        assert!(html.contains("<th>name</th>"));
        assert!(html.contains("<td>New York, NY</td>"));
        let aligned = grid_to_aligned_text(&table).unwrap();
        assert!(aligned.lines().nth(1).unwrap().contains("---"));
        let json = grid_to_json_records(&table).unwrap();
        assert!(json.contains("{\"name\": \"Ada\", \"age\": \"36\", \"city\": \"London\"}"));
        for format in GridFormat::ALL {
            assert!(!render_grid(&table, format).unwrap().is_empty());
            assert_eq!(GridFormat::from_token(format.token()), Some(format));
        }
    }

    #[test]
    fn rendering_escapes_structure() {
        let (table, _) = parse_table("a,b\n\"<script>|x\",\"q\"\"z\"\n").unwrap();
        let html = grid_to_html(&table).unwrap();
        assert!(html.contains("&lt;script&gt;|x"));
        assert!(!html.contains("<script>"));
        let json = grid_to_json_records(&table).unwrap();
        assert!(json.contains("q\\\"z"));
        let dup = Table {
            header: vec!["a".into(), "a".into(), "".into()],
            rows: vec![vec!["1".into(), "2".into(), "3".into()]],
        };
        assert!(grid_to_json_records(&dup).is_err());
    }

    #[test]
    fn profiles_columns() {
        let (table, _) = parse_table(
            "id,price,active,when,site,mail,code\n1,9.5,true,2026-01-02,https://example.com,a@example.com,00123\n2,10.5,false,2026-01-03,https://example.org,b@example.com,00456\n",
        )
        .unwrap();
        let profiles = profile_grid(&table);
        let kinds: Vec<GridColumnType> = profiles.iter().map(|p| p.column_type).collect();
        assert_eq!(
            kinds,
            vec![
                GridColumnType::Integer,
                GridColumnType::Decimal,
                GridColumnType::Boolean,
                GridColumnType::Date,
                GridColumnType::Url,
                GridColumnType::Email,
                GridColumnType::Text,
            ]
        );
        assert_eq!(profiles[1].numeric_min, Some(9.5));
        assert_eq!(profiles[1].numeric_sum, Some(20.0));
        assert!(profiles[1].summary().contains("price: decimal"));
    }

    #[test]
    fn sort_dedupe_transpose_select() {
        let (table, _) = parse_table("name,age\nGrace,85\nAda,9\nAlan,10\nAda,9\n").unwrap();
        let sorted = sort_grid(&table, 1, true).unwrap();
        assert_eq!(sorted.rows[0][0], "Ada");
        assert_eq!(sorted.rows[2][0], "Alan");
        assert_eq!(sorted.rows[3][0], "Grace");
        assert!(sort_grid(&table, 9, true).is_err());
        let (deduped, removed) = dedupe_grid(&table);
        assert_eq!(removed, 1);
        let transposed = transpose_grid(&deduped).unwrap();
        assert_eq!(transposed.rows[0][1], "Grace");
        let selected = select_grid_columns(&table, &["AGE"]).unwrap();
        assert_eq!(selected.header, vec!["age"]);
        assert!(select_grid_columns(&table, &["nope"]).is_err());
        assert!(select_grid_columns(&table, &[]).is_err());
    }

    #[test]
    fn conversion_refuses_sensitive() {
        assert!(convert_entry_grid(&entry(CSV, true), GridFormat::Html).is_err());
        let smuggled = entry("name,key\nsvc,password: hunter2secret\n", false);
        assert!(convert_entry_grid(&smuggled, GridFormat::Csv).is_err());
        let ok = convert_entry_grid(&entry(CSV, false), GridFormat::Html).unwrap();
        assert_eq!(ok.rows, 3);
        assert_eq!(ok.profiles.len(), 3);
        assert!(ok.summary().contains("HTML"));
    }

    #[test]
    fn number_parsing_is_strict() {
        assert_eq!(parse_grid_number("1,234.5"), Some(1234.5));
        assert_eq!(parse_grid_number("42%"), Some(42.0));
        assert_eq!(parse_grid_number("inf"), None);
        assert_eq!(parse_grid_number("12a"), None);
        assert_eq!(parse_grid_number(""), None);
    }
}
