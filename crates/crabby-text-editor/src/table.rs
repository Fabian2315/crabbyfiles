//! CSV/TSV table mode (Leap-8): quoting-aware parsing,
//! ragged-row diagnostics, aligned rendering, stable
//! numeric-aware column sort, transpose, column statistics
//! and re-serialisation. Pure logic over `&str`.
//!
//! Parsing follows RFC 4180 for comma (and the same rules
//! for tab/semicolon/pipe): quoted fields may contain the
//! delimiter, doubled quotes and newlines; CRLF and LF row
//! endings both work. Deviations (a quote inside an
//! unquoted field, an unterminated quote, ragged rows) are
//! reported as diagnostics instead of failing the parse —
//! the editor shows what it could read and says what was
//! wrong.
//!
//! Hostile-input rules: input bytes, rows, columns and cell
//! size are capped; sort keys parse numbers without
//! panicking on `NaN`/huge lexemes; rendering pads by char
//! count, never bytes, so multibyte cells stay aligned.

use std::cmp::Ordering;

/// Most input one table parse will examine.
pub const MAX_TABLE_BYTES: usize = 1024 * 1024;
/// Most rows kept.
pub const MAX_TABLE_ROWS: usize = 10_000;
/// Most columns kept per row.
pub const MAX_TABLE_COLS: usize = 256;
/// Most chars kept per cell.
pub const MAX_CELL_CHARS: usize = 8_192;
/// Most diagnostics returned.
pub const MAX_TABLE_DIAGNOSTICS: usize = 200;
/// Cap on total padding bytes `render_aligned` may add
/// across all rows/columns.
pub const MAX_TABLE_RENDER_PAD_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableDiagKind {
    RaggedRow,
    UnterminatedQuote,
    QuoteInUnquotedField,
    TextAfterQuote,
    CellTruncated,
    RowTruncated,
    TooLarge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableDiagnostic {
    pub kind: TableDiagKind,
    /// 0-based row the problem is on.
    pub row: usize,
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alignment {
    Left,
    Right,
    Center,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Table {
    pub rows: Vec<Vec<String>>,
    pub delimiter: char,
    pub diagnostics: Vec<TableDiagnostic>,
    /// A cap stopped the parse; rows are a prefix.
    pub truncated: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ColumnStats {
    pub cells: usize,
    pub empty: usize,
    pub numeric: usize,
    pub distinct: usize,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub sum: f64,
    pub mean: Option<f64>,
    /// Widest cell in chars.
    pub width: usize,
}

/// Summary for agent/UI reporting without handing back
/// every cell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableReport {
    pub rows: usize,
    pub cols: usize,
    pub ragged_rows: usize,
    pub diagnostics: usize,
    pub truncated: bool,
    pub delimiter: char,
    /// Columns where every non-empty cell is numeric.
    pub numeric_columns: usize,
    pub empty_cells: usize,
}

/// Parse `text` as a delimited table. `delimiter` is
/// typically `,`, `\t`, `;` or `|`.
pub fn parse_table(text: &str, delimiter: char) -> Table {
    let mut table = Table {
        delimiter,
        ..Default::default()
    };
    let mut text = text;
    if text.len() > MAX_TABLE_BYTES {
        let mut cut = MAX_TABLE_BYTES;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text = &text[..cut];
        table.truncated = true;
        push_diag(
            &mut table,
            TableDiagKind::TooLarge,
            0,
            "input exceeds table size cap",
        );
    }
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut cell_chars = 0usize;
    let mut cell_truncated = false;
    // State: at the very start of a field (quote may open).
    let mut field_start = true;
    let mut in_quotes = false;
    let mut after_quote = false;

    let push_cell = |table: &mut Table,
                     row: &mut Vec<String>,
                     cell: &mut String,
                     cell_chars: &mut usize,
                     cell_truncated: &mut bool| {
        if *cell_truncated {
            table.truncated = true;
            push_diag(
                table,
                TableDiagKind::CellTruncated,
                table.rows.len(),
                "cell exceeds size cap and was truncated",
            );
            *cell_truncated = false;
        }
        if row.len() < MAX_TABLE_COLS {
            row.push(std::mem::take(cell));
        } else {
            cell.clear();
            push_diag(
                table,
                TableDiagKind::RowTruncated,
                table.rows.len(),
                "row exceeds column cap; extra cells dropped",
            );
            table.truncated = true;
        }
        *cell_chars = 0;
    };

    while i < chars.len() {
        let c = chars[i];
        if in_quotes {
            if c == '"' {
                if chars.get(i + 1) == Some(&'"') {
                    push_char(&mut cell, &mut cell_chars, &mut cell_truncated, '"');
                    i += 2;
                } else {
                    in_quotes = false;
                    after_quote = true;
                    i += 1;
                }
            } else {
                push_char(&mut cell, &mut cell_chars, &mut cell_truncated, c);
                i += 1;
            }
            continue;
        }
        if c == '"' && field_start {
            in_quotes = true;
            field_start = false;
            i += 1;
            continue;
        }
        if c == '"' {
            let cur_row = table.rows.len();
            push_diag(
                &mut table,
                if after_quote {
                    TableDiagKind::TextAfterQuote
                } else {
                    TableDiagKind::QuoteInUnquotedField
                },
                cur_row,
                "quote inside an unquoted field",
            );
            push_char(&mut cell, &mut cell_chars, &mut cell_truncated, c);
            field_start = false;
            i += 1;
            continue;
        }
        if c == delimiter {
            push_cell(
                &mut table,
                &mut row,
                &mut cell,
                &mut cell_chars,
                &mut cell_truncated,
            );
            field_start = true;
            after_quote = false;
            i += 1;
            continue;
        }
        if c == '\r' || c == '\n' {
            // CRLF counts once.
            if c == '\r' && chars.get(i + 1) == Some(&'\n') {
                i += 1;
            }
            i += 1;
            push_cell(
                &mut table,
                &mut row,
                &mut cell,
                &mut cell_chars,
                &mut cell_truncated,
            );
            finish_row(&mut table, &mut row);
            field_start = true;
            after_quote = false;
            if table.rows.len() >= MAX_TABLE_ROWS && i < chars.len() {
                // Only truncated when input actually remains
                // (proof25: an exact-cap file ending in a
                // newline claimed truncation).
                table.truncated = true;
                let cur_row = table.rows.len();
                push_diag(
                    &mut table,
                    TableDiagKind::TooLarge,
                    cur_row,
                    "row cap reached",
                );
                return finish(table);
            }
            continue;
        }
        if after_quote && !matches!(c, ' ' | '\t') {
            let cur_row = table.rows.len();
            push_diag(
                &mut table,
                TableDiagKind::TextAfterQuote,
                cur_row,
                "text after closing quote",
            );
            after_quote = false;
        }
        push_char(&mut cell, &mut cell_chars, &mut cell_truncated, c);
        field_start = false;
        i += 1;
    }
    if in_quotes {
        let cur_row = table.rows.len();
        push_diag(
            &mut table,
            TableDiagKind::UnterminatedQuote,
            cur_row,
            "quoted field is never closed",
        );
    }
    // Final row without a trailing newline. A text ending in
    // a newline already finished its last row; a wholly
    // empty text has no rows at all.
    if !cell.is_empty() || !row.is_empty() || after_quote {
        push_cell(
            &mut table,
            &mut row,
            &mut cell,
            &mut cell_chars,
            &mut cell_truncated,
        );
        finish_row(&mut table, &mut row);
    }
    finish(table)
}

fn push_char(cell: &mut String, count: &mut usize, truncated: &mut bool, c: char) {
    if *count >= MAX_CELL_CHARS {
        *truncated = true;
        return;
    }
    cell.push(c);
    *count += 1;
}

fn push_diag(table: &mut Table, kind: TableDiagKind, row: usize, message: &str) {
    if table.diagnostics.len() < MAX_TABLE_DIAGNOSTICS {
        table.diagnostics.push(TableDiagnostic {
            kind,
            row,
            message: message.to_string(),
        });
    } else {
        table.truncated = true;
    }
}

fn finish_row(table: &mut Table, row: &mut Vec<String>) {
    table.rows.push(std::mem::take(row));
}

/// Add ragged-row diagnostics (expected = widest row, or
/// the first row's width when it is the widest-or-equal —
/// the header defines the shape in practice; we use the
/// modal width so one fat row does not flag every other).
fn finish(mut table: Table) -> Table {
    if table.rows.len() > 1 {
        let expected = modal_width(&table.rows);
        let ragged: Vec<(usize, usize)> = table
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.len() != expected)
            .map(|(i, r)| (i, r.len()))
            .collect();
        for (i, got) in ragged {
            push_diag(
                &mut table,
                TableDiagKind::RaggedRow,
                i,
                &format!("row has {got} cells, expected {expected}"),
            );
        }
    }
    table
}

fn modal_width(rows: &[Vec<String>]) -> usize {
    let mut counts: Vec<(usize, usize)> = Vec::new();
    for row in rows {
        match counts.iter_mut().find(|(w, _)| *w == row.len()) {
            Some((_, n)) => *n += 1,
            None => counts.push((row.len(), 1)),
        }
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .map(|(w, _)| w)
        .unwrap_or(0)
}

/// Guess the delimiter among comma/tab/semicolon/pipe by
/// which gives the most consistent multi-column shape over
/// the first lines. Defaults to comma.
pub fn detect_delimiter(text: &str) -> char {
    let mut best = (',', 0i64);
    for cand in [',', '\t', ';', '|'] {
        let sample: String = text.lines().take(20).collect::<Vec<_>>().join("\n");
        let table = parse_table(&sample, cand);
        if table.rows.is_empty() {
            continue;
        }
        let width = modal_width(&table.rows);
        if width < 2 {
            continue;
        }
        let consistent = table.rows.iter().filter(|r| r.len() == width).count() as i64;
        let score = consistent * 10 + width as i64;
        if score > best.1 {
            best = (cand, score);
        }
    }
    best.0
}

/// Parse a cell as a number for sort/stats: plain decimal,
/// optional sign, thousands commas, trailing `%`, and
/// parenthesised negatives `(1.5)`. `NaN`/`inf` lexemes are
/// not numbers here.
pub fn parse_cell_number(cell: &str) -> Option<f64> {
    let mut s = cell.trim();
    if s.is_empty() {
        return None;
    }
    let mut negative = false;
    if s.starts_with('(') && s.ends_with(')') && s.len() > 2 {
        negative = true;
        s = s[1..s.len() - 1].trim();
        // `(-1.5)` is not a double negative to flip into a
        // positive; it is malformed (proof11).
        if s.starts_with('-') || s.starts_with('+') {
            return None;
        }
    }
    let s = s.strip_suffix('%').unwrap_or(s).trim();
    // Thousands commas only in valid grouping positions:
    // `1,2,3` / `,5` / `12,34` are not numbers, and silently
    // deleting the commas invented a value (proof11).
    if s.contains(',') {
        let (int_part, frac_part) = match s.split_once('.') {
            Some((i, f)) => (i, Some(f)),
            None => (s, None),
        };
        if frac_part.is_some_and(|f| f.contains(',')) {
            return None;
        }
        let int_digits = int_part.strip_prefix(['-', '+']).unwrap_or(int_part);
        let mut groups = int_digits.split(',');
        let first = groups.next().unwrap_or("");
        let grouped = (1..=3).contains(&first.len())
            && first.chars().all(|c| c.is_ascii_digit())
            && groups.all(|g| g.len() == 3 && g.chars().all(|c| c.is_ascii_digit()));
        if !grouped {
            return None;
        }
    }
    let cleaned: String = s.chars().filter(|&c| c != ',').collect();
    // Reject things f64::from_str accepts but a table cell
    // should not mean: inf/nan spellings.
    let lower = cleaned.to_ascii_lowercase();
    if matches!(lower.as_str(), "inf" | "-inf" | "+inf" | "infinity" | "nan") {
        return None;
    }
    let value: f64 = cleaned.parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    Some(if negative { -value } else { value })
}

impl Table {
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    pub fn col_count(&self) -> usize {
        self.rows.iter().map(|r| r.len()).max().unwrap_or(0)
    }

    pub fn cell(&self, row: usize, col: usize) -> Option<&str> {
        self.rows
            .get(row)
            .and_then(|r| r.get(col))
            .map(|s| s.as_str())
    }

    /// Widest cell per column, in chars.
    pub fn column_widths(&self) -> Vec<usize> {
        let mut widths = vec![0usize; self.col_count()];
        for row in &self.rows {
            for (i, cell) in row.iter().enumerate() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
        widths
    }

    /// Inferred alignment: numeric columns right-align.
    pub fn inferred_alignments(&self, has_header: bool) -> Vec<Alignment> {
        (0..self.col_count())
            .map(|col| {
                let stats = self.column_stats(col, has_header);
                if stats.numeric > 0 && stats.numeric + stats.empty == stats.cells {
                    Alignment::Right
                } else {
                    Alignment::Left
                }
            })
            .collect()
    }

    /// Render as aligned plain text: cells padded to column
    /// width, joined with two spaces. Ragged rows render
    /// the cells they have. Embedded newlines in cells
    /// become spaces (a grid cannot hold them).
    pub fn render_aligned(&self, alignments: &[Alignment]) -> String {
        let mut widths = self.column_widths();
        // Padding budget: one wide cell otherwise pads every
        // row to its width (rows x width output from a capped
        // parse). Widths scale down past the budget; cells
        // themselves are never truncated.
        if !widths.is_empty() && !self.rows.is_empty() {
            let per_col = (MAX_TABLE_RENDER_PAD_BYTES / self.rows.len() / widths.len()).max(1);
            for w in &mut widths {
                *w = (*w).min(per_col);
            }
        }
        let mut lines = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            let mut parts: Vec<String> = Vec::with_capacity(row.len());
            for (i, cell) in row.iter().enumerate() {
                let flat: String = cell
                    .chars()
                    .map(|c| {
                        if matches!(c, '\n' | '\r' | '\t') {
                            ' '
                        } else {
                            c
                        }
                    })
                    .collect();
                let width = widths.get(i).copied().unwrap_or(0);
                let pad = width.saturating_sub(flat.chars().count());
                let align = alignments.get(i).copied().unwrap_or(Alignment::Left);
                let rendered = if i + 1 == row.len() && align == Alignment::Left {
                    flat
                } else {
                    match align {
                        Alignment::Left => format!("{flat}{}", " ".repeat(pad)),
                        Alignment::Right => format!("{}{flat}", " ".repeat(pad)),
                        Alignment::Center => {
                            let left = pad / 2;
                            format!("{}{flat}{}", " ".repeat(left), " ".repeat(pad - left))
                        }
                    }
                };
                parts.push(rendered);
            }
            lines.push(parts.join("  ").trim_end().to_string());
        }
        lines.join("\n")
    }

    /// Stable sort by one column. Numeric cells compare
    /// numerically and sort before text; empty cells always
    /// go last (both directions — an empty is missing data,
    /// not a small value). The header row stays put when
    /// `has_header`.
    pub fn sort_by_column(&mut self, col: usize, descending: bool, has_header: bool) {
        let start = if has_header && !self.rows.is_empty() {
            1
        } else {
            0
        };
        // Decorate-sort-undecorate: the comparator used to
        // re-parse numbers and re-lowercase both cells on
        // every comparison (allocations x comparisons).
        let mut keyed: Vec<(CellKey, Vec<String>)> = self
            .rows
            .drain(start..)
            .map(|row| {
                let key = CellKey::of(row.get(col).map(|s| s.as_str()).unwrap_or(""));
                (key, row)
            })
            .collect();
        keyed.sort_by(|(a, _), (b, _)| a.cmp_key(b, descending));
        self.rows.extend(keyed.into_iter().map(|(_, row)| row));
    }

    /// Transpose rows<->columns. Ragged rows pad with empty
    /// cells so the result is rectangular.
    pub fn transposed(&self) -> Table {
        let cols = self.col_count();
        // Shape check (proof21): a forged ragged table
        // materialised rows x cols cells with no cap,
        // quadratic amplification from a sparse input.
        if self.rows.len() > MAX_TABLE_ROWS
            || cols > MAX_TABLE_COLS
            || self.rows.len().saturating_mul(cols) > MAX_TABLE_ROWS.saturating_mul(MAX_TABLE_COLS)
        {
            return Table {
                rows: Vec::new(),
                delimiter: self.delimiter,
                diagnostics: Vec::new(),
                truncated: true,
            };
        }
        let mut rows = Vec::with_capacity(cols);
        for col in 0..cols {
            let mut row = Vec::with_capacity(self.rows.len());
            for r in 0..self.rows.len() {
                row.push(self.cell(r, col).unwrap_or("").to_string());
            }
            rows.push(row);
        }
        Table {
            rows,
            delimiter: self.delimiter,
            diagnostics: Vec::new(),
            truncated: self.truncated,
        }
    }

    /// Drop exact duplicate rows, keeping first occurrences.
    /// Returns how many were dropped. The header (if any) is
    /// never dropped nor used as a duplicate key.
    pub fn dedupe_rows(&mut self, has_header: bool) -> usize {
        let start = if has_header && !self.rows.is_empty() {
            1
        } else {
            0
        };
        // Hash-indexed: a linear contains per row is
        // quadratic at MAX_TABLE_ROWS with a common prefix.
        let mut seen: std::collections::HashSet<Vec<String>> = std::collections::HashSet::new();
        let mut kept: Vec<Vec<String>> = self.rows[..start].to_vec();
        let mut dropped = 0usize;
        for row in self.rows[start..].iter() {
            if seen.insert(row.clone()) {
                kept.push(row.clone());
            } else {
                dropped += 1;
            }
        }
        self.rows = kept;
        dropped
    }

    pub fn column_stats(&self, col: usize, has_header: bool) -> ColumnStats {
        let start = if has_header && !self.rows.is_empty() {
            1
        } else {
            0
        };
        let mut stats = ColumnStats::default();
        // Hash-indexed: linear contains per cell is quadratic
        // in distinct count.
        let mut distinct: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for row in &self.rows[start..] {
            let cell = row.get(col).map(|s| s.as_str()).unwrap_or("");
            stats.cells += 1;
            stats.width = stats.width.max(cell.chars().count());
            if cell.trim().is_empty() {
                stats.empty += 1;
                continue;
            }
            if distinct.len() < MAX_TABLE_ROWS {
                distinct.insert(cell);
            }
            if let Some(n) = parse_cell_number(cell) {
                stats.numeric += 1;
                stats.sum += n;
                stats.min = Some(stats.min.map_or(n, |m: f64| m.min(n)));
                stats.max = Some(stats.max.map_or(n, |m: f64| m.max(n)));
            }
        }
        stats.distinct = distinct.len();
        if stats.numeric > 0 {
            stats.mean = Some(stats.sum / stats.numeric as f64);
        }
        stats
    }

    /// Serialise back to delimited text with RFC 4180
    /// quoting (quote when the cell holds the delimiter, a
    /// quote, or a newline; double internal quotes).
    pub fn to_delimited(&self, delimiter: char) -> String {
        let mut out = String::new();
        for (r, row) in self.rows.iter().enumerate() {
            if r > 0 {
                out.push('\n');
            }
            for (i, cell) in row.iter().enumerate() {
                if i > 0 {
                    out.push(delimiter);
                }
                let needs_quote = cell.contains(delimiter)
                    || cell.contains('"')
                    || cell.contains('\n')
                    || cell.contains('\r');
                if needs_quote {
                    out.push('"');
                    for c in cell.chars() {
                        if c == '"' {
                            out.push('"');
                        }
                        out.push(c);
                    }
                    out.push('"');
                } else {
                    out.push_str(cell);
                }
            }
        }
        out
    }

    pub fn report(&self, has_header: bool) -> TableReport {
        let mut numeric_columns = 0usize;
        let mut empty_cells = 0usize;
        for col in 0..self.col_count() {
            let stats = self.column_stats(col, has_header);
            empty_cells += stats.empty;
            if stats.numeric > 0 && stats.numeric + stats.empty == stats.cells {
                numeric_columns += 1;
            }
        }
        TableReport {
            rows: self.row_count(),
            cols: self.col_count(),
            ragged_rows: self
                .diagnostics
                .iter()
                .filter(|d| d.kind == TableDiagKind::RaggedRow)
                .count(),
            diagnostics: self.diagnostics.len(),
            truncated: self.truncated,
            delimiter: self.delimiter,
            numeric_columns,
            empty_cells,
        }
    }
}

/// Precomputed sort key for one cell (see `sort_by_column`):
/// emptiness, numeric value, and the lowercased text are
/// computed once per row, not per comparison.
struct CellKey {
    empty: bool,
    number: Option<f64>,
    lower: String,
    raw: String,
}

impl CellKey {
    fn of(cell: &str) -> CellKey {
        CellKey {
            empty: cell.trim().is_empty(),
            number: parse_cell_number(cell),
            lower: cell.to_lowercase(),
            raw: cell.to_string(),
        }
    }

    fn cmp_key(&self, other: &CellKey, descending: bool) -> Ordering {
        match (self.empty, other.empty) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Greater, // empties last
            (false, true) => return Ordering::Less,
            (false, false) => {}
        }
        let ord = match (self.number, other.number) {
            (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(Ordering::Equal),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => self
                .lower
                .cmp(&other.lower)
                .then_with(|| self.raw.cmp(&other.raw)),
        };
        if descending {
            ord.reverse()
        } else {
            ord
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoting_and_embedded_newlines() {
        let t = parse_table(
            "name,note\n\"Ada, A.\",\"said \"\"hi\"\"\nthen left\"\nBob,plain\n",
            ',',
        );
        assert_eq!(t.row_count(), 3);
        assert_eq!(t.cell(1, 0), Some("Ada, A."));
        assert_eq!(t.cell(1, 1), Some("said \"hi\"\nthen left"));
        assert!(t.diagnostics.is_empty(), "{:?}", t.diagnostics);
        let crlf = parse_table("a,b\r\n1,2\r\n", ',');
        assert_eq!(crlf.rows, vec![vec!["a", "b"], vec!["1", "2"]]);
        assert_eq!(parse_table("", ',').row_count(), 0);
        assert_eq!(parse_table("only\n", ',').rows, vec![vec!["only"]]);
        assert_eq!(parse_table("a\tb\n1\t2", '\t').col_count(), 2);
    }

    #[test]
    fn diagnostics_for_ragged_and_bad_quotes() {
        let t = parse_table("a,b,c\n1,2\n3,4,5\n", ',');
        assert_eq!(t.report(true).ragged_rows, 1);
        let t = parse_table("a,b\n\"unterminated,2\n", ',');
        assert!(t
            .diagnostics
            .iter()
            .any(|d| d.kind == TableDiagKind::UnterminatedQuote));
        let t = parse_table("a\"b,c\n", ',');
        assert!(t
            .diagnostics
            .iter()
            .any(|d| d.kind == TableDiagKind::QuoteInUnquotedField));
    }

    #[test]
    fn detect_delimiter_shapes() {
        assert_eq!(detect_delimiter("a;b;c\n1;2;3\n"), ';');
        assert_eq!(detect_delimiter("a\tb\n1\t2\n"), '\t');
        assert_eq!(detect_delimiter("a|b|c\n1|2|3\n"), '|');
        assert_eq!(detect_delimiter("just prose\nmore prose\n"), ',');
    }

    #[test]
    fn sort_numeric_aware_stable_empties_last() {
        let mut t = parse_table("name,score\nann,10\nbob,2\ncy,\ndan,2\n", ',');
        t.sort_by_column(1, false, true);
        let names: Vec<&str> = t.rows[1..].iter().map(|r| r[0].as_str()).collect();
        // 2,2 stable (bob before dan), then 10, empty last.
        assert_eq!(names, vec!["bob", "dan", "ann", "cy"]);
        t.sort_by_column(1, true, true);
        let names: Vec<&str> = t.rows[1..].iter().map(|r| r[0].as_str()).collect();
        assert_eq!(names, vec!["ann", "bob", "dan", "cy"]);
        assert_eq!(t.cell(0, 0), Some("name"));
    }

    #[test]
    fn render_transpose_stats_serialise() {
        let t = parse_table("name,score\nann,10\nbo,2\n", ',');
        let aligns = t.inferred_alignments(true);
        assert_eq!(aligns, vec![Alignment::Left, Alignment::Right]);
        let rendered = t.render_aligned(&aligns);
        assert_eq!(rendered, "name  score\nann      10\nbo        2");
        let tr = t.transposed();
        assert_eq!(tr.rows[0], vec!["name", "ann", "bo"]);
        assert_eq!(tr.rows[1], vec!["score", "10", "2"]);
        let stats = t.column_stats(1, true);
        assert_eq!(stats.numeric, 2);
        assert_eq!(stats.min, Some(2.0));
        assert_eq!(stats.max, Some(10.0));
        assert_eq!(stats.mean, Some(6.0));
        // Round trip through quoting.
        let tricky = parse_table("\"a,b\",\"c\"\"d\"\n", ',');
        assert_eq!(tricky.to_delimited(','), "\"a,b\",\"c\"\"d\"");
        let reparsed = parse_table(&tricky.to_delimited(','), ',');
        assert_eq!(reparsed.rows, tricky.rows);
    }

    #[test]
    fn cell_numbers() {
        assert_eq!(parse_cell_number("1,234.5"), Some(1234.5));
        assert_eq!(parse_cell_number("(2.5)"), Some(-2.5));
        assert_eq!(parse_cell_number("50%"), Some(50.0));
        assert_eq!(parse_cell_number("NaN"), None);
        assert_eq!(parse_cell_number("inf"), None);
        assert_eq!(parse_cell_number("12a"), None);
        assert_eq!(parse_cell_number(""), None);
        assert_eq!(parse_cell_number("1e400"), None); // overflows to inf
    }

    #[test]
    fn dedupe_and_hostile_inputs() {
        let mut t = parse_table("a,b\n1,2\n1,2\n3,4\n", ',');
        assert_eq!(t.dedupe_rows(true), 1);
        assert_eq!(t.row_count(), 3);
        for s in ["\"", "\"\"\"", ",", ",,,", "\r\r\n", "é,✓\n😀,x"] {
            let _ = parse_table(s, ',');
        }
        let wide = vec!["x"; MAX_TABLE_COLS + 50].join(",");
        let t = parse_table(&wide, ',');
        assert_eq!(t.col_count(), MAX_TABLE_COLS);
        assert!(t.truncated);
        let tall = "a\n".repeat(MAX_TABLE_ROWS + 100);
        let t = parse_table(&tall, ',');
        assert_eq!(t.row_count(), MAX_TABLE_ROWS);
        assert!(t.truncated);
    }
    #[test]
    fn proof4_cell_truncation_flags_truncated() {
        let t = parse_table(&"x".repeat(9_000), ',');
        assert!(t.truncated, "cell truncation must flag the table");
    }
    #[test]
    fn proof7_table_quadratic_and_pad_amplification() {
        // dedupe/column_stats used linear contains over rows /
        // distinct cells: quadratic at the parse caps with a
        // long common prefix.
        let prefix = "x".repeat(90);
        let mut t = Table::default();
        for i in 0..10_000 {
            t.rows.push(vec![prefix.clone(), format!("{i}")]);
        }
        assert_eq!(t.column_stats(1, false).distinct, 10_000);
        let mut t2 = t.clone();
        assert_eq!(t2.dedupe_rows(false), 0);
        // Sort re-parsed numbers and re-lowercased per comparison.
        let mut t3 = Table::default();
        for i in (0..10_000).rev() {
            t3.rows.push(vec![format!("{prefix}{i}")]);
        }
        t3.sort_by_column(0, false, false);
        assert!(t3.rows[0][0].ends_with('0'));
        // One wide cell padded every row to its width: rows x
        // width output from a capped parse.
        let mut t4 = Table::default();
        t4.rows.push(vec!["y".repeat(8_192), "h".into()]);
        for _ in 0..9_999 {
            t4.rows.push(vec!["a".into(), "b".into()]);
        }
        let rendered = t4.render_aligned(&[Alignment::Left, Alignment::Left]);
        assert!(
            rendered.len() < 20 * 1024 * 1024,
            "render pad amplification: {} bytes",
            rendered.len()
        );
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_cell_number_comma_and_sign_honesty() {
        assert_eq!(parse_cell_number("1,234.5"), Some(1234.5));
        assert_eq!(
            parse_cell_number("1,2,3"),
            None,
            "misplaced commas silently removed"
        );
        assert_eq!(parse_cell_number(",5"), None);
        assert_eq!(parse_cell_number("5,"), None);
        assert_eq!(parse_cell_number("12,34"), None);
        assert_eq!(
            parse_cell_number("(-1.5)"),
            None,
            "double negative flipped sign"
        );
        assert_eq!(parse_cell_number("(+1.5)"), None);
        assert_eq!(parse_cell_number("(1.5)"), Some(-1.5));
        assert_eq!(parse_cell_number("1_000"), None);
    }
}
