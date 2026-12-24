//! Table editing operations (Leap-10): the write side of the
//! CSV/TSV table mode. [`crate::table`] parses, renders,
//! sorts, transposes and summarises; this module edits and
//! reshapes: insert/delete/move rows and columns, fill and
//! interpolate series, filter, group-by aggregation, pivot,
//! key join, schema inference/validation, and a spreadsheet
//! formula evaluator with relative/absolute cell references
//! for computed columns.
//!
//! Every operation is pure: it takes a [`Table`] and returns
//! a new one (or an error), so the caller decides about undo
//! and the agent facade can preview without mutating. Ragged
//! rows are padded to rectangular before structural edits so
//! a column operation cannot silently shift cells.
//!
//! Hostile-input rules: row/column/output caps from
//! [`crate::table`] are re-checked on every result (a join
//! of duplicate keys must not explode), formula length,
//! nesting depth and range size are capped, division by zero
//! and non-finite results are errors rather than `inf`/`NaN`
//! cells, and nothing panics on out-of-range indices — they
//! are errors with the offending index named.

use crate::table::{parse_cell_number, Table, MAX_TABLE_COLS, MAX_TABLE_ROWS};

/// Most cells one formula evaluation may span across *all*
/// its ranges combined (a per-range cap let a repeated range
/// expand without bound).
pub const MAX_FORMULA_RANGE_CELLS: usize = 10_000;
/// Most range cells one computed column may visit across all
/// its rows combined.
pub const MAX_COMPUTED_RANGE_CELLS: usize = 4_000_000;
/// Most chars in one formula.
pub const MAX_FORMULA_CHARS: usize = 4_096;
/// Deepest formula nesting (parentheses / unary / calls).
pub const MAX_FORMULA_DEPTH: usize = 64;
/// Most distinct keys group-by/pivot will materialise.
pub const MAX_GROUP_KEYS: usize = 4_096;
/// Most validation issues returned.
pub const MAX_TABLE_ISSUES: usize = 200;

/// Inferred type of one cell / column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellType {
    Empty,
    Integer,
    Float,
    Boolean,
    Date,
    Text,
}

impl CellType {
    pub fn name(self) -> &'static str {
        match self {
            CellType::Empty => "empty",
            CellType::Integer => "integer",
            CellType::Float => "float",
            CellType::Boolean => "boolean",
            CellType::Date => "date",
            CellType::Text => "text",
        }
    }
}

/// Classify one cell. Dates are ISO `YYYY-MM-DD` (optionally
/// with a time) with plausible month/day ranges — a shape
/// check, not a calendar.
pub fn infer_cell_type(cell: &str) -> CellType {
    let s = cell.trim();
    if s.is_empty() {
        return CellType::Empty;
    }
    if s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("false") {
        return CellType::Boolean;
    }
    if is_iso_date(s) {
        return CellType::Date;
    }
    if let Some(n) = parse_cell_number(s) {
        let int_like =
            !s.contains(['.', 'e', 'E']) || (n.fract() == 0.0 && s.parse::<i64>().is_ok());
        return if int_like && n.fract() == 0.0 {
            CellType::Integer
        } else {
            CellType::Float
        };
    }
    CellType::Text
}

fn is_iso_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 10 {
        return false;
    }
    let digit = |i: usize| bytes.get(i).map_or(false, u8::is_ascii_digit);
    if !(digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && bytes[4] == b'-'
        && digit(5)
        && digit(6)
        && bytes[7] == b'-'
        && digit(8)
        && digit(9))
    {
        return false;
    }
    let month: u32 = s[5..7].parse().unwrap_or(0);
    let day: u32 = s[8..10].parse().unwrap_or(0);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }
    // Optional time suffix: `T` or space then HH:MM.
    bytes.len() == 10 || matches!(bytes[10], b'T' | b' ')
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnSchema {
    pub col: usize,
    /// Header text, or `col{n}` when there is no header.
    pub name: String,
    /// Majority non-empty type; `Empty` when all empty.
    pub ty: CellType,
    /// True when non-empty cells disagree on type (integer
    /// and float together count as one numeric family).
    pub mixed: bool,
    pub non_empty: usize,
    pub empty: usize,
    pub distinct: usize,
}

/// Infer a schema per column.
pub fn infer_schema(table: &Table, has_header: bool) -> Vec<ColumnSchema> {
    let start = if has_header && !table.rows.is_empty() {
        1
    } else {
        0
    };
    (0..table.col_count())
        .map(|col| {
            let mut counts = [0usize; 6];
            // Hash-indexed: a Vec contains-scan per cell was
            // quadratic at the row cap, per column.
            let mut distinct: std::collections::HashSet<&str> = std::collections::HashSet::new();
            let (mut non_empty, mut empty) = (0usize, 0usize);
            for row in &table.rows[start..] {
                let cell = row.get(col).map(|s| s.as_str()).unwrap_or("");
                let ty = infer_cell_type(cell);
                counts[ty as usize] += 1;
                if ty == CellType::Empty {
                    empty += 1;
                } else {
                    non_empty += 1;
                    if distinct.len() < MAX_TABLE_ROWS {
                        distinct.insert(cell);
                    }
                }
            }
            // Numeric family merges integer+float for both the
            // majority vote and the mixed flag.
            let numeric = counts[CellType::Integer as usize] + counts[CellType::Float as usize];
            let families = [
                (
                    numeric,
                    if counts[CellType::Float as usize] > 0 {
                        CellType::Float
                    } else {
                        CellType::Integer
                    },
                ),
                (counts[CellType::Boolean as usize], CellType::Boolean),
                (counts[CellType::Date as usize], CellType::Date),
                (counts[CellType::Text as usize], CellType::Text),
            ];
            let present = families.iter().filter(|(n, _)| *n > 0).count();
            let ty = families
                .iter()
                .max_by_key(|(n, _)| *n)
                .filter(|(n, _)| *n > 0)
                .map(|(_, t)| *t)
                .unwrap_or(CellType::Empty);
            ColumnSchema {
                col,
                name: if has_header {
                    table.cell(0, col).unwrap_or("").to_string()
                } else {
                    format!("col{}", col + 1)
                },
                ty,
                mixed: present > 1,
                non_empty,
                empty,
                distinct: distinct.len(),
            }
        })
        .collect()
}

/// Pad ragged rows to the widest row with empty cells.
/// Over-cap forged shapes are returned unpadded (proof20:
/// one 100k-wide row plus 10k empty rows padded to ~1e9
/// cells). Result-returning callers check shape first.
pub fn rectangular(table: &Table) -> Table {
    let cols = table.col_count();
    let mut out = table.clone();
    if out.rows.len() > MAX_TABLE_ROWS
        || cols > MAX_TABLE_COLS
        || out.rows.len().saturating_mul(cols) > MAX_TABLE_ROWS * MAX_TABLE_COLS
    {
        out.truncated = true;
        return out;
    }
    for row in &mut out.rows {
        row.resize(cols, String::new());
    }
    out
}

fn check_shape(rows: usize, cols: usize) -> Result<(), String> {
    if rows > MAX_TABLE_ROWS {
        return Err(format!("table would exceed row cap ({MAX_TABLE_ROWS})"));
    }
    if cols > MAX_TABLE_COLS {
        return Err(format!("table would exceed column cap ({MAX_TABLE_COLS})"));
    }
    Ok(())
}

/// Insert a row at `at` (0..=row_count). Short rows pad,
/// long rows are refused rather than truncated.
pub fn insert_row(table: &Table, at: usize, cells: &[String]) -> Result<Table, String> {
    if at > table.row_count() {
        return Err(format!("row index {at} out of range"));
    }
    check_shape(table.row_count() + 1, table.col_count().max(cells.len()))?;
    let mut out = rectangular(table);
    let cols = out.col_count().max(cells.len());
    for row in &mut out.rows {
        row.resize(cols, String::new());
    }
    let mut row = cells.to_vec();
    row.resize(cols, String::new());
    out.rows.insert(at, row);
    Ok(out)
}

pub fn delete_row(table: &Table, at: usize) -> Result<Table, String> {
    if at >= table.row_count() {
        return Err(format!("row index {at} out of range"));
    }
    let mut out = table.clone();
    out.rows.remove(at);
    Ok(out)
}

/// Move the row at `from` so it lands at index `to` in the
/// result.
pub fn move_row(table: &Table, from: usize, to: usize) -> Result<Table, String> {
    if from >= table.row_count() || to >= table.row_count() {
        return Err(format!("row index out of range ({from} -> {to})"));
    }
    let mut out = table.clone();
    let row = out.rows.remove(from);
    out.rows.insert(to, row);
    Ok(out)
}

/// Insert a column at `at` (0..=col_count) filled with
/// `values` per row (missing rows get empty, extra values
/// are refused).
pub fn insert_column(table: &Table, at: usize, values: &[String]) -> Result<Table, String> {
    if at > table.col_count() {
        return Err(format!("column index {at} out of range"));
    }
    if values.len() > table.row_count() {
        return Err("more column values than rows".to_string());
    }
    check_shape(table.row_count(), table.col_count() + 1)?;
    let mut out = rectangular(table);
    if out.rows.is_empty() && !values.is_empty() {
        out.rows = vec![Vec::new(); values.len()];
    }
    for (i, row) in out.rows.iter_mut().enumerate() {
        let v = values.get(i).cloned().unwrap_or_default();
        row.insert(at.min(row.len()), v);
    }
    Ok(out)
}

pub fn delete_column(table: &Table, at: usize) -> Result<Table, String> {
    check_shape(table.row_count(), table.col_count())?;
    if at >= table.col_count() {
        return Err(format!("column index {at} out of range"));
    }
    let mut out = rectangular(table);
    for row in &mut out.rows {
        row.remove(at);
    }
    Ok(out)
}

pub fn move_column(table: &Table, from: usize, to: usize) -> Result<Table, String> {
    check_shape(table.row_count(), table.col_count())?;
    if from >= table.col_count() || to >= table.col_count() {
        return Err(format!("column index out of range ({from} -> {to})"));
    }
    let mut out = rectangular(table);
    for row in &mut out.rows {
        let cell = row.remove(from);
        row.insert(to, cell);
    }
    Ok(out)
}

pub fn set_cell(table: &Table, row: usize, col: usize, value: &str) -> Result<Table, String> {
    check_shape(table.row_count(), table.col_count())?;
    if row >= table.row_count() || col >= table.col_count() {
        return Err(format!("cell ({row}, {col}) out of range"));
    }
    let mut out = rectangular(table);
    out.rows[row][col] = value.to_string();
    Ok(out)
}

/// Fill `count` cells downward from (`row`, `col`) with an
/// arithmetic series. Existing cells in the path are
/// overwritten (that is what fill means); rows past the end
/// are created, subject to the row cap.
pub fn fill_series(
    table: &Table,
    row: usize,
    col: usize,
    start: f64,
    step: f64,
    count: usize,
) -> Result<Table, String> {
    if !start.is_finite() || !step.is_finite() {
        return Err("series start/step must be finite".to_string());
    }
    if col >= MAX_TABLE_COLS {
        return Err(format!("column index {col} out of range"));
    }
    check_shape(
        row.saturating_add(count).max(table.row_count()),
        table.col_count().max(col + 1),
    )?;
    let mut out = rectangular(table);
    let cols = out.col_count().max(col + 1);
    while out.rows.len() < row + count {
        out.rows.push(vec![String::new(); cols]);
    }
    for row_cells in &mut out.rows {
        row_cells.resize(cols, String::new());
    }
    for i in 0..count {
        let v = start + step * i as f64;
        if !v.is_finite() {
            return Err("series overflowed to a non-finite value".to_string());
        }
        out.rows[row + i][col] = format_number(v);
    }
    Ok(out)
}

/// Fill empty numeric gaps in a column by linear
/// interpolation between the nearest numeric neighbours.
/// Leading/trailing empties (no neighbour on one side) are
/// left alone. Returns the table and how many cells filled.
pub fn interpolate_missing(
    table: &Table,
    col: usize,
    has_header: bool,
) -> Result<(Table, usize), String> {
    if col >= table.col_count() {
        return Err(format!("column index {col} out of range"));
    }
    // Shape first (proof21): rectangular returns over-cap
    // forged tables unpadded, then r[col] panicked on
    // short rows. Sibling ops already checked.
    check_shape(table.row_count(), table.col_count())?;
    let mut out = rectangular(table);
    let start = if has_header && !out.rows.is_empty() {
        1
    } else {
        0
    };
    let values: Vec<Option<f64>> = out.rows[start..]
        .iter()
        .map(|r| parse_cell_number(&r[col]))
        .collect();
    // Only empty cells are gaps. Non-numeric text is data,
    // never overwritten (it also breaks a gap run).
    let is_gap: Vec<bool> = out.rows[start..]
        .iter()
        .map(|r| r[col].trim().is_empty())
        .collect();
    let mut filled = 0usize;
    let mut i = 0usize;
    while i < values.len() {
        if !is_gap[i] {
            i += 1;
            continue;
        }
        // Gap [i, j) between anchors i-1 and j.
        let mut j = i;
        while j < values.len() && is_gap[j] {
            j += 1;
        }
        if i > 0 && j < values.len() {
            if let (Some(a), Some(b)) = (values[i - 1], values[j]) {
                let span = (j - (i - 1)) as f64;
                for (k, slot) in values.iter().enumerate().take(j).skip(i) {
                    let _ = slot;
                    let t = (k - (i - 1)) as f64 / span;
                    // Weighted form (proof21): (b - a)
                    // overflowed for extreme anchors, the
                    // gap wrote empty yet counted filled.
                    let v = a * (1.0 - t) + b * t;
                    if v.is_finite() {
                        out.rows[start + k][col] = format_number(v);
                        filled += 1;
                    }
                }
            }
        }
        i = j;
    }
    Ok((out, filled))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterOp {
    Eq,
    Ne,
    Contains,
    Gt,
    Lt,
    Gte,
    Lte,
    Empty,
    NonEmpty,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub col: usize,
    pub op: FilterOp,
    pub value: String,
}

/// Filter with per-value work done once (proof21: the
/// value was lowercased and re-parsed for every row, so a
/// 200k value over 2k rows allocated ~400 MB).
struct PreparedFilter<'a> {
    filter: &'a Filter,
    lower_value: String,
    numeric_value: Option<f64>,
}

fn cell_matches(cell: &str, prepared: &PreparedFilter) -> bool {
    let filter = prepared.filter;
    let numeric = match (parse_cell_number(cell), prepared.numeric_value) {
        (Some(a), Some(b)) => Some((a, b)),
        _ => None,
    };
    match filter.op {
        FilterOp::Empty => cell.trim().is_empty(),
        FilterOp::NonEmpty => !cell.trim().is_empty(),
        FilterOp::Contains => cell.to_lowercase().contains(&prepared.lower_value),
        FilterOp::Eq => numeric.map_or(cell == filter.value, |(a, b)| a == b),
        FilterOp::Ne => numeric.map_or(cell != filter.value, |(a, b)| a != b),
        FilterOp::Gt => numeric.map_or(cell > filter.value.as_str(), |(a, b)| a > b),
        FilterOp::Lt => numeric.map_or(cell < filter.value.as_str(), |(a, b)| a < b),
        FilterOp::Gte => numeric.map_or(cell >= filter.value.as_str(), |(a, b)| a >= b),
        FilterOp::Lte => numeric.map_or(cell <= filter.value.as_str(), |(a, b)| a <= b),
    }
}

/// Keep the header (if any) plus rows matching every filter.
pub fn filter_rows(table: &Table, has_header: bool, filters: &[Filter]) -> Result<Table, String> {
    for f in filters {
        if f.col >= table.col_count() {
            return Err(format!("filter column {} out of range", f.col));
        }
    }
    let start = if has_header && !table.rows.is_empty() {
        1
    } else {
        0
    };
    let prepared: Vec<PreparedFilter> = filters
        .iter()
        .map(|filter| PreparedFilter {
            filter,
            lower_value: if filter.op == FilterOp::Contains {
                filter.value.to_lowercase()
            } else {
                String::new()
            },
            numeric_value: parse_cell_number(&filter.value),
        })
        .collect();
    let mut out = table.clone();
    let mut rows: Vec<Vec<String>> = table.rows[..start].to_vec();
    for row in &table.rows[start..] {
        if prepared
            .iter()
            .all(|f| cell_matches(row.get(f.filter.col).map(|s| s.as_str()).unwrap_or(""), f))
        {
            rows.push(row.clone());
        }
    }
    out.rows = rows;
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agg {
    Count,
    Sum,
    Mean,
    Min,
    Max,
    First,
    Concat,
}

impl Agg {
    pub fn name(self) -> &'static str {
        match self {
            Agg::Count => "count",
            Agg::Sum => "sum",
            Agg::Mean => "mean",
            Agg::Min => "min",
            Agg::Max => "max",
            Agg::First => "first",
            Agg::Concat => "concat",
        }
    }
}

/// Aggregate one group's value cells. Non-numeric cells are
/// skipped by numeric aggregates; a group with no numeric
/// cells yields empty (not a fabricated zero), except Count
/// which counts rows.
fn aggregate(values: &[String], agg: Agg) -> String {
    match agg {
        Agg::Count => values.len().to_string(),
        Agg::First => values.first().cloned().unwrap_or_default(),
        Agg::Concat => {
            let mut parts: Vec<&str> = Vec::new();
            let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
            let mut total = 0usize;
            let mut dropped = false;
            for v in values {
                if v.is_empty() || !seen.insert(v.as_str()) {
                    continue;
                }
                total += v.len() + 2;
                if total > 8_192 {
                    // Marked, never silent (proof20: a
                    // single >8 KiB first value yielded ""
                    // and later values vanished).
                    dropped = true;
                    break;
                }
                parts.push(v);
            }
            let mut out = parts.join(", ");
            if dropped {
                if !out.is_empty() {
                    out.push_str(", ");
                }
                out.push('\u{2026}');
            }
            out
        }
        Agg::Sum | Agg::Mean | Agg::Min | Agg::Max => {
            let nums: Vec<f64> = values.iter().filter_map(|v| parse_cell_number(v)).collect();
            if nums.is_empty() {
                return String::new();
            }
            let v = match agg {
                Agg::Sum => nums.iter().sum(),
                // Divide before summing (proof20: mean of
                // [1e308, 1e308] overflowed to inf -> "").
                Agg::Mean => nums.iter().map(|v| v / nums.len() as f64).sum(),
                Agg::Min => nums.iter().copied().fold(f64::INFINITY, f64::min),
                _ => nums.iter().copied().fold(f64::NEG_INFINITY, f64::max),
            };
            if v.is_finite() {
                format_number(v)
            } else {
                String::new()
            }
        }
    }
}

/// Group rows by `key_col` (first-seen key order) and
/// aggregate `value_col`. Output always has a header row:
/// the key name and `{agg}({value name})`.
pub fn group_by(
    table: &Table,
    has_header: bool,
    key_col: usize,
    value_col: usize,
    agg: Agg,
) -> Result<Table, String> {
    if key_col >= table.col_count() || value_col >= table.col_count() {
        return Err("group-by column out of range".to_string());
    }
    let start = if has_header && !table.rows.is_empty() {
        1
    } else {
        0
    };
    let name = |col: usize| {
        if has_header {
            table.cell(0, col).unwrap_or("").to_string()
        } else {
            format!("col{}", col + 1)
        }
    };
    let mut keys: Vec<String> = Vec::new();
    let mut groups: Vec<Vec<String>> = Vec::new();
    // Hash index into keys/groups: a position scan per row
    // was quadratic in distinct keys.
    let mut key_index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for row in &table.rows[start..] {
        let key = row.get(key_col).cloned().unwrap_or_default();
        let value = row.get(value_col).cloned().unwrap_or_default();
        match key_index.get(&key) {
            Some(&i) => groups[i].push(value),
            None => {
                if keys.len() >= MAX_GROUP_KEYS {
                    return Err(format!("group-by exceeds key cap ({MAX_GROUP_KEYS})"));
                }
                key_index.insert(key.clone(), keys.len());
                keys.push(key);
                groups.push(vec![value]);
            }
        }
    }
    let mut rows = vec![vec![
        name(key_col),
        format!("{}({})", agg.name(), name(value_col)),
    ]];
    for (key, values) in keys.into_iter().zip(groups) {
        rows.push(vec![key, aggregate(&values, agg)]);
    }
    Ok(Table {
        rows,
        delimiter: table.delimiter,
        diagnostics: Vec::new(),
        truncated: table.truncated,
    })
}

/// Pivot: distinct `row_col` values down the side, distinct
/// `col_col` values across the top, `agg` of `value_col` in
/// the cells. Missing combinations are empty.
pub fn pivot(
    table: &Table,
    has_header: bool,
    row_col: usize,
    col_col: usize,
    value_col: usize,
    agg: Agg,
) -> Result<Table, String> {
    for col in [row_col, col_col, value_col] {
        if col >= table.col_count() {
            return Err("pivot column out of range".to_string());
        }
    }
    let start = if has_header && !table.rows.is_empty() {
        1
    } else {
        0
    };
    let mut row_keys: Vec<String> = Vec::new();
    let mut col_keys: Vec<String> = Vec::new();
    // Indexed lookups: linear scans per row/output cell were
    // quadratic (billions of compares) within the caps.
    let mut row_index: std::collections::HashMap<String, usize> = Default::default();
    let mut col_index: std::collections::HashMap<String, usize> = Default::default();
    let mut cells: std::collections::HashMap<(usize, usize), Vec<String>> = Default::default();
    for row in &table.rows[start..] {
        let rk = row.get(row_col).cloned().unwrap_or_default();
        let ck = row.get(col_col).cloned().unwrap_or_default();
        let v = row.get(value_col).cloned().unwrap_or_default();
        let ri = match row_index.get(&rk) {
            Some(&i) => i,
            None => {
                if row_keys.len() >= MAX_GROUP_KEYS {
                    return Err("pivot row keys exceed cap".to_string());
                }
                let i = row_keys.len();
                row_index.insert(rk.clone(), i);
                row_keys.push(rk);
                i
            }
        };
        let ci = match col_index.get(&ck) {
            Some(&i) => i,
            None => {
                if col_keys.len() >= MAX_TABLE_COLS - 1 {
                    return Err("pivot column keys exceed cap".to_string());
                }
                let i = col_keys.len();
                col_index.insert(ck.clone(), i);
                col_keys.push(ck);
                i
            }
        };
        cells.entry((ri, ci)).or_default().push(v);
    }
    check_shape(row_keys.len() + 1, col_keys.len() + 1)?;
    let corner = if has_header {
        table.cell(0, row_col).unwrap_or("").to_string()
    } else {
        format!("col{}", row_col + 1)
    };
    let mut header = vec![corner];
    header.extend(col_keys.iter().cloned());
    let mut rows = vec![header];
    for (ri, rk) in row_keys.iter().enumerate() {
        let mut row = vec![rk.clone()];
        for ci in 0..col_keys.len() {
            let cell = cells
                .get(&(ri, ci))
                .map(|values| aggregate(values, agg))
                .unwrap_or_default();
            row.push(cell);
        }
        rows.push(row);
    }
    Ok(Table {
        rows,
        delimiter: table.delimiter,
        diagnostics: Vec::new(),
        truncated: table.truncated,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
}

/// Join two tables on key columns. Both are assumed to have
/// header rows; the right key column is dropped from the
/// output (it duplicates the left key). Duplicate keys
/// produce the cross product for that key, bounded by the
/// row cap — past it the join is refused whole.
pub fn join(
    left: &Table,
    right: &Table,
    left_key: usize,
    right_key: usize,
    kind: JoinKind,
) -> Result<Table, String> {
    if left_key >= left.col_count() || right_key >= right.col_count() {
        return Err("join key column out of range".to_string());
    }
    let left = rectangular(left);
    let right = rectangular(right);
    check_shape(0, left.col_count() + right.col_count().saturating_sub(1))?;
    let right_body: Vec<&Vec<String>> = right.rows.iter().skip(1).collect();
    // Output byte budget (proof21): rows/cols were capped
    // but not bytes, so duplicate-key matches cloned a
    // huge cell once per match without bound.
    const MAX_JOIN_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
    let mut output_bytes = 0usize;
    let mut rows: Vec<Vec<String>> = Vec::new();
    if let (Some(lh), Some(rh)) = (left.rows.first(), right.rows.first()) {
        let mut header = lh.clone();
        header.extend(
            rh.iter()
                .enumerate()
                .filter(|(i, _)| *i != right_key)
                .map(|(_, c)| c.clone()),
        );
        rows.push(header);
    }
    // Index right rows by key once; the nested loop was
    // quadratic in table size.
    let mut right_index: std::collections::HashMap<&str, Vec<&Vec<String>>> = Default::default();
    for rrow in &right_body {
        right_index
            .entry(rrow.get(right_key).map(|s| s.as_str()).unwrap_or(""))
            .or_default()
            .push(rrow);
    }
    for lrow in left.rows.iter().skip(1) {
        let key = lrow.get(left_key).map(|s| s.as_str()).unwrap_or("");
        let mut matched = false;
        for rrow in right_index.get(key).into_iter().flatten() {
            {
                matched = true;
                if rows.len() >= MAX_TABLE_ROWS {
                    return Err(format!(
                        "join would exceed row cap ({MAX_TABLE_ROWS}); refusing whole"
                    ));
                }
                output_bytes = output_bytes
                    .saturating_add(lrow.iter().map(|c| c.len()).sum::<usize>())
                    .saturating_add(
                        rrow.iter()
                            .enumerate()
                            .filter(|(i, _)| *i != right_key)
                            .map(|(_, c)| c.len())
                            .sum::<usize>(),
                    );
                if output_bytes > MAX_JOIN_OUTPUT_BYTES {
                    return Err("join would exceed output byte cap; refusing whole".to_string());
                }
                let mut row = lrow.clone();
                row.extend(
                    rrow.iter()
                        .enumerate()
                        .filter(|(i, _)| *i != right_key)
                        .map(|(_, c)| c.clone()),
                );
                rows.push(row);
            }
        }
        if !matched && kind == JoinKind::Left {
            if rows.len() >= MAX_TABLE_ROWS {
                return Err(format!("join would exceed row cap ({MAX_TABLE_ROWS})"));
            }
            output_bytes = output_bytes.saturating_add(lrow.iter().map(|c| c.len()).sum::<usize>());
            if output_bytes > MAX_JOIN_OUTPUT_BYTES {
                return Err("join would exceed output byte cap; refusing whole".to_string());
            }
            let mut row = lrow.clone();
            row.resize(
                left.col_count() + right.col_count().saturating_sub(1),
                String::new(),
            );
            rows.push(row);
        }
    }
    Ok(Table {
        rows,
        delimiter: left.delimiter,
        diagnostics: Vec::new(),
        truncated: left.truncated || right.truncated,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableIssue {
    /// 0-based row in the table (header is row 0).
    pub row: usize,
    pub col: usize,
    pub message: String,
}

/// Validate structural expectations: required (non-empty)
/// columns, a unique column, numeric columns. Issues are
/// capped; the count past the cap is reported in a final
/// summary issue rather than dropped silently.
pub fn validate_table(
    table: &Table,
    has_header: bool,
    required_cols: &[usize],
    unique_col: Option<usize>,
    numeric_cols: &[usize],
) -> Vec<TableIssue> {
    let start = if has_header && !table.rows.is_empty() {
        1
    } else {
        0
    };
    let mut issues: Vec<TableIssue> = Vec::new();
    let mut overflow = 0usize;
    let mut push = |issues: &mut Vec<TableIssue>, issue: TableIssue| {
        if issues.len() < MAX_TABLE_ISSUES {
            issues.push(issue);
        } else {
            overflow += 1;
        }
    };
    let mut seen_unique: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (offset, row) in table.rows[start..].iter().enumerate() {
        let r = start + offset;
        for &col in required_cols {
            if row.get(col).map_or(true, |c| c.trim().is_empty()) {
                push(
                    &mut issues,
                    TableIssue {
                        row: r,
                        col,
                        message: "required cell is empty".to_string(),
                    },
                );
            }
        }
        for &col in numeric_cols {
            let cell = row.get(col).map(|s| s.as_str()).unwrap_or("");
            if !cell.trim().is_empty() && parse_cell_number(cell).is_none() {
                push(
                    &mut issues,
                    TableIssue {
                        row: r,
                        col,
                        message: "cell is not numeric".to_string(),
                    },
                );
            }
        }
        if let Some(col) = unique_col {
            let cell = row.get(col).map(|s| s.as_str()).unwrap_or("");
            if !cell.is_empty() {
                if seen_unique.contains(&cell) {
                    push(
                        &mut issues,
                        TableIssue {
                            row: r,
                            col,
                            message: "duplicate value in unique column".to_string(),
                        },
                    );
                } else if seen_unique.len() < MAX_TABLE_ROWS {
                    seen_unique.insert(cell);
                }
            }
        }
    }
    if overflow > 0 {
        issues.push(TableIssue {
            row: 0,
            col: 0,
            message: format!("{overflow} further issues not shown"),
        });
    }
    issues
}

/// Format a number for a cell: integers without a decimal
/// point, otherwise up to 10 significant decimals trimmed.
pub fn format_number(v: f64) -> String {
    if !v.is_finite() {
        return String::new();
    }
    if v == v.trunc() && v.abs() < 1e15 {
        return format!("{}", v as i64);
    }
    if v.abs() >= 1e16 {
        // Compact exponent form (proof21: 1e308 rendered
        // as a 309-digit decimal cell).
        return format!("{v:e}");
    }
    let s = format!("{v:.10}");
    let s = s.trim_end_matches('0').trim_end_matches('.').to_string();
    if s == "-0" || s == "0" {
        // A nonzero value below the 10-decimal rendering
        // must not silently become an exact zero cell.
        if v != 0.0 {
            format!("{v:e}")
        } else {
            "0".to_string()
        }
    } else {
        s
    }
}

// ---- Formula evaluator -------------------------------------
//
// Grammar (spreadsheet-flavoured, numeric only):
//   expr    := term (('+' | '-') term)*
//   term    := factor (('*' | '/' | '%') factor)*
//   factor  := unary ('^' factor)?          (right-assoc)
//   unary   := '-' unary | '+' unary | atom
//   atom    := number | ref | range-fn | fn '(' args ')'
//              | '(' expr ')'
//   ref     := '$'? letters '$'? digits     (A1, $B$2)
//   range   := ref ':' ref                  (only in calls)
// Functions: SUM/AVG/MIN/MAX/COUNT over ranges or scalars,
// ABS, ROUND(x[, places]), SQRT, IF(cond, a, b) with
// comparisons =, <>, <, >, <=, >= at the top of an IF
// condition or a parenthesised sub-expression is *not*
// supported — comparisons only where IF expects one, which
// keeps the grammar unambiguous.

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(f64),
    Ref {
        col: usize,
        row: usize,
        col_locked: bool,
        row_locked: bool,
    },
    Ident(String),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    LParen,
    RParen,
    Comma,
    Colon,
    Eq,
    Ne,
    Lt,
    Gt,
    Lte,
    Gte,
}

/// Parse an A1-style reference: returns (col, row) 0-based.
pub fn parse_cell_ref(s: &str) -> Option<(usize, usize)> {
    // At most one leading '=': "==A1" is not a reference.
    let s = s.trim();
    let s = s.strip_prefix('=').unwrap_or(s);
    let mut col: usize = 0;
    let mut letters = 0usize;
    let mut chars = s.chars().peekable();
    if chars.peek() == Some(&'$') {
        chars.next();
    }
    while let Some(c) = chars.peek() {
        if c.is_ascii_alphabetic() {
            col = col
                .checked_mul(26)?
                .checked_add(c.to_ascii_uppercase() as usize - 'A' as usize + 1)?;
            letters += 1;
            chars.next();
        } else {
            break;
        }
    }
    if letters == 0 || letters > 3 {
        return None;
    }
    if chars.peek() == Some(&'$') {
        chars.next();
    }
    let digits: String = chars.collect();
    if digits.is_empty() || digits.len() > 7 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Canonical row: no leading zeros ("A01" aliasing A1).
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    let row: usize = digits.parse().ok()?;
    if row == 0 {
        return None;
    }
    Some((col - 1, row - 1))
}

/// Render a 0-based (col, row) as an A1 reference.
pub fn cell_ref_name(col: usize, row: usize) -> String {
    let mut n = col.saturating_add(1);
    let mut letters = String::new();
    while n > 0 {
        let rem = (n - 1) % 26;
        letters.push((b'A' + rem as u8) as char);
        n = (n - 1) / 26;
    }
    format!(
        "{}{}",
        letters.chars().rev().collect::<String>(),
        row.saturating_add(1)
    )
}

fn tokenize(formula: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = formula.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            c if c.is_whitespace() => {}
            '+' => toks.push(Tok::Plus),
            '-' => toks.push(Tok::Minus),
            '*' => toks.push(Tok::Star),
            '/' => toks.push(Tok::Slash),
            '%' => toks.push(Tok::Percent),
            '^' => toks.push(Tok::Caret),
            '(' => toks.push(Tok::LParen),
            ')' => toks.push(Tok::RParen),
            ',' => toks.push(Tok::Comma),
            ':' => toks.push(Tok::Colon),
            '=' => toks.push(Tok::Eq),
            '<' => {
                if chars.get(i) == Some(&'=') {
                    i += 1;
                    toks.push(Tok::Lte);
                } else if chars.get(i) == Some(&'>') {
                    i += 1;
                    toks.push(Tok::Ne);
                } else {
                    toks.push(Tok::Lt);
                }
            }
            '>' => {
                if chars.get(i) == Some(&'=') {
                    i += 1;
                    toks.push(Tok::Gte);
                } else {
                    toks.push(Tok::Gt);
                }
            }
            c if c.is_ascii_digit()
                || (c == '.' && chars.get(i).map_or(false, |n| n.is_ascii_digit())) =>
            {
                let mut s = String::new();
                s.push(c);
                while let Some(&n) = chars.get(i) {
                    if n.is_ascii_digit() || n == '.' {
                        s.push(n);
                        i += 1;
                    } else if (n == 'e' || n == 'E')
                        && chars
                            .get(i + 1)
                            .map_or(false, |m| m.is_ascii_digit() || *m == '-' || *m == '+')
                    {
                        s.push(n);
                        i += 1;
                        if let Some(&sign) = chars.get(i) {
                            if sign == '-' || sign == '+' {
                                s.push(sign);
                                i += 1;
                            }
                        }
                    } else {
                        break;
                    }
                }
                let v: f64 = s.parse().map_err(|_| format!("bad number {s:?}"))?;
                if !v.is_finite() {
                    return Err("number is not finite".to_string());
                }
                toks.push(Tok::Num(v));
            }
            c if c.is_ascii_alphabetic() || c == '$' => {
                // Either a cell ref ($A$1) or a function name.
                let mut s = String::new();
                s.push(c);
                while let Some(&n) = chars.get(i) {
                    if n.is_ascii_alphanumeric() || n == '$' || n == '_' {
                        s.push(n);
                        i += 1;
                    } else {
                        break;
                    }
                }
                // A ref is letters+digits (with optional $);
                // a name followed by '(' is a function even if
                // it looks ref-like (LOG10 is not a function
                // here, but SUM is not a ref either).
                let followed_by_paren = chars[i..]
                    .iter()
                    .find(|c| !c.is_whitespace())
                    .map_or(false, |c| *c == '(');
                if !followed_by_paren {
                    if let Some((col, row)) = parse_cell_ref(&s) {
                        let col_locked = s.starts_with('$');
                        let row_locked = s
                            .trim_start_matches('$')
                            .chars()
                            .skip_while(|c| c.is_ascii_alphabetic())
                            .next()
                            == Some('$');
                        toks.push(Tok::Ref {
                            col,
                            row,
                            col_locked,
                            row_locked,
                        });
                        continue;
                    }
                }
                if s.contains('$') {
                    return Err(format!("bad reference {s:?}"));
                }
                toks.push(Tok::Ident(s.to_ascii_uppercase()));
            }
            other => return Err(format!("unexpected character {other:?} in formula")),
        }
        // Aligned with MAX_FORMULA_CHARS: every token is at
        // least one char, so a formula within the char cap
        // can legitimately hold this many tokens (proof19:
        // a 2.6KB nested-IF formula has ~2,539 tokens and
        // was refused by the old 2,048 cap before evaluation
        // even started). Evaluation work stays bounded by
        // the char cap, the depth cap and the range budgets.
        if toks.len() > MAX_FORMULA_CHARS {
            return Err("formula has too many tokens".to_string());
        }
    }
    Ok(toks)
}

/// Precomputed branch span of one `IF(...)` call: token
/// indices where the then/else branches start and where
/// evaluation resumes after the closing paren.
#[derive(Clone, Copy)]
struct IfSpan {
    then_start: usize,
    else_start: usize,
    end: usize,
}

/// Compute every IF call's branch span in one O(tokens)
/// pass (matching parens + the commas directly inside each
/// paren pair), once per formula instead of re-skipping
/// both branches on every evaluation. Proof19: 60 nested
/// IFs over a 1,000-term branch re-scanned ~120k tokens
/// per row over 10,000 rows, uncharged; with spans, the
/// untaken branch is an O(1) jump and per-row work is
/// just the tokens actually evaluated. An IF whose shape
/// is not exactly `IF(cond, then, else)` (wrong comma
/// count, unbalanced parens) gets `None` and evaluation
/// falls back to the token-skipping path, preserving its
/// original errors.
fn if_spans(toks: &[Tok]) -> Vec<Option<IfSpan>> {
    let mut spans: Vec<Option<IfSpan>> = vec![None; toks.len()];
    // Matching close paren per open paren, and the commas
    // directly inside each paren pair.
    let mut matching: Vec<Option<usize>> = vec![None; toks.len()];
    let mut direct_commas: Vec<Vec<usize>> = vec![Vec::new(); toks.len()];
    let mut stack: Vec<usize> = Vec::new();
    for (i, tok) in toks.iter().enumerate() {
        match tok {
            Tok::LParen => stack.push(i),
            Tok::RParen => {
                if let Some(open) = stack.pop() {
                    matching[open] = Some(i);
                }
            }
            Tok::Comma => {
                if let Some(&open) = stack.last() {
                    direct_commas[open].push(i);
                }
            }
            _ => {}
        }
    }
    for (i, tok) in toks.iter().enumerate() {
        if !matches!(tok, Tok::Ident(name) if name == "IF") {
            continue;
        }
        let open = i + 1;
        if toks.get(open) != Some(&Tok::LParen) {
            continue;
        }
        if let Some(close) = matching[open] {
            let commas = &direct_commas[open];
            if commas.len() == 2 {
                spans[i] = Some(IfSpan {
                    then_start: commas[0] + 1,
                    else_start: commas[1] + 1,
                    end: close + 1,
                });
            }
        }
    }
    spans
}

/// Multiply-rotate hasher for the numeric-cell cache: the
/// default SipHash cost ~1us per lookup in debug builds,
/// and a range aggregate does one lookup per cell per row
/// (proof19 error-budget case: ~4M lookups before the
/// aggregate cap trips). Keys are (row, col) packed into
/// one u64 — both are bounded by the table's actual
/// dimensions, far below u32 — so hash quality demands
/// are minimal and no hostile key control exists (the
/// table author would need billions of rows to craft
/// collisions).
#[derive(Default)]
struct FastHasher {
    hash: u64,
}

impl std::hash::Hasher for FastHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.hash =
                (self.hash.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.hash = (self.hash.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    fn write_usize(&mut self, v: usize) {
        self.write_u64(v as u64);
    }
    fn finish(&self) -> u64 {
        self.hash
    }
}

/// Numeric-cell and range-values caches shared across the
/// rows of one computed column (or one `eval_formula`).
///
/// Cells: a dense `Vec<f64>` when the table is small
/// enough (proof19: the aggregate budget allows ~4M cell
/// visits before tripping, and ~4M hash-map lookups in a
/// debug build took ~10s on their own — the budget was
/// nominally bounded but not usefully so). `NaN` means
/// uncached and `INFINITY` means non-numeric; parsed cell
/// numbers are always finite, so neither sentinel can be
/// a real value. Larger tables fall back to the hash map.
///
/// Ranges: the numeric values of an absolute range
/// `(r_lo, c_lo, r_hi, c_hi)`, memoised so a `$-locked`
/// range re-evaluated for every row is scanned once.
/// Distinct cached ranges are bounded by the range cells
/// charged to the aggregate budget, since a range is only
/// cached after being charged.
struct CellCache {
    cols: usize,
    dense: std::cell::RefCell<Vec<f64>>,
    sparse: std::cell::RefCell<
        std::collections::HashMap<u64, Option<f64>, std::hash::BuildHasherDefault<FastHasher>>,
    >,
    ranges: std::cell::RefCell<
        std::collections::HashMap<
            (usize, usize, usize, usize),
            std::rc::Rc<Vec<f64>>,
            std::hash::BuildHasherDefault<FastHasher>,
        >,
    >,
}

impl CellCache {
    fn new(table: &Table, formula_has_range: bool) -> Self {
        let cols = table.col_count();
        let cells = table.row_count().checked_mul(cols).unwrap_or(usize::MAX);
        // 4M f64 = 32 MiB worst case, allocated only when
        // the formula actually contains a range.
        let dense = if formula_has_range && cells <= MAX_COMPUTED_RANGE_CELLS {
            vec![f64::NAN; cells]
        } else {
            Vec::new()
        };
        CellCache {
            cols,
            dense: std::cell::RefCell::new(dense),
            sparse: Default::default(),
            ranges: Default::default(),
        }
    }
}

struct Parser<'a> {
    toks: &'a [Tok],
    /// IF branch spans parallel to `toks` (see [`if_spans`]),
    /// computed once per formula and shared across rows.
    if_spans: &'a [Option<IfSpan>],
    pos: usize,
    table: &'a Table,
    /// Parsed numeric cells, shared across computed-column
    /// rows so a range aggregate does not re-parse every
    /// cell for every row.
    cache: &'a CellCache,
    /// Row the formula was written for / row being computed;
    /// unlocked refs shift by the difference.
    base_row: usize,
    target_row: usize,
    depth: usize,
    /// Range cells visited by this evaluation, across all
    /// ranges (see MAX_FORMULA_RANGE_CELLS).
    range_cells: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn bump(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn expect(&mut self, tok: &Tok) -> Result<(), String> {
        if self.peek() == Some(tok) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {tok:?} in formula"))
        }
    }

    fn numeric_cell(&self, row: usize, col: usize) -> Option<f64> {
        if !self.cache.dense.borrow().is_empty() {
            let idx = row
                .checked_mul(self.cache.cols)
                .and_then(|i| i.checked_add(col))
                .unwrap_or(usize::MAX);
            let cached = self.cache.dense.borrow().get(idx).copied();
            match cached {
                Some(v) if v.is_nan() => {
                    let v = self.table.cell(row, col).and_then(parse_cell_number);
                    self.cache.dense.borrow_mut()[idx] = v.unwrap_or(f64::INFINITY);
                    return v;
                }
                Some(v) if v.is_infinite() => return None,
                Some(v) => return Some(v),
                None => {}
            }
        }
        // Callers only ask about cells inside the table, so
        // row/col fit u32 with enormous headroom.
        let key = ((row as u64) << 32) | (col as u64);
        if let Some(v) = self.cache.sparse.borrow().get(&key) {
            return *v;
        }
        let v = self.table.cell(row, col).and_then(parse_cell_number);
        self.cache.sparse.borrow_mut().insert(key, v);
        v
    }

    fn cell_value(&self, col: usize, row: usize, row_locked: bool) -> Result<f64, String> {
        let row = if row_locked {
            row
        } else {
            // i128: forged base/target rows near usize::MAX
            // wrapped through i64 into a valid wrong row.
            let shifted = row as i128 + self.target_row as i128 - self.base_row as i128;
            if shifted < 0 || shifted > usize::MAX as i128 {
                return Err("reference shifts outside the table".to_string());
            }
            shifted as usize
        };
        match self.table.cell(row, col) {
            None => Err(format!(
                "reference {} is outside the table",
                cell_ref_name(col, row)
            )),
            Some(cell) => {
                if cell.trim().is_empty() {
                    Ok(0.0)
                } else {
                    self.numeric_cell(row, col)
                        .ok_or_else(|| format!("cell {} is not numeric", cell_ref_name(col, row)))
                }
            }
        }
    }

    fn expr(&mut self) -> Result<f64, String> {
        // Fast path for a run of numeric literals joined by
        // + or - (`1+1+1+...`): fold it in a tight loop
        // instead of recursing term/factor/unary/atom per
        // literal on every computed-column row. A literal
        // followed by * / % or ^ belongs to a term, so the
        // run stops before it and the general loop below
        // handles the rest; per-addition finiteness checks
        // match the general path exactly.
        let mut v = match self.toks.get(self.pos) {
            Some(Tok::Num(first))
                if matches!(self.toks.get(self.pos + 1), Some(Tok::Plus | Tok::Minus))
                    && matches!(self.toks.get(self.pos + 2), Some(Tok::Num(_)))
                    && !matches!(
                        self.toks.get(self.pos + 3),
                        Some(Tok::Star | Tok::Slash | Tok::Percent | Tok::Caret)
                    ) =>
            {
                let mut v = *first;
                self.pos += 1;
                while let (Some(op), Some(Tok::Num(n))) =
                    (self.toks.get(self.pos), self.toks.get(self.pos + 1))
                {
                    if !matches!(op, Tok::Plus | Tok::Minus)
                        || matches!(
                            self.toks.get(self.pos + 2),
                            Some(Tok::Star | Tok::Slash | Tok::Percent | Tok::Caret)
                        )
                    {
                        break;
                    }
                    if matches!(op, Tok::Plus) {
                        v += n;
                    } else {
                        v -= n;
                    }
                    self.pos += 2;
                    if !v.is_finite() {
                        return Err("formula result is not finite".to_string());
                    }
                }
                v
            }
            _ => self.term()?,
        };
        loop {
            match self.peek() {
                Some(Tok::Plus) => {
                    self.pos += 1;
                    v += self.term()?;
                }
                Some(Tok::Minus) => {
                    self.pos += 1;
                    v -= self.term()?;
                }
                _ => break,
            }
            if !v.is_finite() {
                return Err("formula result is not finite".to_string());
            }
        }
        Ok(v)
    }

    fn term(&mut self) -> Result<f64, String> {
        let mut v = self.factor()?;
        loop {
            match self.peek() {
                Some(Tok::Star) => {
                    self.pos += 1;
                    v *= self.factor()?;
                }
                Some(Tok::Slash) => {
                    self.pos += 1;
                    let d = self.factor()?;
                    if d == 0.0 {
                        return Err("division by zero".to_string());
                    }
                    v /= d;
                }
                Some(Tok::Percent) => {
                    self.pos += 1;
                    let d = self.factor()?;
                    if d == 0.0 {
                        return Err("modulo by zero".to_string());
                    }
                    v %= d;
                }
                _ => break,
            }
            if !v.is_finite() {
                return Err("formula result is not finite".to_string());
            }
        }
        Ok(v)
    }

    fn factor(&mut self) -> Result<f64, String> {
        let base = self.unary()?;
        if self.peek() == Some(&Tok::Caret) {
            self.pos += 1;
            self.depth += 1;
            if self.depth > MAX_FORMULA_DEPTH {
                return Err("formula nested too deeply".to_string());
            }
            let exp = self.factor()?;
            self.depth -= 1;
            let v = base.powf(exp);
            if !v.is_finite() {
                return Err("formula result is not finite".to_string());
            }
            Ok(v)
        } else {
            Ok(base)
        }
    }

    fn unary(&mut self) -> Result<f64, String> {
        match self.peek() {
            Some(Tok::Minus) => {
                self.pos += 1;
                self.depth += 1;
                if self.depth > MAX_FORMULA_DEPTH {
                    return Err("formula nested too deeply".to_string());
                }
                let v = self.unary()?;
                self.depth -= 1;
                Ok(-v)
            }
            Some(Tok::Plus) => {
                self.pos += 1;
                // Same depth cap as unary minus: a run of '+'
                // recursed once per token, uncapped.
                self.depth += 1;
                if self.depth > MAX_FORMULA_DEPTH {
                    return Err("formula nested too deeply".to_string());
                }
                let v = self.unary()?;
                self.depth -= 1;
                Ok(v)
            }
            _ => self.atom(),
        }
    }

    /// Values of one call argument: a range expands to many,
    /// anything else is a single expression value.
    fn argument_values(&mut self) -> Result<Vec<f64>, String> {
        if let Some(Tok::Ref {
            col,
            row,
            row_locked,
            ..
        }) = self.peek().cloned()
        {
            if self.toks.get(self.pos + 1) == Some(&Tok::Colon) {
                self.pos += 2;
                let (col2, row2, row2_locked) = match self.bump() {
                    Some(Tok::Ref {
                        col,
                        row,
                        row_locked,
                        ..
                    }) => (col, row, row_locked),
                    _ => return Err("range end must be a cell reference".to_string()),
                };
                let shift = |r: usize, locked: bool| -> Result<usize, String> {
                    if locked {
                        Ok(r)
                    } else {
                        let s = r as i128 + self.target_row as i128 - self.base_row as i128;
                        if s < 0 || s > usize::MAX as i128 {
                            Err("reference shifts outside the table".to_string())
                        } else {
                            Ok(s as usize)
                        }
                    }
                };
                let (r1, r2) = (shift(row, row_locked)?, shift(row2, row2_locked)?);
                let (c_lo, c_hi) = (col.min(col2), col.max(col2));
                let (r_lo, r_hi) = (r1.min(r2), r1.max(r2));
                let cells = (c_hi - c_lo + 1).saturating_mul(r_hi - r_lo + 1);
                self.range_cells = self.range_cells.saturating_add(cells);
                if self.range_cells > MAX_FORMULA_RANGE_CELLS {
                    return Err(format!(
                        "formula ranges exceed {MAX_FORMULA_RANGE_CELLS} cells in total"
                    ));
                }
                // A range reaching outside the table is an
                // error like a direct reference, not a silent
                // aggregate over the in-table subset (proof15:
                // SUM(C2:C99) on a 4-row table summed 3 cells
                // and reported success).
                if c_hi >= self.table.col_count() || r_hi >= self.table.row_count() {
                    return Err(format!(
                        "range {}:{} is outside the table",
                        cell_ref_name(c_lo, r_lo),
                        cell_ref_name(c_hi, r_hi)
                    ));
                }
                // Memoised by absolute range: a $-locked
                // range is the same range for every row, so
                // scan it once (the cells are still charged
                // to the budgets above on every row).
                let range_key = (r_lo, c_lo, r_hi, c_hi);
                if let Some(values) = self.cache.ranges.borrow().get(&range_key) {
                    return Ok(values.as_ref().clone());
                }
                let mut values = Vec::with_capacity(cells);
                for r in r_lo..=r_hi {
                    for c in c_lo..=c_hi {
                        // Empty/non-numeric cells inside a range
                        // are skipped by aggregates (spreadsheet
                        // behaviour), unlike a direct reference.
                        if let Some(n) = self.numeric_cell(r, c) {
                            values.push(n);
                        }
                    }
                }
                self.cache
                    .ranges
                    .borrow_mut()
                    .insert(range_key, std::rc::Rc::new(values.clone()));
                return Ok(values);
            }
        }
        Ok(vec![self.expr()?])
    }

    /// Skip one expression's tokens (for untaken IF
    /// branches): advance to the comma/rparen at depth 0.
    fn skip_expr(&mut self) -> Result<(), String> {
        let mut depth = 0usize;
        loop {
            match self.peek() {
                None => return Err("unexpected end of formula".to_string()),
                Some(Tok::LParen) => depth += 1,
                Some(Tok::RParen) => {
                    if depth == 0 {
                        return Ok(());
                    }
                    depth -= 1;
                }
                Some(Tok::Comma) if depth == 0 => return Ok(()),
                _ => {}
            }
            self.pos += 1;
        }
    }

    fn call(&mut self, name: &str, ident_pos: usize) -> Result<f64, String> {
        self.expect(&Tok::LParen)?;
        self.depth += 1;
        if self.depth > MAX_FORMULA_DEPTH {
            return Err("formula nested too deeply".to_string());
        }
        let result = self.call_inner(name, ident_pos);
        self.depth -= 1;
        result
    }

    fn call_inner(&mut self, name: &str, ident_pos: usize) -> Result<f64, String> {
        match name {
            "SUM" | "AVG" | "AVERAGE" | "MIN" | "MAX" | "COUNT" => {
                let mut values: Vec<f64> = Vec::new();
                loop {
                    values.extend(self.argument_values()?);
                    if self.peek() == Some(&Tok::Comma) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                self.expect(&Tok::RParen)?;
                let v = match name {
                    "COUNT" => values.len() as f64,
                    "SUM" => values.iter().sum(),
                    "AVG" | "AVERAGE" => {
                        if values.is_empty() {
                            return Err("AVG of no numeric cells".to_string());
                        }
                        // Divide before summing: AVG(1e308,
                        // 1e308) overflowed the sum and errored
                        // though the mean is finite.
                        let n = values.len() as f64;
                        values.iter().map(|v| v / n).sum()
                    }
                    "MIN" => values.iter().copied().fold(f64::INFINITY, f64::min),
                    _ => values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                };
                if values.is_empty() && matches!(name, "MIN" | "MAX") {
                    return Err(format!("{name} of no numeric cells"));
                }
                if !v.is_finite() {
                    return Err("formula result is not finite".to_string());
                }
                Ok(v)
            }
            "ABS" | "SQRT" => {
                let v = self.expr()?;
                self.expect(&Tok::RParen)?;
                let out = if name == "ABS" {
                    v.abs()
                } else if v < 0.0 {
                    return Err("SQRT of a negative number".to_string());
                } else {
                    v.sqrt()
                };
                Ok(out)
            }
            "ROUND" => {
                let v = self.expr()?;
                let places = if self.peek() == Some(&Tok::Comma) {
                    self.pos += 1;
                    self.expr()?
                } else {
                    0.0
                };
                self.expect(&Tok::RParen)?;
                if !(-9.0..=15.0).contains(&places) || places.fract() != 0.0 {
                    // Fractional places were silently truncated.
                    return Err("ROUND places out of range".to_string());
                }
                let scale = 10f64.powf(places);
                let out = (v * scale).round() / scale;
                if !out.is_finite() {
                    return Err("formula result is not finite".to_string());
                }
                Ok(out)
            }
            "IF" => {
                let lhs = self.expr()?;
                let op = self.bump().ok_or("IF needs a comparison")?;
                let rhs = self.expr()?;
                let cond = match op {
                    Tok::Eq => lhs == rhs,
                    Tok::Ne => lhs != rhs,
                    Tok::Lt => lhs < rhs,
                    Tok::Gt => lhs > rhs,
                    Tok::Lte => lhs <= rhs,
                    Tok::Gte => lhs >= rhs,
                    _ => return Err("IF condition must be a comparison".to_string()),
                };
                self.expect(&Tok::Comma)?;
                // Lazy branches: evaluate only the taken one
                // (IF(1>0, 1, 1/0) must not error). The
                // precomputed span makes reaching it O(1);
                // without one (malformed shape) fall back to
                // skipping both branches token by token,
                // which reproduces the original errors.
                let (then_start, else_start, end) =
                    match self.if_spans.get(ident_pos).copied().flatten() {
                        Some(span) => (span.then_start, span.else_start, span.end),
                        None => {
                            let then_start = self.pos;
                            self.skip_expr()?;
                            self.expect(&Tok::Comma)?;
                            let else_start = self.pos;
                            self.skip_expr()?;
                            self.expect(&Tok::RParen)?;
                            (then_start, else_start, self.pos)
                        }
                    };
                self.pos = if cond { then_start } else { else_start };
                let v = self.expr()?;
                // The branch must be consumed exactly
                // (proof21: IF(1>0, 1 2, 3) returned Ok(1),
                // silently ignoring the trailing token).
                let expected = if cond { else_start - 1 } else { end - 1 };
                if self.pos != expected {
                    return Err("unexpected token in IF branch".to_string());
                }
                self.pos = end;
                Ok(v)
            }
            other => Err(format!("unknown function {other}")),
        }
    }

    fn atom(&mut self) -> Result<f64, String> {
        let ident_pos = self.pos;
        match self.bump() {
            Some(Tok::Num(v)) => Ok(v),
            Some(Tok::Ref {
                col,
                row,
                row_locked,
                ..
            }) => {
                if self.peek() == Some(&Tok::Colon) {
                    return Err("ranges are only allowed inside functions".to_string());
                }
                self.cell_value(col, row, row_locked)
            }
            Some(Tok::Ident(name)) => self.call(&name, ident_pos),
            Some(Tok::LParen) => {
                self.depth += 1;
                if self.depth > MAX_FORMULA_DEPTH {
                    return Err("formula nested too deeply".to_string());
                }
                let v = self.expr();
                self.depth -= 1;
                let v = v?;
                self.expect(&Tok::RParen)?;
                Ok(v)
            }
            other => Err(format!("unexpected token {other:?} in formula")),
        }
    }
}

/// Evaluate a formula against a table. `base_row` is the row
/// the formula was written for and `target_row` the row being
/// computed: unlocked row references shift by the difference
/// (spreadsheet fill-down semantics), `$`-locked rows do not.
/// A leading `=` is optional.
pub fn eval_formula(
    table: &Table,
    formula: &str,
    base_row: usize,
    target_row: usize,
) -> Result<f64, String> {
    let formula = formula.trim().strip_prefix('=').unwrap_or(formula.trim());
    if formula.chars().count() > MAX_FORMULA_CHARS {
        return Err(format!("formula exceeds {MAX_FORMULA_CHARS} chars"));
    }
    if formula.trim().is_empty() {
        return Err("empty formula".to_string());
    }
    let toks = tokenize(formula)?;
    let spans = if_spans(&toks);
    let cache = CellCache::new(table, toks.iter().any(|t| matches!(t, Tok::Colon)));
    eval_tokens(table, &toks, &spans, base_row, target_row, &cache).0
}

/// Evaluate pre-tokenised formula tokens. The range cells
/// visited are returned alongside the result *whether or
/// not evaluation succeeded*: the work was done either
/// way, and computed_column charges it to the aggregate
/// budget on both paths (proof19: `SUM(10k range)/0` per
/// row charged nothing, did 50M lookups and reported
/// success with a column of #ERR).
fn eval_tokens(
    table: &Table,
    toks: &[Tok],
    spans: &[Option<IfSpan>],
    base_row: usize,
    target_row: usize,
    cache: &CellCache,
) -> (Result<f64, String>, usize) {
    let mut parser = Parser {
        toks,
        if_spans: spans,
        pos: 0,
        table,
        cache,
        base_row,
        target_row,
        depth: 0,
        range_cells: 0,
    };
    let result = parser.expr().and_then(|v| {
        if parser.pos != toks.len() {
            Err("trailing tokens after formula".to_string())
        } else if !v.is_finite() {
            Err("formula result is not finite".to_string())
        } else {
            Ok(v)
        }
    });
    (result, parser.range_cells)
}

/// Append a computed column: `formula` is written for the
/// first data row and filled down with relative references
/// shifting per row. Cells whose formula errors get `#ERR`;
/// the error count is returned alongside so the caller can
/// report it instead of hiding it.
pub fn computed_column(
    table: &Table,
    has_header: bool,
    name: &str,
    formula: &str,
) -> Result<(Table, usize), String> {
    check_shape(table.row_count(), table.col_count() + 1)?;
    let mut out = rectangular(table);
    let start = if has_header && !out.rows.is_empty() {
        1
    } else {
        0
    };
    // Evaluate against the pre-append table so a formula
    // cannot reference its own column.
    let source = out.clone();
    // Tokenise once and share the numeric-cell cache across
    // rows: re-tokenising and re-parsing a full range per row
    // was quadratic in table size.
    let formula = formula.trim().strip_prefix('=').unwrap_or(formula.trim());
    if formula.chars().count() > MAX_FORMULA_CHARS {
        return Err(format!("formula exceeds {MAX_FORMULA_CHARS} chars"));
    }
    let toks = tokenize(formula)?;
    // IF branch spans computed once for the whole column,
    // not re-skipped per row.
    let spans = if_spans(&toks);
    let cache = CellCache::new(&source, toks.iter().any(|t| matches!(t, Tok::Colon)));
    // A formula with no cell references is row-independent:
    // evaluate it once and reuse the outcome for every row
    // instead of re-running (potentially thousands of
    // tokens) per row. It reads no cells and visits no
    // ranges, so output, error count and budget charging
    // are identical to per-row evaluation. (Formulas with
    // only $-locked refs are *not* shortcut: their range
    // work is charged per row against the aggregate cap,
    // as before.)
    let constant: Option<Result<String, ()>> = if toks.iter().any(|t| matches!(t, Tok::Ref { .. }))
    {
        None
    } else {
        Some(
            eval_tokens(&source, &toks, &spans, start, start, &cache)
                .0
                .map(|v| format_number(v))
                .map_err(|_| ()),
        )
    };
    let mut errors = 0usize;
    // Total range work across rows is budgeted too: a
    // per-row cap times the row cap was still tens of
    // millions of lookups for one computed column.
    let mut range_cells_total = 0usize;
    for (i, row) in out.rows.iter_mut().enumerate() {
        if has_header && i == 0 {
            row.push(name.to_string());
            continue;
        }
        if let Some(constant) = &constant {
            match constant {
                Ok(text) => row.push(text.clone()),
                Err(()) => {
                    errors += 1;
                    row.push("#ERR".to_string());
                }
            }
            continue;
        }
        let (result, cells) = eval_tokens(&source, &toks, &spans, start, i, &cache);
        // Charged on the error path too: a formula that
        // scans a range and then fails (e.g. divides by
        // zero) did the range work for every row.
        range_cells_total = range_cells_total.saturating_add(cells);
        if range_cells_total > MAX_COMPUTED_RANGE_CELLS {
            return Err(format!(
                "computed column ranges exceed {MAX_COMPUTED_RANGE_CELLS} cells in total"
            ));
        }
        match result {
            Ok(v) => row.push(format_number(v)),
            Err(_) => {
                errors += 1;
                row.push("#ERR".to_string());
            }
        }
    }
    Ok((out, errors))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::parse_table;

    fn sample() -> Table {
        parse_table(
            "name,dept,salary\nana,eng,100\nbob,eng,200\ncy,ops,150\n",
            ',',
        )
    }

    #[test]
    fn cell_type_inference() {
        assert_eq!(infer_cell_type(""), CellType::Empty);
        assert_eq!(infer_cell_type(" 42 "), CellType::Integer);
        assert_eq!(infer_cell_type("-3.5"), CellType::Float);
        assert_eq!(infer_cell_type("TRUE"), CellType::Boolean);
        assert_eq!(infer_cell_type("2026-12-18"), CellType::Date);
        assert_eq!(infer_cell_type("2026-13-40"), CellType::Text);
        assert_eq!(infer_cell_type("hello"), CellType::Text);
    }

    #[test]
    fn schema_majority_and_mixed() {
        let t = parse_table("a,b\n1,x\n2.5,y\n3,2026-01-01\n", ',');
        let schema = infer_schema(&t, true);
        assert_eq!(schema[0].ty, CellType::Float);
        assert!(!schema[0].mixed, "int+float is one family");
        assert_eq!(schema[1].ty, CellType::Text);
        assert!(schema[1].mixed);
        assert_eq!(schema[0].name, "a");
    }

    #[test]
    fn row_and_column_edits() {
        let t = sample();
        let t2 = insert_row(&t, 1, &["zed".into(), "ops".into(), "50".into()]).unwrap();
        assert_eq!(t2.row_count(), 5);
        assert_eq!(t2.cell(1, 0), Some("zed"));
        let t3 = delete_row(&t2, 1).unwrap();
        assert_eq!(t3.rows, t.rows);
        let t4 = move_row(&t, 1, 3).unwrap();
        assert_eq!(t4.cell(3, 0), Some("ana"));
        let t5 = insert_column(&t, 1, &["id".into(), "1".into(), "2".into(), "3".into()]).unwrap();
        assert_eq!(t5.cell(0, 1), Some("id"));
        assert_eq!(t5.cell(2, 2), Some("eng"));
        let t6 = move_column(&t5, 1, 3).unwrap();
        assert_eq!(t6.cell(0, 3), Some("id"));
        let t7 = delete_column(&t6, 3).unwrap();
        assert_eq!(t7.rows, t.rows);
        assert!(delete_row(&t, 99).is_err());
        assert!(insert_column(&t, 99, &[]).is_err());
        assert!(set_cell(&t, 0, 99, "x").is_err());
        assert_eq!(set_cell(&t, 1, 2, "111").unwrap().cell(1, 2), Some("111"));
    }

    #[test]
    fn ragged_rows_pad_before_column_ops() {
        let t = parse_table("a,b,c\n1,2\n3,4,5\n", ',');
        let out = delete_column(&t, 0).unwrap();
        assert_eq!(out.rows[1], vec!["2".to_string(), "".to_string()]);
    }

    #[test]
    fn fill_series_and_interpolate() {
        let t = parse_table("x\n\n\n\n", ',');
        let out = fill_series(&t, 1, 0, 10.0, 5.0, 3).unwrap();
        assert_eq!(out.cell(1, 0), Some("10"));
        assert_eq!(out.cell(3, 0), Some("20"));
        let t = parse_table("x\n0\n\n\n30\n", ',');
        let (out, filled) = interpolate_missing(&t, 0, true).unwrap();
        assert_eq!(filled, 2);
        assert_eq!(out.cell(2, 0), Some("10"));
        assert_eq!(out.cell(3, 0), Some("20"));
        // Leading gap has no left anchor: left alone.
        let t = parse_table("x\n\n5\n", ',');
        let (_, filled) = interpolate_missing(&t, 0, true).unwrap();
        assert_eq!(filled, 0);
    }

    #[test]
    fn filter_numeric_and_text() {
        let t = sample();
        let out = filter_rows(
            &t,
            true,
            &[Filter {
                col: 2,
                op: FilterOp::Gte,
                value: "150".into(),
            }],
        )
        .unwrap();
        assert_eq!(out.row_count(), 3); // header + bob + cy
        let out = filter_rows(
            &t,
            true,
            &[Filter {
                col: 1,
                op: FilterOp::Contains,
                value: "EN".into(),
            }],
        )
        .unwrap();
        assert_eq!(out.row_count(), 3);
        assert!(filter_rows(
            &t,
            true,
            &[Filter {
                col: 9,
                op: FilterOp::Eq,
                value: "x".into()
            }]
        )
        .is_err());
    }

    #[test]
    fn group_by_aggregates() {
        let t = sample();
        let out = group_by(&t, true, 1, 2, Agg::Sum).unwrap();
        assert_eq!(out.rows[0], vec!["dept", "sum(salary)"]);
        assert_eq!(out.rows[1], vec!["eng", "300"]);
        assert_eq!(out.rows[2], vec!["ops", "150"]);
        let out = group_by(&t, true, 1, 2, Agg::Mean).unwrap();
        assert_eq!(out.rows[1][1], "150");
        let out = group_by(&t, true, 1, 0, Agg::Concat).unwrap();
        assert_eq!(out.rows[1][1], "ana, bob");
    }

    #[test]
    fn pivot_reshapes() {
        let t = parse_table("dept,q,sales\neng,q1,10\neng,q2,20\nops,q1,5\n", ',');
        let out = pivot(&t, true, 0, 1, 2, Agg::Sum).unwrap();
        assert_eq!(out.rows[0], vec!["dept", "q1", "q2"]);
        assert_eq!(out.rows[1], vec!["eng", "10", "20"]);
        assert_eq!(out.rows[2], vec!["ops", "5", ""]);
    }

    #[test]
    fn join_inner_and_left() {
        let left = sample();
        let right = parse_table("dept,budget\neng,1000\n", ',');
        let out = join(&left, &right, 1, 0, JoinKind::Inner).unwrap();
        assert_eq!(out.row_count(), 3); // header + ana + bob
        assert_eq!(out.cell(1, 3), Some("1000"));
        let out = join(&left, &right, 1, 0, JoinKind::Left).unwrap();
        assert_eq!(out.row_count(), 4);
        assert_eq!(out.cell(3, 3), Some(""));
    }

    #[test]
    fn validate_reports_issues() {
        let t = parse_table("id,amt\n1,10\n1,oops\n,5\n", ',');
        let issues = validate_table(&t, true, &[0], Some(0), &[1]);
        assert_eq!(issues.len(), 3);
        assert!(issues.iter().any(|i| i.message.contains("duplicate")));
        assert!(issues.iter().any(|i| i.message.contains("not numeric")));
        assert!(issues.iter().any(|i| i.message.contains("required")));
    }

    #[test]
    fn cell_ref_round_trip() {
        assert_eq!(parse_cell_ref("A1"), Some((0, 0)));
        assert_eq!(parse_cell_ref("$AA$10"), Some((26, 9)));
        assert_eq!(parse_cell_ref("A0"), None);
        assert_eq!(parse_cell_ref("1A"), None);
        assert_eq!(cell_ref_name(26, 9), "AA10");
        assert_eq!(cell_ref_name(0, 0), "A1");
    }

    #[test]
    fn formula_arithmetic_and_precedence() {
        let t = sample();
        assert_eq!(eval_formula(&t, "1+2*3", 0, 0).unwrap(), 7.0);
        assert_eq!(eval_formula(&t, "(1+2)*3", 0, 0).unwrap(), 9.0);
        assert_eq!(eval_formula(&t, "2^3^2", 0, 0).unwrap(), 512.0);
        assert_eq!(eval_formula(&t, "-5 % 3", 0, 0).unwrap(), -2.0);
        assert_eq!(eval_formula(&t, "=C2 + C3", 0, 0).unwrap(), 300.0);
        assert!(eval_formula(&t, "1/0", 0, 0).is_err());
        assert!(eval_formula(&t, "A2 + 1", 0, 0).is_err(), "text cell");
        assert!(eval_formula(&t, "Z9", 0, 0).is_err(), "outside table");
    }

    #[test]
    fn formula_functions_and_ranges() {
        let t = sample();
        assert_eq!(eval_formula(&t, "SUM(C2:C4)", 0, 0).unwrap(), 450.0);
        assert_eq!(eval_formula(&t, "AVG(C2:C4)", 0, 0).unwrap(), 150.0);
        assert_eq!(eval_formula(&t, "COUNT(A2:C4)", 0, 0).unwrap(), 3.0);
        assert_eq!(eval_formula(&t, "MAX(C2:C4, 999)", 0, 0).unwrap(), 999.0);
        assert_eq!(eval_formula(&t, "ROUND(3.14159, 2)", 0, 0).unwrap(), 3.14);
        assert_eq!(eval_formula(&t, "IF(C2 > 50, 1, 0)", 0, 0).unwrap(), 1.0);
        assert_eq!(eval_formula(&t, "ABS(-2) + SQRT(9)", 0, 0).unwrap(), 5.0);
        assert!(eval_formula(&t, "NOPE(1)", 0, 0).is_err());
        assert!(
            eval_formula(&t, "SUM(A1:Z9999)", 0, 0).is_err(),
            "range cap"
        );
    }

    #[test]
    fn formula_relative_and_locked_rows() {
        let t = sample();
        // Written for row index 1 (C2), computed for row 2:
        // relative C2 shifts to C3, locked $C$2 stays.
        assert_eq!(eval_formula(&t, "C2 * 2", 1, 2).unwrap(), 400.0);
        assert_eq!(eval_formula(&t, "$C$2 * 2", 1, 2).unwrap(), 200.0);
        assert!(eval_formula(&t, "C1", 5, 0).is_err(), "shifts above top");
    }

    #[test]
    fn computed_column_fills_down() {
        let t = sample();
        let (out, errors) = computed_column(&t, true, "double", "C2 * 2").unwrap();
        assert_eq!(errors, 0);
        assert_eq!(out.cell(0, 3), Some("double"));
        assert_eq!(out.cell(1, 3), Some("200"));
        assert_eq!(out.cell(3, 3), Some("300"));
        let (out, errors) = computed_column(&t, true, "bad", "A2 + 1").unwrap();
        assert_eq!(errors, 3);
        assert_eq!(out.cell(1, 3), Some("#ERR"));
    }

    #[test]
    fn formula_hostile_inputs() {
        let t = sample();
        let deep = format!("{}1{}", "(".repeat(200), ")".repeat(200));
        assert!(eval_formula(&t, &deep, 0, 0).is_err());
        assert!(eval_formula(&t, &"1+".repeat(3000), 0, 0).is_err());
        assert!(eval_formula(&t, "", 0, 0).is_err());
        assert!(eval_formula(&t, "1 2", 0, 0).is_err());
        assert!(eval_formula(&t, "C2:C4", 0, 0).is_err(), "bare range");
        assert!(eval_formula(&t, "10^400", 0, 0).is_err(), "non-finite");
    }

    #[test]
    fn format_number_trims() {
        assert_eq!(format_number(42.0), "42");
        assert_eq!(format_number(0.1 + 0.2), "0.3");
        assert_eq!(format_number(-0.0), "0");
        assert_eq!(format_number(f64::INFINITY), "");
    }
    #[test]
    fn proof4_interpolate_pivot_join_formula_hostile() {
        // Non-numeric text is not a gap to overwrite.
        let t = parse_table("x\n0\nimportant\n30\n", ',');
        let (out, filled) = interpolate_missing(&t, 0, true).unwrap();
        assert_eq!(filled, 0);
        assert_eq!(out.rows[2][0], "important");
        // Empty gap still fills.
        let t = parse_table("x\n0\n\n30\n", ',');
        let (out, filled) = interpolate_missing(&t, 0, true).unwrap();
        assert_eq!(filled, 1);
        assert_eq!(out.rows[2][0], "15");
        // Hostile cell ref saturates instead of overflowing.
        assert!(cell_ref_name(usize::MAX, usize::MAX).ends_with(&usize::MAX.to_string()));
        // Pivot/join stay correct at moderate scale (indexed).
        let mut csv = String::from("r,c,v\n");
        for i in 0..500 {
            csv.push_str(&format!("r{},c{},1\n", i, i % 50));
        }
        let t = parse_table(&csv, ',');
        let p = pivot(&t, true, 0, 1, 2, Agg::Sum).unwrap();
        assert_eq!(p.rows.len(), 501);
        assert_eq!(p.rows[1][1], "1");
    }

    #[test]
    fn proof6_formula_range_budget_is_aggregate() {
        // The range cap was per-argument: repeating one range
        // expanded without bound, per evaluation and again
        // per computed-column row.
        let rows: Vec<Vec<String>> = (0..1_000)
            .map(|_| (0..10).map(|_| "1".to_string()).collect())
            .collect();
        let table = Table {
            rows,
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        let repeated = format!("SUM({})", vec!["A1:J1000"; 20].join(","));
        assert!(eval_formula(&table, &repeated, 0, 0).is_err());
        assert_eq!(
            eval_formula(&table, "SUM(A1:J1000)", 0, 0).unwrap(),
            10_000.0
        );
        assert!(computed_column(&table, false, "x", "SUM($A$1:$J$1000)").is_err());
        // Distinct tracking was a linear scan per cell.
        let rows: Vec<Vec<String>> = (0..10_000)
            .map(|i| (0..64).map(|c| format!("v{i}_{c}")).collect())
            .collect();
        let table = Table {
            rows,
            delimiter: ',',
            diagnostics: Vec::new(),
            truncated: false,
        };
        let schema = infer_schema(&table, false);
        assert_eq!(schema.len(), 64);
        assert!(schema.iter().all(|c| c.distinct == 10_000));
    }
    #[test]
    fn proof12_format_number_tiny_nonzero_not_zero() {
        assert_ne!(format_number(1e-11), "0");
        assert_ne!(format_number(-2.5e-12), "0");
        let v: f64 = format_number(1e-11).parse().unwrap();
        assert!((v - 1e-11).abs() < 1e-21);
    }
    #[test]
    fn proof12_cell_ref_noncanonical_aliases_refused() {
        assert_eq!(parse_cell_ref("==A1"), None);
        assert_eq!(parse_cell_ref("A01"), None);
        assert_eq!(parse_cell_ref("$A$01"), None);
        assert!(eval_formula(&sample(), "=A01", 0, 0).is_err());
    }
    #[test]
    fn proof12_formula_forged_row_shift_no_overflow() {
        assert!(eval_formula(&sample(), "C3", 0, usize::MAX).is_err());
        assert!(eval_formula(&sample(), "SUM(C3:C3)", 0, usize::MAX).is_err());
    }
    #[test]
    fn proof12_round_fractional_places_and_overflow_refused() {
        let t = sample();
        assert!(eval_formula(&t, "ROUND(1.234, 1.9)", 0, 0).is_err());
        assert!(eval_formula(&t, "IF(ROUND(1e308, 15) > 0, 1, 2)", 0, 0).is_err());
    }
    #[test]
    fn proof12_avg_of_huge_values_is_finite() {
        let t = sample();
        assert_eq!(eval_formula(&t, "AVG(1e308, 1e308)", 0, 0).unwrap(), 1e308);
        assert_eq!(eval_formula(&t, "AVG(-1e308, 1e308)", 0, 0).unwrap(), 0.0);
    }
    #[test]
    fn proof12_unary_plus_depth_capped_like_minus() {
        let f = format!("{}1", "+".repeat(200));
        assert!(eval_formula(&sample(), &f, 0, 0).is_err());
    }
}
