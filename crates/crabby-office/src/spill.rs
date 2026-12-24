//! Dynamic-array spill engine (Leap-25).
//!
//! GAPS.md owed a spill model: `XLOOKUP` multi-column returns,
//! `INDEX` whole-row/column, `MODE.MULT` and the dynamic-array
//! family (`SORT`, `UNIQUE`, `FILTER`, `SEQUENCE`, ...) were
//! honest `#VALUE!` because a formula could only ever produce
//! one cell. This module is the pure array layer those
//! functions evaluate over: a rectangular grid of
//! [`CellValue`]s plus one pure function per Excel dynamic
//! array function. `sheet.rs` owns placement (anchor, ghost
//! cells, `#SPILL!` obstruction, the `A1#` spill-range
//! reference); everything here is deterministic value-in /
//! value-out so it unit-tests without a sheet.
//!
//! Semantics follow Excel where the model can honestly match
//! it, and say so where it cannot:
//! - `SORT` orders numbers, then text (case-insensitive),
//!   then `FALSE`/`TRUE`, then errors, blanks last in both
//!   directions; the sort is stable.
//! - `UNIQUE` text comparison is case-insensitive and a blank
//!   counts as `0` (Excel behaviour); a kept blank is emitted
//!   as `0`.
//! - `FILTER` with no matching row/column and no `if_empty`
//!   is `#CALC!`, as in Excel.
//! - `TAKE`/`DROP`/`CHOOSECOLS`/`CHOOSEROWS` negative counts
//!   count from the end; asking for more than exists in
//!   `TAKE` returns what exists, in `CHOOSE*` it is `#VALUE!`.
//! - `WRAPROWS`/`WRAPCOLS`/`EXPAND` pad with `#N/A` unless a
//!   pad value is given.
//! - `TEXTSPLIT` delimiters may be scalars or arrays; empty
//!   delimiter strings are ignored (Excel refuses them; here
//!   a formula built from empty cells still splits on the
//!   other delimiter rather than failing whole).
//! - `RANDARRAY` (Leap-26): the sheet supplies a volatile
//!   seed (OS time + process + per-recalc generation, stable
//!   within one recalc so anchor/ghosts/dependents agree);
//!   this module only expands it deterministically.
//!   `LINEST`/`TREND` delegate to [`crate::regress`]
//!   (Swoop-D unified model; collinear variables drop
//!   Excel-style).
//!
//! Caps: one spill is at most [`MAX_SPILL_CELLS`] cells, the
//! same bound range expansion already uses.

use crate::sheet::CellValue;

/// Most cells one dynamic-array result may hold.
pub const MAX_SPILL_CELLS: usize = 100_000;

/// A rectangular grid of evaluated values, row-major.
/// Invariant: every row has the same length, at least 1x1.
#[derive(Clone, Debug, PartialEq)]
pub struct ArrayGrid {
    pub rows: Vec<Vec<CellValue>>,
}

impl ArrayGrid {
    pub fn new(rows: Vec<Vec<CellValue>>) -> Result<Self, String> {
        if rows.is_empty() || rows[0].is_empty() {
            return Err("#CALC!".into());
        }
        let width = rows[0].len();
        if rows.iter().any(|r| r.len() != width) {
            return Err("#VALUE!".into());
        }
        if rows.len().saturating_mul(width) > MAX_SPILL_CELLS {
            return Err("#VALUE!".into());
        }
        Ok(Self { rows })
    }
    pub fn scalar(v: CellValue) -> Self {
        Self {
            rows: vec![vec![v]],
        }
    }
    pub fn height(&self) -> usize {
        self.rows.len()
    }
    pub fn width(&self) -> usize {
        self.rows[0].len()
    }
    pub fn get(&self, row: usize, col: usize) -> &CellValue {
        &self.rows[row][col]
    }
    /// Row-major flattening (aggregate argument context).
    pub fn flatten(&self) -> Vec<CellValue> {
        self.rows.iter().flat_map(|r| r.iter().cloned()).collect()
    }
    pub fn transpose(&self) -> Self {
        let rows = (0..self.width())
            .map(|c| {
                (0..self.height())
                    .map(|r| self.rows[r][c].clone())
                    .collect()
            })
            .collect();
        Self { rows }
    }
}

/// Excel sort ordering key: numbers < text < FALSE < TRUE <
/// errors < blanks. Text compares case-insensitively.
fn sort_key(v: &CellValue) -> (u8, f64, String) {
    match v {
        CellValue::Number(n) => (0, *n, String::new()),
        CellValue::Text(s) => (1, 0.0, s.to_lowercase()),
        CellValue::Bool(b) => (2, if *b { 1.0 } else { 0.0 }, String::new()),
        CellValue::Error(e) => (3, 0.0, e.clone()),
        CellValue::Empty => (4, 0.0, String::new()),
    }
}

fn cmp_values(a: &CellValue, b: &CellValue, descending: bool) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    // Blanks stay last in both directions (worksheet sort and
    // the SORT function agree on this).
    match (matches!(a, CellValue::Empty), matches!(b, CellValue::Empty)) {
        (true, true) => return Equal,
        (true, false) => return Greater,
        (false, true) => return Less,
        (false, false) => {}
    }
    let ord = sort_key(a).partial_cmp(&sort_key(b)).unwrap_or(Equal);
    if descending {
        ord.reverse()
    } else {
        ord
    }
}

/// `SORT(array, [sort_index], [sort_order], [by_col])`.
/// `sort_index` is 1-based into rows (or columns when
/// `by_col`); `sort_order` 1 ascending, -1 descending.
pub fn sort(
    array: &ArrayGrid,
    sort_index: i64,
    descending: bool,
    by_col: bool,
) -> Result<ArrayGrid, String> {
    if by_col {
        let t = array.transpose();
        return Ok(sort(&t, sort_index, descending, false)?.transpose());
    }
    if sort_index < 1 || sort_index as usize > array.width() {
        return Err("#VALUE!".into());
    }
    let idx = sort_index as usize - 1;
    let mut rows = array.rows.clone();
    rows.sort_by(|a, b| cmp_values(&a[idx], &b[idx], descending));
    ArrayGrid::new(rows)
}

/// `SORTBY(array, by_array1, [sort_order1], ...)`: each
/// by-array is one column (or one row) with one entry per
/// array row; orders are per-key ascending/descending.
pub fn sort_by(array: &ArrayGrid, keys: &[(Vec<CellValue>, bool)]) -> Result<ArrayGrid, String> {
    if keys.is_empty() || keys.iter().any(|(k, _)| k.len() != array.height()) {
        return Err("#VALUE!".into());
    }
    let mut order: Vec<usize> = (0..array.height()).collect();
    order.sort_by(|&a, &b| {
        for (key, descending) in keys {
            let ord = cmp_values(&key[a], &key[b], *descending);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        std::cmp::Ordering::Equal
    });
    ArrayGrid::new(order.into_iter().map(|i| array.rows[i].clone()).collect())
}

/// Equality key for UNIQUE: case-insensitive text, blank = 0,
/// bool distinct from number, errors by code.
fn unique_key(row: &[CellValue]) -> Vec<String> {
    row.iter()
        .map(|v| match v {
            CellValue::Empty => "n:0".to_string(),
            CellValue::Number(n) => format!("n:{}", if *n == 0.0 { 0.0 } else { *n }),
            CellValue::Text(s) => format!("t:{}", s.to_lowercase()),
            CellValue::Bool(b) => format!("b:{b}"),
            CellValue::Error(e) => format!("e:{e}"),
        })
        .collect()
}

/// `UNIQUE(array, [by_col], [exactly_once])`.
pub fn unique(array: &ArrayGrid, by_col: bool, exactly_once: bool) -> Result<ArrayGrid, String> {
    if by_col {
        let t = array.transpose();
        return Ok(unique(&t, false, exactly_once)?.transpose());
    }
    let mut counts: Vec<(Vec<String>, usize, usize)> = Vec::new(); // key, count, first row
    for (i, row) in array.rows.iter().enumerate() {
        let key = unique_key(row);
        match counts.iter_mut().find(|(k, _, _)| *k == key) {
            Some(entry) => entry.1 += 1,
            None => counts.push((key, 1, i)),
        }
    }
    let rows: Vec<Vec<CellValue>> = counts
        .into_iter()
        .filter(|(_, count, _)| !exactly_once || *count == 1)
        .map(|(_, _, first)| {
            array.rows[first]
                .iter()
                .map(|v| match v {
                    // Excel emits a kept blank as 0.
                    CellValue::Empty => CellValue::Number(0.0),
                    other => other.clone(),
                })
                .collect()
        })
        .collect();
    if rows.is_empty() {
        return Err("#CALC!".into());
    }
    ArrayGrid::new(rows)
}

/// `FILTER(array, include, [if_empty])`: `include` is a
/// one-column (row filter) or one-row (column filter) array
/// of booleans/numbers; errors in it propagate.
pub fn filter(
    array: &ArrayGrid,
    include: &ArrayGrid,
    if_empty: Option<CellValue>,
) -> Result<ArrayGrid, String> {
    let truth = |v: &CellValue| -> Result<bool, String> { v.truthy() };
    let rows = if include.width() == 1 && include.height() == array.height() {
        let mut out = Vec::new();
        for (i, row) in array.rows.iter().enumerate() {
            if truth(&include.rows[i][0])? {
                out.push(row.clone());
            }
        }
        out
    } else if include.height() == 1 && include.width() == array.width() {
        let mut keep = Vec::new();
        for c in 0..array.width() {
            if truth(&include.rows[0][c])? {
                keep.push(c);
            }
        }
        if keep.is_empty() {
            Vec::new()
        } else {
            array
                .rows
                .iter()
                .map(|row| keep.iter().map(|&c| row[c].clone()).collect())
                .collect()
        }
    } else {
        return Err("#VALUE!".into());
    };
    if rows.is_empty() {
        return match if_empty {
            Some(v) => Ok(ArrayGrid::scalar(v)),
            None => Err("#CALC!".into()),
        };
    }
    ArrayGrid::new(rows)
}

/// `SEQUENCE(rows, [cols], [start], [step])`, row-major.
pub fn sequence(rows: i64, cols: i64, start: f64, step: f64) -> Result<ArrayGrid, String> {
    if rows < 1 || cols < 1 {
        return Err("#VALUE!".into());
    }
    let (rows, cols) = (rows as usize, cols as usize);
    if rows.saturating_mul(cols) > MAX_SPILL_CELLS {
        return Err("#VALUE!".into());
    }
    let mut out = Vec::with_capacity(rows);
    let mut n = start;
    for _ in 0..rows {
        let mut row = Vec::with_capacity(cols);
        for _ in 0..cols {
            if !n.is_finite() {
                return Err("#NUM!".into());
            }
            row.push(CellValue::Number(n));
            n += step;
        }
        out.push(row);
    }
    ArrayGrid::new(out)
}

fn take_range(len: usize, count: i64) -> Result<(usize, usize), String> {
    if count == 0 {
        return Err("#CALC!".into());
    }
    if count > 0 {
        Ok((0, (count as usize).min(len)))
    } else {
        let n = ((-count) as usize).min(len);
        Ok((len - n, len))
    }
}

/// `TAKE(array, rows, [cols])`; negative counts from the end,
/// omitted cols keeps every column.
pub fn take(array: &ArrayGrid, rows: i64, cols: Option<i64>) -> Result<ArrayGrid, String> {
    let (r0, r1) = take_range(array.height(), rows)?;
    let (c0, c1) = match cols {
        Some(c) => take_range(array.width(), c)?,
        None => (0, array.width()),
    };
    ArrayGrid::new(
        array.rows[r0..r1]
            .iter()
            .map(|row| row[c0..c1].to_vec())
            .collect(),
    )
}

/// `DROP(array, rows, [cols])`; dropping everything is
/// `#CALC!`, as in Excel.
pub fn drop(array: &ArrayGrid, rows: i64, cols: Option<i64>) -> Result<ArrayGrid, String> {
    let keep_rows: Vec<usize> = if rows >= 0 {
        ((rows as usize).min(array.height())..array.height()).collect()
    } else {
        let n = ((-rows) as usize).min(array.height());
        (0..array.height() - n).collect()
    };
    let keep_cols: Vec<usize> = match cols {
        None => (0..array.width()).collect(),
        Some(c) if c >= 0 => ((c as usize).min(array.width())..array.width()).collect(),
        Some(c) => {
            let n = ((-c) as usize).min(array.width());
            (0..array.width() - n).collect()
        }
    };
    if keep_rows.is_empty() || keep_cols.is_empty() {
        return Err("#CALC!".into());
    }
    ArrayGrid::new(
        keep_rows
            .into_iter()
            .map(|r| {
                keep_cols
                    .iter()
                    .map(|&c| array.rows[r][c].clone())
                    .collect()
            })
            .collect(),
    )
}

/// `HSTACK(array1, ...)`: side by side, shorter arrays padded
/// with `#N/A` below.
pub fn hstack(arrays: &[ArrayGrid]) -> Result<ArrayGrid, String> {
    if arrays.is_empty() {
        return Err("#VALUE!".into());
    }
    let height = arrays.iter().map(|a| a.height()).max().unwrap();
    let mut rows = Vec::with_capacity(height);
    for r in 0..height {
        let mut row = Vec::new();
        for a in arrays {
            if r < a.height() {
                row.extend(a.rows[r].iter().cloned());
            } else {
                row.extend(std::iter::repeat_n(
                    CellValue::Error("#N/A".into()),
                    a.width(),
                ));
            }
        }
        rows.push(row);
    }
    ArrayGrid::new(rows)
}

/// `VSTACK(array1, ...)`: stacked, narrower arrays padded
/// with `#N/A` on the right.
pub fn vstack(arrays: &[ArrayGrid]) -> Result<ArrayGrid, String> {
    if arrays.is_empty() {
        return Err("#VALUE!".into());
    }
    let width = arrays.iter().map(|a| a.width()).max().unwrap();
    let mut rows = Vec::new();
    for a in arrays {
        for row in &a.rows {
            let mut row = row.clone();
            row.extend(std::iter::repeat_n(
                CellValue::Error("#N/A".into()),
                width - row.len(),
            ));
            rows.push(row);
        }
    }
    ArrayGrid::new(rows)
}

/// `TOCOL`/`TOROW(array, [ignore], [scan_by_column])`.
/// ignore: 0 keep all, 1 skip blanks, 2 skip errors, 3 both.
pub fn to_vector(
    array: &ArrayGrid,
    ignore: i64,
    scan_by_column: bool,
    as_row: bool,
) -> Result<ArrayGrid, String> {
    if !(0..=3).contains(&ignore) {
        return Err("#VALUE!".into());
    }
    let mut values = Vec::new();
    let cells: Vec<&CellValue> = if scan_by_column {
        (0..array.width())
            .flat_map(|c| (0..array.height()).map(move |r| &array.rows[r][c]))
            .collect()
    } else {
        array.rows.iter().flat_map(|r| r.iter()).collect()
    };
    for v in cells {
        let skip = match ignore {
            1 => matches!(v, CellValue::Empty),
            2 => matches!(v, CellValue::Error(_)),
            3 => matches!(v, CellValue::Empty | CellValue::Error(_)),
            _ => false,
        };
        if !skip {
            values.push(v.clone());
        }
    }
    if values.is_empty() {
        return Err("#CALC!".into());
    }
    if as_row {
        ArrayGrid::new(vec![values])
    } else {
        ArrayGrid::new(values.into_iter().map(|v| vec![v]).collect())
    }
}

/// `WRAPROWS(vector, wrap_count, [pad_with])`.
pub fn wrap_rows(vector: &ArrayGrid, wrap_count: i64, pad: CellValue) -> Result<ArrayGrid, String> {
    if wrap_count < 1 {
        return Err("#VALUE!".into());
    }
    let values = vector.flatten();
    let n = wrap_count as usize;
    let mut rows: Vec<Vec<CellValue>> = values.chunks(n).map(|c| c.to_vec()).collect();
    if let Some(last) = rows.last_mut() {
        while last.len() < n {
            last.push(pad.clone());
        }
    }
    ArrayGrid::new(rows)
}

/// `WRAPCOLS(vector, wrap_count, [pad_with])`: fills down
/// each column first.
pub fn wrap_cols(vector: &ArrayGrid, wrap_count: i64, pad: CellValue) -> Result<ArrayGrid, String> {
    if wrap_count < 1 {
        return Err("#VALUE!".into());
    }
    let values = vector.flatten();
    let n = wrap_count as usize;
    let cols = values.len().div_ceil(n);
    let mut rows = Vec::with_capacity(n);
    for r in 0..n {
        let mut row = Vec::with_capacity(cols);
        for c in 0..cols {
            row.push(
                values
                    .get(c * n + r)
                    .cloned()
                    .unwrap_or_else(|| pad.clone()),
            );
        }
        rows.push(row);
    }
    ArrayGrid::new(rows)
}

/// `EXPAND(array, rows, [cols], [pad_with])`: grow only;
/// shrinking is `#VALUE!`.
pub fn expand(
    array: &ArrayGrid,
    rows: i64,
    cols: Option<i64>,
    pad: CellValue,
) -> Result<ArrayGrid, String> {
    if rows < array.height() as i64 {
        return Err("#VALUE!".into());
    }
    let width = match cols {
        Some(c) if c < array.width() as i64 => return Err("#VALUE!".into()),
        Some(c) => c as usize,
        None => array.width(),
    };
    let mut out = Vec::with_capacity(rows as usize);
    for r in 0..rows as usize {
        let mut row = Vec::with_capacity(width);
        for c in 0..width {
            row.push(
                array
                    .rows
                    .get(r)
                    .and_then(|row| row.get(c))
                    .cloned()
                    .unwrap_or_else(|| pad.clone()),
            );
        }
        out.push(row);
    }
    ArrayGrid::new(out)
}

fn choose_indexes(len: usize, picks: &[i64]) -> Result<Vec<usize>, String> {
    if picks.is_empty() {
        return Err("#VALUE!".into());
    }
    picks
        .iter()
        .map(|&p| {
            if p == 0 || p.unsigned_abs() as usize > len {
                Err("#VALUE!".to_string())
            } else if p > 0 {
                Ok(p as usize - 1)
            } else {
                Ok(len - (-p) as usize)
            }
        })
        .collect()
}

/// `CHOOSECOLS(array, col_num, ...)`; duplicates allowed.
pub fn choose_cols(array: &ArrayGrid, picks: &[i64]) -> Result<ArrayGrid, String> {
    let idx = choose_indexes(array.width(), picks)?;
    ArrayGrid::new(
        array
            .rows
            .iter()
            .map(|row| idx.iter().map(|&c| row[c].clone()).collect())
            .collect(),
    )
}

/// `CHOOSEROWS(array, row_num, ...)`; duplicates allowed.
pub fn choose_rows(array: &ArrayGrid, picks: &[i64]) -> Result<ArrayGrid, String> {
    let idx = choose_indexes(array.height(), picks)?;
    ArrayGrid::new(idx.into_iter().map(|r| array.rows[r].clone()).collect())
}

/// `MODE.MULT(array)`: every most-frequent numeric value as a
/// vertical spill, in first-appearance order; no repeat is
/// `#N/A` (Excel), non-numerics ignored.
pub fn mode_mult(array: &ArrayGrid) -> Result<ArrayGrid, String> {
    let mut counts: Vec<(f64, usize)> = Vec::new();
    for v in array.flatten() {
        if let CellValue::Number(n) = v {
            match counts.iter_mut().find(|(m, _)| *m == n) {
                Some(entry) => entry.1 += 1,
                None => counts.push((n, 1)),
            }
        }
    }
    let best = counts.iter().map(|(_, c)| *c).max().unwrap_or(0);
    if best < 2 {
        return Err("#N/A".into());
    }
    ArrayGrid::new(
        counts
            .into_iter()
            .filter(|(_, c)| *c == best)
            .map(|(n, _)| vec![CellValue::Number(n)])
            .collect(),
    )
}

/// `TREND(known_y, [known_x], [new_x])`: least-squares
/// prediction, delegated to [`crate::regress`] (Swoop-D
/// multi-variable model; Leap-25 was single-variable and
/// silently dropped non-numeric pairs — Excel is strict, and
/// so is this now: text/blank data is `#VALUE!`).
pub fn trend(
    known_y: &ArrayGrid,
    known_x: Option<&ArrayGrid>,
    new_x: Option<&ArrayGrid>,
) -> Result<ArrayGrid, String> {
    crate::regress::trend(known_y, known_x, new_x, true)
}

/// SplitMix64 stream: expands the sheet's volatile seed into
/// uniform `f64`s in `[0, 1)`. Deterministic given the seed,
/// which is what makes one recalc self-consistent; the seed
/// itself changes every volatile recalc (see sheet.rs).
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// One uniform draw in `[0, 1)` from a seed stream (scalar
/// `RAND()` shares the RANDARRAY stream machinery).
pub fn random_unit(seed: u64) -> f64 {
    let mut state = seed;
    (splitmix64(&mut state) >> 11) as f64 / (1u64 << 53) as f64
}

/// `RANDARRAY([rows], [columns], [min], [max], [integer])`
/// (Leap-26). `seed` is the sheet's volatile per-cell seed;
/// the grid is row-major. Whole-number mode draws integers
/// from `ceil(min)..=floor(max)` inclusive, as in Excel.
pub fn rand_array(
    seed: u64,
    rows: i64,
    cols: i64,
    min: f64,
    max: f64,
    integer: bool,
) -> Result<ArrayGrid, String> {
    if rows < 1 || cols < 1 || !min.is_finite() || !max.is_finite() || min > max {
        return Err("#VALUE!".into());
    }
    let (rows, cols) = (rows as usize, cols as usize);
    if rows.saturating_mul(cols) > MAX_SPILL_CELLS {
        return Err("#VALUE!".into());
    }
    let (lo, hi) = if integer {
        let (lo, hi) = (min.ceil(), max.floor());
        if lo > hi {
            return Err("#VALUE!".into());
        }
        (lo, hi)
    } else {
        (min, max)
    };
    let mut state = seed;
    let mut out = Vec::with_capacity(rows);
    for _ in 0..rows {
        let mut line = Vec::with_capacity(cols);
        for _ in 0..cols {
            let u = (splitmix64(&mut state) >> 11) as f64 / (1u64 << 53) as f64;
            let v = if integer {
                // Inclusive integer range; u in [0,1) keeps
                // the draw at or below hi.
                (lo + (u * (hi - lo + 1.0)).floor()).min(hi)
            } else {
                lo + u * (hi - lo)
            };
            line.push(CellValue::Number(v));
        }
        out.push(line);
    }
    ArrayGrid::new(out)
}

/// `LINEST(known_y, [known_x], [const], [stats])`:
/// multiple linear regression, delegated to
/// [`crate::regress`] (Swoop-D model, unified in the
/// Leap-26/Swoop-D merge: coefficients reversed then
/// intercept, Excel five-row stats block, collinear
/// variables dropped Excel-style with coefficient/se 0 —
/// Leap-26 refused those as `#NUM!`, Swoop-D matches Excel).
pub fn linest(
    known_y: &ArrayGrid,
    known_x: Option<&ArrayGrid>,
    with_const: bool,
    stats: bool,
) -> Result<ArrayGrid, String> {
    crate::regress::linest(known_y, known_x, with_const, stats)
}

/// Split `text` on any of `delims` (longest match wins at
/// each position), optionally case-insensitively.
fn split_on(text: &str, delims: &[String], ignore_case: bool) -> Vec<String> {
    let delims: Vec<&str> = delims
        .iter()
        .map(|d| d.as_str())
        .filter(|d| !d.is_empty())
        .collect();
    if delims.is_empty() {
        return vec![text.to_string()];
    }
    let hay: Vec<char> = text.chars().collect();
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut i = 0;
    while i < hay.len() {
        let mut best: Option<usize> = None;
        for d in &delims {
            let dchars: Vec<char> = d.chars().collect();
            if i + dchars.len() > hay.len() {
                continue;
            }
            let matches = hay[i..i + dchars.len()].iter().zip(&dchars).all(|(a, b)| {
                if ignore_case {
                    a.to_lowercase().eq(b.to_lowercase())
                } else {
                    a == b
                }
            });
            if matches && best.is_none_or(|b| dchars.len() > b) {
                best = Some(dchars.len());
            }
        }
        match best {
            Some(len) => {
                parts.push(std::mem::take(&mut current));
                i += len;
            }
            None => {
                current.push(hay[i]);
                i += 1;
            }
        }
    }
    parts.push(current);
    parts
}

/// `TEXTSPLIT(text, [col_delim], [row_delim], [ignore_empty],
/// [match_mode], [pad_with])`. Row delimiters split first,
/// then each piece on the column delimiters; short rows pad
/// with `#N/A` (or `pad_with`).
pub fn text_split(
    text: &str,
    col_delims: &[String],
    row_delims: &[String],
    ignore_empty: bool,
    ignore_case: bool,
    pad: CellValue,
) -> Result<ArrayGrid, String> {
    let row_pieces: Vec<String> = if row_delims.iter().all(|d| d.is_empty()) {
        vec![text.to_string()]
    } else {
        split_on(text, row_delims, ignore_case)
    };
    let mut rows: Vec<Vec<CellValue>> = Vec::new();
    for piece in row_pieces {
        if ignore_empty && piece.is_empty() {
            continue;
        }
        let mut cells: Vec<CellValue> = split_on(&piece, col_delims, ignore_case)
            .into_iter()
            .filter(|s| !(ignore_empty && s.is_empty()))
            .map(CellValue::Text)
            .collect();
        if cells.is_empty() {
            cells.push(CellValue::Text(String::new()));
        }
        rows.push(cells);
    }
    if rows.is_empty() {
        return Err("#CALC!".into());
    }
    let width = rows.iter().map(|r| r.len()).max().unwrap();
    for row in &mut rows {
        while row.len() < width {
            row.push(pad.clone());
        }
    }
    ArrayGrid::new(rows)
}

/// Function names that return a spill (anchor-capable).
pub fn is_spill_function(name: &str) -> bool {
    matches!(
        name,
        "SORT"
            | "SORTBY"
            | "UNIQUE"
            | "FILTER"
            | "SEQUENCE"
            | "TAKE"
            | "DROP"
            | "HSTACK"
            | "VSTACK"
            | "TOCOL"
            | "TOROW"
            | "WRAPROWS"
            | "WRAPCOLS"
            | "EXPAND"
            | "CHOOSECOLS"
            | "CHOOSEROWS"
            | "TEXTSPLIT"
            | "REGEXEXTRACT"
            | "GROUPBY"
            | "PIVOTBY"
            | "TRANSPOSE"
            | "MODE.MULT"
            | "TREND"
            | "RANDARRAY"
            | "LINEST"
            | "LOGEST"
            | "GROWTH"
            | "MMULT"
            | "MINVERSE"
            | "MDETERM"
            | "MUNIT"
            // Leap-50 LAMBDA helper family (LET/REDUCE are
            // anchor-capable in sheet.rs instead: they may
            // legitimately return a scalar or a LAMBDA).
            | "MAP"
            | "BYROW"
            | "BYCOL"
            | "SCAN"
            | "MAKEARRAY"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grid(rows: Vec<Vec<CellValue>>) -> ArrayGrid {
        ArrayGrid::new(rows).unwrap()
    }
    fn nums(rows: Vec<Vec<f64>>) -> ArrayGrid {
        grid(
            rows.into_iter()
                .map(|r| r.into_iter().map(CellValue::Number).collect())
                .collect(),
        )
    }
    fn text(s: &str) -> CellValue {
        CellValue::Text(s.into())
    }
    fn displays(g: &ArrayGrid) -> Vec<Vec<String>> {
        g.rows
            .iter()
            .map(|r| r.iter().map(|v| v.display()).collect())
            .collect()
    }

    #[test]
    fn sort_orders_types_and_blanks_last_both_ways() {
        let a = grid(vec![
            vec![text("banana")],
            vec![CellValue::Empty],
            vec![CellValue::Number(3.0)],
            vec![CellValue::Bool(true)],
            vec![text("Apple")],
            vec![CellValue::Number(1.0)],
            vec![CellValue::Bool(false)],
        ]);
        assert_eq!(
            displays(&sort(&a, 1, false, false).unwrap()),
            vec![
                vec!["1"],
                vec!["3"],
                vec!["Apple"],
                vec!["banana"],
                vec!["FALSE"],
                vec!["TRUE"],
                vec![""]
            ]
        );
        let desc = sort(&a, 1, true, false).unwrap();
        assert_eq!(desc.rows[0][0], CellValue::Bool(true));
        assert_eq!(desc.rows[6][0], CellValue::Empty);
    }

    #[test]
    fn sort_by_index_and_by_col() {
        let a = grid(vec![
            vec![text("East"), CellValue::Number(30.0)],
            vec![text("West"), CellValue::Number(10.0)],
            vec![text("East"), CellValue::Number(20.0)],
        ]);
        let by_sales = sort(&a, 2, false, false).unwrap();
        assert_eq!(displays(&by_sales)[0], vec!["West", "10"]);
        assert!(sort(&a, 3, false, false).is_err());
        let row = nums(vec![vec![3.0, 1.0, 2.0]]);
        assert_eq!(
            displays(&sort(&row, 1, false, true).unwrap()),
            vec![vec!["1", "2", "3"]]
        );
    }

    #[test]
    fn sortby_multi_key() {
        let a = grid(vec![
            vec![text("a"), CellValue::Number(1.0)],
            vec![text("b"), CellValue::Number(2.0)],
            vec![text("c"), CellValue::Number(3.0)],
        ]);
        let keys = vec![
            (vec![text("x"), text("x"), text("y")], false),
            (
                vec![
                    CellValue::Number(2.0),
                    CellValue::Number(1.0),
                    CellValue::Number(9.0),
                ],
                false,
            ),
        ];
        let out = sort_by(&a, &keys).unwrap();
        assert_eq!(displays(&out)[0][0], "b");
        assert_eq!(displays(&out)[2][0], "c");
        assert!(sort_by(&a, &[(vec![text("x")], false)]).is_err());
    }

    #[test]
    fn unique_case_insensitive_blank_is_zero_exactly_once() {
        let a = grid(vec![
            vec![text("Apple")],
            vec![text("apple")],
            vec![CellValue::Empty],
            vec![CellValue::Number(0.0)],
            vec![text("Pear")],
        ]);
        assert_eq!(
            displays(&unique(&a, false, false).unwrap()),
            vec![vec!["Apple"], vec!["0"], vec!["Pear"]]
        );
        assert_eq!(
            displays(&unique(&a, false, true).unwrap()),
            vec![vec!["Pear"]]
        );
        let row = grid(vec![vec![text("a"), text("A"), text("b")]]);
        assert_eq!(
            displays(&unique(&row, true, false).unwrap()),
            vec![vec!["a", "b"]]
        );
    }

    #[test]
    fn filter_rows_cols_and_empty() {
        let a = nums(vec![vec![1.0, 10.0], vec![2.0, 20.0], vec![3.0, 30.0]]);
        let include = grid(vec![
            vec![CellValue::Bool(true)],
            vec![CellValue::Bool(false)],
            vec![CellValue::Number(1.0)],
        ]);
        assert_eq!(
            displays(&filter(&a, &include, None).unwrap()),
            vec![vec!["1", "10"], vec!["3", "30"]]
        );
        let col_include = grid(vec![vec![CellValue::Bool(false), CellValue::Bool(true)]]);
        assert_eq!(
            displays(&filter(&a, &col_include, None).unwrap()),
            vec![vec!["10"], vec!["20"], vec!["30"]]
        );
        let none = grid(vec![
            vec![CellValue::Bool(false)],
            vec![CellValue::Bool(false)],
            vec![CellValue::Bool(false)],
        ]);
        assert_eq!(filter(&a, &none, None), Err("#CALC!".to_string()));
        assert_eq!(
            filter(&a, &none, Some(text("none"))).unwrap().rows,
            vec![vec![text("none")]]
        );
        let bad = grid(vec![
            vec![CellValue::Error("#DIV/0!".into())],
            vec![CellValue::Bool(true)],
            vec![CellValue::Bool(true)],
        ]);
        assert_eq!(filter(&a, &bad, None), Err("#DIV/0!".to_string()));
    }

    #[test]
    fn sequence_take_drop() {
        assert_eq!(
            displays(&sequence(2, 3, 10.0, 5.0).unwrap()),
            vec![vec!["10", "15", "20"], vec!["25", "30", "35"]]
        );
        assert!(sequence(0, 1, 1.0, 1.0).is_err());
        assert!(sequence(1000, 1000, 1.0, 1.0).is_err());
        let a = nums(vec![vec![1.0, 2.0], vec![3.0, 4.0], vec![5.0, 6.0]]);
        assert_eq!(displays(&take(&a, -1, Some(-1)).unwrap()), vec![vec!["6"]]);
        assert_eq!(take(&a, 99, None).unwrap().height(), 3);
        assert_eq!(take(&a, 0, None), Err("#CALC!".to_string()));
        assert_eq!(
            displays(&drop(&a, 1, Some(-1)).unwrap()),
            vec![vec!["3"], vec!["5"]]
        );
        assert_eq!(drop(&a, 3, None), Err("#CALC!".to_string()));
    }

    #[test]
    fn stacks_pad_with_na() {
        let a = nums(vec![vec![1.0], vec![2.0]]);
        let b = nums(vec![vec![3.0, 4.0]]);
        let h = hstack(&[a.clone(), b.clone()]).unwrap();
        assert_eq!(
            displays(&h),
            vec![vec!["1", "3", "4"], vec!["2", "#N/A", "#N/A"]]
        );
        let v = vstack(&[a, b]).unwrap();
        assert_eq!(
            displays(&v),
            vec![vec!["1", "#N/A"], vec!["2", "#N/A"], vec!["3", "4"]]
        );
    }

    #[test]
    fn to_vector_wrap_expand_choose() {
        let a = grid(vec![
            vec![CellValue::Number(1.0), CellValue::Empty],
            vec![CellValue::Error("#N/A".into()), CellValue::Number(4.0)],
        ]);
        assert_eq!(
            displays(&to_vector(&a, 3, false, false).unwrap()),
            vec![vec!["1"], vec!["4"]]
        );
        assert_eq!(
            displays(&to_vector(&a, 0, true, true).unwrap()),
            vec![vec!["1", "#N/A", "", "4"]]
        );
        assert!(to_vector(&a, 4, false, false).is_err());
        let v = nums(vec![vec![1.0, 2.0, 3.0, 4.0, 5.0]]);
        assert_eq!(
            displays(&wrap_rows(&v, 2, CellValue::Error("#N/A".into())).unwrap()),
            vec![vec!["1", "2"], vec!["3", "4"], vec!["5", "#N/A"]]
        );
        assert_eq!(
            displays(&wrap_cols(&v, 2, CellValue::Number(0.0)).unwrap()),
            vec![vec!["1", "3", "5"], vec!["2", "4", "0"]]
        );
        let e = expand(&nums(vec![vec![1.0]]), 2, Some(3), text("x")).unwrap();
        assert_eq!(displays(&e), vec![vec!["1", "x", "x"], vec!["x", "x", "x"]]);
        assert!(expand(&nums(vec![vec![1.0, 2.0]]), 1, Some(1), text("x")).is_err());
        let m = nums(vec![vec![1.0, 2.0, 3.0], vec![4.0, 5.0, 6.0]]);
        assert_eq!(
            displays(&choose_cols(&m, &[-1, 1, 1]).unwrap())[0],
            vec!["3", "1", "1"]
        );
        assert_eq!(
            displays(&choose_rows(&m, &[2, -2]).unwrap()),
            vec![vec!["4", "5", "6"], vec!["1", "2", "3"]]
        );
        assert!(choose_cols(&m, &[4]).is_err());
        assert!(choose_rows(&m, &[0]).is_err());
    }

    #[test]
    fn mode_mult_and_trend() {
        let a = nums(vec![vec![1.0], vec![2.0], vec![2.0], vec![1.0], vec![3.0]]);
        assert_eq!(
            displays(&mode_mult(&a).unwrap()),
            vec![vec!["1"], vec!["2"]]
        );
        assert_eq!(
            mode_mult(&nums(vec![vec![1.0], vec![2.0]])),
            Err("#N/A".to_string())
        );
        // y = 2x + 1
        let y = nums(vec![vec![3.0], vec![5.0], vec![7.0]]);
        let x = nums(vec![vec![1.0], vec![2.0], vec![3.0]]);
        let new_x = nums(vec![vec![4.0], vec![5.0]]);
        assert_eq!(
            displays(&trend(&y, Some(&x), Some(&new_x)).unwrap()),
            vec![vec!["9"], vec!["11"]]
        );
        assert_eq!(
            displays(&trend(&y, Some(&x), None).unwrap()),
            vec![vec!["3"], vec!["5"], vec!["7"]]
        );
    }

    #[test]
    fn text_split_delimiters() {
        let out = text_split(
            "a,b;c,d",
            &[",".into()],
            &[";".into()],
            false,
            false,
            CellValue::Error("#N/A".into()),
        )
        .unwrap();
        assert_eq!(displays(&out), vec![vec!["a", "b"], vec!["c", "d"]]);
        let ragged = text_split(
            "a,b,c;d",
            &[",".into()],
            &[";".into()],
            false,
            false,
            text("-"),
        )
        .unwrap();
        assert_eq!(displays(&ragged)[1], vec!["d", "-", "-"]);
        let multi = text_split(
            "a--b-c",
            &["--".into(), "-".into()],
            &[],
            false,
            false,
            text(""),
        )
        .unwrap();
        assert_eq!(displays(&multi), vec![vec!["a", "b", "c"]]);
        let ci = text_split("aXbxc", &["x".into()], &[], true, true, text("")).unwrap();
        assert_eq!(displays(&ci), vec![vec!["a", "b", "c"]]);
        let keep_empty = text_split("a,,b", &[",".into()], &[], false, false, text("")).unwrap();
        assert_eq!(displays(&keep_empty), vec![vec!["a", "", "b"]]);
    }

    #[test]
    fn rand_array_seeded_bounds_and_integer_mode() {
        let a = rand_array(42, 3, 2, 0.0, 1.0, false).unwrap();
        // Same seed, same grid (one recalc agrees with itself);
        // a different seed is a different draw.
        assert_eq!(a, rand_array(42, 3, 2, 0.0, 1.0, false).unwrap());
        assert_ne!(a, rand_array(43, 3, 2, 0.0, 1.0, false).unwrap());
        for v in a.flatten() {
            match v {
                CellValue::Number(n) => assert!((0.0..1.0).contains(&n), "{n}"),
                other => panic!("{other:?}"),
            }
        }
        let ints = rand_array(7, 20, 5, 1.2, 6.9, true).unwrap();
        for v in ints.flatten() {
            match v {
                CellValue::Number(n) => {
                    assert_eq!(n, n.trunc());
                    assert!((2.0..=6.0).contains(&n), "{n}");
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(rand_array(1, 0, 1, 0.0, 1.0, false).is_err());
        assert!(rand_array(1, 1, 1, 2.0, 1.0, false).is_err());
        assert!(rand_array(1, 1, 1, 1.2, 1.8, true).is_err());
        assert!(rand_array(1, 1000, 1000, 0.0, 1.0, false).is_err());
        assert!((0.0..1.0).contains(&random_unit(9)));
    }

    #[test]
    fn linest_simple_multiple_stats_and_refusals() {
        // y = 0.6x + 2.2 exactly in the least-squares sense
        // for x=1..5, y=2,4,5,4,5 (hand-computed).
        let y = nums(vec![vec![2.0], vec![4.0], vec![5.0], vec![4.0], vec![5.0]]);
        let x = nums(vec![vec![1.0], vec![2.0], vec![3.0], vec![4.0], vec![5.0]]);
        let plain = linest(&y, Some(&x), true, false).unwrap();
        assert_eq!(displays(&plain), vec![vec!["0.6", "2.2"]]);
        let stats = linest(&y, Some(&x), true, true).unwrap();
        let cell = |r: usize, c: usize| match stats.rows[r][c] {
            CellValue::Number(n) => n,
            ref other => panic!("{other:?}"),
        };
        assert!((cell(1, 0) - 0.282842712474619).abs() < 1e-12);
        assert!((cell(1, 1) - 0.938083151964686).abs() < 1e-12);
        assert!((cell(2, 0) - 0.6).abs() < 1e-12, "R2");
        assert!((cell(2, 1) - 0.8944271909999159).abs() < 1e-12, "se_y");
        assert!((cell(3, 0) - 4.5).abs() < 1e-12, "F");
        assert_eq!(cell(3, 1), 3.0, "df");
        assert!((cell(4, 0) - 3.6).abs() < 1e-12, "ss_reg");
        assert!((cell(4, 1) - 2.4).abs() < 1e-12, "ss_res");
        // Omitted known_x is 1..=n.
        assert_eq!(linest(&y, None, true, false).unwrap(), plain);
        // Multiple regression: y = 1 + 2a + 3b exactly;
        // coefficients come back reversed (b, a, intercept).
        let x2 = nums(vec![
            vec![1.0, 1.0],
            vec![1.0, 2.0],
            vec![2.0, 2.0],
            vec![2.0, 3.0],
        ]);
        // 1+2+3=6, 1+2+6=9, 1+4+6=11, 1+4+9=14.
        let y2 = nums(vec![vec![6.0], vec![9.0], vec![11.0], vec![14.0]]);
        assert_eq!(
            displays(&linest(&y2, Some(&x2), true, false).unwrap()),
            vec![vec!["3", "2", "1"]]
        );
        // Forced-zero intercept: y = 2x exactly.
        let y3 = nums(vec![vec![2.0], vec![4.0], vec![6.0]]);
        let x3 = nums(vec![vec![1.0], vec![2.0], vec![3.0]]);
        assert_eq!(
            displays(&linest(&y3, Some(&x3), false, false).unwrap()),
            vec![vec!["2", "0"]]
        );
        // Row-oriented y with row variables.
        let yr = nums(vec![vec![2.0, 4.0, 6.0]]);
        let xr = nums(vec![vec![1.0, 2.0, 3.0]]);
        assert_eq!(
            displays(&linest(&yr, Some(&xr), false, false).unwrap()),
            vec![vec!["2", "0"]]
        );
        // Collinear design drops the redundant variable
        // Excel-style (Swoop-D unified model; Leap-26 refused
        // as #NUM!): x2 = 2*x1, y = 2*x1, so one coefficient
        // is 0 and the other carries the fit (order reversed:
        // m2, m1, b). Shape mismatch is #REF!; text refuses
        // instead of dropping the pair.
        let xc = nums(vec![vec![1.0, 2.0], vec![2.0, 4.0], vec![3.0, 6.0]]);
        let dropped = linest(&y3, Some(&xc), true, false).unwrap();
        let vals: Vec<f64> = dropped.rows[0]
            .iter()
            .map(|v| match v {
                CellValue::Number(n) => *n,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(vals.len(), 3);
        assert!(vals[2].abs() < 1e-9, "intercept 0: {vals:?}");
        assert!(
            (vals[0].abs() < 1e-9 && (vals[1] - 2.0).abs() < 1e-9)
                || ((vals[0] - 1.0).abs() < 1e-9 && vals[1].abs() < 1e-9),
            "one collinear coefficient drops to 0: {vals:?}"
        );
        assert_eq!(
            linest(&y3, Some(&nums(vec![vec![1.0]])), true, false),
            Err("#REF!".to_string())
        );
        let yt = grid(vec![vec![text("x")], vec![CellValue::Number(2.0)]]);
        assert!(linest(&yt, None, true, false).is_err());
        assert!(is_spill_function("LINEST") && is_spill_function("RANDARRAY"));
    }

    #[test]
    fn grid_caps_and_shape() {
        assert!(ArrayGrid::new(vec![]).is_err());
        assert!(ArrayGrid::new(vec![vec![text("a")], vec![text("a"), text("b")]]).is_err());
        assert!(is_spill_function("SORT"));
        assert!(!is_spill_function("SUM"));
    }
}
