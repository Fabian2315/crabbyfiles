//! Sort-mode depth (Leap-4): the plain case-insensitive
//! `sort_lines` already existed; this adds the orderings a
//! Notepad/VS Code-class editor is asked for next — natural
//! (human) order where `file2` precedes `file10`, numeric
//! order by the first number in the line, length order,
//! case-sensitive order, sorting by a delimited field, and
//! sort-and-dedupe in one command.
//!
//! Shared rules with `transforms.rs`: line commands act on the
//! selected lines or the whole document, the phantom line
//! after a trailing newline is never sorted, every mutation
//! is one undo step, and a no-op reports `false` without
//! dirtying the buffer. Every ordering is total (exact text
//! is the final tiebreak), so results are deterministic
//! across runs and platforms — no locale dependence, no
//! float parsing of hostile numbers.

use std::cmp::Ordering;

use crate::Document;

/// How lines compare. `CaseInsensitive` is the ordering the
/// original `sort_lines` used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortMode {
    CaseInsensitive,
    CaseSensitive,
    /// Digit runs compare by numeric value (`a2` < `a10`),
    /// other text case-insensitively.
    Natural,
    /// By the first number in the line (sign and decimals
    /// honoured, compared exactly as digit strings — never
    /// through `f64`, so huge/hostile numbers cannot become
    /// `inf`/`NaN`). Lines with no number sort last.
    Numeric,
    /// By character count, then case-insensitively.
    Length,
}

impl SortMode {
    /// Stable lowercase name, for command palettes and the
    /// agent facade.
    pub fn name(&self) -> &'static str {
        match self {
            SortMode::CaseInsensitive => "case_insensitive",
            SortMode::CaseSensitive => "case_sensitive",
            SortMode::Natural => "natural",
            SortMode::Numeric => "numeric",
            SortMode::Length => "length",
        }
    }

    pub fn from_name(name: &str) -> Option<SortMode> {
        match name {
            "case_insensitive" => Some(SortMode::CaseInsensitive),
            "case_sensitive" => Some(SortMode::CaseSensitive),
            "natural" => Some(SortMode::Natural),
            "numeric" => Some(SortMode::Numeric),
            "length" => Some(SortMode::Length),
            _ => None,
        }
    }
}

/// Compare two lines under `mode`. Always total: exact byte
/// order breaks any remaining tie.
pub fn compare_lines(a: &str, b: &str, mode: SortMode) -> Ordering {
    let primary = match mode {
        SortMode::CaseInsensitive => a.to_lowercase().cmp(&b.to_lowercase()),
        SortMode::CaseSensitive => a.cmp(b),
        SortMode::Natural => natural_cmp(a, b),
        SortMode::Numeric => numeric_cmp(a, b),
        SortMode::Length => a
            .chars()
            .count()
            .cmp(&b.chars().count())
            .then_with(|| a.to_lowercase().cmp(&b.to_lowercase())),
    };
    primary.then_with(|| a.cmp(b))
}

/// Natural ("human") ordering: maximal digit runs compare by
/// value (leading zeros ignored for value, fewer leading
/// zeros wins a value tie so `a1` < `a01` deterministically),
/// everything else compares case-insensitively char by char.
/// Digit runs of any length are safe — value comparison is
/// (trimmed length, then lexicographic), never integer parse.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let mut ai = a.char_indices().peekable();
    let mut bi = b.char_indices().peekable();
    loop {
        match (ai.peek(), bi.peek()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(&(_, ca)), Some(&(_, cb))) => {
                if ca.is_ascii_digit() && cb.is_ascii_digit() {
                    let run = |it: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
                               s: &str|
                     -> (usize, usize) {
                        // (start, end) byte range of the digit run.
                        let start = it.peek().map(|&(i, _)| i).unwrap_or(s.len());
                        let mut end = start;
                        while let Some(&(i, c)) = it.peek() {
                            if !c.is_ascii_digit() {
                                break;
                            }
                            end = i + 1;
                            it.next();
                        }
                        (start, end)
                    };
                    let (as_, ae) = run(&mut ai, a);
                    let (bs, be) = run(&mut bi, b);
                    let ad = a[as_..ae].trim_start_matches('0');
                    let bd = b[bs..be].trim_start_matches('0');
                    let ord = ad
                        .len()
                        .cmp(&bd.len())
                        .then_with(|| ad.cmp(bd))
                        // Same value: fewer leading zeros first.
                        .then_with(|| (ae - as_).cmp(&(be - bs)));
                    if ord != Ordering::Equal {
                        return ord;
                    }
                } else {
                    // Compare lowercase expansions without
                    // allocating two Strings per char pair
                    // per sort comparison.
                    match ca.to_lowercase().cmp(cb.to_lowercase()) {
                        Ordering::Equal => {
                            ai.next();
                            bi.next();
                        }
                        ord => return ord,
                    }
                }
            }
        }
    }
}

/// A parsed first-number in normalised scientific form:
/// sign, significant digits (no leading/trailing zeros), and
/// the decimal exponent of the first significant digit, so
/// `12.3`, `1.23e1` and `123e-1` key identically (proof11:
/// the exponent was ignored and `1e3` sorted as `1`).
struct NumberKey {
    negative: bool,
    digits: String,
    /// Decimal exponent as (negative, magnitude digits):
    /// saturating at 10^12 collapsed distinct huge exponents
    /// and let the text tiebreak invert the order (proof13).
    exp: (bool, String),
}

/// Compare signed big-decimal exponents.
fn cmp_exp(a: &(bool, String), b: &(bool, String)) -> Ordering {
    match (a.0, b.0) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.1.len().cmp(&b.1.len()).then_with(|| a.1.cmp(&b.1)),
        (true, true) => b.1.len().cmp(&a.1.len()).then_with(|| b.1.cmp(&a.1)),
    }
}

fn mag_add_small(digits: &str, add: u64) -> String {
    let mut out: Vec<u8> = digits.bytes().map(|b| b - b'0').collect();
    let mut carry = add;
    let mut i = out.len();
    while carry > 0 {
        if i == 0 {
            out.insert(0, 0);
            i = 1;
        }
        i -= 1;
        let sum = out[i] as u64 + carry % 10;
        out[i] = (sum % 10) as u8;
        carry = carry / 10 + sum / 10;
    }
    out.iter().map(|d| (b'0' + d) as char).collect()
}

/// Magnitude minus small; caller ensures magnitude > sub.
fn mag_sub_small(digits: &str, sub: u64) -> String {
    let mut out: Vec<u8> = digits.bytes().map(|b| b - b'0').collect();
    let mut borrow = sub;
    let mut i = out.len();
    while borrow > 0 {
        i -= 1;
        let take = (borrow % 10) as i64;
        let mut v = out[i] as i64 - take;
        borrow /= 10;
        if v < 0 {
            v += 10;
            borrow += 1;
        }
        out[i] = v as u8;
    }
    let text: String = out.iter().map(|d| (b'0' + d) as char).collect();
    let trimmed = text.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

/// (negative, magnitude) + small delta, normalised; zero is
/// (false, "0").
fn exp_add_small(neg: bool, mag: &str, delta: i64) -> (bool, String) {
    if delta == 0 {
        return (neg && mag != "0", mag.to_string());
    }
    if mag == "0" {
        return (delta < 0, delta.unsigned_abs().to_string());
    }
    let delta_neg = delta < 0;
    let delta_mag = delta.unsigned_abs();
    if neg == delta_neg {
        (neg, mag_add_small(mag, delta_mag))
    } else {
        let delta_text = delta_mag.to_string();
        let mag_cmp = mag
            .len()
            .cmp(&delta_text.len())
            .then_with(|| mag.cmp(&delta_text));
        match mag_cmp {
            Ordering::Greater => (neg, mag_sub_small(mag, delta_mag)),
            Ordering::Equal => (false, "0".to_string()),
            Ordering::Less => {
                let diff = delta_mag - mag.parse::<u64>().unwrap_or(0);
                (delta_neg, diff.to_string())
            }
        }
    }
}

fn cmp_number_key(x: &NumberKey, y: &NumberKey) -> Ordering {
    let mag = match (x.digits.is_empty(), y.digits.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => cmp_exp(&x.exp, &y.exp).then_with(|| x.digits.cmp(&y.digits)),
    };
    match (x.negative, y.negative) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (true, true) => mag.reverse(),
        (false, false) => mag,
    }
}

fn first_number(line: &str) -> Option<NumberKey> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i] as char;
        // A sign only starts a number when a digit (or .digit)
        // follows, so "well-known 3" keys on 3, not on "-".
        let sign_at = (c == '-' || c == '+')
            && i + 1 < bytes.len()
            && ((bytes[i + 1] as char).is_ascii_digit()
                || (bytes[i + 1] == b'.'
                    && i + 2 < bytes.len()
                    && (bytes[i + 2] as char).is_ascii_digit()));
        // A bare fraction (.5) is a number too; without this
        // it keyed on the 5 and sorted as five.
        let bare_frac = c == '.' && i + 1 < bytes.len() && (bytes[i + 1] as char).is_ascii_digit();
        if c.is_ascii_digit() || sign_at || bare_frac {
            let negative = c == '-';
            let mut j = if sign_at { i + 1 } else { i };
            let int_start = j;
            while j < bytes.len() && (bytes[j] as char).is_ascii_digit() {
                j += 1;
            }
            let int_raw = &line[int_start..j];
            let mut frac_raw = "";
            if j < bytes.len()
                && bytes[j] == b'.'
                && j + 1 < bytes.len()
                && (bytes[j + 1] as char).is_ascii_digit()
            {
                let fs = j + 1;
                let mut fe = fs;
                while fe < bytes.len() && (bytes[fe] as char).is_ascii_digit() {
                    fe += 1;
                }
                frac_raw = &line[fs..fe];
                j = fe;
            }
            // Optional exponent, only when digits follow the
            // optional sign (`5e` / `5e+` key on 5, the `e`
            // is prose). Kept as a digit string: saturating
            // collapsed distinct huge exponents (proof13).
            let mut exp: (bool, String) = (false, "0".to_string());
            if j < bytes.len() && (bytes[j] == b'e' || bytes[j] == b'E') {
                let mut k = j + 1;
                let exp_negative = k < bytes.len() && bytes[k] == b'-';
                if k < bytes.len() && (bytes[k] == b'-' || bytes[k] == b'+') {
                    k += 1;
                }
                if k < bytes.len() && (bytes[k] as char).is_ascii_digit() {
                    let start = k;
                    while k < bytes.len() && (bytes[k] as char).is_ascii_digit() {
                        k += 1;
                    }
                    let mag = line[start..k].trim_start_matches('0');
                    let mag = if mag.is_empty() { "0" } else { mag };
                    exp = (exp_negative && mag != "0", mag.to_string());
                }
            }
            let combined = format!("{int_raw}{frac_raw}");
            let leading_zeros = combined.len() - combined.trim_start_matches('0').len();
            let digits = combined
                .trim_start_matches('0')
                .trim_end_matches('0')
                .to_string();
            // -0 == 0: normalise the sign of zero away.
            let negative = negative && !digits.is_empty();
            let exp = if digits.is_empty() {
                (false, "0".to_string())
            } else {
                exp_add_small(
                    exp.0,
                    &exp.1,
                    int_raw.len() as i64 - 1 - leading_zeros as i64,
                )
            };
            return Some(NumberKey {
                negative,
                digits,
                exp,
            });
        }
        // Advance one full char so multibyte text is safe.
        i += line[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    None
}

fn numeric_cmp(a: &str, b: &str) -> Ordering {
    match (first_number(a), first_number(b)) {
        (None, None) => a.to_lowercase().cmp(&b.to_lowercase()),
        // Numbered lines before unnumbered, always (the
        // caller's descending flip reverses this too, which
        // is the least surprising reading of "reverse").
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(x), Some(y)) => {
            cmp_number_key(&x, &y).then_with(|| a.to_lowercase().cmp(&b.to_lowercase()))
        }
    }
}

/// Precomputed per-line sort key (see sort_lines_mode).
enum SortKey {
    /// Case-insensitive / length secondary key.
    Lower(String),
    Length(usize, String),
    Numeric(Option<NumberKey>, String),
    /// Natural / case-sensitive compare the line itself.
    Plain,
}

impl SortKey {
    fn new(line: &str, mode: SortMode) -> SortKey {
        match mode {
            SortMode::CaseInsensitive => SortKey::Lower(line.to_lowercase()),
            SortMode::Length => SortKey::Length(line.chars().count(), line.to_lowercase()),
            SortMode::Numeric => SortKey::Numeric(first_number(line), line.to_lowercase()),
            SortMode::CaseSensitive | SortMode::Natural => SortKey::Plain,
        }
    }

    /// Exactly `compare_lines(a, b, mode)`, from cached keys.
    fn cmp_key(&self, other: &SortKey, a: &str, b: &str, mode: SortMode) -> Ordering {
        let primary = match (self, other) {
            (SortKey::Lower(x), SortKey::Lower(y)) => x.cmp(y),
            (SortKey::Length(nx, x), SortKey::Length(ny, y)) => nx.cmp(ny).then_with(|| x.cmp(y)),
            (SortKey::Numeric(x, xl), SortKey::Numeric(y, yl)) => {
                numeric_key_cmp(x.as_ref(), y.as_ref()).then_with(|| xl.cmp(yl))
            }
            _ => match mode {
                SortMode::Natural => natural_cmp(a, b),
                _ => a.cmp(b),
            },
        };
        primary.then_with(|| a.cmp(b))
    }
}

/// The number part of `numeric_cmp`, from cached keys:
/// numbered before unnumbered, then exact magnitude.
fn numeric_key_cmp(x: Option<&NumberKey>, y: Option<&NumberKey>) -> Ordering {
    match (x, y) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(x), Some(y)) => cmp_number_key(x, y),
    }
}

impl Document {
    /// Line span shared with the other line commands:
    /// selected lines or whole document, phantom trailing
    /// line excluded. (Mirrors `transforms.rs`.)
    fn sort_line_span(&self) -> (usize, usize) {
        let (first, last) = if self.has_selection() {
            self.command_line_span()
        } else {
            (0, self.line_count() - 1)
        };
        let last = if last > first && self.line_text(last).is_empty() && self.text.ends_with('\n') {
            last - 1
        } else {
            last
        };
        (first, last)
    }

    /// Sort the selected lines (or whole document) under
    /// `mode`; `unique` also drops exact duplicate lines
    /// after sorting. One undo step; `false` when nothing
    /// changed (already sorted / single line).
    pub fn sort_lines_mode(&mut self, mode: SortMode, descending: bool, unique: bool) -> bool {
        let (first, last) = self.sort_line_span();
        if last <= first && !unique {
            return false;
        }
        let lines: Vec<String> = self.line_span_texts(first, last);
        // Decorate with each line's key computed once.
        // compare_lines inside the comparator recomputed
        // lowercase / first-number / char-count keys (with
        // allocations) on every one of O(n log n) comparisons.
        let mut decorated: Vec<(SortKey, String)> = lines
            .into_iter()
            .map(|l| (SortKey::new(&l, mode), l))
            .collect();
        decorated.sort_by(|(ka, a), (kb, b)| {
            let ord = ka.cmp_key(kb, a, b, mode);
            if descending {
                ord.reverse()
            } else {
                ord
            }
        });
        let mut lines: Vec<String> = decorated.into_iter().map(|(_, l)| l).collect();
        if unique {
            lines.dedup();
        }
        self.replace_lines(first, last, lines)
    }

    /// Sort by the `field`-th (0-based) `delimiter`-separated
    /// field of each line under `mode` — the CSV/TSV/log
    /// case. Lines missing that field sort last (ascending)
    /// rather than as empty strings, so short rows stay
    /// visibly grouped at the end; the whole line breaks
    /// field ties. One undo step, honest `false` no-op.
    pub fn sort_lines_by_field(
        &mut self,
        delimiter: char,
        field: usize,
        mode: SortMode,
        descending: bool,
    ) -> bool {
        let (first, last) = self.sort_line_span();
        if last <= first {
            return false;
        }
        // Field key extracted once per line, not per comparison.
        let mut decorated: Vec<(Option<(SortKey, String)>, SortKey, String)> = self
            .line_span_texts(first, last)
            .into_iter()
            .map(|line| {
                let field_key = line
                    .split(delimiter)
                    .nth(field)
                    .map(|f| f.trim().to_string())
                    .map(|f| (SortKey::new(&f, mode), f));
                let line_key = SortKey::new(&line, mode);
                (field_key, line_key, line)
            })
            .collect();
        decorated.sort_by(|(fa, ka, a), (fb, kb, b)| {
            let ord = match (fa, fb) {
                (None, None) => ka.cmp_key(kb, a, b, mode),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some((fka, fa_text)), Some((fkb, fb_text))) => fka
                    .cmp_key(fkb, fa_text, fb_text, mode)
                    .then_with(|| ka.cmp_key(kb, a, b, mode)),
            };
            if descending {
                ord.reverse()
            } else {
                ord
            }
        });
        let lines: Vec<String> = decorated.into_iter().map(|(_, _, l)| l).collect();
        self.replace_lines(first, last, lines)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> Document {
        Document::from_path(std::path::PathBuf::from("/tmp/sort.txt"), text.to_string())
    }

    #[test]
    fn natural_orders_embedded_numbers() {
        let mut d = doc("file10\nfile2\nfile1\nFile20\n");
        assert!(d.sort_lines_mode(SortMode::Natural, false, false));
        assert_eq!(d.text, "file1\nfile2\nfile10\nFile20\n");
        assert_eq!(natural_cmp("a01", "a1"), Ordering::Greater);
        assert_eq!(natural_cmp("x9y", "x10y"), Ordering::Less);
        // Absurdly long digit runs cannot overflow.
        let big_a = format!("n{}", "9".repeat(500));
        let big_b = format!("n1{}", "0".repeat(500));
        assert_eq!(natural_cmp(&big_a, &big_b), Ordering::Less);
    }

    #[test]
    fn numeric_uses_first_number_exactly() {
        let mut d = doc("temp 3.5\ntemp -2\ntemp 10\nno number\ntemp 3.25\n");
        assert!(d.sort_lines_mode(SortMode::Numeric, false, false));
        assert_eq!(d.text, "temp -2\ntemp 3.25\ntemp 3.5\ntemp 10\nno number\n");
        // Beyond f64 integer precision, still exact.
        assert_eq!(
            compare_lines(
                "x 99999999999999999999",
                "x 100000000000000000000",
                SortMode::Numeric
            ),
            Ordering::Less
        );
        assert_eq!(
            compare_lines("a -0", "b 0", SortMode::Numeric),
            Ordering::Less // tie broken by text: a < b
        );
        // Hyphenated words do not fake a negative number.
        assert_eq!(
            compare_lines("well-known 5", "plain 3", SortMode::Numeric),
            Ordering::Greater
        );
    }

    #[test]
    fn length_and_case_modes() {
        let mut d = doc("ccc\nb\naa\n");
        assert!(d.sort_lines_mode(SortMode::Length, false, false));
        assert_eq!(d.text, "b\naa\nccc\n");
        let mut d2 = doc("banana\nApple\ncherry\n");
        assert!(d2.sort_lines_mode(SortMode::CaseSensitive, false, false));
        assert_eq!(d2.text, "Apple\nbanana\ncherry\n");
        let mut d3 = doc("banana\nApple\ncherry\n");
        assert!(d3.sort_lines_mode(SortMode::CaseInsensitive, true, false));
        assert_eq!(d3.text, "cherry\nbanana\nApple\n");
    }

    #[test]
    fn unique_dedupes_after_sorting_one_undo() {
        let mut d = doc("b\na\nb\na\na\n");
        assert!(d.sort_lines_mode(SortMode::Natural, false, true));
        assert_eq!(d.text, "a\nb\n");
        assert!(d.undo());
        assert_eq!(d.text, "b\na\nb\na\na\n");
        // Already sorted + unique with no dupes: honest no-op.
        let mut d2 = doc("a\nb\n");
        assert!(!d2.sort_lines_mode(SortMode::Natural, false, true));
        assert!(!d2.dirty);
    }

    #[test]
    fn field_sort_missing_field_last() {
        let mut d = doc("ann,30\nbob,5\nshort\ncid,12\n");
        assert!(d.sort_lines_by_field(',', 1, SortMode::Numeric, false));
        assert_eq!(d.text, "bob,5\ncid,12\nann,30\nshort\n");
        let mut d2 = doc("x\tpear\ny\tapple\n");
        assert!(d2.sort_lines_by_field('\t', 1, SortMode::CaseInsensitive, false));
        assert_eq!(d2.text, "y\tapple\nx\tpear\n");
    }

    #[test]
    fn selection_scope_and_trailing_newline() {
        let mut d = doc("z\nb\na\n");
        // Select lines 2-3 only ("b\na\n" region).
        d.anchor = 2;
        d.cursor = 6;
        assert!(d.sort_lines_mode(SortMode::Natural, false, false));
        assert_eq!(d.text, "z\na\nb\n");
        // Single line / empty: no-op, not dirty.
        let mut d2 = doc("only\n");
        assert!(!d2.sort_lines_mode(SortMode::Natural, false, false));
        assert!(!d2.dirty);
        let mut d3 = doc("");
        assert!(!d3.sort_lines_mode(SortMode::Natural, false, true));
    }

    #[test]
    fn mode_names_round_trip() {
        for m in [
            SortMode::CaseInsensitive,
            SortMode::CaseSensitive,
            SortMode::Natural,
            SortMode::Numeric,
            SortMode::Length,
        ] {
            assert_eq!(SortMode::from_name(m.name()), Some(m));
        }
        assert_eq!(SortMode::from_name("bogus"), None);
    }

    #[test]
    fn hostile_lines_do_not_panic() {
        let mut d = doc("\u{202e}9\n🎉2\n\0\n-999999999999999999999.5\n");
        for m in [
            SortMode::Natural,
            SortMode::Numeric,
            SortMode::Length,
            SortMode::CaseSensitive,
        ] {
            let mut d2 = doc(&d.text.clone());
            let _ = d2.sort_lines_mode(m, false, true);
            let _ = d2.sort_lines_by_field(',', usize::MAX, m, true);
        }
        let _ = &mut d;
    }
    #[test]
    fn proof7_numeric_bare_fraction() {
        assert_eq!(compare_lines(".5", "1", SortMode::Numeric), Ordering::Less);
        assert_eq!(
            compare_lines(".5", "0.6", SortMode::Numeric),
            Ordering::Less
        );
        assert_eq!(
            compare_lines("x .25", "x 0.5", SortMode::Numeric),
            Ordering::Less
        );
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_numeric_exponent_not_ignored() {
        // 1e3 == 1000 > 999; keying on the mantissa alone sorted it as 1.
        assert_eq!(
            compare_lines("x 1e3", "x 999", SortMode::Numeric),
            Ordering::Greater
        );
        assert_eq!(
            compare_lines("x 1.5e-2", "x 0.02", SortMode::Numeric),
            Ordering::Less
        );
        assert_eq!(
            compare_lines("x 12e2", "x 1.2e3", SortMode::Numeric),
            Ordering::Greater
        ); // equal value, text tiebreak ('2' > '.')
        assert_eq!(
            compare_lines("x -2e3", "x -1999", SortMode::Numeric),
            Ordering::Less
        );
        // A trailing 'e' with no exponent digits is not part of the number.
        assert_eq!(
            compare_lines("x 5e", "x 6", SortMode::Numeric),
            Ordering::Less
        );
        // Absurd exponents must not overflow or allocate proportionally.
        assert_eq!(
            compare_lines(
                "x 1e99999999999999999999",
                "x 2e99999999999999999999",
                SortMode::Numeric
            ),
            Ordering::Less
        );
        assert_eq!(
            compare_lines("x 1e-99999999999999999999", "x 0", SortMode::Numeric),
            Ordering::Greater
        );
    }
}

#[cfg(test)]
mod proof13_tests {
    use super::*;
    #[test]
    fn proof13_numeric_huge_exponents_not_saturated() {
        assert_eq!(
            compare_lines("x 1e2000000000000", "x 1e10000000000000", SortMode::Numeric),
            Ordering::Less
        );
        assert_eq!(
            compare_lines(
                "x 1e-2000000000000",
                "x 1e-10000000000000",
                SortMode::Numeric
            ),
            Ordering::Greater
        );
    }
}
