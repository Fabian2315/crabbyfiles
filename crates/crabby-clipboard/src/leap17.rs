//! Leap-17 depth: numeric-series statistics extracted from
//! prose, scholarly/software identifier inventory with
//! checksum validation (DOI, ISBN, ISSN, ORCID, SemVer,
//! masked UUID), network-address inventory (IPv4/IPv6/CIDR/
//! MAC with scope classification and subnet maths, host
//! parts masked), geographic-coordinate extraction with
//! bounding box / centroid / haversine path maths
//! (coordinates rounded before reporting), a dotenv/config
//! lint that reports keys and shapes only -- never values --
//! and a report-only SQL snippet inventory/lint (statement
//! kinds, tables, placeholders, destructive-shape findings;
//! string literals are counted, never reported).
//!
//! None of this duplicates earlier leaps: value conversion
//! (Leap-9) parses one quantity and grid profiling (Leap-9)
//! profiles columns of an already-parsed table, neither
//! extracts a numeric series from prose and summarises its
//! distribution, outliers and trend; link inventory
//! (Leap-16) canonicalises URLs, it does not validate
//! identifier checksums; no earlier module inventories
//! network addresses or geographic coordinates (the vault,
//! Leap-8, redacts personal/credential spans, it does not
//! classify address scope or compute subnet/host maths, and
//! date agendas, Leap-16, extract times, not places);
//! structured conversion (Leap-13) converts INI/JSON/YAML/
//! TOML values, it does not lint dotenv shape while refusing
//! to surface values; and the shell lint (Leap-16) parses
//! shell grammar, not SQL statements.
//!
//! Privacy stance, matching Leap-15/16 and stricter where a
//! subsystem could leak by design: effective-sensitive
//! entries (stored flag OR re-detection from the text, see
//! [`Entry::is_sensitive`]) are excluded from every history
//! scan *before* any scanning, tokenising or counting, and
//! no report carries a withheld count, so a caller cannot
//! learn how many sensitive entries exist. Per-entry entry
//! points refuse sensitive entries, and text handed in
//! directly is refused when it looks sensitive
//! (anti-laundering). Beyond that gate: UUIDs are reported
//! only as version/variant shape, network host parts and
//! MAC device parts are masked, geographic coordinates are
//! rounded to two decimals (~1 km) before they can appear
//! in a report, dotenv values are never stored in a report
//! (only a length bucket) and a secret-shaped key carrying
//! a non-placeholder value refuses the whole input even
//! when the generic detector would pass it, and SQL string
//! literals are counted but never quoted. Every extracted
//! label that could appear in a report is re-checked with
//! [`looks_sensitive`] and dropped if it trips. Nothing
//! here executes, fetches, resolves or mutates anything.
//!
//! Hostile-input hardening: every scan is capped (entries,
//! bytes, tokens, items listed, and products such as
//! histogram buckets), oversize direct text is refused
//! rather than truncated, all arithmetic is checked or
//! saturating, ratios and statistics are clamped to finite
//! ranges, magnitudes that could overflow statistics are
//! counted and excluded, parsing is char-based (never byte
//! slicing at non-ASCII boundaries), there are no pairwise
//! quadratic scans (sorting and single passes only), and
//! `i64` extremes in timestamps are never subtracted.

use crate::model::{looks_sensitive, Entry, History};
use std::collections::HashMap;

/// Entries considered by one Leap-17 history scan. Newest
/// entries win, as stored.
pub const MAX_LEAP17_ENTRIES: usize = 5_000;
/// Bytes of one entry / text input scanned. Oversize direct
/// text is refused, not cut, so a caller never mistakes a
/// partial scan for a whole one.
pub const MAX_LEAP17_SCAN_BYTES: usize = 64 * 1024;
/// Items listed in any one report. Totals are reported
/// separately from the capped lists where it matters.
pub const MAX_LEAP17_LISTED: usize = 256;
/// Numbers retained from one numeric-series scan.
pub const MAX_SERIES_NUMBERS: usize = 4_096;
/// Histogram buckets in one numeric report.
pub const MAX_HISTOGRAM_BUCKETS: usize = 32;
/// Tokens examined by identifier / network scans.
pub const MAX_LEAP17_TOKENS: usize = 8_192;
/// Geographic points retained from one scan.
pub const MAX_GEO_POINTS: usize = 1_024;
/// Lines examined by one dotenv lint.
pub const MAX_ENV_LINES: usize = 4_096;
/// SQL statements / tokens retained by one SQL scan.
pub const MAX_SQL_STATEMENTS: usize = 256;
pub const MAX_SQL_TOKENS: usize = 8_192;
/// Largest magnitude admitted to numeric statistics.
/// Beyond this a value is counted as out of range and
/// excluded, so sums, squares and slopes stay finite.
pub const MAX_SERIES_MAGNITUDE: f64 = 1.0e15;

/// Non-sensitive entries of `history`, newest first as
/// stored, capped. The single gate every history subsystem
/// below passes through: sensitive entries are dropped here,
/// before any of their text is touched by Leap-17 code.
fn visible_entries(history: &History) -> Vec<&Entry> {
    // Bounded gate (Leap-18 pattern): examined-entry cap,
    // O(1) flag skip, oversize skip before detection, and
    // sensitivity/parse byte budgets charged before the
    // detector runs. Filtering first and capping after
    // would scan an unbounded history.
    const MAX_EXAMINED: usize = 8_192;
    const MAX_SENSITIVITY_BYTES: usize = 4 << 20;
    const MAX_PARSE_BYTES: usize = 4 << 20;
    let mut out: Vec<&Entry> = Vec::new();
    let mut sensitivity_bytes = 0usize;
    let mut parse_bytes = 0usize;
    for entry in history.entries.iter().take(MAX_EXAMINED) {
        if out.len() >= MAX_LEAP17_ENTRIES {
            break;
        }
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > MAX_LEAP17_SCAN_BYTES {
            continue;
        }
        if sensitivity_bytes.saturating_add(entry.text.len()) > MAX_SENSITIVITY_BYTES
            || parse_bytes.saturating_add(entry.text.len()) > MAX_PARSE_BYTES
        {
            continue;
        }
        sensitivity_bytes += entry.text.len();
        if entry.is_sensitive() {
            continue;
        }
        parse_bytes += entry.text.len();
        out.push(entry);
    }
    out
}

/// Gate for text handed in directly: bounded and not
/// sensitive-looking. The refusal message is identical for
/// every sensitive shape, so it is not an oracle.
fn check_text(text: &str) -> Result<(), String> {
    if text.len() > MAX_LEAP17_SCAN_BYTES {
        return Err(format!(
            "input exceeds {MAX_LEAP17_SCAN_BYTES} byte scan cap"
        ));
    }
    if looks_sensitive(text) {
        return Err("sensitive-looking input is refused".into());
    }
    Ok(())
}

/// Gate for a single entry.
fn check_entry(entry: &Entry) -> Result<(), String> {
    if entry.sensitive {
        return Err("sensitive entries are refused".into());
    }
    if entry.text.len() > MAX_LEAP17_SCAN_BYTES {
        return Err(format!(
            "entry exceeds {MAX_LEAP17_SCAN_BYTES} byte scan cap"
        ));
    }
    // Detector last, after the O(1) flag and length gates.
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    Ok(())
}

fn check_limit(limit: usize) -> Result<(), String> {
    if limit == 0 || limit > MAX_LEAP17_LISTED {
        return Err(format!("limit must be 1..={MAX_LEAP17_LISTED}"));
    }
    Ok(())
}

/// Map non-finite to 0 and clamp to a generous finite range
/// so no report field can carry NaN/infinity.
fn finite(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(-1.0e18, 1.0e18)
    } else {
        0.0
    }
}

fn clamp_ratio(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Round to two decimals, normalising -0.0 to 0.0.
fn round2(value: f64) -> f64 {
    let r = (finite(value) * 100.0).round() / 100.0;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

/// First `max_chars` chars of `s`, char-boundary safe.
fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    s.chars().take(max_chars).collect()
}

/// Whitespace/punctuation tokenisation shared by the
/// identifier and network scans. Delimiters are characters
/// that cannot appear inside any shape those scans accept;
/// internal `- . / : _ +` survive. Capped token count and
/// per-token length so hostile input cannot inflate work.
fn shape_tokens(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut cur_chars = 0usize;
    for c in text.chars() {
        let keep = c.is_ascii_alphanumeric()
            || matches!(c, '-' | '.' | '/' | ':' | '_' | '+' | '%' | '@' | '~');
        if keep {
            if cur_chars < 256 {
                cur.push(c);
                cur_chars += 1;
            }
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
            cur_chars = 0;
            if out.len() >= MAX_LEAP17_TOKENS {
                return out;
            }
        }
    }
    if !cur.is_empty() && out.len() < MAX_LEAP17_TOKENS {
        out.push(cur);
    }
    out
}

/// Trim sentence punctuation clinging to a token. Only ASCII
/// punctuation is trimmed, byte-index safe by construction
/// (trimmed chars are one byte each and `trim_matches` is
/// char based).
fn trim_token(token: &str) -> &str {
    let mut t = token.trim_matches(|c| matches!(c, '.' | ',' | ';' | '!' | '?' | '\'' | '"'));
    // A single sentence colon clinging to a token is trimmed,
    // but `::` compression (IPv6) is part of the address.
    if t.ends_with(':') && !t.ends_with("::") {
        t = &t[..t.len() - 1];
    }
    if t.starts_with(':') && !t.starts_with("::") {
        t = &t[1..];
    }
    t
}

/// Safety check for structured labels this module generates
/// or validates into a restricted charset (masked UUIDs,
/// SemVer, table names, env keys). The generic detector's
/// long-single-token heuristic false-positives on exactly
/// these shapes, so a label is refused only when it still
/// looks sensitive with its separators spaced out, or when
/// it carries a known credential prefix. Free-form labels
/// (DOIs) keep the strict generic check.
fn structured_label_safe(label: &str) -> bool {
    if label.is_empty() || label.len() > 128 {
        return false;
    }
    if !label
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '*' | ':' | '/'))
    {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "sk_live_",
        "rk_live_",
        "AKIA",
        "xoxb-",
        "xoxp-",
        "AIza",
        "glpat-",
        "npm_",
        "pypi-",
        "shpat_",
        "lin_api_",
        "ntn_",
        "xapp-",
        "hvs.",
        "dop_v1_",
        "ya29.",
        "SG.",
        "AGE-SECRET-KEY-1",
    ];
    if PREFIXES.iter().any(|prefix| label.contains(prefix)) {
        return false;
    }
    if !looks_sensitive(label) {
        return true;
    }
    let spaced: String = label
        .chars()
        .map(|c| {
            if matches!(c, '-' | '_' | '.' | '+') {
                ' '
            } else {
                c
            }
        })
        .collect();
    !looks_sensitive(&spaced)
}

// =====================================================================
// 1. Numeric-series extraction and statistics
// =====================================================================

/// Shape of a numeric series taken in extraction order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonotonicKind {
    /// Fewer than two values.
    TooShort,
    StrictlyIncreasing,
    NonDecreasing,
    StrictlyDecreasing,
    NonIncreasing,
    Constant,
    Mixed,
}

impl MonotonicKind {
    pub fn label(self) -> &'static str {
        match self {
            MonotonicKind::TooShort => "too-short",
            MonotonicKind::StrictlyIncreasing => "strictly-increasing",
            MonotonicKind::NonDecreasing => "non-decreasing",
            MonotonicKind::StrictlyDecreasing => "strictly-decreasing",
            MonotonicKind::NonIncreasing => "non-increasing",
            MonotonicKind::Constant => "constant",
            MonotonicKind::Mixed => "mixed",
        }
    }
}

/// One histogram bucket over `[lo, hi)`; the final bucket
/// also includes `hi`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HistogramBucket {
    pub lo: f64,
    pub hi: f64,
    pub count: usize,
}

/// Distribution summary of the numbers found in one text.
/// Values themselves are summarised, not listed, except for
/// capped Tukey outliers.
#[derive(Clone, Debug, PartialEq)]
pub struct NumericReport {
    /// Values admitted to the statistics (capped).
    pub count: usize,
    /// Number-shaped tokens seen, including excluded ones.
    pub candidates: usize,
    /// Candidates excluded for exceeding the magnitude cap
    /// or failing to parse as a finite value.
    pub out_of_range: usize,
    /// True when more admissible values existed than the
    /// retention cap; statistics cover the retained prefix.
    pub truncated: bool,
    pub integers: usize,
    pub decimals: usize,
    pub percents: usize,
    pub negatives: usize,
    pub zeros: usize,
    pub min: f64,
    pub max: f64,
    pub sum: f64,
    pub mean: f64,
    pub median: f64,
    pub q1: f64,
    pub q3: f64,
    pub iqr: f64,
    /// Population variance / standard deviation.
    pub variance: f64,
    pub stddev: f64,
    /// Tukey outliers (outside 1.5*IQR fences), capped.
    pub outliers: Vec<f64>,
    pub outlier_count: usize,
    pub histogram: Vec<HistogramBucket>,
    /// Least-squares trend of value against extraction index.
    pub trend_slope: f64,
    pub trend_intercept: f64,
    /// Coefficient of determination, clamped to [0, 1].
    pub trend_r2: f64,
    pub first: f64,
    pub last: f64,
    pub delta: f64,
    pub monotonic: MonotonicKind,
}

impl NumericReport {
    fn empty(candidates: usize, out_of_range: usize) -> Self {
        NumericReport {
            count: 0,
            candidates,
            out_of_range,
            truncated: false,
            integers: 0,
            decimals: 0,
            percents: 0,
            negatives: 0,
            zeros: 0,
            min: 0.0,
            max: 0.0,
            sum: 0.0,
            mean: 0.0,
            median: 0.0,
            q1: 0.0,
            q3: 0.0,
            iqr: 0.0,
            variance: 0.0,
            stddev: 0.0,
            outliers: Vec::new(),
            outlier_count: 0,
            histogram: Vec::new(),
            trend_slope: 0.0,
            trend_intercept: 0.0,
            trend_r2: 0.0,
            first: 0.0,
            last: 0.0,
            delta: 0.0,
            monotonic: MonotonicKind::TooShort,
        }
    }
}

struct ExtractedNumber {
    value: f64,
    is_integer: bool,
    is_percent: bool,
}

/// Scan `text` for standalone numbers. A number glued to a
/// letter on either side (`abc123`, `123abc`, `0x1F`),
/// a dotted quad / version shape (`1.2.3`, `10.0.0.1`) and
/// date-like hyphen chains are not series values; thousands
/// separators (`,` or `_` between digits), a decimal point,
/// an exponent and a trailing `%` are accepted. Single
/// linear pass over chars; no backtracking.
fn extract_numbers(text: &str) -> (Vec<ExtractedNumber>, usize, usize, bool) {
    let chars: Vec<char> = text.chars().take(MAX_LEAP17_SCAN_BYTES).collect();
    let mut values: Vec<ExtractedNumber> = Vec::new();
    let mut candidates = 0usize;
    let mut out_of_range = 0usize;
    let mut truncated = false;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let prev_ok = i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '.');
        let starts = prev_ok
            && (c.is_ascii_digit()
                || ((c == '-' || c == '+')
                    && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit())));
        if !starts {
            i += 1;
            continue;
        }
        // Consume the maximal number-shaped run.
        let start = i;
        if c == '-' || c == '+' {
            i += 1;
        }
        let mut dots = 0usize;
        let mut digits = 0usize;
        let mut seen_exp = false;
        while i < chars.len() {
            let ch = chars[i];
            if ch.is_ascii_digit() {
                digits += 1;
                i += 1;
            } else if (ch == ',' || ch == '_')
                && digits > 0
                && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit())
            {
                i += 1;
            } else if ch == '.' && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit()) {
                dots += 1;
                i += 1;
            } else if (ch == 'e' || ch == 'E')
                && !seen_exp
                && digits > 0
                && (chars.get(i + 1).is_some_and(|n| n.is_ascii_digit())
                    || (matches!(chars.get(i + 1), Some('-' | '+'))
                        && chars.get(i + 2).is_some_and(|n| n.is_ascii_digit())))
            {
                seen_exp = true;
                i += 1;
                if matches!(chars.get(i), Some('-' | '+')) {
                    i += 1;
                }
            } else {
                break;
            }
            if i - start > 80 {
                break;
            }
        }
        let mut is_percent = false;
        if chars.get(i) == Some(&'%') {
            is_percent = true;
            i += 1;
        }
        // Glued to a letter/underscore/dot afterwards, or a
        // multi-dot shape: not a standalone series value.
        let glued_after = chars.get(i).is_some_and(|n| n.is_alphabetic() || *n == '_');
        if digits == 0 || dots > 1 || glued_after {
            continue;
        }
        candidates = candidates.saturating_add(1);
        let raw: String = chars[start..i]
            .iter()
            .filter(|ch| !matches!(ch, ',' | '_' | '%'))
            .collect();
        match raw.parse::<f64>() {
            Ok(v) if v.is_finite() && v.abs() <= MAX_SERIES_MAGNITUDE => {
                if values.len() >= MAX_SERIES_NUMBERS {
                    truncated = true;
                } else {
                    values.push(ExtractedNumber {
                        value: v,
                        is_integer: dots == 0 && !seen_exp,
                        is_percent,
                    });
                }
            }
            _ => out_of_range = out_of_range.saturating_add(1),
        }
    }
    (values, candidates, out_of_range, truncated)
}

/// Linear-interpolation percentile over sorted values.
/// `p` is clamped to [0, 1]; indices are checked.
fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return finite(sorted[0]);
    }
    let rank = clamp_ratio(p) * (sorted.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = lo.saturating_add(1).min(sorted.len() - 1);
    let frac = rank - lo as f64;
    finite(sorted[lo] + (sorted[hi] - sorted[lo]) * frac)
}

fn monotonic_kind(values: &[f64]) -> MonotonicKind {
    if values.len() < 2 {
        return MonotonicKind::TooShort;
    }
    let mut inc = true;
    let mut dec = true;
    let mut strict_inc = true;
    let mut strict_dec = true;
    for pair in values.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if b < a {
            inc = false;
            strict_inc = false;
        } else if b > a {
            dec = false;
            strict_dec = false;
        } else {
            strict_inc = false;
            strict_dec = false;
        }
    }
    match (inc, dec, strict_inc, strict_dec) {
        (true, true, _, _) => MonotonicKind::Constant,
        (true, false, true, _) => MonotonicKind::StrictlyIncreasing,
        (true, false, false, _) => MonotonicKind::NonDecreasing,
        (false, true, _, true) => MonotonicKind::StrictlyDecreasing,
        (false, true, _, false) => MonotonicKind::NonIncreasing,
        _ => MonotonicKind::Mixed,
    }
}

/// Numeric-series report for direct text. `buckets`
/// must be within `1..=MAX_HISTOGRAM_BUCKETS`; an
/// out-of-range count is refused, not clamped.
pub fn numeric_report_text(text: &str, buckets: usize) -> Result<NumericReport, String> {
    if buckets == 0 || buckets > MAX_HISTOGRAM_BUCKETS {
        return Err("histogram buckets must be within 1..=32".into());
    }
    check_text(text)?;
    let (extracted, candidates, out_of_range, truncated) = extract_numbers(text);
    if extracted.is_empty() {
        return Ok(NumericReport::empty(candidates, out_of_range));
    }
    let values: Vec<f64> = extracted.iter().map(|e| e.value).collect();
    let count = values.len();
    let mut sorted = values.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let min = sorted[0];
    let max = sorted[count - 1];
    // Magnitudes and count are capped, so these sums are
    // finite by construction; `finite` is belt and braces.
    let sum: f64 = values.iter().sum();
    let mean = sum / count as f64;
    let variance: f64 = values.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / count as f64;
    let q1 = percentile(&sorted, 0.25);
    let median = percentile(&sorted, 0.5);
    let q3 = percentile(&sorted, 0.75);
    let iqr = finite(q3 - q1);
    let (lo_fence, hi_fence) = (q1 - 1.5 * iqr, q3 + 1.5 * iqr);
    let mut outliers: Vec<f64> = Vec::new();
    let mut outlier_count = 0usize;
    if iqr > 0.0 {
        for v in &sorted {
            if *v < lo_fence || *v > hi_fence {
                outlier_count = outlier_count.saturating_add(1);
                if outliers.len() < 32 {
                    outliers.push(finite(*v));
                }
            }
        }
    }
    // Histogram: product of buckets and values is bounded
    // by both caps; assignment is one pass.
    let bucket_count = buckets;
    let mut histogram: Vec<HistogramBucket> = Vec::new();
    if (max - min).abs() < f64::EPSILON {
        histogram.push(HistogramBucket {
            lo: finite(min),
            hi: finite(max),
            count,
        });
    } else {
        let width = (max - min) / bucket_count as f64;
        let mut counts = vec![0usize; bucket_count];
        for v in &values {
            let idx = (((v - min) / width).floor() as usize).min(bucket_count - 1);
            counts[idx] = counts[idx].saturating_add(1);
        }
        for (idx, c) in counts.into_iter().enumerate() {
            histogram.push(HistogramBucket {
                lo: finite(min + width * idx as f64),
                hi: finite(min + width * (idx + 1) as f64),
                count: c,
            });
        }
    }
    // Least-squares trend against extraction index.
    let (mut slope, mut intercept, mut r2) = (0.0, mean, 0.0);
    if count >= 2 {
        let n = count as f64;
        let mean_x = (count - 1) as f64 / 2.0;
        let mut sxy = 0.0;
        let mut sxx = 0.0;
        let mut syy = 0.0;
        for (idx, v) in values.iter().enumerate() {
            let dx = idx as f64 - mean_x;
            let dy = v - mean;
            sxy += dx * dy;
            sxx += dx * dx;
            syy += dy * dy;
        }
        if sxx > 0.0 {
            slope = sxy / sxx;
            intercept = mean - slope * mean_x;
            if syy > 0.0 {
                r2 = clamp_ratio((sxy * sxy) / (sxx * syy));
            }
            let _ = n;
        }
    }
    Ok(NumericReport {
        count,
        candidates,
        out_of_range,
        truncated,
        integers: extracted.iter().filter(|e| e.is_integer).count(),
        decimals: extracted.iter().filter(|e| !e.is_integer).count(),
        percents: extracted.iter().filter(|e| e.is_percent).count(),
        negatives: values.iter().filter(|v| **v < 0.0).count(),
        zeros: values.iter().filter(|v| **v == 0.0).count(),
        min: finite(min),
        max: finite(max),
        sum: finite(sum),
        mean: finite(mean),
        median,
        q1,
        q3,
        iqr,
        variance: finite(variance),
        stddev: finite(variance.max(0.0).sqrt()),
        outliers,
        outlier_count,
        histogram,
        trend_slope: finite(slope),
        trend_intercept: finite(intercept),
        trend_r2: r2,
        first: finite(values[0]),
        last: finite(values[count - 1]),
        delta: finite(values[count - 1] - values[0]),
        monotonic: monotonic_kind(&values),
    })
}

/// Numeric-series report for one entry; sensitive refused.
pub fn numeric_report_entry(entry: &Entry, buckets: usize) -> Result<NumericReport, String> {
    check_entry(entry)?;
    numeric_report_text(&entry.text, buckets)
}

/// One history entry carrying numbers (summary only).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NumericHit {
    pub id: u64,
    pub count: usize,
    pub mean: f64,
    pub min: f64,
    pub max: f64,
}

/// Numeric census over non-sensitive history.
#[derive(Clone, Debug, PartialEq)]
pub struct NumericCensus {
    pub scanned: usize,
    pub with_numbers: usize,
    pub total_numbers: usize,
    pub hits: Vec<NumericHit>,
}

pub fn numeric_census_history(history: &History, limit: usize) -> Result<NumericCensus, String> {
    check_limit(limit)?;
    let entries = visible_entries(history);
    let mut census = NumericCensus {
        scanned: entries.len(),
        with_numbers: 0,
        total_numbers: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        if entry.text.len() > MAX_LEAP17_SCAN_BYTES {
            continue;
        }
        if let Ok(report) = numeric_report_text(&entry.text, 8) {
            if report.count > 0 {
                census.with_numbers = census.with_numbers.saturating_add(1);
                census.total_numbers = census.total_numbers.saturating_add(report.count);
                if census.hits.len() < limit {
                    census.hits.push(NumericHit {
                        id: entry.id,
                        count: report.count,
                        mean: report.mean,
                        min: report.min,
                        max: report.max,
                    });
                }
            }
        }
    }
    Ok(census)
}

/// Short human summary lines for a numeric report.
pub fn numeric_summary_lines(report: &NumericReport) -> Vec<String> {
    if report.count == 0 {
        return vec!["no numeric series found".to_string()];
    }
    vec![
        format!(
            "{} numbers: min {:.4}, median {:.4}, mean {:.4}, max {:.4}",
            report.count, report.min, report.median, report.mean, report.max
        ),
        format!(
            "trend slope {:.4}/step (r2 {:.2}), {}, {} outlier(s)",
            report.trend_slope,
            report.trend_r2,
            report.monotonic.label(),
            report.outlier_count
        ),
    ]
}

/// Short human summary lines for an identifier report.
/// Counts and kinds only: identifier values (even masked
/// ones) never appear in a summary line.
pub fn identifier_summary_lines(report: &IdentifierReport) -> Vec<String> {
    if report.total_found == 0 {
        return vec!["no identifiers found".to_string()];
    }
    let kinds = report
        .by_kind
        .iter()
        .map(|(kind, count)| format!("{} x{count}", kind.label()))
        .collect::<Vec<_>>()
        .join(", ");
    vec![
        format!(
            "{} identifier(s), {} distinct, {} invalid checksum",
            report.total_found, report.unique, report.invalid_checksum
        ),
        format!("kinds: {kinds}"),
    ]
}

/// Short human summary lines for a network report. Counts
/// and scopes only; masked addresses stay in the typed
/// report, not in summary text.
pub fn network_summary_lines(report: &NetworkReport) -> Vec<String> {
    if report.total_found == 0 {
        return vec!["no network addresses found".to_string()];
    }
    vec![format!(
        "{} address(es), {} distinct, {} local-scope, {} invalid candidate(s)",
        report.total_found, report.unique, report.local_count, report.invalid_candidates
    )]
}

/// Short human summary lines for a geo report. Aggregate
/// shape only: no coordinates, not even rounded ones.
pub fn geo_summary_lines(report: &GeoReport) -> Vec<String> {
    if report.total_points == 0 {
        return vec!["no coordinates found".to_string()];
    }
    vec![
        format!(
            "{} point(s): {} northern, {} southern, {} eastern, {} western",
            report.total_points, report.northern, report.southern, report.eastern, report.western
        ),
        format!(
            "path {:.1} km, span {:.1} km{}",
            report.path_length_km,
            report.span_km,
            if report.crosses_antimeridian {
                ", crosses antimeridian"
            } else {
                ""
            }
        ),
    ]
}

/// Short human summary lines for an env lint report.
/// Counts and issue kinds only: key names never appear.
pub fn env_summary_lines(report: &EnvReport) -> Vec<String> {
    if report.assignments == 0 {
        return vec!["no env assignments found".to_string()];
    }
    let mut lines = vec![format!(
        "{} assignment(s) over {} line(s), {} duplicate key(s), {} malformed line(s)",
        report.assignments,
        report.lines,
        report.duplicate_keys.len(),
        report.malformed_lines
    )];
    if !report.issue_counts.is_empty() {
        let issues = report
            .issue_counts
            .iter()
            .map(|(kind, count)| format!("{} x{count}", kind.label()))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("issues: {issues}"));
    }
    lines
}

/// Short human summary lines for a SQL report. Counts and
/// statement kinds only: table names never appear.
pub fn sql_summary_lines(report: &SqlReport) -> Vec<String> {
    if report.total_statements == 0 {
        return vec!["no SQL statements found".to_string()];
    }
    let mut kinds: Vec<(SqlStatementKind, usize)> = Vec::new();
    for statement in &report.statements {
        match kinds.iter_mut().find(|(kind, _)| *kind == statement.kind) {
            Some((_, count)) => *count += 1,
            None => kinds.push((statement.kind, 1)),
        }
    }
    let kinds = kinds
        .iter()
        .map(|(kind, count)| format!("{} x{count}", kind.label()))
        .collect::<Vec<_>>()
        .join(", ");
    vec![
        format!(
            "{} statement(s), {} destructive-shaped",
            report.total_statements, report.destructive_statements
        ),
        format!("kinds: {kinds}"),
    ]
}

// =====================================================================
// 2. Identifier inventory with checksum validation
// =====================================================================

/// Kind of scholarly / software identifier recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentifierKind {
    Doi,
    Isbn10,
    Isbn13,
    Issn,
    Orcid,
    SemVer,
    Uuid,
}

impl IdentifierKind {
    pub fn label(self) -> &'static str {
        match self {
            IdentifierKind::Doi => "doi",
            IdentifierKind::Isbn10 => "isbn-10",
            IdentifierKind::Isbn13 => "isbn-13",
            IdentifierKind::Issn => "issn",
            IdentifierKind::Orcid => "orcid",
            IdentifierKind::SemVer => "semver",
            IdentifierKind::Uuid => "uuid",
        }
    }
}

/// One deduplicated identifier. `normalized` is the canonical
/// form for public identifiers; for UUIDs it is a masked
/// shape (`uuid-v4-variant1-********`) -- the value itself
/// is never reported, since UUIDs are often session ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identifier {
    pub kind: IdentifierKind,
    pub normalized: String,
    /// Checksum verdict where the scheme has one (ISBN,
    /// ISSN, ORCID); `None` for DOI/SemVer/UUID structure.
    pub checksum_valid: Option<bool>,
    pub occurrences: usize,
}

/// Identifier inventory of one text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentifierReport {
    /// Identifier-shaped tokens found, duplicates included.
    pub total_found: usize,
    /// Distinct identifiers (before the listing cap).
    pub unique: usize,
    /// Distinct identifiers whose checksum fails.
    pub invalid_checksum: usize,
    pub identifiers: Vec<Identifier>,
    /// Per-kind distinct counts, in first-seen order.
    pub by_kind: Vec<(IdentifierKind, usize)>,
}

/// ISBN-13 check digit (ISO 2108): weights 1,3 alternating.
/// Input may be hyphenated; anything but 13 digits with a
/// 978/979 prefix is `false` (fail closed, never panics).
pub fn isbn13_checksum_valid(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() != 13 || raw.chars().any(|c| !(c.is_ascii_digit() || c == '-')) {
        return false;
    }
    if digits[..3] != [9, 7, 8] && digits[..3] != [9, 7, 9] {
        return false;
    }
    let sum: u32 = digits[..12]
        .iter()
        .enumerate()
        .map(|(i, d)| d * if i % 2 == 0 { 1 } else { 3 })
        .sum();
    (10 - (sum % 10)) % 10 == digits[12]
}

/// ISBN-10 check digit: weighted sum mod 11, `X` for 10.
pub fn isbn10_checksum_valid(raw: &str) -> bool {
    let cleaned: Vec<char> = raw.chars().filter(|c| *c != '-').collect();
    if cleaned.len() != 10 {
        return false;
    }
    let mut sum: u32 = 0;
    for (i, c) in cleaned.iter().enumerate() {
        let value = if i == 9 && (*c == 'X' || *c == 'x') {
            10
        } else if let Some(d) = c.to_digit(10) {
            d
        } else {
            return false;
        };
        sum += value * (10 - i as u32);
    }
    sum % 11 == 0
}

/// ISSN check digit (ISO 3297): weights 8..=2, mod 11.
pub fn issn_checksum_valid(raw: &str) -> bool {
    let cleaned: Vec<char> = raw.chars().filter(|c| *c != '-').collect();
    if cleaned.len() != 8 {
        return false;
    }
    let mut sum: u32 = 0;
    for (i, c) in cleaned[..7].iter().enumerate() {
        match c.to_digit(10) {
            Some(d) => sum += d * (8 - i as u32),
            None => return false,
        }
    }
    let check = match cleaned[7] {
        'X' | 'x' => 10,
        c => match c.to_digit(10) {
            Some(d) => d,
            None => return false,
        },
    };
    (11 - (sum % 11)) % 11 == check
}

/// ORCID iD checksum (ISO 7064 MOD 11-2).
pub fn orcid_checksum_valid(raw: &str) -> bool {
    let cleaned: Vec<char> = raw.chars().filter(|c| *c != '-').collect();
    if cleaned.len() != 16 {
        return false;
    }
    let mut total: u32 = 0;
    for c in &cleaned[..15] {
        match c.to_digit(10) {
            Some(d) => total = (total + d) * 2,
            None => return false,
        }
    }
    let check = (12 - (total % 11)) % 11;
    let given = match cleaned[15] {
        'X' | 'x' => 10,
        c => match c.to_digit(10) {
            Some(d) => d,
            None => return false,
        },
    };
    check == given
}

fn is_doi(token: &str) -> Option<String> {
    let lower = token.to_ascii_lowercase();
    let body = lower
        .strip_prefix("doi:")
        .or_else(|| lower.strip_prefix("https://doi.org/"))
        .or_else(|| lower.strip_prefix("http://doi.org/"))
        .or_else(|| lower.strip_prefix("doi.org/"))
        .unwrap_or(&lower);
    let (registrant, suffix) = body.split_once('/')?;
    let code = registrant.strip_prefix("10.")?;
    if code.len() < 4
        || code.len() > 9
        || !code.bytes().all(|b| b.is_ascii_digit())
        || suffix.is_empty()
        || suffix.len() > 128
        || !suffix.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ';' | '(' | ')' | '/')
        })
    {
        return None;
    }
    Some(format!("10.{code}/{suffix}"))
}

fn is_uuid(token: &str) -> Option<String> {
    let parts: Vec<&str> = token.split('-').collect();
    let lens = [8usize, 4, 4, 4, 12];
    if parts.len() != 5
        || parts
            .iter()
            .zip(lens)
            .any(|(p, l)| p.len() != l || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    // Version nibble and variant class only; the value is
    // never reported.
    let version = parts[2].chars().next()?;
    let variant_nibble = parts[3].chars().next()?.to_digit(16)?;
    let variant = if variant_nibble & 0x8 == 0 {
        "ncs"
    } else if variant_nibble & 0xc == 0x8 {
        "rfc4122"
    } else if variant_nibble & 0xe == 0xc {
        "microsoft"
    } else {
        "future"
    };
    Some(format!(
        "uuid-v{}-{variant}-********",
        version.to_ascii_lowercase()
    ))
}

fn is_semver(token: &str) -> Option<String> {
    let body = token.strip_prefix('v').unwrap_or(token);
    if body.len() > 64 || body.is_empty() {
        return None;
    }
    let (core_pre, _build) = match body.split_once('+') {
        Some((a, b)) => {
            if b.is_empty()
                || !b.split('.').all(|p| {
                    !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                })
            {
                return None;
            }
            (a, Some(b))
        }
        None => (body, None),
    };
    let (core, pre) = match core_pre.split_once('-') {
        Some((a, b)) => (a, Some(b)),
        None => (core_pre, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    for part in &parts {
        if part.is_empty()
            || part.len() > 10
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
    }
    if let Some(pre) = pre {
        for ident in pre.split('.') {
            if ident.is_empty()
                || !ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                || (ident.len() > 1
                    && ident.starts_with('0')
                    && ident.bytes().all(|b| b.is_ascii_digit()))
            {
                return None;
            }
        }
    }
    // Build metadata does not affect precedence; it is kept
    // in the normalised form so distinct builds stay distinct.
    Some(body.to_string())
}

fn digit_groups(token: &str) -> Vec<&str> {
    token.split('-').collect()
}

/// Classify one token. `label` is the lowercased previous
/// token, letting `ISSN 1234-5678` / `ISBN ...` count even
/// when the checksum fails (that failure is the finding).
fn classify_identifier(token: &str, label: &str) -> Option<(IdentifierKind, String, Option<bool>)> {
    let token = trim_token(token);
    if token.len() < 5 || token.len() > 192 {
        return None;
    }
    if let Some(doi) = is_doi(token) {
        return Some((IdentifierKind::Doi, doi, None));
    }
    if let Some(uuid) = is_uuid(token) {
        return Some((IdentifierKind::Uuid, uuid, None));
    }
    let groups = digit_groups(token);
    // ORCID: 4-4-4-4 groups, last may end in X.
    if groups.len() == 4
        && groups.iter().all(|g| g.len() == 4)
        && groups[..3]
            .iter()
            .all(|g| g.bytes().all(|b| b.is_ascii_digit()))
        && groups[3][..3].bytes().all(|b| b.is_ascii_digit())
        && (groups[3].as_bytes()[3].is_ascii_digit()
            || matches!(groups[3].as_bytes()[3], b'X' | b'x'))
    {
        let normalized = token.to_ascii_uppercase();
        let valid = orcid_checksum_valid(token);
        return Some((IdentifierKind::Orcid, normalized, Some(valid)));
    }
    // ISBN-13: 13 digits (hyphenated or bare), 978/979.
    let bare_digits: String = token.chars().filter(|c| *c != '-').collect();
    if bare_digits.len() == 13
        && bare_digits.bytes().all(|b| b.is_ascii_digit())
        && (bare_digits.starts_with("978") || bare_digits.starts_with("979"))
        && token.chars().all(|c| c.is_ascii_digit() || c == '-')
    {
        let valid = isbn13_checksum_valid(token);
        return Some((IdentifierKind::Isbn13, bare_digits, Some(valid)));
    }
    // ISBN-10: hyphenated, X-terminated, or ISBN-labelled.
    if bare_digits.len() == 10
        && bare_digits[..9].bytes().all(|b| b.is_ascii_digit())
        && (bare_digits.as_bytes()[9].is_ascii_digit()
            || matches!(bare_digits.as_bytes()[9], b'X' | b'x'))
        && token
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == 'X' || c == 'x')
        && (token.contains('-')
            || matches!(bare_digits.as_bytes()[9], b'X' | b'x')
            || label == "isbn")
    {
        let valid = isbn10_checksum_valid(token);
        return Some((
            IdentifierKind::Isbn10,
            bare_digits.to_ascii_uppercase(),
            Some(valid),
        ));
    }
    // ISSN: 4-4 shape, but only when labelled or the
    // checksum passes, so date ranges stay out.
    if groups.len() == 2
        && groups[0].len() == 4
        && groups[1].len() == 4
        && groups[0].bytes().all(|b| b.is_ascii_digit())
        && groups[1][..3].bytes().all(|b| b.is_ascii_digit())
        && (groups[1].as_bytes()[3].is_ascii_digit()
            || matches!(groups[1].as_bytes()[3], b'X' | b'x'))
    {
        let valid = issn_checksum_valid(token);
        if valid || label == "issn" {
            return Some((
                IdentifierKind::Issn,
                token.to_ascii_uppercase(),
                Some(valid),
            ));
        }
        return None;
    }
    if let Some(version) = is_semver(token) {
        // A bare x.y.z with all-small parts is as likely a
        // measurement as a version; require a `v` prefix, a
        // prerelease/build part, or a version-ish label.
        let labelled = matches!(label, "version" | "ver" | "release" | "v");
        if token.starts_with('v') || token.contains('-') || token.contains('+') || labelled {
            return Some((IdentifierKind::SemVer, version, None));
        }
    }
    None
}

/// Identifier inventory for direct text.
pub fn identifier_report_text(text: &str) -> Result<IdentifierReport, String> {
    check_text(text)?;
    let tokens = shape_tokens(text);
    let mut order: Vec<Identifier> = Vec::new();
    let mut index: HashMap<(IdentifierKind, String), usize> = HashMap::new();
    let mut total_found = 0usize;
    let mut prev_label = String::new();
    for token in &tokens {
        if let Some((kind, normalized, valid)) = classify_identifier(token, &prev_label) {
            // Fail closed: a label that trips the secret
            // detector never reaches a report. DOIs are
            // free-form and keep the strict check; the other
            // shapes are charset-validated or generated here.
            let label_safe = if kind == IdentifierKind::Doi {
                !looks_sensitive(&normalized)
            } else {
                structured_label_safe(&normalized)
            };
            if label_safe {
                total_found = total_found.saturating_add(1);
                let key = (kind, normalized.clone());
                if let Some(&pos) = index.get(&key) {
                    order[pos].occurrences = order[pos].occurrences.saturating_add(1);
                } else if order.len() < MAX_LEAP17_TOKENS {
                    index.insert(key, order.len());
                    order.push(Identifier {
                        kind,
                        normalized,
                        checksum_valid: valid,
                        occurrences: 1,
                    });
                }
            }
        }
        prev_label = trim_token(token).to_ascii_lowercase();
        if prev_label.len() > 32 {
            prev_label = truncate_chars(&prev_label, 32);
        }
    }
    let unique = order.len();
    let invalid_checksum = order
        .iter()
        .filter(|i| i.checksum_valid == Some(false))
        .count();
    let mut by_kind: Vec<(IdentifierKind, usize)> = Vec::new();
    for ident in &order {
        if let Some(slot) = by_kind.iter_mut().find(|(k, _)| *k == ident.kind) {
            slot.1 = slot.1.saturating_add(1);
        } else {
            by_kind.push((ident.kind, 1));
        }
    }
    order.truncate(MAX_LEAP17_LISTED);
    Ok(IdentifierReport {
        total_found,
        unique,
        invalid_checksum,
        identifiers: order,
        by_kind,
    })
}

/// Identifier inventory for one entry; sensitive refused.
pub fn identifier_report_entry(entry: &Entry) -> Result<IdentifierReport, String> {
    check_entry(entry)?;
    identifier_report_text(&entry.text)
}

/// Identifier census over non-sensitive history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentifierCensus {
    pub scanned: usize,
    pub with_identifiers: usize,
    pub total_found: usize,
    pub invalid_checksum: usize,
    pub hits: Vec<(u64, usize)>,
}

pub fn identifier_census_history(
    history: &History,
    limit: usize,
) -> Result<IdentifierCensus, String> {
    check_limit(limit)?;
    let entries = visible_entries(history);
    let mut census = IdentifierCensus {
        scanned: entries.len(),
        with_identifiers: 0,
        total_found: 0,
        invalid_checksum: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        if entry.text.len() > MAX_LEAP17_SCAN_BYTES {
            continue;
        }
        if let Ok(report) = identifier_report_text(&entry.text) {
            if report.total_found > 0 {
                census.with_identifiers = census.with_identifiers.saturating_add(1);
                census.total_found = census.total_found.saturating_add(report.total_found);
                census.invalid_checksum = census
                    .invalid_checksum
                    .saturating_add(report.invalid_checksum);
                if census.hits.len() < limit {
                    census.hits.push((entry.id, report.unique));
                }
            }
        }
    }
    Ok(census)
}

// =====================================================================
// 3. Network-address inventory (host parts masked)
// =====================================================================

/// Kind of network address recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetworkKind {
    Ipv4,
    Ipv4Cidr,
    Ipv6,
    Ipv6Cidr,
    Mac,
}

impl NetworkKind {
    pub fn label(self) -> &'static str {
        match self {
            NetworkKind::Ipv4 => "ipv4",
            NetworkKind::Ipv4Cidr => "ipv4-cidr",
            NetworkKind::Ipv6 => "ipv6",
            NetworkKind::Ipv6Cidr => "ipv6-cidr",
            NetworkKind::Mac => "mac",
        }
    }
}

/// Reachability scope of an address, per the IANA special
/// registries (subset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkScope {
    Unspecified,
    Loopback,
    Private,
    SharedAddressSpace,
    LinkLocal,
    UniqueLocal,
    Multicast,
    Broadcast,
    Documentation,
    Public,
}

impl NetworkScope {
    pub fn label(self) -> &'static str {
        match self {
            NetworkScope::Unspecified => "unspecified",
            NetworkScope::Loopback => "loopback",
            NetworkScope::Private => "private",
            NetworkScope::SharedAddressSpace => "shared-address-space",
            NetworkScope::LinkLocal => "link-local",
            NetworkScope::UniqueLocal => "unique-local",
            NetworkScope::Multicast => "multicast",
            NetworkScope::Broadcast => "broadcast",
            NetworkScope::Documentation => "documentation",
            NetworkScope::Public => "public",
        }
    }
    /// True for scopes that should not leave a local network.
    pub fn is_local(self) -> bool {
        !matches!(self, NetworkScope::Public | NetworkScope::Documentation)
    }
}

/// One deduplicated network address. Host parts are masked:
/// IPv4 keeps two octets (`192.168.x.x`), IPv6 keeps the
/// first two hextets (`2001:db8::x`), MAC keeps the OUI
/// (`AA:BB:CC:xx:xx:xx`). Internal topology is exactly the
/// kind of thing a clipboard report must not republish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkAddress {
    pub kind: NetworkKind,
    pub masked: String,
    pub scope: Option<NetworkScope>,
    pub prefix_len: Option<u8>,
    /// Host bits under the prefix (`32 - prefix` etc.).
    pub host_bits: Option<u32>,
    /// Masked network / broadcast addresses for IPv4 CIDR.
    pub network_masked: Option<String>,
    pub broadcast_masked: Option<String>,
    /// MAC flags (false for IP kinds; multicast also
    /// reflected in `scope` for IP).
    pub is_multicast: bool,
    pub is_locally_administered: bool,
    pub occurrences: usize,
}

/// Network inventory of one text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkReport {
    pub total_found: usize,
    pub unique: usize,
    /// Address-shaped tokens that failed validation
    /// (`999.1.1.1`, `/33`, leading-zero octets, ...).
    pub invalid_candidates: usize,
    /// Distinct local-scope addresses (private/loopback/...).
    pub local_count: usize,
    pub addresses: Vec<NetworkAddress>,
}

fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (i, part) in parts.iter().enumerate() {
        // Reject empty, overlong and leading-zero octets:
        // `010.0.0.1` is octal in some parsers, decimal in
        // others -- ambiguous input fails closed.
        if part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        octets[i] = part.parse::<u8>().ok()?;
    }
    Some(octets)
}

fn ipv4_scope(o: [u8; 4]) -> NetworkScope {
    match o {
        [0, 0, 0, 0] => NetworkScope::Unspecified,
        [127, ..] => NetworkScope::Loopback,
        [10, ..] | [192, 168, ..] => NetworkScope::Private,
        [172, b, ..] if (16..=31).contains(&b) => NetworkScope::Private,
        [100, b, ..] if (64..=127).contains(&b) => NetworkScope::SharedAddressSpace,
        [169, 254, ..] => NetworkScope::LinkLocal,
        [192, 0, 2, ..] | [198, 51, 100, ..] | [203, 0, 113, ..] => NetworkScope::Documentation,
        [255, 255, 255, 255] => NetworkScope::Broadcast,
        [a, ..] if (224..=239).contains(&a) => NetworkScope::Multicast,
        _ => NetworkScope::Public,
    }
}

fn mask_ipv4(o: [u8; 4]) -> String {
    format!("{}.{}.x.x", o[0], o[1])
}

/// Parse an IPv6 address into eight hextets. Supports one
/// `::` compression and an embedded IPv4 tail. Zone ids
/// (`%eth0`) are refused: they name local interfaces.
fn parse_ipv6(text: &str) -> Option<[u16; 8]> {
    if text.contains('%') || text.len() > 64 {
        return None;
    }
    let mut body = text.to_string();
    let mut v4_tail: Option<[u16; 2]> = None;
    if body.contains('.') {
        let colon = body.rfind(':')?;
        let octets = parse_ipv4(&body[colon + 1..])?;
        v4_tail = Some([
            ((octets[0] as u16) << 8) | octets[1] as u16,
            ((octets[2] as u16) << 8) | octets[3] as u16,
        ]);
        body = body[..=colon].to_string();
        if body.ends_with("::") {
            // `::ffff:1.2.3.4` keeps its compression.
        } else if body.ends_with(':') {
            body.pop();
        }
    }
    let tail_len = if v4_tail.is_some() { 2 } else { 0 };
    let parse_groups = |s: &str| -> Option<Vec<u16>> {
        if s.is_empty() {
            return Some(Vec::new());
        }
        let mut groups = Vec::new();
        for part in s.split(':') {
            if part.is_empty() || part.len() > 4 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            groups.push(u16::from_str_radix(part, 16).ok()?);
        }
        Some(groups)
    };
    let mut hextets = [0u16; 8];
    if let Some((left, right)) = body.split_once("::") {
        if right.contains("::") {
            return None;
        }
        let left_groups = parse_groups(left)?;
        let right_groups = parse_groups(right)?;
        let total = left_groups
            .len()
            .checked_add(right_groups.len())?
            .checked_add(tail_len)?;
        if total >= 8 {
            return None;
        }
        for (i, g) in left_groups.iter().enumerate() {
            hextets[i] = *g;
        }
        let right_start = 8 - tail_len - right_groups.len();
        for (i, g) in right_groups.iter().enumerate() {
            hextets[right_start + i] = *g;
        }
    } else {
        let groups = parse_groups(&body)?;
        if groups.len() + tail_len != 8 {
            return None;
        }
        for (i, g) in groups.iter().enumerate() {
            hextets[i] = *g;
        }
    }
    if let Some(tail) = v4_tail {
        hextets[6] = tail[0];
        hextets[7] = tail[1];
    }
    Some(hextets)
}

fn ipv6_scope(h: [u16; 8]) -> NetworkScope {
    if h == [0; 8] {
        NetworkScope::Unspecified
    } else if h == [0, 0, 0, 0, 0, 0, 0, 1] {
        NetworkScope::Loopback
    } else if h[0] & 0xffc0 == 0xfe80 {
        NetworkScope::LinkLocal
    } else if h[0] & 0xfe00 == 0xfc00 {
        NetworkScope::UniqueLocal
    } else if h[0] & 0xff00 == 0xff00 {
        NetworkScope::Multicast
    } else if h[0] == 0x2001 && h[1] == 0x0db8 {
        NetworkScope::Documentation
    } else {
        NetworkScope::Public
    }
}

fn parse_mac(token: &str) -> Option<[u8; 6]> {
    let sep = if token.contains(':') {
        ':'
    } else if token.contains('-') {
        '-'
    } else {
        return None;
    };
    let parts: Vec<&str> = token.split(sep).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        bytes[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(bytes)
}

enum NetworkClass {
    Found(NetworkAddress),
    Invalid,
    NotAddress,
}

fn classify_network(token: &str) -> NetworkClass {
    let token = trim_token(token);
    // `::1` is the shortest real address; anything shorter
    // cannot be one.
    if token.len() < 3 || token.len() > 80 {
        return NetworkClass::NotAddress;
    }
    // CIDR split: exactly one '/', numeric prefix.
    let (addr, prefix) = match token.split_once('/') {
        Some((a, p)) => {
            if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return NetworkClass::NotAddress;
            }
            match p.parse::<u32>() {
                Ok(v) => (a, Some(v)),
                Err(_) => return NetworkClass::Invalid,
            }
        }
        None => (token, None),
    };
    // IPv4-shaped: digits and dots only.
    if addr.chars().all(|c| c.is_ascii_digit() || c == '.') && addr.matches('.').count() == 3 {
        let Some(octets) = parse_ipv4(addr) else {
            return NetworkClass::Invalid;
        };
        if let Some(p) = prefix {
            if p > 32 {
                return NetworkClass::Invalid;
            }
            let bits = u32::from_be_bytes(octets);
            let mask: u32 = if p == 0 { 0 } else { u32::MAX << (32 - p) };
            let network = (bits & mask).to_be_bytes();
            let broadcast = (bits | !mask).to_be_bytes();
            return NetworkClass::Found(NetworkAddress {
                kind: NetworkKind::Ipv4Cidr,
                masked: format!("{}/{p}", mask_ipv4(octets)),
                scope: Some(ipv4_scope(octets)),
                prefix_len: Some(p as u8),
                host_bits: Some(32 - p),
                network_masked: Some(mask_ipv4(network)),
                broadcast_masked: Some(mask_ipv4(broadcast)),
                is_multicast: ipv4_scope(octets) == NetworkScope::Multicast,
                is_locally_administered: false,
                occurrences: 1,
            });
        }
        return NetworkClass::Found(NetworkAddress {
            kind: NetworkKind::Ipv4,
            masked: mask_ipv4(octets),
            scope: Some(ipv4_scope(octets)),
            prefix_len: None,
            host_bits: None,
            network_masked: None,
            broadcast_masked: None,
            is_multicast: ipv4_scope(octets) == NetworkScope::Multicast,
            is_locally_administered: false,
            occurrences: 1,
        });
    }
    // MAC before IPv6: six hex pairs.
    if prefix.is_none() {
        if let Some(bytes) = parse_mac(addr) {
            return NetworkClass::Found(NetworkAddress {
                kind: NetworkKind::Mac,
                masked: format!(
                    "{:02X}:{:02X}:{:02X}:xx:xx:xx",
                    bytes[0], bytes[1], bytes[2]
                ),
                scope: None,
                prefix_len: None,
                host_bits: None,
                network_masked: None,
                broadcast_masked: None,
                is_multicast: bytes[0] & 0x01 != 0,
                is_locally_administered: bytes[0] & 0x02 != 0,
                occurrences: 1,
            });
        }
    }
    // IPv6-shaped: contains ':' and only hex/:/. characters.
    if addr.contains(':')
        && addr
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.' || c == '%')
    {
        let Some(hextets) = parse_ipv6(addr) else {
            // A colon shape with a compression marker or many
            // groups was meant as an address; a plain time
            // (`12:30:45`) was not.
            if addr.contains("::") || addr.matches(':').count() >= 4 {
                return NetworkClass::Invalid;
            }
            return NetworkClass::NotAddress;
        };
        let scope = ipv6_scope(hextets);
        let masked = format!("{:x}:{:x}::x", hextets[0], hextets[1]);
        if let Some(p) = prefix {
            if p > 128 {
                return NetworkClass::Invalid;
            }
            return NetworkClass::Found(NetworkAddress {
                kind: NetworkKind::Ipv6Cidr,
                masked: format!("{masked}/{p}"),
                scope: Some(scope),
                prefix_len: Some(p as u8),
                host_bits: Some(128 - p),
                network_masked: None,
                broadcast_masked: None,
                is_multicast: scope == NetworkScope::Multicast,
                is_locally_administered: false,
                occurrences: 1,
            });
        }
        return NetworkClass::Found(NetworkAddress {
            kind: NetworkKind::Ipv6,
            masked,
            scope: Some(scope),
            prefix_len: None,
            host_bits: None,
            network_masked: None,
            broadcast_masked: None,
            is_multicast: scope == NetworkScope::Multicast,
            is_locally_administered: false,
            occurrences: 1,
        });
    }
    NetworkClass::NotAddress
}

/// Network inventory for direct text. Deduplication is by
/// masked form plus kind/prefix: two hosts in one masked
/// block merge, which is the privacy point.
pub fn network_report_text(text: &str) -> Result<NetworkReport, String> {
    check_text(text)?;
    let tokens = shape_tokens(text);
    let mut order: Vec<NetworkAddress> = Vec::new();
    let mut index: HashMap<(NetworkKind, String), usize> = HashMap::new();
    let mut total_found = 0usize;
    let mut invalid_candidates = 0usize;
    for token in &tokens {
        match classify_network(token) {
            NetworkClass::Found(address) => {
                if !structured_label_safe(&address.masked) {
                    continue;
                }
                total_found = total_found.saturating_add(1);
                let key = (address.kind, address.masked.clone());
                if let Some(&pos) = index.get(&key) {
                    order[pos].occurrences = order[pos].occurrences.saturating_add(1);
                } else if order.len() < MAX_LEAP17_TOKENS {
                    index.insert(key, order.len());
                    order.push(address);
                }
            }
            NetworkClass::Invalid => {
                invalid_candidates = invalid_candidates.saturating_add(1);
            }
            NetworkClass::NotAddress => {}
        }
    }
    let unique = order.len();
    let local_count = order
        .iter()
        .filter(|a| a.scope.is_some_and(|s| s.is_local()))
        .count();
    order.truncate(MAX_LEAP17_LISTED);
    Ok(NetworkReport {
        total_found,
        unique,
        invalid_candidates,
        local_count,
        addresses: order,
    })
}

/// Network inventory for one entry; sensitive refused.
pub fn network_report_entry(entry: &Entry) -> Result<NetworkReport, String> {
    check_entry(entry)?;
    network_report_text(&entry.text)
}

/// Network census over non-sensitive history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkCensus {
    pub scanned: usize,
    pub with_addresses: usize,
    pub total_found: usize,
    pub local_count: usize,
    pub hits: Vec<(u64, usize)>,
}

pub fn network_census_history(history: &History, limit: usize) -> Result<NetworkCensus, String> {
    check_limit(limit)?;
    let entries = visible_entries(history);
    let mut census = NetworkCensus {
        scanned: entries.len(),
        with_addresses: 0,
        total_found: 0,
        local_count: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        if entry.text.len() > MAX_LEAP17_SCAN_BYTES {
            continue;
        }
        if let Ok(report) = network_report_text(&entry.text) {
            if report.total_found > 0 {
                census.with_addresses = census.with_addresses.saturating_add(1);
                census.total_found = census.total_found.saturating_add(report.total_found);
                census.local_count = census.local_count.saturating_add(report.local_count);
                if census.hits.len() < limit {
                    census.hits.push((entry.id, report.unique));
                }
            }
        }
    }
    Ok(census)
}

// =====================================================================
// 4. Geographic-coordinate extraction and path maths
// =====================================================================

/// A reported point, rounded to two decimals (~1 km).
/// Precise coordinates are location data; a clipboard
/// report gets the neighbourhood, not the doorstep.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GeoPoint {
    pub lat: f64,
    pub lon: f64,
}

/// Rounded bounding box of the extracted points.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GeoBBox {
    pub min_lat: f64,
    pub max_lat: f64,
    pub min_lon: f64,
    pub max_lon: f64,
}

/// Geographic summary of one text. Distances are computed
/// from the precise points internally, then rounded for
/// reporting; only rounded points ever leave this module.
#[derive(Clone, Debug, PartialEq)]
pub struct GeoReport {
    pub points: Vec<GeoPoint>,
    pub total_points: usize,
    /// Coordinate-shaped pairs outside valid ranges.
    pub invalid_candidates: usize,
    pub truncated: bool,
    pub bbox: Option<GeoBBox>,
    /// Spherical centroid (antimeridian-safe), rounded.
    pub centroid: Option<GeoPoint>,
    /// Sum of consecutive haversine legs, km.
    pub path_length_km: f64,
    pub max_leg_km: f64,
    pub mean_leg_km: f64,
    /// Haversine diagonal of the bounding box, km.
    pub span_km: f64,
    pub northern: usize,
    pub southern: usize,
    pub eastern: usize,
    pub western: usize,
    /// A leg jumps more than 180 degrees of longitude.
    pub crosses_antimeridian: bool,
}

const EARTH_RADIUS_KM: f64 = 6_371.0088;

fn valid_lat_lon(lat: f64, lon: f64) -> bool {
    lat.is_finite()
        && lon.is_finite()
        && (-90.0..=90.0).contains(&lat)
        && (-180.0..=180.0).contains(&lon)
}

/// Great-circle distance in km, or `None` for any
/// non-finite / out-of-range input (fail closed).
pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> Option<f64> {
    if !valid_lat_lon(lat1, lon1) || !valid_lat_lon(lat2, lon2) {
        return None;
    }
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let dphi = (lat2 - lat1).to_radians();
    let dlmb = (lon2 - lon1).to_radians();
    let a = (dphi / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dlmb / 2.0).sin().powi(2);
    let a = a.clamp(0.0, 1.0);
    Some(finite(
        2.0 * EARTH_RADIUS_KM * a.sqrt().atan2((1.0 - a).sqrt()),
    ))
}

struct RawNumber {
    value: f64,
    has_dot: bool,
    end: usize,
}

/// Parse a signed decimal starting at `chars[start]`.
/// Returns the value and the index just past it.
fn parse_decimal(chars: &[char], start: usize) -> Option<RawNumber> {
    let mut i = start;
    if matches!(chars.get(i), Some('-' | '+')) {
        i += 1;
    }
    let mut digits = 0usize;
    let mut has_dot = false;
    while i < chars.len() && i - start <= 24 {
        let c = chars[i];
        if c.is_ascii_digit() {
            digits += 1;
            i += 1;
        } else if c == '.' && !has_dot && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit()) {
            has_dot = true;
            i += 1;
        } else {
            break;
        }
    }
    if digits == 0 {
        return None;
    }
    let raw: String = chars[start..i].iter().collect();
    let value: f64 = raw.parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    Some(RawNumber {
        value,
        has_dot,
        end: i,
    })
}

/// Hemisphere letter at/after `i` (skipping spaces and the
/// degree sign). Returns (letter, index past it).
fn hemisphere_after(chars: &[char], mut i: usize) -> Option<(char, usize)> {
    while matches!(chars.get(i), Some(' ' | '\t' | '°')) {
        i += 1;
    }
    match chars.get(i) {
        Some(c @ ('N' | 'S' | 'E' | 'W' | 'n' | 's' | 'e' | 'w')) => {
            // Must not be the start of a word (`North` is
            // prose here, not a hemisphere marker).
            let next_is_letter = chars.get(i + 1).is_some_and(|n| n.is_alphabetic());
            if next_is_letter {
                None
            } else {
                Some((c.to_ascii_uppercase(), i + 1))
            }
        }
        _ => None,
    }
}

/// Extract coordinate pairs: `lat, lon` decimals (a decimal
/// point required in at least one component, so integer
/// lists stay out) or hemisphere-marked forms
/// (`37.77° N, 122.42° W`). Single linear pass; each
/// accepted pair is consumed whole so its second component
/// is never re-read as the next pair's latitude.
fn extract_geo(text: &str) -> (Vec<(f64, f64)>, usize, bool) {
    let chars: Vec<char> = text.chars().take(MAX_LEAP17_SCAN_BYTES).collect();
    let mut points: Vec<(f64, f64)> = Vec::new();
    let mut invalid = 0usize;
    let mut truncated = false;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let prev_ok = i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '.');
        let starts = prev_ok
            && (c.is_ascii_digit()
                || ((c == '-' || c == '+')
                    && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit())));
        if !starts {
            i += 1;
            continue;
        }
        let Some(first) = parse_decimal(&chars, i) else {
            i += 1;
            continue;
        };
        // Optional hemisphere on the first component.
        let mut cursor = first.end;
        let mut lat = first.value;
        let mut first_hemi: Option<char> = None;
        if let Some((hemi, past)) = hemisphere_after(&chars, cursor) {
            if hemi == 'N' || hemi == 'S' {
                first_hemi = Some(hemi);
                if hemi == 'S' {
                    lat = -lat.abs();
                } else {
                    lat = lat.abs();
                }
                cursor = past;
            }
        }
        // Separator: comma/semicolon, or whitespace when a
        // hemisphere marker already disambiguated the pair.
        let mut sep = cursor;
        while matches!(chars.get(sep), Some(' ' | '\t')) {
            sep += 1;
        }
        let has_comma = matches!(chars.get(sep), Some(',' | ';'));
        if has_comma {
            sep += 1;
            while matches!(chars.get(sep), Some(' ' | '\t')) {
                sep += 1;
            }
        } else if first_hemi.is_none() {
            i = first.end.max(i + 1);
            continue;
        }
        let Some(second) = parse_decimal(&chars, sep) else {
            i = first.end.max(i + 1);
            continue;
        };
        let mut lon = second.value;
        let mut end = second.end;
        let mut second_hemi: Option<char> = None;
        if let Some((hemi, past)) = hemisphere_after(&chars, end) {
            if hemi == 'E' || hemi == 'W' {
                second_hemi = Some(hemi);
                if hemi == 'W' {
                    lon = -lon.abs();
                } else {
                    lon = lon.abs();
                }
                end = past;
            }
        }
        let shaped =
            first.has_dot || second.has_dot || first_hemi.is_some() || second_hemi.is_some();
        if !shaped {
            i = first.end.max(i + 1);
            continue;
        }
        if valid_lat_lon(lat, lon) {
            if points.len() >= MAX_GEO_POINTS {
                truncated = true;
            } else {
                points.push((lat, lon));
            }
        } else if lat.abs() <= 1_000.0 && lon.abs() <= 1_000.0 {
            // Coordinate-shaped but out of range (a swapped
            // or mistyped pair), not an unrelated big number.
            invalid = invalid.saturating_add(1);
        }
        i = end.max(i + 1);
    }
    (points, invalid, truncated)
}

/// Geographic report for direct text.
pub fn geo_report_text(text: &str) -> Result<GeoReport, String> {
    check_text(text)?;
    let (raw, invalid_candidates, truncated) = extract_geo(text);
    let total_points = raw.len();
    let mut report = GeoReport {
        points: raw
            .iter()
            .take(MAX_LEAP17_LISTED)
            .map(|(lat, lon)| GeoPoint {
                lat: round2(*lat),
                lon: round2(*lon),
            })
            .collect(),
        total_points,
        invalid_candidates,
        truncated,
        bbox: None,
        centroid: None,
        path_length_km: 0.0,
        max_leg_km: 0.0,
        mean_leg_km: 0.0,
        span_km: 0.0,
        northern: raw.iter().filter(|(lat, _)| *lat > 0.0).count(),
        southern: raw.iter().filter(|(lat, _)| *lat < 0.0).count(),
        eastern: raw.iter().filter(|(_, lon)| *lon > 0.0).count(),
        western: raw.iter().filter(|(_, lon)| *lon < 0.0).count(),
        crosses_antimeridian: false,
    };
    if raw.is_empty() {
        return Ok(report);
    }
    let (mut min_lat, mut max_lat) = (f64::MAX, f64::MIN);
    let (mut min_lon, mut max_lon) = (f64::MAX, f64::MIN);
    let (mut sx, mut sy, mut sz) = (0.0f64, 0.0f64, 0.0f64);
    for (lat, lon) in &raw {
        min_lat = min_lat.min(*lat);
        max_lat = max_lat.max(*lat);
        min_lon = min_lon.min(*lon);
        max_lon = max_lon.max(*lon);
        let (phi, lmb) = (lat.to_radians(), lon.to_radians());
        sx += phi.cos() * lmb.cos();
        sy += phi.cos() * lmb.sin();
        sz += phi.sin();
    }
    report.bbox = Some(GeoBBox {
        min_lat: round2(min_lat),
        max_lat: round2(max_lat),
        min_lon: round2(min_lon),
        max_lon: round2(max_lon),
    });
    report.span_km = round2(haversine_km(min_lat, min_lon, max_lat, max_lon).unwrap_or(0.0));
    let magnitude = (sx * sx + sy * sy + sz * sz).sqrt();
    if magnitude > 1.0e-9 {
        let lat = (sz / magnitude).asin().to_degrees();
        let lon = sy.atan2(sx).to_degrees();
        if valid_lat_lon(lat, lon) {
            report.centroid = Some(GeoPoint {
                lat: round2(lat),
                lon: round2(lon),
            });
        }
    }
    let mut path = 0.0f64;
    let mut max_leg = 0.0f64;
    let mut legs = 0usize;
    for pair in raw.windows(2) {
        let (lat1, lon1) = pair[0];
        let (lat2, lon2) = pair[1];
        if (lon2 - lon1).abs() > 180.0 {
            report.crosses_antimeridian = true;
        }
        if let Some(leg) = haversine_km(lat1, lon1, lat2, lon2) {
            path += leg;
            max_leg = max_leg.max(leg);
            legs = legs.saturating_add(1);
        }
    }
    report.path_length_km = round2(path);
    report.max_leg_km = round2(max_leg);
    report.mean_leg_km = if legs > 0 {
        round2(path / legs as f64)
    } else {
        0.0
    };
    Ok(report)
}

/// Geographic report for one entry; sensitive refused.
pub fn geo_report_entry(entry: &Entry) -> Result<GeoReport, String> {
    check_entry(entry)?;
    geo_report_text(&entry.text)
}

/// Geographic census over non-sensitive history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoCensus {
    pub scanned: usize,
    pub with_points: usize,
    pub total_points: usize,
    pub hits: Vec<(u64, usize)>,
}

pub fn geo_census_history(history: &History, limit: usize) -> Result<GeoCensus, String> {
    check_limit(limit)?;
    let entries = visible_entries(history);
    let mut census = GeoCensus {
        scanned: entries.len(),
        with_points: 0,
        total_points: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        if entry.text.len() > MAX_LEAP17_SCAN_BYTES {
            continue;
        }
        if let Ok(report) = geo_report_text(&entry.text) {
            if report.total_points > 0 {
                census.with_points = census.with_points.saturating_add(1);
                census.total_points = census.total_points.saturating_add(report.total_points);
                if census.hits.len() < limit {
                    census.hits.push((entry.id, report.total_points));
                }
            }
        }
    }
    Ok(census)
}

// =====================================================================
// 5. Dotenv / config lint (keys and shapes only, never values)
// =====================================================================

/// How a dotenv value is quoted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvQuote {
    None,
    Single,
    Double,
}

/// Length bucket of a value. The value itself is never
/// stored in a report; even its exact length is bucketed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvValueLen {
    Empty,
    /// 1-7 chars.
    Short,
    /// 8-31 chars.
    Medium,
    /// 32+ chars.
    Long,
}

impl EnvValueLen {
    fn of(len: usize) -> Self {
        match len {
            0 => EnvValueLen::Empty,
            1..=7 => EnvValueLen::Short,
            8..=31 => EnvValueLen::Medium,
            _ => EnvValueLen::Long,
        }
    }
}

/// One dotenv lint finding kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvIssueKind {
    DuplicateKey,
    EmptyValue,
    PlaceholderValue,
    UnquotedWhitespace,
    MissingEquals,
    InvalidKey,
    LowercaseKey,
    InterpolatedValue,
    CommentedAssignment,
    ExportPrefix,
    SecretShapedKey,
}

impl EnvIssueKind {
    pub fn label(self) -> &'static str {
        match self {
            EnvIssueKind::DuplicateKey => "duplicate-key",
            EnvIssueKind::EmptyValue => "empty-value",
            EnvIssueKind::PlaceholderValue => "placeholder-value",
            EnvIssueKind::UnquotedWhitespace => "unquoted-whitespace",
            EnvIssueKind::MissingEquals => "missing-equals",
            EnvIssueKind::InvalidKey => "invalid-key",
            EnvIssueKind::LowercaseKey => "lowercase-key",
            EnvIssueKind::InterpolatedValue => "interpolated-value",
            EnvIssueKind::CommentedAssignment => "commented-assignment",
            EnvIssueKind::ExportPrefix => "export-prefix",
            EnvIssueKind::SecretShapedKey => "secret-shaped-key",
        }
    }
}

/// One assignment, described without its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvEntryInfo {
    pub key: String,
    /// 1-based line number.
    pub line: usize,
    pub has_value: bool,
    pub value_len: EnvValueLen,
    pub quote: EnvQuote,
    pub issues: Vec<EnvIssueKind>,
}

/// Dotenv lint report. Contains keys, line numbers and
/// value shapes only -- no value, and no line text, can
/// appear here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvReport {
    pub lines: usize,
    pub assignments: usize,
    pub comments: usize,
    pub blank_lines: usize,
    /// Lines that are neither assignment, comment nor blank.
    pub malformed_lines: usize,
    pub entries: Vec<EnvEntryInfo>,
    pub duplicate_keys: Vec<String>,
    /// Per-kind issue counts over the whole input.
    pub issue_counts: Vec<(EnvIssueKind, usize)>,
    /// True when line cap cut the scan short.
    pub truncated: bool,
}

/// Key components that mark a value as a credential. A
/// secret-shaped key carrying a real (non-placeholder)
/// value refuses the whole input, even when the generic
/// secret detector would pass it -- fail closed.
fn secret_shaped_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if upper == "PUBLIC_KEY" || upper.ends_with("_PUBLIC_KEY") {
        return false;
    }
    upper.split(['_', '-', '.']).any(|part| {
        matches!(
            part,
            "PASSWORD"
                | "PASSWD"
                | "SECRET"
                | "TOKEN"
                | "CREDENTIAL"
                | "CREDENTIALS"
                | "APIKEY"
                | "PRIVATE"
        )
    }) || upper.ends_with("_KEY")
        || upper == "API_KEY"
}

/// Placeholder values that are safe to lint around:
/// template markers, not credentials.
fn placeholder_value(value: &str) -> bool {
    let v = value.trim().trim_matches(|c| c == '"' || c == '\'');
    let lower = v.to_ascii_lowercase();
    v.is_empty()
        || (v.starts_with('<') && v.ends_with('>'))
        || (v.starts_with("${") && v.ends_with('}'))
        || v.chars().all(|c| matches!(c, 'x' | 'X' | '*' | '.' | '-'))
        || matches!(
            lower.as_str(),
            "changeme"
                | "change-me"
                | "example"
                | "placeholder"
                | "your-value-here"
                | "todo"
                | "redacted"
                | "none"
                | "null"
        )
        || lower.starts_with("your-")
        || lower.starts_with("example-")
}

fn valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    key.len() <= 128
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Dotenv lint for direct text. Refuses sensitive-looking
/// input, and additionally refuses any secret-shaped key
/// with a non-placeholder value. Values are examined only
/// for length/quoting/interpolation shape and then dropped.
pub fn env_lint_text(text: &str) -> Result<EnvReport, String> {
    if text.len() > MAX_LEAP17_SCAN_BYTES {
        return Err(format!(
            "input exceeds {MAX_LEAP17_SCAN_BYTES} byte scan cap"
        ));
    }
    // Placeholder values on secret-shaped keys are templates,
    // not credentials, but the generic detector cannot tell
    // `API_KEY=changeme` from a real assignment. Blank only
    // those placeholder values before the generic check;
    // every other byte is checked as-is, so a real secret
    // anywhere else still refuses the whole input.
    let mut sanitized = String::with_capacity(text.len());
    for line in text.lines() {
        let body = line.trim().strip_prefix("export ").unwrap_or(line.trim());
        let placeholder_line = body.split_once('=').is_some_and(|(key, value)| {
            valid_env_key(key.trim())
                && secret_shaped_key(key.trim())
                && placeholder_value(value.trim())
        });
        if placeholder_line {
            sanitized.push_str("PLACEHOLDER=");
        } else {
            sanitized.push_str(line);
        }
        sanitized.push('\n');
    }
    if looks_sensitive(&sanitized) {
        return Err("sensitive-looking input is refused".into());
    }
    let mut report = EnvReport {
        lines: 0,
        assignments: 0,
        comments: 0,
        blank_lines: 0,
        malformed_lines: 0,
        entries: Vec::new(),
        duplicate_keys: Vec::new(),
        issue_counts: Vec::new(),
        truncated: false,
    };
    let mut seen: HashMap<String, usize> = HashMap::new();
    let bump = |report: &mut EnvReport, kind: EnvIssueKind| {
        if let Some(slot) = report.issue_counts.iter_mut().find(|(k, _)| *k == kind) {
            slot.1 = slot.1.saturating_add(1);
        } else {
            report.issue_counts.push((kind, 1));
        }
    };
    for (idx, raw_line) in text.lines().enumerate() {
        if idx >= MAX_ENV_LINES {
            report.truncated = true;
            break;
        }
        report.lines = report.lines.saturating_add(1);
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            report.blank_lines = report.blank_lines.saturating_add(1);
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            report.comments = report.comments.saturating_add(1);
            let body = comment.trim();
            if body.contains('=')
                && body
                    .split('=')
                    .next()
                    .is_some_and(|k| valid_env_key(k.trim()))
            {
                bump(&mut report, EnvIssueKind::CommentedAssignment);
            }
            continue;
        }
        let mut issues: Vec<EnvIssueKind> = Vec::new();
        let mut body = line;
        if let Some(rest) = body.strip_prefix("export ") {
            issues.push(EnvIssueKind::ExportPrefix);
            body = rest.trim_start();
        }
        let Some((key_raw, value_raw)) = body.split_once('=') else {
            report.malformed_lines = report.malformed_lines.saturating_add(1);
            bump(&mut report, EnvIssueKind::MissingEquals);
            continue;
        };
        let key = key_raw.trim();
        if !valid_env_key(key) {
            report.malformed_lines = report.malformed_lines.saturating_add(1);
            bump(&mut report, EnvIssueKind::InvalidKey);
            continue;
        }
        // The value is inspected for shape only, in this
        // scope, and never copied into the report.
        let value = value_raw.trim();
        let secret_shaped = secret_shaped_key(key);
        if secret_shaped && !placeholder_value(value) {
            return Err("sensitive-looking input is refused".into());
        }
        if looks_sensitive(value) && !placeholder_value(value) {
            return Err("sensitive-looking input is refused".into());
        }
        report.assignments = report.assignments.saturating_add(1);
        if secret_shaped {
            issues.push(EnvIssueKind::SecretShapedKey);
        }
        if key.chars().any(|c| c.is_ascii_lowercase()) {
            issues.push(EnvIssueKind::LowercaseKey);
        }
        let quote = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
            EnvQuote::Double
        } else if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
            EnvQuote::Single
        } else {
            EnvQuote::None
        };
        // Unquoted inline comment ends the value.
        let effective = if quote == EnvQuote::None {
            match value.find(" #") {
                Some(pos) => value[..pos].trim_end(),
                None => value,
            }
        } else {
            value
        };
        let inner_len = if quote == EnvQuote::None {
            effective.chars().count()
        } else {
            effective.chars().count().saturating_sub(2)
        };
        if inner_len == 0 {
            issues.push(EnvIssueKind::EmptyValue);
        } else if placeholder_value(effective) {
            issues.push(EnvIssueKind::PlaceholderValue);
        }
        if quote == EnvQuote::None && effective.chars().any(|c| c == ' ' || c == '\t') {
            issues.push(EnvIssueKind::UnquotedWhitespace);
        }
        if effective.contains("${") {
            issues.push(EnvIssueKind::InterpolatedValue);
        }
        let count = seen.entry(key.to_string()).or_insert(0);
        *count = count.saturating_add(1);
        if *count == 2 {
            issues.push(EnvIssueKind::DuplicateKey);
            if report.duplicate_keys.len() < MAX_LEAP17_LISTED && !looks_sensitive(key) {
                report.duplicate_keys.push(key.to_string());
            }
        } else if *count > 2 {
            issues.push(EnvIssueKind::DuplicateKey);
        }
        for kind in &issues {
            bump(&mut report, *kind);
        }
        if report.entries.len() < MAX_LEAP17_LISTED && structured_label_safe(key) {
            report.entries.push(EnvEntryInfo {
                key: key.to_string(),
                line: line_no,
                has_value: inner_len > 0,
                value_len: EnvValueLen::of(inner_len),
                quote,
                issues,
            });
        }
    }
    Ok(report)
}

/// Dotenv lint for one entry; sensitive refused.
pub fn env_lint_entry(entry: &Entry) -> Result<EnvReport, String> {
    check_entry(entry)?;
    env_lint_text(&entry.text)
}

/// Dotenv census over non-sensitive history. Entries whose
/// lint refuses (secret-shaped values) are simply not
/// counted as env-shaped; no refusal count is reported, so
/// the census cannot be used as a secret-presence oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvCensus {
    pub scanned: usize,
    pub env_shaped: usize,
    pub total_assignments: usize,
    pub duplicate_keys: usize,
    pub hits: Vec<(u64, usize)>,
}

pub fn env_census_history(history: &History, limit: usize) -> Result<EnvCensus, String> {
    check_limit(limit)?;
    let entries = visible_entries(history);
    let mut census = EnvCensus {
        scanned: entries.len(),
        env_shaped: 0,
        total_assignments: 0,
        duplicate_keys: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        if entry.text.len() > MAX_LEAP17_SCAN_BYTES {
            continue;
        }
        if let Ok(report) = env_lint_text(&entry.text) {
            // Env-shaped: at least two assignments and no
            // malformed lines dominating.
            if report.assignments >= 2 && report.malformed_lines <= report.assignments {
                census.env_shaped = census.env_shaped.saturating_add(1);
                census.total_assignments =
                    census.total_assignments.saturating_add(report.assignments);
                census.duplicate_keys = census
                    .duplicate_keys
                    .saturating_add(report.duplicate_keys.len());
                if census.hits.len() < limit {
                    census.hits.push((entry.id, report.assignments));
                }
            }
        }
    }
    Ok(census)
}

// =====================================================================
// 6. SQL snippet inventory and lint (report only)
// =====================================================================

/// Leading keyword class of one SQL statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlStatementKind {
    Select,
    Insert,
    Update,
    Delete,
    Create,
    Drop,
    Alter,
    Truncate,
    Grant,
    Revoke,
    Transaction,
    Explain,
    Other,
}

impl SqlStatementKind {
    pub fn label(self) -> &'static str {
        match self {
            SqlStatementKind::Select => "select",
            SqlStatementKind::Insert => "insert",
            SqlStatementKind::Update => "update",
            SqlStatementKind::Delete => "delete",
            SqlStatementKind::Create => "create",
            SqlStatementKind::Drop => "drop",
            SqlStatementKind::Alter => "alter",
            SqlStatementKind::Truncate => "truncate",
            SqlStatementKind::Grant => "grant",
            SqlStatementKind::Revoke => "revoke",
            SqlStatementKind::Transaction => "transaction",
            SqlStatementKind::Explain => "explain",
            SqlStatementKind::Other => "other",
        }
    }
    /// Statements that destroy or expose data by shape.
    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            SqlStatementKind::Delete
                | SqlStatementKind::Drop
                | SqlStatementKind::Truncate
                | SqlStatementKind::Grant
        )
    }
}

/// One SQL lint finding kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlFindingKind {
    /// UPDATE/DELETE with no WHERE clause.
    MissingWhere,
    DropStatement,
    TruncateStatement,
    /// GRANT ALL / GRANT ... TO PUBLIC.
    BroadGrant,
    SelectStar,
    /// SELECT with no LIMIT/TOP/FETCH bound.
    UnboundedSelect,
    /// JOIN with no ON/USING, or comma join in FROM.
    CartesianJoin,
    /// String literal concatenated into the statement
    /// (`||` or `+` beside a literal): injection shape.
    LiteralConcatenation,
    /// More than one placeholder style in one snippet.
    MixedPlaceholders,
    /// Comments present (counted, never quoted).
    CommentPresent,
}

impl SqlFindingKind {
    pub fn label(self) -> &'static str {
        match self {
            SqlFindingKind::MissingWhere => "missing-where",
            SqlFindingKind::DropStatement => "drop-statement",
            SqlFindingKind::TruncateStatement => "truncate-statement",
            SqlFindingKind::BroadGrant => "broad-grant",
            SqlFindingKind::SelectStar => "select-star",
            SqlFindingKind::UnboundedSelect => "unbounded-select",
            SqlFindingKind::CartesianJoin => "cartesian-join",
            SqlFindingKind::LiteralConcatenation => "literal-concatenation",
            SqlFindingKind::MixedPlaceholders => "mixed-placeholders",
            SqlFindingKind::CommentPresent => "comment-present",
        }
    }
}

/// Placeholder syntax seen in a snippet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlPlaceholderStyle {
    Question,
    DollarNumber,
    ColonName,
    AtName,
}

impl SqlPlaceholderStyle {
    pub fn label(self) -> &'static str {
        match self {
            SqlPlaceholderStyle::Question => "question",
            SqlPlaceholderStyle::DollarNumber => "dollar-number",
            SqlPlaceholderStyle::ColonName => "colon-name",
            SqlPlaceholderStyle::AtName => "at-name",
        }
    }
}

/// One statement, described without its literal content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqlStatementInfo {
    pub index: usize,
    pub kind: SqlStatementKind,
    /// Table names after FROM/JOIN/INTO/UPDATE/TABLE,
    /// capped; schema-qualified names keep their dot.
    pub tables: Vec<String>,
    pub has_where: bool,
    pub has_limit: bool,
    pub joins: usize,
    pub placeholders: usize,
    /// String literals counted, never quoted.
    pub string_literals: usize,
    pub findings: Vec<SqlFindingKind>,
}

/// SQL inventory of one text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqlReport {
    pub statements: Vec<SqlStatementInfo>,
    pub total_statements: usize,
    pub destructive_statements: usize,
    /// Distinct tables across the snippet, capped.
    pub tables: Vec<String>,
    pub placeholder_styles: Vec<SqlPlaceholderStyle>,
    pub comments: usize,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SqlToken {
    Word(String),
    Literal,
    Symbol(char),
    Placeholder(SqlPlaceholderStyle),
}

/// Tokenise SQL: comments and string literals are consumed
/// whole (counted, contents dropped), quoted identifiers
/// become words, `;` separates statements. Single linear
/// pass over chars; unterminated literals/comments simply
/// run to the cap. Returns (statements, comments, truncated).
fn sql_tokenize(text: &str) -> (Vec<Vec<SqlToken>>, usize, bool) {
    let chars: Vec<char> = text.chars().take(MAX_LEAP17_SCAN_BYTES).collect();
    let mut statements: Vec<Vec<SqlToken>> = Vec::new();
    let mut current: Vec<SqlToken> = Vec::new();
    let mut comments = 0usize;
    let mut truncated = false;
    let mut token_count = 0usize;
    let mut i = 0usize;
    let push = |current: &mut Vec<SqlToken>, token: SqlToken, count: &mut usize| {
        if *count < MAX_SQL_TOKENS {
            current.push(token);
            *count = count.saturating_add(1);
        }
    };
    while i < chars.len() {
        if token_count >= MAX_SQL_TOKENS {
            truncated = true;
            break;
        }
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c.is_whitespace() {
            i += 1;
        } else if c == '-' && next == Some('-') {
            comments = comments.saturating_add(1);
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            comments = comments.saturating_add(1);
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
        } else if c == '\'' {
            // String literal, '' is an escaped quote. The
            // content is dropped here and never stored.
            i += 1;
            while i < chars.len() {
                if chars[i] == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            push(&mut current, SqlToken::Literal, &mut token_count);
        } else if c == '"' || c == '`' || c == '[' {
            let close = if c == '[' { ']' } else { c };
            i += 1;
            let mut name = String::new();
            while i < chars.len() && chars[i] != close {
                if name.chars().count() < 64 {
                    name.push(chars[i]);
                }
                i += 1;
            }
            i = (i + 1).min(chars.len());
            if !name.is_empty() {
                push(&mut current, SqlToken::Word(name), &mut token_count);
            }
        } else if c == ';' {
            if !current.is_empty() {
                if statements.len() < MAX_SQL_STATEMENTS {
                    statements.push(std::mem::take(&mut current));
                } else {
                    truncated = true;
                    current.clear();
                }
            }
            i += 1;
        } else if c == '?' {
            push(
                &mut current,
                SqlToken::Placeholder(SqlPlaceholderStyle::Question),
                &mut token_count,
            );
            i += 1;
        } else if c == '$' && next.is_some_and(|n| n.is_ascii_digit()) {
            while i < chars.len() && (chars[i] == '$' || chars[i].is_ascii_digit()) {
                i += 1;
            }
            push(
                &mut current,
                SqlToken::Placeholder(SqlPlaceholderStyle::DollarNumber),
                &mut token_count,
            );
        } else if (c == ':' || c == '@')
            && next.is_some_and(|n| n.is_ascii_alphabetic() || n == '_')
        {
            // `::cast` is not a placeholder.
            if c == ':' && chars.get(i.wrapping_sub(1)) == Some(&':') {
                i += 1;
                continue;
            }
            let style = if c == ':' {
                SqlPlaceholderStyle::ColonName
            } else {
                SqlPlaceholderStyle::AtName
            };
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            push(&mut current, SqlToken::Placeholder(style), &mut token_count);
        } else if c.is_ascii_alphabetic() || c == '_' {
            let mut word = String::new();
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '$'))
            {
                if word.len() < 64 {
                    word.push(chars[i]);
                }
                i += 1;
            }
            push(&mut current, SqlToken::Word(word), &mut token_count);
        } else if c.is_ascii_digit() {
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            push(&mut current, SqlToken::Symbol('#'), &mut token_count);
        } else {
            push(&mut current, SqlToken::Symbol(c), &mut token_count);
            i += 1;
        }
    }
    if !current.is_empty() {
        if statements.len() < MAX_SQL_STATEMENTS {
            statements.push(current);
        } else {
            truncated = true;
        }
    }
    (statements, comments, truncated)
}

const SQL_KEYWORDS: &[&str] = &[
    "SELECT",
    "FROM",
    "WHERE",
    "JOIN",
    "LEFT",
    "RIGHT",
    "INNER",
    "OUTER",
    "FULL",
    "CROSS",
    "ON",
    "USING",
    "GROUP",
    "ORDER",
    "BY",
    "LIMIT",
    "OFFSET",
    "INSERT",
    "INTO",
    "VALUES",
    "UPDATE",
    "SET",
    "DELETE",
    "CREATE",
    "TABLE",
    "DROP",
    "ALTER",
    "INDEX",
    "VIEW",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "ALL",
    "PUBLIC",
    "AND",
    "OR",
    "NOT",
    "NULL",
    "AS",
    "DISTINCT",
    "UNION",
    "HAVING",
    "CASE",
    "WHEN",
    "THEN",
    "ELSE",
    "END",
    "EXISTS",
    "IF",
    "PRIMARY",
    "KEY",
    "REFERENCES",
    "CHECK",
    "DEFAULT",
    "TOP",
    "FETCH",
    "ONLY",
    "WITH",
    "RETURNING",
    "CONFLICT",
    "DO",
    "NOTHING",
];

fn sql_kind(words: &[String]) -> SqlStatementKind {
    // Skip leading WITH ... / EXPLAIN wrappers for the
    // effective verb where one is plainly visible.
    let mut verb = words.first().map(|w| w.as_str()).unwrap_or("");
    if verb == "EXPLAIN" {
        return SqlStatementKind::Explain;
    }
    if verb == "WITH" {
        for w in words {
            if matches!(w.as_str(), "SELECT" | "INSERT" | "UPDATE" | "DELETE") {
                verb = w.as_str();
                break;
            }
        }
    }
    match verb {
        "SELECT" => SqlStatementKind::Select,
        "INSERT" => SqlStatementKind::Insert,
        "UPDATE" => SqlStatementKind::Update,
        "DELETE" => SqlStatementKind::Delete,
        "CREATE" => SqlStatementKind::Create,
        "DROP" => SqlStatementKind::Drop,
        "ALTER" => SqlStatementKind::Alter,
        "TRUNCATE" => SqlStatementKind::Truncate,
        "GRANT" => SqlStatementKind::Grant,
        "REVOKE" => SqlStatementKind::Revoke,
        "BEGIN" | "COMMIT" | "ROLLBACK" | "START" | "SAVEPOINT" => SqlStatementKind::Transaction,
        _ => SqlStatementKind::Other,
    }
}

/// Table name starting at token `pos`: identifier, possibly
/// schema-qualified (`schema.table`). Keywords and
/// parenthesised subqueries yield `None`.
fn sql_table_at(tokens: &[SqlToken], pos: usize) -> Option<String> {
    let mut idx = pos;
    // Skip ONLY / IF EXISTS / IF NOT EXISTS decorations.
    loop {
        match tokens.get(idx) {
            Some(SqlToken::Word(w))
                if matches!(
                    w.to_ascii_uppercase().as_str(),
                    "ONLY" | "IF" | "EXISTS" | "NOT"
                ) =>
            {
                idx += 1;
            }
            _ => break,
        }
    }
    let Some(SqlToken::Word(first)) = tokens.get(idx) else {
        return None;
    };
    // A keyword first component is only a table when it is a
    // schema qualifier (`public.users`); bare keywords are not.
    let qualified = matches!(tokens.get(idx + 1), Some(SqlToken::Symbol('.')))
        && matches!(tokens.get(idx + 2), Some(SqlToken::Word(_)));
    if SQL_KEYWORDS.contains(&first.to_ascii_uppercase().as_str()) && !qualified {
        return None;
    }
    let mut name = truncate_chars(first, 64);
    if matches!(tokens.get(idx + 1), Some(SqlToken::Symbol('.'))) {
        if let Some(SqlToken::Word(second)) = tokens.get(idx + 2) {
            if !SQL_KEYWORDS.contains(&second.to_ascii_uppercase().as_str()) {
                name = format!("{name}.{}", truncate_chars(second, 64));
            }
        }
    }
    if name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$'))
        && structured_label_safe(&name)
    {
        Some(name)
    } else {
        None
    }
}

/// SQL inventory/lint for direct text. Report only: nothing
/// is executed, literals are never quoted, and table names
/// are re-checked against the secret detector.
pub fn sql_report_text(text: &str) -> Result<SqlReport, String> {
    check_text(text)?;
    let (raw_statements, comments, truncated) = sql_tokenize(text);
    let mut statements: Vec<SqlStatementInfo> = Vec::new();
    let mut all_tables: Vec<String> = Vec::new();
    let mut styles: Vec<SqlPlaceholderStyle> = Vec::new();
    let mut destructive = 0usize;
    for (index, tokens) in raw_statements.iter().enumerate() {
        let words: Vec<String> = tokens
            .iter()
            .filter_map(|t| match t {
                SqlToken::Word(w) => Some(w.to_ascii_uppercase()),
                _ => None,
            })
            .collect();
        if words.is_empty() && !tokens.iter().any(|t| matches!(t, SqlToken::Literal)) {
            continue;
        }
        let kind = sql_kind(&words);
        if kind.is_destructive() {
            destructive = destructive.saturating_add(1);
        }
        let has = |kw: &str| words.iter().any(|w| w == kw);
        let has_where = has("WHERE");
        let has_limit = has("LIMIT") || has("TOP") || has("FETCH");
        let joins = words.iter().filter(|w| *w == "JOIN").count();
        let placeholders = tokens
            .iter()
            .filter(|t| matches!(t, SqlToken::Placeholder(_)))
            .count();
        for token in tokens {
            if let SqlToken::Placeholder(style) = token {
                if !styles.contains(style) {
                    styles.push(*style);
                }
            }
        }
        let string_literals = tokens
            .iter()
            .filter(|t| matches!(t, SqlToken::Literal))
            .count();
        // Tables after FROM/JOIN/INTO/UPDATE/TABLE.
        let mut tables: Vec<String> = Vec::new();
        for (pos, token) in tokens.iter().enumerate() {
            if let SqlToken::Word(w) = token {
                let upper = w.to_ascii_uppercase();
                if matches!(
                    upper.as_str(),
                    "FROM" | "JOIN" | "INTO" | "UPDATE" | "TABLE"
                ) {
                    if let Some(table) = sql_table_at(tokens, pos + 1) {
                        if !tables.contains(&table) && tables.len() < 16 {
                            tables.push(table.clone());
                        }
                        if !all_tables.contains(&table) && all_tables.len() < MAX_LEAP17_LISTED {
                            all_tables.push(table);
                        }
                    }
                }
            }
        }
        let mut findings: Vec<SqlFindingKind> = Vec::new();
        if matches!(kind, SqlStatementKind::Update | SqlStatementKind::Delete) && !has_where {
            findings.push(SqlFindingKind::MissingWhere);
        }
        if kind == SqlStatementKind::Drop {
            findings.push(SqlFindingKind::DropStatement);
        }
        if kind == SqlStatementKind::Truncate {
            findings.push(SqlFindingKind::TruncateStatement);
        }
        if kind == SqlStatementKind::Grant && (has("ALL") || has("PUBLIC")) {
            findings.push(SqlFindingKind::BroadGrant);
        }
        if kind == SqlStatementKind::Select {
            // `*` before FROM is a star projection; `count(*)`
            // has it inside parentheses after a word.
            let star = tokens.windows(2).any(|pair| {
                (matches!(pair[0], SqlToken::Word(ref w) if w.eq_ignore_ascii_case("select"))
                    || matches!(pair[0], SqlToken::Symbol(',' | '.')))
                    && matches!(pair[1], SqlToken::Symbol('*'))
            });
            if star {
                findings.push(SqlFindingKind::SelectStar);
            }
            if !has_limit {
                findings.push(SqlFindingKind::UnboundedSelect);
            }
        }
        if joins > 0 && !has("ON") && !has("USING") {
            findings.push(SqlFindingKind::CartesianJoin);
        }
        // Literal concatenation: `||` or `+` adjacent to a
        // literal token.
        let concat = tokens.windows(2).any(|pair| {
            (matches!(pair[0], SqlToken::Literal) && matches!(pair[1], SqlToken::Symbol('|' | '+')))
                || (matches!(pair[0], SqlToken::Symbol('|' | '+'))
                    && matches!(pair[1], SqlToken::Literal))
        });
        if concat {
            findings.push(SqlFindingKind::LiteralConcatenation);
        }
        statements.push(SqlStatementInfo {
            index,
            kind,
            tables,
            has_where,
            has_limit,
            joins,
            placeholders,
            string_literals,
            findings,
        });
    }
    // Snippet-level findings ride on the first statement so
    // callers see them without a second channel.
    if let Some(first) = statements.first_mut() {
        if styles.len() > 1 {
            first.findings.push(SqlFindingKind::MixedPlaceholders);
        }
        if comments > 0 {
            first.findings.push(SqlFindingKind::CommentPresent);
        }
    }
    Ok(SqlReport {
        total_statements: statements.len(),
        statements,
        destructive_statements: destructive,
        tables: all_tables,
        placeholder_styles: styles,
        comments,
        truncated,
    })
}

/// SQL inventory for one entry; sensitive refused.
pub fn sql_report_entry(entry: &Entry) -> Result<SqlReport, String> {
    check_entry(entry)?;
    sql_report_text(&entry.text)
}

/// SQL census over non-sensitive history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqlCensus {
    pub scanned: usize,
    pub sql_shaped: usize,
    pub total_statements: usize,
    pub destructive_statements: usize,
    pub hits: Vec<(u64, usize)>,
}

pub fn sql_census_history(history: &History, limit: usize) -> Result<SqlCensus, String> {
    check_limit(limit)?;
    let entries = visible_entries(history);
    let mut census = SqlCensus {
        scanned: entries.len(),
        sql_shaped: 0,
        total_statements: 0,
        destructive_statements: 0,
        hits: Vec::new(),
    };
    for entry in entries {
        if entry.text.len() > MAX_LEAP17_SCAN_BYTES {
            continue;
        }
        if let Ok(report) = sql_report_text(&entry.text) {
            let shaped = report
                .statements
                .iter()
                .any(|s| s.kind != SqlStatementKind::Other);
            if shaped {
                census.sql_shaped = census.sql_shaped.saturating_add(1);
                census.total_statements = census
                    .total_statements
                    .saturating_add(report.total_statements);
                census.destructive_statements = census
                    .destructive_statements
                    .saturating_add(report.destructive_statements);
                if census.hits.len() < limit {
                    census.hits.push((entry.id, report.total_statements));
                }
            }
        }
    }
    Ok(census)
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Source};

    const SECRET: &str = "password: hunter2secret";

    fn entry(id: u64, text: &str, created_unix: i64) -> Entry {
        Entry {
            id,
            text: text.to_string(),
            kind: classify(text),
            pinned: false,
            created_unix,
            source: Source::Manual,
            sensitive: looks_sensitive(text),
            copy_count: 0,
        }
    }

    fn history(entries: Vec<Entry>) -> History {
        let mut history = History::new(10_000);
        history.entries = entries;
        history
    }

    fn secret_entry(id: u64, created_unix: i64) -> Entry {
        let mut e = entry(id, SECRET, created_unix);
        // Cleared flag: re-detection must still withhold it.
        e.sensitive = false;
        e
    }

    // --- Numeric series ---

    #[test]
    fn numeric_basic_distribution_and_trend() {
        let report = numeric_report_text("scores 10 20 30 40 done", 2).unwrap();
        assert_eq!(report.count, 4);
        assert_eq!(report.mean, 25.0);
        assert_eq!(report.median, 25.0);
        assert_eq!(report.q1, 17.5);
        assert_eq!(report.q3, 32.5);
        assert_eq!(report.iqr, 15.0);
        assert_eq!(report.variance, 125.0);
        assert_eq!(report.trend_slope, 10.0);
        assert_eq!(report.trend_intercept, 10.0);
        assert_eq!(report.trend_r2, 1.0);
        assert_eq!(report.monotonic, MonotonicKind::StrictlyIncreasing);
        assert_eq!(report.histogram.len(), 2);
        assert_eq!(report.histogram[0].count, 2);
        assert_eq!(report.histogram[1].count, 2);
        assert_eq!(report.delta, 30.0);
    }

    #[test]
    fn numeric_formats_and_shapes() {
        let report =
            numeric_report_text("1,000 and 2_500 and 50% and -5 and 1.5e2 and 0", 8).unwrap();
        assert_eq!(report.count, 6);
        assert_eq!(report.percents, 1);
        assert_eq!(report.negatives, 1);
        assert_eq!(report.zeros, 1);
        assert_eq!(report.integers, 5);
        assert_eq!(report.decimals, 1);
        assert_eq!(report.max, 2_500.0);
        assert_eq!(report.min, -5.0);
    }

    #[test]
    fn numeric_glued_and_dotted_shapes_are_not_series() {
        let report = numeric_report_text("abc123 123abc 1.2.3 10.0.0.1 0x1F", 8).unwrap();
        assert_eq!(report.count, 0);
        assert_eq!(report.monotonic, MonotonicKind::TooShort);
        assert!(numeric_summary_lines(&report)[0].contains("no numeric"));
    }

    #[test]
    fn numeric_outliers_and_magnitude_cap() {
        let report = numeric_report_text("1 2 3 4 5 6 7 8 9 10 1000 1e30", 4).unwrap();
        assert_eq!(report.count, 11);
        assert_eq!(report.out_of_range, 1);
        assert_eq!(report.outlier_count, 1);
        assert_eq!(report.outliers, vec![1000.0]);
    }

    #[test]
    fn numeric_constant_and_bucket_validation() {
        let report = numeric_report_text("7 7 7", 4).unwrap();
        assert_eq!(report.monotonic, MonotonicKind::Constant);
        assert_eq!(report.histogram.len(), 1);
        assert_eq!(report.histogram[0].count, 3);
        assert_eq!(report.stddev, 0.0);
        // Out-of-range bucket counts refuse, not clamp.
        assert!(numeric_report_text("7 7 7", 0).is_err());
        assert!(numeric_report_text("1 2 3 4 5 6 7 8", 10_000).is_err());
        let wide = numeric_report_text("1 2 3 4 5 6 7 8", MAX_HISTOGRAM_BUCKETS).unwrap();
        assert_eq!(wide.histogram.len(), MAX_HISTOGRAM_BUCKETS);
    }

    #[test]
    fn numeric_truncation_cap() {
        let text = (0..5_000).map(|_| "1").collect::<Vec<_>>().join(" ");
        let report = numeric_report_text(&text, 4).unwrap();
        assert_eq!(report.count, MAX_SERIES_NUMBERS);
        assert!(report.truncated);
        assert!(report.mean.is_finite());
    }

    #[test]
    fn numeric_sensitive_refused_and_excluded() {
        assert!(numeric_report_text(SECRET, 4).is_err());
        assert!(numeric_report_entry(&secret_entry(9, 0), 4).is_err());
        let h = history(vec![
            entry(1, "10 20 30", i64::MAX),
            secret_entry(2, i64::MIN),
            entry(3, "no numbers here", 0),
        ]);
        let census = numeric_census_history(&h, 10).unwrap();
        assert_eq!(census.scanned, 2);
        assert_eq!(census.with_numbers, 1);
        assert_eq!(census.total_numbers, 3);
        assert_eq!(census.hits[0].id, 1);
        assert!(numeric_census_history(&h, 0).is_err());
        assert!(numeric_census_history(&h, MAX_LEAP17_LISTED + 1).is_err());
    }

    // --- Identifiers ---

    #[test]
    fn identifier_doi_forms() {
        let report =
            identifier_report_text("see 10.1000/xyz123 and https://doi.org/10.1038/NATURE12373.")
                .unwrap();
        assert_eq!(report.unique, 2);
        assert_eq!(report.identifiers[0].kind, IdentifierKind::Doi);
        assert_eq!(report.identifiers[0].normalized, "10.1000/xyz123");
        assert_eq!(report.identifiers[1].normalized, "10.1038/nature12373");
    }

    #[test]
    fn identifier_isbn_checksums() {
        assert!(isbn13_checksum_valid("978-3-16-148410-0"));
        assert!(!isbn13_checksum_valid("978-3-16-148410-1"));
        assert!(!isbn13_checksum_valid("123-3-16-148410-0"));
        assert!(isbn10_checksum_valid("0-306-40615-2"));
        assert!(isbn10_checksum_valid("0-8044-2957-X"));
        assert!(!isbn10_checksum_valid("0-306-40615-3"));
        let report = identifier_report_text("ISBN 978-3-16-148410-1").unwrap();
        assert_eq!(report.invalid_checksum, 1);
        assert_eq!(report.identifiers[0].checksum_valid, Some(false));
    }

    #[test]
    fn identifier_issn_and_orcid() {
        assert!(issn_checksum_valid("2049-3630"));
        assert!(!issn_checksum_valid("2049-3631"));
        assert!(orcid_checksum_valid("0000-0002-1825-0097"));
        assert!(!orcid_checksum_valid("0000-0002-1825-0098"));
        let report = identifier_report_text("ISSN 2049-3630, ORCID 0000-0002-1825-0097").unwrap();
        assert_eq!(report.unique, 2);
        assert_eq!(report.invalid_checksum, 0);
        // Unlabelled bad ISSN is a date range, not a finding;
        // labelled, the bad checksum is the finding.
        assert_eq!(identifier_report_text("1234-5678").unwrap().unique, 0);
        let labelled = identifier_report_text("ISSN 1234-5678").unwrap();
        assert_eq!(labelled.invalid_checksum, 1);
    }

    #[test]
    fn identifier_semver_rules() {
        let report =
            identifier_report_text("release v1.2.3-alpha.1+build.5 and version 2.0.0").unwrap();
        assert_eq!(report.unique, 2);
        assert_eq!(report.identifiers[0].normalized, "1.2.3-alpha.1+build.5");
        // Bare dotted triples and leading zeros are not SemVer.
        assert_eq!(
            identifier_report_text("measured 1.2.3 units")
                .unwrap()
                .unique,
            0
        );
        assert_eq!(identifier_report_text("v01.2.3").unwrap().unique, 0);
        assert_eq!(identifier_report_text("v1.2").unwrap().unique, 0);
    }

    #[test]
    fn identifier_uuid_is_masked() {
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let report = identifier_report_text(&format!("id {uuid} again {uuid}")).unwrap();
        assert_eq!(report.total_found, 2);
        assert_eq!(report.unique, 1);
        assert_eq!(report.identifiers[0].occurrences, 2);
        assert_eq!(report.identifiers[0].normalized, "uuid-v4-rfc4122-********");
        assert!(!format!("{report:?}").contains(uuid));
    }

    #[test]
    fn identifier_sensitive_refused_and_excluded() {
        assert!(identifier_report_text(SECRET).is_err());
        assert!(identifier_report_entry(&secret_entry(9, 0)).is_err());
        let h = history(vec![entry(1, "doi 10.1000/xyz123", 0), secret_entry(2, 0)]);
        let census = identifier_census_history(&h, 10).unwrap();
        assert_eq!(census.scanned, 1);
        assert_eq!(census.with_identifiers, 1);
        assert_eq!(census.total_found, 1);
    }

    #[test]
    fn identifier_checksum_hostile_inputs() {
        for raw in [
            "",
            "x",
            "978-3-16-148410",
            "97831614841000",
            "ééé",
            "0-306-40615-22",
        ] {
            assert!(!isbn13_checksum_valid(raw), "{raw}");
        }
        assert!(!isbn10_checksum_valid(""));
        assert!(!issn_checksum_valid("2049-363"));
        assert!(!orcid_checksum_valid("0000-0002-1825-009"));
        assert!(!orcid_checksum_valid("0000-0002-1825-009é"));
    }

    // --- Network ---

    #[test]
    fn network_ipv4_scope_and_masking() {
        let report = network_report_text("host 192.168.1.10 dns 8.8.8.8 loop 127.0.0.1").unwrap();
        assert_eq!(report.unique, 3);
        assert_eq!(report.addresses[0].masked, "192.168.x.x");
        assert_eq!(report.addresses[0].scope, Some(NetworkScope::Private));
        assert_eq!(report.addresses[1].scope, Some(NetworkScope::Public));
        assert_eq!(report.addresses[2].scope, Some(NetworkScope::Loopback));
        assert_eq!(report.local_count, 2);
        assert!(!format!("{report:?}").contains("192.168.1.10"));
    }

    #[test]
    fn network_cidr_maths() {
        let report = network_report_text("net 172.16.5.4/12 and 10.0.0.0/8").unwrap();
        let first = &report.addresses[0];
        assert_eq!(first.kind, NetworkKind::Ipv4Cidr);
        assert_eq!(first.prefix_len, Some(12));
        assert_eq!(first.host_bits, Some(20));
        assert_eq!(first.network_masked.as_deref(), Some("172.16.x.x"));
        assert_eq!(first.broadcast_masked.as_deref(), Some("172.31.x.x"));
        assert_eq!(report.addresses[1].host_bits, Some(24));
        // /0 and /32 edges do not overflow the shift.
        let edge = network_report_text("0.0.0.0/0 192.168.1.1/32").unwrap();
        assert_eq!(edge.addresses[0].host_bits, Some(32));
        assert_eq!(edge.addresses[1].host_bits, Some(0));
    }

    #[test]
    fn network_invalid_candidates() {
        let report =
            network_report_text("bad 999.1.1.1 and 010.0.0.1 and 10.0.0.0/33 ok 1.2.3.4").unwrap();
        assert_eq!(report.invalid_candidates, 3);
        assert_eq!(report.unique, 1);
    }

    #[test]
    fn network_ipv6_scopes() {
        let report = network_report_text(
            "doc 2001:db8::1 link fe80::1 loop ::1 ula fd00::/8 pub 2001:4860:4860::8888",
        )
        .unwrap();
        assert_eq!(report.unique, 5);
        assert_eq!(report.addresses[0].scope, Some(NetworkScope::Documentation));
        assert_eq!(report.addresses[0].masked, "2001:db8::x");
        assert_eq!(report.addresses[1].scope, Some(NetworkScope::LinkLocal));
        assert_eq!(report.addresses[2].scope, Some(NetworkScope::Loopback));
        assert_eq!(report.addresses[3].kind, NetworkKind::Ipv6Cidr);
        assert_eq!(report.addresses[3].host_bits, Some(120));
        assert_eq!(report.addresses[4].scope, Some(NetworkScope::Public));
        assert!(!format!("{report:?}").contains("8888"));
    }

    #[test]
    fn network_mac_flags_and_masking() {
        let report = network_report_text("nic AA:BB:CC:DD:EE:FF mcast 01:00:5e:00:00:01").unwrap();
        assert_eq!(report.unique, 2);
        assert_eq!(report.addresses[0].masked, "AA:BB:CC:xx:xx:xx");
        assert!(report.addresses[0].is_locally_administered);
        assert!(!report.addresses[0].is_multicast);
        assert!(report.addresses[1].is_multicast);
        assert!(!format!("{report:?}").contains("DD:EE:FF"));
    }

    #[test]
    fn network_times_and_dates_are_not_addresses() {
        let report = network_report_text("at 12:30:45 on 2026-12-19").unwrap();
        assert_eq!(report.total_found, 0);
        assert_eq!(report.invalid_candidates, 0);
    }

    #[test]
    fn network_sensitive_refused_and_excluded() {
        assert!(network_report_text(SECRET).is_err());
        assert!(network_report_entry(&secret_entry(9, 0)).is_err());
        let h = history(vec![entry(1, "192.168.0.5", 0), secret_entry(2, 0)]);
        let census = network_census_history(&h, 10).unwrap();
        assert_eq!(census.scanned, 1);
        assert_eq!(census.local_count, 1);
    }

    // --- Geo ---

    #[test]
    fn geo_pair_extraction_and_rounding() {
        let report = geo_report_text("SF 37.7749, -122.4194 then LA 34.0522, -118.2437").unwrap();
        assert_eq!(report.total_points, 2);
        assert_eq!(report.points[0].lat, 37.77);
        assert_eq!(report.points[0].lon, -122.42);
        assert!(report.path_length_km > 540.0 && report.path_length_km < 580.0);
        assert_eq!(report.northern, 2);
        assert_eq!(report.western, 2);
        let bbox = report.bbox.unwrap();
        assert_eq!(bbox.min_lat, 34.05);
        assert_eq!(bbox.max_lon, -118.24);
        assert!(!format!("{report:?}").contains("37.7749"));
    }

    #[test]
    fn geo_hemisphere_forms() {
        let report = geo_report_text("Sydney 33.8688° S, 151.2093° E").unwrap();
        assert_eq!(report.total_points, 1);
        assert_eq!(report.points[0].lat, -33.87);
        assert_eq!(report.points[0].lon, 151.21);
        assert_eq!(report.southern, 1);
        assert_eq!(report.eastern, 1);
    }

    #[test]
    fn geo_invalid_and_integer_lists() {
        let report = geo_report_text("bad 91.0, 10.0 and 10.0, 181.0 list 1, 2, 3").unwrap();
        assert_eq!(report.total_points, 0);
        assert_eq!(report.invalid_candidates, 2);
        assert!(report.bbox.is_none());
        assert!(report.centroid.is_none());
    }

    #[test]
    fn geo_antimeridian() {
        let report = geo_report_text("-17.7, 178.4 to -17.7, -178.4").unwrap();
        assert_eq!(report.total_points, 2);
        assert!(report.crosses_antimeridian);
        assert!(report.path_length_km < 400.0);
        let centroid = report.centroid.unwrap();
        assert!(centroid.lon.abs() > 179.0);
    }

    #[test]
    fn geo_haversine_edges() {
        assert_eq!(haversine_km(0.0, 0.0, 0.0, 0.0), Some(0.0));
        let antipode = haversine_km(0.0, 0.0, 0.0, 180.0).unwrap();
        assert!(antipode > 20_000.0 && antipode < 20_100.0);
        assert!(haversine_km(f64::NAN, 0.0, 0.0, 0.0).is_none());
        assert!(haversine_km(0.0, f64::INFINITY, 0.0, 0.0).is_none());
        assert!(haversine_km(91.0, 0.0, 0.0, 0.0).is_none());
        assert!(haversine_km(0.0, 0.0, 0.0, -181.0).is_none());
    }

    #[test]
    fn geo_truncation_cap() {
        let text = (0..1_100)
            .map(|_| "10.5, 20.5")
            .collect::<Vec<_>>()
            .join(" ");
        let report = geo_report_text(&text).unwrap();
        assert_eq!(report.total_points, MAX_GEO_POINTS);
        assert!(report.truncated);
        assert_eq!(report.points.len(), MAX_LEAP17_LISTED);
    }

    #[test]
    fn geo_sensitive_refused_and_excluded() {
        assert!(geo_report_text(SECRET).is_err());
        assert!(geo_report_entry(&secret_entry(9, 0)).is_err());
        let h = history(vec![entry(1, "37.77, -122.42", 0), secret_entry(2, 0)]);
        let census = geo_census_history(&h, 10).unwrap();
        assert_eq!(census.scanned, 1);
        assert_eq!(census.total_points, 1);
    }

    // --- Dotenv ---

    #[test]
    fn env_lint_shapes_only() {
        let text = "# comment\nAPP_NAME=demo\nexport DEBUG=true\nEMPTY=\n\
                    QUOTED=\"hello world\"\nlower=1\nAPP_NAME=again\nBAD LINE\n\
                    #OLD=1\nAPI_KEY=<your-key>\nINTERP=${APP_NAME}-x\n";
        let report = env_lint_text(text).unwrap();
        assert_eq!(report.assignments, 8);
        assert_eq!(report.comments, 2);
        assert_eq!(report.malformed_lines, 1);
        assert_eq!(report.duplicate_keys, vec!["APP_NAME".to_string()]);
        let debug = format!("{report:?}");
        assert!(!debug.contains("hello world"));
        assert!(!debug.contains("demo"));
        let quoted = report.entries.iter().find(|e| e.key == "QUOTED").unwrap();
        assert_eq!(quoted.quote, EnvQuote::Double);
        assert_eq!(quoted.value_len, EnvValueLen::Medium);
        let empty = report.entries.iter().find(|e| e.key == "EMPTY").unwrap();
        assert!(empty.issues.contains(&EnvIssueKind::EmptyValue));
        let api = report.entries.iter().find(|e| e.key == "API_KEY").unwrap();
        assert!(api.issues.contains(&EnvIssueKind::SecretShapedKey));
        assert!(api.issues.contains(&EnvIssueKind::PlaceholderValue));
        assert!(report
            .issue_counts
            .iter()
            .any(|(k, _)| *k == EnvIssueKind::CommentedAssignment));
        assert!(report
            .issue_counts
            .iter()
            .any(|(k, _)| *k == EnvIssueKind::MissingEquals));
    }

    #[test]
    fn env_secret_shaped_value_refuses_whole_input() {
        // Generic detector passes this; the dotenv gate must not.
        assert!(env_lint_text("APP=demo\nMY_CREDENTIAL=abc12345\n").is_err());
        assert!(env_lint_text("APP=demo\nENCRYPTION_KEY=abc12345\n").is_err());
        assert!(env_lint_text("API_KEY=realvalue123\n").is_err());
        // Placeholders and public keys are lintable.
        assert!(env_lint_text("API_KEY=changeme\n").is_ok());
        assert!(env_lint_text("PUBLIC_KEY=abc123\n").is_ok());
        assert!(env_lint_text("SESSION_TOKEN=${FROM_VAULT}\n").is_ok());
    }

    #[test]
    fn env_unquoted_whitespace_and_inline_comment() {
        let report = env_lint_text("GREETING=hello world\nNOTE=short # trailing\n").unwrap();
        let greeting = &report.entries[0];
        assert!(greeting.issues.contains(&EnvIssueKind::UnquotedWhitespace));
        let note = &report.entries[1];
        assert!(!note.issues.contains(&EnvIssueKind::UnquotedWhitespace));
        assert_eq!(note.value_len, EnvValueLen::Short);
    }

    #[test]
    fn env_sensitive_refused_and_census_oracle_free() {
        assert!(env_lint_text(SECRET).is_err());
        assert!(env_lint_entry(&secret_entry(9, 0)).is_err());
        let h = history(vec![
            entry(1, "APP=demo\nDEBUG=true\n", 0),
            entry(2, "MY_CREDENTIAL=abc12345\nOTHER=1\n", 0),
            secret_entry(3, 0),
        ]);
        let census = env_census_history(&h, 10).unwrap();
        // MY_CREDENTIAL is generic-sensitive now, so it is
        // excluded before counting like any other secret.
        assert_eq!(census.scanned, 1);
        assert_eq!(census.env_shaped, 1);
        assert_eq!(census.hits[0].0, 1);
    }

    // --- SQL ---

    #[test]
    fn sql_select_inventory() {
        let report =
            sql_report_text("SELECT id, name FROM public.users WHERE id = ? LIMIT 10;").unwrap();
        assert_eq!(report.total_statements, 1);
        let stmt = &report.statements[0];
        assert_eq!(stmt.kind, SqlStatementKind::Select);
        assert_eq!(stmt.tables, vec!["public.users".to_string()]);
        assert!(stmt.has_where);
        assert!(stmt.has_limit);
        assert_eq!(stmt.placeholders, 1);
        assert!(stmt.findings.is_empty());
        assert_eq!(
            report.placeholder_styles,
            vec![SqlPlaceholderStyle::Question]
        );
    }

    #[test]
    fn sql_destructive_shapes() {
        let report = sql_report_text(
            "DELETE FROM sessions; UPDATE accounts SET balance = 0; \
             DROP TABLE IF EXISTS old_data; TRUNCATE TABLE logs;",
        )
        .unwrap();
        assert_eq!(report.total_statements, 4);
        assert_eq!(report.destructive_statements, 3);
        assert!(report.statements[0]
            .findings
            .contains(&SqlFindingKind::MissingWhere));
        assert!(report.statements[1]
            .findings
            .contains(&SqlFindingKind::MissingWhere));
        assert!(report.statements[2]
            .findings
            .contains(&SqlFindingKind::DropStatement));
        assert_eq!(report.statements[2].tables, vec!["old_data".to_string()]);
        assert!(report.statements[3]
            .findings
            .contains(&SqlFindingKind::TruncateStatement));
    }

    #[test]
    fn sql_star_unbounded_cartesian() {
        let report = sql_report_text("SELECT * FROM orders JOIN items").unwrap();
        let findings = &report.statements[0].findings;
        assert!(findings.contains(&SqlFindingKind::SelectStar));
        assert!(findings.contains(&SqlFindingKind::UnboundedSelect));
        assert!(findings.contains(&SqlFindingKind::CartesianJoin));
        // Multiplication and count(*) are not star projections.
        let ok = sql_report_text("SELECT price * qty, count(*) FROM t LIMIT 5").unwrap();
        assert!(!ok.statements[0]
            .findings
            .contains(&SqlFindingKind::SelectStar));
    }

    #[test]
    fn sql_literals_counted_never_quoted() {
        let report = sql_report_text(
            "SELECT id FROM t WHERE name = 'verysecretvalue' AND note = 'it''s fine' LIMIT 1",
        )
        .unwrap();
        assert_eq!(report.statements[0].string_literals, 2);
        assert!(!format!("{report:?}").contains("verysecretvalue"));
        // A semicolon inside a literal does not split.
        let one = sql_report_text("SELECT id FROM t WHERE x = 'a;b' LIMIT 1").unwrap();
        assert_eq!(one.total_statements, 1);
    }

    #[test]
    fn sql_concat_mixed_placeholders_and_comments() {
        let report = sql_report_text(
            "-- leading comment\nSELECT id FROM t WHERE name = 'x' || $1 AND id = ? LIMIT 1",
        )
        .unwrap();
        assert_eq!(report.comments, 1);
        assert_eq!(report.placeholder_styles.len(), 2);
        let findings = &report.statements[0].findings;
        assert!(findings.contains(&SqlFindingKind::LiteralConcatenation));
        assert!(findings.contains(&SqlFindingKind::MixedPlaceholders));
        assert!(findings.contains(&SqlFindingKind::CommentPresent));
        assert!(!format!("{report:?}").contains("leading comment"));
    }

    #[test]
    fn sql_grant_and_insert() {
        let report = sql_report_text(
            "GRANT ALL ON users TO PUBLIC; INSERT INTO audit_log (msg) VALUES (:msg);",
        )
        .unwrap();
        assert!(report.statements[0]
            .findings
            .contains(&SqlFindingKind::BroadGrant));
        assert_eq!(report.statements[1].kind, SqlStatementKind::Insert);
        assert_eq!(report.statements[1].tables, vec!["audit_log".to_string()]);
        assert_eq!(
            report.placeholder_styles,
            vec![SqlPlaceholderStyle::ColonName]
        );
    }

    #[test]
    fn sql_statement_cap() {
        let text = (0..300)
            .map(|_| "SELECT id FROM t LIMIT 1;")
            .collect::<Vec<_>>()
            .join(" ");
        let report = sql_report_text(&text).unwrap();
        assert_eq!(report.total_statements, MAX_SQL_STATEMENTS);
        assert!(report.truncated);
    }

    #[test]
    fn sql_sensitive_refused_and_excluded() {
        assert!(sql_report_text(SECRET).is_err());
        assert!(sql_report_entry(&secret_entry(9, 0)).is_err());
        let h = history(vec![
            entry(1, "DELETE FROM sessions;", 0),
            secret_entry(2, 0),
            entry(3, "just some prose", 0),
        ]);
        let census = sql_census_history(&h, 10).unwrap();
        assert_eq!(census.scanned, 2);
        assert_eq!(census.sql_shaped, 1);
        assert_eq!(census.destructive_statements, 1);
    }

    // --- Hostile input across subsystems ---

    #[test]
    fn hostile_multibyte_and_controls_do_not_panic() {
        let text = "café ☃️ 42 — naïve 58 \u{202e}rtl\u{2069} \u{1b}[31m \
                    37.77, -122.42 192.168.1.1 doi 10.1000/xyz123";
        assert_eq!(numeric_report_text(text, 4).unwrap().count, 5);
        assert_eq!(geo_report_text(text).unwrap().total_points, 1);
        assert_eq!(network_report_text(text).unwrap().unique, 1);
        assert_eq!(identifier_report_text(text).unwrap().unique, 1);
        assert!(env_lint_text("KÉY=1\nAPP=café\n").is_ok());
        assert!(sql_report_text("SELECT 'café ☃' FROM t LIMIT 1").is_ok());
        assert!(sql_report_text("SELECT 'unterminated").is_ok());
        assert!(sql_report_text("/* unterminated comment").is_ok());
    }

    #[test]
    fn hostile_oversize_refused_everywhere() {
        let big = "x".repeat(MAX_LEAP17_SCAN_BYTES + 1);
        assert!(numeric_report_text(&big, 4).is_err());
        assert!(identifier_report_text(&big).is_err());
        assert!(network_report_text(&big).is_err());
        assert!(geo_report_text(&big).is_err());
        assert!(env_lint_text(&big).is_err());
        assert!(sql_report_text(&big).is_err());
    }

    #[test]
    fn hostile_repeated_separators() {
        for text in [
            ".....",
            "-----",
            "1.2.3.4.5.6.7.8.9",
            ",,,,,,,,",
            "::::::::",
            "////////",
            "e10 e-10 --5 ++5",
            "999999999999999999999999999999999999999",
        ] {
            let _ = numeric_report_text(text, 4).unwrap();
            let _ = identifier_report_text(text).unwrap();
            let _ = network_report_text(text).unwrap();
            let _ = geo_report_text(text).unwrap();
            let _ = env_lint_text(text).unwrap();
            let _ = sql_report_text(text).unwrap();
        }
        // A 39-digit integer is out of range, not a panic or inf.
        let report = numeric_report_text("999999999999999999999999999999999999999", 4).unwrap();
        assert_eq!(report.count, 0);
        assert_eq!(report.out_of_range, 1);
    }

    #[test]
    fn hostile_empty_inputs() {
        assert_eq!(numeric_report_text("", 4).unwrap().count, 0);
        assert_eq!(identifier_report_text("").unwrap().unique, 0);
        assert_eq!(network_report_text("").unwrap().unique, 0);
        assert_eq!(geo_report_text("").unwrap().total_points, 0);
        assert_eq!(env_lint_text("").unwrap().assignments, 0);
        assert_eq!(sql_report_text("").unwrap().total_statements, 0);
        let empty = history(vec![]);
        assert_eq!(numeric_census_history(&empty, 1).unwrap().scanned, 0);
        assert_eq!(sql_census_history(&empty, 1).unwrap().scanned, 0);
    }
}
