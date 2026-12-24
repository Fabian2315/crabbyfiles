//! Leap-15 depth: temporal rhythm analytics (hour-of-week
//! matrix, kind-transition Markov chain, inter-arrival
//! percentiles, active-day streaks), TF-IDF topic extraction
//! with co-occurrence, line-containment clustering (subset /
//! prefix / suffix relations with keeper recommendation),
//! snapshot-diff auditing between two histories, encoding
//! forensics (BOM, line endings, mojibake, invisible
//! controls) with a repair plan, and value-density eviction
//! simulation under count/byte budgets.
//!
//! None of this duplicates earlier leaps: usage analytics
//! (Leap-7) forecast volume but never modelled *when* in the
//! week or *what follows what*; fingerprinting (Leap-8)
//! clusters by shingle Jaccard, not by containment; the CRDT
//! merge (Leap-14) reconciles replicas, it does not audit
//! the difference between two snapshots; retention
//! simulation (Leap-7/12) evicts by age/cap order, never by
//! retained value per byte; and no earlier module extracts
//! topics or inspects encoding hygiene.
//!
//! Privacy stance, stricter than the library average:
//! effective-sensitive entries (stored flag OR re-detection
//! from the text, see [`Entry::is_sensitive`]) are excluded
//! from every subsystem here *before* any scanning,
//! tokenising, fingerprinting, comparing or counting. They
//! are never exported, searched, transformed, merged or
//! revealed, and unlike some older reports these reports do
//! not even carry a withheld count: a caller cannot learn
//! how many sensitive entries exist, how large they are, or
//! whether a given id is sensitive. Per-entry entry points
//! refuse sensitive entries, and the id-based lookup uses
//! one indistinguishable error for "missing" and
//! "sensitive", so it cannot be used as an oracle.
//! Anti-laundering: text handed in directly is refused when
//! it looks sensitive, snapshot ids that are sensitive on
//! *either* side vanish from both sides of the diff, and no
//! report carries entry text, text hashes, or transformed
//! output -- only ids, counts, scores and shape labels.
//!
//! Hostile-input hardening: every scan is capped, all
//! arithmetic is checked or saturating, ratios are clamped
//! to finite ranges, parsing is char-based (never byte
//! slicing at non-ASCII boundaries), and timestamps before
//! the epoch or in the future are bucketed rather than
//! subtracted blindly.

use crate::model::{looks_sensitive, Entry, EntryKind, History};
use std::collections::{HashMap, HashSet};

/// Entries considered by one Leap-15 history scan. Real
/// histories cap far below this; the bound keeps a
/// hand-built history from turning a report into an
/// unbounded scan. Newest entries win.
pub const MAX_LEAP15_ENTRIES: usize = 5_000;
/// Bytes of one entry scanned by tokenising / line-set /
/// encoding work. Entries cap at 256 KiB in the model; the
/// signals here live well inside this bound.
pub const MAX_LEAP15_SCAN_BYTES: usize = 64 * 1024;
/// Tokens kept from one entry during topic extraction.
pub const MAX_LEAP15_TOKENS_PER_ENTRY: usize = 2_048;
/// Distinct terms retained in a topic vocabulary. Beyond
/// this, new terms are dropped (existing counts still grow)
/// so a hostile history cannot grow the map without limit.
pub const MAX_LEAP15_VOCABULARY: usize = 20_000;
/// Lines kept from one entry during containment work.
pub const MAX_LEAP15_LINES_PER_ENTRY: usize = 1_024;
/// Entries pairwise-compared by containment clustering.
/// Pairwise work is quadratic, so this is deliberately
/// smaller than the general scan cap; truncation is
/// reported, never silent.
pub const MAX_CONTAINMENT_ENTRIES: usize = 512;
/// Ids / edges / terms listed in any one report. Totals are
/// always reported separately from the capped lists.
pub const MAX_LEAP15_LISTED: usize = 256;
/// Terms considered for co-occurrence pairing.
pub const MAX_COOCCURRENCE_TERMS: usize = 40;

const SECS_PER_DAY: i64 = 86_400;
const SECS_PER_HOUR: i64 = 3_600;

/// Non-sensitive entries of `history`, newest first as
/// stored, capped. This is the single gate every history
/// subsystem below passes through: sensitive entries are
/// dropped here, before any of their text is touched by
/// Leap-15 code. (`is_sensitive` itself re-runs the model's
/// detector, which is the established crate-wide gate.)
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
        if out.len() >= MAX_LEAP15_ENTRIES {
            break;
        }
        if entry.sensitive {
            continue;
        }
        if entry.text.len() > MAX_LEAP15_SCAN_BYTES {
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

/// Clamp a ratio into `[0, 1]`, mapping non-finite values
/// (zero denominators, overflow) to 0.
fn clamp_ratio(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// `part / whole` as a clamped ratio; 0 when `whole` is 0.
fn ratio(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        0.0
    } else {
        clamp_ratio(part as f64 / whole as f64)
    }
}

/// Stable index of a kind in `EntryKind::ALL` order, for
/// matrix-shaped reports.
fn kind_index(kind: EntryKind) -> usize {
    match kind {
        EntryKind::Url => 0,
        EntryKind::Email => 1,
        EntryKind::Path => 2,
        EntryKind::Color => 3,
        EntryKind::Number => 4,
        EntryKind::Code => 5,
        EntryKind::Text => 6,
    }
}

/// Truncate `text` to at most `max_bytes` without splitting
/// a char. Returns the whole text when it already fits.
fn scan_slice(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

// ----------------------------------------------------------------
// 1. Temporal rhythm analytics
// ----------------------------------------------------------------

/// Inter-arrival gap statistics over the chronological
/// sequence of visible entries. All values are seconds;
/// percentiles use the nearest-rank method on sorted gaps.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct InterArrivalStats {
    pub gaps: usize,
    pub min_secs: i64,
    pub max_secs: i64,
    pub mean_secs: f64,
    pub p50_secs: i64,
    pub p90_secs: i64,
    pub p99_secs: i64,
    /// Gaps of exactly zero seconds (same-second copies).
    pub zero_gaps: usize,
}

impl InterArrivalStats {
    fn empty() -> Self {
        Self {
            gaps: 0,
            min_secs: 0,
            max_secs: 0,
            mean_secs: 0.0,
            p50_secs: 0,
            p90_secs: 0,
            p99_secs: 0,
            zero_gaps: 0,
        }
    }
}

/// One row of the kind-transition Markov chain: after an
/// entry of `from`, the most likely next kind and how
/// often that transition was observed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NextKindPrediction {
    pub from: EntryKind,
    pub to: EntryKind,
    pub count: u32,
    /// `count / outgoing(from)`, in `[0, 1]`.
    pub probability: f64,
    /// Total transitions observed out of `from`.
    pub outgoing: u32,
}

/// Temporal rhythm of the visible history. Weekdays are
/// Monday-first (`0 = Monday .. 6 = Sunday`) and hours are
/// UTC: the model stores Unix seconds with no timezone, so
/// inventing a local offset would be dishonest. Callers
/// with a timezone can rotate the matrices themselves.
#[derive(Clone, Debug, PartialEq)]
pub struct RhythmReport {
    /// Visible entries considered.
    pub entries: usize,
    /// Sum of `copy_count` over visible entries.
    pub total_copies: u64,
    /// `hour_of_week[weekday][hour]` entry counts.
    pub hour_of_week: [[u32; 24]; 7],
    pub weekday_totals: [u32; 7],
    pub hour_totals: [u32; 24],
    /// Copy-weighted hour totals: an entry contributes
    /// `1 + copy_count`, so re-copied staples weigh more
    /// than one-off captures.
    pub copy_weighted_hours: [u64; 24],
    /// Busiest weekday / hour / single cell, when any entry
    /// was bucketed. Ties break toward the earlier slot.
    pub peak_weekday: Option<usize>,
    pub peak_hour: Option<usize>,
    pub peak_cell: Option<(usize, usize, u32)>,
    /// Share of bucketed entries on Saturday/Sunday.
    pub weekend_share: f64,
    /// Share of bucketed entries in hours 00..=05 UTC.
    pub night_share: f64,
    /// `transitions[from][to]` over the chronological
    /// visible sequence. Sensitive entries are excluded
    /// before sequencing, so a transition may span a
    /// withheld entry; nothing about it is revealed.
    pub transitions: [[u32; 7]; 7],
    pub transition_total: u32,
    /// Share of transitions where the kind did not change.
    pub self_transition_rate: f64,
    /// Most likely next kind per observed `from` kind,
    /// ordered by `EntryKind::ALL`.
    pub next_kind: Vec<NextKindPrediction>,
    pub inter_arrival: InterArrivalStats,
    /// Distinct UTC days with at least one visible entry.
    pub active_days: usize,
    /// Longest run of consecutive active days.
    pub longest_streak_days: usize,
    /// Run of consecutive active days ending at the most
    /// recent active day.
    pub current_streak_days: usize,
    /// Days from first to last bucketed entry, inclusive.
    pub span_days: i64,
    pub entries_per_active_day: f64,
    /// Visible entries dated after `now_unix`; excluded
    /// from every bucket above rather than trusted.
    pub future_dated: usize,
    /// Visible entries dated before the Unix epoch;
    /// likewise excluded from bucketing.
    pub pre_epoch: usize,
}

/// Weekday (Monday = 0) and hour (UTC) for a Unix
/// timestamp, or `None` before the epoch. 1970-01-01 was
/// a Thursday, hence the `+3` day offset.
fn weekday_hour(unix: i64) -> Option<(usize, usize, i64)> {
    if unix < 0 {
        return None;
    }
    let days = unix / SECS_PER_DAY;
    let secs_of_day = unix % SECS_PER_DAY;
    let weekday = ((days + 3).rem_euclid(7)) as usize;
    let hour = (secs_of_day / SECS_PER_HOUR) as usize;
    Some((weekday, hour.min(23), days))
}

/// Nearest-rank percentile of a sorted, non-empty slice.
/// `pct` is clamped to `1..=100`.
fn percentile(sorted: &[i64], pct: usize) -> i64 {
    if sorted.is_empty() {
        return 0;
    }
    let pct = pct.clamp(1, 100);
    // ceil(pct/100 * n), computed in integers to avoid
    // float rounding at exact ranks.
    let rank = (pct * sorted.len()).div_ceil(100).max(1);
    sorted[rank.min(sorted.len()) - 1]
}

/// Temporal rhythm report over the visible entries of
/// `history` as of `now_unix`. Pure and read-only.
pub fn rhythm_report(history: &History, now_unix: i64) -> RhythmReport {
    let visible = visible_entries(history);
    let mut report = RhythmReport {
        entries: visible.len(),
        total_copies: visible
            .iter()
            .map(|e| u64::from(e.copy_count))
            .fold(0u64, u64::saturating_add),
        hour_of_week: [[0; 24]; 7],
        weekday_totals: [0; 7],
        hour_totals: [0; 24],
        copy_weighted_hours: [0; 24],
        peak_weekday: None,
        peak_hour: None,
        peak_cell: None,
        weekend_share: 0.0,
        night_share: 0.0,
        transitions: [[0; 7]; 7],
        transition_total: 0,
        self_transition_rate: 0.0,
        next_kind: Vec::new(),
        inter_arrival: InterArrivalStats::empty(),
        active_days: 0,
        longest_streak_days: 0,
        current_streak_days: 0,
        span_days: 0,
        entries_per_active_day: 0.0,
        future_dated: 0,
        pre_epoch: 0,
    };

    // Chronological order for transitions / gaps / streaks;
    // id breaks same-second ties deterministically.
    let mut chronological: Vec<&Entry> = visible.clone();
    chronological.sort_by(|a, b| a.created_unix.cmp(&b.created_unix).then(a.id.cmp(&b.id)));

    let mut bucketed = 0usize;
    let mut weekend = 0usize;
    let mut night = 0usize;
    let mut days_seen: Vec<i64> = Vec::new();
    let mut first_day: Option<i64> = None;
    let mut last_day: Option<i64> = None;
    let mut previous: Option<&Entry> = None;
    let mut gaps: Vec<i64> = Vec::new();

    for entry in &chronological {
        if entry.created_unix > now_unix {
            report.future_dated = report.future_dated.saturating_add(1);
            continue;
        }
        let Some((weekday, hour, day)) = weekday_hour(entry.created_unix) else {
            report.pre_epoch = report.pre_epoch.saturating_add(1);
            continue;
        };
        bucketed = bucketed.saturating_add(1);
        report.hour_of_week[weekday][hour] = report.hour_of_week[weekday][hour].saturating_add(1);
        report.weekday_totals[weekday] = report.weekday_totals[weekday].saturating_add(1);
        report.hour_totals[hour] = report.hour_totals[hour].saturating_add(1);
        report.copy_weighted_hours[hour] =
            report.copy_weighted_hours[hour].saturating_add(1 + u64::from(entry.copy_count));
        if weekday >= 5 {
            weekend = weekend.saturating_add(1);
        }
        if hour <= 5 {
            night = night.saturating_add(1);
        }
        if days_seen.last() != Some(&day) {
            days_seen.push(day);
        }
        first_day = Some(first_day.map_or(day, |d: i64| d.min(day)));
        last_day = Some(last_day.map_or(day, |d: i64| d.max(day)));

        if let Some(prev) = previous {
            let from = kind_index(prev.kind);
            let to = kind_index(entry.kind);
            report.transitions[from][to] = report.transitions[from][to].saturating_add(1);
            report.transition_total = report.transition_total.saturating_add(1);
            // Chronological order makes this non-negative;
            // checked anyway so a future refactor cannot
            // wrap a hostile timestamp pair.
            if let Some(gap) = entry.created_unix.checked_sub(prev.created_unix) {
                gaps.push(gap.max(0));
            }
        }
        previous = Some(entry);
    }

    if bucketed > 0 {
        report.peak_weekday = (0..7).max_by_key(|&d| (report.weekday_totals[d], usize::MAX - d));
        report.peak_hour = (0..24).max_by_key(|&h| (report.hour_totals[h], usize::MAX - h));
        let mut best: Option<(usize, usize, u32)> = None;
        for (weekday, row) in report.hour_of_week.iter().enumerate() {
            for (hour, &count) in row.iter().enumerate() {
                if count > 0 && best.is_none_or(|(_, _, c)| count > c) {
                    best = Some((weekday, hour, count));
                }
            }
        }
        report.peak_cell = best;
        report.weekend_share = ratio(weekend, bucketed);
        report.night_share = ratio(night, bucketed);
    }

    let self_transitions: u32 = (0..7)
        .map(|k| report.transitions[k][k])
        .fold(0u32, u32::saturating_add);
    report.self_transition_rate =
        ratio(self_transitions as usize, report.transition_total as usize);

    for (from_idx, &from) in EntryKind::ALL.iter().enumerate() {
        let outgoing: u32 = report.transitions[from_idx]
            .iter()
            .fold(0u32, |acc, &c| acc.saturating_add(c));
        if outgoing == 0 {
            continue;
        }
        let (to_idx, &count) = report.transitions[from_idx]
            .iter()
            .enumerate()
            .max_by_key(|&(idx, &c)| (c, usize::MAX - idx))
            .unwrap_or((from_idx, &0));
        report.next_kind.push(NextKindPrediction {
            from,
            to: EntryKind::ALL[to_idx],
            count,
            probability: ratio(count as usize, outgoing as usize),
            outgoing,
        });
    }

    if !gaps.is_empty() {
        gaps.sort_unstable();
        let total: i128 = gaps.iter().map(|&g| i128::from(g)).sum();
        report.inter_arrival = InterArrivalStats {
            gaps: gaps.len(),
            min_secs: gaps[0],
            max_secs: gaps[gaps.len() - 1],
            mean_secs: {
                let mean = total as f64 / gaps.len() as f64;
                if mean.is_finite() {
                    mean.max(0.0)
                } else {
                    0.0
                }
            },
            p50_secs: percentile(&gaps, 50),
            p90_secs: percentile(&gaps, 90),
            p99_secs: percentile(&gaps, 99),
            zero_gaps: gaps.iter().filter(|&&g| g == 0).count(),
        };
    }

    report.active_days = days_seen.len();
    if !days_seen.is_empty() {
        let mut longest = 1usize;
        let mut run = 1usize;
        for pair in days_seen.windows(2) {
            if pair[1] == pair[0].saturating_add(1) {
                run = run.saturating_add(1);
                longest = longest.max(run);
            } else {
                run = 1;
            }
        }
        report.longest_streak_days = longest;
        // The final run is the streak ending at the most
        // recent active day.
        report.current_streak_days = run;
        if let (Some(first), Some(last)) = (first_day, last_day) {
            report.span_days = last
                .checked_sub(first)
                .map(|d| d.saturating_add(1))
                .unwrap_or(0);
        }
        report.entries_per_active_day = {
            let value = bucketed as f64 / days_seen.len() as f64;
            if value.is_finite() {
                value.max(0.0)
            } else {
                0.0
            }
        };
    }

    report
}

/// Ranked next-kind probabilities after `from`, most
/// likely first. Empty when no transition out of `from`
/// was observed among visible entries.
pub fn predict_next_kind(
    history: &History,
    from: EntryKind,
    now_unix: i64,
) -> Vec<(EntryKind, f64, u32)> {
    let report = rhythm_report(history, now_unix);
    let row = report.transitions[kind_index(from)];
    let outgoing: u32 = row.iter().fold(0u32, |acc, &c| acc.saturating_add(c));
    if outgoing == 0 {
        return Vec::new();
    }
    let mut ranked: Vec<(EntryKind, f64, u32)> = EntryKind::ALL
        .iter()
        .enumerate()
        .filter(|&(idx, _)| row[idx] > 0)
        .map(|(idx, &kind)| (kind, ratio(row[idx] as usize, outgoing as usize), row[idx]))
        .collect();
    ranked.sort_by(|a, b| b.2.cmp(&a.2).then(kind_index(a.0).cmp(&kind_index(b.0))));
    ranked
}

/// Weekday label for a Monday-first index, for rendering.
pub fn weekday_label(weekday: usize) -> &'static str {
    match weekday {
        0 => "Monday",
        1 => "Tuesday",
        2 => "Wednesday",
        3 => "Thursday",
        4 => "Friday",
        5 => "Saturday",
        6 => "Sunday",
        _ => "Unknown",
    }
}

/// Human-readable rhythm summary lines. Counts and labels
/// only; no entry content.
pub fn rhythm_summary_lines(report: &RhythmReport) -> Vec<String> {
    let mut lines = vec![format!(
        "{} visible entries, {} total re-copies",
        report.entries, report.total_copies
    )];
    if let Some((weekday, hour, count)) = report.peak_cell {
        lines.push(format!(
            "Peak: {} {:02}:00 UTC ({count} entries)",
            weekday_label(weekday),
            hour
        ));
    }
    if report.active_days > 0 {
        lines.push(format!(
            "{} active days over a {}-day span; longest streak {} days",
            report.active_days, report.span_days, report.longest_streak_days
        ));
    }
    if report.inter_arrival.gaps > 0 {
        lines.push(format!(
            "Inter-arrival median {}s, p90 {}s",
            report.inter_arrival.p50_secs, report.inter_arrival.p90_secs
        ));
    }
    for prediction in &report.next_kind {
        lines.push(format!(
            "After {}: {} next {:.0}% of the time",
            prediction.from.label(),
            prediction.to.label(),
            prediction.probability * 100.0
        ));
    }
    if report.future_dated > 0 || report.pre_epoch > 0 {
        lines.push(format!(
            "{} future-dated and {} pre-epoch entries excluded from bucketing",
            report.future_dated, report.pre_epoch
        ));
    }
    lines
}

// ----------------------------------------------------------------
// 2. TF-IDF topic extraction
// ----------------------------------------------------------------

/// Stopwords excluded from topic terms: high-frequency
/// function words that would otherwise dominate every
/// history. Deliberately small and English-only; other
/// languages' function words still surface, which the
/// report makes visible rather than hiding.
const STOPWORDS: &[&str] = &[
    "the",
    "and",
    "for",
    "are",
    "but",
    "not",
    "you",
    "all",
    "any",
    "can",
    "had",
    "her",
    "was",
    "one",
    "our",
    "out",
    "has",
    "have",
    "been",
    "were",
    "they",
    "this",
    "that",
    "with",
    "from",
    "will",
    "would",
    "there",
    "their",
    "what",
    "when",
    "where",
    "which",
    "while",
    "about",
    "after",
    "before",
    "between",
    "into",
    "through",
    "during",
    "each",
    "other",
    "some",
    "than",
    "then",
    "them",
    "these",
    "those",
    "over",
    "under",
    "again",
    "once",
    "here",
    "your",
    "yours",
    "mine",
    "ours",
    "hers",
    "itself",
    "being",
    "does",
    "done",
    "doing",
    "should",
    "could",
    "shall",
    "may",
    "might",
    "must",
    "very",
    "just",
    "also",
    "only",
    "more",
    "most",
    "much",
    "many",
    "such",
    "like",
    "make",
    "made",
    "take",
    "know",
    "see",
    "get",
    "got",
    "use",
    "used",
    "using",
    "way",
    "ways",
    "per",
    "via",
    "etc",
    "yes",
    "now",
    "new",
    "old",
    "first",
    "last",
    "long",
    "great",
    "little",
    "own",
    "right",
    "big",
    "high",
    "different",
    "small",
    "large",
    "next",
    "early",
    "young",
    "important",
    "public",
    "private",
    "same",
    "able",
    "http",
    "https",
    "www",
    "com",
    "org",
    "net",
    "html",
    "true",
    "false",
    "null",
    "none",
];

fn is_stopword(term: &str) -> bool {
    STOPWORDS.contains(&term)
}

/// Tokenise text into topic terms: Unicode alphanumeric
/// runs, lowercased, at least 3 chars, not all digits, not
/// a stopword, truncated to 48 chars. Char-based
/// throughout, so multibyte text cannot panic or split.
/// At most [`MAX_LEAP15_TOKENS_PER_ENTRY`] terms are kept.
/// Sensitive-looking text yields no terms: direct text
/// input must not launder a secret into topic terms
/// (the module's anti-laundering stance).
pub fn topic_terms(text: &str) -> Vec<String> {
    let scanned = scan_slice(text, MAX_LEAP15_SCAN_BYTES);
    if looks_sensitive(scanned) {
        return Vec::new();
    }
    let mut terms = Vec::new();
    let mut current = String::new();
    let flush = |current: &mut String, terms: &mut Vec<String>| {
        if terms.len() >= MAX_LEAP15_TOKENS_PER_ENTRY {
            current.clear();
            return;
        }
        let term: String = current.chars().take(48).collect();
        current.clear();
        if term.chars().count() < 3 {
            return;
        }
        if term.chars().all(|c| c.is_ascii_digit()) {
            return;
        }
        if is_stopword(&term) {
            return;
        }
        terms.push(term);
    };
    for ch in scanned.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                // Cap the in-progress token so one hostile
                // mega-word cannot allocate without bound;
                // extra chars are consumed and dropped.
                if current.chars().count() < 64 {
                    current.push(lower);
                }
            }
        } else {
            flush(&mut current, &mut terms);
            if terms.len() >= MAX_LEAP15_TOKENS_PER_ENTRY {
                return terms;
            }
        }
    }
    flush(&mut current, &mut terms);
    terms
}

/// One extracted topic term with its corpus statistics.
#[derive(Clone, Debug, PartialEq)]
pub struct TopicTerm {
    pub term: String,
    /// Visible entries containing the term.
    pub doc_freq: usize,
    /// Total occurrences across visible entries.
    pub total_freq: usize,
    /// `ln((N + 1) / (df + 1)) + 1`, always finite and
    /// at least 1.
    pub idf: f64,
    /// Corpus score: sum over entries of
    /// `(1 + ln(tf)) * idf`. Higher is more topical.
    pub score: f64,
    /// Kind in which the term occurs most often.
    pub dominant_kind: EntryKind,
}

/// Top terms for one entry kind.
#[derive(Clone, Debug, PartialEq)]
pub struct KindTopics {
    pub kind: EntryKind,
    pub entries: usize,
    pub terms: Vec<TopicTerm>,
}

/// Two terms that co-occur in the same visible entries.
#[derive(Clone, Debug, PartialEq)]
pub struct TermPair {
    pub first: String,
    pub second: String,
    /// Entries containing both terms.
    pub docs: usize,
    /// `docs / docs(first or second)`, in `[0, 1]`.
    pub jaccard: f64,
}

/// TF-IDF topic report over visible entries only. Terms
/// come exclusively from non-sensitive text; a term that
/// only ever appeared inside a sensitive entry cannot
/// appear here, and sensitive entries contribute to no
/// denominator.
#[derive(Clone, Debug, PartialEq)]
pub struct TopicReport {
    pub entries: usize,
    /// Entries that produced at least one term.
    pub entries_with_terms: usize,
    pub total_tokens: usize,
    pub vocabulary: usize,
    /// True when the vocabulary cap dropped new terms.
    pub vocabulary_truncated: bool,
    pub top_terms: Vec<TopicTerm>,
    pub per_kind: Vec<KindTopics>,
    pub cooccurrence: Vec<TermPair>,
}

/// Per-term accumulation while scanning.
#[derive(Default)]
struct TermStats {
    doc_freq: usize,
    total_freq: usize,
    /// Sum of `1 + ln(tf)` over documents, pre-idf.
    tf_weight: f64,
    per_kind_freq: [usize; 7],
    /// Document indices (into the visible list) containing
    /// the term, for co-occurrence. Only kept for terms
    /// that could plausibly reach the co-occurrence short
    /// list is impossible to know mid-scan, so the list is
    /// capped per term instead.
    docs: Vec<usize>,
}

/// Cap on stored document indices per term. Co-occurrence
/// counts beyond this are lower bounds; with the scan cap
/// at 5,000 entries the cap binds only for ubiquitous
/// terms, whose pairs are the least interesting anyway.
const MAX_TERM_DOCS: usize = 1_024;

fn idf(documents: usize, doc_freq: usize) -> f64 {
    let value = ((documents as f64 + 1.0) / (doc_freq as f64 + 1.0)).ln() + 1.0;
    if value.is_finite() {
        value.max(1.0)
    } else {
        1.0
    }
}

fn dominant_kind(per_kind_freq: &[usize; 7]) -> EntryKind {
    let (idx, _) = per_kind_freq
        .iter()
        .enumerate()
        .max_by_key(|&(idx, &c)| (c, usize::MAX - idx))
        .unwrap_or((6, &0));
    EntryKind::ALL[idx]
}

/// Scan visible entries into term statistics. Returns the
/// stats map, token total, entries-with-terms count and
/// whether the vocabulary cap bound.
fn scan_topics(visible: &[&Entry]) -> (HashMap<String, TermStats>, usize, usize, bool) {
    let mut stats: HashMap<String, TermStats> = HashMap::new();
    let mut total_tokens = 0usize;
    let mut entries_with_terms = 0usize;
    let mut truncated = false;
    for (doc_idx, entry) in visible.iter().enumerate() {
        let terms = topic_terms(&entry.text);
        if terms.is_empty() {
            continue;
        }
        entries_with_terms = entries_with_terms.saturating_add(1);
        total_tokens = total_tokens.saturating_add(terms.len());
        let mut per_doc: HashMap<&str, usize> = HashMap::new();
        for term in &terms {
            *per_doc.entry(term.as_str()).or_insert(0) += 1;
        }
        for (term, tf) in per_doc {
            if !stats.contains_key(term) && stats.len() >= MAX_LEAP15_VOCABULARY {
                truncated = true;
                continue;
            }
            let slot = stats.entry(term.to_string()).or_default();
            slot.doc_freq = slot.doc_freq.saturating_add(1);
            slot.total_freq = slot.total_freq.saturating_add(tf);
            slot.tf_weight += 1.0 + (tf as f64).ln().max(0.0);
            let kind_idx = kind_index(entry.kind);
            slot.per_kind_freq[kind_idx] = slot.per_kind_freq[kind_idx].saturating_add(tf);
            if slot.docs.len() < MAX_TERM_DOCS {
                slot.docs.push(doc_idx);
            }
        }
    }
    (stats, total_tokens, entries_with_terms, truncated)
}

fn ranked_terms(
    stats: &HashMap<String, TermStats>,
    documents: usize,
    limit: usize,
    kind_filter: Option<EntryKind>,
) -> Vec<TopicTerm> {
    let mut terms: Vec<TopicTerm> = stats
        .iter()
        .filter(|(_, s)| match kind_filter {
            Some(kind) => s.per_kind_freq[kind_index(kind)] > 0,
            None => true,
        })
        .map(|(term, s)| {
            let term_idf = idf(documents, s.doc_freq);
            let score = match kind_filter {
                // Within-kind ranking uses the kind's own
                // frequency share so a term dominant in one
                // kind is not buried by corpus totals.
                Some(kind) => {
                    let freq = s.per_kind_freq[kind_index(kind)] as f64;
                    (1.0 + freq.ln().max(0.0)) * term_idf
                }
                None => s.tf_weight * term_idf,
            };
            TopicTerm {
                term: term.clone(),
                doc_freq: s.doc_freq,
                total_freq: s.total_freq,
                idf: term_idf,
                score: if score.is_finite() {
                    score.max(0.0)
                } else {
                    0.0
                },
                dominant_kind: dominant_kind(&s.per_kind_freq),
            }
        })
        .collect();
    terms.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.doc_freq.cmp(&a.doc_freq))
            .then(a.term.cmp(&b.term))
    });
    terms.truncate(limit.min(MAX_LEAP15_LISTED));
    terms
}

/// TF-IDF topic report. `limit` bounds each term list
/// and must be within `1..=MAX_LEAP15_LISTED`; an
/// out-of-range limit is refused, not clamped.
pub fn topic_report(history: &History, limit: usize) -> Result<TopicReport, String> {
    if limit == 0 || limit > MAX_LEAP15_LISTED {
        return Err("topic limit must be within 1..=256".into());
    }
    let visible = visible_entries(history);
    let (stats, total_tokens, entries_with_terms, truncated) = scan_topics(&visible);
    let documents = visible.len();
    let top_terms = ranked_terms(&stats, documents, limit, None);

    let mut per_kind = Vec::new();
    for &kind in &EntryKind::ALL {
        let entries = visible.iter().filter(|e| e.kind == kind).count();
        if entries == 0 {
            continue;
        }
        per_kind.push(KindTopics {
            kind,
            entries,
            terms: ranked_terms(&stats, documents, limit.min(10), Some(kind)),
        });
    }

    // Co-occurrence among the strongest terms only: pairs
    // of rare terms are noise, pairs of ubiquitous terms
    // are capped by MAX_TERM_DOCS anyway.
    let shortlist: Vec<&TopicTerm> = top_terms.iter().take(MAX_COOCCURRENCE_TERMS).collect();
    let mut pairs: Vec<TermPair> = Vec::new();
    for i in 0..shortlist.len() {
        for j in (i + 1)..shortlist.len() {
            let (a, b) = (shortlist[i], shortlist[j]);
            let (Some(sa), Some(sb)) = (stats.get(&a.term), stats.get(&b.term)) else {
                continue;
            };
            let docs_a: HashSet<usize> = sa.docs.iter().copied().collect();
            let both = sb.docs.iter().filter(|d| docs_a.contains(d)).count();
            if both == 0 {
                continue;
            }
            let union = sa.doc_freq.saturating_add(sb.doc_freq).saturating_sub(both);
            let (first, second) = if a.term <= b.term {
                (a.term.clone(), b.term.clone())
            } else {
                (b.term.clone(), a.term.clone())
            };
            pairs.push(TermPair {
                first,
                second,
                docs: both,
                jaccard: ratio(both, union),
            });
        }
    }
    pairs.sort_by(|a, b| {
        b.docs
            .cmp(&a.docs)
            .then(
                b.jaccard
                    .partial_cmp(&a.jaccard)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
            .then(a.first.cmp(&b.first))
            .then(a.second.cmp(&b.second))
    });
    pairs.truncate(MAX_LEAP15_LISTED);

    Ok(TopicReport {
        entries: documents,
        entries_with_terms,
        total_tokens,
        vocabulary: stats.len(),
        vocabulary_truncated: truncated,
        top_terms,
        per_kind,
        cooccurrence: pairs,
    })
}

/// Keywords of one visible entry, scored against the
/// visible corpus. Missing and sensitive ids return the
/// same error, so this cannot probe for a sensitive
/// entry's existence; the entry's own terms are the only
/// text-derived values returned, and only because the
/// entry is non-sensitive.
pub fn entry_keywords(history: &History, id: u64, limit: usize) -> Result<Vec<TopicTerm>, String> {
    if limit == 0 || limit > MAX_LEAP15_LISTED {
        return Err("keyword limit must be within 1..=256".into());
    }
    let visible = visible_entries(history);
    let Some(entry) = visible.iter().find(|e| e.id == id) else {
        return Err("entry not available".into());
    };
    let (stats, _, _, _) = scan_topics(&visible);
    let documents = visible.len();
    let mut per_doc: HashMap<String, usize> = HashMap::new();
    for term in topic_terms(&entry.text) {
        *per_doc.entry(term).or_insert(0) += 1;
    }
    let mut keywords: Vec<TopicTerm> = per_doc
        .into_iter()
        .map(|(term, tf)| {
            let (doc_freq, total_freq, per_kind_freq) = match stats.get(&term) {
                Some(s) => (s.doc_freq, s.total_freq, s.per_kind_freq),
                None => (1, tf, [0; 7]),
            };
            let term_idf = idf(documents, doc_freq);
            TopicTerm {
                term,
                doc_freq,
                total_freq,
                idf: term_idf,
                score: (1.0 + (tf as f64).ln().max(0.0)) * term_idf,
                dominant_kind: dominant_kind(&per_kind_freq),
            }
        })
        .collect();
    keywords.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.term.cmp(&b.term))
    });
    keywords.truncate(limit.min(MAX_LEAP15_LISTED));
    Ok(keywords)
}

// ----------------------------------------------------------------
// 3. Line-containment clustering
// ----------------------------------------------------------------

/// How two visible entries relate by line-set containment.
/// `Subset`/`Superset` are from the first entry's point of
/// view in an edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainmentRelation {
    /// Same normalised line set.
    Equal,
    /// Every line of the first appears in the second.
    Subset,
    /// Every line of the second appears in the first.
    Superset,
    /// Normalised text of one is a prefix of the other.
    Prefix,
    /// Normalised text of one is a suffix of the other.
    Suffix,
    /// Containment at/above threshold without a clean
    /// subset/prefix/suffix relation.
    Overlap,
}

impl ContainmentRelation {
    pub fn label(self) -> &'static str {
        match self {
            ContainmentRelation::Equal => "equal line set",
            ContainmentRelation::Subset => "subset",
            ContainmentRelation::Superset => "superset",
            ContainmentRelation::Prefix => "prefix",
            ContainmentRelation::Suffix => "suffix",
            ContainmentRelation::Overlap => "overlap",
        }
    }
}

/// One containment edge between two visible entries. Ids
/// and scores only; never text or line content.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ContainmentEdge {
    pub first_id: u64,
    pub second_id: u64,
    pub relation: ContainmentRelation,
    /// `|intersection| / min(|A|, |B|)` over normalised
    /// line sets, in `[0, 1]`.
    pub containment: f64,
    /// `|intersection| / |union|`, in `[0, 1]`.
    pub jaccard: f64,
    pub shared_lines: usize,
}

/// A cluster of mutually containment-related entries with
/// a recommended keeper: pinned first, then most
/// re-copied, then most lines, then newest.
#[derive(Clone, Debug, PartialEq)]
pub struct ContainmentCluster {
    pub ids: Vec<u64>,
    pub keeper_id: u64,
    pub total_bytes: usize,
    /// Bytes freed if every non-keeper were removed.
    /// A planning figure only; nothing is deleted here.
    pub reclaimable_bytes: usize,
    pub edges: Vec<ContainmentEdge>,
}

/// Containment clustering report over visible entries.
/// Sensitive entries are excluded before any line set is
/// built, so they cannot join, bridge or inflate a
/// cluster, and their ids never appear.
#[derive(Clone, Debug, PartialEq)]
pub struct ContainmentReport {
    pub entries_considered: usize,
    /// True when more visible entries existed than the
    /// pairwise cap allows; newest were considered.
    pub truncated: bool,
    pub threshold: f64,
    pub clusters: Vec<ContainmentCluster>,
    pub clustered_entries: usize,
    pub edges_total: usize,
    pub reclaimable_bytes: usize,
}

/// Normalised line set of a text: trimmed, internal
/// whitespace collapsed, lowercased, empties dropped,
/// duplicates removed, each line capped at 512 chars and
/// the set at [`MAX_LEAP15_LINES_PER_ENTRY`]. Char-based,
/// so multibyte lines are safe.
fn normalised_lines(text: &str) -> (HashSet<String>, bool) {
    let scanned = scan_slice(text, MAX_LEAP15_SCAN_BYTES);
    let mut truncated = scanned.len() < text.len();
    let mut lines = HashSet::new();
    for raw in scanned.lines() {
        if lines.len() >= MAX_LEAP15_LINES_PER_ENTRY {
            // More input past the cap: partial normalisation.
            if raw.split_whitespace().next().is_some() {
                truncated = true;
            }
            continue;
        }
        let joined = raw
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        if joined.chars().count() > 512 {
            truncated = true;
        }
        let collapsed: String = joined.chars().take(512).collect();
        if !collapsed.is_empty() {
            lines.insert(collapsed);
        }
    }
    (lines, truncated)
}

/// Whole-text normalisation for prefix/suffix checks:
/// trimmed, whitespace-collapsed, lowercased, capped.
fn normalised_text(text: &str) -> (String, bool) {
    let scanned = scan_slice(text, MAX_LEAP15_SCAN_BYTES);
    let joined = scanned
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let truncated = scanned.len() < text.len() || joined.chars().count() > 8_192;
    (joined.chars().take(8_192).collect(), truncated)
}

/// Minimum normalised length for a prefix/suffix relation
/// to count on its own; shorter fragments ("ok", "yes")
/// prefix half the history and mean nothing.
const MIN_PREFIX_CHARS: usize = 16;

/// Compare two visible entries for containment. Returns
/// `None` below `threshold` with no prefix/suffix
/// relation. Exposed for callers holding two entries;
/// refuses when either is sensitive, so a sensitive entry
/// cannot be probed for similarity against a guess.
pub fn containment_between(
    first: &Entry,
    second: &Entry,
    threshold: f64,
) -> Result<Option<ContainmentEdge>, String> {
    if first.is_sensitive() || second.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    validate_threshold(threshold)?;
    let (first_lines, first_lines_trunc) = normalised_lines(&first.text);
    let (first_text, first_text_trunc) = normalised_text(&first.text);
    let (second_lines, second_lines_trunc) = normalised_lines(&second.text);
    let (second_text, second_text_trunc) = normalised_text(&second.text);
    Ok(containment_edge(
        first,
        &first_lines,
        &first_text,
        second,
        &second_lines,
        &second_text,
        threshold,
        first_lines_trunc || first_text_trunc || second_lines_trunc || second_text_trunc,
    ))
}

fn validate_threshold(threshold: f64) -> Result<(), String> {
    if !threshold.is_finite() || !(0.5..=1.0).contains(&threshold) {
        return Err("containment threshold must be between 0.5 and 1.0".into());
    }
    Ok(())
}

fn containment_edge(
    first: &Entry,
    first_lines: &HashSet<String>,
    first_text: &str,
    second: &Entry,
    second_lines: &HashSet<String>,
    second_text: &str,
    threshold: f64,
    truncated: bool,
) -> Option<ContainmentEdge> {
    if first_lines.is_empty() || second_lines.is_empty() {
        return None;
    }
    let shared = first_lines.intersection(second_lines).count();
    let smaller = first_lines.len().min(second_lines.len());
    let union = first_lines
        .len()
        .saturating_add(second_lines.len())
        .saturating_sub(shared);
    let containment = ratio(shared, smaller);
    let jaccard = ratio(shared, union);

    let first_chars = first_text.chars().count();
    let second_chars = second_text.chars().count();
    let prefix = (first_chars >= MIN_PREFIX_CHARS
        && first_chars < second_chars
        && second_text.starts_with(first_text))
        || (second_chars >= MIN_PREFIX_CHARS
            && second_chars < first_chars
            && first_text.starts_with(second_text));
    let suffix = (first_chars >= MIN_PREFIX_CHARS
        && first_chars < second_chars
        && second_text.ends_with(first_text))
        || (second_chars >= MIN_PREFIX_CHARS
            && second_chars < first_chars
            && first_text.ends_with(second_text));

    if containment < threshold && !prefix && !suffix {
        return None;
    }
    // Subset/superset outrank prefix/suffix: a whole-line
    // excerpt is also a text prefix, and the line relation
    // is the more informative label.
    let relation = if first_lines == second_lines {
        ContainmentRelation::Equal
    } else if shared == first_lines.len() {
        ContainmentRelation::Subset
    } else if shared == second_lines.len() {
        ContainmentRelation::Superset
    } else if prefix {
        ContainmentRelation::Prefix
    } else if suffix {
        ContainmentRelation::Suffix
    } else {
        ContainmentRelation::Overlap
    };
    // Exact relations (Equal/Subset/Superset/Prefix/
    // Suffix) are only sound on complete normalisations;
    // a cap artifact must not read as equality.
    if truncated && relation != ContainmentRelation::Overlap {
        return None;
    }
    Some(ContainmentEdge {
        first_id: first.id,
        second_id: second.id,
        relation,
        containment,
        jaccard,
        shared_lines: shared,
    })
}

/// Union-find with path halving; indices are positions in
/// the considered-entry list.
struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(size: usize) -> Self {
        Self {
            parent: (0..size).collect(),
        }
    }
    fn find(&mut self, mut node: usize) -> usize {
        while self.parent[node] != node {
            let grandparent = self.parent[self.parent[node]];
            self.parent[node] = grandparent;
            node = grandparent;
        }
        node
    }
    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.parent[rb] = ra;
        }
    }
}

/// Keeper ranking key: pinned, then copy count, then line
/// count, then recency, then id (all descending except
/// the final tie-break, which prefers the smaller id for
/// determinism via `Reverse` at the call site).
fn keeper_key(entry: &Entry, line_count: usize) -> (bool, u32, usize, i64) {
    (
        entry.pinned,
        entry.copy_count,
        line_count,
        entry.created_unix,
    )
}

/// Cluster visible entries by line containment at
/// `threshold` (0.5..=1.0). Unlike Leap-8's shingle
/// Jaccard clusters, this finds entries that are *inside*
/// other entries -- a quoted excerpt, a list with one line
/// added, a draft and its final version -- which is the
/// shape clipboard duplication actually takes.
pub fn containment_clusters(
    history: &History,
    threshold: f64,
) -> Result<ContainmentReport, String> {
    validate_threshold(threshold)?;
    let visible = visible_entries(history);
    let truncated = visible.len() > MAX_CONTAINMENT_ENTRIES;
    let considered: Vec<&Entry> = visible.into_iter().take(MAX_CONTAINMENT_ENTRIES).collect();
    let line_sets: Vec<(HashSet<String>, bool)> = considered
        .iter()
        .map(|e| normalised_lines(&e.text))
        .collect();
    let texts: Vec<(String, bool)> = considered
        .iter()
        .map(|e| normalised_text(&e.text))
        .collect();

    let mut union_find = UnionFind::new(considered.len());
    let mut edges: Vec<(usize, usize, ContainmentEdge)> = Vec::new();
    for i in 0..considered.len() {
        if line_sets[i].0.is_empty() {
            continue;
        }
        for j in (i + 1)..considered.len() {
            if line_sets[j].0.is_empty() {
                continue;
            }
            if let Some(edge) = containment_edge(
                considered[i],
                &line_sets[i].0,
                &texts[i].0,
                considered[j],
                &line_sets[j].0,
                &texts[j].0,
                threshold,
                line_sets[i].1 || texts[i].1 || line_sets[j].1 || texts[j].1,
            ) {
                union_find.union(i, j);
                edges.push((i, j, edge));
            }
        }
    }

    let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
    for idx in 0..considered.len() {
        let root = union_find.find(idx);
        groups.entry(root).or_default().push(idx);
    }

    let mut clusters: Vec<ContainmentCluster> = Vec::new();
    let mut clustered_entries = 0usize;
    let mut reclaimable_total = 0usize;
    for members in groups.values() {
        if members.len() < 2 {
            continue;
        }
        clustered_entries = clustered_entries.saturating_add(members.len());
        let keeper_idx = *members
            .iter()
            .max_by(|&&a, &&b| {
                keeper_key(considered[a], line_sets[a].0.len())
                    .cmp(&keeper_key(considered[b], line_sets[b].0.len()))
                    .then(considered[b].id.cmp(&considered[a].id))
            })
            .unwrap_or(&members[0]);
        let total_bytes: usize = members
            .iter()
            .map(|&idx| considered[idx].text.len())
            .fold(0usize, usize::saturating_add);
        let reclaimable = total_bytes.saturating_sub(considered[keeper_idx].text.len());
        reclaimable_total = reclaimable_total.saturating_add(reclaimable);
        let member_set: HashSet<usize> = members.iter().copied().collect();
        let cluster_edges: Vec<ContainmentEdge> = edges
            .iter()
            .filter(|(i, j, _)| member_set.contains(i) && member_set.contains(j))
            .map(|(_, _, edge)| *edge)
            .take(MAX_LEAP15_LISTED)
            .collect();
        let mut ids: Vec<u64> = members.iter().map(|&idx| considered[idx].id).collect();
        ids.sort_unstable();
        clusters.push(ContainmentCluster {
            ids,
            keeper_id: considered[keeper_idx].id,
            total_bytes,
            reclaimable_bytes: reclaimable,
            edges: cluster_edges,
        });
    }
    clusters.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then(b.ids.len().cmp(&a.ids.len()))
            .then(a.keeper_id.cmp(&b.keeper_id))
    });
    clusters.truncate(MAX_LEAP15_LISTED);

    Ok(ContainmentReport {
        entries_considered: considered.len(),
        truncated,
        threshold,
        clusters,
        clustered_entries,
        edges_total: edges.len(),
        reclaimable_bytes: reclaimable_total,
    })
}

// ----------------------------------------------------------------
// 4. Snapshot-diff audit
// ----------------------------------------------------------------

/// What changed about one entry present in both snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotFlag {
    TextChanged,
    KindChanged,
    PinFlipped,
    CopyCountChanged,
    /// `created_unix` moved backwards: a restored backup,
    /// a skewed clock, or a hand-edited store.
    TimestampRegressed,
    TimestampAdvanced,
    /// Text *and* creation time both changed under the
    /// same id: the id was probably reused for a different
    /// entry, which breaks any external reference to it.
    IdReuseSuspected,
}

impl SnapshotFlag {
    pub fn label(self) -> &'static str {
        match self {
            SnapshotFlag::TextChanged => "text changed",
            SnapshotFlag::KindChanged => "kind changed",
            SnapshotFlag::PinFlipped => "pin flipped",
            SnapshotFlag::CopyCountChanged => "copy count changed",
            SnapshotFlag::TimestampRegressed => "timestamp regressed",
            SnapshotFlag::TimestampAdvanced => "timestamp advanced",
            SnapshotFlag::IdReuseSuspected => "id reuse suspected",
        }
    }
}

/// One changed entry. Metadata and byte counts only; the
/// before/after text is compared internally and never
/// carried out, hashed or otherwise.
#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotChange {
    pub id: u64,
    pub kind_before: EntryKind,
    pub kind_after: EntryKind,
    pub pinned_before: bool,
    pub pinned_after: bool,
    pub copy_delta: i64,
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub created_before: i64,
    pub created_after: i64,
    pub flags: Vec<SnapshotFlag>,
}

/// Difference between two history snapshots, over visible
/// entries only. Anti-laundering rule: an id that is
/// effective-sensitive in *either* snapshot is removed
/// from both sides before diffing, so an entry that turned
/// sensitive (or stopped being sensitive) produces no
/// added/removed/changed trace at all.
#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotDiff {
    pub before_entries: usize,
    pub after_entries: usize,
    pub added_total: usize,
    pub removed_total: usize,
    pub changed_total: usize,
    pub unchanged: usize,
    /// Capped id lists; totals above are exact.
    pub added_ids: Vec<u64>,
    pub removed_ids: Vec<u64>,
    pub changed: Vec<SnapshotChange>,
    pub pin_flips: usize,
    pub text_changes: usize,
    pub timestamp_regressions: usize,
    pub id_reuse_suspected: Vec<u64>,
    /// Ids appearing more than once among visible entries
    /// of one snapshot (the model forbids this; a hand-
    /// built or corrupt snapshot may not).
    pub duplicate_ids_before: Vec<u64>,
    pub duplicate_ids_after: Vec<u64>,
    pub bytes_before: usize,
    pub bytes_after: usize,
    /// Signed byte delta, saturating.
    pub bytes_delta: i64,
    /// `(added + removed + changed) / max(before, after)`,
    /// clamped to `[0, 1]` by construction of the clamp;
    /// values above 1 are possible when both sides churn
    /// completely, so this is reported unclamped but finite.
    pub churn_rate: f64,
    /// True when either side exceeded the scan cap.
    pub truncated: bool,
}

/// Index one snapshot by id after removing every id in
/// `excluded` (sensitive on either side). Returns the map
/// (first occurrence wins), duplicate visible ids, and
/// whether the scan cap bound.
fn index_snapshot<'a>(
    history: &'a History,
    excluded: &HashSet<u64>,
) -> (HashMap<u64, &'a Entry>, Vec<u64>, bool) {
    let truncated = history.entries.len() > MAX_LEAP15_ENTRIES;
    let mut map: HashMap<u64, &Entry> = HashMap::new();
    let mut duplicates: Vec<u64> = Vec::new();
    for entry in history.entries.iter().take(MAX_LEAP15_ENTRIES) {
        if excluded.contains(&entry.id) || entry.is_sensitive() {
            continue;
        }
        if map.contains_key(&entry.id) {
            if !duplicates.contains(&entry.id) && duplicates.len() < MAX_LEAP15_LISTED {
                duplicates.push(entry.id);
            }
            continue;
        }
        map.insert(entry.id, entry);
    }
    duplicates.sort_unstable();
    (map, duplicates, truncated)
}

/// Audit the difference between two snapshots. Read-only;
/// neither history is mutated, merged or exported. This is
/// the audit counterpart to Leap-14's CRDT merge: merge
/// reconciles, this explains what changed and flags the
/// anomalies (id reuse, timestamp regression, duplicate
/// ids) a merge would silently absorb.
pub fn snapshot_diff(before: &History, after: &History) -> SnapshotDiff {
    // Ids sensitive on either side vanish from both.
    let mut excluded: HashSet<u64> = HashSet::new();
    for history in [before, after] {
        for entry in history.entries.iter().take(MAX_LEAP15_ENTRIES) {
            if entry.is_sensitive() {
                excluded.insert(entry.id);
            }
        }
    }
    let (before_map, duplicate_ids_before, truncated_before) = index_snapshot(before, &excluded);
    let (after_map, duplicate_ids_after, truncated_after) = index_snapshot(after, &excluded);

    let mut added_ids: Vec<u64> = after_map
        .keys()
        .filter(|id| !before_map.contains_key(id))
        .copied()
        .collect();
    let mut removed_ids: Vec<u64> = before_map
        .keys()
        .filter(|id| !after_map.contains_key(id))
        .copied()
        .collect();
    added_ids.sort_unstable();
    removed_ids.sort_unstable();
    let added_total = added_ids.len();
    let removed_total = removed_ids.len();

    let mut changed: Vec<SnapshotChange> = Vec::new();
    let mut unchanged = 0usize;
    let mut pin_flips = 0usize;
    let mut text_changes = 0usize;
    let mut timestamp_regressions = 0usize;
    let mut id_reuse_suspected: Vec<u64> = Vec::new();

    let mut common: Vec<u64> = before_map
        .keys()
        .filter(|id| after_map.contains_key(id))
        .copied()
        .collect();
    common.sort_unstable();
    for id in common {
        let (Some(old), Some(new)) = (before_map.get(&id), after_map.get(&id)) else {
            continue;
        };
        let mut flags = Vec::new();
        let text_changed = old.text != new.text;
        if text_changed {
            flags.push(SnapshotFlag::TextChanged);
            text_changes = text_changes.saturating_add(1);
        }
        if old.kind != new.kind {
            flags.push(SnapshotFlag::KindChanged);
        }
        if old.pinned != new.pinned {
            flags.push(SnapshotFlag::PinFlipped);
            pin_flips = pin_flips.saturating_add(1);
        }
        if old.copy_count != new.copy_count {
            flags.push(SnapshotFlag::CopyCountChanged);
        }
        if new.created_unix < old.created_unix {
            flags.push(SnapshotFlag::TimestampRegressed);
            timestamp_regressions = timestamp_regressions.saturating_add(1);
        } else if new.created_unix > old.created_unix {
            flags.push(SnapshotFlag::TimestampAdvanced);
        }
        if text_changed && new.created_unix != old.created_unix {
            flags.push(SnapshotFlag::IdReuseSuspected);
            if id_reuse_suspected.len() < MAX_LEAP15_LISTED {
                id_reuse_suspected.push(id);
            }
        }
        if flags.is_empty() {
            unchanged = unchanged.saturating_add(1);
            continue;
        }
        changed.push(SnapshotChange {
            id,
            kind_before: old.kind,
            kind_after: new.kind,
            pinned_before: old.pinned,
            pinned_after: new.pinned,
            copy_delta: i64::from(new.copy_count).saturating_sub(i64::from(old.copy_count)),
            bytes_before: old.text.len(),
            bytes_after: new.text.len(),
            created_before: old.created_unix,
            created_after: new.created_unix,
            flags,
        });
    }

    let bytes_before: usize = before_map
        .values()
        .map(|e| e.text.len())
        .fold(0usize, usize::saturating_add);
    let bytes_after: usize = after_map
        .values()
        .map(|e| e.text.len())
        .fold(0usize, usize::saturating_add);
    let bytes_delta = (bytes_after as i128 - bytes_before as i128)
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
    let denominator = before_map.len().max(after_map.len());
    let churn_rate = if denominator == 0 {
        0.0
    } else {
        let value = (added_total + removed_total + changed.len()) as f64 / denominator as f64;
        if value.is_finite() {
            value.max(0.0)
        } else {
            0.0
        }
    };

    let changed_total = changed.len();
    changed.truncate(MAX_LEAP15_LISTED);
    added_ids.truncate(MAX_LEAP15_LISTED);
    removed_ids.truncate(MAX_LEAP15_LISTED);

    SnapshotDiff {
        before_entries: before_map.len(),
        after_entries: after_map.len(),
        added_total,
        removed_total,
        changed_total,
        unchanged,
        added_ids,
        removed_ids,
        changed,
        pin_flips,
        text_changes,
        timestamp_regressions,
        id_reuse_suspected,
        duplicate_ids_before,
        duplicate_ids_after,
        bytes_before,
        bytes_after,
        bytes_delta,
        churn_rate,
        truncated: truncated_before || truncated_after,
    }
}

/// Human-readable snapshot-diff summary lines. Counts and
/// ids of visible entries only.
pub fn snapshot_diff_lines(diff: &SnapshotDiff) -> Vec<String> {
    let mut lines = vec![format!(
        "{} -> {} visible entries: {} added, {} removed, {} changed, {} unchanged",
        diff.before_entries,
        diff.after_entries,
        diff.added_total,
        diff.removed_total,
        diff.changed_total,
        diff.unchanged
    )];
    lines.push(format!(
        "Bytes {} -> {} ({:+}); churn {:.2}",
        diff.bytes_before, diff.bytes_after, diff.bytes_delta, diff.churn_rate
    ));
    if !diff.id_reuse_suspected.is_empty() {
        lines.push(format!(
            "Id reuse suspected for {} entr{}",
            diff.id_reuse_suspected.len(),
            if diff.id_reuse_suspected.len() == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }
    if diff.timestamp_regressions > 0 {
        lines.push(format!(
            "{} timestamp regression(s)",
            diff.timestamp_regressions
        ));
    }
    if !diff.duplicate_ids_before.is_empty() || !diff.duplicate_ids_after.is_empty() {
        lines.push(format!(
            "Duplicate ids: {} before, {} after",
            diff.duplicate_ids_before.len(),
            diff.duplicate_ids_after.len()
        ));
    }
    lines
}

// ----------------------------------------------------------------
// 5. Encoding forensics
// ----------------------------------------------------------------

/// Dominant line-ending style of a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineEnding {
    None,
    Lf,
    CrLf,
    Cr,
    Mixed,
}

impl LineEnding {
    pub fn label(self) -> &'static str {
        match self {
            LineEnding::None => "none (single line)",
            LineEnding::Lf => "LF",
            LineEnding::CrLf => "CRLF",
            LineEnding::Cr => "CR",
            LineEnding::Mixed => "mixed",
        }
    }
}

/// Overall encoding-hygiene verdict for one text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodingVerdict {
    Clean,
    MinorIssues,
    SuspectMojibake,
    ControlHeavy,
}

impl EncodingVerdict {
    pub fn label(self) -> &'static str {
        match self {
            EncodingVerdict::Clean => "clean",
            EncodingVerdict::MinorIssues => "minor issues",
            EncodingVerdict::SuspectMojibake => "suspect mojibake",
            EncodingVerdict::ControlHeavy => "control-heavy",
        }
    }
}

/// One encoding issue found in a text. Shape labels only;
/// the offending spans are never quoted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodingIssue {
    ByteOrderMark,
    MixedLineEndings,
    CrOnlyLineEndings,
    NoFinalNewline,
    TrailingWhitespace,
    MixedIndentation,
    ReplacementChars,
    ZeroWidthChars,
    BidiControls,
    OtherControls,
    MojibakeMarkers,
    NonBreakingSpaces,
    SmartPunctuation,
}

impl EncodingIssue {
    pub fn label(self) -> &'static str {
        match self {
            EncodingIssue::ByteOrderMark => "byte-order mark present",
            EncodingIssue::MixedLineEndings => "mixed line endings",
            EncodingIssue::CrOnlyLineEndings => "CR-only line endings",
            EncodingIssue::NoFinalNewline => "no final newline",
            EncodingIssue::TrailingWhitespace => "trailing whitespace",
            EncodingIssue::MixedIndentation => "mixed tab/space indentation",
            EncodingIssue::ReplacementChars => "U+FFFD replacement characters",
            EncodingIssue::ZeroWidthChars => "zero-width characters",
            EncodingIssue::BidiControls => "bidirectional control characters",
            EncodingIssue::OtherControls => "other control characters",
            EncodingIssue::MojibakeMarkers => "mojibake markers",
            EncodingIssue::NonBreakingSpaces => "non-breaking spaces",
            EncodingIssue::SmartPunctuation => "smart punctuation",
        }
    }
}

/// Encoding-forensics report for one non-sensitive text.
/// Counts and ratios only.
#[derive(Clone, Debug, PartialEq)]
pub struct EncodingReport {
    pub bytes: usize,
    pub chars: usize,
    pub lines: usize,
    /// True when the text exceeded the scan cap and only a
    /// prefix was inspected.
    pub scan_truncated: bool,
    pub has_bom: bool,
    pub lf_endings: usize,
    pub crlf_endings: usize,
    pub cr_endings: usize,
    pub dominant_line_ending: LineEnding,
    pub final_newline: bool,
    pub trailing_whitespace_lines: usize,
    pub tab_indented_lines: usize,
    pub space_indented_lines: usize,
    pub max_line_chars: usize,
    pub non_ascii_chars: usize,
    pub non_ascii_ratio: f64,
    pub replacement_chars: usize,
    pub zero_width_chars: usize,
    pub bidi_controls: usize,
    pub other_controls: usize,
    pub nbsp_chars: usize,
    pub smart_punct_chars: usize,
    /// Occurrences of classic UTF-8-decoded-as-Latin-1
    /// marker sequences (`Ã`, `â€`, `Â`, `ðŸ`, ...).
    pub mojibake_markers: usize,
    /// Markers per 100 chars, clamped to `[0, 100]`.
    pub mojibake_score: f64,
    pub double_encoding_suspected: bool,
    pub verdict: EncodingVerdict,
    pub issues: Vec<EncodingIssue>,
}

/// Mojibake marker sequences: what common UTF-8 bytes
/// become when decoded as Windows-1252/Latin-1 and
/// re-encoded. Matched as whole sequences, char-safely.
const MOJIBAKE_MARKERS: &[&str] = &[
    "Ã©",
    "Ã¨",
    "Ã ",
    "Ã±",
    "Ã¼",
    "Ã¶",
    "Ã¤",
    "â€™",
    "â€œ",
    "â€\u{9d}",
    "â€“",
    "â€”",
    "Â£",
    "Â©",
    "Â®",
    "Â°",
    "ðŸ",
    "Ã¢",
    "Ã®",
    "Ã´",
    "Ã»",
    "Ã§",
    "Ã¯",
    "Ã«",
    "Ã¹",
    "Ã ",
];

fn is_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' | '\u{feff}' | '\u{00ad}'
    )
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{061c}'
    )
}

fn is_smart_punct(ch: char) -> bool {
    matches!(
        ch,
        '\u{2018}' | '\u{2019}' | '\u{201c}' | '\u{201d}' | '\u{2013}' | '\u{2014}' | '\u{2026}'
    )
}

/// Encoding forensics over raw text. Refuses text that
/// looks sensitive, so a decoded/transformed secret cannot
/// be laundered through this report, and refuses empty
/// text rather than inventing a verdict for it.
pub fn encoding_report_text(text: &str) -> Result<EncodingReport, String> {
    if text.is_empty() {
        return Err("nothing to inspect: text is empty".into());
    }
    if looks_sensitive(text) {
        return Err("sensitive text is refused".into());
    }
    Ok(encoding_report_unchecked(text))
}

/// Encoding forensics for one entry; sensitive entries
/// (flag or re-detection) are refused.
pub fn encoding_report(entry: &Entry) -> Result<EncodingReport, String> {
    if entry.is_sensitive() {
        return Err("sensitive entries are refused".into());
    }
    if entry.text.is_empty() {
        return Err("nothing to inspect: text is empty".into());
    }
    Ok(encoding_report_unchecked(&entry.text))
}

fn encoding_report_unchecked(text: &str) -> EncodingReport {
    let scanned = scan_slice(text, MAX_LEAP15_SCAN_BYTES);
    let scan_truncated = scanned.len() < text.len();
    let chars = scanned.chars().count();
    let has_bom = scanned.starts_with('\u{feff}');

    // Line-ending census over chars, so a CRLF pair is
    // counted once and multibyte content is never sliced.
    let mut lf = 0usize;
    let mut crlf = 0usize;
    let mut cr = 0usize;
    let mut previous_was_cr = false;
    for ch in scanned.chars() {
        match ch {
            '\r' => {
                cr = cr.saturating_add(1);
                previous_was_cr = true;
            }
            '\n' => {
                if previous_was_cr {
                    crlf = crlf.saturating_add(1);
                    cr = cr.saturating_sub(1);
                } else {
                    lf = lf.saturating_add(1);
                }
                previous_was_cr = false;
            }
            _ => previous_was_cr = false,
        }
    }
    let styles = [lf > 0, crlf > 0, cr > 0].iter().filter(|&&b| b).count();
    let dominant_line_ending = if styles == 0 {
        LineEnding::None
    } else if styles > 1 {
        LineEnding::Mixed
    } else if lf > 0 {
        LineEnding::Lf
    } else if crlf > 0 {
        LineEnding::CrLf
    } else {
        LineEnding::Cr
    };

    let mut lines = 0usize;
    let mut trailing_whitespace_lines = 0usize;
    let mut tab_indented_lines = 0usize;
    let mut space_indented_lines = 0usize;
    let mut max_line_chars = 0usize;
    for line in scanned.lines() {
        lines = lines.saturating_add(1);
        max_line_chars = max_line_chars.max(line.chars().count());
        if line.ends_with([' ', '\t']) {
            trailing_whitespace_lines = trailing_whitespace_lines.saturating_add(1);
        }
        if line.starts_with('\t') {
            tab_indented_lines = tab_indented_lines.saturating_add(1);
        } else if line.starts_with("  ") {
            space_indented_lines = space_indented_lines.saturating_add(1);
        }
    }

    let mut non_ascii = 0usize;
    let mut replacement = 0usize;
    let mut zero_width = 0usize;
    let mut bidi = 0usize;
    let mut other_controls = 0usize;
    let mut nbsp = 0usize;
    let mut smart_punct = 0usize;
    for ch in scanned.chars() {
        if !ch.is_ascii() {
            non_ascii = non_ascii.saturating_add(1);
        }
        match ch {
            '\u{fffd}' => replacement = replacement.saturating_add(1),
            '\u{00a0}' => nbsp = nbsp.saturating_add(1),
            _ => {}
        }
        if is_zero_width(ch) && !(has_bom && ch == '\u{feff}') {
            zero_width = zero_width.saturating_add(1);
        }
        if is_bidi_control(ch) {
            bidi = bidi.saturating_add(1);
        } else if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
            other_controls = other_controls.saturating_add(1);
        }
        if is_smart_punct(ch) {
            smart_punct = smart_punct.saturating_add(1);
        }
    }
    let mojibake_markers: usize = MOJIBAKE_MARKERS
        .iter()
        .map(|marker| scanned.matches(marker).count())
        .fold(0usize, usize::saturating_add);
    let mojibake_score = if chars == 0 {
        0.0
    } else {
        let value = mojibake_markers as f64 * 100.0 / chars as f64;
        if value.is_finite() {
            value.clamp(0.0, 100.0)
        } else {
            0.0
        }
    };
    let double_encoding_suspected =
        mojibake_markers >= 3 || (mojibake_markers >= 1 && mojibake_score >= 1.0);

    let final_newline = scanned.ends_with('\n') || scanned.ends_with('\r');
    let mut issues = Vec::new();
    if has_bom {
        issues.push(EncodingIssue::ByteOrderMark);
    }
    if dominant_line_ending == LineEnding::Mixed {
        issues.push(EncodingIssue::MixedLineEndings);
    }
    if dominant_line_ending == LineEnding::Cr {
        issues.push(EncodingIssue::CrOnlyLineEndings);
    }
    if lines > 1 && !final_newline {
        issues.push(EncodingIssue::NoFinalNewline);
    }
    if trailing_whitespace_lines > 0 {
        issues.push(EncodingIssue::TrailingWhitespace);
    }
    if tab_indented_lines > 0 && space_indented_lines > 0 {
        issues.push(EncodingIssue::MixedIndentation);
    }
    if replacement > 0 {
        issues.push(EncodingIssue::ReplacementChars);
    }
    if zero_width > 0 {
        issues.push(EncodingIssue::ZeroWidthChars);
    }
    if bidi > 0 {
        issues.push(EncodingIssue::BidiControls);
    }
    if other_controls > 0 {
        issues.push(EncodingIssue::OtherControls);
    }
    if mojibake_markers > 0 {
        issues.push(EncodingIssue::MojibakeMarkers);
    }
    if nbsp > 0 {
        issues.push(EncodingIssue::NonBreakingSpaces);
    }
    if smart_punct > 0 {
        issues.push(EncodingIssue::SmartPunctuation);
    }

    let control_total = zero_width
        .saturating_add(bidi)
        .saturating_add(other_controls)
        .saturating_add(replacement);
    let verdict = if double_encoding_suspected {
        EncodingVerdict::SuspectMojibake
    } else if control_total >= 8 || bidi > 0 {
        EncodingVerdict::ControlHeavy
    } else if issues.is_empty() {
        EncodingVerdict::Clean
    } else {
        EncodingVerdict::MinorIssues
    };

    EncodingReport {
        bytes: text.len(),
        chars,
        lines,
        scan_truncated,
        has_bom,
        lf_endings: lf,
        crlf_endings: crlf,
        cr_endings: cr,
        dominant_line_ending,
        final_newline,
        trailing_whitespace_lines,
        tab_indented_lines,
        space_indented_lines,
        max_line_chars,
        non_ascii_chars: non_ascii,
        non_ascii_ratio: ratio(non_ascii, chars),
        replacement_chars: replacement,
        zero_width_chars: zero_width,
        bidi_controls: bidi,
        other_controls,
        nbsp_chars: nbsp,
        smart_punct_chars: smart_punct,
        mojibake_markers,
        mojibake_score,
        double_encoding_suspected,
        verdict,
        issues,
    }
}

/// One planned repair step. The plan names operations; it
/// deliberately does not return repaired text, so this
/// subsystem can never be used to transform content out
/// from under the sensitive-entry rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepairStep {
    StripByteOrderMark,
    NormalizeLineEndingsToLf,
    AddFinalNewline,
    TrimTrailingWhitespace,
    UnifyIndentation,
    StripZeroWidthChars,
    StripBidiControls,
    StripOtherControls,
    ReplaceNonBreakingSpaces,
    StraightenSmartPunctuation,
    ReDecodeAsLatin1Suspect,
    ReplaceReplacementCharsManually,
}

impl RepairStep {
    pub fn label(self) -> &'static str {
        match self {
            RepairStep::StripByteOrderMark => "strip byte-order mark",
            RepairStep::NormalizeLineEndingsToLf => "normalise line endings to LF",
            RepairStep::AddFinalNewline => "add final newline",
            RepairStep::TrimTrailingWhitespace => "trim trailing whitespace",
            RepairStep::UnifyIndentation => "unify indentation",
            RepairStep::StripZeroWidthChars => "strip zero-width characters",
            RepairStep::StripBidiControls => "strip bidi controls",
            RepairStep::StripOtherControls => "strip other control characters",
            RepairStep::ReplaceNonBreakingSpaces => "replace non-breaking spaces",
            RepairStep::StraightenSmartPunctuation => "straighten smart punctuation",
            RepairStep::ReDecodeAsLatin1Suspect => {
                "suspect double-encoding: re-decode from Latin-1"
            }
            RepairStep::ReplaceReplacementCharsManually => {
                "replacement characters need manual review"
            }
        }
    }
    /// Whether applying the step can lose information a
    /// reader might want. Plans surface this so a UI can
    /// ask before applying.
    pub fn lossy(self) -> bool {
        matches!(
            self,
            RepairStep::StripZeroWidthChars
                | RepairStep::StraightenSmartPunctuation
                | RepairStep::ReDecodeAsLatin1Suspect
                | RepairStep::ReplaceReplacementCharsManually
        )
    }
}

/// Repair plan for one entry, derived from its encoding
/// report. Sensitive entries are refused.
pub fn encoding_repair_plan(entry: &Entry) -> Result<Vec<RepairStep>, String> {
    let report = encoding_report(entry)?;
    Ok(repair_plan_for_report(&report))
}

fn repair_plan_for_report(report: &EncodingReport) -> Vec<RepairStep> {
    let mut steps = Vec::new();
    for issue in &report.issues {
        let step = match issue {
            EncodingIssue::ByteOrderMark => Some(RepairStep::StripByteOrderMark),
            EncodingIssue::MixedLineEndings | EncodingIssue::CrOnlyLineEndings => {
                Some(RepairStep::NormalizeLineEndingsToLf)
            }
            EncodingIssue::NoFinalNewline => Some(RepairStep::AddFinalNewline),
            EncodingIssue::TrailingWhitespace => Some(RepairStep::TrimTrailingWhitespace),
            EncodingIssue::MixedIndentation => Some(RepairStep::UnifyIndentation),
            EncodingIssue::ReplacementChars => Some(RepairStep::ReplaceReplacementCharsManually),
            EncodingIssue::ZeroWidthChars => Some(RepairStep::StripZeroWidthChars),
            EncodingIssue::BidiControls => Some(RepairStep::StripBidiControls),
            EncodingIssue::OtherControls => Some(RepairStep::StripOtherControls),
            EncodingIssue::MojibakeMarkers => {
                if report.double_encoding_suspected {
                    Some(RepairStep::ReDecodeAsLatin1Suspect)
                } else {
                    None
                }
            }
            EncodingIssue::NonBreakingSpaces => Some(RepairStep::ReplaceNonBreakingSpaces),
            EncodingIssue::SmartPunctuation => Some(RepairStep::StraightenSmartPunctuation),
        };
        if let Some(step) = step {
            if !steps.contains(&step) {
                steps.push(step);
            }
        }
    }
    steps
}

/// History-wide encoding census over visible entries.
#[derive(Clone, Debug, PartialEq)]
pub struct EncodingCensus {
    pub entries: usize,
    pub clean: usize,
    pub minor_issues: usize,
    pub suspect_mojibake: usize,
    pub control_heavy: usize,
    pub with_bom: usize,
    pub mixed_line_endings: usize,
    pub total_zero_width: usize,
    pub total_bidi_controls: usize,
    pub total_replacement_chars: usize,
    /// Ids of suspect-mojibake / control-heavy entries,
    /// capped. Visible entries only.
    pub flagged_ids: Vec<u64>,
}

pub fn encoding_census(history: &History) -> EncodingCensus {
    let visible = visible_entries(history);
    let mut census = EncodingCensus {
        entries: 0,
        clean: 0,
        minor_issues: 0,
        suspect_mojibake: 0,
        control_heavy: 0,
        with_bom: 0,
        mixed_line_endings: 0,
        total_zero_width: 0,
        total_bidi_controls: 0,
        total_replacement_chars: 0,
        flagged_ids: Vec::new(),
    };
    for entry in visible {
        if entry.text.is_empty() {
            continue;
        }
        let report = encoding_report_unchecked(&entry.text);
        census.entries = census.entries.saturating_add(1);
        match report.verdict {
            EncodingVerdict::Clean => census.clean = census.clean.saturating_add(1),
            EncodingVerdict::MinorIssues => {
                census.minor_issues = census.minor_issues.saturating_add(1)
            }
            EncodingVerdict::SuspectMojibake => {
                census.suspect_mojibake = census.suspect_mojibake.saturating_add(1)
            }
            EncodingVerdict::ControlHeavy => {
                census.control_heavy = census.control_heavy.saturating_add(1)
            }
        }
        if report.has_bom {
            census.with_bom = census.with_bom.saturating_add(1);
        }
        if report.dominant_line_ending == LineEnding::Mixed {
            census.mixed_line_endings = census.mixed_line_endings.saturating_add(1);
        }
        census.total_zero_width = census
            .total_zero_width
            .saturating_add(report.zero_width_chars);
        census.total_bidi_controls = census
            .total_bidi_controls
            .saturating_add(report.bidi_controls);
        census.total_replacement_chars = census
            .total_replacement_chars
            .saturating_add(report.replacement_chars);
        if matches!(
            report.verdict,
            EncodingVerdict::SuspectMojibake | EncodingVerdict::ControlHeavy
        ) && census.flagged_ids.len() < MAX_LEAP15_LISTED
        {
            census.flagged_ids.push(entry.id);
        }
    }
    census
}

// ----------------------------------------------------------------
// 6. Value-density eviction simulation
// ----------------------------------------------------------------

/// Eviction priority policy. All policies keep pinned
/// visible entries unconditionally (mirroring the model,
/// where pinned entries are exempt from cap and byte
/// budget) and differ only in which unpinned entries they
/// prefer when budgets bind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvictionPolicyKind {
    /// Newest first: the model's own order.
    Lru,
    /// Most re-copied first.
    Lfu,
    /// Highest retained value per byte first.
    ValueDensity,
    /// Smallest first: maximises entry count retained.
    SmallestFirst,
    /// Largest first: maximises bytes retained per slot.
    LargestFirst,
    /// Oldest first: archival order, keeps the tail.
    OldestFirst,
}

impl EvictionPolicyKind {
    pub const ALL: [EvictionPolicyKind; 6] = [
        EvictionPolicyKind::Lru,
        EvictionPolicyKind::Lfu,
        EvictionPolicyKind::ValueDensity,
        EvictionPolicyKind::SmallestFirst,
        EvictionPolicyKind::LargestFirst,
        EvictionPolicyKind::OldestFirst,
    ];

    pub fn label(self) -> &'static str {
        match self {
            EvictionPolicyKind::Lru => "newest first (LRU)",
            EvictionPolicyKind::Lfu => "most re-copied first (LFU)",
            EvictionPolicyKind::ValueDensity => "value density",
            EvictionPolicyKind::SmallestFirst => "smallest first",
            EvictionPolicyKind::LargestFirst => "largest first",
            EvictionPolicyKind::OldestFirst => "oldest first",
        }
    }

    pub fn token(self) -> &'static str {
        match self {
            EvictionPolicyKind::Lru => "lru",
            EvictionPolicyKind::Lfu => "lfu",
            EvictionPolicyKind::ValueDensity => "value-density",
            EvictionPolicyKind::SmallestFirst => "smallest",
            EvictionPolicyKind::LargestFirst => "largest",
            EvictionPolicyKind::OldestFirst => "oldest",
        }
    }

    pub fn from_token(token: &str) -> Option<EvictionPolicyKind> {
        EvictionPolicyKind::ALL
            .iter()
            .copied()
            .find(|kind| kind.token() == token)
    }
}

/// Budgets for an eviction simulation. At least one budget
/// must be set; budgets apply to unpinned visible entries
/// only, exactly as the model's cap and byte budget do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvictionBudget {
    pub max_entries: Option<usize>,
    pub max_bytes: Option<usize>,
}

impl EvictionBudget {
    pub fn entries(max_entries: usize) -> Self {
        Self {
            max_entries: Some(max_entries),
            max_bytes: None,
        }
    }
    pub fn bytes(max_bytes: usize) -> Self {
        Self {
            max_entries: None,
            max_bytes: Some(max_bytes),
        }
    }
    pub fn both(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: Some(max_entries),
            max_bytes: Some(max_bytes),
        }
    }
}

/// Retained-value points of one entry: a base point for
/// existing, 100 per re-copy, and a recency bonus that
/// decays over 90 days. Deliberately coarse -- this is a
/// planning comparison between policies, not a price.
pub fn entry_value_points(entry: &Entry, now_unix: i64) -> u64 {
    if entry.is_sensitive() {
        // Never value a sensitive entry: a value figure
        // would be a side channel about its copy count.
        return 0;
    }
    let age_secs = now_unix.saturating_sub(entry.created_unix).max(0);
    let age_days = age_secs / SECS_PER_DAY;
    let recency = 90i64.saturating_sub(age_days).clamp(0, 90) as u64;
    100u64
        .saturating_add(u64::from(entry.copy_count).saturating_mul(100))
        .saturating_add(recency)
}

/// Result of one eviction-policy simulation. Ids are
/// visible entries only; sensitive entries are neither
/// kept nor evicted here and contribute to no total, so
/// the simulation cannot reveal their count or size.
#[derive(Clone, Debug, PartialEq)]
pub struct EvictionSimulation {
    pub policy: EvictionPolicyKind,
    pub kept_total: usize,
    pub evicted_total: usize,
    /// Capped id lists, in policy priority order for kept
    /// and eviction order for evicted.
    pub kept_ids: Vec<u64>,
    pub evicted_ids: Vec<u64>,
    pub kept_bytes: usize,
    pub evicted_bytes: usize,
    /// Pinned visible entries, always kept, outside the
    /// budgets.
    pub pinned_kept: usize,
    pub pinned_bytes: usize,
    pub retained_value: u64,
    pub total_value: u64,
    /// `retained_value / total_value` over unpinned
    /// visible entries, in `[0, 1]`.
    pub retained_value_share: f64,
    /// True when some unpinned entry could not fit even
    /// alone under the byte budget.
    pub has_oversized: bool,
}

fn eviction_priority(kind: EvictionPolicyKind, entry: &Entry, now_unix: i64) -> (i128, i128, i64) {
    // A single sortable tuple per policy, descending.
    // Value density is scaled by 1e6 to stay integral.
    let bytes = entry.text.len().max(1) as i128;
    let value = entry_value_points(entry, now_unix) as i128;
    match kind {
        EvictionPolicyKind::Lru => (i128::from(entry.created_unix), value, 0),
        EvictionPolicyKind::Lfu => (
            i128::from(entry.copy_count),
            i128::from(entry.created_unix),
            0,
        ),
        EvictionPolicyKind::ValueDensity => (value * 1_000_000 / bytes, value, 0),
        EvictionPolicyKind::SmallestFirst => (-bytes, value, 0),
        EvictionPolicyKind::LargestFirst => (bytes, value, 0),
        EvictionPolicyKind::OldestFirst => (-i128::from(entry.created_unix), value, 0),
    }
}

/// Simulate one eviction policy under `budget` without
/// mutating anything. Selection is greedy in policy
/// priority order: an entry that does not fit is skipped
/// (a later, smaller entry may still fit), which is the
/// standard knapsack-greedy approximation and is stated
/// here so results are not mistaken for an optimum.
pub fn simulate_eviction(
    history: &History,
    policy: EvictionPolicyKind,
    budget: EvictionBudget,
    now_unix: i64,
) -> Result<EvictionSimulation, String> {
    if budget.max_entries.is_none() && budget.max_bytes.is_none() {
        return Err("eviction budget must set a count or byte limit".into());
    }
    let visible = visible_entries(history);
    let (pinned, unpinned): (Vec<&Entry>, Vec<&Entry>) = visible.iter().partition(|e| e.pinned);
    let pinned_bytes: usize = pinned
        .iter()
        .map(|e| e.text.len())
        .fold(0usize, usize::saturating_add);

    let mut ordered: Vec<&Entry> = unpinned.clone();
    ordered.sort_by(|a, b| {
        eviction_priority(policy, b, now_unix)
            .cmp(&eviction_priority(policy, a, now_unix))
            .then(a.id.cmp(&b.id))
    });

    let total_value: u64 = unpinned
        .iter()
        .map(|e| entry_value_points(e, now_unix))
        .fold(0u64, u64::saturating_add);
    let has_oversized = match budget.max_bytes {
        Some(max_bytes) => unpinned.iter().any(|e| e.text.len() > max_bytes),
        None => false,
    };

    let mut kept_ids: Vec<u64> = Vec::new();
    let mut evicted_ids: Vec<u64> = Vec::new();
    let mut kept_bytes = 0usize;
    let mut evicted_bytes = 0usize;
    let mut retained_value = 0u64;
    for entry in ordered {
        let fits_count = budget.max_entries.is_none_or(|max| kept_ids.len() < max);
        let fits_bytes = budget.max_bytes.is_none_or(|max| {
            kept_bytes
                .checked_add(entry.text.len())
                .is_some_and(|total| total <= max)
        });
        if fits_count && fits_bytes {
            kept_bytes = kept_bytes.saturating_add(entry.text.len());
            retained_value = retained_value.saturating_add(entry_value_points(entry, now_unix));
            kept_ids.push(entry.id);
        } else {
            evicted_bytes = evicted_bytes.saturating_add(entry.text.len());
            evicted_ids.push(entry.id);
        }
    }

    let kept_total = kept_ids.len();
    let evicted_total = evicted_ids.len();
    kept_ids.truncate(MAX_LEAP15_LISTED);
    evicted_ids.truncate(MAX_LEAP15_LISTED);
    Ok(EvictionSimulation {
        policy,
        kept_total,
        evicted_total,
        kept_ids,
        evicted_ids,
        kept_bytes,
        evicted_bytes,
        pinned_kept: pinned.len(),
        pinned_bytes,
        retained_value,
        total_value,
        retained_value_share: if total_value == 0 {
            0.0
        } else {
            clamp_ratio(retained_value as f64 / total_value as f64)
        },
        has_oversized,
    })
}

/// Run every policy under the same budget, ranked by
/// retained value share, then kept count, then policy
/// order. This is the comparison Leap-7's age/cap
/// simulation cannot make: what each ordering *keeps*,
/// not merely what it drops.
pub fn compare_eviction_policies(
    history: &History,
    budget: EvictionBudget,
    now_unix: i64,
) -> Result<Vec<EvictionSimulation>, String> {
    let mut simulations = Vec::new();
    for policy in EvictionPolicyKind::ALL {
        simulations.push(simulate_eviction(history, policy, budget, now_unix)?);
    }
    simulations.sort_by(|a, b| {
        b.retained_value_share
            .partial_cmp(&a.retained_value_share)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.kept_total.cmp(&a.kept_total))
            .then(a.policy.token().cmp(b.policy.token()))
    });
    Ok(simulations)
}

// ----------------------------------------------------------------
// Tests
// ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{classify, Source};

    /// Monday 2026-12-14 10:00 UTC.
    const MON_10: i64 = 1_797_242_400;
    const DAY: i64 = 86_400;
    const HOUR: i64 = 3_600;
    const SECRET: &str = "ghp_1234567890abcdefghij";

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

    // --- Rhythm ---

    #[test]
    fn rhythm_buckets_weekday_and_hour() {
        let h = history(vec![
            entry(1, "alpha note", MON_10),
            entry(2, "beta note", MON_10 + HOUR),
            entry(3, "gamma note", MON_10 + 5 * DAY), // Saturday
        ]);
        let report = rhythm_report(&h, MON_10 + 6 * DAY);
        assert_eq!(report.entries, 3);
        assert_eq!(report.hour_of_week[0][10], 1);
        assert_eq!(report.hour_of_week[0][11], 1);
        assert_eq!(report.hour_of_week[5][10], 1);
        assert_eq!(report.weekday_totals[0], 2);
        assert_eq!(report.peak_weekday, Some(0));
        assert_eq!(report.peak_hour, Some(10));
        assert_eq!(report.peak_cell, Some((0, 10, 1)));
        assert!((report.weekend_share - 1.0 / 3.0).abs() < 1e-9);
        assert_eq!(report.active_days, 2);
        assert_eq!(report.span_days, 6);
    }

    #[test]
    fn rhythm_excludes_sensitive_entirely() {
        let h = history(vec![
            entry(1, "alpha note", MON_10),
            secret_entry(2, MON_10 + HOUR),
        ]);
        let report = rhythm_report(&h, MON_10 + DAY);
        assert_eq!(report.entries, 1);
        assert_eq!(report.hour_totals[11], 0);
        assert_eq!(report.transition_total, 0);
    }

    #[test]
    fn rhythm_future_and_pre_epoch_bucketed_separately() {
        let h = history(vec![
            entry(1, "alpha note", MON_10),
            entry(2, "future note", MON_10 + 30 * DAY),
            entry(3, "ancient note", -500),
        ]);
        let report = rhythm_report(&h, MON_10 + DAY);
        assert_eq!(report.entries, 3);
        assert_eq!(report.future_dated, 1);
        assert_eq!(report.pre_epoch, 1);
        assert_eq!(report.active_days, 1);
    }

    #[test]
    fn rhythm_transitions_and_prediction() {
        let h = history(vec![
            entry(1, "https://example.com/a", MON_10),
            entry(2, "plain words here", MON_10 + HOUR),
            entry(3, "https://example.com/b", MON_10 + 2 * HOUR),
            entry(4, "more plain words", MON_10 + 3 * HOUR),
            entry(5, "even more words", MON_10 + 4 * HOUR),
        ]);
        let report = rhythm_report(&h, MON_10 + DAY);
        assert_eq!(report.transition_total, 4);
        let url = kind_index(EntryKind::Url);
        let text = kind_index(EntryKind::Text);
        assert_eq!(report.transitions[url][text], 2);
        assert_eq!(report.transitions[text][url], 1);
        assert_eq!(report.transitions[text][text], 1);
        assert!((report.self_transition_rate - 0.25).abs() < 1e-9);
        let predicted = predict_next_kind(&h, EntryKind::Url, MON_10 + DAY);
        assert_eq!(predicted.len(), 1);
        assert_eq!(predicted[0].0, EntryKind::Text);
        assert!((predicted[0].1 - 1.0).abs() < 1e-9);
        assert!(predict_next_kind(&h, EntryKind::Color, MON_10 + DAY).is_empty());
    }

    #[test]
    fn rhythm_inter_arrival_percentiles() {
        let mut entries = vec![entry(1, "first note", MON_10)];
        // Gaps: 60, 120, 180, ..., 600 seconds.
        let mut at = MON_10;
        for i in 0..10u64 {
            at += 60 * (i as i64 + 1);
            entries.push(entry(i + 2, &format!("note number {i}"), at));
        }
        let report = rhythm_report(&history(entries), at + DAY);
        assert_eq!(report.inter_arrival.gaps, 10);
        assert_eq!(report.inter_arrival.min_secs, 60);
        assert_eq!(report.inter_arrival.max_secs, 600);
        assert_eq!(report.inter_arrival.p50_secs, 300);
        assert_eq!(report.inter_arrival.p90_secs, 540);
        assert_eq!(report.inter_arrival.p99_secs, 600);
    }

    #[test]
    fn rhythm_streaks() {
        let h = history(vec![
            entry(1, "day one", MON_10),
            entry(2, "day two", MON_10 + DAY),
            entry(3, "day three", MON_10 + 2 * DAY),
            entry(4, "day five", MON_10 + 4 * DAY),
            entry(5, "day six", MON_10 + 5 * DAY),
        ]);
        let report = rhythm_report(&h, MON_10 + 6 * DAY);
        assert_eq!(report.active_days, 5);
        assert_eq!(report.longest_streak_days, 3);
        assert_eq!(report.current_streak_days, 2);
    }

    #[test]
    fn rhythm_empty_history() {
        let report = rhythm_report(&history(vec![]), MON_10);
        assert_eq!(report.entries, 0);
        assert_eq!(report.peak_weekday, None);
        assert_eq!(report.inter_arrival.gaps, 0);
        assert!(rhythm_summary_lines(&report).len() == 1);
    }

    #[test]
    fn rhythm_copy_weighted_hours() {
        let mut e = entry(1, "staple note", MON_10);
        e.copy_count = 4;
        let report = rhythm_report(&history(vec![e]), MON_10 + DAY);
        assert_eq!(report.total_copies, 4);
        assert_eq!(report.copy_weighted_hours[10], 5);
    }

    #[test]
    fn weekday_labels() {
        assert_eq!(weekday_label(0), "Monday");
        assert_eq!(weekday_label(6), "Sunday");
        assert_eq!(weekday_label(99), "Unknown");
    }

    // --- Topics ---

    #[test]
    fn topic_terms_filtering() {
        let terms = topic_terms("The Quick brown-fox jumps over 12345 lazy dogs and the fox runs");
        assert!(terms.contains(&"quick".to_string()));
        assert!(terms.contains(&"fox".to_string()));
        assert!(!terms.contains(&"the".to_string()));
        assert!(!terms.contains(&"12345".to_string()));
        assert!(!terms.contains(&"and".to_string()));
    }

    #[test]
    fn topic_terms_multibyte_safe() {
        let terms = topic_terms("héllo wörld — ünïcode tëxt with émojis 🎉🎉 and 日本語のテキスト");
        assert!(terms.iter().any(|t| t.contains('é')));
        assert!(!terms.is_empty());
    }

    #[test]
    fn topic_report_ranks_distinctive_terms() {
        let h = history(vec![
            entry(1, "rust clipboard history rust", MON_10),
            entry(2, "rust terminal shell", MON_10 + HOUR),
            entry(3, "cooking pasta recipe tomato", MON_10 + 2 * HOUR),
        ]);
        let report = topic_report(&h, 5).unwrap();
        assert_eq!(report.entries, 3);
        assert!(report.vocabulary >= 8);
        let names: Vec<&str> = report.top_terms.iter().map(|t| t.term.as_str()).collect();
        assert!(names.contains(&"rust"));
        let rust = report.top_terms.iter().find(|t| t.term == "rust").unwrap();
        assert_eq!(rust.doc_freq, 2);
        assert_eq!(rust.total_freq, 3);
        assert!(rust.idf >= 1.0);
    }

    #[test]
    fn topic_report_excludes_sensitive_terms() {
        let h = history(vec![
            entry(1, "visible gardening notes", MON_10),
            secret_entry(2, MON_10 + HOUR),
        ]);
        let report = topic_report(&h, 10).unwrap();
        assert_eq!(report.entries, 1);
        assert!(report
            .top_terms
            .iter()
            .all(|t| !t.term.contains("ghp") && !t.term.contains("1234567890")));
    }

    #[test]
    fn topic_cooccurrence_pairs() {
        let h = history(vec![
            entry(1, "alpha beta gamma", MON_10),
            entry(2, "alpha beta delta", MON_10 + HOUR),
            entry(3, "alpha beta epsilon", MON_10 + 2 * HOUR),
        ]);
        let report = topic_report(&h, 10).unwrap();
        let pair = report
            .cooccurrence
            .iter()
            .find(|p| p.first == "alpha" && p.second == "beta")
            .expect("alpha/beta pair");
        assert_eq!(pair.docs, 3);
        assert!((pair.jaccard - 1.0).abs() < 1e-9);
    }

    #[test]
    fn topic_per_kind() {
        let h = history(vec![
            entry(1, "https://example.com/rust", MON_10),
            entry(2, "gardening tomatoes basil", MON_10 + HOUR),
        ]);
        let report = topic_report(&h, 5).unwrap();
        assert!(report.per_kind.iter().any(|k| k.kind == EntryKind::Url));
        assert!(report.per_kind.iter().any(|k| k.kind == EntryKind::Text));
    }

    #[test]
    fn topic_zero_limit_refused() {
        assert!(topic_report(&history(vec![]), 0).is_err());
        assert!(entry_keywords(&history(vec![]), 1, 0).is_err());
    }

    #[test]
    fn entry_keywords_and_oracle_safety() {
        let h = history(vec![
            entry(1, "rust clipboard rust", MON_10),
            entry(2, "cooking pasta", MON_10 + HOUR),
            secret_entry(3, MON_10 + 2 * HOUR),
        ]);
        let keywords = entry_keywords(&h, 1, 5).unwrap();
        assert_eq!(keywords[0].term, "rust");
        // Sensitive and missing ids are indistinguishable.
        let sensitive_err = entry_keywords(&h, 3, 5).unwrap_err();
        let missing_err = entry_keywords(&h, 999, 5).unwrap_err();
        assert_eq!(sensitive_err, missing_err);
    }

    // --- Containment ---

    #[test]
    fn containment_subset_cluster_and_keeper() {
        let small = "alpha line\nbeta line\ngamma line";
        let big = "alpha line\nbeta line\ngamma line\ndelta line\nepsilon line";
        let h = history(vec![
            entry(1, small, MON_10),
            entry(2, big, MON_10 + HOUR),
            entry(3, "unrelated content\nnothing shared", MON_10 + 2 * HOUR),
        ]);
        let report = containment_clusters(&h, 0.8).unwrap();
        assert_eq!(report.clusters.len(), 1);
        let cluster = &report.clusters[0];
        assert_eq!(cluster.ids, vec![1, 2]);
        // More lines wins the keeper slot at equal copies.
        assert_eq!(cluster.keeper_id, 2);
        assert_eq!(cluster.reclaimable_bytes, small.len());
        assert_eq!(report.clustered_entries, 2);
    }

    #[test]
    fn containment_pinned_keeper_wins() {
        let mut pinned = entry(1, "alpha line\nbeta line", MON_10);
        pinned.pinned = true;
        let h = history(vec![
            pinned,
            entry(
                2,
                "alpha line\nbeta line\ngamma line\ndelta line",
                MON_10 + HOUR,
            ),
        ]);
        let report = containment_clusters(&h, 0.8).unwrap();
        assert_eq!(report.clusters[0].keeper_id, 1);
    }

    #[test]
    fn containment_excludes_sensitive() {
        let h = history(vec![
            entry(1, "alpha line\nbeta line", MON_10),
            secret_entry(2, MON_10 + HOUR),
            entry(3, "alpha line\nbeta line\ngamma line", MON_10 + 2 * HOUR),
        ]);
        let report = containment_clusters(&h, 0.8).unwrap();
        assert_eq!(report.entries_considered, 2);
        assert!(report.clusters.iter().all(|c| !c.ids.contains(&2)));
    }

    #[test]
    fn containment_threshold_validation() {
        let h = history(vec![]);
        assert!(containment_clusters(&h, 0.49).is_err());
        assert!(containment_clusters(&h, 1.01).is_err());
        assert!(containment_clusters(&h, f64::NAN).is_err());
        assert!(containment_clusters(&h, f64::INFINITY).is_err());
        assert!(containment_clusters(&h, 0.5).is_ok());
        assert!(containment_clusters(&h, 1.0).is_ok());
    }

    #[test]
    fn containment_between_relations() {
        let a = entry(1, "one line\ntwo line", MON_10);
        let b = entry(2, "one line\ntwo line\nthree line", MON_10);
        let edge = containment_between(&a, &b, 0.8).unwrap().unwrap();
        assert_eq!(edge.relation, ContainmentRelation::Subset);
        assert!((edge.containment - 1.0).abs() < 1e-9);
        let reversed = containment_between(&b, &a, 0.8).unwrap().unwrap();
        assert_eq!(reversed.relation, ContainmentRelation::Superset);
        let same = containment_between(&a, &a.clone(), 0.8).unwrap().unwrap();
        assert_eq!(same.relation, ContainmentRelation::Equal);
    }

    #[test]
    fn containment_between_refuses_sensitive() {
        let a = entry(1, "one line\ntwo line", MON_10);
        assert!(containment_between(&a, &secret_entry(2, MON_10), 0.8).is_err());
        assert!(containment_between(&secret_entry(2, MON_10), &a, 0.8).is_err());
    }

    #[test]
    fn containment_prefix_relation() {
        let a = entry(1, "the quick brown fox jumps", MON_10);
        let b = entry(2, "the quick brown fox jumps over the lazy dog", MON_10);
        let edge = containment_between(&a, &b, 0.99).unwrap().unwrap();
        assert_eq!(edge.relation, ContainmentRelation::Prefix);
    }

    #[test]
    fn containment_no_relation_below_threshold() {
        let a = entry(1, "alpha\nbeta\ngamma\ndelta", MON_10);
        let b = entry(2, "alpha\nzeta\neta\ntheta", MON_10);
        assert!(containment_between(&a, &b, 0.8).unwrap().is_none());
    }

    #[test]
    fn containment_multibyte_lines() {
        let h = history(vec![
            entry(1, "héllo wörld\n日本語の行\némoji 🎉 line", MON_10),
            entry(
                2,
                "héllo wörld\n日本語の行\némoji 🎉 line\nextra 行",
                MON_10 + HOUR,
            ),
        ]);
        let report = containment_clusters(&h, 0.8).unwrap();
        assert_eq!(report.clusters.len(), 1);
    }

    // --- Snapshot diff ---

    #[test]
    fn snapshot_added_removed_changed() {
        let before = history(vec![
            entry(1, "stays same", MON_10),
            entry(2, "will be removed", MON_10),
            entry(3, "original wording", MON_10),
        ]);
        let after = history(vec![
            entry(1, "stays same", MON_10),
            entry(3, "edited wording", MON_10),
            entry(4, "brand new entry", MON_10 + HOUR),
        ]);
        let diff = snapshot_diff(&before, &after);
        assert_eq!(diff.added_ids, vec![4]);
        assert_eq!(diff.removed_ids, vec![2]);
        assert_eq!(diff.changed_total, 1);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.text_changes, 1);
        assert!(diff.changed[0].flags.contains(&SnapshotFlag::TextChanged));
    }

    #[test]
    fn snapshot_sensitive_on_either_side_vanishes() {
        // Entry 2 turns sensitive; entry 3 stops being
        // sensitive. Neither may leave a trace.
        let before = history(vec![
            entry(1, "stays same", MON_10),
            entry(2, "was visible before", MON_10),
            secret_entry(3, MON_10),
        ]);
        let after = history(vec![
            entry(1, "stays same", MON_10),
            secret_entry(2, MON_10 + HOUR),
            entry(3, "now visible text", MON_10),
        ]);
        let diff = snapshot_diff(&before, &after);
        assert_eq!(diff.before_entries, 1);
        assert_eq!(diff.after_entries, 1);
        assert_eq!(diff.added_total, 0);
        assert_eq!(diff.removed_total, 0);
        assert_eq!(diff.changed_total, 0);
        assert_eq!(diff.unchanged, 1);
    }

    #[test]
    fn snapshot_pin_flip_and_copy_delta() {
        let before = history(vec![entry(1, "some note text", MON_10)]);
        let mut flipped = entry(1, "some note text", MON_10);
        flipped.pinned = true;
        flipped.copy_count = 3;
        let diff = snapshot_diff(&before, &history(vec![flipped]));
        assert_eq!(diff.pin_flips, 1);
        assert_eq!(diff.changed[0].copy_delta, 3);
        assert!(diff.changed[0].flags.contains(&SnapshotFlag::PinFlipped));
        assert!(diff.changed[0]
            .flags
            .contains(&SnapshotFlag::CopyCountChanged));
    }

    #[test]
    fn snapshot_id_reuse_and_regression() {
        let before = history(vec![entry(1, "original entry text", MON_10 + DAY)]);
        let after = history(vec![entry(1, "completely different text", MON_10)]);
        let diff = snapshot_diff(&before, &after);
        assert_eq!(diff.id_reuse_suspected, vec![1]);
        assert_eq!(diff.timestamp_regressions, 1);
        assert!(diff.changed[0]
            .flags
            .contains(&SnapshotFlag::TimestampRegressed));
    }

    #[test]
    fn snapshot_duplicate_ids_flagged() {
        let before = history(vec![
            entry(1, "first copy text", MON_10),
            entry(1, "second copy text", MON_10 + HOUR),
        ]);
        let diff = snapshot_diff(&before, &history(vec![]));
        assert_eq!(diff.duplicate_ids_before, vec![1]);
        assert_eq!(diff.before_entries, 1);
    }

    #[test]
    fn snapshot_empty_and_lines() {
        let diff = snapshot_diff(&history(vec![]), &history(vec![]));
        assert_eq!(diff.churn_rate, 0.0);
        assert_eq!(diff.bytes_delta, 0);
        assert!(!snapshot_diff_lines(&diff).is_empty());
    }

    #[test]
    fn snapshot_bytes_delta_signed() {
        let before = history(vec![entry(1, "short", MON_10)]);
        let after = history(vec![entry(1, "a much longer piece of text", MON_10)]);
        let diff = snapshot_diff(&before, &after);
        assert!(diff.bytes_delta > 0);
        let reversed = snapshot_diff(&after, &before);
        assert_eq!(reversed.bytes_delta, -diff.bytes_delta);
    }

    // --- Encoding forensics ---

    #[test]
    fn encoding_clean_text() {
        let report = encoding_report_text("hello world\nsecond line\n").unwrap();
        assert_eq!(report.verdict, EncodingVerdict::Clean);
        assert_eq!(report.dominant_line_ending, LineEnding::Lf);
        assert!(report.final_newline);
        assert!(report.issues.is_empty());
    }

    #[test]
    fn encoding_crlf_and_mixed() {
        let crlf = encoding_report_text("one\r\ntwo\r\n").unwrap();
        assert_eq!(crlf.dominant_line_ending, LineEnding::CrLf);
        assert_eq!(crlf.crlf_endings, 2);
        assert_eq!(crlf.lf_endings, 0);
        let mixed = encoding_report_text("one\r\ntwo\nthree\r\n").unwrap();
        assert_eq!(mixed.dominant_line_ending, LineEnding::Mixed);
        assert!(mixed.issues.contains(&EncodingIssue::MixedLineEndings));
    }

    #[test]
    fn encoding_bom_and_trailing_whitespace() {
        let report = encoding_report_text("\u{feff}hello   \nworld\t\n").unwrap();
        assert!(report.has_bom);
        assert_eq!(report.trailing_whitespace_lines, 2);
        assert!(report.issues.contains(&EncodingIssue::ByteOrderMark));
    }

    #[test]
    fn encoding_mojibake_suspected() {
        // "café résumé naïve" after a UTF-8/Latin-1 mixup.
        let report = encoding_report_text("cafÃ© rÃ©sumÃ© naÃ¯ve piÃ±ata").unwrap();
        assert!(report.mojibake_markers >= 3);
        assert!(report.double_encoding_suspected);
        assert_eq!(report.verdict, EncodingVerdict::SuspectMojibake);
    }

    #[test]
    fn encoding_invisible_controls() {
        let report = encoding_report_text("hello\u{200b}world\u{202e}reversed\u{fffd}").unwrap();
        assert_eq!(report.zero_width_chars, 1);
        assert_eq!(report.bidi_controls, 1);
        assert_eq!(report.replacement_chars, 1);
        assert_eq!(report.verdict, EncodingVerdict::ControlHeavy);
    }

    #[test]
    fn encoding_refuses_sensitive_and_empty() {
        assert!(encoding_report_text(SECRET).is_err());
        assert!(encoding_report_text("").is_err());
        assert!(encoding_report(&secret_entry(1, MON_10)).is_err());
        assert!(encoding_repair_plan(&secret_entry(1, MON_10)).is_err());
    }

    #[test]
    fn encoding_repair_plan_steps() {
        let e = entry(1, "\u{feff}one\r\ntwo\nthree   ", MON_10);
        let plan = encoding_repair_plan(&e).unwrap();
        assert!(plan.contains(&RepairStep::StripByteOrderMark));
        assert!(plan.contains(&RepairStep::NormalizeLineEndingsToLf));
        assert!(plan.contains(&RepairStep::TrimTrailingWhitespace));
        assert!(RepairStep::StripZeroWidthChars.lossy());
        assert!(!RepairStep::StripByteOrderMark.lossy());
    }

    #[test]
    fn encoding_census_excludes_sensitive() {
        let h = history(vec![
            entry(1, "clean text\n", MON_10),
            entry(2, "cafÃ© rÃ©sumÃ© naÃ¯ve", MON_10 + HOUR),
            secret_entry(3, MON_10 + 2 * HOUR),
        ]);
        let census = encoding_census(&h);
        assert_eq!(census.entries, 2);
        assert_eq!(census.suspect_mojibake, 1);
        assert_eq!(census.flagged_ids, vec![2]);
    }

    #[test]
    fn encoding_multibyte_no_panic() {
        let text = "日本語のテキスト🎉".repeat(100);
        let report = encoding_report_text(&text).unwrap();
        assert!(report.non_ascii_ratio > 0.9);
        assert_eq!(report.chars, text.chars().count());
    }

    #[test]
    fn encoding_scan_truncation_flagged() {
        let text = "a".repeat(MAX_LEAP15_SCAN_BYTES + 100);
        let report = encoding_report_text(&text).unwrap();
        assert!(report.scan_truncated);
        assert_eq!(report.bytes, text.len());
    }

    // --- Eviction simulation ---

    #[test]
    fn eviction_lru_keeps_newest() {
        let h = history(vec![
            entry(1, "oldest note", MON_10),
            entry(2, "middle note", MON_10 + DAY),
            entry(3, "newest note", MON_10 + 2 * DAY),
        ]);
        let sim = simulate_eviction(
            &h,
            EvictionPolicyKind::Lru,
            EvictionBudget::entries(2),
            MON_10 + 3 * DAY,
        )
        .unwrap();
        assert_eq!(sim.kept_ids, vec![3, 2]);
        assert_eq!(sim.evicted_ids, vec![1]);
    }

    #[test]
    fn eviction_lfu_keeps_recopied() {
        let mut staple = entry(1, "old staple", MON_10);
        staple.copy_count = 10;
        let h = history(vec![staple, entry(2, "new one-off", MON_10 + DAY)]);
        let sim = simulate_eviction(
            &h,
            EvictionPolicyKind::Lfu,
            EvictionBudget::entries(1),
            MON_10 + 2 * DAY,
        )
        .unwrap();
        assert_eq!(sim.kept_ids, vec![1]);
    }

    #[test]
    fn eviction_value_density_prefers_small_valuable() {
        let mut small = entry(1, "tiny", MON_10);
        small.copy_count = 5;
        let big = entry(2, &"x".repeat(4_000), MON_10 + DAY);
        let h = history(vec![small, big]);
        let sim = simulate_eviction(
            &h,
            EvictionPolicyKind::ValueDensity,
            EvictionBudget::bytes(100),
            MON_10 + 2 * DAY,
        )
        .unwrap();
        assert_eq!(sim.kept_ids, vec![1]);
        assert!(sim.has_oversized);
        assert!(sim.retained_value_share > 0.5);
    }

    #[test]
    fn eviction_pinned_outside_budget() {
        let mut pinned = entry(1, "pinned note", MON_10);
        pinned.pinned = true;
        let h = history(vec![pinned, entry(2, "loose note", MON_10 + DAY)]);
        let sim = simulate_eviction(
            &h,
            EvictionPolicyKind::Lru,
            EvictionBudget::entries(0),
            MON_10 + 2 * DAY,
        )
        .unwrap();
        assert_eq!(sim.pinned_kept, 1);
        assert_eq!(sim.kept_total, 0);
        assert_eq!(sim.evicted_ids, vec![2]);
    }

    #[test]
    fn eviction_excludes_sensitive_everywhere() {
        let mut pinned_secret = secret_entry(9, MON_10);
        pinned_secret.pinned = true;
        pinned_secret.copy_count = 99;
        let h = history(vec![entry(1, "visible note", MON_10), pinned_secret]);
        let sim = simulate_eviction(
            &h,
            EvictionPolicyKind::Lfu,
            EvictionBudget::entries(10),
            MON_10 + DAY,
        )
        .unwrap();
        assert_eq!(sim.kept_ids, vec![1]);
        assert_eq!(sim.pinned_kept, 0);
        assert_eq!(entry_value_points(&secret_entry(9, MON_10), MON_10), 0);
    }

    #[test]
    fn eviction_budget_validation() {
        let h = history(vec![]);
        let empty = EvictionBudget {
            max_entries: None,
            max_bytes: None,
        };
        assert!(simulate_eviction(&h, EvictionPolicyKind::Lru, empty, MON_10).is_err());
        assert!(compare_eviction_policies(&h, empty, MON_10).is_err());
    }

    #[test]
    fn eviction_compare_all_policies_ranked() {
        let mut staple = entry(1, "tiny", MON_10);
        staple.copy_count = 20;
        let h = history(vec![
            staple,
            entry(2, &"y".repeat(2_000), MON_10 + DAY),
            entry(3, "medium note text", MON_10 + 2 * DAY),
        ]);
        let ranked =
            compare_eviction_policies(&h, EvictionBudget::bytes(500), MON_10 + 3 * DAY).unwrap();
        assert_eq!(ranked.len(), 6);
        for pair in ranked.windows(2) {
            assert!(pair[0].retained_value_share >= pair[1].retained_value_share);
        }
        // Value density must beat largest-first here: the
        // huge one-off cannot even fit the byte budget.
        let density = ranked
            .iter()
            .find(|s| s.policy == EvictionPolicyKind::ValueDensity)
            .unwrap();
        assert!(density.kept_ids.contains(&1));
    }

    #[test]
    fn eviction_policy_tokens_roundtrip() {
        for kind in EvictionPolicyKind::ALL {
            assert_eq!(EvictionPolicyKind::from_token(kind.token()), Some(kind));
            assert!(!kind.label().is_empty());
        }
        assert_eq!(EvictionPolicyKind::from_token("bogus"), None);
    }

    #[test]
    fn entry_value_points_recency_and_copies() {
        let fresh = entry(1, "fresh note", MON_10);
        let stale = entry(2, "stale note", MON_10 - 200 * DAY);
        assert!(entry_value_points(&fresh, MON_10) > entry_value_points(&stale, MON_10));
        let mut copied = entry(3, "copied note", MON_10);
        copied.copy_count = 2;
        assert_eq!(
            entry_value_points(&copied, MON_10) - entry_value_points(&fresh, MON_10),
            200
        );
        // Future-dated entries clamp age at zero.
        let future = entry(4, "future note", MON_10 + 30 * DAY);
        assert_eq!(
            entry_value_points(&future, MON_10),
            entry_value_points(&fresh, MON_10)
        );
    }

    // --- Cross-cutting hostile input ---

    #[test]
    fn hostile_timestamps_do_not_panic() {
        let h = history(vec![
            entry(1, "epoch note", 0),
            entry(2, "far future note", i64::MAX),
            entry(3, "far past note", i64::MIN),
            entry(4, "normal note", MON_10),
        ]);
        let report = rhythm_report(&h, MON_10 + DAY);
        assert_eq!(report.future_dated, 1);
        assert_eq!(report.pre_epoch, 1);
        let _ = simulate_eviction(
            &h,
            EvictionPolicyKind::ValueDensity,
            EvictionBudget::both(2, 1_000),
            MON_10,
        )
        .unwrap();
        let _ = snapshot_diff(&h, &h);
    }

    #[test]
    fn hostile_copy_counts_saturate() {
        let mut a = entry(1, "alpha note", MON_10);
        a.copy_count = u32::MAX;
        let mut b = entry(2, "beta note", MON_10 + HOUR);
        b.copy_count = u32::MAX;
        let h = history(vec![a, b]);
        let report = rhythm_report(&h, MON_10 + DAY);
        assert_eq!(report.total_copies, 2 * u64::from(u32::MAX));
        let sim = simulate_eviction(
            &h,
            EvictionPolicyKind::Lfu,
            EvictionBudget::entries(1),
            MON_10 + DAY,
        )
        .unwrap();
        assert!(sim.retained_value_share <= 1.0);
    }

    #[test]
    fn labels_are_nonempty() {
        for relation in [
            ContainmentRelation::Equal,
            ContainmentRelation::Subset,
            ContainmentRelation::Superset,
            ContainmentRelation::Prefix,
            ContainmentRelation::Suffix,
            ContainmentRelation::Overlap,
        ] {
            assert!(!relation.label().is_empty());
        }
        for flag in [
            SnapshotFlag::TextChanged,
            SnapshotFlag::KindChanged,
            SnapshotFlag::PinFlipped,
            SnapshotFlag::CopyCountChanged,
            SnapshotFlag::TimestampRegressed,
            SnapshotFlag::TimestampAdvanced,
            SnapshotFlag::IdReuseSuspected,
        ] {
            assert!(!flag.label().is_empty());
        }
        for verdict in [
            EncodingVerdict::Clean,
            EncodingVerdict::MinorIssues,
            EncodingVerdict::SuspectMojibake,
            EncodingVerdict::ControlHeavy,
        ] {
            assert!(!verdict.label().is_empty());
        }
    }
}
