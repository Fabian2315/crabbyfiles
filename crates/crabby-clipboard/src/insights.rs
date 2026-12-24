//! Clipboard history intelligence (Leap-4): analysis that
//! sits on top of the model without mutating it.
//!
//! Five related gaps this module closes:
//!
//! * **Near-duplicate analysis** — exact dedupe already
//!   exists in `History::add`, but copies that differ only in
//!   case, whitespace, trailing punctuation or URL tracking
//!   parameters (`utm_*`, `fbclid`, ...) accumulate forever.
//!   [`near_duplicates`] groups them, names a keeper and
//!   reports reclaimable bytes. It never deletes anything.
//! * **Retention forecasting** — `prune_expired` only reports
//!   a count *after* deleting. [`retention_forecast`] is the
//!   dry run: what would expire now, what expires next and
//!   when, and what pinned entries are exempt.
//! * **Search diagnostics** — a malformed filter
//!   (`before:2026-13-40`, `kind:banana`) silently matches
//!   nothing in `History::search`. [`explain_query`] names
//!   every term and every problem, and [`explain_match`]
//!   says why one entry did or did not match.
//! * **Detailed reporting** — `HistoryStats` is six totals.
//!   [`history_report`] adds per-kind/source breakdowns,
//!   age/size/copy distributions and size percentiles.
//! * **Conversion fidelity** — sanitising HTML or converting
//!   RTF is lossy by design, but the loss was invisible.
//!   The `*_report` functions count what was stripped,
//!   dropped or failed to round-trip.
//!
//! Privacy stance, matching the rest of the crate: sensitive
//! entries (stored flag OR re-detection, never the flag
//! alone) are excluded from near-duplicate grouping and from
//! every content-derived statistic, conversion reports
//! refuse sensitive entries, and match explanations never
//! quote entry text. The agent facade additionally runs
//! these over a non-sensitive-only view so a plain-read
//! caller cannot learn how many sensitive entries exist.
//!
//! Hostile-input stance: histories can hold thousands of
//! pinned entries of up to 256 KiB each, so similarity work
//! is bounded (entry count, normalised length, token count)
//! and every bound that bites is reported, never silent.

use crate::model::{
    looks_sensitive, Entry, EntryKind, History, RetentionPolicy, Source, MAX_ENTRY_BYTES,
};
use crate::rich::{extract_html_links, plain_text_to_rtf, rtf_to_plain_text, sanitize_html};
use std::collections::{HashMap, HashSet};

/// Most entries compared pairwise by [`near_duplicates`].
/// Newest entries win; the rest are counted as unexamined.
pub const MAX_ANALYSIS_ENTRIES: usize = 2_000;
/// Byte budget for entry text charged before the
/// sensitivity scan in one near-duplicate run (flag-set
/// sensitive entries are O(1) and charged nothing;
/// over-cap entries are unexamined from length alone).
pub const MAX_ANALYSIS_SCAN_BYTES: usize = 4 << 20;
/// Normalised text longer than this is truncated (on a char
/// boundary) before similarity scoring.
pub const MAX_NORMALISED_CHARS: usize = 8_192;
/// Most distinct tokens kept per entry for Jaccard scoring.
pub const MAX_TOKENS_PER_ENTRY: usize = 1_024;
/// Most expiry events itemised by [`retention_forecast`];
/// totals still cover every entry.
pub const MAX_FORECAST_EVENTS: usize = 100;
/// Default near-duplicate threshold (see [`near_duplicates`]).
pub const DEFAULT_SIMILARITY_THRESHOLD: f64 = 0.85;

// ---------------------------------------------------------------------
// Normalisation and similarity
// ---------------------------------------------------------------------

/// Query parameters that identify a click, not a document.
/// Two URLs differing only in these are the same clipboard
/// entry for dedupe purposes.
const TRACKING_PARAMS: &[&str] = &[
    "fbclid", "gclid", "dclid", "msclkid", "mc_cid", "mc_eid", "igshid", "ref_src", "spm", "yclid",
    "_ga", "vero_id", "wickedid",
];

fn is_tracking_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("utm_") || TRACKING_PARAMS.contains(&lower.as_str())
}

/// Strip tracking parameters, a default port and a trailing
/// slash from a single-token http(s) URL. Returns `None` for
/// anything that is not exactly one URL token, so prose that
/// merely contains a URL is normalised as prose.
fn normalise_url(text: &str) -> Option<String> {
    let t = text.trim();
    if t.chars().any(char::is_whitespace) {
        return None;
    }
    let (scheme, rest) = t.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority_and_path, fragment) = match rest.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (rest, None),
    };
    let (authority_path, query) = match authority_and_path.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (authority_and_path, None),
    };
    let (authority, path) = match authority_path.find('/') {
        Some(i) => (&authority_path[..i], &authority_path[i..]),
        None => (authority_path, ""),
    };
    if authority.is_empty() {
        return None;
    }
    // Host is case-insensitive; userinfo and path are not.
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, authority),
    };
    let host_port = host_port.to_ascii_lowercase();
    let host_port = match (scheme.as_str(), host_port.rsplit_once(':')) {
        ("http", Some((host, "80"))) | ("https", Some((host, "443"))) => host.to_string(),
        _ => host_port,
    };
    let path = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    let mut out = format!("{scheme}://");
    if let Some(user) = userinfo {
        out.push_str(user);
        out.push('@');
    }
    out.push_str(&host_port);
    out.push_str(path);
    if let Some(query) = query {
        let kept: Vec<&str> = query
            .split('&')
            .filter(|pair| {
                let name = pair.split('=').next().unwrap_or("");
                !name.is_empty() && !is_tracking_param(name)
            })
            .collect();
        if !kept.is_empty() {
            out.push('?');
            out.push_str(&kept.join("&"));
        }
    }
    if let Some(fragment) = fragment {
        if !fragment.is_empty() {
            out.push('#');
            out.push_str(fragment);
        }
    }
    Some(out)
}

/// Normalise text for near-duplicate comparison: Unicode
/// lowercase, whitespace collapsed to single spaces, each
/// token stripped of surrounding punctuation, and single
/// http(s) URLs additionally stripped of tracking parameters
/// (see [`normalise_url`]). Two entries whose normal forms
/// are equal are the same content wearing different clothes.
///
/// Bounded: the result is truncated to
/// [`MAX_NORMALISED_CHARS`] chars so a 256 KiB entry cannot
/// make pairwise comparison quadratic in its full size.
pub fn normalize_for_dedupe(text: &str) -> String {
    if let Some(url) = normalise_url(text) {
        return url.chars().take(MAX_NORMALISED_CHARS).collect();
    }
    let mut out = String::new();
    let mut out_chars = 0usize;
    for token in text.split_whitespace() {
        let token = token.trim_matches(|c: char| !c.is_alphanumeric());
        if token.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
            out_chars += 1;
        }
        for c in token.chars() {
            for lowered in c.to_lowercase() {
                out.push(lowered);
                out_chars += 1;
                if out_chars >= MAX_NORMALISED_CHARS {
                    return out;
                }
            }
        }
    }
    out
}

fn token_set(normalised: &str) -> HashSet<&str> {
    normalised
        .split_whitespace()
        .take(MAX_TOKENS_PER_ENTRY)
        .collect()
}

fn trigram_set(normalised: &str) -> HashSet<(char, char, char)> {
    let chars: Vec<char> = normalised.chars().collect();
    if chars.len() < 3 {
        return HashSet::new();
    }
    chars
        .windows(3)
        .map(|w| (w[0], w[1], w[2]))
        .take(MAX_NORMALISED_CHARS)
        .collect()
}

fn jaccard<T: std::hash::Hash + Eq>(a: &HashSet<T>, b: &HashSet<T>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let intersection = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    intersection / union
}

/// Similarity of two texts in `0.0..=1.0`, over their
/// [`normalize_for_dedupe`] forms: the better of token-set
/// Jaccard (word order and repetition ignored) and character
/// trigram Jaccard (catches small edits inside long tokens
/// such as paths and URLs). Identical normal forms score
/// exactly 1.0. This is a heuristic for grouping, not a
/// proof of sameness — callers must not auto-delete on it.
pub fn similarity_score(a: &str, b: &str) -> f64 {
    let (na, nb) = (normalize_for_dedupe(a), normalize_for_dedupe(b));
    similarity_of_normalised(&na, &nb)
}

fn similarity_of_normalised(na: &str, nb: &str) -> f64 {
    if na == nb {
        return 1.0;
    }
    if na.is_empty() || nb.is_empty() {
        return 0.0;
    }
    let tokens = jaccard(&token_set(na), &token_set(nb));
    // Trigrams only add signal when tokens are long/few;
    // skip the allocation when tokens already agree strongly.
    if tokens >= 0.98 {
        return tokens;
    }
    tokens.max(jaccard(&trigram_set(na), &trigram_set(nb)))
}

// ---------------------------------------------------------------------
// Near-duplicate analysis
// ---------------------------------------------------------------------

/// One group of mutually near-duplicate entries.
#[derive(Clone, Debug, PartialEq)]
pub struct NearDuplicateGroup {
    /// Entry ids in the group, keeper first.
    pub entry_ids: Vec<u64>,
    /// The entry worth keeping: pinned beats unpinned, then
    /// most copies, then newest.
    pub keeper_id: u64,
    /// Everyone else. Deleting these is the caller's call;
    /// this module never deletes.
    pub redundant_ids: Vec<u64>,
    /// True when every member shares one normal form (case /
    /// whitespace / punctuation / tracking-parameter twins).
    pub normalised_identical: bool,
    /// Weakest pairwise link that joined the group
    /// (`1.0` for normalised-identical groups).
    pub min_similarity: f64,
    /// Text bytes held by redundant *unpinned* entries —
    /// what deleting them would actually reclaim. Pinned
    /// redundants are excluded: they were kept on purpose.
    pub reclaimable_bytes: usize,
    /// Redundant entries that are pinned (kept on purpose).
    pub pinned_redundant: usize,
}

/// Result of [`near_duplicates`]. Counts only ever describe
/// non-sensitive entries, plus how many sensitive entries
/// were excluded from the analysis entirely.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NearDuplicateReport {
    pub groups: Vec<NearDuplicateGroup>,
    /// Entries actually compared.
    pub examined: usize,
    /// Sensitive entries excluded (never grouped, never
    /// scored: similarity would be a content oracle).
    pub sensitive_excluded: usize,
    /// Non-sensitive entries past [`MAX_ANALYSIS_ENTRIES`],
    /// not compared.
    pub unexamined: usize,
    /// Entries whose normal form hit the length/token caps,
    /// so their scores are approximations.
    pub truncated: usize,
    pub total_reclaimable_bytes: usize,
    pub total_redundant: usize,
}

impl NearDuplicateReport {
    pub fn summary(&self) -> String {
        format!(
            "{} near-duplicate group{} ({} redundant entr{}, {} bytes reclaimable) \
             across {} examined entries",
            self.groups.len(),
            if self.groups.len() == 1 { "" } else { "s" },
            self.total_redundant,
            if self.total_redundant == 1 {
                "y"
            } else {
                "ies"
            },
            self.total_reclaimable_bytes,
            self.examined,
        )
    }
}

/// Group near-duplicate entries at or above `threshold`
/// similarity (valid range `0.5..=1.0`; an invalid or
/// non-finite threshold yields a report with no groups
/// rather than being clamped/defaulted into a different
/// question). Grouping is transitive
/// (union-find over qualifying pairs), so a chain A~B~C forms
/// one group even if A and C score below the threshold;
/// `min_similarity` records the weakest link used.
///
/// Sensitive entries are excluded entirely — grouping them
/// would leak which secrets resemble each other. Nothing is
/// mutated or deleted.
pub fn near_duplicates(history: &History, threshold: f64) -> NearDuplicateReport {
    let threshold_valid = threshold.is_finite() && (0.5..=1.0).contains(&threshold);
    let mut report = NearDuplicateReport::default();
    let mut candidates: Vec<&Entry> = Vec::new();
    let mut charged = 0usize;
    for (index, entry) in history.entries.iter().enumerate() {
        if entry.sensitive {
            report.sensitive_excluded += 1;
            continue;
        }
        if entry.text.len() > MAX_ENTRY_BYTES
            || charged.saturating_add(entry.text.len()) > MAX_ANALYSIS_SCAN_BYTES
        {
            report.unexamined += history.entries.len() - index;
            break;
        }
        charged = charged.saturating_add(entry.text.len());
        if entry.is_sensitive() {
            report.sensitive_excluded += 1;
        } else if candidates.len() < MAX_ANALYSIS_ENTRIES {
            candidates.push(entry);
        } else {
            report.unexamined += 1;
        }
    }
    report.examined = candidates.len();
    if !threshold_valid {
        // Counts above still describe the history; only
        // the grouping (the part the threshold controls)
        // is withheld.
        return report;
    }
    let normalised: Vec<String> = candidates
        .iter()
        .map(|e| {
            let n = normalize_for_dedupe(&e.text);
            if n.chars().count() >= MAX_NORMALISED_CHARS
                || n.split_whitespace().count() > MAX_TOKENS_PER_ENTRY
            {
                report.truncated += 1;
            }
            n
        })
        .collect();

    // Union-find over candidate indexes.
    let mut parent: Vec<usize> = (0..candidates.len()).collect();
    fn find(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    // Weakest qualifying edge per root, for min_similarity.
    let mut weakest: HashMap<usize, f64> = HashMap::new();
    let mut union = |parent: &mut [usize], a: usize, b: usize, score: f64| {
        let (ra, rb) = (find(parent, a), find(parent, b));
        if ra == rb {
            let slot = weakest.entry(ra).or_insert(1.0);
            *slot = slot.min(score);
            return;
        }
        parent[rb] = ra;
        let merged = weakest
            .remove(&rb)
            .unwrap_or(1.0)
            .min(weakest.get(&ra).copied().unwrap_or(1.0))
            .min(score);
        weakest.insert(ra, merged);
    };

    // Fast path: identical normal forms group without scoring.
    let mut by_normalised: HashMap<&str, usize> = HashMap::new();
    for (i, n) in normalised.iter().enumerate() {
        if n.is_empty() {
            continue;
        }
        match by_normalised.get(n.as_str()) {
            Some(&first) => union(&mut parent, first, i, 1.0),
            None => {
                by_normalised.insert(n.as_str(), i);
            }
        }
    }
    // Pairwise scoring for the rest. A cheap length-ratio
    // pre-filter keeps this honest at the entry cap: Jaccard
    // similarity can never exceed min/max set size, and token
    // counts approximate that well enough to skip hopeless
    // pairs (never to accept one).
    let token_counts: Vec<usize> = normalised
        .iter()
        .map(|n| n.split_whitespace().count().min(MAX_TOKENS_PER_ENTRY))
        .collect();
    // Token/trigram sets are built once per entry, not
    // once per pair: at the 2,000-entry cap the pairwise
    // loop would otherwise rebuild ~8k-entry sets millions
    // of times.
    let token_sets: Vec<HashSet<&str>> = normalised.iter().map(|n| token_set(n)).collect();
    let mut trigram_sets: Vec<Option<HashSet<(char, char, char)>>> =
        (0..normalised.len()).map(|_| None).collect();
    for i in 0..candidates.len() {
        if normalised[i].is_empty() {
            continue;
        }
        for j in (i + 1)..candidates.len() {
            if normalised[j].is_empty() || normalised[i] == normalised[j] {
                continue;
            }
            let (lo, hi) = (
                token_counts[i].min(token_counts[j]),
                token_counts[i].max(token_counts[j]),
            );
            // Trigram similarity can beat the token bound for
            // single-token entries (paths, URLs), so only
            // apply the filter when both sides have tokens to
            // spare.
            if lo >= 4 && (lo as f64) < threshold * (hi as f64) {
                continue;
            }
            let score = {
                let tokens = jaccard(&token_sets[i], &token_sets[j]);
                if tokens >= 0.98 {
                    tokens
                } else {
                    if trigram_sets[i].is_none() {
                        trigram_sets[i] = Some(trigram_set(&normalised[i]));
                    }
                    if trigram_sets[j].is_none() {
                        trigram_sets[j] = Some(trigram_set(&normalised[j]));
                    }
                    tokens.max(jaccard(
                        trigram_sets[i].as_ref().expect("built above"),
                        trigram_sets[j].as_ref().expect("built above"),
                    ))
                }
            };
            if score >= threshold {
                union(&mut parent, i, j, score);
            }
        }
    }

    let mut members: HashMap<usize, Vec<usize>> = HashMap::new();
    for i in 0..candidates.len() {
        let root = find(&mut parent, i);
        members.entry(root).or_default().push(i);
    }
    for (root, indexes) in members {
        if indexes.len() < 2 {
            continue;
        }
        // Keeper: pinned, then most copies, then newest,
        // then lowest id for determinism.
        let keeper = *indexes
            .iter()
            .max_by(|&&a, &&b| {
                let (ea, eb) = (candidates[a], candidates[b]);
                ea.pinned
                    .cmp(&eb.pinned)
                    .then(ea.copy_count.cmp(&eb.copy_count))
                    .then(ea.created_unix.cmp(&eb.created_unix))
                    .then(eb.id.cmp(&ea.id))
            })
            .expect("group has at least two members");
        let mut ordered = vec![keeper];
        ordered.extend(indexes.iter().copied().filter(|&i| i != keeper));
        let redundant_ids: Vec<u64> = ordered[1..].iter().map(|&i| candidates[i].id).collect();
        let reclaimable_bytes: usize = ordered[1..]
            .iter()
            .filter(|&&i| !candidates[i].pinned)
            .map(|&i| candidates[i].text.len())
            .sum();
        let pinned_redundant = ordered[1..]
            .iter()
            .filter(|&&i| candidates[i].pinned)
            .count();
        let normalised_identical = indexes
            .iter()
            .all(|&i| normalised[i] == normalised[indexes[0]]);
        report.total_reclaimable_bytes += reclaimable_bytes;
        report.total_redundant += redundant_ids.len();
        report.groups.push(NearDuplicateGroup {
            entry_ids: ordered.iter().map(|&i| candidates[i].id).collect(),
            keeper_id: candidates[keeper].id,
            redundant_ids,
            normalised_identical,
            min_similarity: weakest.get(&root).copied().unwrap_or(1.0),
            reclaimable_bytes,
            pinned_redundant,
        });
    }
    // Biggest reclaim first; keeper id breaks ties so the
    // order is stable across runs.
    report.groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then(a.keeper_id.cmp(&b.keeper_id))
    });
    report
}

// ---------------------------------------------------------------------
// Retention forecasting (dry-run prune)
// ---------------------------------------------------------------------

/// One scheduled expiry: at `expires_unix` the entry becomes
/// prunable under the policy (prune keeps age <= limit, so
/// this is `created + limit + 1`, saturating).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpiryEvent {
    pub entry_id: u64,
    pub expires_unix: i64,
    pub sensitive: bool,
}

/// Dry-run of `History::prune_expired`: exactly what a prune
/// at `now_unix` would remove, what expires next, and what
/// the policy will never touch. Computed with the same rules
/// as the real prune (pinned exempt unless `expire_pinned`,
/// sensitive entries on their own limit, negative limits
/// behave as zero, future-dated entries kept); a test pins
/// forecast and prune to the same outcome.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionForecast {
    /// Entries a prune right now would remove.
    pub expired_now: usize,
    /// Of those, how many are sensitive.
    pub expired_now_sensitive: usize,
    /// Text bytes a prune right now would free.
    pub expired_now_bytes: usize,
    /// Ids a prune right now would remove, oldest first.
    pub expired_now_ids: Vec<u64>,
    /// Pinned entries past their limit but exempt under this
    /// policy (zero when `expire_pinned` is set).
    pub pinned_exempt_overdue: usize,
    /// Entries with no applicable limit (kept forever).
    pub never_expires: usize,
    /// Entries dated in the future (clock skew); kept.
    pub future_dated: usize,
    /// Earliest future expiry, if any entry will expire.
    pub next_expiry_unix: Option<i64>,
    /// Entries expiring within the next hour / day / week
    /// (excluding those already expired).
    pub expiring_within_hour: usize,
    pub expiring_within_day: usize,
    pub expiring_within_week: usize,
    /// Upcoming expiries, soonest first, capped at
    /// [`MAX_FORECAST_EVENTS`]; `scheduled_total` is uncapped.
    pub schedule: Vec<ExpiryEvent>,
    pub scheduled_total: usize,
}

impl RetentionForecast {
    pub fn summary(&self) -> String {
        match self.next_expiry_unix {
            Some(next) => format!(
                "{} expired now ({} bytes), {} expiring within a day, next expiry at {next}",
                self.expired_now, self.expired_now_bytes, self.expiring_within_day
            ),
            None => format!(
                "{} expired now ({} bytes), nothing else scheduled to expire",
                self.expired_now, self.expired_now_bytes
            ),
        }
    }
}

/// Forecast retention under `policy` at `now_unix` without
/// mutating anything.
pub fn retention_forecast(
    history: &History,
    now_unix: i64,
    policy: RetentionPolicy,
) -> RetentionForecast {
    let mut forecast = RetentionForecast::default();
    let mut expired: Vec<&Entry> = Vec::new();
    let mut schedule: Vec<ExpiryEvent> = Vec::new();
    for entry in &history.entries {
        let sensitive = entry.is_sensitive();
        let limit = if sensitive {
            policy.sensitive_max_age_secs
        } else {
            policy.max_age_secs
        };
        let Some(limit) = limit else {
            forecast.never_expires += 1;
            continue;
        };
        let limit = limit.max(0);
        // First instant at which prune would remove it.
        let expires_unix = entry.created_unix.saturating_add(limit).saturating_add(1);
        if entry.created_unix > now_unix {
            forecast.future_dated += 1;
        }
        if entry.pinned && !policy.expire_pinned {
            if now_unix >= expires_unix {
                forecast.pinned_exempt_overdue += 1;
            }
            continue;
        }
        if now_unix >= expires_unix {
            expired.push(entry);
            forecast.expired_now_bytes =
                forecast.expired_now_bytes.saturating_add(entry.text.len());
            if sensitive {
                forecast.expired_now_sensitive += 1;
            }
        } else {
            let within = expires_unix.saturating_sub(now_unix);
            if within <= 3_600 {
                forecast.expiring_within_hour += 1;
            }
            if within <= 86_400 {
                forecast.expiring_within_day += 1;
            }
            if within <= 7 * 86_400 {
                forecast.expiring_within_week += 1;
            }
            schedule.push(ExpiryEvent {
                entry_id: entry.id,
                expires_unix,
                sensitive,
            });
        }
    }
    expired.sort_by(|a, b| a.created_unix.cmp(&b.created_unix).then(a.id.cmp(&b.id)));
    forecast.expired_now = expired.len();
    // The id list is capped like the schedule;
    // `expired_now` stays the honest total.
    forecast.expired_now_ids = expired
        .iter()
        .take(MAX_FORECAST_EVENTS)
        .map(|e| e.id)
        .collect();
    schedule.sort_by(|a, b| {
        a.expires_unix
            .cmp(&b.expires_unix)
            .then(a.entry_id.cmp(&b.entry_id))
    });
    forecast.scheduled_total = schedule.len();
    forecast.next_expiry_unix = schedule.first().map(|e| e.expires_unix);
    schedule.truncate(MAX_FORECAST_EVENTS);
    forecast.schedule = schedule;
    forecast
}

// ---------------------------------------------------------------------
// Detailed history report
// ---------------------------------------------------------------------

/// Per-kind breakdown row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KindStats {
    pub kind: Option<EntryKind>,
    pub count: usize,
    pub bytes: usize,
    pub pinned: usize,
    pub copies: u32,
}

/// Per-source breakdown row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SourceStats {
    pub source: Option<Source>,
    pub count: usize,
    pub bytes: usize,
}

/// One distribution bucket (age, size or copy count).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bucket {
    pub label: &'static str,
    pub count: usize,
    pub bytes: usize,
}

/// Detailed, content-free history report. Sensitive entries
/// contribute counts and byte totals only — never kind/host/
/// content-derived facts beyond what the masked list shows —
/// and `largest_entry_id` only ever names a non-sensitive
/// entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryReport {
    pub total: usize,
    pub pinned: usize,
    pub sensitive: usize,
    pub total_bytes: usize,
    pub unpinned_bytes: usize,
    pub byte_budget: usize,
    /// Unpinned bytes as basis points of the budget
    /// (10_000 = full), integer so reports compare exactly.
    pub budget_used_basis_points: u32,
    /// Unpinned count as basis points of the count cap.
    pub cap_used_basis_points: u32,
    pub total_copies: u32,
    pub never_copied: usize,
    pub by_kind: Vec<KindStats>,
    pub by_source: Vec<SourceStats>,
    /// Future / under an hour / under a day / under a week /
    /// under 30 days / older, by entry age at report time.
    pub age_buckets: Vec<Bucket>,
    /// Under 100 B / 1 KiB / 16 KiB / 64 KiB / at least 64 KiB.
    pub size_buckets: Vec<Bucket>,
    /// 0 / 1 / 2-5 / 6 or more copies.
    pub copy_buckets: Vec<Bucket>,
    pub mean_entry_bytes: usize,
    pub median_entry_bytes: usize,
    pub p95_entry_bytes: usize,
    pub largest_entry_id: Option<u64>,
    pub largest_entry_bytes: usize,
    pub oldest_unix: Option<i64>,
    pub newest_unix: Option<i64>,
}

fn basis_points(part: usize, whole: usize) -> u32 {
    if whole == 0 {
        return 0;
    }
    ((part as u128 * 10_000) / whole as u128).min(u32::MAX as u128) as u32
}

fn percentile(sorted: &[usize], pct: usize) -> usize {
    if sorted.is_empty() {
        return 0;
    }
    // Nearest-rank: the smallest value at or above pct% of
    // the data. Index arithmetic stays in bounds by clamping.
    let rank = (pct * sorted.len()).div_ceil(100).max(1);
    sorted[rank.min(sorted.len()) - 1]
}

/// Build the detailed report at `now_unix` (ages are relative
/// to it; future-dated entries land in their own bucket).
pub fn history_report(history: &History, now_unix: i64) -> HistoryReport {
    let stats = history.stats();
    let mut report = HistoryReport {
        total: stats.total,
        pinned: stats.pinned,
        sensitive: stats.sensitive,
        total_bytes: stats.total_bytes,
        unpinned_bytes: stats.unpinned_bytes,
        byte_budget: stats.byte_budget,
        budget_used_basis_points: basis_points(stats.unpinned_bytes, stats.byte_budget),
        cap_used_basis_points: basis_points(
            history.entries.iter().filter(|e| !e.pinned).count(),
            history.cap,
        ),
        total_copies: stats.total_copies,
        by_kind: EntryKind::ALL
            .iter()
            .map(|&kind| KindStats {
                kind: Some(kind),
                ..KindStats::default()
            })
            .collect(),
        by_source: [
            Source::Captured,
            Source::Manual,
            Source::Agent,
            Source::Demo,
        ]
        .iter()
        .map(|&source| SourceStats {
            source: Some(source),
            ..SourceStats::default()
        })
        .collect(),
        age_buckets: [
            "future-dated",
            "under 1 hour",
            "under 1 day",
            "under 1 week",
            "under 30 days",
            "30 days or older",
        ]
        .iter()
        .map(|&label| Bucket {
            label,
            ..Bucket::default()
        })
        .collect(),
        size_buckets: [
            "under 100 B",
            "100 B to 1 KiB",
            "1 KiB to 16 KiB",
            "16 KiB to 64 KiB",
            "64 KiB or more",
        ]
        .iter()
        .map(|&label| Bucket {
            label,
            ..Bucket::default()
        })
        .collect(),
        copy_buckets: ["never copied", "copied once", "2-5 copies", "6+ copies"]
            .iter()
            .map(|&label| Bucket {
                label,
                ..Bucket::default()
            })
            .collect(),
        ..HistoryReport::default()
    };

    let mut sizes: Vec<usize> = Vec::with_capacity(history.entries.len());
    for entry in &history.entries {
        // Sensitive entries contribute the count/byte
        // totals from `stats` only — never kind, source,
        // age, size or copy breakdowns, and never exact
        // oldest/newest/percentile values (with one
        // sensitive entry those would be its exact
        // metadata).
        if entry.is_sensitive() {
            continue;
        }
        let bytes = entry.text.len();
        sizes.push(bytes);
        if entry.copy_count == 0 {
            report.never_copied += 1;
        }
        if let Some(row) = report
            .by_kind
            .iter_mut()
            .find(|r| r.kind == Some(entry.kind))
        {
            row.count += 1;
            row.bytes = row.bytes.saturating_add(bytes);
            row.copies = row.copies.saturating_add(entry.copy_count);
            if entry.pinned {
                row.pinned += 1;
            }
        }
        if let Some(row) = report
            .by_source
            .iter_mut()
            .find(|r| r.source == Some(entry.source))
        {
            row.count += 1;
            row.bytes = row.bytes.saturating_add(bytes);
        }
        let age = now_unix.saturating_sub(entry.created_unix);
        let age_index = match age {
            i64::MIN..=-1 => 0,
            0..=3_599 => 1,
            3_600..=86_399 => 2,
            86_400..=604_799 => 3,
            604_800..=2_591_999 => 4,
            _ => 5,
        };
        report.age_buckets[age_index].count += 1;
        report.age_buckets[age_index].bytes =
            report.age_buckets[age_index].bytes.saturating_add(bytes);
        let size_index = match bytes {
            0..=99 => 0,
            100..=1_023 => 1,
            1_024..=16_383 => 2,
            16_384..=65_535 => 3,
            _ => 4,
        };
        report.size_buckets[size_index].count += 1;
        report.size_buckets[size_index].bytes =
            report.size_buckets[size_index].bytes.saturating_add(bytes);
        let copy_index = match entry.copy_count {
            0 => 0,
            1 => 1,
            2..=5 => 2,
            _ => 3,
        };
        report.copy_buckets[copy_index].count += 1;
        report.copy_buckets[copy_index].bytes =
            report.copy_buckets[copy_index].bytes.saturating_add(bytes);
        if !entry.is_sensitive() && bytes > report.largest_entry_bytes {
            report.largest_entry_bytes = bytes;
            report.largest_entry_id = Some(entry.id);
        }
        report.oldest_unix = Some(match report.oldest_unix {
            Some(old) => old.min(entry.created_unix),
            None => entry.created_unix,
        });
        report.newest_unix = Some(match report.newest_unix {
            Some(new) => new.max(entry.created_unix),
            None => entry.created_unix,
        });
    }
    sizes.sort_unstable();
    if !sizes.is_empty() {
        report.mean_entry_bytes = sizes.iter().sum::<usize>() / sizes.len();
        report.median_entry_bytes = percentile(&sizes, 50);
        report.p95_entry_bytes = percentile(&sizes, 95);
    }
    report
}

impl HistoryReport {
    /// Plain-text rendering for status panes, logs and agent
    /// replies. Content-free by construction.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "{} entries ({} pinned, {} sensitive), {} bytes total, \
             {} of {} unpinned budget bytes ({}.{:02}%), {} copies\n",
            self.total,
            self.pinned,
            self.sensitive,
            self.total_bytes,
            self.unpinned_bytes,
            self.byte_budget,
            self.budget_used_basis_points / 100,
            self.budget_used_basis_points % 100,
            self.total_copies,
        ));
        out.push_str(&format!(
            "entry size: mean {} B, median {} B, p95 {} B, largest {} B\n",
            self.mean_entry_bytes,
            self.median_entry_bytes,
            self.p95_entry_bytes,
            self.largest_entry_bytes,
        ));
        for row in &self.by_kind {
            if row.count > 0 {
                out.push_str(&format!(
                    "kind {}: {} entries, {} bytes, {} pinned, {} copies\n",
                    row.kind.map(|k| k.label()).unwrap_or("?"),
                    row.count,
                    row.bytes,
                    row.pinned,
                    row.copies,
                ));
            }
        }
        for row in &self.by_source {
            if row.count > 0 {
                out.push_str(&format!(
                    "source {}: {} entries, {} bytes\n",
                    row.source.map(|s| s.label()).unwrap_or("?"),
                    row.count,
                    row.bytes,
                ));
            }
        }
        for (name, buckets) in [
            ("age", &self.age_buckets),
            ("size", &self.size_buckets),
            ("copies", &self.copy_buckets),
        ] {
            let parts: Vec<String> = buckets
                .iter()
                .filter(|b| b.count > 0)
                .map(|b| format!("{}: {}", b.label, b.count))
                .collect();
            if !parts.is_empty() {
                out.push_str(&format!("{name}: {}\n", parts.join(", ")));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------
// Search diagnostics
// ---------------------------------------------------------------------

/// What one query term means in the `History::search`
/// grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QueryTermKind {
    /// Bare text term (substring, or fuzzy when ranked).
    Text,
    /// `"quoted phrase"`.
    Phrase,
    /// `#pin` / `#pinned` / `pinned`.
    PinFilter,
    KindFilter,
    SourceFilter,
    BeforeFilter,
    AfterFilter,
    MinCopiesFilter,
    MinBytesFilter,
    MaxBytesFilter,
    MinLinesFilter,
    /// A recognised filter with an unusable value; search
    /// treats it as matching nothing.
    Malformed,
}

/// One parsed query term.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for QueryTerm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryTerm")
            .field("raw_bytes", &self.raw.len())
            .field("kind", &self.kind)
            .field("value_bytes", &self.value.len())
            .field("negated", &self.negated)
            .field("valid", &self.valid)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct QueryTerm {
    /// As written (lowercased, matching search semantics).
    pub raw: String,
    pub kind: QueryTermKind,
    /// Filter value or text, without any `-` prefix.
    pub value: String,
    /// `-term`: entries matching it are excluded.
    pub negated: bool,
    /// False only for [`QueryTermKind::Malformed`].
    pub valid: bool,
}

/// Parsed query plus everything wrong or surprising about it.
/// Search itself never errors — a malformed filter matches
/// nothing and an unknown `foo:bar` is plain text — so this
/// is how a UI or agent explains an empty result set instead
/// of shrugging.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for QueryExplanation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryExplanation")
            .field("terms", &self.terms.len())
            .field("warnings", &self.warnings.len())
            .field("matches_everything", &self.matches_everything)
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct QueryExplanation {
    pub terms: Vec<QueryTerm>,
    /// Human-readable problems, worst first is not promised;
    /// malformed filters are also flagged per-term.
    pub warnings: Vec<String>,
    /// True when the query has no terms at all (matches
    /// everything, sensitive entries masked).
    pub matches_everything: bool,
}

impl QueryExplanation {
    pub fn has_errors(&self) -> bool {
        self.terms.iter().any(|t| !t.valid)
    }
}

const KIND_VALUES: &[&str] = &[
    "url", "email", "path", "colour", "color", "number", "code", "text",
];
const SOURCE_VALUES: &[&str] = &["captured", "manual", "agent", "demo"];
const FILTER_PREFIXES: &[&str] = &[
    "kind:",
    "source:",
    "before:",
    "after:",
    "mincopies:",
    "minbytes:",
    "maxbytes:",
    "minlines:",
];

fn classify_term(raw: &str, warnings: &mut Vec<String>) -> QueryTerm {
    if raw == "-" {
        // Search treats a bare '-' as a no-op term.
        return QueryTerm {
            raw: raw.to_string(),
            kind: QueryTermKind::Text,
            value: String::new(),
            negated: false,
            valid: true,
        };
    }
    let (negated, body) = match raw.strip_prefix('-') {
        Some(rest) if !rest.is_empty() => (true, rest),
        _ => (false, raw),
    };
    let make = |kind, value: &str, valid| QueryTerm {
        raw: raw.to_string(),
        kind,
        value: value.to_string(),
        negated,
        valid,
    };
    if body == "#pin" || body == "#pinned" || body == "pinned" {
        return make(QueryTermKind::PinFilter, body, true);
    }
    if let Some(rest) = body.strip_prefix('#') {
        warnings.push(format!(
            "'#{rest}' is not a known #-filter (only #pin); it is searched as plain text"
        ));
        return make(QueryTermKind::Text, body, true);
    }
    for prefix in FILTER_PREFIXES {
        let Some(value) = body.strip_prefix(prefix) else {
            continue;
        };
        let kind = match *prefix {
            "kind:" => QueryTermKind::KindFilter,
            "source:" => QueryTermKind::SourceFilter,
            "before:" => QueryTermKind::BeforeFilter,
            "after:" => QueryTermKind::AfterFilter,
            "mincopies:" => QueryTermKind::MinCopiesFilter,
            "minbytes:" => QueryTermKind::MinBytesFilter,
            "maxbytes:" => QueryTermKind::MaxBytesFilter,
            _ => QueryTermKind::MinLinesFilter,
        };
        let problem = match kind {
            QueryTermKind::KindFilter if !KIND_VALUES.contains(&value) => Some(format!(
                "kind:{value} is not a known kind ({}); it matches nothing",
                KIND_VALUES.join(", ")
            )),
            QueryTermKind::SourceFilter if !SOURCE_VALUES.contains(&value) => Some(format!(
                "source:{value} is not a known source ({}); it matches nothing",
                SOURCE_VALUES.join(", ")
            )),
            QueryTermKind::BeforeFilter | QueryTermKind::AfterFilter
                if crate::model::day_start_unix(value).is_none() =>
            {
                Some(format!(
                    "{prefix}{value} is not a valid YYYY-MM-DD date; it matches nothing"
                ))
            }
            QueryTermKind::MinCopiesFilter if value.parse::<u32>().is_err() => Some(format!(
                "mincopies:{value} is not a whole number; it matches nothing"
            )),
            QueryTermKind::MinBytesFilter
            | QueryTermKind::MaxBytesFilter
            | QueryTermKind::MinLinesFilter
                if value.parse::<usize>().is_err() =>
            {
                Some(format!(
                    "{prefix}{value} is not a whole number; it matches nothing"
                ))
            }
            _ => None,
        };
        return match problem {
            Some(warning) => {
                warnings.push(warning);
                make(QueryTermKind::Malformed, value, false)
            }
            None => make(kind, value, true),
        };
    }
    if let Some((prefix, _)) = body.split_once(':') {
        if !prefix.is_empty()
            && prefix.chars().all(|c| c.is_ascii_alphabetic())
            && !body.contains("://")
        {
            warnings.push(format!(
                "'{prefix}:' is not a known filter; '{body}' is searched as plain text"
            ));
        }
    }
    make(QueryTermKind::Text, body, true)
}

/// Most terms [`explain_query`] will explain; beyond this
/// the explanation is truncated with a warning.
pub const MAX_EXPLAIN_TERMS: usize = 128;

/// Parse and diagnose a search query without running it.
/// Mirrors `History::search` grammar exactly (AND terms,
/// `"quoted phrases"`, `-exclude`, `#pin`, `kind:`/`source:`,
/// `before:`/`after:`/`mincopies:`/`minbytes:`/`maxbytes:`/
/// `minlines:`); where search silently matches nothing or
/// falls back to text, this says so in `warnings`.
pub fn explain_query(query: &str) -> QueryExplanation {
    // A sensitive-looking query is never echoed back term
    // by term (fuzzy/ranked search refuse such queries
    // outright; the explanation surface must not become
    // the leak they closed).
    if looks_sensitive(query) {
        return QueryExplanation {
            terms: Vec::new(),
            warnings: vec![
                "sensitive-looking query is not explained; its terms are withheld".into(),
            ],
            matches_everything: false,
        };
    }
    let mut warnings = Vec::new();
    let mut terms = Vec::new();
    let mut rest = String::new();
    let mut empty_phrases = 0usize;
    let mut truncated = false;
    let mut chars = query.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            // Bounded phrase collection: a phrase flood
            // must not allocate per phrase past the term
            // cap, and one phrase is capped in length.
            let mut phrase = String::new();
            for pc in chars.by_ref() {
                if pc == '"' {
                    break;
                }
                if phrase.len() < 4096 {
                    phrase.push(pc);
                } else {
                    truncated = true;
                }
            }
            // `take_while` consumed the closing quote if one
            // existed; detect the unterminated case by
            // checking whether input remains is unreliable
            // (a closing quote can be the last char), so
            // count quotes in the original instead below.
            if phrase.trim().is_empty() {
                empty_phrases += 1;
            } else if terms.len() >= MAX_EXPLAIN_TERMS {
                truncated = true;
            } else {
                terms.push(QueryTerm {
                    raw: format!("\"{}\"", phrase.to_lowercase()),
                    kind: QueryTermKind::Phrase,
                    value: phrase.to_lowercase(),
                    negated: false,
                    valid: true,
                });
            }
            if rest.len() < 131_072 {
                rest.push(' ');
            }
        } else if rest.len() < 131_072 {
            rest.push(c);
        } else {
            truncated = true;
        }
    }
    if empty_phrases > 0 {
        warnings.push("empty quoted phrase is ignored".into());
    }
    if truncated {
        warnings.push(format!(
            "query truncated to the first {MAX_EXPLAIN_TERMS} terms for explanation"
        ));
    }
    if query.matches('"').count() % 2 == 1 {
        warnings.push("unterminated quote: the rest of the query is treated as one phrase".into());
    }
    for raw in rest.split_whitespace() {
        // Term cap: an unbounded term flood is neither
        // explained nor cross-checked quadratically; the
        // truncation is reported, never silent.
        if terms.len() >= MAX_EXPLAIN_TERMS {
            warnings.push(format!(
                "query truncated to the first {MAX_EXPLAIN_TERMS} terms for explanation"
            ));
            break;
        }
        terms.push(classify_term(&raw.to_lowercase(), &mut warnings));
    }
    if terms.len() > MAX_EXPLAIN_TERMS {
        terms.truncate(MAX_EXPLAIN_TERMS);
        warnings.push(format!(
            "query truncated to the first {MAX_EXPLAIN_TERMS} terms for explanation"
        ));
    }
    // Cross-term diagnostics.
    let mut seen: HashSet<&str> = HashSet::new();
    for term in &terms {
        if !seen.insert(term.raw.as_str()) {
            warnings.push(format!("duplicate term '{}' has no extra effect", term.raw));
        }
    }
    let required: HashSet<(&str, QueryTermKind)> = terms
        .iter()
        .filter(|t| !t.negated)
        .map(|t| (t.value.as_str(), t.kind))
        .collect();
    for term in &terms {
        if term.negated && required.contains(&(term.value.as_str(), term.kind)) {
            warnings.push(format!(
                "'{}' is both required and excluded; nothing can match",
                term.value
            ));
        }
    }
    if !terms.is_empty() && terms.iter().all(|t| t.negated) {
        warnings
            .push("exclusion-only query: everything except the excluded entries matches".into());
    }
    let min_bytes = terms
        .iter()
        .find(|t| t.kind == QueryTermKind::MinBytesFilter && !t.negated)
        .and_then(|t| t.value.parse::<usize>().ok());
    let max_bytes = terms
        .iter()
        .find(|t| t.kind == QueryTermKind::MaxBytesFilter && !t.negated)
        .and_then(|t| t.value.parse::<usize>().ok());
    if let (Some(min), Some(max)) = (min_bytes, max_bytes) {
        if min > max {
            warnings.push(format!(
                "minbytes:{min} is above maxbytes:{max}; nothing can match"
            ));
        }
    }
    // Warnings are bounded too: a duplicate-term flood
    // must not produce an unbounded report.
    if warnings.len() > 64 {
        warnings.truncate(63);
        warnings.push("further explanation warnings omitted".into());
    }
    QueryExplanation {
        matches_everything: terms.is_empty(),
        terms,
        warnings,
    }
}

/// Why one entry did or did not match a query. Reasons name
/// the caller's own terms and entry metadata only — never
/// entry text — and sensitive entries are explained under
/// the same rule search uses (text terms see only the kind
/// label), so this cannot probe secret contents.
/// Hand-written `Debug`: payload text must never ride a
/// `{:?}` into logs (proof rounds 10-12). Counts only.
impl std::fmt::Debug for MatchExplanation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MatchExplanation")
            .field("entry_id", &self.entry_id)
            .field("matches", &self.matches)
            .field("sensitive", &self.sensitive)
            .field("reasons", &self.reasons.len())
            .field("failures", &self.failures.len())
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct MatchExplanation {
    pub entry_id: u64,
    pub matches: bool,
    pub sensitive: bool,
    pub reasons: Vec<String>,
    pub failures: Vec<String>,
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut chars = haystack.chars();
    needle
        .chars()
        .all(|want| chars.by_ref().any(|got| got == want))
}

/// Evaluate one term against one entry, returning
/// `Some(reason)` when the (un-negated) term matches.
/// Mirrors the model's private `term_score` semantics; the
/// test suite cross-checks `explain_match` against
/// `History::search` / `search_ranked` over a query corpus
/// so the two cannot silently drift apart.
fn term_match_reason(entry: &Entry, term: &QueryTerm, fuzzy: bool) -> Option<String> {
    let sensitive = entry.is_sensitive();
    let lower = if sensitive {
        String::new()
    } else {
        entry.text.to_lowercase()
    };
    match term.kind {
        QueryTermKind::Malformed => None,
        QueryTermKind::Phrase => {
            if !sensitive && lower.contains(&term.value) {
                Some(format!("contains phrase \"{}\"", term.value))
            } else {
                None
            }
        }
        QueryTermKind::PinFilter => entry.pinned.then(|| "is pinned".to_string()),
        QueryTermKind::KindFilter => {
            let want = if term.value == "color" {
                "colour"
            } else {
                term.value.as_str()
            };
            entry
                .kind
                .label()
                .eq_ignore_ascii_case(want)
                .then(|| format!("kind is {}", entry.kind.label()))
        }
        QueryTermKind::SourceFilter => (entry.source.label().eq_ignore_ascii_case(&term.value)
            || entry.source.token() == term.value)
            .then(|| format!("source is {}", entry.source.label())),
        QueryTermKind::BeforeFilter => crate::model::day_start_unix(&term.value)
            .filter(|start| entry.created_unix < *start)
            .map(|_| format!("created before {}", term.value)),
        QueryTermKind::AfterFilter => crate::model::day_start_unix(&term.value)
            .filter(|start| entry.created_unix >= *start)
            .map(|_| format!("created on or after {}", term.value)),
        QueryTermKind::MinCopiesFilter if sensitive => None,
        QueryTermKind::MinCopiesFilter => term
            .value
            .parse::<u32>()
            .ok()
            .filter(|n| entry.copy_count >= *n)
            .map(|_| {
                if sensitive {
                    "meets the copy filter (exact count withheld)".to_string()
                } else {
                    format!("copied {} times", entry.copy_count)
                }
            }),
        QueryTermKind::MinBytesFilter if sensitive => None,
        QueryTermKind::MinBytesFilter => term
            .value
            .parse::<usize>()
            .ok()
            .filter(|n| entry.text.len() >= *n)
            .map(|_| {
                if sensitive {
                    "meets the size filter (exact size withheld)".to_string()
                } else {
                    format!("{} bytes", entry.text.len())
                }
            }),
        QueryTermKind::MaxBytesFilter if sensitive => None,
        QueryTermKind::MaxBytesFilter => term
            .value
            .parse::<usize>()
            .ok()
            .filter(|n| entry.text.len() <= *n)
            .map(|_| {
                if sensitive {
                    "meets the size filter (exact size withheld)".to_string()
                } else {
                    format!("{} bytes", entry.text.len())
                }
            }),
        QueryTermKind::MinLinesFilter if sensitive => None,
        QueryTermKind::MinLinesFilter => term
            .value
            .parse::<usize>()
            .ok()
            .filter(|n| entry.line_count() >= *n)
            .map(|_| {
                if sensitive {
                    "meets the line filter (exact count withheld)".to_string()
                } else {
                    format!("{} lines", entry.line_count())
                }
            }),
        QueryTermKind::Text => {
            if sensitive {
                return entry
                    .kind
                    .label()
                    .to_ascii_lowercase()
                    .contains(&term.value)
                    .then(|| format!("kind label matches '{}' (content masked)", term.value));
            }
            if lower.starts_with(&term.value) {
                Some(format!("starts with '{}'", term.value))
            } else if lower.contains(&term.value) {
                Some(format!("contains '{}'", term.value))
            } else if entry
                .kind
                .label()
                .to_ascii_lowercase()
                .contains(&term.value)
            {
                Some(format!("kind label matches '{}'", term.value))
            } else if fuzzy
                && term.value.chars().count() >= 3
                && is_subsequence(&term.value, &lower)
            {
                Some(format!("fuzzy-matches '{}'", term.value))
            } else {
                None
            }
        }
    }
}

/// Explain whether `entry` matches `query` under `search`
/// semantics (`fuzzy: false`) or `search_ranked` semantics
/// (`fuzzy: true`, subsequence fallback for text terms).
pub fn explain_match(entry: &Entry, query: &str, fuzzy: bool) -> MatchExplanation {
    if looks_sensitive(query) {
        return MatchExplanation {
            entry_id: entry.id,
            matches: false,
            sensitive: entry.is_sensitive(),
            reasons: Vec::new(),
            failures: vec![
                "sensitive-looking query is not explained; its terms are withheld".into(),
            ],
        };
    }
    let explained = explain_query(query);
    let mut out = MatchExplanation {
        entry_id: entry.id,
        matches: true,
        sensitive: entry.is_sensitive(),
        reasons: Vec::new(),
        failures: Vec::new(),
    };
    for term in &explained.terms {
        let reason = term_match_reason(entry, term, fuzzy);
        match (term.negated, reason) {
            (false, Some(reason)) => out.reasons.push(reason),
            (false, None) => {
                out.matches = false;
                out.failures.push(if term.valid {
                    format!("does not match '{}'", term.raw)
                } else {
                    format!("'{}' is malformed and matches nothing", term.raw)
                });
            }
            (true, Some(_)) => {
                out.matches = false;
                out.failures.push(format!("excluded by '{}'", term.raw));
            }
            (true, None) => out.reasons.push(format!("not excluded by '{}'", term.raw)),
        }
    }
    if explained.matches_everything {
        out.reasons.push("empty query matches everything".into());
    }
    out
}

// ---------------------------------------------------------------------
// Conversion fidelity / loss reporting
// ---------------------------------------------------------------------

/// Which conversion a [`ConversionReport`] describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversionKind {
    HtmlSanitize,
    RtfToText,
    PlainToRtfRoundTrip,
}

impl ConversionKind {
    pub fn label(self) -> &'static str {
        match self {
            ConversionKind::HtmlSanitize => "HTML sanitise",
            ConversionKind::RtfToText => "RTF to plain text",
            ConversionKind::PlainToRtfRoundTrip => "plain text to RTF and back",
        }
    }
}

/// What a lossy conversion kept, stripped and dropped.
/// Counts and notes only — never converted content — so a
/// report can be logged or shown to an agent safely.
/// `fidelity_basis_points` is defined per kind (documented
/// on each constructor) and is a rough gauge, not a proof.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConversionReport {
    pub kind: Option<ConversionKind>,
    pub input_bytes: usize,
    pub input_chars: usize,
    pub output_bytes: usize,
    pub output_chars: usize,
    /// Tags seen / kept (HTML only; opening and closing tags
    /// counted separately, as written).
    pub tags_in: usize,
    pub tags_kept: usize,
    /// Attributes seen / kept (HTML only, approximate scan).
    pub attributes_in: usize,
    pub attributes_kept: usize,
    /// `href` attributes seen / scheme-safe links kept.
    pub links_in: usize,
    pub links_kept: usize,
    /// RTF groups and control words seen (RTF only).
    pub groups_in: usize,
    pub control_words_in: usize,
    /// Non-text RTF destinations encountered (font tables,
    /// pictures, objects, headers, ...).
    pub skipped_destinations: usize,
    /// Embedded pictures/objects that plain text cannot hold.
    pub embedded_objects: usize,
    /// Round-trip only: output identical to input.
    pub roundtrip_exact: Option<bool>,
    /// Round-trip only: first differing char index.
    pub first_difference_char: Option<usize>,
    pub fidelity_basis_points: u32,
    pub loss_notes: Vec<String>,
}

impl ConversionReport {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} -> {} bytes, fidelity {}.{:02}%{}",
            self.kind.map(|k| k.label()).unwrap_or("conversion"),
            self.input_bytes,
            self.output_bytes,
            self.fidelity_basis_points / 100,
            self.fidelity_basis_points % 100,
            if self.loss_notes.is_empty() {
                String::new()
            } else {
                format!("; {}", self.loss_notes.join("; "))
            },
        )
    }
}

/// Count tags and attributes with a quote-aware scan. This
/// is a measuring instrument, not a parser: malformed markup
/// is counted approximately, which the loss notes say.
fn scan_html_markup(input: &str) -> (usize, usize, usize) {
    let bytes = input.as_bytes();
    let (mut tags, mut attributes, mut hrefs) = (0usize, 0usize, 0usize);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        match bytes.get(i + 1) {
            Some(b) if b.is_ascii_alphabetic() || *b == b'/' => {}
            _ => {
                i += 1;
                continue;
            }
        }
        // Find the tag end, respecting quoted attribute values.
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            match (quote, bytes[j]) {
                (Some(q), b) if b == q => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => quote = Some(bytes[j]),
                (None, b'>') => break,
                _ => {}
            }
            j += 1;
        }
        if j >= bytes.len() {
            break;
        }
        tags += 1;
        let body = &input[i + 1..j];
        // Attribute approximation: `name=` outside quotes,
        // plus bare boolean attributes are not counted.
        let body_bytes = body.as_bytes();
        let mut k = 0;
        let mut inner_quote: Option<u8> = None;
        while k < body_bytes.len() {
            match (inner_quote, body_bytes[k]) {
                (Some(q), b) if b == q => inner_quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => inner_quote = Some(body_bytes[k]),
                (None, b'=') => {
                    attributes += 1;
                    // Name immediately before the '='.
                    let before = body[..k].trim_end();
                    let name_start = before
                        .char_indices()
                        .rev()
                        .find(|(_, c)| c.is_whitespace() || *c == '/')
                        .map(|(p, c)| p + c.len_utf8())
                        .unwrap_or(0);
                    if before[name_start..].eq_ignore_ascii_case("href") {
                        hrefs += 1;
                    }
                }
                _ => {}
            }
            k += 1;
        }
        i = j + 1;
    }
    (tags, attributes, hrefs)
}

/// Sanitise `input` and report what the allowlist stripped.
/// Fidelity here is kept tags+attributes+links over those
/// seen (10_000 when there was no markup to lose); text
/// content is not scored because script/style bodies are
/// dropped on purpose and counting them as "loss" would
/// reward keeping them.
pub fn html_sanitize_report(input: &str) -> Result<ConversionReport, String> {
    let output = sanitize_html(input)?;
    let (tags_in, attributes_in, links_in) = scan_html_markup(input);
    let (tags_kept, attributes_kept, _) = scan_html_markup(&output);
    let links_kept = extract_html_links(input)?.len();
    let mut loss_notes = Vec::new();
    if tags_in > tags_kept {
        loss_notes.push(format!(
            "{} of {} tags stripped (allowlist; script/style bodies dropped whole)",
            tags_in - tags_kept,
            tags_in
        ));
    }
    if attributes_in > attributes_kept {
        loss_notes.push(format!(
            "{} of {} attributes stripped (event handlers, style, class, id, ...)",
            attributes_in - attributes_kept,
            attributes_in
        ));
    }
    if links_in > links_kept {
        loss_notes.push(format!(
            "{} of {} link targets dropped or deduplicated (unsafe schemes never kept)",
            links_in - links_kept,
            links_in
        ));
    }
    let lower = input.to_ascii_lowercase();
    for dangerous in ["<script", "<style", "<iframe", "<svg", "<form"] {
        if lower.contains(dangerous) {
            loss_notes.push(format!("{dangerous}> content removed"));
        }
    }
    let seen = tags_in + attributes_in + links_in;
    let kept = tags_kept + attributes_kept + links_kept;
    Ok(ConversionReport {
        kind: Some(ConversionKind::HtmlSanitize),
        input_bytes: input.len(),
        input_chars: input.chars().count(),
        output_bytes: output.len(),
        output_chars: output.chars().count(),
        tags_in,
        tags_kept,
        attributes_in,
        attributes_kept,
        links_in,
        links_kept,
        fidelity_basis_points: if seen == 0 {
            10_000
        } else {
            basis_points(kept.min(seen), seen)
        },
        loss_notes,
        ..ConversionReport::default()
    })
}

const RTF_NON_TEXT_DESTINATIONS: &[&str] = &[
    "fonttbl",
    "colortbl",
    "stylesheet",
    "info",
    "pict",
    "object",
    "objdata",
    "header",
    "footer",
    "footnote",
    "annotation",
    "field",
    "fldinst",
    "generator",
    "listtable",
    "rsidtbl",
    "datastore",
    "xmlnstbl",
    "filetbl",
    "revtbl",
    "nonshppict",
    "shpinst",
    "background",
    "password",
];

/// Convert RTF to plain text and report what plain text
/// cannot represent. Fidelity is output chars over the
/// input's non-markup chars (a rough gauge: RTF markup
/// itself is not content).
pub fn rtf_to_text_report(input: &str) -> Result<ConversionReport, String> {
    let output = rtf_to_plain_text(input)?;
    let bytes = input.as_bytes();
    let (mut groups, mut control_words, mut skipped, mut embedded) = (0, 0, 0, 0);
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                groups += 1;
                i += 1;
            }
            b'\\' => {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                    j += 1;
                }
                if j > start {
                    control_words += 1;
                    let word = &input[start..j];
                    if RTF_NON_TEXT_DESTINATIONS.contains(&word) {
                        skipped += 1;
                    }
                    if matches!(word, "pict" | "object" | "objdata" | "nonshppict") {
                        embedded += 1;
                    }
                    i = j;
                } else {
                    i = (start + 1).min(bytes.len());
                }
            }
            _ => i += 1,
        }
    }
    let mut loss_notes = Vec::new();
    if skipped > 0 {
        loss_notes.push(format!(
            "{skipped} non-text destination{} skipped (fonts, colours, headers, metadata)",
            if skipped == 1 { "" } else { "s" }
        ));
    }
    if embedded > 0 {
        loss_notes.push(format!(
            "{embedded} embedded picture/object destination{} cannot be represented in plain text",
            if embedded == 1 { "" } else { "s" }
        ));
    }
    if control_words > 0 {
        loss_notes.push(
            "formatting control words (bold, size, colour, alignment) are not preserved".into(),
        );
    }
    let output_chars = output.chars().count();
    // Non-markup input chars: everything that is not part of
    // a group brace or a control word is hard to count
    // exactly without a second parser; input chars minus
    // control words is the documented approximation.
    let content_chars = input.chars().count().saturating_sub(control_words);
    Ok(ConversionReport {
        kind: Some(ConversionKind::RtfToText),
        input_bytes: input.len(),
        input_chars: input.chars().count(),
        output_bytes: output.len(),
        output_chars,
        groups_in: groups,
        control_words_in: control_words,
        skipped_destinations: skipped,
        embedded_objects: embedded,
        fidelity_basis_points: if content_chars == 0 {
            10_000
        } else {
            basis_points(output_chars.min(content_chars), content_chars)
        },
        loss_notes,
        ..ConversionReport::default()
    })
}

/// Char-level Levenshtein distance, bounded: inputs past
/// 2_000 chars fall back to a common prefix/suffix estimate
/// so a hostile entry cannot force a huge DP table.
fn edit_distance(a: &[char], b: &[char]) -> usize {
    if a.len() > 2_000 || b.len() > 2_000 {
        let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
        let suffix = a[prefix..]
            .iter()
            .rev()
            .zip(b[prefix..].iter().rev())
            .take_while(|(x, y)| x == y)
            .count();
        return (a.len() - prefix - suffix).max(b.len() - prefix - suffix);
    }
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current: Vec<usize> = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(ca != cb);
            current[j + 1] = substitution.min(previous[j + 1] + 1).min(current[j] + 1);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

/// Round-trip plain text through RTF and back, reporting
/// exactly what changed. Known lossy spots: carriage
/// returns are dropped by the RTF writer, and control
/// characters other than tab/newline have no RTF spelling
/// here. Fidelity is `1 - edit_distance / max(len)`.
pub fn plain_to_rtf_roundtrip_report(text: &str) -> Result<ConversionReport, String> {
    let rtf = plain_text_to_rtf(text)?;
    let back = rtf_to_plain_text(&rtf)?;
    let input_chars: Vec<char> = text.chars().collect();
    let output_chars: Vec<char> = back.chars().collect();
    let exact = text == back;
    let first_difference_char = if exact {
        None
    } else {
        Some(
            input_chars
                .iter()
                .zip(&output_chars)
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| input_chars.len().min(output_chars.len())),
        )
    };
    let distance = edit_distance(&input_chars, &output_chars);
    let longest = input_chars.len().max(output_chars.len());
    let mut loss_notes = Vec::new();
    if text.contains('\r') {
        loss_notes.push("carriage returns are dropped by the RTF writer".into());
    }
    let controls = text
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
        .count();
    if controls > 0 {
        loss_notes.push(format!(
            "{controls} control character{} have no plain-text RTF spelling here",
            if controls == 1 { "" } else { "s" }
        ));
    }
    if !exact && loss_notes.is_empty() {
        loss_notes.push(format!(
            "round-trip differs at char {} ({} edits)",
            first_difference_char.unwrap_or(0),
            distance
        ));
    }
    Ok(ConversionReport {
        kind: Some(ConversionKind::PlainToRtfRoundTrip),
        input_bytes: text.len(),
        input_chars: input_chars.len(),
        output_bytes: back.len(),
        output_chars: output_chars.len(),
        roundtrip_exact: Some(exact),
        first_difference_char,
        fidelity_basis_points: if longest == 0 {
            10_000
        } else {
            basis_points(longest.saturating_sub(distance), longest)
        },
        loss_notes,
        ..ConversionReport::default()
    })
}

/// Conversion report for one history entry, auto-detecting
/// RTF vs HTML vs plain text. Sensitive entries are refused
/// outright (flag OR re-detection): a fidelity report over
/// a secret is still a read of the secret, and the audited
/// agent `get` stays the only reveal path.
pub fn conversion_report_for_entry(entry: &Entry) -> Result<ConversionReport, String> {
    if entry.sensitive || looks_sensitive(&entry.text) {
        return Err("sensitive entries cannot be conversion-reported".into());
    }
    if crate::rich::looks_like_rtf(&entry.text) {
        rtf_to_text_report(&entry.text)
    } else if entry.text.contains('<') && entry.text.contains('>') {
        html_sanitize_report(&entry.text)
    } else {
        plain_to_rtf_roundtrip_report(&entry.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{demo_history, AddOutcome};

    fn history_with(texts: &[&str]) -> History {
        let mut h = History::new(200);
        for (i, text) in texts.iter().enumerate() {
            assert!(
                matches!(
                    h.add(text, Source::Manual, 1_000 + i as i64),
                    AddOutcome::Added(_)
                ),
                "seed {text:?} rejected"
            );
        }
        h
    }

    #[test]
    fn normalisation_collapses_case_whitespace_and_punctuation() {
        assert_eq!(
            normalize_for_dedupe("  Hello,   WORLD!  "),
            normalize_for_dedupe("hello world")
        );
        assert_eq!(normalize_for_dedupe(""), "");
        assert_eq!(normalize_for_dedupe("!!! ???"), "");
        // Multibyte text survives intact (lowercased).
        assert_eq!(normalize_for_dedupe("Ünïcödé CAFÉ"), "ünïcödé café");
        // Bounded on huge input, on a char boundary.
        let huge = "é".repeat(100_000);
        assert!(normalize_for_dedupe(&huge).chars().count() <= MAX_NORMALISED_CHARS);
    }

    #[test]
    fn normalisation_strips_url_tracking_but_keeps_identity() {
        let a = normalize_for_dedupe(
            "https://Example.com:443/path/?utm_source=news&id=7&fbclid=xyz#top",
        );
        let b = normalize_for_dedupe("https://example.com/path?id=7#top");
        assert_eq!(a, b);
        // Meaningful parameters and fragments still differ.
        assert_ne!(
            normalize_for_dedupe("https://example.com/p?id=7"),
            normalize_for_dedupe("https://example.com/p?id=8")
        );
        assert_ne!(
            normalize_for_dedupe("https://example.com/p#a"),
            normalize_for_dedupe("https://example.com/p#b")
        );
        // Prose containing a URL is not treated as a URL.
        assert!(
            normalize_for_dedupe("see https://example.com/?utm_source=x now")
                .contains("utm_source")
        );
    }

    #[test]
    fn similarity_scores_identical_similar_and_unrelated() {
        assert_eq!(similarity_score("hello world", "HELLO, world!"), 1.0);
        let near = similarity_score(
            "the quick brown fox jumps over the lazy dog today",
            "the quick brown fox jumps over the lazy dog tomorrow",
        );
        assert!(near > 0.8 && near < 1.0, "near={near}");
        assert!(similarity_score("alpha beta gamma", "one two three") < 0.5);
        assert_eq!(similarity_score("", "something"), 0.0);
        // Long single tokens: trigrams catch a small edit.
        let path = similarity_score(
            "/home/user/projects/crabbyfiles/crates/clipboard/src/main.rs",
            "/home/user/projects/crabbyfiles/crates/clipboard/src/model.rs",
        );
        assert!(path > 0.7, "path={path}");
    }

    #[test]
    fn near_duplicates_group_twins_and_name_a_keeper() {
        let mut h = history_with(&[
            "Meeting notes for Friday release checklist",
            "meeting notes for friday release checklist!",
            "https://example.com/article?utm_campaign=launch",
            "https://example.com/article",
            "completely different entry about cooking rice",
        ]);
        // Pin the first copy: it must become keeper of its group.
        let pinned_id = h
            .entries
            .iter()
            .find(|e| e.text.starts_with("Meeting"))
            .unwrap()
            .id;
        h.set_pin(pinned_id, true);
        let report = near_duplicates(&h, DEFAULT_SIMILARITY_THRESHOLD);
        assert_eq!(report.groups.len(), 2, "{report:?}");
        assert_eq!(report.total_redundant, 2);
        assert!(report.total_reclaimable_bytes > 0);
        assert!(report.groups.iter().all(|g| g.normalised_identical));
        assert!(report.groups.iter().any(|g| g.keeper_id == pinned_id));
        assert!(report.summary().contains("2 near-duplicate groups"));
        // Nothing mutated.
        assert_eq!(h.entries.len(), 5);
    }

    #[test]
    fn near_duplicates_respect_threshold_and_exclude_sensitive() {
        let secret_a = ["sk", "-1234567890abcdef1234567890"].concat();
        let secret_b = ["SK", "-1234567890ABCDEF1234567890"].concat();
        let h = history_with(&[
            &secret_a,
            &secret_b,
            "alpha beta gamma delta epsilon zeta eta theta",
            "alpha beta gamma delta epsilon zeta eta iota",
        ]);
        let strict = near_duplicates(&h, 1.0);
        assert_eq!(strict.sensitive_excluded, 2);
        assert!(
            strict.groups.is_empty(),
            "secrets must never group: {strict:?}"
        );
        let loose = near_duplicates(&h, 0.7);
        assert_eq!(loose.groups.len(), 1);
        assert!(!loose.groups[0].normalised_identical);
        assert!(loose.groups[0].min_similarity >= 0.7);
        // Non-finite threshold: no groups (never clamped
        // or defaulted), counts still describe the history.
        let fallback = near_duplicates(&h, f64::NAN);
        assert_eq!(fallback.sensitive_excluded, 2);
        assert!(fallback.groups.is_empty());
    }

    #[test]
    fn near_duplicates_pinned_redundant_is_not_reclaimable() {
        let mut h = history_with(&["same words here", "Same words here."]);
        let second = h.entries[0].id;
        h.set_pin(second, true);
        // Keeper is the pinned one; the unpinned twin is the
        // reclaimable redundant.
        let report = near_duplicates(&h, 0.85);
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].keeper_id, second);
        assert_eq!(report.groups[0].pinned_redundant, 0);
        assert!(report.groups[0].reclaimable_bytes > 0);
        // Pin both: keeper still chosen, nothing reclaimable.
        let first = h.entries[1].id;
        h.set_pin(first, true);
        let report = near_duplicates(&h, 0.85);
        assert_eq!(report.groups[0].pinned_redundant, 1);
        assert_eq!(report.groups[0].reclaimable_bytes, 0);
    }

    #[test]
    fn retention_forecast_matches_real_prune() {
        let now = 1_000_000;
        let mut h = History::new(200);
        h.add("fresh entry", Source::Manual, now - 60);
        h.add("old entry", Source::Manual, now - 40 * 86_400);
        h.add("older entry still", Source::Manual, now - 90 * 86_400);
        let secret = ["ghp", "_1234567890abcdefghijklmnopqrstuv"].concat();
        h.add(&secret, Source::Manual, now - 7_200);
        h.add("pinned old entry", Source::Manual, now - 90 * 86_400);
        let pinned_id = h.entries[0].id;
        h.set_pin(pinned_id, true);
        h.add("future entry", Source::Manual, now + 3_600);

        let policy = RetentionPolicy::default();
        let forecast = retention_forecast(&h, now, policy);
        assert_eq!(forecast.expired_now, 3, "{forecast:?}");
        assert_eq!(forecast.expired_now_sensitive, 1);
        assert_eq!(forecast.pinned_exempt_overdue, 1);
        assert_eq!(forecast.future_dated, 1);
        assert!(forecast.next_expiry_unix.is_some());
        assert!(forecast.summary().contains("3 expired now"));

        // The forecast must predict the real prune exactly.
        let mut clone = h.clone();
        let removed = clone.prune_expired(now, policy);
        assert_eq!(removed, forecast.expired_now);
        for id in &forecast.expired_now_ids {
            assert!(clone.get(*id).is_none());
        }
        assert!(clone.get(pinned_id).is_some());
    }

    #[test]
    fn retention_forecast_never_and_expire_pinned() {
        let now = 500_000;
        let mut h = History::new(50);
        h.add("ancient pinned", Source::Manual, now - 9_999_999);
        let id = h.entries[0].id;
        h.set_pin(id, true);
        let keep_forever = RetentionPolicy {
            max_age_secs: None,
            sensitive_max_age_secs: None,
            expire_pinned: false,
        };
        let forecast = retention_forecast(&h, now, keep_forever);
        assert_eq!(forecast.never_expires, 1);
        assert_eq!(forecast.expired_now, 0);
        assert_eq!(forecast.next_expiry_unix, None);
        let expire_pinned = RetentionPolicy {
            expire_pinned: true,
            ..RetentionPolicy::default()
        };
        let forecast = retention_forecast(&h, now, expire_pinned);
        assert_eq!(forecast.expired_now, 1);
        assert_eq!(forecast.pinned_exempt_overdue, 0);
        // Extreme timestamps do not overflow.
        let mut extreme = History::new(50);
        extreme.add("epoch entry", Source::Manual, i64::MIN + 10);
        let forecast = retention_forecast(&extreme, i64::MAX - 10, RetentionPolicy::default());
        assert_eq!(forecast.expired_now, 1);
    }

    #[test]
    fn history_report_breakdowns_and_percentiles() {
        let now = 2_000_000;
        let h = demo_history(now);
        let report = history_report(&h, now);
        assert_eq!(report.total, h.entries.len());
        // Breakdowns cover non-sensitive entries only:
        // sensitive entries contribute count/byte totals,
        // never kind/source/age/size facts.
        let visible = report.total - report.sensitive;
        assert_eq!(
            report.by_kind.iter().map(|r| r.count).sum::<usize>(),
            visible
        );
        assert_eq!(
            report.by_source.iter().map(|r| r.count).sum::<usize>(),
            visible
        );
        assert_eq!(
            report.age_buckets.iter().map(|b| b.count).sum::<usize>(),
            visible
        );
        assert_eq!(
            report.size_buckets.iter().map(|b| b.count).sum::<usize>(),
            visible
        );
        assert!(report.median_entry_bytes <= report.p95_entry_bytes);
        assert!(report.largest_entry_id.is_some());
        assert!(report.sensitive >= 1);
        let text = report.render_text();
        assert!(text.contains("entries"));
        assert!(text.contains("kind URL"));
        // Rendered report is content-free.
        assert!(!text.contains("crabbyfiles.com"));
        // Empty history is a clean zero report.
        let empty = history_report(&History::new(10), now);
        assert_eq!(empty.total, 0);
        assert_eq!(empty.median_entry_bytes, 0);
        assert_eq!(empty.largest_entry_id, None);
    }

    #[test]
    fn explain_query_names_terms_and_problems() {
        let ok = explain_query("kind:url #pin \"release notes\" -draft after:2026-12-01");
        assert!(!ok.has_errors(), "{ok:?}");
        assert_eq!(ok.terms.len(), 5);
        assert!(ok.terms.iter().any(|t| t.kind == QueryTermKind::Phrase));
        assert!(ok.terms.iter().any(|t| t.negated && t.value == "draft"));

        let bad = explain_query("kind:banana before:2026-13-40 mincopies:many foo:bar");
        assert!(bad.has_errors());
        assert_eq!(bad.terms.iter().filter(|t| !t.valid).count(), 3, "{bad:?}");
        assert!(bad.warnings.iter().any(|w| w.contains("kind:banana")));
        assert!(bad.warnings.iter().any(|w| w.contains("foo:")));

        let contradictory = explain_query("notes -notes minbytes:100 maxbytes:10");
        assert!(contradictory
            .warnings
            .iter()
            .any(|w| w.contains("both required and excluded")));
        assert!(contradictory
            .warnings
            .iter()
            .any(|w| w.contains("minbytes:100")));

        assert!(explain_query("").matches_everything);
        assert!(explain_query("\"unterminated")
            .warnings
            .iter()
            .any(|w| w.contains("unterminated")));
        assert!(explain_query("-only -exclusions")
            .warnings
            .iter()
            .any(|w| w.contains("exclusion-only")));
        assert!(explain_query("dup dup")
            .warnings
            .iter()
            .any(|w| w.contains("duplicate")));
    }

    #[test]
    fn explain_match_agrees_with_search_and_ranked() {
        let mut h = history_with(&[
            "https://example.com/release-notes",
            "Release notes for the Friday build",
            "cargo test --workspace",
            "hello@example.com",
            "#f06423",
        ]);
        let first = h.entries[0].id;
        h.set_pin(first, true);
        let secret = ["sk", "-1234567890abcdef1234567890"].concat();
        h.add(&secret, Source::Manual, 5_000);
        let queries = [
            "",
            "release",
            "kind:url",
            "kind:color",
            "#pin",
            "-release",
            "\"release notes\"",
            "source:manual",
            "minbytes:10",
            "maxbytes:10",
            "minlines:1",
            "mincopies:0",
            "after:1970-01-01",
            "before:1970-01-02",
            "kind:banana",
            "before:not-a-date",
            "-",
            "text",
            "example release",
            "zzz-no-match",
        ];
        for query in queries {
            let searched: HashSet<u64> = h.search(query).iter().map(|e| e.id).collect();
            let ranked: HashSet<u64> = h.search_ranked(query).iter().map(|e| e.id).collect();
            for entry in &h.entries {
                assert_eq!(
                    explain_match(entry, query, false).matches,
                    searched.contains(&entry.id),
                    "search drift: query={query:?} entry={}",
                    entry.id
                );
                assert_eq!(
                    explain_match(entry, query, true).matches,
                    ranked.contains(&entry.id),
                    "ranked drift: query={query:?} entry={}",
                    entry.id
                );
            }
        }
        // Sensitive explanation never quotes the secret.
        let sensitive = h.entries.iter().find(|e| e.is_sensitive()).unwrap();
        let explained = explain_match(sensitive, "1234567890", false);
        assert!(!explained.matches);
        assert!(explained
            .reasons
            .iter()
            .chain(&explained.failures)
            .all(|r| !r.contains("abcdef")));
    }

    #[test]
    fn html_sanitize_report_counts_what_was_stripped() {
        let report = html_sanitize_report(
            "<p onclick=\"evil()\">Hi <b>there</b> \
             <a href=\"https://example.com\">ok</a> \
             <a href=\"javascript:alert(1)\">bad</a></p>\
             <script>alert(1)</script>",
        )
        .unwrap();
        assert!(report.tags_in > report.tags_kept, "{report:?}");
        assert!(report.attributes_in > report.attributes_kept);
        assert_eq!(report.links_in, 2);
        assert_eq!(report.links_kept, 1);
        assert!(report.fidelity_basis_points < 10_000);
        assert!(report.loss_notes.iter().any(|n| n.contains("script")));
        assert!(report.summary().contains("HTML sanitise"));
        // Clean markup loses nothing.
        let clean = html_sanitize_report("<p>hello <b>world</b></p>").unwrap();
        assert_eq!(clean.fidelity_basis_points, 10_000);
        assert!(clean.loss_notes.is_empty());
        // Oversized input is refused by the rich caps.
        let huge = "x".repeat(crate::rich::MAX_RICH_INPUT_BYTES + 1);
        assert!(html_sanitize_report(&huge).is_err());
    }

    #[test]
    fn rtf_report_counts_destinations_and_objects() {
        let rtf = "{\\rtf1\\ansi {\\fonttbl {\\f0 Arial;}} {\\colortbl ;\\red255\\green0\\blue0;} \
                   \\f0 Hello \\b bold\\b0  world\\par {\\pict\\pngblip 89504e47}}";
        let report = rtf_to_text_report(rtf).unwrap();
        assert!(report.groups_in >= 4, "{report:?}");
        assert!(report.skipped_destinations >= 3);
        assert_eq!(report.embedded_objects, 1);
        assert!(report.output_chars > 0);
        assert!(report.loss_notes.iter().any(|n| n.contains("embedded")));
        assert!(rtf_to_text_report("not rtf at all").is_err());
    }

    #[test]
    fn plain_rtf_roundtrip_report_is_honest() {
        let clean = plain_to_rtf_roundtrip_report("Hello, crab!\nSecond line\tindented.").unwrap();
        assert_eq!(clean.roundtrip_exact, Some(true), "{clean:?}");
        assert_eq!(clean.fidelity_basis_points, 10_000);
        assert_eq!(clean.first_difference_char, None);

        let unicode = plain_to_rtf_roundtrip_report("Ünïcödé — café 🦀").unwrap();
        assert_eq!(unicode.roundtrip_exact, Some(true), "{unicode:?}");

        let crlf = plain_to_rtf_roundtrip_report("line one\r\nline two").unwrap();
        assert_eq!(crlf.roundtrip_exact, Some(false));
        assert!(crlf.loss_notes.iter().any(|n| n.contains("carriage")));
        assert!(crlf.first_difference_char.is_some());
        assert!(crlf.fidelity_basis_points < 10_000);
    }

    #[test]
    fn conversion_report_for_entry_detects_and_refuses_sensitive() {
        let h = history_with(&[
            "<p>hello there</p> <script>alert('x')</script>",
            "plain meeting notes",
        ]);
        let html_entry = h.entries.iter().find(|e| e.text.contains("<p>")).unwrap();
        assert_eq!(
            conversion_report_for_entry(html_entry).unwrap().kind,
            Some(ConversionKind::HtmlSanitize)
        );
        let plain_entry = h
            .entries
            .iter()
            .find(|e| e.text.contains("meeting"))
            .unwrap();
        assert_eq!(
            conversion_report_for_entry(plain_entry).unwrap().kind,
            Some(ConversionKind::PlainToRtfRoundTrip)
        );
        let secret = ["sk", "-1234567890abcdef1234567890"].concat();
        let mut h2 = history_with(&[&secret]);
        // Even with the stored flag cleared, re-detection refuses.
        h2.entries[0].sensitive = false;
        assert!(conversion_report_for_entry(&h2.entries[0]).is_err());
    }

    #[test]
    fn hostile_inputs_do_not_panic() {
        // Multibyte, control characters, lone surrogates are
        // impossible in &str, but combining marks and RTL
        // overrides are not.
        let weird = "e\u{301} \u{202e}reversed\u{202c} \u{1f980}".repeat(500);
        let _ = normalize_for_dedupe(&weird);
        let _ = similarity_score(&weird, "something else entirely");
        let _ = explain_query(&"\"".repeat(1_001));
        let _ = explain_query(&"-".repeat(5_000));
        let _ = html_sanitize_report("<a href='x".repeat(1_000).as_str());
        let _ = rtf_to_text_report("{\\rtf1 ".repeat(1_000).as_str());
        let mut h = History::new(10);
        h.add(&weird, Source::Manual, 1);
        let _ = near_duplicates(&h, 0.85);
        let _ = history_report(&h, i64::MAX);
        let _ = retention_forecast(&h, i64::MIN, RetentionPolicy::default());
    }
}
