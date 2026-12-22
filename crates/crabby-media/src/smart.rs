//! Smart playlists: rule-based, self-updating track selection, the
//! iTunes/Music-app model. A [`SmartPlaylist`] is a set of
//! [`Rule`]s combined with match-all / match-any, an ordering, and
//! an optional limit ("25 most played", "jazz from the 60s under
//! 6 minutes"). Evaluation is a pure function of the library plus
//! per-track [`TrackStats`] (rating, play count, last played,
//! added order) so it is fully testable and clock-free: "now" is
//! injected for recency rules.
//!
//! Rules serialize to a compact text form for persistence; unknown
//! lines are ignored on parse (forward compatibility), but a
//! malformed or duplicate known line fails the whole parse:
//! silently dropping a rule would change the selection, and
//! dropping the only rule would select the whole library.

use std::collections::HashMap;

use crate::library::Library;
use crate::playlist::RecentlyPlayed;
use crate::track::{format_duration, MediaKind, Track};

/// Per-track listening stats the library catalog itself does not
/// carry. Missing entries read as zeros / never played.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TrackStats {
    /// 0 = unrated, 1..=5 stars.
    pub rating: u8,
    pub play_count: u32,
    /// Unix seconds; 0 = never played.
    pub last_played_secs: u64,
    /// Monotonic add order (higher = added later).
    pub added_seq: u64,
}

pub type StatsMap = HashMap<u64, TrackStats>;

/// Build stats from recently-played history (play counts + last
/// played) layered over add order = track id order.
pub fn stats_from_recent(library: &Library, recent: &RecentlyPlayed) -> StatsMap {
    // Index recent once: play_count/last_played are linear
    // scans, so library x recent was quadratic.
    let mut by_id: std::collections::HashMap<u64, (u32, u64)> = std::collections::HashMap::new();
    for (id, ts, count) in recent.entries() {
        by_id.entry(*id).or_insert((*count, *ts));
    }
    let mut map = StatsMap::new();
    for track in library.tracks() {
        let (play_count, last_played_secs) = by_id.get(&track.id).copied().unwrap_or((0, 0));
        map.insert(
            track.id,
            TrackStats {
                rating: 0,
                play_count,
                last_played_secs,
                added_seq: track.id,
            },
        );
    }
    map
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleField {
    Title,
    Artist,
    Album,
    Genre,
    Kind,
    Year,
    DurationSecs,
    Rating,
    PlayCount,
    LastPlayedDaysAgo,
    AddedWithinDays,
}

impl RuleField {
    pub fn label(self) -> &'static str {
        match self {
            RuleField::Title => "Title",
            RuleField::Artist => "Artist",
            RuleField::Album => "Album",
            RuleField::Genre => "Genre",
            RuleField::Kind => "Kind",
            RuleField::Year => "Year",
            RuleField::DurationSecs => "Duration",
            RuleField::Rating => "Rating",
            RuleField::PlayCount => "Play count",
            RuleField::LastPlayedDaysAgo => "Last played (days ago)",
            RuleField::AddedWithinDays => "Added within (days)",
        }
    }

    fn is_text(self) -> bool {
        matches!(
            self,
            RuleField::Title
                | RuleField::Artist
                | RuleField::Album
                | RuleField::Genre
                | RuleField::Kind
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleOp {
    Contains,
    DoesNotContain,
    Is,
    IsNot,
    GreaterThan,
    LessThan,
    AtLeast,
    AtMost,
    Between,
}

impl RuleOp {
    pub fn label(self) -> &'static str {
        match self {
            RuleOp::Contains => "contains",
            RuleOp::DoesNotContain => "does not contain",
            RuleOp::Is => "is",
            RuleOp::IsNot => "is not",
            RuleOp::GreaterThan => "is greater than",
            RuleOp::LessThan => "is less than",
            RuleOp::AtLeast => "is at least",
            RuleOp::AtMost => "is at most",
            RuleOp::Between => "is between",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RuleValue {
    Text(String),
    Number(f64),
    Range(f64, f64),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub field: RuleField,
    pub op: RuleOp,
    pub value: RuleValue,
}

impl Rule {
    pub fn text(field: RuleField, op: RuleOp, value: impl Into<String>) -> Rule {
        Rule {
            field,
            op,
            value: RuleValue::Text(value.into()),
        }
    }

    pub fn number(field: RuleField, op: RuleOp, value: f64) -> Rule {
        Rule {
            field,
            op,
            value: RuleValue::Number(value),
        }
    }

    pub fn between(field: RuleField, lo: f64, hi: f64) -> Rule {
        // f64::min/max drop NaN, so between(NaN, 2020)
        // fabricated an exact-2020 range. A non-finite bound
        // is a rule that matches nothing, kept visibly NaN.
        let value = if lo.is_finite() && hi.is_finite() {
            RuleValue::Range(lo.min(hi), lo.max(hi))
        } else {
            RuleValue::Range(f64::NAN, f64::NAN)
        };
        Rule {
            field,
            op: RuleOp::Between,
            value,
        }
    }

    fn text_of(&self, track: &Track) -> String {
        match self.field {
            RuleField::Title => track.title.clone(),
            RuleField::Artist => track.display_artist().to_string(),
            RuleField::Album => track.display_album().to_string(),
            RuleField::Genre => track.genre.clone(),
            RuleField::Kind => track.kind.label().to_string(),
            _ => String::new(),
        }
    }

    fn number_of(&self, track: &Track, stats: &TrackStats, now_secs: u64) -> Option<f64> {
        match self.field {
            RuleField::Year => track.year.map(|y| y as f64),
            // A forged non-finite/negative duration is
            // unknown, not a value rules can match.
            RuleField::DurationSecs => track.duration_secs.filter(|d| d.is_finite() && *d >= 0.0),
            // Rating is 0..=5 by contract; a forged 200 is
            // unknown, not clamped into a 5-star match.
            RuleField::Rating => (stats.rating <= 5).then_some(stats.rating as f64),
            RuleField::PlayCount => Some(stats.play_count as f64),
            RuleField::LastPlayedDaysAgo => {
                if stats.last_played_secs == 0 {
                    // Never played counts as "long ago" so
                    // "not played in 90 days" includes it.
                    Some(f64::INFINITY)
                } else if stats.last_played_secs > now_secs {
                    // A future timestamp is forged/clock-skewed
                    // state, not "played 0 days ago".
                    None
                } else {
                    Some((now_secs - stats.last_played_secs) as f64 / 86_400.0)
                }
            }
            RuleField::AddedWithinDays => {
                // added_seq is an order, not a timestamp; the caller
                // maps recency through stats when they have real
                // dates. Here: days since epoch of added_seq is
                // meaningless, so treat added_seq as a Unix time
                // when it looks like one (> 2001-09-09), else None.
                if stats.added_seq > 1_000_000_000 && stats.added_seq <= now_secs {
                    Some((now_secs - stats.added_seq) as f64 / 86_400.0)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn matches(&self, track: &Track, stats: &TrackStats, now_secs: u64) -> bool {
        self.matches_prepared(track, stats, now_secs, None)
    }

    /// `needle_lower` is the rule's text value lowercased
    /// once by the evaluator; lowercasing it per track made
    /// a long needle an allocation multiplier over the
    /// whole library.
    fn matches_prepared(
        &self,
        track: &Track,
        stats: &TrackStats,
        now_secs: u64,
        needle_lower: Option<&str>,
    ) -> bool {
        if self.field.is_text() {
            let hay = self.text_of(track).to_ascii_lowercase();
            let owned;
            let needle: &str = match (&self.value, needle_lower) {
                (RuleValue::Text(t), _) if t.is_empty() => return false,
                (_, Some(n)) => n,
                (RuleValue::Text(t), None) => {
                    owned = t.to_ascii_lowercase();
                    &owned
                }
                // Empty text contains/is nothing: an empty
                // Contains would match the whole library.
                _ => return false,
            };
            return match self.op {
                RuleOp::Contains => hay.contains(needle),
                RuleOp::DoesNotContain => !hay.contains(needle),
                RuleOp::Is => hay == needle,
                RuleOp::IsNot => hay != needle,
                _ => false,
            };
        }
        let Some(actual) = self.number_of(track, stats, now_secs) else {
            // Unknown year/duration never matches a numeric rule,
            // including negations: we do not claim knowledge we lack.
            return false;
        };
        // A non-finite rule value matches nothing: IsNot
        // against infinity otherwise matched every track.
        // (Actual may be +inf only for never-played
        // LastPlayedDaysAgo, which GreaterThan/Between
        // handle deliberately.)
        match (&self.value, self.op) {
            (RuleValue::Number(n), _) if !n.is_finite() => false,
            (RuleValue::Range(lo, hi), _) if !lo.is_finite() || !hi.is_finite() => false,
            (RuleValue::Number(n), RuleOp::Is) => (actual - n).abs() < 0.5,
            (RuleValue::Number(n), RuleOp::IsNot) => (actual - n).abs() >= 0.5,
            (RuleValue::Number(n), RuleOp::GreaterThan) => actual > *n,
            (RuleValue::Number(n), RuleOp::LessThan) => actual < *n,
            (RuleValue::Number(n), RuleOp::AtLeast) => actual >= *n,
            (RuleValue::Number(n), RuleOp::AtMost) => actual <= *n,
            (RuleValue::Range(lo, hi), RuleOp::Between) => actual >= *lo && actual <= *hi,
            _ => false,
        }
    }

    /// Human-readable rule, e.g. `Genre contains "Jazz"`,
    /// `Duration is less than 6:00`, `Rating is at least 4 stars`.
    pub fn describe(&self) -> String {
        let value = match (&self.value, self.field) {
            (RuleValue::Text(t), _) => format!("\"{t}\""),
            (RuleValue::Number(n), RuleField::DurationSecs) => format_duration(Some(*n)),
            (RuleValue::Number(n), RuleField::Rating) if n.is_finite() => {
                // Preserve fractions: 4.5 stars described as
                // "4 stars" understates the rule it names.
                format!("{} stars", fmt_rule_number(n.clamp(0.0, 5.0)))
            }
            (RuleValue::Number(n), _) => fmt_rule_number(*n),
            (RuleValue::Range(lo, hi), RuleField::DurationSecs) => format!(
                "{} and {}",
                format_duration(Some(*lo)),
                format_duration(Some(*hi))
            ),
            (RuleValue::Range(lo, hi), _) => {
                format!("{} and {}", fmt_rule_number(*lo), fmt_rule_number(*hi))
            }
        };
        format!("{} {} {}", self.field.label(), self.op.label(), value)
    }
}

/// Exact rule-number rendering: integers without a decimal
/// point, fractions whole (never truncated/rounded away).
fn fmt_rule_number(n: f64) -> String {
    if n.is_finite() && n.fract() == 0.0 && n.abs() < 9.0e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

/// Field/op/value-kind shape a rule must have to mean
/// anything: text fields take text ops + a text value,
/// numeric fields take numeric ops, `Between` a range.
/// A mismatched rule matches nothing silently, so both
/// persistence directions refuse/drop it (counted on write).
fn rule_shape_ok(field: RuleField, op: RuleOp, value: &RuleValue) -> bool {
    if field.is_text() {
        matches!(
            op,
            RuleOp::Contains | RuleOp::DoesNotContain | RuleOp::Is | RuleOp::IsNot
        ) && matches!(value, RuleValue::Text(t) if !t.trim().is_empty())
    } else if op == RuleOp::Between {
        matches!(value, RuleValue::Range(_, _))
    } else {
        matches!(
            op,
            RuleOp::Is
                | RuleOp::IsNot
                | RuleOp::GreaterThan
                | RuleOp::LessThan
                | RuleOp::AtLeast
                | RuleOp::AtMost
        ) && matches!(value, RuleValue::Number(_))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MatchMode {
    #[default]
    All,
    Any,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SmartSort {
    #[default]
    Title,
    Artist,
    Album,
    Year,
    Duration,
    PlayCount,
    LastPlayed,
    RecentlyAdded,
    Rating,
}

/// Persistence caps for smart playlists.
pub const MAX_SMART_RULES: usize = 256;
pub const MAX_SMART_LIMIT: usize = 100_000;
pub const MAX_SMART_TEXT_BYTES: usize = 256 * 1024;
/// Cap on the playlist name and each text rule value, in
/// chars, applied on both serialize and parse.
pub const MAX_SMART_TEXT_CHARS: usize = 500;

/// What [`SmartPlaylist::to_text_with_report`] had to drop
/// or alter to keep the written text loadable, so no loss
/// is silent: `rules_dropped` counts whole rules not
/// written (entry/byte caps, non-finite values);
/// `texts_altered` counts written texts (the name, each
/// text rule value) that were shortened to
/// [`MAX_SMART_TEXT_CHARS`] chars or had control chars
/// replaced with spaces to stay on one line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmartTextReport {
    pub rules_dropped: usize,
    pub texts_altered: usize,
}

impl SmartTextReport {
    pub fn total(&self) -> usize {
        self.rules_dropped + self.texts_altered
    }

    pub fn truncated(&self) -> bool {
        self.total() > 0
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SmartPlaylist {
    pub name: String,
    pub mode: MatchMode,
    pub rules: Vec<Rule>,
    pub sort: SmartSort,
    pub descending: bool,
    pub limit: Option<usize>,
}

impl SmartPlaylist {
    pub fn new(name: impl Into<String>) -> Self {
        SmartPlaylist {
            name: name.into(),
            mode: MatchMode::All,
            rules: Vec::new(),
            sort: SmartSort::Title,
            descending: false,
            limit: None,
        }
    }

    pub fn with_rule(mut self, rule: Rule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Evaluate against the library. Empty rule set matches
    /// everything (a "whole library" smart playlist), then
    /// sort + limit apply.
    pub fn evaluate(&self, library: &Library, stats: &StatsMap, now_secs: u64) -> Vec<u64> {
        let default_stats = TrackStats::default();
        let needles: Vec<Option<String>> = self
            .rules
            .iter()
            .map(|r| match &r.value {
                RuleValue::Text(t) if r.field.is_text() && !t.is_empty() => {
                    Some(t.to_ascii_lowercase())
                }
                _ => None,
            })
            .collect();
        let hits: Vec<&Track> = library
            .tracks()
            .iter()
            .filter(|track| {
                let s = stats.get(&track.id).unwrap_or(&default_stats);
                if self.rules.is_empty() {
                    return true;
                }
                match self.mode {
                    MatchMode::All => self
                        .rules
                        .iter()
                        .zip(&needles)
                        .all(|(r, n)| r.matches_prepared(track, s, now_secs, n.as_deref())),
                    MatchMode::Any => self
                        .rules
                        .iter()
                        .zip(&needles)
                        .any(|(r, n)| r.matches_prepared(track, s, now_secs, n.as_deref())),
                }
            })
            .collect();
        let stat = |t: &Track| stats.get(&t.id).copied().unwrap_or_default();
        // Lowercase sort keys once per hit, aligned with the
        // hit (not keyed by id): lowercasing in the
        // comparator allocates O(n log n) copies of
        // (possibly long) metadata strings.
        let mut hits: Vec<(&Track, (String, String, String))> = hits
            .into_iter()
            .map(|t| {
                (
                    t,
                    (
                        if matches!(self.sort, SmartSort::Title | SmartSort::Artist) {
                            t.title.to_ascii_lowercase()
                        } else {
                            String::new()
                        },
                        if self.sort == SmartSort::Artist {
                            t.display_artist().to_ascii_lowercase()
                        } else {
                            String::new()
                        },
                        if self.sort == SmartSort::Album {
                            t.display_album().to_ascii_lowercase()
                        } else {
                            String::new()
                        },
                    ),
                )
            })
            .collect();
        // Unknown year/duration sorts last in BOTH
        // directions: reversing a sentinel-max ordering put
        // unknown years/durations first in descending sorts,
        // and NaN durations compared Equal to everything
        // (not a total order).
        fn known_last<T: PartialOrd>(
            a: Option<T>,
            b: Option<T>,
            descending: bool,
        ) -> std::cmp::Ordering {
            use std::cmp::Ordering;
            match (a, b) {
                (Some(x), Some(y)) => {
                    let ord = x.partial_cmp(&y).unwrap_or(Ordering::Equal);
                    if descending {
                        ord.reverse()
                    } else {
                        ord
                    }
                }
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            }
        }
        hits.sort_by(|(a, ka), (b, kb)| {
            let ord = match self.sort {
                SmartSort::Title => ka.0.cmp(&kb.0),
                SmartSort::Artist => ka.1.cmp(&kb.1).then(ka.0.cmp(&kb.0)),
                SmartSort::Album => ka.2.cmp(&kb.2).then(a.track_no.cmp(&b.track_no)),
                SmartSort::Year => {
                    return known_last(a.year, b.year, self.descending).then(a.id.cmp(&b.id));
                }
                SmartSort::Duration => {
                    let dur = |t: &Track| t.duration_secs.filter(|d| d.is_finite() && *d >= 0.0);
                    return known_last(dur(a), dur(b), self.descending).then(a.id.cmp(&b.id));
                }
                SmartSort::PlayCount => stat(a).play_count.cmp(&stat(b).play_count),
                SmartSort::LastPlayed => stat(a).last_played_secs.cmp(&stat(b).last_played_secs),
                SmartSort::RecentlyAdded => stat(a).added_seq.cmp(&stat(b).added_seq),
                SmartSort::Rating => stat(a).rating.cmp(&stat(b).rating),
            };
            let ord = if self.descending { ord.reverse() } else { ord };
            ord.then(a.id.cmp(&b.id))
        });
        let mut hits: Vec<&Track> = hits.into_iter().map(|(t, _)| t).collect();
        if let Some(limit) = self.limit {
            hits.truncate(limit);
        }
        hits.iter().map(|t| t.id).collect()
    }

    /// One-line summary for cards: `Match all: Genre contains
    /// "Jazz" · Year is between 1950 and 1969 · limit 25`.
    pub fn describe(&self) -> String {
        let mode = match self.mode {
            MatchMode::All => "Match all",
            MatchMode::Any => "Match any",
        };
        let mut parts: Vec<String> = self.rules.iter().map(|r| r.describe()).collect();
        if parts.is_empty() {
            parts.push("Whole library".to_string());
        }
        let mut out = format!("{mode}: {}", parts.join(" · "));
        if let Some(limit) = self.limit {
            out.push_str(&format!(" · limit {limit}"));
        }
        out
    }

    /// Compact persistence form (one rule per line). Name
    /// and rule text are single-lined/capped so a crafted
    /// name cannot inject extra records into the file.
    pub fn to_text(&self) -> String {
        self.to_text_with_report().0
    }

    /// [`SmartPlaylist::to_text`] plus a report of every
    /// drop/alteration. Serialize-side caps mirror
    /// [`from_text`]: at most [`MAX_SMART_RULES`] rules and
    /// [`MAX_SMART_TEXT_BYTES`] bytes total (first rules
    /// win; a rule that does not fit is skipped whole,
    /// never truncated mid-line), the limit is clamped to
    /// [`MAX_SMART_LIMIT`], non-finite number/range rules
    /// — which `from_text` would drop — are not written,
    /// and the name / text rule values are shortened to
    /// [`MAX_SMART_TEXT_CHARS`] chars (counted in
    /// [`SmartTextReport::texts_altered`], as is control
    /// chars replaced with spaces). The output therefore
    /// always reloads instead of producing a text
    /// `from_text` refuses, and no loss is silent.
    ///
    /// [`from_text`]: SmartPlaylist::from_text
    pub fn to_text_with_report(&self) -> (String, SmartTextReport) {
        // Returns the one-line capped text and whether it
        // differs from the input (shortened or sanitized).
        let one_line = |t: &str| -> (String, bool) {
            let mut altered = false;
            let out: String = t
                .chars()
                .map(|c| {
                    if c.is_control() {
                        altered = true;
                        ' '
                    } else {
                        c
                    }
                })
                .take(MAX_SMART_TEXT_CHARS + 1)
                .collect();
            if out.chars().count() > MAX_SMART_TEXT_CHARS {
                altered = true;
                (out.chars().take(MAX_SMART_TEXT_CHARS).collect(), altered)
            } else {
                (out, altered)
            }
        };
        let mut report = SmartTextReport::default();
        let (name, name_altered) = one_line(&self.name);
        // An empty/blank name has no line form that reloads
        // as itself (the parser trims lines); write the
        // default name and count the alteration.
        let (name, name_altered) = if name.trim().is_empty() {
            ("Smart Playlist".to_string(), true)
        } else {
            (name, name_altered)
        };
        report.texts_altered += usize::from(name_altered);
        let mut out = format!(
            "crabby-smart 1\nname {}\nmode {}\nsort {:?} {}\n",
            name,
            match self.mode {
                MatchMode::All => "all",
                MatchMode::Any => "any",
            },
            self.sort,
            if self.descending { "desc" } else { "asc" },
        );
        if let Some(limit) = self.limit {
            out.push_str(&format!("limit {}\n", limit.min(MAX_SMART_LIMIT)));
        }
        report.rules_dropped = self.rules.len().saturating_sub(MAX_SMART_RULES);
        for rule in self.rules.iter().take(MAX_SMART_RULES) {
            // Mismatched/empty-text rules match nothing and
            // `from_text` now refuses them: drop whole and
            // count, so the output still always reloads.
            if !rule_shape_ok(rule.field, rule.op, &rule.value) {
                report.rules_dropped += 1;
                continue;
            }
            let mut text_altered = false;
            let line = match &rule.value {
                RuleValue::Text(t) => {
                    let (text, altered) = one_line(t);
                    text_altered = altered;
                    format!("rule {:?} {:?} text {}\n", rule.field, rule.op, text)
                }
                RuleValue::Number(n) if n.is_finite() => {
                    format!("rule {:?} {:?} num {n}\n", rule.field, rule.op)
                }
                RuleValue::Range(lo, hi) if lo.is_finite() && hi.is_finite() => {
                    format!("rule {:?} {:?} range {lo} {hi}\n", rule.field, rule.op)
                }
                _ => {
                    report.rules_dropped += 1;
                    continue;
                }
            };
            if out.len() + line.len() > MAX_SMART_TEXT_BYTES {
                // Dropped whole: counted once as a dropped
                // rule, not also as an altered text.
                report.rules_dropped += 1;
                continue;
            }
            report.texts_altered += usize::from(text_altered);
            out.push_str(&line);
        }
        debug_assert!(out.len() <= MAX_SMART_TEXT_BYTES);
        (out, report)
    }

    pub fn from_text(text: &str) -> Option<SmartPlaylist> {
        // Bounded input: a planted smart-playlist file cannot
        // carry unbounded rules/name text into evaluation.
        if text.len() > MAX_SMART_TEXT_BYTES || text.contains('\0') {
            return None;
        }
        let mut lines = text.lines();
        // Exact header: a padded header was trim-repaired
        // into a format identity the file does not state.
        if lines.next()? != "crabby-smart 1" {
            return None;
        }
        let mut playlist = SmartPlaylist::new("Smart Playlist");
        // Duplicate scalar lines are ambiguous (which value
        // did the writer mean?); like malformed known lines
        // they fail closed instead of last-wins.
        let mut seen_scalars: Vec<&str> = Vec::new();
        let mut scalar = |name: &'static str| -> Option<()> {
            if seen_scalars.contains(&name) {
                None
            } else {
                seen_scalars.push(name);
                Some(())
            }
        };
        for line in lines {
            // A near-miss spelling of a known line (case,
            // tab separator, leading padding, bare keyword)
            // is a malformed known line, not a future
            // extension: ignoring it silently restored the
            // default mode/limit/name. Lines are not trimmed,
            // so a name/rule needle keeps its own spacing.
            let first = line
                .trim_start()
                .split(|c: char| c.is_whitespace())
                .next()
                .unwrap_or("");
            if ["name", "mode", "limit", "sort", "rule"]
                .iter()
                .any(|k| first.eq_ignore_ascii_case(k))
                && !["name ", "mode ", "limit ", "sort ", "rule "]
                    .iter()
                    .any(|k| line.starts_with(k))
            {
                return None;
            }
            if let Some(rest) = line.strip_prefix("name ") {
                scalar("name")?;
                // Over-cap name fails closed like other
                // malformed known lines; truncating it (or a
                // rule needle) silently changes the meaning.
                if rest.trim().is_empty() || rest.chars().count() > MAX_SMART_TEXT_CHARS {
                    return None;
                }
                playlist.name = rest.to_string();
            } else if let Some(rest) = line.strip_prefix("mode ") {
                scalar("mode")?;
                // Known lines with malformed values fail
                // closed; silently defaulting mode/sort, or
                // turning a bad limit into "unlimited",
                // changes what the playlist selects.
                playlist.mode = match rest {
                    "any" => MatchMode::Any,
                    "all" => MatchMode::All,
                    _ => return None,
                };
            } else if let Some(rest) = line.strip_prefix("limit ") {
                scalar("limit")?;
                if !plain_uint(rest) {
                    return None;
                }
                playlist.limit = Some(rest.parse::<usize>().ok()?.min(MAX_SMART_LIMIT));
            } else if let Some(rest) = line.strip_prefix("sort ") {
                scalar("sort")?;
                // Exactly "<Field> <asc|desc>": tab or extra
                // spacing is not the writer's grammar.
                let (field, dir) = rest.split_once(' ')?;
                playlist.sort = match field {
                    "Title" => SmartSort::Title,
                    "Artist" => SmartSort::Artist,
                    "Album" => SmartSort::Album,
                    "Year" => SmartSort::Year,
                    "Duration" => SmartSort::Duration,
                    "PlayCount" => SmartSort::PlayCount,
                    "LastPlayed" => SmartSort::LastPlayed,
                    "RecentlyAdded" => SmartSort::RecentlyAdded,
                    "Rating" => SmartSort::Rating,
                    _ => return None,
                };
                playlist.descending = match dir {
                    "desc" => true,
                    "asc" => false,
                    _ => return None,
                };
            } else if let Some(rest) = line.strip_prefix("rule ") {
                // A malformed or over-cap rule must not be
                // silently dropped: dropping the only rule
                // would select the whole library, and any
                // drop changes the selection the file states.
                if playlist.rules.len() >= MAX_SMART_RULES {
                    return None;
                }
                playlist.rules.push(parse_rule(rest)?);
            }
            // Unknown lines ignored (forward compatibility).
        }
        Some(playlist)
    }
}

fn plain_uint(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}

fn plain_decimal(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    let (int, frac) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    plain_uint(int) && frac.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_rule(rest: &str) -> Option<Rule> {
    let mut parts = rest.splitn(4, ' ');
    let field = match parts.next()? {
        "Title" => RuleField::Title,
        "Artist" => RuleField::Artist,
        "Album" => RuleField::Album,
        "Genre" => RuleField::Genre,
        "Kind" => RuleField::Kind,
        "Year" => RuleField::Year,
        "DurationSecs" => RuleField::DurationSecs,
        "Rating" => RuleField::Rating,
        "PlayCount" => RuleField::PlayCount,
        "LastPlayedDaysAgo" => RuleField::LastPlayedDaysAgo,
        "AddedWithinDays" => RuleField::AddedWithinDays,
        _ => return None,
    };
    let op = match parts.next()? {
        "Contains" => RuleOp::Contains,
        "DoesNotContain" => RuleOp::DoesNotContain,
        "Is" => RuleOp::Is,
        "IsNot" => RuleOp::IsNot,
        "GreaterThan" => RuleOp::GreaterThan,
        "LessThan" => RuleOp::LessThan,
        "AtLeast" => RuleOp::AtLeast,
        "AtMost" => RuleOp::AtMost,
        "Between" => RuleOp::Between,
        _ => return None,
    };
    let kind = parts.next()?;
    let value = parts.next().unwrap_or("");
    // Plain decimal only, as the writer emits: exponent,
    // sign-plus and bare-fraction spellings are not it.
    let finite = |v: &str| {
        plain_decimal(v)
            .then(|| v.parse::<f64>().ok())
            .flatten()
            .filter(|n| n.is_finite())
    };
    let value = match kind {
        "text" if !value.trim().is_empty() && value.chars().count() <= MAX_SMART_TEXT_CHARS => {
            RuleValue::Text(value.to_string())
        }
        "num" => RuleValue::Number(finite(value)?),
        "range" => {
            let (lo, hi) = value.split_once(' ')?;
            let (lo, hi) = (finite(lo)?, finite(hi)?);
            // Normalize like Rule::between; a reversed range
            // otherwise silently matches nothing.
            RuleValue::Range(lo.min(hi), lo.max(hi))
        }
        _ => return None,
    };
    if !rule_shape_ok(field, op, &value) {
        return None;
    }
    Some(Rule { field, op, value })
}

/// Built-in smart playlists shown in the UI. Each is a real rule
/// set evaluated live against the current library/stats.
pub fn presets() -> Vec<SmartPlaylist> {
    vec![
        SmartPlaylist {
            name: "Most Played".into(),
            sort: SmartSort::PlayCount,
            descending: true,
            limit: Some(25),
            ..SmartPlaylist::new("Most Played")
        }
        .with_rule(audio_only())
        .with_rule(Rule::number(RuleField::PlayCount, RuleOp::AtLeast, 1.0)),
        SmartPlaylist {
            name: "Recently Added".into(),
            sort: SmartSort::RecentlyAdded,
            descending: true,
            limit: Some(25),
            ..SmartPlaylist::new("Recently Added")
        }
        .with_rule(audio_only()),
        SmartPlaylist {
            name: "Forgotten Favorites".into(),
            sort: SmartSort::LastPlayed,
            descending: false,
            limit: Some(25),
            ..SmartPlaylist::new("Forgotten Favorites")
        }
        .with_rule(audio_only())
        .with_rule(Rule::number(RuleField::Rating, RuleOp::AtLeast, 4.0))
        .with_rule(Rule::number(
            RuleField::LastPlayedDaysAgo,
            RuleOp::GreaterThan,
            90.0,
        )),
        SmartPlaylist {
            name: "Short & Sweet".into(),
            sort: SmartSort::Duration,
            descending: false,
            limit: Some(50),
            ..SmartPlaylist::new("Short & Sweet")
        }
        .with_rule(Rule::text(RuleField::Kind, RuleOp::Is, "Audio"))
        .with_rule(Rule::number(
            RuleField::DurationSecs,
            RuleOp::LessThan,
            210.0,
        )),
        SmartPlaylist {
            name: "Long Listen".into(),
            sort: SmartSort::Duration,
            descending: true,
            limit: Some(25),
            ..SmartPlaylist::new("Long Listen")
        }
        .with_rule(Rule::text(RuleField::Kind, RuleOp::Is, "Audio"))
        .with_rule(Rule::number(
            RuleField::DurationSecs,
            RuleOp::AtLeast,
            420.0,
        )),
        SmartPlaylist {
            name: "Never Played".into(),
            sort: SmartSort::Artist,
            descending: false,
            limit: None,
            ..SmartPlaylist::new("Never Played")
        }
        .with_rule(audio_only())
        .with_rule(Rule::number(RuleField::PlayCount, RuleOp::Is, 0.0)),
    ]
}

/// Convenience: kind rule value for audio-only presets.
pub fn audio_only() -> Rule {
    Rule::text(RuleField::Kind, RuleOp::Is, MediaKind::Audio.label())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::demo_library;

    fn stats_for(lib: &Library) -> StatsMap {
        let mut map = StatsMap::new();
        for (i, t) in lib.tracks().iter().enumerate() {
            map.insert(
                t.id,
                TrackStats {
                    rating: if i % 3 == 0 { 5 } else { 3 },
                    play_count: (i * 2) as u32,
                    last_played_secs: if i == 0 { 0 } else { 1_700_000_000 },
                    added_seq: t.id,
                },
            );
        }
        map
    }

    #[test]
    fn rules_match_all_any_and_describe() {
        let (lib, _) = demo_library();
        let stats = stats_for(&lib);
        let jazz60s = SmartPlaylist::new("Jazz 60s")
            .with_rule(Rule::text(RuleField::Genre, RuleOp::Contains, "jazz"))
            .with_rule(Rule::between(RuleField::Year, 1960.0, 1969.0));
        let hits = jazz60s.evaluate(&lib, &stats, 1_800_000_000);
        // Only A Love Supreme (1965) is 60s jazz in the demo set.
        assert_eq!(hits.len(), 1);
        assert!(jazz60s.describe().contains("Genre contains \"jazz\""));

        let mut any = SmartPlaylist::new("Soul or Rock");
        any.mode = MatchMode::Any;
        any.rules = vec![
            Rule::text(RuleField::Genre, RuleOp::Is, "Soul"),
            Rule::text(RuleField::Genre, RuleOp::Is, "Rock"),
        ];
        assert_eq!(any.evaluate(&lib, &stats, 0).len(), 4);
    }

    #[test]
    fn sort_limit_and_presets_evaluate() {
        let (lib, _) = demo_library();
        let stats = stats_for(&lib);
        let mut top = SmartPlaylist::new("Top 3 played");
        top.sort = SmartSort::PlayCount;
        top.descending = true;
        top.limit = Some(3);
        let hits = top.evaluate(&lib, &stats, 0);
        assert_eq!(hits.len(), 3);
        // Highest play_count belongs to the last demo track.
        assert_eq!(hits[0], lib.tracks().last().unwrap().id);

        for preset in presets() {
            let hits = preset.evaluate(&lib, &stats, 1_800_000_000);
            if let Some(limit) = preset.limit {
                assert!(hits.len() <= limit, "{}", preset.name);
            }
        }
        // Short & Sweet: audio under 3:30 in demo = 2 tracks (154s, 177s).
        let short = presets()
            .into_iter()
            .find(|p| p.name == "Short & Sweet")
            .unwrap();
        assert_eq!(short.evaluate(&lib, &stats, 0).len(), 2);
    }

    #[test]
    fn unknown_fields_never_match_numeric_rules() {
        let (lib, _) = demo_library();
        let mut track = lib.tracks()[0].clone();
        track.year = None;
        track.duration_secs = None;
        let rule = Rule::number(RuleField::Year, RuleOp::IsNot, 1959.0);
        assert!(!rule.matches(&track, &TrackStats::default(), 0));
    }

    #[test]
    fn text_round_trip() {
        let playlist = SmartPlaylist {
            name: "Evening Jazz".into(),
            mode: MatchMode::Any,
            sort: SmartSort::Duration,
            descending: true,
            limit: Some(10),
            rules: vec![
                Rule::text(RuleField::Genre, RuleOp::Contains, "jazz"),
                Rule::between(RuleField::Year, 1950.0, 1969.0),
                Rule::number(RuleField::DurationSecs, RuleOp::LessThan, 360.0),
            ],
        };
        let back = SmartPlaylist::from_text(&playlist.to_text()).unwrap();
        assert_eq!(back, playlist);
        assert!(SmartPlaylist::from_text("nope").is_none());
        // Hostile persistence: a NaN rule or rules past the
        // cap fail closed (proof14: a silently dropped rule
        // changes the selection); limit clamps, name cannot
        // inject records.
        let mut text = String::from("crabby-smart 1\nname x\nlimit 999999999\n");
        text.push_str("rule Year Is num NaN\n");
        assert!(SmartPlaylist::from_text(&text).is_none());
        let mut text = String::from("crabby-smart 1\nname x\nlimit 999999999\n");
        for _ in 0..(MAX_SMART_RULES + 10) {
            text.push_str("rule Genre Contains text jazz\n");
        }
        assert!(SmartPlaylist::from_text(&text).is_none());
        let back = SmartPlaylist::from_text("crabby-smart 1\nname x\nlimit 999999999\n").unwrap();
        assert_eq!(back.limit, Some(MAX_SMART_LIMIT));
        let evil = SmartPlaylist::new("a\nrule Year Is num 1");
        let back = SmartPlaylist::from_text(&evil.to_text()).unwrap();
        assert!(back.rules.is_empty());
        assert!(SmartPlaylist::from_text(&"x".repeat(MAX_SMART_TEXT_BYTES + 1)).is_none());
    }

    #[test]
    fn to_text_never_exceeds_from_text_caps() {
        // 256 rules with max-length multibyte text would
        // serialize past the 256 KiB load cap: rules drop
        // whole (first win), the text always reloads, and
        // the drop count is reported, not silent.
        let mut playlist = SmartPlaylist::new("Huge");
        playlist.limit = Some(usize::MAX);
        for _ in 0..MAX_SMART_RULES {
            playlist.rules.push(Rule::text(
                RuleField::Title,
                RuleOp::Contains,
                "é".repeat(500),
            ));
        }
        playlist
            .rules
            .push(Rule::number(RuleField::Year, RuleOp::Is, f64::NAN));
        let (text, report) = playlist.to_text_with_report();
        assert!(text.len() <= MAX_SMART_TEXT_BYTES, "{}", text.len());
        assert!(
            report.rules_dropped > 1,
            "byte-cap and entry-cap drops counted"
        );
        // The 500-char rule texts are exactly at the cap:
        // written whole, not counted as altered.
        assert_eq!(report.texts_altered, 0);
        let back = SmartPlaylist::from_text(&text).unwrap();
        assert_eq!(
            back.rules.len() + report.rules_dropped,
            playlist.rules.len()
        );
        assert_eq!(back.limit, Some(MAX_SMART_LIMIT));
        // Non-finite rules are not written at all.
        let mut nan = SmartPlaylist::new("NaN");
        nan.rules
            .push(Rule::number(RuleField::Year, RuleOp::Is, f64::INFINITY));
        // Direct construction: Rule::between sanitizes via
        // min/max, but the fields are public.
        nan.rules.push(Rule {
            field: RuleField::Year,
            op: RuleOp::Between,
            value: RuleValue::Range(1950.0, f64::NAN),
        });
        let (text, report) = nan.to_text_with_report();
        assert_eq!(report.rules_dropped, 2);
        assert_eq!(report.texts_altered, 0);
        assert!(SmartPlaylist::from_text(&text).unwrap().rules.is_empty());
    }

    #[test]
    fn to_text_report_counts_500_char_truncation() {
        // The 500-char cap on name/rule text used to sit
        // outside the drop report: every shortening (and
        // control-char sanitization) is now counted, while
        // exactly-at-cap text is written whole uncounted.
        let mut playlist = SmartPlaylist::new("n".repeat(MAX_SMART_TEXT_CHARS + 1));
        playlist.rules.push(Rule::text(
            RuleField::Title,
            RuleOp::Contains,
            "x".repeat(MAX_SMART_TEXT_CHARS + 100),
        ));
        playlist.rules.push(Rule::text(
            RuleField::Genre,
            RuleOp::Contains,
            "y".repeat(MAX_SMART_TEXT_CHARS),
        ));
        playlist
            .rules
            .push(Rule::text(RuleField::Artist, RuleOp::Contains, "a\tb"));
        let (text, report) = playlist.to_text_with_report();
        assert_eq!(report.rules_dropped, 0);
        // Name + over-cap rule + control-char rule.
        assert_eq!(report.texts_altered, 3);
        assert!(report.truncated());
        assert_eq!(report.total(), 3);
        let back = SmartPlaylist::from_text(&text).unwrap();
        assert_eq!(back.name.chars().count(), MAX_SMART_TEXT_CHARS);
        assert_eq!(back.rules.len(), 3);
        // Re-serializing the reloaded playlist alters
        // nothing further: the cap is a fixed point.
        let (_, report2) = back.to_text_with_report();
        assert_eq!(report2, SmartTextReport::default());
        // A clean playlist reports no loss at all.
        let clean = SmartPlaylist::new("Clean");
        assert_eq!(clean.to_text_with_report().1, SmartTextReport::default());
    }

    #[test]
    fn never_played_and_forgotten() {
        let (lib, _) = demo_library();
        let stats = stats_for(&lib);
        let never = presets()
            .into_iter()
            .find(|p| p.name == "Never Played")
            .unwrap();
        // Only track 0 has play_count 0 in the fixture stats.
        assert_eq!(never.evaluate(&lib, &stats, 1_800_000_000).len(), 1);
        let forgotten = presets()
            .into_iter()
            .find(|p| p.name == "Forgotten Favorites")
            .unwrap();
        // 5-star tracks last played in 2023 (or never) qualify.
        assert!(!forgotten.evaluate(&lib, &stats, 1_800_000_000).is_empty());
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;
    use crate::demo::demo_library;
    #[test]
    fn proof2_malformed_known_lines_fail_closed_not_default() {
        assert!(
            SmartPlaylist::from_text("crabby-smart 1\nlimit bogus\n").is_none(),
            "bad limit must not become unlimited"
        );
        assert!(SmartPlaylist::from_text("crabby-smart 1\nmode sometimes\n").is_none());
        assert!(SmartPlaylist::from_text("crabby-smart 1\nsort Bogus asc\n").is_none());
        assert!(SmartPlaylist::from_text("crabby-smart 1\nsort Title sideways\n").is_none());
        // Reversed range normalizes like Rule::between.
        let back = SmartPlaylist::from_text("crabby-smart 1\nrule Year Between range 1969 1950\n")
            .unwrap();
        assert_eq!(back.rules[0].value, RuleValue::Range(1950.0, 1969.0));
        // Empty text rule fails closed: dropping it would
        // leave an empty rule set, which matches everything.
        assert!(SmartPlaylist::from_text("crabby-smart 1\nrule Title Contains text \n").is_none());
        let (lib, _) = demo_library();
        let rule = Rule::text(RuleField::Title, RuleOp::Contains, "");
        assert!(!rule.matches(&lib.tracks()[0], &TrackStats::default(), 0));
    }
    #[test]
    fn proof2_describe_nonfinite_is_honest() {
        let r = Rule::number(RuleField::Year, RuleOp::Is, f64::NAN);
        assert!(r.describe().contains("NaN"), "{}", r.describe());
        let r = Rule::number(RuleField::Rating, RuleOp::AtLeast, f64::INFINITY);
        assert!(!r.describe().contains("4294967295"), "{}", r.describe());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_malformed_or_duplicate_known_lines_fail_closed() {
        // A dropped rule changes the selection; dropping the
        // only rule would silently select the whole library.
        for bad in [
            "crabby-smart 1\nrule Year Is num NaN\n",
            "crabby-smart 1\nrule Bogus Contains text jazz\n",
            "crabby-smart 1\nrule Title Contains text \n",
            "crabby-smart 1\nrule Year Between range 1950 1969 1970\n",
            "crabby-smart 1\nname one\nname two\n",
            "crabby-smart 1\nmode all\nmode any\n",
            "crabby-smart 1\nlimit 5\nlimit 6\n",
            "crabby-smart 1\nsort Title asc\nsort Year desc\n",
        ] {
            assert!(SmartPlaylist::from_text(bad).is_none(), "accepted {bad:?}");
        }
        // Unknown future lines still ignored (forward compat).
        assert!(SmartPlaylist::from_text("crabby-smart 1\nfuture thing\n").is_some());
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;
    use std::path::PathBuf;

    fn lib_with(rows: &[(&str, Option<u32>, Option<f64>)]) -> Library {
        let mut lib = Library::new();
        for (title, year, dur) in rows {
            let mut t = Track::from_path(0, PathBuf::from(format!("/m/{title}.mp3")), 1).unwrap();
            t.title = (*title).to_string();
            t.year = *year;
            t.duration_secs = *dur;
            lib.insert(t);
        }
        lib
    }

    #[test]
    fn proof19_descending_sort_keeps_unknown_last() {
        let lib = lib_with(&[
            ("old", Some(1960), Some(100.0)),
            ("unknown", None, None),
            ("new", Some(2020), Some(300.0)),
            ("nan", Some(2000), Some(f64::NAN)),
        ]);
        let stats = StatsMap::new();
        let mut by_year = SmartPlaylist::new("y");
        by_year.sort = SmartSort::Year;
        by_year.descending = true;
        let titles: Vec<&str> = by_year
            .evaluate(&lib, &stats, 0)
            .iter()
            .map(|id| lib.get(*id).unwrap().title.as_str())
            .collect();
        assert_eq!(titles, ["new", "nan", "old", "unknown"]);
        let mut by_dur = SmartPlaylist::new("d");
        by_dur.sort = SmartSort::Duration;
        by_dur.descending = true;
        let titles: Vec<&str> = by_dur
            .evaluate(&lib, &stats, 0)
            .iter()
            .map(|id| lib.get(*id).unwrap().title.as_str())
            .collect();
        assert_eq!(
            titles,
            ["new", "old", "unknown", "nan"],
            "unknown/NaN duration sorted first descending"
        );
    }

    #[test]
    fn proof19_forged_stats_and_values_do_not_match() {
        let lib = lib_with(&[("a", Some(2020), Some(f64::INFINITY))]);
        let track = &lib.tracks()[0];
        let forged = TrackStats {
            rating: 200,
            play_count: 0,
            last_played_secs: 9_999_999_999,
            added_seq: 0,
        };
        assert!(
            !Rule::number(RuleField::Rating, RuleOp::AtLeast, 5.0).matches(
                track,
                &forged,
                1_800_000_000
            ),
            "rating 200 clamped to 5 stars"
        );
        assert!(
            !Rule::number(RuleField::DurationSecs, RuleOp::GreaterThan, 60.0).matches(
                track,
                &forged,
                1_800_000_000
            ),
            "infinite duration matched"
        );
        assert!(
            !Rule::number(RuleField::LastPlayedDaysAgo, RuleOp::LessThan, 1.0).matches(
                track,
                &forged,
                1_800_000_000
            ),
            "future last-played fabricated as 0 days ago"
        );
        let nan_range = Rule::between(RuleField::Year, f64::NAN, 2020.0);
        assert!(
            !nan_range.matches(track, &forged, 1_800_000_000),
            "NaN range fabricated an exact match"
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_from_text_fails_closed_not_silent_truncate_or_mismatch() {
        // Over-cap name/text was silently truncated: a truncated
        // Contains needle matches MORE tracks than the file states.
        let long = "x".repeat(MAX_SMART_TEXT_CHARS + 1);
        assert!(SmartPlaylist::from_text(&format!("crabby-smart 1\nname {long}\n")).is_none());
        assert!(SmartPlaylist::from_text(&format!(
            "crabby-smart 1\nrule Title Contains text {long}\n"
        ))
        .is_none());
        // Bare known keywords were ignored as "unknown lines":
        // a bare limit silently became unlimited.
        for bad in [
            "crabby-smart 1\nlimit\n",
            "crabby-smart 1\nmode\n",
            "crabby-smart 1\nsort\n",
            "crabby-smart 1\nrule\n",
            // Field/op/value-kind mismatches match nothing
            // silently instead of failing the parse.
            "crabby-smart 1\nrule Title Contains num 3\n",
            "crabby-smart 1\nrule Year GreaterThan text jazz\n",
            "crabby-smart 1\nrule Year Between num 3\n",
            "crabby-smart 1\nrule Title GreaterThan text jazz\n",
            "crabby-smart 1\nrule Year Contains num 3\n",
        ] {
            assert!(SmartPlaylist::from_text(bad).is_none(), "accepted {bad:?}");
        }
    }
    #[test]
    fn proof21_to_text_empty_and_blank_always_reloads_counted() {
        // Doc contract: output always reloads, no silent loss.
        // Empty/blank name and empty/blank text rules broke it.
        for playlist in [
            SmartPlaylist::new(""),
            SmartPlaylist::new("   "),
            SmartPlaylist::new("x").with_rule(Rule::text(RuleField::Title, RuleOp::Contains, "")),
            SmartPlaylist::new("x").with_rule(Rule::text(
                RuleField::Title,
                RuleOp::Contains,
                "   ",
            )),
        ] {
            let (text, report) = playlist.to_text_with_report();
            assert!(
                SmartPlaylist::from_text(&text).is_some(),
                "own output does not reload: {text:?}"
            );
            assert!(report.total() > 0, "loss not counted for {playlist:?}");
        }
    }
    #[test]
    fn proof21_describe_does_not_truncate_fractions() {
        let d = Rule::between(RuleField::Year, 1950.5, 1969.5).describe();
        assert!(d.contains("1950.5") && d.contains("1969.5"), "{d}");
        let d = Rule::number(RuleField::Rating, RuleOp::AtLeast, 4.5).describe();
        assert!(d.contains("4.5"), "{d}");
    }
}

#[cfg(test)]
mod proof174_tests {
    use super::*;

    #[test]
    fn proof174_smart_near_miss_known_lines_fail_closed() {
        // Unknown lines are forward compatibility, but a
        // near-miss spelling of a known line (case, tab
        // separator, leading padding) was silently ignored,
        // restoring the default mode/limit/name instead of
        // the selection the file states.
        for bad in [
            " crabby-smart 1\n",
            "crabby-smart 1 \n",
            "crabby-smart 1\nMODE any\n",
            "crabby-smart 1\nmode\tany\n",
            "crabby-smart 1\n mode any\n",
            "crabby-smart 1\nlimit\t5\n",
            "crabby-smart 1\nLimit 5\n",
            "crabby-smart 1\nname\tMine\n",
            "crabby-smart 1\nsort Title\tasc\n",
            "crabby-smart 1\nlimit +5\n",
            "crabby-smart 1\nlimit 005\n",
            "crabby-smart 1\nrule Year Is num 1e3\n",
            "crabby-smart 1\nrule Year Is num .5\n",
            "crabby-smart 1\nrule Year Is num +5\n",
            "crabby-smart 1\nrule Year Between range 1950\t1969\n",
        ] {
            assert!(SmartPlaylist::from_text(bad).is_none(), "accepted {bad:?}");
        }
        // Genuinely unknown future lines and the writer's own
        // grammar still load.
        assert!(SmartPlaylist::from_text("crabby-smart 1\nfuture thing\n").is_some());
        let ok = SmartPlaylist::from_text(
            "crabby-smart 1\nname Mine\nmode any\nsort Year desc\nlimit 5\nrule Year Between range 1950 1969\n",
        )
        .unwrap();
        assert_eq!(ok.mode, MatchMode::Any);
        assert_eq!(ok.limit, Some(5));
    }
}
