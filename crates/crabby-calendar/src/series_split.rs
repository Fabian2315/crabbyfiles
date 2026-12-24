//! Calendar Leap-14: recurring-series split ("this and
//! following events") planning and apply.
//!
//! What already existed: single-occurrence exceptions
//! ([`crate::exceptions`] detach / cancel / restore one
//! occurrence) and whole-series editing. The middle operation
//! every mainstream calendar offers was missing: from a chosen
//! occurrence onward, the series continues under new terms
//! (new time, title, location, reminders…) while earlier
//! occurrences keep the old ones. Faking it with detach loses
//! recurrence; editing the series rewrites history.
//!
//! Model (the Google/Outlook split, expressed in this crate's
//! components):
//!
//! * The original series is truncated so it generates exactly
//!   the occurrences before the split point: `COUNT` is reduced
//!   to the number generated before the split, or `UNTIL` is
//!   set one second before the split occurrence. `COUNT` and
//!   `UNTIL` are never both present (RFC 5545; the model
//!   validator refuses the pair).
//! * A new series starts at the split occurrence (shifted by
//!   any edit to its start), carrying the same rule shape; a
//!   `COUNT` series keeps the remaining count, an `UNTIL`
//!   series keeps its `UNTIL` (shifted by the same delta as
//!   the start, so a moved series keeps its length in wall
//!   time), an open-ended series stays open-ended.
//! * `EXDATE`s and `RDATE`s at/after the split migrate to the
//!   new series (shifted with it); earlier ones stay.
//! * `RECURRENCE-ID` override components at/after the split
//!   are re-homed to the new series' UID (their
//!   `RECURRENCE-ID` shifts with the series); earlier overrides
//!   stay with the original. An override exactly at the split
//!   point is refused: the split edit and the override would
//!   fight over the same occurrence, so the caller must
//!   restore or keep that exception first (fail closed).
//! * The new series gets a fresh internal id and a fresh UID
//!   (it is a new series resource for CalDAV/iTIP, not an
//!   override of the old one), `SEQUENCE` restarts at 0, and
//!   the original's `SEQUENCE` is bumped. Absolute reminder
//!   triggers stay with the original (they name one instant);
//!   relative reminders copy, unless the edit replaces them.
//!
//! [`plan_series_split`] is the read-only dry run: it validates
//! everything and reports counts without touching the store.
//! [`split_series`] re-validates and applies atomically —
//! every check runs before any mutation, so a refused split
//! leaves the store byte-identical, matching
//! [`crate::exceptions`].
//!
//! Honest limits: occurrence counting expands the series from
//! `DTSTART` to the split point, bounded by
//! [`MAX_SPLIT_COUNTED_OCCURRENCES`]; a split further out than
//! that in a dense (e.g. hourly) series is refused rather than
//! guessed. Sub-daily and BYxxx rules split by the same
//! COUNT/UNTIL arithmetic — the rule itself is never rewritten
//! beyond count/until — but a start-time edit that moves the
//! new series off its rule's phase (e.g. weekly BYDAY with a
//! start moved to another weekday) produces exactly what the
//! rule generates from the new DTSTART, which the plan reports
//! as the first new occurrence so the caller can see it.

use crate::datetime::DateTime;
use crate::exceptions::OccurrenceEdit;
use crate::model::{CalendarStore, Event};

/// Most generated occurrences a split will count between
/// DTSTART and the split point. Beyond this the split is
/// refused (fail closed) instead of expanding unboundedly.
pub const MAX_SPLIT_COUNTED_OCCURRENCES: usize = 10_000;
/// Most EXDATE/RDATE/override components one split migrates.
pub const MAX_SPLIT_MIGRATED: usize = 2_000;
/// Longest new series id / uid accepted (bytes, no controls).
pub const MAX_SPLIT_ID_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SplitError {
    SeriesNotFound(String),
    NotRecurring(String),
    /// The component is itself a RECURRENCE-ID override.
    IsOverride(String),
    /// Split start is not a generated occurrence of the series.
    NoSuchOccurrence(DateTime),
    /// Split start is EXDATE-excluded.
    AlreadyExcluded(DateTime),
    /// Splitting at the first occurrence is a whole-series
    /// edit, not a split; refused so history semantics stay
    /// unambiguous.
    SplitAtFirstOccurrence,
    /// An override component sits exactly at the split point.
    OverrideAtSplitPoint(DateTime),
    /// The series already carries a RANGE=THISANDFUTURE tail;
    /// splitting would leave the tail suppressing the truncated
    /// original while the new series shows alongside it.
    HasFutureTail(DateTime),
    NewIdEmpty,
    NewIdTaken(String),
    InvalidId(String),
    InvalidEdit(String),
    TooManyOccurrences(usize),
    TooManyMigrations(usize),
}

impl std::fmt::Display for SplitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SeriesNotFound(id) => write!(f, "no event series with id {id}"),
            Self::NotRecurring(id) => write!(f, "event {id} does not recur"),
            Self::IsOverride(id) => {
                write!(f, "event {id} is an occurrence override, not a series")
            }
            Self::NoSuchOccurrence(dt) => {
                write!(f, "{} is not an occurrence of this series", dt.iso())
            }
            Self::AlreadyExcluded(dt) => {
                write!(f, "occurrence {} is already excluded", dt.iso())
            }
            Self::SplitAtFirstOccurrence => {
                write!(f, "split point is the first occurrence; edit the whole series instead")
            }
            Self::OverrideAtSplitPoint(dt) => write!(
                f,
                "an override exists at {}; restore it before splitting there",
                dt.iso()
            ),
            Self::HasFutureTail(dt) => write!(
                f,
                "series already has a this-and-following-events tail from {}; edit that component instead of splitting",
                dt.iso()
            ),
            Self::NewIdEmpty => write!(f, "new series id must not be empty"),
            Self::NewIdTaken(id) => write!(f, "event id {id} is already in use"),
            Self::InvalidId(m) => write!(f, "invalid new series id: {m}"),
            Self::InvalidEdit(m) => write!(f, "invalid split edit: {m}"),
            Self::TooManyOccurrences(n) => write!(
                f,
                "split counts {n} occurrences before the split point (max {MAX_SPLIT_COUNTED_OCCURRENCES})"
            ),
            Self::TooManyMigrations(n) => write!(
                f,
                "split migrates {n} exception components (max {MAX_SPLIT_MIGRATED})"
            ),
        }
    }
}
impl std::error::Error for SplitError {}

pub type SplitResult<T> = Result<T, SplitError>;

/// Dry-run report for a split: what would stay, what would
/// move, and the exact truncation the original would get.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeriesSplitPlan {
    pub series_id: String,
    pub new_series_id: String,
    pub split_at: DateTime,
    /// New series DTSTART (split point plus any start edit).
    pub new_start: DateTime,
    /// Generated occurrences staying with the original
    /// (including EXDATE-excluded ones: COUNT counts them).
    pub occurrences_before: usize,
    /// Live (non-excluded) occurrences staying with the
    /// original.
    pub live_before: usize,
    /// Remaining COUNT for the new series, if the rule is
    /// count-bounded.
    pub new_count: Option<u32>,
    /// UNTIL the original would carry after truncation, when
    /// truncation is expressed as UNTIL (open/UNTIL rules).
    pub truncated_until: Option<DateTime>,
    /// COUNT the original would carry after truncation, when
    /// the rule is count-bounded.
    pub truncated_count: Option<u32>,
    pub exdates_migrated: usize,
    pub rdates_migrated: usize,
    pub overrides_migrated: usize,
    pub overrides_kept: usize,
}

impl SeriesSplitPlan {
    pub fn summary(&self) -> String {
        format!(
            "split {} at {}: {} occurrence(s) stay, new series {} from {}, {} exdate(s)/{} rdate(s)/{} override(s) migrate",
            self.series_id,
            self.split_at.iso(),
            self.occurrences_before,
            self.new_series_id,
            self.new_start.iso(),
            self.exdates_migrated,
            self.rdates_migrated,
            self.overrides_migrated,
        )
    }
}

/// Result of an applied split.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeriesSplit {
    pub plan: SeriesSplitPlan,
    pub new_series_uid: String,
}

fn check_new_id(store: &CalendarStore, new_id: &str) -> SplitResult<()> {
    if new_id.trim().is_empty() {
        return Err(SplitError::NewIdEmpty);
    }
    if new_id.len() > MAX_SPLIT_ID_BYTES || new_id.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(SplitError::InvalidId(
            "length out of bounds or control characters".into(),
        ));
    }
    if store.event(new_id).is_some() {
        return Err(SplitError::NewIdTaken(new_id.to_string()));
    }
    Ok(())
}

struct Prepared {
    original: Event,
    plan: SeriesSplitPlan,
    new_event: Event,
    /// Override component ids to re-home, with their shifted
    /// RECURRENCE-ID.
    override_moves: Vec<(String, DateTime)>,
}

/// Validate and build everything; no store mutation. Shared by
/// the dry run and the apply path so they can never disagree.
fn prepare(
    store: &CalendarStore,
    series_id: &str,
    split_at: DateTime,
    new_id: &str,
    edit: &OccurrenceEdit,
) -> SplitResult<Prepared> {
    check_new_id(store, new_id)?;
    let original = store
        .event(series_id)
        .ok_or_else(|| SplitError::SeriesNotFound(series_id.to_string()))?
        .clone();
    if original.recurrence_id.is_some() {
        return Err(SplitError::IsOverride(series_id.to_string()));
    }
    let rule = original
        .recurrence
        .clone()
        .ok_or_else(|| SplitError::NotRecurring(series_id.to_string()))?;
    if original.exdates.contains(&split_at) {
        return Err(SplitError::AlreadyExcluded(split_at));
    }
    if split_at <= original.start {
        // Before DTSTART cannot be an occurrence; at DTSTART
        // is the first occurrence. Distinguish for the caller.
        if split_at == original.start {
            return Err(SplitError::SplitAtFirstOccurrence);
        }
        return Err(SplitError::NoSuchOccurrence(split_at));
    }

    // Generated starts in [DTSTART, split_at], EXDATEs included
    // in the count (COUNT counts generated instances). The
    // expansion is anchored at DTSTART; occurrences_between
    // filters by overlap, so widen by the duration and then
    // keep exact starts.
    let dur = original.duration_seconds();
    let window_start = original.start.add_seconds(-dur.max(1));
    let generated: Vec<DateTime> = {
        // A clone without EXDATEs, so excluded occurrences are
        // still counted as generated.
        let mut bare = original.clone();
        bare.exdates.clear();
        bare.rdates.clear();
        let mut starts: Vec<DateTime> = bare
            .occurrences_between(window_start, split_at.add_seconds(1))
            .iter()
            .map(|o| o.start)
            .filter(|s| *s >= original.start && *s <= split_at)
            .collect();
        starts.sort();
        starts.dedup();
        starts
    };
    if generated.len() > MAX_SPLIT_COUNTED_OCCURRENCES {
        return Err(SplitError::TooManyOccurrences(generated.len()));
    }
    if generated.last() != Some(&split_at) {
        return Err(SplitError::NoSuchOccurrence(split_at));
    }
    let occurrences_before = generated.len() - 1;
    if occurrences_before == 0 {
        return Err(SplitError::SplitAtFirstOccurrence);
    }
    let live_before = generated[..occurrences_before]
        .iter()
        .filter(|s| !original.exdates.contains(s))
        .count();

    // Overrides of this series (same UID, RECURRENCE-ID set).
    let uid = original.uid().to_string();
    let mut overrides_kept = 0usize;
    let mut override_moves: Vec<(String, DateTime)> = Vec::new();
    for e in &store.events {
        if e.id == original.id || e.uid() != uid {
            continue;
        }
        let Some(rid) = e.recurrence_id else {
            continue;
        };
        if rid == split_at {
            return Err(SplitError::OverrideAtSplitPoint(split_at));
        }
        if e.recurrence_id_range_future {
            return Err(SplitError::HasFutureTail(rid));
        }
        if rid > split_at {
            override_moves.push((e.id.clone(), rid));
        } else {
            overrides_kept += 1;
        }
    }

    let exdates_migrated = original.exdates.iter().filter(|d| **d >= split_at).count();
    let rdates_migrated = original.rdates.iter().filter(|d| **d >= split_at).count();
    let migrations = exdates_migrated + rdates_migrated + override_moves.len();
    if migrations > MAX_SPLIT_MIGRATED {
        return Err(SplitError::TooManyMigrations(migrations));
    }

    // New series start/end: edit wins, else the split point
    // with the original duration. The delta shifts migrated
    // EXDATE/RDATE/RECURRENCE-ID values with the series.
    let new_start = edit.start.unwrap_or(split_at);
    let delta = split_at.seconds_until(new_start);
    let new_end = edit.end.unwrap_or_else(|| new_start.add_seconds(dur));

    let (truncated_count, truncated_until, new_count) = if let Some(count) = rule.count {
        // Saturate: wrapping would resurrect COUNT budget the
        // original series already spent.
        let before = u32::try_from(occurrences_before).unwrap_or(u32::MAX);
        // COUNT counts generated instances including excluded
        // ones, and `generated` proves count > before.
        let remaining = count.saturating_sub(before);
        if remaining == 0 {
            return Err(SplitError::NoSuchOccurrence(split_at));
        }
        (Some(before), None, Some(remaining))
    } else {
        // UNTIL/open rule: truncate the original one second
        // before the split occurrence; the new series keeps
        // the original UNTIL (shifted by the start delta).
        (None, Some(split_at.add_seconds(-1)), None)
    };

    let mut new_event = original.clone();
    new_event.id = new_id.to_string();
    new_event.uid = new_id.to_string();
    new_event.recurrence_id = None;
    new_event.recurrence_id_range_future = false;
    new_event.start = new_start;
    new_event.end = new_end;
    new_event.sequence = 0;
    if let Some(title) = &edit.title {
        new_event.title = title.clone();
    }
    if let Some(location) = &edit.location {
        new_event.location = location.clone();
    }
    if let Some(description) = &edit.description {
        new_event.description = description.clone();
    }
    if let Some(reminders) = &edit.reminders {
        new_event.reminders = reminders.clone();
    } else {
        // Absolute triggers name one instant on the original
        // component; copying one would fire it twice.
        new_event.reminders.retain(|r| !r.is_absolute());
    }
    let mut new_rule = rule.clone();
    if let Some(remaining) = new_count {
        new_rule.count = Some(remaining);
        new_rule.until = None;
    } else if let Some(until) = new_rule.until {
        new_rule.until = Some(until.add_seconds(delta));
    }
    new_event.recurrence = Some(new_rule);
    new_event.exdates = original
        .exdates
        .iter()
        .filter(|d| **d >= split_at)
        .map(|d| d.add_seconds(delta))
        .collect();
    new_event.rdates = original
        .rdates
        .iter()
        .filter(|d| **d >= split_at)
        .map(|d| d.add_seconds(delta))
        .collect();
    new_event.exdates.sort();
    new_event.rdates.sort();

    let problems = new_event.validate();
    if !problems.is_empty() {
        return Err(SplitError::InvalidEdit(problems.join("; ")));
    }
    if new_event.end <= new_event.start && !new_event.all_day {
        return Err(SplitError::InvalidEdit("end must be after start".into()));
    }
    // The new DTSTART must itself generate: a start edit that
    // lands where the rule generates nothing at/after it within
    // the remaining count/until would silently drop the tail.
    // DTSTART always counts as the first instance in this
    // model, so this is a guard against pathological rules
    // (e.g. UNTIL shifted before the new start).
    if new_event
        .occurrences_between(
            new_start.add_seconds(-1),
            new_start.add_seconds(dur.max(1) + 1),
        )
        .iter()
        .all(|o| o.start != new_start)
    {
        return Err(SplitError::InvalidEdit(
            "new series start generates no occurrence".into(),
        ));
    }

    let override_moves: Vec<(String, DateTime)> = override_moves
        .into_iter()
        .map(|(id, rid)| (id, rid.add_seconds(delta)))
        .collect();

    let plan = SeriesSplitPlan {
        series_id: series_id.to_string(),
        new_series_id: new_id.to_string(),
        split_at,
        new_start,
        occurrences_before,
        live_before,
        new_count,
        truncated_until,
        truncated_count,
        exdates_migrated,
        rdates_migrated,
        overrides_migrated: override_moves.len(),
        overrides_kept,
    };
    Ok(Prepared {
        original,
        plan,
        new_event,
        override_moves,
    })
}

/// Dry run: validate a split and report exactly what it would
/// do, without mutating the store.
pub fn plan_series_split(
    store: &CalendarStore,
    series_id: &str,
    split_at: DateTime,
    new_id: &str,
    edit: &OccurrenceEdit,
) -> SplitResult<SeriesSplitPlan> {
    Ok(prepare(store, series_id, split_at, new_id, edit)?.plan)
}

/// Apply a split atomically: truncate the original, insert the
/// new series, re-home later overrides. All validation runs
/// first (via the same `prepare` as the dry run), so a refused
/// split leaves the store untouched.
pub fn split_series(
    store: &mut CalendarStore,
    series_id: &str,
    split_at: DateTime,
    new_id: &str,
    edit: OccurrenceEdit,
) -> SplitResult<SeriesSplit> {
    let prepared = prepare(store, series_id, split_at, new_id, &edit)?;
    let plan = prepared.plan.clone();
    let new_uid = prepared.new_event.uid().to_string();

    // Truncate the original and drop migrated exception dates.
    {
        let orig = store
            .events
            .iter_mut()
            .find(|e| e.id == prepared.original.id)
            .expect("series checked in prepare");
        if let Some(rule) = orig.recurrence.as_mut() {
            if let Some(count) = plan.truncated_count {
                rule.count = Some(count);
                rule.until = None;
            } else if let Some(until) = plan.truncated_until {
                rule.count = None;
                rule.until = Some(until);
            }
        }
        orig.exdates.retain(|d| *d < split_at);
        orig.rdates.retain(|d| *d < split_at);
        orig.sequence = orig.sequence.saturating_add(1);
    }
    // Re-home later overrides to the new series UID.
    for (override_id, shifted_rid) in &prepared.override_moves {
        if let Some(e) = store.events.iter_mut().find(|e| &e.id == override_id) {
            e.uid = new_uid.clone();
            e.recurrence_id = Some(*shifted_rid);
            e.sequence = e.sequence.saturating_add(1);
        }
    }
    store.events.push(prepared.new_event);
    Ok(SeriesSplit {
        plan,
        new_series_uid: new_uid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::{Date, TimeZone};
    use crate::exceptions::{cancel_occurrence, detach_occurrence};
    use crate::model::{Calendar, Frequency, RecurrenceRule, Reminder};

    fn dt(day: u32, h: u32, min: u32) -> DateTime {
        DateTime::at(Date::new(2026, 12, day).unwrap(), h, min)
    }

    fn weekly_count_store(count: u32) -> CalendarStore {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#1E3A5F"));
        let mut e = Event::new(
            "standup",
            "work",
            "Team standup",
            dt(7, 9, 30),
            dt(7, 9, 45),
        );
        e.location = "Room 4".into();
        e.reminders = vec![Reminder::display(10)];
        e.attendees = vec!["sam@example.com".into()];
        let mut r = RecurrenceRule::new(Frequency::Weekly);
        r.count = Some(count);
        e.recurrence = Some(r);
        store.add_event(e);
        store
    }

    fn starts(store: &CalendarStore) -> Vec<String> {
        store
            .occurrences_between(
                dt(1, 0, 0),
                DateTime::at(Date::new(2027, 3, 1).unwrap(), 0, 0),
            )
            .iter()
            .map(|o| format!("{} {}", o.title, o.start.iso()))
            .collect()
    }

    #[test]
    fn split_count_series_truncates_and_continues() {
        let mut store = weekly_count_store(4); // Dec 7, 14, 21, 28
        let edit = OccurrenceEdit {
            title: Some("Team standup (new room)".into()),
            location: Some("Room 9".into()),
            ..Default::default()
        };
        let plan = plan_series_split(&store, "standup", dt(21, 9, 30), "standup-2", &edit).unwrap();
        assert_eq!(plan.occurrences_before, 2);
        assert_eq!(plan.live_before, 2);
        assert_eq!(plan.truncated_count, Some(2));
        assert_eq!(plan.new_count, Some(2));
        // Dry run mutates nothing.
        assert_eq!(store.events.len(), 1);

        let split = split_series(&mut store, "standup", dt(21, 9, 30), "standup-2", edit).unwrap();
        assert_eq!(split.new_series_uid, "standup-2");
        let got = starts(&store);
        assert_eq!(got.len(), 4, "{got:?}");
        assert!(got[0].contains("Team standup 2026-12-07"), "{got:?}");
        assert!(got[1].contains("Team standup 2026-12-14"), "{got:?}");
        assert!(got[2].contains("new room"), "{got:?}");
        assert!(got[2].contains("2026-12-21"), "{got:?}");
        assert!(got[3].contains("2026-12-28"), "{got:?}");
        let orig = store.event("standup").unwrap();
        assert_eq!(orig.sequence, 1);
        assert_eq!(store.event("standup-2").unwrap().sequence, 0);
    }

    #[test]
    fn split_until_series_truncates_with_until() {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#1E3A5F"));
        let mut e = Event::new("gym", "work", "Gym", dt(7, 7, 0), dt(7, 8, 0));
        let mut r = RecurrenceRule::new(Frequency::Daily);
        r.until = Some(dt(11, 7, 0));
        e.recurrence = Some(r);
        store.add_event(e);
        let plan = plan_series_split(
            &store,
            "gym",
            dt(10, 7, 0),
            "gym-2",
            &OccurrenceEdit::default(),
        )
        .unwrap();
        assert_eq!(plan.occurrences_before, 3);
        assert_eq!(plan.truncated_until, Some(dt(10, 6, 59).add_seconds(59)));
        assert_eq!(plan.new_count, None);
        split_series(
            &mut store,
            "gym",
            dt(10, 7, 0),
            "gym-2",
            OccurrenceEdit::default(),
        )
        .unwrap();
        let got = starts(&store);
        assert_eq!(got.len(), 5, "{got:?}"); // Dec 7..11, no duplicates
    }

    #[test]
    fn split_open_ended_series_with_time_move() {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#1E3A5F"));
        let mut e = Event::new("sync", "work", "Sync", dt(7, 9, 0), dt(7, 9, 30));
        e.recurrence = Some(RecurrenceRule::new(Frequency::Weekly));
        store.add_event(e);
        // From Dec 21 the sync moves to 10:00.
        let edit = OccurrenceEdit {
            start: Some(dt(21, 10, 0)),
            ..Default::default()
        };
        split_series(&mut store, "sync", dt(21, 9, 0), "sync-2", edit).unwrap();
        let got = starts(&store);
        assert!(
            got.iter().any(|s| s.contains("2026-12-14 09:00")),
            "{got:?}"
        );
        assert!(
            got.iter().any(|s| s.contains("2026-12-21 10:00")),
            "{got:?}"
        );
        assert!(
            got.iter().any(|s| s.contains("2026-12-28 10:00")),
            "{got:?}"
        );
        assert!(
            !got.iter().any(|s| s.contains("2026-12-21 09:00")),
            "{got:?}"
        );
    }

    #[test]
    fn split_migrates_exdates_rdates_and_overrides() {
        let mut store = weekly_count_store(6); // Dec 7..Jan 11
        cancel_occurrence(&mut store, "standup", dt(14, 9, 30)).unwrap();
        cancel_occurrence(&mut store, "standup", dt(28, 9, 30)).unwrap();
        detach_occurrence(
            &mut store,
            "standup",
            DateTime::at(Date::new(2027, 1, 4).unwrap(), 9, 30),
            "standup-jan4",
            OccurrenceEdit {
                location: Some("Offsite".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let plan = plan_series_split(
            &store,
            "standup",
            dt(21, 9, 30),
            "standup-2",
            &OccurrenceEdit::default(),
        )
        .unwrap();
        assert_eq!(plan.occurrences_before, 2);
        assert_eq!(plan.live_before, 1); // Dec 14 cancelled
        assert_eq!(plan.exdates_migrated, 2); // Dec 28 + Jan 4 detach
        assert_eq!(plan.overrides_migrated, 1);
        split_series(
            &mut store,
            "standup",
            dt(21, 9, 30),
            "standup-2",
            OccurrenceEdit::default(),
        )
        .unwrap();
        let orig = store.event("standup").unwrap();
        assert_eq!(orig.exdates, vec![dt(14, 9, 30)]);
        let moved = store.event("standup-jan4").unwrap();
        assert_eq!(moved.uid(), "standup-2");
        // No occurrence shows twice and cancellations hold.
        let got = starts(&store);
        assert_eq!(got.len(), 4, "{got:?}"); // Dec 7, Dec 21, Jan 4 (offsite), Jan 11
    }

    #[test]
    fn split_refuses_first_excluded_unknown_and_override_point() {
        let mut store = weekly_count_store(4);
        assert!(matches!(
            plan_series_split(
                &store,
                "standup",
                dt(7, 9, 30),
                "x",
                &OccurrenceEdit::default()
            ),
            Err(SplitError::SplitAtFirstOccurrence)
        ));
        assert!(matches!(
            plan_series_split(
                &store,
                "standup",
                dt(15, 9, 30),
                "x",
                &OccurrenceEdit::default()
            ),
            Err(SplitError::NoSuchOccurrence(_))
        ));
        cancel_occurrence(&mut store, "standup", dt(21, 9, 30)).unwrap();
        assert!(matches!(
            plan_series_split(
                &store,
                "standup",
                dt(21, 9, 30),
                "x",
                &OccurrenceEdit::default()
            ),
            Err(SplitError::AlreadyExcluded(_))
        ));
        detach_occurrence(
            &mut store,
            "standup",
            dt(14, 9, 30),
            "det",
            OccurrenceEdit::default(),
        )
        .unwrap();
        assert!(matches!(
            plan_series_split(
                &store,
                "standup",
                dt(14, 9, 30),
                "x",
                &OccurrenceEdit::default()
            ),
            Err(SplitError::OverrideAtSplitPoint(_)) | Err(SplitError::AlreadyExcluded(_))
        ));
        // Refusals never mutate.
        let before = store.events.len();
        assert!(split_series(
            &mut store,
            "standup",
            dt(7, 9, 30),
            "x",
            OccurrenceEdit::default()
        )
        .is_err());
        assert_eq!(store.events.len(), before);
    }

    #[test]
    fn split_refuses_bad_ids_nonrecurring_and_override_series() {
        let mut store = weekly_count_store(4);
        assert!(matches!(
            plan_series_split(
                &store,
                "nope",
                dt(21, 9, 30),
                "x",
                &OccurrenceEdit::default()
            ),
            Err(SplitError::SeriesNotFound(_))
        ));
        assert!(matches!(
            plan_series_split(
                &store,
                "standup",
                dt(21, 9, 30),
                "standup",
                &OccurrenceEdit::default()
            ),
            Err(SplitError::NewIdTaken(_))
        ));
        assert!(matches!(
            plan_series_split(
                &store,
                "standup",
                dt(21, 9, 30),
                "  ",
                &OccurrenceEdit::default()
            ),
            Err(SplitError::NewIdEmpty)
        ));
        let mut plain = Event::new("plain", "work", "One-off", dt(9, 9, 0), dt(9, 10, 0));
        plain.timezone = TimeZone::utc();
        store.add_event(plain);
        assert!(matches!(
            plan_series_split(
                &store,
                "plain",
                dt(9, 9, 0),
                "x",
                &OccurrenceEdit::default()
            ),
            Err(SplitError::NotRecurring(_))
        ));
    }

    #[test]
    fn split_at_last_occurrence_leaves_one() {
        let mut store = weekly_count_store(3); // Dec 7, 14, 21
        let plan = plan_series_split(
            &store,
            "standup",
            dt(21, 9, 30),
            "s2",
            &OccurrenceEdit::default(),
        )
        .unwrap();
        assert_eq!(plan.new_count, Some(1));
        split_series(
            &mut store,
            "standup",
            dt(21, 9, 30),
            "s2",
            OccurrenceEdit::default(),
        )
        .unwrap();
        assert_eq!(starts(&store).len(), 3);
    }

    #[test]
    fn split_rejects_invalid_edit() {
        let store = weekly_count_store(4);
        let edit = OccurrenceEdit {
            title: Some("   ".into()),
            ..Default::default()
        };
        assert!(matches!(
            plan_series_split(&store, "standup", dt(21, 9, 30), "x", &edit),
            Err(SplitError::InvalidEdit(_))
        ));
        let edit = OccurrenceEdit {
            start: Some(dt(21, 10, 0)),
            end: Some(dt(21, 9, 0)),
            ..Default::default()
        };
        assert!(matches!(
            plan_series_split(&store, "standup", dt(21, 9, 30), "x", &edit),
            Err(SplitError::InvalidEdit(_))
        ));
    }
}
