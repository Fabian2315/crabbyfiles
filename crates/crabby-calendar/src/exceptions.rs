//! Recurrence-exception editing: detach, cancel, and restore a
//! single occurrence of a recurring series without disturbing the
//! rest of the series.
//!
//! Model: detaching adds an EXDATE for the original occurrence
//! start to the series and inserts a `RECURRENCE-ID` override
//! component (shared series UID, distinct internal id) carrying
//! the edited fields, reminders, attendees, and timezone, so ICS
//! export and CalDAV sync carry it as one series resource exactly
//! like Google/Outlook exceptions. Cancelling is EXDATE-only.
//! Restoring removes that EXDATE and the override component for
//! that occurrence, if any. Every operation validates fully
//! before mutating, so a rejected edit leaves the store untouched.

use crate::datetime::DateTime;
use crate::model::{CalendarStore, Event};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExceptionError {
    SeriesNotFound(String),
    NotRecurring(String),
    /// The start is not a generated occurrence of the series
    /// (wrong time, past COUNT/UNTIL, or already excluded).
    NoSuchOccurrence(DateTime),
    /// The occurrence is replaced by a RANGE=THISANDFUTURE tail
    /// component; editing it through the master would duplicate
    /// it (the tail keeps showing). Edit the tail instead.
    CoveredByFutureTail(DateTime),
    AlreadyExcluded(DateTime),
    NotExcluded(DateTime),
    NewIdEmpty,
    NewIdTaken(String),
    InvalidEdit(String),
}

impl std::fmt::Display for ExceptionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SeriesNotFound(id) => write!(f, "no event series with id {id}"),
            Self::NotRecurring(id) => write!(f, "event {id} does not recur"),
            Self::NoSuchOccurrence(dt) => {
                write!(f, "{} is not an occurrence of this series", dt.iso())
            }
            Self::CoveredByFutureTail(dt) => {
                write!(
                    f,
                    "occurrence {} is replaced by a this-and-following-events tail; edit that component instead",
                    dt.iso()
                )
            }
            Self::AlreadyExcluded(dt) => {
                write!(f, "occurrence {} is already excluded", dt.iso())
            }
            Self::NotExcluded(dt) => {
                write!(f, "occurrence {} is not excluded", dt.iso())
            }
            Self::NewIdEmpty => write!(f, "detached event id must not be empty"),
            Self::NewIdTaken(id) => write!(f, "event id {id} is already in use"),
            Self::InvalidEdit(msg) => write!(f, "invalid occurrence edit: {msg}"),
        }
    }
}
impl std::error::Error for ExceptionError {}

pub type Result<T> = std::result::Result<T, ExceptionError>;

/// Field overrides for a detached occurrence. `None` keeps the
/// series value. Times move the single occurrence only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OccurrenceEdit {
    pub title: Option<String>,
    pub location: Option<String>,
    pub description: Option<String>,
    pub start: Option<DateTime>,
    pub end: Option<DateTime>,
    /// Replace reminders wholesale (`Some(vec![])` clears them).
    pub reminders: Option<Vec<crate::model::Reminder>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetachedOccurrence {
    pub series_id: String,
    pub original_start: DateTime,
    pub event_id: String,
}

/// Counts for a recurrence summary surface (sidebar/status).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecurrenceSummary {
    pub recurring_series: usize,
    pub excluded_occurrences: usize,
    pub added_occurrences: usize,
    pub series_with_exceptions: usize,
}

pub fn recurrence_summary(store: &CalendarStore) -> RecurrenceSummary {
    let mut s = RecurrenceSummary::default();
    for e in &store.events {
        if e.recurrence.is_some() {
            s.recurring_series += 1;
            if !e.exdates.is_empty() {
                s.series_with_exceptions += 1;
            }
        }
        s.excluded_occurrences += e.exdates.len();
        s.added_occurrences += e.rdates.len();
    }
    s
}

fn series<'a>(store: &'a CalendarStore, id: &str) -> Result<&'a Event> {
    let e = store
        .event(id)
        .ok_or_else(|| ExceptionError::SeriesNotFound(id.to_string()))?;
    if e.recurrence.is_none() {
        return Err(ExceptionError::NotRecurring(id.to_string()));
    }
    Ok(e)
}

/// Is `start` a live occurrence (generated or RDATE-added, and not
/// EXDATE-excluded)? Queried over a one-second window anchored at
/// the start, widened backwards by the event duration so a
/// multi-day occurrence still matches its own start.
fn is_live_occurrence(event: &Event, start: DateTime) -> bool {
    if event.exdates.contains(&start) {
        return false;
    }
    event
        .occurrences_between(start.add_seconds(-1), start.add_seconds(1))
        .iter()
        .any(|o| o.start == start)
}

/// Refuse master-side exception edits for occurrences a
/// `RANGE=THISANDFUTURE` tail already replaces: the tail would
/// keep showing alongside any EXDATE/override added here.
fn require_not_covered_by_future_tail(
    store: &CalendarStore,
    series: &Event,
    start: DateTime,
) -> Result<()> {
    let covered = store.events.iter().any(|e| {
        e.uid() == series.uid()
            && e.id != series.id
            && e.recurrence_id_range_future
            && e.recurrence_id.is_some_and(|rid| {
                crate::model::absolute_trigger_wall(
                    rid,
                    &e.recurrence_id_timezone,
                    &series.timezone,
                )
                .is_some_and(|wall| start >= wall)
            })
    });
    if covered {
        return Err(ExceptionError::CoveredByFutureTail(start));
    }
    Ok(())
}

fn require_live_occurrence(event: &Event, start: DateTime) -> Result<()> {
    if event.exdates.contains(&start) {
        return Err(ExceptionError::AlreadyExcluded(start));
    }
    if !is_live_occurrence(event, start) {
        return Err(ExceptionError::NoSuchOccurrence(start));
    }
    Ok(())
}

/// Detach one occurrence into a standalone edited event.
/// Atomic: all validation happens before any mutation.
pub fn detach_occurrence(
    store: &mut CalendarStore,
    series_id: &str,
    occurrence_start: DateTime,
    new_id: &str,
    edit: OccurrenceEdit,
) -> Result<DetachedOccurrence> {
    if new_id.trim().is_empty() {
        return Err(ExceptionError::NewIdEmpty);
    }
    if store.event(new_id).is_some() {
        return Err(ExceptionError::NewIdTaken(new_id.to_string()));
    }
    let original = series(store, series_id)?.clone();
    require_not_covered_by_future_tail(store, &original, occurrence_start)?;
    require_live_occurrence(&original, occurrence_start)?;

    let duration = original.duration_seconds();
    let mut detached = original.clone();
    detached.id = new_id.to_string();
    detached.uid = original.uid().to_string();
    detached.recurrence_id = Some(occurrence_start);
    detached.recurrence_id_timezone = original.timezone.clone();
    detached.recurrence_id_range_future = false;
    detached.recurrence = None;
    detached.exdates.clear();
    detached.rdates.clear();
    detached.start = edit.start.unwrap_or(occurrence_start);
    detached.end = edit
        .end
        .unwrap_or_else(|| detached.start.add_seconds(duration));
    if let Some(title) = edit.title {
        detached.title = title;
    }
    if let Some(location) = edit.location {
        detached.location = location;
    }
    if let Some(description) = edit.description {
        detached.description = description;
    }
    if let Some(reminders) = edit.reminders {
        detached.reminders = reminders;
    } else {
        // Absolute triggers name one instant on the series
        // component and fire once; copying one onto the detached
        // occurrence would make it fire twice. They stay with the
        // series (an explicit edit.reminders can still set one).
        detached.reminders.retain(|r| !r.is_absolute());
    }
    let problems = detached.validate();
    if !problems.is_empty() {
        return Err(ExceptionError::InvalidEdit(problems.join("; ")));
    }
    if detached.end <= detached.start && !detached.all_day {
        return Err(ExceptionError::InvalidEdit(
            "end must be after start".into(),
        ));
    }

    // All checks passed: exclude the original, insert the copy.
    let series_mut = store
        .events
        .iter_mut()
        .find(|e| e.id == series_id)
        .expect("series checked above");
    series_mut.exdates.push(occurrence_start);
    series_mut.exdates.sort();
    store.events.push(detached);
    Ok(DetachedOccurrence {
        series_id: series_id.to_string(),
        original_start: occurrence_start,
        event_id: new_id.to_string(),
    })
}

/// Cancel one occurrence (EXDATE only; the series continues).
pub fn cancel_occurrence(
    store: &mut CalendarStore,
    series_id: &str,
    occurrence_start: DateTime,
) -> Result<()> {
    let original = series(store, series_id)?.clone();
    require_not_covered_by_future_tail(store, &original, occurrence_start)?;
    require_live_occurrence(&original, occurrence_start)?;
    let series_mut = store
        .events
        .iter_mut()
        .find(|e| e.id == series_id)
        .expect("series checked above");
    series_mut.exdates.push(occurrence_start);
    series_mut.exdates.sort();
    Ok(())
}

/// Undo a cancellation/detach exclusion: the series occurrence
/// comes back and any override component for that occurrence is
/// removed, so the occurrence never shows twice.
pub fn restore_occurrence(
    store: &mut CalendarStore,
    series_id: &str,
    occurrence_start: DateTime,
) -> Result<()> {
    let original = series(store, series_id)?;
    if !original.exdates.contains(&occurrence_start) {
        return Err(ExceptionError::NotExcluded(occurrence_start));
    }
    let uid = original.uid().to_string();
    let series_mut = store
        .events
        .iter_mut()
        .find(|e| e.id == series_id)
        .expect("series checked above");
    series_mut.exdates.retain(|d| *d != occurrence_start);
    store
        .events
        .retain(|e| !(e.uid() == uid && e.recurrence_id == Some(occurrence_start)));
    Ok(())
}

/// Excluded occurrence starts of a series, chronological.
pub fn excluded_occurrences(store: &CalendarStore, series_id: &str) -> Result<Vec<DateTime>> {
    let mut dates = series(store, series_id)?.exdates.clone();
    dates.sort();
    Ok(dates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::Date;
    use crate::datetime::TimeZone;
    use crate::model::{Calendar, Frequency, RecurrenceRule, Reminder};

    fn dt(day: u32, h: u32, min: u32) -> DateTime {
        DateTime::at(Date::new(2026, 12, day).unwrap(), h, min)
    }

    fn standup_store() -> CalendarStore {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#1E3A5F"));
        let mut e = Event::new(
            "standup",
            "work",
            "Team standup",
            dt(14, 9, 30),
            dt(14, 9, 45),
        );
        e.location = "Room 4".into();
        e.reminders = vec![Reminder::display(10)];
        e.attendees = vec!["sam@example.com".into()];
        let mut r = RecurrenceRule::new(Frequency::Weekly);
        r.count = Some(4);
        e.recurrence = Some(r);
        store.add_event(e);
        store
    }

    fn starts(store: &CalendarStore) -> Vec<String> {
        store
            .occurrences_between(
                dt(1, 0, 0),
                DateTime::at(Date::new(2027, 2, 1).unwrap(), 0, 0),
            )
            .iter()
            .map(|o| format!("{} {}", o.title, o.start.iso()))
            .collect()
    }

    #[test]
    fn detach_moves_one_occurrence_and_keeps_series() {
        let mut store = standup_store();
        let out = detach_occurrence(
            &mut store,
            "standup",
            dt(21, 9, 30),
            "standup-2026-12-21",
            OccurrenceEdit {
                title: Some("Standup (holiday week, async)".into()),
                start: Some(dt(21, 11, 0)),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(out.original_start, dt(21, 9, 30));
        let detached = store.event("standup-2026-12-21").unwrap();
        assert!(detached.recurrence.is_none());
        assert_eq!(detached.end, dt(21, 11, 15), "duration preserved");
        assert_eq!(detached.location, "Room 4");
        assert_eq!(detached.reminders, vec![Reminder::display(10)]);
        assert_eq!(detached.attendees.len(), 1);
        assert_eq!(
            starts(&store),
            vec![
                "Team standup 2026-12-14 09:30",
                "Standup (holiday week, async) 2026-12-21 11:00",
                "Team standup 2026-12-28 09:30",
                "Team standup 2027-01-04 09:30",
            ]
        );
        // Reminders follow the detached copy, not the excluded slot.
        let due = store.reminders_between(dt(21, 0, 0), dt(22, 0, 0));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].trigger, dt(21, 10, 50));
    }

    #[test]
    fn detach_keeps_absolute_reminder_on_series_only() {
        // The absolute alarm names one instant on the series;
        // detaching an occurrence must not copy it (that would
        // fire it twice). Relative reminders follow the copy.
        let mut store = standup_store();
        let absolute = Reminder::display_at(dt(14, 9, 0), TimeZone::floating());
        store.events[0].reminders.push(absolute.clone());
        detach_occurrence(
            &mut store,
            "standup",
            dt(21, 9, 30),
            "standup-2026-12-21",
            OccurrenceEdit::default(),
        )
        .unwrap();
        assert_eq!(
            store.event("standup-2026-12-21").unwrap().reminders,
            vec![Reminder::display(10)]
        );
        assert!(store
            .event("standup")
            .unwrap()
            .reminders
            .contains(&absolute));
        // Across the whole series the absolute alarm fires once.
        let due = store.reminders_between(
            dt(1, 0, 0),
            DateTime::at(Date::new(2027, 2, 1).unwrap(), 0, 0),
        );
        assert_eq!(due.iter().filter(|r| r.absolute).count(), 1, "{due:?}");
    }

    #[test]
    fn cancel_and_restore_round_trip() {
        let mut store = standup_store();
        cancel_occurrence(&mut store, "standup", dt(28, 9, 30)).unwrap();
        assert_eq!(starts(&store).len(), 3);
        assert_eq!(
            excluded_occurrences(&store, "standup").unwrap(),
            vec![dt(28, 9, 30)]
        );
        // Double-cancel is an error, not a duplicate EXDATE.
        assert_eq!(
            cancel_occurrence(&mut store, "standup", dt(28, 9, 30)),
            Err(ExceptionError::AlreadyExcluded(dt(28, 9, 30)))
        );
        restore_occurrence(&mut store, "standup", dt(28, 9, 30)).unwrap();
        assert_eq!(starts(&store).len(), 4);
        assert_eq!(
            restore_occurrence(&mut store, "standup", dt(28, 9, 30)),
            Err(ExceptionError::NotExcluded(dt(28, 9, 30)))
        );
    }

    #[test]
    fn invalid_detach_is_atomic() {
        let mut store = standup_store();
        let before = store.clone();
        // Not an occurrence (Tuesday), past COUNT, taken id, bad edit.
        assert!(matches!(
            detach_occurrence(
                &mut store,
                "standup",
                dt(22, 9, 30),
                "x",
                Default::default()
            ),
            Err(ExceptionError::NoSuchOccurrence(_))
        ));
        assert!(matches!(
            detach_occurrence(
                &mut store,
                "standup",
                dt(11, 9, 30),
                "x",
                Default::default()
            ),
            Err(ExceptionError::NoSuchOccurrence(_))
        ));
        assert_eq!(
            detach_occurrence(
                &mut store,
                "standup",
                dt(21, 9, 30),
                "standup",
                Default::default()
            ),
            Err(ExceptionError::NewIdTaken("standup".into()))
        );
        assert!(matches!(
            detach_occurrence(
                &mut store,
                "standup",
                dt(21, 9, 30),
                "x",
                OccurrenceEdit {
                    title: Some("  ".into()),
                    ..Default::default()
                },
            ),
            Err(ExceptionError::InvalidEdit(_))
        ));
        assert!(matches!(
            detach_occurrence(&mut store, "nope", dt(21, 9, 30), "x", Default::default()),
            Err(ExceptionError::SeriesNotFound(_))
        ));
        assert_eq!(store, before, "failed edits must not mutate the store");
    }

    #[test]
    fn non_recurring_and_summary() {
        let mut store = standup_store();
        store.add_event(Event::new(
            "once",
            "work",
            "Dentist",
            dt(18, 8, 0),
            dt(18, 9, 0),
        ));
        assert_eq!(
            cancel_occurrence(&mut store, "once", dt(18, 8, 0)),
            Err(ExceptionError::NotRecurring("once".into()))
        );
        cancel_occurrence(&mut store, "standup", dt(28, 9, 30)).unwrap();
        let s = recurrence_summary(&store);
        assert_eq!(s.recurring_series, 1);
        assert_eq!(s.excluded_occurrences, 1);
        assert_eq!(s.series_with_exceptions, 1);
    }
}
