//! Calendar Leap-34: meeting-load analytics, focus-block
//! finder, RSVP/response tracker, conflict alternative-slot
//! suggestions, and recurring-series health.
//!
//! Honesty: all figures are computed from stored occurrences
//! on visible calendars in wall-clock time (zones are not
//! converted; all-day and transparent/free events never count
//! as meeting load). RSVP state is the stored PARTSTAT only —
//! "pending" means no reply is recorded locally, not that the
//! attendee was reminded. Alternative slots are suggestions
//! checked against stored busy time; nothing is booked, moved
//! or sent. Series health flags structural facts (orphan
//! overrides, exceptions, series ending) from stored data.

use crate::datetime::{DateTime, Weekday};
use crate::model::{CalendarStore, EventStatus, Frequency};
use std::collections::BTreeMap;

pub const MAX_LOAD_DAYS: i64 = 31;
pub const MAX_FOCUS_BLOCKS: usize = 200;
pub const MAX_RSVP_ROWS: usize = 500;
pub const MAX_ALTERNATIVES: usize = 20;

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Busy spans (start,end) in epoch-as-UTC seconds for timed,
/// opaque, non-cancelled occurrences overlapping the range.
fn busy_spans(store: &CalendarStore, from: DateTime, to: DateTime) -> Vec<(i64, i64, String)> {
    let mut spans: Vec<(i64, i64, String)> = Vec::new();
    for event in &store.events {
        if event.all_day || !event.busy || event.status == EventStatus::Cancelled {
            continue;
        }
        if !store
            .calendar(&event.calendar_id)
            .map(|c| c.visible)
            .unwrap_or(true)
        {
            continue;
        }
        for occ in event.occurrences_between(from, to) {
            if occ.all_day {
                continue;
            }
            spans.push((
                occ.start.epoch_seconds_as_utc(),
                occ.end
                    .epoch_seconds_as_utc()
                    .max(occ.start.epoch_seconds_as_utc()),
                clean(&occ.title, 160),
            ));
        }
    }
    spans.sort();
    spans
}

// ------------------------------------------------------------ meeting load

#[derive(Clone, Debug, PartialEq)]
pub struct LoadDay {
    pub date: String,
    pub meetings: usize,
    pub meeting_minutes: i64,
    pub back_to_back: usize,
    pub longest_gap_minutes: i64,
    pub first_start: Option<String>,
    pub last_end: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MeetingLoad {
    pub days: Vec<LoadDay>,
    pub total_meetings: usize,
    pub total_minutes: i64,
    pub back_to_back: usize,
    pub busiest_date: String,
    /// Share of work minutes (work_start..work_end per day)
    /// spent in meetings, 0..=1.
    pub work_share: f64,
}

impl MeetingLoad {
    pub fn summary(&self) -> String {
        format!(
            "{} meeting(s), {:.1}h over {} day(s), {} back-to-back, busiest {}, {:.0}% of work hours",
            self.total_meetings,
            self.total_minutes as f64 / 60.0,
            self.days.len(),
            self.back_to_back,
            self.busiest_date,
            self.work_share * 100.0
        )
    }
}

/// Per-day meeting load for `days` days starting at `from`
/// (midnight-normalised). Back-to-back = next meeting starts
/// within 5 minutes of the previous ending. Overlapping
/// meetings count their union minutes, not double.
pub fn meeting_load(
    store: &CalendarStore,
    from: DateTime,
    days: i64,
    work_start_hour: u32,
    work_end_hour: u32,
) -> MeetingLoad {
    let days = days.clamp(1, MAX_LOAD_DAYS);
    let start = DateTime::midnight(from.date);
    let spans = busy_spans(store, start, start.add_days(days));
    let mut out_days = Vec::new();
    let mut total_meetings = 0usize;
    let mut total_minutes = 0i64;
    let mut total_b2b = 0usize;
    let mut busiest = (String::new(), -1i64);
    for d in 0..days {
        let day_start = start.add_days(d).epoch_seconds_as_utc();
        let day_end = day_start + 86_400;
        let mut day: Vec<(i64, i64)> = spans
            .iter()
            .filter(|(s, e, _)| *e > day_start && *s < day_end)
            .map(|(s, e, _)| ((*s).max(day_start), (*e).min(day_end)))
            .collect();
        day.sort();
        // Union minutes.
        let mut union = 0i64;
        let mut merged: Vec<(i64, i64)> = Vec::new();
        for (s, e) in &day {
            if let Some(last) = merged.last_mut() {
                if *s <= last.1 {
                    last.1 = last.1.max(*e);
                    continue;
                }
            }
            merged.push((*s, *e));
        }
        for (s, e) in &merged {
            union += (e - s) / 60;
        }
        let mut b2b = 0usize;
        for pair in day.windows(2) {
            if pair[1].0 - pair[0].1 >= 0 && pair[1].0 - pair[0].1 <= 300 {
                b2b += 1;
            }
        }
        // Longest free gap inside work hours.
        let work_s = day_start + work_start_hour as i64 * 3600;
        let work_e = day_start + work_end_hour as i64 * 3600;
        let mut cursor = work_s;
        let mut longest = 0i64;
        for (s, e) in &merged {
            if *e <= work_s || *s >= work_e {
                continue;
            }
            longest = longest.max(((*s).min(work_e) - cursor).max(0) / 60);
            cursor = cursor.max((*e).min(work_e));
        }
        longest = longest.max((work_e - cursor).max(0) / 60);
        let date = start.add_days(d).date.iso();
        if union > busiest.1 {
            busiest = (date.clone(), union);
        }
        total_meetings += day.len();
        total_minutes += union;
        total_b2b += b2b;
        out_days.push(LoadDay {
            date,
            meetings: day.len(),
            meeting_minutes: union,
            back_to_back: b2b,
            longest_gap_minutes: longest,
            first_start: day
                .first()
                .map(|(s, _)| DateTime::from_epoch_seconds_utc(*s).time.hhmm()),
            last_end: day
                .iter()
                .map(|(_, e)| *e)
                .max()
                .map(|e| DateTime::from_epoch_seconds_utc(e).time.hhmm()),
        });
    }
    let work_minutes = days * (work_end_hour as i64 - work_start_hour as i64).max(0) * 60;
    MeetingLoad {
        days: out_days,
        total_meetings,
        total_minutes,
        back_to_back: total_b2b,
        busiest_date: busiest.0,
        work_share: if work_minutes > 0 {
            (total_minutes as f64 / work_minutes as f64).min(1.0)
        } else {
            0.0
        },
    }
}

// ------------------------------------------------------------ focus blocks

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeBlock {
    pub start: DateTime,
    pub end: DateTime,
    pub minutes: i64,
}

impl FreeBlock {
    pub fn summary(&self) -> String {
        format!(
            "{} - {} ({} min free)",
            self.start.iso(),
            self.end.time.hhmm(),
            self.minutes
        )
    }
}

/// Free blocks of at least `min_minutes` inside work hours,
/// longest first. Weekends are included only when asked.
pub fn focus_blocks(
    store: &CalendarStore,
    from: DateTime,
    days: i64,
    min_minutes: i64,
    work_start_hour: u32,
    work_end_hour: u32,
    include_weekends: bool,
) -> Vec<FreeBlock> {
    let days = days.clamp(1, MAX_LOAD_DAYS);
    let start = DateTime::midnight(from.date);
    let spans = busy_spans(store, start, start.add_days(days));
    let mut out = Vec::new();
    for d in 0..days {
        let date = start.add_days(d).date;
        if !include_weekends && matches!(date.weekday(), Weekday::Sat | Weekday::Sun) {
            continue;
        }
        let day_start = start.add_days(d).epoch_seconds_as_utc();
        let work_s = day_start + work_start_hour as i64 * 3600;
        let work_e = day_start + work_end_hour as i64 * 3600;
        let mut cursor = work_s;
        let mut gaps: Vec<(i64, i64)> = Vec::new();
        let mut day: Vec<(i64, i64)> = spans
            .iter()
            .filter(|(s, e, _)| *e > work_s && *s < work_e)
            .map(|(s, e, _)| ((*s).max(work_s), (*e).min(work_e)))
            .collect();
        day.sort();
        for (s, e) in day {
            if s > cursor {
                gaps.push((cursor, s));
            }
            cursor = cursor.max(e);
        }
        if work_e > cursor {
            gaps.push((cursor, work_e));
        }
        for (s, e) in gaps {
            let minutes = (e - s) / 60;
            if minutes >= min_minutes.max(15) {
                out.push(FreeBlock {
                    start: DateTime::from_epoch_seconds_utc(s),
                    end: DateTime::from_epoch_seconds_utc(e),
                    minutes,
                });
            }
        }
    }
    out.sort_by(|a, b| b.minutes.cmp(&a.minutes).then(a.start.cmp(&b.start)));
    out.truncate(MAX_FOCUS_BLOCKS);
    out
}

/// Create a focus-time event (transparent title, busy so it
/// blocks the slot) after re-checking the slot is still free.
/// Returns the new event id. Always-confirm at the facade.
pub fn book_focus_block(
    store: &mut CalendarStore,
    calendar_id: &str,
    start: DateTime,
    minutes: i64,
    title: &str,
) -> Result<String, String> {
    if !(15..=480).contains(&minutes) {
        return Err("focus block must be 15-480 minutes".into());
    }
    if store.calendar(calendar_id).is_none() {
        return Err(format!("unknown calendar {calendar_id:?}"));
    }
    let end = start.add_minutes(minutes);
    let clash = busy_spans(store, start, end)
        .iter()
        .any(|(s, e, _)| *s < end.epoch_seconds_as_utc() && *e > start.epoch_seconds_as_utc());
    if clash {
        return Err("slot is no longer free; pick another focus block".into());
    }
    let mut n = store.events.len() + 1;
    let id = loop {
        let candidate = format!("focus-{n}");
        if store.events.iter().all(|e| e.id != candidate) {
            break candidate;
        }
        n += 1;
    };
    let mut event = crate::model::Event::new(
        id.clone(),
        calendar_id,
        if title.trim().is_empty() {
            "Focus time"
        } else {
            title.trim()
        },
        start,
        end,
    );
    event.categories = vec!["focus".into()];
    store.events.push(event);
    Ok(id)
}

// ------------------------------------------------------------ RSVP tracker

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsvpRow {
    pub event_id: String,
    pub title: String,
    pub start: String,
    pub accepted: usize,
    pub declined: usize,
    pub tentative: usize,
    pub pending: Vec<String>,
    pub days_until: i64,
    pub stale: bool,
}

impl RsvpRow {
    pub fn summary(&self) -> String {
        format!(
            "{} ({}, in {}d): {} accepted, {} declined, {} tentative, {} pending{}",
            self.title,
            self.start,
            self.days_until,
            self.accepted,
            self.declined,
            self.tentative,
            self.pending.len(),
            if self.stale {
                " — stale, nudge suggested"
            } else {
                ""
            }
        )
    }
}

/// Upcoming events (next `days`) with attendee response state
/// from stored PARTSTATs. Stale = starts within 3 days with
/// pending replies, or pending replies on an event whose
/// start already passed within the window.
pub fn rsvp_tracker(store: &CalendarStore, from: DateTime, days: i64) -> Vec<RsvpRow> {
    let until = from.add_days(days.clamp(1, 90));
    let mut rows: Vec<RsvpRow> = store
        .events
        .iter()
        .filter(|e| {
            e.status != EventStatus::Cancelled
                && !e.attendees.is_empty()
                && e.start >= from.add_days(-7)
                && e.start < until
                && e.recurrence_id.is_none()
        })
        .map(|e| {
            let (mut acc, mut dec, mut ten) = (0usize, 0usize, 0usize);
            let mut pending = Vec::new();
            for attendee in &e.attendees {
                let partstat = e
                    .attendee_partstats
                    .iter()
                    .find(|(a, _)| a.eq_ignore_ascii_case(attendee))
                    .map(|(_, p)| p.to_ascii_uppercase());
                match partstat.as_deref() {
                    Some("ACCEPTED") => acc += 1,
                    Some("DECLINED") => dec += 1,
                    Some("TENTATIVE") => ten += 1,
                    _ => pending.push(clean(attendee, 200)),
                }
            }
            let days_until =
                (e.start.epoch_seconds_as_utc() - from.epoch_seconds_as_utc()) / 86_400;
            RsvpRow {
                event_id: e.id.clone(),
                title: clean(&e.title, 160),
                start: e.start.iso(),
                accepted: acc,
                declined: dec,
                tentative: ten,
                stale: !pending.is_empty() && days_until <= 3,
                pending,
                days_until,
            }
        })
        .collect();
    rows.sort_by(|a, b| b.stale.cmp(&a.stale).then(a.days_until.cmp(&b.days_until)));
    rows.truncate(MAX_RSVP_ROWS);
    rows
}

// ------------------------------------------------------------ conflict alternatives

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlternativeSlot {
    pub start: DateTime,
    pub end: DateTime,
    pub shift_minutes: i64,
}

impl AlternativeSlot {
    pub fn summary(&self) -> String {
        format!(
            "{} - {} (shift {:+} min)",
            self.start.iso(),
            self.end.time.hhmm(),
            self.shift_minutes
        )
    }
}

/// Free slots of `duration_minutes` near `desired` (same day
/// work hours first, then following days), nearest shift
/// first, on 15-minute boundaries. Suggestions only.
pub fn conflict_alternatives(
    store: &CalendarStore,
    desired: DateTime,
    duration_minutes: i64,
    work_start_hour: u32,
    work_end_hour: u32,
    search_days: i64,
) -> Vec<AlternativeSlot> {
    let duration = duration_minutes.clamp(15, 480);
    let spans = busy_spans(
        store,
        DateTime::midnight(desired.date),
        DateTime::midnight(desired.date).add_days(search_days.clamp(1, 14)),
    );
    let mut out = Vec::new();
    for d in 0..search_days.clamp(1, 14) {
        let day = DateTime::midnight(desired.date).add_days(d);
        if matches!(day.date.weekday(), Weekday::Sat | Weekday::Sun) {
            continue;
        }
        let work_s = day.epoch_seconds_as_utc() + work_start_hour as i64 * 3600;
        let work_e = day.epoch_seconds_as_utc() + work_end_hour as i64 * 3600;
        let mut t = work_s;
        while t + duration * 60 <= work_e {
            let end = t + duration * 60;
            let clash = spans.iter().any(|(s, e, _)| *s < end && *e > t);
            if !clash {
                out.push(AlternativeSlot {
                    start: DateTime::from_epoch_seconds_utc(t),
                    end: DateTime::from_epoch_seconds_utc(end),
                    shift_minutes: (t - desired.epoch_seconds_as_utc()) / 60,
                });
            }
            t += 900;
        }
    }
    out.sort_by_key(|a| a.shift_minutes.abs());
    out.truncate(MAX_ALTERNATIVES);
    out
}

// ------------------------------------------------------------ series health

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeriesRow {
    pub uid: String,
    pub title: String,
    pub frequency: String,
    pub exceptions: usize,
    pub overrides: usize,
    pub orphan_overrides: usize,
    pub verdict: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeriesHealth {
    pub series: usize,
    pub orphan_overrides: usize,
    pub ending_soon: usize,
    pub rows: Vec<SeriesRow>,
}

impl SeriesHealth {
    pub fn summary(&self) -> String {
        format!(
            "{} recurring series, {} orphan override(s), {} ending within 30 days",
            self.series, self.orphan_overrides, self.ending_soon
        )
    }
}

fn freq_name(f: Frequency) -> &'static str {
    match f {
        Frequency::Secondly => "secondly",
        Frequency::Minutely => "minutely",
        Frequency::Hourly => "hourly",
        Frequency::Daily => "daily",
        Frequency::Weekly => "weekly",
        Frequency::Monthly => "monthly",
        Frequency::Yearly => "yearly",
    }
}

/// Structural health of recurring series: orphan overrides
/// (RECURRENCE-ID component with no master), exception load,
/// and series whose UNTIL falls within 30 days of `from`.
pub fn series_health(store: &CalendarStore, from: DateTime) -> SeriesHealth {
    let mut masters: BTreeMap<String, &crate::model::Event> = BTreeMap::new();
    let mut override_counts: BTreeMap<String, usize> = BTreeMap::new();
    for e in &store.events {
        if e.recurrence_id.is_some() {
            *override_counts.entry(e.uid().to_string()).or_default() += 1;
        } else if e.recurrence.is_some() {
            masters.insert(e.uid().to_string(), e);
        }
    }
    let mut health = SeriesHealth {
        series: masters.len(),
        ..Default::default()
    };
    for (uid, count) in &override_counts {
        if !masters.contains_key(uid) {
            health.orphan_overrides += count;
            health.rows.push(SeriesRow {
                uid: uid.clone(),
                title: "(no master)".into(),
                frequency: "-".into(),
                exceptions: 0,
                overrides: *count,
                orphan_overrides: *count,
                verdict: "orphan",
                detail: "override component(s) with no series master; they may not display or sync correctly".into(),
            });
        }
    }
    for (uid, master) in &masters {
        let rule = master.recurrence.as_ref().unwrap();
        let exceptions = master.exdates.len();
        let overrides = override_counts.get(uid).copied().unwrap_or(0);
        let (verdict, detail) = match rule.until {
            Some(until) if until >= from && until < from.add_days(30) => {
                health.ending_soon += 1;
                (
                    "ending-soon",
                    format!("series ends {}; extend it if it should continue", until.date.iso()),
                )
            }
            _ if exceptions + overrides >= 10 => (
                "exception-heavy",
                format!("{exceptions} EXDATE(s) + {overrides} override(s); consider splitting the series"),
            ),
            _ => ("ok", String::new()),
        };
        health.rows.push(SeriesRow {
            uid: uid.clone(),
            title: clean(&master.title, 160),
            frequency: freq_name(rule.freq).into(),
            exceptions,
            overrides,
            orphan_overrides: 0,
            verdict,
            detail,
        });
    }
    health.rows.sort_by(|a, b| {
        (a.verdict == "ok")
            .cmp(&(b.verdict == "ok"))
            .then(a.title.cmp(&b.title))
    });
    health
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::Date;
    use crate::model::{Calendar, Event, RecurrenceRule};

    fn store_with(events: Vec<Event>) -> CalendarStore {
        let mut store = CalendarStore::new();
        store
            .calendars
            .push(Calendar::new("cal", "Work", "#3366cc"));
        store.events = events;
        store
    }

    fn at(day: u32, h: u32, m: u32) -> DateTime {
        DateTime::at(Date::new(2026, 12, day).unwrap(), h, m)
    }

    #[test]
    fn load_counts_union_b2b_and_gaps() {
        // 2026-12-21 is a Monday.
        let store = store_with(vec![
            Event::new("a", "cal", "Standup", at(21, 9, 0), at(21, 9, 30)),
            Event::new("b", "cal", "Review", at(21, 9, 30), at(21, 10, 30)),
            Event::new("c", "cal", "Overlap", at(21, 10, 0), at(21, 11, 0)),
            Event::new("d", "cal", "Free block", at(21, 13, 0), at(21, 14, 0)),
        ]);
        let mut store = store;
        store.events[3].busy = false;
        let load = meeting_load(&store, at(21, 0, 0), 1, 9, 17);
        assert_eq!(load.total_meetings, 3);
        assert_eq!(load.total_minutes, 120); // 9:00-11:00 union
        assert_eq!(load.back_to_back, 1);
        assert_eq!(load.days[0].longest_gap_minutes, 360); // 11:00-17:00
        assert!(load.work_share > 0.24 && load.work_share < 0.26);
    }

    #[test]
    fn focus_blocks_and_booking_recheck() {
        let mut store = store_with(vec![Event::new(
            "a",
            "cal",
            "Standup",
            at(21, 9, 0),
            at(21, 10, 0),
        )]);
        let blocks = focus_blocks(&store, at(21, 0, 0), 1, 120, 9, 17, false);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].minutes, 420);
        let id = book_focus_block(&mut store, "cal", blocks[0].start, 120, "").unwrap();
        assert!(store
            .events
            .iter()
            .any(|e| e.id == id && e.title == "Focus time"));
        // Same slot now clashes.
        assert!(book_focus_block(&mut store, "cal", blocks[0].start, 120, "").is_err());
        assert!(book_focus_block(&mut store, "nope", at(22, 9, 0), 60, "").is_err());
    }

    #[test]
    fn rsvp_pending_and_stale() {
        let mut e = Event::new("a", "cal", "Planning", at(22, 10, 0), at(22, 11, 0));
        e.attendees = vec!["a@x.com".into(), "b@x.com".into(), "c@x.com".into()];
        e.attendee_partstats = vec![
            ("a@x.com".into(), "ACCEPTED".into()),
            ("b@x.com".into(), "DECLINED".into()),
        ];
        let store = store_with(vec![e]);
        let rows = rsvp_tracker(&store, at(21, 9, 0), 14);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].accepted, 1);
        assert_eq!(rows[0].pending, vec!["c@x.com".to_string()]);
        assert!(rows[0].stale);
    }

    #[test]
    fn alternatives_avoid_busy_and_sort_by_shift() {
        let store = store_with(vec![Event::new(
            "a",
            "cal",
            "Busy",
            at(21, 10, 0),
            at(21, 11, 0),
        )]);
        let alts = conflict_alternatives(&store, at(21, 10, 0), 60, 9, 17, 1);
        assert!(!alts.is_empty());
        assert!(alts
            .iter()
            .all(|a| a.end <= at(21, 10, 0) || a.start >= at(21, 11, 0)));
        assert_eq!(alts[0].shift_minutes.abs(), 60);
    }

    #[test]
    fn series_health_orphans_and_ending() {
        let mut master = Event::new("s1", "cal", "Weekly", at(21, 9, 0), at(21, 9, 30));
        let mut rule = RecurrenceRule::new(Frequency::Weekly);
        rule.until = Some(at(28, 9, 0));
        master.recurrence = Some(rule);
        let mut orphan = Event::new("o1", "cal", "Ghost", at(21, 12, 0), at(21, 12, 30));
        orphan.uid = "ghost-uid".into();
        orphan.recurrence_id = Some(at(21, 12, 0));
        let store = store_with(vec![master, orphan]);
        let health = series_health(&store, at(21, 0, 0));
        assert_eq!(health.series, 1);
        assert_eq!(health.orphan_overrides, 1);
        assert_eq!(health.ending_soon, 1);
        assert_eq!(health.rows[0].verdict, "orphan");
    }
}
