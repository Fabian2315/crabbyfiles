//! Calendar Leap-29: conflict detection + reschedule
//! suggestions for a *proposed* event (the editor's unsaved
//! interval), per calendar and per attendee.
//!
//! The Leap-11 planner audits stored occurrences; the editor
//! needs the same honesty before saving: which stored events
//! (busy/TRANSP, all-day, tentative) overlap the proposed
//! slot, which attendees are busy then (from supplied
//! free-busy spans), and the next free working-hours slots of
//! the same duration, ranked. Assess/plan only: applying a
//! suggestion edits the form, never the store directly, and
//! nothing is sent to attendees.

use crate::conflict_planner::{
    planner_events_from_store, suggest_resolutions, ConflictPlannerConfig, PlannerEvent,
};
use crate::datetime::DateTime;
use crate::model::{CalendarStore, EventStatus};

/// Most suggestions returned.
pub const MAX_CONFLICT_SUGGESTIONS: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposedEvent {
    /// Editing event id to exclude from conflicts (its own
    /// stored occurrence is not a conflict with itself).
    pub exclude_event_id: Option<String>,
    pub calendar_id: String,
    pub title: String,
    pub start: DateTime,
    pub end: DateTime,
    pub all_day: bool,
    /// TRANSP: false = transparent (free), never conflicts.
    pub busy: bool,
    pub attendees: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictHit {
    pub event_id: String,
    pub calendar_id: String,
    pub title: String,
    pub start: DateTime,
    pub end: DateTime,
    pub overlap_minutes: i64,
    pub all_day: bool,
    pub tentative: bool,
    /// Attendees shared with the proposed event.
    pub shared_attendees: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotSuggestion {
    pub start: DateTime,
    pub end: DateTime,
    pub displacement_minutes: i64,
    pub same_day: bool,
    pub rationale: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConflictAssessment {
    pub conflicts: Vec<ConflictHit>,
    /// Attendees busy during the proposed slot per supplied
    /// free-busy spans: (attendee, busy start, busy end).
    pub attendee_busy: Vec<(String, DateTime, DateTime)>,
    pub suggestions: Vec<SlotSuggestion>,
    /// Honest note when no suggestion exists.
    pub note: String,
}

impl ConflictAssessment {
    pub fn has_conflicts(&self) -> bool {
        !self.conflicts.is_empty() || !self.attendee_busy.is_empty()
    }
    pub fn banner(&self) -> String {
        if !self.has_conflicts() {
            return "No conflicts at this time.".into();
        }
        let mut parts = Vec::new();
        if !self.conflicts.is_empty() {
            parts.push(format!(
                "overlaps {} event(s): {}",
                self.conflicts.len(),
                self.conflicts
                    .iter()
                    .take(3)
                    .map(|c| c.title.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.attendee_busy.is_empty() {
            parts.push(format!(
                "{} attendee(s) busy then",
                self.attendee_busy.len()
            ));
        }
        format!("Conflict: {}", parts.join("; "))
    }
}

fn overlap_minutes(a_start: DateTime, a_end: DateTime, b_start: DateTime, b_end: DateTime) -> i64 {
    let s = a_start.max(b_start);
    let e = a_end.min(b_end);
    if e > s {
        s.seconds_until(e) / 60
    } else {
        0
    }
}

/// Assess a proposed interval against the store plus optional
/// attendee free-busy spans `(attendee, start, end)`.
/// Transparent (TRANSPARENT) stored events and cancelled
/// events never conflict; all-day events conflict only with
/// all-day proposals on overlapping days (a timed event inside
/// an all-day block is normal). A transparent proposal never
/// conflicts.
pub fn assess_proposed(
    store: &CalendarStore,
    proposed: &ProposedEvent,
    attendee_freebusy: &[(String, DateTime, DateTime)],
    config: &ConflictPlannerConfig,
) -> ConflictAssessment {
    let mut assessment = ConflictAssessment::default();
    if !proposed.busy || proposed.end <= proposed.start {
        assessment.note = if proposed.busy {
            "invalid interval".into()
        } else {
            "transparent (free) events do not conflict".into()
        };
        return assessment;
    }
    // Window: proposed day span plus the suggestion search.
    let from = DateTime::midnight(proposed.start.date).add_days(-1);
    let to = proposed.end.add_days(i64::from(config.search_days) + 2);
    let planner_events = planner_events_from_store(store, from, to);

    for occ in &planner_events {
        if Some(occ.event_id.as_str()) == proposed.exclude_event_id.as_deref() {
            continue;
        }
        if !occ.busy || occ.status == EventStatus::Cancelled {
            continue;
        }
        if occ.all_day != proposed.all_day {
            continue;
        }
        let overlap = overlap_minutes(proposed.start, proposed.end, occ.start, occ.end);
        if overlap <= 0 {
            continue;
        }
        let shared_attendees: Vec<String> = store
            .events
            .iter()
            .find(|e| e.id == occ.event_id)
            .map(|e| {
                e.attendees
                    .iter()
                    .filter(|a| proposed.attendees.iter().any(|p| p.eq_ignore_ascii_case(a)))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        assessment.conflicts.push(ConflictHit {
            event_id: occ.event_id.clone(),
            calendar_id: occ.calendar_id.clone(),
            title: occ.title.clone(),
            start: occ.start,
            end: occ.end,
            overlap_minutes: overlap,
            all_day: occ.all_day,
            tentative: occ.status == EventStatus::Tentative,
            shared_attendees,
        });
    }
    assessment
        .conflicts
        .sort_by_key(|c| (c.start, c.title.clone()));

    for (attendee, start, end) in attendee_freebusy {
        if proposed
            .attendees
            .iter()
            .any(|a| a.eq_ignore_ascii_case(attendee))
            && overlap_minutes(proposed.start, proposed.end, *start, *end) > 0
        {
            assessment
                .attendee_busy
                .push((attendee.clone(), *start, *end));
        }
    }

    if assessment.has_conflicts() && !proposed.all_day {
        assessment.suggestions =
            suggest_slots(&planner_events, proposed, attendee_freebusy, config);
        if assessment.suggestions.is_empty() {
            assessment.note = format!(
                "no free working-hours slot of this duration in the next {} day(s)",
                config.search_days
            );
        }
    }
    assessment
}

/// Next free slots via the Leap-11 resolution engine: inject
/// the proposal as a movable planner event, ask for ranked
/// moves, then drop any slot where an attendee is busy.
fn suggest_slots(
    planner_events: &[PlannerEvent],
    proposed: &ProposedEvent,
    attendee_freebusy: &[(String, DateTime, DateTime)],
    config: &ConflictPlannerConfig,
) -> Vec<SlotSuggestion> {
    let mut events: Vec<PlannerEvent> = planner_events
        .iter()
        .filter(|e| Some(e.event_id.as_str()) != proposed.exclude_event_id.as_deref())
        .cloned()
        .collect();
    events.push(PlannerEvent {
        event_id: "__proposed__".into(),
        calendar_id: proposed.calendar_id.clone(),
        title: proposed.title.clone(),
        start: proposed.start,
        end: proposed.end,
        all_day: false,
        busy: true,
        status: EventStatus::Confirmed,
        movable: true,
    });
    // Attendee busy spans block slots too: inject as pinned
    // busy events so the engine routes around them.
    for (i, (attendee, start, end)) in attendee_freebusy.iter().enumerate() {
        if proposed
            .attendees
            .iter()
            .any(|a| a.eq_ignore_ascii_case(attendee))
        {
            events.push(PlannerEvent {
                event_id: format!("__attendee_busy_{i}__"),
                calendar_id: String::new(),
                title: format!("{attendee} busy"),
                start: *start,
                end: *end,
                all_day: false,
                busy: true,
                status: EventStatus::Confirmed,
                movable: false,
            });
        }
    }
    let mut cfg = config.clone();
    cfg.max_alternatives = MAX_CONFLICT_SUGGESTIONS;
    cfg.include_all_day = false;
    let Ok(resolutions) = suggest_resolutions(
        &events,
        "__proposed__",
        proposed.start,
        DateTime::midnight(proposed.start.date),
        &cfg,
    ) else {
        return Vec::new();
    };
    resolutions
        .into_iter()
        .filter(|r| r.kind == crate::conflict_planner::ResolutionKind::Move)
        .take(MAX_CONFLICT_SUGGESTIONS)
        .map(|r| SlotSuggestion {
            start: r.new_start,
            end: r.new_end,
            displacement_minutes: r.displacement_minutes,
            same_day: r.same_day,
            rationale: r.rationale.join("; "),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::Date;
    use crate::model::{Calendar, Event};

    fn dt(day: u32, h: u32, mi: u32) -> DateTime {
        DateTime::at(Date::new(2026, 12, day).unwrap(), h, mi)
    }

    fn store_with(events: Vec<Event>) -> CalendarStore {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("personal", "Personal", "#F06423"));
        store.events = events;
        store
    }

    fn event(id: &str, title: &str, start: DateTime, end: DateTime) -> Event {
        let mut e = Event::new(id, "personal", title, start, end);
        e.uid = id.into();
        e
    }

    fn proposed(start: DateTime, end: DateTime) -> ProposedEvent {
        ProposedEvent {
            exclude_event_id: None,
            calendar_id: "personal".into(),
            title: "New meeting".into(),
            start,
            end,
            all_day: false,
            busy: true,
            attendees: vec!["maya@example.com".into()],
        }
    }

    #[test]
    fn overlap_transparent_and_all_day_rules() {
        // 2026-12-15 is a Tuesday.
        let mut transparent = event("t", "Focus (free)", dt(15, 10, 0), dt(15, 11, 0));
        transparent.busy = false;
        let mut all_day = event("a", "Holiday", dt(15, 0, 0), dt(16, 0, 0));
        all_day.all_day = true;
        let store = store_with(vec![
            event("1", "Standup", dt(15, 9, 30), dt(15, 10, 30)),
            transparent,
            all_day,
        ]);
        let assessment = assess_proposed(
            &store,
            &proposed(dt(15, 10, 0), dt(15, 11, 0)),
            &[],
            &ConflictPlannerConfig::default(),
        );
        assert_eq!(assessment.conflicts.len(), 1);
        assert_eq!(assessment.conflicts[0].title, "Standup");
        assert_eq!(assessment.conflicts[0].overlap_minutes, 30);
        assert!(!assessment.suggestions.is_empty());
        for slot in &assessment.suggestions {
            assert_eq!(slot.start.seconds_until(slot.end), 3600);
        }
        // Transparent proposal never conflicts.
        let mut free = proposed(dt(15, 10, 0), dt(15, 11, 0));
        free.busy = false;
        assert!(
            !assess_proposed(&store, &free, &[], &ConflictPlannerConfig::default()).has_conflicts()
        );
    }

    #[test]
    fn attendee_busy_blocks_and_routes_suggestions() {
        let store = store_with(vec![event("1", "Standup", dt(15, 9, 0), dt(15, 10, 0))]);
        let freebusy = vec![("maya@example.com".to_string(), dt(15, 10, 0), dt(15, 12, 0))];
        let assessment = assess_proposed(
            &store,
            &proposed(dt(15, 9, 30), dt(15, 10, 30)),
            &freebusy,
            &ConflictPlannerConfig::default(),
        );
        assert_eq!(assessment.attendee_busy.len(), 1);
        for slot in &assessment.suggestions {
            assert!(
                overlap_minutes(slot.start, slot.end, dt(15, 10, 0), dt(15, 12, 0)) == 0,
                "slot {slot:?} overlaps attendee busy"
            );
        }
    }

    #[test]
    fn no_conflict_no_suggestions() {
        let store = store_with(vec![event("1", "Standup", dt(15, 9, 0), dt(15, 9, 30))]);
        let assessment = assess_proposed(
            &store,
            &proposed(dt(15, 11, 0), dt(15, 12, 0)),
            &[],
            &ConflictPlannerConfig::default(),
        );
        assert!(!assessment.has_conflicts());
        assert!(assessment.suggestions.is_empty());
    }
}
