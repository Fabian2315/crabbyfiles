//! Semantic agent API: a UI-free facade over calendars and
//! events for agents and automation, following the suite
//! pattern (crabby-clock / crabby-clipboard): explicit
//! permissions, confirmation for state-changing control
//! actions, and an audit entry for every control attempt and
//! every sensitive read, allowed or refused.
//!
//! Privacy: titles, times and locations are the scheduling
//! surface an agent needs; descriptions and attendee addresses
//! are the sensitive surface. They are withheld from summaries
//! and search results unless the caller holds the separate
//! `can_read_details` permission, and reading them (including
//! a whole-calendar ICS export) is always audited.
//!
//! Deletion: the calendar has no trash, so deleting an event
//! series is destructive and always requires explicit
//! confirmation, even when the host disabled confirmation for
//! ordinary control actions; the audit entry records enough of
//! the series (title, calendar, start/end, recurrence) to
//! recreate it by hand. There is no bulk delete and no
//! calendar deletion. `import_ics` is additive and bounded
//! (in-band ICS text, capped size/events, existing ids are
//! skipped never overwritten, always confirms) — it is not
//! bulk state replacement and never touches the filesystem.
//! Creating an event never overwrites an existing one: ids are
//! allocated here and collisions are refused, unlike the raw
//! store insert-or-replace. `send_invitation` builds the
//! iTIP `METHOD:REQUEST` invitation ICS for an event's
//! attendees and returns it in-band, explicitly `sent: false`
//! — there is no mail transport or organizer identity here,
//! so nothing is ever actually sent by this facade, and
//! attendees cannot be set through this API. `health` is a
//! counts-only read (no titles/descriptions/locations) with
//! honest limits (no hosted sync; CalDAV live-server interop
//! unproven and not exercised here). `create_calendar` is a
//! confirmation-gated mutation with a unique (case-insensitive)
//! name; there is still no calendar deletion, so it cannot be
//! undone through this facade. `upcoming_reminders` reports
//! reminder triggers without titles unless the details grant
//! is held (then the read is audited, like `get_event`).
//! Library facade only, not a network service or
//! MCP endpoint; see README.

use crate::availability::{
    availability_events_from_store_assuming_utc, plan_availability, AvailabilityConfig,
    AvailabilityPlan,
};
use crate::conflict_planner::{
    audit_conflicts, day_loads, planner_events_from_store, suggest_resolutions, ConflictAudit,
    ConflictPlannerConfig, DayLoad, ResolutionSuggestion,
};
use crate::datetime::{Date, DateTime};
use crate::exceptions::OccurrenceEdit;
use crate::ics::{parse_ics, write_ics, write_invitation_ics};
use crate::itip::{
    apply_itip, build_cancel, build_counter, build_publish, build_request, ItipMethod, ItipOutcome,
};
use crate::journal::{search_journal, sorted_journal, JournalEntry, JournalStatus};
use crate::jscalendar::{export_jscalendar_group, import_jscalendar};
use crate::model::{Calendar, CalendarStore, Event, EventStatus, Occurrence};
use crate::presence::{
    audit_focus, day_brief, next_up, ooo_conflicts, DayBrief, FocusAudit, PresenceProfile,
};
use crate::scheduling::{
    AttendeeAvailability, FbType, HoldBook, SchedulingRequest, SlotCandidate, TentativeHold,
};
use crate::series_split::{plan_series_split, split_series, SeriesSplit, SeriesSplitPlan};
use crate::sharing::{write_freebusy, ShareGrant, ShareList, SharePermission};
use crate::tasks::Task;
use crate::transition_planner::{
    plan_transitions, transition_events_from_store, TransitionConfig, TransitionPlan,
};

/// Cap on rows returned by one read.
pub const MAX_RESULTS: usize = 500;
/// Widest occurrence window one read may expand (days), so a
/// single call cannot expand years of recurrence.
pub const MAX_WINDOW_DAYS: i64 = 366;
/// Caps on one `import_ics` call: input size and events added.
pub const MAX_IMPORT_BYTES: usize = 1024 * 1024;
pub const MAX_IMPORT_EVENTS: usize = 500;
/// Longest calendar name `create_calendar` accepts (chars).
pub const MAX_CALENDAR_NAME_CHARS: usize = 100;
/// Colour a calendar gets when `create_calendar` is not given
/// one (`#RRGGBB`, the model's colour format).
pub const DEFAULT_CALENDAR_COLOR_HEX: &str = "#2563EB";
/// Default reminder for a new calendar when the caller does
/// not pick one; matches [`Calendar::new`].
pub const DEFAULT_CALENDAR_REMINDER_MINUTES: i64 = 15;
/// Largest default reminder `create_calendar` accepts (one
/// week before the event start).
pub const MAX_DEFAULT_REMINDER_MINUTES: i64 = 7 * 24 * 60;
/// Rows `upcoming_reminders` returns when no limit is given,
/// and the hard cap on an explicit limit.
pub const DEFAULT_UPCOMING_REMINDERS: usize = 20;
pub const MAX_UPCOMING_REMINDERS: usize = 100;
/// Audit entries retained; older entries are dropped (ring), so
/// a long-lived facade cannot grow without bound. The cap is
/// stated in `health` limits so callers do not treat the audit
/// as a complete history.
pub const MAX_AUDIT_ENTRIES: usize = 1_000;
/// Longest search query accepted (chars).
pub const MAX_SEARCH_QUERY_CHARS: usize = 512;
/// Field caps for agent create/update, so one call cannot store
/// unbounded text that every later export/search must carry.
pub const MAX_EVENT_TITLE_CHARS: usize = 1_000;
pub const MAX_EVENT_LOCATION_CHARS: usize = 1_000;
pub const MAX_EVENT_DESCRIPTION_CHARS: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    /// Calendars, occurrences, event summaries, search.
    pub can_read: bool,
    /// Descriptions and attendee addresses, ICS export.
    /// Separate from `can_read` on purpose; audited.
    pub can_read_details: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
            can_read_details: false,
            can_control: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

/// Event series without description/attendees.
#[derive(Clone, Debug, PartialEq)]
pub struct EventSummary {
    pub id: String,
    pub calendar_id: String,
    pub title: String,
    pub location: String,
    pub start: DateTime,
    pub end: DateTime,
    pub all_day: bool,
    pub recurring: bool,
    pub recurrence: Option<String>,
}

/// A prepared event invitation. `sent` is always `false`:
/// this facade has no transport and no organizer identity, so
/// the ICS is returned for the host/user to send themselves.
#[derive(Clone, Debug, PartialEq)]
pub struct Invitation {
    pub event_id: String,
    pub attendees: Vec<String>,
    pub ics: String,
    pub sent: bool,
    pub warnings: Vec<String>,
}

/// Next occurrence in a [`CalendarHealth`] summary: timing and
/// calendar only, never the title/location/description.
#[derive(Clone, Debug, PartialEq)]
pub struct NextOccurrence {
    pub event_id: String,
    pub calendar_id: String,
    pub start: DateTime,
    pub end: DateTime,
    pub all_day: bool,
    pub is_recurring: bool,
}

/// Counts-only calendar health. No event titles, descriptions,
/// locations, or attendees are ever included; `limits` states
/// what this facade does not do (hosted sync, proven CalDAV
/// interop, notification delivery) so callers do not overclaim.
#[derive(Clone, Debug, PartialEq)]
pub struct CalendarHealth {
    pub calendars: usize,
    pub visible_calendars: usize,
    pub events: usize,
    pub recurring_events: usize,
    pub events_with_reminders: usize,
    /// Earliest non-cancelled occurrence (visible calendars)
    /// overlapping or after the requested instant, searched at
    /// most [`MAX_WINDOW_DAYS`] days ahead.
    pub next_occurrence: Option<NextOccurrence>,
    /// Earliest reminder trigger at/after the requested
    /// instant, searched at most [`MAX_WINDOW_DAYS`] days ahead.
    pub next_reminder_trigger: Option<DateTime>,
    pub limits: Vec<String>,
}

/// One upcoming reminder firing. `title` is `Some` only when
/// the caller holds `can_read_details` (and that read is
/// audited); otherwise titles are withheld. `minutes_before`
/// is `None` for absolute triggers, which fire at `trigger`
/// rather than at an offset from the occurrence.
#[derive(Clone, Debug, PartialEq)]
pub struct UpcomingReminder {
    pub event_id: String,
    pub calendar_id: String,
    pub title: Option<String>,
    pub occurrence_start: DateTime,
    pub trigger: DateTime,
    pub minutes_before: Option<i64>,
    pub absolute: bool,
    /// VALARM action name (`DISPLAY`/`EMAIL`/`AUDIO`).
    pub action: &'static str,
    pub repeat_index: u32,
    pub repeat_count: u32,
}

/// Journal entry summary. `excerpt` is `Some` only with the
/// details grant (audited): journal text is description-class.
#[derive(Clone, Debug, PartialEq)]
pub struct JournalSummary {
    pub uid: String,
    pub calendar_id: String,
    pub summary: String,
    pub status: JournalStatus,
    pub starts: Option<DateTime>,
    pub categories: Vec<String>,
    pub excerpt: Option<String>,
}

/// One document from `preview_availability` (Leap-15):
/// identity, busy type, validation problems, and merged free
/// spans in the requested window. No description text.
#[derive(Clone, Debug, PartialEq)]
pub struct AvailabilitySummary {
    pub uid: String,
    pub summary: String,
    pub busy_type: crate::vavailability::BusyType,
    pub priority: u8,
    pub periods: usize,
    pub problems: Vec<String>,
    pub free_spans: Vec<crate::availability::TimeSpan>,
    pub available_minutes: i64,
}

/// One task from `task_occurrences` (Leap-6): summary fields
/// plus occurrence anchors in the requested window, with
/// EXDATE/RDATE applied. No description text.
#[derive(Clone, Debug, PartialEq)]
pub struct TaskOccurrenceSummary {
    pub uid: String,
    pub summary: String,
    pub status: crate::tasks::TaskStatus,
    pub due: Option<DateTime>,
    pub recurring: bool,
    pub occurrences: Vec<DateTime>,
}

/// One task from `task_dependencies` (Leap-7): relation
/// summary with blocked-by uids and ready flag. No
/// description text.
#[derive(Clone, Debug, PartialEq)]
pub struct TaskDependencySummary {
    pub uid: String,
    pub summary: String,
    pub status: crate::tasks::TaskStatus,
    pub depends_on: Vec<String>,
    pub blocked_by: Vec<String>,
    pub ready: bool,
}

/// One VFREEBUSY component from `parse_freebusy` (Leap-9):
/// owner, range, and period counts by FBTYPE. No period-level
/// detail beyond counts.
#[derive(Clone, Debug, PartialEq)]
pub struct FreeBusySummary {
    pub method: Option<String>,
    pub owner: Option<String>,
    pub range_start: Option<DateTime>,
    pub range_end: Option<DateTime>,
    pub busy_periods: usize,
    pub tentative_periods: usize,
    pub free_periods: usize,
}

pub struct AgentApi {
    pub store: CalendarStore,
    /// Tentative scheduling holds (Leap-9). Persisted via
    /// `StoreMeta::holds`: hosts call `load_holds_from_meta`
    /// after opening the store and `save_holds_to_meta`
    /// before writing it.
    pub holds: HoldBook,
    /// Journal entries (VJOURNAL) held by the host; the event
    /// store does not carry them yet, so the facade owns the
    /// list explicitly rather than pretending they are events.
    pub journal: Vec<JournalEntry>,
    /// Leap-26 VTODO tasks held by the host (the GUI
    /// persists them in store meta as ICS; this facade owns
    /// the list explicitly, like `journal`).
    pub tasks: Vec<Task>,
    /// Presence profile (working location, out-of-office,
    /// focus windows) held by the host; the store file does
    /// not persist it yet, so the facade owns it explicitly.
    pub presence: PresenceProfile,
    /// Leap-25 sharing/delegation grants held by the host
    /// (the GUI persists them in store meta; this facade
    /// owns the list explicitly, like `holds`). Local
    /// grants only - no server ACL is claimed or changed.
    pub shares: ShareList,
    /// Leap-28 WebCal feed subscriptions held by the host
    /// (the GUI persists them in store meta; this facade owns
    /// the list explicitly, like `shares`). Fetching stays in
    /// the GUI/transport layer; the facade manages records.
    pub webcal_subscriptions: Vec<crate::webcal::WebCalSubscription>,
    /// Leap-30 scheduling polls held by host (GUI persists in meta JSON).
    pub polls: Vec<crate::leap30::SchedulingPoll>,
    /// Leap-30 event templates held by host (GUI persists in meta JSON).
    pub templates: Vec<crate::leap30::EventTemplate>,
    /// Leap-31 category book + calendar sets held by host.
    pub category_book: crate::leap31::CategoryBook,
    /// Leap-31 per-calendar working hours held by host.
    pub working_hours: crate::leap31::WorkingHoursBook,
    /// Leap-32 resource directory + bookings held by host.
    pub resources: crate::leap32::ResourceBook,
    /// Leap-32 invitee/delegation book held by host.
    pub sharing_book: crate::leap32::SharingBook,
    /// Leap-33 attachments/filters/travel/escalations held by host.
    pub leap33_state: crate::leap33::Leap33State,
    pub permissions: AgentPermissions,
    next_id: u64,
    audit: Vec<AuditEntry>,
}

impl AgentApi {
    pub fn new(store: CalendarStore, permissions: AgentPermissions) -> Self {
        Self {
            store,
            holds: HoldBook::new(),
            journal: Vec::new(),
            tasks: Vec::new(),
            presence: PresenceProfile::default(),
            shares: ShareList::new(),
            webcal_subscriptions: Vec::new(),
            polls: Vec::new(),
            templates: Vec::new(),
            category_book: crate::leap31::CategoryBook::builtins(),
            working_hours: crate::leap31::WorkingHoursBook::default(),
            resources: crate::leap32::ResourceBook::demo(),
            sharing_book: crate::leap32::SharingBook::default(),
            leap33_state: crate::leap33::Leap33State::default(),
            permissions,
            next_id: 1,
            audit: Vec::new(),
        }
    }

    /// Adopt the persisted hold book from store metadata.
    pub fn load_holds_from_meta(&mut self, meta: &crate::persist::StoreMeta) {
        self.holds = meta.holds.clone();
    }
    /// Write the current hold book back into store metadata
    /// for the next save.
    pub fn save_holds_to_meta(&self, meta: &mut crate::persist::StoreMeta) {
        meta.holds = self.holds.clone();
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            let excess = self.audit.len() + 1 - MAX_AUDIT_ENTRIES;
            self.audit.drain(..excess);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
    }

    fn read_gate(&self) -> Result<(), String> {
        if self.permissions.can_read {
            Ok(())
        } else {
            Err("permission denied: agent may not read the calendar".into())
        }
    }

    fn summary(e: &Event) -> EventSummary {
        EventSummary {
            id: e.id.clone(),
            calendar_id: e.calendar_id.clone(),
            title: e.title.clone(),
            location: e.location.clone(),
            start: e.start,
            end: e.end,
            all_day: e.all_day,
            recurring: e.recurrence.is_some(),
            recurrence: e.recurrence.as_ref().map(|r| r.describe()),
        }
    }

    pub fn list_calendars(&self) -> Result<Vec<Calendar>, String> {
        self.read_gate()?;
        Ok(self.store.calendars.clone())
    }

    /// Counts-only health summary as of `from`: calendar/event
    /// counts, the next occurrence and next reminder trigger
    /// within [`MAX_WINDOW_DAYS`] days, and honest limits. No
    /// titles, descriptions, locations, or attendees leak, so
    /// this needs only `can_read` and is not audited (like
    /// `list_calendars`).
    pub fn health(&self, from: DateTime) -> Result<CalendarHealth, String> {
        self.read_gate()?;
        let horizon = from.add_days(MAX_WINDOW_DAYS);
        let next_occurrence = self
            .store
            .occurrences_between(from, horizon)
            .into_iter()
            .find(|o| o.status != EventStatus::Cancelled && o.end > from)
            .map(|o| NextOccurrence {
                event_id: o.event_id,
                calendar_id: o.calendar_id,
                start: o.start,
                end: o.end,
                all_day: o.all_day,
                is_recurring: o.is_recurring,
            });
        let next_reminder_trigger = self
            .store
            .reminders_between(from, horizon)
            .first()
            .map(|r| r.trigger);
        Ok(CalendarHealth {
            calendars: self.store.calendars.len(),
            visible_calendars: self.store.calendars.iter().filter(|c| c.visible).count(),
            events: self.store.events.len(),
            recurring_events: self
                .store
                .events
                .iter()
                .filter(|e| e.recurrence.is_some())
                .count(),
            events_with_reminders: self
                .store
                .events
                .iter()
                .filter(|e| !e.reminders.is_empty())
                .count(),
            next_occurrence,
            next_reminder_trigger,
            limits: vec![
                "local store only: no hosted sync; this facade syncs nothing to any server"
                    .into(),
                "CalDAV interop is unproven: no live CalDAV server has been verified, and this facade does not exercise CalDAV"
                    .into(),
                format!(
                    "next occurrence/reminder searched at most {MAX_WINDOW_DAYS} days ahead; anything later is not reported"
                ),
                "counts and timing only: no event titles, descriptions, locations, or attendees"
                    .into(),
                "reminder delivery is host-side: this facade reports triggers, it does not fire notifications"
                    .into(),
                "no calendar deletion verb: a created calendar cannot be removed through this facade"
                    .into(),
                format!(
                    "recurrence expansion is capped at {} occurrence starts per event per query; denser rules report their chronologically first starts",
                    crate::model::MAX_OCCURRENCES_PER_EVENT_QUERY
                ),
                format!(
                    "audit log retains only the most recent {MAX_AUDIT_ENTRIES} entries; it is not a complete history"
                ),
            ],
        })
    }

    /// Reminder firings at/after `from`, earliest trigger first,
    /// searched at most [`MAX_WINDOW_DAYS`] days ahead and
    /// capped at [`MAX_UPCOMING_REMINDERS`] rows (`limit`
    /// defaults to [`DEFAULT_UPCOMING_REMINDERS`]; repeat
    /// firings are separate rows). Titles are withheld unless
    /// the caller holds `can_read_details`, in which case the
    /// read is audited like [`Self::get_event`].
    pub fn upcoming_reminders(
        &mut self,
        from: DateTime,
        limit: Option<usize>,
        now: i64,
    ) -> Result<Vec<UpcomingReminder>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "upcoming_reminders",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calendar".into());
        }
        let cap = limit
            .unwrap_or(DEFAULT_UPCOMING_REMINDERS)
            .min(MAX_UPCOMING_REMINDERS);
        let details = self.permissions.can_read_details;
        let mut due = self
            .store
            .reminders_between(from, from.add_days(MAX_WINDOW_DAYS));
        // reminders_between already sorts by trigger; keep the
        // ordering guarantee explicit before capping.
        due.sort_by(|a, b| {
            a.trigger
                .cmp(&b.trigger)
                .then_with(|| a.event_id.cmp(&b.event_id))
                .then_with(|| a.occurrence_start.cmp(&b.occurrence_start))
                .then_with(|| a.repeat_index.cmp(&b.repeat_index))
        });
        due.truncate(cap);
        let out: Vec<UpcomingReminder> = due
            .into_iter()
            .map(|r| UpcomingReminder {
                calendar_id: self
                    .store
                    .event(&r.event_id)
                    .map(|e| e.calendar_id.clone())
                    .unwrap_or_default(),
                title: if details { Some(r.title) } else { None },
                event_id: r.event_id,
                occurrence_start: r.occurrence_start,
                trigger: r.trigger,
                minutes_before: if r.absolute {
                    None
                } else {
                    Some(r.minutes_before)
                },
                absolute: r.absolute,
                action: r.action.ics_name(),
                repeat_index: r.repeat_index,
                repeat_count: r.repeat_count,
            })
            .collect();
        if details {
            self.log(
                now,
                "upcoming_reminders",
                format!(
                    "title-inclusive reminder read: {} firings returned",
                    out.len()
                ),
                true,
                "read-only",
            );
        }
        Ok(out)
    }

    /// Occurrences overlapping `[start, end)`. The window is
    /// capped so recurrence expansion stays bounded.
    pub fn occurrences_between(
        &self,
        start: DateTime,
        end: DateTime,
    ) -> Result<Vec<Occurrence>, String> {
        self.read_gate()?;
        if end < start {
            return Err("end is before start".into());
        }
        if start.seconds_until(end) > MAX_WINDOW_DAYS * 86_400 {
            return Err(format!(
                "window wider than {MAX_WINDOW_DAYS} days; query in slices"
            ));
        }
        let mut out = self.store.occurrences_between(start, end);
        out.truncate(MAX_RESULTS);
        Ok(out)
    }

    /// Merged busy intervals in `[start, end)` (visible
    /// calendars, TRANSPARENT/cancelled excluded). Read-only,
    /// same window cap as occurrences; titles are not exposed.
    pub fn free_busy(
        &self,
        start: DateTime,
        end: DateTime,
    ) -> Result<Vec<(DateTime, DateTime)>, String> {
        self.read_gate()?;
        if end < start {
            return Err("end is before start".into());
        }
        if start.seconds_until(end) > MAX_WINDOW_DAYS * 86_400 {
            return Err(format!(
                "window wider than {MAX_WINDOW_DAYS} days; query in slices"
            ));
        }
        let mut out = self.store.free_busy(start, end);
        out.truncate(MAX_RESULTS);
        Ok(out)
    }

    /// Search event series by title/location/calendar name.
    /// Descriptions are matched only with `can_read_details`
    /// (and then the search is audited), so search cannot be
    /// used as an oracle for description contents.
    pub fn search_events(
        &mut self,
        query: &str,
        from: DateTime,
        now: i64,
    ) -> Result<Vec<EventSummary>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "search_events",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calendar".into());
        }
        if query.chars().count() > MAX_SEARCH_QUERY_CHARS {
            self.log(
                now,
                "search_events",
                "refused: query too long".into(),
                false,
                "no state changed",
            );
            return Err(format!(
                "search query too long (max {MAX_SEARCH_QUERY_CHARS} characters)"
            ));
        }
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return Ok(Vec::new());
        }
        let details = self.permissions.can_read_details;
        let mut hits: Vec<&Event> = self
            .store
            .events
            .iter()
            .filter(|e| {
                e.title.to_lowercase().contains(&q)
                    || e.location.to_lowercase().contains(&q)
                    || (details && e.description.to_lowercase().contains(&q))
                    || self
                        .store
                        .calendar(&e.calendar_id)
                        .is_some_and(|c| c.name.to_lowercase().contains(&q))
            })
            .collect();
        hits.sort_by(|a, b| {
            let ka = a.next_occurrence(from).map(|o| o.start);
            let kb = b.next_occurrence(from).map(|o| o.start);
            (ka.is_none(), ka)
                .cmp(&(kb.is_none(), kb))
                .then_with(|| a.title.cmp(&b.title))
        });
        hits.truncate(MAX_RESULTS);
        let out: Vec<EventSummary> = hits.iter().map(|e| Self::summary(e)).collect();
        if details {
            self.log(
                now,
                "search_events",
                format!(
                    "description-inclusive search {query:?}: {} events returned",
                    out.len()
                ),
                true,
                "read-only",
            );
        }
        Ok(out)
    }

    /// Full event including description and attendees.
    /// Sensitive: needs `can_read_details`, audited either way.
    pub fn get_event(&mut self, id: &str, now: i64) -> Result<Event, String> {
        if !self.permissions.can_read_details {
            self.log(
                now,
                "get_event",
                format!("refused details read of {id}: no details permission"),
                false,
                "no state changed",
            );
            return Err(
                "permission denied: agent may not read event descriptions/attendees".into(),
            );
        }
        match self.store.event(id) {
            Some(e) => {
                let event = e.clone();
                self.log(
                    now,
                    "get_event",
                    format!("read details of {id} {:?}", event.title),
                    true,
                    "read-only",
                );
                Ok(event)
            }
            None => {
                self.log(
                    now,
                    "get_event",
                    format!("no event {id}"),
                    false,
                    "no state changed",
                );
                Err(format!("no event with id {id}"))
            }
        }
    }

    /// Whole-calendar ICS export is a bulk details read: same
    /// gate and audit as [`Self::get_event`].
    pub fn export_ics(
        &mut self,
        calendar_id: &str,
        dtstamp_utc: DateTime,
        now: i64,
    ) -> Result<String, String> {
        if !self.permissions.can_read_details {
            self.log(
                now,
                "export_ics",
                format!("refused export of {calendar_id}: no details permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not export calendar details".into());
        }
        let Some(calendar) = self.store.calendar(calendar_id).cloned() else {
            self.log(
                now,
                "export_ics",
                format!("no calendar {calendar_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no calendar with id {calendar_id}"));
        };
        let events: Vec<Event> = self
            .store
            .events
            .iter()
            .filter(|e| e.calendar_id == calendar_id)
            .cloned()
            .collect();
        let ics = write_ics(&calendar, &events, dtstamp_utc);
        self.log(
            now,
            "export_ics",
            format!("exported calendar {calendar_id}: {} events", events.len()),
            true,
            "read-only",
        );
        Ok(ics)
    }

    /// Whole-calendar JSCalendar (RFC 8984) Group export:
    /// same bulk-details gate and audit as
    /// [`Self::export_ics`].
    pub fn export_jscalendar(&mut self, calendar_id: &str, now: i64) -> Result<String, String> {
        if !self.permissions.can_read_details {
            self.log(
                now,
                "export_jscalendar",
                format!("refused export of {calendar_id}: no details permission"),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not export calendar details".into());
        }
        let Some(calendar) = self.store.calendar(calendar_id).cloned() else {
            self.log(
                now,
                "export_jscalendar",
                format!("no calendar {calendar_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no calendar with id {calendar_id}"));
        };
        let events: Vec<Event> = self
            .store
            .events
            .iter()
            .filter(|e| e.calendar_id == calendar_id)
            .cloned()
            .collect();
        let json = export_jscalendar_group(&events, &calendar.name);
        self.log(
            now,
            "export_jscalendar",
            format!(
                "exported calendar {calendar_id} as JSCalendar: {} events",
                events.len()
            ),
            true,
            "read-only",
        );
        Ok(json)
    }

    /// Prepare an invitation for one event: builds the iTIP
    /// `METHOD:REQUEST` ICS with the event's attendees and
    /// returns it in-band with `sent: false`. Nothing is sent
    /// (no transport, no organizer identity in this facade);
    /// the host/user sends it themselves. Needs both the
    /// details grant (attendee addresses) and control, and
    /// always confirms. Audit carries the event id and
    /// attendee count, never addresses.
    pub fn send_invitation(
        &mut self,
        id: &str,
        dtstamp_utc: DateTime,
        confirmed: bool,
        now: i64,
    ) -> Result<Invitation, String> {
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "send_invitation", detail, false, "no state changed");
            err
        };
        if !self.permissions.can_read_details {
            return Err(refuse(
                self,
                format!("refused invitation for {id}: no details permission"),
                "permission denied: agent may not read attendee addresses".into(),
            ));
        }
        if !self.permissions.can_control {
            return Err(refuse(
                self,
                format!("refused invitation for {id}: read-only"),
                "permission denied: agent has read-only access".into(),
            ));
        }
        if !confirmed {
            return Err(refuse(
                self,
                format!("refused invitation for {id}: confirmation required"),
                "confirmation required for this action".into(),
            ));
        }
        let Some(event) = self.store.event(id).cloned() else {
            return Err(refuse(
                self,
                format!("no event {id}"),
                format!("no event with id {id}"),
            ));
        };
        if event.attendees.is_empty() {
            return Err(refuse(
                self,
                format!("refused invitation for {id}: no attendees"),
                format!("event {id} has no attendees to invite"),
            ));
        }
        let Some(calendar) = self.store.calendar(&event.calendar_id).cloned() else {
            return Err(refuse(
                self,
                format!("no calendar {} for event {id}", event.calendar_id),
                format!("no calendar with id {}", event.calendar_id),
            ));
        };
        let ics = write_invitation_ics(&calendar, &event, dtstamp_utc);
        self.log(
            now,
            "send_invitation",
            format!(
                "prepared invitation ICS for {id} ({} attendee(s), not sent)",
                event.attendees.len()
            ),
            true,
            "nothing was sent; nothing to undo",
        );
        Ok(Invitation {
            event_id: event.id.clone(),
            attendees: event.attendees.clone(),
            ics,
            sent: false,
            warnings: vec![
                "not sent: no mail transport in this facade; send the ICS yourself".into(),
                "no ORGANIZER identity configured; add one before sending".into(),
            ],
        })
    }

    /// Search/list journal entries (Leap-4 VJOURNAL). Empty
    /// query lists newest first. Summaries need `can_read`;
    /// description text (search + excerpt) needs
    /// `can_read_details` and is audited.
    pub fn search_journal(&mut self, query: &str, now: i64) -> Result<Vec<JournalSummary>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "search_journal",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calendar".into());
        }
        if query.chars().count() > MAX_SEARCH_QUERY_CHARS {
            return Err(format!(
                "search query too long (max {MAX_SEARCH_QUERY_CHARS} characters)"
            ));
        }
        let details = self.permissions.can_read_details;
        let hits: Vec<&JournalEntry> = if query.trim().is_empty() {
            sorted_journal(&self.journal, false)
        } else if details {
            search_journal(&self.journal, query)
        } else {
            // Without the details grant, description text is not
            // searched: match summary/categories only.
            let q = query.trim().to_lowercase();
            sorted_journal(&self.journal, false)
                .into_iter()
                .filter(|e| {
                    e.summary.to_lowercase().contains(&q)
                        || e.categories.iter().any(|c| c.to_lowercase().contains(&q))
                })
                .collect()
        };
        let out: Vec<JournalSummary> = hits
            .iter()
            .take(MAX_RESULTS)
            .map(|e| JournalSummary {
                uid: e.uid.clone(),
                calendar_id: e.calendar_id.clone(),
                summary: e.summary.clone(),
                status: e.status,
                starts: e.starts,
                categories: e.categories.clone(),
                excerpt: details.then(|| e.excerpt(160)),
            })
            .collect();
        if details {
            self.log(
                now,
                "search_journal",
                format!("journal search {query:?}: {} entries returned", out.len()),
                true,
                "read-only",
            );
        }
        Ok(out)
    }

    /// Preview VTODO tasks from ICS text (Leap-6): parse
    /// bounded, expand each task's recurrence set in
    /// `[from, to)` with EXDATE/RDATE applied. Stateless —
    /// the store does not carry tasks yet, so nothing is
    /// imported or mutated; this is the honest preview a
    /// host can show before wiring a task collection.
    pub fn task_occurrences(
        &mut self,
        ics_text: &str,
        from: DateTime,
        to: DateTime,
        now: i64,
    ) -> Result<Vec<TaskOccurrenceSummary>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "task_occurrences",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calendar".into());
        }
        if ics_text.len() > MAX_IMPORT_BYTES {
            return Err(format!("task ICS too large (max {MAX_IMPORT_BYTES} bytes)"));
        }
        if to <= from || from.seconds_until(to) > MAX_WINDOW_DAYS * 86_400 {
            return Err(format!(
                "task occurrence window must be within {MAX_WINDOW_DAYS} days"
            ));
        }
        let tasks = crate::tasks::parse_tasks(ics_text, "");
        let out: Vec<TaskOccurrenceSummary> = tasks
            .iter()
            .take(MAX_RESULTS)
            .map(|t| TaskOccurrenceSummary {
                uid: t.uid.clone(),
                summary: t.summary.clone(),
                status: t.status,
                due: t.due,
                recurring: t.recurrence.is_some() || !t.rdates.is_empty(),
                occurrences: t.occurrence_anchors_between(from, to),
            })
            .collect();
        self.log(
            now,
            "task_occurrences",
            format!(
                "{} task(s) previewed from ICS text; nothing imported",
                out.len()
            ),
            true,
            "read-only preview",
        );
        Ok(out)
    }

    /// Preview VTODO dependencies from ICS text (Leap-7):
    /// `RELATED-TO;RELTYPE=DEPENDS-ON` blocked-by/ready state
    /// plus dependency cycles. Stateless like
    /// `task_occurrences`; nothing is imported or mutated.
    pub fn task_dependencies(
        &mut self,
        ics_text: &str,
        now: i64,
    ) -> Result<(Vec<TaskDependencySummary>, Vec<Vec<String>>), String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "task_dependencies",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calendar".into());
        }
        if ics_text.len() > MAX_IMPORT_BYTES {
            return Err(format!("task ICS too large (max {MAX_IMPORT_BYTES} bytes)"));
        }
        let tasks = crate::tasks::parse_tasks(ics_text, "");
        let out: Vec<TaskDependencySummary> = tasks
            .iter()
            .take(MAX_RESULTS)
            .map(|t| {
                let blocked_by: Vec<String> = crate::tasks::task_blocked_by(&tasks, t)
                    .iter()
                    .map(|u| u.to_string())
                    .collect();
                TaskDependencySummary {
                    uid: t.uid.clone(),
                    summary: t.summary.clone(),
                    status: t.status,
                    depends_on: t
                        .relations
                        .iter()
                        .filter(|r| r.reltype == crate::tasks::TaskRelType::DependsOn)
                        .map(|r| r.uid.clone())
                        .collect(),
                    ready: t.status.is_open() && blocked_by.is_empty(),
                    blocked_by,
                }
            })
            .collect();
        let cycles = crate::tasks::task_dependency_cycles(&tasks);
        self.log(
            now,
            "task_dependencies",
            format!(
                "{} task(s) previewed, {} dependency cycle(s); nothing imported",
                out.len(),
                cycles.len()
            ),
            true,
            "read-only preview",
        );
        Ok((out, cycles))
    }

    /// Find meeting slots across attendees (Leap-9): each
    /// attendee carries their own busy periods, timezone, and
    /// working hours; active/confirmed tentative holds in this
    /// facade are merged into matching attendees first, so a
    /// pencilled-in time discourages double-booking. Read-only
    /// and audited; attendee addresses are caller-supplied, so
    /// no details grant is needed and none is leaked back
    /// beyond the verdicts for those same addresses.
    pub fn find_meeting_slots(
        &mut self,
        mut attendees: Vec<AttendeeAvailability>,
        request: SchedulingRequest,
        now: i64,
    ) -> Result<Vec<SlotCandidate>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "find_meeting_slots",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calendar".into());
        }
        for attendee in &mut attendees {
            attendee
                .busy
                .extend(self.holds.busy_periods_for(&attendee.address));
        }
        match crate::scheduling::find_meeting_slots(&attendees, &request) {
            Ok(slots) => {
                self.log(
                    now,
                    "find_meeting_slots",
                    format!(
                        "{} slot(s) for {} attendee(s); nothing booked",
                        slots.len(),
                        attendees.len()
                    ),
                    true,
                    "read-only search",
                );
                Ok(slots)
            }
            Err(problems) => {
                let message = problems.join("; ");
                self.log(
                    now,
                    "find_meeting_slots",
                    format!("refused: {message}"),
                    false,
                    "no state changed",
                );
                Err(message)
            }
        }
    }

    /// Parse VFREEBUSY text strictly (Leap-9) and summarise
    /// each component. Stateless preview like
    /// `task_occurrences`: nothing is imported or stored.
    pub fn parse_freebusy(
        &mut self,
        ics_text: &str,
        now: i64,
    ) -> Result<Vec<FreeBusySummary>, String> {
        if !self.permissions.can_read {
            self.log(
                now,
                "parse_freebusy",
                "refused: no read permission".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent may not read the calendar".into());
        }
        if ics_text.len() > MAX_IMPORT_BYTES {
            return Err(format!(
                "VFREEBUSY text too large (max {MAX_IMPORT_BYTES} bytes)"
            ));
        }
        match crate::scheduling::parse_freebusy(ics_text) {
            Ok(docs) => {
                let out: Vec<FreeBusySummary> = docs
                    .iter()
                    .map(|doc| FreeBusySummary {
                        method: doc.method.clone(),
                        owner: doc.owner_address().map(str::to_string),
                        range_start: doc.range_start,
                        range_end: doc.range_end,
                        busy_periods: doc
                            .periods
                            .iter()
                            .filter(|p| p.fbtype.is_hard_busy())
                            .count(),
                        tentative_periods: doc
                            .periods
                            .iter()
                            .filter(|p| p.fbtype == FbType::BusyTentative)
                            .count(),
                        free_periods: doc
                            .periods
                            .iter()
                            .filter(|p| p.fbtype == FbType::Free)
                            .count(),
                    })
                    .collect();
                self.log(
                    now,
                    "parse_freebusy",
                    format!(
                        "{} VFREEBUSY component(s) previewed; nothing imported",
                        out.len()
                    ),
                    true,
                    "read-only preview",
                );
                Ok(out)
            }
            Err(message) => {
                self.log(
                    now,
                    "parse_freebusy",
                    format!("refused: {message}"),
                    false,
                    "no state changed",
                );
                Err(message)
            }
        }
    }

    /// Place a tentative hold (Leap-9): pencilled-in time that
    /// reads as BUSY-TENTATIVE for its attendees until it is
    /// confirmed, released, or expires. Confirmation-gated
    /// control action, audited; overlapping holds for the same
    /// person are refused by the hold book.
    #[allow(clippy::too_many_arguments)]
    pub fn place_tentative_hold(
        &mut self,
        title: &str,
        organizer: &str,
        attendees: Vec<String>,
        start: DateTime,
        end: DateTime,
        created: DateTime,
        expires: DateTime,
        confirmed: bool,
        now: i64,
    ) -> Result<TentativeHold, String> {
        self.gate("place_tentative_hold", confirmed, now)?;
        match self
            .holds
            .place(title, organizer, attendees, start, end, created, expires)
        {
            Ok(hold) => {
                self.log(
                    now,
                    "place_tentative_hold",
                    format!(
                        "hold {} placed: {} {}..{}",
                        hold.id, hold.title, hold.start, hold.end
                    ),
                    true,
                    "release_tentative_hold undoes this",
                );
                Ok(hold)
            }
            Err(message) => {
                self.log(
                    now,
                    "place_tentative_hold",
                    format!("refused: {message}"),
                    false,
                    "no state changed",
                );
                Err(message)
            }
        }
    }

    /// Release a tentative/confirmed hold (Leap-9).
    /// Confirmation-gated, audited.
    pub fn release_tentative_hold(
        &mut self,
        id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<TentativeHold, String> {
        self.gate("release_tentative_hold", confirmed, now)?;
        match self.holds.release(id) {
            Ok(hold) => {
                self.log(
                    now,
                    "release_tentative_hold",
                    format!("hold {} released: {}", hold.id, hold.title),
                    true,
                    "place a new hold to restore",
                );
                Ok(hold)
            }
            Err(message) => {
                self.log(
                    now,
                    "release_tentative_hold",
                    format!("refused: {message}"),
                    false,
                    "no state changed",
                );
                Err(message)
            }
        }
    }

    /// List tentative holds (Leap-9), expiring due ones first
    /// against `now_utc`. Read-only; expiry is bookkeeping the
    /// hold contract already promised, not a new decision.
    pub fn list_tentative_holds(
        &mut self,
        now_utc: DateTime,
    ) -> Result<Vec<TentativeHold>, String> {
        self.read_gate()?;
        self.holds.expire_due(now_utc);
        Ok(self.holds.holds().to_vec())
    }

    /// Cross-calendar conflict audit (Leap-11) over the store's
    /// occurrences in `[from, to)`: overlap pairs/clusters,
    /// double-booked minutes, outside-working-hours events,
    /// per-calendar load. Read-only and audited; titles are
    /// not returned (ids and times only), so no details grant
    /// is needed. Window capped like other reads.
    pub fn audit_conflicts(
        &mut self,
        from: DateTime,
        to: DateTime,
        config: &ConflictPlannerConfig,
        now: i64,
    ) -> Result<ConflictAudit, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "audit_conflicts",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if to <= from || from.seconds_until(to) > MAX_WINDOW_DAYS * 86_400 {
            let e = format!("window must be positive and at most {MAX_WINDOW_DAYS} days");
            self.log(
                now,
                "audit_conflicts",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let events = planner_events_from_store(&self.store, from, to);
        let audit = audit_conflicts(&events, config);
        self.log(
            now,
            "audit_conflicts",
            audit.summary(),
            true,
            "read-only audit",
        );
        Ok(audit)
    }

    /// Per-working-day free/busy load (Leap-11) in `[from, to)`.
    /// Read-only; counts only, no titles.
    pub fn calendar_day_loads(
        &mut self,
        from: DateTime,
        to: DateTime,
        config: &ConflictPlannerConfig,
        now: i64,
    ) -> Result<Vec<DayLoad>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "calendar_day_loads",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if to <= from || from.seconds_until(to) > MAX_WINDOW_DAYS * 86_400 {
            let e = format!("window must be positive and at most {MAX_WINDOW_DAYS} days");
            self.log(
                now,
                "calendar_day_loads",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let events = planner_events_from_store(&self.store, from, to);
        let loads = day_loads(&events, from, to, config);
        self.log(
            now,
            "calendar_day_loads",
            format!("{} working day(s) summarised", loads.len()),
            true,
            "read-only summary",
        );
        Ok(loads)
    }

    /// Ranked resolutions (Leap-11) for one conflicted
    /// occurrence: move / shrink / decline-tentative plans,
    /// scored and explained. Planning only — applying a move
    /// is `update_event`, so nothing changes here.
    #[allow(clippy::too_many_arguments)]
    pub fn suggest_conflict_resolutions(
        &mut self,
        event_id: &str,
        occurrence_start: DateTime,
        from: DateTime,
        to: DateTime,
        not_before: DateTime,
        config: &ConflictPlannerConfig,
        now: i64,
    ) -> Result<Vec<ResolutionSuggestion>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "suggest_conflict_resolutions",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if to <= from || from.seconds_until(to) > MAX_WINDOW_DAYS * 86_400 {
            let e = format!("window must be positive and at most {MAX_WINDOW_DAYS} days");
            self.log(
                now,
                "suggest_conflict_resolutions",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let events = planner_events_from_store(&self.store, from, to);
        match suggest_resolutions(&events, event_id, occurrence_start, not_before, config) {
            Ok(suggestions) => {
                self.log(
                    now,
                    "suggest_conflict_resolutions",
                    format!(
                        "{} suggestion(s) for {event_id} at {occurrence_start}; nothing moved",
                        suggestions.len()
                    ),
                    true,
                    "read-only planning",
                );
                Ok(suggestions)
            }
            Err(e) => {
                self.log(
                    now,
                    "suggest_conflict_resolutions",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Free/busy availability plan (Leap-12) over the store's
    /// occurrences in the config horizon (stored times read as
    /// UTC, the scheduling convention): working windows in the
    /// config zone, buffer-expanded merged busy blocks, and
    /// ranked slots. Read-only and audited; times only, no
    /// titles, so no details grant is needed. Declined state
    /// is not stored per occurrence (see `availability`).
    pub fn plan_availability(
        &mut self,
        config: &AvailabilityConfig,
        now: i64,
    ) -> Result<AvailabilityPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "plan_availability",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let events = availability_events_from_store_assuming_utc(
            &self.store,
            config.horizon_start,
            config.horizon_end,
        );
        match plan_availability(&events, config) {
            Ok(plan) => {
                self.log(
                    now,
                    "plan_availability",
                    plan.summary(),
                    true,
                    "read-only plan",
                );
                Ok(plan)
            }
            Err(e) => {
                self.log(
                    now,
                    "plan_availability",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e.to_string())
            }
        }
    }

    /// Travel/prep transition plan (Leap-13) over occurrences in
    /// `[from, to)`: leg feasibility between consecutive events,
    /// leave-by times, buffer collisions, ranked proposals.
    /// Read-only and audited; titles/times/locations only (the
    /// scheduling surface), nothing moved. Travel minutes are
    /// caller estimates; unknown locations stay unknown.
    pub fn plan_transitions(
        &mut self,
        from: DateTime,
        to: DateTime,
        config: &TransitionConfig,
        now: i64,
    ) -> Result<TransitionPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "plan_transitions",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if to <= from || from.seconds_until(to) > MAX_WINDOW_DAYS * 86_400 {
            let e = format!("window must be positive and at most {MAX_WINDOW_DAYS} days");
            self.log(
                now,
                "plan_transitions",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let events = transition_events_from_store(&self.store, from, to);
        let plan = plan_transitions(&events, config);
        self.log(
            now,
            "plan_transitions",
            plan.summary(),
            true,
            "read-only plan",
        );
        Ok(plan)
    }

    /// Series-split dry run (Leap-14): what splitting a
    /// recurring series at an occurrence ("this and following")
    /// would keep, migrate, and truncate. Read-only and
    /// audited; nothing changes until `split_series`.
    pub fn plan_series_split(
        &mut self,
        event_id: &str,
        split_at: DateTime,
        new_id: &str,
        edit: &OccurrenceEdit,
        now: i64,
    ) -> Result<SeriesSplitPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "plan_series_split",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        match plan_series_split(&self.store, event_id, split_at, new_id, edit) {
            Ok(plan) => {
                self.log(
                    now,
                    "plan_series_split",
                    plan.summary(),
                    true,
                    "read-only plan",
                );
                Ok(plan)
            }
            Err(e) => {
                let msg = e.to_string();
                self.log(
                    now,
                    "plan_series_split",
                    format!("refused: {msg}"),
                    false,
                    "no state changed",
                );
                Err(msg)
            }
        }
    }

    /// Apply a series split (Leap-14): truncate the original
    /// series before `split_at`, start a new series there
    /// under the edit, and re-home later exceptions. Control
    /// action; confirmation follows the host setting. Atomic:
    /// a refused split leaves the store untouched.
    #[allow(clippy::too_many_arguments)]
    pub fn split_series(
        &mut self,
        event_id: &str,
        split_at: DateTime,
        new_id: &str,
        edit: OccurrenceEdit,
        confirmed: bool,
        now: i64,
    ) -> Result<SeriesSplit, String> {
        self.gate("split_series", confirmed, now)?;
        match split_series(&mut self.store, event_id, split_at, new_id, edit) {
            Ok(split) => {
                self.log(
                    now,
                    "split_series",
                    split.plan.summary(),
                    true,
                    "undo by deleting the new series and restoring the original rule",
                );
                Ok(split)
            }
            Err(e) => {
                let msg = e.to_string();
                self.log(
                    now,
                    "split_series",
                    format!("refused: {msg}"),
                    false,
                    "no state changed",
                );
                Err(msg)
            }
        }
    }

    /// Leap-25: sharing/delegation grants (local model;
    /// grantee addresses are details-grant data, audited).
    pub fn list_shares(&mut self, now: i64) -> Result<Vec<ShareGrant>, String> {
        if !self.permissions.can_read || !self.permissions.can_read_details {
            let e = "permission denied: share grants need the details grant".to_string();
            self.log(
                now,
                "list_shares",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let grants = self.shares.grants().to_vec();
        self.log(
            now,
            "list_shares",
            format!("{} share grant(s) listed", grants.len()),
            true,
            "read-only",
        );
        Ok(grants)
    }

    /// Leap-25: grant or update a share. Always confirms
    /// (sharing exposes a calendar; delegation lets another
    /// person edit). Owner is refused: ownership transfer
    /// is a server/account operation, not a local grant.
    /// Returns the previous grant for undo, if any. Local
    /// only - no server ACL is changed or claimed.
    pub fn grant_share(
        &mut self,
        calendar_id: &str,
        grantee: &str,
        permission: SharePermission,
        expires_at_unix: Option<i64>,
        confirmed: bool,
        now: i64,
    ) -> Result<Option<ShareGrant>, String> {
        self.gate_inner("grant_share", confirmed, now, true)?;
        let refuse = |api: &mut Self, msg: String| {
            api.log(
                now,
                "grant_share",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            msg
        };
        if self.store.calendar(calendar_id).is_none() {
            return Err(refuse(self, format!("no calendar with id {calendar_id}")));
        }
        if permission == SharePermission::Owner {
            return Err(refuse(
                self,
                "owner cannot be granted locally; ownership transfer is a server/account operation"
                    .into(),
            ));
        }
        let previous = self
            .shares
            .grants()
            .iter()
            .find(|g| {
                g.calendar_id == calendar_id && g.grantee.eq_ignore_ascii_case(grantee.trim())
            })
            .cloned();
        if !self
            .shares
            .grant(calendar_id, grantee, permission, now, expires_at_unix)
        {
            return Err(refuse(
                self,
                "grant refused: bad grantee address, past expiry, or grant list full".into(),
            ));
        }
        self.log(
            now,
            "grant_share",
            format!(
                "{calendar_id} shared with {grantee} as {} (local grant; no server ACL changed)",
                permission.name()
            ),
            true,
            "revoke the grant, or restore the previous permission",
        );
        Ok(previous)
    }

    /// Leap-25: revoke a share. Always confirms. Returns
    /// the revoked grant for undo.
    pub fn revoke_share(
        &mut self,
        calendar_id: &str,
        grantee: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<ShareGrant, String> {
        self.gate_inner("revoke_share", confirmed, now, true)?;
        let existing = self
            .shares
            .grants()
            .iter()
            .find(|g| {
                g.calendar_id == calendar_id && g.grantee.eq_ignore_ascii_case(grantee.trim())
            })
            .cloned();
        let Some(existing) = existing else {
            let msg = format!("no share grant for {grantee} on {calendar_id}");
            self.log(
                now,
                "revoke_share",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        };
        self.shares.revoke(calendar_id, grantee);
        self.log(
            now,
            "revoke_share",
            format!("share of {calendar_id} with {grantee} revoked (local grant)"),
            true,
            "re-grant the previous permission",
        );
        Ok(existing)
    }

    /// Leap-25: VFREEBUSY document for a window (busy spans
    /// only, no titles - the free/busy-only sharee view).
    /// Audited; window capped like `free_busy`.
    pub fn export_freebusy(
        &mut self,
        owner_address: &str,
        start: DateTime,
        end: DateTime,
        dtstamp: DateTime,
        now: i64,
    ) -> Result<String, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "export_freebusy",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if end < start || start.seconds_until(end) > MAX_WINDOW_DAYS * 86_400 {
            let msg = format!("free/busy window invalid or wider than {MAX_WINDOW_DAYS} days");
            self.log(
                now,
                "export_freebusy",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        let doc = write_freebusy(&self.store, owner_address, start, end, dtstamp);
        self.log(
            now,
            "export_freebusy",
            format!("VFREEBUSY exported ({} bytes, busy spans only)", doc.len()),
            true,
            "read-only export",
        );
        Ok(doc)
    }

    /// Day brief (presence): location, out-of-office state,
    /// event load, and planned focus for one date. Read-only.
    pub fn presence_day_brief(&mut self, date: Date, now: i64) -> Result<DayBrief, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "presence_day_brief",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let brief = day_brief(&self.store, &self.presence, date);
        self.log(
            now,
            "presence_day_brief",
            brief.summary.clone(),
            true,
            "read-only",
        );
        Ok(brief)
    }

    /// Focus-time audit (presence): planned focus vs meeting
    /// intrusions between two dates. Read-only.
    pub fn presence_focus_audit(
        &mut self,
        from: Date,
        to: Date,
        now: i64,
    ) -> Result<FocusAudit, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "presence_focus_audit",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if to.to_days() - from.to_days() > MAX_WINDOW_DAYS {
            return Err("focus audit window too wide".into());
        }
        let audit = audit_focus(&self.store, &self.presence.focus, from, to);
        self.log(
            now,
            "presence_focus_audit",
            audit.summary(),
            true,
            "read-only",
        );
        Ok(audit)
    }

    /// Existing meetings inside out-of-office blocks, plus the
    /// next upcoming occurrence. Read-only; nothing declined.
    pub fn presence_ooo_conflicts(&mut self, now: i64) -> Result<Vec<String>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "presence_ooo_conflicts",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let lines: Vec<String> = ooo_conflicts(&self.store, &self.presence.out_of_office)
            .iter()
            .map(|(occ, block)| {
                format!(
                    "{} {} overlaps out-of-office {} to {}",
                    occ.start.iso(),
                    occ.title,
                    block.start.iso(),
                    block.end.iso()
                )
            })
            .collect();
        self.log(
            now,
            "presence_ooo_conflicts",
            format!("{} out-of-office conflict(s)", lines.len()),
            true,
            "read-only; nothing declined",
        );
        Ok(lines)
    }

    /// Next upcoming occurrence from a wall-clock instant.
    pub fn presence_next_up(
        &mut self,
        at: DateTime,
        now: i64,
    ) -> Result<Option<Occurrence>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "presence_next_up",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        Ok(next_up(&self.store, at))
    }

    /// Presence publishing preview (Leap-27): plan against
    /// a caller-supplied policy; returns exactly what the
    /// named audience would see (redacted preview lines,
    /// refusals, warnings). Read-only; nothing is sent or
    /// exported. The GUI policy is persisted separately.
    pub fn presence_publish_preview(
        &mut self,
        policy: &crate::presence_publish::PresencePublishPolicy,
        today: Date,
        owner_address: &str,
        now: i64,
    ) -> Result<crate::presence_publish::PresencePublishPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "presence_publish_preview",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let plan = crate::presence_publish::plan_presence_publish(
            &self.presence,
            &self.store,
            policy,
            today,
            now,
            owner_address,
        );
        self.log(
            now,
            "presence_publish_preview",
            format!(
                "publish preview for audience {:?}: {}",
                plan.audience,
                if plan.publishable() {
                    "publishable"
                } else {
                    "refused"
                }
            ),
            true,
            "read-only; nothing sent",
        );
        Ok(plan)
    }

    /// Presence publishing export (Leap-27): the gated ICS
    /// payload for the named audience. Requires control
    /// permission and explicit confirmation; the caller
    /// shares the file themselves - nothing is sent and no
    /// server publish is claimed.
    pub fn presence_publish_export(
        &mut self,
        policy: &crate::presence_publish::PresencePublishPolicy,
        today: Date,
        owner_address: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate_inner("presence_publish_export", confirmed, now, true)?;
        let plan = crate::presence_publish::plan_presence_publish(
            &self.presence,
            &self.store,
            policy,
            today,
            now,
            owner_address,
        );
        let payload =
            crate::presence_publish::export_presence_payload(&plan, confirmed).map_err(|e| {
                self.log(
                    now,
                    "presence_publish_export",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                e
            })?;
        self.log(
            now,
            "presence_publish_export",
            format!(
                "presence payload exported for audience {:?} ({} bytes)",
                plan.audience,
                payload.len()
            ),
            true,
            "export only; nothing sent",
        );
        Ok(payload)
    }

    /// Parse a CalDAV scheduling discovery reply (Leap-28,
    /// RFC 6638) supplied by the caller: schedule inbox /
    /// outbox / default calendar, user addresses, auto-
    /// schedule capability. Cross-origin hrefs are refused.
    /// Stateless; no server is contacted and no credential
    /// is involved.
    pub fn schedule_discovery_parse(
        &mut self,
        xml: &str,
        base_url: &str,
        dav_options: Option<&str>,
        now: i64,
    ) -> Result<crate::caldav_schedule::ScheduleDiscovery, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "schedule_discovery_parse",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let base = crate::caldav::ServerUrl::parse(base_url).map_err(|e| e.to_string())?;
        let discovery = crate::caldav_schedule::parse_schedule_discovery(xml, &base, dav_options);
        self.log(
            now,
            "schedule_discovery_parse",
            discovery.summary(),
            true,
            "read-only; nothing contacted",
        );
        Ok(discovery)
    }

    /// Parse a schedule-response document (Leap-28) supplied
    /// by the caller: per-recipient request-status and any
    /// VFREEBUSY busy periods. Stateless.
    pub fn schedule_response_parse(
        &mut self,
        xml: &str,
        now: i64,
    ) -> Result<crate::caldav_schedule::ScheduleResponse, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "schedule_response_parse",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let response = crate::caldav_schedule::parse_schedule_response(xml);
        self.log(
            now,
            "schedule_response_parse",
            response.summary(),
            true,
            "read-only; nothing contacted",
        );
        Ok(response)
    }

    /// Plan a free/busy query (Leap-28): build the VFREEBUSY
    /// REQUEST object and name the outbox POST it would use.
    /// Nothing is sent; live queries run in the GUI with the
    /// session credential, which this facade never holds.
    pub fn freebusy_query_plan(
        &mut self,
        organizer: &str,
        attendees: &[String],
        start_utc: DateTime,
        end_utc: DateTime,
        now: i64,
    ) -> Result<String, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "freebusy_query_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let dtstamp = DateTime::from_epoch_seconds_utc(now);
        let ics = crate::caldav_schedule::freebusy_query_ics(
            organizer,
            attendees,
            start_utc,
            end_utc,
            dtstamp,
            &format!("freebusy-{now}@crabby"),
        )?;
        self.log(
            now,
            "freebusy_query_plan",
            format!(
                "free/busy query planned for {} attendee(s); nothing sent",
                attendees.len()
            ),
            true,
            "read-only; nothing sent",
        );
        Ok(ics)
    }

    /// List WebCal subscriptions (Leap-28) with due state.
    pub fn webcal_subscriptions(
        &mut self,
        now: i64,
    ) -> Result<Vec<crate::webcal::WebCalSubscription>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "webcal_subscriptions",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        self.log(
            now,
            "webcal_subscriptions",
            format!("{} subscription(s) listed", self.webcal_subscriptions.len()),
            true,
            "read-only",
        );
        Ok(self.webcal_subscriptions.clone())
    }

    /// Add a WebCal subscription record (Leap-28). The URL
    /// is validated (https/webcal, no credentials) and a
    /// placeholder read-only calendar is created; fetching
    /// happens in the GUI refresh path, not here.
    pub fn add_webcal_subscription(
        &mut self,
        name: &str,
        url: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<crate::webcal::WebCalSubscription, String> {
        self.gate_inner("add_webcal_subscription", confirmed, now, true)?;
        if self.webcal_subscriptions.len() >= crate::webcal::MAX_WEBCAL_SUBSCRIPTIONS {
            return Err("subscription count cap reached".into());
        }
        let normalized = crate::webcal::normalize_feed_url(url)?;
        if self
            .webcal_subscriptions
            .iter()
            .any(|s| s.url == normalized)
        {
            return Err("already subscribed to that feed URL".into());
        }
        let calendar_id = format!("webcal-{}", self.next_id);
        self.next_id += 1;
        let sub = crate::webcal::WebCalSubscription::new(&calendar_id, name, &normalized)?;
        self.store.calendars.push(crate::model::Calendar::new(
            calendar_id.clone(),
            if name.trim().is_empty() {
                "Subscribed calendar"
            } else {
                name.trim()
            },
            "#3366cc",
        ));
        self.webcal_subscriptions.push(sub.clone());
        self.log(
            now,
            "add_webcal_subscription",
            format!("subscribed to {} (fetch pending)", sub.url),
            true,
            "remove_webcal_subscription undoes",
        );
        Ok(sub)
    }

    /// Remove a WebCal subscription plus its calendar and
    /// events (Leap-28). Always confirms (destructive).
    pub fn remove_webcal_subscription(
        &mut self,
        calendar_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate_inner("remove_webcal_subscription", confirmed, now, true)?;
        if !crate::webcal::remove_subscription(
            &mut self.webcal_subscriptions,
            &mut self.store,
            calendar_id,
        ) {
            return Err(format!("no subscription for calendar {calendar_id:?}"));
        }
        self.log(
            now,
            "remove_webcal_subscription",
            format!("subscription {calendar_id} and its events removed"),
            true,
            "re-subscribe to restore (events refetch from the feed)",
        );
        Ok(())
    }

    /// Timezone conversion (Leap-29): convert a UTC instant
    /// to wall time in a named zone, or a wall time to UTC
    /// under selectable DST gap/overlap policies (defaults:
    /// gap shifts forward, overlap takes the earlier
    /// instant). Embedded civil rules only; no tz-authority
    /// fetch. Unknown zones are refused, never guessed.
    pub fn timezone_convert(
        &mut self,
        zone_id: &str,
        unix: i64,
        direction: &str,
        gap_policy: &str,
        overlap_policy: &str,
        now: i64,
    ) -> Result<(DateTime, String), String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "timezone_convert",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let instant = DateTime::from_epoch_seconds_utc(unix);
        let result = match direction {
            "utc_to_local" => crate::tz_generate::utc_to_local(zone_id, instant)
                .map(|(wall, off)| {
                    (
                        wall,
                        format!(
                            "{} ({}, UTC{:+03}:{:02})",
                            zone_id,
                            off.abbr,
                            off.minutes / 60,
                            off.minutes.abs() % 60
                        ),
                    )
                })
                .ok_or_else(|| format!("unknown timezone {zone_id:?}")),
            "local_to_utc" => {
                let gap = match gap_policy {
                    "" | "shift_forward" => crate::datetime::GapPolicy::ShiftForward,
                    "shift_backward" => crate::datetime::GapPolicy::ShiftBackward,
                    "reject" => crate::datetime::GapPolicy::Reject,
                    other => return Err(format!("unknown gap_policy {other:?}")),
                };
                let overlap = match overlap_policy {
                    "" | "earlier" => crate::datetime::OverlapPolicy::Earlier,
                    "later" => crate::datetime::OverlapPolicy::Later,
                    "reject" => crate::datetime::OverlapPolicy::Reject,
                    other => return Err(format!("unknown overlap_policy {other:?}")),
                };
                crate::tz_generate::local_to_utc(zone_id, instant, gap, overlap)
                    .map(|utc| (utc, crate::tz_generate::zone_label_at(zone_id, instant)))
                    .ok_or_else(|| {
                        format!(
                            "wall time in {zone_id:?} is in a DST gap/overlap rejected by policy, or the zone is unknown"
                        )
                    })
            }
            other => Err(format!(
                "unknown direction {other:?} (want utc_to_local|local_to_utc)"
            )),
        };
        let converted = result.map_err(|e| {
            self.log(
                now,
                "timezone_convert",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            e
        })?;
        self.log(
            now,
            "timezone_convert",
            format!("converted instant in {zone_id} ({direction})"),
            true,
            "read-only",
        );
        Ok(converted)
    }

    /// Generate a VTIMEZONE component (Leap-29) for a
    /// built-in zone: STANDARD/DAYLIGHT observances with
    /// yearly RRULE onsets (RDATE for fixed zones), encoding
    /// current civil rules projected from 1970. Unknown
    /// zones are refused.
    pub fn vtimezone_generate(&mut self, zone_id: &str, now: i64) -> Result<String, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "vtimezone_generate",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let definition = crate::tz_generate::generate_vtimezone(zone_id).ok_or_else(|| {
            let msg = format!("no built-in VTIMEZONE definition for {zone_id:?}");
            self.log(
                now,
                "vtimezone_generate",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            msg
        })?;
        let text = crate::ics::write_vtimezone(&definition);
        self.log(
            now,
            "vtimezone_generate",
            format!(
                "VTIMEZONE generated for {zone_id} ({} observance(s))",
                definition.observances.len()
            ),
            true,
            "read-only",
        );
        Ok(text)
    }

    /// Conflict assessment (Leap-29): assess a proposed
    /// interval against the store (all-day and TRANSP rules
    /// applied) and rank next-free-slot suggestions with
    /// duration preserved. Assess/plan only: nothing is
    /// created, moved, or sent.
    pub fn conflict_assess(
        &mut self,
        calendar_id: &str,
        title: &str,
        start_unix: i64,
        end_unix: i64,
        all_day: bool,
        busy: bool,
        attendees: &[String],
        now: i64,
    ) -> Result<crate::editor_conflicts::ConflictAssessment, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "conflict_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let proposed = crate::editor_conflicts::ProposedEvent {
            exclude_event_id: None,
            calendar_id: calendar_id.to_string(),
            title: title.to_string(),
            start: DateTime::from_epoch_seconds_utc(start_unix),
            end: DateTime::from_epoch_seconds_utc(end_unix),
            all_day,
            busy,
            attendees: attendees.to_vec(),
        };
        let assessment = crate::editor_conflicts::assess_proposed(
            &self.store,
            &proposed,
            &[],
            &ConflictPlannerConfig::default(),
        );
        self.log(
            now,
            "conflict_assess",
            format!(
                "{} conflict(s), {} suggestion(s); nothing changed",
                assessment.conflicts.len(),
                assessment.suggestions.len()
            ),
            true,
            "read-only assessment",
        );
        Ok(assessment)
    }

    /// ICS import classification (Leap-29): classify
    /// caller-supplied ICS components against the store as
    /// new / duplicate / updated / conflicting with safe
    /// default choices. Classify only: applying an import
    /// stays in the GUI preview dialog, so nothing is ever
    /// silently overwritten through this verb.
    pub fn import_classify(
        &mut self,
        ics_text: &str,
        now: i64,
    ) -> Result<crate::import_preview::ImportPreview, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "import_classify",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if ics_text.len() > crate::ics::MAX_ICS_BYTES {
            let msg = "ICS text exceeds the import size cap".to_string();
            self.log(
                now,
                "import_classify",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        let target = self
            .store
            .calendars
            .first()
            .map(|c| c.id.clone())
            .unwrap_or_else(|| "personal".into());
        let parsed = parse_ics(ics_text, &target, "Imported", "#2563EB").map_err(|e| {
            let msg = e.to_string();
            self.log(
                now,
                "import_classify",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            msg
        })?;
        let preview = crate::import_preview::classify_import(&self.store, &parsed.events);
        self.log(
            now,
            "import_classify",
            preview.summary(),
            true,
            "read-only classification; nothing imported",
        );
        Ok(preview)
    }

    /// Leap-30: list scheduling polls (summaries only via bus).
    pub fn poll_list(&mut self, now: i64) -> Result<Vec<crate::leap30::SchedulingPoll>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "poll_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = self.polls.clone();
        self.log(
            now,
            "poll_list",
            format!("{} poll(s)", out.len()),
            true,
            "read-only",
        );
        Ok(out)
    }
    /// Leap-30: assess one poll: tally ranking, best slot, reminder plan. Plan only.
    pub fn poll_assess(
        &mut self,
        id: &str,
        zone_id: &str,
        now: i64,
    ) -> Result<
        (
            crate::leap30::SchedulingPoll,
            Vec<crate::leap30::SlotTally>,
            Vec<String>,
            Vec<String>,
        ),
        String,
    > {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "poll_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let poll = self
            .polls
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .ok_or_else(|| format!("no poll {id}"))?;
        let tally = poll.tally();
        let zone = if zone_id.is_empty() { "UTC" } else { zone_id };
        let slots = poll
            .slots
            .iter()
            .map(|s| crate::leap30::format_slot_for_zone(s, zone))
            .collect();
        let reminders = poll.reminder_plan(now);
        self.log(
            now,
            "poll_assess",
            poll.summary(),
            true,
            "read-only assessment; nothing sent",
        );
        Ok((poll, tally, slots, reminders))
    }
    /// Leap-30: finalize poll into real event. Always-confirm; invitations never sent.
    pub fn poll_finalize(
        &mut self,
        id: &str,
        slot_id: &str,
        calendar_id: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<Event, String> {
        self.gate_inner("poll_finalize", confirmed, now, true)?;
        let idx = self
            .polls
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| format!("no poll {id}"))?;
        let cal = if calendar_id.is_empty() {
            self.store
                .calendars
                .first()
                .map(|c| c.id.clone())
                .unwrap_or_else(|| "personal".into())
        } else {
            calendar_id.to_string()
        };
        let new_id = format!("poll-event-{}-{}", id, now);
        // Split borrow: clone poll, finalize against store, write back on success.
        let mut poll = self.polls[idx].clone();
        let ev = poll
            .finalize(&mut self.store, slot_id, &cal, &new_id)
            .map_err(|e| {
                self.log(
                    now,
                    "poll_finalize",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                e
            })?;
        self.polls[idx] = poll;
        self.log(
            now,
            "poll_finalize",
            format!(
                "finalized poll {id} into event {}; invitations not sent",
                ev.id
            ),
            true,
            "delete the created event and reopen poll manually to undo",
        );
        Ok(ev)
    }
    /// Leap-30: list event templates.
    pub fn template_list(&mut self, now: i64) -> Result<Vec<crate::leap30::EventTemplate>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "template_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = self.templates.clone();
        self.log(
            now,
            "template_list",
            format!("{} template(s)", out.len()),
            true,
            "read-only",
        );
        Ok(out)
    }
    /// Leap-30: plan applying a template at start_unix. Plan only; nothing created.
    pub fn template_apply_plan(
        &mut self,
        id: &str,
        start_unix: i64,
        now: i64,
    ) -> Result<Event, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "template_apply_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let tpl = self
            .templates
            .iter()
            .find(|t| t.id == id)
            .cloned()
            .ok_or_else(|| format!("no template {id}"))?;
        let ev = tpl.apply(
            "template-plan-preview",
            DateTime::from_epoch_seconds_utc(start_unix),
        )?;
        self.log(
            now,
            "template_apply_plan",
            tpl.summary(),
            true,
            "read-only plan; nothing created",
        );
        Ok(ev)
    }
    /// Leap-30: occurrence scope plan. Plan only; apply always-confirm in GUI, not exposed here.
    pub fn occurrence_scope_plan(
        &mut self,
        series_id: &str,
        occurrence_unix: i64,
        scope: &str,
        delete: bool,
        now: i64,
    ) -> Result<crate::leap30::OccurrenceScopePlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "occurrence_scope_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let sc = crate::leap30::EditScope::parse(scope).ok_or_else(|| {
            format!(
                "unknown scope {scope:?} (want this-occurrence|this-and-following|entire-series)"
            )
        })?;
        let plan = crate::leap30::plan_occurrence_scope(
            &self.store,
            series_id,
            DateTime::from_epoch_seconds_utc(occurrence_unix),
            sc,
            delete,
            "scope-plan-preview",
            &OccurrenceEdit::default(),
        )?;
        self.log(
            now,
            "occurrence_scope_plan",
            plan.summary(),
            true,
            "read-only plan; apply always-confirm",
        );
        Ok(plan)
    }

    /// Leap-31: category book + calendar sets. List/assess
    /// only; assignment and set switching are GUI actions.
    pub fn category_list(&mut self, now: i64) -> Result<crate::leap31::CategoryBook, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "category_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = self.category_book.clone();
        self.log(now, "category_list", out.summary(), true, "read-only list");
        Ok(out)
    }

    /// Leap-31: per-calendar working-hours assessment over
    /// `[from_unix, to_unix)`. Assess only.
    pub fn working_hours_assess(
        &mut self,
        from_unix: i64,
        to_unix: i64,
        now: i64,
    ) -> Result<Vec<String>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "working_hours_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let from = DateTime::from_epoch_seconds_utc(from_unix);
        let to = DateTime::from_epoch_seconds_utc(to_unix.max(from_unix));
        let outside = self.working_hours.outside_hours(&self.store, from, to);
        self.log(
            now,
            "working_hours_assess",
            format!("{} event(s) outside working hours", outside.len()),
            true,
            "read-only assessment",
        );
        Ok(outside)
    }

    /// Leap-31: out-of-office decline-new-meetings plan for
    /// the first presence block (or `index`). Plan only;
    /// nothing is declined or sent.
    pub fn ooo_plan(
        &mut self,
        index: usize,
        template: &str,
        now: i64,
    ) -> Result<crate::leap31::OooPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "ooo_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let block = self
            .presence
            .out_of_office
            .get(index)
            .cloned()
            .ok_or_else(|| "no out-of-office block at that index".to_string())?;
        let plan = crate::leap31::plan_out_of_office(&self.store, &block, template);
        self.log(
            now,
            "ooo_plan",
            plan.summary(),
            true,
            "plan only; nothing declined or sent",
        );
        Ok(plan)
    }

    /// Leap-31: travel-buffer conflict assessment. Buffers
    /// widen events; nothing is moved. Assess only.
    pub fn travel_assess(
        &mut self,
        before_minutes: i64,
        after_minutes: i64,
        from_unix: i64,
        to_unix: i64,
        now: i64,
    ) -> Result<crate::leap31::TravelAssessment, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "travel_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let buffers: Vec<crate::leap31::TravelBuffer> = self
            .store
            .events
            .iter()
            .map(|e| crate::leap31::TravelBuffer {
                event_id: e.id.clone(),
                before_minutes,
                after_minutes,
            })
            .collect();
        let assessment = crate::leap31::assess_travel(
            &self.store,
            &buffers,
            DateTime::from_epoch_seconds_utc(from_unix),
            DateTime::from_epoch_seconds_utc(to_unix.max(from_unix)),
        );
        self.log(
            now,
            "travel_assess",
            assessment.summary(),
            true,
            "read-only assessment",
        );
        Ok(assessment)
    }

    /// Leap-31: printable agenda model over a range.
    /// Assess only.
    pub fn agenda_assess(
        &mut self,
        from_unix: i64,
        days: i64,
        now: i64,
    ) -> Result<crate::leap31::Agenda, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "agenda_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let from = DateTime::midnight(DateTime::from_epoch_seconds_utc(from_unix).date);
        let agenda = crate::leap31::build_agenda(
            &self.store,
            &self.category_book,
            "Agenda",
            "local wall time",
            from,
            from.add_days(days.clamp(1, 31)),
        );
        self.log(
            now,
            "agenda_assess",
            agenda.summary(),
            true,
            "read-only assessment",
        );
        Ok(agenda)
    }

    /// Leap-31: agenda export plan (plain text + escaped
    /// HTML byte counts and the text itself). Plan only;
    /// real printing is an OS path, owed.
    pub fn agenda_export_plan(
        &mut self,
        from_unix: i64,
        days: i64,
        format: &str,
        now: i64,
    ) -> Result<(String, usize, String), String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "agenda_export_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let agenda = self.agenda_assess(from_unix, days, now)?;
        let (kind, body) = if format == "html" {
            ("html", crate::leap31::agenda_to_html(&agenda))
        } else {
            ("text", crate::leap31::agenda_to_text(&agenda))
        };
        self.log(
            now,
            "agenda_export_plan",
            format!("agenda {kind} export {} bytes", body.len()),
            true,
            "plan only; nothing printed or written",
        );
        Ok((kind.to_string(), body.len(), body))
    }

    /// Leap-31: birthday/anniversary generation plan against
    /// a cloned store (dedupe preview). Plan only; creating
    /// events is a GUI confirm action.
    pub fn birthday_plan(
        &mut self,
        contacts: &[crate::leap31::ContactDate],
        calendar_id: &str,
        from_unix: i64,
        now: i64,
    ) -> Result<crate::leap31::BirthdayPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "birthday_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let mut cloned = self.store.clone();
        let from = DateTime::from_epoch_seconds_utc(from_unix).date;
        let plan =
            crate::leap31::generate_contact_date_events(&mut cloned, contacts, calendar_id, from);
        self.log(
            now,
            "birthday_plan",
            format!("{} (plan only; nothing created)", plan.summary()),
            true,
            "plan only; nothing created",
        );
        Ok(plan)
    }

    /// Leap-32 resource directory list. Read only.
    pub fn resource_list(&mut self, now: i64) -> Result<Vec<crate::leap32::Resource>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "resource_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = self.resources.resources.clone();
        self.log(
            now,
            "resource_list",
            self.resources.summary(),
            true,
            "read-only list; local model",
        );
        Ok(out)
    }

    /// Leap-32 resource availability/conflict assessment
    /// for a window. Assess only.
    pub fn resource_assess(
        &mut self,
        resource_id: &str,
        from_unix: i64,
        to_unix: i64,
        now: i64,
    ) -> Result<Vec<crate::leap32::ResourceConflict>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "resource_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if self.resources.resource(resource_id).is_none() {
            return Err(format!("no resource {resource_id}"));
        }
        let conflicts = self.resources.conflicts_for(
            resource_id,
            DateTime::from_epoch_seconds_utc(from_unix),
            DateTime::from_epoch_seconds_utc(to_unix.max(from_unix)),
            "",
        );
        self.log(
            now,
            "resource_assess",
            format!("{resource_id}: {} conflict(s) in window", conflicts.len()),
            true,
            "assess only",
        );
        Ok(conflicts)
    }

    /// Leap-32 booking-request plan. Plan only; nothing sent.
    pub fn resource_book_plan(
        &mut self,
        resource_id: &str,
        event_id: &str,
        from_unix: i64,
        to_unix: i64,
        attendees: u32,
        now: i64,
    ) -> Result<crate::leap32::BookingPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "resource_book_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let title = self
            .store
            .event(event_id)
            .map(|e| e.title.clone())
            .unwrap_or_else(|| event_id.to_string());
        let plan = self.resources.plan_booking(
            resource_id,
            event_id,
            &title,
            DateTime::from_epoch_seconds_utc(from_unix),
            DateTime::from_epoch_seconds_utc(to_unix),
            attendees,
        )?;
        self.log(
            now,
            "resource_book_plan",
            plan.summary(),
            true,
            "plan only; nothing sent or booked",
        );
        Ok(plan)
    }

    /// Leap-32 confirmed local resource booking.
    /// Always-confirm; refuses on conflict unless forced.
    pub fn resource_book_apply(
        &mut self,
        resource_id: &str,
        event_id: &str,
        from_unix: i64,
        to_unix: i64,
        force: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("resource_book_apply", confirmed, now)?;
        let title = self
            .store
            .event(event_id)
            .map(|e| e.title.clone())
            .unwrap_or_else(|| event_id.to_string());
        let id = self.resources.book(
            resource_id,
            event_id,
            &title,
            DateTime::from_epoch_seconds_utc(from_unix),
            DateTime::from_epoch_seconds_utc(to_unix),
            force,
        )?;
        self.log(
            now,
            "resource_book_apply",
            format!("booked {resource_id} for {event_id} as {id} (local)"),
            true,
            "cancel the booking to undo",
        );
        Ok(id)
    }

    /// Leap-32 sharing assessment: invitees, roles, status,
    /// delegation, decision previews. Assess only.
    pub fn sharing_assess(
        &mut self,
        calendar_id: &str,
        now: i64,
    ) -> Result<Vec<crate::leap32::CalendarInvitee>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "sharing_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let cal = if calendar_id.trim().is_empty() {
            self.store
                .calendars
                .first()
                .map(|c| c.id.clone())
                .ok_or("no calendar")?
        } else {
            calendar_id.to_string()
        };
        let out: Vec<crate::leap32::CalendarInvitee> = self
            .sharing_book
            .invitees_for(&cal)
            .into_iter()
            .cloned()
            .collect();
        self.log(
            now,
            "sharing_assess",
            self.sharing_book.summary(&cal),
            true,
            "assess only; local model, no server sync",
        );
        Ok(out)
    }

    /// Leap-32 sharing change plan (grant/revoke decision
    /// preview). Plan only.
    pub fn sharing_plan(
        &mut self,
        calendar_id: &str,
        address: &str,
        role: &str,
        now: i64,
    ) -> Result<crate::leap32::SharingPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "sharing_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let new_role = if role.trim().is_empty() || role == "revoke" {
            None
        } else {
            Some(
                crate::sharing::SharePermission::parse(role)
                    .ok_or_else(|| format!("unknown role {role:?}"))?,
            )
        };
        let plan = self
            .sharing_book
            .plan_change(calendar_id, address, new_role);
        self.log(
            now,
            "sharing_plan",
            plan.summary(),
            true,
            "plan only; nothing granted, revoked, or sent",
        );
        Ok(plan)
    }

    /// Leap-32 apply a sharing role change/revoke.
    /// Always-confirm; local record only.
    pub fn sharing_apply(
        &mut self,
        calendar_id: &str,
        address: &str,
        role: &str,
        act_on_behalf: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("sharing_apply", confirmed, now)?;
        let new_role = if role.trim().is_empty() || role == "revoke" {
            None
        } else {
            Some(
                crate::sharing::SharePermission::parse(role)
                    .ok_or_else(|| format!("unknown role {role:?}"))?,
            )
        };
        // Split borrow: sharing_book + shares are distinct fields.
        let mut shares = std::mem::take(&mut self.shares);
        let result = self.sharing_book.apply_change(
            &mut shares,
            calendar_id,
            address,
            new_role,
            act_on_behalf,
            now,
        );
        self.shares = shares;
        let out = result?;
        self.log(
            now,
            "sharing_apply",
            out.clone(),
            true,
            "revoke or re-grant to undo (local record)",
        );
        Ok(out)
    }

    /// Leap-32 year activity heatmap assessment. Assess only.
    pub fn year_heatmap_assess(
        &mut self,
        year: i32,
        category: &str,
        now: i64,
    ) -> Result<crate::leap32::YearHeatmap, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "year_heatmap_assess",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let today = DateTime::from_epoch_seconds_utc(now).date;
        let year = if year == 0 { today.year } else { year };
        let filter = if category.trim().is_empty() {
            None
        } else {
            Some(category)
        };
        let heat = crate::leap32::year_heatmap(&self.store, year, today, filter);
        self.log(
            now,
            "year_heatmap_assess",
            heat.summary(),
            true,
            "assess only",
        );
        Ok(heat)
    }

    /// Leap-33 booking-picker plan: event + resource with
    /// conflict check. Plan only.
    pub fn booking_picker_plan(
        &mut self,
        event_id: &str,
        resource_id: &str,
        now: i64,
    ) -> Result<crate::leap32::BookingPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "booking_picker_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let plan = crate::leap33::plan_picker_booking(
            &self.resources,
            &self.store,
            event_id,
            resource_id,
            None,
        )?;
        self.log(
            now,
            "booking_picker_plan",
            plan.summary(),
            true,
            "plan only; nothing booked or sent",
        );
        Ok(plan)
    }

    /// Leap-33 create a new sharing invitee (validated,
    /// owner excluded). Always-confirm; local record only.
    pub fn invitee_create(
        &mut self,
        calendar_id: &str,
        address: &str,
        role: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("invitee_create", confirmed, now)?;
        let cal = if calendar_id.trim().is_empty() {
            self.store
                .calendars
                .first()
                .map(|c| c.id.clone())
                .ok_or("no calendar")?
        } else {
            calendar_id.to_string()
        };
        let role = crate::sharing::SharePermission::parse(role)
            .ok_or_else(|| format!("unknown role {role:?}"))?;
        let out = crate::leap33::create_invitee(
            &mut self.sharing_book,
            &cal,
            address,
            role,
            role == crate::sharing::SharePermission::Editor,
        )?;
        self.log(
            now,
            "invitee_create",
            out.clone(),
            true,
            "revoke the invitee to undo (local record)",
        );
        Ok(out)
    }

    /// Leap-33 list event attachments (scan state honest).
    pub fn event_attachment_list(
        &mut self,
        event_id: &str,
        now: i64,
    ) -> Result<Vec<crate::leap33::EventAttachment>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "event_attachment_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out: Vec<_> = self
            .leap33_state
            .attachments
            .for_event(event_id)
            .into_iter()
            .cloned()
            .collect();
        self.log(
            now,
            "event_attachment_list",
            self.leap33_state.attachments.summary(),
            true,
            "read-only list",
        );
        Ok(out)
    }

    /// Leap-33 attach a file reference to an event.
    /// Always-confirm; reference only, no file read/write.
    pub fn event_attachment_add(
        &mut self,
        event_id: &str,
        name: &str,
        reference: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("event_attachment_add", confirmed, now)?;
        if self.store.event(event_id).is_none() {
            return Err(format!("no event {event_id}"));
        }
        self.leap33_state
            .attachments
            .add(crate::leap33::EventAttachment {
                event_id: event_id.into(),
                name: name.into(),
                media_type: "application/octet-stream".into(),
                reference: Some(reference.into()),
                inline: Vec::new(),
                size_bytes: 0,
                scan_state: crate::leap33::ScanState::Unknown,
            })?;
        let out = format!("attached {name} by reference to {event_id}; scan state unknown");
        self.log(
            now,
            "event_attachment_add",
            out.clone(),
            true,
            "remove the attachment to undo",
        );
        Ok(out)
    }

    /// Leap-33 advanced event search/filter. Sensitive read.
    pub fn event_search_filter(
        &mut self,
        text: &str,
        attendee: &str,
        location: &str,
        category: &str,
        now: i64,
    ) -> Result<Vec<String>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "event_search_filter",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let filter = crate::leap33::EventFilter {
            text: text.into(),
            attendee: attendee.into(),
            location: location.into(),
            category: category.into(),
            ..crate::leap33::EventFilter::default()
        };
        let hits = crate::leap33::search_events_filtered(&self.store, &filter, 50);
        let out: Vec<String> = hits
            .iter()
            .map(|e| format!("{} {} {}", e.id, e.start.iso(), e.title))
            .collect();
        self.log(
            now,
            "event_search_filter",
            format!("{}: {} hit(s)", filter.summary(), out.len()),
            true,
            "read-only search",
        );
        Ok(out)
    }

    /// Leap-33 planner move/resize plan with conflict
    /// re-check. Plan only.
    pub fn planner_move_plan(
        &mut self,
        event_id: &str,
        minutes: i64,
        now: i64,
    ) -> Result<crate::leap33::PlannerPlan, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "planner_move_plan",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let plan = crate::leap33::plan_planner_move(
            &self.store,
            event_id,
            crate::leap33::PlannerMove::MoveByMinutes(minutes),
        )?;
        self.log(
            now,
            "planner_move_plan",
            plan.summary(),
            true,
            "plan only; nothing moved",
        );
        Ok(plan)
    }

    /// Leap-33 confirmed planner move. Always-confirm;
    /// conflicts refuse unless forced.
    pub fn planner_move_apply(
        &mut self,
        event_id: &str,
        minutes: i64,
        force: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("planner_move_apply", confirmed, now)?;
        let plan = crate::leap33::plan_planner_move(
            &self.store,
            event_id,
            crate::leap33::PlannerMove::MoveByMinutes(minutes),
        )?;
        let out = crate::leap33::apply_planner_move(&mut self.store, &plan, true, force)?;
        self.log(
            now,
            "planner_move_apply",
            out.clone(),
            true,
            "move it back to undo",
        );
        Ok(out)
    }

    /// Leap-33 dual-zone travel time for an event. Read only.
    pub fn travel_dual_zone(
        &mut self,
        event_id: &str,
        home_zone: &str,
        travel_zone: &str,
        now: i64,
    ) -> Result<crate::leap33::DualZoneTime, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "travel_dual_zone",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let event = self
            .store
            .event(event_id)
            .ok_or_else(|| format!("no event {event_id}"))?;
        let mode = crate::leap33::TravelMode {
            home_zone: if home_zone.trim().is_empty() {
                "America/New_York".into()
            } else {
                home_zone.into()
            },
            travel_zone: if travel_zone.trim().is_empty() {
                "Europe/London".into()
            } else {
                travel_zone.into()
            },
            enabled: true,
        };
        let problems = mode.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        let out = crate::leap33::dual_zone_time(event, &mode);
        self.log(
            now,
            "travel_dual_zone",
            out.summary(),
            true,
            "read-only conversion",
        );
        Ok(out)
    }

    /// Leap-33 reminder escalation list (snooze/dismiss/
    /// overdue). Sensitive read.
    pub fn reminder_escalation_list(
        &mut self,
        now: i64,
    ) -> Result<Vec<crate::leap33::ReminderEscalation>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "reminder_escalation_list",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let at = DateTime::from_epoch_seconds_utc(now);
        let out = crate::leap33::reminder_escalations(
            &self.store,
            at,
            14,
            &self.leap33_state.escalations,
        );
        self.log(
            now,
            "reminder_escalation_list",
            format!("{} escalation row(s)", out.len()),
            true,
            "read-only list",
        );
        Ok(out)
    }

    /// Leap-33 snooze/dismiss a reminder escalation.
    /// Always-confirm.
    pub fn reminder_escalation_apply(
        &mut self,
        event_id: &str,
        minutes_before: i64,
        action: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("reminder_escalation_apply", confirmed, now)?;
        let at = DateTime::from_epoch_seconds_utc(now);
        let out = match action {
            "dismiss" => self
                .leap33_state
                .escalations
                .dismiss(event_id, minutes_before),
            _ => self.leap33_state.escalations.snooze(
                event_id,
                minutes_before,
                at.add_days(1),
                at,
            )?,
        };
        self.log(
            now,
            "reminder_escalation_apply",
            out.clone(),
            true,
            "dismiss/snooze again to change state",
        );
        Ok(out)
    }

    /// Leap-34 meeting-load analytics over visible
    /// calendars. Sensitive read.
    pub fn meeting_load(
        &mut self,
        days: i64,
        now: i64,
    ) -> Result<crate::leap34::MeetingLoad, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "meeting_load",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::meeting_load(
            &self.store,
            DateTime::from_epoch_seconds_utc(now),
            days,
            9,
            17,
        );
        self.log(
            now,
            "meeting_load",
            out.summary(),
            true,
            "read only; visible calendars, wall-clock",
        );
        Ok(out)
    }

    /// Leap-34 focus-block finder (free work-hour blocks).
    pub fn focus_blocks(
        &mut self,
        days: i64,
        min_minutes: i64,
        now: i64,
    ) -> Result<Vec<crate::leap34::FreeBlock>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "focus_blocks",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::focus_blocks(
            &self.store,
            DateTime::from_epoch_seconds_utc(now),
            days,
            min_minutes,
            9,
            17,
            false,
        );
        self.log(
            now,
            "focus_blocks",
            format!("{} focus block(s)", out.len()),
            true,
            "read only; nothing booked",
        );
        Ok(out)
    }

    /// Leap-34 book a focus block (slot re-checked free).
    /// Always-confirm.
    pub fn focus_block_apply(
        &mut self,
        calendar_id: &str,
        start_unix: i64,
        minutes: i64,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("focus_block_apply", confirmed, now)?;
        let id = crate::leap34::book_focus_block(
            &mut self.store,
            calendar_id,
            DateTime::from_epoch_seconds_utc(start_unix),
            minutes,
            "Focus time",
        )?;
        self.log(
            now,
            "focus_block_apply",
            format!("focus event {id} booked"),
            true,
            "delete the focus event to undo",
        );
        Ok(id)
    }

    /// Leap-34 RSVP tracker from stored PARTSTATs.
    pub fn rsvp_tracker(
        &mut self,
        days: i64,
        now: i64,
    ) -> Result<Vec<crate::leap34::RsvpRow>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "rsvp_tracker",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out =
            crate::leap34::rsvp_tracker(&self.store, DateTime::from_epoch_seconds_utc(now), days);
        self.log(
            now,
            "rsvp_tracker",
            format!("{} RSVP row(s)", out.len()),
            true,
            "read only; stored PARTSTAT, no reminder sent",
        );
        Ok(out)
    }

    /// Leap-34 alternative free slots near a desired time.
    pub fn conflict_alternatives(
        &mut self,
        desired_unix: i64,
        duration_minutes: i64,
        now: i64,
    ) -> Result<Vec<crate::leap34::AlternativeSlot>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "conflict_alternatives",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::conflict_alternatives(
            &self.store,
            DateTime::from_epoch_seconds_utc(desired_unix),
            duration_minutes,
            9,
            17,
            5,
        );
        self.log(
            now,
            "conflict_alternatives",
            format!("{} alternative slot(s)", out.len()),
            true,
            "suggestions only; nothing moved or booked",
        );
        Ok(out)
    }

    /// Leap-34 recurring-series structural health.
    pub fn series_health(&mut self, now: i64) -> Result<crate::leap34::SeriesHealth, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "series_health",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let out = crate::leap34::series_health(&self.store, DateTime::from_epoch_seconds_utc(now));
        self.log(
            now,
            "series_health",
            out.summary(),
            true,
            "read only; structural facts from stored data",
        );
        Ok(out)
    }

    /// Preview VAVAILABILITY documents from ICS text
    /// (Leap-15, RFC 7953): parse bounded, expand AVAILABLE
    /// periods (RRULE/EXDATE/RDATE) to merged free spans in
    /// `[from, to)`, clipped to each document window, with
    /// validation problems named. Stateless preview like
    /// `task_occurrences`; nothing is imported or mutated
    /// (persisted availability lives in the store meta, which
    /// this facade does not carry).
    pub fn preview_availability(
        &mut self,
        ics_text: &str,
        from: DateTime,
        to: DateTime,
        now: i64,
    ) -> Result<Vec<AvailabilitySummary>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "preview_availability",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if ics_text.len() > MAX_IMPORT_BYTES {
            return Err(format!(
                "availability ICS too large (max {MAX_IMPORT_BYTES} bytes)"
            ));
        }
        if to <= from || from.seconds_until(to) > MAX_WINDOW_DAYS * 86_400 {
            return Err(format!(
                "availability window must be within {MAX_WINDOW_DAYS} days"
            ));
        }
        let docs = crate::vavailability::parse_vavailability(ics_text);
        let out: Vec<AvailabilitySummary> = docs
            .iter()
            .take(MAX_RESULTS)
            .map(|d| AvailabilitySummary {
                uid: d.uid.clone(),
                summary: d.summary.clone(),
                busy_type: d.busy_type,
                priority: d.priority,
                periods: d.periods.len(),
                problems: d.validate(),
                free_spans: d.free_spans(from, to),
                available_minutes: d.available_minutes(from, to),
            })
            .collect();
        self.log(
            now,
            "preview_availability",
            format!(
                "{} availability document(s) previewed from ICS text; nothing imported",
                out.len()
            ),
            true,
            "read-only preview",
        );
        Ok(out)
    }

    // ---------- Leap-26 tasks / journal / presence mutations ----------

    /// List persisted VTODO tasks (Leap-26), sorted with
    /// overdue first. Titles are schedule metadata: read-gated
    /// and audited with counts only. Descriptions are withheld
    /// unless the details grant is held.
    pub fn list_tasks(&mut self, at: DateTime, now: i64) -> Result<Vec<Task>, String> {
        if let Err(e) = self.read_gate() {
            self.log(
                now,
                "list_tasks",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let details = self.permissions.can_read_details;
        let out: Vec<Task> = crate::tasks::sorted_tasks(&self.tasks, at)
            .into_iter()
            .take(MAX_RESULTS)
            .map(|t| {
                let mut task = t.clone();
                if !details {
                    task.description.clear();
                }
                task
            })
            .collect();
        self.log(
            now,
            "list_tasks",
            format!("{} task(s) listed", out.len()),
            true,
            "read-only",
        );
        Ok(out)
    }

    /// Add a VTODO task (control-gated). The uid is allocated
    /// here and never overwrites. Returns the stored task so
    /// the host can undo by deleting it.
    #[allow(clippy::too_many_arguments)]
    pub fn add_task(
        &mut self,
        calendar_id: &str,
        summary: &str,
        description: &str,
        due: Option<DateTime>,
        priority: u8,
        confirmed: bool,
        now: i64,
    ) -> Result<Task, String> {
        self.gate("add_task", confirmed, now)?;
        let refuse = |api: &mut Self, msg: String| {
            api.log(
                now,
                "add_task",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            msg
        };
        if self.store.calendar(calendar_id).is_none() {
            return Err(refuse(self, format!("no calendar with id {calendar_id}")));
        }
        if summary.trim().is_empty() || summary.chars().count() > MAX_EVENT_TITLE_CHARS {
            return Err(refuse(self, "task summary is empty or too long".into()));
        }
        if description.chars().count() > MAX_EVENT_DESCRIPTION_CHARS {
            return Err(refuse(self, "task description too long".into()));
        }
        if priority > 9 {
            return Err(refuse(self, "task priority must be 0..=9".into()));
        }
        self.next_id += 1;
        let uid = format!("task-{}@crabby-calendar", self.next_id);
        let mut task = Task::new(uid, calendar_id, summary.trim());
        task.description = description.to_string();
        task.due = due;
        task.due_all_day = due.is_some();
        task.priority = priority;
        let problems = task.validate();
        if !problems.is_empty() {
            return Err(refuse(self, problems.join("; ")));
        }
        self.tasks.push(task.clone());
        self.log(
            now,
            "add_task",
            format!("task {} added to {calendar_id}", task.uid),
            true,
            "delete the task to undo",
        );
        Ok(task)
    }

    /// Complete (or reopen) a task. Completing a recurring
    /// task advances it to its next occurrence. Returns the
    /// previous task for undo.
    pub fn complete_task(
        &mut self,
        uid: &str,
        completed: bool,
        at: DateTime,
        confirmed: bool,
        now: i64,
    ) -> Result<Task, String> {
        self.gate("complete_task", confirmed, now)?;
        let Some(index) = self.tasks.iter().position(|t| t.uid == uid) else {
            let msg = format!("no task with uid {uid}");
            self.log(
                now,
                "complete_task",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        };
        let previous = self.tasks[index].clone();
        if completed {
            if self.tasks[index].recurrence.is_some() {
                if let Some(next) = self.tasks[index].complete_recurring(at) {
                    self.tasks[index] = next;
                } else {
                    self.tasks[index].complete(at);
                }
            } else {
                self.tasks[index].complete(at);
            }
        } else {
            self.tasks[index].reopen();
        }
        self.log(
            now,
            "complete_task",
            format!(
                "task {uid} {}",
                if completed { "completed" } else { "reopened" }
            ),
            true,
            "restore the previous task state to undo",
        );
        Ok(previous)
    }

    /// Delete a task. Always confirms. Returns the deleted
    /// task for undo.
    pub fn delete_task(&mut self, uid: &str, confirmed: bool, now: i64) -> Result<Task, String> {
        self.gate_inner("delete_task", confirmed, now, true)?;
        let Some(index) = self.tasks.iter().position(|t| t.uid == uid) else {
            let msg = format!("no task with uid {uid}");
            self.log(
                now,
                "delete_task",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        };
        let deleted = self.tasks.remove(index);
        self.log(
            now,
            "delete_task",
            format!("task {uid} deleted"),
            true,
            "re-add the returned task to undo",
        );
        Ok(deleted)
    }

    /// Add a VJOURNAL entry as a draft (control-gated).
    /// Returns the stored entry for undo-by-delete.
    pub fn add_journal_entry(
        &mut self,
        calendar_id: &str,
        summary: &str,
        body: &str,
        starts: DateTime,
        confirmed: bool,
        now: i64,
    ) -> Result<JournalEntry, String> {
        self.gate("add_journal_entry", confirmed, now)?;
        let refuse = |api: &mut Self, msg: String| {
            api.log(
                now,
                "add_journal_entry",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            msg
        };
        if self.store.calendar(calendar_id).is_none() {
            return Err(refuse(self, format!("no calendar with id {calendar_id}")));
        }
        if summary.trim().is_empty() || summary.chars().count() > MAX_EVENT_TITLE_CHARS {
            return Err(refuse(self, "journal summary is empty or too long".into()));
        }
        if body.chars().count() > MAX_EVENT_DESCRIPTION_CHARS {
            return Err(refuse(self, "journal body too long".into()));
        }
        self.next_id += 1;
        let uid = format!("journal-{}@crabby-calendar", self.next_id);
        let mut entry = JournalEntry::new(uid, calendar_id, summary.trim(), starts);
        entry.created = Some(starts);
        if !body.trim().is_empty() {
            entry.add_description(body);
        }
        let problems = entry.validate();
        if !problems.is_empty() {
            return Err(refuse(self, problems.join("; ")));
        }
        self.journal.push(entry.clone());
        self.log(
            now,
            "add_journal_entry",
            format!("journal entry {} added as draft", entry.uid),
            true,
            "delete the entry to undo",
        );
        Ok(entry)
    }

    /// Publish a journal draft (status FINAL). Returns the
    /// previous entry for undo.
    pub fn publish_journal_entry(
        &mut self,
        uid: &str,
        at: DateTime,
        confirmed: bool,
        now: i64,
    ) -> Result<JournalEntry, String> {
        self.gate("publish_journal_entry", confirmed, now)?;
        let Some(index) = self.journal.iter().position(|e| e.uid == uid) else {
            let msg = format!("no journal entry with uid {uid}");
            self.log(
                now,
                "publish_journal_entry",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        };
        let previous = self.journal[index].clone();
        self.journal[index].publish(at);
        self.log(
            now,
            "publish_journal_entry",
            format!("journal entry {uid} published"),
            true,
            "restore the previous entry to undo",
        );
        Ok(previous)
    }

    /// Delete a journal entry. Always confirms. Returns the
    /// deleted entry for undo.
    pub fn delete_journal_entry(
        &mut self,
        uid: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<JournalEntry, String> {
        self.gate_inner("delete_journal_entry", confirmed, now, true)?;
        let Some(index) = self.journal.iter().position(|e| e.uid == uid) else {
            let msg = format!("no journal entry with uid {uid}");
            self.log(
                now,
                "delete_journal_entry",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        };
        let deleted = self.journal.remove(index);
        self.log(
            now,
            "delete_journal_entry",
            format!("journal entry {uid} deleted"),
            true,
            "re-add the returned entry to undo",
        );
        Ok(deleted)
    }

    /// Set the working-location override for one date
    /// (control-gated). Returns the previous location.
    /// Local presence only: nothing is published anywhere.
    pub fn presence_set_location(
        &mut self,
        date: Date,
        location: crate::presence::WorkingLocation,
        confirmed: bool,
        now: i64,
    ) -> Result<crate::presence::WorkingLocation, String> {
        self.gate("presence_set_location", confirmed, now)?;
        let previous = self.presence.locations.location_on(date);
        if !self.presence.locations.set_override(date, location.clone()) {
            let msg = "working-location override list is full".to_string();
            self.log(
                now,
                "presence_set_location",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        self.log(
            now,
            "presence_set_location",
            format!(
                "{} working location set to {}",
                date.iso(),
                location.label()
            ),
            true,
            "set the previous location to undo",
        );
        Ok(previous)
    }

    /// Add an out-of-office block (control-gated). Planning
    /// only: nothing is declined and no auto-reply is sent.
    /// Returns overlapping existing meeting lines.
    pub fn presence_add_ooo(
        &mut self,
        block: crate::presence::OutOfOffice,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.gate("presence_add_ooo", confirmed, now)?;
        if let Err(e) = block.validate() {
            self.log(
                now,
                "presence_add_ooo",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if self.presence.out_of_office.len() >= crate::presence::MAX_OOO_BLOCKS {
            let msg = "out-of-office list is full".to_string();
            self.log(
                now,
                "presence_add_ooo",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        let conflicts: Vec<String> = ooo_conflicts(&self.store, std::slice::from_ref(&block))
            .iter()
            .map(|(occ, _)| format!("{} {}", occ.start.iso(), occ.title))
            .collect();
        self.presence.out_of_office.push(block);
        self.presence.out_of_office.sort_by_key(|b| b.start);
        self.log(
            now,
            "presence_add_ooo",
            format!(
                "out-of-office block added; {} existing meeting(s) overlap (nothing declined or sent)",
                conflicts.len()
            ),
            true,
            "remove the block to undo",
        );
        Ok(conflicts)
    }

    /// Remove an out-of-office block by index (as listed in
    /// the profile). Always confirms. Returns the removed
    /// block for undo.
    pub fn presence_remove_ooo(
        &mut self,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<crate::presence::OutOfOffice, String> {
        self.gate_inner("presence_remove_ooo", confirmed, now, true)?;
        if index >= self.presence.out_of_office.len() {
            let msg = format!("no out-of-office block at index {index}");
            self.log(
                now,
                "presence_remove_ooo",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        let removed = self.presence.out_of_office.remove(index);
        self.log(
            now,
            "presence_remove_ooo",
            "out-of-office block removed".into(),
            true,
            "re-add the returned block to undo",
        );
        Ok(removed)
    }

    /// Add a weekly focus window (control-gated).
    pub fn presence_add_focus(
        &mut self,
        window: crate::presence::FocusWindow,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("presence_add_focus", confirmed, now)?;
        if let Err(e) = window.validate() {
            self.log(
                now,
                "presence_add_focus",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if self.presence.focus.len() >= crate::presence::MAX_FOCUS_WINDOWS {
            let msg = "focus window list is full".to_string();
            self.log(
                now,
                "presence_add_focus",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        self.presence.focus.push(window);
        self.log(
            now,
            "presence_add_focus",
            "focus window added".into(),
            true,
            "remove the window to undo",
        );
        Ok(())
    }

    /// Remove a focus window by index. Always confirms.
    /// Returns the removed window for undo.
    pub fn presence_remove_focus(
        &mut self,
        index: usize,
        confirmed: bool,
        now: i64,
    ) -> Result<crate::presence::FocusWindow, String> {
        self.gate_inner("presence_remove_focus", confirmed, now, true)?;
        if index >= self.presence.focus.len() {
            let msg = format!("no focus window at index {index}");
            self.log(
                now,
                "presence_remove_focus",
                format!("refused: {msg}"),
                false,
                "no state changed",
            );
            return Err(msg);
        }
        let removed = self.presence.focus.remove(index);
        self.log(
            now,
            "presence_remove_focus",
            "focus window removed".into(),
            true,
            "re-add the returned window to undo",
        );
        Ok(removed)
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let p = self.permissions;
        let read_reason = if p.can_read {
            "allowed".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let details_reason = if p.can_read_details {
            "allowed; every details read is audited".to_string()
        } else {
            "permission denied: descriptions/attendees need their own grant".to_string()
        };
        let control_reason = if !p.can_control {
            "permission denied: agent has read-only access".to_string()
        } else if p.require_confirmation {
            "allowed with explicit confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        let delete_reason = if p.can_control {
            "allowed only with explicit confirmation (always required; no trash)".to_string()
        } else {
            "permission denied: agent has read-only access".to_string()
        };
        let info = |name, description, allowed, requires_confirmation, reason: String| ActionInfo {
            name,
            description,
            allowed,
            requires_confirmation,
            reason,
        };
        vec![
            info(
                "list_calendars",
                "List calendars",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "health",
                "Counts-only calendar health with honest limits (no titles/descriptions)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "occurrences_between",
                "Occurrences in a window (max 366 days)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "free_busy",
                "Merged busy intervals in a window (max 366 days, no titles)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "search_events",
                "Search series by title/location (descriptions too, audited, with details grant)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "search_journal",
                "Search/list journal entries (description text only with details grant, audited)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "task_occurrences",
                "Preview VTODO tasks from ICS text with EXDATE/RDATE applied (stateless, nothing imported)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "task_dependencies",
                "Preview VTODO RELATED-TO dependencies, blocked-by/ready state and cycles from ICS text (stateless, nothing imported)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "find_meeting_slots",
                "Find scored meeting slots across attendees (own timezone/working hours each; tentative holds merged in; nothing booked)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "parse_freebusy",
                "Parse VFREEBUSY text strictly and summarise components (stateless, nothing imported)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "audit_conflicts",
                "Audit own calendars for double-booking: overlap pairs/clusters, double-booked minutes, outside-working-hours, per-calendar load (ids/times only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "calendar_day_loads",
                "Per-working-day free/busy load: busy/free minutes, longest free block, fragmentation, utilization",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "suggest_conflict_resolutions",
                "Ranked move/shrink/decline plans for one conflicted occurrence; planning only, applying is update_event",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_availability",
                "Plan ranked free/busy availability slots (working windows, buffers, all-day/tentative treatment) over the store; times only, nothing booked",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "plan_transitions",
                "Plan travel/prep transitions between consecutive events: leg feasibility, leave-by, buffer collisions, proposals (caller travel estimates; unknown locations stay unknown); nothing moved",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "list_tentative_holds",
                "List tentative scheduling holds (due holds expire first)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "place_tentative_hold",
                "Place a tentative hold (BUSY-TENTATIVE until confirmed, released, or expired)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "release_tentative_hold",
                "Release a tentative or confirmed hold",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "upcoming_reminders",
                "Upcoming reminder triggers, capped (titles only with details grant, audited)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "get_event",
                "Read one event with description/attendees (audited)",
                p.can_read_details,
                false,
                details_reason.clone(),
            ),
            info(
                "export_ics",
                "Export a calendar as ICS (audited)",
                p.can_read_details,
                false,
                details_reason.clone(),
            ),
            info(
                "export_jscalendar",
                "Export a calendar as a JSCalendar Group (RFC 8984, audited)",
                p.can_read_details,
                false,
                details_reason,
            ),
            info(
                "create_calendar",
                "Create a calendar (unique name; no calendar deletion verb)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "create_event",
                "Create an event (never overwrites)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "plan_series_split",
                "Dry-run splitting a recurring series at an occurrence (this and following): occurrences kept, exceptions migrated, truncation; nothing changed",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "preview_availability",
                "Preview VAVAILABILITY documents (RFC 7953) from ICS text: merged free spans in a window, busy type, validation problems; stateless, nothing imported",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "split_series",
                "Split a recurring series at an occurrence: truncate the original, start a new series under the edit, re-home later exceptions",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "list_shares",
                "List calendar sharing/delegation grants (grantee addresses; details grant, audited; local grants, no server ACL claimed)",
                p.can_read && p.can_read_details,
                false,
                read_reason.clone(),
            ),
            info(
                "grant_share",
                "Grant/update a calendar share (freebusy/viewer/editor-delegate; owner refused locally; always confirms; local grant only)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "revoke_share",
                "Revoke a calendar share grant (always confirms; local grant only)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "export_freebusy",
                "Export a VFREEBUSY document for a window (busy spans only, no titles; audited)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "update_event",
                "Change title/location/description/start/end of an event",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "delete_event",
                "Delete an event series",
                p.can_control,
                true,
                delete_reason,
            ),
            info(
                "import_ics",
                "Import ICS text additively into a calendar (bounded, never overwrites)",
                p.can_control,
                true,
                if p.can_control {
                    "allowed with explicit confirmation on every call".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "import_jscalendar",
                "Import JSCalendar JSON additively into a calendar (bounded, never overwrites, losses reported)",
                p.can_control,
                true,
                if p.can_control {
                    "allowed with explicit confirmation on every call".into()
                } else {
                    control_reason.clone()
                },
            ),
            info(
                "presence_day_brief",
                "Day brief: working location, out-of-office state, event load, planned focus for one date",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "presence_focus_audit",
                "Audit focus windows against meetings: planned vs intruded minutes and intruding meetings",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "presence_ooo_conflicts",
                "List existing meetings inside out-of-office blocks; nothing is declined",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "presence_next_up",
                "Next upcoming occurrence from a wall-clock instant",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "presence_publish_preview",
                "Preview gated presence publishing for a named audience (redacted; nothing sent or exported)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "presence_publish_export",
                "Export the gated presence ICS payload for a named audience (always confirms; nothing sent)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "schedule_discovery_parse",
                "Parse a caller-supplied CalDAV scheduling discovery reply (inbox/outbox/addresses; cross-origin hrefs refused; nothing contacted)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "schedule_response_parse",
                "Parse a caller-supplied schedule-response document (per-recipient status and VFREEBUSY periods; nothing contacted)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "freebusy_query_plan",
                "Plan a CalDAV free/busy query VFREEBUSY object (nothing sent; live query needs the GUI session)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "webcal_subscriptions",
                "List WebCal feed subscriptions with refresh due state (credential-free URLs only)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "add_webcal_subscription",
                "Subscribe to a webcal/https calendar feed (always confirms; creates a read-only calendar, fetch runs in the GUI)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "remove_webcal_subscription",
                "Remove a WebCal subscription with its calendar and events (always confirms)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "timezone_convert",
                "Convert between UTC and a named zone's wall time with selectable DST gap/overlap policies (embedded rules; unknown zones refused)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "vtimezone_generate",
                "Generate a VTIMEZONE component (STANDARD/DAYLIGHT observances, RRULE/RDATE onsets) for a built-in zone",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "conflict_assess",
                "Assess a proposed interval for conflicts (all-day/TRANSP aware) with ranked next-free-slot suggestions; plan only, nothing changed",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "import_classify",
                "Classify caller-supplied ICS as new/duplicate/updated/conflicting with safe default choices; classify only, applying stays in the GUI preview",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info("poll_list","List Leap-30 scheduling polls (local model; nothing sent)",p.can_read,false,read_reason.clone()),
            info("poll_assess","Assess a scheduling poll: tally ranking, best slot, timezone display, deadline/reminder plan; plan only",p.can_read,false,read_reason.clone()),
            info("poll_finalize","Finalize a scheduling poll into a real event and close it (always confirms; invitations never sent automatically)",p.can_control,true,control_reason.clone()),
            info("template_list","List Leap-30 event templates",p.can_read,false,read_reason.clone()),
            info("template_apply_plan","Plan applying an event template at a start time; plan only, nothing created",p.can_read,false,read_reason.clone()),
            info("occurrence_scope_plan","Plan a recurring-occurrence edit/delete scope (this occurrence / this and following / entire series; EXDATE, RECURRENCE-ID, split); plan only, apply always-confirm",p.can_read,false,read_reason.clone()),
            info("category_list","List Leap-31 categories (contrast-checked colours) and calendar sets; list/assess only",p.can_read,false,read_reason.clone()),
            info("working_hours_assess","Assess events outside per-calendar working hours over a range; assess only",p.can_read,false,read_reason.clone()),
            info("ooo_plan","Plan out-of-office decline-new-meetings with message template and conflicts; plan only, nothing declined or sent",p.can_read,false,read_reason.clone()),
            info("travel_assess","Assess travel-time buffer conflicts and departure reminders; assess only, nothing moved",p.can_read,false,read_reason.clone()),
            info("agenda_assess","Assess printable agenda model grouped by day, all-day first; assess only",p.can_read,false,read_reason.clone()),
            info("agenda_export_plan","Plan agenda plain-text/escaped-HTML export; plan only, real printing owed",p.can_read,false,read_reason.clone()),
            info("birthday_plan","Plan birthday/anniversary generation from contact dates with dedupe; plan only, nothing created",p.can_read,false,read_reason.clone()),
            info("resource_list","List rooms/equipment resources with capacity, location, features; read only, local model",p.can_read,false,read_reason.clone()),
            info("resource_assess","Assess resource booking conflicts/availability in a window; assess only",p.can_read,false,read_reason.clone()),
            info("resource_book_plan","Plan a resource booking request with conflicts and capacity check; plan only, nothing sent",p.can_read,false,read_reason.clone()),
            info("resource_book_apply","Book a resource locally for an event; always-confirm, conflicts refuse unless forced",p.can_control,true,control_reason.clone()),
            info("sharing_assess","Assess shared-calendar invitees, roles, status and delegation; assess only, no server sync",p.can_read,false,read_reason.clone()),
            info("sharing_plan","Plan a sharing grant/revoke with permission decision preview (free-busy hides details); plan only",p.can_read,false,read_reason.clone()),
            info("sharing_apply","Apply a sharing role change or revoke locally; always-confirm, no invite sent",p.can_control,true,control_reason.clone()),
            info("year_heatmap_assess","Assess year activity heatmap: per-day intensity, busiest day, streaks, category filter; assess only",p.can_read,false,read_reason.clone()),
            info("booking_picker_plan","Plan booking a resource for a chosen event with conflict check; plan only, nothing sent",p.can_read,false,read_reason.clone()),
            info("invitee_create","Create a new sharing invitee (validated, owner excluded); always-confirm, local record only",p.can_control,true,control_reason.clone()),
            info("event_attachment_list","List event attachments with honest scan state; read only",p.can_read,false,read_reason.clone()),
            info("event_attachment_add","Attach a file reference to an event; always-confirm, no file read or write",p.can_control,true,control_reason.clone()),
            info("event_search_filter","Advanced event search by text/attendee/location/category; sensitive read",p.can_read,false,read_reason.clone()),
            info("planner_move_plan","Plan a planner move/resize with conflict re-check; plan only",p.can_read,false,read_reason.clone()),
            info("planner_move_apply","Apply a planner move; always-confirm, conflicts refuse unless forced",p.can_control,true,control_reason.clone()),
            info("travel_dual_zone","Show an event in home and travel zones (all-day/floating labelled); read only",p.can_read,false,read_reason.clone()),
            info("reminder_escalation_list","List reminder escalations with snooze/dismiss/overdue states; sensitive read",p.can_read,false,read_reason.clone()),
            info("reminder_escalation_apply","Snooze or dismiss a reminder escalation; always-confirm",p.can_control,true,control_reason.clone()),
            info("meeting_load","Meeting-load analytics: hours, back-to-back, gaps, work share; sensitive read",p.can_read,false,read_reason.clone()),
            info("focus_blocks","Free focus blocks inside work hours, longest first; read only",p.can_read,false,read_reason.clone()),
            info("focus_block_apply","Book a focus-time event after re-checking the slot is free; always-confirm",p.can_control,true,control_reason.clone()),
            info("rsvp_tracker","Attendee response tracker from stored PARTSTATs with stale flags; sensitive read",p.can_read,false,read_reason.clone()),
            info("conflict_alternatives","Alternative free slots near a desired time; suggestions only",p.can_read,false,read_reason.clone()),
            info("series_health","Recurring-series health: orphan overrides, exceptions, ending soon; read only",p.can_read,false,read_reason.clone()),
            info(
                "list_tasks",
                "List persisted VTODO tasks, overdue first (descriptions only with details grant; audited)",
                p.can_read,
                false,
                read_reason.clone(),
            ),
            info(
                "add_task",
                "Add a VTODO task to a calendar (uid allocated here, never overwrites)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "complete_task",
                "Complete or reopen a task (recurring tasks advance to the next occurrence; previous state returned)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "delete_task",
                "Delete a task (always confirms; deleted task returned for undo)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "add_journal_entry",
                "Add a VJOURNAL entry as a draft",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "publish_journal_entry",
                "Publish a journal draft (status FINAL; previous entry returned)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "delete_journal_entry",
                "Delete a journal entry (always confirms; deleted entry returned for undo)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "presence_set_location",
                "Set the working-location override for one date (local presence only, nothing published)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "presence_add_ooo",
                "Add an out-of-office block (planning only: nothing declined, no auto-reply sent; overlaps returned)",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "presence_remove_ooo",
                "Remove an out-of-office block by index (always confirms; block returned for undo)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "presence_add_focus",
                "Add a weekly focus window",
                p.can_control,
                p.require_confirmation,
                control_reason.clone(),
            ),
            info(
                "presence_remove_focus",
                "Remove a focus window by index (always confirms; window returned for undo)",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "send_invitation",
                "Prepare an invitation ICS (METHOD:REQUEST) for an event's attendees; returned in-band, never sent (no transport)",
                p.can_read_details && p.can_control,
                true,
                if p.can_read_details && p.can_control {
                    "allowed with explicit confirmation on every call; result is sent=false".into()
                } else {
                    "permission denied: needs details and control grants".into()
                },
            ),
            info(
                "apply_itip_message",
                "Apply an inbound iTIP scheduling message (REQUEST/REPLY/CANCEL/ADD/COUNTER/REFRESH/PUBLISH) with SEQUENCE + organizer checks; always confirms; any reply document is returned, never sent",
                p.can_control,
                true,
                control_reason.clone(),
            ),
            info(
                "build_itip_message",
                "Build an outbound iTIP document (REQUEST/CANCEL/COUNTER/PUBLISH) for an event; returned in-band, never sent (no transport)",
                p.can_read_details && p.can_control,
                true,
                if p.can_read_details && p.can_control {
                    "allowed with explicit confirmation on every call; result is sent=false".into()
                } else {
                    "permission denied: needs details and control grants".into()
                },
            ),
        ]
    }

    fn gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate_inner(
            action,
            confirmed,
            now,
            self.permissions.require_confirmation,
        )
    }

    fn gate_inner(
        &mut self,
        action: &str,
        confirmed: bool,
        now: i64,
        need_confirmation: bool,
    ) -> Result<(), String> {
        if !self.permissions.can_control {
            self.log(
                now,
                action,
                "refused: read-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent has read-only access".into());
        }
        if need_confirmation && !confirmed {
            self.log(
                now,
                action,
                "refused: confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }
        Ok(())
    }

    /// Additive ICS import from in-band text (never a path):
    /// parses with the app's own ICS parser, adds events to an
    /// existing calendar, skips ids that already exist (never
    /// overwrites), and caps input size and event count.
    /// Always confirms. Returns `(imported_ids, skipped,
    /// warnings)` so the host can undo by deleting exactly the
    /// imported ids. Attendees in the ICS are kept as data on
    /// the event; no invitation is ever sent.
    pub fn import_ics(
        &mut self,
        calendar_id: &str,
        ics_text: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(Vec<String>, usize, Vec<String>), String> {
        self.gate_inner("import_ics", confirmed, now, true)?;
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "import_ics", detail, false, "no state changed");
            err
        };
        if ics_text.len() > MAX_IMPORT_BYTES {
            return Err(refuse(
                self,
                format!("refused import into {calendar_id}: input too large"),
                format!("ICS input too large (max {MAX_IMPORT_BYTES} bytes)"),
            ));
        }
        let Some(calendar) = self.store.calendar(calendar_id).cloned() else {
            return Err(refuse(
                self,
                format!("no calendar {calendar_id}"),
                format!("no calendar with id {calendar_id}"),
            ));
        };
        let parsed = match parse_ics(ics_text, calendar_id, &calendar.name, &calendar.color_hex) {
            Ok(parsed) => parsed,
            Err(e) => {
                return Err(refuse(
                    self,
                    format!("refused import into {calendar_id}: unparseable ICS"),
                    format!("cannot parse ICS: {e:?}"),
                ))
            }
        };
        if parsed.events.len() > MAX_IMPORT_EVENTS {
            return Err(refuse(
                self,
                format!(
                    "refused import into {calendar_id}: {} events over cap",
                    parsed.events.len()
                ),
                format!("ICS has too many events (max {MAX_IMPORT_EVENTS} per import)"),
            ));
        }
        let mut imported: Vec<String> = Vec::new();
        let mut skipped = 0usize;
        for mut event in parsed.events {
            event.calendar_id = calendar_id.to_string();
            if event.id.is_empty() || self.store.event(&event.id).is_some() {
                skipped += 1;
                continue;
            }
            let id = event.id.clone();
            self.store.add_event(event);
            imported.push(id);
        }
        self.log(
            now,
            "import_ics",
            format!(
                "imported {} events into {calendar_id} ({skipped} skipped as duplicates)",
                imported.len()
            ),
            true,
            "delete the imported events to undo",
        );
        Ok((imported, skipped, parsed.warnings))
    }

    /// Import JSCalendar (RFC 8984) JSON additively into a
    /// calendar: same gate, caps and dedupe as
    /// [`Self::import_ics`], with conversion losses
    /// returned as warnings. Always confirms.
    pub fn import_jscalendar(
        &mut self,
        calendar_id: &str,
        json_text: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<(Vec<String>, usize, Vec<String>), String> {
        self.gate_inner("import_jscalendar", confirmed, now, true)?;
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "import_jscalendar", detail, false, "no state changed");
            err
        };
        if json_text.len() > MAX_IMPORT_BYTES {
            return Err(refuse(
                self,
                format!("refused import into {calendar_id}: input too large"),
                format!("JSCalendar input too large (max {MAX_IMPORT_BYTES} bytes)"),
            ));
        }
        if self.store.calendar(calendar_id).is_none() {
            return Err(refuse(
                self,
                format!("no calendar {calendar_id}"),
                format!("no calendar with id {calendar_id}"),
            ));
        }
        let report = match import_jscalendar(json_text, calendar_id) {
            Ok(report) => report,
            Err(e) => {
                return Err(refuse(
                    self,
                    format!("refused import into {calendar_id}: unparseable JSCalendar"),
                    format!("cannot parse JSCalendar: {e}"),
                ))
            }
        };
        if report.events.len() > MAX_IMPORT_EVENTS {
            return Err(refuse(
                self,
                format!(
                    "refused import into {calendar_id}: {} events over cap",
                    report.events.len()
                ),
                format!("JSCalendar has too many events (max {MAX_IMPORT_EVENTS} per import)"),
            ));
        }
        let mut imported: Vec<String> = Vec::new();
        let mut skipped = 0usize;
        for mut event in report.events {
            event.calendar_id = calendar_id.to_string();
            if event.id.is_empty() || self.store.event(&event.id).is_some() {
                skipped += 1;
                continue;
            }
            let id = event.id.clone();
            self.store.add_event(event);
            imported.push(id);
        }
        self.log(
            now,
            "import_jscalendar",
            format!(
                "imported {} JSCalendar events into {calendar_id} ({skipped} skipped as duplicates)",
                imported.len()
            ),
            true,
            "delete the imported events to undo",
        );
        Ok((imported, skipped, report.losses))
    }

    /// Create a calendar. Same gate as `create_event` (control
    /// permission, confirmation when the host requires it) and
    /// every refusal is audited. The name is trimmed, must be
    /// non-empty and at most [`MAX_CALENDAR_NAME_CHARS`] chars,
    /// and must not duplicate an existing calendar name
    /// case-insensitively. `color_hex` must be `#RRGGBB` when
    /// given (stored upper-cased; defaults to
    /// [`DEFAULT_CALENDAR_COLOR_HEX`]).
    /// `default_reminder_minutes` must be within
    /// `0..=`[`MAX_DEFAULT_REMINDER_MINUTES`] when given
    /// (defaults to [`DEFAULT_CALENDAR_REMINDER_MINUTES`]).
    /// The id is allocated here and never collides, so the raw
    /// store's replace-by-id cannot overwrite a calendar. There
    /// is no calendar deletion in this facade, so creation
    /// cannot be undone through it.
    pub fn create_calendar(
        &mut self,
        name: &str,
        color_hex: Option<&str>,
        default_reminder_minutes: Option<i64>,
        confirmed: bool,
        now: i64,
    ) -> Result<Calendar, String> {
        self.gate("create_calendar", confirmed, now)?;
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "create_calendar", detail, false, "no state changed");
            err
        };
        let name = name.trim();
        if name.is_empty() {
            return Err(refuse(
                self,
                "refused calendar with empty name".into(),
                "calendar name must not be empty".into(),
            ));
        }
        if name.chars().count() > MAX_CALENDAR_NAME_CHARS {
            return Err(refuse(
                self,
                format!(
                    "refused overlong calendar name ({} chars)",
                    name.chars().count()
                ),
                format!("calendar name too long (max {MAX_CALENDAR_NAME_CHARS} characters)"),
            ));
        }
        if name.chars().any(char::is_control) {
            return Err(refuse(
                self,
                "refused calendar name with control characters".into(),
                "calendar name must not contain control characters".into(),
            ));
        }
        if self
            .store
            .calendars
            .iter()
            .any(|c| c.name.trim().to_lowercase() == name.to_lowercase())
        {
            return Err(refuse(
                self,
                format!("refused duplicate calendar name {name:?}"),
                format!("a calendar named {name:?} already exists"),
            ));
        }
        let color_hex = match color_hex {
            None => DEFAULT_CALENDAR_COLOR_HEX.to_string(),
            Some(raw) => {
                let hex = raw.strip_prefix('#').unwrap_or("");
                if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(refuse(
                        self,
                        format!("refused bad calendar colour {raw:?}"),
                        format!("color_hex must be #RRGGBB, got {raw:?}"),
                    ));
                }
                format!("#{}", hex.to_ascii_uppercase())
            }
        };
        let default_reminder_minutes = match default_reminder_minutes {
            None => Some(DEFAULT_CALENDAR_REMINDER_MINUTES),
            Some(minutes) if (0..=MAX_DEFAULT_REMINDER_MINUTES).contains(&minutes) => Some(minutes),
            Some(minutes) => {
                return Err(refuse(
                    self,
                    format!("refused default reminder {minutes} minutes"),
                    format!(
                        "default_reminder_minutes must be between 0 and {MAX_DEFAULT_REMINDER_MINUTES}"
                    ),
                ));
            }
        };
        let id = loop {
            let candidate = format!("agent-calendar-{}", self.next_id);
            self.next_id += 1;
            if self.store.calendar(&candidate).is_none() {
                break candidate;
            }
        };
        let mut calendar = Calendar::new(&id, name, &color_hex);
        calendar.default_reminder_minutes = default_reminder_minutes;
        self.store.add_calendar(calendar.clone());
        self.log(
            now,
            "create_calendar",
            format!(
                "calendar {id} {name:?} colour {color_hex} default reminder {default_reminder_minutes:?} minutes"
            ),
            true,
            "no calendar deletion in this facade; remove it in the app to undo",
        );
        Ok(calendar)
    }

    fn check_event_fields(
        title: Option<&str>,
        location: Option<&str>,
        description: Option<&str>,
    ) -> Result<(), String> {
        for (field, value, cap) in [
            ("title", title, MAX_EVENT_TITLE_CHARS),
            ("location", location, MAX_EVENT_LOCATION_CHARS),
            ("description", description, MAX_EVENT_DESCRIPTION_CHARS),
        ] {
            if let Some(value) = value {
                if value.chars().count() > cap {
                    return Err(format!("{field} too long (max {cap} characters)"));
                }
                if value
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t')
                {
                    return Err(format!("{field} must not contain control characters"));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_event(
        &mut self,
        calendar_id: &str,
        title: &str,
        start: DateTime,
        end: DateTime,
        location: &str,
        description: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        self.gate("create_event", confirmed, now)?;
        if let Err(e) = Self::check_event_fields(Some(title), Some(location), Some(description)) {
            self.log(
                now,
                "create_event",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if self.store.calendar(calendar_id).is_none() {
            self.log(
                now,
                "create_event",
                format!("no calendar {calendar_id}"),
                false,
                "no state changed",
            );
            return Err(format!("no calendar with id {calendar_id}"));
        }
        // Allocate an id that cannot collide with an existing
        // series: the raw store replaces by id, and an agent
        // create must never silently overwrite the user's event.
        let id = loop {
            let candidate = format!("agent-event-{}", self.next_id);
            self.next_id += 1;
            if self.store.event(&candidate).is_none() {
                break candidate;
            }
        };
        let mut event = Event::new(&id, calendar_id, title, start, end);
        event.location = location.to_string();
        event.description = description.to_string();
        let problems = event.validate();
        if !problems.is_empty() {
            self.log(
                now,
                "create_event",
                format!("invalid event {title:?}: {}", problems.join("; ")),
                false,
                "no state changed",
            );
            return Err(format!("invalid event: {}", problems.join("; ")));
        }
        self.store.add_event(event);
        self.log(
            now,
            "create_event",
            format!(
                "event {id} {title:?} on {calendar_id} {}..{}",
                start.iso(),
                end.iso()
            ),
            true,
            "delete the event to undo",
        );
        Ok(id)
    }

    /// Change the plain fields of an existing series. Recurrence,
    /// reminders, attendees and timezone are not agent-editable;
    /// they are preserved untouched.
    #[allow(clippy::too_many_arguments)]
    pub fn update_event(
        &mut self,
        id: &str,
        title: Option<&str>,
        location: Option<&str>,
        description: Option<&str>,
        start: Option<DateTime>,
        end: Option<DateTime>,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("update_event", confirmed, now)?;
        if let Err(e) = Self::check_event_fields(title, location, description) {
            self.log(
                now,
                "update_event",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        let Some(before) = self.store.event(id).cloned() else {
            self.log(
                now,
                "update_event",
                format!("no event {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no event with id {id}"));
        };
        let mut event = before.clone();
        if let Some(t) = title {
            event.title = t.to_string();
        }
        if let Some(l) = location {
            event.location = l.to_string();
        }
        if let Some(d) = description {
            event.description = d.to_string();
        }
        if let Some(s) = start {
            event.start = s;
        }
        if let Some(e) = end {
            event.end = e;
        }
        let problems = event.validate();
        if !problems.is_empty() {
            self.log(
                now,
                "update_event",
                format!("invalid update for {id}: {}", problems.join("; ")),
                false,
                "no state changed",
            );
            return Err(format!("invalid event: {}", problems.join("; ")));
        }
        self.store.add_event(event);
        self.log(
            now,
            "update_event",
            format!(
                "event {id} {:?} {}..{} -> {:?} {}..{}",
                before.title,
                before.start.iso(),
                before.end.iso(),
                title.unwrap_or(&before.title),
                start.unwrap_or(before.start).iso(),
                end.unwrap_or(before.end).iso()
            ),
            true,
            "update it back to the recorded values to undo",
        );
        Ok(())
    }

    pub fn delete_event(&mut self, id: &str, confirmed: bool, now: i64) -> Result<(), String> {
        // No trash in the calendar: confirmation always required.
        self.gate_inner("delete_event", confirmed, now, true)?;
        let Some(event) = self.store.event(id).cloned() else {
            self.log(
                now,
                "delete_event",
                format!("no event {id}"),
                false,
                "no state changed",
            );
            return Err(format!("no event with id {id}"));
        };
        // Deleting a master deletes its overrides too; deleting
        // an override component deletes only that component.
        let removed = if event.is_override() {
            self.store.remove_event(id);
            1
        } else {
            self.store.remove_series(event.uid())
        };
        let recurrence = event
            .recurrence
            .as_ref()
            .map(|r| format!(", {}", r.describe()))
            .unwrap_or_default();
        self.log(
            now,
            "delete_event",
            format!(
                "deleted event {id} {:?} on {} {}..{}{} ({removed} component(s))",
                event.title,
                event.calendar_id,
                event.start.iso(),
                event.end.iso(),
                recurrence
            ),
            true,
            "no trash: recreate the event from this audit entry to undo",
        );
        Ok(())
    }

    /// Apply an inbound iTIP scheduling message (RFC 5546,
    /// Leap-15) to the store: SEQUENCE ordering (stale
    /// updates reported, never applied), organizer identity
    /// checks, attendee PARTSTAT recording on REPLY, instance
    /// CANCEL/ADD, COUNTER recorded without mutating the
    /// event. Always confirms (it can move or cancel
    /// meetings); input is size-capped like `import_ics`.
    /// Any reply document in the outcomes is returned to the
    /// caller, never sent — this facade has no transport.
    pub fn apply_itip_message(
        &mut self,
        calendar_id: &str,
        ics_text: &str,
        my_address: &str,
        dtstamp_utc: DateTime,
        confirmed: bool,
        now: i64,
    ) -> Result<Vec<ItipOutcome>, String> {
        self.gate_inner("apply_itip_message", confirmed, now, true)?;
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "apply_itip_message", detail, false, "no state changed");
            err
        };
        if ics_text.len() > MAX_IMPORT_BYTES {
            return Err(refuse(
                self,
                format!("refused iTIP into {calendar_id}: input too large"),
                format!("iTIP input too large (max {MAX_IMPORT_BYTES} bytes)"),
            ));
        }
        if self.store.calendar(calendar_id).is_none() {
            return Err(refuse(
                self,
                format!("no calendar {calendar_id}"),
                format!("no calendar with id {calendar_id}"),
            ));
        }
        match apply_itip(
            &mut self.store,
            ics_text,
            calendar_id,
            my_address,
            dtstamp_utc,
        ) {
            Ok(outcomes) => {
                let summary = outcomes
                    .iter()
                    .map(|o| format!("{:?}/{:?}", o.method, o.action))
                    .collect::<Vec<_>>()
                    .join(", ");
                self.log(
                    now,
                    "apply_itip_message",
                    format!("applied iTIP into {calendar_id}: {summary}"),
                    true,
                    "edit or delete the affected events to undo",
                );
                Ok(outcomes)
            }
            Err(e) => Err(refuse(
                self,
                format!("refused iTIP into {calendar_id}: unparseable"),
                format!("cannot apply iTIP message: {e}"),
            )),
        }
    }

    /// Build an outbound iTIP document for one event
    /// (REQUEST, CANCEL, COUNTER or PUBLISH) and return it
    /// in-band with `sent: false`, like `send_invitation`:
    /// details + control grants, always confirms, audit
    /// carries the event id and method, never addresses.
    /// `counter_start`/`counter_end` are required for COUNTER
    /// (the proposed new time) and ignored otherwise.
    pub fn build_itip_message(
        &mut self,
        id: &str,
        method: &str,
        proposer: &str,
        counter_start: Option<DateTime>,
        counter_end: Option<DateTime>,
        dtstamp_utc: DateTime,
        confirmed: bool,
        now: i64,
    ) -> Result<Invitation, String> {
        let refuse = |api: &mut Self, detail: String, err: String| {
            api.log(now, "build_itip_message", detail, false, "no state changed");
            err
        };
        if !self.permissions.can_read_details {
            return Err(refuse(
                self,
                format!("refused iTIP build for {id}: no details permission"),
                "permission denied: agent may not read attendee addresses".into(),
            ));
        }
        if !self.permissions.can_control {
            return Err(refuse(
                self,
                format!("refused iTIP build for {id}: read-only"),
                "permission denied: agent has read-only access".into(),
            ));
        }
        if !confirmed {
            return Err(refuse(
                self,
                format!("refused iTIP build for {id}: confirmation required"),
                "confirmation required for this action".into(),
            ));
        }
        let Some(parsed) = ItipMethod::from_ics(method) else {
            return Err(refuse(
                self,
                format!("refused iTIP build for {id}: unknown method"),
                format!("unknown iTIP method {method:?}"),
            ));
        };
        let Some(event) = self.store.event(id).cloned() else {
            return Err(refuse(
                self,
                format!("no event {id}"),
                format!("no event with id {id}"),
            ));
        };
        let Some(calendar) = self.store.calendar(&event.calendar_id).cloned() else {
            return Err(refuse(
                self,
                format!("no calendar {} for event {id}", event.calendar_id),
                format!("no calendar with id {}", event.calendar_id),
            ));
        };
        let ics = match parsed {
            ItipMethod::Request => build_request(&calendar, &event, dtstamp_utc),
            ItipMethod::Cancel => build_cancel(&calendar, &event, dtstamp_utc),
            ItipMethod::Publish => build_publish(&calendar, &event, dtstamp_utc),
            ItipMethod::Counter => match (counter_start, counter_end) {
                (Some(start), Some(end)) => {
                    build_counter(&event, proposer, start, end, None, dtstamp_utc)
                }
                _ => {
                    return Err(refuse(
                        self,
                        format!("refused COUNTER for {id}: no proposed time"),
                        "COUNTER needs a proposed start and end".into(),
                    ))
                }
            },
            other => {
                return Err(refuse(
                    self,
                    format!("refused iTIP build for {id}: method not buildable here"),
                    format!(
                        "method {} is built from a reply/refresh flow, not an event",
                        other.ics_name()
                    ),
                ))
            }
        };
        self.log(
            now,
            "build_itip_message",
            format!(
                "prepared iTIP {} for {id} ({} attendee(s), not sent)",
                parsed.ics_name(),
                event.attendees.len()
            ),
            true,
            "nothing was sent; nothing to undo",
        );
        Ok(Invitation {
            event_id: event.id.clone(),
            attendees: event.attendees.clone(),
            ics,
            sent: false,
            warnings: vec![
                "not sent: no mail transport in this facade; send the ICS yourself".into(),
            ],
        })
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::Date;
    use crate::demo::demo_store;

    fn demo_api(perms: AgentPermissions) -> AgentApi {
        let focus = Date::new(2026, 12, 15).unwrap();
        AgentApi::new(demo_store(focus), perms)
    }

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime {
        DateTime::at(Date::new(y, mo, d).unwrap(), h, mi)
    }

    #[test]
    fn itip_verbs_are_gated_and_apply_scheduling_rules() {
        use crate::itip::ItipAction;
        let now = 1_700_000_100;
        let request = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\n\
            BEGIN:VEVENT\r\nUID:agent-itip-1\r\nDTSTAMP:20261220T120000Z\r\n\
            DTSTART:20261221T140000Z\r\nDTEND:20261221T150000Z\r\n\
            SUMMARY:Agent invite\r\nSEQUENCE:0\r\n\
            ORGANIZER:mailto:organizer@example.com\r\n\
            ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:me@example.com\r\n\
            END:VEVENT\r\nEND:VCALENDAR\r\n";
        // Default grant: both verbs refused.
        let mut api = demo_api(AgentPermissions::default());
        assert!(api
            .apply_itip_message(
                "work",
                request,
                "me@example.com",
                at(2026, 12, 20, 12, 0),
                true,
                now
            )
            .is_err());
        let id = api.store.events[0].id.clone();
        assert!(api
            .build_itip_message(
                &id,
                "CANCEL",
                "me@example.com",
                None,
                None,
                at(2026, 12, 20, 12, 0),
                true,
                now
            )
            .is_err());

        let perms = AgentPermissions {
            can_read: true,
            can_read_details: true,
            can_control: true,
            require_confirmation: false,
        };
        let mut api = demo_api(perms);
        // Always confirms even with require_confirmation off.
        assert!(api
            .apply_itip_message(
                "work",
                request,
                "me@example.com",
                at(2026, 12, 20, 12, 0),
                false,
                now
            )
            .is_err());
        let outcomes = api
            .apply_itip_message(
                "work",
                request,
                "me@example.com",
                at(2026, 12, 20, 12, 0),
                true,
                now,
            )
            .unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Created);
        assert!(outcomes[0]
            .reply_ics
            .as_deref()
            .unwrap_or_default()
            .contains("METHOD:REPLY"));
        assert!(api.store.events.iter().any(|e| e.id == "agent-itip-1"));
        // Outbound documents are built, never sent.
        let cancel = api
            .build_itip_message(
                "agent-itip-1",
                "CANCEL",
                "me@example.com",
                None,
                None,
                at(2026, 12, 20, 12, 0),
                true,
                now,
            )
            .unwrap();
        assert!(!cancel.sent);
        assert!(cancel.ics.contains("METHOD:CANCEL"));
        assert!(cancel.ics.contains("STATUS:CANCELLED"));
        // COUNTER without a proposed time, and REPLY as a
        // build method, are refused by name.
        assert!(api
            .build_itip_message(
                "agent-itip-1",
                "COUNTER",
                "me@example.com",
                None,
                None,
                at(2026, 12, 20, 12, 0),
                true,
                now
            )
            .is_err());
        let counter = api
            .build_itip_message(
                "agent-itip-1",
                "COUNTER",
                "me@example.com",
                Some(at(2026, 12, 21, 16, 0)),
                Some(at(2026, 12, 21, 17, 0)),
                at(2026, 12, 20, 12, 0),
                true,
                now,
            )
            .unwrap();
        assert!(counter.ics.contains("METHOD:COUNTER"));
        assert!(api
            .build_itip_message(
                "agent-itip-1",
                "REPLY",
                "me@example.com",
                None,
                None,
                at(2026, 12, 20, 12, 0),
                true,
                now
            )
            .is_err());
        for name in ["apply_itip_message", "build_itip_message"] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }

    #[test]
    fn default_grant_reads_summaries_not_details() {
        let mut api = demo_api(AgentPermissions::default());
        let now = 1_700_000_100;
        assert!(!api.list_calendars().unwrap().is_empty());
        let occ = api
            .occurrences_between(at(2026, 12, 1, 0, 0), at(2027, 1, 1, 0, 0))
            .unwrap();
        assert!(!occ.is_empty());
        // Window cap and inverted window refused.
        assert!(api
            .occurrences_between(at(2026, 1, 1, 0, 0), at(2028, 1, 1, 0, 0))
            .is_err());
        assert!(api
            .occurrences_between(at(2027, 1, 1, 0, 0), at(2026, 1, 1, 0, 0))
            .is_err());
        let id = api.store.events[0].id.clone();
        assert!(api.get_event(&id, now).is_err());
        assert!(api.export_ics("work", at(2026, 12, 15, 0, 0), now).is_err());
        assert!(api
            .create_event(
                "work",
                "Nope",
                at(2026, 12, 16, 9, 0),
                at(2026, 12, 16, 10, 0),
                "",
                "",
                true,
                now
            )
            .is_err());
        assert!(api.delete_event(&id, true, now).is_err());
        assert_eq!(api.audit().len(), 4);
        assert!(api.audit().iter().all(|e| !e.ok));
    }

    #[test]
    fn details_reads_and_export_audited() {
        let perms = AgentPermissions {
            can_read_details: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_100;
        let id = api.store.events[0].id.clone();
        let event = api.get_event(&id, now).unwrap();
        assert_eq!(event.id, id);
        let ics = api.export_ics("work", at(2026, 12, 15, 0, 0), now).unwrap();
        assert!(ics.contains("BEGIN:VCALENDAR"));
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit().iter().all(|e| e.ok));
    }

    #[test]
    fn create_update_delete_flow_never_overwrites() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_details: false,
            can_control: true,
            require_confirmation: false,
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_100;
        let before = api.store.events.len();
        // Unknown calendar and invalid ranges refused, not stored.
        assert!(api
            .create_event(
                "nope",
                "X",
                at(2026, 12, 16, 9, 0),
                at(2026, 12, 16, 10, 0),
                "",
                "",
                false,
                now
            )
            .is_err());
        assert!(api
            .create_event(
                "work",
                "X",
                at(2026, 12, 16, 10, 0),
                at(2026, 12, 16, 9, 0),
                "",
                "",
                false,
                now
            )
            .is_err());
        assert_eq!(api.store.events.len(), before);
        let id = api
            .create_event(
                "work",
                "Agent sync",
                at(2026, 12, 16, 9, 0),
                at(2026, 12, 16, 10, 0),
                "Room 1",
                "notes",
                false,
                now,
            )
            .unwrap();
        assert_eq!(api.store.events.len(), before + 1);
        api.update_event(
            &id,
            Some("Agent sync v2"),
            None,
            None,
            None,
            None,
            false,
            now,
        )
        .unwrap();
        assert_eq!(api.store.event(&id).unwrap().title, "Agent sync v2");
        // Delete always needs confirmation even with it disabled
        // for ordinary control.
        assert!(api.delete_event(&id, false, now).is_err());
        assert!(api.store.event(&id).is_some());
        api.delete_event(&id, true, now).unwrap();
        assert!(api.store.event(&id).is_none());
        let last = api.audit().last().unwrap();
        assert!(last.detail.contains("Agent sync v2"));
        assert!(api.delete_event(&id, true, now).is_err());
    }

    #[test]
    fn search_cannot_probe_descriptions_without_details_grant() {
        let mut api = demo_api(AgentPermissions::default());
        let now = 1_700_000_100;
        // Plant a description-only word on a copy of the store.
        let id = api.store.events[0].id.clone();
        api.store
            .events
            .iter_mut()
            .find(|e| e.id == id)
            .unwrap()
            .description = "zebraunicorn secret plan".into();
        let hits = api
            .search_events("zebraunicorn", at(2026, 12, 15, 0, 0), now)
            .unwrap();
        assert!(hits.is_empty());
        api.permissions.can_read_details = true;
        let hits = api
            .search_events("zebraunicorn", at(2026, 12, 15, 0, 0), now)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "search_events" && e.ok));
    }

    #[test]
    fn search_journal_gates_description_text() {
        let mut api = demo_api(AgentPermissions::default());
        let mut entry = JournalEntry::new("j1", "cal", "Leap notes", at(2026, 12, 17, 21, 0));
        entry.add_description("secret zebraunicorn reflection");
        entry.categories = vec!["Work".into()];
        api.journal.push(entry);
        let now = 1_700_000_100;
        // Summary/category search works; excerpt withheld.
        let hits = api.search_journal("leap", now).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].excerpt.is_none());
        // Description text is not searched without details grant.
        assert!(api.search_journal("zebraunicorn", now).unwrap().is_empty());
        assert_eq!(api.search_journal("", now).unwrap().len(), 1);
        // With details: searched, excerpt present, audited.
        let mut api = demo_api(AgentPermissions {
            can_read_details: true,
            ..AgentPermissions::default()
        });
        let mut entry = JournalEntry::new("j1", "cal", "Leap notes", at(2026, 12, 17, 21, 0));
        entry.add_description("secret zebraunicorn reflection");
        api.journal.push(entry);
        let hits = api.search_journal("zebraunicorn", now).unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].excerpt.as_deref().unwrap().contains("zebraunicorn"));
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "search_journal" && e.ok));
    }

    #[test]
    fn actions_catalog_marks_unavailable_verbs() {
        let api = demo_api(AgentPermissions::default());
        let actions = api.actions();
        let find = |name: &str| actions.iter().find(|a| a.name == name).unwrap();
        assert!(!find("get_event").allowed);
        assert!(find("delete_event").requires_confirmation);
        assert!(!find("import_ics").allowed);
        assert!(!find("send_invitation").allowed && find("send_invitation").requires_confirmation);
        assert!(find("health").allowed && !find("health").requires_confirmation);
        assert!(find("upcoming_reminders").allowed);
        assert!(find("presence_day_brief").allowed);
        assert!(find("presence_focus_audit").allowed);
        assert!(find("preview_availability").allowed);
        assert!(!find("create_calendar").allowed && find("create_calendar").requires_confirmation);
        assert!(
            !find("apply_itip_message").allowed && find("apply_itip_message").requires_confirmation
        );
        assert!(
            !find("build_itip_message").allowed && find("build_itip_message").requires_confirmation
        );
        assert_eq!(actions.len(), 103); // +Leap-34 load/focus/RSVP/alternatives/series (6); +Leap-33 picker/attach/search/planner/travel/escalation (10); +Leap-32 resources/sharing/year (8); +Leap-31 categories/work-hours/agenda (7); +Leap-30 polls/templates/scope (6); +Leap-29 tz/conflict/import-preview (4); +Leap-28 scheduling parse/freebusy plan/webcal (6); +Leap-27 presence publish preview/export (2); +Leap-26 tasks/journal/presence mutations (12); +Leap-25 sharing/free-busy (4); earlier: Leap-22 JSCalendar, Leap-9 scheduling, Leap-11 conflict, Leap-12 availability, Leap-13 transitions, Leap-14 series split, presence (4), Leap-15 preview/iTIP
    }

    #[test]
    fn health_counts_limits_and_no_titles() {
        let api = demo_api(AgentPermissions::default());
        let health = api.health(at(2026, 12, 15, 0, 0)).unwrap();
        assert_eq!(health.calendars, api.store.calendars.len());
        assert_eq!(health.visible_calendars, health.calendars);
        assert_eq!(health.events, api.store.events.len());
        assert_eq!(
            health.recurring_events,
            api.store
                .events
                .iter()
                .filter(|e| e.recurrence.is_some())
                .count()
        );
        assert!(health.recurring_events >= 1);
        assert!(health.events_with_reminders >= 1);
        let next = health.next_occurrence.as_ref().unwrap();
        assert!(next.end > at(2026, 12, 15, 0, 0));
        assert!(health.next_reminder_trigger.is_some());
        assert!(health.limits.iter().any(|l| l.contains("no hosted sync")));
        assert!(health.limits.iter().any(|l| l.contains("CalDAV")));
        // Counts/timing only: no demo title or description leaks.
        let rendered = format!("{health:?}");
        for event in &api.store.events {
            assert!(!rendered.contains(&event.title), "{}", event.title);
            if !event.description.is_empty() {
                assert!(!rendered.contains(&event.description));
            }
        }
        // Hidden calendars drop out of the visible count.
        let mut api = demo_api(AgentPermissions::default());
        api.store.calendars[0].visible = false;
        let health = api.health(at(2026, 12, 15, 0, 0)).unwrap();
        assert_eq!(health.visible_calendars, health.calendars - 1);
        // No read permission, no health.
        let denied = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(denied.health(at(2026, 12, 15, 0, 0)).is_err());
    }

    #[test]
    fn create_calendar_gating_and_validation() {
        let now = 1_700_000_100;
        // Read-only grant cannot create, even confirmed.
        let mut denied = demo_api(AgentPermissions::default());
        assert!(denied
            .create_calendar("Projects", None, None, true, now)
            .is_err());
        assert_eq!(denied.store.calendars.len(), 4);
        // Control + confirmation required: unconfirmed refused.
        let perms = AgentPermissions {
            can_control: true,
            require_confirmation: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        assert!(api
            .create_calendar("Projects", None, None, false, now)
            .is_err());
        // Validation refusals store nothing.
        for bad_name in ["", "   ", "work", "WORK", " Work "] {
            assert!(
                api.create_calendar(bad_name, None, None, true, now)
                    .is_err(),
                "{bad_name:?}"
            );
        }
        let overlong = "x".repeat(MAX_CALENDAR_NAME_CHARS + 1);
        assert!(api
            .create_calendar(&overlong, None, None, true, now)
            .is_err());
        for bad_color in ["red", "2563EB", "#12345", "#1234567", "#GGGGGG", ""] {
            assert!(
                api.create_calendar("Projects", Some(bad_color), None, true, now)
                    .is_err(),
                "{bad_color:?}"
            );
        }
        for bad_reminder in [-1, MAX_DEFAULT_REMINDER_MINUTES + 1] {
            assert!(api
                .create_calendar("Projects", None, Some(bad_reminder), true, now)
                .is_err());
        }
        assert_eq!(api.store.calendars.len(), 4);
        assert!(api.audit().iter().all(|e| !e.ok));
        // Valid create: trimmed name, colour upper-cased.
        let created = api
            .create_calendar("  Projects  ", Some("#a1b2c3"), Some(30), true, now)
            .unwrap();
        assert_eq!(created.name, "Projects");
        assert_eq!(created.color_hex, "#A1B2C3");
        assert_eq!(created.default_reminder_minutes, Some(30));
        assert!(created.visible);
        assert_eq!(api.store.calendars.len(), 5);
        assert_eq!(api.store.calendar(&created.id).unwrap(), &created);
        // Defaults fill colour and reminder; ids never collide.
        let second = api
            .create_calendar("Travel", None, None, true, now)
            .unwrap();
        assert_eq!(second.color_hex, DEFAULT_CALENDAR_COLOR_HEX);
        assert_eq!(
            second.default_reminder_minutes,
            Some(DEFAULT_CALENDAR_REMINDER_MINUTES)
        );
        assert_ne!(second.id, created.id);
        // The new name is now taken, case-insensitively.
        assert!(api
            .create_calendar("projects", None, None, true, now)
            .is_err());
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "create_calendar" && e.ok));
    }

    fn reminder_api(perms: AgentPermissions) -> AgentApi {
        use crate::datetime::TimeZone;
        use crate::model::{Calendar, CalendarStore, Reminder};
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        let mut early = Event::new(
            "early",
            "work",
            "Early sync",
            at(2026, 12, 16, 9, 0),
            at(2026, 12, 16, 9, 30),
        );
        early.reminders = vec![Reminder::display(30)];
        store.add_event(early);
        let mut later = Event::new(
            "later",
            "work",
            "Later review",
            at(2026, 12, 16, 10, 0),
            at(2026, 12, 16, 11, 0),
        );
        later.reminders = vec![
            Reminder::display(15),
            Reminder::display(60),
            Reminder::display_at(at(2026, 12, 16, 8, 0), TimeZone::floating()),
        ];
        store.add_event(later);
        AgentApi::new(store, perms)
    }

    #[test]
    fn upcoming_reminders_ordering_cap_and_title_gating() {
        let now = 1_700_000_100;
        let mut api = reminder_api(AgentPermissions::default());
        let due = api
            .upcoming_reminders(at(2026, 12, 16, 0, 0), None, now)
            .unwrap();
        // Earliest trigger first: absolute 08:00, then 08:30
        // (30 before 09:00), 09:00 (60 before 10:00), 09:45.
        let triggers: Vec<DateTime> = due.iter().map(|r| r.trigger).collect();
        assert_eq!(
            triggers,
            vec![
                at(2026, 12, 16, 8, 0),
                at(2026, 12, 16, 8, 30),
                at(2026, 12, 16, 9, 0),
                at(2026, 12, 16, 9, 45),
            ]
        );
        assert_eq!(due[0].event_id, "later");
        assert!(due[0].absolute && due[0].minutes_before.is_none());
        assert_eq!(due[1].event_id, "early");
        assert_eq!(due[1].minutes_before, Some(30));
        assert!(due.iter().all(|r| r.calendar_id == "work"));
        // No details grant: titles withheld, read not audited.
        assert!(due.iter().all(|r| r.title.is_none()));
        assert!(api.audit().is_empty());
        // Explicit limit caps after ordering; past triggers are
        // excluded by moving `from` forward.
        let capped = api
            .upcoming_reminders(at(2026, 12, 16, 0, 0), Some(2), now)
            .unwrap();
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[1].trigger, at(2026, 12, 16, 8, 30));
        let after = api
            .upcoming_reminders(at(2026, 12, 16, 9, 30), None, now)
            .unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].trigger, at(2026, 12, 16, 9, 45));
        // Details grant: titles included and the read audited.
        api.permissions.can_read_details = true;
        let titled = api
            .upcoming_reminders(at(2026, 12, 16, 0, 0), Some(1), now)
            .unwrap();
        assert_eq!(titled[0].title.as_deref(), Some("Later review"));
        assert!(api
            .audit()
            .iter()
            .any(|e| e.action == "upcoming_reminders" && e.ok));
        // No read permission: refused and audited.
        let mut denied = reminder_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(denied
            .upcoming_reminders(at(2026, 12, 16, 0, 0), None, now)
            .is_err());
        assert!(denied.audit().iter().any(|e| !e.ok));
    }

    #[test]
    fn upcoming_reminders_hard_cap_and_default_limit() {
        use crate::model::{Calendar, CalendarStore, Reminder};
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        for i in 0..150 {
            let start = at(2026, 12, 16, 0, 0).add_minutes(i * 10 + 60);
            let mut event = Event::new(
                format!("ev-{i}"),
                "work",
                format!("Event {i}"),
                start,
                start.add_minutes(5),
            );
            event.reminders = vec![Reminder::display(15)];
            store.add_event(event);
        }
        let mut api = AgentApi::new(store, AgentPermissions::default());
        let now = 1_700_000_100;
        let defaulted = api
            .upcoming_reminders(at(2026, 12, 16, 0, 0), None, now)
            .unwrap();
        assert_eq!(defaulted.len(), DEFAULT_UPCOMING_REMINDERS);
        let capped = api
            .upcoming_reminders(at(2026, 12, 16, 0, 0), Some(500), now)
            .unwrap();
        assert_eq!(capped.len(), MAX_UPCOMING_REMINDERS);
        assert!(capped.windows(2).all(|w| w[0].trigger <= w[1].trigger));
        let empty = api
            .upcoming_reminders(at(2026, 12, 16, 0, 0), Some(0), now)
            .unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn import_ics_is_additive_bounded_and_never_overwrites() {
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:imported-1@example\r\nDTSTART:20261220T090000Z\r\nDTEND:20261220T100000Z\r\nSUMMARY:Imported one\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:imported-2@example\r\nDTSTART:20261221T090000Z\r\nDTEND:20261221T100000Z\r\nSUMMARY:Imported two\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let now = 1_700_000_100;
        // Default grant cannot import; unconfirmed cannot either.
        let mut denied = demo_api(AgentPermissions::default());
        assert!(denied.import_ics("work", ics, true, now).is_err());
        let perms = AgentPermissions {
            can_control: true,
            require_confirmation: false,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        let before = api.store.events.len();
        assert!(api.import_ics("work", ics, false, now).is_err());
        assert!(api.import_ics("nope", ics, true, now).is_err());
        assert!(api.import_ics("work", "not ics at all", true, now).is_err());
        assert_eq!(api.store.events.len(), before);
        let (imported, skipped, _warnings) = api.import_ics("work", ics, true, now).unwrap();
        assert_eq!(imported.len(), 2);
        assert_eq!(skipped, 0);
        assert_eq!(api.store.events.len(), before + 2);
        assert!(api
            .store
            .events
            .iter()
            .filter(|e| imported.contains(&e.id))
            .all(|e| e.calendar_id == "work"));
        // Re-import skips duplicates instead of overwriting.
        let (again, skipped, _) = api.import_ics("work", ics, true, now).unwrap();
        assert!(again.is_empty());
        assert_eq!(skipped, 2);
        assert_eq!(api.store.events.len(), before + 2);
    }

    #[test]
    fn jscalendar_verbs_are_gated_additive_and_round_trip() {
        let json = r#"{"@type":"Group","name":"Work","entries":[{"@type":"Event","uid":"js-1@example","title":"JS one","start":"2026-12-20T09:00:00","duration":"PT1H","privacy":"secret"}]}"#;
        let now = 1_700_000_100;
        let mut denied = demo_api(AgentPermissions::default());
        assert!(denied.import_jscalendar("work", json, true, now).is_err());
        assert!(denied.export_jscalendar("work", now).is_err());
        let perms = AgentPermissions {
            can_read_details: true,
            can_control: true,
            require_confirmation: false,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        assert!(api.import_jscalendar("work", json, false, now).is_err());
        assert!(api
            .import_jscalendar("work", "not json", true, now)
            .is_err());
        let (imported, skipped, losses) = api.import_jscalendar("work", json, true, now).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(skipped, 0);
        assert!(
            losses.iter().any(|l| l.contains("privacy")),
            "losses reported: {losses:?}"
        );
        let (again, skipped, _) = api.import_jscalendar("work", json, true, now).unwrap();
        assert!(again.is_empty() && skipped == 1);
        let exported = api.export_jscalendar("work", now).unwrap();
        assert!(exported.contains("\"@type\":\"Group\"") || exported.contains("Group"));
        assert!(exported.contains("JS one"));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "import_jscalendar" && a.allowed && a.requires_confirmation));
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "export_jscalendar" && a.allowed));
    }

    #[test]
    fn send_invitation_prepares_ics_never_sends() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_details: true,
            can_control: true,
            require_confirmation: false, // invitation must still confirm
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_100;
        // Give the first event attendees (facade cannot set them).
        let id = api.store.events[0].id.clone();
        api.store.events[0].attendees = vec!["sam@example.com".into()];
        assert!(api
            .send_invitation(&id, at(2026, 12, 15, 0, 0), false, now)
            .is_err());
        assert!(api
            .send_invitation("ghost", at(2026, 12, 15, 0, 0), true, now)
            .is_err());
        let inv = api
            .send_invitation(&id, at(2026, 12, 15, 0, 0), true, now)
            .unwrap();
        assert!(!inv.sent);
        assert_eq!(inv.attendees, vec!["sam@example.com".to_string()]);
        assert!(inv.ics.contains("METHOD:REQUEST"), "{}", inv.ics);
        assert!(inv.ics.contains("ATTENDEE"));
        assert!(inv.warnings.iter().any(|w| w.contains("not sent")));
        // Audit carries counts, never attendee addresses.
        assert!(api
            .audit()
            .iter()
            .all(|e| !e.detail.contains("sam@example.com")));
        // No attendees -> refused; missing grants -> refused.
        let bare = api
            .store
            .events
            .iter()
            .find(|e| e.attendees.is_empty())
            .unwrap()
            .id
            .clone();
        assert!(api
            .send_invitation(&bare, at(2026, 12, 15, 0, 0), true, now)
            .is_err());
        let mut denied = demo_api(AgentPermissions::default());
        assert!(denied
            .send_invitation(&id, at(2026, 12, 15, 0, 0), true, now)
            .is_err());
    }

    #[test]
    fn audit_ring_and_field_caps() {
        let perms = AgentPermissions {
            can_read: true,
            can_read_details: false,
            can_control: true,
            require_confirmation: false,
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_100;
        // Overlong title refused and audited, nothing stored.
        let before = api.store.events.len();
        let long_title = "x".repeat(MAX_EVENT_TITLE_CHARS + 1);
        assert!(api
            .create_event(
                "work",
                &long_title,
                at(2026, 12, 16, 9, 0),
                at(2026, 12, 16, 10, 0),
                "",
                "",
                false,
                now
            )
            .is_err());
        assert_eq!(api.store.events.len(), before);
        // Overlong search query refused.
        assert!(api
            .search_events(
                &"q".repeat(MAX_SEARCH_QUERY_CHARS + 1),
                at(2026, 12, 15, 0, 0),
                now
            )
            .is_err());
        // Audit ring: many refused reads keep only the cap.
        for _ in 0..(MAX_AUDIT_ENTRIES + 50) {
            let _ = api.get_event("nope", now);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        // Health states the expansion and audit bounds honestly.
        let health = api.health(at(2026, 12, 15, 0, 0)).unwrap();
        assert!(health.limits.iter().any(|l| l.contains("capped at")));
        assert!(health
            .limits
            .iter()
            .any(|l| l.contains("audit log retains")));
    }
    #[test]
    fn leap6_task_occurrences_preview() {
        let mut api = AgentApi::new(CalendarStore::default(), AgentPermissions::default());
        let ics = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:water\r\nSUMMARY:Water plants\r\n\
            DTSTART:20261201T090000\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\n\
            EXDATE:20261208T090000\r\nRDATE:20261225T090000\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let from = DateTime::at(crate::datetime::Date::new(2026, 12, 1).unwrap(), 0, 0);
        let to = DateTime::at(crate::datetime::Date::new(2027, 1, 31).unwrap(), 0, 0);
        let out = api.task_occurrences(ics, from, to, 0).unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0].recurring);
        assert_eq!(
            out[0].occurrences.len(),
            3,
            "Dec 1, 15 (8 excluded), 25 RDATE"
        );
        // Window and size bounds, read gate.
        assert!(api.task_occurrences(ics, to, from, 0).is_err());
        let mut denied = AgentApi::new(
            CalendarStore::default(),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.task_occurrences(ics, from, to, 0).is_err());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "task_occurrences" && a.allowed));
    }

    #[test]
    fn leap7_task_dependencies_preview() {
        let mut api = demo_api(AgentPermissions::default());
        let ics = "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:a\r\nSUMMARY:A\r\nEND:VTODO\r\n\
            BEGIN:VTODO\r\nUID:b\r\nSUMMARY:B\r\nRELATED-TO;RELTYPE=DEPENDS-ON:a\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        let (out, cycles) = api.task_dependencies(ics, 0).unwrap();
        assert!(cycles.is_empty());
        assert!(out[0].ready && !out[1].ready);
        assert_eq!(out[1].blocked_by, vec!["a".to_string()]);
        let mut denied = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(denied.task_dependencies(ics, 0).is_err());
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "task_dependencies" && a.allowed));
    }

    #[test]
    fn leap9_scheduling_verbs_and_holds() {
        use crate::datetime::TimeZone;
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        let now = 1_700_000_100;
        // Place a hold (confirmation required by default grant).
        assert!(api
            .place_tentative_hold(
                "Planning",
                "organizer@example.com",
                vec!["alice@example.com".into()],
                at(2026, 12, 21, 10, 0),
                at(2026, 12, 21, 11, 0),
                at(2026, 12, 20, 9, 0),
                at(2026, 12, 21, 9, 0),
                false,
                now,
            )
            .is_err());
        let hold = api
            .place_tentative_hold(
                "Planning",
                "organizer@example.com",
                vec!["alice@example.com".into()],
                at(2026, 12, 21, 10, 0),
                at(2026, 12, 21, 11, 0),
                at(2026, 12, 20, 9, 0),
                at(2026, 12, 21, 9, 0),
                true,
                now,
            )
            .unwrap();
        assert_eq!(
            api.list_tentative_holds(at(2026, 12, 20, 10, 0))
                .unwrap()
                .len(),
            1
        );
        // The hold discourages the 10:00 slot for Alice.
        let alice = AttendeeAvailability::new("alice@example.com", TimeZone::utc());
        let request = SchedulingRequest::new(at(2026, 12, 21, 0, 0), at(2026, 12, 22, 0, 0), 60);
        let slots = api.find_meeting_slots(vec![alice], request, now).unwrap();
        assert!(!slots.is_empty());
        assert_ne!(slots[0].start, at(2026, 12, 21, 10, 0));
        // VFREEBUSY preview is strict and stateless.
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REPLY\r\nBEGIN:VFREEBUSY\r\nDTSTAMP:20261220T120000Z\r\nATTENDEE:mailto:alice@example.com\r\nFREEBUSY;FBTYPE=BUSY:20261221T140000Z/20261221T150000Z\r\nFREEBUSY;FBTYPE=BUSY-TENTATIVE:20261221T160000Z/PT30M\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
        let summaries = api.parse_freebusy(text, now).unwrap();
        assert_eq!(summaries[0].owner.as_deref(), Some("alice@example.com"));
        assert_eq!(summaries[0].busy_periods, 1);
        assert_eq!(summaries[0].tentative_periods, 1);
        assert!(api
            .parse_freebusy("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", now)
            .is_err());
        // Release frees it; read-only callers are refused.
        api.release_tentative_hold(&hold.id, true, now).unwrap();
        let mut denied = demo_api(AgentPermissions {
            can_read: false,
            ..AgentPermissions::default()
        });
        assert!(denied.parse_freebusy(text, now).is_err());
        assert!(denied
            .list_tentative_holds(at(2026, 12, 20, 10, 0))
            .is_err());
        for name in [
            "find_meeting_slots",
            "parse_freebusy",
            "list_tentative_holds",
            "place_tentative_hold",
            "release_tentative_hold",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name} missing from actions"
            );
        }
    }

    #[test]
    fn conflict_planner_verbs_audit_suggest_loads() {
        let mut store = CalendarStore::default();
        store
            .calendars
            .push(Calendar::new("work", "Work", "#2563EB"));
        store
            .calendars
            .push(Calendar::new("home", "Home", "#16A34A"));
        store.events.push(Event::new(
            "a",
            "work",
            "Standup",
            at(2026, 12, 21, 9, 0),
            at(2026, 12, 21, 10, 0),
        ));
        store.events.push(Event::new(
            "b",
            "home",
            "Dentist",
            at(2026, 12, 21, 9, 30),
            at(2026, 12, 21, 10, 30),
        ));
        let mut api = AgentApi::new(store, AgentPermissions::default());
        let now = 1_797_595_200;
        let config = ConflictPlannerConfig::default();
        let audit = api
            .audit_conflicts(at(2026, 12, 21, 0, 0), at(2026, 12, 28, 0, 0), &config, now)
            .unwrap();
        assert_eq!(audit.pairs.len(), 1);
        assert_eq!(audit.double_booked_minutes, 30);
        let loads = api
            .calendar_day_loads(at(2026, 12, 21, 0, 0), at(2026, 12, 28, 0, 0), &config, now)
            .unwrap();
        assert_eq!(loads.len(), 5);
        assert_eq!(loads[0].busy_minutes, 90);
        let suggestions = api
            .suggest_conflict_resolutions(
                "b",
                at(2026, 12, 21, 9, 30),
                at(2026, 12, 21, 0, 0),
                at(2026, 12, 28, 0, 0),
                at(2026, 12, 21, 8, 0),
                &config,
                now,
            )
            .unwrap();
        assert!(!suggestions.is_empty());
        // Planning moved nothing in the store.
        let b = api.store.events.iter().find(|e| e.id == "b").unwrap();
        assert_eq!(b.start, at(2026, 12, 21, 9, 30));
        // Inverted window and no-read grant refuse.
        assert!(api
            .audit_conflicts(at(2026, 12, 28, 0, 0), at(2026, 12, 21, 0, 0), &config, now)
            .is_err());
        let mut denied = AgentApi::new(
            CalendarStore::default(),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied
            .audit_conflicts(at(2026, 12, 21, 0, 0), at(2026, 12, 28, 0, 0), &config, now)
            .is_err());
        for name in [
            "audit_conflicts",
            "calendar_day_loads",
            "suggest_conflict_resolutions",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name && a.allowed),
                "{name} missing from actions"
            );
        }
    }

    #[test]
    fn leap12_availability_verb_is_read_gated() {
        use crate::datetime::TimeZone;
        let mut api = demo_api(AgentPermissions::default());
        let config = AvailabilityConfig::new(
            at(2026, 12, 21, 0, 0),
            at(2026, 12, 26, 0, 0),
            TimeZone::utc(),
        );
        let plan = api.plan_availability(&config, 1_797_595_200).unwrap();
        assert_eq!(plan.report.working_windows, 5);
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "plan_availability" && a.allowed));
        let mut denied = AgentApi::new(
            CalendarStore::default(),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.plan_availability(&config, 1_797_595_200).is_err());
    }

    #[test]
    fn leap13_transition_verb_is_read_gated() {
        let mut api = demo_api(AgentPermissions::default());
        let now = 1_797_595_200;
        let config = TransitionConfig::default();
        let before = api.store.events.len();
        let plan = api
            .plan_transitions(at(2026, 12, 15, 0, 0), at(2026, 12, 22, 0, 0), &config, now)
            .unwrap();
        assert!(plan.report.events_kept > 0);
        assert_eq!(api.store.events.len(), before, "planning moved nothing");
        assert!(api
            .actions()
            .iter()
            .any(|a| a.name == "plan_transitions" && a.allowed));
        assert!(api
            .plan_transitions(at(2026, 12, 22, 0, 0), at(2026, 12, 15, 0, 0), &config, now)
            .is_err());
        let mut denied = AgentApi::new(
            CalendarStore::default(),
            AgentPermissions {
                can_read: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied
            .plan_transitions(at(2026, 12, 15, 0, 0), at(2026, 12, 22, 0, 0), &config, now)
            .is_err());
    }

    #[test]
    fn leap14_series_split_verbs_are_gated() {
        use crate::model::{Calendar, Frequency, RecurrenceRule};
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#1E3A5F"));
        let mut e = Event::new(
            "standup",
            "work",
            "Standup",
            at(2026, 12, 7, 9, 30),
            at(2026, 12, 7, 9, 45),
        );
        let mut r = RecurrenceRule::new(Frequency::Weekly);
        r.count = Some(4);
        e.recurrence = Some(r);
        store.add_event(e);
        let now = 1_797_595_200;
        let edit = OccurrenceEdit::default();

        // Read-only grant: plan works, apply refuses.
        let mut api = AgentApi::new(store.clone(), AgentPermissions::default());
        let plan = api
            .plan_series_split("standup", at(2026, 12, 21, 9, 30), "standup-2", &edit, now)
            .unwrap();
        assert_eq!(plan.occurrences_before, 2);
        assert_eq!(api.store.events.len(), 1, "planning changed nothing");
        assert!(api
            .split_series(
                "standup",
                at(2026, 12, 21, 9, 30),
                "standup-2",
                edit.clone(),
                true,
                now
            )
            .is_err());
        for name in ["plan_series_split", "split_series"] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }

        // Control grant: apply works and is atomic on refusal.
        let mut api = AgentApi::new(
            store,
            AgentPermissions {
                can_control: true,
                require_confirmation: true,
                ..AgentPermissions::default()
            },
        );
        assert!(api
            .split_series(
                "standup",
                at(2026, 12, 21, 9, 30),
                "standup-2",
                edit.clone(),
                false,
                now
            )
            .is_err());
        let split = api
            .split_series(
                "standup",
                at(2026, 12, 21, 9, 30),
                "standup-2",
                edit,
                true,
                now,
            )
            .unwrap();
        assert_eq!(split.plan.new_count, Some(2));
        assert_eq!(api.store.events.len(), 2);
    }

    #[test]
    fn leap25_sharing_and_freebusy_verbs_are_gated() {
        let now = 1_797_595_200;
        let mut api = demo_api(AgentPermissions::default());
        // Details grant required to list grantee addresses.
        assert!(api.list_shares(now).is_err());
        // Control + confirmation required to grant/revoke.
        assert!(api
            .grant_share(
                "personal",
                "maya@example.com",
                SharePermission::Viewer,
                None,
                true,
                now
            )
            .is_err());

        let mut api = demo_api(AgentPermissions {
            can_read_details: true,
            can_control: true,
            ..AgentPermissions::default()
        });
        let calendar_id = api.store.calendars[0].id.clone();
        assert!(api
            .grant_share(
                &calendar_id,
                "maya@example.com",
                SharePermission::Editor,
                None,
                false,
                now
            )
            .is_err());
        assert!(api
            .grant_share(
                &calendar_id,
                "maya@example.com",
                SharePermission::Owner,
                None,
                true,
                now
            )
            .is_err());
        let previous = api
            .grant_share(
                &calendar_id,
                "maya@example.com",
                SharePermission::Editor,
                None,
                true,
                now,
            )
            .unwrap();
        assert!(previous.is_none());
        assert_eq!(api.list_shares(now).unwrap().len(), 1);
        let revoked = api
            .revoke_share(&calendar_id, "maya@example.com", true, now)
            .unwrap();
        assert_eq!(revoked.permission, SharePermission::Editor);
        assert!(api.list_shares(now).unwrap().is_empty());

        let doc = api
            .export_freebusy(
                "me@example.com",
                at(2026, 12, 15, 0, 0),
                at(2026, 12, 22, 0, 0),
                at(2026, 12, 15, 0, 0),
                now,
            )
            .unwrap();
        assert!(doc.contains("BEGIN:VFREEBUSY"));
        assert!(!doc.contains("SUMMARY"));
        for name in [
            "list_shares",
            "grant_share",
            "revoke_share",
            "export_freebusy",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }

    #[test]
    fn leap26_tasks_journal_presence_verbs() {
        use crate::presence::{FocusWindow, OooDeclinePolicy, OutOfOffice, WorkingLocation};
        let now = 1_700_000_100i64;
        let at_dt = at(2026, 12, 15, 9, 0);
        // Default grant: list allowed, mutations refused.
        let mut api = demo_api(AgentPermissions::default());
        assert!(api.list_tasks(at_dt, now).unwrap().is_empty());
        let cal = api.store.calendars[0].id.clone();
        assert!(api
            .add_task(&cal, "Review", "", None, 1, true, now)
            .is_err());

        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        let cal = api.store.calendars[0].id.clone();
        assert!(api
            .add_task(&cal, "Review", "", None, 1, false, now)
            .is_err());
        let task = api
            .add_task(
                &cal,
                "Review screenshots",
                "secret notes",
                Some(at_dt),
                1,
                true,
                now,
            )
            .unwrap();
        // Description withheld without details grant.
        let listed = api.list_tasks(at_dt, now).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].description.is_empty());
        let previous = api
            .complete_task(&task.uid, true, at_dt, true, now)
            .unwrap();
        assert_eq!(previous.status, crate::tasks::TaskStatus::NeedsAction);
        assert_eq!(api.tasks[0].status, crate::tasks::TaskStatus::Completed);
        assert!(api.delete_task(&task.uid, false, now).is_err());
        assert_eq!(api.delete_task(&task.uid, true, now).unwrap().uid, task.uid);
        // Journal draft -> publish -> delete.
        let entry = api
            .add_journal_entry(&cal, "Notes", "body text", at_dt, true, now)
            .unwrap();
        assert_eq!(entry.status, JournalStatus::Draft);
        api.publish_journal_entry(&entry.uid, at_dt, true, now)
            .unwrap();
        assert_eq!(api.journal[0].status, JournalStatus::Final);
        assert!(api.delete_journal_entry(&entry.uid, false, now).is_err());
        api.delete_journal_entry(&entry.uid, true, now).unwrap();
        assert!(api.journal.is_empty());
        // Presence mutations.
        let date = Date::new(2026, 12, 16).unwrap();
        let prev = api
            .presence_set_location(date, WorkingLocation::Home, true, now)
            .unwrap();
        assert_eq!(
            api.presence.locations.location_on(date),
            WorkingLocation::Home
        );
        let _ = prev;
        let block = OutOfOffice {
            start: at(2026, 12, 24, 0, 0),
            end: at(2026, 12, 31, 0, 0),
            message: "Away".into(),
            delegate: None,
            policy: OooDeclinePolicy::NotifyOnly,
        };
        api.presence_add_ooo(block, true, now).unwrap();
        assert_eq!(api.presence.out_of_office.len(), 1);
        assert!(api.presence_remove_ooo(0, false, now).is_err());
        api.presence_remove_ooo(0, true, now).unwrap();
        api.presence_add_focus(
            FocusWindow {
                weekdays: [true, true, true, true, true, false, false],
                start_minute: 540,
                end_minute: 660,
                label: "Deep work".into(),
            },
            true,
            now,
        )
        .unwrap();
        assert!(api.presence_remove_focus(0, false, now).is_err());
        api.presence_remove_focus(0, true, now).unwrap();
        for name in [
            "list_tasks",
            "add_task",
            "complete_task",
            "delete_task",
            "add_journal_entry",
            "publish_journal_entry",
            "delete_journal_entry",
            "presence_set_location",
            "presence_add_ooo",
            "presence_remove_ooo",
            "presence_add_focus",
            "presence_remove_focus",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }
    #[test]
    fn leap31_verbs_assess_and_plan() {
        let now = 1_797_422_400;
        let mut api = demo_api(AgentPermissions::default());
        let book = api.category_list(now).unwrap();
        assert_eq!(book.categories.len(), 6);
        let from = DateTime::midnight(Date::new(2026, 12, 15).unwrap());
        let outside = api
            .working_hours_assess(
                from.epoch_seconds_as_utc(),
                from.add_days(7).epoch_seconds_as_utc(),
                now,
            )
            .unwrap();
        assert!(outside.is_empty(), "no entries configured: {outside:?}");
        assert!(api.ooo_plan(0, "", now).is_err());
        api.presence
            .out_of_office
            .push(crate::presence::OutOfOffice {
                start: from.add_days(2),
                end: from.add_days(4),
                message: String::new(),
                delegate: Some("maya@example.com".into()),
                policy: crate::presence::OooDeclinePolicy::DeclineNew,
            });
        let plan = api.ooo_plan(0, "Away {start} to {end}", now).unwrap();
        assert!(plan.decline_new_meetings);
        let travel = api
            .travel_assess(
                30,
                30,
                from.epoch_seconds_as_utc(),
                from.add_days(7).epoch_seconds_as_utc(),
                now,
            )
            .unwrap();
        assert!(travel.summary().contains("travel"));
        let agenda = api
            .agenda_assess(from.epoch_seconds_as_utc(), 7, now)
            .unwrap();
        assert!(agenda.total_items > 0);
        let (kind, bytes, body) = api
            .agenda_export_plan(from.epoch_seconds_as_utc(), 7, "html", now)
            .unwrap();
        assert_eq!(kind, "html");
        assert_eq!(bytes, body.len());
        let cal = api.store.calendars[0].id.clone();
        let contacts = vec![crate::leap31::ContactDate {
            name: "Maya Chen".into(),
            kind: crate::leap31::ContactDateKind::Birthday,
            month: 12,
            day: 25,
            year: Some(1990),
        }];
        let before = api.store.events.len();
        let plan = api
            .birthday_plan(&contacts, &cal, from.epoch_seconds_as_utc(), now)
            .unwrap();
        assert_eq!(plan.created.len(), 1);
        assert_eq!(api.store.events.len(), before, "plan only");
        for name in [
            "category_list",
            "working_hours_assess",
            "ooo_plan",
            "travel_assess",
            "agenda_assess",
            "agenda_export_plan",
            "birthday_plan",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }
    #[test]
    fn leap32_verbs_gate_and_work() {
        let now = 1_797_422_400;
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        assert_eq!(api.resource_list(now).unwrap().len(), 3);
        let from = DateTime::at(Date::new(2026, 12, 21).unwrap(), 10, 0);
        let to = DateTime::at(Date::new(2026, 12, 21).unwrap(), 11, 0);
        let event_id = api.store.events[0].id.clone();
        let plan = api
            .resource_book_plan(
                "room-board",
                &event_id,
                from.epoch_seconds_as_utc(),
                to.epoch_seconds_as_utc(),
                4,
                now,
            )
            .unwrap();
        assert!(plan.conflicts.is_empty());
        assert!(api
            .resource_book_apply(
                "room-board",
                &event_id,
                from.epoch_seconds_as_utc(),
                to.epoch_seconds_as_utc(),
                false,
                false,
                now
            )
            .is_err());
        api.resource_book_apply(
            "room-board",
            &event_id,
            from.epoch_seconds_as_utc(),
            to.epoch_seconds_as_utc(),
            false,
            true,
            now,
        )
        .unwrap();
        assert_eq!(
            api.resource_assess(
                "room-board",
                from.epoch_seconds_as_utc(),
                to.epoch_seconds_as_utc(),
                now
            )
            .unwrap()
            .len(),
            1
        );
        let cal = api.store.calendars[0].id.clone();
        let plan = api
            .sharing_plan(&cal, "maya@example.com", "freebusy", now)
            .unwrap();
        assert!(plan.preview.hidden.contains(&"titles"));
        assert!(api
            .sharing_apply(&cal, "maya@example.com", "editor", true, false, now)
            .is_err());
        api.sharing_apply(&cal, "maya@example.com", "editor", true, true, now)
            .unwrap();
        assert_eq!(api.sharing_assess(&cal, now).unwrap().len(), 1);
        let heat = api.year_heatmap_assess(2026, "", now).unwrap();
        assert_eq!(heat.days.len(), 365);
        for name in [
            "resource_list",
            "resource_assess",
            "resource_book_plan",
            "resource_book_apply",
            "sharing_assess",
            "sharing_plan",
            "sharing_apply",
            "year_heatmap_assess",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }

    #[test]
    fn leap34_verbs_gate_and_work() {
        let now = 1_797_422_400;
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        let load = api.meeting_load(7, now).unwrap();
        assert_eq!(load.days.len(), 7);
        let blocks = api.focus_blocks(7, 60, now).unwrap();
        let cal = api.store.calendars[0].id.clone();
        if let Some(block) = blocks.first() {
            let start = block.start.epoch_seconds_as_utc();
            assert!(api.focus_block_apply(&cal, start, 60, false, now).is_err());
            assert!(api.focus_block_apply(&cal, start, 60, true, now).is_ok());
        }
        let _ = api.rsvp_tracker(14, now).unwrap();
        let _ = api.conflict_alternatives(now, 60, now).unwrap();
        let health = api.series_health(now).unwrap();
        assert!(health.series >= 1);
        for name in [
            "meeting_load",
            "focus_blocks",
            "focus_block_apply",
            "rsvp_tracker",
            "conflict_alternatives",
            "series_health",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }

    #[test]
    fn leap33_verbs_gate_and_work() {
        let now = 1_797_422_400;
        let perms = AgentPermissions {
            can_control: true,
            ..AgentPermissions::default()
        };
        let mut api = demo_api(perms);
        let event_id = api.store.events[0].id.clone();
        let plan = api
            .booking_picker_plan(&event_id, "room-board", now)
            .unwrap();
        assert!(plan.summary().contains("conflict"));
        let cal = api.store.calendars[0].id.clone();
        assert!(api
            .invitee_create(&cal, "new@example.com", "viewer", false, now)
            .is_err());
        api.invitee_create(&cal, "new@example.com", "viewer", true, now)
            .unwrap();
        assert!(api
            .invitee_create(&cal, "owner2@example.com", "owner", true, now)
            .is_err());
        assert!(api
            .event_attachment_add(&event_id, "a.pdf", "https://example.com/a.pdf", false, now)
            .is_err());
        api.event_attachment_add(&event_id, "a.pdf", "https://example.com/a.pdf", true, now)
            .unwrap();
        assert_eq!(api.event_attachment_list(&event_id, now).unwrap().len(), 1);
        assert!(!api
            .event_search_filter("", "", "", "", now)
            .unwrap()
            .is_empty());
        let _plan = api.planner_move_plan(&event_id, 15, now).unwrap();
        assert!(api
            .planner_move_apply(&event_id, 15, true, false, now)
            .is_err());
        api.planner_move_apply(&event_id, 15, true, true, now)
            .unwrap();
        assert!(api.travel_dual_zone(&event_id, "", "", now).is_ok());
        let _rows = api.reminder_escalation_list(now).unwrap();
        assert!(api
            .reminder_escalation_apply(&event_id, 15, "dismiss", false, now)
            .is_err());
        api.reminder_escalation_apply(&event_id, 15, "dismiss", true, now)
            .unwrap();
        for name in [
            "booking_picker_plan",
            "invitee_create",
            "event_attachment_list",
            "event_attachment_add",
            "event_search_filter",
            "planner_move_plan",
            "planner_move_apply",
            "travel_dual_zone",
            "reminder_escalation_list",
            "reminder_escalation_apply",
        ] {
            assert!(
                api.actions().iter().any(|a| a.name == name),
                "{name} advertised"
            );
        }
    }
}
