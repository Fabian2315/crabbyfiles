//! Local persistence for the whole [`CalendarStore`].
//!
//! The store file is a small line-oriented text format
//! (`crabby-calendar-store v1`), mirroring the notes store: one
//! record per line, tab-separated fields, backslash escaping for
//! tabs/newlines/backslashes inside text fields. It is
//! dependency-free and loads strictly: unknown versions, malformed
//! lines, duplicate calendar/event ids, sub-records for unknown
//! events and events pointing at a missing calendar are errors,
//! never silent data loss.
//!
//! Wall-clock times are stored as epoch seconds *treating the wall
//! time as UTC* (the event's [`TimeZone`] is stored alongside, so
//! floating, fixed-offset, UTC and named-unresolved zones all
//! round-trip exactly; nothing is converted). Recurrence uses the
//! same RRULE text as ICS export ([`crate::ics::format_rrule`]), so
//! the two formats cannot drift apart. A `VTIMEZONE`-defined zone
//! stores its definition once per TZID as the exact ICS component
//! text ([`crate::ics::write_vtimezone`]) in a `vtimezone` record
//! before the events, for the same reason.
//!
//! Saves are atomic and hardened like the clipboard/notes
//! stores: a unique temp file beside the target is created
//! with `create_new` (owner-only `0600` on Unix), written,
//! fsynced and renamed over the target, then the parent
//! directory is fsynced best-effort on Unix. A crash mid-save
//! leaves either the old or the new store, never a torn one,
//! and a symlink planted at a predictable temp name (or at
//! the store path itself) is never followed. Loads are
//! bounded: the size cap is checked from metadata before
//! reading and enforced again on the bytes actually read.

use std::collections::HashSet;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::datetime::{DateTime, TimeZone, TzKind, Weekday};
use crate::ics::{format_rrule, parse_rrule, parse_vtimezone, write_vtimezone};
use crate::model::{
    Calendar, CalendarStore, Event, EventStatus, Reminder, ReminderAction, ReminderRepeat,
    ReminderTrigger,
};
use crate::scheduling::HoldBook;
use crate::vtimezone::VTimeZone;
use std::collections::HashMap;

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Format(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "{e}"),
            StoreError::Format(m) => write!(f, "invalid calendar store file: {m}"),
        }
    }
}
impl std::error::Error for StoreError {}
impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

type Result<T> = std::result::Result<T, StoreError>;

fn fmt_err(msg: impl Into<String>) -> StoreError {
    StoreError::Format(msg.into())
}

/// A filesystem refusal (symlinked/non-regular/oversized store
/// path): an I/O-shaped error with a message that says exactly
/// what was refused and why.
fn refuse(msg: String) -> StoreError {
    StoreError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
}

/// Hard cap on the store file size, checked from metadata
/// before reading and again on the bytes read, so a hostile
/// or runaway file is refused without being held in memory
/// whole. Saves that would serialise past the cap are refused
/// before anything is written, so the app never writes a
/// store its own loader would reject. 64 MiB is far beyond a
/// personal calendar (hundreds of thousands of events).
pub const MAX_STORE_BYTES: u64 = 64 * 1024 * 1024;

/// Record-count caps enforced while parsing, as a second
/// bound behind [`MAX_STORE_BYTES`]: a file full of minimal
/// records cannot expand into unbounded calendar/event
/// vectors. Both sit far above any real personal store, so
/// no valid v1 file is affected.
const MAX_CALENDARS: usize = 10_000;
const MAX_EVENTS: usize = 1_000_000;

// ----- field escaping (same scheme as the notes store) -----
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                other => return Err(fmt_err(format!("bad escape \\{:?}", other))),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

const HEADER: &str = "crabby-calendar-store\tv1";

/// CalDAV account configuration persisted with the store.
/// The password is deliberately absent: it lives in the
/// session (typed in the dialog) or `CRABBY_CALDAV_PASSWORD`,
/// never on disk.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalDavMeta {
    pub server_url: String,
    pub username: String,
    /// Discovered calendar collection URL (empty until sync).
    pub calendar_url: String,
    pub calendar_name: String,
    /// Local calendar the remote collection maps to.
    pub local_calendar_id: String,
    pub last_sync_unix: Option<i64>,
    pub last_error: String,
    /// Serialized `SyncSession` (ETags, dirty flags, token).
    pub sync_session: String,
    /// Leap-19: HTTP auth mode (`auto`/`basic`/`digest`/
    /// `bearer`, see `crate::dav_auth::AuthMode`). Empty in
    /// stores written before it existed = auto. The secret
    /// itself is still never persisted.
    pub auth_mode: String,
    /// Leap-22 Microsoft Graph delta state: account,
    /// Graph calendar id, `@odata.deltaLink` and its fixed
    /// window. The delta link is an opaque sync cursor, not
    /// a credential; the access token is never persisted.
    pub graph_account: String,
    pub graph_calendar_id: String,
    pub graph_local_calendar_id: String,
    pub graph_delta_link: String,
    pub graph_window_start_unix: i64,
    pub graph_window_end_unix: i64,
    /// Leap-22 serialized `GraphWriteQueue` (pending GUI
    /// create/update/delete writes awaiting replay).
    pub graph_pending_writes: String,
    /// Leap-27 serialized `ComponentSyncState` (VTODO/
    /// VJOURNAL href/ETag/hash base + supported set).
    pub component_sync_state: String,
}

/// Store-level settings persisted alongside calendars/events:
/// week start, reminder delivery state, CalDAV config.
/// Older store files without meta records load with defaults.
#[derive(Clone, Debug, PartialEq)]
pub struct StoreMeta {
    pub week_start: Weekday,
    /// Serialized `ReminderEngine` state.
    pub reminder_state: String,
    pub caldav: Option<CalDavMeta>,
    /// Leap-15: serialized `VAVAILABILITY` documents (RFC 7953
    /// ICS text via `write_vavailability_ics`); empty when the
    /// user has none. Stored as ICS so the store and the wire
    /// format cannot drift.
    pub availability_ics: String,
    /// Tentative scheduling holds (swoop): persisted so a
    /// pencilled-in time survives restarts; expiry applies
    /// on read. Empty book writes no record (old files load
    /// with an empty book).
    pub holds: HoldBook,
    /// Leap-25: serialized sharing grants (`ShareList`
    /// text format); empty when nothing is shared. Local
    /// grants decide what this client shows/exports; server
    /// ACL enforcement is not claimed.
    pub shares: String,
    /// Leap-26: serialized presence profile
    /// (`serialize_presence`); empty = defaults.
    pub presence: String,
    /// Leap-26: VTODO documents as ICS text
    /// (`write_tasks_ics`); empty when none.
    pub tasks_ics: String,
    /// Leap-26: VJOURNAL documents as ICS text
    /// (`write_journal_ics`); empty when none.
    pub journal_ics: String,
    /// Leap-27 serialized `PresencePublishPolicy`; empty =
    /// publishing off (the default).
    pub presence_publish: String,
    /// Leap-28: serialized WebCal subscriptions
    /// (`WebCalSubscription::serialize_all`); empty = none.
    /// URLs are credential-free by construction.
    pub webcal_subscriptions: String,
    /// Leap-30 scheduling polls as JSON
    /// (`leap30::serialize_polls`); empty = none. Re-validated
    /// on load; invalid rows are dropped, never fatal.
    pub polls_json: String,
    /// Leap-30 event templates as JSON
    /// (`leap30::serialize_templates`); empty = none.
    pub templates_json: String,
    /// Leap-31 category book + calendar sets as JSON
    /// (`leap31::CategoryBook::serialize`); empty = builtins.
    pub categories_json: String,
    /// Leap-31 per-calendar working hours as JSON; empty = none.
    pub working_hours_json: String,
    /// Leap-32 resource directory + bookings as JSON; empty = demo directory.
    pub resources_json: String,
    /// Leap-32 sharing invitees/delegation as JSON; empty = none.
    pub sharing_json: String,
    /// Leap-33 attachments/filters/travel/escalations JSON.
    pub leap33_json: String,
}

impl Default for StoreMeta {
    fn default() -> Self {
        StoreMeta {
            week_start: Weekday::Mon,
            reminder_state: String::new(),
            caldav: None,
            availability_ics: String::new(),
            holds: HoldBook::new(),
            shares: String::new(),
            presence: String::new(),
            tasks_ics: String::new(),
            journal_ics: String::new(),
            presence_publish: String::new(),
            webcal_subscriptions: String::new(),
            polls_json: String::new(),
            templates_json: String::new(),
            categories_json: String::new(),
            working_hours_json: String::new(),
            resources_json: String::new(),
            sharing_json: String::new(),
            leap33_json: String::new(),
        }
    }
}

fn weekday_name(day: Weekday) -> &'static str {
    match day {
        Weekday::Mon => "mon",
        Weekday::Tue => "tue",
        Weekday::Wed => "wed",
        Weekday::Thu => "thu",
        Weekday::Fri => "fri",
        Weekday::Sat => "sat",
        Weekday::Sun => "sun",
    }
}

fn parse_weekday(s: &str) -> Option<Weekday> {
    match s {
        "mon" => Some(Weekday::Mon),
        "tue" => Some(Weekday::Tue),
        "wed" => Some(Weekday::Wed),
        "thu" => Some(Weekday::Thu),
        "fri" => Some(Weekday::Fri),
        "sat" => Some(Weekday::Sat),
        "sun" => Some(Weekday::Sun),
        _ => None,
    }
}

fn status_name(status: EventStatus) -> &'static str {
    match status {
        EventStatus::Confirmed => "CONFIRMED",
        EventStatus::Tentative => "TENTATIVE",
        EventStatus::Cancelled => "CANCELLED",
    }
}

fn tz_kind_name(kind: TzKind) -> &'static str {
    match kind {
        TzKind::Utc => "utc",
        TzKind::FixedOffset => "fixed",
        TzKind::Floating => "floating",
        TzKind::NamedResolved => "named-resolved",
        TzKind::VTimeZoneDefined => "vtimezone",
        TzKind::NamedUnresolved => "named",
    }
}

pub fn serialize_store(store: &CalendarStore) -> String {
    serialize_store_with_meta(store, &StoreMeta::default())
}

pub fn serialize_store_with_meta(store: &CalendarStore, meta: &StoreMeta) -> String {
    let mut out = String::new();
    out.push_str(HEADER);
    out.push('\n');
    out.push_str(&format!(
        "meta-week-start\t{}\n",
        weekday_name(meta.week_start)
    ));
    if !meta.availability_ics.is_empty() {
        out.push_str(&format!(
            "meta-availability\t{}\n",
            escape(&meta.availability_ics)
        ));
    }
    if !meta.holds.holds().is_empty() {
        out.push_str(&format!(
            "meta-holds\t{}\n",
            escape(&meta.holds.serialize())
        ));
    }
    if !meta.shares.is_empty() {
        out.push_str(&format!("meta-shares\t{}\n", escape(&meta.shares)));
    }
    if !meta.presence.is_empty() {
        out.push_str(&format!("meta-presence\t{}\n", escape(&meta.presence)));
    }
    if !meta.tasks_ics.is_empty() {
        out.push_str(&format!("meta-tasks\t{}\n", escape(&meta.tasks_ics)));
    }
    if !meta.journal_ics.is_empty() {
        out.push_str(&format!("meta-journal\t{}\n", escape(&meta.journal_ics)));
    }
    if !meta.presence_publish.is_empty() {
        out.push_str(&format!(
            "meta-presence-publish\t{}\n",
            escape(&meta.presence_publish)
        ));
    }
    if !meta.webcal_subscriptions.is_empty() {
        out.push_str(&format!(
            "meta-webcal\t{}\n",
            escape(&meta.webcal_subscriptions)
        ));
    }
    if !meta.polls_json.is_empty() {
        out.push_str(&format!("meta-polls\t{}\n", escape(&meta.polls_json)));
    }
    if !meta.templates_json.is_empty() {
        out.push_str(&format!(
            "meta-templates\t{}\n",
            escape(&meta.templates_json)
        ));
    }
    if !meta.categories_json.is_empty() {
        out.push_str(&format!(
            "meta-categories\t{}\n",
            escape(&meta.categories_json)
        ));
    }
    if !meta.working_hours_json.is_empty() {
        out.push_str(&format!(
            "meta-working-hours\t{}\n",
            escape(&meta.working_hours_json)
        ));
    }
    if !meta.resources_json.is_empty() {
        out.push_str(&format!(
            "meta-resources\t{}\n",
            escape(&meta.resources_json)
        ));
    }
    if !meta.sharing_json.is_empty() {
        out.push_str(&format!("meta-sharing\t{}\n", escape(&meta.sharing_json)));
    }
    if !meta.leap33_json.is_empty() {
        out.push_str(&format!("meta-leap33\t{}\n", escape(&meta.leap33_json)));
    }
    if !meta.reminder_state.is_empty() {
        out.push_str(&format!(
            "meta-reminders\t{}\n",
            escape(&meta.reminder_state)
        ));
    }
    if let Some(c) = &meta.caldav {
        out.push_str(&format!(
            "meta-caldav\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            escape(&c.server_url),
            escape(&c.username),
            escape(&c.calendar_url),
            escape(&c.calendar_name),
            escape(&c.local_calendar_id),
            c.last_sync_unix
                .map(|t| t.to_string())
                .unwrap_or_else(|| "-".into()),
            escape(&c.last_error),
        ));
        if !c.sync_session.is_empty() {
            out.push_str(&format!(
                "meta-caldav-session\t{}\n",
                escape(&c.sync_session)
            ));
        }
        if !c.auth_mode.is_empty() && c.auth_mode != "auto" {
            out.push_str(&format!("meta-caldav-auth\t{}\n", escape(&c.auth_mode)));
        }
        if !c.graph_delta_link.is_empty() {
            out.push_str(&format!(
                "meta-graph-delta\t{}\t{}\t{}\t{}\t{}\t{}\n",
                escape(&c.graph_account),
                escape(&c.graph_calendar_id),
                escape(&c.graph_local_calendar_id),
                escape(&c.graph_delta_link),
                c.graph_window_start_unix,
                c.graph_window_end_unix,
            ));
        }
        if !c.graph_pending_writes.is_empty() {
            out.push_str(&format!(
                "meta-graph-pending\t{}\n",
                escape(&c.graph_pending_writes)
            ));
        }
        if !c.component_sync_state.is_empty() {
            out.push_str(&format!(
                "meta-caldav-components\t{}\n",
                escape(&c.component_sync_state)
            ));
        }
    }
    // VTIMEZONE definitions once per TZID (events and absolute
    // reminders reference them by zone id + kind "vtimezone").
    let mut definitions: Vec<&VTimeZone> = Vec::new();
    for event in &store.events {
        let mut zones = vec![&event.timezone];
        for reminder in &event.reminders {
            if let ReminderTrigger::Absolute { timezone, .. } = &reminder.trigger {
                zones.push(timezone);
            }
        }
        for zone in zones {
            if let Some(definition) = &zone.vtimezone {
                if !definitions.iter().any(|d| d.tzid == definition.tzid) {
                    definitions.push(definition);
                }
            }
        }
    }
    for definition in definitions {
        out.push_str(&format!(
            "vtimezone\t{}\t{}\n",
            escape(&definition.tzid),
            escape(&write_vtimezone(definition)),
        ));
    }
    for cal in &store.calendars {
        out.push_str(&format!(
            "calendar\t{}\t{}\t{}\t{}\t{}\n",
            escape(&cal.id),
            cal.visible as u8,
            cal.default_reminder_minutes
                .map(|m| m.to_string())
                .unwrap_or_else(|| "-".into()),
            escape(&cal.color_hex),
            escape(&cal.name),
        ));
    }
    for event in &store.events {
        out.push_str(&format!(
            "event\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            escape(&event.id),
            escape(&event.calendar_id),
            event.all_day as u8,
            status_name(event.status),
            event.start.epoch_seconds_as_utc(),
            event.end.epoch_seconds_as_utc(),
            tz_kind_name(event.timezone.kind),
            event.timezone.offset_minutes,
            escape(&event.timezone.id),
            escape(&event.title),
            escape(&event.location),
            escape(&event.description),
        ));
        // Series identity / override link / extra ICS fields as
        // sub-records, emitted only when non-default so plain
        // events keep the original v1 shape exactly.
        if event.uid() != event.id {
            out.push_str(&format!(
                "uid\t{}\t{}\n",
                escape(&event.id),
                escape(event.uid())
            ));
        }
        if let Some(rid) = event.recurrence_id {
            // A THISANDFUTURE tail appends a seventh field;
            // plain overrides keep the original v1 shape.
            let range_suffix = if event.recurrence_id_range_future {
                "\tTHISANDFUTURE"
            } else {
                ""
            };
            out.push_str(&format!(
                "recurrence-id\t{}\t{}\t{}\t{}\t{}{}\n",
                escape(&event.id),
                rid.epoch_seconds_as_utc(),
                tz_kind_name(event.recurrence_id_timezone.kind),
                event.recurrence_id_timezone.offset_minutes,
                escape(&event.recurrence_id_timezone.id),
                range_suffix,
            ));
        }
        if !event.organizer.is_empty() {
            out.push_str(&format!(
                "organizer\t{}\t{}\n",
                escape(&event.id),
                escape(&event.organizer)
            ));
        }
        for category in &event.categories {
            out.push_str(&format!(
                "category\t{}\t{}\n",
                escape(&event.id),
                escape(category)
            ));
        }
        if !event.url.is_empty() {
            out.push_str(&format!(
                "url\t{}\t{}\n",
                escape(&event.id),
                escape(&event.url)
            ));
        }
        if !event.busy {
            out.push_str(&format!("transp\t{}\tTRANSPARENT\n", escape(&event.id)));
        }
        if event.sequence > 0 {
            out.push_str(&format!(
                "sequence\t{}\t{}\n",
                escape(&event.id),
                event.sequence
            ));
        }
        if let Some(dtstamp) = event.dtstamp {
            out.push_str(&format!(
                "dtstamp\t{}\t{}\n",
                escape(&event.id),
                dtstamp.epoch_seconds_as_utc()
            ));
        }
        if let Some(rule) = &event.recurrence {
            out.push_str(&format!(
                "rrule\t{}\t{}\n",
                escape(&event.id),
                format_rrule(rule)
            ));
        }
        for ex in &event.exdates {
            out.push_str(&format!(
                "exdate\t{}\t{}\n",
                escape(&event.id),
                ex.epoch_seconds_as_utc()
            ));
        }
        for r in &event.rdates {
            out.push_str(&format!(
                "rdate\t{}\t{}\n",
                escape(&event.id),
                r.epoch_seconds_as_utc()
            ));
        }
        for reminder in &event.reminders {
            // A repeating alarm (VALARM REPEAT/DURATION) appends
            // count + interval seconds to either record shape;
            // a plain alarm keeps the original v1 shape exactly,
            // so older files and plain reminders are unchanged.
            // Stored losslessly even if the pair is invalid as a
            // schedule (validate() reports it) — the store must
            // never silently rewrite the model.
            let repeat_suffix = match reminder.repeat {
                Some(r) => format!("\t{}\t{}", r.count, r.interval_seconds),
                None => String::new(),
            };
            match &reminder.trigger {
                ReminderTrigger::Relative { minutes_before } => {
                    out.push_str(&format!(
                        "reminder\t{}\t{}\t{}{}\n",
                        escape(&event.id),
                        minutes_before,
                        reminder.action.ics_name(),
                        repeat_suffix,
                    ));
                }
                // Absolute: wall epoch seconds (in its own zone,
                // stored alongside like event times) + zone + action.
                ReminderTrigger::Absolute { at, timezone } => {
                    out.push_str(&format!(
                        "reminder-absolute\t{}\t{}\t{}\t{}\t{}\t{}{}\n",
                        escape(&event.id),
                        at.epoch_seconds_as_utc(),
                        tz_kind_name(timezone.kind),
                        timezone.offset_minutes,
                        escape(&timezone.id),
                        reminder.action.ics_name(),
                        repeat_suffix,
                    ));
                }
            }
        }
        for attendee in &event.attendees {
            out.push_str(&format!(
                "attendee\t{}\t{}\n",
                escape(&event.id),
                escape(attendee)
            ));
        }
        for (address, partstat) in &event.attendee_partstats {
            out.push_str(&format!(
                "attendee-state\t{}\t{}\t{}\n",
                escape(&event.id),
                escape(address),
                escape(partstat)
            ));
        }
    }
    out
}

fn parse_i64(s: &str, what: &str) -> Result<i64> {
    s.parse().map_err(|_| fmt_err(format!("bad {what}: {s:?}")))
}
fn parse_flag(s: &str) -> Result<bool> {
    match s {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(fmt_err(format!("bad flag: {s:?}"))),
    }
}
fn parse_wall(s: &str, what: &str) -> Result<DateTime> {
    Ok(DateTime::from_epoch_seconds_utc(parse_i64(s, what)?))
}

/// Optional trailing REPEAT/DURATION pair on a reminder record
/// (count + interval seconds starting at `at`); absent on plain
/// alarms and in older store files.
fn parse_repeat(fields: &[&str], at: usize) -> Result<Option<ReminderRepeat>> {
    if fields.len() == at {
        return Ok(None);
    }
    let count: u32 = fields[at]
        .parse()
        .map_err(|_| fmt_err(format!("bad reminder repeat count: {:?}", fields[at])))?;
    let interval_seconds = parse_i64(fields[at + 1], "reminder repeat interval")?;
    Ok(Some(ReminderRepeat {
        count,
        interval_seconds,
    }))
}

/// Rebuild a stored zone, re-attaching its `VTIMEZONE` definition.
/// A `vtimezone` kind without a preceding definition record is a
/// corrupt store, not a zone to silently downgrade to unresolved.
fn stored_timezone(
    id: String,
    offset_minutes: i32,
    kind: TzKind,
    definitions: &HashMap<String, VTimeZone>,
) -> Result<TimeZone> {
    if kind == TzKind::VTimeZoneDefined {
        let definition = definitions.get(&id).ok_or_else(|| {
            fmt_err(format!(
                "timezone {id:?} is vtimezone-defined but no vtimezone record precedes it"
            ))
        })?;
        let mut zone = TimeZone::vtimezone_defined(definition.clone());
        zone.offset_minutes = offset_minutes;
        return Ok(zone);
    }
    Ok(TimeZone {
        id,
        offset_minutes,
        kind,
        vtimezone: None,
    })
}

pub fn deserialize_store(text: &str) -> Result<CalendarStore> {
    Ok(deserialize_store_with_meta(text)?.0)
}

pub fn deserialize_store_with_meta(text: &str) -> Result<(CalendarStore, StoreMeta)> {
    let mut lines = text.lines();
    match lines.next() {
        Some(HEADER) => {}
        other => {
            return Err(fmt_err(format!(
                "expected {HEADER:?} header, got {other:?}"
            )))
        }
    }
    let mut store = CalendarStore::new();
    let mut meta = StoreMeta::default();
    let mut calendar_ids: HashSet<String> = HashSet::new();
    let mut event_ids: HashSet<String> = HashSet::new();
    let mut definitions: HashMap<String, VTimeZone> = HashMap::new();

    for (index, line) in lines.enumerate() {
        let lineno = index + 2;
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let at = |e: StoreError| fmt_err(format!("line {lineno}: {e}"));
        // Sub-records attach to an already-seen event (the writer
        // always emits them right after their event).
        let event_mut = |store: &mut CalendarStore, raw_id: &str| -> Result<String> {
            let id = unescape(raw_id).map_err(&at)?;
            if store.event(&id).is_none() {
                return Err(at(fmt_err(format!("record for unknown event {id:?}"))));
            }
            Ok(id)
        };
        match fields[0] {
            "meta-week-start" if fields.len() == 2 => {
                meta.week_start = parse_weekday(fields[1])
                    .ok_or_else(|| at(fmt_err(format!("bad week start {:?}", fields[1]))))?;
            }
            "meta-availability" if fields.len() == 2 => {
                meta.availability_ics = unescape(fields[1]).map_err(&at)?;
            }
            "meta-holds" if fields.len() == 2 => {
                if !meta.holds.holds().is_empty() {
                    return Err(at(fmt_err("duplicate meta-holds record")));
                }
                meta.holds = HoldBook::parse(&unescape(fields[1]).map_err(&at)?)
                    .map_err(|e| at(fmt_err(e)))?;
            }
            "meta-shares" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                // Strict: a corrupt shares record fails the
                // load by name instead of silently unsharing.
                crate::sharing::ShareList::from_text(&text)
                    .map_err(|e| at(fmt_err(format!("bad shares record: {e}"))))?;
                meta.shares = text;
            }
            "meta-presence" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                crate::presence::parse_presence(&text)
                    .map_err(|e| at(fmt_err(format!("bad presence record: {e}"))))?;
                meta.presence = text;
            }
            "meta-tasks" if fields.len() == 2 => {
                meta.tasks_ics = unescape(fields[1]).map_err(&at)?;
            }
            "meta-journal" if fields.len() == 2 => {
                meta.journal_ics = unescape(fields[1]).map_err(&at)?;
            }
            "meta-presence-publish" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                crate::presence_publish::PresencePublishPolicy::parse(&text)
                    .map_err(|e| at(fmt_err(format!("bad presence publish record: {e}"))))?;
                meta.presence_publish = text;
            }
            "meta-webcal" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                // Strict-ish: subscriptions whose URLs fail
                // the feed rules are dropped by parse_all, so
                // a hand-edited store cannot smuggle a
                // credential-bearing or plain-HTTP feed in.
                let subs = crate::webcal::WebCalSubscription::parse_all(&text);
                meta.webcal_subscriptions = crate::webcal::WebCalSubscription::serialize_all(&subs);
            }
            "meta-polls" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                // Re-validated on load: only polls that pass
                // validation survive a hand-edited store.
                let polls = crate::leap30::parse_polls(&text);
                meta.polls_json = crate::leap30::serialize_polls(&polls);
            }
            "meta-templates" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                let templates = crate::leap30::parse_templates(&text);
                meta.templates_json = crate::leap30::serialize_templates(&templates);
            }
            "meta-categories" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                let (book, _) = crate::leap31::CategoryBook::deserialize(&text);
                meta.categories_json = book.serialize();
            }
            "meta-working-hours" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                let (book, _) = crate::leap31::WorkingHoursBook::deserialize(&text);
                meta.working_hours_json = book.serialize();
            }
            "meta-resources" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                let (book, _) = crate::leap32::ResourceBook::deserialize(&text);
                meta.resources_json = book.export_json();
            }
            "meta-sharing" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                let (book, _) = crate::leap32::SharingBook::deserialize(&text);
                meta.sharing_json = book.export_json();
            }
            "meta-leap33" if fields.len() == 2 => {
                let text = unescape(fields[1]).map_err(&at)?;
                let (state, _) = crate::leap33::Leap33State::deserialize(&text);
                meta.leap33_json = state.export_json();
            }
            "meta-reminders" if fields.len() == 2 => {
                meta.reminder_state = unescape(fields[1]).map_err(&at)?;
            }
            "meta-caldav" if fields.len() == 8 => {
                meta.caldav = Some(CalDavMeta {
                    server_url: unescape(fields[1]).map_err(&at)?,
                    username: unescape(fields[2]).map_err(&at)?,
                    calendar_url: unescape(fields[3]).map_err(&at)?,
                    calendar_name: unescape(fields[4]).map_err(&at)?,
                    local_calendar_id: unescape(fields[5]).map_err(&at)?,
                    last_sync_unix: if fields[6] == "-" {
                        None
                    } else {
                        Some(parse_i64(fields[6], "last sync").map_err(&at)?)
                    },
                    last_error: unescape(fields[7]).map_err(&at)?,
                    ..CalDavMeta::default()
                });
            }
            "meta-caldav-auth" if fields.len() == 2 => {
                let mode = unescape(fields[1]).map_err(&at)?;
                match &mut meta.caldav {
                    Some(c) => c.auth_mode = mode,
                    None => return Err(at(fmt_err("caldav auth record without caldav config"))),
                }
            }
            "meta-caldav-session" if fields.len() == 2 => {
                let session = unescape(fields[1]).map_err(&at)?;
                match &mut meta.caldav {
                    Some(c) => c.sync_session = session,
                    None => return Err(at(fmt_err("caldav session record without caldav config"))),
                }
            }
            "meta-graph-delta" if fields.len() == 7 => {
                let account = unescape(fields[1]).map_err(&at)?;
                let calendar_id = unescape(fields[2]).map_err(&at)?;
                let local_id = unescape(fields[3]).map_err(&at)?;
                let link = unescape(fields[4]).map_err(&at)?;
                let window_start = parse_i64(fields[5], "graph window start").map_err(&at)?;
                let window_end = parse_i64(fields[6], "graph window end").map_err(&at)?;
                match &mut meta.caldav {
                    Some(c) => {
                        c.graph_account = account;
                        c.graph_calendar_id = calendar_id;
                        c.graph_local_calendar_id = local_id;
                        c.graph_delta_link = link;
                        c.graph_window_start_unix = window_start;
                        c.graph_window_end_unix = window_end;
                    }
                    None => return Err(at(fmt_err("graph delta record without account config"))),
                }
            }
            "meta-caldav-components" if fields.len() == 2 => {
                let state = unescape(fields[1]).map_err(&at)?;
                match &mut meta.caldav {
                    Some(c) => c.component_sync_state = state,
                    None => {
                        return Err(at(fmt_err(
                            "caldav components record without caldav config",
                        )))
                    }
                }
            }
            "meta-graph-pending" if fields.len() == 2 => {
                let pending = unescape(fields[1]).map_err(&at)?;
                match &mut meta.caldav {
                    Some(c) => c.graph_pending_writes = pending,
                    None => return Err(at(fmt_err("graph pending record without account config"))),
                }
            }
            "vtimezone" if fields.len() == 3 => {
                let tzid = unescape(fields[1]).map_err(&at)?;
                let text = unescape(fields[2]).map_err(&at)?;
                let definition = parse_vtimezone(&text)
                    .map_err(|e| at(fmt_err(format!("bad vtimezone record: {e}"))))?;
                if definition.tzid != tzid {
                    return Err(at(fmt_err(format!(
                        "vtimezone record id {tzid:?} does not match definition {:?}",
                        definition.tzid
                    ))));
                }
                if definitions.insert(tzid.clone(), definition).is_some() {
                    return Err(at(fmt_err(format!(
                        "duplicate vtimezone record for {tzid:?}"
                    ))));
                }
            }
            "calendar" if fields.len() == 6 => {
                if store.calendars.len() >= MAX_CALENDARS {
                    return Err(at(fmt_err(format!(
                        "too many calendars (limit {MAX_CALENDARS})"
                    ))));
                }
                let id = unescape(fields[1]).map_err(&at)?;
                if id.is_empty() || !calendar_ids.insert(id.clone()) {
                    return Err(at(fmt_err(format!(
                        "duplicate or empty calendar id {id:?}"
                    ))));
                }
                let default_reminder_minutes = if fields[3] == "-" {
                    None
                } else {
                    Some(parse_i64(fields[3], "default reminder").map_err(&at)?)
                };
                store.calendars.push(Calendar {
                    id,
                    visible: parse_flag(fields[2]).map_err(&at)?,
                    default_reminder_minutes,
                    color_hex: unescape(fields[4]).map_err(&at)?,
                    name: unescape(fields[5]).map_err(&at)?,
                });
            }
            "event" if fields.len() == 13 => {
                if store.events.len() >= MAX_EVENTS {
                    return Err(at(fmt_err(format!("too many events (limit {MAX_EVENTS})"))));
                }
                let id = unescape(fields[1]).map_err(&at)?;
                if id.is_empty() || !event_ids.insert(id.clone()) {
                    return Err(at(fmt_err(format!("duplicate or empty event id {id:?}"))));
                }
                let status = match fields[4] {
                    "CONFIRMED" => EventStatus::Confirmed,
                    "TENTATIVE" => EventStatus::Tentative,
                    "CANCELLED" => EventStatus::Cancelled,
                    other => return Err(at(fmt_err(format!("bad status {other:?}")))),
                };
                // Legacy "named" records predate the embedded tz
                // table: re-resolve the id so known zones upgrade.
                let kind = match fields[7] {
                    "utc" => TzKind::Utc,
                    "fixed" => TzKind::FixedOffset,
                    "floating" => TzKind::Floating,
                    "named-resolved" => TzKind::NamedResolved,
                    "vtimezone" => TzKind::VTimeZoneDefined,
                    "named" => TimeZone::named(unescape(fields[9]).map_err(&at)?).kind,
                    other => return Err(at(fmt_err(format!("bad timezone kind {other:?}")))),
                };
                let offset_minutes = parse_i64(fields[8], "timezone offset").map_err(&at)?;
                if !(-24 * 60..=24 * 60).contains(&offset_minutes) {
                    return Err(at(fmt_err(format!(
                        "timezone offset out of range: {offset_minutes}"
                    ))));
                }
                store.events.push(Event {
                    id: id.clone(),
                    calendar_id: unescape(fields[2]).map_err(&at)?,
                    all_day: parse_flag(fields[3]).map_err(&at)?,
                    status,
                    start: parse_wall(fields[5], "event start").map_err(&at)?,
                    end: parse_wall(fields[6], "event end").map_err(&at)?,
                    timezone: stored_timezone(
                        unescape(fields[9]).map_err(&at)?,
                        offset_minutes as i32,
                        kind,
                        &definitions,
                    )
                    .map_err(&at)?,
                    title: unescape(fields[10]).map_err(&at)?,
                    location: unescape(fields[11]).map_err(&at)?,
                    description: unescape(fields[12]).map_err(&at)?,
                    recurrence: None,
                    exdates: Vec::new(),
                    rdates: Vec::new(),
                    reminders: Vec::new(),
                    attendees: Vec::new(),
                    attendee_partstats: Vec::new(),
                    uid: id.clone(),
                    recurrence_id: None,
                    recurrence_id_timezone: TimeZone::floating(),
                    recurrence_id_range_future: false,
                    organizer: String::new(),
                    categories: Vec::new(),
                    url: String::new(),
                    busy: true,
                    sequence: 0,
                    dtstamp: None,
                });
            }
            "uid" | "organizer" | "category" | "url" if fields.len() == 3 => {
                let id = event_mut(&mut store, fields[1])?;
                let value = unescape(fields[2]).map_err(&at)?;
                let event = store.events.iter_mut().find(|e| e.id == id).unwrap();
                match fields[0] {
                    "uid" => event.uid = value,
                    "organizer" => event.organizer = value,
                    "category" => event.categories.push(value),
                    _ => event.url = value,
                }
            }
            "recurrence-id" if fields.len() == 6 || fields.len() == 7 => {
                let id = event_mut(&mut store, fields[1])?;
                let when = parse_wall(fields[2], "recurrence-id").map_err(&at)?;
                let kind = match fields[3] {
                    "utc" => TzKind::Utc,
                    "fixed" => TzKind::FixedOffset,
                    "floating" => TzKind::Floating,
                    "named-resolved" => TzKind::NamedResolved,
                    "vtimezone" => TzKind::VTimeZoneDefined,
                    "named" => TimeZone::named(unescape(fields[5]).map_err(&at)?).kind,
                    other => {
                        return Err(at(fmt_err(format!(
                            "bad recurrence-id timezone kind {other:?}"
                        ))))
                    }
                };
                let offset_minutes =
                    parse_i64(fields[4], "recurrence-id timezone offset").map_err(&at)?;
                if !(-24 * 60..=24 * 60).contains(&offset_minutes) {
                    return Err(at(fmt_err(format!(
                        "recurrence-id timezone offset out of range: {offset_minutes}"
                    ))));
                }
                let zone = stored_timezone(
                    unescape(fields[5]).map_err(&at)?,
                    offset_minutes as i32,
                    kind,
                    &definitions,
                )
                .map_err(&at)?;
                let range_future = match fields.get(6) {
                    None => false,
                    Some(&"THISANDFUTURE") => true,
                    Some(other) => {
                        return Err(at(fmt_err(format!("bad recurrence-id range {other:?}"))))
                    }
                };
                let event = store.events.iter_mut().find(|e| e.id == id).unwrap();
                event.recurrence_id = Some(when);
                event.recurrence_id_timezone = zone;
                event.recurrence_id_range_future = range_future;
            }
            "transp" if fields.len() == 3 => {
                let id = event_mut(&mut store, fields[1])?;
                let event = store.events.iter_mut().find(|e| e.id == id).unwrap();
                event.busy = match fields[2] {
                    "OPAQUE" => true,
                    "TRANSPARENT" => false,
                    other => return Err(at(fmt_err(format!("bad transp {other:?}")))),
                };
            }
            "sequence" if fields.len() == 3 => {
                let id = event_mut(&mut store, fields[1])?;
                let n: u32 = fields[2]
                    .parse()
                    .map_err(|_| at(fmt_err(format!("bad sequence {:?}", fields[2]))))?;
                store
                    .events
                    .iter_mut()
                    .find(|e| e.id == id)
                    .unwrap()
                    .sequence = n;
            }
            "dtstamp" if fields.len() == 3 => {
                let id = event_mut(&mut store, fields[1])?;
                let when = parse_wall(fields[2], "dtstamp").map_err(&at)?;
                let event = store.events.iter_mut().find(|e| e.id == id).unwrap();
                if event.dtstamp.is_some() {
                    return Err(at(fmt_err(format!("duplicate dtstamp for event {id:?}"))));
                }
                event.dtstamp = Some(when);
            }
            "rrule" if fields.len() == 3 => {
                let id = event_mut(&mut store, fields[1])?;
                let rule =
                    parse_rrule(fields[2], lineno).map_err(|e| at(fmt_err(e.to_string())))?;
                let event = store.events.iter_mut().find(|e| e.id == id).unwrap();
                if event.recurrence.is_some() {
                    return Err(at(fmt_err(format!("duplicate rrule for event {id:?}"))));
                }
                event.recurrence = Some(rule);
            }
            "exdate" | "rdate" if fields.len() == 3 => {
                let id = event_mut(&mut store, fields[1])?;
                let when = parse_wall(fields[2], fields[0]).map_err(&at)?;
                let event = store.events.iter_mut().find(|e| e.id == id).unwrap();
                if fields[0] == "exdate" {
                    event.exdates.push(when);
                } else {
                    event.rdates.push(when);
                }
            }
            "reminder" if fields.len() == 4 || fields.len() == 6 => {
                let id = event_mut(&mut store, fields[1])?;
                let minutes_before = parse_i64(fields[2], "reminder minutes").map_err(&at)?;
                let action = match fields[3] {
                    "DISPLAY" | "EMAIL" | "AUDIO" => ReminderAction::from_ics_name(fields[3]),
                    other => return Err(at(fmt_err(format!("bad reminder action {other:?}")))),
                };
                let repeat = parse_repeat(&fields, 4).map_err(&at)?;
                store
                    .events
                    .iter_mut()
                    .find(|e| e.id == id)
                    .unwrap()
                    .reminders
                    .push(Reminder {
                        trigger: ReminderTrigger::Relative { minutes_before },
                        action,
                        repeat,
                    });
            }
            "reminder-absolute" if fields.len() == 7 || fields.len() == 9 => {
                let id = event_mut(&mut store, fields[1])?;
                let when = parse_wall(fields[2], "absolute reminder time").map_err(&at)?;
                // Same legacy "named" re-resolution as event zones.
                let kind = match fields[3] {
                    "utc" => TzKind::Utc,
                    "fixed" => TzKind::FixedOffset,
                    "floating" => TzKind::Floating,
                    "named-resolved" => TzKind::NamedResolved,
                    "vtimezone" => TzKind::VTimeZoneDefined,
                    "named" => TimeZone::named(unescape(fields[5]).map_err(&at)?).kind,
                    other => {
                        return Err(at(fmt_err(format!(
                            "bad absolute reminder timezone kind {other:?}"
                        ))))
                    }
                };
                let offset_minutes =
                    parse_i64(fields[4], "absolute reminder timezone offset").map_err(&at)?;
                if !(-24 * 60..=24 * 60).contains(&offset_minutes) {
                    return Err(at(fmt_err(format!(
                        "absolute reminder timezone offset out of range: {offset_minutes}"
                    ))));
                }
                let action = match fields[6] {
                    "DISPLAY" | "EMAIL" | "AUDIO" => ReminderAction::from_ics_name(fields[6]),
                    other => return Err(at(fmt_err(format!("bad reminder action {other:?}")))),
                };
                let repeat = parse_repeat(&fields, 7).map_err(&at)?;
                store
                    .events
                    .iter_mut()
                    .find(|e| e.id == id)
                    .unwrap()
                    .reminders
                    .push(Reminder {
                        trigger: ReminderTrigger::Absolute {
                            at: when,
                            timezone: stored_timezone(
                                unescape(fields[5]).map_err(&at)?,
                                offset_minutes as i32,
                                kind,
                                &definitions,
                            )
                            .map_err(&at)?,
                        },
                        action,
                        repeat,
                    });
            }
            "attendee" if fields.len() == 3 => {
                let id = event_mut(&mut store, fields[1])?;
                let attendee = unescape(fields[2]).map_err(&at)?;
                store
                    .events
                    .iter_mut()
                    .find(|e| e.id == id)
                    .unwrap()
                    .attendees
                    .push(attendee);
            }
            "attendee-state" if fields.len() == 4 => {
                let id = event_mut(&mut store, fields[1])?;
                let address = unescape(fields[2]).map_err(&at)?;
                let partstat = unescape(fields[3]).map_err(&at)?;
                let event = store.events.iter_mut().find(|e| e.id == id).unwrap();
                if event.attendee_partstats.len() < 5_000 {
                    event.attendee_partstats.push((address, partstat));
                }
            }
            other => {
                return Err(at(fmt_err(format!(
                    "unknown or malformed record {other:?}"
                ))))
            }
        }
    }

    // Referential integrity: every event must land in a real
    // calendar, or it would silently vanish from the views.
    for event in &store.events {
        if !calendar_ids.contains(&event.calendar_id) {
            return Err(fmt_err(format!(
                "event {:?} references missing calendar {:?}",
                event.id, event.calendar_id
            )));
        }
    }
    Ok((store, meta))
}

/// One durable atomic store write, shared by both save entry
/// points. The temp file sits in the target's directory (so
/// the rename stays on one filesystem) under a unique name
/// and is created with `create_new`, owner-only (`0600`) on
/// Unix: a symlink planted at a predictable temp name is
/// never followed, and a name collision retries with the
/// next counter instead of failing the save. Only a temp
/// this call created is ever removed on failure. A store
/// path that is itself a symlink is refused outright (the
/// notes-store pattern): silently replacing the link would
/// detach an intentionally linked store, and following it
/// would write wherever it points.
fn write_store_atomic(path: &Path, text: &str) -> Result<()> {
    // Never write a store our own loader would refuse.
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(refuse(format!(
            "calendar store serialises to {} bytes, over the {MAX_STORE_BYTES}-byte \
             limit; nothing was written",
            text.len()
        )));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&parent)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(refuse(format!(
                "refusing to save calendar store over symlink {}",
                path.display()
            )));
        }
    }
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "calendar".into());
    let mut created: Option<(PathBuf, std::fs::File)> = None;
    for _ in 0..100 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(
            ".{file_name}.tmp-{}-{}-{nanos}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&tmp) {
            Ok(file) => {
                created = Some((tmp, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let Some((tmp, mut file)) = created else {
        return Err(refuse(format!(
            "cannot write {}: no free temporary file name",
            path.display()
        )));
    };
    let write_result = (|| -> Result<()> {
        // Exact owner-only permissions even under a umask
        // that would strip bits from the creation mode, set
        // before any content lands. Event titles, attendees
        // and CalDAV config are the user's own data.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    // Make the rename itself durable. Best-effort: some
    // filesystems refuse directory fsync, and the store is
    // already correctly in place either way.
    #[cfg(unix)]
    {
        if let Ok(dir) = std::fs::File::open(&parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Atomic save: unique `create_new` temp beside `path`,
/// fsync, rename over `path` (see [`write_store_atomic`]).
pub fn save_store(store: &CalendarStore, path: &Path) -> Result<()> {
    write_store_atomic(path, &serialize_store(store))
}

pub fn load_store(path: &Path) -> Result<CalendarStore> {
    Ok(load_store_with_meta(path)?.0)
}

pub fn save_store_with_meta(store: &CalendarStore, meta: &StoreMeta, path: &Path) -> Result<()> {
    write_store_atomic(path, &serialize_store_with_meta(store, meta))
}

/// Bounded load: only a regular file (never a symlink, FIFO
/// or device) of at most [`MAX_STORE_BYTES`], with the cap
/// checked from metadata before reading and enforced again
/// on the bytes actually read, so a file that grows or is
/// swapped mid-read is still refused without being held in
/// memory whole.
pub fn load_store_with_meta(path: &Path) -> Result<(CalendarStore, StoreMeta)> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(refuse(format!(
            "calendar store {} is not a regular file — refusing to load",
            path.display()
        )));
    }
    if meta.len() > MAX_STORE_BYTES {
        return Err(refuse(format!(
            "calendar store {} is {} bytes, over the {MAX_STORE_BYTES}-byte limit \
             — refusing to load",
            path.display(),
            meta.len()
        )));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // Non-blocking open on Unix so even a path swapped to a
    // FIFO between the metadata check and the open cannot
    // hang; the fstat below then rejects it. A regular file
    // reads normally either way.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        options.custom_flags(nonblock);
    }
    let file = options.open(path)?;
    match file.metadata() {
        Ok(m) if m.is_file() => {}
        _ => {
            return Err(refuse(format!(
                "calendar store {} is not a regular file — refusing to load",
                path.display()
            )))
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_STORE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STORE_BYTES {
        return Err(refuse(format!(
            "calendar store {} grew past the {MAX_STORE_BYTES}-byte limit while \
             reading — refusing to load",
            path.display()
        )));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        fmt_err(format!(
            "calendar store {} is not valid UTF-8",
            path.display()
        ))
    })?;
    deserialize_store_with_meta(&text)
}

/// Pure app-data-dir resolution (testable), mirroring Crabby
/// Mail: explicit override wins, then per-OS convention.
pub fn resolve_app_data_dir(
    override_dir: Option<&str>,
    appdata: Option<&str>,
    home: Option<&str>,
    xdg_data_home: Option<&str>,
    os: &str,
) -> PathBuf {
    if let Some(dir) = override_dir.filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    match os {
        "windows" => appdata
            .map(|a| PathBuf::from(a).join("CrabbyCalendar"))
            .unwrap_or_else(|| PathBuf::from("CrabbyCalendar")),
        "macos" => home
            .map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("CrabbyCalendar")
            })
            .unwrap_or_else(|| PathBuf::from("CrabbyCalendar")),
        _ => {
            if let Some(x) = xdg_data_home.filter(|d| !d.is_empty()) {
                PathBuf::from(x).join("crabby-calendar")
            } else if let Some(h) = home {
                PathBuf::from(h)
                    .join(".local")
                    .join("share")
                    .join("crabby-calendar")
            } else {
                PathBuf::from("crabby-calendar")
            }
        }
    }
}

pub fn app_data_dir() -> PathBuf {
    resolve_app_data_dir(
        std::env::var("CRABBY_CAL_DATA_DIR").ok().as_deref(),
        std::env::var("APPDATA").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
        std::env::var("XDG_DATA_HOME").ok().as_deref(),
        std::env::consts::OS,
    )
}

pub fn default_store_path() -> PathBuf {
    app_data_dir().join("calendar.crabby")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::{Date, Weekday};
    use crate::demo::demo_store;
    use crate::model::{Frequency, RecurrenceRule, WeekdayRule};

    fn dt(y: i32, m: u32, day: u32, h: u32, min: u32) -> DateTime {
        DateTime::at(Date::new(y, m, day).unwrap(), h, min)
    }

    #[test]
    fn demo_store_roundtrips_losslessly() {
        let store = demo_store(Date::new(2026, 12, 15).unwrap());
        let back = deserialize_store(&serialize_store(&store)).unwrap();
        assert_eq!(back, store);
    }

    #[test]
    fn every_field_survives() {
        let mut store = CalendarStore::new();
        let mut cal = Calendar::new("work\tid", "Work\nTeam", "#2563EB");
        cal.visible = false;
        cal.default_reminder_minutes = None;
        store.add_calendar(cal);
        let mut event = Event::new(
            "ev\\1",
            "work\tid",
            "Review\t\"Q4\"\nplan",
            dt(2026, 12, 15, 9, 30),
            dt(2026, 12, 15, 10, 45),
        );
        event.description = "line1\r\nline2 \\ end".into();
        event.location = "Room\t4".into();
        event.timezone = TimeZone::named_unresolved("America/New_York");
        event.status = EventStatus::Tentative;
        let mut rule = RecurrenceRule::every(Frequency::Monthly, 2);
        rule.count = Some(6);
        rule.by_weekday = vec![WeekdayRule::nth(-1, Weekday::Fri)];
        rule.by_month = vec![1, 7];
        rule.by_set_pos = vec![-1];
        event.recurrence = Some(rule);
        event.exdates = vec![dt(2027, 1, 29, 9, 30)];
        event.rdates = vec![dt(2026, 12, 20, 9, 30)];
        event.reminders = vec![
            Reminder::display(15).with_repeat(2, 300),
            Reminder {
                trigger: ReminderTrigger::Relative { minutes_before: -5 },
                action: ReminderAction::Email,
                repeat: None,
            },
            // Absolute trigger in its own zone (with seconds)
            // survives the store round-trip exactly.
            Reminder {
                trigger: ReminderTrigger::Absolute {
                    at: dt(2027, 1, 29, 9, 15).add_seconds(30),
                    timezone: TimeZone::named("America/New_York"),
                },
                action: ReminderAction::Audio,
                repeat: Some(ReminderRepeat {
                    count: 4,
                    interval_seconds: 900,
                }),
            },
        ];
        event.attendees = vec!["a@example.com".into(), "B\tC".into()];
        store.add_event(event);
        // All-day + fixed-offset + cancelled, second calendar.
        store.add_calendar(Calendar::new("home", "Personal", "#F06423"));
        let mut holiday =
            Event::all_day("h1", "home", "Holiday", Date::new(2026, 12, 25).unwrap(), 2);
        holiday.timezone = TimeZone::fixed(330);
        holiday.status = EventStatus::Cancelled;
        store.add_event(holiday);

        let back = deserialize_store(&serialize_store(&store)).unwrap();
        assert_eq!(back, store);
        // The named zone resolves via the embedded table and
        // survives reload as NamedResolved.
        let loaded = back.event("ev\\1").unwrap();
        assert_eq!(loaded.timezone.kind, TzKind::NamedResolved);
        assert!(loaded.timezone.offset_is_known());
    }

    #[test]
    fn by_year_day_rule_survives_store_round_trip() {
        // The store shares the ICS RRULE text, so a BYYEARDAY
        // yearly rule persists losslessly (incl. BYSETPOS
        // selecting from the year-day set).
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        let mut event = Event::new(
            "yd",
            "work",
            "Year markers",
            dt(2027, 4, 10, 9, 0),
            dt(2027, 4, 10, 10, 0),
        );
        let mut rule = RecurrenceRule::new(Frequency::Yearly);
        rule.count = Some(4);
        rule.by_year_day = vec![1, 100, 200, 300];
        rule.by_set_pos = vec![2, -1];
        event.recurrence = Some(rule);
        store.add_event(event);
        let text = serialize_store(&store);
        assert!(text.contains("BYYEARDAY=1,100,200,300"), "{text}");
        let back = deserialize_store(&text).unwrap();
        assert_eq!(back, store);
    }

    #[test]
    fn wkst_rule_survives_store_round_trip() {
        // The store shares the ICS RRULE text, so an explicit
        // WKST persists losslessly.
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        let mut event = Event::new(
            "wk",
            "work",
            "Biweekly",
            dt(2026, 12, 15, 9, 0),
            dt(2026, 12, 15, 10, 0),
        );
        let mut rule = RecurrenceRule::every(Frequency::Weekly, 2);
        rule.count = Some(4);
        rule.by_weekday = vec![
            WeekdayRule::every(Weekday::Tue),
            WeekdayRule::every(Weekday::Sun),
        ];
        rule.week_start = Some(Weekday::Sun);
        event.recurrence = Some(rule);
        store.add_event(event);
        let text = serialize_store(&store);
        assert!(text.contains("WKST=SU"), "{text}");
        let back = deserialize_store(&text).unwrap();
        assert_eq!(back, store);
    }

    #[test]
    fn by_week_no_rule_survives_store_round_trip() {
        // The store shares the ICS RRULE text, so a BYWEEKNO
        // yearly rule persists losslessly (incl. WKST, which
        // renumbers its weeks).
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        let mut event = Event::new(
            "wn",
            "work",
            "Week 20 planning",
            dt(2027, 5, 17, 9, 0),
            dt(2027, 5, 17, 10, 0),
        );
        let mut rule = RecurrenceRule::new(Frequency::Yearly);
        rule.count = Some(4);
        rule.by_week_no = vec![20, -1];
        rule.by_weekday = vec![WeekdayRule::every(Weekday::Mon)];
        rule.week_start = Some(Weekday::Sun);
        event.recurrence = Some(rule);
        store.add_event(event);
        let text = serialize_store(&store);
        assert!(text.contains("BYWEEKNO=20,-1"), "{text}");
        let back = deserialize_store(&text).unwrap();
        assert_eq!(back, store);
    }

    #[test]
    fn by_hour_rule_survives_store_round_trip() {
        // The store shares the ICS RRULE text, so BYHOUR/BYMINUTE
        // times of day persist losslessly.
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        let mut event = Event::new(
            "checks",
            "work",
            "Twice-daily checks",
            dt(2026, 12, 15, 9, 0),
            dt(2026, 12, 15, 9, 30),
        );
        let mut rule = RecurrenceRule::new(Frequency::Daily);
        rule.by_hour = vec![9, 17];
        rule.by_minute = vec![0, 30];
        rule.by_set_pos = vec![1, -1];
        event.recurrence = Some(rule);
        store.add_event(event);
        let text = serialize_store(&store);
        assert!(text.contains("BYHOUR=9,17"), "{text}");
        assert!(text.contains("BYMINUTE=0,30"), "{text}");
        let back = deserialize_store(&text).unwrap();
        assert_eq!(back, store);
    }

    #[test]
    fn reminder_repeat_suffix_and_old_shape() {
        // Plain alarms keep the original v1 record shape; a
        // repeating alarm appends count + interval seconds.
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        let mut event = Event::new(
            "ev",
            "work",
            "Review",
            dt(2026, 12, 15, 9, 30),
            dt(2026, 12, 15, 10, 30),
        );
        event.reminders = vec![
            Reminder::display(15),
            Reminder::display(60).with_repeat(2, 300),
        ];
        store.add_event(event);
        let text = serialize_store(&store);
        assert!(text.contains("reminder\tev\t15\tDISPLAY\n"), "{text}");
        assert!(
            text.contains("reminder\tev\t60\tDISPLAY\t2\t300\n"),
            "{text}"
        );
        assert_eq!(deserialize_store(&text).unwrap(), store);
        // An old store file (no repeat fields) still loads.
        let old = format!(
            "{HEADER}\ncalendar\ta\t1\t15\t#111111\tA\n\
             event\te1\ta\t0\tCONFIRMED\t0\t3600\tfloating\t0\tFloating\tT\t\t\n\
             reminder\te1\t15\tDISPLAY\n"
        );
        let loaded = deserialize_store(&old).unwrap();
        assert_eq!(loaded.events[0].reminders, vec![Reminder::display(15)]);
        // A malformed repeat suffix is corruption, not a guess.
        let bad = format!(
            "{HEADER}\ncalendar\ta\t1\t15\t#111111\tA\n\
             event\te1\ta\t0\tCONFIRMED\t0\t3600\tfloating\t0\tFloating\tT\t\t\n\
             reminder\te1\t15\tDISPLAY\tmany\t300\n"
        );
        assert!(deserialize_store(&bad).is_err());
    }

    #[test]
    fn rejects_corruption() {
        assert!(deserialize_store("").is_err());
        assert!(deserialize_store("crabby-calendar-store\tv99\n").is_err());
        let dup_cal =
            format!("{HEADER}\ncalendar\ta\t1\t15\t#111111\tA\ncalendar\ta\t1\t15\t#222222\tB\n");
        assert!(deserialize_store(&dup_cal).is_err(), "duplicate calendar");
        let dangling = format!(
            "{HEADER}\nevent\te1\tmissing\t0\tCONFIRMED\t0\t3600\tfloating\t0\tFloating\tT\t\t\n"
        );
        assert!(deserialize_store(&dangling).is_err(), "missing calendar");
        let orphan_sub = format!("{HEADER}\nreminder\tnope\t15\tDISPLAY\n");
        assert!(deserialize_store(&orphan_sub).is_err(), "unknown event");
        let bad_status = format!(
            "{HEADER}\ncalendar\ta\t1\t-\t#111111\tA\nevent\te1\ta\t0\tMAYBE\t0\t3600\tfloating\t0\tFloating\tT\t\t\n"
        );
        assert!(deserialize_store(&bad_status).is_err(), "bad status");
        let dup_rrule = format!(
            "{HEADER}\ncalendar\ta\t1\t-\t#111111\tA\nevent\te1\ta\t0\tCONFIRMED\t0\t3600\tfloating\t0\tFloating\tT\t\t\nrrule\te1\tFREQ=DAILY\nrrule\te1\tFREQ=WEEKLY\n"
        );
        assert!(deserialize_store(&dup_rrule).is_err(), "duplicate rrule");
        // Errors name the line so a hand-edited file is fixable.
        let err = deserialize_store(&orphan_sub).unwrap_err().to_string();
        assert!(err.contains("line 2"), "{err}");
    }

    /// Unique scratch dir per test (tests share one process,
    /// so the pid alone would collide).
    fn test_dir(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "crabby-calendar-test-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// No `.tmp-` temp leftovers in `dir` after a save.
    fn assert_no_temp_leftovers(dir: &Path) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".tmp-"), "temp leftover {name} in {dir:?}");
        }
    }

    #[test]
    fn save_and_load_file_atomically() {
        let dir = test_dir("atomic");
        let path = dir.join("nested").join("store.crabby");
        let store = demo_store(Date::new(2026, 12, 15).unwrap());
        save_store(&store, &path).unwrap();
        assert_eq!(load_store(&path).unwrap(), store);
        assert_no_temp_leftovers(path.parent().unwrap());
        // Overwriting an existing store works too, through
        // the meta entry point as well.
        let empty = CalendarStore::new();
        save_store_with_meta(&empty, &StoreMeta::default(), &path).unwrap();
        assert_eq!(load_store(&path).unwrap(), empty);
        assert_no_temp_leftovers(path.parent().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn planted_temp_symlink_is_never_followed() {
        // The old predictable `<path>.tmp` name: a symlink
        // planted there must not redirect the save onto its
        // target, and must be left exactly as found.
        let dir = test_dir("temp-symlink");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "do not touch").unwrap();
        let path = dir.join("store.crabby");
        let planted = dir.join("store.crabby.tmp");
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        let store = demo_store(Date::new(2026, 12, 15).unwrap());
        save_store(&store, &path).unwrap();
        assert_eq!(load_store(&path).unwrap(), store);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "do not touch");
        assert!(
            std::fs::symlink_metadata(&planted)
                .unwrap()
                .file_type()
                .is_symlink(),
            "planted symlink left in place"
        );
        assert_no_temp_leftovers(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_store_path_is_refused() {
        // A symlink at the store path itself: save refuses
        // (never writes through it, never silently replaces
        // the link) and load refuses it as non-regular.
        let dir = test_dir("store-symlink");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "do not touch").unwrap();
        let path = dir.join("store.crabby");
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        let store = demo_store(Date::new(2026, 12, 15).unwrap());
        let err = save_store(&store, &path).unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");
        assert!(load_store(&path).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "do not touch");
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "store symlink left in place"
        );
        assert_no_temp_leftovers(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn saved_store_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("mode");
        let path = dir.join("store.crabby");
        // Even overwriting a world-readable existing file:
        // the renamed-in temp is 0600 from creation.
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let store = demo_store(Date::new(2026, 12, 15).unwrap());
        save_store(&store, &path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(load_store(&path).unwrap(), store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_store_load_is_refused() {
        let dir = test_dir("oversized");
        let path = dir.join("store.crabby");
        // Sparse file one byte past the cap: refused from
        // metadata, before any content is read.
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_STORE_BYTES + 1).unwrap();
        drop(file);
        let err = load_store(&path).unwrap_err().to_string();
        assert!(err.contains("over the"), "{err}");
        assert!(err.contains(&MAX_STORE_BYTES.to_string()), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_count_caps_are_enforced() {
        let mut text = String::from(HEADER);
        text.push('\n');
        for i in 0..=MAX_CALENDARS {
            text.push_str(&format!("calendar\tc{i}\t1\t15\t#111111\tC{i}\n"));
        }
        let err = deserialize_store(&text).unwrap_err().to_string();
        assert!(err.contains("too many calendars"), "{err}");
    }

    #[test]
    fn meta_roundtrips_and_old_files_default() {
        let store = demo_store(Date::new(2026, 12, 15).unwrap());
        let meta = StoreMeta {
            week_start: Weekday::Sun,
            reminder_state: "crabby-reminders\tv1\nev\t1\t15\tdismissed\t0\n".into(),
            caldav: Some(CalDavMeta {
                server_url: "https://dav.example.com/cal/".into(),
                username: "ada@example.com".into(),
                calendar_url: "https://dav.example.com/cal/personal/".into(),
                calendar_name: "Personal".into(),
                local_calendar_id: "personal".into(),
                last_sync_unix: Some(1_797_422_400),
                last_error: String::new(),
                sync_session: "crabby-caldav-sync\tv1\nfailures\t0\n".into(),
                auth_mode: "digest".into(),
                graph_account: "ada@outlook.com".into(),
                graph_calendar_id: "c1".into(),
                graph_local_calendar_id: "personal".into(),
                graph_delta_link:
                    "https://graph.microsoft.com/v1.0/me/calendars/c1/calendarView/delta?$deltatoken=x"
                        .into(),
                graph_window_start_unix: 1_797_000_000,
                graph_window_end_unix: 1_807_000_000,
                graph_pending_writes: "delete\tgraph:a\ta\tA\n".into(),
                component_sync_state:
                    "crabby-caldav-components v1\nsupported\tVEVENT,VTODO\n".into(),
            }),
            availability_ics: "BEGIN:VAVAILABILITY\r\nUID:a1\r\nEND:VAVAILABILITY\r\n".into(),
            holds: {
                let mut book = HoldBook::new();
                book.place("Planning", "org@example.com", vec!["a@example.com".into()],
                    crate::datetime::DateTime::from_epoch_seconds_utc(1_800_000_000),
                    crate::datetime::DateTime::from_epoch_seconds_utc(1_800_003_600),
                    crate::datetime::DateTime::from_epoch_seconds_utc(1_799_900_000),
                    crate::datetime::DateTime::from_epoch_seconds_utc(1_800_100_000)).unwrap();
                book
            },
            shares: "crabby-shares 1\ngrant\tpersonal\tada@example.com\tviewer\t100\t-\n".into(),
            presence: "crabby-presence 1\nweekly|office|home|office|home|office|off|off\n".into(),
            tasks_ics: "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:t1\r\nSUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n".into(),
            journal_ics: "BEGIN:VCALENDAR\r\nBEGIN:VJOURNAL\r\nUID:j1\r\nSUMMARY:Note\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n".into(),
            presence_publish:
                "crabby-presence-publish 1\nenabled|1\naudience|team\nlocation|1\nfocus|0\nfocus-labels|0\nooo|0\nooo-message|0\ndelegate|0\nfreebusy|0\nhorizon|14\nexpires|\n".into(),
            webcal_subscriptions:
                "webcal-1\tHolidays\thttps://example.com/h.ics\t\t\t3600\t\t\t0".into(),
            polls_json: crate::leap30::serialize_polls(&[crate::leap30::SchedulingPoll {
                id: "poll-1".into(),
                title: "Design review".into(),
                organizer: "me@example.com".into(),
                invitees: vec!["sam@example.com".into()],
                slots: vec![crate::leap30::PollSlot {
                    id: "s1".into(),
                    start_unix: 1_800_000_000,
                    end_unix: 1_800_003_600,
                }],
                votes: Vec::new(),
                deadline_unix: None,
                status: crate::leap30::PollStatus::Open,
                finalized_event_id: None,
                finalized_slot_id: None,
            }]),
            templates_json: String::new(),
            categories_json: crate::leap31::CategoryBook::builtins().serialize(),
            working_hours_json: String::new(),
            resources_json: String::new(),
            sharing_json: String::new(),
            leap33_json: String::new(),
        };
        let (back, back_meta) =
            deserialize_store_with_meta(&serialize_store_with_meta(&store, &meta)).unwrap();
        assert_eq!(back, store);
        assert_eq!(back_meta, meta);
        // No password field exists to leak: the serialized form
        // must not contain a password record.
        assert!(!serialize_store_with_meta(&store, &meta).contains("password"));
        // Legacy file (no meta records) loads with defaults.
        let legacy = format!("{HEADER}\ncalendar\ta\t1\t15\t#111111\tA\n");
        let (_, legacy_meta) = deserialize_store_with_meta(&legacy).unwrap();
        assert_eq!(legacy_meta, StoreMeta::default());
        // Session without config is corruption, not a default.
        let orphan = format!("{HEADER}\nmeta-caldav-session\tx\n");
        assert!(deserialize_store_with_meta(&orphan).is_err());
        // Corrupt / duplicated holds records are format errors.
        let with_holds = serialize_store_with_meta(&store, &meta);
        assert!(with_holds.contains("meta-holds\t"));
        let corrupt = with_holds.replace("crabby-holds v1", "crabby-holds v9");
        assert!(deserialize_store_with_meta(&corrupt).is_err());
        let holds_line = with_holds
            .lines()
            .find(|l| l.starts_with("meta-holds"))
            .unwrap()
            .to_string();
        assert!(deserialize_store_with_meta(&format!("{with_holds}{holds_line}\n")).is_err());
    }

    #[test]
    fn app_data_dir_resolution() {
        assert_eq!(
            resolve_app_data_dir(Some("/tmp/cal"), None, Some("/home/a"), None, "linux"),
            PathBuf::from("/tmp/cal")
        );
        assert_eq!(
            resolve_app_data_dir(None, None, Some("/home/a"), Some("/xdg"), "linux"),
            PathBuf::from("/xdg/crabby-calendar")
        );
        assert_eq!(
            resolve_app_data_dir(None, None, Some("/home/a"), None, "linux"),
            PathBuf::from("/home/a/.local/share/crabby-calendar")
        );
        assert_eq!(
            resolve_app_data_dir(
                None,
                Some("C:\\Users\\a\\AppData\\Roaming"),
                None,
                None,
                "windows"
            ),
            PathBuf::from("C:\\Users\\a\\AppData\\Roaming").join("CrabbyCalendar")
        );
    }
    #[test]
    fn vtimezone_definition_survives_store_roundtrip() {
        use crate::vtimezone::{Observance, ObservanceKind, VTimeZone};
        let mut daylight = Observance::new(
            ObservanceKind::Daylight,
            dt(1601, 3, 11, 2, 0),
            -5 * 3600,
            -4 * 3600,
        );
        daylight.names = vec!["EDT".into()];
        let mut rule = RecurrenceRule::new(Frequency::Yearly);
        rule.by_month = vec![3];
        rule.by_weekday = vec![WeekdayRule::nth(2, Weekday::Sun)];
        daylight.rrule = Some(rule);
        let mut standard = Observance::new(
            ObservanceKind::Standard,
            dt(1601, 11, 4, 2, 0),
            -4 * 3600,
            -5 * 3600,
        );
        standard.names = vec!["EST".into()];
        let definition = VTimeZone::new("Customized Time Zone", vec![standard, daylight]);

        let mut store = CalendarStore::new();
        store.add_calendar(crate::model::Calendar::new("c", "Cal", "#2563EB"));
        let mut event = crate::model::Event::new(
            "ev-1",
            "c",
            "Weekly",
            dt(2026, 3, 2, 9, 0),
            dt(2026, 3, 2, 10, 0),
        );
        event.timezone = TimeZone::vtimezone_defined(definition);
        store.add_event(event);

        let text = serialize_store(&store);
        assert!(text.contains("vtimezone\tCustomized Time Zone\t"), "{text}");
        let back = deserialize_store(&text).unwrap();
        assert_eq!(back, store);
        assert_eq!(back.events[0].timezone.kind, TzKind::VTimeZoneDefined);
        assert_eq!(
            back.events[0]
                .timezone
                .wall_to_utc(dt(2026, 7, 15, 9, 0))
                .unwrap()
                .iso(),
            "2026-07-15 13:00"
        );

        // A vtimezone-kind zone without its definition record is a
        // corrupt store, not a silent downgrade to unresolved.
        let orphaned: String = text
            .lines()
            .filter(|line| !line.starts_with("vtimezone\t"))
            .collect::<Vec<_>>()
            .join("\n");
        let err = deserialize_store(&orphaned).unwrap_err();
        assert!(err.to_string().contains("no vtimezone record"), "{err}");
    }
}

#[cfg(test)]
mod range_future_persist_tests {
    use super::*;
    use crate::datetime::Date;
    use crate::model::{Calendar, Event};

    #[test]
    fn thisandfuture_flag_round_trips_and_bad_range_is_rejected() {
        let at = |day: u32, h: u32| DateTime::at(Date::new(2026, 12, day).unwrap(), h, 0);
        let mut store = CalendarStore::new();
        store
            .calendars
            .push(Calendar::new("cal", "Work", "#3366cc"));
        let mut tail = Event::new("s1#future", "cal", "Tail", at(21, 11), at(21, 12));
        tail.uid = "s1".into();
        tail.recurrence_id = Some(at(21, 9));
        tail.recurrence_id_range_future = true;
        store.events.push(tail);
        let text = serialize_store(&store);
        assert!(text.contains("THISANDFUTURE"), "{text}");
        let back = deserialize_store(&text).unwrap();
        assert!(back.events[0].recurrence_id_range_future);
        assert_eq!(back.events[0].recurrence_id, Some(at(21, 9)));
        let bad = text.replace("THISANDFUTURE", "THISANDPRIOR");
        assert!(deserialize_store(&bad).is_err());
        // Plain override keeps the six-field v1 shape.
        store.events[0].recurrence_id_range_future = false;
        let plain = serialize_store(&store);
        assert!(!plain.contains("THISANDFUTURE"));
        assert!(!deserialize_store(&plain).unwrap().events[0].recurrence_id_range_future);
    }
}
