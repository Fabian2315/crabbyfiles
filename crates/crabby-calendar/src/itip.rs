//! Calendar Leap-15: iTIP scheduling messages (RFC 5546) —
//! the inbound half that was missing. The app could already
//! build a `METHOD:REQUEST` invitation and a `METHOD:REPLY`
//! RSVP, but an incoming scheduling message was imported as
//! a plain ICS file: `METHOD` was ignored, `SEQUENCE` was
//! not compared (a stale update overwrote a newer event),
//! the organizer was not checked (anyone could move or
//! cancel someone else's meeting), attendee `PARTSTAT`
//! replies were discarded, and `CANCEL`/`ADD`/`COUNTER`/
//! `REFRESH` had no handling at all.
//!
//! This module is the scheduling inbox:
//!
//! - [`parse_itip`] reads the METHOD plus the event
//!   components (through the existing bounded ICS parser, so
//!   VTIMEZONE/recurrence/override handling is shared).
//! - [`apply_itip`] applies a message to a [`CalendarStore`]
//!   under the RFC 5546 rules that matter for safety:
//!   SEQUENCE ordering (stale messages are reported, never
//!   applied), organizer identity (only the organizer may
//!   REQUEST-update or CANCEL; only attendees may REPLY, and
//!   only about themselves), and per-method semantics:
//!   REQUEST creates/updates and yields an RSVP reply
//!   document when I am an attendee, REPLY updates durable
//!   attendee PARTSTATs on the organizer's copy, CANCEL
//!   cancels the series or one instance, ADD adds an
//!   instance, REFRESH answers with the current REQUEST,
//!   COUNTER records a proposal without mutating the event
//!   (accept/decline builders included), DECLINECOUNTER is
//!   surfaced, PUBLISH imports without reply semantics.
//! - Builders for every outbound method, and an iMIP
//!   (RFC 6047) mail wrapper: `text/calendar; method=...`
//!   part construction and extraction from a raw message, so
//!   Mail can carry these documents. Building a document is
//!   not sending it; transport stays with the caller and the
//!   outcome says so.
//!
//! Proposal planning (`plan_itip`/`apply_proposal`, review-first) sits beside the direct apply path. Attendee RSVP state is durable as of this leap
//! (`Event::attendee_partstats`, persisted, ICS round-trip);
//! before, `attendees_of` always reported NEEDS-ACTION.

use crate::datetime::DateTime;
use crate::ics::{escape_text, parse_ics, revision_is_stale, write_ics};
use crate::model::{Calendar, CalendarStore, Event, EventStatus};
use crate::sharing::{
    attendees_of, build_rsvp_reply, parse_attendee_line, store_attendee_states, Attendee, PartStat,
};

/// Most events one iTIP document may carry.
pub const MAX_ITIP_EVENTS: usize = 256;
/// Largest iTIP document accepted (bytes).
pub const MAX_ITIP_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItipMethod {
    Publish,
    Request,
    Reply,
    Add,
    Cancel,
    Refresh,
    Counter,
    DeclineCounter,
}

impl ItipMethod {
    pub fn ics_name(self) -> &'static str {
        match self {
            ItipMethod::Publish => "PUBLISH",
            ItipMethod::Request => "REQUEST",
            ItipMethod::Reply => "REPLY",
            ItipMethod::Add => "ADD",
            ItipMethod::Cancel => "CANCEL",
            ItipMethod::Refresh => "REFRESH",
            ItipMethod::Counter => "COUNTER",
            ItipMethod::DeclineCounter => "DECLINECOUNTER",
        }
    }
    pub fn from_ics(value: &str) -> Option<ItipMethod> {
        match value.trim().to_ascii_uppercase().as_str() {
            "PUBLISH" => Some(ItipMethod::Publish),
            "REQUEST" => Some(ItipMethod::Request),
            "REPLY" => Some(ItipMethod::Reply),
            "ADD" => Some(ItipMethod::Add),
            "CANCEL" => Some(ItipMethod::Cancel),
            "REFRESH" => Some(ItipMethod::Refresh),
            "COUNTER" => Some(ItipMethod::Counter),
            "DECLINECOUNTER" => Some(ItipMethod::DeclineCounter),
            _ => None,
        }
    }
    /// Methods the proposal planner can turn into store
    /// proposals. All eight RFC 5546 methods are planned:
    /// COUNTER/DECLINECOUNTER/REFRESH joined the planner
    /// (they were previously reported `Unsupported` there
    /// even though the direct `apply_itip` path handled
    /// them), so no known method is left unplanned.
    pub fn is_supported(self) -> bool {
        matches!(
            self,
            ItipMethod::Publish
                | ItipMethod::Request
                | ItipMethod::Reply
                | ItipMethod::Add
                | ItipMethod::Cancel
                | ItipMethod::Refresh
                | ItipMethod::Counter
                | ItipMethod::DeclineCounter
        )
    }
    /// Does this method expect the recipient to answer?
    pub fn expects_reply(self) -> bool {
        matches!(
            self,
            ItipMethod::Request | ItipMethod::Refresh | ItipMethod::Counter
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ItipMessage {
    pub method: ItipMethod,
    pub events: Vec<Event>,
    /// (uid, recurrence-id, rich attendee lines) per component
    /// in document order; the plain ICS parse keeps only
    /// addresses, PARTSTAT and role live here (and in
    /// `Event::attendee_partstats`). Keyed by component, not
    /// just UID: a master and its RECURRENCE-ID override share
    /// a UID but carry different attendee lines.
    pub attendees: Vec<(String, Option<DateTime>, Vec<Attendee>)>,
    pub warnings: Vec<String>,
}

impl ItipMessage {
    /// Attendee lines of the first component with this UID
    /// (the master, in any well-formed document order after
    /// `apply_itip`'s master-first processing).
    pub fn attendees_for(&self, uid: &str) -> &[Attendee] {
        self.attendees
            .iter()
            .find(|(u, _, _)| u == uid)
            .map(|(_, _, a)| a.as_slice())
            .unwrap_or(&[])
    }

    /// Attendee lines of one exact component.
    pub fn attendees_for_component(
        &self,
        uid: &str,
        recurrence_id: Option<DateTime>,
    ) -> &[Attendee] {
        self.attendees
            .iter()
            .find(|(u, rid, _)| u == uid && *rid == recurrence_id)
            .map(|(_, _, a)| a.as_slice())
            .unwrap_or(&[])
    }
}

/// Unfold RFC 5545 continuation lines (CRLF/LF + space or tab).
fn unfold(text: &str) -> String {
    text.replace("\r\n ", "")
        .replace("\r\n\t", "")
        .replace("\n ", "")
        .replace("\n\t", "")
}

/// Calendar-level METHOD values, in order. Property names are
/// case-insensitive and may carry parameters; a METHOD inside
/// a component is not the scheduling method.
fn method_values(text: &str) -> Vec<String> {
    let unfolded = unfold(text);
    let mut values = Vec::new();
    let mut depth = 0usize; // component nesting below VCALENDAR
    for line in unfolded.lines() {
        let line = line.trim();
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("BEGIN:") && upper != "BEGIN:VCALENDAR" {
            depth += 1;
            continue;
        }
        if upper.starts_with("END:") && upper != "END:VCALENDAR" {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth == 0 {
            let name_end = line.find([';', ':']).unwrap_or(line.len());
            if line[..name_end].eq_ignore_ascii_case("METHOD") {
                if let Some((_, value)) = line.split_once(':') {
                    values.push(value.trim().to_string());
                }
            }
        }
    }
    values
}

/// Extract METHOD and parse components. A document without
/// METHOD is a plain ICS import, not an iTIP message.
/// Duplicate or unknown METHOD values fail explicitly: which
/// scheduling action a document requests must never be a guess.
pub fn parse_itip(text: &str, calendar_id: &str) -> Result<ItipMessage, String> {
    if text.len() > MAX_ITIP_BYTES {
        return Err(format!("iTIP document exceeds {MAX_ITIP_BYTES} bytes"));
    }
    let values = method_values(text);
    let method = match values.len() {
        0 => return Err("no METHOD property; not an iTIP scheduling message".to_string()),
        1 => ItipMethod::from_ics(&values[0])
            .ok_or_else(|| format!("unknown METHOD {:?}; not processed", values[0]))?,
        n => {
            return Err(format!(
            "document carries {n} METHOD properties ({:?}); ambiguous scheduling message refused",
            values.join(", ")
        ))
        }
    };
    let import =
        parse_ics(text, calendar_id, "Invitations", "#3b82f6").map_err(|e| e.to_string())?;
    if import.events.is_empty() {
        return Err("iTIP message carries no VEVENT component".into());
    }
    if import.events.len() > MAX_ITIP_EVENTS {
        return Err(format!(
            "iTIP document carries {} events (max {MAX_ITIP_EVENTS})",
            import.events.len()
        ));
    }
    // Rich attendee lines per component (PARTSTAT/role),
    // bounded. Nested components (VALARM) are skipped: an
    // ATTENDEE there is an alarm recipient, not a reply.
    let unfolded = unfold(text);
    let mut attendees: Vec<(String, Option<DateTime>, Vec<Attendee>)> = Vec::new();
    let mut current_uid = String::new();
    let mut current_rid: Option<DateTime> = None;
    let mut current: Vec<Attendee> = Vec::new();
    let mut in_event = false;
    let mut nested = 0usize;
    for line in unfolded.lines() {
        let upper = line.to_ascii_uppercase();
        if upper.trim() == "BEGIN:VEVENT" && !in_event {
            in_event = true;
            nested = 0;
            current_uid.clear();
            current_rid = None;
            current.clear();
            continue;
        }
        if !in_event {
            continue;
        }
        if upper.starts_with("BEGIN:") {
            nested += 1;
            continue;
        }
        if upper.starts_with("END:") {
            if nested > 0 {
                nested -= 1;
                continue;
            }
            if upper.trim() == "END:VEVENT" {
                if !current_uid.is_empty() {
                    attendees.push((
                        current_uid.clone(),
                        current_rid,
                        std::mem::take(&mut current),
                    ));
                }
                in_event = false;
            }
            continue;
        }
        if nested > 0 {
            continue;
        }
        let name_end = line.find([';', ':']).unwrap_or(line.len());
        let name = &line[..name_end];
        if name.eq_ignore_ascii_case("UID") {
            if let Some((_, value)) = line.split_once(':') {
                current_uid = value.trim().to_string();
            }
        } else if name.eq_ignore_ascii_case("RECURRENCE-ID") {
            if let Some((_, value)) = line.split_once(':') {
                current_rid = parse_basic_datetime(value.trim());
            }
        } else if name.eq_ignore_ascii_case("ATTENDEE") && current.len() < 5_000 {
            if let Some(a) = parse_attendee_line(line) {
                current.push(a);
            }
        }
    }
    Ok(ItipMessage {
        method,
        events: import.events,
        attendees,
        warnings: import.warnings,
    })
}

/// `YYYYMMDDTHHMMSS[Z]` / `YYYYMMDD` wall time, for matching a
/// component's RECURRENCE-ID as written.
fn parse_basic_datetime(value: &str) -> Option<DateTime> {
    let v = value.strip_suffix('Z').unwrap_or(value);
    let num = |range: std::ops::Range<usize>| v.get(range)?.parse::<u32>().ok();
    let date = crate::datetime::Date::new(num(0..4)? as i32, num(4..6)?, num(6..8)?)?;
    if v.len() == 8 {
        return Some(DateTime::midnight(date));
    }
    if v.len() != 15 || !v[8..].starts_with('T') {
        return None;
    }
    Some(DateTime::new(
        date,
        crate::datetime::TimeOfDay {
            hour: num(9..11)?,
            minute: num(11..13)?,
            second: num(13..15)?,
        },
    ))
}

pub fn extract_method(text: &str) -> Option<ItipMethod> {
    // Exactly one calendar-level METHOD, known value; anything
    // else is not a scheduling message we will act on.
    let values = method_values(text);
    match values.len() {
        1 => ItipMethod::from_ics(&values[0]),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItipAction {
    Created,
    Updated,
    Cancelled,
    InstanceCancelled,
    InstanceAdded,
    ReplyRecorded,
    CounterProposed,
    CounterDeclined,
    RefreshAnswered,
    Published,
    /// Older SEQUENCE than the stored copy; not applied.
    StaleIgnored,
    /// Organizer/attendee identity check failed; not applied.
    Rejected,
    /// Referenced event is not in the store.
    UnknownEvent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItipOutcome {
    pub method: ItipMethod,
    pub action: ItipAction,
    pub uid: String,
    pub summary: String,
    /// Document the caller should send back, if any (RSVP
    /// reply, refresh answer, decline-counter). Building it
    /// here does not send it.
    pub reply_ics: Option<String>,
    pub reply_to: Option<String>,
    pub warnings: Vec<String>,
}

fn normalize_addr(value: &str) -> String {
    value
        .trim()
        .trim_start_matches("mailto:")
        .trim_start_matches("MAILTO:")
        .trim()
        .to_ascii_lowercase()
}

fn same_person(a: &str, b: &str) -> bool {
    !a.is_empty() && normalize_addr(a) == normalize_addr(b)
}

/// Apply an iTIP message to the store. `my_address` is the
/// local user's mail address (identity checks + RSVP reply);
/// `calendar_id` receives newly created events;
/// `dtstamp_utc` stamps any reply document.
///
/// Components are applied master-first regardless of document
/// order (a REQUEST carrying a series plus RECURRENCE-ID
/// exceptions is one message; the exception must land on the
/// series, never replace it), and every component is ordered
/// against the stored copy of that exact component by
/// SEQUENCE, then DTSTAMP.
pub fn apply_itip(
    store: &mut CalendarStore,
    text: &str,
    calendar_id: &str,
    my_address: &str,
    dtstamp_utc: DateTime,
) -> Result<Vec<ItipOutcome>, String> {
    let message = parse_itip(text, calendar_id)?;
    let sibling_rids: Vec<(String, DateTime)> = message
        .events
        .iter()
        .filter_map(|e| e.recurrence_id.map(|rid| (e.uid().to_string(), rid)))
        .collect();
    let mut ordered: Vec<&Event> = message.events.iter().collect();
    ordered.sort_by_key(|e| e.recurrence_id.is_some());
    let mut outcomes = Vec::new();
    for incoming in ordered {
        outcomes.push(apply_one(
            store,
            message.method,
            incoming,
            calendar_id,
            my_address,
            dtstamp_utc,
            &message.warnings,
            &sibling_rids,
        ));
    }
    Ok(outcomes)
}

fn stored_master<'a>(store: &'a CalendarStore, uid: &str) -> Option<&'a Event> {
    store
        .events
        .iter()
        .find(|e| e.uid() == uid && e.recurrence_id.is_none())
        .or_else(|| store.events.iter().find(|e| e.uid() == uid))
}

/// The stored copy of one exact component (master or one
/// RECURRENCE-ID override), never a sibling component.
fn stored_component<'a>(
    store: &'a CalendarStore,
    uid: &str,
    recurrence_id: Option<DateTime>,
) -> Option<&'a Event> {
    store
        .events
        .iter()
        .find(|e| e.uid() == uid && e.recurrence_id == recurrence_id)
}

fn outcome(
    method: ItipMethod,
    action: ItipAction,
    incoming: &Event,
    summary: String,
    warnings: &[String],
) -> ItipOutcome {
    ItipOutcome {
        method,
        action,
        uid: incoming.uid().to_string(),
        summary,
        reply_ics: None,
        reply_to: None,
        warnings: warnings.to_vec(),
    }
}

fn stale_outcome(
    method: ItipMethod,
    incoming: &Event,
    existing: &Event,
    warnings: &[String],
) -> ItipOutcome {
    outcome(
        method,
        ItipAction::StaleIgnored,
        incoming,
        format!(
            "stale {} for {:?} (SEQUENCE {}/{:?} does not supersede stored {}/{:?}) ignored",
            method.ics_name(),
            incoming.title,
            incoming.sequence,
            incoming.dtstamp,
            existing.sequence,
            existing.dtstamp
        ),
        warnings,
    )
}

/// Organizer authority gate for organizer-originated methods.
/// A missing ORGANIZER is not a pass: omitting the property
/// must not let anyone move or cancel someone else's meeting.
/// Returns the rejection outcome when the gate fails.
fn organizer_gate(
    method: ItipMethod,
    incoming: &Event,
    existing: Option<&Event>,
    warnings: &[String],
) -> Option<ItipOutcome> {
    if incoming.organizer.trim().is_empty() {
        return Some(outcome(
            method,
            ItipAction::Rejected,
            incoming,
            format!(
                "{} for {:?} rejected: no ORGANIZER (RFC 5546 requires one)",
                method.ics_name(),
                incoming.title
            ),
            warnings,
        ));
    }
    if let Some(existing) = existing {
        if !existing.organizer.is_empty() && !same_person(&existing.organizer, &incoming.organizer)
        {
            return Some(outcome(
                method,
                ItipAction::Rejected,
                incoming,
                format!(
                    "{} for {:?} rejected: organizer changed from {} to {}",
                    method.ics_name(),
                    incoming.title,
                    existing.organizer,
                    incoming.organizer
                ),
                warnings,
            ));
        }
    }
    None
}

/// Insert/replace one exact component, preserving local
/// identity/calendar and any RSVP states already recorded
/// (the organizer's copy of attendee states is often stale),
/// then re-link overrides: the master EXDATE-excludes every
/// overridden occurrence, and a master update that EXDATEs an
/// occurrence with no override in the same message removes
/// that stored override (the instance was cancelled).
fn upsert_component(
    store: &mut CalendarStore,
    incoming: &Event,
    existing: Option<&Event>,
    calendar_id: &str,
    sibling_rids: &[(String, DateTime)],
) -> Event {
    let uid = incoming.uid().to_string();
    let mut event = incoming.clone();
    event.calendar_id = existing
        .map(|e| e.calendar_id.clone())
        .unwrap_or_else(|| calendar_id.to_string());
    if let Some(existing) = existing {
        event.id = existing.id.clone();
        for (addr, state) in &existing.attendee_partstats {
            if !event
                .attendee_partstats
                .iter()
                .any(|(a, _)| a.eq_ignore_ascii_case(addr))
            {
                event.attendee_partstats.push((addr.clone(), state.clone()));
            }
        }
        if event.dtstamp.is_none() {
            event.dtstamp = existing.dtstamp;
        }
    }
    let stored = event.clone();
    store.add_event(event);
    if incoming.recurrence_id.is_none() {
        // Master landed: drop overrides the new master
        // EXDATEs (unless the same message re-supplies them),
        // and EXDATE-link the overrides that remain.
        let exdates = stored.exdates.clone();
        let doomed: Vec<String> = store
            .events
            .iter()
            .filter(|e| {
                e.uid() == uid
                    && e.recurrence_id.is_some_and(|rid| {
                        let wall = crate::model::absolute_trigger_wall(
                            rid,
                            &e.recurrence_id_timezone,
                            &stored.timezone,
                        )
                        .unwrap_or(rid);
                        exdates.contains(&wall)
                            && !sibling_rids.iter().any(|(u, r)| u == &uid && *r == rid)
                    })
            })
            .map(|e| e.id.clone())
            .collect();
        for id in doomed {
            store.remove_event(&id);
        }
        link_overrides(store, &uid);
    } else {
        link_overrides(store, &uid);
    }
    stored
}

/// Ensure the master EXDATE-excludes every override's
/// occurrence (in the master's frame), so an overridden
/// instance never shows twice.
fn link_overrides(store: &mut CalendarStore, uid: &str) {
    let Some(master) = store
        .events
        .iter()
        .find(|e| e.uid() == uid && e.recurrence_id.is_none())
        .cloned()
    else {
        return;
    };
    let mut master = master;
    let mut changed = false;
    for over in store
        .events
        .iter()
        .filter(|e| e.uid() == uid && e.recurrence_id.is_some())
    {
        let rid = over.recurrence_id.unwrap();
        if let Some(wall) =
            crate::model::absolute_trigger_wall(rid, &over.recurrence_id_timezone, &master.timezone)
        {
            if !master.exdates.contains(&wall) {
                master.exdates.push(wall);
                changed = true;
            }
        }
    }
    if changed {
        master.exdates.sort();
        store.add_event(master);
    }
}

fn apply_one(
    store: &mut CalendarStore,
    method: ItipMethod,
    incoming: &Event,
    calendar_id: &str,
    my_address: &str,
    dtstamp_utc: DateTime,
    warnings: &[String],
    sibling_rids: &[(String, DateTime)],
) -> ItipOutcome {
    let uid = incoming.uid().to_string();
    let exact = stored_component(store, &uid, incoming.recurrence_id).cloned();
    let master = stored_master(store, &uid).cloned();
    // Revision ordering is against the exact component when
    // known, else against the master (an exception older than
    // the series revision it belongs to is stale too).
    let ordering_base = exact.as_ref().or(master.as_ref());
    match method {
        ItipMethod::Publish | ItipMethod::Request => {
            if method == ItipMethod::Request {
                if let Some(reject) = organizer_gate(method, incoming, master.as_ref(), warnings) {
                    return reject;
                }
            } else if let Some(existing) = &master {
                if !existing.organizer.is_empty()
                    && !incoming.organizer.is_empty()
                    && !same_person(&existing.organizer, &incoming.organizer)
                {
                    return outcome(
                        method,
                        ItipAction::Rejected,
                        incoming,
                        format!(
                            "PUBLISH for {:?} rejected: organizer changed from {} to {}",
                            incoming.title, existing.organizer, incoming.organizer
                        ),
                        warnings,
                    );
                }
            }
            if incoming.recurrence_id.is_some() && exact.is_none() && master.is_none() {
                return outcome(
                    method,
                    ItipAction::UnknownEvent,
                    incoming,
                    format!(
                        "{} carries a RECURRENCE-ID exception for unknown series {:?} (uid {uid}); not applied standalone",
                        method.ics_name(),
                        incoming.title
                    ),
                    warnings,
                );
            }
            if let Some(existing) = ordering_base {
                if revision_is_stale(incoming, existing) {
                    return stale_outcome(method, incoming, existing, warnings);
                }
            }
            let created = exact.is_none();
            let stored_event =
                upsert_component(store, incoming, exact.as_ref(), calendar_id, sibling_rids);
            let mut result = outcome(
                method,
                if created {
                    ItipAction::Created
                } else if method == ItipMethod::Publish {
                    ItipAction::Published
                } else {
                    ItipAction::Updated
                },
                incoming,
                format!(
                    "{} {:?} {}",
                    if method == ItipMethod::Publish {
                        "published event"
                    } else {
                        "invitation"
                    },
                    incoming.title,
                    if created { "received" } else { "updated" }
                ),
                warnings,
            );
            if method == ItipMethod::Request
                && incoming
                    .attendees
                    .iter()
                    .any(|a| same_person(a, my_address))
            {
                let mut me = Attendee::new(normalize_addr(my_address));
                me.partstat = attendees_of(&stored_event)
                    .into_iter()
                    .find(|a| a.is(my_address))
                    .map(|a| a.partstat)
                    .unwrap_or(PartStat::NeedsAction);
                result.reply_ics = Some(build_rsvp_reply(&stored_event, &me, None, dtstamp_utc));
                result.reply_to = Some(normalize_addr(&incoming.organizer));
            }
            result
        }
        ItipMethod::Reply => {
            let Some(existing) = exact.clone().or_else(|| master.clone()) else {
                return outcome(
                    method,
                    ItipAction::UnknownEvent,
                    incoming,
                    format!(
                        "REPLY for unknown event {:?} (uid {uid}) not applied",
                        incoming.title
                    ),
                    warnings,
                );
            };
            if revision_is_stale(incoming, &existing) {
                return stale_outcome(method, incoming, &existing, warnings);
            }
            // RFC 5546: a REPLY carries the single replying
            // attendee. A document naming several attendees
            // with PARTSTATs is one attendee answering for
            // everyone; refuse it whole rather than recording
            // answers nobody gave.
            let mut distinct: Vec<String> = Vec::new();
            for (addr, _) in &incoming.attendee_partstats {
                let norm = normalize_addr(addr);
                if !distinct.contains(&norm) {
                    distinct.push(norm);
                }
            }
            if distinct.len() > 1 {
                return outcome(
                    method,
                    ItipAction::Rejected,
                    incoming,
                    format!(
                        "REPLY for {:?} names {} attendees with PARTSTATs; a REPLY answers for one attendee only",
                        incoming.title,
                        distinct.len()
                    ),
                    warnings,
                );
            }
            let mut attendees = attendees_of(&existing);
            let mut recorded: Vec<String> = Vec::new();
            for (addr, state) in &incoming.attendee_partstats {
                if let Some(attendee) = attendees.iter_mut().find(|a| a.is(addr)) {
                    if let Some(partstat) = PartStat::from_ics(state) {
                        attendee.partstat = partstat;
                        recorded.push(format!("{addr}: {}", partstat.label()));
                    }
                }
            }
            if recorded.is_empty() {
                return outcome(
                    method,
                    ItipAction::Rejected,
                    incoming,
                    format!(
                        "REPLY for {:?} carried no PARTSTAT for a known attendee",
                        incoming.title
                    ),
                    warnings,
                );
            }
            let mut updated = existing.clone();
            store_attendee_states(&mut updated, &attendees);
            if incoming.dtstamp.is_some() {
                updated.dtstamp = incoming.dtstamp;
            }
            store.add_event(updated);
            outcome(
                method,
                ItipAction::ReplyRecorded,
                incoming,
                format!(
                    "RSVP recorded for {:?}: {}",
                    incoming.title,
                    recorded.join(", ")
                ),
                warnings,
            )
        }
        ItipMethod::Cancel => {
            let Some(existing) = master.clone() else {
                return outcome(
                    method,
                    ItipAction::UnknownEvent,
                    incoming,
                    format!(
                        "CANCEL for unknown event {:?} (uid {uid}) not applied",
                        incoming.title
                    ),
                    warnings,
                );
            };
            if let Some(reject) = organizer_gate(method, incoming, Some(&existing), warnings) {
                return reject;
            }
            if let Some(base) = ordering_base {
                if revision_is_stale(incoming, base) {
                    return stale_outcome(method, incoming, base, warnings);
                }
            }
            if let Some(recurrence_id) = incoming.recurrence_id {
                // Cancel one instance: EXDATE on the master
                // (in the master's frame) and drop the override.
                let wall = crate::model::absolute_trigger_wall(
                    recurrence_id,
                    &incoming.recurrence_id_timezone,
                    &existing.timezone,
                )
                .unwrap_or(recurrence_id);
                let mut master = existing.clone();
                if !master.exdates.contains(&wall) {
                    master.exdates.push(wall);
                    master.exdates.sort();
                }
                master.sequence = master.sequence.max(incoming.sequence);
                if incoming.dtstamp.is_some() {
                    master.dtstamp = incoming.dtstamp;
                }
                store.add_event(master);
                let override_ids: Vec<String> = store
                    .events
                    .iter()
                    .filter(|e| e.uid() == uid && e.recurrence_id == Some(recurrence_id))
                    .map(|e| e.id.clone())
                    .collect();
                for id in override_ids {
                    store.remove_event(&id);
                }
                outcome(
                    method,
                    ItipAction::InstanceCancelled,
                    incoming,
                    format!("one instance of {:?} cancelled", incoming.title),
                    warnings,
                )
            } else {
                // Whole series: every component cancels, so no
                // override occurrence outlives the series.
                for e in store.events.iter_mut().filter(|e| e.uid() == uid) {
                    e.status = EventStatus::Cancelled;
                    e.sequence = e.sequence.max(incoming.sequence);
                    if incoming.dtstamp.is_some() {
                        e.dtstamp = incoming.dtstamp;
                    }
                }
                outcome(
                    method,
                    ItipAction::Cancelled,
                    incoming,
                    format!("event {:?} cancelled by the organizer", incoming.title),
                    warnings,
                )
            }
        }
        ItipMethod::Add => {
            let Some(existing) = master.clone() else {
                return outcome(
                    method,
                    ItipAction::UnknownEvent,
                    incoming,
                    format!(
                        "ADD for unknown series {:?} (uid {uid}) not applied",
                        incoming.title
                    ),
                    warnings,
                );
            };
            if let Some(reject) = organizer_gate(method, incoming, Some(&existing), warnings) {
                return reject;
            }
            if let Some(base) = ordering_base {
                if revision_is_stale(incoming, base) {
                    return stale_outcome(method, incoming, base, warnings);
                }
            }
            let mut instance = incoming.clone();
            if instance.recurrence_id.is_none() {
                instance.recurrence_id = Some(instance.start);
                instance.recurrence_id_timezone = instance.timezone.clone();
            }
            let prior = stored_component(store, &uid, instance.recurrence_id).cloned();
            upsert_component(store, &instance, prior.as_ref(), calendar_id, sibling_rids);
            outcome(
                method,
                ItipAction::InstanceAdded,
                incoming,
                format!("instance added to {:?}", incoming.title),
                warnings,
            )
        }
        ItipMethod::Refresh => {
            let Some(existing) = exact.clone().or_else(|| master.clone()) else {
                return outcome(
                    method,
                    ItipAction::UnknownEvent,
                    incoming,
                    format!("REFRESH for unknown event {:?} (uid {uid})", incoming.title),
                    warnings,
                );
            };
            // Only an attendee of the event may ask for the
            // current copy; answering an outsider would hand
            // them the full invitation (attendees included).
            let requester = incoming.attendees.first().map(|a| normalize_addr(a));
            match &requester {
                Some(who) if existing.attendees.iter().any(|a| same_person(a, who)) => {}
                _ => {
                    return outcome(
                        method,
                        ItipAction::Rejected,
                        incoming,
                        format!(
                            "REFRESH for {:?} rejected: requester is not an attendee of the event",
                            incoming.title
                        ),
                        warnings,
                    );
                }
            }
            let calendar = store
                .calendar(&existing.calendar_id)
                .cloned()
                .unwrap_or_else(|| Calendar::new(&existing.calendar_id, "Calendar", "#3b82f6"));
            let mut result = outcome(
                method,
                ItipAction::RefreshAnswered,
                incoming,
                format!("refresh answered for {:?}", existing.title),
                warnings,
            );
            result.reply_ics = Some(build_request(&calendar, &existing, dtstamp_utc));
            result.reply_to = requester;
            result
        }
        ItipMethod::Counter => {
            let Some(existing) = exact.clone().or_else(|| master.clone()) else {
                return outcome(
                    method,
                    ItipAction::UnknownEvent,
                    incoming,
                    format!(
                        "COUNTER for unknown event {:?} (uid {uid}) not applied",
                        incoming.title
                    ),
                    warnings,
                );
            };
            if revision_is_stale(incoming, &existing) {
                return stale_outcome(method, incoming, &existing, warnings);
            }
            // Only an attendee may counter-propose.
            let proposer = incoming.attendees.first().map(|a| normalize_addr(a));
            match &proposer {
                Some(who) if existing.attendees.iter().any(|a| same_person(a, who)) => {}
                _ => {
                    return outcome(
                        method,
                        ItipAction::Rejected,
                        incoming,
                        format!(
                            "COUNTER for {:?} rejected: proposer is not an attendee of the event",
                            incoming.title
                        ),
                        warnings,
                    );
                }
            }
            outcome(
                method,
                ItipAction::CounterProposed,
                incoming,
                format!(
                    "counter-proposal for {:?}: new start {:?} (not applied)",
                    incoming.title, incoming.start
                ),
                warnings,
            )
        }
        ItipMethod::DeclineCounter => {
            let Some(existing) = exact.clone().or_else(|| master.clone()) else {
                return outcome(
                    method,
                    ItipAction::UnknownEvent,
                    incoming,
                    format!(
                        "DECLINECOUNTER for unknown event {:?} (uid {uid})",
                        incoming.title
                    ),
                    warnings,
                );
            };
            if let Some(reject) = organizer_gate(method, incoming, Some(&existing), warnings) {
                return reject;
            }
            if revision_is_stale(incoming, &existing) {
                return stale_outcome(method, incoming, &existing, warnings);
            }
            outcome(
                method,
                ItipAction::CounterDeclined,
                incoming,
                format!(
                    "organizer declined the counter-proposal for {:?}",
                    incoming.title
                ),
                warnings,
            )
        }
    }
}

/// Accept a COUNTER proposal: move the stored event to the
/// proposed times, bump SEQUENCE, and return the REQUEST
/// document to send to attendees.
pub fn accept_counter(
    store: &mut CalendarStore,
    proposal: &Event,
    dtstamp_utc: DateTime,
) -> Result<String, String> {
    let existing = stored_component(store, proposal.uid(), proposal.recurrence_id)
        .or_else(|| stored_master(store, proposal.uid()))
        .cloned()
        .ok_or_else(|| format!("no stored event with uid {}", proposal.uid()))?;
    let mut updated = existing.clone();
    updated.start = proposal.start;
    updated.end = proposal.end;
    if !proposal.location.is_empty() {
        updated.location = proposal.location.clone();
    }
    updated.sequence = updated.sequence.saturating_add(1);
    updated.dtstamp = Some(dtstamp_utc);
    let calendar = store
        .calendar(&updated.calendar_id)
        .cloned()
        .unwrap_or_else(|| Calendar::new(&updated.calendar_id, "Calendar", "#3b82f6"));
    let doc = build_request(&calendar, &updated, dtstamp_utc);
    store.add_event(updated);
    Ok(doc)
}

// ------------------------------------------------------------ builders

fn build_method_doc(
    calendar: &Calendar,
    event: &Event,
    method: ItipMethod,
    dtstamp_utc: DateTime,
) -> String {
    // write_ics has no METHOD; build via the invitation path
    // shape by inserting METHOD after PRODID.
    let doc = write_ics(calendar, std::slice::from_ref(event), dtstamp_utc);
    let mut out = String::new();
    for line in doc.lines() {
        out.push_str(line);
        out.push_str("\r\n");
        if line.starts_with("PRODID:") {
            out.push_str(&format!("METHOD:{}\r\n", method.ics_name()));
        }
    }
    out
}

/// `METHOD:REQUEST` invitation for an event (attendees and
/// their PARTSTATs included via ICS export).
pub fn build_request(calendar: &Calendar, event: &Event, dtstamp_utc: DateTime) -> String {
    build_method_doc(calendar, event, ItipMethod::Request, dtstamp_utc)
}

/// `METHOD:CANCEL` for a series or, when the event carries a
/// RECURRENCE-ID, one instance. Status is forced CANCELLED.
pub fn build_cancel(calendar: &Calendar, event: &Event, dtstamp_utc: DateTime) -> String {
    let mut cancelled = event.clone();
    cancelled.status = EventStatus::Cancelled;
    // A cancellation must supersede the invitation it cancels:
    // same-SEQUENCE CANCEL loses DTSTAMP ordering against a
    // retransmitted REQUEST stamped later.
    cancelled.sequence = cancelled.sequence.saturating_add(1);
    cancelled.dtstamp = Some(dtstamp_utc);
    build_method_doc(calendar, &cancelled, ItipMethod::Cancel, dtstamp_utc)
}

/// `METHOD:ADD` for one added instance of a series.
pub fn build_add(calendar: &Calendar, instance: &Event, dtstamp_utc: DateTime) -> String {
    build_method_doc(calendar, instance, ItipMethod::Add, dtstamp_utc)
}

/// `METHOD:REFRESH` asking the organizer for the current copy.
pub fn build_refresh(event: &Event, requester: &str, dtstamp_utc: DateTime) -> String {
    let mut probe = event.clone();
    probe.attendees = vec![normalize_addr(requester)];
    probe.attendee_partstats = Vec::new();
    let calendar = Calendar::new(&event.calendar_id, "Calendar", "#3b82f6");
    build_method_doc(&calendar, &probe, ItipMethod::Refresh, dtstamp_utc)
}

/// `METHOD:COUNTER` proposing new times (attendee -> organizer).
pub fn build_counter(
    event: &Event,
    proposer: &str,
    new_start: DateTime,
    new_end: DateTime,
    comment: Option<&str>,
    dtstamp_utc: DateTime,
) -> String {
    let mut proposal = event.clone();
    proposal.start = new_start;
    proposal.end = new_end;
    proposal.attendees = vec![normalize_addr(proposer)];
    if let Some(comment) = comment.filter(|c| !c.trim().is_empty()) {
        proposal.description = comment.chars().take(1_000).collect();
    }
    let calendar = Calendar::new(&event.calendar_id, "Calendar", "#3b82f6");
    build_method_doc(&calendar, &proposal, ItipMethod::Counter, dtstamp_utc)
}

/// `METHOD:DECLINECOUNTER` (organizer -> proposer).
pub fn build_decline_counter(calendar: &Calendar, event: &Event, dtstamp_utc: DateTime) -> String {
    build_method_doc(calendar, event, ItipMethod::DeclineCounter, dtstamp_utc)
}

/// `METHOD:PUBLISH` export of an event.
pub fn build_publish(calendar: &Calendar, event: &Event, dtstamp_utc: DateTime) -> String {
    build_method_doc(calendar, event, ItipMethod::Publish, dtstamp_utc)
}

// ------------------------------------------------------------ iMIP wrapper

/// Build an iMIP mail body (RFC 6047): a `text/calendar`
/// part carrying the scheduling document, inside
/// `multipart/alternative` with a plain-text summary so
/// non-calendar clients still show something readable.
/// Returns (content-type, body). Headers are the caller's.
/// The summary is data, never structure: lines that could be
/// read as a MIME boundary are neutralised, so a hostile
/// event title cannot forge a second calendar part.
pub fn build_imip_body(
    method: ItipMethod,
    ics: &str,
    summary: &str,
    boundary_seed: u64,
) -> (String, String) {
    let boundary = format!("crabby-imip-{boundary_seed:016x}");
    let safe_summary: Vec<String> = summary
        .replace('\r', "")
        .lines()
        .map(|line| {
            if line.starts_with("--") {
                format!(" {line}")
            } else {
                line.to_string()
            }
        })
        .collect();
    let mut ics_crlf = ics.replace("\r\n", "\n").replace('\n', "\r\n");
    if !ics_crlf.ends_with("\r\n") {
        ics_crlf.push_str("\r\n");
    }
    let body = format!(
        "--{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n\
         {}\r\n\
         --{boundary}\r\n\
         Content-Type: text/calendar; method={}; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\r\n\
         {}\
         --{boundary}--\r\n",
        safe_summary.join("\r\n"),
        method.ics_name(),
        ics_crlf
    );
    (
        format!("multipart/alternative; boundary=\"{boundary}\""),
        body,
    )
}

/// Decode a MIME body part: base64 and quoted-printable (the
/// encodings real organizers' clients use for text/calendar),
/// 7bit/8bit/binary pass through. Bounded by MAX_ITIP_BYTES;
/// malformed encodings return None rather than a guess.
fn decode_transfer(body: &str, encoding: &str) -> Option<String> {
    match encoding.trim().to_ascii_lowercase().as_str() {
        "" | "7bit" | "8bit" | "binary" => Some(body.to_string()),
        "base64" => {
            let mut vals: Vec<u8> = Vec::new();
            for ch in body.chars() {
                if ch.is_whitespace() {
                    continue;
                }
                let v = match ch {
                    'A'..='Z' => ch as u8 - b'A',
                    'a'..='z' => ch as u8 - b'a' + 26,
                    '0'..='9' => ch as u8 - b'0' + 52,
                    '+' => 62,
                    '/' => 63,
                    '=' => break,
                    _ => return None,
                };
                vals.push(v);
                if vals.len() > MAX_ITIP_BYTES / 3 * 4 + 4 {
                    return None;
                }
            }
            let mut bytes = Vec::new();
            for chunk in vals.chunks(4) {
                if chunk.len() < 2 {
                    return None;
                }
                bytes.push((chunk[0] << 2) | (chunk[1] >> 4));
                if chunk.len() > 2 {
                    bytes.push(((chunk[1] & 15) << 4) | (chunk[2] >> 2));
                }
                if chunk.len() > 3 {
                    bytes.push(((chunk[2] & 3) << 6) | chunk[3]);
                }
            }
            String::from_utf8(bytes).ok()
        }
        "quoted-printable" => {
            let bytes = body.as_bytes();
            let mut out: Vec<u8> = Vec::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'=' {
                    // Soft break, or =XX hex.
                    let rest = &body[i + 1..];
                    if rest.starts_with("\r\n") {
                        i += 3;
                        continue;
                    }
                    if rest.starts_with('\n') {
                        i += 2;
                        continue;
                    }
                    let hex = rest.get(..2)?;
                    out.push(u8::from_str_radix(hex, 16).ok()?);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
                if out.len() > MAX_ITIP_BYTES {
                    return None;
                }
            }
            String::from_utf8(out).ok()
        }
        _ => None,
    }
}

/// One header block's (content-type, method param, transfer
/// encoding), header names case-insensitive, folded lines
/// joined.
fn part_headers(block: &str) -> (String, Option<String>, String) {
    let mut content_type = String::new();
    let mut method = None;
    let mut encoding = String::new();
    let unfolded = block.replace("\r\n ", " ").replace("\n ", " ");
    for line in unfolded.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-type") {
            // Keep case: boundary values are case-sensitive.
            content_type = value.to_string();
            for param in value.split(';').skip(1) {
                if let Some((k, v)) = param.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("method") {
                        method = Some(v.trim().trim_matches('"').trim().to_string());
                    }
                }
            }
        } else if name.eq_ignore_ascii_case("content-transfer-encoding") {
            encoding = value.to_string();
        }
    }
    (content_type, method, encoding)
}

/// The first complete VCALENDAR document in `text`, line
/// anchored, or None. Trailing content (a second document, a
/// signature) is not part of it.
fn first_vcalendar(text: &str) -> Option<String> {
    let mut start = None;
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if start.is_none() && trimmed.eq_ignore_ascii_case("BEGIN:VCALENDAR") {
            start = Some(offset);
        } else if start.is_some() && trimmed.eq_ignore_ascii_case("END:VCALENDAR") {
            return Some(text[start.unwrap()..offset + line.len()].to_string());
        }
        offset += line.len();
    }
    None
}

/// Extract a scheduling document from a raw mail message:
/// finds the `text/calendar` MIME part (base64 /
/// quoted-printable / plain), or a bare ICS body, and returns
/// (method, ics text). The part's `method=` parameter and the
/// document's METHOD must agree when both are present: a
/// mismatch is a spoofed or corrupted part, refused whole.
/// A calendar-looking block inside a text/plain part (a quoted
/// invitation in a thread) is not extracted.
pub fn extract_imip(raw: &str) -> Option<(ItipMethod, String)> {
    if raw.len() > MAX_ITIP_BYTES * 2 {
        return None;
    }
    // Split headers/body of the whole message, then walk
    // MIME parts when a boundary is declared.
    let (head, body) = match raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
    {
        Some((h, b)) if h.contains(':') => (h, b),
        _ => ("", raw),
    };
    let (content_type, method_param, encoding) = part_headers(head);
    let boundary = content_type.split(';').find_map(|param| {
        let (k, v) = param.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case("boundary")
            .then(|| v.trim().trim_matches('"').trim().to_string())
    });
    let mut candidates: Vec<(Option<String>, String)> = Vec::new();
    if let Some(boundary) = boundary.filter(|b| !b.is_empty() && b.len() <= 200) {
        // Delimiters are line-anchored (RFC 2046): a boundary
        // string quoted mid-line in a text part is content,
        // not structure.
        let delimiter = format!("--{boundary}");
        let mut parts: Vec<&str> = Vec::new();
        let mut rest = body;
        if let Some(stripped) = rest.strip_prefix(&delimiter) {
            rest = stripped;
            parts.push(rest);
        }
        let anchored = format!("\n{delimiter}");
        while let Some(idx) = rest.find(&anchored) {
            rest = &rest[idx + anchored.len()..];
            parts.push(rest);
        }
        // Each entry runs to the next delimiter; trim the
        // tail of the previous entry by re-splitting on the
        // anchored form is unnecessary: header/body parsing
        // below only reads up to the part's own blank line,
        // and first_vcalendar stops at END:VCALENDAR. But a
        // text part quoting a calendar block must not leak
        // into the next entry, so cut each entry at the
        // next anchored delimiter.
        let parts: Vec<&str> = parts
            .iter()
            .map(|part| match part.find(&anchored) {
                Some(idx) => &part[..idx],
                None => part,
            })
            .collect();
        for part in parts {
            let part = part.strip_prefix("--").unwrap_or(part);
            let part = part
                .strip_prefix("\r\n")
                .or_else(|| part.strip_prefix('\n'))
                .unwrap_or(part);
            let Some((phead, pbody)) = part
                .split_once("\r\n\r\n")
                .or_else(|| part.split_once("\n\n"))
            else {
                continue;
            };
            let (pct, pmethod, penc) = part_headers(phead);
            if pct.to_ascii_lowercase().starts_with("text/calendar") {
                if let Some(decoded) = decode_transfer(pbody, &penc) {
                    candidates.push((pmethod, decoded));
                }
            }
        }
    } else if content_type
        .to_ascii_lowercase()
        .starts_with("text/calendar")
    {
        if let Some(decoded) = decode_transfer(body, &encoding) {
            candidates.push((method_param, decoded));
        }
    } else if content_type.is_empty() {
        // Bare ICS body (no MIME headers at all).
        candidates.push((None, body.to_string()));
    }
    // Exactly one scheduling document: several calendar parts
    // with different methods are ambiguous, refuse.
    let mut found: Option<(ItipMethod, String)> = None;
    for (param, text) in candidates {
        let Some(doc) = first_vcalendar(&text) else {
            continue;
        };
        let Some(method) = extract_method(&doc) else {
            continue;
        };
        if let Some(param) = &param {
            if ItipMethod::from_ics(param) != Some(method) {
                return None;
            }
        }
        match &found {
            None => found = Some((method, doc)),
            Some((existing, _)) if *existing != method => return None,
            _ => {}
        }
    }
    found
}

/// Subject line for an iMIP message, by method.
pub fn imip_subject(method: ItipMethod, event: &Event) -> String {
    let title = if event.title.trim().is_empty() {
        "(no title)"
    } else {
        event.title.trim()
    };
    match method {
        ItipMethod::Request => format!("Invitation: {title}"),
        ItipMethod::Reply => format!("Re: {title}"),
        ItipMethod::Cancel => format!("Cancelled: {title}"),
        ItipMethod::Add => format!("Updated: {title}"),
        ItipMethod::Counter => format!("Counter-proposal: {title}"),
        ItipMethod::DeclineCounter => format!("Re: {title}"),
        ItipMethod::Refresh => format!("Refresh request: {title}"),
        ItipMethod::Publish => title.to_string(),
    }
}

pub fn escape_summary(text: &str) -> String {
    escape_text(text)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProposalKind {
    /// New event the user is invited to / a published event.
    Create,
    /// Organizer update to a known event (higher SEQUENCE).
    Update,
    /// Organizer cancelled a known event or one occurrence.
    Cancel,
    /// An attendee replied; record their PARTSTAT.
    AttendeeReply,
    /// Older SEQUENCE than the local copy: ignore.
    Stale,
    /// Same SEQUENCE and same content: already applied.
    Duplicate,
    /// Same SEQUENCE but different content, or an authority
    /// problem: a human must look before anything changes.
    NeedsReview,
    /// An attendee counter-proposed new details
    /// (METHOD:COUNTER). Confirming accepts the proposal:
    /// the local event moves and SEQUENCE bumps. Declining
    /// is a separate DECLINECOUNTER draft
    /// (`build_proposal_reply`); nothing is sent either way.
    CounterProposal,
    /// The organizer declined our counter-proposal
    /// (METHOD:DECLINECOUNTER). Confirming only
    /// acknowledges it; the local event is unchanged.
    CounterDeclined,
    /// An attendee asked for the current copy
    /// (METHOD:REFRESH). Confirming acknowledges the
    /// request; the answer is a REQUEST draft built by
    /// `build_proposal_reply`, never auto-sent.
    RefreshRequest,
    /// Method we do not process. No RFC 5546 method maps
    /// here any more; kept for future/unknown methods.
    Unsupported,
}

#[derive(Clone, Debug)]
pub struct ItipProposal {
    pub kind: ProposalKind,
    pub uid: String,
    pub title: String,
    /// Human-readable explanation / change list for review UI.
    pub summary: Vec<String>,
    /// The incoming event (for Create/Update/Cancel).
    pub incoming: Option<Event>,
    /// For AttendeeReply: who replied and how.
    pub reply: Option<(Attendee, PartStat)>,
    /// For CounterProposal: the proposing attendee; for
    /// RefreshRequest: the requesting attendee; for
    /// CounterDeclined: the organizer who declined.
    /// Normalized address, when it could be identified.
    pub counterparty: Option<String>,
    pub incoming_sequence: u32,
    pub local_sequence: Option<u32>,
}

/// Field-level change list between the local and incoming copy,
/// for the review UI. Empty means materially identical.
pub fn event_changes(local: &Event, incoming: &Event) -> Vec<String> {
    let mut changes = Vec::new();
    if local.title != incoming.title {
        changes.push(format!("title: {:?} -> {:?}", local.title, incoming.title));
    }
    if local.start != incoming.start || local.end != incoming.end {
        changes.push(format!(
            "time: {}..{} -> {}..{}",
            fmt_dt(local.start),
            fmt_dt(local.end),
            fmt_dt(incoming.start),
            fmt_dt(incoming.end)
        ));
    }
    if local.location != incoming.location {
        changes.push(format!(
            "location: {:?} -> {:?}",
            local.location, incoming.location
        ));
    }
    if local.description != incoming.description {
        changes.push("description changed".into());
    }
    if local.status != incoming.status {
        changes.push(format!(
            "status: {:?} -> {:?}",
            local.status, incoming.status
        ));
    }
    let mut local_att: Vec<String> = local.attendees.iter().map(|a| normalize_addr(a)).collect();
    let mut inc_att: Vec<String> = incoming
        .attendees
        .iter()
        .map(|a| normalize_addr(a))
        .collect();
    local_att.sort();
    inc_att.sort();
    if local_att != inc_att {
        changes.push(format!(
            "attendees: {} -> {}",
            local.attendees.len(),
            incoming.attendees.len()
        ));
    }
    if local.recurrence != incoming.recurrence {
        changes.push("recurrence changed".into());
    }
    changes
}

fn fmt_dt(dt: DateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute
    )
}

/// Plan what an incoming iTIP document would do to the store.
/// Pure: the store is only read. `self_addresses` identifies
/// the user (for REPLY authority: only the organizer records
/// replies; for REQUEST: whether the user is an attendee).
/// `sender` is the transport sender when known (mail From:);
/// a REQUEST/CANCEL whose sender is not the organizer is
/// flagged NeedsReview, never silently trusted.
pub fn plan_itip(
    store: &CalendarStore,
    message: &ItipMessage,
    self_addresses: &[&str],
    sender: Option<&str>,
) -> Vec<ItipProposal> {
    let method = message.method;
    let mut proposals = Vec::new();
    for incoming in &message.events {
        let uid = incoming.uid().to_string();
        let local = store
            .events
            .iter()
            .find(|e| e.uid() == uid && e.recurrence_id == incoming.recurrence_id)
            .or_else(|| {
                // Series-addressed methods (CANCEL/REPLY/
                // COUNTER/REFRESH/DECLINECOUNTER) still plan
                // against the master when the exact exception
                // is not stored; REQUEST/PUBLISH/ADD create
                // the exact component instead.
                if matches!(
                    method,
                    ItipMethod::Publish | ItipMethod::Request | ItipMethod::Add
                ) {
                    None
                } else {
                    store
                        .events
                        .iter()
                        .find(|e| e.uid() == uid && e.recurrence_id.is_none())
                }
            });
        let base = |kind: ProposalKind, summary: Vec<String>| ItipProposal {
            kind,
            uid: uid.clone(),
            title: incoming.title.clone(),
            summary,
            incoming: Some(incoming.clone()),
            reply: None,
            counterparty: None,
            incoming_sequence: incoming.sequence,
            local_sequence: local.map(|e| e.sequence),
        };
        if !method.is_supported() {
            proposals.push(base(
                ProposalKind::Unsupported,
                vec![format!(
                    "METHOD:{} is not processed automatically; review the document manually",
                    method.ics_name()
                )],
            ));
            continue;
        }
        match method {
            ItipMethod::Reply => {
                // Only the organizer records replies, and only
                // the replier's own PARTSTAT counts.
                let attendees = message.attendees_for_component(&uid, incoming.recurrence_id);
                let Some(local_event) = local else {
                    proposals.push(base(
                        ProposalKind::NeedsReview,
                        vec!["reply for an event that is not in the local store".into()],
                    ));
                    continue;
                };
                let organizer_is_self = self_addresses
                    .iter()
                    .any(|me| same_person(me, &local_event.organizer));
                if !local_event.organizer.is_empty() && !organizer_is_self {
                    proposals.push(base(
                        ProposalKind::NeedsReview,
                        vec![
                            "reply received but the local organizer is not you; not recorded"
                                .into(),
                        ],
                    ));
                    continue;
                }
                let mut recorded = false;
                for attendee in attendees {
                    if attendee.partstat == PartStat::NeedsAction {
                        continue;
                    }
                    if let Some(from) = sender {
                        if !same_person(from, &attendee.address) {
                            proposals.push(base(
                                ProposalKind::NeedsReview,
                                vec![format!(
                                    "reply claims {} answered {} but the sender is {}; not recorded",
                                    attendee.address,
                                    attendee.partstat.label(),
                                    from
                                )],
                            ));
                            continue;
                        }
                    }
                    if !local_event
                        .attendees
                        .iter()
                        .any(|a| same_person(a, &attendee.address))
                    {
                        proposals.push(base(
                            ProposalKind::NeedsReview,
                            vec![format!(
                                "{} replied but is not on the local attendee list",
                                attendee.address
                            )],
                        ));
                        continue;
                    }
                    let mut p = base(
                        ProposalKind::AttendeeReply,
                        vec![format!(
                            "{}: {}",
                            attendee.address,
                            attendee.partstat.label()
                        )],
                    );
                    p.reply = Some((attendee.clone(), attendee.partstat));
                    proposals.push(p);
                    recorded = true;
                }
                if !recorded && attendees.is_empty() {
                    proposals.push(base(
                        ProposalKind::NeedsReview,
                        vec!["reply carries no attendee status".into()],
                    ));
                }
            }
            ItipMethod::Cancel => {
                let Some(local_event) = local else {
                    proposals.push(base(
                        ProposalKind::Duplicate,
                        vec!["cancellation for an event not in the store; nothing to do".into()],
                    ));
                    continue;
                };
                if revision_is_stale(incoming, local_event) {
                    proposals.push(base(
                        ProposalKind::Stale,
                        vec![format!(
                            "cancellation SEQUENCE {} is older than local {}",
                            incoming.sequence, local_event.sequence
                        )],
                    ));
                    continue;
                }
                if let Some(from) = sender {
                    if !incoming.organizer.is_empty() && !same_person(from, &incoming.organizer) {
                        proposals.push(base(
                            ProposalKind::NeedsReview,
                            vec![format!(
                                "cancellation sender {from} is not the organizer {}; verify before cancelling",
                                incoming.organizer
                            )],
                        ));
                        continue;
                    }
                }
                let what = if incoming.recurrence_id.is_some() {
                    "one occurrence cancelled by the organizer"
                } else {
                    "event cancelled by the organizer"
                };
                proposals.push(base(ProposalKind::Cancel, vec![what.into()]));
            }
            ItipMethod::Publish | ItipMethod::Request | ItipMethod::Add => {
                if incoming.status == EventStatus::Cancelled && method == ItipMethod::Request {
                    // A REQUEST carrying STATUS:CANCELLED is a
                    // cancellation in everything but method.
                    if local.is_some() {
                        proposals.push(base(
                            ProposalKind::Cancel,
                            vec!["invitation update marks the event cancelled".into()],
                        ));
                    } else {
                        proposals.push(base(
                            ProposalKind::Duplicate,
                            vec!["cancelled invitation for an unknown event; nothing to add".into()],
                        ));
                    }
                    continue;
                }
                if let Some(from) = sender {
                    if method == ItipMethod::Request
                        && !incoming.organizer.is_empty()
                        && !same_person(from, &incoming.organizer)
                    {
                        proposals.push(base(
                            ProposalKind::NeedsReview,
                            vec![format!(
                                "invitation sender {from} is not the organizer {}; verify before accepting",
                                incoming.organizer
                            )],
                        ));
                        continue;
                    }
                }
                match local {
                    None => {
                        let mut summary = vec![format!(
                            "new {} from {}",
                            if method == ItipMethod::Request {
                                "invitation"
                            } else {
                                "event"
                            },
                            if incoming.organizer.is_empty() {
                                "an unnamed organizer"
                            } else {
                                &incoming.organizer
                            }
                        )];
                        if method == ItipMethod::Request
                            && !self_addresses.is_empty()
                            && !incoming
                                .attendees
                                .iter()
                                .any(|a| self_addresses.iter().any(|me| same_person(me, a)))
                        {
                            summary.push(
                                "you are not on the attendee list; check before adding".into(),
                            );
                        }
                        proposals.push(base(ProposalKind::Create, summary));
                    }
                    Some(local_event) => {
                        if revision_is_stale(incoming, local_event) {
                            proposals.push(base(
                                ProposalKind::Stale,
                                vec![format!(
                                    "SEQUENCE {} is older than local {}; ignored",
                                    incoming.sequence, local_event.sequence
                                )],
                            ));
                        } else if incoming.sequence == local_event.sequence
                            && !matches!(
                                (incoming.dtstamp, local_event.dtstamp),
                                (Some(a), Some(b)) if a > b
                            )
                        {
                            let changes = event_changes(local_event, incoming);
                            if changes.is_empty() {
                                proposals.push(base(
                                    ProposalKind::Duplicate,
                                    vec!["already have this exact version".into()],
                                ));
                            } else {
                                let mut summary = vec![
                                    "same SEQUENCE as the local copy but content differs; review before replacing"
                                        .into(),
                                ];
                                summary.extend(changes);
                                proposals.push(base(ProposalKind::NeedsReview, summary));
                            }
                        } else {
                            let mut summary =
                                vec![format!("organizer update (SEQUENCE {})", incoming.sequence)];
                            summary.extend(event_changes(local_event, incoming));
                            proposals.push(base(ProposalKind::Update, summary));
                        }
                    }
                }
            }
            ItipMethod::Counter | ItipMethod::DeclineCounter | ItipMethod::Refresh => {
                // Counter/refresh flow attendee -> organizer;
                // decline-counter flows organizer -> proposer.
                // Authority is checked the same way as REPLY:
                // a known sender who is not who the document
                // claims is NeedsReview, never trusted.
                let Some(local_event) = local else {
                    proposals.push(base(
                        ProposalKind::NeedsReview,
                        vec![format!(
                            "{} for an event that is not in the local store; nothing to act on",
                            method.ics_name()
                        )],
                    ));
                    continue;
                };
                if revision_is_stale(incoming, local_event) {
                    proposals.push(base(
                        ProposalKind::Stale,
                        vec![format!(
                            "{} SEQUENCE {} is older than local {}; ignored",
                            method.ics_name(),
                            incoming.sequence,
                            local_event.sequence
                        )],
                    ));
                    continue;
                }
                let organizer = if local_event.organizer.is_empty() {
                    incoming.organizer.clone()
                } else {
                    local_event.organizer.clone()
                };
                let organizer_is_self = !organizer.is_empty()
                    && self_addresses.iter().any(|me| same_person(me, &organizer));
                // Who the document says is acting: the first
                // attendee line (proposer/requester), falling
                // back to the parsed attendee list.
                let claimed_actor = message
                    .attendees_for_component(&uid, incoming.recurrence_id)
                    .first()
                    .map(|a| normalize_addr(&a.address))
                    .or_else(|| incoming.attendees.first().map(|a| normalize_addr(a)));
                match method {
                    ItipMethod::Counter | ItipMethod::Refresh => {
                        if !self_addresses.is_empty() && !organizer.is_empty() && !organizer_is_self
                        {
                            proposals.push(base(
                                ProposalKind::NeedsReview,
                                vec![format!(
                                    "{} received but the organizer is {}; only the organizer answers it",
                                    method.ics_name(),
                                    organizer
                                )],
                            ));
                            continue;
                        }
                        if let (Some(from), Some(claimed)) = (sender, claimed_actor.as_deref()) {
                            if !same_person(from, claimed) {
                                proposals.push(base(
                                    ProposalKind::NeedsReview,
                                    vec![format!(
                                        "{} claims {claimed} is acting but the sender is {from}; not trusted",
                                        method.ics_name()
                                    )],
                                ));
                                continue;
                            }
                        }
                        let actor = sender.map(normalize_addr).or_else(|| claimed_actor.clone());
                        if let Some(actor) = &actor {
                            if !local_event.attendees.iter().any(|a| same_person(a, actor)) {
                                proposals.push(base(
                                    ProposalKind::NeedsReview,
                                    vec![format!(
                                        "{actor} sent {} but is not on the local attendee list",
                                        method.ics_name()
                                    )],
                                ));
                                continue;
                            }
                        }
                        if method == ItipMethod::Refresh {
                            let mut summary = vec![format!(
                                "{} asked for the current copy; confirming acknowledges it and the answer is a REQUEST draft for review, never auto-sent",
                                actor.as_deref().unwrap_or("an attendee")
                            )];
                            if incoming.sequence > local_event.sequence {
                                summary.push(format!(
                                    "requester references SEQUENCE {}, newer than local {}; check for a missed update before answering",
                                    incoming.sequence, local_event.sequence
                                ));
                            }
                            let mut p = base(ProposalKind::RefreshRequest, summary);
                            p.counterparty = actor;
                            proposals.push(p);
                        } else {
                            // The COUNTER attendee list carries
                            // only the proposer, so compare the
                            // fields a counter can actually
                            // propose instead of `event_changes`.
                            let mut changes = Vec::new();
                            if local_event.title != incoming.title {
                                changes.push(format!(
                                    "title: {:?} -> {:?}",
                                    local_event.title, incoming.title
                                ));
                            }
                            if local_event.start != incoming.start
                                || local_event.end != incoming.end
                            {
                                changes.push(format!(
                                    "time: {}..{} -> {}..{}",
                                    fmt_dt(local_event.start),
                                    fmt_dt(local_event.end),
                                    fmt_dt(incoming.start),
                                    fmt_dt(incoming.end)
                                ));
                            }
                            if local_event.location != incoming.location {
                                changes.push(format!(
                                    "location: {:?} -> {:?}",
                                    local_event.location, incoming.location
                                ));
                            }
                            if local_event.description != incoming.description {
                                changes.push("description/comment changed".into());
                            }
                            if local_event.recurrence != incoming.recurrence {
                                changes.push("recurrence changed".into());
                            }
                            if changes.is_empty() {
                                let mut p = base(
                                    ProposalKind::Duplicate,
                                    vec![
                                        "counter-proposal matches the current event; nothing to change"
                                            .into(),
                                    ],
                                );
                                p.counterparty = actor;
                                proposals.push(p);
                                continue;
                            }
                            let mut summary = vec![format!(
                                "counter-proposal from {}; confirming accepts it (event moves, SEQUENCE bumps, REQUEST update is a separate draft); declining builds a DECLINECOUNTER draft; nothing is sent automatically",
                                actor.as_deref().unwrap_or("an attendee")
                            )];
                            summary.extend(changes);
                            let mut p = base(ProposalKind::CounterProposal, summary);
                            p.counterparty = actor;
                            proposals.push(p);
                        }
                    }
                    _ => {
                        // DECLINECOUNTER: organizer -> proposer.
                        if organizer_is_self {
                            proposals.push(base(
                                ProposalKind::NeedsReview,
                                vec![
                                    "decline-counter received but you are the organizer; not recorded"
                                        .into(),
                                ],
                            ));
                            continue;
                        }
                        if let Some(from) = sender {
                            if !organizer.is_empty() && !same_person(from, &organizer) {
                                proposals.push(base(
                                    ProposalKind::NeedsReview,
                                    vec![format!(
                                        "decline-counter sender {from} is not the organizer {organizer}; verify before accepting it"
                                    )],
                                ));
                                continue;
                            }
                        }
                        if !incoming.organizer.is_empty()
                            && !organizer.is_empty()
                            && !same_person(&incoming.organizer, &organizer)
                        {
                            proposals.push(base(
                                ProposalKind::NeedsReview,
                                vec![format!(
                                    "decline-counter names organizer {} but the local organizer is {organizer}; verify before accepting it",
                                    incoming.organizer
                                )],
                            ));
                            continue;
                        }
                        let mut p = base(
                            ProposalKind::CounterDeclined,
                            vec![format!(
                                "organizer {} declined the counter-proposal; confirming only acknowledges it, the local event stays as scheduled",
                                if organizer.is_empty() {
                                    "the organizer"
                                } else {
                                    &organizer
                                }
                            )],
                        );
                        p.counterparty = if organizer.is_empty() {
                            None
                        } else {
                            Some(normalize_addr(&organizer))
                        };
                        proposals.push(p);
                    }
                }
            }
        }
    }
    proposals
}

/// Apply one proposal to the store. Refuses without explicit
/// confirmation, and refuses Stale/Duplicate/Unsupported
/// outright. Returns what happened. Never sends anything: a
/// reply to the organizer is a separate, user-reviewed draft
/// (`sharing::build_rsvp_reply`).
pub fn apply_proposal(
    store: &mut CalendarStore,
    proposal: &ItipProposal,
    confirmed: bool,
) -> Result<String, String> {
    if !confirmed {
        return Err("proposal not confirmed by the user; nothing applied".into());
    }
    match proposal.kind {
        ProposalKind::Stale | ProposalKind::Duplicate | ProposalKind::Unsupported => {
            Err(format!("{:?} proposals are never applied", proposal.kind))
        }
        ProposalKind::Create => {
            let mut event = proposal
                .incoming
                .clone()
                .ok_or("create proposal without an event")?;
            if store.events.iter().any(|e| e.id == event.id) {
                event.id = format!("{}-{}", event.id, event.sequence);
            }
            let title = event.title.clone();
            store.events.push(event);
            Ok(format!("added {title:?}"))
        }
        ProposalKind::Update | ProposalKind::NeedsReview => {
            let incoming = proposal
                .incoming
                .clone()
                .ok_or("update proposal without an event")?;
            let local = store
                .events
                .iter_mut()
                .find(|e| e.uid() == proposal.uid && e.recurrence_id == incoming.recurrence_id)
                .ok_or("event no longer in the store")?;
            // Keep local identity and calendar placement; take
            // the organizer's content.
            let keep_id = local.id.clone();
            let keep_calendar = local.calendar_id.clone();
            *local = incoming;
            local.id = keep_id;
            local.calendar_id = keep_calendar;
            Ok(format!("updated {:?}", local.title))
        }
        ProposalKind::Cancel => {
            let incoming = proposal.incoming.as_ref();
            let recurrence_id = incoming.and_then(|e| e.recurrence_id);
            let mut touched = 0;
            for e in store.events.iter_mut() {
                if e.uid() == proposal.uid
                    && (recurrence_id.is_none() || e.recurrence_id == recurrence_id)
                {
                    e.status = EventStatus::Cancelled;
                    if let Some(inc) = incoming {
                        e.sequence = e.sequence.max(inc.sequence);
                    }
                    touched += 1;
                }
            }
            if touched == 0 {
                return Err("event no longer in the store".into());
            }
            Ok(format!(
                "marked {touched} component(s) cancelled (kept for history; delete is separate)"
            ))
        }
        ProposalKind::CounterProposal => {
            // Accepting a counter moves the event and bumps
            // SEQUENCE (same semantics as `accept_counter`),
            // keeping local identity, organizer, attendees
            // and their PARTSTATs. The REQUEST update to
            // attendees is a separate reviewed draft.
            let incoming = proposal
                .incoming
                .clone()
                .ok_or("counter proposal without an event")?;
            let local = store
                .events
                .iter_mut()
                .find(|e| e.uid() == proposal.uid && e.recurrence_id == incoming.recurrence_id)
                .ok_or("event no longer in the store")?;
            local.start = incoming.start;
            local.end = incoming.end;
            if !incoming.location.is_empty() {
                local.location = incoming.location.clone();
            }
            if !incoming.title.is_empty() {
                local.title = incoming.title.clone();
            }
            local.sequence = local.sequence.saturating_add(1);
            Ok(format!(
                "accepted counter-proposal for {:?} (now {}..{}, SEQUENCE {}); build and review the REQUEST update draft before sending anything",
                local.title,
                fmt_dt(local.start),
                fmt_dt(local.end),
                local.sequence
            ))
        }
        ProposalKind::CounterDeclined => {
            if !store.events.iter().any(|e| e.uid() == proposal.uid) {
                return Err("event no longer in the store".into());
            }
            Ok(format!(
                "acknowledged the declined counter-proposal for {:?}; local event unchanged, nothing sent",
                proposal.title
            ))
        }
        ProposalKind::RefreshRequest => {
            if !store.events.iter().any(|e| e.uid() == proposal.uid) {
                return Err("event no longer in the store".into());
            }
            Ok(format!(
                "acknowledged the refresh request for {:?}; build the REQUEST answer draft for {} and review it before sending, nothing sent automatically",
                proposal.title,
                proposal.counterparty.as_deref().unwrap_or("the requester")
            ))
        }
        ProposalKind::AttendeeReply => {
            let (attendee, partstat) = proposal
                .reply
                .clone()
                .ok_or("reply proposal without an attendee")?;
            let mut touched = 0;
            for e in store.events.iter_mut() {
                if e.uid() == proposal.uid {
                    e.attendee_partstats
                        .retain(|(a, _)| !same_person(a, &attendee.address));
                    e.attendee_partstats
                        .push((attendee.address.clone(), partstat.ics_name().to_string()));
                    touched += 1;
                }
            }
            if touched == 0 {
                return Err("event no longer in the store".into());
            }
            Ok(format!(
                "recorded {} as {} (PARTSTAT persisted on {touched} component(s))",
                attendee.address,
                partstat.label()
            ))
        }
    }
}

/// Build the reviewed reply draft for a counter/refresh
/// proposal, or `None` when the proposal needs no answer
/// (CounterDeclined, and every non-counter/refresh kind).
/// For CounterProposal this is the DECLINECOUNTER draft
/// (accepting instead goes through `apply_proposal`, after
/// which `build_request` produces the attendee update).
/// For RefreshRequest it is a REQUEST carrying the current
/// local copy. Returns (recipient, document) when the
/// recipient is known. Building is not sending: transport
/// stays with the caller, as everywhere in this module.
pub fn build_proposal_reply(
    store: &CalendarStore,
    proposal: &ItipProposal,
    dtstamp_utc: DateTime,
) -> Result<Option<(Option<String>, String)>, String> {
    let local = store
        .events
        .iter()
        .find(|e| e.uid() == proposal.uid)
        .ok_or("event no longer in the store")?;
    let calendar = store
        .calendar(&local.calendar_id)
        .cloned()
        .unwrap_or_else(|| Calendar::new(&local.calendar_id, "Calendar", "#3b82f6"));
    match proposal.kind {
        ProposalKind::CounterProposal => Ok(Some((
            proposal.counterparty.clone(),
            build_decline_counter(&calendar, local, dtstamp_utc),
        ))),
        ProposalKind::RefreshRequest => Ok(Some((
            proposal.counterparty.clone(),
            build_request(&calendar, local, dtstamp_utc),
        ))),
        _ => Ok(None),
    }
}

fn fold_line(line: &str, out: &mut String) {
    let mut rest = line;
    let mut first = true;
    loop {
        let budget = if first { 75 } else { 74 };
        if rest.len() <= budget {
            if !first {
                out.push(' ');
            }
            out.push_str(rest);
            out.push_str("\r\n");
            return;
        }
        let mut cut = budget;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(&rest[..cut]);
        out.push_str("\r\n");
        rest = &rest[cut..];
        first = false;
    }
}

fn utc_stamp(dt: DateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute, dt.time.second
    )
}

/// Build a `METHOD:CANCEL` document for an event the user
/// organizes. Building is not sending; the host shows it as a
/// draft for review. SEQUENCE is bumped by one, as RFC 5546
/// requires for a cancellation to supersede the invitation.
pub fn build_cancel_document(event: &Event, dtstamp_utc: DateTime) -> String {
    let mut out = String::new();
    let mut push = |line: String| fold_line(&line, &mut out);
    push("BEGIN:VCALENDAR".into());
    push("VERSION:2.0".into());
    push("PRODID:-//Crabby//Calendar//EN".into());
    push("METHOD:CANCEL".into());
    push("BEGIN:VEVENT".into());
    push(format!("UID:{}", escape_text(event.uid())));
    push(format!("DTSTAMP:{}", utc_stamp(dtstamp_utc)));
    push(format!("DTSTART:{}", utc_stamp(event.start)));
    push(format!("DTEND:{}", utc_stamp(event.end)));
    push(format!("SEQUENCE:{}", event.sequence.saturating_add(1)));
    push("STATUS:CANCELLED".into());
    push(format!("SUMMARY:{}", escape_text(&event.title)));
    if event.organizer.contains('@') {
        push(format!(
            "ORGANIZER:mailto:{}",
            normalize_addr(&event.organizer)
        ));
    }
    for attendee in &event.attendees {
        if attendee.contains('@') {
            push(format!("ATTENDEE:mailto:{}", normalize_addr(attendee)));
        }
    }
    push("END:VEVENT".into());
    push("END:VCALENDAR".into());
    out
}

/// Build a `METHOD:REFRESH` request asking the organizer for
/// the current version. Draft only; nothing is sent.
pub fn build_refresh_request(event: &Event, requester: &str, dtstamp_utc: DateTime) -> String {
    let mut out = String::new();
    let mut push = |line: String| fold_line(&line, &mut out);
    push("BEGIN:VCALENDAR".into());
    push("VERSION:2.0".into());
    push("PRODID:-//Crabby//Calendar//EN".into());
    push("METHOD:REFRESH".into());
    push("BEGIN:VEVENT".into());
    push(format!("UID:{}", escape_text(event.uid())));
    push(format!("DTSTAMP:{}", utc_stamp(dtstamp_utc)));
    push(format!("DTSTART:{}", utc_stamp(event.start)));
    if event.organizer.contains('@') {
        push(format!(
            "ORGANIZER:mailto:{}",
            normalize_addr(&event.organizer)
        ));
    }
    if requester.contains('@') {
        push(format!("ATTENDEE:mailto:{}", normalize_addr(requester)));
    }
    push("END:VEVENT".into());
    push("END:VCALENDAR".into());
    out
}

// ------------------------------------------------------------ reply transport (Leap-16)

/// How an iTIP reply document may leave this app. Building a
/// reply (Leap-15) is not sending it: Calendar has no mail
/// transport of its own, so the honest states are explicit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyTransportState {
    /// No reply document is owed for this outcome.
    NoReplyOwed,
    /// A reply exists but must not be queued yet; the plan's
    /// `gate` says exactly why (no mail account, no user
    /// confirmation, bad recipient, ...).
    Blocked,
    /// Ready for the caller (Crabby Mail) to queue as an
    /// iMIP message after user review. Still not sent.
    ReadyToQueue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyTransportPlan {
    pub state: ReplyTransportState,
    pub method: Option<ItipMethod>,
    pub to: Option<String>,
    pub subject: String,
    /// iMIP (content-type, body) for the mail caller.
    pub imip: Option<(String, String)>,
    /// The raw scheduling document, for attachment/export.
    pub ics: Option<String>,
    /// Human gate/status text. Never claims "sent".
    pub gate: String,
}

fn valid_reply_addr(addr: &str) -> bool {
    let addr = normalize_addr(addr);
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !addr.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Plan transport for an [`ItipOutcome`]'s reply document.
///
/// Gates, in order: a reply must exist; its METHOD must be
/// one a reply may carry (REPLY to a REQUEST, REQUEST
/// answering a REFRESH); the recipient must be a usable
/// address and not ourselves; a mail account must be
/// configured in Crabby Mail; and the user must have
/// confirmed queueing (an RSVP is a statement to the
/// organizer, never auto-sent on import). Only then is the
/// plan `ReadyToQueue` — queueing and SMTP acceptance remain
/// Mail's job, and its UI says "queued", not "sent", until
/// the server accepts.
pub fn plan_reply_transport(
    outcome: &ItipOutcome,
    my_address: &str,
    mail_account_configured: bool,
    user_confirmed: bool,
    boundary_seed: u64,
) -> ReplyTransportPlan {
    let blocked = |gate: String| ReplyTransportPlan {
        state: ReplyTransportState::Blocked,
        method: None,
        to: outcome.reply_to.clone(),
        subject: String::new(),
        imip: None,
        ics: outcome.reply_ics.clone(),
        gate,
    };
    let Some(ics) = &outcome.reply_ics else {
        return ReplyTransportPlan {
            state: ReplyTransportState::NoReplyOwed,
            method: None,
            to: None,
            subject: String::new(),
            imip: None,
            ics: None,
            gate: "No scheduling reply is owed for this message.".into(),
        };
    };
    let Some(method) = extract_method(ics) else {
        return blocked("Reply document carries no METHOD; not queued.".into());
    };
    if !matches!(method, ItipMethod::Reply | ItipMethod::Request) {
        return blocked(format!(
            "Reply document method {} is not a reply transport method; not queued.",
            method.ics_name()
        ));
    }
    let Some(to) = outcome.reply_to.as_deref().filter(|t| valid_reply_addr(t)) else {
        return blocked("Reply recipient is missing or not a usable address; not queued.".into());
    };
    if same_person(to, my_address) {
        return blocked("Reply would be addressed to ourselves; not queued.".into());
    }
    if !mail_account_configured {
        return blocked(
            "Reply document is ready but NOT sent: no mail account is configured in \
             Crabby Mail to carry it. Configure an account, then queue the reply from Mail."
                .into(),
        );
    }
    if !user_confirmed {
        return blocked(
            "Reply document is ready but NOT queued: scheduling replies are never \
             auto-sent on import. Review it in Crabby Mail and queue it explicitly."
                .into(),
        );
    }
    let summary = format!(
        "Scheduling reply ({}) for event {}.",
        method.ics_name(),
        outcome.uid
    );
    ReplyTransportPlan {
        state: ReplyTransportState::ReadyToQueue,
        method: Some(method),
        to: Some(normalize_addr(to)),
        subject: match method {
            ItipMethod::Reply => format!("Re: {}", outcome.uid),
            _ => format!("Invitation update: {}", outcome.uid),
        },
        imip: Some(build_imip_body(method, ics, &summary, boundary_seed)),
        ics: Some(ics.clone()),
        gate: "Ready to queue in Crabby Mail; it is sent only when the SMTP server accepts it."
            .into(),
    }
}

/// One-line status for an outcome plus its transport plan,
/// for CLI/GUI surfaces that previously showed only the
/// outcome summary and silently dropped the reply document.
pub fn outcome_status_line(outcome: &ItipOutcome, plan: &ReplyTransportPlan) -> String {
    match plan.state {
        ReplyTransportState::NoReplyOwed => outcome.summary.clone(),
        _ => format!("{}; {}", outcome.summary, plan.gate),
    }
}

// ------------------------------------------------------------ Mail handoff (Leap-17)

/// Version line of the Calendar -> Mail scheduling-reply
/// handoff document (mirrored by `crabby-mail`'s
/// `itip_queue` parser; the apps share no crate, so the
/// format is the contract).
pub const ITIP_HANDOFF_VERSION: &str = "crabby-itip-handoff v1";

impl ReplyTransportState {
    pub fn handoff_label(self) -> &'static str {
        match self {
            ReplyTransportState::NoReplyOwed => "no-reply-owed",
            ReplyTransportState::Blocked => "blocked",
            ReplyTransportState::ReadyToQueue => "ready-to-queue",
        }
    }
}

fn escape_handoff_field(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

/// Serialize a reply transport plan as a handoff document
/// for Crabby Mail to consume into its Outbox queue.
/// Returns `None` when no reply is owed. A `Blocked` plan
/// serializes too (Mail re-validates and refuses it with
/// the gate text), but only a `ReadyToQueue` plan — which
/// already required a configured mail account and explicit
/// user confirmation here — can actually be queued there,
/// and Mail asks for its own confirmation before queueing.
/// Writing the handoff sends nothing.
pub fn serialize_reply_handoff(plan: &ReplyTransportPlan, uid: &str) -> Option<String> {
    if plan.state == ReplyTransportState::NoReplyOwed {
        return None;
    }
    let (content_type, body) = plan
        .imip
        .clone()
        .unwrap_or_else(|| (String::new(), String::new()));
    let ics = plan.ics.clone().unwrap_or_default();
    Some(format!(
        "{ITIP_HANDOFF_VERSION}\n\
         state={}\nmethod={}\nuid={}\nto={}\nsubject={}\n\
         imip-content-type={}\ngate={}\n\
         imip-body-bytes={}\n{}\n\
         ics-bytes={}\n{}\n",
        plan.state.handoff_label(),
        escape_handoff_field(plan.method.map(|m| m.ics_name()).unwrap_or("")),
        escape_handoff_field(uid),
        escape_handoff_field(plan.to.as_deref().unwrap_or("")),
        escape_handoff_field(&plan.subject),
        escape_handoff_field(&content_type),
        escape_handoff_field(&plan.gate),
        body.len(),
        body,
        ics.len(),
        ics,
    ))
}

/// Build the handoff document for an outcome's reply,
/// ready for *review* in Crabby Mail. The state stays
/// `blocked`: Calendar has neither a mail account nor the
/// user's queueing confirmation, so it must not mint a
/// `ReadyToQueue` plan. Mail re-validates the payload,
/// checks its account, and queues only after its own
/// explicit confirmation. Returns `None` when no reply is
/// owed or the reply cannot be addressed safely.
pub fn build_reply_handoff(
    outcome: &ItipOutcome,
    my_address: &str,
    boundary_seed: u64,
) -> Option<String> {
    let ics = outcome.reply_ics.as_ref()?;
    let method = extract_method(ics)?;
    if !matches!(method, ItipMethod::Reply | ItipMethod::Request) {
        return None;
    }
    let to = outcome
        .reply_to
        .as_deref()
        .filter(|t| valid_reply_addr(t))?;
    if same_person(to, my_address) {
        return None;
    }
    let summary = format!(
        "Scheduling reply ({}) for event {}.",
        method.ics_name(),
        outcome.uid
    );
    let plan = ReplyTransportPlan {
        state: ReplyTransportState::Blocked,
        method: Some(method),
        to: Some(normalize_addr(to)),
        subject: match method {
            ItipMethod::Reply => format!("Re: {}", outcome.uid),
            _ => format!("Invitation update: {}", outcome.uid),
        },
        imip: Some(build_imip_body(method, ics, &summary, boundary_seed)),
        ics: Some(ics.clone()),
        gate: "Reply document is ready for review in Crabby Mail but NOT queued or sent:                queue it there explicitly (scheduling replies are never auto-sent on import)."
            .into(),
    };
    serialize_reply_handoff(&plan, &outcome.uid)
}

// ------------------------------------------------------------ invite handoffs (Leap-18)

fn fnv1a_hex(text: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in text.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Deterministic handoff inbox file name, mirrored by
/// Crabby Mail's `handoff_file_name` (same FNV-1a over
/// method/uid/recipient/document): writing the same reply
/// or invitation twice lands on the same file instead of
/// piling up duplicates, and a different one never
/// overwrites a pending handoff.
pub fn handoff_file_name(method: &str, uid: &str, to: &str, ics: &str) -> String {
    format!(
        "itip-{}.handoff",
        fnv1a_hex(&format!(
            "{}\n{}\n{}\n{}",
            method.to_ascii_uppercase(),
            uid,
            to.to_ascii_lowercase(),
            ics
        ))
    )
}

/// File name for a serialized reply handoff document's
/// plan, for hosts writing it into the shared inbox.
pub fn reply_handoff_file_name(plan: &ReplyTransportPlan, uid: &str) -> Option<String> {
    Some(handoff_file_name(
        plan.method?.ics_name(),
        uid,
        plan.to.as_deref()?,
        plan.ics.as_deref()?,
    ))
}

/// Build one `METHOD:REQUEST` invitation handoff per
/// attendee for Crabby Mail's Scheduling replies inbox
/// (Leap-18 in-app Calendar -> Mail). Returns
/// `(file_name, document)` pairs plus human notes for
/// attendees that were skipped (unusable address, the
/// organizer themselves, duplicates). Writing the files
/// sends nothing: Mail reviews and queues each invitation
/// explicitly, and it is sent only when the SMTP server
/// accepts it. `organizer` must be a usable address (the
/// event's ORGANIZER or the user's own mail address);
/// without one there is nobody for attendees to reply to,
/// so no handoffs are built.
pub fn build_invite_handoffs(
    calendar: &Calendar,
    event: &Event,
    organizer: &str,
    dtstamp_utc: DateTime,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut notes = Vec::new();
    let organizer = normalize_addr(organizer);
    if !valid_reply_addr(&organizer) {
        notes.push(
            "No usable organizer address: set CRABBY_CAL_EMAIL to your mail address so attendees can reply. Nothing was handed to Mail."
                .into(),
        );
        return (Vec::new(), notes);
    }
    if event.attendees.is_empty() {
        notes.push("This event has no attendees, so there is nobody to invite.".into());
        return (Vec::new(), notes);
    }
    let mut invite_event = event.clone();
    invite_event.organizer = organizer.clone();
    let ics = build_request(calendar, &invite_event, dtstamp_utc);
    let subject = if event.title.trim().is_empty() {
        "Invitation".to_string()
    } else {
        format!("Invitation: {}", event.title.trim())
    };
    let summary = format!("Invitation to {}.", event.title.trim());
    let mut out = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for attendee in &event.attendees {
        let to = normalize_addr(attendee);
        if !valid_reply_addr(&to) {
            notes.push(format!(
                "Skipped attendee {attendee:?}: not a usable address."
            ));
            continue;
        }
        if same_person(&to, &organizer) {
            notes.push(format!("Skipped {to}: that is the organizer."));
            continue;
        }
        if seen.contains(&to) {
            notes.push(format!("Skipped duplicate attendee {to}."));
            continue;
        }
        seen.push(to.clone());
        let plan = ReplyTransportPlan {
            state: ReplyTransportState::Blocked,
            method: Some(ItipMethod::Request),
            to: Some(to.clone()),
            subject: subject.clone(),
            imip: Some(build_imip_body(ItipMethod::Request, &ics, &summary, 0)),
            ics: Some(ics.clone()),
            gate: "Invitation is ready for review in Crabby Mail but NOT queued or sent: queue it there explicitly.".into(),
        };
        if let Some(doc) = serialize_reply_handoff(&plan, event.uid()) {
            out.push((handoff_file_name("REQUEST", event.uid(), &to, &ics), doc));
        }
    }
    (out, notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::{Date, TimeOfDay};

    fn dt(day: u32, hour: u32) -> DateTime {
        DateTime::new(
            Date {
                year: 2026,
                month: 12,
                day,
            },
            TimeOfDay {
                hour,
                minute: 0,
                second: 0,
            },
        )
    }

    fn store_with_event() -> CalendarStore {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#3b82f6"));
        let mut event = Event::new("evt-1", "work", "Design review", dt(21, 14), dt(21, 15));
        event.organizer = "organizer@example.com".into();
        event.attendees = vec!["me@example.com".into(), "alice@example.com".into()];
        event.sequence = 2;
        store.add_event(event);
        store
    }

    fn doc(method: &str, extra: &str, sequence: u32) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nMETHOD:{method}\r\n\
             BEGIN:VEVENT\r\nUID:evt-1\r\nDTSTAMP:20261220T120000Z\r\n\
             DTSTART:20261221T140000Z\r\nDTEND:20261221T150000Z\r\n\
             SUMMARY:Design review\r\nSEQUENCE:{sequence}\r\n\
             ORGANIZER:mailto:organizer@example.com\r\n{extra}END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    #[test]
    fn request_creates_then_updates_with_sequence_ordering() {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#3b82f6"));
        let request = doc(
            "REQUEST",
            "ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:me@example.com\r\n",
            0,
        );
        let outcomes =
            apply_itip(&mut store, &request, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Created);
        assert!(outcomes[0]
            .reply_ics
            .as_deref()
            .unwrap()
            .contains("METHOD:REPLY"));
        assert_eq!(
            outcomes[0].reply_to.as_deref(),
            Some("organizer@example.com")
        );
        // Newer sequence updates; older is stale.
        let update = doc("REQUEST", "ATTENDEE:mailto:me@example.com\r\n", 3)
            .replace("DTSTART:20261221T140000Z", "DTSTART:20261221T160000Z")
            .replace("DTEND:20261221T150000Z", "DTEND:20261221T170000Z");
        let outcomes =
            apply_itip(&mut store, &update, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Updated);
        assert_eq!(store.events[0].start, dt(21, 16));
        let stale = doc("REQUEST", "ATTENDEE:mailto:me@example.com\r\n", 1);
        let outcomes =
            apply_itip(&mut store, &stale, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::StaleIgnored);
        assert_eq!(store.events[0].start, dt(21, 16));
        // Organizer change is rejected.
        let hijack = doc("REQUEST", "ATTENDEE:mailto:me@example.com\r\n", 9)
            .replace("organizer@example.com", "mallory@example.com");
        let outcomes =
            apply_itip(&mut store, &hijack, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Rejected);
    }

    #[test]
    fn reply_records_durable_partstat() {
        let mut store = store_with_event();
        let reply = doc(
            "REPLY",
            "ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.com\r\n",
            2,
        );
        let outcomes = apply_itip(
            &mut store,
            &reply,
            "work",
            "organizer@example.com",
            dt(20, 12),
        )
        .unwrap();
        assert_eq!(outcomes[0].action, ItipAction::ReplyRecorded);
        let attendees = attendees_of(&store.events[0]);
        assert_eq!(
            attendees
                .iter()
                .find(|a| a.is("alice@example.com"))
                .unwrap()
                .partstat,
            PartStat::Accepted
        );
        // Stranger reply is rejected, not added.
        let stranger = doc(
            "REPLY",
            "ATTENDEE;PARTSTAT=ACCEPTED:mailto:mallory@example.com\r\n",
            2,
        );
        let outcomes = apply_itip(
            &mut store,
            &stranger,
            "work",
            "organizer@example.com",
            dt(20, 12),
        )
        .unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Rejected);
        assert_eq!(store.events[0].attendees.len(), 2);
    }

    #[test]
    fn cancel_series_and_instance() {
        let mut store = store_with_event();
        let cancel = doc("CANCEL", "", 3).replace(
            "SUMMARY:Design review",
            "SUMMARY:Design review\r\nSTATUS:CANCELLED",
        );
        let outcomes =
            apply_itip(&mut store, &cancel, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Cancelled);
        assert_eq!(store.events[0].status, EventStatus::Cancelled);
        // Non-organizer cancel rejected.
        let mut store = store_with_event();
        let fake = doc("CANCEL", "", 3).replace("organizer@example.com", "mallory@example.com");
        let outcomes = apply_itip(&mut store, &fake, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Rejected);
        assert_eq!(store.events[0].status, EventStatus::Confirmed);
        // Instance cancel records EXDATE.
        let instance = doc("CANCEL", "RECURRENCE-ID:20261221T140000Z\r\n", 3);
        let outcomes =
            apply_itip(&mut store, &instance, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::InstanceCancelled);
        assert!(store.events[0].exdates.contains(&dt(21, 14)));
    }

    #[test]
    fn add_refresh_counter_publish() {
        let mut store = store_with_event();
        let add = doc("ADD", "RECURRENCE-ID:20261228T140000Z\r\n", 3)
            .replace("DTSTART:20261221T140000Z", "DTSTART:20261228T140000Z")
            .replace("DTEND:20261221T150000Z", "DTEND:20261228T150000Z");
        let outcomes = apply_itip(&mut store, &add, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::InstanceAdded);
        assert_eq!(store.events.len(), 2);
        let refresh = doc("REFRESH", "ATTENDEE:mailto:me@example.com\r\n", 2);
        let outcomes = apply_itip(
            &mut store,
            &refresh,
            "work",
            "organizer@example.com",
            dt(20, 12),
        )
        .unwrap();
        assert_eq!(outcomes[0].action, ItipAction::RefreshAnswered);
        assert!(outcomes[0]
            .reply_ics
            .as_deref()
            .unwrap()
            .contains("METHOD:REQUEST"));
        // Counter does not mutate; accept does + bumps sequence.
        let counter = doc("COUNTER", "ATTENDEE:mailto:me@example.com\r\n", 2)
            .replace("DTSTART:20261221T140000Z", "DTSTART:20261221T180000Z")
            .replace("DTEND:20261221T150000Z", "DTEND:20261221T190000Z");
        let outcomes = apply_itip(
            &mut store,
            &counter,
            "work",
            "organizer@example.com",
            dt(20, 12),
        )
        .unwrap();
        assert_eq!(outcomes[0].action, ItipAction::CounterProposed);
        assert_eq!(store.events[0].start, dt(21, 14));
        let parsed = parse_itip(&counter, "work").unwrap();
        let doc_out = accept_counter(&mut store, &parsed.events[0], dt(20, 12)).unwrap();
        assert!(doc_out.contains("METHOD:REQUEST"));
        assert_eq!(store.events[0].start, dt(21, 18));
        assert_eq!(store.events[0].sequence, 3);
        // Publish imports.
        let mut empty = CalendarStore::new();
        empty.add_calendar(Calendar::new("work", "Work", "#3b82f6"));
        let publish = doc("PUBLISH", "", 0);
        let outcomes =
            apply_itip(&mut empty, &publish, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Created);
    }

    #[test]
    fn builders_and_imip_round_trip() {
        let store = store_with_event();
        let calendar = store.calendar("work").unwrap().clone();
        let event = store.events[0].clone();
        for (doc_text, method) in [
            (
                build_request(&calendar, &event, dt(20, 12)),
                ItipMethod::Request,
            ),
            (
                build_cancel(&calendar, &event, dt(20, 12)),
                ItipMethod::Cancel,
            ),
            (
                build_publish(&calendar, &event, dt(20, 12)),
                ItipMethod::Publish,
            ),
            (
                build_counter(
                    &event,
                    "me@example.com",
                    dt(21, 18),
                    dt(21, 19),
                    Some("later?"),
                    dt(20, 12),
                ),
                ItipMethod::Counter,
            ),
            (
                build_refresh(&event, "me@example.com", dt(20, 12)),
                ItipMethod::Refresh,
            ),
            (
                build_decline_counter(&calendar, &event, dt(20, 12)),
                ItipMethod::DeclineCounter,
            ),
        ] {
            assert_eq!(extract_method(&doc_text), Some(method), "{doc_text}");
            let parsed = parse_itip(&doc_text, "work").unwrap();
            assert_eq!(parsed.events[0].uid(), "evt-1");
        }
        let (content_type, body) = build_imip_body(
            ItipMethod::Request,
            &build_request(&calendar, &event, dt(20, 12)),
            "Invitation: Design review",
            42,
        );
        assert!(content_type.contains("multipart/alternative"));
        let raw = format!("Content-Type: {content_type}\r\n\r\n{body}");
        let (method, ics) = extract_imip(&raw).unwrap();
        assert_eq!(method, ItipMethod::Request);
        assert!(ics.contains("UID:evt-1"));
        assert_eq!(
            imip_subject(ItipMethod::Cancel, &event),
            "Cancelled: Design review"
        );
    }

    #[test]
    fn partstat_persists_and_exports() {
        let mut store = store_with_event();
        store.events[0].attendee_partstats = vec![("alice@example.com".into(), "ACCEPTED".into())];
        let text = crate::persist::serialize_store(&store);
        let loaded = crate::persist::deserialize_store(&text).unwrap();
        assert_eq!(
            loaded.events[0].attendee_partstats,
            vec![("alice@example.com".to_string(), "ACCEPTED".to_string())]
        );
        let calendar = store.calendar("work").unwrap().clone();
        let ics = write_ics(&calendar, &store.events, dt(20, 12));
        assert!(ics.contains("PARTSTAT=ACCEPTED"), "{ics}");
        let import = parse_ics(&ics, "work", "Work", "#3b82f6").unwrap();
        assert_eq!(
            import.events[0].attendee_partstats,
            vec![("alice@example.com".to_string(), "ACCEPTED".to_string())]
        );
    }

    #[test]
    fn proposal_planner_is_review_first_and_persists_partstat() {
        // New invitation plans Create; applying needs confirm.
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#3b82f6"));
        let request = doc(
            "REQUEST",
            "ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:me@example.com\r\n",
            0,
        );
        let message = parse_itip(&request, "work").unwrap();
        assert_eq!(message.attendees_for("evt-1").len(), 1);
        let proposals = plan_itip(
            &store,
            &message,
            &["me@example.com"],
            Some("organizer@example.com"),
        );
        assert_eq!(proposals[0].kind, ProposalKind::Create);
        assert!(apply_proposal(&mut store, &proposals[0], false).is_err());
        assert!(store.events.is_empty());
        apply_proposal(&mut store, &proposals[0], true).unwrap();
        assert_eq!(store.events.len(), 1);
        // Sender who is not the organizer needs review.
        let proposals = plan_itip(
            &store,
            &message,
            &["me@example.com"],
            Some("mallory@example.com"),
        );
        assert_eq!(proposals[0].kind, ProposalKind::NeedsReview);
        // Reply proposal persists PARTSTAT on apply.
        let mut store = store_with_event();
        let reply = doc(
            "REPLY",
            "ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.com\r\n",
            2,
        );
        let message = parse_itip(&reply, "work").unwrap();
        let proposals = plan_itip(
            &store,
            &message,
            &["organizer@example.com"],
            Some("alice@example.com"),
        );
        assert_eq!(proposals[0].kind, ProposalKind::AttendeeReply);
        apply_proposal(&mut store, &proposals[0], true).unwrap();
        assert_eq!(
            store.events[0].attendee_partstats,
            vec![("alice@example.com".to_string(), "ACCEPTED".to_string())]
        );
        // Cancel/refresh documents build.
        let event = store.events[0].clone();
        assert!(build_cancel_document(&event, dt(20, 12)).contains("METHOD:CANCEL"));
        assert!(
            build_refresh_request(&event, "me@example.com", dt(20, 12)).contains("METHOD:REFRESH")
        );
    }
    #[test]
    fn reply_transport_is_honestly_gated() {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#3b82f6"));
        let request = doc(
            "REQUEST",
            "ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:me@example.com\r\n",
            0,
        );
        let outcomes =
            apply_itip(&mut store, &request, "work", "me@example.com", dt(20, 12)).unwrap();
        let outcome = &outcomes[0];
        assert!(outcome.reply_ics.is_some());
        // No mail account: blocked, never "sent".
        let plan = plan_reply_transport(outcome, "me@example.com", false, true, 7);
        assert_eq!(plan.state, ReplyTransportState::Blocked);
        assert!(plan.gate.contains("NOT sent"), "{}", plan.gate);
        assert!(outcome_status_line(outcome, &plan).contains("NOT sent"));
        // Account but no user confirmation: still blocked.
        let plan = plan_reply_transport(outcome, "me@example.com", true, false, 7);
        assert_eq!(plan.state, ReplyTransportState::Blocked);
        assert!(plan.gate.contains("never"), "{}", plan.gate);
        // Both gates passed: ready to queue (not sent), iMIP built.
        let plan = plan_reply_transport(outcome, "me@example.com", true, true, 7);
        assert_eq!(plan.state, ReplyTransportState::ReadyToQueue);
        assert_eq!(plan.method, Some(ItipMethod::Reply));
        assert_eq!(plan.to.as_deref(), Some("organizer@example.com"));
        let (ctype, body) = plan.imip.clone().unwrap();
        assert!(ctype.contains("multipart/alternative"), "{ctype}");
        assert!(body.contains("text/calendar; method=REPLY"), "{body}");
        assert!(body.contains("METHOD:REPLY"), "{body}");
        assert!(plan.gate.contains("only when the SMTP server accepts"));
        // Outcome without a reply owes nothing.
        let mut bare = outcome.clone();
        bare.reply_ics = None;
        bare.reply_to = None;
        let plan = plan_reply_transport(&bare, "me@example.com", true, true, 7);
        assert_eq!(plan.state, ReplyTransportState::NoReplyOwed);
        // Reply to self / bad recipient blocked.
        let mut selfish = outcome.clone();
        selfish.reply_to = Some("me@example.com".into());
        assert_eq!(
            plan_reply_transport(&selfish, "me@example.com", true, true, 7).state,
            ReplyTransportState::Blocked
        );
        selfish.reply_to = Some("not an address".into());
        assert_eq!(
            plan_reply_transport(&selfish, "me@example.com", true, true, 7).state,
            ReplyTransportState::Blocked
        );
    }

    #[test]
    fn reply_handoff_serializes_ready_and_blocked() {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#3b82f6"));
        let request = doc(
            "REQUEST",
            "ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:me@example.com\r\n",
            0,
        );
        let outcomes =
            apply_itip(&mut store, &request, "work", "me@example.com", dt(20, 12)).unwrap();
        let outcome = &outcomes[0];
        let ready = plan_reply_transport(outcome, "me@example.com", true, true, 7);
        let handoff = serialize_reply_handoff(&ready, &outcome.uid).unwrap();
        assert!(handoff.starts_with("crabby-itip-handoff v1\n"));
        assert!(handoff.contains("state=ready-to-queue\n"));
        assert!(handoff.contains("method=REPLY\n"));
        assert!(handoff.contains("to=organizer@example.com\n"));
        assert!(handoff.contains("imip-body-bytes="));
        assert!(handoff.contains("text/calendar; method=REPLY"));
        assert!(handoff.contains("ics-bytes="));
        assert!(handoff.contains("METHOD:REPLY"));
        // Blocked plans serialize with their gate; no-reply
        // plans serialize to nothing.
        let handoff = build_reply_handoff(outcome, "me@example.com", 7).unwrap();
        assert!(handoff.contains("state=blocked\n"));
        assert!(handoff.contains("NOT queued or sent"));
        assert!(handoff.contains("method=REPLY\n"));
        assert!(handoff.contains("text/calendar; method=REPLY"));
        let mut bare = outcome.clone();
        bare.reply_ics = None;
        bare.reply_to = None;
        let none = plan_reply_transport(&bare, "me@example.com", true, true, 7);
        assert!(serialize_reply_handoff(&none, &outcome.uid).is_none());
    }

    #[test]
    fn invite_handoffs_per_attendee_with_skips() {
        let cal = Calendar::new("personal", "Personal", "#F06423");
        let mut event = Event::new("evt-9", "personal", "Design review", dt(20, 10), dt(20, 11));
        event.attendees = vec![
            "sam@example.com".into(),
            "SAM@example.com".into(),
            "not-an-address".into(),
            "me@example.com".into(),
            "lee@example.com".into(),
        ];
        let (handoffs, notes) = build_invite_handoffs(&cal, &event, "me@example.com", dt(18, 9));
        assert_eq!(handoffs.len(), 2, "{notes:?}");
        assert_eq!(notes.len(), 3, "{notes:?}");
        for (name, doc) in &handoffs {
            assert!(
                name.starts_with("itip-") && name.ends_with(".handoff"),
                "{name}"
            );
            assert!(doc.starts_with("crabby-itip-handoff v1\n"));
            assert!(
                doc.contains("state=blocked\n"),
                "Calendar must not mint ready"
            );
            assert!(doc.contains("method=REQUEST\n"));
            assert!(doc.contains("METHOD:REQUEST"));
            assert!(doc.contains("subject=Invitation: Design review\n"));
            assert!(doc.contains("NOT queued or sent"));
        }
        assert_ne!(handoffs[0].0, handoffs[1].0, "per-attendee files");
        // Deterministic: rebuilding lands on the same names.
        let (again, _) = build_invite_handoffs(&cal, &event, "me@example.com", dt(18, 9));
        assert_eq!(handoffs, again);
        // No organizer address: nothing built, honest note.
        let (none, notes) = build_invite_handoffs(&cal, &event, "", dt(18, 9));
        assert!(none.is_empty());
        assert!(notes[0].contains("CRABBY_CAL_EMAIL"), "{notes:?}");
        // No attendees.
        event.attendees.clear();
        let (none, notes) = build_invite_handoffs(&cal, &event, "me@example.com", dt(18, 9));
        assert!(none.is_empty() && notes[0].contains("no attendees"));
        // Naming mirror: stable for identical inputs.
        assert_eq!(
            handoff_file_name("REPLY", "u1", "A@Example.com", "ICS"),
            handoff_file_name("reply", "u1", "a@example.com", "ICS")
        );
    }
    #[test]
    fn planner_counter_decline_refresh_are_review_first() {
        // COUNTER from an attendee, planned for the organizer:
        // confirm accepts (moves + bumps SEQUENCE), decline is
        // a separate draft, nothing mutates while planning.
        let mut store = store_with_event();
        let counter = doc("COUNTER", "ATTENDEE:mailto:alice@example.com\r\n", 2)
            .replace("DTSTART:20261221T140000Z", "DTSTART:20261221T180000Z")
            .replace("DTEND:20261221T150000Z", "DTEND:20261221T190000Z");
        let message = parse_itip(&counter, "work").unwrap();
        let proposals = plan_itip(
            &store,
            &message,
            &["organizer@example.com"],
            Some("alice@example.com"),
        );
        assert_eq!(proposals[0].kind, ProposalKind::CounterProposal);
        assert_eq!(
            proposals[0].counterparty.as_deref(),
            Some("alice@example.com")
        );
        assert!(proposals[0].summary.iter().any(|l| l.contains("time:")));
        assert_eq!(
            store.events[0].start,
            dt(21, 14),
            "planning must not mutate"
        );
        let (to, decline) = build_proposal_reply(&store, &proposals[0], dt(20, 12))
            .unwrap()
            .unwrap();
        assert_eq!(to.as_deref(), Some("alice@example.com"));
        assert!(decline.contains("METHOD:DECLINECOUNTER"), "{decline}");
        assert!(apply_proposal(&mut store, &proposals[0], false).is_err());
        let note = apply_proposal(&mut store, &proposals[0], true).unwrap();
        assert!(note.contains("SEQUENCE 3"), "{note}");
        assert_eq!(store.events[0].start, dt(21, 18));
        assert_eq!(store.events[0].sequence, 3);
        assert_eq!(store.events[0].attendees.len(), 2, "attendees kept");

        // Spoofed proposer, stranger proposer, non-organizer
        // recipient, stale and no-change counters all gate.
        let mut store = store_with_event();
        for (sender, me, kind) in [
            (
                Some("mallory@example.com"),
                "organizer@example.com",
                ProposalKind::NeedsReview,
            ),
            (
                Some("alice@example.com"),
                "me@example.com",
                ProposalKind::NeedsReview,
            ),
        ] {
            let proposals = plan_itip(&store, &message, &[me], sender);
            assert_eq!(proposals[0].kind, kind, "{sender:?} {me}");
        }
        let stranger = doc("COUNTER", "ATTENDEE:mailto:mallory@example.com\r\n", 2)
            .replace("DTSTART:20261221T140000Z", "DTSTART:20261221T180000Z");
        let proposals = plan_itip(
            &store,
            &parse_itip(&stranger, "work").unwrap(),
            &["organizer@example.com"],
            Some("mallory@example.com"),
        );
        assert_eq!(proposals[0].kind, ProposalKind::NeedsReview);
        let stale = doc("COUNTER", "ATTENDEE:mailto:alice@example.com\r\n", 1)
            .replace("DTSTART:20261221T140000Z", "DTSTART:20261221T180000Z");
        let proposals = plan_itip(
            &store,
            &parse_itip(&stale, "work").unwrap(),
            &["organizer@example.com"],
            Some("alice@example.com"),
        );
        assert_eq!(proposals[0].kind, ProposalKind::Stale);
        assert!(apply_proposal(&mut store, &proposals[0], true).is_err());
        let no_change = doc("COUNTER", "ATTENDEE:mailto:alice@example.com\r\n", 2);
        let proposals = plan_itip(
            &store,
            &parse_itip(&no_change, "work").unwrap(),
            &["organizer@example.com"],
            Some("alice@example.com"),
        );
        assert_eq!(proposals[0].kind, ProposalKind::Duplicate);

        // REFRESH from an attendee: acknowledge + REQUEST draft
        // of the current copy; stranger/non-organizer gate.
        let refresh = doc("REFRESH", "ATTENDEE:mailto:alice@example.com\r\n", 2);
        let message = parse_itip(&refresh, "work").unwrap();
        let proposals = plan_itip(
            &store,
            &message,
            &["organizer@example.com"],
            Some("alice@example.com"),
        );
        assert_eq!(proposals[0].kind, ProposalKind::RefreshRequest);
        let (to, answer) = build_proposal_reply(&store, &proposals[0], dt(20, 12))
            .unwrap()
            .unwrap();
        assert_eq!(to.as_deref(), Some("alice@example.com"));
        assert!(answer.contains("METHOD:REQUEST"), "{answer}");
        let note = apply_proposal(&mut store, &proposals[0], true).unwrap();
        assert!(note.contains("nothing sent automatically"), "{note}");
        assert_eq!(store.events[0].sequence, 2, "refresh must not mutate");
        let proposals = plan_itip(
            &store,
            &message,
            &["organizer@example.com"],
            Some("mallory@example.com"),
        );
        assert_eq!(proposals[0].kind, ProposalKind::NeedsReview);

        // DECLINECOUNTER from the organizer to us (attendee):
        // acknowledge only; forged sender / organizer-is-self
        // gate; unknown event needs review for all three.
        let decline = doc("DECLINECOUNTER", "ATTENDEE:mailto:me@example.com\r\n", 2);
        let message = parse_itip(&decline, "work").unwrap();
        let proposals = plan_itip(
            &store,
            &message,
            &["me@example.com"],
            Some("organizer@example.com"),
        );
        assert_eq!(proposals[0].kind, ProposalKind::CounterDeclined);
        assert_eq!(
            proposals[0].counterparty.as_deref(),
            Some("organizer@example.com")
        );
        assert!(build_proposal_reply(&store, &proposals[0], dt(20, 12))
            .unwrap()
            .is_none());
        let note = apply_proposal(&mut store, &proposals[0], true).unwrap();
        assert!(note.contains("unchanged"), "{note}");
        assert_eq!(store.events[0].start, dt(21, 14));
        for (sender, me) in [
            (Some("mallory@example.com"), "me@example.com"),
            (Some("organizer@example.com"), "organizer@example.com"),
        ] {
            let proposals = plan_itip(&store, &message, &[me], sender);
            assert_eq!(proposals[0].kind, ProposalKind::NeedsReview, "{sender:?}");
        }
        let empty = CalendarStore::new();
        for method in ["COUNTER", "REFRESH", "DECLINECOUNTER"] {
            let text = doc(method, "ATTENDEE:mailto:alice@example.com\r\n", 2);
            let proposals = plan_itip(
                &empty,
                &parse_itip(&text, "work").unwrap(),
                &["organizer@example.com"],
                Some("alice@example.com"),
            );
            assert_eq!(proposals[0].kind, ProposalKind::NeedsReview, "{method}");
        }
        // Every RFC 5546 method is planner-supported now.
        for method in [
            ItipMethod::Publish,
            ItipMethod::Request,
            ItipMethod::Reply,
            ItipMethod::Add,
            ItipMethod::Cancel,
            ItipMethod::Refresh,
            ItipMethod::Counter,
            ItipMethod::DeclineCounter,
        ] {
            assert!(method.is_supported(), "{method:?}");
        }
    }
    // ---- Chief 1741 lane3 seeded regressions (RFC 5546 ordering,
    // RECURRENCE-ID components, hostile identity) ----

    fn series_doc(method: &str, sequence: u32, dtstamp: &str, extra_components: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nMETHOD:{method}\r\n\
             BEGIN:VEVENT\r\nUID:series-1\r\nDTSTAMP:{dtstamp}\r\n\
             DTSTART:20261221T140000Z\r\nDTEND:20261221T150000Z\r\n\
             RRULE:FREQ=WEEKLY;COUNT=4\r\nSUMMARY:Weekly sync\r\nSEQUENCE:{sequence}\r\n\
             ORGANIZER:mailto:organizer@example.com\r\n\
             ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:me@example.com\r\n\
             END:VEVENT\r\n{extra_components}END:VCALENDAR\r\n"
        )
    }

    fn override_component(sequence: u32, dtstamp: &str) -> String {
        format!(
            "BEGIN:VEVENT\r\nUID:series-1\r\nDTSTAMP:{dtstamp}\r\n\
             RECURRENCE-ID:20261228T140000Z\r\n\
             DTSTART:20261228T160000Z\r\nDTEND:20261228T170000Z\r\n\
             SUMMARY:Weekly sync (moved)\r\nSEQUENCE:{sequence}\r\n\
             ORGANIZER:mailto:organizer@example.com\r\n\
             ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:me@example.com\r\n\
             END:VEVENT\r\n"
        )
    }

    #[test]
    fn chief1741_request_master_plus_override_keeps_series() {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#3b82f6"));
        // Override listed BEFORE the master: document order must
        // not matter, and the override must not replace the series.
        let text = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nMETHOD:REQUEST\r\n{}",
            override_component(1, "20261220T120000Z")
        ) + &series_doc("REQUEST", 1, "20261220T120000Z", "")
            .split("METHOD:REQUEST\r\n")
            .nth(1)
            .unwrap();
        let outcomes = apply_itip(&mut store, &text, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes.len(), 2, "{outcomes:?}");
        let master = store
            .events
            .iter()
            .find(|e| e.recurrence_id.is_none())
            .expect("master series survives");
        assert!(master.recurrence.is_some(), "master keeps RRULE");
        assert!(
            store.events.iter().any(|e| e.recurrence_id.is_some()),
            "override stored as its own component: {:?}",
            store.events.iter().map(|e| &e.id).collect::<Vec<_>>()
        );
        // Occurrences: Dec 21, Jan 4, Jan 11 from series; Dec 28
        // only at the moved 16:00, never both.
        let occs = store.occurrences_between(dt(20, 0), dt(31, 23));
        let starts: Vec<DateTime> = occs.iter().map(|o| o.start).collect();
        assert!(starts.contains(&dt(21, 14)), "{starts:?}");
        assert!(starts.contains(&dt(28, 16)), "{starts:?}");
        assert!(!starts.contains(&dt(28, 14)), "{starts:?}");
    }

    #[test]
    fn chief1741_equal_sequence_older_dtstamp_is_stale() {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#3b82f6"));
        let newer = doc("REQUEST", "ATTENDEE:mailto:me@example.com\r\n", 2)
            .replace("DTSTAMP:20261220T120000Z", "DTSTAMP:20261220T180000Z")
            .replace("DTSTART:20261221T140000Z", "DTSTART:20261221T160000Z")
            .replace("DTEND:20261221T150000Z", "DTEND:20261221T170000Z");
        apply_itip(&mut store, &newer, "work", "me@example.com", dt(20, 19)).unwrap();
        assert_eq!(store.events[0].start, dt(21, 16));
        // Same SEQUENCE, older DTSTAMP, different time: a delayed
        // duplicate of the pre-update invitation must not roll back.
        let older = doc("REQUEST", "ATTENDEE:mailto:me@example.com\r\n", 2);
        let outcomes =
            apply_itip(&mut store, &older, "work", "me@example.com", dt(20, 20)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::StaleIgnored, "{outcomes:?}");
        assert_eq!(store.events[0].start, dt(21, 16));
        // Same SEQUENCE, newer DTSTAMP: applies.
        let freshest = doc("REQUEST", "ATTENDEE:mailto:me@example.com\r\n", 2)
            .replace("DTSTAMP:20261220T120000Z", "DTSTAMP:20261220T210000Z")
            .replace("DTSTART:20261221T140000Z", "DTSTART:20261221T180000Z")
            .replace("DTEND:20261221T150000Z", "DTEND:20261221T190000Z");
        let outcomes =
            apply_itip(&mut store, &freshest, "work", "me@example.com", dt(20, 22)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Updated);
        assert_eq!(store.events[0].start, dt(21, 18));
    }

    #[test]
    fn chief1741_cancel_without_organizer_is_rejected() {
        let mut store = store_with_event();
        let cancel = doc("CANCEL", "ATTENDEE:mailto:me@example.com\r\n", 3)
            .replace("ORGANIZER:mailto:organizer@example.com\r\n", "");
        let outcomes =
            apply_itip(&mut store, &cancel, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Rejected, "{outcomes:?}");
        assert_ne!(store.events[0].status, EventStatus::Cancelled);
    }

    #[test]
    fn chief1741_cancel_series_also_cancels_overrides() {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#3b82f6"));
        let text = series_doc(
            "REQUEST",
            1,
            "20261220T120000Z",
            &override_component(1, "20261220T120000Z"),
        );
        apply_itip(&mut store, &text, "work", "me@example.com", dt(20, 12)).unwrap();
        let cancel = series_doc("CANCEL", 2, "20261220T130000Z", "");
        let outcomes =
            apply_itip(&mut store, &cancel, "work", "me@example.com", dt(20, 13)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Cancelled);
        assert!(
            store
                .events
                .iter()
                .all(|e| e.status == EventStatus::Cancelled),
            "no component of a cancelled series stays live: {:?}",
            store
                .events
                .iter()
                .map(|e| (e.id.clone(), e.status))
                .collect::<Vec<_>>()
        );
        assert!(store.occurrences_between(dt(20, 0), dt(31, 23)).is_empty());
    }

    #[test]
    fn chief1741_reply_cannot_set_other_attendees_partstat() {
        let mut store = store_with_event();
        // One REPLY naming two attendees with opposite answers:
        // RFC 5546 REPLY carries the single replying attendee.
        let reply = doc(
            "REPLY",
            "ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.com\r\n\
             ATTENDEE;PARTSTAT=DECLINED:mailto:me@example.com\r\n",
            2,
        );
        let outcomes = apply_itip(
            &mut store,
            &reply,
            "work",
            "organizer@example.com",
            dt(20, 12),
        )
        .unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Rejected, "{outcomes:?}");
        assert!(store.events[0].attendee_partstats.is_empty());
    }

    #[test]
    fn chief1741_refresh_to_outsider_is_rejected() {
        let mut store = store_with_event();
        let refresh = doc("REFRESH", "ATTENDEE:mailto:mallory@example.com\r\n", 2);
        let outcomes = apply_itip(
            &mut store,
            &refresh,
            "work",
            "organizer@example.com",
            dt(20, 12),
        )
        .unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Rejected, "{outcomes:?}");
        assert!(outcomes[0].reply_ics.is_none());
    }

    #[test]
    fn chief1741_counter_from_non_attendee_is_rejected() {
        let mut store = store_with_event();
        let counter = doc("COUNTER", "ATTENDEE:mailto:mallory@example.com\r\n", 2);
        let outcomes = apply_itip(
            &mut store,
            &counter,
            "work",
            "organizer@example.com",
            dt(20, 12),
        )
        .unwrap();
        assert_eq!(outcomes[0].action, ItipAction::Rejected, "{outcomes:?}");
    }

    #[test]
    fn chief1741_add_stale_sequence_is_ignored() {
        let mut store = store_with_event(); // sequence 2
        let add = doc(
            "ADD",
            "RECURRENCE-ID:20261222T140000Z\r\nATTENDEE:mailto:me@example.com\r\n",
            1,
        );
        let outcomes = apply_itip(&mut store, &add, "work", "me@example.com", dt(20, 12)).unwrap();
        assert_eq!(outcomes[0].action, ItipAction::StaleIgnored, "{outcomes:?}");
        assert_eq!(store.events.len(), 1);
    }

    #[test]
    fn chief1741_duplicate_method_lines_are_ambiguous() {
        let text = doc("REQUEST", "ATTENDEE:mailto:me@example.com\r\n", 0)
            .replace("METHOD:REQUEST\r\n", "METHOD:REQUEST\r\nMETHOD:CANCEL\r\n");
        assert!(
            parse_itip(&text, "work").is_err(),
            "duplicate METHOD must fail explicitly"
        );
    }

    #[test]
    fn chief1741_extract_imip_base64_and_qp_parts() {
        let ics = doc("REQUEST", "ATTENDEE:mailto:me@example.com\r\n", 0);
        // base64 (Outlook-style) text/calendar part.
        let b64 = {
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let bytes = ics.as_bytes();
            let mut out = String::new();
            for chunk in bytes.chunks(3) {
                let b = [
                    chunk[0],
                    *chunk.get(1).unwrap_or(&0),
                    *chunk.get(2).unwrap_or(&0),
                ];
                let idx = [
                    (b[0] >> 2) as usize,
                    (((b[0] & 3) << 4) | (b[1] >> 4)) as usize,
                    (((b[1] & 15) << 2) | (b[2] >> 6)) as usize,
                    (b[2] & 63) as usize,
                ];
                for (i, &j) in idx.iter().enumerate() {
                    out.push(if i <= chunk.len() { T[j] as char } else { '=' });
                }
            }
            out
        };
        let raw = format!(
            "From: organizer@example.com\r\nContent-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n\
             --b1\r\nContent-Type: text/plain\r\n\r\ninvite\r\n\
             --b1\r\nContent-Type: text/calendar; method=REQUEST; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--b1--\r\n"
        );
        let (method, extracted) = extract_imip(&raw).expect("base64 calendar part");
        assert_eq!(method, ItipMethod::Request);
        assert!(extracted.contains("UID:evt-1"), "{extracted}");
        // Quoted-printable part with soft breaks inside lines.
        let qp = ics.replace("\r\n", "=0D=0A");
        let raw_qp = format!(
            "Content-Type: text/calendar; method=\"REQUEST\"\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n\r\n{qp}"
        );
        let (method, extracted) = extract_imip(&raw_qp).expect("qp calendar part");
        assert_eq!(method, ItipMethod::Request);
        assert!(extracted.contains("UID:evt-1"), "{extracted}");
    }

    #[test]
    fn chief1741_imip_summary_cannot_forge_boundary() {
        let (_ct, body) = build_imip_body(
            ItipMethod::Request,
            &doc("REQUEST", "ATTENDEE:mailto:me@example.com\r\n", 0),
            "hi\r\n--crabby-imip-0000000000000000\r\nContent-Type: text/calendar\r\n\r\nBEGIN:VCALENDAR\r\nMETHOD:CANCEL\r\nEND:VCALENDAR",
            0,
        );
        let raw = format!("Content-Type: {}\r\n\r\n{body}", _ct);
        let (method, _ics) = extract_imip(&raw).expect("own body round-trips");
        assert_eq!(method, ItipMethod::Request, "summary forged a part: {body}");
    }
}
