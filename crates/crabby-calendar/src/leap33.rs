//! Calendar Leap-33: resource-booking event picker model,
//! sharing new-invitee creation, event attachments,
//! calendar search + advanced filters with saved sets,
//! multi-day/week planner drag model, timezone travel
//! mode, and reminder escalation.
//!
//! Audit substitutions: basic event search existed
//! (`CalendarStore::search`), reminders/VALARM repeats
//! existed (`model::Reminder`), drag existed in the week
//! timeline (Leap-24), and sharing/resources are Leap-32.
//! Leap-33 adds the picker/invitee-creation models closing
//! the Leap-32 GUI gaps, attachment references with honest
//! scan state, structured filters, a planner move/resize
//! plan with conflict re-check (keyboard alternative
//! included), dual-zone travel display, and escalation
//! state (snooze/dismiss/overdue) over existing reminders.
//!
//! Honesty: attachments are references or small inline
//! copies with caps; virus-scan state is `unknown` unless
//! a host recorded a result (none does yet). Nothing is
//! sent; booking/invite records stay local.

use crate::datetime::{Date, DateTime, TimeZone, TzKind};
use crate::jscalendar::{parse_json, JVal};
use crate::leap32::{ResourceBook, SharingBook};
use crate::model::{CalendarStore, Event, EventStatus};
use crate::sharing::SharePermission;

pub const MAX_ATTACHMENTS_PER_EVENT: usize = 32;
pub const MAX_INLINE_ATTACHMENT_BYTES: usize = 256 * 1024;
pub const MAX_TOTAL_INLINE_BYTES: usize = 1024 * 1024;
pub const MAX_SAVED_FILTERS: usize = 64;
pub const MAX_ESCALATIONS: usize = 4096;
pub const MAX_LEAP33_JSON_BYTES: usize = 512 * 1024;

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

fn q(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn valid_email(s: &str) -> bool {
    let s = s.trim();
    let mut parts = s.split('@');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(local), Some(domain), None) => {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && s.chars().all(|c| !c.is_whitespace() && !c.is_control())
        }
        _ => false,
    }
}

// ------------------------------------------------------------ booking picker + invitee creation (Leap-32 GUI gaps)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookingCandidate {
    pub event_id: String,
    pub title: String,
    pub start: DateTime,
    pub end: DateTime,
    pub attendees: usize,
}

/// Events offered by the booking picker: upcoming first,
/// cancelled excluded, capped for the dialog list.
pub fn booking_candidates(
    store: &CalendarStore,
    from: DateTime,
    limit: usize,
) -> Vec<BookingCandidate> {
    let mut rows: Vec<BookingCandidate> = store
        .events
        .iter()
        .filter(|e| e.status != EventStatus::Cancelled && e.end >= from)
        .map(|e| BookingCandidate {
            event_id: e.id.clone(),
            title: clean(&e.title, 120),
            start: e.start,
            end: e.end,
            attendees: e.attendees.len(),
        })
        .collect();
    rows.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.title.cmp(&b.title)));
    rows.truncate(limit.max(1));
    rows
}

/// Picker selection -> conflict-checked booking plan.
/// Time window defaults to the event window; explicit
/// overrides are validated (end after start).
pub fn plan_picker_booking(
    resources: &ResourceBook,
    store: &CalendarStore,
    event_id: &str,
    resource_id: &str,
    window: Option<(DateTime, DateTime)>,
) -> Result<crate::leap32::BookingPlan, String> {
    let event = store
        .event(event_id)
        .ok_or_else(|| format!("no event {event_id}"))?;
    let (start, end) = window.unwrap_or((event.start, event.end));
    if end <= start {
        return Err("booking window end must be after start".into());
    }
    resources.plan_booking(
        resource_id,
        event_id,
        &event.title,
        start,
        end,
        event.attendees.len() as u32,
    )
}

/// Roles offered when creating a new invitee. Owner is
/// excluded from the cycle (ownership transfer is not a
/// grant); existing invitees keep the Leap-32 cycle.
pub const INVITEE_ROLES: [SharePermission; 3] = [
    SharePermission::Viewer,
    SharePermission::Editor,
    SharePermission::FreeBusyOnly,
];

pub fn next_invitee_role(role: SharePermission) -> SharePermission {
    match role {
        SharePermission::Viewer => SharePermission::Editor,
        SharePermission::Editor => SharePermission::FreeBusyOnly,
        _ => SharePermission::Viewer,
    }
}

/// Validate + create a new invitee (local record; nothing
/// sent). Owner role is refused here by design.
pub fn create_invitee(
    book: &mut SharingBook,
    calendar_id: &str,
    address: &str,
    role: SharePermission,
    act_on_behalf: bool,
) -> Result<String, String> {
    if calendar_id.trim().is_empty() {
        return Err("choose a calendar first".into());
    }
    let address = clean(address, 254).to_ascii_lowercase();
    if !valid_email(&address) {
        return Err(format!("{address:?} is not a valid e-mail address"));
    }
    if role == SharePermission::Owner {
        return Err(
            "owner cannot be granted to a new invitee; ownership transfer is separate".into(),
        );
    }
    if book
        .invitees
        .iter()
        .any(|i| i.calendar_id == calendar_id && i.address == address)
    {
        return Err(format!("{address} is already an invitee on this calendar"));
    }
    book.invite(calendar_id, &address, role, act_on_behalf)?;
    Ok(format!(
        "invitee {address} created as {} (local record; no invite sent)",
        role.label()
    ))
}

// ------------------------------------------------------------ event attachments

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanState {
    Unknown,
    CleanRecorded,
    FlaggedRecorded,
}

impl ScanState {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanState::Unknown => "unknown (no scanner has reported)",
            ScanState::CleanRecorded => "clean (recorded by host scanner)",
            ScanState::FlaggedRecorded => "flagged (recorded by host scanner)",
        }
    }
    pub fn parse(s: &str) -> ScanState {
        match s {
            "clean" => ScanState::CleanRecorded,
            "flagged" => ScanState::FlaggedRecorded,
            _ => ScanState::Unknown,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ScanState::Unknown => "unknown",
            ScanState::CleanRecorded => "clean",
            ScanState::FlaggedRecorded => "flagged",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventAttachment {
    pub event_id: String,
    pub name: String,
    pub media_type: String,
    /// File reference (path or https URI) when not inline.
    pub reference: Option<String>,
    /// Inline bytes (base64 in JSON) for small files.
    pub inline: Vec<u8>,
    pub size_bytes: u64,
    pub scan_state: ScanState,
}

impl EventAttachment {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if clean(&self.name, 200).is_empty() {
            problems.push("attachment needs a name".into());
        }
        if self.reference.is_none() && self.inline.is_empty() {
            problems.push("attachment needs a file reference or inline data".into());
        }
        if self.inline.len() > MAX_INLINE_ATTACHMENT_BYTES {
            problems.push(format!(
                "inline attachment is {} bytes; the cap is {} (attach by reference instead)",
                self.inline.len(),
                MAX_INLINE_ATTACHMENT_BYTES
            ));
        }
        if let Some(reference) = &self.reference {
            let lower = reference.to_ascii_lowercase();
            if lower.starts_with("javascript:") || lower.starts_with("data:text/html") {
                problems.push("unsafe attachment reference scheme refused".into());
            }
        }
        problems
    }
    pub fn summary(&self) -> String {
        format!(
            "{} ({}, {} bytes, {}, scan: {})",
            self.name,
            self.media_type,
            self.size_bytes,
            if self.inline.is_empty() {
                "reference"
            } else {
                "inline"
            },
            self.scan_state.as_str()
        )
    }
    /// RFC 5545 ATTACH line: URI form for references,
    /// inline base64 with ENCODING/FMTTYPE for small files.
    pub fn to_ics_attach(&self) -> String {
        if self.inline.is_empty() {
            format!("ATTACH:{}", self.reference.clone().unwrap_or_default())
        } else {
            format!(
                "ATTACH;ENCODING=BASE64;VALUE=BINARY;FMTTYPE={}:{}",
                self.media_type,
                b64_encode(&self.inline)
            )
        }
    }
}

pub fn b64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(text: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64".into()),
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 4 != 0 {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let mut n: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            n |= (if c == b'=' { 0 } else { val(c)? }) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachmentBook {
    pub attachments: Vec<EventAttachment>,
}

impl AttachmentBook {
    pub fn for_event(&self, event_id: &str) -> Vec<&EventAttachment> {
        self.attachments
            .iter()
            .filter(|a| a.event_id == event_id)
            .collect()
    }
    pub fn add(&mut self, mut attachment: EventAttachment) -> Result<(), String> {
        attachment.name = clean(&attachment.name, 200);
        attachment.media_type = clean(&attachment.media_type, 120);
        if attachment.media_type.is_empty() {
            attachment.media_type = "application/octet-stream".into();
        }
        if !attachment.inline.is_empty() {
            attachment.size_bytes = attachment.inline.len() as u64;
        }
        let problems = attachment.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if self.for_event(&attachment.event_id).len() >= MAX_ATTACHMENTS_PER_EVENT {
            return Err("too many attachments on this event".into());
        }
        let total_inline: usize = self
            .for_event(&attachment.event_id)
            .iter()
            .map(|a| a.inline.len())
            .sum::<usize>()
            + attachment.inline.len();
        if total_inline > MAX_TOTAL_INLINE_BYTES {
            return Err("inline attachments exceed the per-event cap; use references".into());
        }
        self.attachments.push(attachment);
        Ok(())
    }
    pub fn remove(&mut self, event_id: &str, name: &str, confirmed: bool) -> Result<bool, String> {
        if !confirmed {
            return Err("removing an attachment needs confirmation".into());
        }
        let before = self.attachments.len();
        self.attachments
            .retain(|a| !(a.event_id == event_id && a.name == name));
        Ok(self.attachments.len() != before)
    }
    pub fn summary(&self) -> String {
        format!(
            "{} attachment(s) across {} event(s); scan state is unknown unless a host scanner recorded one",
            self.attachments.len(),
            {
                let mut ids: Vec<&str> = self.attachments.iter().map(|a| a.event_id.as_str()).collect();
                ids.sort_unstable();
                ids.dedup();
                ids.len()
            }
        )
    }
    pub fn export_json(&self) -> String {
        let rows: Vec<String> = self
            .attachments
            .iter()
            .map(|a| {
                format!(
                    "{{\"event_id\":{},\"name\":{},\"media_type\":{},\"reference\":{},\"inline_b64\":{},\"size_bytes\":{},\"scan_state\":{}}}",
                    q(&a.event_id),
                    q(&a.name),
                    q(&a.media_type),
                    a.reference.as_deref().map(q).unwrap_or_else(|| "null".into()),
                    q(&b64_encode(&a.inline)),
                    a.size_bytes,
                    q(a.scan_state.name())
                )
            })
            .collect();
        format!("{{\"attachments\":[{}]}}", rows.join(","))
    }
    pub fn import_json(&mut self, text: &str) -> Result<(usize, Vec<String>), String> {
        if text.len() > MAX_LEAP33_JSON_BYTES {
            return Err("attachment JSON too large".into());
        }
        let json = parse_json(text).map_err(|e| e.to_string())?;
        let rows = match json.get("attachments") {
            Some(JVal::Arr(rows)) => rows.clone(),
            _ => return Err("expected {\"attachments\":[...]}".into()),
        };
        let mut added = 0;
        let mut warnings = Vec::new();
        for row in rows.iter() {
            let get = |k: &str| match row.get(k) {
                Some(JVal::Str(s)) => s.clone(),
                _ => String::new(),
            };
            let inline = match b64_decode(&get("inline_b64")) {
                Ok(bytes) => bytes,
                Err(e) => {
                    warnings.push(e);
                    continue;
                }
            };
            let reference = match row.get("reference") {
                Some(JVal::Str(s)) if !s.is_empty() => Some(s.clone()),
                _ => None,
            };
            let size_bytes = match row.get("size_bytes") {
                Some(JVal::Num(n)) => (*n).max(0.0) as u64,
                _ => inline.len() as u64,
            };
            match self.add(EventAttachment {
                event_id: get("event_id"),
                name: get("name"),
                media_type: get("media_type"),
                reference,
                inline,
                size_bytes,
                scan_state: ScanState::parse(&get("scan_state")),
            }) {
                Ok(()) => added += 1,
                Err(e) => warnings.push(e),
            }
        }
        Ok((added, warnings))
    }
    pub fn deserialize(text: &str) -> (AttachmentBook, Vec<String>) {
        let mut book = AttachmentBook::default();
        if text.trim().is_empty() {
            return (book, Vec::new());
        }
        match book.import_json(text) {
            Ok((_, warnings)) => (book, warnings),
            Err(e) => (AttachmentBook::default(), vec![e]),
        }
    }
}

// ------------------------------------------------------------ search + advanced filters

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventFilter {
    pub text: String,
    pub attendee: String,
    pub location: String,
    pub category: String,
    pub calendar_id: String,
    pub from: Option<Date>,
    pub to: Option<Date>,
    pub only_busy: bool,
    pub include_cancelled: bool,
}

impl EventFilter {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if let (Some(from), Some(to)) = (self.from, self.to) {
            if to < from {
                problems.push("filter end date is before start date".into());
            }
        }
        problems
    }
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
            && self.attendee.trim().is_empty()
            && self.location.trim().is_empty()
            && self.category.trim().is_empty()
            && self.calendar_id.trim().is_empty()
            && self.from.is_none()
            && self.to.is_none()
            && !self.only_busy
    }
    pub fn matches(&self, event: &Event) -> bool {
        if !self.include_cancelled && event.status == EventStatus::Cancelled {
            return false;
        }
        if self.only_busy && !event.busy {
            return false;
        }
        let contains = |hay: &str, needle: &str| {
            needle.trim().is_empty()
                || hay
                    .to_ascii_lowercase()
                    .contains(&needle.trim().to_ascii_lowercase())
        };
        if !self.text.trim().is_empty()
            && !contains(&event.title, &self.text)
            && !contains(&event.description, &self.text)
            && !contains(&event.location, &self.text)
            && !contains(&event.organizer, &self.text)
        {
            return false;
        }
        if !self.attendee.trim().is_empty()
            && !event.attendees.iter().any(|a| contains(a, &self.attendee))
        {
            return false;
        }
        if !contains(&event.location, &self.location) {
            return false;
        }
        if !self.category.trim().is_empty()
            && !event.categories.iter().any(|c| contains(c, &self.category))
        {
            return false;
        }
        if !self.calendar_id.trim().is_empty() && event.calendar_id != self.calendar_id {
            return false;
        }
        if let Some(from) = self.from {
            if event.end.date < from {
                return false;
            }
        }
        if let Some(to) = self.to {
            if event.start.date > to {
                return false;
            }
        }
        true
    }
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.text.trim().is_empty() {
            parts.push(format!("text {:?}", self.text.trim()));
        }
        if !self.attendee.trim().is_empty() {
            parts.push(format!("attendee {:?}", self.attendee.trim()));
        }
        if !self.location.trim().is_empty() {
            parts.push(format!("location {:?}", self.location.trim()));
        }
        if !self.category.trim().is_empty() {
            parts.push(format!("category {:?}", self.category.trim()));
        }
        if let Some(from) = self.from {
            parts.push(format!("from {}", from.iso()));
        }
        if let Some(to) = self.to {
            parts.push(format!("to {}", to.iso()));
        }
        if self.only_busy {
            parts.push("busy only".into());
        }
        if parts.is_empty() {
            "no filters (all events)".into()
        } else {
            parts.join(", ")
        }
    }
}

pub fn search_events_filtered<'a>(
    store: &'a CalendarStore,
    filter: &EventFilter,
    limit: usize,
) -> Vec<&'a Event> {
    let mut rows: Vec<&Event> = store.events.iter().filter(|e| filter.matches(e)).collect();
    rows.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.title.cmp(&b.title)));
    rows.truncate(limit.max(1));
    rows
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedFilter {
    pub name: String,
    pub filter: EventFilter,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SavedFilterBook {
    pub filters: Vec<SavedFilter>,
}

impl SavedFilterBook {
    pub fn upsert(&mut self, name: &str, filter: EventFilter) -> Result<(), String> {
        let name = clean(name, 80);
        if name.is_empty() {
            return Err("saved filter needs a name".into());
        }
        let problems = filter.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if let Some(existing) = self
            .filters
            .iter_mut()
            .find(|f| f.name.eq_ignore_ascii_case(&name))
        {
            existing.filter = filter;
            return Ok(());
        }
        if self.filters.len() >= MAX_SAVED_FILTERS {
            return Err("too many saved filters".into());
        }
        self.filters.push(SavedFilter { name, filter });
        Ok(())
    }
    pub fn remove(&mut self, name: &str, confirmed: bool) -> Result<bool, String> {
        if !confirmed {
            return Err("deleting a saved filter needs confirmation".into());
        }
        let before = self.filters.len();
        self.filters.retain(|f| !f.name.eq_ignore_ascii_case(name));
        Ok(self.filters.len() != before)
    }
    pub fn summary(&self) -> String {
        format!("{} saved filter set(s)", self.filters.len())
    }
    pub fn export_json(&self) -> String {
        let rows: Vec<String> = self
            .filters
            .iter()
            .map(|f| {
                format!(
                    "{{\"name\":{},\"text\":{},\"attendee\":{},\"location\":{},\"category\":{},\"calendar_id\":{},\"from\":{},\"to\":{},\"only_busy\":{},\"include_cancelled\":{}}}",
                    q(&f.name),
                    q(&f.filter.text),
                    q(&f.filter.attendee),
                    q(&f.filter.location),
                    q(&f.filter.category),
                    q(&f.filter.calendar_id),
                    f.filter.from.map(|d| q(&d.iso())).unwrap_or_else(|| "null".into()),
                    f.filter.to.map(|d| q(&d.iso())).unwrap_or_else(|| "null".into()),
                    f.filter.only_busy,
                    f.filter.include_cancelled
                )
            })
            .collect();
        format!("{{\"saved_filters\":[{}]}}", rows.join(","))
    }
    pub fn import_json(&mut self, text: &str) -> Result<(usize, Vec<String>), String> {
        if text.len() > MAX_LEAP33_JSON_BYTES {
            return Err("saved-filter JSON too large".into());
        }
        let json = parse_json(text).map_err(|e| e.to_string())?;
        let rows = match json.get("saved_filters") {
            Some(JVal::Arr(rows)) => rows.clone(),
            _ => return Err("expected {\"saved_filters\":[...]}".into()),
        };
        let mut added = 0;
        let mut warnings = Vec::new();
        for row in rows.iter().take(MAX_SAVED_FILTERS) {
            let get = |k: &str| match row.get(k) {
                Some(JVal::Str(s)) => s.clone(),
                _ => String::new(),
            };
            let parse_date = |k: &str| -> Option<Date> {
                let s = get(k);
                let mut parts = s.split('-');
                let y: i32 = parts.next()?.parse().ok()?;
                let m: u32 = parts.next()?.parse().ok()?;
                let d: u32 = parts.next()?.parse().ok()?;
                Date::new(y, m, d)
            };
            let filter = EventFilter {
                text: get("text"),
                attendee: get("attendee"),
                location: get("location"),
                category: get("category"),
                calendar_id: get("calendar_id"),
                from: parse_date("from"),
                to: parse_date("to"),
                only_busy: matches!(row.get("only_busy"), Some(JVal::Bool(true))),
                include_cancelled: matches!(row.get("include_cancelled"), Some(JVal::Bool(true))),
            };
            match self.upsert(&get("name"), filter) {
                Ok(()) => added += 1,
                Err(e) => warnings.push(e),
            }
        }
        Ok((added, warnings))
    }
    pub fn deserialize(text: &str) -> (SavedFilterBook, Vec<String>) {
        let mut book = SavedFilterBook::default();
        if text.trim().is_empty() {
            return (book, Vec::new());
        }
        match book.import_json(text) {
            Ok((_, warnings)) => (book, warnings),
            Err(e) => (SavedFilterBook::default(), vec![e]),
        }
    }
}

// ------------------------------------------------------------ planner drag model

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlannerMove {
    MoveByMinutes(i64),
    MoveByDays(i64),
    ResizeEndByMinutes(i64),
    SetWindow(DateTime, DateTime),
}

impl PlannerMove {
    /// Keyboard alternative labels (arrow-key moves).
    pub fn keyboard_label(self) -> &'static str {
        match self {
            PlannerMove::MoveByMinutes(m) if m < 0 => "Left: 15 minutes earlier",
            PlannerMove::MoveByMinutes(_) => "Right: 15 minutes later",
            PlannerMove::MoveByDays(d) if d < 0 => "Up: previous day",
            PlannerMove::MoveByDays(_) => "Down: next day",
            PlannerMove::ResizeEndByMinutes(m) if m < 0 => "Shift+Left: shorten 15 minutes",
            PlannerMove::ResizeEndByMinutes(_) => "Shift+Right: lengthen 15 minutes",
            PlannerMove::SetWindow(_, _) => "drag to a new slot",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannerPlan {
    pub event_id: String,
    pub title: String,
    pub old_start: DateTime,
    pub old_end: DateTime,
    pub new_start: DateTime,
    pub new_end: DateTime,
    pub conflicts: Vec<String>,
    pub recurring_note: Option<&'static str>,
}

impl PlannerPlan {
    pub fn summary(&self) -> String {
        format!(
            "move {:?} {}..{} -> {}..{}: {} conflict(s){}",
            self.title,
            self.old_start.iso(),
            self.old_end.iso(),
            self.new_start.iso(),
            self.new_end.iso(),
            self.conflicts.len(),
            self.recurring_note
                .map(|n| format!("; {n}"))
                .unwrap_or_default()
        )
    }
}

/// Plan a planner move/resize with conflict re-check
/// against other busy events in the new window. Plan only;
/// apply is confirmed and refuses on conflict unless forced.
pub fn plan_planner_move(
    store: &CalendarStore,
    event_id: &str,
    mv: PlannerMove,
) -> Result<PlannerPlan, String> {
    let event = store
        .event(event_id)
        .ok_or_else(|| format!("no event {event_id}"))?;
    let (new_start, new_end) = match mv {
        PlannerMove::MoveByMinutes(m) => (event.start.add_minutes(m), event.end.add_minutes(m)),
        PlannerMove::MoveByDays(d) => (event.start.add_days(d), event.end.add_days(d)),
        PlannerMove::ResizeEndByMinutes(m) => (event.start, event.end.add_minutes(m)),
        PlannerMove::SetWindow(start, end) => (start, end),
    };
    if new_end <= new_start {
        return Err("new window end must be after start (minimum duration)".into());
    }
    let mut conflicts = Vec::new();
    for other in &store.events {
        if other.id == event_id || other.status == EventStatus::Cancelled || !other.busy {
            continue;
        }
        if other.start < new_end && new_start < other.end {
            conflicts.push(format!(
                "{:?} {}..{}",
                clean(&other.title, 80),
                other.start.iso(),
                other.end.iso()
            ));
        }
    }
    Ok(PlannerPlan {
        event_id: event_id.into(),
        title: clean(&event.title, 120),
        old_start: event.start,
        old_end: event.end,
        new_start,
        new_end,
        conflicts,
        recurring_note: if event.recurrence.is_some() {
            Some("recurring series: this moves the series master; split the series for one occurrence")
        } else {
            None
        },
    })
}

pub fn apply_planner_move(
    store: &mut CalendarStore,
    plan: &PlannerPlan,
    confirmed: bool,
    force_conflicts: bool,
) -> Result<String, String> {
    if !confirmed {
        return Err("planner move needs confirmation".into());
    }
    if !plan.conflicts.is_empty() && !force_conflicts {
        return Err(format!(
            "move conflicts with {}; confirm again to force",
            plan.conflicts.join(", ")
        ));
    }
    let event = store
        .events
        .iter_mut()
        .find(|e| e.id == plan.event_id)
        .ok_or_else(|| format!("no event {}", plan.event_id))?;
    // Stale-plan guard: event must still be where the plan saw it.
    if event.start != plan.old_start || event.end != plan.old_end {
        return Err("event changed since the plan; re-plan the move".into());
    }
    event.start = plan.new_start;
    event.end = plan.new_end;
    event.sequence = event.sequence.saturating_add(1);
    Ok(format!(
        "moved {:?} to {}",
        plan.title,
        plan.new_start.iso()
    ))
}

/// Multi-day planner rows: occurrences grouped by day for
/// `days` days from `from` (week planner = 7).
pub fn planner_days(store: &CalendarStore, from: Date, days: usize) -> Vec<(Date, Vec<String>)> {
    let days = days.clamp(1, 31);
    let start = DateTime::midnight(from);
    let occurrences = store.occurrences_between(start, start.add_days(days as i64));
    (0..days)
        .map(|offset| {
            let day = from.add_days(offset as i64);
            let rows = occurrences
                .iter()
                .filter(|o| o.start.date == day)
                .map(|o| {
                    if o.all_day {
                        format!("all day {}", clean(&o.title, 80))
                    } else {
                        format!(
                            "{}-{} {}",
                            o.start.time.hhmm(),
                            o.end.time.hhmm(),
                            clean(&o.title, 80)
                        )
                    }
                })
                .collect();
            (day, rows)
        })
        .collect()
}

// ------------------------------------------------------------ timezone travel mode

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TravelMode {
    pub home_zone: String,
    pub travel_zone: String,
    pub enabled: bool,
}

impl Default for TravelMode {
    fn default() -> Self {
        TravelMode {
            home_zone: "America/New_York".into(),
            travel_zone: "Europe/London".into(),
            enabled: false,
        }
    }
}

impl TravelMode {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for (label, zone) in [("home", &self.home_zone), ("travel", &self.travel_zone)] {
            let tz = TimeZone::named(zone.clone());
            if tz.kind == TzKind::NamedUnresolved {
                problems.push(format!(
                    "{label} zone {zone:?} is not in the embedded tz table"
                ));
            }
        }
        problems
    }
    pub fn summary(&self) -> String {
        format!(
            "travel mode {}: home {}, travel {}",
            if self.enabled { "on" } else { "off" },
            self.home_zone,
            self.travel_zone
        )
    }
    pub fn export_json(&self) -> String {
        format!(
            "{{\"home_zone\":{},\"travel_zone\":{},\"enabled\":{}}}",
            q(&self.home_zone),
            q(&self.travel_zone),
            self.enabled
        )
    }
    pub fn deserialize(text: &str) -> (TravelMode, Vec<String>) {
        if text.trim().is_empty() {
            return (TravelMode::default(), Vec::new());
        }
        let parsed = parse_json(text).map_err(|e| e.to_string());
        match parsed {
            Ok(json) => {
                let get = |k: &str, fallback: &str| match json.get(k) {
                    Some(JVal::Str(s)) if !s.is_empty() => s.clone(),
                    _ => fallback.to_string(),
                };
                let mode = TravelMode {
                    home_zone: get("home_zone", "America/New_York"),
                    travel_zone: get("travel_zone", "Europe/London"),
                    enabled: matches!(json.get("enabled"), Some(JVal::Bool(true))),
                };
                let warnings = mode.validate();
                (mode, warnings)
            }
            Err(e) => (TravelMode::default(), vec![e]),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualZoneTime {
    pub event_id: String,
    pub title: String,
    pub home_label: String,
    pub travel_label: String,
    pub note: &'static str,
}

impl DualZoneTime {
    pub fn summary(&self) -> String {
        format!(
            "{}: home {} | travel {} ({})",
            self.title, self.home_label, self.travel_label, self.note
        )
    }
}

/// Show one event in home + travel zones. All-day and
/// floating events are never converted (labelled as such);
/// unresolved zones stay wall time, honestly labelled.
pub fn dual_zone_time(event: &Event, mode: &TravelMode) -> DualZoneTime {
    if event.all_day {
        return DualZoneTime {
            event_id: event.id.clone(),
            title: clean(&event.title, 120),
            home_label: format!("{} (all day)", event.start.date.iso()),
            travel_label: format!("{} (all day)", event.start.date.iso()),
            note: "all-day dates do not shift with timezone",
        };
    }
    if event.timezone.kind == TzKind::Floating {
        return DualZoneTime {
            event_id: event.id.clone(),
            title: clean(&event.title, 120),
            home_label: format!("{} floating", event.start.iso()),
            travel_label: format!("{} floating", event.start.iso()),
            note: "floating wall time is the same everywhere",
        };
    }
    let convert = |zone_id: &str| -> String {
        let zone = TimeZone::named(zone_id.to_string());
        match event.timezone.wall_to_utc(event.start) {
            Some(utc) => match zone.utc_to_wall(utc) {
                Some(wall) => format!("{} {}", wall.iso(), zone_id),
                None => format!("{} {} (offset unresolved)", event.start.iso(), zone_id),
            },
            None => format!("{} {} (event zone unresolved)", event.start.iso(), zone_id),
        }
    };
    DualZoneTime {
        event_id: event.id.clone(),
        title: clean(&event.title, 120),
        home_label: convert(&mode.home_zone),
        travel_label: convert(&mode.travel_zone),
        note: "converted via embedded tz rules",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TravelLegKind {
    Departure,
    Arrival,
}

impl TravelLegKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TravelLegKind::Departure => "departure",
            TravelLegKind::Arrival => "arrival",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TravelLeg {
    pub kind: TravelLegKind,
    pub airport_code: String,
    pub city: String,
    pub at: DateTime,
    pub zone: String,
}

impl TravelLeg {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let code = self.airport_code.trim();
        if code.len() != 3 || !code.chars().all(|c| c.is_ascii_uppercase()) {
            problems.push(format!(
                "airport code {code:?} must be 3 uppercase letters (IATA)"
            ));
        }
        if TimeZone::named(self.zone.clone()).kind == TzKind::NamedUnresolved {
            problems.push(format!(
                "zone {:?} is not in the embedded tz table",
                self.zone
            ));
        }
        problems
    }
    pub fn summary(&self) -> String {
        format!(
            "{} {} ({}) {} {}",
            self.kind.as_str(),
            self.airport_code,
            self.city,
            self.at.iso(),
            self.zone
        )
    }
    /// Event title/category the leg would create.
    pub fn event_title(&self) -> String {
        format!(
            "{} {} {}",
            if self.kind == TravelLegKind::Departure {
                "Depart"
            } else {
                "Arrive"
            },
            self.airport_code,
            self.city
        )
    }
}

// ------------------------------------------------------------ reminder escalation

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscalationState {
    Pending,
    Snoozed,
    Dismissed,
    Overdue,
}

impl EscalationState {
    pub fn as_str(self) -> &'static str {
        match self {
            EscalationState::Pending => "pending",
            EscalationState::Snoozed => "snoozed",
            EscalationState::Dismissed => "dismissed",
            EscalationState::Overdue => "overdue",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReminderEscalation {
    pub event_id: String,
    pub title: String,
    pub trigger: DateTime,
    pub minutes_before: i64,
    pub state: EscalationState,
    pub snooze_until: Option<DateTime>,
    pub level: u32,
}

impl ReminderEscalation {
    pub fn summary(&self) -> String {
        format!(
            "{}: {:?} reminder {} min before, trigger {}, level {}{}",
            self.state.as_str(),
            self.title,
            self.minutes_before,
            self.trigger.iso(),
            self.level,
            self.snooze_until
                .map(|t| format!(", snoozed until {}", t.iso()))
                .unwrap_or_default()
        )
    }
}

/// Escalation rows from every reminder on upcoming events:
/// multiple reminders per event each get a row; past
/// triggers not dismissed/snoozed are overdue.
pub fn reminder_escalations(
    store: &CalendarStore,
    now: DateTime,
    horizon_days: i64,
    states: &EscalationBook,
) -> Vec<ReminderEscalation> {
    let mut rows = Vec::new();
    for event in &store.events {
        if event.status == EventStatus::Cancelled {
            continue;
        }
        if event.start < now.add_days(-7) || event.start > now.add_days(horizon_days.max(1)) {
            continue;
        }
        for reminder in &event.reminders {
            let Some(minutes_before) = reminder.minutes_before() else {
                continue;
            };
            let trigger = event.start.add_minutes(-minutes_before);
            let key = EscalationBook::key(&event.id, minutes_before);
            let (state, snooze_until, level) = match states.entries.iter().find(|e| e.key == key) {
                Some(entry) if entry.dismissed => (EscalationState::Dismissed, None, entry.level),
                Some(entry) if entry.snooze_until.is_some_and(|until| until > now) => {
                    (EscalationState::Snoozed, entry.snooze_until, entry.level)
                }
                Some(entry) => (
                    if trigger <= now {
                        EscalationState::Overdue
                    } else {
                        EscalationState::Pending
                    },
                    None,
                    entry.level,
                ),
                None => (
                    if trigger <= now {
                        EscalationState::Overdue
                    } else {
                        EscalationState::Pending
                    },
                    None,
                    0,
                ),
            };
            rows.push(ReminderEscalation {
                event_id: event.id.clone(),
                title: clean(&event.title, 120),
                trigger,
                minutes_before,
                state,
                snooze_until,
                level,
            });
        }
    }
    rows.sort_by(|a, b| {
        a.trigger
            .cmp(&b.trigger)
            .then_with(|| a.title.cmp(&b.title))
    });
    rows.truncate(MAX_ESCALATIONS);
    rows
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscalationEntry {
    pub key: String,
    pub dismissed: bool,
    pub snooze_until: Option<DateTime>,
    pub level: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EscalationBook {
    pub entries: Vec<EscalationEntry>,
}

impl EscalationBook {
    pub fn key(event_id: &str, minutes_before: i64) -> String {
        format!("{event_id}|{minutes_before}")
    }
    fn entry_mut(&mut self, event_id: &str, minutes_before: i64) -> &mut EscalationEntry {
        let key = Self::key(event_id, minutes_before);
        if let Some(pos) = self.entries.iter().position(|e| e.key == key) {
            return &mut self.entries[pos];
        }
        self.entries.push(EscalationEntry {
            key,
            dismissed: false,
            snooze_until: None,
            level: 0,
        });
        self.entries.last_mut().expect("just pushed")
    }
    pub fn snooze(
        &mut self,
        event_id: &str,
        minutes_before: i64,
        until: DateTime,
        now: DateTime,
    ) -> Result<String, String> {
        if until <= now {
            return Err("snooze time must be in the future".into());
        }
        if self.entries.len() >= MAX_ESCALATIONS {
            return Err("too many escalation entries".into());
        }
        let entry = self.entry_mut(event_id, minutes_before);
        entry.snooze_until = Some(until);
        entry.dismissed = false;
        entry.level = entry.level.saturating_add(1);
        Ok(format!(
            "snoozed {event_id} reminder until {} (escalation level {})",
            until.iso(),
            entry.level
        ))
    }
    pub fn dismiss(&mut self, event_id: &str, minutes_before: i64) -> String {
        let entry = self.entry_mut(event_id, minutes_before);
        entry.dismissed = true;
        entry.snooze_until = None;
        format!("dismissed {event_id} reminder")
    }
    pub fn summary(&self) -> String {
        format!(
            "{} escalation entr{} (snooze/dismiss state)",
            self.entries.len(),
            if self.entries.len() == 1 { "y" } else { "ies" }
        )
    }
    pub fn export_json(&self) -> String {
        let rows: Vec<String> = self
            .entries
            .iter()
            .map(|e| {
                format!(
                    "{{\"key\":{},\"dismissed\":{},\"snooze_until_unix\":{},\"level\":{}}}",
                    q(&e.key),
                    e.dismissed,
                    e.snooze_until
                        .map(|t| t.epoch_seconds_as_utc().to_string())
                        .unwrap_or_else(|| "null".into()),
                    e.level
                )
            })
            .collect();
        format!("{{\"escalations\":[{}]}}", rows.join(","))
    }
    pub fn import_json(&mut self, text: &str) -> Result<(usize, Vec<String>), String> {
        if text.len() > MAX_LEAP33_JSON_BYTES {
            return Err("escalation JSON too large".into());
        }
        let json = parse_json(text).map_err(|e| e.to_string())?;
        let rows = match json.get("escalations") {
            Some(JVal::Arr(rows)) => rows.clone(),
            _ => return Err("expected {\"escalations\":[...]}".into()),
        };
        let mut added = 0;
        for row in rows.iter().take(MAX_ESCALATIONS) {
            let key = match row.get("key") {
                Some(JVal::Str(s)) => s.clone(),
                _ => continue,
            };
            if key.is_empty() || self.entries.iter().any(|e| e.key == key) {
                continue;
            }
            self.entries.push(EscalationEntry {
                key,
                dismissed: matches!(row.get("dismissed"), Some(JVal::Bool(true))),
                snooze_until: match row.get("snooze_until_unix") {
                    Some(JVal::Num(n)) => Some(DateTime::from_epoch_seconds_utc(*n as i64)),
                    _ => None,
                },
                level: match row.get("level") {
                    Some(JVal::Num(n)) => (*n).clamp(0.0, 1000.0) as u32,
                    _ => 0,
                },
            });
            added += 1;
        }
        Ok((added, Vec::new()))
    }
    pub fn deserialize(text: &str) -> (EscalationBook, Vec<String>) {
        let mut book = EscalationBook::default();
        if text.trim().is_empty() {
            return (book, Vec::new());
        }
        match book.import_json(text) {
            Ok((_, warnings)) => (book, warnings),
            Err(e) => (EscalationBook::default(), vec![e]),
        }
    }
}

/// Combined Leap-33 persisted state (attachments, saved
/// filters, travel mode, escalations) as one meta JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Leap33State {
    pub attachments: AttachmentBook,
    pub saved_filters: SavedFilterBook,
    pub travel: TravelMode,
    pub escalations: EscalationBook,
}

impl Leap33State {
    pub fn export_json(&self) -> String {
        format!(
            "{{\"attachments\":{},\"saved_filters\":{},\"travel\":{},\"escalations\":{}}}",
            self.attachments.export_json(),
            self.saved_filters.export_json(),
            self.travel.export_json(),
            self.escalations.export_json()
        )
    }
    pub fn deserialize(text: &str) -> (Leap33State, Vec<String>) {
        if text.trim().is_empty() {
            return (Leap33State::default(), Vec::new());
        }
        // Sub-books each re-validate their own JSON; the
        // wrapper is split by re-serializing parsed values
        // is overkill, so store each section by searching
        // for its top-level object via the JSON parser and
        // feeding the raw slice back is fragile. Instead the
        // wrapper format embeds each book's JSON as an
        // object; deserialize by parsing once and handing
        // each book a reconstructed document.
        match parse_json(text) {
            Ok(json) => {
                let mut warnings = Vec::new();
                let section = |key: &str| -> String {
                    match json.get(key) {
                        Some(value) => jval_to_json(value),
                        None => String::new(),
                    }
                };
                let (attachments, w) = AttachmentBook::deserialize(&section("attachments"));
                warnings.extend(w);
                let (saved_filters, w) = SavedFilterBook::deserialize(&section("saved_filters"));
                warnings.extend(w);
                let (travel, w) = TravelMode::deserialize(&section("travel"));
                warnings.extend(w);
                let (escalations, w) = EscalationBook::deserialize(&section("escalations"));
                warnings.extend(w);
                (
                    Leap33State {
                        attachments,
                        saved_filters,
                        travel,
                        escalations,
                    },
                    warnings,
                )
            }
            Err(e) => (Leap33State::default(), vec![e.to_string()]),
        }
    }
    pub fn summary(&self) -> String {
        format!(
            "{}; {}; {}; {}",
            self.attachments.summary(),
            self.saved_filters.summary(),
            self.travel.summary(),
            self.escalations.summary()
        )
    }
}

fn jval_to_json(value: &JVal) -> String {
    match value {
        JVal::Null => "null".into(),
        JVal::Bool(b) => b.to_string(),
        JVal::Num(n) => {
            if n.fract() == 0.0 && n.abs() < 9e15 {
                format!("{}", *n as i64)
            } else {
                format!("{n}")
            }
        }
        JVal::Str(s) => q(s),
        JVal::Arr(items) => format!(
            "[{}]",
            items.iter().map(jval_to_json).collect::<Vec<_>>().join(",")
        ),
        JVal::Obj(pairs) => format!(
            "{{{}}}",
            pairs
                .iter()
                .map(|(k, v)| format!("{}:{}", q(k), jval_to_json(v)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::demo_store;
    use crate::model::Reminder;

    fn focus() -> Date {
        Date::new(2026, 12, 15).unwrap()
    }

    #[test]
    fn picker_and_invitee_creation() {
        let store = demo_store(focus());
        let candidates = booking_candidates(&store, DateTime::midnight(focus()), 6);
        assert!(!candidates.is_empty());
        let resources = ResourceBook::demo();
        let plan = plan_picker_booking(
            &resources,
            &store,
            &candidates[0].event_id,
            "room-board",
            None,
        )
        .unwrap();
        assert!(plan.summary().contains("conflict"));
        let mut book = SharingBook::default();
        assert!(create_invitee(
            &mut book,
            "work",
            "not-an-email",
            SharePermission::Viewer,
            false
        )
        .is_err());
        assert!(create_invitee(
            &mut book,
            "work",
            "new@example.com",
            SharePermission::Owner,
            false
        )
        .is_err());
        let out = create_invitee(
            &mut book,
            "work",
            "New@Example.com",
            SharePermission::Editor,
            true,
        )
        .unwrap();
        assert!(out.contains("no invite sent"), "{out}");
        assert!(create_invitee(
            &mut book,
            "work",
            "new@example.com",
            SharePermission::Viewer,
            false
        )
        .is_err());
        assert_eq!(
            next_invitee_role(SharePermission::Editor),
            SharePermission::FreeBusyOnly
        );
        assert_ne!(
            next_invitee_role(SharePermission::FreeBusyOnly),
            SharePermission::Owner
        );
    }

    #[test]
    fn attachments_caps_ics_and_round_trip() {
        let mut book = AttachmentBook::default();
        book.add(EventAttachment {
            event_id: "e1".into(),
            name: "agenda.pdf".into(),
            media_type: "application/pdf".into(),
            reference: Some("https://example.com/agenda.pdf".into()),
            inline: Vec::new(),
            size_bytes: 12_345,
            scan_state: ScanState::Unknown,
        })
        .unwrap();
        book.add(EventAttachment {
            event_id: "e1".into(),
            name: "notes.txt".into(),
            media_type: "text/plain".into(),
            reference: None,
            inline: b"hello".to_vec(),
            size_bytes: 0,
            scan_state: ScanState::Unknown,
        })
        .unwrap();
        assert!(book.attachments[0].summary().contains("unknown"));
        assert!(book.attachments[0]
            .to_ics_attach()
            .starts_with("ATTACH:https://"));
        assert!(book.attachments[1]
            .to_ics_attach()
            .contains("ENCODING=BASE64"));
        assert!(book
            .add(EventAttachment {
                event_id: "e1".into(),
                name: "big.bin".into(),
                media_type: "application/octet-stream".into(),
                reference: None,
                inline: vec![0u8; MAX_INLINE_ATTACHMENT_BYTES + 1],
                size_bytes: 0,
                scan_state: ScanState::Unknown,
            })
            .is_err());
        let (back, warnings) = AttachmentBook::deserialize(&book.export_json());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back.attachments.len(), 2);
        assert_eq!(back.attachments[1].inline, b"hello".to_vec());
    }

    #[test]
    fn filters_search_and_saved_sets() {
        let store = demo_store(focus());
        let filter = EventFilter {
            text: "standup".into(),
            ..EventFilter::default()
        };
        let hits = search_events_filtered(&store, &filter, 50);
        assert!(!hits.is_empty());
        assert!(hits
            .iter()
            .all(|e| e.title.to_ascii_lowercase().contains("standup")));
        let ranged = EventFilter {
            from: Some(focus()),
            to: Some(focus().add_days(7)),
            ..EventFilter::default()
        };
        assert!(!search_events_filtered(&store, &ranged, 50).is_empty());
        let mut book = SavedFilterBook::default();
        book.upsert("Standups", filter).unwrap();
        let (back, warnings) = SavedFilterBook::deserialize(&book.export_json());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back.filters[0].filter.text, "standup");
    }

    #[test]
    fn planner_move_conflicts_and_apply() {
        let mut store = demo_store(focus());
        let event = store.events.iter().find(|e| !e.all_day).unwrap().clone();
        let plan = plan_planner_move(&store, &event.id, PlannerMove::MoveByMinutes(15)).unwrap();
        assert_eq!(plan.new_start, event.start.add_minutes(15));
        assert!(apply_planner_move(&mut store, &plan, false, false).is_err());
        let out = apply_planner_move(&mut store, &plan, true, true).unwrap();
        assert!(out.contains("moved"), "{out}");
        // Stale plan refused.
        assert!(apply_planner_move(&mut store, &plan, true, true).is_err());
        let days = planner_days(&store, focus(), 7);
        assert_eq!(days.len(), 7);
    }

    #[test]
    fn travel_dual_zone_and_legs() {
        let store = demo_store(focus());
        let mut event = store.events.iter().find(|e| !e.all_day).unwrap().clone();
        event.timezone = TimeZone::named("America/New_York");
        event.start = DateTime::at(focus(), 9, 0);
        let mode = TravelMode {
            home_zone: "America/New_York".into(),
            travel_zone: "Europe/London".into(),
            enabled: true,
        };
        let dual = dual_zone_time(&event, &mode);
        assert!(dual.home_label.contains("09:00"), "{}", dual.home_label);
        assert!(dual.travel_label.contains("14:00"), "{}", dual.travel_label);
        event.all_day = true;
        assert!(dual_zone_time(&event, &mode).note.contains("all-day"));
        let leg = TravelLeg {
            kind: TravelLegKind::Departure,
            airport_code: "JFK".into(),
            city: "New York".into(),
            at: DateTime::at(focus(), 18, 30),
            zone: "America/New_York".into(),
        };
        assert!(leg.validate().is_empty());
        assert_eq!(leg.event_title(), "Depart JFK New York");
        let bad = TravelLeg {
            airport_code: "jf".into(),
            ..leg.clone()
        };
        assert!(!bad.validate().is_empty());
    }

    #[test]
    fn escalation_snooze_dismiss_overdue() {
        let mut store = demo_store(focus());
        let now = DateTime::at(focus(), 12, 0);
        // Seed an event tomorrow with two reminders, one
        // already past its trigger relative to a later now.
        let mut event = store.events[0].clone();
        event.id = "esc-1".into();
        event.title = "Escalation demo".into();
        event.start = DateTime::at(focus().add_days(1), 9, 0);
        event.end = DateTime::at(focus().add_days(1), 10, 0);
        event.reminders = vec![Reminder::display(1440), Reminder::display(15)];
        event.recurrence = None;
        store.events.push(event);
        let mut book = EscalationBook::default();
        let rows = reminder_escalations(&store, now, 7, &book);
        let mine: Vec<_> = rows.iter().filter(|r| r.event_id == "esc-1").collect();
        assert_eq!(mine.len(), 2, "{rows:?}");
        assert!(mine.iter().any(|r| r.state == EscalationState::Overdue));
        book.snooze("esc-1", 1440, now.add_days(1), now).unwrap();
        book.dismiss("esc-1", 15);
        let rows = reminder_escalations(&store, now, 7, &book);
        let mine: Vec<_> = rows.iter().filter(|r| r.event_id == "esc-1").collect();
        assert!(mine.iter().any(|r| r.state == EscalationState::Snoozed));
        assert!(mine.iter().any(|r| r.state == EscalationState::Dismissed));
        let state = Leap33State {
            escalations: book,
            ..Leap33State::default()
        };
        let (back, warnings) = Leap33State::deserialize(&state.export_json());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back.escalations.entries.len(), 2);
    }
}
