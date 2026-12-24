//! Calendar Leap-32: rooms & resources, shared-calendar
//! permissions completion, and year view + activity
//! heatmap.
//!
//! Audit substitutions: sharing grants already existed
//! (`sharing::ShareList`, owner/editor/viewer/free-busy);
//! Leap-32 adds invitee status, delegation (act-on-behalf)
//! state, permission decision preview, and revoke plans
//! with honest no-server-sync labelling. A basic year view
//! already existed (`views::year_view`); Leap-32 adds the
//! activity heatmap model (per-day intensity, busiest-day
//! stats, streaks, category filter) feeding the year
//! surface. Resources are new: a local directory, bookings
//! attached to events, conflict detection, availability
//! timelines, and a booking-request plan. Nothing is sent
//! automatically; there is no iTIP/resource server here
//! and every surface says so.

use crate::datetime::{Date, DateTime};
use crate::jscalendar::{parse_json, JVal};
use crate::leap31::{ContactDate, ContactDateKind};
use crate::model::{CalendarStore, EventStatus};
use crate::sharing::{ShareList, SharePermission};

pub const MAX_RESOURCES: usize = 256;
pub const MAX_BOOKINGS: usize = 4096;
pub const MAX_INVITEES: usize = 512;
pub const MAX_LEAP32_JSON_BYTES: usize = 512 * 1024;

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

// ------------------------------------------------------------ resources

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceKind {
    Room,
    Equipment,
    Vehicle,
    Other,
}

impl ResourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ResourceKind::Room => "room",
            ResourceKind::Equipment => "equipment",
            ResourceKind::Vehicle => "vehicle",
            ResourceKind::Other => "other",
        }
    }
    pub fn parse(s: &str) -> ResourceKind {
        match s.trim().to_ascii_lowercase().as_str() {
            "room" => ResourceKind::Room,
            "equipment" => ResourceKind::Equipment,
            "vehicle" => ResourceKind::Vehicle,
            _ => ResourceKind::Other,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    pub id: String,
    pub name: String,
    pub kind: ResourceKind,
    pub capacity: u32,
    pub location: String,
    pub features: Vec<String>,
    /// Booking address (room mailbox) when known; requests
    /// are plans only, never sent automatically.
    pub booking_address: String,
}

impl Resource {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.id.trim().is_empty() {
            problems.push("resource has no id".into());
        }
        if clean(&self.name, 120).is_empty() {
            problems.push("resource name is empty".into());
        }
        if self.capacity > 100_000 {
            problems.push("capacity is implausible".into());
        }
        if !self.booking_address.is_empty() && !self.booking_address.contains('@') {
            problems.push("booking address must be an e-mail address".into());
        }
        problems
    }
    pub fn summary(&self) -> String {
        format!(
            "{} ({}, seats {}, {}){}",
            self.name,
            self.kind.as_str(),
            self.capacity,
            if self.location.is_empty() {
                "no location"
            } else {
                &self.location
            },
            if self.features.is_empty() {
                String::new()
            } else {
                format!(" [{}]", self.features.join(", "))
            }
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BookingStatus {
    Requested,
    ConfirmedLocal,
    DeclinedLocal,
    Cancelled,
}

impl BookingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BookingStatus::Requested => "requested (plan only, not sent)",
            BookingStatus::ConfirmedLocal => "confirmed locally",
            BookingStatus::DeclinedLocal => "declined locally",
            BookingStatus::Cancelled => "cancelled",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceBooking {
    pub id: String,
    pub resource_id: String,
    pub event_id: String,
    pub title: String,
    pub start: DateTime,
    pub end: DateTime,
    pub status: BookingStatus,
}

impl ResourceBooking {
    pub fn overlaps(&self, start: DateTime, end: DateTime) -> bool {
        self.status != BookingStatus::Cancelled
            && self.status != BookingStatus::DeclinedLocal
            && self.start < end
            && start < self.end
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceBook {
    pub resources: Vec<Resource>,
    pub bookings: Vec<ResourceBooking>,
    next_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceConflict {
    pub resource_id: String,
    pub resource_name: String,
    pub existing_event_id: String,
    pub existing_title: String,
    pub overlap_start: DateTime,
    pub overlap_end: DateTime,
}

impl ResourceConflict {
    pub fn summary(&self) -> String {
        format!(
            "{} is already booked by {:?} overlapping {} to {}",
            self.resource_name,
            self.existing_title,
            self.overlap_start.date.iso(),
            self.overlap_end.date.iso()
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookingPlan {
    pub resource_id: String,
    pub event_id: String,
    pub conflicts: Vec<ResourceConflict>,
    pub capacity_ok: bool,
    pub request_text: String,
    pub execution_label: &'static str,
}

impl BookingPlan {
    pub fn summary(&self) -> String {
        format!(
            "book {} for {}: {} conflict(s), capacity {}; {}",
            self.resource_id,
            self.event_id,
            self.conflicts.len(),
            if self.capacity_ok { "ok" } else { "too small" },
            self.execution_label
        )
    }
}

impl ResourceBook {
    pub fn demo() -> ResourceBook {
        let mut book = ResourceBook::default();
        for (id, name, kind, capacity, location, features) in [
            (
                "room-board",
                "Boardroom",
                ResourceKind::Room,
                12,
                "Floor 2",
                vec!["screen", "video"],
            ),
            (
                "room-focus",
                "Focus room",
                ResourceKind::Room,
                4,
                "Floor 2",
                vec!["whiteboard"],
            ),
            (
                "equip-projector",
                "Projector cart",
                ResourceKind::Equipment,
                0,
                "Storage",
                vec!["hdmi"],
            ),
        ] {
            let _ = book.add_resource(Resource {
                id: id.into(),
                name: name.into(),
                kind,
                capacity,
                location: location.into(),
                features: features.into_iter().map(str::to_string).collect(),
                booking_address: format!("{id}@example.com"),
            });
        }
        book
    }
    pub fn add_resource(&mut self, mut resource: Resource) -> Result<String, String> {
        resource.name = clean(&resource.name, 120);
        resource.location = clean(&resource.location, 160);
        resource.features = resource
            .features
            .iter()
            .map(|f| clean(f, 60))
            .filter(|f| !f.is_empty())
            .take(16)
            .collect();
        let problems = resource.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if self.resources.len() >= MAX_RESOURCES {
            return Err("too many resources".into());
        }
        if self.resources.iter().any(|r| r.id == resource.id) {
            return Err(format!("resource {:?} already exists", resource.id));
        }
        let id = resource.id.clone();
        self.resources.push(resource);
        Ok(id)
    }
    pub fn resource(&self, id: &str) -> Option<&Resource> {
        self.resources.iter().find(|r| r.id == id)
    }
    pub fn conflicts_for(
        &self,
        resource_id: &str,
        start: DateTime,
        end: DateTime,
        exclude_event_id: &str,
    ) -> Vec<ResourceConflict> {
        let name = self
            .resource(resource_id)
            .map(|r| r.name.clone())
            .unwrap_or_else(|| resource_id.to_string());
        self.bookings
            .iter()
            .filter(|b| {
                b.resource_id == resource_id
                    && b.event_id != exclude_event_id
                    && b.overlaps(start, end)
            })
            .map(|b| ResourceConflict {
                resource_id: resource_id.into(),
                resource_name: name.clone(),
                existing_event_id: b.event_id.clone(),
                existing_title: b.title.clone(),
                overlap_start: if b.start > start { b.start } else { start },
                overlap_end: if b.end < end { b.end } else { end },
            })
            .collect()
    }
    /// Booking-request plan (iTIP-free local model). The
    /// request text is for the user to send; nothing is
    /// sent automatically.
    pub fn plan_booking(
        &self,
        resource_id: &str,
        event_id: &str,
        title: &str,
        start: DateTime,
        end: DateTime,
        attendees: u32,
    ) -> Result<BookingPlan, String> {
        let resource = self
            .resource(resource_id)
            .ok_or_else(|| format!("no resource {resource_id}"))?;
        if end <= start {
            return Err("booking end must be after start".into());
        }
        let conflicts = self.conflicts_for(resource_id, start, end, event_id);
        Ok(BookingPlan {
            resource_id: resource_id.into(),
            event_id: event_id.into(),
            capacity_ok: resource.capacity == 0 || attendees <= resource.capacity,
            request_text: format!(
                "Resource request: {} for {:?} on {} ({} attendee(s)). Please confirm availability.",
                resource.summary(),
                clean(title, 120),
                start.date.iso(),
                attendees
            ),
            conflicts,
            execution_label: "plan only; no request is sent automatically (no resource server)",
        })
    }
    /// Confirmed local booking. Refuses on conflict unless
    /// `force` (the confirming surface shows conflicts
    /// first). Feeds the same overlap shape Leap-29
    /// conflict assessment uses for events.
    pub fn book(
        &mut self,
        resource_id: &str,
        event_id: &str,
        title: &str,
        start: DateTime,
        end: DateTime,
        force: bool,
    ) -> Result<String, String> {
        if self.bookings.len() >= MAX_BOOKINGS {
            return Err("too many bookings".into());
        }
        let plan = self.plan_booking(resource_id, event_id, title, start, end, 0)?;
        if !plan.conflicts.is_empty() && !force {
            return Err(plan.conflicts[0].summary());
        }
        self.next_id += 1;
        let id = format!("booking-{}", self.next_id);
        self.bookings.push(ResourceBooking {
            id: id.clone(),
            resource_id: resource_id.into(),
            event_id: event_id.into(),
            title: clean(title, 160),
            start,
            end,
            status: BookingStatus::ConfirmedLocal,
        });
        Ok(id)
    }
    pub fn cancel_booking(&mut self, booking_id: &str) -> bool {
        if let Some(b) = self.bookings.iter_mut().find(|b| b.id == booking_id) {
            b.status = BookingStatus::Cancelled;
            true
        } else {
            false
        }
    }
    /// Availability timeline rows for one resource/day:
    /// (start, end, title-or-free).
    pub fn availability_day(
        &self,
        resource_id: &str,
        day: Date,
    ) -> Vec<(DateTime, DateTime, String)> {
        let day_start = DateTime::midnight(day);
        let day_end = day_start.add_days(1);
        let mut booked: Vec<&ResourceBooking> = self
            .bookings
            .iter()
            .filter(|b| b.resource_id == resource_id && b.overlaps(day_start, day_end))
            .collect();
        booked.sort_by_key(|b| b.start);
        let mut rows = Vec::new();
        let mut cursor = day_start;
        for b in booked {
            let start = if b.start > day_start {
                b.start
            } else {
                day_start
            };
            let end = if b.end < day_end { b.end } else { day_end };
            if cursor < start {
                rows.push((cursor, start, "free".into()));
            }
            rows.push((start, end, b.title.clone()));
            if end > cursor {
                cursor = end;
            }
        }
        if cursor < day_end {
            rows.push((cursor, day_end, "free".into()));
        }
        rows
    }
    pub fn summary(&self) -> String {
        format!(
            "{} resource(s), {} booking(s); local model, no resource server",
            self.resources.len(),
            self.bookings
                .iter()
                .filter(|b| b.status == BookingStatus::ConfirmedLocal)
                .count()
        )
    }
    pub fn export_json(&self) -> String {
        let resources: Vec<String> = self
            .resources
            .iter()
            .map(|r| {
                format!(
                    "{{\"id\":{},\"name\":{},\"kind\":{},\"capacity\":{},\"location\":{},\"features\":[{}],\"booking_address\":{}}}",
                    q(&r.id),
                    q(&r.name),
                    q(r.kind.as_str()),
                    r.capacity,
                    q(&r.location),
                    r.features.iter().map(|f| q(f)).collect::<Vec<_>>().join(","),
                    q(&r.booking_address)
                )
            })
            .collect();
        let bookings: Vec<String> = self
            .bookings
            .iter()
            .map(|b| {
                format!(
                    "{{\"id\":{},\"resource_id\":{},\"event_id\":{},\"title\":{},\"start_unix\":{},\"end_unix\":{},\"status\":{}}}",
                    q(&b.id), q(&b.resource_id), q(&b.event_id), q(&b.title),
                    b.start.epoch_seconds_as_utc(), b.end.epoch_seconds_as_utc(),
                    q(match b.status {
                        BookingStatus::Requested => "requested",
                        BookingStatus::ConfirmedLocal => "confirmed",
                        BookingStatus::DeclinedLocal => "declined",
                        BookingStatus::Cancelled => "cancelled",
                    })
                )
            })
            .collect();
        format!(
            "{{\"resources\":[{}],\"bookings\":[{}]}}",
            resources.join(","),
            bookings.join(",")
        )
    }
    pub fn import_json(&mut self, text: &str) -> Result<(usize, Vec<String>), String> {
        if text.len() > MAX_LEAP32_JSON_BYTES {
            return Err("resource JSON too large".into());
        }
        let json = parse_json(text).map_err(|e| e.to_string())?;
        let rows = match json.get("resources") {
            Some(JVal::Arr(rows)) => rows.clone(),
            _ => return Err("expected {\"resources\":[...]}".into()),
        };
        let mut added = 0;
        let mut warnings = Vec::new();
        for row in rows.iter().take(MAX_RESOURCES) {
            let get = |k: &str| match row.get(k) {
                Some(JVal::Str(s)) => s.clone(),
                _ => String::new(),
            };
            let features = match row.get("features") {
                Some(JVal::Arr(items)) => items
                    .iter()
                    .filter_map(|i| match i {
                        JVal::Str(s) => Some(s.clone()),
                        _ => None,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let capacity = match row.get("capacity") {
                Some(JVal::Num(n)) => (*n).clamp(0.0, 100_000.0) as u32,
                _ => 0,
            };
            match self.add_resource(Resource {
                id: get("id"),
                name: get("name"),
                kind: ResourceKind::parse(&get("kind")),
                capacity,
                location: get("location"),
                features,
                booking_address: get("booking_address"),
            }) {
                Ok(_) => added += 1,
                Err(e) => warnings.push(e),
            }
        }
        if let Some(JVal::Arr(rows)) = json.get("bookings") {
            for row in rows.iter().take(MAX_BOOKINGS) {
                let get = |k: &str| match row.get(k) {
                    Some(JVal::Str(s)) => s.clone(),
                    _ => String::new(),
                };
                let num = |k: &str| match row.get(k) {
                    Some(JVal::Num(n)) => *n as i64,
                    _ => 0,
                };
                let booking = ResourceBooking {
                    id: get("id"),
                    resource_id: get("resource_id"),
                    event_id: get("event_id"),
                    title: clean(&get("title"), 160),
                    start: DateTime::from_epoch_seconds_utc(num("start_unix")),
                    end: DateTime::from_epoch_seconds_utc(num("end_unix")),
                    status: match get("status").as_str() {
                        "confirmed" => BookingStatus::ConfirmedLocal,
                        "declined" => BookingStatus::DeclinedLocal,
                        "cancelled" => BookingStatus::Cancelled,
                        _ => BookingStatus::Requested,
                    },
                };
                if booking.end > booking.start
                    && self.resource(&booking.resource_id).is_some()
                    && !self.bookings.iter().any(|b| b.id == booking.id)
                {
                    self.bookings.push(booking);
                } else {
                    warnings.push(format!("skipped invalid booking {:?}", booking.id));
                }
            }
        }
        Ok((added, warnings))
    }
    /// Persisted form re-validated on load.
    pub fn deserialize(text: &str) -> (ResourceBook, Vec<String>) {
        let mut book = ResourceBook::default();
        if text.trim().is_empty() {
            return (ResourceBook::demo(), Vec::new());
        }
        match book.import_json(text) {
            Ok((_, warnings)) => (book, warnings),
            Err(e) => (ResourceBook::demo(), vec![e]),
        }
    }
}

// ------------------------------------------------------------ sharing completion

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteStatus {
    Invited,
    Accepted,
    Declined,
    Revoked,
    Expired,
}

impl InviteStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            InviteStatus::Invited => "invited (local record; nothing sent)",
            InviteStatus::Accepted => "accepted",
            InviteStatus::Declined => "declined",
            InviteStatus::Revoked => "revoked",
            InviteStatus::Expired => "expired",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarInvitee {
    pub calendar_id: String,
    pub address: String,
    pub role: SharePermission,
    pub status: InviteStatus,
    /// Delegation: this invitee may act on behalf of the
    /// owner (editor+ only). Local state; no server ACL.
    pub act_on_behalf: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharingBook {
    pub invitees: Vec<CalendarInvitee>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionPreview {
    pub role: SharePermission,
    pub can_see: Vec<&'static str>,
    pub can_do: Vec<&'static str>,
    pub hidden: Vec<&'static str>,
}

pub fn permission_preview(role: SharePermission) -> PermissionPreview {
    match role {
        SharePermission::FreeBusyOnly => PermissionPreview {
            role,
            can_see: vec!["busy/free spans"],
            can_do: vec!["request a meeting time"],
            hidden: vec!["titles", "locations", "attendees", "descriptions"],
        },
        SharePermission::Viewer => PermissionPreview {
            role,
            can_see: vec!["event titles", "times", "locations", "attendees"],
            can_do: vec!["export a copy"],
            hidden: vec!["private-event details stay redacted"],
        },
        SharePermission::Editor => PermissionPreview {
            role,
            can_see: vec!["event titles", "times", "locations", "attendees"],
            can_do: vec!["create events", "edit events", "delete events"],
            hidden: vec!["cannot re-share or delete the calendar"],
        },
        SharePermission::Owner => PermissionPreview {
            role,
            can_see: vec!["everything"],
            can_do: vec!["edit", "re-share", "delete the calendar", "delegate"],
            hidden: vec![],
        },
    }
}

impl PermissionPreview {
    pub fn summary(&self) -> String {
        format!(
            "{}: sees [{}]; can [{}]; hidden [{}]",
            self.role.label(),
            self.can_see.join(", "),
            self.can_do.join(", "),
            self.hidden.join(", ")
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharingPlan {
    pub calendar_id: String,
    pub address: String,
    pub action: &'static str,
    pub preview: PermissionPreview,
    pub execution_label: &'static str,
}

impl SharingPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} {} on {}: {}; {}",
            self.action,
            self.address,
            self.calendar_id,
            self.preview.summary(),
            self.execution_label
        )
    }
}

impl SharingBook {
    pub fn invite(
        &mut self,
        calendar_id: &str,
        address: &str,
        role: SharePermission,
        act_on_behalf: bool,
    ) -> Result<(), String> {
        let address = clean(address, 254).to_ascii_lowercase();
        if !address.contains('@') {
            return Err("invitee address must be an e-mail address".into());
        }
        if act_on_behalf && role < SharePermission::Editor {
            return Err("act-on-behalf delegation needs editor or owner".into());
        }
        if self.invitees.len() >= MAX_INVITEES {
            return Err("too many invitees".into());
        }
        if let Some(existing) = self
            .invitees
            .iter_mut()
            .find(|i| i.calendar_id == calendar_id && i.address == address)
        {
            existing.role = role;
            existing.act_on_behalf = act_on_behalf;
            if existing.status == InviteStatus::Revoked {
                existing.status = InviteStatus::Invited;
            }
            return Ok(());
        }
        self.invitees.push(CalendarInvitee {
            calendar_id: calendar_id.into(),
            address,
            role,
            status: InviteStatus::Invited,
            act_on_behalf,
        });
        Ok(())
    }
    pub fn set_status(&mut self, calendar_id: &str, address: &str, status: InviteStatus) -> bool {
        if let Some(i) = self
            .invitees
            .iter_mut()
            .find(|i| i.calendar_id == calendar_id && i.address.eq_ignore_ascii_case(address))
        {
            i.status = status;
            if status == InviteStatus::Revoked {
                i.act_on_behalf = false;
            }
            true
        } else {
            false
        }
    }
    pub fn invitees_for(&self, calendar_id: &str) -> Vec<&CalendarInvitee> {
        self.invitees
            .iter()
            .filter(|i| i.calendar_id == calendar_id)
            .collect()
    }
    pub fn delegates(&self, calendar_id: &str) -> Vec<&CalendarInvitee> {
        self.invitees_for(calendar_id)
            .into_iter()
            .filter(|i| i.act_on_behalf && i.status == InviteStatus::Accepted)
            .collect()
    }
    /// Decision preview + plan for a role change or revoke.
    /// Apply is always-confirm; the plan itself changes
    /// nothing and sends nothing (no server sync).
    pub fn plan_change(
        &self,
        calendar_id: &str,
        address: &str,
        new_role: Option<SharePermission>,
    ) -> SharingPlan {
        match new_role {
            Some(role) => SharingPlan {
                calendar_id: calendar_id.into(),
                address: address.into(),
                action: "grant",
                preview: permission_preview(role),
                execution_label: "local record only; no server ACL is changed and no invite is sent automatically",
            },
            None => SharingPlan {
                calendar_id: calendar_id.into(),
                address: address.into(),
                action: "revoke",
                preview: permission_preview(SharePermission::FreeBusyOnly),
                execution_label: "revoke removes the local grant and delegation; already-exported copies cannot be recalled",
            },
        }
    }
    /// Apply a confirmed change to both the invitee book
    /// and the Leap-25 share list so they cannot drift.
    pub fn apply_change(
        &mut self,
        shares: &mut ShareList,
        calendar_id: &str,
        address: &str,
        new_role: Option<SharePermission>,
        act_on_behalf: bool,
        now_unix: i64,
    ) -> Result<String, String> {
        match new_role {
            Some(role) => {
                self.invite(calendar_id, address, role, act_on_behalf)?;
                if !shares.grant(calendar_id, address, role, now_unix, None) {
                    return Err("share list refused the grant".into());
                }
                Ok(format!(
                    "granted {} to {address} (local record)",
                    role.label()
                ))
            }
            None => {
                let removed = shares.revoke(calendar_id, address);
                self.set_status(calendar_id, address, InviteStatus::Revoked);
                Ok(format!(
                    "revoked {address} (share list removed: {removed}); exported copies cannot be recalled"
                ))
            }
        }
    }
    pub fn export_json(&self) -> String {
        let rows: Vec<String> = self
            .invitees
            .iter()
            .map(|i| {
                format!(
                    "{{\"calendar_id\":{},\"address\":{},\"role\":{},\"status\":{},\"act_on_behalf\":{}}}",
                    q(&i.calendar_id),
                    q(&i.address),
                    q(i.role.name()),
                    q(match i.status {
                        InviteStatus::Invited => "invited",
                        InviteStatus::Accepted => "accepted",
                        InviteStatus::Declined => "declined",
                        InviteStatus::Revoked => "revoked",
                        InviteStatus::Expired => "expired",
                    }),
                    i.act_on_behalf
                )
            })
            .collect();
        format!("{{\"invitees\":[{}]}}", rows.join(","))
    }
    pub fn import_json(&mut self, text: &str) -> Result<(usize, Vec<String>), String> {
        if text.len() > MAX_LEAP32_JSON_BYTES {
            return Err("sharing JSON too large".into());
        }
        let json = parse_json(text).map_err(|e| e.to_string())?;
        let rows = match json.get("invitees") {
            Some(JVal::Arr(rows)) => rows.clone(),
            _ => return Err("expected {\"invitees\":[...]}".into()),
        };
        let mut added = 0;
        let mut warnings = Vec::new();
        for row in rows.iter().take(MAX_INVITEES) {
            let get = |k: &str| match row.get(k) {
                Some(JVal::Str(s)) => s.clone(),
                _ => String::new(),
            };
            let role = SharePermission::parse(&get("role")).unwrap_or(SharePermission::Viewer);
            let act = matches!(row.get("act_on_behalf"), Some(JVal::Bool(true)));
            match self.invite(&get("calendar_id"), &get("address"), role, act) {
                Ok(()) => {
                    added += 1;
                    let status = match get("status").as_str() {
                        "accepted" => InviteStatus::Accepted,
                        "declined" => InviteStatus::Declined,
                        "revoked" => InviteStatus::Revoked,
                        "expired" => InviteStatus::Expired,
                        _ => InviteStatus::Invited,
                    };
                    self.set_status(&get("calendar_id"), &get("address"), status);
                }
                Err(e) => warnings.push(e),
            }
        }
        Ok((added, warnings))
    }
    pub fn deserialize(text: &str) -> (SharingBook, Vec<String>) {
        let mut book = SharingBook::default();
        if text.trim().is_empty() {
            return (book, Vec::new());
        }
        match book.import_json(text) {
            Ok((_, warnings)) => (book, warnings),
            Err(e) => (book, vec![e]),
        }
    }
    pub fn summary(&self, calendar_id: &str) -> String {
        let rows = self.invitees_for(calendar_id);
        format!(
            "{} invitee(s) on {}, {} delegate(s); local model, no server sync",
            rows.len(),
            calendar_id,
            self.delegates(calendar_id).len()
        )
    }
}

/// Redact an event title set for a role: free-busy hides
/// details (the decision the preview promises).
pub fn visible_title(role: SharePermission, title: &str) -> String {
    if role.can_see_details() {
        title.to_string()
    } else {
        "Busy".into()
    }
}

// ------------------------------------------------------------ year + heatmap

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeatDay {
    pub date: Date,
    pub count: usize,
    /// 0 (none) ..= 4 (busiest band).
    pub intensity: u8,
    pub is_today: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YearHeatmap {
    pub year: i32,
    pub days: Vec<HeatDay>,
    pub total_events: usize,
    pub busiest: Option<(Date, usize)>,
    pub active_days: usize,
    pub longest_streak: usize,
    pub current_streak: usize,
    pub category_filter: Option<String>,
}

impl YearHeatmap {
    pub fn summary(&self) -> String {
        format!(
            "{}: {} events, {} active days; busiest {}; streak {}d{}",
            self.year,
            self.total_events,
            self.active_days,
            self.busiest
                .map(|(d, n)| format!("{} ({n})", d.iso()))
                .unwrap_or_else(|| "none".into()),
            self.longest_streak,
            self.category_filter
                .as_ref()
                .map(|c| format!("; {c:?} only"))
                .unwrap_or_default()
        )
    }
    pub fn month_days(&self, month: u32) -> Vec<&HeatDay> {
        self.days.iter().filter(|d| d.date.month == month).collect()
    }
}

/// Per-day event counts for a year. Occurrences are counted
/// on their local wall-clock start date (the store's
/// timezone model); multi-day events count on each covered
/// day up to a 31-day cap. Category filter honoured via
/// the event's categories. Cancelled events excluded.
pub fn year_heatmap(
    store: &CalendarStore,
    year: i32,
    today: Date,
    category_filter: Option<&str>,
) -> YearHeatmap {
    let jan1 = Date::new(year, 1, 1).unwrap_or(today);
    let next_jan1 = Date::new(year + 1, 1, 1).unwrap_or(today);
    let mut counts: std::collections::BTreeMap<i64, usize> = std::collections::BTreeMap::new();
    let category_of: std::collections::HashMap<&str, &[String]> = store
        .events
        .iter()
        .map(|e| (e.id.as_str(), e.categories.as_slice()))
        .collect();
    let mut total = 0usize;
    for occ in store.occurrences_between(DateTime::midnight(jan1), DateTime::midnight(next_jan1)) {
        if occ.status == EventStatus::Cancelled {
            continue;
        }
        if let Some(filter) = category_filter {
            let cats = category_of
                .get(occ.event_id.as_str())
                .copied()
                .unwrap_or(&[]);
            if !cats.iter().any(|c| c.eq_ignore_ascii_case(filter)) {
                continue;
            }
        }
        total += 1;
        let start_day = occ.start.date.to_days();
        let end_day = if occ.end > occ.start {
            // Exclusive end at midnight covers the prior day.
            let end = occ.end.add_minutes(-1);
            end.date.to_days()
        } else {
            start_day
        };
        for day in start_day..=end_day.min(start_day + 30) {
            *counts.entry(day).or_insert(0) += 1;
        }
    }
    let max_count = counts.values().copied().max().unwrap_or(0);
    let mut days = Vec::new();
    let mut cursor = jan1;
    while cursor.year == year {
        let count = counts.get(&cursor.to_days()).copied().unwrap_or(0);
        let intensity = if count == 0 || max_count == 0 {
            0
        } else {
            ((count * 4).div_ceil(max_count)).min(4) as u8
        };
        days.push(HeatDay {
            date: cursor,
            count,
            intensity,
            is_today: cursor == today,
        });
        cursor = cursor.add_days(1);
    }
    let busiest = days
        .iter()
        .max_by_key(|d| d.count)
        .filter(|d| d.count > 0)
        .map(|d| (d.date, d.count));
    let active_days = days.iter().filter(|d| d.count > 0).count();
    let mut longest = 0usize;
    let mut run = 0usize;
    for day in &days {
        if day.count > 0 {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let mut current = 0usize;
    if today.year == year {
        let mut day = today;
        loop {
            if counts.get(&day.to_days()).copied().unwrap_or(0) > 0 {
                current += 1;
                day = day.add_days(-1);
                if day.year != year {
                    break;
                }
            } else {
                break;
            }
        }
    }
    YearHeatmap {
        year,
        days,
        total_events: total,
        busiest,
        active_days,
        longest_streak: longest,
        current_streak: current,
        category_filter: category_filter.map(str::to_string),
    }
}

/// Birthday records from real mail contacts, bridged by the
/// host (calendar does not depend on the mail crate): the
/// host passes (name, kind, month, day, year) tuples read
/// from the address book; demo records stay labelled.
pub fn contact_dates_from_records(
    records: &[(String, &str, u32, u32, Option<i32>)],
) -> Vec<ContactDate> {
    records
        .iter()
        .take(1024)
        .map(|(name, kind, month, day, year)| ContactDate {
            name: clean(name, 120),
            kind: if *kind == "anniversary" {
                ContactDateKind::Anniversary
            } else {
                ContactDateKind::Birthday
            },
            month: *month,
            day: *day,
            year: *year,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Calendar, Event};

    fn dt(y: i32, m: u32, d: u32, h: u32) -> DateTime {
        DateTime::at(Date::new(y, m, d).unwrap(), h, 0)
    }

    #[test]
    fn resources_book_conflict_availability() {
        let mut book = ResourceBook::demo();
        assert_eq!(book.resources.len(), 3);
        let plan = book
            .plan_booking(
                "room-board",
                "ev1",
                "Planning",
                dt(2026, 12, 21, 10),
                dt(2026, 12, 21, 11),
                20,
            )
            .unwrap();
        assert!(!plan.capacity_ok);
        assert!(
            plan.execution_label.contains("not sent")
                || plan.execution_label.contains("no request")
        );
        book.book(
            "room-board",
            "ev1",
            "Planning",
            dt(2026, 12, 21, 10),
            dt(2026, 12, 21, 11),
            false,
        )
        .unwrap();
        let conflict = book.book(
            "room-board",
            "ev2",
            "Clash",
            dt(2026, 12, 21, 10),
            dt(2026, 12, 21, 12),
            false,
        );
        assert!(conflict.is_err());
        // Adjacent booking is fine.
        book.book(
            "room-board",
            "ev3",
            "Next",
            dt(2026, 12, 21, 11),
            dt(2026, 12, 21, 12),
            false,
        )
        .unwrap();
        let rows = book.availability_day("room-board", Date::new(2026, 12, 21).unwrap());
        assert!(rows.iter().any(|(_, _, t)| t == "Planning"));
        assert!(rows.iter().any(|(_, _, t)| t == "free"));
        let json = book.export_json();
        let mut restored = ResourceBook::default();
        let (added, warnings) = restored.import_json(&json).unwrap();
        assert_eq!(added, 3);
        assert!(warnings.is_empty());
    }

    #[test]
    fn sharing_preview_delegation_revoke() {
        let mut book = SharingBook::default();
        let mut shares = ShareList::new();
        assert!(book
            .invite("cal1", "sam@example.com", SharePermission::Viewer, true)
            .is_err());
        let plan = book.plan_change(
            "cal1",
            "maya@example.com",
            Some(SharePermission::FreeBusyOnly),
        );
        assert!(plan.preview.hidden.contains(&"titles"));
        assert_eq!(
            visible_title(SharePermission::FreeBusyOnly, "Secret"),
            "Busy"
        );
        book.apply_change(
            &mut shares,
            "cal1",
            "maya@example.com",
            Some(SharePermission::Editor),
            true,
            100,
        )
        .unwrap();
        book.set_status("cal1", "maya@example.com", InviteStatus::Accepted);
        assert_eq!(book.delegates("cal1").len(), 1);
        assert_eq!(
            shares.permission_for("cal1", "maya@example.com", 100),
            Some(SharePermission::Editor)
        );
        book.apply_change(&mut shares, "cal1", "maya@example.com", None, false, 200)
            .unwrap();
        assert_eq!(shares.permission_for("cal1", "maya@example.com", 200), None);
        assert_eq!(book.delegates("cal1").len(), 0);
    }

    #[test]
    fn heatmap_counts_streaks_and_filter() {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("cal1", "Work", "#3366cc"));
        for (id, day, cat) in [
            ("e1", 15, "Work"),
            ("e2", 15, "Work"),
            ("e3", 16, "Home"),
            ("e4", 17, "Work"),
        ] {
            let mut event = Event::new(
                id,
                "cal1",
                format!("Event {id}"),
                dt(2026, 12, day, 10),
                dt(2026, 12, day, 11),
            );
            event.categories = vec![cat.into()];
            store.add_event(event);
        }
        let today = Date::new(2026, 12, 17).unwrap();
        let heat = year_heatmap(&store, 2026, today, None);
        assert_eq!(heat.days.len(), 365);
        assert_eq!(heat.total_events, 4);
        assert_eq!(heat.busiest.unwrap().1, 2);
        assert_eq!(heat.longest_streak, 3);
        assert_eq!(heat.current_streak, 3);
        assert!(heat.days.iter().any(|d| d.is_today && d.intensity > 0));
        let filtered = year_heatmap(&store, 2026, today, Some("Work"));
        assert_eq!(filtered.total_events, 3);
        assert_eq!(filtered.month_days(12).len(), 31);
    }

    #[test]
    fn contact_records_bridge() {
        let records = contact_dates_from_records(&[
            ("Maya Chen".into(), "birthday", 12, 20, Some(1990)),
            ("Sam Ortiz".into(), "anniversary", 6, 15, None),
        ]);
        assert_eq!(records.len(), 2);
        assert!(records[0].validate().is_empty());
    }
}
