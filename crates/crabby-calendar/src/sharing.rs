//! Calendar Leap-4: attendees with RSVP state, calendar
//! sharing permissions, privacy redaction, VFREEBUSY export,
//! and double-booking conflict detection.
//!
//! Until now `Event::attendees` was a `Vec<String>` and the ICS
//! reader threw away every `ATTENDEE` parameter (`PARTSTAT`,
//! `ROLE`, `CUTYPE`, `RSVP`, `CN`), so the app could list who
//! was invited but not who accepted, who declined, or who the
//! chair is — and there was no model at all for sharing a
//! calendar with another person at a chosen permission level,
//! or for answering "am I free then?" to someone who must not
//! see event titles.
//!
//! This module is the model layer for all of that, local and
//! deterministic: parse/format full `ATTENDEE` lines, RSVP
//! transitions with an iTIP `METHOD:REPLY` document builder
//! (the caller sends it; nothing here pretends it was sent),
//! response tallies, a sharing grant model with capability
//! checks, redaction of events for free/busy-only viewers,
//! RFC 5545 `VFREEBUSY` generation from the store's merged
//! busy spans, and conflict detection for a proposed event
//! against existing occurrences. It deliberately does not
//! change `Event::attendees` storage: [`attendees_of`] lifts
//! the stored strings into the rich model, and rich attendees
//! serialize back to plain addresses for the existing store.

use crate::datetime::DateTime;
use crate::ics::escape_text;
use crate::model::{CalendarStore, Event, EventStatus};

pub const MAX_ATTENDEES: usize = 5_000;
pub const MAX_SHARE_GRANTS: usize = 512;
const MAX_TEXT: usize = 512;

/// RFC 5545 `PARTSTAT` for a `VEVENT` attendee.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PartStat {
    #[default]
    NeedsAction,
    Accepted,
    Declined,
    Tentative,
    Delegated,
}

impl PartStat {
    pub fn ics_name(self) -> &'static str {
        match self {
            PartStat::NeedsAction => "NEEDS-ACTION",
            PartStat::Accepted => "ACCEPTED",
            PartStat::Declined => "DECLINED",
            PartStat::Tentative => "TENTATIVE",
            PartStat::Delegated => "DELEGATED",
        }
    }
    pub fn from_ics(value: &str) -> Option<PartStat> {
        match value.trim().to_ascii_uppercase().as_str() {
            "NEEDS-ACTION" => Some(PartStat::NeedsAction),
            "ACCEPTED" => Some(PartStat::Accepted),
            "DECLINED" => Some(PartStat::Declined),
            "TENTATIVE" => Some(PartStat::Tentative),
            "DELEGATED" => Some(PartStat::Delegated),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PartStat::NeedsAction => "No reply yet",
            PartStat::Accepted => "Accepted",
            PartStat::Declined => "Declined",
            PartStat::Tentative => "Tentative",
            PartStat::Delegated => "Delegated",
        }
    }
}

/// RFC 5545 `ROLE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AttendeeRole {
    Chair,
    #[default]
    Required,
    Optional,
    NonParticipant,
}

impl AttendeeRole {
    pub fn ics_name(self) -> &'static str {
        match self {
            AttendeeRole::Chair => "CHAIR",
            AttendeeRole::Required => "REQ-PARTICIPANT",
            AttendeeRole::Optional => "OPT-PARTICIPANT",
            AttendeeRole::NonParticipant => "NON-PARTICIPANT",
        }
    }
    pub fn from_ics(value: &str) -> Option<AttendeeRole> {
        match value.trim().to_ascii_uppercase().as_str() {
            "CHAIR" => Some(AttendeeRole::Chair),
            "REQ-PARTICIPANT" => Some(AttendeeRole::Required),
            "OPT-PARTICIPANT" => Some(AttendeeRole::Optional),
            "NON-PARTICIPANT" => Some(AttendeeRole::NonParticipant),
            _ => None,
        }
    }
}

/// RFC 5545 `CUTYPE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CutType {
    #[default]
    Individual,
    Group,
    Resource,
    Room,
    Unknown,
}

impl CutType {
    pub fn ics_name(self) -> &'static str {
        match self {
            CutType::Individual => "INDIVIDUAL",
            CutType::Group => "GROUP",
            CutType::Resource => "RESOURCE",
            CutType::Room => "ROOM",
            CutType::Unknown => "UNKNOWN",
        }
    }
    pub fn from_ics(value: &str) -> Option<CutType> {
        match value.trim().to_ascii_uppercase().as_str() {
            "INDIVIDUAL" => Some(CutType::Individual),
            "GROUP" => Some(CutType::Group),
            "RESOURCE" => Some(CutType::Resource),
            "ROOM" => Some(CutType::Room),
            "UNKNOWN" => Some(CutType::Unknown),
            _ => None,
        }
    }
}

/// One attendee with full invitation state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attendee {
    /// Mail address (no `mailto:`), or a bare display name for
    /// name-only attendees imported from other clients.
    pub address: String,
    pub display_name: Option<String>,
    pub partstat: PartStat,
    pub role: AttendeeRole,
    pub cutype: CutType,
    /// `RSVP=TRUE`: the organizer asked for a reply.
    pub rsvp_requested: bool,
    /// `DELEGATED-TO` address when partstat is Delegated.
    pub delegated_to: Option<String>,
}

impl Attendee {
    pub fn new(address: impl Into<String>) -> Attendee {
        Attendee {
            address: address.into(),
            display_name: None,
            partstat: PartStat::NeedsAction,
            role: AttendeeRole::Required,
            cutype: CutType::Individual,
            rsvp_requested: true,
            delegated_to: None,
        }
    }

    pub fn display(&self) -> &str {
        self.display_name.as_deref().unwrap_or(&self.address)
    }

    /// Same person? Address compare is case-insensitive and
    /// ignores a `mailto:` prefix on either side.
    pub fn is(&self, who: &str) -> bool {
        normalize_address(&self.address) == normalize_address(who)
    }

    /// Serialize as one (unfolded) `ATTENDEE` content line.
    pub fn to_ics_line(&self) -> String {
        let mut line = String::from("ATTENDEE");
        if let Some(name) = &self.display_name {
            line.push_str(&format!(";CN={}", param_value(name)));
        }
        if self.cutype != CutType::Individual {
            line.push_str(&format!(";CUTYPE={}", self.cutype.ics_name()));
        }
        if self.role != AttendeeRole::Required {
            line.push_str(&format!(";ROLE={}", self.role.ics_name()));
        }
        line.push_str(&format!(";PARTSTAT={}", self.partstat.ics_name()));
        if self.rsvp_requested {
            line.push_str(";RSVP=TRUE");
        }
        if let Some(to) = &self.delegated_to {
            line.push_str(&format!(";DELEGATED-TO=\"mailto:{}\"", sanitize_addr(to)));
        }
        if self.address.contains('@') {
            line.push_str(&format!(":mailto:{}", sanitize_addr(&self.address)));
        } else {
            // Name-only attendee: keep the name in CN, empty value,
            // matching the existing writer's convention.
            if self.display_name.is_none() {
                line.push_str(&format!(";CN={}", param_value(&self.address)));
            }
            line.push(':');
        }
        line
    }
}

fn normalize_address(addr: &str) -> String {
    addr.trim()
        .trim_start_matches("mailto:")
        .trim_start_matches("MAILTO:")
        .trim()
        .to_ascii_lowercase()
}

fn sanitize_addr(addr: &str) -> String {
    normalize_address(addr)
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, ' ' | '"' | ';' | ':' | ','))
        .take(MAX_TEXT)
        .collect()
}

/// Quote a parameter value when it contains `:` `;` `,` or `"`.
fn param_value(value: &str) -> String {
    let clean: String = value
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .collect();
    if clean.contains([':', ';', ',', '"']) {
        format!("\"{}\"", clean.replace('"', "'"))
    } else {
        clean
    }
}

/// Parse one `ATTENDEE` content line (already unfolded) into
/// the rich model. Unknown parameters are ignored; a line
/// with neither an address nor a CN is `None`.
pub fn parse_attendee_line(line: &str) -> Option<Attendee> {
    let (head, value) = split_unquoted_colon(line)?;
    let mut parts = split_unquoted(head, ';').into_iter();
    let name = parts.next()?;
    if !name.eq_ignore_ascii_case("ATTENDEE") {
        return None;
    }
    let mut attendee = Attendee::new("");
    attendee.rsvp_requested = false;
    for param in parts {
        let Some((key, raw)) = param.split_once('=') else {
            continue;
        };
        let raw = raw.trim().trim_matches('"');
        match key.trim().to_ascii_uppercase().as_str() {
            "CN" => attendee.display_name = Some(raw.chars().take(MAX_TEXT).collect()),
            "PARTSTAT" => {
                if let Some(p) = PartStat::from_ics(raw) {
                    attendee.partstat = p;
                }
            }
            "ROLE" => {
                if let Some(r) = AttendeeRole::from_ics(raw) {
                    attendee.role = r;
                }
            }
            "CUTYPE" => {
                if let Some(c) = CutType::from_ics(raw) {
                    attendee.cutype = c;
                }
            }
            "RSVP" => attendee.rsvp_requested = raw.eq_ignore_ascii_case("TRUE"),
            "DELEGATED-TO" => {
                attendee.delegated_to = Some(normalize_address(raw));
            }
            _ => {}
        }
    }
    let addr = normalize_address(value);
    if addr.contains('@') {
        attendee.address = addr;
    } else if let Some(cn) = &attendee.display_name {
        attendee.address = cn.clone();
    } else if !addr.is_empty() {
        attendee.address = addr;
    } else {
        return None;
    }
    if attendee.display_name.as_deref() == Some(attendee.address.as_str()) {
        attendee.display_name = None;
    }
    Some(attendee)
}

fn split_unquoted_colon(line: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => return Some((&line[..i], &line[i + 1..])),
            _ => {}
        }
    }
    None
}

fn split_unquoted(text: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut start = 0;
    for (i, ch) in text.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c == sep && !in_quotes => {
                out.push(&text[start..i]);
                start = i + sep.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&text[start..]);
    out
}

/// Lift an event's stored attendee strings into the rich
/// model (all NeedsAction — the store does not persist
/// PARTSTAT yet, and this says so rather than inventing
/// replies). Dedupes case-insensitively, caps the list.
pub fn attendees_of(event: &Event) -> Vec<Attendee> {
    let mut out: Vec<Attendee> = Vec::new();
    for raw in &event.attendees {
        if out.len() >= MAX_ATTENDEES {
            break;
        }
        let mut attendee = Attendee::new(raw.clone());
        // Leap-15: durable RSVP state stored on the event.
        if let Some((_, partstat)) = event
            .attendee_partstats
            .iter()
            .find(|(a, _)| a.eq_ignore_ascii_case(raw))
        {
            if let Some(parsed) = PartStat::from_ics(partstat) {
                attendee.partstat = parsed;
            }
        }
        if !out.iter().any(|a: &Attendee| a.is(&attendee.address)) {
            out.push(attendee);
        }
    }
    out
}

/// Write rich attendee RSVP states back onto the event's
/// durable storage (Leap-15). NEEDS-ACTION entries are
/// dropped (absence means needs-action).
pub fn store_attendee_states(event: &mut Event, attendees: &[Attendee]) {
    event.attendees = attendees
        .iter()
        .take(MAX_ATTENDEES)
        .map(|a| a.address.clone())
        .collect();
    event.attendee_partstats = attendees
        .iter()
        .filter(|a| a.partstat != PartStat::NeedsAction)
        .map(|a| (a.address.clone(), a.partstat.ics_name().to_string()))
        .collect();
}

/// Response tally for the event detail surface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RsvpTally {
    pub accepted: usize,
    pub declined: usize,
    pub tentative: usize,
    pub delegated: usize,
    pub awaiting: usize,
    /// Required attendees still awaiting — the ones that block
    /// "everyone confirmed".
    pub required_awaiting: usize,
}

impl RsvpTally {
    pub fn total(&self) -> usize {
        self.accepted + self.declined + self.tentative + self.delegated + self.awaiting
    }
    pub fn all_required_responded(&self) -> bool {
        self.required_awaiting == 0
    }
    pub fn summary(&self) -> String {
        format!(
            "{} accepted, {} declined, {} tentative, {} awaiting reply",
            self.accepted, self.declined, self.tentative, self.awaiting
        )
    }
}

pub fn rsvp_tally(attendees: &[Attendee]) -> RsvpTally {
    let mut tally = RsvpTally::default();
    for attendee in attendees {
        match attendee.partstat {
            PartStat::Accepted => tally.accepted += 1,
            PartStat::Declined => tally.declined += 1,
            PartStat::Tentative => tally.tentative += 1,
            PartStat::Delegated => tally.delegated += 1,
            PartStat::NeedsAction => {
                tally.awaiting += 1;
                if attendee.role == AttendeeRole::Required || attendee.role == AttendeeRole::Chair {
                    tally.required_awaiting += 1;
                }
            }
        }
    }
    tally
}

/// Apply an RSVP to a rich attendee list. Returns the updated
/// attendee, or `None` when `who` is not on the list (a reply
/// from a stranger is surfaced, never silently added).
/// Delegating requires a delegate address.
pub fn apply_rsvp(
    attendees: &mut [Attendee],
    who: &str,
    partstat: PartStat,
    delegated_to: Option<&str>,
) -> Option<Attendee> {
    if partstat == PartStat::Delegated && delegated_to.is_none_or(|d| !d.contains('@')) {
        return None;
    }
    let attendee = attendees.iter_mut().find(|a| a.is(who))?;
    attendee.partstat = partstat;
    attendee.delegated_to = if partstat == PartStat::Delegated {
        delegated_to.map(normalize_address)
    } else {
        None
    };
    Some(attendee.clone())
}

fn fold_line(line: &str, out: &mut String) {
    // RFC 5545 folding at 75 octets, UTF-8 boundary safe.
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

/// Build an iTIP `METHOD:REPLY` document for one attendee's
/// RSVP (RFC 5546 §3.2.3). The caller sends it (mail/CalDAV);
/// building it is not sending it. `dtstamp_utc` is supplied so
/// the output is deterministic in tests.
pub fn build_rsvp_reply(
    event: &Event,
    attendee: &Attendee,
    comment: Option<&str>,
    dtstamp_utc: DateTime,
) -> String {
    let mut out = String::new();
    let mut push = |line: String| fold_line(&line, &mut out);
    push("BEGIN:VCALENDAR".into());
    push("VERSION:2.0".into());
    push("PRODID:-//Crabby//Calendar//EN".into());
    push("METHOD:REPLY".into());
    push("BEGIN:VEVENT".into());
    push(format!("UID:{}", escape_text(event.uid())));
    if let Some(rid) = event.recurrence_id {
        // An instance reply must name the instance; without
        // RECURRENCE-ID the organizer records it against the
        // whole series.
        use crate::datetime::TzKind;
        match event.recurrence_id_timezone.kind {
            TzKind::Utc => push(format!("RECURRENCE-ID:{}", utc_stamp(rid))),
            TzKind::Floating => push(format!(
                "RECURRENCE-ID:{}",
                utc_stamp(rid).trim_end_matches('Z')
            )),
            _ => push(format!(
                "RECURRENCE-ID;TZID={}:{}",
                event.recurrence_id_timezone.id,
                utc_stamp(rid).trim_end_matches('Z')
            )),
        }
    }
    push(format!("DTSTAMP:{}", utc_stamp(dtstamp_utc)));
    push(format!("DTSTART:{}", utc_stamp(event.start)));
    push(format!("DTEND:{}", utc_stamp(event.end)));
    push(format!("SEQUENCE:{}", event.sequence));
    push(format!("SUMMARY:{}", escape_text(&event.title)));
    if !event.organizer.is_empty() && event.organizer.contains('@') {
        push(format!(
            "ORGANIZER:mailto:{}",
            sanitize_addr(&event.organizer)
        ));
    }
    push(attendee.to_ics_line());
    if let Some(comment) = comment.filter(|c| !c.trim().is_empty()) {
        push(format!(
            "COMMENT:{}",
            escape_text(&comment.chars().take(1_000).collect::<String>())
        ));
    }
    push("END:VEVENT".into());
    push("END:VCALENDAR".into());
    out
}

// ---------------- sharing ----------------

/// What a sharee may do with a calendar. Ordered: each level
/// includes the ones below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SharePermission {
    /// Busy spans only, no titles (VFREEBUSY).
    FreeBusyOnly,
    /// See event details, cannot change anything.
    Viewer,
    /// Create/edit/delete events.
    Editor,
    /// Everything, including re-sharing and deleting the
    /// calendar. The owner's own level.
    Owner,
}

impl SharePermission {
    pub fn label(self) -> &'static str {
        match self {
            SharePermission::FreeBusyOnly => "See free/busy only",
            SharePermission::Viewer => "View events",
            SharePermission::Editor => "Edit events",
            SharePermission::Owner => "Owner",
        }
    }
    pub fn can_see_details(self) -> bool {
        self >= SharePermission::Viewer
    }
    pub fn can_edit(self) -> bool {
        self >= SharePermission::Editor
    }
    pub fn can_reshare(self) -> bool {
        self >= SharePermission::Owner
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareGrant {
    pub calendar_id: String,
    /// Who the calendar is shared with (address).
    pub grantee: String,
    pub permission: SharePermission,
    pub granted_at_unix: i64,
    /// `None` = until revoked.
    pub expires_at_unix: Option<i64>,
}

impl ShareGrant {
    pub fn is_active(&self, now_unix: i64) -> bool {
        self.expires_at_unix
            .map(|expiry| expiry > now_unix)
            .unwrap_or(true)
    }
}

/// All grants for the local calendars. Local model: the sync
/// layer enforces these on the server (CalDAV ACLs); here they
/// decide what this client shows/exports to whom.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShareList {
    grants: Vec<ShareGrant>,
}

impl ShareList {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn grants(&self) -> &[ShareGrant] {
        &self.grants
    }

    /// Grant (or update) a share. Refuses bad addresses,
    /// already-expired grants, and a full list.
    pub fn grant(
        &mut self,
        calendar_id: &str,
        grantee: &str,
        permission: SharePermission,
        now_unix: i64,
        expires_at_unix: Option<i64>,
    ) -> bool {
        let grantee = normalize_address(grantee);
        if calendar_id.trim().is_empty()
            || !grantee.contains('@')
            || expires_at_unix.is_some_and(|e| e <= now_unix)
        {
            return false;
        }
        if let Some(existing) = self
            .grants
            .iter_mut()
            .find(|g| g.calendar_id == calendar_id && g.grantee == grantee)
        {
            existing.permission = permission;
            existing.expires_at_unix = expires_at_unix;
            return true;
        }
        if self.grants.len() >= MAX_SHARE_GRANTS {
            return false;
        }
        self.grants.push(ShareGrant {
            calendar_id: calendar_id.to_string(),
            grantee,
            permission,
            granted_at_unix: now_unix,
            expires_at_unix,
        });
        true
    }

    pub fn revoke(&mut self, calendar_id: &str, grantee: &str) -> bool {
        let grantee = normalize_address(grantee);
        let before = self.grants.len();
        self.grants
            .retain(|g| !(g.calendar_id == calendar_id && g.grantee == grantee));
        self.grants.len() != before
    }

    /// Effective permission for `who` on a calendar at `now`,
    /// `None` when not shared with them (or the grant expired).
    pub fn permission_for(
        &self,
        calendar_id: &str,
        who: &str,
        now_unix: i64,
    ) -> Option<SharePermission> {
        let who = normalize_address(who);
        self.grants
            .iter()
            .filter(|g| g.calendar_id == calendar_id && g.grantee == who && g.is_active(now_unix))
            .map(|g| g.permission)
            .max()
    }

    pub fn grants_for_calendar(&self, calendar_id: &str) -> Vec<&ShareGrant> {
        self.grants
            .iter()
            .filter(|g| g.calendar_id == calendar_id)
            .collect()
    }
}

impl SharePermission {
    pub fn name(self) -> &'static str {
        match self {
            SharePermission::FreeBusyOnly => "freebusy",
            SharePermission::Viewer => "viewer",
            SharePermission::Editor => "editor",
            SharePermission::Owner => "owner",
        }
    }
    pub fn parse(value: &str) -> Option<SharePermission> {
        match value.trim().to_ascii_lowercase().as_str() {
            "freebusy" | "free-busy" | "free_busy" => Some(SharePermission::FreeBusyOnly),
            "viewer" | "view" => Some(SharePermission::Viewer),
            "editor" | "edit" | "delegate" => Some(SharePermission::Editor),
            "owner" => Some(SharePermission::Owner),
            _ => None,
        }
    }
    /// Next grantable level in the GUI cycle. Owner is
    /// deliberately not grantable from the sharing dialog:
    /// transferring ownership is a server/account operation,
    /// not a local grant, and offering it locally would
    /// pretend a transfer happened.
    pub fn next_grantable(self) -> SharePermission {
        match self {
            SharePermission::FreeBusyOnly => SharePermission::Viewer,
            SharePermission::Viewer => SharePermission::Editor,
            _ => SharePermission::FreeBusyOnly,
        }
    }
}

impl ShareList {
    /// Leap-25 persistence: versioned, bounded, strict
    /// line format (`crabby-shares 1`), one grant per line:
    /// calendar-id, grantee, permission, granted, expires
    /// (`-` = until revoked), tab-separated with backslash
    /// escaping. Unknown lines are an error, never silently
    /// dropped - a share grant must not vanish quietly.
    pub fn to_text(&self) -> String {
        fn esc(v: &str) -> String {
            v.replace('\\', "\\\\")
                .replace('\t', "\\t")
                .replace('\n', "\\n")
        }
        let mut out = String::from("crabby-shares 1\n");
        for g in &self.grants {
            out.push_str(&format!(
                "grant\t{}\t{}\t{}\t{}\t{}\n",
                esc(&g.calendar_id),
                esc(&g.grantee),
                g.permission.name(),
                g.granted_at_unix,
                g.expires_at_unix
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "-".into()),
            ));
        }
        out
    }

    pub fn from_text(text: &str) -> Result<ShareList, String> {
        fn unesc(v: &str) -> Result<String, String> {
            let mut out = String::new();
            let mut chars = v.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    match chars.next() {
                        Some('\\') => out.push('\\'),
                        Some('t') => out.push('\t'),
                        Some('n') => out.push('\n'),
                        other => return Err(format!("bad escape in shares: {other:?}")),
                    }
                } else {
                    out.push(ch);
                }
            }
            Ok(out)
        }
        let mut lines = text.lines();
        match lines.next() {
            Some("crabby-shares 1") => {}
            other => return Err(format!("bad shares header: {other:?}")),
        }
        let mut list = ShareList::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() != 6 || fields[0] != "grant" {
                return Err(format!(
                    "bad shares line: {}",
                    line.chars().take(80).collect::<String>()
                ));
            }
            if list.grants.len() >= MAX_SHARE_GRANTS {
                return Err("too many share grants".into());
            }
            let permission = SharePermission::parse(fields[3])
                .ok_or_else(|| format!("bad share permission {:?}", fields[3]))?;
            let granted_at_unix: i64 = fields[4]
                .parse()
                .map_err(|_| "bad granted time".to_string())?;
            let expires_at_unix = if fields[5] == "-" {
                None
            } else {
                Some(
                    fields[5]
                        .parse::<i64>()
                        .map_err(|_| "bad expiry time".to_string())?,
                )
            };
            let calendar_id = unesc(fields[1])?;
            let grantee = normalize_address(&unesc(fields[2])?);
            if calendar_id.trim().is_empty() || !grantee.contains('@') {
                return Err("share grant with empty calendar or bad grantee".into());
            }
            if list
                .grants
                .iter()
                .any(|g| g.calendar_id == calendar_id && g.grantee == grantee)
            {
                return Err(format!("duplicate share grant for {grantee}"));
            }
            list.grants.push(ShareGrant {
                calendar_id,
                grantee,
                permission,
                granted_at_unix,
                expires_at_unix,
            });
        }
        Ok(list)
    }

    /// Grants whose expiry has passed (kept, shown as
    /// expired, never silently deleted).
    pub fn expired(&self, now_unix: i64) -> Vec<&ShareGrant> {
        self.grants
            .iter()
            .filter(|g| !g.is_active(now_unix))
            .collect()
    }
}

/// An event as a given permission level may see it. Below
/// Viewer, everything but the busy span is redacted — title
/// becomes "Busy", description/location/attendees/organizer
/// are dropped, never merely hidden by the UI.
pub fn redact_event(event: &Event, permission: SharePermission) -> Event {
    if permission.can_see_details() {
        return event.clone();
    }
    let mut redacted = event.clone();
    redacted.title = "Busy".into();
    redacted.description = String::new();
    redacted.location = String::new();
    redacted.attendees = Vec::new();
    redacted.organizer = String::new();
    redacted.categories = Vec::new();
    redacted.url = String::new();
    redacted.reminders = Vec::new();
    redacted
}

/// RFC 5545 `VFREEBUSY` document for a range, from the store's
/// merged busy spans (transparent/cancelled events excluded by
/// `free_busy`). This is the answer a FreeBusyOnly sharee gets.
pub fn write_freebusy(
    store: &CalendarStore,
    owner_address: &str,
    range_start: DateTime,
    range_end: DateTime,
    dtstamp_utc: DateTime,
) -> String {
    let mut out = String::new();
    let mut push = |line: String| fold_line(&line, &mut out);
    push("BEGIN:VCALENDAR".into());
    push("VERSION:2.0".into());
    push("PRODID:-//Crabby//Calendar//EN".into());
    push("METHOD:PUBLISH".into());
    push("BEGIN:VFREEBUSY".into());
    push(format!("DTSTAMP:{}", utc_stamp(dtstamp_utc)));
    push(format!("DTSTART:{}", utc_stamp(range_start)));
    push(format!("DTEND:{}", utc_stamp(range_end)));
    if owner_address.contains('@') {
        push(format!("ORGANIZER:mailto:{}", sanitize_addr(owner_address)));
    }
    for (start, end) in store.free_busy(range_start, range_end) {
        push(format!(
            "FREEBUSY;FBTYPE=BUSY:{}/{}",
            utc_stamp(start),
            utc_stamp(end)
        ));
    }
    push("END:VFREEBUSY".into());
    push("END:VCALENDAR".into());
    out
}

// ---------------- conflicts ----------------

/// One existing occurrence a proposed event would clash with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub event_id: String,
    pub title: String,
    pub start: DateTime,
    pub end: DateTime,
    /// Overlap length in minutes.
    pub overlap_minutes: i64,
}

/// Double-booking check: which busy, non-cancelled occurrences
/// in the store overlap `[start, end)`. `exclude_event_id`
/// skips the event being edited (its own occurrences are not
/// conflicts with itself). All-day events conflict only when
/// `include_all_day` — a birthday should not block a meeting
/// unless the user says so.
pub fn find_conflicts(
    store: &CalendarStore,
    start: DateTime,
    end: DateTime,
    exclude_event_id: Option<&str>,
    include_all_day: bool,
) -> Vec<Conflict> {
    if end <= start {
        return Vec::new();
    }
    let mut conflicts: Vec<Conflict> = store
        .occurrences_between(start, end)
        .into_iter()
        .filter(|occ| {
            Some(occ.event_id.as_str()) != exclude_event_id
                && occ.status != EventStatus::Cancelled
                && (include_all_day || !occ.all_day)
                && occ.start < end
                && start < occ.end
                && store
                    .events
                    .iter()
                    .find(|e| e.id == occ.event_id)
                    .map(|e| e.busy)
                    .unwrap_or(true)
        })
        .map(|occ| {
            let overlap_start = occ.start.max(start);
            let overlap_end = occ.end.min(end);
            Conflict {
                event_id: occ.event_id,
                title: occ.title,
                start: occ.start,
                end: occ.end,
                overlap_minutes: overlap_start.seconds_until(overlap_end).max(0) / 60,
            }
        })
        .collect();
    conflicts.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.title.cmp(&b.title)));
    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::{Date, TimeOfDay};
    use crate::model::Calendar;

    fn dt(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime {
        DateTime::new(
            Date::new(y, m, d).unwrap(),
            TimeOfDay::new(h, min, 0).unwrap(),
        )
    }

    #[test]
    fn attendee_line_roundtrip_with_params() {
        let line = "ATTENDEE;CN=\"Doe; Jane\";CUTYPE=ROOM;ROLE=OPT-PARTICIPANT;\
                    PARTSTAT=TENTATIVE;RSVP=TRUE:mailto:Jane@Example.com";
        let attendee = parse_attendee_line(line).unwrap();
        assert_eq!(attendee.address, "jane@example.com");
        assert_eq!(attendee.display_name.as_deref(), Some("Doe; Jane"));
        assert_eq!(attendee.cutype, CutType::Room);
        assert_eq!(attendee.role, AttendeeRole::Optional);
        assert_eq!(attendee.partstat, PartStat::Tentative);
        assert!(attendee.rsvp_requested);
        let back = parse_attendee_line(&attendee.to_ics_line()).unwrap();
        assert_eq!(back, attendee);
        assert!(parse_attendee_line("ATTENDEE:").is_none());
        assert!(parse_attendee_line("ORGANIZER:mailto:a@b.example").is_none());
    }

    #[test]
    fn rsvp_tally_and_apply() {
        let mut attendees = vec![
            Attendee::new("a@example.com"),
            Attendee::new("b@example.com"),
            Attendee::new("c@example.com"),
        ];
        attendees[2].role = AttendeeRole::Optional;
        assert!(apply_rsvp(&mut attendees, "A@example.com", PartStat::Accepted, None).is_some());
        // Stranger replies are not silently added.
        assert!(apply_rsvp(&mut attendees, "x@example.com", PartStat::Accepted, None).is_none());
        // Delegation needs a delegate.
        assert!(apply_rsvp(&mut attendees, "b@example.com", PartStat::Delegated, None).is_none());
        assert!(apply_rsvp(
            &mut attendees,
            "b@example.com",
            PartStat::Delegated,
            Some("d@example.com")
        )
        .is_some());
        let tally = rsvp_tally(&attendees);
        assert_eq!(tally.accepted, 1);
        assert_eq!(tally.delegated, 1);
        assert_eq!(tally.awaiting, 1);
        assert_eq!(tally.required_awaiting, 0);
        assert!(tally.all_required_responded());
    }

    #[test]
    fn rsvp_reply_document() {
        let mut event = Event::new(
            "e1",
            "cal",
            "Planning",
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 20, 10, 0),
        );
        event.organizer = "boss@example.com".into();
        let mut attendee = Attendee::new("me@example.com");
        attendee.partstat = PartStat::Accepted;
        let doc = build_rsvp_reply(
            &event,
            &attendee,
            Some("See you there"),
            dt(2026, 12, 18, 12, 0),
        );
        assert!(doc.contains("METHOD:REPLY\r\n"));
        assert!(doc.contains("UID:e1\r\n"));
        assert!(doc.contains("PARTSTAT=ACCEPTED"));
        assert!(doc.contains("COMMENT:See you there"));
        assert!(doc.contains("ORGANIZER:mailto:boss@example.com"));
    }

    #[test]
    fn sharing_permissions_and_redaction() {
        let mut shares = ShareList::new();
        assert!(shares.grant("cal", "Sam@Example.com", SharePermission::Viewer, 100, None));
        assert!(shares.grant(
            "cal",
            "pat@example.com",
            SharePermission::FreeBusyOnly,
            100,
            Some(200)
        ));
        assert!(!shares.grant("cal", "not-an-address", SharePermission::Viewer, 100, None));
        assert_eq!(
            shares.permission_for("cal", "sam@example.com", 150),
            Some(SharePermission::Viewer)
        );
        assert_eq!(
            shares.permission_for("cal", "pat@example.com", 250),
            None,
            "expired"
        );
        assert!(SharePermission::Editor.can_edit());
        assert!(!SharePermission::Viewer.can_edit());
        assert!(!SharePermission::FreeBusyOnly.can_see_details());

        let mut event = Event::new(
            "e1",
            "cal",
            "Therapy",
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 20, 10, 0),
        );
        event.location = "Clinic".into();
        event.attendees = vec!["doc@example.com".into()];
        let redacted = redact_event(&event, SharePermission::FreeBusyOnly);
        assert_eq!(redacted.title, "Busy");
        assert!(redacted.location.is_empty());
        assert!(redacted.attendees.is_empty());
        assert_eq!(
            redact_event(&event, SharePermission::Viewer).title,
            "Therapy"
        );
        assert!(shares.revoke("cal", "sam@example.com"));
    }

    fn store_with_events() -> CalendarStore {
        let mut store = CalendarStore::default();
        store
            .calendars
            .push(Calendar::new("cal", "Work", "#3366cc"));
        let mut standup = Event::new(
            "s",
            "cal",
            "Standup",
            dt(2026, 12, 20, 9, 0),
            dt(2026, 12, 20, 9, 30),
        );
        standup.attendees = vec!["a@example.com".into(), "A@example.com".into()];
        store.events.push(standup);
        let mut focus = Event::new(
            "f",
            "cal",
            "Focus",
            dt(2026, 12, 20, 10, 0),
            dt(2026, 12, 20, 11, 0),
        );
        focus.busy = false; // transparent: never a conflict
        store.events.push(focus);
        store.events.push(Event::all_day(
            "b",
            "cal",
            "Birthday",
            Date::new(2026, 12, 20).unwrap(),
            1,
        ));
        store
    }

    #[test]
    fn freebusy_and_conflicts() {
        let store = store_with_events();
        let doc = write_freebusy(
            &store,
            "me@example.com",
            dt(2026, 12, 20, 0, 0),
            dt(2026, 12, 21, 0, 0),
            dt(2026, 12, 18, 12, 0),
        );
        assert!(doc.contains("BEGIN:VFREEBUSY"));
        // The all-day Birthday is busy, so spans merge to the day.
        assert!(
            doc.contains("FREEBUSY;FBTYPE=BUSY:20261220T000000Z/20261221T000000Z"),
            "{doc}"
        );
        // Transparent Focus block must not appear as busy.
        assert!(!doc.contains("T100000Z/20261220T110000Z"));

        let conflicts = find_conflicts(
            &store,
            dt(2026, 12, 20, 9, 15),
            dt(2026, 12, 20, 10, 15),
            None,
            false,
        );
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].title, "Standup");
        assert_eq!(conflicts[0].overlap_minutes, 15);
        // Editing the standup itself: no self-conflict.
        assert!(find_conflicts(
            &store,
            dt(2026, 12, 20, 9, 15),
            dt(2026, 12, 20, 9, 45),
            Some("s"),
            false
        )
        .is_empty());
        // All-day included only on request.
        let with_all_day = find_conflicts(
            &store,
            dt(2026, 12, 20, 12, 0),
            dt(2026, 12, 20, 13, 0),
            None,
            true,
        );
        assert_eq!(with_all_day.len(), 1);
        assert_eq!(with_all_day[0].title, "Birthday");
    }

    #[test]
    fn attendees_of_dedupes() {
        let store = store_with_events();
        let attendees = attendees_of(&store.events[0]);
        assert_eq!(attendees.len(), 1);
        assert_eq!(attendees[0].partstat, PartStat::NeedsAction);
    }

    #[test]
    fn share_list_text_round_trips_and_rejects_corruption() {
        let mut list = ShareList::new();
        assert!(list.grant(
            "work",
            "Maya@Example.com",
            SharePermission::Editor,
            100,
            None
        ));
        assert!(list.grant(
            "work",
            "sam@example.com",
            SharePermission::FreeBusyOnly,
            110,
            Some(200),
        ));
        let restored = ShareList::from_text(&list.to_text()).unwrap();
        assert_eq!(restored, list);
        assert_eq!(restored.expired(250).len(), 1);
        assert!(ShareList::from_text("crabby-shares 1\ngrant\twork\tmaya@example.com\teditor\t100\t-\ngrant\twork\tmaya@example.com\tviewer\t101\t-\n").is_err());
        assert!(ShareList::from_text("crabby-shares 1\nunknown\tline\n").is_err());
        assert_eq!(
            SharePermission::parse("delegate"),
            Some(SharePermission::Editor)
        );
        assert_eq!(
            SharePermission::Editor.next_grantable(),
            SharePermission::FreeBusyOnly
        );
    }
}
