//! Presence publishing gates (Leap-27): what may leave the
//! machine, to whom, and until when - decided explicitly,
//! previewed exactly, and exported only after confirmation.
//!
//! Honest scope: there is no presence server protocol wired
//! here (no CalDAV scheduling outbox, no Graph presence
//! publish). The publishable artifact is an ICS document the
//! user exports and shares themselves. The gates are the
//! product: publishing is off by default, every field is
//! opt-in, custom location names never leave, focus labels
//! and OOO message/delegate are separate opt-ins, the
//! audience must be named, and an expiry is honoured at
//! plan time. A plan with refusals cannot be exported.

use crate::datetime::{Date, DateTime};
use crate::model::CalendarStore;
use crate::presence::{focus_blocks_between, PresenceProfile, WorkingLocation};
use crate::sharing::write_freebusy;

pub const MAX_PUBLISH_HORIZON_DAYS: i64 = 90;
pub const MAX_PUBLISH_AUDIENCE_CHARS: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresencePublishPolicy {
    /// Master switch. Off by default; nothing publishes.
    pub enabled: bool,
    /// Who this is for ("team", "manager", an address...).
    /// Required when enabled: anonymous publishing is refused.
    pub audience: String,
    pub include_location: bool,
    pub include_focus: bool,
    /// Focus labels are content; separate from focus times.
    pub include_focus_labels: bool,
    pub include_ooo: bool,
    pub include_ooo_message: bool,
    pub include_delegate: bool,
    pub include_freebusy: bool,
    pub horizon_days: i64,
    /// Unix seconds after which this policy stops publishing.
    pub expires_unix: Option<i64>,
}

impl Default for PresencePublishPolicy {
    fn default() -> Self {
        PresencePublishPolicy {
            enabled: false,
            audience: String::new(),
            include_location: false,
            include_focus: false,
            include_focus_labels: false,
            include_ooo: false,
            include_ooo_message: false,
            include_delegate: false,
            include_freebusy: false,
            horizon_days: 14,
            expires_unix: None,
        }
    }
}

impl PresencePublishPolicy {
    pub fn serialize(&self) -> String {
        format!(
            "crabby-presence-publish 1\nenabled|{}\naudience|{}\nlocation|{}\nfocus|{}\nfocus-labels|{}\nooo|{}\nooo-message|{}\ndelegate|{}\nfreebusy|{}\nhorizon|{}\nexpires|{}\n",
            self.enabled as u8,
            escape(&self.audience),
            self.include_location as u8,
            self.include_focus as u8,
            self.include_focus_labels as u8,
            self.include_ooo as u8,
            self.include_ooo_message as u8,
            self.include_delegate as u8,
            self.include_freebusy as u8,
            self.horizon_days,
            self.expires_unix.map(|t| t.to_string()).unwrap_or_default(),
        )
    }

    pub fn parse(text: &str) -> Result<PresencePublishPolicy, String> {
        if text.len() > 64 * 1024 {
            return Err("presence publish policy too large".into());
        }
        let mut lines = text.lines();
        match lines.next() {
            Some("crabby-presence-publish 1") => {}
            _ => return Err("unsupported presence publish policy version".into()),
        }
        let mut policy = PresencePublishPolicy::default();
        let flag = |v: &str| match v {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err("bad flag in presence publish policy".to_string()),
        };
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('|')
                .ok_or("bad line in presence publish policy")?;
            match key {
                "enabled" => policy.enabled = flag(value)?,
                "audience" => policy.audience = unescape(value),
                "location" => policy.include_location = flag(value)?,
                "focus" => policy.include_focus = flag(value)?,
                "focus-labels" => policy.include_focus_labels = flag(value)?,
                "ooo" => policy.include_ooo = flag(value)?,
                "ooo-message" => policy.include_ooo_message = flag(value)?,
                "delegate" => policy.include_delegate = flag(value)?,
                "freebusy" => policy.include_freebusy = flag(value)?,
                "horizon" => {
                    policy.horizon_days = value.parse().map_err(|_| "bad horizon".to_string())?
                }
                "expires" => {
                    policy.expires_unix = if value.is_empty() {
                        None
                    } else {
                        Some(value.parse().map_err(|_| "bad expiry".to_string())?)
                    }
                }
                _ => return Err(format!("unknown presence publish field {key}")),
            }
        }
        Ok(policy)
    }
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('|', "\\|")
}

fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('|') => out.push('|'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresencePublishPlan {
    /// Gate refusals; non-empty means export is refused.
    pub refusals: Vec<String>,
    pub warnings: Vec<String>,
    /// Exactly what the audience would see, redacted.
    pub preview_lines: Vec<String>,
    /// The ICS payload (empty when refused).
    pub payload_ics: String,
    pub payload_hash: String,
    pub audience: String,
    pub horizon_days: i64,
}

impl PresencePublishPlan {
    pub fn publishable(&self) -> bool {
        self.refusals.is_empty() && !self.payload_ics.is_empty()
    }
    pub fn summary(&self) -> String {
        if self.publishable() {
            format!(
                "presence publish ready for {} ({} day(s), {} preview line(s))",
                self.audience,
                self.horizon_days,
                self.preview_lines.len()
            )
        } else {
            format!("presence publishing refused: {}", self.refusals.join("; "))
        }
    }
}

fn ics_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace('\n', "\\n")
}

fn utc_stamp(dt: DateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.date.year, dt.date.month, dt.date.day, dt.time.hour, dt.time.minute, dt.time.second
    )
}

fn date_stamp(d: Date) -> String {
    format!("{:04}{:02}{:02}", d.year, d.month, d.day)
}

fn fnv_hash(text: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Build the publish plan. `today`/`now_unix` are injected so
/// gates are testable; nothing is sent or written here.
pub fn plan_presence_publish(
    profile: &PresenceProfile,
    store: &CalendarStore,
    policy: &PresencePublishPolicy,
    today: Date,
    now_unix: i64,
    owner_address: &str,
) -> PresencePublishPlan {
    let mut refusals = Vec::new();
    let mut warnings = Vec::new();
    let horizon = policy.horizon_days.clamp(1, MAX_PUBLISH_HORIZON_DAYS);
    if horizon != policy.horizon_days {
        warnings.push(format!(
            "horizon clamped to {horizon} day(s) (max {MAX_PUBLISH_HORIZON_DAYS})"
        ));
    }
    if !policy.enabled {
        refusals.push("presence publishing is off".into());
    }
    let audience = policy.audience.trim().to_string();
    if audience.is_empty() {
        refusals.push("name the audience before publishing".into());
    }
    if audience.chars().count() > MAX_PUBLISH_AUDIENCE_CHARS {
        refusals.push("audience name too long".into());
    }
    if let Some(expires) = policy.expires_unix {
        if now_unix >= expires {
            refusals.push("presence publish policy has expired".into());
        }
    }
    let any_include = policy.include_location
        || policy.include_focus
        || policy.include_ooo
        || policy.include_freebusy;
    if !any_include {
        refusals.push("nothing is opted in to publish".into());
    }
    if policy.include_ooo_message && !policy.include_ooo {
        warnings.push("OOO message opt-in has no effect while OOO is off".into());
    }
    if policy.include_delegate && !policy.include_ooo {
        warnings.push("delegate opt-in has no effect while OOO is off".into());
    }
    if policy.include_focus_labels && !policy.include_focus {
        warnings.push("focus label opt-in has no effect while focus is off".into());
    }

    let range_start = DateTime::midnight(today);
    let range_end = DateTime::midnight(today.add_days(horizon));
    let stamp = DateTime::from_epoch_seconds_utc(now_unix.max(0));
    let mut preview: Vec<String> = Vec::new();
    let mut events_ics = String::new();
    let mut uid_counter = 0usize;
    let mut push_event = |events_ics: &mut String,
                          summary: &str,
                          start: DateTime,
                          end: DateTime,
                          all_day: bool,
                          description: Option<&str>| {
        uid_counter += 1;
        events_ics.push_str("BEGIN:VEVENT\r\n");
        events_ics.push_str(&format!(
            "UID:crabby-presence-{}-{uid_counter}@crabby-calendar\r\n",
            fnv_hash(summary)
        ));
        events_ics.push_str(&format!("DTSTAMP:{}\r\n", utc_stamp(stamp)));
        if all_day {
            events_ics.push_str(&format!(
                "DTSTART;VALUE=DATE:{}\r\nDTEND;VALUE=DATE:{}\r\n",
                date_stamp(start.date),
                date_stamp(end.date)
            ));
        } else {
            events_ics.push_str(&format!(
                "DTSTART:{}\r\nDTEND:{}\r\n",
                utc_stamp(start),
                utc_stamp(end)
            ));
        }
        events_ics.push_str(&format!("SUMMARY:{}\r\n", ics_escape(summary)));
        if let Some(description) = description {
            if !description.trim().is_empty() {
                events_ics.push_str(&format!(
                    "DESCRIPTION:{}\r\n",
                    ics_escape(description.trim())
                ));
            }
        }
        events_ics.push_str("TRANSP:OPAQUE\r\nEND:VEVENT\r\n");
    };

    if policy.include_location {
        let counts = profile.locations.counts(today, horizon);
        preview.push(format!(
            "Working location ({horizon} days): {}",
            counts.summary()
        ));
        for (date, location) in profile.locations.plan(today, horizon) {
            // Custom place names never leave the machine.
            let shown = match &location {
                WorkingLocation::Home => "Home",
                WorkingLocation::Office => "Office",
                WorkingLocation::Custom(_) => "Other location",
                WorkingLocation::Off => "Off",
            };
            if preview.len() < 16 {
                preview.push(format!("{}: {shown}", date.iso()));
            }
            push_event(
                &mut events_ics,
                &format!("Working location: {shown}"),
                DateTime::midnight(date),
                DateTime::midnight(date.add_days(1)),
                true,
                None,
            );
        }
    }
    if policy.include_focus {
        let blocks = focus_blocks_between(&profile.focus, today, today.add_days(horizon));
        preview.push(format!("Focus blocks: {}", blocks.len()));
        for block in blocks.iter().take(64) {
            let label = if policy.include_focus_labels {
                block.label.clone()
            } else {
                "Focus time".into()
            };
            if preview.len() < 24 {
                preview.push(format!(
                    "{} {}: {label}",
                    block.start.iso(),
                    block.end.iso()
                ));
            }
            push_event(&mut events_ics, &label, block.start, block.end, false, None);
        }
    }
    if policy.include_ooo {
        let blocks: Vec<_> = profile
            .out_of_office
            .iter()
            .filter(|b| b.overlaps(range_start, range_end))
            .collect();
        preview.push(format!("Out-of-office blocks: {}", blocks.len()));
        for block in blocks {
            let mut line = format!(
                "Out of office {} to {}",
                block.start.date.iso(),
                block.end.date.iso()
            );
            let mut description = String::new();
            if policy.include_ooo_message && !block.message.trim().is_empty() {
                line.push_str(&format!(" - {}", block.message.trim()));
                description.push_str(block.message.trim());
            }
            if policy.include_delegate {
                if let Some(delegate) = &block.delegate {
                    line.push_str(&format!(" (delegate: {delegate})"));
                    if !description.is_empty() {
                        description.push('\n');
                    }
                    description.push_str(&format!("Delegate: {delegate}"));
                }
            }
            preview.push(line);
            push_event(
                &mut events_ics,
                "Out of office",
                block.start,
                block.end,
                false,
                if description.is_empty() {
                    None
                } else {
                    Some(&description)
                },
            );
        }
    }
    let mut freebusy_ics = String::new();
    if policy.include_freebusy {
        let spans = store.free_busy(range_start, range_end);
        let minutes: i64 = spans.iter().map(|(s, e)| s.seconds_until(*e) / 60).sum();
        preview.push(format!(
            "Free/busy: {} busy span(s), {} minute(s), titles never included",
            spans.len(),
            minutes
        ));
        freebusy_ics = write_freebusy(store, owner_address, range_start, range_end, stamp);
    }

    if !refusals.is_empty() {
        return PresencePublishPlan {
            refusals,
            warnings,
            preview_lines: preview,
            payload_ics: String::new(),
            payload_hash: String::new(),
            audience,
            horizon_days: horizon,
        };
    }
    let mut payload = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//CrabbyFiles//Calendar//EN\r\nMETHOD:PUBLISH\r\n",
    );
    payload.push_str(&format!(
        "X-CRABBY-PRESENCE-AUDIENCE:{}\r\n",
        ics_escape(&audience)
    ));
    if let Some(expires) = policy.expires_unix {
        payload.push_str(&format!(
            "X-CRABBY-PRESENCE-EXPIRES:{}\r\n",
            utc_stamp(DateTime::from_epoch_seconds_utc(expires.max(0)))
        ));
    }
    payload.push_str(&events_ics);
    if !freebusy_ics.is_empty() {
        // Embed the VFREEBUSY component from the sharing
        // writer (strip its VCALENDAR wrapper).
        if let (Some(start), Some(end)) = (
            freebusy_ics.find("BEGIN:VFREEBUSY"),
            freebusy_ics.rfind("END:VFREEBUSY"),
        ) {
            payload.push_str(&freebusy_ics[start..end + "END:VFREEBUSY".len()]);
            payload.push_str("\r\n");
        }
    }
    payload.push_str("END:VCALENDAR\r\n");
    let payload_hash = fnv_hash(&payload);
    PresencePublishPlan {
        refusals,
        warnings,
        preview_lines: preview,
        payload_ics: payload,
        payload_hash,
        audience,
        horizon_days: horizon,
    }
}

/// Export gate: a publishable plan plus explicit user
/// confirmation. Returns the payload to write, or the named
/// refusal. Writing/sending stays with the caller.
pub fn export_presence_payload(
    plan: &PresencePublishPlan,
    confirmed: bool,
) -> Result<String, String> {
    if !plan.publishable() {
        return Err(plan.summary());
    }
    if !confirmed {
        return Err("presence export needs explicit confirmation after preview".into());
    }
    Ok(plan.payload_ics.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presence::{FocusWindow, OooDeclinePolicy, OutOfOffice};

    fn profile() -> PresenceProfile {
        let mut profile = PresenceProfile::default();
        let monday = Date::new(2026, 12, 14).unwrap();
        profile
            .locations
            .set_override(monday, WorkingLocation::Custom("Secret Client HQ".into()));
        profile.out_of_office.push(OutOfOffice {
            start: DateTime::midnight(Date::new(2026, 12, 21).unwrap()),
            end: DateTime::midnight(Date::new(2026, 12, 28).unwrap()),
            message: "Family trip to Lisbon".into(),
            delegate: Some("sam@example.com".into()),
            policy: OooDeclinePolicy::DeclineNew,
        });
        profile.focus.push(FocusWindow {
            weekdays: [true, false, true, false, false, false, false],
            start_minute: 9 * 60,
            end_minute: 11 * 60,
            label: "Deep work on merger".into(),
        });
        profile
    }

    fn policy() -> PresencePublishPolicy {
        PresencePublishPolicy {
            enabled: true,
            audience: "team".into(),
            include_location: true,
            include_focus: true,
            include_ooo: true,
            include_freebusy: true,
            horizon_days: 14,
            ..Default::default()
        }
    }

    #[test]
    fn gates_refuse_by_default_and_redact_by_default() {
        let store = CalendarStore::new();
        let today = Date::new(2026, 12, 14).unwrap();
        // Default policy: off, no audience, nothing opted in.
        let plan = plan_presence_publish(
            &profile(),
            &store,
            &PresencePublishPolicy::default(),
            today,
            1_797_000_000,
            "ada@example.com",
        );
        assert!(!plan.publishable());
        assert!(plan.refusals.len() >= 3, "{:?}", plan.refusals);
        assert!(export_presence_payload(&plan, true).is_err());

        // Opted-in plan redacts custom place, focus label,
        // OOO message and delegate.
        let plan = plan_presence_publish(
            &profile(),
            &store,
            &policy(),
            today,
            1_797_000_000,
            "ada@example.com",
        );
        assert!(plan.publishable(), "{:?}", plan.refusals);
        for secret in ["Secret Client HQ", "merger", "Lisbon", "sam@example.com"] {
            assert!(
                !plan.payload_ics.contains(secret),
                "payload leaked {secret}"
            );
            assert!(
                !plan.preview_lines.join("\n").contains(secret),
                "preview leaked {secret}"
            );
        }
        assert!(plan.payload_ics.contains("Other location"));
        assert!(plan.payload_ics.contains("BEGIN:VFREEBUSY"));
        // Export needs confirmation.
        assert!(export_presence_payload(&plan, false).is_err());
        assert!(export_presence_payload(&plan, true).is_ok());

        // Explicit opt-ins include the details.
        let mut open = policy();
        open.include_focus_labels = true;
        open.include_ooo_message = true;
        open.include_delegate = true;
        let plan = plan_presence_publish(
            &profile(),
            &store,
            &open,
            today,
            1_797_000_000,
            "ada@example.com",
        );
        assert!(plan.payload_ics.contains("merger"));
        assert!(plan.payload_ics.contains("Lisbon"));
        assert!(plan.payload_ics.contains("sam@example.com"));
        // Custom location name still never leaves.
        assert!(!plan.payload_ics.contains("Secret Client HQ"));
    }

    #[test]
    fn expiry_and_policy_round_trip() {
        let store = CalendarStore::new();
        let today = Date::new(2026, 12, 14).unwrap();
        let mut expired = policy();
        expired.expires_unix = Some(1_700_000_000);
        let plan = plan_presence_publish(
            &profile(),
            &store,
            &expired,
            today,
            1_797_000_000,
            "ada@example.com",
        );
        assert!(!plan.publishable());
        assert!(plan.refusals.iter().any(|r| r.contains("expired")));

        let mut p = policy();
        p.audience = "team | leads".into();
        p.expires_unix = Some(1_900_000_000);
        let parsed = PresencePublishPolicy::parse(&p.serialize()).unwrap();
        assert_eq!(parsed, p);
        assert!(PresencePublishPolicy::parse("nonsense").is_err());
    }
}
