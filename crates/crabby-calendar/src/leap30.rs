//! Calendar Leap-30: scheduling polls (find-a-time), event
//! templates + duplication, and the recurring-occurrence
//! exception editor model.
//!
//! What already existed and is reused: single-occurrence
//! detach/cancel/restore (`exceptions`: EXDATE +
//! RECURRENCE-ID overrides), series split for
//! "this and following" (`series_split`: COUNT/UNTIL
//! recomputation, exception migration, fresh UID), ICS
//! round-trip (`ics`), and embedded-rule timezone
//! conversion (`tz_generate`).
//!
//! What this module adds: a local, iTIP-free poll model
//! (candidate slots in UTC, per-invitee yes/if-needed/no
//! votes, tally + best-slot ranking, deadline/reminder
//! plan, finalize into a real event, JSON export/import),
//! an event-template library model (save/apply/duplicate
//! with date shift, JSON import/export with validation,
//! persisted in store meta and re-validated on load), and
//! a unified edit/delete scope plan+apply (this occurrence
//! only / this and following / entire series) with an
//! exception list and revert. Nothing here sends mail or
//! contacts a server; invitees are local records until the
//! user hands an invitation to Crabby Mail themselves.

use crate::datetime::{DateTime, TimeZone};
use crate::exceptions::{cancel_occurrence, detach_occurrence, restore_occurrence, OccurrenceEdit};
use crate::jscalendar::{parse_json, JVal};
use crate::model::{CalendarStore, Event, Frequency, RecurrenceRule, Reminder};
use crate::series_split::{plan_series_split, split_series};

pub const MAX_POLLS: usize = 128;
pub const MAX_POLL_SLOTS: usize = 32;
pub const MAX_POLL_INVITEES: usize = 64;
pub const MAX_TEMPLATES: usize = 128;
pub const MAX_LEAP30_JSON_BYTES: usize = 512 * 1024;

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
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
    out
}
fn q(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}
fn plausible_addr(s: &str) -> bool {
    let s = s.trim();
    s.len() <= 254
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
        && s.split_once('@').is_some_and(|(a, b)| {
            !a.is_empty() && b.contains('.') && !b.starts_with('.') && !b.ends_with('.')
        })
}

// ------------------------------------------------------------ scheduling polls

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteChoice {
    Yes,
    IfNeeded,
    No,
}
impl VoteChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            VoteChoice::Yes => "yes",
            VoteChoice::IfNeeded => "if-needed",
            VoteChoice::No => "no",
        }
    }
    pub fn parse(s: &str) -> Option<VoteChoice> {
        match s {
            "yes" => Some(VoteChoice::Yes),
            "if-needed" => Some(VoteChoice::IfNeeded),
            "no" => Some(VoteChoice::No),
            _ => None,
        }
    }
    fn score(self) -> i64 {
        match self {
            VoteChoice::Yes => 2,
            VoteChoice::IfNeeded => 1,
            VoteChoice::No => -2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollStatus {
    Open,
    Closed,
    Finalized,
}
impl PollStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PollStatus::Open => "open",
            PollStatus::Closed => "closed",
            PollStatus::Finalized => "finalized",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollSlot {
    pub id: String,
    /// Slot start/end as UTC epoch seconds; display converts
    /// per viewer zone, so DST is handled at render time.
    pub start_unix: i64,
    pub end_unix: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollVote {
    pub invitee: String,
    pub slot_id: String,
    pub choice: VoteChoice,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulingPoll {
    pub id: String,
    pub title: String,
    pub organizer: String,
    pub invitees: Vec<String>,
    pub slots: Vec<PollSlot>,
    pub votes: Vec<PollVote>,
    pub deadline_unix: Option<i64>,
    pub status: PollStatus,
    pub finalized_event_id: Option<String>,
    pub finalized_slot_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotTally {
    pub slot_id: String,
    pub yes: usize,
    pub if_needed: usize,
    pub no: usize,
    pub missing: usize,
    pub score: i64,
    /// 1-based rank after sorting (best first).
    pub rank: usize,
}

impl SchedulingPoll {
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.id.trim().is_empty() {
            problems.push("poll id is empty".into());
        }
        if self.title.trim().is_empty() {
            problems.push("poll title is empty".into());
        }
        if self.slots.is_empty() {
            problems.push("poll has no candidate slots".into());
        }
        if self.slots.len() > MAX_POLL_SLOTS {
            problems.push(format!("too many slots (max {MAX_POLL_SLOTS})"));
        }
        if self.invitees.len() > MAX_POLL_INVITEES {
            problems.push(format!("too many invitees (max {MAX_POLL_INVITEES})"));
        }
        let mut slot_ids: Vec<&str> = Vec::new();
        for slot in &self.slots {
            if slot.end_unix <= slot.start_unix {
                problems.push(format!("slot {} ends before it starts", slot.id));
            }
            if slot_ids.contains(&slot.id.as_str()) {
                problems.push(format!("duplicate slot id {}", slot.id));
            }
            slot_ids.push(&slot.id);
        }
        for invitee in &self.invitees {
            if !plausible_addr(invitee) {
                problems.push(format!("invitee {invitee:?} is not a plausible address"));
            }
        }
        for vote in &self.votes {
            if !self
                .invitees
                .iter()
                .any(|i| i.eq_ignore_ascii_case(&vote.invitee))
            {
                problems.push(format!("vote from non-invitee {}", vote.invitee));
            }
            if !slot_ids.contains(&vote.slot_id.as_str()) {
                problems.push(format!("vote for unknown slot {}", vote.slot_id));
            }
        }
        problems
    }

    /// Record/replace one invitee's vote for one slot.
    pub fn vote(&mut self, invitee: &str, slot_id: &str, choice: VoteChoice) -> Result<(), String> {
        if self.status != PollStatus::Open {
            return Err(format!(
                "poll is {}; voting is closed",
                self.status.as_str()
            ));
        }
        let invitee = invitee.trim().to_ascii_lowercase();
        if !self
            .invitees
            .iter()
            .any(|i| i.eq_ignore_ascii_case(&invitee))
        {
            return Err(format!("{invitee} is not an invitee of this poll"));
        }
        if !self.slots.iter().any(|s| s.id == slot_id) {
            return Err(format!("unknown slot {slot_id}"));
        }
        if let Some(existing) = self
            .votes
            .iter_mut()
            .find(|v| v.invitee.eq_ignore_ascii_case(&invitee) && v.slot_id == slot_id)
        {
            existing.choice = choice;
        } else {
            self.votes.push(PollVote {
                invitee,
                slot_id: slot_id.to_string(),
                choice,
            });
        }
        Ok(())
    }

    pub fn choice_of(&self, invitee: &str, slot_id: &str) -> Option<VoteChoice> {
        self.votes
            .iter()
            .find(|v| v.invitee.eq_ignore_ascii_case(invitee) && v.slot_id == slot_id)
            .map(|v| v.choice)
    }

    /// Tallies ranked best-first: score (yes=2, if-needed=1,
    /// no=-2), then most yes, then earliest slot.
    pub fn tally(&self) -> Vec<SlotTally> {
        let mut tallies: Vec<SlotTally> = self
            .slots
            .iter()
            .map(|slot| {
                let mut t = SlotTally {
                    slot_id: slot.id.clone(),
                    yes: 0,
                    if_needed: 0,
                    no: 0,
                    missing: 0,
                    score: 0,
                    rank: 0,
                };
                for invitee in &self.invitees {
                    match self.choice_of(invitee, &slot.id) {
                        Some(VoteChoice::Yes) => t.yes += 1,
                        Some(VoteChoice::IfNeeded) => t.if_needed += 1,
                        Some(VoteChoice::No) => t.no += 1,
                        None => t.missing += 1,
                    }
                }
                t.score = self
                    .votes
                    .iter()
                    .filter(|v| v.slot_id == slot.id)
                    .map(|v| v.choice.score())
                    .sum();
                t
            })
            .collect();
        let start_of = |id: &str| {
            self.slots
                .iter()
                .find(|s| s.id == id)
                .map(|s| s.start_unix)
                .unwrap_or(i64::MAX)
        };
        tallies.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then(b.yes.cmp(&a.yes))
                .then(a.no.cmp(&b.no))
                .then(start_of(&a.slot_id).cmp(&start_of(&b.slot_id)))
        });
        for (i, t) in tallies.iter_mut().enumerate() {
            t.rank = i + 1;
        }
        tallies
    }

    pub fn best_slot(&self) -> Option<&PollSlot> {
        let best = self.tally().into_iter().next()?;
        self.slots.iter().find(|s| s.id == best.slot_id)
    }

    /// Deadline + reminder plan (local only; nothing is sent).
    pub fn reminder_plan(&self, now_unix: i64) -> Vec<String> {
        let mut lines = Vec::new();
        let voted: Vec<&str> = self
            .invitees
            .iter()
            .filter(|i| self.votes.iter().any(|v| v.invitee.eq_ignore_ascii_case(i)))
            .map(|s| s.as_str())
            .collect();
        let waiting: Vec<&str> = self
            .invitees
            .iter()
            .filter(|i| !voted.contains(&i.as_str()))
            .map(|s| s.as_str())
            .collect();
        match self.deadline_unix {
            Some(d) if d <= now_unix => lines.push(format!(
                "deadline passed ({} UTC); {} invitee(s) never voted",
                DateTime::from_epoch_seconds_utc(d).iso(),
                waiting.len()
            )),
            Some(d) => lines.push(format!(
                "votes close {} UTC; remind {} waiting invitee(s) one day before and one hour before (local plan, nothing sent)",
                DateTime::from_epoch_seconds_utc(d).iso(),
                waiting.len()
            )),
            None => lines.push("no deadline set; reminders are manual".into()),
        }
        if !waiting.is_empty() {
            lines.push(format!("waiting on: {}", waiting.join(", ")));
        }
        lines
    }

    /// Finalize into a real event and close the poll. The
    /// event carries the invitees as attendees; sending an
    /// invitation stays a separate, user-reviewed step.
    pub fn finalize(
        &mut self,
        store: &mut CalendarStore,
        slot_id: &str,
        calendar_id: &str,
        new_event_id: &str,
    ) -> Result<Event, String> {
        if self.status == PollStatus::Finalized {
            return Err("poll is already finalized".into());
        }
        let problems = self.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        let slot = self
            .slots
            .iter()
            .find(|s| s.id == slot_id)
            .cloned()
            .ok_or_else(|| format!("unknown slot {slot_id}"))?;
        if store.event(new_event_id).is_some() {
            return Err(format!("event id {new_event_id} is already in use"));
        }
        let mut event = Event::new(
            new_event_id,
            calendar_id,
            &self.title,
            DateTime::from_epoch_seconds_utc(slot.start_unix),
            DateTime::from_epoch_seconds_utc(slot.end_unix),
        );
        event.timezone = TimeZone::utc();
        event.attendees = self.invitees.clone();
        event.organizer = self.organizer.clone();
        event.description = format!(
            "Finalized from scheduling poll {} (slot {}). {}",
            self.id,
            slot.id,
            self.tally()
                .iter()
                .find(|t| t.slot_id == slot.id)
                .map(|t| format!(
                    "{} yes, {} if-needed, {} no, {} no reply",
                    t.yes, t.if_needed, t.no, t.missing
                ))
                .unwrap_or_default()
        );
        let problems = store.add_event(event.clone());
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        self.status = PollStatus::Finalized;
        self.finalized_event_id = Some(new_event_id.to_string());
        self.finalized_slot_id = Some(slot_id.to_string());
        Ok(event)
    }

    pub fn summary(&self) -> String {
        format!(
            "{}: {} slot(s), {} invitee(s), {} vote(s), {}",
            self.title,
            self.slots.len(),
            self.invitees.len(),
            self.votes.len(),
            self.status.as_str()
        )
    }

    pub fn to_json(&self) -> String {
        let slots: Vec<String> = self
            .slots
            .iter()
            .map(|s| {
                format!(
                    "{{\"id\":{},\"start_unix\":{},\"end_unix\":{}}}",
                    q(&s.id),
                    s.start_unix,
                    s.end_unix
                )
            })
            .collect();
        let votes: Vec<String> = self
            .votes
            .iter()
            .map(|v| {
                format!(
                    "{{\"invitee\":{},\"slot_id\":{},\"choice\":{}}}",
                    q(&v.invitee),
                    q(&v.slot_id),
                    q(v.choice.as_str())
                )
            })
            .collect();
        format!(
            "{{\"format\":\"crabby-calendar-poll\",\"version\":1,\"id\":{},\"title\":{},\"organizer\":{},\"invitees\":[{}],\"slots\":[{}],\"votes\":[{}],\"deadline_unix\":{},\"status\":{},\"finalized_event_id\":{},\"finalized_slot_id\":{}}}",
            q(&self.id),
            q(&self.title),
            q(&self.organizer),
            self.invitees.iter().map(|i| q(i)).collect::<Vec<_>>().join(","),
            slots.join(","),
            votes.join(","),
            self.deadline_unix.map(|d| d.to_string()).unwrap_or_else(|| "null".into()),
            q(self.status.as_str()),
            self.finalized_event_id.as_deref().map(q).unwrap_or_else(|| "null".into()),
            self.finalized_slot_id.as_deref().map(q).unwrap_or_else(|| "null".into()),
        )
    }

    pub fn from_json(text: &str) -> Result<SchedulingPoll, String> {
        if text.len() > MAX_LEAP30_JSON_BYTES {
            return Err("poll JSON exceeds the import size cap".into());
        }
        let v = parse_json(text).map_err(|e| format!("poll JSON: {e}"))?;
        if v.get("format").and_then(JVal::as_str) != Some("crabby-calendar-poll") {
            return Err("not a crabby-calendar-poll document".into());
        }
        let get_str = |k: &str| v.get(k).and_then(JVal::as_str).unwrap_or("").to_string();
        let invitees = v
            .get("invitees")
            .and_then(JVal::as_arr)
            .unwrap_or(&[])
            .iter()
            .filter_map(JVal::as_str)
            .map(|s| clean(s, 254).to_ascii_lowercase())
            .take(MAX_POLL_INVITEES)
            .collect();
        let slots = v
            .get("slots")
            .and_then(JVal::as_arr)
            .unwrap_or(&[])
            .iter()
            .take(MAX_POLL_SLOTS)
            .map(|s| PollSlot {
                id: clean(s.get("id").and_then(JVal::as_str).unwrap_or(""), 128),
                start_unix: s.get("start_unix").and_then(JVal::as_i64).unwrap_or(0),
                end_unix: s.get("end_unix").and_then(JVal::as_i64).unwrap_or(0),
            })
            .collect();
        let votes = v
            .get("votes")
            .and_then(JVal::as_arr)
            .unwrap_or(&[])
            .iter()
            .filter_map(|vote| {
                Some(PollVote {
                    invitee: clean(vote.get("invitee").and_then(JVal::as_str)?, 254)
                        .to_ascii_lowercase(),
                    slot_id: clean(vote.get("slot_id").and_then(JVal::as_str)?, 128),
                    choice: VoteChoice::parse(vote.get("choice").and_then(JVal::as_str)?)?,
                })
            })
            .take(MAX_POLL_INVITEES * MAX_POLL_SLOTS)
            .collect();
        let poll = SchedulingPoll {
            id: clean(&get_str("id"), 128),
            title: clean(&get_str("title"), 300),
            organizer: clean(&get_str("organizer"), 254),
            invitees,
            slots,
            votes,
            deadline_unix: v.get("deadline_unix").and_then(JVal::as_i64),
            status: match get_str("status").as_str() {
                "closed" => PollStatus::Closed,
                "finalized" => PollStatus::Finalized,
                _ => PollStatus::Open,
            },
            finalized_event_id: v
                .get("finalized_event_id")
                .and_then(JVal::as_str)
                .map(|s| clean(s, 128)),
            finalized_slot_id: v
                .get("finalized_slot_id")
                .and_then(JVal::as_str)
                .map(|s| clean(s, 128)),
        };
        let problems = poll.validate();
        if problems.is_empty() {
            Ok(poll)
        } else {
            Err(format!("invalid poll: {}", problems.join("; ")))
        }
    }
}

/// Slot label in a viewer zone (embedded DST rules). An
/// unknown zone falls back to UTC and says so.
pub fn format_slot_for_zone(slot: &PollSlot, zone_id: &str) -> String {
    let start = DateTime::from_epoch_seconds_utc(slot.start_unix);
    let end = DateTime::from_epoch_seconds_utc(slot.end_unix);
    match (
        crate::tz_generate::utc_to_local(zone_id, start),
        crate::tz_generate::utc_to_local(zone_id, end),
    ) {
        (Some((s, off)), Some((e, _))) => format!(
            "{} {}-{} {} ({})",
            s.date.iso(),
            s.time.hhmm(),
            e.time.hhmm(),
            off.abbr,
            zone_id
        ),
        _ => format!(
            "{} {}-{} UTC (zone {zone_id} unresolved)",
            start.date.iso(),
            start.time.hhmm(),
            end.time.hhmm()
        ),
    }
}

pub fn serialize_polls(polls: &[SchedulingPoll]) -> String {
    if polls.is_empty() {
        return String::new();
    }
    format!(
        "[{}]",
        polls
            .iter()
            .take(MAX_POLLS)
            .map(|p| p.to_json())
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// Parse persisted polls, re-validating each; invalid rows
/// are dropped with the valid ones kept (store-meta load
/// must never lose the whole calendar over one bad poll).
pub fn parse_polls(text: &str) -> Vec<SchedulingPoll> {
    if text.trim().is_empty() || text.len() > MAX_LEAP30_JSON_BYTES * 4 {
        return Vec::new();
    }
    let Ok(v) = parse_json(text) else {
        return Vec::new();
    };
    let Some(arr) = v.as_arr() else {
        return Vec::new();
    };
    arr.iter()
        .take(MAX_POLLS)
        .filter_map(|item| {
            // Re-serialise through the single-poll validator.
            let text = jval_to_json(item);
            SchedulingPoll::from_json(&text).ok()
        })
        .collect()
}

fn jval_to_json(v: &JVal) -> String {
    match v {
        JVal::Null => "null".into(),
        JVal::Bool(b) => b.to_string(),
        JVal::Num(n) => {
            if n.fract() == 0.0 {
                format!("{}", *n as i64)
            } else {
                format!("{n}")
            }
        }
        JVal::Str(s) => q(s),
        JVal::Arr(a) => format!(
            "[{}]",
            a.iter().map(jval_to_json).collect::<Vec<_>>().join(",")
        ),
        JVal::Obj(p) => format!(
            "{{{}}}",
            p.iter()
                .map(|(k, val)| format!("{}:{}", q(k), jval_to_json(val)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

// ------------------------------------------------------------ templates + duplication

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventTemplate {
    pub id: String,
    pub name: String,
    pub title: String,
    pub location: String,
    pub description: String,
    pub duration_minutes: i64,
    pub all_day: bool,
    pub calendar_id: String,
    pub timezone_id: String,
    pub attendees: Vec<String>,
    pub categories: Vec<String>,
    /// Relative reminder leads (minutes before), display only.
    pub reminder_minutes: Vec<i64>,
    /// Simple recurrence shape, when the source event recurred.
    pub recurrence_freq: Option<String>,
    pub recurrence_interval: u32,
    pub recurrence_count: Option<u32>,
}

impl EventTemplate {
    pub fn from_event(id: &str, name: &str, event: &Event) -> EventTemplate {
        EventTemplate {
            id: id.to_string(),
            name: if name.trim().is_empty() {
                event.title.clone()
            } else {
                name.to_string()
            },
            title: event.title.clone(),
            location: event.location.clone(),
            description: event.description.clone(),
            duration_minutes: ((event.end.epoch_seconds_as_utc()
                - event.start.epoch_seconds_as_utc())
                / 60)
                .max(0),
            all_day: event.all_day,
            calendar_id: event.calendar_id.clone(),
            timezone_id: event.timezone.id.clone(),
            attendees: event.attendees.clone(),
            categories: event.categories.clone(),
            reminder_minutes: event
                .reminders
                .iter()
                .filter_map(|r| match &r.trigger {
                    crate::model::ReminderTrigger::Relative { minutes_before } => {
                        Some(*minutes_before)
                    }
                    _ => None,
                })
                .collect(),
            recurrence_freq: event
                .recurrence
                .as_ref()
                .map(|r| match r.freq {
                    Frequency::Secondly => "secondly",
                    Frequency::Minutely => "minutely",
                    Frequency::Hourly => "hourly",
                    Frequency::Daily => "daily",
                    Frequency::Weekly => "weekly",
                    Frequency::Monthly => "monthly",
                    Frequency::Yearly => "yearly",
                })
                .map(str::to_string),
            recurrence_interval: event.recurrence.as_ref().map(|r| r.interval).unwrap_or(1),
            recurrence_count: event.recurrence.as_ref().and_then(|r| r.count),
        }
    }

    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.id.trim().is_empty() {
            problems.push("template id is empty".into());
        }
        if self.name.trim().is_empty() || self.title.trim().is_empty() {
            problems.push("template name/title is empty".into());
        }
        if !(0..=60 * 24 * 31).contains(&self.duration_minutes) {
            problems.push("template duration is out of range".into());
        }
        if self.attendees.len() > 64 || self.categories.len() > 32 {
            problems.push("template attendees/categories exceed caps".into());
        }
        for a in &self.attendees {
            if !plausible_addr(a) {
                problems.push(format!("attendee {a:?} is not a plausible address"));
            }
        }
        if let Some(freq) = &self.recurrence_freq {
            if !matches!(
                freq.as_str(),
                "daily" | "weekly" | "monthly" | "yearly" | "hourly"
            ) {
                problems.push(format!("unsupported template recurrence {freq:?}"));
            }
        }
        problems
    }

    /// Materialise a new event from the template at `start`
    /// (wall time in the template zone). Plan/apply is the
    /// caller's confirm step; this only builds the event.
    pub fn apply(&self, new_event_id: &str, start: DateTime) -> Result<Event, String> {
        let problems = self.validate();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        let duration = if self.all_day {
            self.duration_minutes.max(24 * 60)
        } else {
            self.duration_minutes.max(15)
        };
        let mut event = Event::new(
            new_event_id,
            if self.calendar_id.is_empty() {
                "personal"
            } else {
                &self.calendar_id
            },
            &self.title,
            start,
            start.add_minutes(duration),
        );
        event.location = self.location.clone();
        event.description = self.description.clone();
        event.all_day = self.all_day;
        event.attendees = self.attendees.clone();
        event.categories = self.categories.clone();
        event.reminders = self
            .reminder_minutes
            .iter()
            .take(8)
            .map(|m| Reminder::display(*m))
            .collect();
        if self.timezone_id == "UTC" {
            event.timezone = TimeZone::utc();
        } else if !self.timezone_id.is_empty() && self.timezone_id != "Floating" {
            event.timezone = TimeZone::named(&self.timezone_id);
        }
        if let Some(freq) = &self.recurrence_freq {
            let frequency = match freq.as_str() {
                "daily" => Frequency::Daily,
                "weekly" => Frequency::Weekly,
                "monthly" => Frequency::Monthly,
                "yearly" => Frequency::Yearly,
                "hourly" => Frequency::Hourly,
                _ => Frequency::Weekly,
            };
            let mut rule = RecurrenceRule::every(frequency, self.recurrence_interval.max(1));
            rule.count = self.recurrence_count;
            event.recurrence = Some(rule);
        }
        Ok(event)
    }

    pub fn summary(&self) -> String {
        format!(
            "{}: {} ({} min{}{})",
            self.name,
            self.title,
            self.duration_minutes,
            if self.location.is_empty() {
                String::new()
            } else {
                format!(", {}", self.location)
            },
            match &self.recurrence_freq {
                Some(f) => format!(", repeats {f}"),
                None => String::new(),
            }
        )
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"format\":\"crabby-calendar-template\",\"version\":1,\"id\":{},\"name\":{},\"title\":{},\"location\":{},\"description\":{},\"duration_minutes\":{},\"all_day\":{},\"calendar_id\":{},\"timezone_id\":{},\"attendees\":[{}],\"categories\":[{}],\"reminder_minutes\":[{}],\"recurrence_freq\":{},\"recurrence_interval\":{},\"recurrence_count\":{}}}",
            q(&self.id),
            q(&self.name),
            q(&self.title),
            q(&self.location),
            q(&self.description),
            self.duration_minutes,
            self.all_day,
            q(&self.calendar_id),
            q(&self.timezone_id),
            self.attendees.iter().map(|a| q(a)).collect::<Vec<_>>().join(","),
            self.categories.iter().map(|c| q(c)).collect::<Vec<_>>().join(","),
            self.reminder_minutes.iter().map(|m| m.to_string()).collect::<Vec<_>>().join(","),
            self.recurrence_freq.as_deref().map(q).unwrap_or_else(|| "null".into()),
            self.recurrence_interval,
            self.recurrence_count.map(|c| c.to_string()).unwrap_or_else(|| "null".into()),
        )
    }

    pub fn from_json(text: &str) -> Result<EventTemplate, String> {
        if text.len() > MAX_LEAP30_JSON_BYTES {
            return Err("template JSON exceeds the import size cap".into());
        }
        let v = parse_json(text).map_err(|e| format!("template JSON: {e}"))?;
        if v.get("format").and_then(JVal::as_str) != Some("crabby-calendar-template") {
            return Err("not a crabby-calendar-template document".into());
        }
        let s = |k: &str, max: usize| clean(v.get(k).and_then(JVal::as_str).unwrap_or(""), max);
        let strs = |k: &str, cap: usize| -> Vec<String> {
            v.get(k)
                .and_then(JVal::as_arr)
                .unwrap_or(&[])
                .iter()
                .filter_map(JVal::as_str)
                .map(|x| clean(x, 300))
                .take(cap)
                .collect()
        };
        let template = EventTemplate {
            id: s("id", 128),
            name: s("name", 200),
            title: s("title", 300),
            location: s("location", 300),
            description: s("description", 4000),
            duration_minutes: v
                .get("duration_minutes")
                .and_then(JVal::as_i64)
                .unwrap_or(60),
            all_day: v.get("all_day").and_then(JVal::as_bool).unwrap_or(false),
            calendar_id: s("calendar_id", 128),
            timezone_id: s("timezone_id", 128),
            attendees: strs("attendees", 64),
            categories: strs("categories", 32),
            reminder_minutes: v
                .get("reminder_minutes")
                .and_then(JVal::as_arr)
                .unwrap_or(&[])
                .iter()
                .filter_map(JVal::as_i64)
                .take(8)
                .collect(),
            recurrence_freq: v
                .get("recurrence_freq")
                .and_then(JVal::as_str)
                .map(|f| clean(f, 32)),
            recurrence_interval: v
                .get("recurrence_interval")
                .and_then(JVal::as_i64)
                .unwrap_or(1)
                .clamp(1, 366) as u32,
            recurrence_count: v
                .get("recurrence_count")
                .and_then(JVal::as_i64)
                .and_then(|c| u32::try_from(c).ok()),
        };
        let problems = template.validate();
        if problems.is_empty() {
            Ok(template)
        } else {
            Err(format!("invalid template: {}", problems.join("; ")))
        }
    }
}

pub fn serialize_templates(templates: &[EventTemplate]) -> String {
    if templates.is_empty() {
        return String::new();
    }
    format!(
        "[{}]",
        templates
            .iter()
            .take(MAX_TEMPLATES)
            .map(|t| t.to_json())
            .collect::<Vec<_>>()
            .join(",")
    )
}

pub fn parse_templates(text: &str) -> Vec<EventTemplate> {
    if text.trim().is_empty() || text.len() > MAX_LEAP30_JSON_BYTES * 4 {
        return Vec::new();
    }
    let Ok(v) = parse_json(text) else {
        return Vec::new();
    };
    let Some(arr) = v.as_arr() else {
        return Vec::new();
    };
    arr.iter()
        .take(MAX_TEMPLATES)
        .filter_map(|item| EventTemplate::from_json(&jval_to_json(item)).ok())
        .collect()
}

/// Duplicate one event or a whole series with a day shift.
/// Series duplication clones the master and every override
/// under a fresh UID; RSVP partstats reset (the copy has
/// not been answered), SEQUENCE restarts at 0.
pub fn duplicate_event(
    store: &mut CalendarStore,
    event_id: &str,
    new_id: &str,
    shift_days: i64,
    whole_series: bool,
) -> Result<Vec<String>, String> {
    let source = store
        .event(event_id)
        .cloned()
        .ok_or_else(|| format!("no event {event_id}"))?;
    if new_id.trim().is_empty() || store.event(new_id).is_some() {
        return Err(format!("new event id {new_id:?} is empty or taken"));
    }
    let shift = |dt: DateTime| dt.add_days(shift_days);
    if !whole_series || source.recurrence.is_none() {
        let mut copy = source.clone();
        copy.id = new_id.to_string();
        copy.uid = new_id.to_string();
        copy.recurrence_id = None;
        copy.start = shift(source.start);
        copy.end = shift(source.end);
        copy.exdates = source.exdates.iter().map(|d| shift(*d)).collect();
        copy.rdates = source.rdates.iter().map(|d| shift(*d)).collect();
        if let Some(rule) = &mut copy.recurrence {
            if let Some(until) = rule.until {
                rule.until = Some(shift(until));
            }
        }
        copy.attendee_partstats.clear();
        copy.sequence = 0;
        let problems = store.add_event(copy);
        if problems.is_empty() {
            Ok(vec![new_id.to_string()])
        } else {
            Err(problems.join("; "))
        }
    } else {
        let uid = source.uid().to_string();
        let components: Vec<Event> = store
            .events
            .iter()
            .filter(|e| e.uid() == uid)
            .cloned()
            .collect();
        let mut created = Vec::new();
        for (i, component) in components.iter().enumerate() {
            let copy_id = if component.id == event_id {
                new_id.to_string()
            } else {
                format!("{new_id}-x{i}")
            };
            if store.event(&copy_id).is_some() {
                return Err(format!("new event id {copy_id} is taken"));
            }
            let mut copy = component.clone();
            copy.id = copy_id.clone();
            copy.uid = new_id.to_string();
            copy.start = shift(component.start);
            copy.end = shift(component.end);
            copy.recurrence_id = component.recurrence_id.map(shift);
            copy.exdates = component.exdates.iter().map(|d| shift(*d)).collect();
            copy.rdates = component.rdates.iter().map(|d| shift(*d)).collect();
            if let Some(rule) = &mut copy.recurrence {
                if let Some(until) = rule.until {
                    rule.until = Some(shift(until));
                }
            }
            copy.attendee_partstats.clear();
            copy.sequence = 0;
            created.push(copy);
        }
        let ids: Vec<String> = created.iter().map(|e| e.id.clone()).collect();
        for event in created {
            let problems = store.add_event(event);
            if !problems.is_empty() {
                return Err(problems.join("; "));
            }
        }
        Ok(ids)
    }
}

// ------------------------------------------------------------ occurrence scope editor

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditScope {
    ThisOnly,
    ThisAndFollowing,
    EntireSeries,
}
impl EditScope {
    pub fn as_str(self) -> &'static str {
        match self {
            EditScope::ThisOnly => "this-occurrence",
            EditScope::ThisAndFollowing => "this-and-following",
            EditScope::EntireSeries => "entire-series",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            EditScope::ThisOnly => "This occurrence only",
            EditScope::ThisAndFollowing => "This and following",
            EditScope::EntireSeries => "Entire series",
        }
    }
    pub fn parse(s: &str) -> Option<EditScope> {
        match s {
            "this-occurrence" | "this" => Some(EditScope::ThisOnly),
            "this-and-following" | "following" => Some(EditScope::ThisAndFollowing),
            "entire-series" | "series" => Some(EditScope::EntireSeries),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OccurrenceScopePlan {
    pub scope: EditScope,
    pub series_id: String,
    pub occurrence_start: DateTime,
    pub lines: Vec<String>,
    pub requires_confirm: bool,
}

impl OccurrenceScopePlan {
    pub fn summary(&self) -> String {
        format!(
            "{} on {} at {}: {}",
            self.scope.label(),
            self.series_id,
            self.occurrence_start.iso(),
            self.lines.join("; ")
        )
    }
}

/// Dry-run scope plan for editing/deleting one occurrence.
/// Plan-only: apply is always-confirm at the GUI/agent layer.
pub fn plan_occurrence_scope(
    store: &CalendarStore,
    series_id: &str,
    occurrence_start: DateTime,
    scope: EditScope,
    delete: bool,
    new_id: &str,
    edit: &OccurrenceEdit,
) -> Result<OccurrenceScopePlan, String> {
    let series = store
        .event(series_id)
        .ok_or_else(|| format!("no event series {series_id}"))?;
    if series.recurrence.is_none() {
        return Err(format!(
            "event {series_id} does not recur; edit it directly"
        ));
    }
    let lines = match (scope, delete) {
        (EditScope::ThisOnly, true) => vec![format!(
            "adds EXDATE {} to the series; other occurrences are untouched",
            occurrence_start.iso()
        )],
        (EditScope::ThisOnly, false) => vec![
            format!("adds EXDATE {} to the series", occurrence_start.iso()),
            format!(
                "inserts a RECURRENCE-ID override (same UID {}, new component {new_id}) with the edited fields",
                series.uid()
            ),
        ],
        (EditScope::ThisAndFollowing, _) => {
            let plan = plan_series_split(store, series_id, occurrence_start, new_id, edit)
                .map_err(|e| e.to_string())?;
            let mut lines = vec![plan.summary()];
            if delete {
                lines.push(
                    "the split-off later series is then removed, leaving the truncated original"
                        .into(),
                );
            }
            lines
        }
        (EditScope::EntireSeries, true) => vec![format!(
            "removes the master and every override of UID {}",
            series.uid()
        )],
        (EditScope::EntireSeries, false) => vec![
            "edits the master component; every occurrence and existing exception keeps its RECURRENCE-ID"
                .into(),
        ],
    };
    Ok(OccurrenceScopePlan {
        scope,
        series_id: series_id.to_string(),
        occurrence_start,
        lines,
        requires_confirm: true,
    })
}

/// Apply a scoped edit/delete. Callers must have confirmed;
/// every branch validates before mutating via the existing
/// exception/split models.
pub fn apply_occurrence_scope(
    store: &mut CalendarStore,
    series_id: &str,
    occurrence_start: DateTime,
    scope: EditScope,
    delete: bool,
    new_id: &str,
    edit: OccurrenceEdit,
) -> Result<String, String> {
    // Validate the plan first so a refused scope changes nothing.
    let _ = plan_occurrence_scope(
        store,
        series_id,
        occurrence_start,
        scope,
        delete,
        new_id,
        &edit,
    )?;
    match (scope, delete) {
        (EditScope::ThisOnly, true) => {
            cancel_occurrence(store, series_id, occurrence_start).map_err(|e| e.to_string())?;
            Ok(format!(
                "cancelled occurrence {} (EXDATE added)",
                occurrence_start.iso()
            ))
        }
        (EditScope::ThisOnly, false) => {
            let detached = detach_occurrence(store, series_id, occurrence_start, new_id, edit)
                .map_err(|e| e.to_string())?;
            Ok(format!(
                "detached occurrence {} into override {} (EXDATE + RECURRENCE-ID)",
                detached.original_start.iso(),
                detached.event_id
            ))
        }
        (EditScope::ThisAndFollowing, false) => {
            let split = split_series(store, series_id, occurrence_start, new_id, edit)
                .map_err(|e| e.to_string())?;
            Ok(format!(
                "split series at {}: {} (new UID {})",
                occurrence_start.iso(),
                split.plan.summary(),
                split.new_series_uid
            ))
        }
        (EditScope::ThisAndFollowing, true) => {
            let split = split_series(store, series_id, occurrence_start, new_id, edit)
                .map_err(|e| e.to_string())?;
            let removed = store.remove_series(&split.new_series_uid);
            Ok(format!(
                "deleted this and following from {} ({removed} later component(s) removed; earlier occurrences kept)",
                occurrence_start.iso()
            ))
        }
        (EditScope::EntireSeries, true) => {
            let uid = store
                .event(series_id)
                .map(|e| e.uid().to_string())
                .ok_or_else(|| format!("no event series {series_id}"))?;
            let removed = store.remove_series(&uid);
            Ok(format!(
                "deleted entire series {uid} ({removed} component(s))"
            ))
        }
        (EditScope::EntireSeries, false) => {
            let series = store
                .events
                .iter_mut()
                .find(|e| e.id == series_id)
                .ok_or_else(|| format!("no event series {series_id}"))?;
            if let Some(title) = edit.title {
                series.title = title;
            }
            if let Some(location) = edit.location {
                series.location = location;
            }
            if let Some(description) = edit.description {
                series.description = description;
            }
            if let Some(start) = edit.start {
                let delta = series.start.seconds_until(start);
                series.start = start;
                series.end = series.end.add_seconds(delta);
                series.exdates = series
                    .exdates
                    .iter()
                    .map(|d| d.add_seconds(delta))
                    .collect();
                series.rdates = series.rdates.iter().map(|d| d.add_seconds(delta)).collect();
            }
            if let Some(end) = edit.end {
                series.end = end;
            }
            if let Some(reminders) = edit.reminders {
                series.reminders = reminders;
            }
            series.sequence = series.sequence.saturating_add(1);
            Ok(format!("edited entire series {series_id}"))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExceptionRow {
    pub original_start: DateTime,
    /// "cancelled" (EXDATE only) or "override" (edited copy).
    pub kind: &'static str,
    pub override_id: Option<String>,
    pub title: String,
    pub new_start: Option<DateTime>,
}

/// Every exception of a series: EXDATEs, marked cancelled or
/// override when a RECURRENCE-ID component exists.
pub fn list_exceptions(
    store: &CalendarStore,
    series_id: &str,
) -> Result<Vec<ExceptionRow>, String> {
    let series = store
        .event(series_id)
        .ok_or_else(|| format!("no event series {series_id}"))?;
    let uid = series.uid().to_string();
    let mut rows: Vec<ExceptionRow> = series
        .exdates
        .iter()
        .map(|start| {
            let override_event = store
                .events
                .iter()
                .find(|e| e.uid() == uid && e.recurrence_id == Some(*start));
            ExceptionRow {
                original_start: *start,
                kind: if override_event.is_some() {
                    "override"
                } else {
                    "cancelled"
                },
                override_id: override_event.map(|e| e.id.clone()),
                title: override_event
                    .map(|e| e.title.clone())
                    .unwrap_or_else(|| series.title.clone()),
                new_start: override_event.map(|e| e.start),
            }
        })
        .collect();
    rows.sort_by_key(|r| r.original_start);
    Ok(rows)
}

/// Revert one exception: the occurrence comes back and any
/// override component is removed (existing restore model).
pub fn revert_exception(
    store: &mut CalendarStore,
    series_id: &str,
    occurrence_start: DateTime,
) -> Result<String, String> {
    restore_occurrence(store, series_id, occurrence_start).map_err(|e| e.to_string())?;
    Ok(format!(
        "reverted exception at {}; the series occurrence is restored",
        occurrence_start.iso()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datetime::Date;
    use crate::model::Calendar;

    fn dt(day: u32, h: u32, min: u32) -> DateTime {
        DateTime::at(Date::new(2026, 12, day).unwrap(), h, min)
    }
    fn unix(day: u32, h: u32) -> i64 {
        dt(day, h, 0).epoch_seconds_as_utc()
    }

    fn poll() -> SchedulingPoll {
        SchedulingPoll {
            id: "poll-1".into(),
            title: "Design review".into(),
            organizer: "me@example.com".into(),
            invitees: vec!["sam@example.com".into(), "maya@example.com".into()],
            slots: vec![
                PollSlot {
                    id: "s1".into(),
                    start_unix: unix(21, 14),
                    end_unix: unix(21, 15),
                },
                PollSlot {
                    id: "s2".into(),
                    start_unix: unix(22, 15),
                    end_unix: unix(22, 16),
                },
            ],
            votes: Vec::new(),
            deadline_unix: Some(unix(20, 17)),
            status: PollStatus::Open,
            finalized_event_id: None,
            finalized_slot_id: None,
        }
    }

    #[test]
    fn poll_votes_tally_best_and_finalize() {
        let mut p = poll();
        p.vote("sam@example.com", "s1", VoteChoice::Yes).unwrap();
        p.vote("maya@example.com", "s1", VoteChoice::IfNeeded)
            .unwrap();
        p.vote("sam@example.com", "s2", VoteChoice::No).unwrap();
        assert!(p
            .vote("stranger@example.com", "s1", VoteChoice::Yes)
            .is_err());
        let tally = p.tally();
        assert_eq!(tally[0].slot_id, "s1");
        assert_eq!(
            (tally[0].yes, tally[0].if_needed, tally[0].missing),
            (1, 1, 0)
        );
        assert_eq!(p.best_slot().unwrap().id, "s1");
        assert!(format_slot_for_zone(&p.slots[0], "America/New_York").contains("09:00"));
        assert!(p.reminder_plan(unix(19, 9))[0].contains("votes close"));
        // JSON round-trip with validation.
        let back = SchedulingPoll::from_json(&p.to_json()).unwrap();
        assert_eq!(back, p);
        assert!(SchedulingPoll::from_json("{\"format\":\"nope\"}").is_err());
        // Finalize creates a real event and closes the poll.
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#2563EB"));
        let event = p.finalize(&mut store, "s1", "work", "evt-poll-1").unwrap();
        assert_eq!(event.attendees.len(), 2);
        assert_eq!(p.status, PollStatus::Finalized);
        assert!(store.event("evt-poll-1").is_some());
        assert!(p.vote("sam@example.com", "s2", VoteChoice::Yes).is_err());
        // Persisted form re-validates on load.
        let text = serialize_polls(std::slice::from_ref(&p));
        assert_eq!(parse_polls(&text).len(), 1);
        assert!(parse_polls("[{\"format\":\"crabby-calendar-poll\"}]").is_empty());
    }

    fn standup_store() -> CalendarStore {
        let mut store = CalendarStore::new();
        store.add_calendar(Calendar::new("work", "Work", "#1E3A5F"));
        let mut e = Event::new(
            "standup",
            "work",
            "Team standup",
            dt(7, 9, 30),
            dt(7, 9, 45),
        );
        e.location = "Room 4".into();
        e.attendees = vec!["sam@example.com".into()];
        e.reminders = vec![Reminder::display(10)];
        let mut r = RecurrenceRule::new(Frequency::Weekly);
        r.count = Some(4);
        e.recurrence = Some(r);
        store.add_event(e);
        store
    }

    #[test]
    fn template_save_apply_duplicate_and_json() {
        let store = standup_store();
        let template =
            EventTemplate::from_event("tpl-1", "Standup", store.event("standup").unwrap());
        assert_eq!(template.duration_minutes, 15);
        assert_eq!(template.recurrence_freq.as_deref(), Some("weekly"));
        let event = template.apply("evt-2", dt(14, 10, 0)).unwrap();
        assert_eq!(event.title, "Team standup");
        assert!(event.recurrence.is_some());
        let back = EventTemplate::from_json(&template.to_json()).unwrap();
        assert_eq!(back, template);
        assert_eq!(parse_templates(&serialize_templates(&[template])).len(), 1);
        // Duplicate single (shifted) and whole series.
        let mut store = standup_store();
        let ids = duplicate_event(&mut store, "standup", "standup-copy", 7, false).unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(store.event("standup-copy").unwrap().start, dt(14, 9, 30));
        let ids = duplicate_event(&mut store, "standup", "standup-series", 28, true).unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(
            store.event("standup-series").unwrap().uid(),
            "standup-series"
        );
    }

    #[test]
    fn occurrence_scope_plan_apply_exceptions_and_ics_round_trip() {
        let mut store = standup_store();
        // This occurrence only: EXDATE + override.
        let edit = OccurrenceEdit {
            title: Some("Standup (moved)".into()),
            start: Some(dt(14, 11, 0)),
            ..Default::default()
        };
        let plan = plan_occurrence_scope(
            &store,
            "standup",
            dt(14, 9, 30),
            EditScope::ThisOnly,
            false,
            "standup-x1",
            &edit,
        )
        .unwrap();
        assert!(plan.requires_confirm);
        assert!(plan.summary().contains("RECURRENCE-ID"));
        apply_occurrence_scope(
            &mut store,
            "standup",
            dt(14, 9, 30),
            EditScope::ThisOnly,
            false,
            "standup-x1",
            edit,
        )
        .unwrap();
        let rows = list_exceptions(&store, "standup").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, "override");
        // ICS round-trip keeps EXDATE + RECURRENCE-ID.
        let cal = store.calendar("work").unwrap().clone();
        let ics = crate::ics::write_ics(&cal, &store.events, dt(1, 0, 0));
        assert!(ics.contains("EXDATE"), "{ics}");
        assert!(ics.contains("RECURRENCE-ID"), "{ics}");
        let parsed = crate::ics::parse_ics(&ics, "work", "Work", "#1E3A5F").unwrap();
        assert!(parsed.events.iter().any(|e| e.recurrence_id.is_some()));
        // Revert restores the occurrence.
        revert_exception(&mut store, "standup", dt(14, 9, 30)).unwrap();
        assert!(list_exceptions(&store, "standup").unwrap().is_empty());
        // This and following: split with COUNT recomputation.
        let edit = OccurrenceEdit {
            location: Some("Room 9".into()),
            ..Default::default()
        };
        let msg = apply_occurrence_scope(
            &mut store,
            "standup",
            dt(21, 9, 30),
            EditScope::ThisAndFollowing,
            false,
            "standup-2",
            edit,
        )
        .unwrap();
        assert!(msg.contains("split series"), "{msg}");
        assert_eq!(
            store
                .event("standup")
                .unwrap()
                .recurrence
                .as_ref()
                .unwrap()
                .count,
            Some(2)
        );
        assert_eq!(
            store
                .event("standup-2")
                .unwrap()
                .recurrence
                .as_ref()
                .unwrap()
                .count,
            Some(2)
        );
        // Delete this occurrence only, then entire series.
        apply_occurrence_scope(
            &mut store,
            "standup-2",
            dt(28, 9, 30),
            EditScope::ThisOnly,
            true,
            "unused",
            OccurrenceEdit::default(),
        )
        .unwrap();
        assert_eq!(
            list_exceptions(&store, "standup-2").unwrap()[0].kind,
            "cancelled"
        );
        apply_occurrence_scope(
            &mut store,
            "standup",
            dt(7, 9, 30),
            EditScope::EntireSeries,
            true,
            "unused",
            OccurrenceEdit::default(),
        )
        .unwrap();
        assert!(store.event("standup").is_none());
    }
}
