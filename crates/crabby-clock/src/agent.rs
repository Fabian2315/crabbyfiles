//! Semantic agent API: a UI-free facade over alarms and timers
//! for agents and automation, following the suite pattern
//! (crabby-services / crabby-calculator): explicit permissions,
//! confirmation for state-changing control actions, and an
//! audit entry for every control attempt, allowed or refused.
//!
//! The permission/confirmation gate runs before any id lookup,
//! so a refused caller cannot probe which alarm/timer ids
//! exist. Read denials are not audited (the read methods take
//! `&self` for host compatibility); a host bus audit covers
//! calls. The audit trail is bounded: refusal spam cannot grow
//! memory without limit, and `audit_dropped` lets a host detect
//! that the head of the trail is incomplete.
//!
//! Library facade only, not a network service; see README.

use crate::analytics::{
    moon_phase, plan_meetings, season_events, summarize_adherence, DayLog, MeetingSlot, MoonPhase,
    Participant, SeasonEvent,
};
use crate::dst::{
    conversion_table, effective_offset_checked, next_business_overlap, next_transition,
    next_transitions, offset_difference_label, ConversionRow,
};
use crate::leap6::{
    countdown_announcements, estimate_drift, expand_rrule, movable_feasts, parse_rrule,
    spoken_time, twilight_bands, DriftEstimate, DriftSample, FiscalCalendar, FiscalPosition,
    FiscalYearLabel, MovableFeast, TwilightBands,
};
use crate::model::{
    alarm_collisions, alarms_ics, alarms_ics_tz, search_cities, upcoming_alarms, Alarm,
    AlarmCollision, CountdownTimer, FocusGoalProgress, FocusPlanEntry, FocusSession, LapInsights,
    Stopwatch, TimerState, WORLD_CITIES,
};
use crate::planner::CivilDate;
use crate::planner::{
    alarm_dst_impacts_checked, bedtimes_for_wake, daylight_year, dst_year_summary,
    offset_timeline_checked, pace_plan, parse_time_expression, timer_finish_timeline, AlarmDstDay,
    DaylightYear, DstYearSummary, OffsetSegment, PacePlan, ParsedWhen, SleepOption, TimerFinish,
};
use crate::solar::{daylight_summary, sun_times};
use crate::time::civil_from_unix;

pub const MAX_ALARMS: usize = 200;
pub const MAX_TIMERS: usize = 200;
pub const MAX_LABEL_CHARS: usize = 200;
pub const MAX_TIMER_MS: i64 = 7 * 24 * 3600 * 1000;
/// Snooze bound; 0 clears an existing snooze.
pub const MAX_SNOOZE_MINUTES: i64 = 180;
pub const MAX_AUDIT_ENTRIES: usize = 1024;
/// Real UTC offsets run -12:00..=+14:00; anything wider is a
/// caller bug and would poison every trigger computation.
const MAX_OFFSET_MIN: i32 = 14 * 60;
const MIN_OFFSET_MIN: i32 = -12 * 60;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_read: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_read: true,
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

/// One world city's detail at an instant (see
/// [`AgentApi::city_detail`]). Sunrise/sunset are NOAA
/// estimates in minutes after local midnight, `None` on a
/// polar day/night.
#[derive(Clone, Debug, PartialEq)]
pub struct CityDetail {
    pub name: &'static str,
    pub country: &'static str,
    pub offset_min: i32,
    pub is_dst: bool,
    pub local_hour: u32,
    pub local_minute: u32,
    pub next_transition: Option<(i64, bool)>,
    pub sunrise_min: Option<f64>,
    pub sunset_min: Option<f64>,
    /// Civil dawn/dusk and solar noon (minutes after local
    /// midnight), same NOAA approximation; dawn/dusk are
    /// `None` on white nights and polar day/night.
    pub dawn_min: Option<f64>,
    pub dusk_min: Option<f64>,
    pub solar_noon_min: Option<f64>,
}

/// Counts-only health summary for `clock.health`: no alarm
/// or timer labels, no city/location, no UTC offset — a
/// read-only caller learns posture, not content.
#[derive(Clone, Debug, PartialEq)]
pub struct HealthInfo {
    pub alarms: usize,
    pub enabled_alarms: usize,
    pub timers: usize,
    pub running_timers: usize,
    pub alarm_cap: usize,
    pub timer_cap: usize,
    pub can_read: bool,
    pub can_control: bool,
    pub require_confirmation: bool,
    pub audit_entries: usize,
    pub audit_dropped: u64,
}

pub struct AgentApi {
    pub alarms: Vec<Alarm>,
    pub timers: Vec<CountdownTimer>,
    pub focus: FocusSession,
    /// Stopwatch state. Additive field: hosts that construct
    /// via `AgentApi::new` get a fresh stopwatch; a host that
    /// owns a persisted stopwatch assigns it here (chief-lane
    /// crabby-agent wiring note in the PR body).
    pub stopwatch: Stopwatch,
    pub offset_min: i32,
    pub permissions: AgentPermissions,
    next_id: u64,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
}

/// Validate and normalise an agent-supplied label. The store
/// is line-oriented and trims labels on save, so a blank,
/// control-character or overlong label would silently change
/// (or inject records) across a save/load roundtrip; refuse it
/// here instead, with a distinct reason per failure.
fn clean_label(label: &str) -> Result<String, String> {
    let label = label.trim();
    if label.is_empty() {
        return Err("label must not be empty".into());
    }
    if label.chars().any(|c| c.is_control()) {
        return Err("label must not contain control characters".into());
    }
    // Mirror the persist sanitiser's dropped set exactly:
    // it strips bidi/zero-width format characters on save
    // and load, so accepting one here would silently change
    // the label across a roundtrip (and spoof audit/ICS
    // renderings meanwhile).
    if label.chars().any(is_format_char) {
        return Err("label must not contain bidi, zero-width, or tag format characters".into());
    }
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(format!("label too long (cap {MAX_LABEL_CHARS} chars)"));
    }
    Ok(label.to_string())
}

/// Bidi/zero-width/tag/invisible format characters the
/// persist sanitiser drops (mirror of persist::clean_label,
/// including the proof19 blank-rendering and line-separator
/// additions: Hangul fillers, combining grapheme joiner,
/// U+2028/U+2029, braille blank).
fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{115f}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2065}'
            | '\u{2066}'..='\u{206f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

/// A pre-existing label the store would round-trip
/// unchanged (persist caps, not the tighter agent cap:
/// a GUI label over 200 chars is still pausable).
fn label_persistable(label: &str) -> bool {
    !label.is_empty()
        && label.trim() == label
        && label.chars().count() <= crate::persist::MAX_LABEL_CHARS
        && !label.chars().any(|c| c.is_control() || is_format_char(c))
}

/// Timer state the store would save and reload as-is.
/// Control verbs refuse forged state instead of auditing
/// success over state every save then refuses (proof 19,
/// extending the pause/start gates of rounds 17-18).
fn timer_persistable(t: &CountdownTimer) -> bool {
    t.id != 0
        && t.id != u64::MAX
        && (1..=crate::persist::MAX_TIMER_DURATION_MS).contains(&t.duration_ms)
        && (1..=999).contains(&t.cycles_total)
        && t.cycles_done <= t.cycles_total
        && (t.state == TimerState::Finished || t.cycles_done < t.cycles_total)
        && label_persistable(&t.label)
        && match (t.state, t.ends_at_ms()) {
            (TimerState::Running, Some(end)) => (0..=crate::persist::MAX_UNIX_MS).contains(&end),
            (TimerState::Running, None) => false,
            (_, None) => true,
            (_, Some(_)) => false,
        }
        && match t.state {
            // Paused remaining is the banked value,
            // independent of `now`.
            TimerState::Paused => (0..=t.duration_ms).contains(&t.remaining_ms(0)),
            TimerState::Idle => t.remaining_ms(0) == t.duration_ms,
            TimerState::Finished => t.remaining_ms(0) == 0,
            TimerState::Running => true,
        }
}

/// Focus state the store would save and reload as-is
/// (config/counters via the model, plus state/end/credit
/// agreement mirroring persist::validate_store).
fn focus_persistable(f: &FocusSession, now_ms: i64) -> bool {
    if !f.config_and_counters_valid() || f.state == TimerState::Finished {
        return false;
    }
    if !(0..=f.phase_duration_ms()).contains(&f.remaining_ms(now_ms)) {
        return false;
    }
    match (f.state, f.ends_at_ms()) {
        (TimerState::Running, Some(end)) => {
            if !(0..=crate::persist::MAX_UNIX_MS).contains(&end) {
                return false;
            }
        }
        (TimerState::Running, None) => return false,
        (_, None) => {}
        (_, Some(_)) => return false,
    }
    if f.state == TimerState::Idle {
        // Idle credit mismatch is remedied by start/skip
        // (both reset credit to the phase length); only
        // saving it is poison, which validate_store
        // refuses (proof 19).
        return true;
    }
    if f.phase_credit_ms() == f.phase_duration_ms() {
        return true;
    }
    let cap = match f.phase {
        crate::model::FocusPhase::Focus => 240 * 60_000,
        crate::model::FocusPhase::ShortBreak => 120 * 60_000,
        crate::model::FocusPhase::LongBreak => 180 * 60_000,
    };
    let floor = f.remaining_ms(now_ms).max(f.phase_duration_ms());
    (floor..=cap).contains(&f.phase_credit_ms())
}

/// Bounded label rendering for audit details: a pre-existing
/// alarm/timer label (not agent-created, so never validated)
/// must not make audit entries arbitrarily large.
fn audit_label(label: &str) -> String {
    // Cap at the persist label cap (1024), not below the
    // agent label cap (200): delete/update audit entries
    // claim to be enough to recreate/undo, which an
    // 80-char truncation broke for legal labels (proof 16).
    if label.chars().count() <= 1024 {
        format!("{label:?}")
    } else {
        let head: String = label.chars().take(1024).collect();
        format!("{head:?}...")
    }
}

fn days_bits(days: &[bool; 7]) -> String {
    days.iter().map(|d| if *d { '1' } else { '0' }).collect()
}

impl AgentApi {
    pub fn new(
        alarms: Vec<Alarm>,
        timers: Vec<CountdownTimer>,
        offset_min: i32,
        permissions: AgentPermissions,
    ) -> Self {
        // Duplicate ids (host-constructed state) are dropped
        // after the first: verbs address alarms/timers by id,
        // so a shadow duplicate would survive delete/update
        // while the verb reported success.
        // One shared id space across alarms and timers (as
        // persist enforces): a cross-type duplicate would
        // make id verbs ambiguous and the state unsavable.
        let mut seen = std::collections::HashSet::new();
        let alarms: Vec<Alarm> = alarms.into_iter().filter(|a| seen.insert(a.id)).collect();
        let timers: Vec<CountdownTimer> =
            timers.into_iter().filter(|t| seen.insert(t.id)).collect();
        // Saturating: an existing u64::MAX id must not overflow
        // (panic in debug, wrap to a colliding id in release).
        let next_id = alarms
            .iter()
            .map(|a| a.id)
            .chain(timers.iter().map(|t| t.id))
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        Self {
            alarms,
            timers,
            focus: FocusSession::default(),
            stopwatch: Stopwatch::new(),
            // Legal UTC offsets run -12:00..=+14:00; clamping
            // to a symmetric +-14:00 fabricated UTC-14.
            offset_min: offset_min.clamp(MIN_OFFSET_MIN, MAX_OFFSET_MIN),
            permissions,
            next_id,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    /// Checked construction: refuses what [`Self::new`]
    /// silently drops/clamps/retains — duplicate ids
    /// (either type; one shared id space), an offset
    /// outside -12:00..=+14:00, over-cap counts, zero or
    /// maximal ids, invalid alarm times, unpersistable
    /// snoozes, and timer durations/cycles outside the
    /// store's ranges (proof 18). `new` stays as the
    /// documented-lossy legacy constructor.
    pub fn try_new(
        alarms: Vec<Alarm>,
        timers: Vec<CountdownTimer>,
        offset_min: i32,
        permissions: AgentPermissions,
    ) -> Result<Self, String> {
        if !(MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&offset_min) {
            return Err("offset_min is outside -12:00..=+14:00".into());
        }
        if alarms.len() > MAX_ALARMS || timers.len() > MAX_TIMERS {
            return Err(format!(
                "too many alarms/timers (caps {MAX_ALARMS}/{MAX_TIMERS})"
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for a in &alarms {
            if a.id == 0 || a.id == u64::MAX || !seen.insert(a.id) {
                return Err(format!("alarm id {} is zero, maximal or duplicated", a.id));
            }
            if !a.is_valid_time() {
                return Err(format!("alarm {} has an invalid time", a.id));
            }
            if !label_persistable(&a.label) {
                return Err(format!(
                    "alarm {} label would not round-trip through the store",
                    a.id
                ));
            }
            if let Some(until) = a.snooze_until_unix {
                if !(1..=crate::persist::MAX_UNIX_SECS).contains(&until) || !a.enabled {
                    return Err(format!("alarm {} snooze is unpersistable", a.id));
                }
            }
        }
        for t in &timers {
            if t.id == 0 || t.id == u64::MAX || !seen.insert(t.id) {
                return Err(format!("timer id {} is zero, maximal or duplicated", t.id));
            }
            // Full persistable state, not just duration/
            // cycles: running-with-no-end, a live timer
            // with no cycles left, and paused remaining
            // beyond the duration all passed before and
            // then refused every save (proof 19).
            if !timer_persistable(t) {
                return Err(format!(
                    "timer {} is in a state the store would refuse",
                    t.id
                ));
            }
        }
        Ok(Self::new(alarms, timers, offset_min, permissions))
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
            self.audit_dropped += 1;
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
    }

    /// Log a refusal and return it as the error.
    fn refuse<T>(&mut self, now: i64, action: &str, reason: String) -> Result<T, String> {
        self.log(
            now,
            action,
            format!("refused: {reason}"),
            false,
            "no state changed",
        );
        Err(reason)
    }

    /// Allocate an id not already in use (the host may have
    /// pushed entries directly since construction). `None`
    /// when the id space is exhausted; u64::MAX is never
    /// issued, so `next_id` itself can never wrap.
    fn alloc_id(&mut self) -> Option<u64> {
        // One hash set of used ids: rescanning both vecs per
        // candidate was quadratic when the host had pushed
        // a dense id range after construction (proof 18).
        let used: std::collections::HashSet<u64> = self
            .alarms
            .iter()
            .map(|a| a.id)
            .chain(self.timers.iter().map(|t| t.id))
            .collect();
        while self.next_id < u64::MAX && used.contains(&self.next_id) {
            self.next_id += 1;
        }
        if self.next_id >= u64::MAX {
            return None;
        }
        let id = self.next_id;
        self.next_id += 1;
        Some(id)
    }

    /// `offset_min` is a public field: a forged value
    /// outside the real UTC range must refuse offset-
    /// dependent reads instead of answering empty/none as
    /// if no alarms existed (proof 17).
    fn offset_gate(&self) -> Result<(), String> {
        if (MIN_OFFSET_MIN..=MAX_OFFSET_MIN).contains(&self.offset_min) {
            Ok(())
        } else {
            Err("offset_min is outside -12:00..=+14:00".into())
        }
    }

    /// Ids pushed directly after construction can collide
    /// (the dedup in `new` cannot see them): an id verb
    /// acting on the first match would report success
    /// while a shadow duplicate survives (proof 18).
    fn id_ambiguous(&self, id: u64) -> bool {
        self.alarms.iter().filter(|a| a.id == id).count()
            + self.timers.iter().filter(|t| t.id == id).count()
            > 1
    }

    fn refuse_ambiguous<T>(&mut self, action: &str, id: u64, now: i64) -> Result<T, String> {
        self.refuse(
            now,
            action,
            format!("id {id} is duplicated across alarms/timers; refusing to guess"),
        )
    }

    fn read_gate(&self) -> Result<(), String> {
        if !self.permissions.can_read {
            return Err("permission denied: agent may not read the clock".into());
        }
        Ok(())
    }

    /// Alarm state a read verb may answer over. The pub
    /// fields can be pushed past construction, and reads
    /// answered Ok/None/empty over forged alarms (duplicate
    /// or invalid ids, impossible times, unpersistable
    /// labels/snoozes, over-cap counts) as if the schedule
    /// were honestly empty (proof 21). `now_unix` applies
    /// the loader's snooze cap when the verb has one.
    fn alarms_readable(&self, now_unix: Option<i64>) -> Result<(), String> {
        if self.alarms.len() > MAX_ALARMS {
            return Err(format!("too many alarms (cap {MAX_ALARMS})"));
        }
        let timer_ids: std::collections::HashSet<u64> = self.timers.iter().map(|t| t.id).collect();
        let mut seen = std::collections::HashSet::new();
        for a in &self.alarms {
            if a.id == 0 || a.id == u64::MAX || !seen.insert(a.id) || timer_ids.contains(&a.id) {
                return Err(format!(
                    "alarm id {} is zero, maximal or duplicated; refusing to read",
                    a.id
                ));
            }
            if !a.is_valid_time() || !label_persistable(&a.label) {
                return Err(format!(
                    "alarm {} is in a state the store would refuse",
                    a.id
                ));
            }
            if let Some(until) = a.snooze_until_unix {
                if !a.enabled
                    || !(1..=crate::persist::MAX_UNIX_SECS).contains(&until)
                    || now_unix.is_some_and(|now| until > now.saturating_add(8 * 86_400))
                {
                    return Err(format!("alarm {} snooze is unpersistable", a.id));
                }
            }
        }
        Ok(())
    }

    /// Timer counterpart of [`Self::alarms_readable`]:
    /// every timer must be persistable, ids unique in the
    /// shared space, and a running end within the loader's
    /// duration-plus-skew window at `now_unix`.
    fn timers_readable(&self, now_unix: Option<i64>) -> Result<(), String> {
        if self.timers.len() > MAX_TIMERS {
            return Err(format!("too many timers (cap {MAX_TIMERS})"));
        }
        let alarm_ids: std::collections::HashSet<u64> = self.alarms.iter().map(|a| a.id).collect();
        let mut seen = std::collections::HashSet::new();
        for t in &self.timers {
            if !seen.insert(t.id) || alarm_ids.contains(&t.id) || !timer_persistable(t) {
                return Err(format!(
                    "timer {} is duplicated or in a state the store would refuse",
                    t.id
                ));
            }
            if let (Some(now), TimerState::Running, Some(end)) = (now_unix, t.state, t.ends_at_ms())
            {
                let limit = now
                    .saturating_mul(1000)
                    .saturating_add(t.duration_ms)
                    .saturating_add(86_400_000);
                if end > limit {
                    return Err(format!(
                        "timer {} running end is beyond its duration; refusing to read",
                        t.id
                    ));
                }
            }
        }
        Ok(())
    }

    /// Focus counterpart: plan/goal reads refuse forged
    /// config/counters/state instead of projecting from
    /// clamped nonsense (proof 21).
    /// Stopwatch counterpart: forged laps refuse instead
    /// of reading Ok(None), which is indistinguishable
    /// from "no laps yet" (proof 21). The banked/start
    /// fields are gated too (proof 22): a stopped
    /// stopwatch whose laps run ahead of its banked
    /// elapsed, a bank past the persistable cap, or a
    /// start past the persistable range is state every
    /// save refuses, yet lap reads answered over it.
    /// These verbs take no `now`, so a merely-future start
    /// or a running elapsed past the cap cannot be gated
    /// here without a signature change.
    fn stopwatch_readable(&self) -> Result<(), String> {
        let sw = &self.stopwatch;
        let banked_ok = (0..=crate::persist::MAX_STOPWATCH_MS).contains(&sw.accumulated_ms());
        let start_ok = sw
            .started_at_ms()
            .is_none_or(|t| (0..=crate::persist::MAX_UNIX_MS).contains(&t));
        let laps_within_bank = sw.is_running()
            || sw
                .laps
                .last()
                .is_none_or(|l| l.total_ms <= sw.accumulated_ms());
        if sw.laps_consistent() && banked_ok && start_ok && laps_within_bank {
            Ok(())
        } else {
            Err("stopwatch is in a state the store would refuse; refusing to read".into())
        }
    }

    /// Now-free focus gate for `health`, which takes no
    /// instant: config/counters, no Finished state, and
    /// state/end agreement. The phase-credit floor needs
    /// a `now` health does not have (proof 22).
    fn focus_readable_now_free(&self) -> Result<(), String> {
        let f = &self.focus;
        let state_ok = match (f.state, f.ends_at_ms()) {
            (TimerState::Running, Some(end)) => (0..=crate::persist::MAX_UNIX_MS).contains(&end),
            (TimerState::Running, None) => false,
            (TimerState::Finished, _) => false,
            (_, None) => true,
            (_, Some(_)) => false,
        };
        let paused_ok = f.state != TimerState::Paused
            || (0..=f.phase_duration_ms()).contains(&f.remaining_ms(0));
        if f.config_and_counters_valid() && state_ok && paused_ok {
            Ok(())
        } else {
            Err("focus session is in a state the store would refuse".into())
        }
    }

    fn focus_readable(&self, now_unix: i64) -> Result<(), String> {
        if focus_persistable(&self.focus, now_unix.saturating_mul(1000)) {
            Ok(())
        } else {
            Err("focus session is in a state the store would refuse".into())
        }
    }

    /// Read-gated health summary (counts/posture only).
    pub fn health(&self) -> Result<HealthInfo, String> {
        self.read_gate()?;
        self.alarms_readable(None)?;
        self.timers_readable(None)?;
        // Health gated alarms/timers only: a forged focus
        // or stopwatch still read as a healthy posture
        // summary over unsavable state (proof 22).
        self.focus_readable_now_free()?;
        self.stopwatch_readable()?;
        Ok(HealthInfo {
            alarms: self.alarms.len(),
            enabled_alarms: self.alarms.iter().filter(|a| a.enabled).count(),
            timers: self.timers.len(),
            running_timers: self
                .timers
                .iter()
                .filter(|t| t.state == TimerState::Running)
                .count(),
            alarm_cap: MAX_ALARMS,
            timer_cap: MAX_TIMERS,
            can_read: self.permissions.can_read,
            can_control: self.permissions.can_control,
            require_confirmation: self.permissions.require_confirmation,
            audit_entries: self.audit.len(),
            audit_dropped: self.audit_dropped,
        })
    }

    pub fn list_alarms(&self) -> Result<&[Alarm], String> {
        self.read_gate()?;
        Ok(&self.alarms)
    }

    pub fn list_timers(&self) -> Result<&[CountdownTimer], String> {
        self.read_gate()?;
        Ok(&self.timers)
    }

    /// Next alarm trigger (Unix seconds) across enabled alarms.
    pub fn next_alarm(&self, now_unix: i64) -> Result<Option<(u64, i64)>, String> {
        self.read_gate()?;
        self.offset_gate()?;
        self.alarms_readable(Some(now_unix))?;
        Ok(self
            .alarms
            .iter()
            .filter_map(|a| a.next_trigger(now_unix, self.offset_min).map(|t| (a.id, t)))
            .min_by_key(|(_, t)| *t))
    }

    /// World-clock cities with the offset/DST in force at `now_unix`
    /// (current rule families, not a full tz database).
    pub fn world_clock(&self, now_unix: i64) -> Result<Vec<(&'static str, i32, bool)>, String> {
        self.read_gate()?;
        // Coverage-honest: before a city's modelled era the
        // unchecked offset presented standard time as fact
        // (proof round 12).
        WORLD_CITIES
            .iter()
            .map(|city| {
                effective_offset_checked(city, now_unix)
                    .map(|(offset, dst)| (city.name, offset, dst))
                    .ok_or_else(|| {
                        format!("offset for {} is not modelled at {now_unix}", city.name)
                    })
            })
            .collect()
    }

    pub fn focus_state(&self) -> Result<&FocusSession, String> {
        self.read_gate()?;
        Ok(&self.focus)
    }

    pub fn stopwatch_state(&self) -> Result<&Stopwatch, String> {
        self.read_gate()?;
        Ok(&self.stopwatch)
    }

    /// Soonest finishing running timer: (id, ends_at_unix).
    /// Paused/idle/finished timers have no finish instant.
    /// The whole-second finish rounds up: a timer ending
    /// at now+60.5s has not finished at now+60.
    pub fn next_timer(&self, now_unix: i64) -> Result<Option<(u64, i64)>, String> {
        self.read_gate()?;
        self.timers_readable(Some(now_unix))?;
        Ok(self
            .timers
            .iter()
            // An overdue end is not "next" (it already
            // passed unpolled), and an invalid-duration
            // timer has no honest finish (proof 18).
            .filter(|t| {
                t.state == TimerState::Running
                    && t.duration_ms > 0
                    && t.ends_at_ms()
                        .is_some_and(|end| end > now_unix.saturating_mul(1000))
            })
            .filter_map(|t| {
                t.ends_at_ms().map(|end| {
                    (
                        t.id,
                        end.div_euclid(1000) + i64::from(end.rem_euclid(1000) != 0),
                    )
                })
            })
            .min_by_key(|(_, end)| *end))
    }

    /// Search world cities (accent/alias aware) with the
    /// offset/DST in force at `now_unix`.
    pub fn search_world_cities(
        &self,
        query: &str,
        now_unix: i64,
    ) -> Result<Vec<(&'static str, &'static str, i32, bool)>, String> {
        self.read_gate()?;
        if query.chars().count() > 256 {
            return Err("search query too long (cap 256 chars)".into());
        }
        search_cities(query)
            .into_iter()
            .map(|city| {
                effective_offset_checked(city, now_unix)
                    .map(|(offset, dst)| (city.name, city.country, offset, dst))
                    .ok_or_else(|| {
                        format!("offset for {} is not modelled at {now_unix}", city.name)
                    })
            })
            .collect()
    }

    /// Detail for one city by exact catalogue name: local
    /// civil time fields, effective offset, DST flag, next
    /// DST transition (unix, to_dst) and approximate
    /// sunrise/sunset minutes after local midnight.
    pub fn city_detail(&self, name: &str, now_unix: i64) -> Result<Option<CityDetail>, String> {
        self.read_gate()?;
        let Some(city) = WORLD_CITIES.iter().find(|c| c.name == name) else {
            return Ok(None);
        };
        let (offset_min, is_dst) = effective_offset_checked(city, now_unix)
            .ok_or_else(|| format!("offset for {} is not modelled at {now_unix}", city.name))?;
        let local = civil_from_unix(now_unix, offset_min);
        let sun = sun_times(city, local.year, local.month, local.day, offset_min);
        let (sunrise_min, sunset_min) = match sun {
            crate::solar::SunTimes::RiseSet {
                sunrise_min,
                sunset_min,
            } => (Some(sunrise_min), Some(sunset_min)),
            _ => (None, None),
        };
        let summary = daylight_summary(city, local.year, local.month, local.day, offset_min);
        Ok(Some(CityDetail {
            name: city.name,
            country: city.country,
            offset_min,
            is_dst,
            local_hour: local.hour,
            local_minute: local.minute,
            next_transition: next_transition(city, now_unix),
            sunrise_min,
            sunset_min,
            dawn_min: summary.and_then(|d| d.dawn_min),
            dusk_min: summary.and_then(|d| d.dusk_min),
            solar_noon_min: summary.map(|d| d.solar_noon_min),
        }))
    }

    /// Merged upcoming alarm occurrences `(id, trigger unix)`,
    /// soonest first; a repeating alarm can appear several
    /// times. `count` is capped at 64 by the model.
    pub fn upcoming_alarms(&self, now_unix: i64, count: usize) -> Result<Vec<(u64, i64)>, String> {
        self.read_gate()?;
        self.offset_gate()?;
        if !(1..=64).contains(&count) {
            return Err("count must be 1..=64".into());
        }
        self.alarms_readable(Some(now_unix))?;
        Ok(upcoming_alarms(
            &self.alarms,
            now_unix,
            self.offset_min,
            count,
        ))
    }

    /// The next DST transitions for one city by exact
    /// catalogue name: `(instant, dst_after)` pairs, soonest
    /// first, `count` capped at 24. `None` for an unknown
    /// city or an instant outside the modelled coverage
    /// (pre-era transitions exist but are not encoded, so
    /// an empty list would claim none are ahead); an empty
    /// list for a covered city with no transitions ahead
    /// (no-DST or abolished).
    pub fn city_transitions(
        &self,
        name: &str,
        now_unix: i64,
        count: usize,
    ) -> Result<Option<Vec<(i64, bool)>>, String> {
        self.read_gate()?;
        if !(1..=24).contains(&count) {
            return Err("count must be 1..=24".into());
        }
        let Some(city) = WORLD_CITIES.iter().find(|c| c.name == name) else {
            return Ok(None);
        };
        if effective_offset_checked(city, now_unix).is_none() {
            return Ok(None);
        }
        Ok(Some(next_transitions(city, now_unix, count)))
    }

    /// Back-to-back focus plan from `now_unix` (whole-second
    /// boundary, like the focus controls): the current phase's
    /// remainder, then configured phases in set order. An
    /// earliest-finish projection — real phases wait to be
    /// started — capped at 64 entries by the model.
    pub fn focus_plan(&self, now_unix: i64, count: usize) -> Result<Vec<FocusPlanEntry>, String> {
        self.read_gate()?;
        if !(1..=64).contains(&count) {
            return Err("count must be 1..=64".into());
        }
        self.focus_readable(now_unix)?;
        Ok(self.focus.plan(now_unix.saturating_mul(1000), count))
    }

    /// Stopwatch lap insights (median/p90/consistency/trend);
    /// `None` before the first lap.
    pub fn lap_insights(&self) -> Result<Option<LapInsights>, String> {
        self.read_gate()?;
        self.stopwatch_readable()?;
        Ok(self.stopwatch.lap_insights())
    }

    /// Alarm pairs due within `within_secs` of each other in
    /// the next `window_secs` (likely double bookings).
    pub fn alarm_collisions(
        &self,
        now_unix: i64,
        window_secs: i64,
        within_secs: i64,
    ) -> Result<Vec<AlarmCollision>, String> {
        self.read_gate()?;
        self.offset_gate()?;
        if !(0..=7 * 86_400).contains(&window_secs) || !(0..=3600).contains(&within_secs) {
            return Err("window must be 0..=7 days, within 0..=3600 seconds".into());
        }
        self.alarms_readable(Some(now_unix))?;
        Ok(alarm_collisions(
            &self.alarms,
            now_unix,
            self.offset_min,
            window_secs,
            within_secs,
        ))
    }

    /// Daily focus-goal progress for the local day containing
    /// `now_unix` at this facade's offset.
    pub fn focus_goal(
        &self,
        now_unix: i64,
        goal_sessions: u32,
    ) -> Result<FocusGoalProgress, String> {
        self.read_gate()?;
        self.offset_gate()?;
        if !(1..=48).contains(&goal_sessions) {
            return Err("goal sessions must be 1..=48".into());
        }
        self.focus_readable(now_unix)?;
        let local_day = now_unix
            .saturating_add(self.offset_min as i64 * 60)
            .div_euclid(86_400);
        Ok(self
            .focus
            .goal_progress(local_day, goal_sessions, now_unix.saturating_mul(1000)))
    }

    /// Enabled alarms as an iCalendar calendar (UTC-anchored;
    /// see `model::alarm_ics` for the DST honest limit).
    pub fn alarms_ics(&self, now_unix: i64) -> Result<String, String> {
        self.read_gate()?;
        self.offset_gate()?;
        self.alarms_readable(Some(now_unix))?;
        self.ics_cap_gate()?;
        Ok(alarms_ics(&self.alarms, now_unix, self.offset_min))
    }

    /// The model export caps at 512 events / 4096 inputs
    /// and answers empty/partial beyond them; through the
    /// facade that must be a refusal, not Ok (proof 18).
    fn ics_cap_gate(&self) -> Result<(), String> {
        if self.alarms.len() > crate::model::MAX_ICS_INPUT_ALARMS
            || self.alarms.iter().filter(|a| a.enabled).count() > crate::model::MAX_ICS_ALARMS
        {
            return Err("too many alarms for one calendar export".into());
        }
        Ok(())
    }

    /// Enabled alarms as an iCalendar calendar anchored to a
    /// named city's wall time with a VTIMEZONE, so weekly
    /// rules keep their local time across DST. Unknown city
    /// is `None`, read-gated.
    pub fn alarms_ics_tz(&self, city_name: &str, now_unix: i64) -> Result<Option<String>, String> {
        self.read_gate()?;
        let Some(city) = WORLD_CITIES.iter().find(|c| c.name == city_name) else {
            return Ok(None);
        };
        // Known city, pre-coverage instant: an empty
        // calendar would read as no alarms (proof 17).
        if effective_offset_checked(city, now_unix).is_none() {
            return Err(format!("{city_name} is not modelled at that instant"));
        }
        self.alarms_readable(Some(now_unix))?;
        self.ics_cap_gate()?;
        Ok(Some(alarms_ics_tz(&self.alarms, now_unix, city)))
    }

    /// Next business-hours overlap window for the named
    /// cities (exact catalogue names; unknown names are an
    /// error, not silently dropped). `None` when no day in
    /// range overlaps.
    pub fn meeting_overlap(
        &self,
        city_names: &[&str],
        now_unix: i64,
        days_ahead: u32,
        start_hour: u32,
        end_hour: u32,
    ) -> Result<Option<(i64, i64)>, String> {
        self.read_gate()?;
        if start_hour >= end_hour || end_hour > 24 {
            return Err("business hours must satisfy start < end <= 24".into());
        }
        if !(1..=31).contains(&days_ahead) {
            return Err("days_ahead must be 1..=31".into());
        }
        let cities = self.cities_by_names(city_names, 64)?;
        Ok(next_business_overlap(
            &cities, now_unix, days_ahead, start_hour, end_hour,
        ))
    }

    /// Hour-by-hour conversion table for the named cities on
    /// the UTC day containing `now_unix`.
    pub fn conversion_table(
        &self,
        city_names: &[&str],
        now_unix: i64,
    ) -> Result<Vec<ConversionRow>, String> {
        self.read_gate()?;
        let cities = self.cities_by_names(city_names, 64)?;
        let table = conversion_table(&cities, now_unix);
        if table.is_empty() {
            // Known cities but no table: the instant is
            // outside modelled coverage. An empty table
            // would read as a checked day with no hours.
            return Err(format!("conversion table is not modelled at {now_unix}"));
        }
        Ok(table)
    }

    /// `Tokyo is 14h ahead of New York` for two named cities
    /// at `now_unix`; `None` when either name is unknown.
    pub fn offset_difference(
        &self,
        a_name: &str,
        b_name: &str,
        now_unix: i64,
    ) -> Result<Option<String>, String> {
        self.read_gate()?;
        let a = WORLD_CITIES.iter().find(|c| c.name == a_name);
        let b = WORLD_CITIES.iter().find(|c| c.name == b_name);
        match (a, b) {
            (Some(a), Some(b)) => {
                if effective_offset_checked(a, now_unix).is_none()
                    || effective_offset_checked(b, now_unix).is_none()
                {
                    return Err(format!("offset difference is not modelled at {now_unix}"));
                }
                Ok(Some(offset_difference_label(a, b, now_unix)))
            }
            _ => Ok(None),
        }
    }

    fn city_by_name(&self, name: &str) -> Option<&'static crate::model::WorldCity> {
        WORLD_CITIES.iter().find(|c| c.name == name)
    }

    /// Resolve a caller-supplied city list under the model
    /// bound it will be handed to. Over-cap lists are an
    /// error, not a silent "no overlap"/empty table, and
    /// an unknown name is echoed only in bounded form.
    fn cities_by_names(
        &self,
        city_names: &[&str],
        cap: usize,
    ) -> Result<Vec<&'static crate::model::WorldCity>, String> {
        if city_names.len() > cap {
            return Err(format!("at most {cap} cities"));
        }
        let mut cities = Vec::with_capacity(city_names.len());
        for name in city_names {
            match self.city_by_name(name) {
                Some(city) => cities.push(city),
                None => {
                    // Errors echo hostile names bounded at 80
                    // chars, unlike audit labels (proof 16).
                    let head: String = name.chars().take(80).collect();
                    return Err(format!("unknown city: {head:?}"));
                }
            }
        }
        Ok(cities)
    }

    /// Parse a natural "when" expression (`tomorrow 7am`,
    /// `in 2 hours`, `next friday 18:00`) at this facade's
    /// fixed offset. Fixed-offset only; DST gap/fold handling
    /// for a city alarm is `alarm_dst_impacts`.
    pub fn parse_when(&self, text: &str, now_unix: i64) -> Result<ParsedWhen, String> {
        self.read_gate()?;
        self.offset_gate()?;
        parse_time_expression(text, now_unix, self.offset_min)
    }

    /// Sleep-cycle bedtime options for waking at `wake_unix`
    /// (planning heuristic, not medical advice).
    pub fn sleep_options(
        &self,
        wake_unix: i64,
        cycle_min: i64,
        fall_asleep_min: i64,
        count: u32,
    ) -> Result<Vec<SleepOption>, String> {
        self.read_gate()?;
        bedtimes_for_wake(wake_unix, cycle_min, fall_asleep_min, count)
    }

    /// Whole-year daylight analytics for a named city;
    /// `None` for an unknown city or out-of-range year.
    pub fn daylight_year(
        &self,
        city_name: &str,
        year: i64,
    ) -> Result<Option<DaylightYear>, String> {
        self.read_gate()?;
        Ok(self
            .city_by_name(city_name)
            .and_then(|city| daylight_year(city, year)))
    }

    /// One UTC year of DST for a named city; `None` for an
    /// unknown city or out-of-range year.
    pub fn dst_year(&self, city_name: &str, year: i64) -> Result<Option<DstYearSummary>, String> {
        self.read_gate()?;
        Ok(self
            .city_by_name(city_name)
            .and_then(|city| dst_year_summary(city, year)))
    }

    /// Contiguous UTC-offset segments for a named city over
    /// `[from_unix, to_unix)`; `None` for an unknown city
    /// or a window the rule engine cannot honestly cover
    /// (inverted, over-long, or pre-coverage).
    pub fn offset_timeline(
        &self,
        city_name: &str,
        from_unix: i64,
        to_unix: i64,
    ) -> Result<Option<Vec<OffsetSegment>>, String> {
        self.read_gate()?;
        Ok(self
            .city_by_name(city_name)
            .and_then(|city| offset_timeline_checked(city, from_unix, to_unix)))
    }

    /// Dates in `year` where a daily `hour:minute` alarm in a
    /// named city falls in a DST gap or fold; `None` for an
    /// unknown city, an invalid time/year, or a year only
    /// partially inside modelled coverage.
    pub fn alarm_dst_impacts(
        &self,
        city_name: &str,
        hour: u32,
        minute: u32,
        year: i64,
    ) -> Result<Option<Vec<AlarmDstDay>>, String> {
        self.read_gate()?;
        Ok(self
            .city_by_name(city_name)
            .and_then(|city| alarm_dst_impacts_checked(city, hour, minute, year)))
    }

    /// Every timer-cycle finish in the next `horizon_secs`
    /// (whole-second boundary, like the timer controls),
    /// soonest first; non-running timers are labelled as
    /// projections in each entry.
    pub fn timer_timeline(
        &self,
        now_unix: i64,
        horizon_secs: i64,
    ) -> Result<Vec<TimerFinish>, String> {
        self.read_gate()?;
        if !(0..=30 * 86_400).contains(&horizon_secs) {
            return Err("horizon must be 0..=30 days".into());
        }
        self.timers_readable(Some(now_unix))?;
        Ok(timer_finish_timeline(
            &self.timers,
            now_unix.saturating_mul(1000),
            horizon_secs.saturating_mul(1000),
        ))
    }

    /// Even-split pace plan for the stopwatch's recorded laps
    /// against a target total over `total_laps` laps.
    pub fn pace_plan(
        &self,
        target_total_ms: i64,
        total_laps: usize,
    ) -> Result<Option<PacePlan>, String> {
        self.read_gate()?;
        if target_total_ms <= 0 || !(1..=1000).contains(&total_laps) {
            return Err("target must be positive and total_laps 1..=1000".into());
        }
        self.stopwatch_readable()?;
        Ok(pace_plan(&self.stopwatch, target_total_ms, total_laps))
    }

    /// Scored meeting slots for named cities at standard
    /// Mon-Fri 09:00-17:00 local windows (see
    /// `analytics::plan_meetings` for custom windows).
    pub fn meeting_plan(
        &self,
        city_names: &[&str],
        now_unix: i64,
        days: u32,
        duration_min: u32,
    ) -> Result<Vec<MeetingSlot>, String> {
        self.read_gate()?;
        let participants: Vec<Participant> = self
            .cities_by_names(city_names, crate::analytics::MAX_PARTICIPANTS)?
            .into_iter()
            .map(Participant::standard)
            .collect();
        plan_meetings(&participants, now_unix, days, duration_min, 30, 20)
    }

    /// Approximate moon phase at an instant (mean synodic
    /// model; see `analytics::moon_phase` honest limits).
    pub fn moon_phase(&self, now_unix: i64) -> Result<Option<MoonPhase>, String> {
        self.read_gate()?;
        Ok(moon_phase(now_unix))
    }

    /// Estimated equinox/solstice instants for a year (UTC).
    pub fn season_events(&self, year: i64) -> Result<Option<Vec<(SeasonEvent, i64)>>, String> {
        self.read_gate()?;
        Ok(season_events(year))
    }

    /// Adherence/streak summary over caller-supplied day logs
    /// (planned/done minutes); nothing is stored.
    pub fn adherence(
        &self,
        logs: &[DayLog],
        today: crate::planner::CivilDate,
    ) -> Result<crate::analytics::AdherenceSummary, String> {
        self.read_gate()?;
        summarize_adherence(logs, today)
    }

    /// Movable feasts (Western computus) for a year.
    pub fn movable_feasts(
        &self,
        year: i64,
    ) -> Result<Option<Vec<(MovableFeast, CivilDate)>>, String> {
        self.read_gate()?;
        Ok(movable_feasts(year))
    }

    /// Fiscal position of a date in a calendar starting
    /// `start_month`/`start_day`, labelled by ending year
    /// when `label_by_ending_year` (US federal style).
    pub fn fiscal_position(
        &self,
        date: CivilDate,
        start_month: u32,
        start_day: u32,
        label_by_ending_year: bool,
    ) -> Result<Option<FiscalPosition>, String> {
        self.read_gate()?;
        let label = if label_by_ending_year {
            FiscalYearLabel::EndingYear
        } else {
            FiscalYearLabel::StartingYear
        };
        Ok(FiscalCalendar::new(start_month, start_day, label).and_then(|cal| cal.position(date)))
    }

    /// Expand an RRULE (supported subset, see
    /// `leap6::parse_rrule`) from DTSTART at the clock's
    /// offset, removing EXDATE instants.
    pub fn rrule_occurrences(
        &self,
        rrule_text: &str,
        dtstart_unix: i64,
        exdates: &[i64],
    ) -> Result<Vec<i64>, String> {
        self.read_gate()?;
        let rule = parse_rrule(rrule_text)?;
        self.offset_gate()?;
        expand_rrule(&rule, dtstart_unix, self.offset_min, exdates)
            .ok_or_else(|| "RRULE expansion out of range".to_string())
    }

    /// Twilight bands for a named city on a local date. The
    /// offset is the one in force on the requested date, not
    /// at `now_unix` (asking in January about a July date in
    /// London must still apply BST); `now_unix` is kept for
    /// call-shape compatibility and no longer affects the
    /// answer.
    pub fn twilight_bands(
        &self,
        city_name: &str,
        date: CivilDate,
        _now_unix: i64,
    ) -> Result<Option<TwilightBands>, String> {
        self.read_gate()?;
        Ok(self.city_by_name(city_name).and_then(|city| {
            if !date.is_valid() {
                return None;
            }
            // Probe at local noon on the requested date
            // (approximated with the standard offset, so the
            // probe lands at 12:00-13:00 local even under
            // DST): safely inside the date and past any
            // early-morning transition that day, so the
            // offset read there is the date's offset.
            let probe = date
                .to_days()
                .saturating_mul(86_400)
                .saturating_add(12 * 3600)
                .saturating_sub(city.offset_min as i64 * 60);
            let (offset, _) = effective_offset_checked(city, probe)?;
            twilight_bands(city, date, offset)
        }))
    }

    /// Spoken form of a clock time, for screen readers.
    pub fn spoken_time(&self, hour: u32, minute: u32) -> Result<Option<String>, String> {
        self.read_gate()?;
        Ok(spoken_time(hour, minute))
    }

    /// Countdown announcement schedule for a target instant.
    pub fn countdown_announcements(
        &self,
        label: &str,
        now_unix: i64,
        target_unix: i64,
    ) -> Result<Vec<(i64, String)>, String> {
        self.read_gate()?;
        Ok(countdown_announcements(label, now_unix, target_unix))
    }

    /// Clock drift/skew estimate from synchronisation
    /// samples; nothing is stored.
    pub fn drift_estimate(&self, samples: &[DriftSample]) -> Result<Option<DriftEstimate>, String> {
        self.read_gate()?;
        Ok(estimate_drift(samples))
    }

    /// Next cron fire time (Leap-7), read-gated.
    pub fn cron_next(
        &self,
        expr: &str,
        after_unix: i64,
        offset_min: i32,
    ) -> Result<Option<i64>, String> {
        self.read_gate()?;
        Ok(crate::leap7::cron_next_after(expr, after_unix, offset_min))
    }

    /// Jet-lag adjustment plan (Leap-7), read-gated.
    pub fn jetlag(
        &self,
        from_offset_min: i32,
        to_offset_min: i32,
    ) -> Result<Option<crate::leap7::JetlagPlan>, String> {
        self.read_gate()?;
        Ok(crate::leap7::jetlag_plan(from_offset_min, to_offset_min))
    }

    /// Greenwich mean sidereal time in degrees (Leap-7),
    /// read-gated.
    pub fn gmst(&self, now_unix: i64) -> Result<Option<f64>, String> {
        self.read_gate()?;
        Ok(crate::leap7::gmst_deg(now_unix))
    }

    /// RFC 3339 formatting at a fixed offset (Leap-7),
    /// read-gated.
    pub fn rfc3339(&self, unix_secs: i64, offset_min: i32) -> Result<Option<String>, String> {
        self.read_gate()?;
        Ok(crate::leap7::format_rfc3339(unix_secs, offset_min, true))
    }

    /// Every calendar reading of a Gregorian date (Leap-8),
    /// read-gated.
    pub fn world_calendar(&self, date: CivilDate) -> Result<crate::leap8::WorldCalendar, String> {
        self.read_gate()?;
        Ok(crate::leap8::world_calendar(date))
    }

    /// One instant in every computing-epoch scale (Leap-8),
    /// read-gated.
    pub fn epoch_readings(&self, unix_secs: i64) -> Result<crate::leap8::EpochReadings, String> {
        self.read_gate()?;
        Ok(crate::leap8::epoch_readings(unix_secs))
    }

    /// Quiet-hours decision for one alarm instant at the
    /// clock's offset (Leap-8), read-gated. `defer` chooses
    /// defer-to-window-end over suppress; `exempt` marks a
    /// critical alarm. `None` for an invalid window.
    pub fn quiet_check(
        &self,
        unix_secs: i64,
        start_min: u16,
        end_min: u16,
        days_mask: u8,
        defer: bool,
        exempt: bool,
    ) -> Result<Option<crate::leap8::QuietDecision>, String> {
        self.read_gate()?;
        self.offset_gate()?;
        let Some(window) = crate::leap8::QuietWindow::new(start_min, end_min, days_mask) else {
            return Ok(None);
        };
        let policy = if defer {
            crate::leap8::QuietPolicy::Defer
        } else {
            crate::leap8::QuietPolicy::Suppress
        };
        Ok(crate::leap8::evaluate_quiet(
            unix_secs,
            self.offset_min,
            window,
            policy,
            exempt,
        ))
    }

    /// SMPTE timecode label for a frame count at a named
    /// rate (`29.97df`, `25`, ...) (Leap-8), read-gated.
    pub fn timecode(&self, frames: i64, rate_name: &str) -> Result<Option<String>, String> {
        self.read_gate()?;
        let Some(rate) = crate::leap8::FrameRate::from_name(rate_name) else {
            return Ok(None);
        };
        Ok(crate::leap8::frames_to_timecode(frames, rate).map(|tc| tc.format(rate)))
    }

    /// Offset/DST/abbreviation a POSIX TZ rule gives at an
    /// instant (Leap-9), read-gated.
    pub fn posix_tz_offset(
        &self,
        tz_text: &str,
        unix_secs: i64,
    ) -> Result<Option<(i32, bool, String)>, String> {
        self.read_gate()?;
        let tz = crate::leap9::parse_posix_tz(tz_text)?;
        Ok(crate::leap9::posix_offset_at(&tz, unix_secs))
    }

    /// Parse iCalendar text into events (Leap-9), read-gated.
    /// Floating/TZID times are read at the clock's offset.
    pub fn ics_import(&self, text: &str) -> Result<crate::leap9::IcsCalendar, String> {
        self.read_gate()?;
        self.offset_gate()?;
        crate::leap9::parse_ics(text, self.offset_min)
    }

    /// Maximum-weight non-overlapping interval subset
    /// (Leap-9), read-gated.
    pub fn weighted_schedule(
        &self,
        intervals: &[crate::leap9::WeightedInterval],
    ) -> Result<crate::leap9::WeightedSchedule, String> {
        self.read_gate()?;
        // Over-cap/degenerate/duplicate-id input read as an
        // empty optimum, indistinguishable from no jobs
        // (proof 16).
        if intervals.len() > crate::leap9::MAX_SCHEDULE_JOBS {
            return Err(format!(
                "at most {} intervals",
                crate::leap9::MAX_SCHEDULE_JOBS
            ));
        }
        let mut seen = std::collections::HashSet::new();
        if intervals
            .iter()
            .any(|iv| iv.end_min <= iv.start_min || !seen.insert(iv.id))
        {
            return Err("intervals must satisfy start < end with unique ids".into());
        }
        Ok(crate::leap9::weighted_interval_scheduling(intervals))
    }

    /// Exponential-decay habit strength over a day log
    /// (Leap-9), read-gated.
    pub fn habit_strength(
        &self,
        days: &[crate::leap9::HabitDay],
        half_life_days: f64,
    ) -> Result<Option<f64>, String> {
        self.read_gate()?;
        Ok(crate::leap9::habit_strength(days, half_life_days))
    }

    /// Prayer times for a named city on a local date under a
    /// named calculation method (Leap-10), read-gated. The
    /// offset is the city's effective offset at `now_unix`;
    /// the date is the city's local date at that instant.
    pub fn prayer_times(
        &self,
        city_name: &str,
        method_name: &str,
        now_unix: i64,
    ) -> Result<Option<crate::leap10::PrayerTimes>, String> {
        self.read_gate()?;
        let Some(city) = WORLD_CITIES.iter().find(|c| c.name == city_name) else {
            return Ok(None);
        };
        let Some(method) = crate::leap10::PrayerMethod::from_name(method_name) else {
            return Ok(None);
        };
        let (offset_min, _) = match effective_offset_checked(city, now_unix) {
            Some(pair) => pair,
            None => return Ok(None),
        };
        let local = civil_from_unix(now_unix, offset_min);
        let Some(date) = CivilDate::new(local.year, local.month, local.day) else {
            return Ok(None);
        };
        let options = crate::leap10::PrayerOptions {
            method,
            ..Default::default()
        };
        Ok(crate::leap10::prayer_times(
            city, date, offset_min, &options,
        ))
    }

    /// Qibla bearing/distance for a named city (Leap-10),
    /// read-gated: (bearing degrees, distance km, compass).
    pub fn qibla(&self, city_name: &str) -> Result<Option<(f64, f64, &'static str)>, String> {
        self.read_gate()?;
        let Some(city) = WORLD_CITIES.iter().find(|c| c.name == city_name) else {
            return Ok(None);
        };
        let Some(bearing) = crate::leap10::qibla_bearing_deg(city.lat_deg, city.lon_deg) else {
            return Ok(None);
        };
        let Some(distance) = crate::leap10::qibla_distance_km(city.lat_deg, city.lon_deg) else {
            return Ok(None);
        };
        let Some(point) = crate::leap10::compass_point(bearing) else {
            return Ok(None);
        };
        Ok(Some((bearing, distance, point)))
    }

    /// Every catalogue meaning of a time-zone abbreviation
    /// (Leap-10), read-gated — ambiguity stays explicit.
    pub fn tz_abbrev(
        &self,
        abbrev: &str,
    ) -> Result<Vec<&'static crate::leap10::AbbrevMeaning>, String> {
        self.read_gate()?;
        Ok(crate::leap10::abbrev_meanings(abbrev))
    }

    /// Curated sample offset history for a named zone
    /// (Leap-10), read-gated.
    pub fn zone_history(
        &self,
        zone_name: &str,
    ) -> Result<Option<crate::leap10::ZoneHistory>, String> {
        self.read_gate()?;
        Ok(crate::leap10::sample_zone_history(zone_name))
    }

    /// Fatigue evaluation of caller-supplied shifts against
    /// the default rules (Leap-10), read-gated.
    pub fn roster_fatigue(
        &self,
        shifts: &[crate::leap10::ShiftSpan],
    ) -> Result<Option<crate::leap10::RosterFatigue>, String> {
        self.read_gate()?;
        Ok(crate::leap10::evaluate_roster(
            shifts,
            &crate::leap10::FatigueRules::default(),
        ))
    }

    /// Deep analytics over the stopwatch's recorded laps
    /// (Leap-10), read-gated.
    pub fn lap_analytics(&self) -> Result<Option<crate::leap10::LapAnalytics>, String> {
        self.read_gate()?;
        // Same forged-lap gate as lap_insights: mapping to
        // bare lap_ms discarded the inconsistency (proof
        // 16); refusal, not Ok(None), since proof 21.
        self.stopwatch_readable()?;
        let laps: Vec<i64> = self.stopwatch.laps.iter().map(|l| l.lap_ms).collect();
        Ok(crate::leap10::lap_analytics(&laps))
    }

    /// Countdown parts to a target instant (Leap-10),
    /// read-gated.
    pub fn countdown(
        &self,
        target_unix: i64,
        now_unix: i64,
    ) -> Result<crate::leap10::CountdownParts, String> {
        self.read_gate()?;
        Ok(crate::leap10::countdown_parts(target_unix, now_unix))
    }

    /// Historical date resolution under a jurisdiction's
    /// Julian/Gregorian cutover (Leap-11), read-gated:
    /// (side, proleptic Gregorian date if it exists).
    pub fn historical_date(
        &self,
        jurisdiction: &str,
        date: CivilDate,
    ) -> Result<Option<(crate::leap11::CutoverSide, Option<CivilDate>)>, String> {
        self.read_gate()?;
        let Some(cutover) = crate::leap11::cutover_for(jurisdiction) else {
            return Ok(None);
        };
        let Some(side) = crate::leap11::cutover_side(cutover, date) else {
            return Ok(None);
        };
        Ok(Some((
            side,
            crate::leap11::historical_to_gregorian(cutover, date),
        )))
    }

    /// Computus elements (golden number, epact, dominical
    /// letter, indiction) for a year (Leap-11), read-gated.
    pub fn computus(&self, year: i64) -> Result<Option<crate::leap11::ComputusElements>, String> {
        self.read_gate()?;
        Ok(crate::leap11::computus_elements(year))
    }

    /// Focus-protocol day plan fitted into one availability
    /// window (Leap-11), read-gated.
    pub fn focus_protocol_plan(
        &self,
        protocol_name: &str,
        window_start_min: u32,
        window_end_min: u32,
        target_focus_min: u32,
    ) -> Result<Option<crate::leap11::FocusDayPlan>, String> {
        self.read_gate()?;
        let Some(protocol) = crate::leap11::focus_protocol(protocol_name) else {
            return Ok(None);
        };
        Ok(crate::leap11::plan_focus_day(
            &[(window_start_min, window_end_min)],
            protocol,
            target_focus_min,
        ))
    }

    /// Accessibility time announcement at a verbosity level
    /// ("brief", "standard", "detailed") (Leap-11),
    /// read-gated.
    pub fn announce_time(
        &self,
        hour: u32,
        minute: u32,
        verbosity: &str,
    ) -> Result<Option<String>, String> {
        self.read_gate()?;
        let verbosity = match verbosity {
            "brief" => crate::leap11::AnnounceVerbosity::Brief,
            "standard" => crate::leap11::AnnounceVerbosity::Standard,
            "detailed" => crate::leap11::AnnounceVerbosity::Detailed,
            _ => return Ok(None),
        };
        Ok(crate::leap11::announce_time(
            hour, minute, 0, verbosity, false,
        ))
    }

    /// Full-depth RRULE expansion at the clock's offset
    /// (Leap-12), read-gated.
    pub fn rrule2_occurrences(
        &self,
        rule_text: &str,
        dtstart_unix: i64,
    ) -> Result<Option<Vec<i64>>, String> {
        self.read_gate()?;
        let rule = crate::leap12::parse_rrule2(rule_text)?;
        self.offset_gate()?;
        Ok(crate::leap12::expand_rrule2(
            &rule,
            dtstart_unix,
            self.offset_min,
        ))
    }

    /// Plain-English description of an RRULE (Leap-12),
    /// read-gated.
    pub fn describe_rrule(&self, rule_text: &str) -> Result<String, String> {
        self.read_gate()?;
        let rule = crate::leap12::parse_rrule2(rule_text)?;
        Ok(crate::leap12::describe_rrule2(&rule))
    }

    /// Minimum-cost assignment for a cost matrix (Leap-12),
    /// read-gated.
    pub fn assignment(
        &self,
        cost: &[Vec<i64>],
    ) -> Result<Option<crate::leap12::Assignment>, String> {
        self.read_gate()?;
        Ok(crate::leap12::hungarian_assignment(cost))
    }

    /// Approximate planetary position by name (Leap-12),
    /// read-gated.
    pub fn planet_position(
        &self,
        planet_name: &str,
        now_unix: i64,
    ) -> Result<Option<crate::leap12::PlanetPosition>, String> {
        self.read_gate()?;
        let Some(planet) = crate::leap12::Planet::from_name(planet_name) else {
            return Ok(None);
        };
        Ok(crate::leap12::planet_position(planet, now_unix))
    }

    /// Eclipse-possibility outlook for the nearest syzygy
    /// (Leap-12), read-gated. Mean-motion possibility, not
    /// a visibility prediction.
    pub fn eclipse_outlook(
        &self,
        now_unix: i64,
    ) -> Result<Option<crate::leap12::EclipseOutlook>, String> {
        self.read_gate()?;
        Ok(crate::leap12::eclipse_outlook(now_unix))
    }

    /// Weekly meeting anchored in one named city, reported
    /// in another's local time across DST changes (Leap-12),
    /// read-gated.
    pub fn meeting_drift(
        &self,
        anchor_city: &str,
        other_city: &str,
        first_date: CivilDate,
        anchor_minute_of_day: u32,
        weeks: usize,
    ) -> Result<Option<Vec<crate::leap12::DriftOccurrence>>, String> {
        self.read_gate()?;
        let Some(anchor) = WORLD_CITIES.iter().find(|c| c.name == anchor_city) else {
            return Ok(None);
        };
        let Some(other) = WORLD_CITIES.iter().find(|c| c.name == other_city) else {
            return Ok(None);
        };
        Ok(crate::leap12::meeting_drift(
            anchor,
            other,
            first_date,
            anchor_minute_of_day,
            weeks,
        ))
    }

    /// Holt trend forecast over a daily series (Leap-12),
    /// read-gated.
    pub fn series_forecast(
        &self,
        series: &[f64],
        horizon: usize,
    ) -> Result<Option<crate::leap12::HoltForecast>, String> {
        self.read_gate()?;
        Ok(crate::leap12::holt_forecast(series, horizon))
    }

    /// Bright stars above the horizon at a location
    /// (Leap-13), read-gated.
    pub fn visible_stars(
        &self,
        lat_deg: f64,
        lon_deg: f64,
        now_unix: i64,
    ) -> Result<Option<Vec<crate::leap13::StarVisibility>>, String> {
        self.read_gate()?;
        Ok(crate::leap13::visible_stars(
            lat_deg, lon_deg, now_unix, 0.0, 0.2,
        ))
    }

    /// Holidays of a bundled set ("us-federal", "england")
    /// in a year (Leap-13), read-gated.
    pub fn holiday_calendar(
        &self,
        set_name: &str,
        year: i64,
    ) -> Result<Option<Vec<crate::leap13::Holiday>>, String> {
        self.read_gate()?;
        let Some(defs) = crate::leap13::holiday_set(set_name) else {
            return Ok(None);
        };
        Ok(crate::leap13::holidays_in_year(defs, year))
    }

    /// Marzullo intersection of peer offset intervals,
    /// with falseticker detection (Leap-13), read-gated.
    pub fn sync_estimate(
        &self,
        peers: &[crate::leap13::PeerInterval],
    ) -> Result<Option<crate::leap13::MarzulloResult>, String> {
        self.read_gate()?;
        Ok(crate::leap13::marzullo_intersection(peers))
    }

    /// Leap-second / TAI / GPS offsets at an instant
    /// (Leap-14), read-gated.
    pub fn leap_second_info(
        &self,
        now_unix: i64,
    ) -> Result<Option<crate::leap14::LeapSecondInfo>, String> {
        self.read_gate()?;
        Ok(crate::leap14::leap_second_info(now_unix))
    }

    /// ISO 8601 week date of a Gregorian date (Leap-14),
    /// read-gated.
    pub fn iso_week_date(&self, date: CivilDate) -> Result<crate::leap14::IsoWeekDate, String> {
        self.read_gate()?;
        if !date.is_valid() {
            return Err("invalid calendar date".into());
        }
        Ok(crate::leap14::iso_week_date(date))
    }

    /// Moon illumination/distance state at an instant
    /// (Leap-14), read-gated.
    pub fn moon_state(&self, now_unix: i64) -> Result<Option<crate::leap14::MoonState14>, String> {
        self.read_gate()?;
        Ok(crate::leap14::moon_state14(now_unix))
    }

    /// Next elapse of a systemd OnCalendar expression at
    /// the clock offset (Leap-15), read-gated.
    pub fn oncalendar_next(
        &self,
        expression: &str,
        after_unix: i64,
    ) -> Result<Option<i64>, String> {
        self.read_gate()?;
        self.offset_gate()?;
        Ok(crate::leap15::oncalendar_next15(
            expression,
            after_unix,
            self.offset_min,
        ))
    }

    /// Bahá'í date of a Gregorian date (Leap-15),
    /// read-gated.
    pub fn bahai_date(
        &self,
        date: CivilDate,
    ) -> Result<Option<crate::leap15::BahaiDate15>, String> {
        self.read_gate()?;
        Ok(crate::leap15::bahai_from_gregorian15(date))
    }

    /// CLDR-plural relative-time phrase for a signed delta
    /// in a named locale (Leap-15), read-gated.
    pub fn relative_time(
        &self,
        delta_secs: i64,
        locale_code: &str,
    ) -> Result<Option<String>, String> {
        self.read_gate()?;
        let Some(locale) = crate::leap15::PluralLocale15::from_code(locale_code) else {
            return Ok(None);
        };
        Ok(crate::leap15::relative_time15(delta_secs, locale))
    }

    /// Parsed TLE summary (catalog, period, perigee/apogee)
    /// for a two-line element set (Leap-15), read-gated.
    pub fn tle_summary(
        &self,
        line1: &str,
        line2: &str,
    ) -> Result<Option<(u32, f64, f64, f64)>, String> {
        self.read_gate()?;
        let Some(tle) = crate::leap15::tle_parse15(line1, line2) else {
            return Ok(None);
        };
        let (perigee, apogee) = tle.perigee_apogee_km();
        Ok(Some((tle.catalog, tle.period_min(), perigee, apogee)))
    }

    /// Next fire instant of a Quartz cron expression at
    /// the clock offset (Leap-16), read-gated.
    pub fn quartz_next(&self, expression: &str, after_unix: i64) -> Result<Option<i64>, String> {
        self.read_gate()?;
        self.offset_gate()?;
        Ok(crate::leap16::quartz_next16(
            expression,
            after_unix,
            self.offset_min,
        ))
    }

    /// Hindu panchanga elements at an instant, weekday
    /// read at the clock offset (Leap-16), read-gated.
    pub fn panchanga(&self, now_unix: i64) -> Result<Option<crate::leap16::Panchanga16>, String> {
        self.read_gate()?;
        self.offset_gate()?;
        Ok(crate::leap16::panchanga16(now_unix, self.offset_min))
    }

    /// Next major meteor-shower peak (name, instant)
    /// at or after an instant (Leap-16), read-gated.
    pub fn next_meteor_peak(&self, now_unix: i64) -> Result<Option<(&'static str, i64)>, String> {
        self.read_gate()?;
        Ok(crate::leap16::next_meteor_peak16(now_unix).map(|(shower, when)| (shower.name, when)))
    }

    /// Decode a longwave radio time frame (`dcf77`, `wwvb`
    /// or `jjy`) from its minute bits (Leap-17), read-gated.
    /// Unknown signal or an invalid frame is `None`.
    pub fn radio_frame(
        &self,
        signal: &str,
        bits: &[u8],
    ) -> Result<Option<crate::leap17::RadioTime17>, String> {
        self.read_gate()?;
        Ok(match signal {
            "dcf77" => crate::leap17::dcf77_decode17(bits),
            "wwvb" => crate::leap17::wwvb_decode17(bits),
            "jjy" => crate::leap17::jjy_decode17(bits),
            _ => None,
        })
    }

    /// Pendulum period (seconds, amplitude-corrected) and
    /// beats per hour for a length in metres at standard
    /// gravity (Leap-18), read-gated.
    pub fn pendulum(
        &self,
        length_m: f64,
        amplitude_deg: f64,
    ) -> Result<Option<(f64, f64)>, String> {
        self.read_gate()?;
        let period = crate::leap18::pendulum_period_amplitude18(length_m, 9.806_65, amplitude_deg);
        Ok(period.and_then(|p| crate::leap18::pendulum_bph18(p).map(|bph| (p, bph))))
    }

    /// Whether an OSM `opening_hours` expression is open at
    /// a date and minute of day (Leap-19), read-gated. A
    /// malformed expression is an error naming the problem.
    pub fn opening_hours(
        &self,
        text: &str,
        date: CivilDate,
        minute: u16,
    ) -> Result<Option<bool>, String> {
        self.read_gate()?;
        let hours = crate::leap19::parse_opening_hours19(text)?;
        Ok(hours.is_open19(date, minute))
    }

    /// Lorentz factor and proper time for a coordinate
    /// duration at speed `beta` (fraction of c) (Leap-20),
    /// read-gated.
    pub fn relativistic(
        &self,
        beta: f64,
        coordinate_secs: f64,
    ) -> Result<Option<(f64, f64)>, String> {
        self.read_gate()?;
        Ok(crate::leap20::lorentz_gamma20(beta).and_then(|gamma| {
            crate::leap20::proper_time20(beta, coordinate_secs).map(|proper| (gamma, proper))
        }))
    }

    /// Pulsar spin-down state (age, field, luminosity) from
    /// period and period derivative (Leap-21), read-gated.
    pub fn pulsar(
        &self,
        period_secs: f64,
        pdot: f64,
    ) -> Result<Option<crate::leap21::PulsarState21>, String> {
        self.read_gate()?;
        Ok(crate::leap21::pulsar_state21(period_secs, pdot))
    }

    /// Hours until a drug level falls to `fraction_remaining`
    /// given its half-life (Leap-22), read-gated. A planning
    /// estimate, not dosing advice.
    pub fn drug_washout(
        &self,
        half_life_h: f64,
        fraction_remaining: f64,
    ) -> Result<Option<f64>, String> {
        self.read_gate()?;
        Ok(
            crate::leap22::elimination_rate_from_half_life22(half_life_h)
                .and_then(|ke| crate::leap22::washout_time22(ke, fraction_remaining)),
        )
    }

    /// Pipe transit time (seconds) and mean velocity (m/s)
    /// for a length, diameter and volumetric flow
    /// (Leap-23), read-gated.
    pub fn pipe_transit(
        &self,
        length_m: f64,
        diameter_m: f64,
        flow_m3_s: f64,
    ) -> Result<Option<(f64, f64)>, String> {
        self.read_gate()?;
        Ok(
            crate::leap23::pipe_transit_time23(length_m, flow_m3_s, diameter_m).and_then(
                |transit| {
                    crate::leap23::mean_velocity_from_flow23(flow_m3_s, diameter_m)
                        .map(|velocity| (transit, velocity))
                },
            ),
        )
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read = |name, description| ActionInfo {
            name,
            description,
            allowed: self.permissions.can_read,
            requires_confirmation: false,
            reason: if self.permissions.can_read {
                "allowed".into()
            } else {
                "permission denied: agent may not read".into()
            },
        };
        let control = |name, description| ActionInfo {
            name,
            description,
            allowed: self.permissions.can_control,
            // Confirmation only applies to an action the caller
            // may actually perform; a read-only caller is simply
            // denied, not "denied but confirmable".
            requires_confirmation: self.permissions.can_control
                && self.permissions.require_confirmation,
            reason: if !self.permissions.can_control {
                "permission denied: agent has read-only access".into()
            } else if self.permissions.require_confirmation {
                "allowed with explicit confirmation".into()
            } else {
                "allowed".into()
            },
        };
        vec![
            read(
                "health",
                "Counts-only health summary (no labels or location)",
            ),
            read("list_alarms", "List alarms with schedule and enabled state"),
            read("list_timers", "List countdown timers with state"),
            read("next_alarm", "Next alarm trigger time"),
            read(
                "world_clock",
                "World-clock cities with effective offset and DST flag",
            ),
            read("focus_state", "Focus session phase and state"),
            read("stopwatch_state", "Stopwatch elapsed state and laps"),
            read("next_timer", "Soonest finishing running timer"),
            read(
                "search_world_cities",
                "Search world cities by name, country or alias",
            ),
            read(
                "city_detail",
                "One city's local time, DST transition, sunrise/sunset, dawn/dusk and solar noon",
            ),
            read(
                "upcoming_alarms",
                "Merged upcoming alarm occurrences, soonest first (repeats appear per occurrence)",
            ),
            read(
                "city_transitions",
                "A city's next DST transitions (instant and direction)",
            ),
            read(
                "focus_plan",
                "Back-to-back focus phase plan from now (earliest-finish projection)",
            ),
            read(
                "lap_insights",
                "Stopwatch lap median/p90/consistency/trend insights",
            ),
            read(
                "alarm_collisions",
                "Alarm pairs due close together (likely double bookings)",
            ),
            read(
                "focus_goal",
                "Daily focus-goal progress and earliest-finish ETA",
            ),
            read(
                "alarms_ics",
                "Enabled alarms as an iCalendar calendar (UTC-anchored)",
            ),
            read(
                "meeting_overlap",
                "Next business-hours overlap window for named cities",
            ),
            read(
                "conversion_table",
                "Hour-by-hour local-time table for named cities",
            ),
            read(
                "offset_difference",
                "How far ahead/behind one city is versus another",
            ),
            read(
                "parse_when",
                "Parse a natural time expression (tomorrow 7am, in 2 hours) at the clock offset",
            ),
            read(
                "sleep_options",
                "Sleep-cycle bedtime options for a wake time (planning heuristic)",
            ),
            read(
                "daylight_year",
                "Whole-year daylight analytics for a city (longest/shortest day, sunrise extremes)",
            ),
            read(
                "dst_year",
                "One year of DST for a city (transitions, time in DST, offset range)",
            ),
            read(
                "offset_timeline",
                "Contiguous UTC-offset segments for a city over a window",
            ),
            read(
                "alarm_dst_impacts",
                "Dates where a daily alarm time falls in a DST gap or fold in a city",
            ),
            read(
                "timer_timeline",
                "Every timer-cycle finish in a horizon, soonest first",
            ),
            read(
                "meeting_plan",
                "Scored cross-timezone meeting slots at standard working windows",
            ),
            read(
                "moon_phase",
                "Approximate moon phase, illumination and next new/full moon",
            ),
            read(
                "season_events",
                "Estimated equinox/solstice instants for a year",
            ),
            read(
                "adherence",
                "Streak/adherence summary over caller-supplied day logs",
            ),
            read(
                "movable_feasts",
                "Movable feasts for a year (Western Easter computus)",
            ),
            read(
                "fiscal_position",
                "Fiscal year/quarter/period position of a date",
            ),
            read(
                "rrule_occurrences",
                "Expand an RRULE (subset) with EXDATE exclusions at the clock offset",
            ),
            read(
                "twilight_bands",
                "Civil/nautical/astronomical dawn and dusk for a city and date",
            ),
            read(
                "spoken_time",
                "Spoken form of a clock time for screen readers",
            ),
            read(
                "countdown_announcements",
                "Screen-reader countdown announcement schedule for a target",
            ),
            read(
                "drift_estimate",
                "Clock offset/drift estimate from synchronisation samples",
            ),
            read(
                "pace_plan",
                "Stopwatch pace plan against a target total and lap count",
            ),
            read(
                "cron_next",
                "Next fire time of a five-field cron expression at a fixed offset",
            ),
            read(
                "jetlag",
                "Jet-lag adjustment plan between two UTC offsets (heuristic)",
            ),
            read(
                "gmst",
                "Greenwich mean sidereal time in degrees for an instant",
            ),
            read("rfc3339", "Format an instant as RFC 3339 at a fixed offset"),
            read(
                "world_calendar",
                "Julian/Coptic/Ethiopic/Islamic/Hebrew/Jalali/Maya/sexagenary readings of a date",
            ),
            read(
                "epoch_readings",
                "One instant in FILETIME/.NET/WebKit/Cocoa/Excel/OLE/Mac epoch scales",
            ),
            read(
                "quiet_check",
                "Quiet-hours decision (allow/defer/suppress/exempt) for an alarm instant",
            ),
            read(
                "timecode",
                "SMPTE timecode label for a frame count at a named frame rate",
            ),
            read(
                "posix_tz_offset",
                "Offset, DST flag and abbreviation from a POSIX TZ rule at an instant",
            ),
            read(
                "ics_import",
                "Parse iCalendar text into events (floating times at the clock offset)",
            ),
            read(
                "weighted_schedule",
                "Maximum-weight non-overlapping subset of weighted intervals",
            ),
            read(
                "habit_strength",
                "Exponential-decay habit strength over a caller-supplied day log",
            ),
            read(
                "prayer_times",
                "Prayer times for a named city under a named calculation method",
            ),
            read(
                "qibla",
                "Qibla bearing, distance and compass point for a named city",
            ),
            read(
                "tz_abbrev",
                "Every catalogue meaning of a time-zone abbreviation (ambiguity explicit)",
            ),
            read(
                "zone_history",
                "Curated sample offset history for a named zone",
            ),
            read(
                "roster_fatigue",
                "Shift-roster fatigue evaluation against the default rules",
            ),
            read(
                "lap_analytics",
                "Deep stopwatch lap analytics (regression, segments, outliers)",
            ),
            read("countdown", "Countdown parts to a target instant"),
            read(
                "historical_date",
                "Resolve a historical date under a Julian/Gregorian cutover",
            ),
            read(
                "computus",
                "Golden number, epact, dominical letter and indiction for a year",
            ),
            read(
                "focus_protocol_plan",
                "Named focus-protocol day plan fitted into an availability window",
            ),
            read(
                "announce_time",
                "Accessibility time announcement at a verbosity level",
            ),

            read(
                "rrule2_occurrences",
                "Full-depth RRULE expansion (sub-daily, BYHOUR/BYWEEKNO/BYYEARDAY) at the clock offset",
            ),
            read("describe_rrule", "Plain-English description of an RRULE"),
            read(
                "assignment",
                "Minimum-cost bipartite assignment for a cost matrix",
            ),
            read(
                "planet_position",
                "Approximate Keplerian planetary position, elongation and zodiac",
            ),
            read(
                "eclipse_outlook",
                "Eclipse-possibility outlook for the nearest syzygy (mean motion)",
            ),
            read(
                "meeting_drift",
                "Weekly meeting local-time drift in another city across DST changes",
            ),
            read(
                "series_forecast",
                "Holt linear-trend forecast over a daily series",
            ),
            read(
                "visible_stars",
                "Bright catalogue stars above the horizon at a location",
            ),
            read(
                "holiday_calendar",
                "Holidays of a bundled rule set (us-federal, england) in a year",
            ),
            read(
                "sync_estimate",
                "Marzullo clock-sync intersection with falseticker detection",
            ),
            read(
                "leap_second_info",
                "TAI/GPS/TT offsets and leap-second state at an instant",
            ),
            read("iso_week_date", "ISO 8601 week date of a Gregorian date"),
            read(
                "moon_state",
                "Moon illumination, distance and elongation at an instant",
            ),
            read(
                "oncalendar_next",
                "Next elapse of a systemd OnCalendar expression at the clock offset",
            ),
            read("bahai_date", "Bahá'í date of a Gregorian date"),
            read(
                "relative_time",
                "CLDR-plural relative-time phrase for a signed delta in a named locale",
            ),
            read(
                "tle_summary",
                "Satellite catalog, period and perigee/apogee from a TLE pair",
            ),
            read(
                "quartz_next",
                "Next fire instant of a Quartz cron expression at the clock offset",
            ),
            read(
                "panchanga",
                "Hindu panchanga elements (tithi, nakshatra, yoga, karana) at an instant",
            ),
            read(
                "next_meteor_peak",
                "Next major meteor-shower peak and its instant",
            ),
            read(
                "alarms_ics_tz",
                "Enabled alarms as iCalendar anchored to a city's wall time (VTIMEZONE, DST-safe)",
            ),
            read(
                "radio_frame",
                "Decode a DCF77/WWVB/JJY longwave radio time frame from minute bits",
            ),
            read(
                "pendulum",
                "Pendulum period and beats per hour for a length and amplitude",
            ),
            read(
                "opening_hours",
                "Whether an OSM opening_hours expression is open at a date and minute",
            ),
            read(
                "relativistic",
                "Lorentz factor and proper time at a fraction of light speed",
            ),
            read(
                "pulsar",
                "Pulsar spin-down age, field and luminosity from period and pdot",
            ),
            read(
                "drug_washout",
                "Hours for a drug level to fall to a fraction, from half-life (estimate)",
            ),
            read(
                "pipe_transit",
                "Pipe transit time and mean velocity from length, diameter and flow",
            ),
            read("audit", "Audit trail of agent actions (read-gated)"),
            read("audit_dropped", "Count of audit entries dropped from the bounded trail"),
            control("add_alarm", "Create an alarm (label, HH:MM, repeat days)"),
            control(
                "update_alarm",
                "Change an alarm's label, time and repeat days by id (keeps enabled/snooze)",
            ),
            control("set_alarm_enabled", "Enable or disable an alarm by id"),
            control(
                "snooze_alarm",
                "Snooze an enabled alarm by minutes (0 clears the snooze)",
            ),
            control("delete_alarm", "Delete an alarm by id"),
            control("add_timer", "Create a countdown timer (label, duration)"),
            control("start_timer", "Start or resume a countdown timer by id"),
            control("pause_timer", "Pause a running countdown timer by id"),
            control("reset_timer", "Reset a countdown timer to idle by id"),
            control("delete_timer", "Delete a countdown timer by id"),
            control(
                "extend_timer",
                "Extend a timer by milliseconds (7-day duration cap)",
            ),
            control("set_timer_cycles", "Set a timer's repeat cycles (1..=999)"),
            control("start_focus", "Start or resume the focus phase"),
            control("pause_focus", "Pause the running focus phase"),
            control("reset_focus", "Reset the focus set (lifetime totals kept)"),
            control("skip_focus", "Skip the current focus phase"),
            control(
                "configure_focus",
                "Configure focus/break minutes and sessions per set",
            ),
            control("start_stopwatch", "Start or resume the stopwatch"),
            control("pause_stopwatch", "Pause the running stopwatch"),
            control("lap_stopwatch", "Record a stopwatch lap"),
            control("reset_stopwatch", "Reset the stopwatch and clear laps"),
        ]
    }

    fn gate(&mut self, action: &str, confirmed: bool, now: i64) -> Result<(), String> {
        if !self.permissions.can_control {
            return self.refuse(
                now,
                action,
                "permission denied: agent has read-only access".into(),
            );
        }
        if self.permissions.require_confirmation && !confirmed {
            return self.refuse(now, action, "confirmation required for this action".into());
        }
        Ok(())
    }

    /// Validate `now` for verbs that derive a stored instant
    /// or remaining/elapsed time from it, returning `now` in
    /// ms. Outside 0..=MAX_UNIX_SECS the derived end/start
    /// instant is unpersistable (or saturates into a lie);
    /// audit-only verbs keep accepting any `now` (proof round
    /// 3: `skip_focus` at i64::MAX must not panic or refuse).
    /// Runs after `gate`, so a refused caller still cannot
    /// probe ids, and before any lookup/mutation.
    fn check_now(&mut self, action: &str, now: i64) -> Result<i64, String> {
        if !(0..=crate::persist::MAX_UNIX_SECS).contains(&now) {
            return self.refuse(
                now,
                action,
                "now is outside the representable instant range".into(),
            );
        }
        Ok(now * 1000)
    }

    /// Refuse a start whose end instant would pass the
    /// persistable range (or whose segment is itself
    /// impossible), before mutating. `segment_ms` is the
    /// remaining time the start would run for.
    fn check_start_end(
        &mut self,
        action: &str,
        now: i64,
        now_ms: i64,
        segment_ms: i64,
        max_segment_ms: i64,
        allow_zero: bool,
    ) -> Result<(), String> {
        // A zero segment is only a paused-at-expiry resume:
        // it ends immediately, as before, rather than
        // refusing. An idle/finished zero-duration start
        // would create a running state persistence refuses.
        if segment_ms < 0
            || (segment_ms == 0 && !allow_zero)
            || segment_ms > max_segment_ms
            || now_ms
                .checked_add(segment_ms)
                .is_none_or(|end| end > crate::persist::MAX_UNIX_MS)
        {
            return self.refuse(
                now,
                action,
                "start would end outside the representable instant range".into(),
            );
        }
        Ok(())
    }

    /// Refuse a stopwatch pause/lap at an instant before the
    /// current segment started (the model would clamp the
    /// negative segment to zero and silently bank/lap the
    /// accumulated time) or beyond the persistable elapsed
    /// cap. Caller has checked the stopwatch is running.
    fn check_stopwatch_instant(
        &mut self,
        action: &str,
        now: i64,
        now_ms: i64,
    ) -> Result<(), String> {
        if self
            .stopwatch
            .started_at_ms()
            .is_some_and(|started| now_ms < started)
        {
            return self.refuse(
                now,
                action,
                "stopwatch cannot be read before it started".into(),
            );
        }
        // Elapsed before the last lap's total is a backwards
        // clock relative to the lap: banking it would leave
        // a stopped accumulated time below the lap total,
        // which persistence refuses to save.
        if self
            .stopwatch
            .laps
            .last()
            .is_some_and(|lap| self.stopwatch.elapsed_ms(now_ms) < lap.total_ms)
        {
            return self.refuse(
                now,
                action,
                "stopwatch cannot be read before its last lap".into(),
            );
        }
        // Forged existing laps: extending them reported
        // success while making the store unsavable.
        if !self.stopwatch.laps_consistent() {
            return self.refuse(
                now,
                action,
                "stopwatch laps are inconsistent; reset it first".into(),
            );
        }
        if self.stopwatch.elapsed_ms(now_ms) > crate::persist::MAX_STOPWATCH_MS {
            return self.refuse(
                now,
                action,
                "stopwatch elapsed time is outside the representable range".into(),
            );
        }
        Ok(())
    }

    fn validate_alarm_fields(
        &mut self,
        action: &str,
        label: &str,
        hour: u32,
        minute: u32,
        now: i64,
    ) -> Result<String, String> {
        if hour > 23 || minute > 59 {
            return self.refuse(
                now,
                action,
                format!("invalid alarm time {hour:02}:{minute:02}"),
            );
        }
        match clean_label(label) {
            Ok(label) => Ok(label),
            Err(reason) => self.refuse(now, action, reason),
        }
    }

    pub fn add_alarm(
        &mut self,
        label: &str,
        hour: u32,
        minute: u32,
        days: [bool; 7],
        confirmed: bool,
        now: i64,
    ) -> Result<u64, String> {
        self.gate("add_alarm", confirmed, now)?;
        let label = self.validate_alarm_fields("add_alarm", label, hour, minute, now)?;
        if self.alarms.len() >= MAX_ALARMS {
            return self.refuse(
                now,
                "add_alarm",
                format!("too many alarms (cap {MAX_ALARMS})"),
            );
        }
        let Some(id) = self.alloc_id() else {
            return self.refuse(now, "add_alarm", "alarm/timer id space exhausted".into());
        };
        let mut alarm = Alarm::new(id, &label, hour, minute);
        alarm.days = days;
        self.alarms.push(alarm);
        self.log(
            now,
            "add_alarm",
            format!(
                "alarm {id} {} {hour:02}:{minute:02} days {}",
                audit_label(&label),
                days_bits(&days)
            ),
            true,
            &format!("delete alarm {id} to undo"),
        );
        Ok(id)
    }

    /// Change label/time/days in place, preserving the id,
    /// enabled state and any snooze (delete + recreate would
    /// lose all three).
    pub fn update_alarm(
        &mut self,
        id: u64,
        label: &str,
        hour: u32,
        minute: u32,
        days: [bool; 7],
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("update_alarm", confirmed, now)?;
        if self.id_ambiguous(id) {
            return self.refuse_ambiguous("update_alarm", id, now);
        }
        let label = self.validate_alarm_fields("update_alarm", label, hour, minute, now)?;
        // Preserving a forged unpersistable snooze through
        // an ok update leaves next_alarm at i64::MAX and
        // every save refusing (proof 18).
        if self.alarms.iter().any(|a| {
            a.id == id
                && a.snooze_until_unix.is_some_and(|u| {
                    !(1..=crate::persist::MAX_UNIX_SECS).contains(&u)
                        || !a.enabled
                        || u > now.saturating_add(8 * 86_400)
                })
        }) {
            return self.refuse(
                now,
                "update_alarm",
                format!("alarm {id} has an unpersistable snooze; clear it first"),
            );
        }
        match self.alarms.iter_mut().find(|a| a.id == id) {
            Some(a) => {
                let before = format!(
                    "{} {:02}:{:02} days {}",
                    audit_label(&a.label),
                    a.hour,
                    a.minute,
                    days_bits(&a.days)
                );
                a.label = label.clone();
                a.hour = hour;
                a.minute = minute;
                a.days = days;
                self.log(
                    now,
                    "update_alarm",
                    format!(
                        "alarm {id} {before} -> {} {hour:02}:{minute:02} days {}",
                        audit_label(&label),
                        days_bits(&days)
                    ),
                    true,
                    &format!("update alarm {id} back to {before} to undo"),
                );
                Ok(())
            }
            None => self.refuse(now, "update_alarm", format!("no alarm with id {id}")),
        }
    }

    pub fn set_alarm_enabled(
        &mut self,
        id: u64,
        enabled: bool,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_alarm_enabled", confirmed, now)?;
        if self.id_ambiguous(id) {
            return self.refuse_ambiguous("set_alarm_enabled", id, now);
        }
        if enabled && self.alarms.iter().any(|a| a.id == id && !a.is_valid_time()) {
            return self.refuse(
                now,
                "set_alarm_enabled",
                format!("alarm {id} has an invalid time and can never ring"),
            );
        }
        // Disabling a snoozed alarm minted the
        // disabled+snoozed state the loader refuses;
        // enabling one with an unpersistable snooze
        // preserved it (proof 19). Clear the snooze first.
        if self.alarms.iter().any(|a| {
            a.id == id
                && a.snooze_until_unix.is_some_and(|u| {
                    !enabled
                        || !(1..=crate::persist::MAX_UNIX_SECS).contains(&u)
                        || u > now.saturating_add(8 * 86_400)
                })
        }) {
            return self.refuse(
                now,
                "set_alarm_enabled",
                format!("alarm {id} has a snooze that cannot survive this change; clear it first"),
            );
        }
        match self.alarms.iter_mut().find(|a| a.id == id) {
            Some(a) => {
                let before = a.enabled;
                a.enabled = enabled;
                self.log(
                    now,
                    "set_alarm_enabled",
                    format!("alarm {id} enabled {before} -> {enabled}"),
                    true,
                    &format!("set alarm {id} enabled={before} to undo"),
                );
                Ok(())
            }
            None => self.refuse(now, "set_alarm_enabled", format!("no alarm with id {id}")),
        }
    }

    /// Snooze an enabled alarm for `minutes` from `now`
    /// (1..=180); 0 clears an existing snooze. A disabled
    /// alarm cannot be snoozed: it would never ring, so the
    /// snooze would be a silent no-op.
    pub fn snooze_alarm(
        &mut self,
        id: u64,
        minutes: i64,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("snooze_alarm", confirmed, now)?;
        if self.id_ambiguous(id) {
            return self.refuse_ambiguous("snooze_alarm", id, now);
        }
        if !(0..=MAX_SNOOZE_MINUTES).contains(&minutes) {
            return self.refuse(
                now,
                "snooze_alarm",
                format!("snooze minutes must be 0..={MAX_SNOOZE_MINUTES} (0 clears)"),
            );
        }
        let Some(pos) = self.alarms.iter().position(|a| a.id == id) else {
            return self.refuse(now, "snooze_alarm", format!("no alarm with id {id}"));
        };
        if minutes > 0 && !self.alarms[pos].is_valid_time() {
            return self.refuse(
                now,
                "snooze_alarm",
                format!("alarm {id} has an invalid time and can never ring"),
            );
        }
        // Snoozing audited success over an alarm whose
        // label no save accepts; clearing (0) is the
        // remedy and stays allowed (proof 20).
        if minutes > 0 && !label_persistable(&self.alarms[pos].label) {
            return self.refuse(
                now,
                "snooze_alarm",
                format!("alarm {id} label would not round-trip through the store"),
            );
        }
        if minutes > 0 && !self.alarms[pos].enabled {
            return self.refuse(
                now,
                "snooze_alarm",
                format!("alarm {id} is disabled and cannot be snoozed"),
            );
        }
        if minutes > 0
            && now
                .checked_add(minutes * 60)
                .is_none_or(|until| !(1..=crate::persist::MAX_UNIX_SECS).contains(&until))
        {
            return self.refuse(
                now,
                "snooze_alarm",
                "snooze instant is out of the representable range".into(),
            );
        }
        let before = self.alarms[pos].snooze_until_unix;
        if minutes == 0 {
            self.alarms[pos].snooze_until_unix = None;
        } else {
            self.alarms[pos].snooze(now, minutes);
        }
        let after = self.alarms[pos].snooze_until_unix;
        self.log(
            now,
            "snooze_alarm",
            format!("alarm {id} snooze {before:?} -> {after:?}"),
            true,
            &format!("snooze alarm {id} for 0 minutes to clear"),
        );
        Ok(())
    }

    pub fn delete_alarm(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("delete_alarm", confirmed, now)?;
        if self.id_ambiguous(id) {
            return self.refuse_ambiguous("delete_alarm", id, now);
        }
        match self.alarms.iter().position(|a| a.id == id) {
            Some(pos) => {
                let removed = self.alarms.remove(pos);
                // Full schedule in the detail: the audit entry
                // alone must be enough to recreate the alarm.
                self.log(
                    now,
                    "delete_alarm",
                    format!(
                        "deleted alarm {id} {} {} days {} enabled {} snooze {:?}",
                        audit_label(&removed.label),
                        // Raw fields, not time_label's --:--:
                        // the audit must be enough to
                        // recreate even an invalid-time
                        // alarm (proof 17).
                        format!("{:02}:{:02}", removed.hour, removed.minute),
                        days_bits(&removed.days),
                        removed.enabled,
                        removed.snooze_until_unix
                    ),
                    true,
                    "recreate the alarm with add_alarm (new id) to undo",
                );
                Ok(())
            }
            None => self.refuse(now, "delete_alarm", format!("no alarm with id {id}")),
        }
    }

    pub fn add_timer(
        &mut self,
        label: &str,
        duration_ms: i64,
        confirmed: bool,
        now: i64,
    ) -> Result<u64, String> {
        self.gate("add_timer", confirmed, now)?;
        // Cap at 7 days: an unbounded duration/label/count is a
        // memory and UI-spam vector once a bus exposes this.
        if !(1..=MAX_TIMER_MS).contains(&duration_ms) {
            return self.refuse(now, "add_timer", "timer duration must be 1ms..=7d".into());
        }
        let label = match clean_label(label) {
            Ok(label) => label,
            Err(reason) => return self.refuse(now, "add_timer", reason),
        };
        if self.timers.len() >= MAX_TIMERS {
            return self.refuse(
                now,
                "add_timer",
                format!("too many timers (cap {MAX_TIMERS})"),
            );
        }
        let Some(id) = self.alloc_id() else {
            return self.refuse(now, "add_timer", "alarm/timer id space exhausted".into());
        };
        self.timers
            .push(CountdownTimer::new(id, &label, duration_ms));
        self.log(
            now,
            "add_timer",
            format!("timer {id} {} {duration_ms} ms", audit_label(&label)),
            true,
            &format!("delete timer {id} to undo"),
        );
        Ok(id)
    }

    /// Timer/focus control takes `now` in Unix seconds like
    /// the rest of the facade; the model works in ms, so
    /// starts/pauses land on a whole-second boundary.
    fn timer_mut(
        &mut self,
        action: &str,
        id: u64,
        now: i64,
    ) -> Result<&mut CountdownTimer, String> {
        if self.timers.iter().any(|t| t.id == id) {
            Ok(self.timers.iter_mut().find(|t| t.id == id).unwrap())
        } else {
            self.refuse(now, action, format!("no timer with id {id}"))
        }
    }

    pub fn start_timer(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("start_timer", confirmed, now)?;
        if self.id_ambiguous(id) {
            return self.refuse_ambiguous("start_timer", id, now);
        }
        let now_ms = self.check_now("start_timer", now)?;
        // Check state before mutating so the refusal is audited
        // without holding a borrow across the log call.
        let (segment_ms, max_segment_ms, allow_zero) = match self.timers.iter().find(|t| t.id == id)
        {
            None => return self.refuse(now, "start_timer", format!("no timer with id {id}")),
            Some(t) if t.state == TimerState::Running => {
                return self.refuse(now, "start_timer", format!("timer {id} is already running"));
            }
            // Forged cycles/label/id started with an ok
            // audit into state every save refuses (proof 19).
            Some(t) if !timer_persistable(t) => {
                return self.refuse(
                    now,
                    "start_timer",
                    format!("timer {id} is in an inconsistent state; delete it first"),
                );
            }
            // The model runs a paused timer for its banked
            // remaining, any other state for the full duration
            // (a finished timer's remaining reads 0). A banked
            // remaining beyond the duration is impossible
            // state the loader/save would refuse.
            Some(t) if t.state == TimerState::Paused => (
                t.remaining_ms(now_ms),
                t.duration_ms.min(crate::persist::MAX_TIMER_DURATION_MS),
                true,
            ),
            Some(t) => (t.duration_ms, crate::persist::MAX_TIMER_DURATION_MS, false),
        };
        self.check_start_end(
            "start_timer",
            now,
            now_ms,
            segment_ms,
            max_segment_ms,
            allow_zero,
        )?;
        let timer = self.timer_mut("start_timer", id, now)?;
        let before = timer.state;
        timer.start(now_ms);
        let remaining = timer.remaining_ms(now_ms);
        self.log(
            now,
            "start_timer",
            format!("timer {id} {before:?} -> Running, {remaining} ms remaining"),
            true,
            &format!("pause or reset timer {id} to undo"),
        );
        Ok(())
    }

    pub fn pause_timer(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("pause_timer", confirmed, now)?;
        if self.id_ambiguous(id) {
            return self.refuse_ambiguous("pause_timer", id, now);
        }
        let now_ms = self.check_now("pause_timer", now)?;
        match self.timers.iter().find(|t| t.id == id) {
            None => return self.refuse(now, "pause_timer", format!("no timer with id {id}")),
            Some(t) if t.state != TimerState::Running => {
                let state = t.state;
                return self.refuse(
                    now,
                    "pause_timer",
                    format!("timer {id} is not running ({state:?})"),
                );
            }
            // Remaining beyond the duration means `now` is
            // before the segment could have started (a
            // backwards clock): banking it would fabricate
            // time and make the timer unsavable.
            Some(t) if t.ends_at_ms().is_none() => {
                return self.refuse(
                    now,
                    "pause_timer",
                    format!(
                        "timer {id} is running with no end instant; refusing to pause forged state"
                    ),
                );
            }
            Some(t) if t.remaining_ms(now_ms) > t.duration_ms => {
                return self.refuse(
                    now,
                    "pause_timer",
                    format!("timer {id} cannot be paused before it started"),
                );
            }
            // Forged duration/cycles/label banked into
            // unpersistable paused state (proof 19).
            Some(t) if !timer_persistable(t) => {
                return self.refuse(
                    now,
                    "pause_timer",
                    format!(
                        "timer {id} is in an inconsistent state; refusing to pause forged state"
                    ),
                );
            }
            Some(_) => {}
        }
        let timer = self.timer_mut("pause_timer", id, now)?;
        timer.pause(now_ms);
        let remaining = timer.remaining_ms(now_ms);
        self.log(
            now,
            "pause_timer",
            format!("timer {id} Running -> Paused, {remaining} ms remaining"),
            true,
            &format!("start timer {id} to resume"),
        );
        Ok(())
    }

    pub fn reset_timer(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("reset_timer", confirmed, now)?;
        if self.id_ambiguous(id) {
            return self.refuse_ambiguous("reset_timer", id, now);
        }
        match self.timers.iter().find(|t| t.id == id) {
            None => return self.refuse(now, "reset_timer", format!("no timer with id {id}")),
            // Reset remedies state, not an invalid
            // duration/cycles/label: it audited "-> Idle"
            // over a timer that stayed unstartable and
            // unsavable (proof 19).
            Some(t)
                if t.id == 0
                    || t.id == u64::MAX
                    || !(1..=crate::persist::MAX_TIMER_DURATION_MS).contains(&t.duration_ms)
                    || !(1..=999).contains(&t.cycles_total)
                    || t.cycles_done > t.cycles_total
                    || !label_persistable(&t.label) =>
            {
                return self.refuse(
                    now,
                    "reset_timer",
                    format!("timer {id} is in an inconsistent state; delete it first"),
                );
            }
            Some(_) => {}
        }
        let timer = self.timer_mut("reset_timer", id, now)?;
        let before = timer.state;
        timer.reset();
        self.log(
            now,
            "reset_timer",
            format!("timer {id} {before:?} -> Idle"),
            true,
            "reset is not undoable; start the timer to run it again",
        );
        Ok(())
    }

    pub fn delete_timer(&mut self, id: u64, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("delete_timer", confirmed, now)?;
        if self.id_ambiguous(id) {
            return self.refuse_ambiguous("delete_timer", id, now);
        }
        match self.timers.iter().position(|t| t.id == id) {
            Some(pos) => {
                let removed = self.timers.remove(pos);
                self.log(
                    now,
                    "delete_timer",
                    format!(
                        "deleted timer {id} {} {} ms state {:?}",
                        audit_label(&removed.label),
                        removed.duration_ms,
                        removed.state
                    ),
                    true,
                    "recreate the timer with add_timer (new id, idle) to undo",
                );
                Ok(())
            }
            None => self.refuse(now, "delete_timer", format!("no timer with id {id}")),
        }
    }

    pub fn start_focus(&mut self, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("start_focus", confirmed, now)?;
        let now_ms = self.check_now("start_focus", now)?;
        if self.focus.state == TimerState::Running {
            return self.refuse(now, "start_focus", "focus phase is already running".into());
        }
        // Forged phase lengths/counters/totals would start
        // a session persistence refuses to save, while the
        // verb audited success (proofs 17, 19).
        if !focus_persistable(&self.focus, now_ms) {
            return self.refuse(
                now,
                "start_focus",
                "focus configuration is out of range; reconfigure it first".into(),
            );
        }
        // Paused resumes its banked remaining; any other
        // state runs the full phase (as in the model).
        let segment_ms = if self.focus.state == TimerState::Paused {
            self.focus.remaining_ms(now_ms)
        } else {
            self.focus.phase_duration_ms()
        };
        self.check_start_end(
            "start_focus",
            now,
            now_ms,
            segment_ms,
            self.focus.phase_duration_ms(),
            self.focus.state == TimerState::Paused,
        )?;
        let before = self.focus.state;
        self.focus.start(now_ms);
        self.log(
            now,
            "start_focus",
            format!("focus {:?} {before:?} -> Running", self.focus.phase),
            true,
            "pause_focus to undo",
        );
        Ok(())
    }

    pub fn pause_focus(&mut self, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("pause_focus", confirmed, now)?;
        let now_ms = self.check_now("pause_focus", now)?;
        if self.focus.state != TimerState::Running {
            let state = self.focus.state;
            return self.refuse(
                now,
                "pause_focus",
                format!("focus phase is not running ({state:?})"),
            );
        }
        if self.focus.ends_at_ms().is_none() {
            return self.refuse(
                now,
                "pause_focus",
                "focus phase is running with no end instant; refusing to pause forged state".into(),
            );
        }
        // As pause_timer: remaining beyond the phase length
        // is a backwards `now` fabricating time.
        if self.focus.remaining_ms(now_ms) > self.focus.phase_duration_ms() {
            return self.refuse(
                now,
                "pause_focus",
                "focus phase cannot be paused before it started".into(),
            );
        }
        // Forged config/counters banked ~7 days (the
        // phase-duration clamp) as fact (proof 19).
        if !focus_persistable(&self.focus, now_ms) {
            return self.refuse(
                now,
                "pause_focus",
                "focus session is in an inconsistent state; refusing to pause forged state".into(),
            );
        }
        self.focus.pause(now_ms);
        let remaining = self.focus.remaining_ms(now_ms);
        self.log(
            now,
            "pause_focus",
            format!(
                "focus {:?} Running -> Paused, {remaining} ms remaining",
                self.focus.phase
            ),
            true,
            "start_focus to resume",
        );
        Ok(())
    }

    pub fn reset_focus(&mut self, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("reset_focus", confirmed, now)?;
        // Reset remedies state, not forged config/totals:
        // it audited "fresh set" over a session start_focus
        // then refused (proof 19).
        if !self.focus.config_and_counters_valid() {
            return self.refuse(
                now,
                "reset_focus",
                "focus configuration is out of range; reconfigure it first".into(),
            );
        }
        let before = (
            self.focus.phase,
            self.focus.state,
            self.focus.completed_in_set,
        );
        self.focus.reset_set();
        self.log(
            now,
            "reset_focus",
            format!(
                "focus {:?} {:?} completed_in_set {} -> fresh set (lifetime totals kept)",
                before.0, before.1, before.2
            ),
            true,
            "reset is not undoable",
        );
        Ok(())
    }

    pub fn extend_timer(
        &mut self,
        id: u64,
        extra_ms: i64,
        confirmed: bool,
        now: i64,
    ) -> Result<i64, String> {
        self.gate("extend_timer", confirmed, now)?;
        if self.id_ambiguous(id) {
            return self.refuse_ambiguous("extend_timer", id, now);
        }
        let now_ms = self.check_now("extend_timer", now)?;
        if !(1..=MAX_TIMER_MS).contains(&extra_ms) {
            return self.refuse(now, "extend_timer", "extension must be 1ms..=7d".into());
        }
        match self.timers.iter().find(|t| t.id == id) {
            None => return self.refuse(now, "extend_timer", format!("no timer with id {id}")),
            Some(t) if t.state == TimerState::Finished => {
                return self.refuse(
                    now,
                    "extend_timer",
                    format!("timer {id} already finished; restart it instead"),
                );
            }
            // Forged pre-existing state must not be extended
            // into a success audit (proof round 12; forged
            // cycles/labels too, proof 20).
            Some(t) if !timer_persistable(t) || t.remaining_ms(now_ms) < 0 => {
                return self.refuse(
                    now,
                    "extend_timer",
                    format!("timer {id} is in an inconsistent state"),
                );
            }
            Some(t) if t.duration_ms.saturating_add(extra_ms) > MAX_TIMER_MS => {
                return self.refuse(
                    now,
                    "extend_timer",
                    format!("timer {id} would exceed the 7-day duration cap"),
                );
            }
            // Backwards `now` (remaining beyond duration)
            // stays impossible after extending both, and a
            // running end pushed past the persistable range
            // would make the timer unsavable.
            Some(t)
                if t.remaining_ms(now_ms) > t.duration_ms
                    || t.ends_at_ms().is_some_and(|end| {
                        end.checked_add(extra_ms)
                            .is_none_or(|end| end > crate::persist::MAX_UNIX_MS)
                    }) =>
            {
                return self.refuse(
                    now,
                    "extend_timer",
                    format!("timer {id} cannot be extended at this instant"),
                );
            }
            Some(_) => {}
        }
        let timer = self.timer_mut("extend_timer", id, now)?;
        let remaining = timer.extend(now_ms, extra_ms);
        self.log(
            now,
            "extend_timer",
            format!("timer {id} extended by {extra_ms} ms, {remaining} ms remaining"),
            true,
            "extension is not directly undoable; reset the timer to restart it",
        );
        Ok(remaining)
    }

    pub fn set_timer_cycles(
        &mut self,
        id: u64,
        cycles: u32,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("set_timer_cycles", confirmed, now)?;
        if self.id_ambiguous(id) {
            return self.refuse_ambiguous("set_timer_cycles", id, now);
        }
        if !(1..=999).contains(&cycles) {
            return self.refuse(now, "set_timer_cycles", "cycles must be 1..=999".into());
        }
        match self.timers.iter().find(|t| t.id == id) {
            None => return self.refuse(now, "set_timer_cycles", format!("no timer with id {id}")),
            // Finished timers too: cycles below the done count
            // leaves cycles_done > cycles_total, which
            // persistence refuses (proof round 3). Setting
            // cycles == done on a finished timer is fine.
            Some(t)
                if cycles < t.cycles_done
                    || (t.state != TimerState::Finished && cycles == t.cycles_done) =>
            {
                return self.refuse(
                    now,
                    "set_timer_cycles",
                    format!("timer {id} has already done {} cycles", t.cycles_done),
                );
            }
            // Everything else about the timer must already
            // be persistable (duration cap, label, state/end
            // agreement): setting cycles audited success
            // over forged state every save refuses. The
            // cycles_total itself is what this verb remedies,
            // so the would-be state is what gets validated
            // (proof 20).
            Some(t)
                if !{
                    let mut would_be = t.clone();
                    would_be.cycles_total = cycles;
                    timer_persistable(&would_be)
                } =>
            {
                return self.refuse(
                    now,
                    "set_timer_cycles",
                    format!("timer {id} is in an inconsistent state"),
                );
            }
            Some(_) => {}
        }
        let timer = self.timer_mut("set_timer_cycles", id, now)?;
        let before = timer.cycles_total;
        timer.set_cycles_total(cycles);
        self.log(
            now,
            "set_timer_cycles",
            format!("timer {id} cycles {before} -> {cycles}"),
            true,
            &format!("set timer {id} cycles back to {before} to undo"),
        );
        Ok(())
    }

    pub fn skip_focus(&mut self, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("skip_focus", confirmed, now)?;
        // A forged offset would reset daily totals against
        // a fabricated local day (proof 18).
        if self.offset_gate().is_err() {
            return self.refuse(
                now,
                "skip_focus",
                "offset_min is outside -12:00..=+14:00".into(),
            );
        }
        // Forged counters were rewritten by the skip with
        // an ok audit (proof 19).
        let now_ms = now.saturating_mul(1000);
        if !focus_persistable(&self.focus, now_ms) {
            return self.refuse(
                now,
                "skip_focus",
                "focus session is in an inconsistent state; refusing to skip forged state".into(),
            );
        }
        let before = self.focus.phase;
        // Clamp to the persistable day-stamp range: an
        // extreme `now` must not poison today_stamp into a
        // state the next save refuses.
        let local_day = now
            .saturating_add(self.offset_min as i64 * 60)
            .div_euclid(86_400)
            .clamp(-100_000, 3_000_000);
        self.focus.skip_on_day(local_day);
        self.log(
            now,
            "skip_focus",
            format!("focus {before:?} skipped -> {:?}", self.focus.phase),
            true,
            "skip is not undoable",
        );
        Ok(())
    }

    pub fn configure_focus(
        &mut self,
        focus_minutes: i64,
        short_break_minutes: i64,
        long_break_minutes: i64,
        cycles: u32,
        confirmed: bool,
        now: i64,
    ) -> Result<(), String> {
        self.gate("configure_focus", confirmed, now)?;
        if !(1..=240).contains(&focus_minutes)
            || !(1..=120).contains(&short_break_minutes)
            || !(1..=180).contains(&long_break_minutes)
            || !(1..=12).contains(&cycles)
        {
            return self.refuse(
                now,
                "configure_focus",
                "focus 1..=240, short break 1..=120, long break 1..=180 minutes, cycles 1..=12"
                    .into(),
            );
        }
        // Forged existing counters/totals would survive an
        // ok configure into a state persistence refuses
        // (proof 16; lifetime/daily caps, per-session
        // focused caps and the day stamp, proof 20). The
        // config fields themselves are what configure
        // remedies, so they are not gated here.
        if self.focus.completed_in_set >= self.focus.cycles_before_long.max(1)
            || self.focus.completed_today > self.focus.completed_total
            || self.focus.focused_ms_total < 0
            || self.focus.focused_ms_total > crate::persist::MAX_FOCUSED_MS
            || self.focus.focused_ms_today < 0
            || self.focus.focused_ms_today > self.focus.focused_ms_total
            || self.focus.focused_ms_total as i128
                > self.focus.completed_total as i128 * 240 * 60_000
            || self.focus.focused_ms_today as i128
                > self.focus.completed_today as i128 * 240 * 60_000
            || !(-100_000..=3_000_000).contains(&self.focus.today_stamp)
        {
            return self.refuse(
                now,
                "configure_focus",
                "focus counters are inconsistent; reset it first".into(),
            );
        }
        // Shrinking cycles to/below the completed count
        // would silently rewrite completed_in_set in the
        // model (proof 17).
        if cycles <= self.focus.completed_in_set {
            return self.refuse(
                now,
                "configure_focus",
                "cycles must exceed the sessions already completed in this set".into(),
            );
        }
        if self.focus.state == TimerState::Running {
            return self.refuse(
                now,
                "configure_focus",
                "focus phase is running; pause or skip it before reconfiguring".into(),
            );
        }
        // Reconfiguring a paused phase's own length would
        // credit the new configured length on completion,
        // however little of it actually ran (or erase
        // elapsed time when shrinking); the model defers
        // such a change, so applying it here would also
        // make the audit claim a change that never happened
        // (proof round 13, paused break). Refuse until the
        // phase finishes/skips.
        // A paused phase whose banked remaining is beyond
        // its length (or which carries an end instant) is
        // forged state: the model configure silently
        // clamped the remaining away under an ok audit
        // when the phase length itself was unchanged
        // (proof 20).
        if self.focus.state == TimerState::Paused
            && (self.focus.ends_at_ms().is_some()
                || !(0..=self.focus.phase_duration_ms()).contains(&self.focus.remaining_ms(0)))
        {
            return self.refuse(
                now,
                "configure_focus",
                "focus phase is in an inconsistent paused state; reset it first".into(),
            );
        }
        let paused_phase_length_changed = self.focus.state == TimerState::Paused
            && match self.focus.phase {
                crate::model::FocusPhase::Focus => focus_minutes != self.focus.focus_minutes,
                crate::model::FocusPhase::ShortBreak => {
                    short_break_minutes != self.focus.short_break_minutes
                }
                crate::model::FocusPhase::LongBreak => {
                    long_break_minutes != self.focus.long_break_minutes
                }
            };
        if paused_phase_length_changed {
            return self.refuse(
                now,
                "configure_focus",
                "focus phase is paused mid-session; finish or skip it before changing its length"
                    .into(),
            );
        }
        let before = (
            self.focus.focus_minutes,
            self.focus.short_break_minutes,
            self.focus.long_break_minutes,
            self.focus.cycles_before_long,
        );
        self.focus.configure(
            focus_minutes,
            short_break_minutes,
            long_break_minutes,
            cycles,
        );
        self.log(
            now,
            "configure_focus",
            format!(
                "focus config {before:?} -> ({focus_minutes}, {short_break_minutes}, {long_break_minutes}, {cycles})"
            ),
            true,
            &format!("configure focus back to {before:?} to undo"),
        );
        Ok(())
    }

    pub fn start_stopwatch(&mut self, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("start_stopwatch", confirmed, now)?;
        let now_ms = self.check_now("start_stopwatch", now)?;
        if self.stopwatch.is_running() {
            return self.refuse(
                now,
                "start_stopwatch",
                "stopwatch is already running".into(),
            );
        }
        // Starting over forged laps trapped the stopwatch:
        // pause/lap then refuse, with an ok audit entry for
        // the start (proof 16).
        if !self.stopwatch.laps_consistent() {
            return self.refuse(
                now,
                "start_stopwatch",
                "stopwatch laps are inconsistent; reset it first".into(),
            );
        }
        // Banked time past the persistable cap traps the
        // stopwatch running (pause/lap refuse) (proof 18).
        if self.stopwatch.accumulated_ms() > crate::persist::MAX_STOPWATCH_MS
            || self.stopwatch.accumulated_ms() < 0
        {
            return self.refuse(
                now,
                "start_stopwatch",
                "stopwatch accumulated time is out of range; reset it first".into(),
            );
        }
        // Laps ahead of the banked elapsed trapped the
        // stopwatch: pause/lap then refused "before its
        // last lap" after an ok start audit (proof 19).
        if self
            .stopwatch
            .laps
            .last()
            .is_some_and(|lap| lap.total_ms > self.stopwatch.accumulated_ms())
        {
            return self.refuse(
                now,
                "start_stopwatch",
                "stopwatch laps are ahead of its elapsed time; reset it first".into(),
            );
        }
        self.stopwatch.start(now_ms);
        self.log(
            now,
            "start_stopwatch",
            "stopwatch started".into(),
            true,
            "pause_stopwatch to undo",
        );
        Ok(())
    }

    pub fn pause_stopwatch(&mut self, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("pause_stopwatch", confirmed, now)?;
        let now_ms = self.check_now("pause_stopwatch", now)?;
        if !self.stopwatch.is_running() {
            return self.refuse(now, "pause_stopwatch", "stopwatch is not running".into());
        }
        self.check_stopwatch_instant("pause_stopwatch", now, now_ms)?;
        self.stopwatch.pause(now_ms);
        let elapsed = self.stopwatch.elapsed_ms(now_ms);
        self.log(
            now,
            "pause_stopwatch",
            format!("stopwatch paused at {elapsed} ms"),
            true,
            "start_stopwatch to resume",
        );
        Ok(())
    }

    pub fn lap_stopwatch(&mut self, confirmed: bool, now: i64) -> Result<usize, String> {
        self.gate("lap_stopwatch", confirmed, now)?;
        let now_ms = self.check_now("lap_stopwatch", now)?;
        if !self.stopwatch.is_running() {
            return self.refuse(now, "lap_stopwatch", "stopwatch is not running".into());
        }
        self.check_stopwatch_instant("lap_stopwatch", now, now_ms)?;
        if self.stopwatch.laps.len() >= 10_000 {
            return self.refuse(now, "lap_stopwatch", "lap limit reached (10000)".into());
        }
        match self.stopwatch.lap(now_ms) {
            Some(lap) => {
                self.log(
                    now,
                    "lap_stopwatch",
                    format!("lap {} recorded: {} ms", lap.index, lap.lap_ms),
                    true,
                    "laps are cleared by reset_stopwatch",
                );
                Ok(lap.index)
            }
            None => self.refuse(
                now,
                "lap_stopwatch",
                "lap at the same instant as the previous lap".into(),
            ),
        }
    }

    pub fn reset_stopwatch(&mut self, confirmed: bool, now: i64) -> Result<(), String> {
        self.gate("reset_stopwatch", confirmed, now)?;
        let laps = self.stopwatch.laps.len();
        self.stopwatch.reset();
        self.log(
            now,
            "reset_stopwatch",
            format!("stopwatch reset ({laps} laps cleared)"),
            true,
            "reset is not undoable",
        );
        Ok(())
    }

    /// Audit trail (ids, labels, schedules): read-gated
    /// like every other read, so a refused caller cannot
    /// probe which alarms/timers exist through it.
    pub fn audit(&self) -> Result<&[AuditEntry], String> {
        self.read_gate()?;
        Ok(&self.audit)
    }

    /// Audit entries dropped from the head of the bounded
    /// trail; non-zero means the trail is incomplete.
    pub fn audit_dropped(&self) -> Result<u64, String> {
        self.read_gate()?;
        Ok(self.audit_dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn planning_reads() {
        let api = demo_api(AgentPermissions::default());
        let now = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5
                                 // Weekday wake alarm: Wed/Thu/Fri occurrences merged.
        let upcoming = api.upcoming_alarms(now, 3).unwrap();
        assert_eq!(upcoming.len(), 3);
        assert!(upcoming.iter().all(|(id, _)| *id == 1));
        assert!(upcoming.windows(2).all(|w| w[0].1 < w[1].1));
        assert!(api.upcoming_alarms(now, 0).is_err()); // proof 17: no silent clamp
                                                       // DST transition list + unknown/no-DST honesty.
        let london = api.city_transitions("London", now, 2).unwrap().unwrap();
        assert_eq!(london.len(), 2);
        assert!(london[0].1 && !london[1].1, "{london:?}"); // starts, then ends
        assert_eq!(api.city_transitions("Tokyo", now, 2).unwrap(), Some(vec![]));
        assert!(api.city_transitions("Atlantis", now, 2).unwrap().is_none());
        // Focus plan from a fresh session.
        let plan = api.focus_plan(now, 3).unwrap();
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[0].starts_at_ms, now * 1000);
        assert_eq!(plan[0].ends_at_ms, now * 1000 + 25 * 60_000);
        assert_eq!(plan[1].phase, crate::model::FocusPhase::ShortBreak);
        // City detail carries dawn/dusk/noon.
        let detail = api.city_detail("London", now).unwrap().unwrap();
        assert!(detail.dawn_min.unwrap() < detail.sunrise_min.unwrap());
        assert!(detail.dusk_min.unwrap() > detail.sunset_min.unwrap());
        assert!(detail.solar_noon_min.is_some());
        // All three reads are read-gated.
        let blind = demo_api(AgentPermissions {
            can_read: false,
            can_control: true,
            require_confirmation: false,
        });
        assert!(blind.upcoming_alarms(now, 3).is_err());
        assert!(blind.city_transitions("London", now, 2).is_err());
        assert!(blind.focus_plan(now, 3).is_err());
    }

    fn demo_api(perms: AgentPermissions) -> AgentApi {
        let mut a = Alarm::new(1, "Wake", 7, 30);
        a.days = [false, true, true, true, true, true, false];
        AgentApi::new(vec![a], vec![], -300, perms)
    }

    fn control() -> AgentPermissions {
        AgentPermissions {
            can_read: true,
            can_control: true,
            require_confirmation: true,
        }
    }

    #[test]
    fn read_only_default() {
        let mut api = demo_api(AgentPermissions::default());
        assert_eq!(api.list_alarms().unwrap().len(), 1);
        let now = 1_797_372_330;
        assert!(api.next_alarm(now).unwrap().is_some());
        assert!(api.add_alarm("Gym", 18, 0, [false; 7], true, now).is_err());
        assert_eq!(api.alarms.len(), 1);
        assert_eq!(api.audit().unwrap().len(), 1);
        assert!(!api.audit().unwrap()[0].ok);
    }

    #[test]
    fn control_flow_with_confirmation_and_audit() {
        let mut api = demo_api(control());
        let now = 1_797_372_330;
        assert!(api.add_alarm("Gym", 18, 0, [false; 7], false, now).is_err());
        let id = api.add_alarm("Gym", 18, 0, [false; 7], true, now).unwrap();
        assert!(api.add_alarm("Bad", 25, 0, [false; 7], true, now).is_err());
        api.set_alarm_enabled(id, false, true, now).unwrap();
        assert!(!api.alarms.iter().find(|a| a.id == id).unwrap().enabled);
        api.delete_alarm(id, true, now).unwrap();
        assert_eq!(api.alarms.len(), 1);
        assert!(api.delete_alarm(999, true, now).is_err());
        let timer_id = api.add_timer("Tea", 180_000, true, now).unwrap();
        assert_eq!(api.timers[0].id, timer_id);
        // Every attempt audited, refusals included.
        assert_eq!(api.audit().unwrap().len(), 7);
        assert!(api.audit().unwrap().iter().filter(|e| e.ok).count() >= 4);
    }

    #[test]
    fn actions_cover_every_method_and_permission_matrix() {
        // Read-only: nothing control is allowed or confirmable.
        let api = demo_api(AgentPermissions::default());
        let actions = api.actions();
        let names: Vec<_> = actions.iter().map(|a| a.name).collect();
        for expected in [
            "health",
            "list_alarms",
            "list_timers",
            "next_alarm",
            "world_clock",
            "focus_state",
            "add_alarm",
            "update_alarm",
            "set_alarm_enabled",
            "snooze_alarm",
            "delete_alarm",
            "add_timer",
            "start_timer",
            "pause_timer",
            "reset_timer",
            "delete_timer",
            "start_focus",
            "pause_focus",
            "reset_focus",
            "stopwatch_state",
            "next_timer",
            "search_world_cities",
            "city_detail",
            "upcoming_alarms",
            "city_transitions",
            "focus_plan",
            "lap_insights",
            "alarm_collisions",
            "focus_goal",
            "alarms_ics",
            "meeting_overlap",
            "conversion_table",
            "offset_difference",
            "parse_when",
            "sleep_options",
            "daylight_year",
            "dst_year",
            "offset_timeline",
            "alarm_dst_impacts",
            "timer_timeline",
            "pace_plan",
            "extend_timer",
            "set_timer_cycles",
            "skip_focus",
            "configure_focus",
            "start_stopwatch",
            "pause_stopwatch",
            "lap_stopwatch",
            "reset_stopwatch",
        ] {
            assert!(names.contains(&expected), "missing action {expected}");
        }
        for a in &actions {
            if a.name.starts_with("list_")
                || [
                    "health",
                    "next_alarm",
                    "world_clock",
                    "focus_state",
                    "stopwatch_state",
                    "next_timer",
                    "search_world_cities",
                    "city_detail",
                    "upcoming_alarms",
                    "city_transitions",
                    "focus_plan",
                    "lap_insights",
                    "alarm_collisions",
                    "focus_goal",
                    "alarms_ics",
                    "meeting_overlap",
                    "conversion_table",
                    "offset_difference",
                    "parse_when",
                    "sleep_options",
                    "daylight_year",
                    "dst_year",
                    "offset_timeline",
                    "alarm_dst_impacts",
                    "timer_timeline",
                    "pace_plan",
                    "meeting_plan",
                    "moon_phase",
                    "season_events",
                    "adherence",
                    "movable_feasts",
                    "fiscal_position",
                    "rrule_occurrences",
                    "twilight_bands",
                    "spoken_time",
                    "countdown_announcements",
                    "drift_estimate",
                    "cron_next",
                    "jetlag",
                    "gmst",
                    "rfc3339",
                    "world_calendar",
                    "epoch_readings",
                    "quiet_check",
                    "timecode",
                    "posix_tz_offset",
                    "ics_import",
                    "weighted_schedule",
                    "habit_strength",
                    "prayer_times",
                    "qibla",
                    "tz_abbrev",
                    "zone_history",
                    "roster_fatigue",
                    "lap_analytics",
                    "countdown",
                    "historical_date",
                    "computus",
                    "focus_protocol_plan",
                    "announce_time",
                    "rrule2_occurrences",
                    "describe_rrule",
                    "assignment",
                    "planet_position",
                    "eclipse_outlook",
                    "meeting_drift",
                    "series_forecast",
                    "visible_stars",
                    "holiday_calendar",
                    "sync_estimate",
                    "leap_second_info",
                    "iso_week_date",
                    "moon_state",
                    "oncalendar_next",
                    "bahai_date",
                    "relative_time",
                    "tle_summary",
                    "quartz_next",
                    "panchanga",
                    "next_meteor_peak",
                    "alarms_ics_tz",
                    "radio_frame",
                    "pendulum",
                    "opening_hours",
                    "relativistic",
                    "pulsar",
                    "drug_washout",
                    "pipe_transit",
                    "audit",
                    "audit_dropped",
                ]
                .contains(&a.name)
            {
                assert!(a.allowed && !a.requires_confirmation, "{a:?}");
            } else {
                assert!(!a.allowed && !a.requires_confirmation, "{a:?}");
            }
        }
        // Control without confirmation: allowed, not confirmable.
        let api = demo_api(AgentPermissions {
            can_read: false,
            can_control: true,
            require_confirmation: false,
        });
        for a in api.actions() {
            if a.name == "add_alarm" {
                assert!(a.allowed && !a.requires_confirmation);
            }
            if a.name == "list_alarms" {
                assert!(!a.allowed);
            }
        }
        // Control with confirmation.
        let api = demo_api(control());
        let add = api
            .actions()
            .into_iter()
            .find(|a| a.name == "add_alarm")
            .unwrap();
        assert!(add.allowed && add.requires_confirmation);
    }

    #[test]
    fn label_validation_trims_and_refuses_unroundtrippable() {
        let mut api = demo_api(control());
        let now = 1_797_372_330;
        let id = api
            .add_alarm("  Gym  ", 18, 0, [false; 7], true, now)
            .unwrap();
        assert_eq!(api.alarms.iter().find(|a| a.id == id).unwrap().label, "Gym");
        for bad in ["", "   ", "a\nb", "a\rb", "a\tb", "a\u{7}b"] {
            let err = api
                .add_alarm(bad, 18, 0, [false; 7], true, now)
                .unwrap_err();
            assert!(err.contains("label"), "{bad:?} -> {err}");
            assert!(api.add_timer(bad, 60_000, true, now).is_err());
        }
        let long = "x".repeat(MAX_LABEL_CHARS + 1);
        assert!(api
            .add_alarm(&long, 18, 0, [false; 7], true, now)
            .unwrap_err()
            .contains("too long"));
        // Distinct reasons, all audited, nothing created.
        assert_eq!(api.alarms.len(), 2);
        assert!(api.timers.is_empty());
        assert!(api.audit().unwrap().iter().filter(|e| !e.ok).count() >= 13);
    }

    #[test]
    fn audit_trail_is_bounded_with_dropped_count() {
        let mut api = demo_api(AgentPermissions::default());
        let now = 1_797_372_330;
        for _ in 0..(MAX_AUDIT_ENTRIES + 25) {
            assert!(api.add_alarm("Gym", 18, 0, [false; 7], true, now).is_err());
        }
        assert_eq!(api.audit().unwrap().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped().unwrap(), 25);
    }

    #[test]
    fn id_exhaustion_and_host_pushed_ids_never_collide() {
        let now = 1_797_372_330;
        // Existing u64::MAX id: construction must not overflow,
        // and allocation refuses instead of wrapping.
        let mut api = AgentApi::new(
            vec![Alarm::new(u64::MAX, "Edge", 7, 0)],
            vec![],
            0,
            control(),
        );
        assert!(api
            .add_alarm("Gym", 18, 0, [false; 7], true, now)
            .unwrap_err()
            .contains("exhausted"));
        assert_eq!(api.alarms.len(), 1);
        // Host pushes an entry directly after construction,
        // taking the id the facade would have issued next.
        let mut api = demo_api(control());
        api.timers.push(CountdownTimer::new(2, "Host", 60_000));
        let id = api.add_alarm("Gym", 18, 0, [false; 7], true, now).unwrap();
        assert_eq!(id, 3);
    }

    #[test]
    fn timer_lifecycle_and_invalid_transitions() {
        let mut api = demo_api(control());
        let now = 1_797_372_330;
        let id = api.add_timer("Tea", 180_000, true, now).unwrap();
        assert_eq!(api.timers[0].state, TimerState::Idle);
        assert!(api.pause_timer(id, true, now).is_err());
        api.start_timer(id, true, now).unwrap();
        assert_eq!(api.timers[0].state, TimerState::Running);
        assert!(api.start_timer(id, true, now).is_err());
        api.pause_timer(id, true, now + 60).unwrap();
        assert_eq!(api.timers[0].remaining_ms((now + 60) * 1000), 120_000);
        api.start_timer(id, true, now + 120).unwrap();
        assert_eq!(api.timers[0].remaining_ms((now + 120) * 1000), 120_000);
        api.reset_timer(id, true, now).unwrap();
        assert_eq!(api.timers[0].state, TimerState::Idle);
        api.delete_timer(id, true, now).unwrap();
        assert!(api.timers.is_empty());
        assert!(api.delete_timer(id, true, now).is_err());
        // Gate runs before id lookup: a read-only caller cannot
        // distinguish existing from missing timer ids.
        let mut ro = demo_api(AgentPermissions::default());
        let missing = ro.start_timer(999, true, now).unwrap_err();
        assert!(missing.contains("read-only"), "{missing}");
    }

    #[test]
    fn focus_lifecycle() {
        let mut api = demo_api(control());
        let now = 1_797_372_330;
        assert!(api.pause_focus(true, now).is_err());
        api.start_focus(true, now).unwrap();
        assert_eq!(api.focus.state, TimerState::Running);
        assert!(api.start_focus(true, now).is_err());
        api.pause_focus(true, now + 300).unwrap();
        assert_eq!(api.focus.remaining_ms((now + 300) * 1000), 20 * 60_000);
        api.reset_focus(true, now).unwrap();
        assert_eq!(api.focus.state, TimerState::Idle);
        assert_eq!(api.focus.completed_in_set, 0);
    }

    #[test]
    fn snooze_bounds_disabled_and_clear() {
        let mut api = demo_api(control());
        let now = 1_797_372_330;
        api.snooze_alarm(1, 10, true, now).unwrap();
        assert_eq!(api.alarms[0].snooze_until_unix, Some(now + 600));
        assert_eq!(api.next_alarm(now).unwrap(), Some((1, now + 600)));
        api.snooze_alarm(1, 0, true, now).unwrap();
        assert_eq!(api.alarms[0].snooze_until_unix, None);
        assert!(api
            .snooze_alarm(1, MAX_SNOOZE_MINUTES + 1, true, now)
            .is_err());
        assert!(api.snooze_alarm(1, -5, true, now).is_err());
        api.set_alarm_enabled(1, false, true, now).unwrap();
        assert!(api
            .snooze_alarm(1, 10, true, now)
            .unwrap_err()
            .contains("disabled"));
        assert_eq!(api.alarms[0].snooze_until_unix, None);
    }

    #[test]
    fn update_alarm_preserves_enabled_and_snooze() {
        let mut api = demo_api(control());
        let now = 1_797_372_330;
        api.snooze_alarm(1, 10, true, now).unwrap();
        api.update_alarm(1, "Wake later", 8, 15, [true; 7], true, now)
            .unwrap();
        let a = &api.alarms[0];
        assert_eq!(
            (a.id, a.label.as_str(), a.hour, a.minute),
            (1, "Wake later", 8, 15)
        );
        assert!(a.enabled);
        assert_eq!(a.snooze_until_unix, Some(now + 600));
        assert!(api
            .update_alarm(999, "X", 8, 0, [false; 7], true, now)
            .is_err());
        assert!(api
            .update_alarm(1, "bad\nlabel", 8, 0, [false; 7], true, now)
            .is_err());
        assert_eq!(api.alarms[0].label, "Wake later");
    }

    #[test]
    fn offset_clamped_and_delete_audit_recreates_schedule() {
        let api = AgentApi::new(vec![], vec![], 100_000, control());
        assert_eq!(api.offset_min, MAX_OFFSET_MIN);
        let mut api = demo_api(control());
        let now = 1_797_372_330;
        api.delete_alarm(1, true, now).unwrap();
        let detail = &api.audit().unwrap().last().unwrap().detail;
        assert!(detail.contains("days 0111110"), "{detail}");
        assert!(detail.contains("enabled true"), "{detail}");
        assert!(detail.contains("07:30"), "{detail}");
    }
    #[test]
    fn stopwatch_focus_and_timer_depth() {
        let mut api = demo_api(control());
        let now = 1_797_372_330;
        // Stopwatch lifecycle + gate-before-lookup audit.
        assert!(api.lap_stopwatch(true, now).is_err());
        api.start_stopwatch(true, now).unwrap();
        assert!(api.start_stopwatch(true, now).is_err());
        assert_eq!(api.lap_stopwatch(true, now + 30).unwrap(), 1);
        api.pause_stopwatch(true, now + 45).unwrap();
        assert_eq!(
            api.stopwatch_state()
                .unwrap()
                .elapsed_ms((now + 999) * 1000),
            45_000
        );
        api.reset_stopwatch(true, now).unwrap();
        assert!(api.stopwatch_state().unwrap().laps.is_empty());
        // Focus skip/configure.
        api.configure_focus(50, 10, 30, 2, true, now).unwrap();
        assert_eq!(api.focus.focus_minutes, 50);
        assert!(api.configure_focus(0, 10, 30, 2, true, now).is_err());
        api.start_focus(true, now).unwrap();
        assert!(api.configure_focus(25, 5, 15, 4, true, now).is_err());
        api.skip_focus(true, now).unwrap();
        assert_eq!(api.focus.phase, crate::model::FocusPhase::ShortBreak);
        // Timer extend/cycles/next.
        let id = api.add_timer("Intervals", 60_000, true, now).unwrap();
        api.set_timer_cycles(id, 4, true, now).unwrap();
        assert!(api.set_timer_cycles(id, 0, true, now).is_err());
        api.start_timer(id, true, now).unwrap();
        assert_eq!(api.next_timer(now).unwrap(), Some((id, now + 60)));
        let remaining = api.extend_timer(id, 30_000, true, now).unwrap();
        assert_eq!(remaining, 90_000);
        assert!(api.extend_timer(999, 30_000, true, now).is_err());
        let mut ro = demo_api(AgentPermissions::default());
        assert!(ro
            .extend_timer(999, 30_000, true, now)
            .unwrap_err()
            .contains("read-only"));
        assert!(ro.start_stopwatch(true, now).is_err());
    }

    #[test]
    fn world_search_and_city_detail() {
        let api = demo_api(control());
        let now = 1_797_372_330; // 2026-12-15 17:05:30 at UTC-5
        let hits = api.search_world_cities("sao paulo", now).unwrap();
        assert!(hits.iter().any(|(name, _, _, _)| *name == "Sao Paulo"));
        let hits = api.search_world_cities("nyc", now).unwrap();
        assert_eq!(hits[0].0, "New York");
        let detail = api.city_detail("London", now).unwrap().unwrap();
        assert_eq!(detail.offset_min, 0); // GMT in December
        assert!(!detail.is_dst);
        assert_eq!(detail.local_hour, 22);
        assert!(detail.next_transition.is_some());
        assert!(detail.sunrise_min.unwrap() > 7.0 * 60.0);
        assert!(api.city_detail("Atlantis", now).unwrap().is_none());
        let ro = demo_api(AgentPermissions {
            can_read: false,
            can_control: true,
            require_confirmation: false,
        });
        assert!(ro.city_detail("London", now).is_err());
        assert!(ro.search_world_cities("london", now).is_err());
    }
    #[test]
    fn health_is_counts_only_and_read_gated() {
        let api = demo_api(AgentPermissions::default());
        let h = api.health().unwrap();
        assert_eq!(h.alarms, api.alarms.len());
        assert!(h.enabled_alarms <= h.alarms);
        assert_eq!(h.alarm_cap, MAX_ALARMS);
        assert!(h.can_read && !h.can_control);
        // No labels/location in the summary type: Debug
        // rendering must not contain a demo label.
        assert!(!format!("{h:?}").contains("Wake"));
        let denied = demo_api(AgentPermissions {
            can_read: false,
            ..Default::default()
        });
        assert!(denied.health().is_err());
        assert!(denied
            .actions()
            .iter()
            .any(|a| a.name == "health" && !a.allowed));
    }
}

#[cfg(test)]
mod leap3_tests {
    use super::*;

    const DEMO_NOW: i64 = 1_797_372_330; // Tue 2026-12-15 17:05:30 at UTC-5

    fn api() -> AgentApi {
        let mut wake = Alarm::new(1, "Wake", 7, 30);
        wake.days = [false, true, true, true, true, true, false];
        let mut backup = Alarm::new(2, "Backup", 7, 35);
        backup.days = [false, true, true, true, true, true, false];
        AgentApi::new(
            vec![wake, backup],
            vec![],
            -300,
            AgentPermissions::default(),
        )
    }

    #[test]
    fn leap3_reads() {
        let mut api = api();
        // Collisions: Wake/Backup are 5 minutes apart.
        let collisions = api.alarm_collisions(DEMO_NOW, 86_400, 600).unwrap();
        assert_eq!(collisions.len(), 1);
        assert_eq!(collisions[0].gap_secs, 300);
        // ICS export contains both alarms.
        let ics = api.alarms_ics(DEMO_NOW).unwrap();
        assert_eq!(ics.matches("BEGIN:VEVENT").count(), 2);
        // Lap insights: none until a lap exists.
        assert_eq!(api.lap_insights().unwrap(), None);
        api.stopwatch.start(0);
        api.stopwatch.lap(10_000);
        api.stopwatch.lap(19_000);
        let insights = api.lap_insights().unwrap().unwrap();
        assert_eq!(insights.median_ms, 9_500);
        assert!(insights.negative_split);
        // Focus goal: nothing done today yet.
        let goal = api.focus_goal(DEMO_NOW, 4).unwrap();
        assert_eq!(goal.remaining_sessions, 4);
        assert!(goal.eta_ms.is_some());
        // Meeting finder + conversion table + offset label.
        let overlap = api
            .meeting_overlap(&["New York", "London"], DEMO_NOW, 7, 9, 17)
            .unwrap();
        assert!(overlap.is_some());
        assert!(api
            .meeting_overlap(&["New York", "Atlantis"], DEMO_NOW, 7, 9, 17)
            .is_err());
        let table = api
            .conversion_table(&["New York", "Tokyo"], DEMO_NOW)
            .unwrap();
        assert_eq!(table.len(), 24);
        assert_eq!(
            api.offset_difference("New York", "Tokyo", DEMO_NOW)
                .unwrap()
                .as_deref(),
            Some("Tokyo is 14h ahead of New York") // December: EST (-5) vs JST (+9)
        );
        assert_eq!(
            api.offset_difference("New York", "Atlantis", DEMO_NOW)
                .unwrap(),
            None
        );
        // New reads are advertised, read-only allowed.
        for name in [
            "lap_insights",
            "alarm_collisions",
            "focus_goal",
            "alarms_ics",
            "meeting_overlap",
            "conversion_table",
            "offset_difference",
        ] {
            let action = api.actions().into_iter().find(|a| a.name == name).unwrap();
            assert!(action.allowed && !action.requires_confirmation, "{name}");
        }
    }

    #[test]
    fn leap3_reads_are_gated() {
        let denied = AgentApi::new(
            vec![],
            vec![],
            0,
            AgentPermissions {
                can_read: false,
                ..Default::default()
            },
        );
        assert!(denied.lap_insights().is_err());
        assert!(denied.alarm_collisions(DEMO_NOW, 3600, 600).is_err());
        assert!(denied.focus_goal(DEMO_NOW, 4).is_err());
        assert!(denied.alarms_ics(DEMO_NOW).is_err());
        assert!(denied
            .meeting_overlap(&["London"], DEMO_NOW, 7, 9, 17)
            .is_err());
        assert!(denied.conversion_table(&["London"], DEMO_NOW).is_err());
        assert!(denied
            .offset_difference("London", "Tokyo", DEMO_NOW)
            .is_err());
    }

    #[test]
    fn leap4_planning_reads() {
        let api = api();
        // api() offset is UTC-5; DEMO_NOW is a December
        // afternoon there, so tomorrow 7am is ahead.
        let when = api.parse_when("tomorrow 7am", DEMO_NOW).unwrap();
        assert!(when.unix > DEMO_NOW);
        assert!(api.parse_when("blah", DEMO_NOW).is_err());
        let options = api.sleep_options(when.unix, 90, 15, 6).unwrap();
        assert_eq!(options.len(), 6);
        assert!(options[5].recommended);
        let year = api.daylight_year("London", 2026).unwrap().unwrap();
        assert_eq!(year.longest_date.month, 6);
        assert!(api.daylight_year("Atlantis", 2026).unwrap().is_none());
        let dst = api.dst_year("New York", 2026).unwrap().unwrap();
        assert_eq!(dst.transitions.len(), 2);
        let segments = api
            .offset_timeline("New York", DEMO_NOW, DEMO_NOW + 200 * 86_400)
            .unwrap()
            .unwrap();
        assert!(!segments.is_empty());
        let impacts = api
            .alarm_dst_impacts("New York", 2, 30, 2026)
            .unwrap()
            .unwrap();
        assert_eq!(impacts.len(), 1); // spring gap only; the US fold hour is 01:xx
        assert!(api
            .alarm_dst_impacts("Atlantis", 2, 30, 2026)
            .unwrap()
            .is_none());
        // api() has no timers / laps.
        assert!(api.timer_timeline(DEMO_NOW, 3600).unwrap().is_empty());
        let plan = api.pace_plan(600_000, 10).unwrap().unwrap();
        assert_eq!(plan.splits.len(), 10);
        for name in [
            "parse_when",
            "sleep_options",
            "daylight_year",
            "dst_year",
            "offset_timeline",
            "alarm_dst_impacts",
            "timer_timeline",
            "pace_plan",
        ] {
            let action = api.actions().into_iter().find(|a| a.name == name).unwrap();
            assert!(action.allowed && !action.requires_confirmation, "{name}");
        }
    }

    #[test]
    fn leap4_reads_are_gated() {
        let denied = AgentApi::new(
            vec![],
            vec![],
            0,
            AgentPermissions {
                can_read: false,
                ..Default::default()
            },
        );
        assert!(denied.parse_when("tomorrow", DEMO_NOW).is_err());
        assert!(denied.sleep_options(DEMO_NOW, 90, 15, 6).is_err());
        assert!(denied.daylight_year("London", 2026).is_err());
        assert!(denied.dst_year("London", 2026).is_err());
        assert!(denied
            .offset_timeline("London", DEMO_NOW, DEMO_NOW + 86_400)
            .is_err());
        assert!(denied.alarm_dst_impacts("London", 1, 30, 2026).is_err());
        assert!(denied.timer_timeline(DEMO_NOW, 3600).is_err());
        assert!(denied.pace_plan(600_000, 10).is_err());
    }

    #[test]
    fn leap5_verbs_are_read_gated() {
        let api = api();
        // Tue 2026-12-15: New York/London standard windows overlap.
        let slots = api
            .meeting_plan(&["New York", "London"], DEMO_NOW, 3, 60)
            .unwrap();
        assert!(!slots.is_empty());
        assert!(api.meeting_plan(&["Atlantis"], DEMO_NOW, 3, 60).is_err());
        assert!(api.moon_phase(DEMO_NOW).unwrap().is_some());
        assert_eq!(api.season_events(2026).unwrap().unwrap().len(), 4);
        let today = crate::planner::CivilDate::new(2026, 12, 15).unwrap();
        let summary = api
            .adherence(
                &[DayLog {
                    date: today,
                    planned_min: 60,
                    done_min: 60,
                }],
                today,
            )
            .unwrap();
        assert_eq!(summary.current_streak, 1);
        let denied = AgentApi::new(
            vec![],
            vec![],
            -300,
            AgentPermissions {
                can_read: false,
                ..Default::default()
            },
        );
        assert!(denied.moon_phase(DEMO_NOW).is_err());
        assert!(denied.season_events(2026).is_err());
        assert!(denied.adherence(&[], today).is_err());
        assert!(denied.meeting_plan(&["London"], DEMO_NOW, 1, 60).is_err());
    }
    #[test]
    fn leap6_reads_are_read_gated() {
        let api = api();
        let feasts = api.movable_feasts(2026).unwrap().unwrap();
        assert_eq!(feasts.len(), 9);
        let pos = api
            .fiscal_position(
                crate::planner::CivilDate::new(2026, 12, 18).unwrap(),
                10,
                1,
                true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(pos.fiscal_year, 2027);
        let occ = api
            .rrule_occurrences("FREQ=DAILY;COUNT=3", DEMO_NOW, &[])
            .unwrap();
        assert_eq!(occ.len(), 3);
        assert!(api.rrule_occurrences("FREQ=HOURLY", DEMO_NOW, &[]).is_err());
        assert!(api
            .twilight_bands(
                "London",
                crate::planner::CivilDate::new(2026, 12, 21).unwrap(),
                DEMO_NOW
            )
            .unwrap()
            .is_some());
        assert_eq!(
            api.twilight_bands(
                "Atlantis",
                crate::planner::CivilDate::new(2026, 12, 21).unwrap(),
                DEMO_NOW
            )
            .unwrap(),
            None
        );
        assert_eq!(
            api.spoken_time(7, 30).unwrap().unwrap(),
            "seven thirty in the morning"
        );
        assert!(!api
            .countdown_announcements("Tea", DEMO_NOW, DEMO_NOW + 3600)
            .unwrap()
            .is_empty());
        assert_eq!(api.drift_estimate(&[]).unwrap(), None);
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in [
            "movable_feasts",
            "fiscal_position",
            "rrule_occurrences",
            "twilight_bands",
            "spoken_time",
            "countdown_announcements",
            "drift_estimate",
        ] {
            assert!(names.contains(&expected), "{expected}");
        }
        // Read-denied caller gets nothing.
        let denied = AgentApi::new(
            vec![],
            vec![],
            -300,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.movable_feasts(2026).is_err());
        assert!(denied.spoken_time(7, 30).is_err());
        assert!(denied
            .rrule_occurrences("FREQ=DAILY", DEMO_NOW, &[])
            .is_err());
    }

    #[test]
    fn leap8_reads_are_read_gated() {
        let api = api();
        let date = crate::planner::CivilDate::new(2024, 10, 3).unwrap();
        let world = api.world_calendar(date).unwrap();
        assert_eq!(world.hebrew.unwrap().year, 5785);
        let readings = api.epoch_readings(0).unwrap();
        assert_eq!(readings.filetime, Some(116_444_736_000_000_000));
        // Demo clock offset is -300; 2026-12-19T04:30Z is
        // 23:30 local, inside a 22:00-07:00 window.
        let late = crate::planner::CivilDate::new(2026, 12, 19)
            .unwrap()
            .to_days()
            * 86_400
            + 4 * 3600
            + 1800;
        let decision = api
            .quiet_check(late, 22 * 60, 7 * 60, 0x7f, true, false)
            .unwrap()
            .unwrap();
        assert!(matches!(
            decision,
            crate::leap8::QuietDecision::Deferred { .. }
        ));
        assert_eq!(
            api.quiet_check(late, 60, 60, 0x7f, true, false).unwrap(),
            None
        );
        assert_eq!(
            api.timecode(1800, "29.97df").unwrap().as_deref(),
            Some("00:01:00;02")
        );
        assert_eq!(api.timecode(1800, "bogus").unwrap(), None);
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in [
            "cron_next",
            "jetlag",
            "gmst",
            "rfc3339",
            "world_calendar",
            "epoch_readings",
            "quiet_check",
            "timecode",
        ] {
            assert!(names.contains(&expected), "{expected}");
        }
        let denied = AgentApi::new(
            vec![],
            vec![],
            -300,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.world_calendar(date).is_err());
        assert!(denied.epoch_readings(0).is_err());
        assert!(denied
            .quiet_check(late, 22 * 60, 7 * 60, 0x7f, true, false)
            .is_err());
        assert!(denied.timecode(0, "25").is_err());
    }

    #[test]
    fn leap9_reads_are_read_gated() {
        let api = api();
        let (offset, is_dst, abbrev) = api
            .posix_tz_offset("EST5EDT,M3.2.0,M11.1.0", DEMO_NOW)
            .unwrap()
            .unwrap();
        assert_eq!((offset, is_dst, abbrev.as_str()), (-5 * 3600, false, "EST"));
        assert!(api.posix_tz_offset("bogus", DEMO_NOW).is_err());
        let cal = api
            .ics_import(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:X\r\nDTSTART:20261220T140000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            )
            .unwrap();
        assert_eq!(cal.events.len(), 1);
        let plan = api
            .weighted_schedule(&[crate::leap9::WeightedInterval {
                id: 1,
                start_min: 0,
                end_min: 60,
                weight: 3,
            }])
            .unwrap();
        assert_eq!(plan.chosen_ids, vec![1]);
        let day = crate::planner::CivilDate::new(2026, 12, 18).unwrap();
        let strength = api
            .habit_strength(
                &[crate::leap9::HabitDay {
                    date: day,
                    value: 1.0,
                }],
                13.0,
            )
            .unwrap()
            .unwrap();
        assert!(strength > 0.0 && strength < 0.2);
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in [
            "posix_tz_offset",
            "ics_import",
            "weighted_schedule",
            "habit_strength",
        ] {
            assert!(names.contains(&expected), "{expected}");
        }
        let denied = AgentApi::new(
            vec![],
            vec![],
            -300,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.posix_tz_offset("EST5", DEMO_NOW).is_err());
        assert!(denied.ics_import("BEGIN:VCALENDAR").is_err());
        assert!(denied.weighted_schedule(&[]).is_err());
        assert!(denied.habit_strength(&[], 13.0).is_err());
    }

    #[test]
    fn leap10_read_verbs_are_read_gated() {
        let api = AgentApi::new(vec![], vec![], -300, AgentPermissions::default());
        // Prayer times + qibla for a catalogue city.
        let times = api
            .prayer_times("New York", "isna", DEMO_NOW)
            .unwrap()
            .unwrap();
        assert!(times.fajr_min.is_some() && times.maghrib_min.is_some());
        assert!(api
            .prayer_times("Nowhere", "isna", DEMO_NOW)
            .unwrap()
            .is_none());
        assert!(api
            .prayer_times("New York", "bogus", DEMO_NOW)
            .unwrap()
            .is_none());
        let (bearing, distance, _point) = api.qibla("New York").unwrap().unwrap();
        assert!((bearing - 58.5).abs() < 2.0 && distance > 10_000.0);
        // Abbreviation ambiguity stays explicit.
        assert_eq!(api.tz_abbrev("IST").unwrap().len(), 3);
        assert!(api.zone_history("Pacific/Apia").unwrap().is_some());
        assert!(api.zone_history("Nowhere/Special").unwrap().is_none());
        // Roster fatigue + countdown.
        let shifts = [crate::leap10::ShiftSpan {
            start_min: 9 * 60,
            end_min: 17 * 60,
            night: false,
        }];
        assert!(api.roster_fatigue(&shifts).unwrap().unwrap().is_compliant());
        let parts = api.countdown(DEMO_NOW + 90_061, DEMO_NOW).unwrap();
        assert_eq!(
            (parts.days, parts.hours, parts.minutes, parts.seconds),
            (1, 1, 1, 1)
        );
        // No laps recorded yet.
        assert!(api.lap_analytics().unwrap().is_none());
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in [
            "prayer_times",
            "qibla",
            "tz_abbrev",
            "zone_history",
            "roster_fatigue",
            "lap_analytics",
            "countdown",
        ] {
            assert!(names.contains(&expected), "{expected}");
        }
        let denied = AgentApi::new(
            vec![],
            vec![],
            -300,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.prayer_times("New York", "isna", DEMO_NOW).is_err());
        assert!(denied.qibla("New York").is_err());
        assert!(denied.tz_abbrev("EST").is_err());
        assert!(denied.zone_history("Pacific/Apia").is_err());
        assert!(denied.roster_fatigue(&shifts).is_err());
        assert!(denied.lap_analytics().is_err());
        assert!(denied.countdown(DEMO_NOW, DEMO_NOW).is_err());
    }
    #[test]
    fn leap11_read_verbs_are_read_gated() {
        let api = AgentApi::new(vec![], vec![], -300, AgentPermissions::default());
        let (side, gregorian) = api
            .historical_date(
                "Britain and its colonies",
                CivilDate::new(1752, 9, 2).unwrap(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(side, crate::leap11::CutoverSide::Julian);
        assert_eq!(gregorian, CivilDate::new(1752, 9, 13));
        assert!(api
            .historical_date("Atlantis", CivilDate::new(1752, 9, 2).unwrap())
            .unwrap()
            .is_none());
        assert_eq!(api.computus(2024).unwrap().unwrap().golden_number, 11);
        let plan = api
            .focus_protocol_plan("classic-pomodoro", 540, 720, 100)
            .unwrap()
            .unwrap();
        assert_eq!(plan.focus_min, 100);
        assert_eq!(
            api.announce_time(9, 41, "standard").unwrap().as_deref(),
            Some("nine forty-one in the morning")
        );
        assert!(api.announce_time(9, 41, "shouty").unwrap().is_none());
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in [
            "historical_date",
            "computus",
            "focus_protocol_plan",
            "announce_time",
        ] {
            assert!(names.contains(&expected), "{expected}");
        }
        let denied = AgentApi::new(
            vec![],
            vec![],
            -300,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.computus(2024).is_err());
        assert!(denied.announce_time(9, 41, "brief").is_err());
        assert!(denied
            .focus_protocol_plan("classic-pomodoro", 540, 720, 100)
            .is_err());
        assert!(denied
            .historical_date("Russia", CivilDate::new(1918, 1, 31).unwrap())
            .is_err());
    }

    #[test]
    fn leap12_read_verbs_are_read_gated() {
        let api = AgentApi::new(vec![], vec![], 0, AgentPermissions::default());
        let occurrences = api
            .rrule2_occurrences("FREQ=DAILY;BYHOUR=9,17;COUNT=3", DEMO_NOW)
            .unwrap()
            .unwrap();
        assert_eq!(occurrences.len(), 3);
        assert_eq!(
            api.describe_rrule("FREQ=MONTHLY;BYDAY=-1FR").unwrap(),
            "every month on the last Friday"
        );
        let assignment = api.assignment(&[vec![1, 9], vec![9, 1]]).unwrap().unwrap();
        assert_eq!(assignment.total_cost, 2);
        assert!(api.planet_position("Mars", DEMO_NOW).unwrap().is_some());
        assert!(api.planet_position("Vulcan", DEMO_NOW).unwrap().is_none());
        assert!(api.eclipse_outlook(DEMO_NOW).unwrap().is_some());
        let drift = api
            .meeting_drift(
                "London",
                "New York",
                CivilDate::new(2026, 3, 2).unwrap(),
                540,
                4,
            )
            .unwrap()
            .unwrap();
        assert_eq!(drift.len(), 4);
        let forecast = api
            .series_forecast(&[60.0, 62.0, 64.0, 66.0, 68.0], 3)
            .unwrap()
            .unwrap();
        assert_eq!(forecast.points.len(), 3);
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in [
            "rrule2_occurrences",
            "describe_rrule",
            "assignment",
            "planet_position",
            "eclipse_outlook",
            "meeting_drift",
            "series_forecast",
        ] {
            assert!(names.contains(&expected), "{expected}");
        }
        let denied = AgentApi::new(
            vec![],
            vec![],
            0,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied
            .rrule2_occurrences("FREQ=DAILY;COUNT=1", DEMO_NOW)
            .is_err());
        assert!(denied.describe_rrule("FREQ=DAILY").is_err());
        assert!(denied.assignment(&[vec![1]]).is_err());
        assert!(denied.planet_position("Mars", DEMO_NOW).is_err());
        assert!(denied.eclipse_outlook(DEMO_NOW).is_err());
        assert!(denied
            .meeting_drift(
                "London",
                "New York",
                CivilDate::new(2026, 3, 2).unwrap(),
                540,
                4
            )
            .is_err());
        assert!(denied.series_forecast(&[1.0; 8], 2).is_err());
    }

    #[test]
    fn leap13_read_verbs_are_read_gated() {
        let api = AgentApi::new(vec![], vec![], 0, AgentPermissions::default());
        let stars = api
            .visible_stars(51.5, 0.0, 1_767_225_600)
            .unwrap()
            .unwrap();
        assert!(stars.iter().any(|s| s.star.name == "Sirius"));
        let holidays = api.holiday_calendar("us-federal", 2026).unwrap().unwrap();
        assert_eq!(holidays.len(), 11);
        assert!(api.holiday_calendar("atlantis", 2026).unwrap().is_none());
        let sync = api
            .sync_estimate(&[
                crate::leap13::PeerInterval {
                    offset_secs: 10.0,
                    dispersion_secs: 1.0,
                },
                crate::leap13::PeerInterval {
                    offset_secs: 11.0,
                    dispersion_secs: 1.0,
                },
                crate::leap13::PeerInterval {
                    offset_secs: 20.0,
                    dispersion_secs: 1.0,
                },
            ])
            .unwrap()
            .unwrap();
        assert_eq!(sync.falsetickers, vec![2]);
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in ["visible_stars", "holiday_calendar", "sync_estimate"] {
            assert!(names.contains(&expected), "{expected}");
        }
        let denied = AgentApi::new(
            vec![],
            vec![],
            0,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.visible_stars(51.5, 0.0, DEMO_NOW).is_err());
        assert!(denied.holiday_calendar("england", 2026).is_err());
        assert!(denied.sync_estimate(&[]).is_err());
    }

    #[test]
    fn leap14_read_verbs_are_read_gated() {
        let api = AgentApi::new(vec![], vec![], 0, AgentPermissions::default());
        let info = api.leap_second_info(DEMO_NOW).unwrap().unwrap();
        assert_eq!(info.tai_minus_utc, 37);
        let week = api
            .iso_week_date(CivilDate::new(2026, 12, 18).unwrap())
            .unwrap();
        assert_eq!((week.iso_year, week.week, week.weekday), (2026, 51, 5));
        let moon = api.moon_state(DEMO_NOW).unwrap().unwrap();
        assert!((0.0..=1.0).contains(&moon.illumination));
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in ["leap_second_info", "iso_week_date", "moon_state"] {
            assert!(names.contains(&expected), "{expected}");
        }
        let denied = AgentApi::new(
            vec![],
            vec![],
            0,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.leap_second_info(DEMO_NOW).is_err());
        assert!(denied
            .iso_week_date(CivilDate::new(2026, 12, 18).unwrap())
            .is_err());
        assert!(denied.moon_state(DEMO_NOW).is_err());
    }

    #[test]
    fn leap15_read_verbs_are_read_gated() {
        let api = AgentApi::new(vec![], vec![], 0, AgentPermissions::default());
        let next = api.oncalendar_next("daily", DEMO_NOW).unwrap().unwrap();
        assert!(next > DEMO_NOW);
        assert_eq!(next % 86_400, 0);
        let bahai = api
            .bahai_date(CivilDate::new(2024, 3, 21).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!((bahai.year, bahai.month, bahai.day), (181, 1, 1));
        assert_eq!(
            api.relative_time(-300, "en").unwrap().unwrap(),
            "5 minutes ago"
        );
        assert_eq!(api.relative_time(-300, "xx").unwrap(), None);
        let (catalog, period, perigee, apogee) = api
            .tle_summary(
                "1 25544U 98067A   08264.51782528 -.00002182  00000-0 -11606-4 0  2927",
                "2 25544  51.6416 247.4627 0006703  69.9862  25.2906 15.72125391563535",
            )
            .unwrap()
            .unwrap();
        assert_eq!(catalog, 25544);
        assert!((period - 91.6).abs() < 0.2);
        assert!(perigee < apogee);
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in [
            "oncalendar_next",
            "bahai_date",
            "relative_time",
            "tle_summary",
        ] {
            assert!(names.contains(&expected), "{expected}");
        }
        let denied = AgentApi::new(
            vec![],
            vec![],
            0,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.oncalendar_next("daily", DEMO_NOW).is_err());
        assert!(denied
            .bahai_date(CivilDate::new(2024, 3, 21).unwrap())
            .is_err());
        assert!(denied.relative_time(-300, "en").is_err());
        assert!(denied.tle_summary("a", "b").is_err());
    }

    #[test]
    fn leap16_read_verbs_are_read_gated() {
        let api = AgentApi::new(vec![], vec![], 0, AgentPermissions::default());
        let next = api.quartz_next("0 0 12 * * ?", DEMO_NOW).unwrap().unwrap();
        assert!(next > DEMO_NOW);
        assert_eq!(next % 86_400, 12 * 3_600);
        assert_eq!(api.quartz_next("not cron", DEMO_NOW).unwrap(), None);
        let panchanga = api.panchanga(DEMO_NOW).unwrap().unwrap();
        assert!(panchanga.tithi_index < 30);
        assert!((1..=4).contains(&panchanga.pada));
        let (name, when) = api.next_meteor_peak(DEMO_NOW).unwrap().unwrap();
        assert!(!name.is_empty());
        assert!(when >= DEMO_NOW);
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in ["quartz_next", "panchanga", "next_meteor_peak"] {
            assert!(names.contains(&expected), "{expected}");
        }
        let denied = AgentApi::new(
            vec![],
            vec![],
            0,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.quartz_next("0 0 12 * * ?", DEMO_NOW).is_err());
        assert!(denied.panchanga(DEMO_NOW).is_err());
        assert!(denied.next_meteor_peak(DEMO_NOW).is_err());
    }

    #[test]
    fn leap17_to_23_read_verbs_are_read_gated() {
        let api = AgentApi::new(vec![], vec![], 0, AgentPermissions::default());
        // Radio frame: encode then decode through the facade.
        let frame = crate::leap17::radio_time17(
            CivilDate::new(2026, 12, 19).unwrap(),
            10,
            30,
            false,
            false,
            false,
        )
        .unwrap();
        let bits = crate::leap17::dcf77_encode17(&frame).unwrap();
        let decoded = api.radio_frame("dcf77", &bits).unwrap().unwrap();
        assert_eq!((decoded.hour, decoded.minute), (10, 30));
        assert_eq!(api.radio_frame("nope", &bits).unwrap(), None);
        assert_eq!(api.radio_frame("dcf77", &[0, 1, 2]).unwrap(), None);
        // Pendulum: ~1 m at small amplitude beats ~3600 bph.
        let (period, bph) = api.pendulum(0.994, 2.0).unwrap().unwrap();
        assert!((period - 2.0).abs() < 0.01, "{period}");
        assert!((bph - 3600.0).abs() < 20.0, "{bph}");
        assert_eq!(api.pendulum(-1.0, 2.0).unwrap(), None);
        // Opening hours: Saturday 2026-12-19 10:00 open,
        // 20:00 closed; malformed is an error.
        let sat = CivilDate::new(2026, 12, 19).unwrap();
        assert_eq!(
            api.opening_hours("Mo-Sa 09:00-17:00", sat, 600).unwrap(),
            Some(true)
        );
        assert_eq!(
            api.opening_hours("Mo-Sa 09:00-17:00", sat, 1200).unwrap(),
            Some(false)
        );
        assert!(api.opening_hours("whenever", sat, 600).is_err());
        // Relativity: beta 0.6 => gamma 1.25, proper = 0.8x.
        let (gamma, proper) = api.relativistic(0.6, 100.0).unwrap().unwrap();
        assert!((gamma - 1.25).abs() < 1e-9);
        assert!((proper - 80.0).abs() < 1e-9);
        assert_eq!(api.relativistic(1.0, 100.0).unwrap(), None);
        // Pulsar: Crab-like period/pdot gives a young age.
        let crab = api.pulsar(0.033, 4.2e-13).unwrap().unwrap();
        assert!(crab.characteristic_age_years > 0.0);
        assert!(crab.characteristic_age_years < 10_000.0);
        assert_eq!(api.pulsar(0.0, 1e-15).unwrap(), None);
        // Washout: 5 half-lives to 1/32 remaining.
        let hours = api.drug_washout(6.0, 1.0 / 32.0).unwrap().unwrap();
        assert!((hours - 30.0).abs() < 1e-6, "{hours}");
        assert_eq!(api.drug_washout(6.0, 1.5).unwrap(), None);
        // Pipe: 100 m, 0.1 m bore, 0.01 m3/s.
        let (transit, velocity) = api.pipe_transit(100.0, 0.1, 0.01).unwrap().unwrap();
        assert!((velocity - 1.2732).abs() < 1e-3, "{velocity}");
        assert!((transit - 100.0 / velocity).abs() < 1e-6);
        assert_eq!(api.pipe_transit(100.0, 0.0, 0.01).unwrap(), None);
        // ICS-TZ through the facade; unknown city is None.
        assert!(api.alarms_ics_tz("Kyiv", DEMO_NOW).unwrap().is_some());
        assert_eq!(api.alarms_ics_tz("Atlantis", DEMO_NOW).unwrap(), None);
        let names: Vec<_> = api.actions().iter().map(|a| a.name).collect();
        for expected in [
            "alarms_ics_tz",
            "radio_frame",
            "pendulum",
            "opening_hours",
            "relativistic",
            "pulsar",
            "drug_washout",
            "pipe_transit",
        ] {
            assert!(names.contains(&expected), "{expected}");
        }
        let denied = AgentApi::new(
            vec![],
            vec![],
            0,
            AgentPermissions {
                can_read: false,
                can_control: false,
                require_confirmation: true,
            },
        );
        assert!(denied.radio_frame("dcf77", &bits).is_err());
        assert!(denied.pendulum(1.0, 2.0).is_err());
        assert!(denied.opening_hours("24/7", sat, 0).is_err());
        assert!(denied.relativistic(0.5, 1.0).is_err());
        assert!(denied.pulsar(1.0, 1e-15).is_err());
        assert!(denied.drug_washout(6.0, 0.5).is_err());
        assert!(denied.pipe_transit(1.0, 0.1, 0.01).is_err());
        assert!(denied.alarms_ics_tz("Kyiv", DEMO_NOW).is_err());
    }
}
