//! Stopwatch, countdown timers, alarms and the world-clock
//! city list. All state machines take `now` as a parameter
//! (milliseconds for stopwatch/timers, Unix seconds for
//! alarms) so behaviour is deterministic under test; the GUI
//! supplies wall/monotonic time.
//!
//! Honest limits, labelled in the UI: world-clock DST uses
//! current rule families, not a full tz database (see `dst`),
//! and alarms only ring while Crabby Clock is running (there
//! is no system alarm service wired up yet).

#[cfg(test)]
use crate::time::days_from_civil;
use crate::time::{civil_from_unix, weekday_from_days};

// ---------- stopwatch ----------

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Lap {
    pub index: usize,
    pub lap_ms: i64,
    pub total_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stopwatch {
    accumulated_ms: i64,
    started_at_ms: Option<i64>,
    pub laps: Vec<Lap>,
}

impl Stopwatch {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn is_running(&self) -> bool {
        self.started_at_ms.is_some()
    }
    pub fn elapsed_ms(&self, now_ms: i64) -> i64 {
        self.accumulated_ms.saturating_add(
            self.started_at_ms
                .map(|s| now_ms.saturating_sub(s).max(0))
                .unwrap_or(0),
        )
    }
    pub fn start(&mut self, now_ms: i64) {
        if self.started_at_ms.is_none() {
            self.started_at_ms = Some(now_ms);
        }
    }
    pub fn pause(&mut self, now_ms: i64) {
        if self.started_at_ms.is_some() {
            self.accumulated_ms = self.elapsed_ms(now_ms);
            self.started_at_ms = None;
        }
    }
    pub fn reset(&mut self) {
        self.accumulated_ms = 0;
        self.started_at_ms = None;
        self.laps.clear();
    }
    /// Record a lap; only meaningful while running (or paused
    /// with elapsed time). Returns the lap.
    pub fn lap(&mut self, now_ms: i64) -> Option<Lap> {
        // The store refuses more than persist::MAX_LAPS laps;
        // recording one more would report success while
        // making the stopwatch unpersistable.
        if self.laps.len() >= crate::persist::MAX_LAPS || !self.laps_consistent() {
            // Appending to forged laps perpetuates state
            // every reader and the store refuse (proof 17).
            return None;
        }
        let total = self.elapsed_ms(now_ms);
        if total <= 0 || total > crate::persist::MAX_STOPWATCH_MS {
            // A lap past the persistable stopwatch cap
            // would mint state every reader/store refuses
            // (proof 19).
            return None;
        }
        let prev_total = self.laps.last().map(|l| l.total_ms).unwrap_or(0);
        if total <= prev_total {
            return None;
        }
        let lap = Lap {
            index: self.laps.len() + 1,
            lap_ms: total.saturating_sub(prev_total),
            total_ms: total,
        };
        self.laps.push(lap);
        Some(lap)
    }
    pub fn fastest_lap(&self) -> Option<Lap> {
        // Forged laps (hand-set pub field) must not read as
        // fact through the simple readers either (proof 16).
        if !self.laps_consistent() {
            return None;
        }
        self.laps.iter().min_by_key(|l| l.lap_ms).copied()
    }
    pub fn slowest_lap(&self) -> Option<Lap> {
        if !self.laps_consistent() {
            return None;
        }
        self.laps.iter().max_by_key(|l| l.lap_ms).copied()
    }
    /// Accumulated time before the current run segment, ms
    /// (for persistence).
    pub fn accumulated_ms(&self) -> i64 {
        self.accumulated_ms
    }
    /// Wall-clock start of the current run segment, if running
    /// (for persistence; a running stopwatch keeps counting
    /// across a restart, like a running timer).
    pub fn started_at_ms(&self) -> Option<i64> {
        self.started_at_ms
    }
    /// Rebuild from persisted state. Negative values clamp to
    /// zero; laps are taken as stored (the store parser
    /// validates their consistency).
    /// Laps as CSV (`lap,lap_ms,total_ms`) for export to a
    /// spreadsheet or notes app. Header always present, even
    /// with no laps, so the shape is stable.
    pub fn laps_csv(&self) -> String {
        let mut out = String::from("lap,lap_ms,total_ms\n");
        if !self.laps_consistent() {
            return out;
        }
        for lap in &self.laps {
            out.push_str(&format!("{},{},{}\n", lap.index, lap.lap_ms, lap.total_ms));
        }
        out
    }

    /// Laps as plain text lines (`Lap 1: 0:12.340 (total
    /// 0:12.340)`), fastest/slowest marked when there are at
    /// least two laps. Empty string when there are no laps.
    pub fn laps_text(&self) -> String {
        if !self.laps_consistent() {
            return String::new();
        }
        let fastest = self.fastest_lap().map(|l| l.index);
        let slowest = self.slowest_lap().map(|l| l.index);
        let mut lines = Vec::new();
        for lap in &self.laps {
            let mark = if self.laps.len() >= 2 && Some(lap.index) == fastest {
                " (fastest)"
            } else if self.laps.len() >= 2 && Some(lap.index) == slowest {
                " (slowest)"
            } else {
                ""
            };
            lines.push(format!(
                "Lap {}: {} (total {}){}",
                lap.index,
                crate::time::format_duration_ms(lap.lap_ms, true),
                crate::time::format_duration_ms(lap.total_ms, true),
                mark
            ));
        }
        lines.join("\n")
    }

    pub fn restore(accumulated_ms: i64, started_at_ms: Option<i64>, laps: Vec<Lap>) -> Self {
        Self {
            accumulated_ms: accumulated_ms.max(0),
            started_at_ms: started_at_ms.filter(|t| *t >= 0),
            laps,
        }
    }
    pub fn average_lap_ms(&self) -> Option<i64> {
        if self.laps.is_empty() || !self.laps_consistent() {
            None
        } else {
            Some(
                (self.laps.iter().map(|l| l.lap_ms as i128).sum::<i128>() / self.laps.len() as i128)
                    as i64,
            )
        }
    }
}

// ---------- countdown timers ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerState {
    Idle,
    Running,
    Paused,
    Finished,
}

#[derive(Clone, Debug)]
pub struct CountdownTimer {
    pub id: u64,
    pub label: String,
    pub duration_ms: i64,
    pub state: TimerState,
    /// Total cycles to run (1 = ordinary timer). Interval
    /// training / repeated reminders set this above 1; each
    /// finished cycle restarts the countdown and `poll`
    /// reports it, so the UI can ring per cycle.
    pub cycles_total: u32,
    /// Cycles already finished in the current run.
    pub cycles_done: u32,
    ends_at_ms: Option<i64>,
    remaining_when_paused_ms: i64,
}

impl CountdownTimer {
    pub fn new(id: u64, label: impl Into<String>, duration_ms: i64) -> Self {
        Self {
            id,
            label: label.into(),
            // Preserve a non-positive duration as invalid
            // (like Alarm::new preserves an invalid time):
            // clamping to 0 made start+poll fabricate a
            // finished cycle that never ran (proof 16).
            duration_ms,
            state: TimerState::Idle,
            cycles_total: 1,
            cycles_done: 0,
            ends_at_ms: None,
            remaining_when_paused_ms: duration_ms.max(0),
        }
    }
    pub fn remaining_ms(&self, now_ms: i64) -> i64 {
        match self.state {
            TimerState::Idle => self.duration_ms,
            TimerState::Running => self
                .ends_at_ms
                .map(|e| e.saturating_sub(now_ms).max(0))
                .unwrap_or(0),
            TimerState::Paused => self.remaining_when_paused_ms,
            TimerState::Finished => 0,
        }
    }
    /// 0.0 (full) .. 1.0 (done).
    pub fn progress(&self, now_ms: i64) -> f32 {
        if self.duration_ms <= 0 {
            // Invalid duration is not a finished timer.
            return 0.0;
        }
        1.0 - (self.remaining_ms(now_ms) as f32 / self.duration_ms as f32).clamp(0.0, 1.0)
    }
    pub fn start(&mut self, now_ms: i64) {
        // Starting a running timer is a no-op (like the
        // stopwatch), not a silent restart that also clears
        // cycles_done.
        if self.state == TimerState::Running {
            return;
        }
        if self.duration_ms <= 0 {
            return;
        }
        if self.state == TimerState::Finished || self.state == TimerState::Idle {
            self.cycles_done = 0;
        }
        let remaining = match self.state {
            TimerState::Paused => self.remaining_when_paused_ms,
            _ => self.duration_ms,
        };
        self.ends_at_ms = Some(now_ms.saturating_add(remaining));
        self.state = TimerState::Running;
    }
    pub fn pause(&mut self, now_ms: i64) {
        // Running with no end is forged state: pausing it
        // banked remaining=0 and start+poll then fabricated
        // a finished cycle (proof 18). A backwards `now`
        // (or a duration shrunk after start) banked
        // remaining beyond the duration (proof 19).
        if self.state == TimerState::Running
            && self.ends_at_ms.is_some()
            && self.duration_ms > 0
            && self.remaining_ms(now_ms) <= self.duration_ms
        {
            self.remaining_when_paused_ms = self.remaining_ms(now_ms);
            self.ends_at_ms = None;
            self.state = TimerState::Paused;
        }
    }
    pub fn reset(&mut self) {
        self.state = TimerState::Idle;
        self.ends_at_ms = None;
        self.remaining_when_paused_ms = self.duration_ms;
        self.cycles_done = 0;
    }

    /// Set total cycles (clamped 1..=999). Lowering it to or
    /// below the cycles already done leaves a live timer
    /// with no cycles left, which `poll` refuses rather
    /// than crediting a further cycle (proof 19).
    pub fn set_cycles_total(&mut self, cycles: u32) {
        self.cycles_total = cycles.clamp(1, 999);
    }
    /// Absolute end instant while running (for persistence).
    pub fn ends_at_ms(&self) -> Option<i64> {
        self.ends_at_ms
    }

    /// Rebuild a timer from persisted state. A running timer
    /// whose end already passed restores as Finished, so a
    /// timer that expired while the app was closed is reported
    /// honestly instead of silently restarting.
    pub fn restore(
        id: u64,
        label: impl Into<String>,
        duration_ms: i64,
        state: TimerState,
        remaining_ms: i64,
        ends_at_ms: Option<i64>,
        now_ms: i64,
    ) -> Self {
        let mut t = Self::new(id, label, duration_ms);
        if duration_ms <= 0 {
            // Invalid duration stays invalid/idle in every
            // restored state: Paused used to panic on
            // clamp(0, negative), Running fabricated a
            // finished cycle on poll (proof 17).
            return t;
        }
        match state {
            TimerState::Running => match ends_at_ms {
                Some(end) if end > now_ms => {
                    t.state = TimerState::Running;
                    // Clamp like focus restore: a far-future
                    // end must not restore remaining time
                    // beyond the duration (proof 16).
                    t.ends_at_ms = Some(end.min(now_ms.saturating_add(t.duration_ms.max(0))));
                }
                _ => t.state = TimerState::Finished,
            },
            TimerState::Paused => {
                t.state = TimerState::Paused;
                t.remaining_when_paused_ms = remaining_ms.clamp(0, t.duration_ms.max(0));
            }
            TimerState::Finished => t.state = TimerState::Finished,
            TimerState::Idle => {}
        }
        t
    }

    /// Advance; returns true on each cycle-finishing tick.
    /// With cycles remaining the countdown restarts from the
    /// previous cycle's end (no drift from a late poll, and
    /// a long sleep burns through whole cycles at once,
    /// reported as one finish with `cycles_done` advanced);
    /// on the final cycle the state becomes Finished.
    pub fn poll(&mut self, now_ms: i64) -> bool {
        // Running with no end instant is forged state (pub
        // state field), not a finished cycle (proof 16).
        // Forging duration/cycles after start must not
        // fabricate a finished cycle: a non-positive
        // duration, zero total, or no cycles left is
        // refused with no state change (proof 19). A
        // merely huge cycles_total still burns through
        // arithmetically below.
        if self.state != TimerState::Running
            || self.ends_at_ms.is_none()
            || self.duration_ms <= 0
            || self.cycles_total == 0
            || self.cycles_done >= self.cycles_total
            || self.remaining_ms(now_ms) > 0
        {
            return false;
        }
        let end = self.ends_at_ms.unwrap_or(now_ms);
        let total = self.cycles_total.max(1);
        if self.cycles_done.saturating_add(1) >= total {
            self.cycles_done = self
                .cycles_done
                .saturating_add(1)
                .min(total.max(self.cycles_done));
            if self.cycles_done < total {
                self.cycles_done = total;
            }
            self.state = TimerState::Finished;
            self.ends_at_ms = None;
            return true;
        }
        // Whole cycles burned through since `end`, computed
        // arithmetically: a hand-set cycles_total near
        // u32::MAX with a saturated end must not iterate.
        let elapsed = (now_ms as i128 - end as i128) / self.duration_ms as i128 + 1;
        let done = self.cycles_done as i128 + elapsed;
        let next_end = end as i128 + elapsed * self.duration_ms as i128;
        if done >= total as i128 || next_end > i64::MAX as i128 {
            self.cycles_done = total;
            self.state = TimerState::Finished;
            self.ends_at_ms = None;
            return true;
        }
        self.cycles_done = done as u32;
        self.ends_at_ms = Some(next_end as i64);
        true
    }
}

pub const TIMER_PRESETS: &[(&str, i64)] = &[
    ("1 min", 60_000),
    ("5 min", 300_000),
    ("10 min", 600_000),
    ("15 min", 900_000),
    ("25 min focus", 1_500_000),
    ("45 min", 2_700_000),
    ("1 hour", 3_600_000),
];

// ---------- alarms ----------

#[derive(Clone, Debug, PartialEq)]
pub struct Alarm {
    pub id: u64,
    pub label: String,
    pub hour: u32,
    pub minute: u32,
    /// Repeat days, index 0 = Sunday. All false = one-shot
    /// (next occurrence of the time, then it disables itself
    /// after ringing; the GUI handles that transition).
    pub days: [bool; 7],
    pub enabled: bool,
    /// Unix seconds; while set and in the future it overrides
    /// the schedule (snooze).
    pub snooze_until_unix: Option<i64>,
}

impl Alarm {
    /// Fields are public for persistence; a hand-built alarm
    /// with hour/minute out of range is refused by every
    /// trigger computation instead of ringing days late.
    pub fn is_valid_time(&self) -> bool {
        self.hour <= 23 && self.minute <= 59
    }
    pub fn new(id: u64, label: impl Into<String>, hour: u32, minute: u32) -> Self {
        Self {
            id,
            label: label.into(),
            // Preserve an invalid time as invalid: clamping
            // 24:60 to an enabled 23:59 fabricated an alarm
            // nobody set (proof 16). Trigger computations
            // refuse invalid times via is_valid_time.
            hour,
            minute,
            days: [false; 7],
            enabled: true,
            snooze_until_unix: None,
        }
    }
    /// A pending snooze beyond the creation cap (7 days
    /// + 1 day skew, persistable instant) is forged
    /// state: readers refuse it instead of suppressing
    /// the schedule effectively forever (proof 19).
    pub(crate) fn snooze_refused_at(&self, now_unix: i64) -> bool {
        self.snooze_until_unix.is_some_and(|u| {
            u > now_unix
                && (u > crate::persist::MAX_UNIX_SECS || u > now_unix.saturating_add(8 * 86_400))
        })
    }

    pub fn repeats(&self) -> bool {
        self.days.iter().any(|d| *d)
    }
    pub fn repeat_label(&self) -> String {
        if !self.repeats() {
            return "Once".into();
        }
        if self.days == [false, true, true, true, true, true, false] {
            return "Weekdays".into();
        }
        if self.days == [true, false, false, false, false, false, true] {
            return "Weekends".into();
        }
        if self.days.iter().all(|d| *d) {
            return "Every day".into();
        }
        crate::time::WEEKDAYS_SHORT
            .iter()
            .zip(self.days.iter())
            .filter(|(_, on)| **on)
            .map(|(name, _)| *name)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Next trigger strictly after `now_unix`, at the given
    /// fixed offset. `None` when disabled.
    pub fn next_trigger(&self, now_unix: i64, offset_min: i32) -> Option<i64> {
        if !self.enabled
            || !self.is_valid_time()
            || self.snooze_refused_at(now_unix)
            || !(crate::time::MIN_OFFSET_MIN..=crate::time::MAX_OFFSET_MIN).contains(&offset_min)
        {
            return None;
        }
        if let Some(snooze) = self.snooze_until_unix {
            if snooze > now_unix {
                return Some(snooze);
            }
        }
        let local_now = now_unix.checked_add(offset_min as i64 * 60)?;
        let today = local_now.div_euclid(86_400);
        for ahead in 0..8 {
            let day = today.checked_add(ahead)?;
            if self.repeats() && !self.days[weekday_from_days(day) as usize] {
                continue;
            }
            let trigger_local = day
                .checked_mul(86_400)?
                .checked_add(self.hour as i64 * 3600 + self.minute as i64 * 60)?;
            let trigger = trigger_local.checked_sub(offset_min as i64 * 60)?;
            if trigger > now_unix {
                return Some(trigger);
            }
            if !self.repeats() && ahead > 0 {
                // One-shot already covered today+tomorrow.
                return Some(trigger);
            }
        }
        None
    }

    /// Whether the alarm should ring in (from, to]: its trigger
    /// fell inside the window. Used by the GUI tick so a ring
    /// is never missed between frames.
    pub fn triggered_between(&self, from_unix: i64, to_unix: i64, offset_min: i32) -> bool {
        if !self.enabled
            || !self.is_valid_time()
            || self.snooze_refused_at(from_unix)
            || to_unix <= from_unix
            || !(crate::time::MIN_OFFSET_MIN..=crate::time::MAX_OFFSET_MIN).contains(&offset_min)
        {
            return false;
        }
        if let Some(snooze) = self.snooze_until_unix {
            if snooze > from_unix {
                // A pending snooze overrides the schedule:
                // only the snooze instant itself can trigger.
                return snooze <= to_unix;
            }
        }
        // Walk candidate days covering the window.
        let Some(local_from) = from_unix.checked_add(offset_min as i64 * 60) else {
            return false;
        };
        let first_day = local_from.div_euclid(86_400).saturating_sub(1);
        // Cover the whole window (missed-alarm checks span the
        // time the app was closed), capped at a month.
        let span_days = (to_unix as i128 - from_unix as i128) / 86_400;
        let days = (span_days + 3).clamp(4, 34) as i64;
        for ahead in 0..days {
            let Some(day) = first_day.checked_add(ahead) else {
                return false;
            };
            if self.repeats() && !self.days[weekday_from_days(day) as usize] {
                continue;
            }
            let Some(trigger) = day
                .checked_mul(86_400)
                .and_then(|t| t.checked_add(self.hour as i64 * 3600 + self.minute as i64 * 60))
                .and_then(|t| t.checked_sub(offset_min as i64 * 60))
            else {
                return false;
            };
            if trigger > from_unix && trigger <= to_unix {
                return true;
            }
        }
        false
    }

    pub fn snooze(&mut self, now_unix: i64, minutes: i64) {
        // Zero/negative minutes are not a one-minute
        // snooze, and a disabled/invalid alarm cannot be
        // snoozed into ringing (proof 17).
        // Over the 7-day cap is refused, not clamped to a
        // week nobody asked for; an instant outside the
        // persistable range is refused too (proof 18).
        if minutes <= 0 || minutes > 10_080 || !self.enabled || !self.is_valid_time() {
            return;
        }
        let until = now_unix.saturating_add(minutes * 60);
        if (1..=crate::persist::MAX_UNIX_SECS).contains(&until) {
            self.snooze_until_unix = Some(until);
        }
    }

    /// Acknowledge a ring: clears snooze; one-shot alarms
    /// disable themselves.
    pub fn acknowledge(&mut self) {
        self.snooze_until_unix = None;
        if !self.repeats() {
            self.enabled = false;
        }
    }

    /// `07:30` 24-hour label.
    pub fn time_label(&self) -> String {
        if self.is_valid_time() {
            format!("{:02}:{:02}", self.hour, self.minute)
        } else {
            "--:--".into()
        }
    }
}

/// Alarms that fired while the app was closed: enabled alarms
/// whose trigger fell in `(last_seen, now]`. The window is
/// capped at 24 hours so returning after a holiday reports
/// yesterday's misses, not a week of daily repeats. Each
/// alarm appears at most once.
pub fn missed_alarms<'a>(
    alarms: &'a [Alarm],
    last_seen_unix: i64,
    now_unix: i64,
    offset_min: i32,
) -> Vec<&'a Alarm> {
    if last_seen_unix <= 0 || now_unix <= last_seen_unix {
        return Vec::new();
    }
    let from = last_seen_unix.max(now_unix.saturating_sub(86_400));
    alarms
        .iter()
        .filter(|a| a.triggered_between(from, now_unix, offset_min))
        .collect()
}

// ---------- world clock ----------

/// One world-clock city. Coordinates are approximate city
/// centres (degrees, north/east positive) used only for the
/// sunrise/sunset estimate; `aliases` are extra search terms
/// (common abbreviations and native spellings).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WorldCity {
    pub name: &'static str,
    pub country: &'static str,
    /// Fixed standard-time offset, minutes east of UTC.
    /// Daylight saving is applied by `dst::effective_offset`.
    pub offset_min: i32,
    pub lat_deg: f64,
    pub lon_deg: f64,
    pub aliases: &'static str,
}

/// Curated world-clock catalogue, west to east by standard
/// offset. DST families live in `dst::rule_for_city`; cities
/// in no-DST jurisdictions (Phoenix, Regina, Brisbane, ...)
/// deliberately map to `DstRule::None` even when their
/// neighbours observe DST.
pub const WORLD_CITIES: &[WorldCity] = &[
    WorldCity {
        name: "Pago Pago",
        country: "American Samoa",
        offset_min: -660,
        lat_deg: -14.28,
        lon_deg: -170.7,
        aliases: "",
    },
    WorldCity {
        name: "Honolulu",
        country: "USA",
        offset_min: -600,
        lat_deg: 21.31,
        lon_deg: -157.86,
        aliases: "hawaii",
    },
    WorldCity {
        name: "Anchorage",
        country: "USA",
        offset_min: -540,
        lat_deg: 61.22,
        lon_deg: -149.9,
        aliases: "alaska",
    },
    WorldCity {
        name: "Los Angeles",
        country: "USA",
        offset_min: -480,
        lat_deg: 34.05,
        lon_deg: -118.24,
        aliases: "la california",
    },
    WorldCity {
        name: "Vancouver",
        country: "Canada",
        offset_min: -480,
        lat_deg: 49.28,
        lon_deg: -123.12,
        aliases: "bc british columbia",
    },
    WorldCity {
        name: "Denver",
        country: "USA",
        offset_min: -420,
        lat_deg: 39.74,
        lon_deg: -104.99,
        aliases: "colorado",
    },
    WorldCity {
        name: "Edmonton",
        country: "Canada",
        offset_min: -420,
        lat_deg: 53.55,
        lon_deg: -113.49,
        aliases: "alberta",
    },
    WorldCity {
        name: "Phoenix",
        country: "USA",
        offset_min: -420,
        lat_deg: 33.45,
        lon_deg: -112.07,
        aliases: "arizona",
    },
    WorldCity {
        name: "Chicago",
        country: "USA",
        offset_min: -360,
        lat_deg: 41.88,
        lon_deg: -87.63,
        aliases: "illinois",
    },
    WorldCity {
        name: "Guatemala City",
        country: "Guatemala",
        offset_min: -360,
        lat_deg: 14.63,
        lon_deg: -90.55,
        aliases: "",
    },
    WorldCity {
        name: "Mexico City",
        country: "Mexico",
        offset_min: -360,
        lat_deg: 19.43,
        lon_deg: -99.13,
        aliases: "cdmx",
    },
    WorldCity {
        name: "Regina",
        country: "Canada",
        offset_min: -360,
        lat_deg: 50.45,
        lon_deg: -104.62,
        aliases: "saskatchewan",
    },
    WorldCity {
        name: "Winnipeg",
        country: "Canada",
        offset_min: -360,
        lat_deg: 49.9,
        lon_deg: -97.14,
        aliases: "manitoba",
    },
    WorldCity {
        name: "Bogota",
        country: "Colombia",
        offset_min: -300,
        lat_deg: 4.71,
        lon_deg: -74.07,
        aliases: "bogotá",
    },
    WorldCity {
        name: "Havana",
        country: "Cuba",
        offset_min: -300,
        lat_deg: 23.11,
        lon_deg: -82.37,
        aliases: "",
    },
    WorldCity {
        name: "Lima",
        country: "Peru",
        offset_min: -300,
        lat_deg: -12.05,
        lon_deg: -77.04,
        aliases: "",
    },
    WorldCity {
        name: "New York",
        country: "USA",
        offset_min: -300,
        lat_deg: 40.71,
        lon_deg: -74.01,
        aliases: "nyc",
    },
    WorldCity {
        name: "Toronto",
        country: "Canada",
        offset_min: -300,
        lat_deg: 43.65,
        lon_deg: -79.38,
        aliases: "ontario",
    },
    WorldCity {
        name: "Caracas",
        country: "Venezuela",
        offset_min: -240,
        lat_deg: 10.48,
        lon_deg: -66.9,
        aliases: "",
    },
    WorldCity {
        name: "Halifax",
        country: "Canada",
        offset_min: -240,
        lat_deg: 44.65,
        lon_deg: -63.57,
        aliases: "nova scotia",
    },
    WorldCity {
        name: "La Paz",
        country: "Bolivia",
        offset_min: -240,
        lat_deg: -16.49,
        lon_deg: -68.12,
        aliases: "",
    },
    WorldCity {
        name: "Santiago",
        country: "Chile",
        offset_min: -240,
        lat_deg: -33.45,
        lon_deg: -70.67,
        aliases: "",
    },
    WorldCity {
        name: "Asuncion",
        country: "Paraguay",
        offset_min: -240,
        lat_deg: -25.26,
        lon_deg: -57.58,
        aliases: "asunción",
    },
    WorldCity {
        name: "St. John's",
        country: "Canada",
        offset_min: -210,
        lat_deg: 47.56,
        lon_deg: -52.71,
        aliases: "newfoundland",
    },
    WorldCity {
        name: "Buenos Aires",
        country: "Argentina",
        offset_min: -180,
        lat_deg: -34.6,
        lon_deg: -58.38,
        aliases: "",
    },
    WorldCity {
        name: "Montevideo",
        country: "Uruguay",
        offset_min: -180,
        lat_deg: -34.9,
        lon_deg: -56.16,
        aliases: "",
    },
    WorldCity {
        name: "Sao Paulo",
        country: "Brazil",
        offset_min: -180,
        lat_deg: -23.55,
        lon_deg: -46.63,
        aliases: "são paulo",
    },
    WorldCity {
        name: "Nuuk",
        country: "Greenland",
        offset_min: -120,
        lat_deg: 64.18,
        lon_deg: -51.72,
        aliases: "godthab",
    },
    WorldCity {
        name: "Azores",
        country: "Portugal",
        offset_min: -60,
        lat_deg: 37.74,
        lon_deg: -25.67,
        aliases: "ponta delgada",
    },
    WorldCity {
        name: "Accra",
        country: "Ghana",
        offset_min: 0,
        lat_deg: 5.6,
        lon_deg: -0.19,
        aliases: "",
    },
    WorldCity {
        name: "Dublin",
        country: "Ireland",
        offset_min: 0,
        lat_deg: 53.35,
        lon_deg: -6.26,
        aliases: "",
    },
    WorldCity {
        name: "Lisbon",
        country: "Portugal",
        offset_min: 0,
        lat_deg: 38.72,
        lon_deg: -9.14,
        aliases: "lisboa",
    },
    WorldCity {
        name: "London",
        country: "United Kingdom",
        offset_min: 0,
        lat_deg: 51.51,
        lon_deg: -0.13,
        aliases: "uk england",
    },
    WorldCity {
        name: "Reykjavik",
        country: "Iceland",
        offset_min: 0,
        lat_deg: 64.15,
        lon_deg: -21.94,
        aliases: "reykjavík",
    },
    WorldCity {
        name: "Amsterdam",
        country: "Netherlands",
        offset_min: 60,
        lat_deg: 52.37,
        lon_deg: 4.9,
        aliases: "holland",
    },
    WorldCity {
        name: "Berlin",
        country: "Germany",
        offset_min: 60,
        lat_deg: 52.52,
        lon_deg: 13.4,
        aliases: "",
    },
    WorldCity {
        name: "Lagos",
        country: "Nigeria",
        offset_min: 60,
        lat_deg: 6.52,
        lon_deg: 3.37,
        aliases: "",
    },
    WorldCity {
        name: "Madrid",
        country: "Spain",
        offset_min: 60,
        lat_deg: 40.42,
        lon_deg: -3.7,
        aliases: "",
    },
    WorldCity {
        name: "Paris",
        country: "France",
        offset_min: 60,
        lat_deg: 48.86,
        lon_deg: 2.35,
        aliases: "",
    },
    WorldCity {
        name: "Rome",
        country: "Italy",
        offset_min: 60,
        lat_deg: 41.9,
        lon_deg: 12.5,
        aliases: "roma",
    },
    WorldCity {
        name: "Stockholm",
        country: "Sweden",
        offset_min: 60,
        lat_deg: 59.33,
        lon_deg: 18.07,
        aliases: "",
    },
    WorldCity {
        name: "Warsaw",
        country: "Poland",
        offset_min: 60,
        lat_deg: 52.23,
        lon_deg: 21.01,
        aliases: "warszawa",
    },
    WorldCity {
        name: "Athens",
        country: "Greece",
        offset_min: 120,
        lat_deg: 37.98,
        lon_deg: 23.73,
        aliases: "",
    },
    WorldCity {
        name: "Cairo",
        country: "Egypt",
        offset_min: 120,
        lat_deg: 30.04,
        lon_deg: 31.24,
        aliases: "",
    },
    WorldCity {
        name: "Helsinki",
        country: "Finland",
        offset_min: 120,
        lat_deg: 60.17,
        lon_deg: 24.94,
        aliases: "",
    },
    WorldCity {
        name: "Kyiv",
        country: "Ukraine",
        offset_min: 120,
        lat_deg: 50.45,
        lon_deg: 30.52,
        aliases: "kiev",
    },
    WorldCity {
        name: "Jerusalem",
        country: "Israel",
        offset_min: 120,
        lat_deg: 31.77,
        lon_deg: 35.21,
        aliases: "",
    },
    WorldCity {
        name: "Johannesburg",
        country: "South Africa",
        offset_min: 120,
        lat_deg: -26.2,
        lon_deg: 28.05,
        aliases: "joburg",
    },
    WorldCity {
        name: "Baghdad",
        country: "Iraq",
        offset_min: 180,
        lat_deg: 33.31,
        lon_deg: 44.36,
        aliases: "",
    },
    WorldCity {
        name: "Istanbul",
        country: "Turkey",
        offset_min: 180,
        lat_deg: 41.01,
        lon_deg: 28.98,
        aliases: "türkiye",
    },
    WorldCity {
        name: "Moscow",
        country: "Russia",
        offset_min: 180,
        lat_deg: 55.76,
        lon_deg: 37.62,
        aliases: "",
    },
    WorldCity {
        name: "Nairobi",
        country: "Kenya",
        offset_min: 180,
        lat_deg: -1.29,
        lon_deg: 36.82,
        aliases: "",
    },
    WorldCity {
        name: "Riyadh",
        country: "Saudi Arabia",
        offset_min: 180,
        lat_deg: 24.71,
        lon_deg: 46.68,
        aliases: "",
    },
    WorldCity {
        name: "Tehran",
        country: "Iran",
        offset_min: 210,
        lat_deg: 35.69,
        lon_deg: 51.42,
        aliases: "",
    },
    WorldCity {
        name: "Baku",
        country: "Azerbaijan",
        offset_min: 240,
        lat_deg: 40.41,
        lon_deg: 49.87,
        aliases: "",
    },
    WorldCity {
        name: "Dubai",
        country: "UAE",
        offset_min: 240,
        lat_deg: 25.2,
        lon_deg: 55.27,
        aliases: "emirates",
    },
    WorldCity {
        name: "Kabul",
        country: "Afghanistan",
        offset_min: 270,
        lat_deg: 34.53,
        lon_deg: 69.17,
        aliases: "",
    },
    WorldCity {
        name: "Almaty",
        country: "Kazakhstan",
        offset_min: 300,
        lat_deg: 43.24,
        lon_deg: 76.89,
        aliases: "",
    },
    WorldCity {
        name: "Karachi",
        country: "Pakistan",
        offset_min: 300,
        lat_deg: 24.86,
        lon_deg: 67.0,
        aliases: "",
    },
    WorldCity {
        name: "Tashkent",
        country: "Uzbekistan",
        offset_min: 300,
        lat_deg: 41.31,
        lon_deg: 69.24,
        aliases: "",
    },
    WorldCity {
        name: "Colombo",
        country: "Sri Lanka",
        offset_min: 330,
        lat_deg: 6.93,
        lon_deg: 79.86,
        aliases: "",
    },
    WorldCity {
        name: "Mumbai",
        country: "India",
        offset_min: 330,
        lat_deg: 19.08,
        lon_deg: 72.88,
        aliases: "bombay",
    },
    WorldCity {
        name: "Kathmandu",
        country: "Nepal",
        offset_min: 345,
        lat_deg: 27.71,
        lon_deg: 85.32,
        aliases: "",
    },
    WorldCity {
        name: "Dhaka",
        country: "Bangladesh",
        offset_min: 360,
        lat_deg: 23.81,
        lon_deg: 90.41,
        aliases: "",
    },
    WorldCity {
        name: "Yangon",
        country: "Myanmar",
        offset_min: 390,
        lat_deg: 16.84,
        lon_deg: 96.17,
        aliases: "rangoon burma",
    },
    WorldCity {
        name: "Bangkok",
        country: "Thailand",
        offset_min: 420,
        lat_deg: 13.76,
        lon_deg: 100.5,
        aliases: "",
    },
    WorldCity {
        name: "Hanoi",
        country: "Vietnam",
        offset_min: 420,
        lat_deg: 21.03,
        lon_deg: 105.85,
        aliases: "",
    },
    WorldCity {
        name: "Jakarta",
        country: "Indonesia",
        offset_min: 420,
        lat_deg: -6.21,
        lon_deg: 106.85,
        aliases: "",
    },
    WorldCity {
        name: "Hong Kong",
        country: "China",
        offset_min: 480,
        lat_deg: 22.32,
        lon_deg: 114.17,
        aliases: "hk",
    },
    WorldCity {
        name: "Kuala Lumpur",
        country: "Malaysia",
        offset_min: 480,
        lat_deg: 3.14,
        lon_deg: 101.69,
        aliases: "kl",
    },
    WorldCity {
        name: "Manila",
        country: "Philippines",
        offset_min: 480,
        lat_deg: 14.6,
        lon_deg: 120.98,
        aliases: "",
    },
    WorldCity {
        name: "Perth",
        country: "Australia",
        offset_min: 480,
        lat_deg: -31.95,
        lon_deg: 115.86,
        aliases: "",
    },
    WorldCity {
        name: "Shanghai",
        country: "China",
        offset_min: 480,
        lat_deg: 31.23,
        lon_deg: 121.47,
        aliases: "",
    },
    WorldCity {
        name: "Singapore",
        country: "Singapore",
        offset_min: 480,
        lat_deg: 1.35,
        lon_deg: 103.82,
        aliases: "",
    },
    WorldCity {
        name: "Taipei",
        country: "Taiwan",
        offset_min: 480,
        lat_deg: 25.03,
        lon_deg: 121.57,
        aliases: "",
    },
    WorldCity {
        name: "Seoul",
        country: "South Korea",
        offset_min: 540,
        lat_deg: 37.57,
        lon_deg: 126.98,
        aliases: "korea",
    },
    WorldCity {
        name: "Tokyo",
        country: "Japan",
        offset_min: 540,
        lat_deg: 35.68,
        lon_deg: 139.69,
        aliases: "",
    },
    WorldCity {
        name: "Adelaide",
        country: "Australia",
        offset_min: 570,
        lat_deg: -34.93,
        lon_deg: 138.6,
        aliases: "",
    },
    WorldCity {
        name: "Brisbane",
        country: "Australia",
        offset_min: 600,
        lat_deg: -27.47,
        lon_deg: 153.03,
        aliases: "",
    },
    WorldCity {
        name: "Hobart",
        country: "Australia",
        offset_min: 600,
        lat_deg: -42.88,
        lon_deg: 147.33,
        aliases: "tasmania",
    },
    WorldCity {
        name: "Port Moresby",
        country: "Papua New Guinea",
        offset_min: 600,
        lat_deg: -9.48,
        lon_deg: 147.15,
        aliases: "png",
    },
    WorldCity {
        name: "Sydney",
        country: "Australia",
        offset_min: 600,
        lat_deg: -33.87,
        lon_deg: 151.21,
        aliases: "",
    },
    WorldCity {
        name: "Noumea",
        country: "New Caledonia",
        offset_min: 660,
        lat_deg: -22.27,
        lon_deg: 166.45,
        aliases: "nouméa",
    },
    WorldCity {
        name: "Auckland",
        country: "New Zealand",
        offset_min: 720,
        lat_deg: -36.85,
        lon_deg: 174.76,
        aliases: "nz",
    },
    WorldCity {
        name: "Suva",
        country: "Fiji",
        offset_min: 720,
        lat_deg: -18.12,
        lon_deg: 178.45,
        aliases: "",
    },
    WorldCity {
        name: "Wellington",
        country: "New Zealand",
        offset_min: 720,
        lat_deg: -41.29,
        lon_deg: 174.78,
        aliases: "nz",
    },
    WorldCity {
        name: "Apia",
        country: "Samoa",
        offset_min: 780,
        lat_deg: -13.85,
        lon_deg: -171.75,
        aliases: "",
    },
    WorldCity {
        name: "Kiritimati",
        country: "Kiribati",
        offset_min: 840,
        lat_deg: 1.87,
        lon_deg: -157.4,
        aliases: "christmas island",
    },
];

/// Day/night bucket for a local hour, for the world list icon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DayPart {
    Night,
    Morning,
    Afternoon,
    Evening,
}

pub fn day_part(hour: u32) -> DayPart {
    match hour {
        5..=11 => DayPart::Morning,
        12..=16 => DayPart::Afternoon,
        17..=21 => DayPart::Evening,
        _ => DayPart::Night,
    }
}

/// Relative day label vs the viewer's local date: `Today`,
/// `Tomorrow`, `Yesterday`, or the weekday name.
pub fn relative_day_label(now_unix: i64, viewer_offset_min: i32, city_offset_min: i32) -> String {
    if !(-720..=840).contains(&viewer_offset_min) || !(-720..=840).contains(&city_offset_min) {
        return "Invalid offset".into();
    }
    // Day counts in i128: `civil_from_unix` saturates the
    // offset shift at the i64 extremes, which collapsed a
    // 26-hour offset difference at `i64::MAX`/`i64::MIN`
    // into the same local date ("Today") instead of
    // Tomorrow/Yesterday.
    let viewer_days = (now_unix as i128 + viewer_offset_min as i128 * 60).div_euclid(86_400);
    let city_days = (now_unix as i128 + city_offset_min as i128 * 60).div_euclid(86_400);
    match city_days - viewer_days {
        0 => "Today".into(),
        1 => "Tomorrow".into(),
        -1 => "Yesterday".into(),
        _ => {
            // 1970-01-01 was a Thursday (4), as in
            // `weekday_from_days`, reduced in i128 first.
            let weekday = ((city_days.rem_euclid(7) + 4) % 7) as usize;
            crate::time::WEEKDAYS_SHORT[weekday].into()
        }
    }
}

// ---------- deeper timer / stopwatch / alarm helpers ----------

impl Stopwatch {
    /// Lap-time spread: (fastest, slowest, mean, stdev) in ms.
    /// None with no laps; stdev is population.
    pub fn lap_stats(&self) -> Option<(i64, i64, i64, i64)> {
        if self.laps.is_empty() || !self.laps_consistent() {
            return None;
        }
        let times: Vec<f64> = self.laps.iter().map(|l| l.lap_ms as f64).collect();
        let mean = times.iter().sum::<f64>() / times.len() as f64;
        let var = times.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / times.len() as f64;
        Some((
            self.fastest_lap()?.lap_ms,
            self.slowest_lap()?.lap_ms,
            mean.round() as i64,
            var.sqrt().round() as i64,
        ))
    }
    /// How far each lap was from the fastest, ms (0 = fastest).
    pub fn lap_deltas_ms(&self) -> Vec<i64> {
        match self.fastest_lap() {
            Some(f) => self
                .laps
                .iter()
                .map(|l| l.lap_ms.saturating_sub(f.lap_ms))
                .collect(),
            None => Vec::new(),
        }
    }
    /// Whether the recorded laps form the exact progression
    /// `lap` produces: sequential indices, positive lap
    /// times, each total the previous total plus this lap.
    /// Projections build on the banked total, so a forged
    /// progression must not project from invented time
    /// (the pace plan already requires this).
    pub(crate) fn laps_consistent(&self) -> bool {
        // Cap first, O(1): over-cap forged laps read as
        // fact through every reader, and scanning/sorting/
        // materialising them was unbounded work before any
        // refusal (proof 19).
        if self.laps.len() > crate::persist::MAX_LAPS {
            return false;
        }
        let mut prev_total = 0i64;
        for (i, lap) in self.laps.iter().enumerate() {
            if lap.index != i + 1
                || lap.lap_ms <= 0
                || lap.total_ms > crate::persist::MAX_STOPWATCH_MS
                || prev_total.checked_add(lap.lap_ms) != Some(lap.total_ms)
            {
                return false;
            }
            prev_total = lap.total_ms;
        }
        true
    }

    /// Projected total for `target_laps` at the current average
    /// pace. None before the first lap.
    pub fn projected_total_ms(&self, target_laps: usize) -> Option<i64> {
        if !self.laps_consistent() {
            return None;
        }
        // An absurd lap count must not saturate into a
        // plausible projection; overflow is None.
        let avg = self.average_lap_ms()?;
        if avg < 0 {
            return None;
        }
        avg.checked_mul(i64::try_from(target_laps).ok()?)
    }
}

impl CountdownTimer {
    /// Add time to a running or paused timer ("+1 min" button).
    /// Idle timers grow their duration; finished timers are
    /// left alone. Returns the new remaining ms.
    pub fn extend(&mut self, now_ms: i64, extra_ms: i64) -> i64 {
        // Forged state stays unchanged: extending a
        // running-with-no-end timer grew a duration poll
        // could never fire, and extending a negative
        // duration resurrected an invalid timer (proof 19).
        if self.duration_ms <= 0 || (self.state == TimerState::Running && self.ends_at_ms.is_none())
        {
            return self.remaining_ms(now_ms);
        }
        let extra = extra_ms.max(0);
        // An extend past the persistable duration cap would
        // report success while making the timer unsavable;
        // leave it unchanged instead (proof 16).
        if self.state != TimerState::Finished
            && self.duration_ms.saturating_add(extra) > crate::persist::MAX_TIMER_DURATION_MS
        {
            return self.remaining_ms(now_ms);
        }
        match self.state {
            TimerState::Running => {
                if let Some(end) = self.ends_at_ms {
                    self.ends_at_ms = Some(end.saturating_add(extra));
                }
                self.duration_ms = self.duration_ms.saturating_add(extra);
            }
            TimerState::Paused => {
                self.remaining_when_paused_ms = self.remaining_when_paused_ms.saturating_add(extra);
                self.duration_ms = self.duration_ms.saturating_add(extra);
            }
            TimerState::Idle => {
                self.duration_ms = self.duration_ms.saturating_add(extra);
                self.remaining_when_paused_ms = self.duration_ms;
            }
            TimerState::Finished => {}
        }
        self.remaining_ms(now_ms)
    }
    /// Fraction remaining 0..1 (inverse of progress), for rings
    /// that drain instead of fill.
    pub fn remaining_fraction(&self, now_ms: i64) -> f32 {
        1.0 - self.progress(now_ms)
    }
}

/// Parse a typed duration: `90`, `90s`, `5m`, `1h30m`, `1:30`
/// (m:ss), `1:02:03` (h:mm:ss), `2 min 30 sec`. Returns ms.
/// Rejects empty, negative, unknown units and overflow beyond
/// 7 days, naming the problem instead of guessing.
pub fn parse_duration(text: &str) -> Result<i64, String> {
    // Bound hostile input before allocating a lowercased copy
    // or echoing it back in an error (the sibling
    // `planner::parse_time_expression` already caps at 200
    // chars; this parser previously accepted unbounded text).
    if text.chars().count() > 200 || text.chars().any(|c| c.is_control()) {
        return Err("duration too long or contains control characters".into());
    }
    let t = text.trim().to_ascii_lowercase();
    if t.is_empty() {
        return Err("enter a duration like 5m or 1:30".into());
    }
    let total_ms: i64 = if t.contains(':') {
        let parts: Vec<&str> = t.split(':').collect();
        if parts.len() > 3 {
            return Err("use h:mm:ss at most".into());
        }
        let mut secs: i64 = 0;
        for (i, part) in parts.iter().enumerate() {
            // Canonical colon form: unsigned digits only, no
            // inner spaces/signs, and minute/second fields
            // exactly two digits (`1:2`, `+1:30`, `1 :30`
            // are not silently normalised).
            if part.is_empty()
                || !part.bytes().all(|b| b.is_ascii_digit())
                || (i > 0 && part.len() != 2)
                || (i == 0 && part.len() > 6)
            {
                return Err(format!("{part:?} is not a number"));
            }
            let v: i64 = part
                .parse()
                .map_err(|_| format!("{part:?} is not a number"))?;
            if v < 0 || (i > 0 && v >= 60) {
                return Err("minutes/seconds must be under 60".into());
            }
            secs = secs
                .checked_mul(60)
                .and_then(|s| s.checked_add(v))
                .ok_or_else(|| "duration is over 7 days".to_string())?;
            if secs > 7 * 86_400 {
                return Err("duration is over 7 days".into());
            }
        }
        secs * 1000
    } else {
        // Sequence of <number><unit> groups; bare number = seconds.
        let mut rest = t.as_str();
        let mut total: i64 = 0;
        let mut any = false;
        let mut seen_units: Vec<&'static str> = Vec::new();
        while !rest.trim().is_empty() {
            rest = rest.trim_start();
            let num_len = rest
                .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .unwrap_or(rest.len());
            if num_len == 0 {
                return Err(format!("expected a number in {text:?}"));
            }
            let value: f64 = rest[..num_len]
                .parse()
                .map_err(|_| format!("{:?} is not a number", &rest[..num_len]))?;
            rest = rest[num_len..].trim_start();
            let unit_len = rest
                .find(|c: char| !c.is_ascii_alphabetic())
                .unwrap_or(rest.len());
            let unit = &rest[..unit_len];
            let (unit_class, factor_ms): (&'static str, f64) = match unit {
                "" | "s" | "sec" | "secs" | "second" | "seconds" => ("s", 1000.0),
                "m" | "min" | "mins" | "minute" | "minutes" => ("m", 60_000.0),
                "h" | "hr" | "hrs" | "hour" | "hours" => ("h", 3_600_000.0),
                "d" | "day" | "days" => ("d", 86_400_000.0),
                other => return Err(format!("unknown unit {other:?}; use s, m or h")),
            };
            if seen_units.contains(&unit_class) {
                return Err(format!("duplicate unit {unit:?} in duration"));
            }
            seen_units.push(unit_class);
            if value < 0.0 {
                return Err("duration cannot be negative".into());
            }
            let raw_contribution = value * factor_ms;
            let contribution = raw_contribution.round();
            // A sub-millisecond remainder must not be dropped
            // or rounded into a different duration.
            if (raw_contribution - contribution).abs() > 1e-6 {
                return Err("duration is finer than one millisecond".into());
            }
            if !contribution.is_finite() || contribution > (7 * 86_400_000) as f64 {
                return Err("duration is over 7 days".into());
            }
            total = total
                .checked_add(contribution as i64)
                .ok_or_else(|| "duration is over 7 days".to_string())?;
            any = true;
            rest = &rest[unit_len..];
        }
        if !any {
            return Err("enter a duration like 5m or 1:30".into());
        }
        total
    };
    if total_ms <= 0 {
        return Err("duration must be more than zero".into());
    }
    if total_ms > 7 * 86_400_000 {
        return Err("duration is over 7 days".into());
    }
    Ok(total_ms)
}

impl Alarm {
    /// Next trigger in a DST-observing city: the wall time is
    /// resolved against the offset actually in force on each
    /// candidate day, so a 07:30 alarm stays 07:30 local across
    /// a transition (the fixed-offset `next_trigger` cannot).
    /// A wall time inside the spring-forward gap fires at the
    /// first valid instant after it; an ambiguous fall-back
    /// time fires at its first occurrence.
    pub fn next_trigger_in_city(&self, now_unix: i64, city: &WorldCity) -> Option<i64> {
        if !self.enabled || !self.is_valid_time() || self.snooze_refused_at(now_unix) {
            return None;
        }
        if let Some(snooze) = self.snooze_until_unix {
            if snooze > now_unix {
                return Some(snooze);
            }
        }
        // Pre-coverage the unchecked offset is standard
        // time presented as fact (proof 17).
        let (offset, _) = crate::dst::effective_offset_checked(city, now_unix)?;
        let today = now_unix
            .saturating_add(offset as i64 * 60)
            .div_euclid(86_400);
        for ahead in 0..8 {
            let Some(day) = today.checked_add(ahead) else {
                return None;
            };
            if self.repeats() && !self.days[weekday_from_days(day) as usize] {
                continue;
            }
            let c = crate::time::civil_from_unix(day.checked_mul(86_400)?, 0);
            let resolved =
                crate::dst::resolve_local(city, c.year, c.month, c.day, self.hour, self.minute, 0)?;
            let trigger = match resolved {
                crate::dst::LocalResolution::Unique(t) => t,
                crate::dst::LocalResolution::Ambiguous(first, _) => first,
                crate::dst::LocalResolution::Nonexistent(t) => t,
            };
            if trigger > now_unix {
                return Some(trigger);
            }
        }
        None
    }
}

/// Fold text for city search: lowercase and strip common
/// Latin diacritics, so "sao paulo", "Sao Paulo" and
/// "São Paulo" all match, likewise Bogota/Bogotá and
/// Reykjavik/Reykjavík.
pub fn fold_search_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        for lower in c.to_lowercase() {
            out.push(match lower {
                'à'..='å' | 'ā' | 'ă' | 'ą' => 'a',
                'ç' | 'ć' | 'č' => 'c',
                'ď' | 'đ' => 'd',
                'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
                'ğ' => 'g',
                'ì'..='ï' | 'ī' | 'ı' => 'i',
                'ł' => 'l',
                'ñ' | 'ń' | 'ň' => 'n',
                'ò'..='ö' | 'ø' | 'ō' | 'ő' => 'o',
                'ŕ' | 'ř' => 'r',
                'ś' | 'ş' | 'š' => 's',
                'ť' => 't',
                'ù'..='ü' | 'ū' | 'ű' => 'u',
                'ý' | 'ÿ' => 'y',
                'ź' | 'ż' | 'ž' => 'z',
                other => other,
            });
        }
    }
    out
}

/// Search world cities by name/country/alias substring (for
/// a city picker); matching is case- and accent-insensitive
/// and aliases cover common abbreviations ("nyc", "la",
/// "uk", "hk") and native spellings. Empty query returns
/// all, in list order.
pub fn search_cities(query: &str) -> Vec<&'static WorldCity> {
    if query.chars().count() > 256 {
        return Vec::new();
    }
    let q = fold_search_text(query.trim());
    WORLD_CITIES
        .iter()
        .filter(|c| {
            q.is_empty()
                || fold_search_text(c.name).contains(&q)
                || fold_search_text(c.country).contains(&q)
                || fold_search_text(c.aliases)
                    .split_whitespace()
                    .any(|alias| alias.starts_with(&q) || q == alias)
        })
        .collect()
}

/// Pinned-first ordering: pinned cities (by name) move ahead
/// of the rest in pin order; the rest keep their incoming
/// order (curated or west-to-east). Unknown pinned names are
/// ignored here but kept in the store, so a catalogue change
/// does not silently drop a user's pins.
pub fn pinned_first<'a>(cities: Vec<&'a WorldCity>, pinned: &[String]) -> Vec<&'a WorldCity> {
    if pinned.is_empty() {
        return cities;
    }
    // Hash-indexed: the old per-pin linear scans were
    // quadratic in a hostile pin list, and `dedup_by` only
    // removes *adjacent* duplicates, so pins
    // [London, Paris, London] duplicated London and dropped
    // nothing to compensate (proof round 7). Each distinct
    // pin consumes the first matching city entry; the rest
    // keep their incoming order, duplicates included.
    let mut first_index: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::with_capacity(cities.len());
    for (i, city) in cities.iter().enumerate() {
        first_index.entry(city.name).or_insert(i);
    }
    let mut consumed = vec![false; cities.len()];
    let mut seen_pins: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(pinned.len());
    let mut front: Vec<&WorldCity> = Vec::new();
    for name in pinned {
        if !seen_pins.insert(name.as_str()) {
            continue;
        }
        if let Some(&i) = first_index.get(name.as_str()) {
            consumed[i] = true;
            front.push(cities[i]);
        }
    }
    let mut back: Vec<&WorldCity> = cities
        .into_iter()
        .enumerate()
        .filter(|(i, _)| !consumed[*i])
        .map(|(_, city)| city)
        .collect();
    front.append(&mut back);
    front
}

// ---------- focus sessions (pomodoro cycles) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusPhase {
    Focus,
    ShortBreak,
    LongBreak,
}

impl FocusPhase {
    pub fn label(self) -> &'static str {
        match self {
            FocusPhase::Focus => "Focus",
            FocusPhase::ShortBreak => "Short break",
            FocusPhase::LongBreak => "Long break",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            FocusPhase::Focus => "focus",
            FocusPhase::ShortBreak => "short",
            FocusPhase::LongBreak => "long",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        match s {
            "focus" => Some(FocusPhase::Focus),
            "short" => Some(FocusPhase::ShortBreak),
            "long" => Some(FocusPhase::LongBreak),
            _ => None,
        }
    }
}

/// Pomodoro-style focus cycles: focus, short break, repeat, with
/// a long break after every `cycles_before_long` focus sessions.
/// There is no background service, but a running phase records
/// its absolute end (like a countdown timer), so it keeps
/// counting across a restart and a paused phase keeps its
/// remaining time. If the end passed while the app was closed,
/// exactly that one phase completes on restore and the next
/// phase waits, labelled, for the user to start it: phases
/// never cascade through breaks nobody took.
#[derive(Clone, Debug, PartialEq)]
pub struct FocusSession {
    pub focus_minutes: i64,
    pub short_break_minutes: i64,
    pub long_break_minutes: i64,
    pub cycles_before_long: u32,
    pub phase: FocusPhase,
    /// Focus sessions completed in the current set (0..cycles).
    pub completed_in_set: u32,
    pub completed_total: u32,
    /// Focused time actually elapsed in completed focus phases.
    pub focused_ms_total: i64,
    /// Daily totals for `today_stamp` (a local day number,
    /// days since the Unix epoch in the caller's offset).
    /// They reset when a phase completes on a new day;
    /// `today_totals` also reports zeroes for a stale stamp
    /// without mutating, so the UI never shows yesterday's
    /// count as today's.
    pub completed_today: u32,
    pub focused_ms_today: i64,
    pub today_stamp: i64,
    pub state: TimerState,
    ends_at_ms: Option<i64>,
    remaining_when_paused_ms: i64,
    /// Focused ms this phase will credit on completion:
    /// elapsed-so-far plus remaining, tracked across a
    /// mid-phase shrink so reconfiguring cannot erase (or
    /// fabricate) focused time (proof round 13).
    phase_credit_ms: i64,
}

impl Default for FocusSession {
    fn default() -> Self {
        Self::new(25, 5, 15, 4)
    }
}

impl FocusSession {
    pub fn new(focus: i64, short: i64, long: i64, cycles: u32) -> Self {
        let mut s = Self {
            focus_minutes: focus.clamp(1, 240),
            short_break_minutes: short.clamp(1, 120),
            long_break_minutes: long.clamp(1, 180),
            cycles_before_long: cycles.clamp(1, 12),
            phase: FocusPhase::Focus,
            completed_in_set: 0,
            completed_total: 0,
            focused_ms_total: 0,
            completed_today: 0,
            focused_ms_today: 0,
            today_stamp: 0,
            state: TimerState::Idle,
            ends_at_ms: None,
            remaining_when_paused_ms: 0,
            phase_credit_ms: 0,
        };
        s.remaining_when_paused_ms = s.phase_duration_ms();
        s.phase_credit_ms = s.phase_duration_ms();
        s
    }

    /// Whether the public config/counter fields are inside
    /// the ranges the constructor, `configure` and the
    /// store all enforce. Forged fields are refused by
    /// start/pause/poll/skip instead of clamp-crediting
    /// invented time (proof 19).
    pub(crate) fn config_and_counters_valid(&self) -> bool {
        (1..=240).contains(&self.focus_minutes)
            && (1..=120).contains(&self.short_break_minutes)
            && (1..=180).contains(&self.long_break_minutes)
            && (1..=12).contains(&self.cycles_before_long)
            && self.completed_in_set < self.cycles_before_long
            && self.completed_today <= self.completed_total
            && (0..=crate::persist::MAX_FOCUSED_MS).contains(&self.focused_ms_total)
            && (0..=self.focused_ms_total).contains(&self.focused_ms_today)
            && self.focused_ms_total as i128 <= self.completed_total as i128 * 240 * 60_000
            && self.focused_ms_today as i128 <= self.completed_today as i128 * 240 * 60_000
            && (-100_000..=3_000_000).contains(&self.today_stamp)
    }

    pub fn phase_duration_ms(&self) -> i64 {
        let mins = match self.phase {
            FocusPhase::Focus => self.focus_minutes,
            FocusPhase::ShortBreak => self.short_break_minutes,
            FocusPhase::LongBreak => self.long_break_minutes,
        };
        // Public fields may be hand-set hostile; clamp like
        // `configure` does instead of overflowing.
        mins.clamp(0, 7 * 24 * 60).saturating_mul(60_000)
    }

    pub fn remaining_ms(&self, now_ms: i64) -> i64 {
        match self.state {
            TimerState::Idle => self.phase_duration_ms(),
            TimerState::Running => self
                .ends_at_ms
                .map(|e| e.saturating_sub(now_ms).max(0))
                .unwrap_or(0),
            TimerState::Paused => self.remaining_when_paused_ms,
            TimerState::Finished => 0,
        }
    }

    pub fn progress(&self, now_ms: i64) -> f32 {
        let total = self.phase_duration_ms();
        if total <= 0 {
            return 0.0;
        }
        1.0 - (self.remaining_ms(now_ms) as f32 / total as f32).clamp(0.0, 1.0)
    }

    pub fn start(&mut self, now_ms: i64) {
        // Starting a running phase is a no-op, not a silent
        // restart of the phase. Forged config/counters
        // refuse instead of clamp-crediting 7 days on
        // completion (proof 19); a Paused remaining beyond
        // the phase is likewise impossible state.
        if self.state == TimerState::Running
            || !self.config_and_counters_valid()
            || (self.state == TimerState::Paused
                && !(0..=self.phase_duration_ms()).contains(&self.remaining_when_paused_ms))
        {
            return;
        }
        let remaining = match self.state {
            TimerState::Paused => self.remaining_when_paused_ms,
            _ => {
                self.phase_credit_ms = self.phase_duration_ms();
                self.phase_duration_ms()
            }
        };
        self.ends_at_ms = Some(now_ms.saturating_add(remaining));
        self.state = TimerState::Running;
    }

    pub fn pause(&mut self, now_ms: i64) {
        // Running with no end is forged: pausing banked
        // remaining=0 and completion then credited the
        // full phase (proof 18). A backwards `now` banked
        // remaining beyond the phase (proof 19).
        if self.state == TimerState::Running
            && self.ends_at_ms.is_some()
            && self.config_and_counters_valid()
            && self.remaining_ms(now_ms) <= self.phase_duration_ms()
        {
            self.remaining_when_paused_ms = self.remaining_ms(now_ms);
            self.ends_at_ms = None;
            self.state = TimerState::Paused;
        }
    }

    /// Poll for phase completion. Returns the phase that just
    /// finished, exactly once; the next phase is armed (Idle)
    /// but not started.
    pub fn poll(&mut self, now_ms: i64) -> Option<FocusPhase> {
        self.poll_on_day(now_ms, now_ms.div_euclid(86_400_000))
    }

    /// Poll with the caller's local day number, so daily
    /// totals roll over at local midnight, not UTC midnight.
    pub fn poll_on_day(&mut self, now_ms: i64, local_day: i64) -> Option<FocusPhase> {
        if self.state == TimerState::Running
            && self.ends_at_ms.is_some()
            && self.config_and_counters_valid()
            && self.remaining_ms(now_ms) <= 0
        {
            let finished = self.phase;
            self.advance(finished, true, local_day);
            return Some(finished);
        }
        None
    }

    /// (completed, focused_ms) for `local_day`; zeroes when
    /// the stored stamp is a different day.
    pub fn today_totals(&self, local_day: i64) -> (u32, i64) {
        if self.today_stamp == local_day {
            // A forged negative daily total never reads as
            // negative focused time.
            (self.completed_today, self.focused_ms_today.max(0))
        } else {
            (0, 0)
        }
    }

    /// Skip the current phase without counting it as focused time
    /// (a skipped focus still advances the set, like most timers).
    pub fn skip(&mut self) {
        if !self.config_and_counters_valid() {
            return;
        }
        let current = self.phase;
        let day = self.today_stamp;
        self.advance(current, false, day);
    }

    pub fn skip_on_day(&mut self, local_day: i64) {
        if !self.config_and_counters_valid() {
            return;
        }
        let current = self.phase;
        self.advance(current, false, local_day);
    }

    fn advance(&mut self, finished: FocusPhase, count_focus: bool, local_day: i64) {
        if self.today_stamp != local_day {
            self.today_stamp = local_day;
            self.completed_today = 0;
            self.focused_ms_today = 0;
        }
        self.state = TimerState::Idle;
        self.ends_at_ms = None;
        self.phase = match finished {
            FocusPhase::Focus => {
                if count_focus {
                    let focus_ms = if self.phase_credit_ms > 0 {
                        self.phase_credit_ms.min(7 * 24 * 60 * 60_000)
                    } else {
                        self.focus_minutes
                            .clamp(0, 7 * 24 * 60)
                            .saturating_mul(60_000)
                    };
                    // Cap at the persistable lifetime total:
                    // advancing a session already at the cap
                    // made the just-loaded store unsavable
                    // (proof 16).
                    // Credit only what the lifetime cap
                    // admits, to both totals: adding the
                    // full phase to today alone left
                    // today > lifetime and the store
                    // unsavable (proof 17).
                    let room = crate::persist::MAX_FOCUSED_MS.saturating_sub(
                        self.focused_ms_total
                            .clamp(0, crate::persist::MAX_FOCUSED_MS),
                    );
                    let credited = focus_ms.min(room.max(0));
                    self.focused_ms_total = self.focused_ms_total.saturating_add(credited);
                    self.focused_ms_today = self
                        .focused_ms_today
                        .saturating_add(credited)
                        .min(self.focused_ms_total);
                    self.completed_today = self.completed_today.saturating_add(1);
                    // Only a counted completion mints a
                    // completed session; skipping advances
                    // the set without credit (proof 12).
                    self.completed_total = self.completed_total.saturating_add(1);
                }
                self.completed_in_set = self.completed_in_set.saturating_add(1);
                if self.completed_in_set >= self.cycles_before_long.max(1) {
                    self.completed_in_set = 0;
                    FocusPhase::LongBreak
                } else {
                    FocusPhase::ShortBreak
                }
            }
            FocusPhase::ShortBreak | FocusPhase::LongBreak => FocusPhase::Focus,
        };
        self.remaining_when_paused_ms = self.phase_duration_ms();
        self.phase_credit_ms = self.phase_duration_ms();
    }

    /// Back to a fresh set; lifetime totals are kept.
    pub fn reset_set(&mut self) {
        self.phase = FocusPhase::Focus;
        self.completed_in_set = 0;
        self.state = TimerState::Idle;
        self.ends_at_ms = None;
        self.remaining_when_paused_ms = self.phase_duration_ms();
        self.phase_credit_ms = self.phase_duration_ms();
    }

    /// Absolute end instant while running (for persistence).
    pub fn ends_at_ms(&self) -> Option<i64> {
        self.ends_at_ms
    }

    /// Completion credit for the current phase (elapsed
    /// before a shrink plus remaining); persistence carries
    /// it when it differs from the phase length, or a
    /// shrunk phase loses its elapsed credit on reload
    /// (proof 17).
    pub(crate) fn phase_credit_ms(&self) -> i64 {
        self.phase_credit_ms
    }

    /// Restore the run state saved by the store, at `now_ms`.
    /// Returns the phase that finished while the app was closed,
    /// if any, so the caller can surface it instead of silently
    /// swallowing it. A running phase whose end is still ahead
    /// resumes running (it kept counting while closed, like a
    /// timer); one whose end passed completes exactly once and
    /// arms the next phase Idle, however long the app was away.
    /// A paused phase keeps its remaining time, clamped to the
    /// (possibly reconfigured) phase length.
    pub fn restore_state(
        &mut self,
        state: TimerState,
        remaining_ms: i64,
        ends_at_ms: Option<i64>,
        now_ms: i64,
    ) -> Option<FocusPhase> {
        // Legacy shape: UTC day of the phase end. Callers that
        // know the local offset use restore_state_on_day so
        // daily totals roll at local midnight.
        let finished_day = ends_at_ms.unwrap_or(now_ms).div_euclid(86_400_000);
        self.restore_state_on_day(state, remaining_ms, ends_at_ms, now_ms, finished_day)
    }

    /// [`Self::restore_state`] with the local day number the
    /// phase finished on, for daily-totals attribution.
    pub fn restore_state_on_day(
        &mut self,
        state: TimerState,
        remaining_ms: i64,
        ends_at_ms: Option<i64>,
        now_ms: i64,
        finished_local_day: i64,
    ) -> Option<FocusPhase> {
        self.restore_state_with_credit(
            state,
            remaining_ms,
            ends_at_ms,
            now_ms,
            finished_local_day,
            None,
        )
    }

    /// [`Self::restore_state_on_day`] with the persisted
    /// phase credit (proof 17): a phase shrunk before save
    /// credits its pre-shrink elapsed time, including when
    /// it finished while closed.
    pub(crate) fn restore_state_with_credit(
        &mut self,
        state: TimerState,
        remaining_ms: i64,
        ends_at_ms: Option<i64>,
        now_ms: i64,
        finished_local_day: i64,
        credit_ms: Option<i64>,
    ) -> Option<FocusPhase> {
        // The restored phase credits its configured length
        // (elapsed-before-save plus remaining), whatever
        // state it comes back in.
        self.phase_credit_ms = credit_ms.unwrap_or_else(|| self.phase_duration_ms());
        match state {
            TimerState::Running => match ends_at_ms {
                Some(end) if end > now_ms => {
                    // A far-future end (corrupt/forged store, or
                    // a clock that jumped) must not restore a
                    // phase longer than its configured length:
                    // clamp to now + phase, as the store loader
                    // clamps its clock-skew allowance.
                    let end = end.min(now_ms.saturating_add(self.phase_duration_ms()));
                    self.state = TimerState::Running;
                    self.ends_at_ms = Some(end);
                    // Keep the paused snapshot consistent if the
                    // user pauses immediately after restoring.
                    self.remaining_when_paused_ms = end
                        .saturating_sub(now_ms)
                        .clamp(0, self.phase_duration_ms());
                    None
                }
                Some(_) => {
                    let finished = self.phase;
                    self.advance(finished, true, finished_local_day);
                    Some(finished)
                }
                None => {
                    // Running with no end instant is
                    // inconsistent state, not a phase that
                    // finished while closed: restore Idle
                    // with no credit (proof round 12).
                    self.state = TimerState::Idle;
                    self.ends_at_ms = None;
                    self.remaining_when_paused_ms = self.phase_duration_ms();
                    None
                }
            },
            TimerState::Paused => {
                self.state = TimerState::Paused;
                self.ends_at_ms = None;
                self.remaining_when_paused_ms = remaining_ms.clamp(0, self.phase_duration_ms());
                None
            }
            TimerState::Idle | TimerState::Finished => {
                self.state = TimerState::Idle;
                self.ends_at_ms = None;
                self.remaining_when_paused_ms = self.phase_duration_ms();
                None
            }
        }
    }

    /// Apply new durations. The phase in progress (running or
    /// paused) may shrink but never grow: enlarging it would
    /// credit the new length for the old phase's elapsed time
    /// on completion (a 25-minute focus reconfigured to 240
    /// mid-phase credited 240 focused minutes). Shrinking a
    /// paused phase clamps its remaining time, and the
    /// completion credit is adjusted by exactly the clamped
    /// amount, so elapsed time is neither erased (24 of 25
    /// minutes ran, completion credited 1; proof round 13)
    /// nor fabricated. Other phases take the new lengths
    /// immediately. A paused phase keeps its remaining
    /// time, clamped to the (possibly shrunk) length,
    /// instead of silently resetting to a full phase.
    pub fn configure(&mut self, focus: i64, short: i64, long: i64, cycles: u32) {
        self.configure_inner(None, focus, short, long, cycles);
    }

    /// [`Self::configure`] with the current instant, so a
    /// running phase can shrink honestly: elapsed time
    /// stays credited and only the remaining time shrinks
    /// (24 of 25 minutes elapsed, shrink to 1: the phase
    /// ends now crediting 24). The timeless form cannot
    /// split elapsed/remaining, so it refuses to shrink a
    /// running phase at all instead of erasing the elapsed
    /// credit (proof 18).
    pub fn configure_at(&mut self, now_ms: i64, focus: i64, short: i64, long: i64, cycles: u32) {
        self.configure_inner(Some(now_ms), focus, short, long, cycles);
    }

    fn configure_inner(
        &mut self,
        now_ms: Option<i64>,
        focus: i64,
        short: i64,
        long: i64,
        cycles: u32,
    ) {
        let (mut focus, mut short, mut long) =
            (focus.clamp(1, 240), short.clamp(1, 120), long.clamp(1, 180));
        let paused_remaining_before = self.remaining_when_paused_ms;
        let old_phase_duration = self.phase_duration_ms();
        let running_remaining_before = now_ms.map(|now| self.remaining_ms(now));
        if matches!(self.state, TimerState::Running | TimerState::Paused) {
            // The current phase may shrink but never grow;
            // a timeless running shrink is refused outright
            // (see configure_at).
            let cap = |new: i64, old: i64| {
                if self.state == TimerState::Running && now_ms.is_none() {
                    old.max(1)
                } else {
                    new.min(old.max(1))
                }
            };
            match self.phase {
                FocusPhase::Focus => focus = cap(focus, self.focus_minutes),
                FocusPhase::ShortBreak => short = cap(short, self.short_break_minutes),
                FocusPhase::LongBreak => long = cap(long, self.long_break_minutes),
            }
        }
        self.focus_minutes = focus;
        self.short_break_minutes = short;
        self.long_break_minutes = long;
        // Shrinking the set to/below the completed count
        // would leave completed_in_set >= cycles_before_long
        // (unpersistable, proof round 3); refuse the cycle
        // change instead of rewriting completed history
        // (proof 18; the agent already refused this).
        let cycles = cycles.clamp(1, 12);
        if cycles > self.completed_in_set {
            self.cycles_before_long = cycles;
        }
        match self.state {
            TimerState::Running => {
                // Shrinking the running phase moves its end
                // in by the shrink amount (the phase now
                // ends that much sooner after its start), or
                // remaining would exceed the new phase
                // length and the writer's store would be
                // loader-refused (proof 16). Credit is
                // elapsed + remaining-after: only the
                // clamped-away remainder leaves it.
                let shrink = old_phase_duration.saturating_sub(self.phase_duration_ms());
                if shrink > 0 {
                    if let Some(end) = self.ends_at_ms {
                        self.ends_at_ms = Some(end.saturating_sub(shrink));
                    }
                    if let Some(remaining_before) = running_remaining_before {
                        let remaining_after = remaining_before.saturating_sub(shrink).max(0);
                        self.phase_credit_ms = self
                            .phase_credit_ms
                            .saturating_sub(remaining_before)
                            .saturating_add(remaining_after)
                            .max(0);
                    }
                }
            }
            TimerState::Paused => {
                self.remaining_when_paused_ms = self
                    .remaining_when_paused_ms
                    .clamp(0, self.phase_duration_ms());
                // Credit tracks elapsed + remaining: only
                // the clamped-away remainder leaves it.
                self.phase_credit_ms = self
                    .phase_credit_ms
                    .saturating_sub(paused_remaining_before)
                    .saturating_add(self.remaining_when_paused_ms)
                    .max(0);
            }
            TimerState::Idle | TimerState::Finished => {
                self.state = TimerState::Idle;
                // A forged end instant must not survive the
                // re-arm: Idle carrying an end is a state
                // every save refuses (proof 20).
                self.ends_at_ms = None;
                self.remaining_when_paused_ms = self.phase_duration_ms();
                self.phase_credit_ms = self.phase_duration_ms();
            }
        }
    }
}

// ---------- schedule planning (Leap-2) ----------

/// Cap on previewed alarm occurrences / focus-plan phases, so a
/// caller asking for a million rows gets a bounded answer.
pub const MAX_PLAN_ENTRIES: usize = 64;

impl Alarm {
    /// The next `count` trigger instants (Unix seconds, strictly
    /// increasing), for schedule previews. A pending snooze is
    /// the first entry; a repeating alarm then resumes its
    /// schedule after the snooze instant, while a one-shot alarm
    /// has exactly one entry (it disables itself after ringing,
    /// snoozed or not). Disabled alarms and `count == 0` yield
    /// nothing; `count` is capped at [`MAX_PLAN_ENTRIES`].
    /// Occurrences the schedule would have produced while a
    /// snooze is pending are not listed: the snooze overrides
    /// them, matching [`Alarm::next_trigger`].
    pub fn upcoming_triggers(&self, now_unix: i64, offset_min: i32, count: usize) -> Vec<i64> {
        let count = count.min(MAX_PLAN_ENTRIES);
        let mut out = Vec::new();
        if count == 0 || !self.enabled {
            return out;
        }
        let Some(first) = self.next_trigger(now_unix, offset_min) else {
            return out;
        };
        out.push(first);
        if !self.repeats() {
            return out;
        }
        // Subsequent occurrences come from the plain schedule:
        // the snooze is spent once it rings.
        let mut scheduled = self.clone();
        scheduled.snooze_until_unix = None;
        let mut cursor = first;
        while out.len() < count {
            let Some(next) = scheduled.next_trigger(cursor, offset_min) else {
                break;
            };
            if next <= cursor {
                break; // defensive: never emit a non-increasing preview
            }
            out.push(next);
            cursor = next;
        }
        out
    }
}

/// Merged upcoming occurrences across alarms: `(alarm id,
/// trigger unix)` soonest first (ties by id), at most `count`
/// entries (capped at [`MAX_PLAN_ENTRIES`]). Unlike a
/// next-trigger-per-alarm list, a daily alarm can appear
/// several times, which is what a schedule preview wants.
pub fn upcoming_alarms(
    alarms: &[Alarm],
    now_unix: i64,
    offset_min: i32,
    count: usize,
) -> Vec<(u64, i64)> {
    let count = count.min(MAX_PLAN_ENTRIES);
    // Heap-merge the per-alarm trigger streams (each is
    // increasing) instead of materialising `count` triggers
    // for every alarm before truncating: with a hostile
    // alarm slice that was count-times-linear work and
    // allocation for a 64-entry answer (proof round 7).
    // Inspecting each alarm's first trigger is unavoidable;
    // everything after that is O(count log alarms).
    use std::cmp::Reverse;
    let mut heap: std::collections::BinaryHeap<Reverse<(i64, u64, usize)>> =
        std::collections::BinaryHeap::new();
    for (idx, alarm) in alarms.iter().enumerate() {
        if count > 0 {
            if let Some(first) = alarm.next_trigger(now_unix, offset_min) {
                heap.push(Reverse((first, alarm.id, idx)));
            }
        }
    }
    let mut emitted = vec![0usize; alarms.len()];
    let mut out: Vec<(u64, i64)> = Vec::with_capacity(count);
    while out.len() < count {
        let Some(Reverse((trigger, id, idx))) = heap.pop() else {
            break;
        };
        out.push((id, trigger));
        emitted[idx] += 1;
        // Advance this alarm's stream exactly as
        // `upcoming_triggers` does: after the first entry
        // (possibly a snooze) the plain schedule resumes,
        // and a one-shot has no second entry.
        let alarm = &alarms[idx];
        if alarm.repeats() && emitted[idx] < count {
            let mut scheduled = alarm.clone();
            scheduled.snooze_until_unix = None;
            if let Some(next) = scheduled.next_trigger(trigger, offset_min) {
                if next > trigger {
                    heap.push(Reverse((next, id, idx)));
                }
            }
        }
    }
    out
}

impl CountdownTimer {
    /// Remaining time across the current cycle plus every cycle
    /// still to run, in ms (saturating). Zero when finished.
    /// A mid-run `extend` grows `duration_ms`, and later cycles
    /// restart at that grown duration, so this projection
    /// matches what `poll` will actually do.
    pub fn total_remaining_ms(&self, now_ms: i64) -> i64 {
        if self.state == TimerState::Finished
            || self.duration_ms <= 0
            || self.cycles_total == 0
            || self.cycles_done >= self.cycles_total
            || (self.state == TimerState::Running && self.ends_at_ms.is_none())
        {
            // Forged running-with-no-end never finishes;
            // projecting its remaining cycles invents a
            // finish poll will never report (proof 17).
            return 0;
        }
        let cycles_after = self
            .cycles_total
            .saturating_sub(self.cycles_done.saturating_add(1));
        if self.state == TimerState::Running {
            // Anchor at the cycle end, not `now`: an
            // overdue unpolled repeating timer projected
            // its finish from now, inventing time poll
            // would never run (proof 19).
            let finish = self.ends_at_ms.unwrap_or(now_ms) as i128
                + self.duration_ms as i128 * cycles_after as i128;
            return (finish - now_ms as i128).clamp(0, i64::MAX as i128) as i64;
        }
        self.remaining_ms(now_ms)
            .max(0)
            .saturating_add(self.duration_ms.saturating_mul(cycles_after as i64))
    }

    /// When the final cycle finishes (Unix ms), assuming the
    /// timer runs uninterrupted from `now_ms`: exact for a
    /// running timer, a resume-now projection for paused/idle
    /// ones (callers must label it as such), `None` when
    /// finished. Saturates at `i64::MAX` instead of wrapping.
    pub fn projected_finish_ms(&self, now_ms: i64) -> Option<i64> {
        if self.state == TimerState::Finished
            || self.duration_ms <= 0
            || self.cycles_total == 0
            || self.cycles_done >= self.cycles_total
            || (self.state == TimerState::Running && self.ends_at_ms.is_none())
        {
            return None;
        }
        if self.state == TimerState::Running {
            // Exact even when overdue: the final cycle
            // ends at end + duration * cycles-after, in
            // the past if poll is late (proof 19).
            let cycles_after = self
                .cycles_total
                .saturating_sub(self.cycles_done.saturating_add(1));
            let finish = self.ends_at_ms.unwrap_or(now_ms) as i128
                + self.duration_ms as i128 * cycles_after as i128;
            return Some(finish.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
        }
        Some(now_ms.saturating_add(self.total_remaining_ms(now_ms)))
    }
}

/// One phase of a focus plan: what runs, and the Unix-ms window
/// it occupies if phases run back to back from the plan start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FocusPlanEntry {
    pub phase: FocusPhase,
    pub starts_at_ms: i64,
    pub ends_at_ms: i64,
}

impl FocusSession {
    fn planned_duration_ms(&self, phase: FocusPhase) -> i64 {
        let mins = match phase {
            FocusPhase::Focus => self.focus_minutes,
            FocusPhase::ShortBreak => self.short_break_minutes,
            FocusPhase::LongBreak => self.long_break_minutes,
        };
        // Fields are public and could be hand-set out of
        // range; clamp exactly like `phase_duration_ms` so
        // the plan cannot disagree with the session's own
        // phase length (proof round 7: forged minutes made
        // plan entries saturate at i64::MAX).
        mins.clamp(0, 7 * 24 * 60).saturating_mul(60_000)
    }

    /// The next `count` phases as a back-to-back timeline from
    /// `now_ms` (capped at [`MAX_PLAN_ENTRIES`]). The current
    /// phase contributes only its remaining time (full length
    /// when idle, the kept remainder when paused, zero when a
    /// running phase is already overdue but unpolled); later
    /// phases use their configured lengths and the same
    /// set/long-break progression as `advance`, without
    /// mutating the session or counting anything as completed.
    /// Honest limit: phases in the real app wait for the user
    /// to start them, so this is an earliest-finish plan, not
    /// a promise.
    pub fn plan(&self, now_ms: i64, count: usize) -> Vec<FocusPlanEntry> {
        self.plan_capped(now_ms, count.min(MAX_PLAN_ENTRIES))
    }

    fn plan_capped(&self, now_ms: i64, count: usize) -> Vec<FocusPlanEntry> {
        let mut out = Vec::new();
        if count == 0 {
            return out;
        }
        let mut phase = self.phase;
        let mut completed_in_set = self.completed_in_set;
        let mut cursor = now_ms;
        let mut first = true;
        while out.len() < count {
            let duration = if first {
                match self.state {
                    // Idle/Finished: configured length, via the
                    // saturating path (phase_duration_ms would
                    // overflow on hand-set hostile minutes).
                    TimerState::Idle | TimerState::Finished => self.planned_duration_ms(phase),
                    TimerState::Running | TimerState::Paused => self.remaining_ms(now_ms).max(0),
                }
            } else {
                self.planned_duration_ms(phase)
            };
            first = false;
            let ends = cursor.saturating_add(duration);
            out.push(FocusPlanEntry {
                phase,
                starts_at_ms: cursor,
                ends_at_ms: ends,
            });
            cursor = ends;
            phase = match phase {
                FocusPhase::Focus => {
                    completed_in_set = completed_in_set.saturating_add(1);
                    // Clamp like `new`/`configure`: a forged
                    // huge cycle count would otherwise push
                    // the long break past any plan window and
                    // `set_finish_ms` would report `now`.
                    if completed_in_set >= self.cycles_before_long.clamp(1, 12) {
                        completed_in_set = 0;
                        FocusPhase::LongBreak
                    } else {
                        FocusPhase::ShortBreak
                    }
                }
                FocusPhase::ShortBreak | FocusPhase::LongBreak => FocusPhase::Focus,
            };
        }
        out
    }

    /// When the current set finishes (end of its long break,
    /// Unix ms) if phases run back to back from `now_ms`.
    /// Already in the long break, that is the current phase's
    /// projected end.
    pub fn set_finish_ms(&self, now_ms: i64) -> i64 {
        // A set is at most 2*cycles+1 phases; 64 always covers
        // the clamped cycles_before_long (<= 12) even mid-set.
        for entry in self.plan(now_ms, MAX_PLAN_ENTRIES) {
            if entry.phase == FocusPhase::LongBreak {
                return entry.ends_at_ms;
            }
        }
        now_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Tue 2026-12-15 17:05:30 at UTC-5 (demo instant).
    const DEMO_NOW: i64 = 1_797_372_330;

    #[test]
    fn alarm_upcoming_triggers_preview() {
        let mut daily = Alarm::new(1, "Meds", 21, 0);
        daily.days = [true; 7];
        let triggers = daily.upcoming_triggers(DEMO_NOW, -300, 3);
        assert_eq!(triggers.len(), 3);
        assert!(triggers.windows(2).all(|w| w[1] - w[0] == 86_400));
        // First is tonight 21:00 local = 02:00 UTC next day.
        assert_eq!(triggers[0] - DEMO_NOW, (21 * 60 - (17 * 60 + 5)) * 60 - 30);

        // Weekday alarm skips the weekend.
        let mut wake = Alarm::new(2, "Wake", 7, 30);
        wake.days = [false, true, true, true, true, true, false];
        let triggers = wake.upcoming_triggers(DEMO_NOW, -300, 4);
        let weekdays: Vec<u32> = triggers
            .iter()
            .map(|t| crate::time::civil_from_unix(*t, -300).weekday)
            .collect();
        assert_eq!(weekdays, vec![3, 4, 5, 1]); // Wed Thu Fri Mon

        // One-shot: exactly one occurrence however many asked.
        let once = Alarm::new(3, "Flight", 5, 45);
        assert_eq!(once.upcoming_triggers(DEMO_NOW, -300, 10).len(), 1);
        // Disabled and zero-count yield nothing; count is capped.
        let mut off = daily.clone();
        off.enabled = false;
        assert!(off.upcoming_triggers(DEMO_NOW, -300, 3).is_empty());
        assert!(daily.upcoming_triggers(DEMO_NOW, -300, 0).is_empty());
        assert_eq!(
            daily.upcoming_triggers(DEMO_NOW, -300, usize::MAX).len(),
            MAX_PLAN_ENTRIES
        );
    }

    #[test]
    fn alarm_upcoming_triggers_snooze_first() {
        let mut daily = Alarm::new(1, "Meds", 21, 0);
        daily.days = [true; 7];
        daily.snooze_until_unix = Some(DEMO_NOW + 600);
        let triggers = daily.upcoming_triggers(DEMO_NOW, -300, 3);
        assert_eq!(triggers[0], DEMO_NOW + 600);
        // Schedule resumes after the snooze: tonight 21:00 next.
        assert!(triggers[1] > triggers[0]);
        assert_eq!(crate::time::civil_from_unix(triggers[1], -300).hour, 21);
        // A snoozed one-shot still rings only once.
        let mut once = Alarm::new(2, "Flight", 5, 45);
        once.snooze_until_unix = Some(DEMO_NOW + 600);
        assert_eq!(
            once.upcoming_triggers(DEMO_NOW, -300, 5),
            vec![DEMO_NOW + 600]
        );
        // An expired snooze is ignored, not previewed in the past.
        daily.snooze_until_unix = Some(DEMO_NOW - 600);
        assert!(daily.upcoming_triggers(DEMO_NOW, -300, 1)[0] > DEMO_NOW);
    }

    #[test]
    fn upcoming_alarms_merges_occurrences() {
        let mut meds = Alarm::new(6, "Meds", 21, 0);
        meds.days = [true; 7];
        let mut wake = Alarm::new(4, "Wake", 7, 30);
        wake.days = [false, true, true, true, true, true, false];
        let mut off = Alarm::new(7, "Off", 18, 0);
        off.enabled = false;
        let merged = upcoming_alarms(&[wake, meds, off], DEMO_NOW, -300, 4);
        let ids: Vec<u64> = merged.iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, vec![6, 4, 6, 4]); // Tue21, Wed07:30, Wed21, Thu07:30
        assert!(merged.windows(2).all(|w| w[0].1 <= w[1].1));
        assert!(upcoming_alarms(&[], DEMO_NOW, -300, 4).is_empty());
        assert!(upcoming_alarms(&[Alarm::new(1, "x", 1, 0)], DEMO_NOW, -300, 0).is_empty());
    }

    #[test]
    fn timer_projected_finish_across_cycles() {
        let mut t = CountdownTimer::new(1, "Intervals", 60_000);
        t.set_cycles_total(4);
        // Idle projection: all four cycles from now.
        assert_eq!(t.total_remaining_ms(1_000), 240_000);
        assert_eq!(t.projected_finish_ms(1_000), Some(241_000));
        // Second cycle running with 40 s left: 40 + 2*60 remain.
        t.start(0);
        t.cycles_done = 1;
        assert_eq!(t.projected_finish_ms(20_000), Some(20_000 + 160_000));
        // Paused keeps the projection; finished has none.
        t.pause(20_000);
        assert_eq!(t.projected_finish_ms(999_000), Some(999_000 + 160_000));
        t.state = TimerState::Finished;
        assert_eq!(t.total_remaining_ms(0), 0);
        assert_eq!(t.projected_finish_ms(0), None);
        // Extending grows later cycles too (poll restarts at the
        // grown duration), and the projection follows.
        let mut e = CountdownTimer::new(2, "Tea", 60_000);
        e.set_cycles_total(2);
        e.start(0);
        e.extend(0, 60_000);
        assert_eq!(e.projected_finish_ms(0), Some(240_000));
        // Hostile magnitudes saturate instead of wrapping.
        let mut big = CountdownTimer::new(3, "Big", i64::MAX);
        big.set_cycles_total(999);
        assert_eq!(big.projected_finish_ms(i64::MAX - 1), Some(i64::MAX));
    }

    #[test]
    fn focus_plan_timeline_and_set_finish() {
        let session = FocusSession::new(25, 5, 15, 4);
        let plan = session.plan(0, 9);
        let phases: Vec<FocusPhase> = plan.iter().map(|e| e.phase).collect();
        assert_eq!(
            phases,
            vec![
                FocusPhase::Focus,
                FocusPhase::ShortBreak,
                FocusPhase::Focus,
                FocusPhase::ShortBreak,
                FocusPhase::Focus,
                FocusPhase::ShortBreak,
                FocusPhase::Focus,
                FocusPhase::LongBreak,
                FocusPhase::Focus,
            ]
        );
        // Back to back: each start is the previous end.
        assert!(plan
            .windows(2)
            .all(|w| w[0].ends_at_ms == w[1].starts_at_ms));
        assert_eq!(plan[0].ends_at_ms, 25 * 60_000);
        assert_eq!(session.set_finish_ms(0), (25 * 4 + 5 * 3 + 15) * 60_000);
        assert!(session.plan(0, 0).is_empty());
        assert_eq!(session.plan(0, usize::MAX).len(), MAX_PLAN_ENTRIES);

        // Mid-set running phase contributes only its remainder,
        // and the long break still lands after the 4th focus.
        let mut mid = FocusSession::new(25, 5, 15, 4);
        mid.completed_in_set = 2;
        mid.start(0);
        let plan = mid.plan(10 * 60_000, 5);
        assert_eq!(plan[0].ends_at_ms, 25 * 60_000);
        assert_eq!(plan[3].phase, FocusPhase::LongBreak);
        assert_eq!(mid.set_finish_ms(10 * 60_000), plan[3].ends_at_ms);
        // Planning does not mutate the session.
        assert_eq!(mid.completed_in_set, 2);
        assert_eq!(mid.phase, FocusPhase::Focus);

        // Paused remainder is kept; already in the long break,
        // the set finishes when that break does.
        let mut paused = FocusSession::new(25, 5, 15, 4);
        paused.start(0);
        paused.pause(20 * 60_000);
        assert_eq!(paused.plan(999_000, 1)[0].ends_at_ms, 999_000 + 5 * 60_000);
        let mut resting = FocusSession::new(25, 5, 15, 4);
        resting.phase = FocusPhase::LongBreak;
        assert_eq!(resting.set_finish_ms(0), 15 * 60_000);

        // Hand-set hostile durations saturate, never panic.
        let mut hostile = FocusSession::default();
        hostile.focus_minutes = i64::MAX;
        let plan = hostile.plan(i64::MAX - 1, 3);
        assert_eq!(plan[1].ends_at_ms, i64::MAX);
    }

    #[test]
    fn stopwatch_laps_and_pause() {
        let mut sw = Stopwatch::new();
        assert_eq!(sw.elapsed_ms(1000), 0);
        assert!(sw.lap(1000).is_none());
        sw.start(1000);
        assert_eq!(sw.elapsed_ms(2500), 1500);
        let lap1 = sw.lap(2500).unwrap();
        assert_eq!((lap1.index, lap1.lap_ms, lap1.total_ms), (1, 1500, 1500));
        sw.pause(3000);
        assert_eq!(sw.elapsed_ms(9999), 2000); // frozen while paused
        sw.start(10_000);
        let lap2 = sw.lap(11_000).unwrap();
        assert_eq!(lap2.lap_ms, 1500);
        assert_eq!(sw.fastest_lap().unwrap().index, 1);
        assert_eq!(sw.average_lap_ms(), Some(1500));
        sw.reset();
        assert_eq!(sw.elapsed_ms(20_000), 0);
        assert!(sw.laps.is_empty());
    }

    #[test]
    fn timer_lifecycle() {
        let mut t = CountdownTimer::new(1, "Tea", 180_000);
        assert_eq!(t.remaining_ms(0), 180_000);
        t.start(1000);
        assert_eq!(t.remaining_ms(61_000), 120_000);
        assert!((t.progress(61_000) - 1.0 / 3.0).abs() < 0.01);
        t.pause(61_000);
        assert_eq!(t.remaining_ms(999_000), 120_000);
        t.start(1_000_000); // resume
        assert!(!t.poll(1_119_999));
        assert!(t.poll(1_120_000)); // finishes exactly once
        assert!(!t.poll(1_121_000));
        assert_eq!(t.state, TimerState::Finished);
        t.reset();
        assert_eq!(t.state, TimerState::Idle);
        assert_eq!(t.remaining_ms(0), 180_000);
    }

    #[test]
    fn alarm_next_trigger_and_repeat() {
        // Tue 2026-12-15 17:05:30 at UTC-5.
        let now = 1_797_372_330;
        let mut a = Alarm::new(1, "Wake", 7, 30);
        // One-shot 07:30 already passed today -> tomorrow.
        let next = a.next_trigger(now, -300).unwrap();
        let c = civil_from_unix(next, -300);
        assert_eq!((c.day, c.hour, c.minute), (16, 7, 30));
        // Later today.
        a.hour = 18;
        a.minute = 0;
        let next = a.next_trigger(now, -300).unwrap();
        assert_eq!(civil_from_unix(next, -300).day, 15);
        // Weekdays only: from Friday evening, next is Monday.
        a.hour = 7;
        a.minute = 30;
        a.days = [false, true, true, true, true, true, false];
        assert_eq!(a.repeat_label(), "Weekdays");
        // Fri 2026-12-18 18:00 local = 23:00 UTC.
        let fri = crate::time::unix_from_civil(
            &crate::time::Civil {
                year: 2026,
                month: 12,
                day: 18,
                hour: 18,
                minute: 0,
                second: 0,
                weekday: 5,
            },
            -300,
        );
        let next = a.next_trigger(fri, -300).unwrap();
        let c = civil_from_unix(next, -300);
        assert_eq!((c.day, c.weekday), (21, 1)); // Monday 21 Dec
                                                 // Disabled -> none. Snooze overrides.
        a.enabled = false;
        assert_eq!(a.next_trigger(now, -300), None);
        a.enabled = true;
        a.snooze(now, 10);
        assert_eq!(a.next_trigger(now, -300), Some(now + 600));
        a.acknowledge();
        assert_eq!(a.snooze_until_unix, None);
        assert!(a.enabled); // repeating alarm stays enabled
                            // One-shot disables after acknowledge.
        let mut once = Alarm::new(2, "Once", 9, 0);
        once.acknowledge();
        assert!(!once.enabled);
    }

    #[test]
    fn alarm_triggered_between() {
        let mut a = Alarm::new(1, "Wake", 7, 30);
        a.days = [true; 7];
        // Window covering 07:30 local (12:30 UTC) on 15 Dec.
        let from = crate::time::unix_from_civil(
            &crate::time::Civil {
                year: 2026,
                month: 12,
                day: 15,
                hour: 7,
                minute: 29,
                second: 0,
                weekday: 2,
            },
            -300,
        );
        assert!(a.triggered_between(from, from + 120, -300));
        assert!(!a.triggered_between(from + 3600, from + 3720, -300));
        a.enabled = false;
        assert!(!a.triggered_between(from, from + 120, -300));
    }

    #[test]
    fn missed_alarms_while_closed() {
        let mut wake = Alarm::new(1, "Wake", 7, 30);
        wake.days = [true; 7];
        let mut off = Alarm::new(2, "Off", 7, 45);
        off.days = [true; 7];
        off.enabled = false;
        let alarms = vec![wake, off];
        let at = |hour: u32, minute: u32, day: u32| {
            crate::time::unix_from_civil(
                &crate::time::Civil {
                    year: 2026,
                    month: 12,
                    day,
                    hour,
                    minute,
                    second: 0,
                    weekday: 2,
                },
                -300,
            )
        };
        // Closed 07:00 -> 09:00: the 07:30 alarm was missed,
        // the disabled one was not.
        let missed = missed_alarms(&alarms, at(7, 0, 15), at(9, 0, 15), -300);
        assert_eq!(missed.len(), 1);
        assert_eq!(missed[0].label, "Wake");
        // Closed for three days: still reported once (24 h cap).
        let missed = missed_alarms(&alarms, at(7, 0, 12), at(9, 0, 15), -300);
        assert_eq!(missed.len(), 1);
        // Legacy store (no seen stamp) reports nothing.
        assert!(missed_alarms(&alarms, 0, at(9, 0, 15), -300).is_empty());
        // Nothing fired in a short window after the alarm.
        assert!(missed_alarms(&alarms, at(8, 0, 15), at(9, 0, 15), -300).is_empty());
    }

    #[test]
    fn world_clock_helpers() {
        let now = 1_797_372_330; // Tue 17:05 at UTC-5, Wed 03:35 in Tokyo
        assert_eq!(relative_day_label(now, -300, 540), "Tomorrow");
        assert_eq!(relative_day_label(now, -300, -300), "Today");
        assert_eq!(relative_day_label(now, 540, -300), "Yesterday");
        assert_eq!(day_part(3), DayPart::Night);
        assert_eq!(day_part(9), DayPart::Morning);
        assert_eq!(day_part(19), DayPart::Evening);
        assert_eq!(WORLD_CITIES.len(), 88);
    }
    #[test]
    fn focus_cycles_advance_and_count() {
        let mut f = FocusSession::new(25, 5, 15, 2);
        assert_eq!(f.phase, FocusPhase::Focus);
        assert_eq!(f.remaining_ms(0), 25 * 60_000);
        f.start(0);
        assert!(f.poll(60_000).is_none());
        assert_eq!(f.poll(25 * 60_000), Some(FocusPhase::Focus));
        assert_eq!(f.phase, FocusPhase::ShortBreak);
        assert_eq!(f.state, TimerState::Idle); // armed, not auto-started
        assert_eq!(f.completed_total, 1);
        assert_eq!(f.focused_ms_total, 25 * 60_000);
        f.start(2_000_000);
        assert_eq!(f.poll(2_000_000 + 5 * 60_000), Some(FocusPhase::ShortBreak));
        // Second focus completes the set -> long break.
        f.start(3_000_000);
        f.poll(3_000_000 + 25 * 60_000);
        assert_eq!(f.phase, FocusPhase::LongBreak);
        assert_eq!(f.completed_in_set, 0);
        // Pause/resume and skip.
        f.skip();
        assert_eq!(f.phase, FocusPhase::Focus);
        f.start(10_000_000);
        f.pause(10_060_000);
        assert_eq!(f.remaining_ms(99_000_000), 24 * 60_000);
        f.reset_set();
        assert_eq!(f.completed_total, 2); // totals kept
    }

    #[test]
    fn focus_restore_running_paused_and_finished_while_closed() {
        // Running, end still ahead: resumes counting from the
        // absolute end, not from a full phase.
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.start(0);
        let mut back = FocusSession::new(25, 5, 15, 4);
        let finished = back.restore_state(
            TimerState::Running,
            f.remaining_ms(600_000),
            f.ends_at_ms(),
            600_000,
        );
        assert_eq!(finished, None);
        assert_eq!(back.state, TimerState::Running);
        assert_eq!(back.remaining_ms(600_000), 15 * 60_000);
        assert_eq!(back.poll(25 * 60_000), Some(FocusPhase::Focus));

        // Paused: remaining time survives, clamped to the phase.
        let mut paused = FocusSession::new(25, 5, 15, 4);
        assert_eq!(
            paused.restore_state(TimerState::Paused, 7 * 60_000, None, 999_000),
            None
        );
        assert_eq!(paused.state, TimerState::Paused);
        assert_eq!(paused.remaining_ms(999_000), 7 * 60_000);
        paused.start(1_000_000);
        assert_eq!(paused.remaining_ms(1_060_000), 6 * 60_000);
        // Reconfiguring a paused phase clamps, never resets it.
        let mut clamped = FocusSession::new(25, 5, 15, 4);
        clamped.restore_state(TimerState::Paused, 20 * 60_000, None, 0);
        clamped.configure(10, 5, 15, 4);
        assert_eq!(clamped.remaining_ms(0), 10 * 60_000);

        // End passed while closed (even a week later): exactly
        // one phase completes, the break is armed but not
        // started, and no break/focus time is fabricated.
        let mut away = FocusSession::new(25, 5, 15, 2);
        away.completed_in_set = 1;
        let finished =
            away.restore_state(TimerState::Running, 0, Some(25 * 60_000), 7 * 86_400_000);
        assert_eq!(finished, Some(FocusPhase::Focus));
        assert_eq!(away.phase, FocusPhase::LongBreak);
        assert_eq!(away.state, TimerState::Idle);
        assert_eq!(away.completed_total, 1);
        assert_eq!(away.focused_ms_total, 25 * 60_000);
        assert_eq!(away.remaining_ms(7 * 86_400_000), 15 * 60_000);
        // A break that ended while closed arms Focus the same way.
        let mut brk = FocusSession::new(25, 5, 15, 4);
        brk.phase = FocusPhase::ShortBreak;
        assert_eq!(
            brk.restore_state(TimerState::Running, 0, Some(1), 2),
            Some(FocusPhase::ShortBreak)
        );
        assert_eq!(brk.phase, FocusPhase::Focus);
        assert_eq!(brk.completed_total, 0);
        // Idle/Finished restore as a fresh armed phase.
        let mut idle = FocusSession::new(25, 5, 15, 4);
        assert_eq!(idle.restore_state(TimerState::Finished, 0, None, 0), None);
        assert_eq!(idle.state, TimerState::Idle);
        assert_eq!(idle.remaining_ms(0), 25 * 60_000);
    }

    #[test]
    fn timer_restore_states() {
        let running = CountdownTimer::restore(
            1,
            "Tea",
            180_000,
            TimerState::Running,
            0,
            Some(200_000),
            100_000,
        );
        assert_eq!(running.state, TimerState::Running);
        assert_eq!(running.remaining_ms(100_000), 100_000);
        let expired = CountdownTimer::restore(
            1,
            "Tea",
            180_000,
            TimerState::Running,
            0,
            Some(50_000),
            100_000,
        );
        assert_eq!(expired.state, TimerState::Finished);
        let paused = CountdownTimer::restore(2, "Egg", 60_000, TimerState::Paused, 30_000, None, 0);
        assert_eq!(paused.remaining_ms(999), 30_000);
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(parse_duration("90").unwrap(), 90_000);
        assert_eq!(parse_duration("90s").unwrap(), 90_000);
        assert_eq!(parse_duration("5m").unwrap(), 300_000);
        assert_eq!(parse_duration("1h30m").unwrap(), 5_400_000);
        assert_eq!(parse_duration("2 min 30 sec").unwrap(), 150_000);
        assert_eq!(parse_duration("1:30").unwrap(), 90_000);
        assert_eq!(parse_duration("1:02:03").unwrap(), 3_723_000);
        assert_eq!(parse_duration("1.5m").unwrap(), 90_000);
        assert!(parse_duration("").is_err());
        assert!(parse_duration("0").is_err());
        assert!(parse_duration("5x").is_err());
        assert!(parse_duration("1:99").is_err());
        assert!(parse_duration("30d").is_err());
        // Hostile input is capped before allocation/echo.
        assert!(parse_duration(&"1m".repeat(500)).is_err());
        assert!(parse_duration("5m\u{7}").is_err());
    }

    #[test]
    fn lap_stats_and_timer_extend() {
        let mut sw = Stopwatch::new();
        sw.start(0);
        sw.lap(10_000);
        sw.lap(22_000);
        sw.lap(33_000);
        let (fast, slow, mean, _sd) = sw.lap_stats().unwrap();
        assert_eq!((fast, slow, mean), (10_000, 12_000, 11_000));
        assert_eq!(sw.lap_deltas_ms(), vec![0, 2000, 1000]);
        assert_eq!(sw.projected_total_ms(10), Some(110_000));
        let mut t = CountdownTimer::new(1, "Tea", 60_000);
        t.start(0);
        assert_eq!(t.extend(10_000, 60_000), 110_000);
        t.pause(10_000);
        assert_eq!(t.extend(99_000, 30_000), 140_000);
        assert!((t.remaining_fraction(99_000) - 140.0 / 150.0).abs() < 0.01);
    }

    #[test]
    fn pinned_first_is_stable_and_stopwatch_restores() {
        let all: Vec<&WorldCity> = WORLD_CITIES.iter().collect();
        let pinned = vec!["Tokyo".to_string(), "London".to_string(), "Atlantis".into()];
        let ordered = pinned_first(all.clone(), &pinned);
        // Pinned group keeps pin order (Tokyo pinned first),
        // then the rest in catalogue order.
        assert_eq!(ordered[0].name, "Tokyo");
        assert_eq!(ordered[1].name, "London");
        assert_eq!(ordered[2].name, "Pago Pago");
        assert_eq!(ordered.len(), all.len());
        assert_eq!(pinned_first(all.clone(), &[]), all);
        // Running stopwatch restores and keeps counting.
        let mut sw = Stopwatch::new();
        sw.start(1_000);
        sw.lap(11_000);
        let back = Stopwatch::restore(sw.accumulated_ms(), sw.started_at_ms(), sw.laps.clone());
        assert!(back.is_running());
        assert_eq!(back.elapsed_ms(21_000), 20_000);
        assert_eq!(back.laps.len(), 1);
        // Paused restore freezes at the accumulated time.
        let paused = Stopwatch::restore(5_000, None, Vec::new());
        assert_eq!(paused.elapsed_ms(999_000), 5_000);
    }

    #[test]
    fn alarm_dst_aware_trigger() {
        let ny = WORLD_CITIES.iter().find(|c| c.name == "New York").unwrap();
        let alarm = Alarm::new(1, "Wake", 7, 30);
        // Sat 7 Mar 2026 12:00 EST; next 07:30 is Sun 8 Mar,
        // after spring-forward, so 07:30 EDT = 11:30 UTC (not
        // 12:30 UTC as a fixed -5 offset would give).
        let sat_noon_est = crate::time::unix_from_civil(
            &crate::time::Civil {
                year: 2026,
                month: 3,
                day: 7,
                hour: 12,
                minute: 0,
                second: 0,
                weekday: 6,
            },
            -300,
        );
        let next = alarm.next_trigger_in_city(sat_noon_est, ny).unwrap();
        let c = civil_from_unix(next, -240);
        assert_eq!((c.day, c.hour, c.minute), (8, 7, 30));
        assert_eq!(search_cities("york").len(), 1);
        assert_eq!(search_cities("").len(), WORLD_CITIES.len());
        assert!(search_cities("atlantis").is_empty());
    }
    #[test]
    fn extreme_values_saturate_or_refuse_instead_of_wrapping() {
        let mut sw = Stopwatch::restore(i64::MAX - 10, Some(0), Vec::new());
        assert_eq!(sw.elapsed_ms(i64::MAX), i64::MAX);
        sw.pause(i64::MAX);
        assert_eq!(sw.accumulated_ms(), i64::MAX);
        let mut t = CountdownTimer::new(1, "huge", i64::MAX);
        t.start(i64::MAX - 5);
        assert_eq!(t.ends_at_ms(), Some(i64::MAX));
        assert_eq!(t.extend(i64::MAX, i64::MAX), 0);
        let mut a = Alarm::new(1, "x", 7, 30);
        // Over-cap snooze minutes refuse instead of
        // clamping/saturating to i64::MAX (proof 18).
        a.snooze(i64::MAX - 10, i64::MAX);
        assert_eq!(a.snooze_until_unix, None);
        assert_eq!(a.next_trigger(i64::MAX - 10, 840), None);
        a.snooze_until_unix = None;
        assert_eq!(a.next_trigger(i64::MAX, 840), None);
        assert!(!a.triggered_between(i64::MIN, i64::MAX, 840));
        assert!(parse_duration("999999999999999999h").is_err());
        assert!(parse_duration("999999999999999999:00").is_err());
        assert!(parse_duration("1h 999999999999999999m").is_err());
        assert_eq!(parse_duration("7d").unwrap(), 7 * 86_400_000);
        // Duplicate lap at same total is not a zero lap.
        let mut sw = Stopwatch::new();
        sw.start(0);
        assert!(sw.lap(1000).is_some());
        assert!(sw.lap(1000).is_none());
    }
    #[test]
    fn catalogue_is_sorted_unique_and_sane() {
        assert!(
            WORLD_CITIES.len() >= 80,
            "catalogue shrank: {}",
            WORLD_CITIES.len()
        );
        let mut names: Vec<&str> = WORLD_CITIES.iter().map(|c| c.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), WORLD_CITIES.len(), "duplicate city names");
        let mut prev = i32::MIN;
        for c in WORLD_CITIES {
            assert!(
                c.offset_min >= prev,
                "catalogue not west-to-east at {}",
                c.name
            );
            prev = c.offset_min;
            assert!((-720..=840).contains(&c.offset_min), "offset {}", c.name);
            assert!((-90.0..=90.0).contains(&c.lat_deg), "lat {}", c.name);
            assert!((-180.0..=180.0).contains(&c.lon_deg), "lon {}", c.name);
            // Standard offset within ~2h of solar time for the
            // longitude, catching transposed digits (the
            // dateline pair Kiritimati +14 / Apia +13 at
            // negative longitudes are the known exceptions).
            if c.name != "Kiritimati" && c.name != "Apia" {
                let solar_min = c.lon_deg * 4.0;
                assert!(
                    (c.offset_min as f64 - solar_min).abs() <= 150.0,
                    "{} offset {} vs solar {solar_min:.0}",
                    c.name,
                    c.offset_min
                );
            }
        }
        // Half/quarter-hour offsets present.
        for (name, off) in [
            ("St. John's", -210),
            ("Tehran", 210),
            ("Kabul", 270),
            ("Kathmandu", 345),
            ("Yangon", 390),
            ("Adelaide", 570),
        ] {
            let c = WORLD_CITIES.iter().find(|c| c.name == name).unwrap();
            assert_eq!(c.offset_min, off, "{name}");
        }
    }

    #[test]
    fn search_is_accent_and_alias_aware() {
        for q in ["sao paulo", "São Paulo", "SAO"] {
            assert!(
                search_cities(q).iter().any(|c| c.name == "Sao Paulo"),
                "query {q}"
            );
        }
        assert!(search_cities("bogotá").iter().any(|c| c.name == "Bogota"));
        assert!(search_cities("nyc").iter().any(|c| c.name == "New York"));
        assert!(search_cities("uk").iter().any(|c| c.name == "London"));
        assert!(search_cities("hk").iter().any(|c| c.name == "Hong Kong"));
        assert!(search_cities("bombay").iter().any(|c| c.name == "Mumbai"));
        // Short alias prefix must not flood: "la" finds Los
        // Angeles (and cities containing "la"), not everything.
        let la = search_cities("la");
        assert!(la.iter().any(|c| c.name == "Los Angeles"));
        assert!(
            la.len() < WORLD_CITIES.len() / 2,
            "la flooded: {}",
            la.len()
        );
    }
    #[test]
    fn repeating_timer_cycles_without_drift() {
        let mut t = CountdownTimer::new(1, "Intervals", 60_000);
        t.set_cycles_total(3);
        t.start(0);
        assert!(!t.poll(59_999));
        assert!(t.poll(60_000));
        assert_eq!((t.cycles_done, t.state), (1, TimerState::Running));
        assert_eq!(t.remaining_ms(60_000), 60_000);
        // Late poll at 150s: cycle 2 ended at 120s, cycle 3
        // has 30s left (no drift from the late poll).
        assert!(t.poll(150_000));
        assert_eq!(t.cycles_done, 2);
        assert_eq!(t.remaining_ms(150_000), 30_000);
        assert!(t.poll(180_000));
        assert_eq!((t.cycles_done, t.state), (3, TimerState::Finished));
        assert!(!t.poll(240_000));
        // Restarting a finished repeating timer resets cycles.
        t.start(300_000);
        assert_eq!(t.cycles_done, 0);
        // Sleep through everything: one finish, all cycles done.
        assert!(t.poll(300_000 + 10 * 60_000));
        assert_eq!((t.cycles_done, t.state), (3, TimerState::Finished));
        // Ordinary timer unchanged.
        let mut one = CountdownTimer::new(2, "Tea", 1_000);
        one.start(0);
        assert!(one.poll(1_000));
        assert_eq!(one.state, TimerState::Finished);
    }

    #[test]
    fn focus_daily_totals_roll_over() {
        let mut f = FocusSession::new(25, 5, 15, 4);
        f.start(0);
        assert_eq!(f.poll_on_day(25 * 60_000, 20_000), Some(FocusPhase::Focus));
        assert_eq!(f.today_totals(20_000), (1, 25 * 60_000));
        assert_eq!(f.today_totals(20_001), (0, 0));
        // Break, then next focus completes next day: daily
        // totals reset, lifetime totals keep growing.
        f.skip_on_day(20_000);
        f.start(30 * 60_000);
        assert_eq!(f.poll_on_day(55 * 60_000, 20_001), Some(FocusPhase::Focus));
        assert_eq!(f.today_totals(20_001), (1, 25 * 60_000));
        assert_eq!(f.completed_total, 2);
        assert_eq!(f.focused_ms_total, 50 * 60_000);
        // Skipped focus does not count toward today.
        f.skip_on_day(20_001);
        f.skip_on_day(20_001);
        assert_eq!(f.today_totals(20_001), (1, 25 * 60_000));
    }

    #[test]
    fn stopwatch_lap_export() {
        let mut sw = Stopwatch::new();
        assert_eq!(sw.laps_csv(), "lap,lap_ms,total_ms\n");
        assert_eq!(sw.laps_text(), "");
        sw.start(0);
        sw.lap(12_340);
        sw.lap(22_340);
        assert_eq!(
            sw.laps_csv(),
            "lap,lap_ms,total_ms\n1,12340,12340\n2,10000,22340\n"
        );
        let text = sw.laps_text();
        assert!(text.contains("Lap 1:"), "{text}");
        assert!(text.contains("(slowest)"), "{text}");
        assert!(text.contains("(fastest)"), "{text}");
    }
}

// ---------- Leap-3: insights, policies, programs, export ----------

/// Deeper stopwatch lap analysis than `lap_stats`: median and
/// p90 pace, a consistency score, and first-half vs second-half
/// trend (negative split = second half faster).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LapInsights {
    pub count: usize,
    pub median_ms: i64,
    /// 90th-percentile lap (nearest-rank), ms.
    pub p90_ms: i64,
    /// 100 = metronome, lower = more variable. Derived from the
    /// coefficient of variation (stdev / mean), clamped 0..=100.
    pub consistency_percent: f64,
    pub first_half_avg_ms: Option<i64>,
    pub second_half_avg_ms: Option<i64>,
    /// Second-half average minus first-half average; negative
    /// means speeding up. `None` with fewer than two laps.
    pub trend_ms: Option<i64>,
    pub negative_split: bool,
}

impl Stopwatch {
    pub fn lap_insights(&self) -> Option<LapInsights> {
        // Forged/inconsistent laps (including zero laps,
        // which lap() can never record) get no insights.
        if self.laps.is_empty() || !self.laps_consistent() {
            return None;
        }
        let mut sorted: Vec<i64> = self.laps.iter().map(|l| l.lap_ms).collect();
        sorted.sort_unstable();
        let n = sorted.len();
        let median_ms = if n % 2 == 1 {
            sorted[n / 2]
        } else {
            ((sorted[n / 2 - 1] as i128 + sorted[n / 2] as i128) / 2) as i64
        };
        // Nearest-rank p90: ceil(0.9 * n), 1-based.
        let rank = ((9 * n) as f64 / 10.0).ceil() as usize;
        let p90_ms = sorted[rank.clamp(1, n) - 1];
        let (_, _, mean, stdev) = self.lap_stats()?;
        let consistency_percent = if mean > 0 {
            (100.0 * (1.0 - stdev as f64 / mean as f64)).clamp(0.0, 100.0)
        } else {
            100.0
        };
        let (first_half_avg_ms, second_half_avg_ms, trend_ms) = if n >= 2 {
            let half = n / 2;
            let avg = |laps: &[Lap]| -> i64 {
                (laps.iter().map(|l| l.lap_ms as i128).sum::<i128>() / laps.len() as i128) as i64
            };
            let first = avg(&self.laps[..half]);
            let second = avg(&self.laps[half..]);
            (Some(first), Some(second), Some(second - first))
        } else {
            (None, None, None)
        };
        Some(LapInsights {
            count: n,
            median_ms,
            p90_ms,
            consistency_percent,
            first_half_avg_ms,
            second_half_avg_ms,
            trend_ms,
            negative_split: trend_ms.map(|t| t < 0).unwrap_or(false),
        })
    }

    /// Lap indices fastest-first (ties keep lap order).
    pub fn lap_rankings(&self) -> Vec<usize> {
        if !self.laps_consistent() {
            return Vec::new();
        }
        let mut laps: Vec<&Lap> = self.laps.iter().collect();
        laps.sort_by_key(|l| (l.lap_ms, l.index));
        laps.iter().map(|l| l.index).collect()
    }

    /// Projected total range for `target_laps`: average pace
    /// plus/minus one stdev per lap still to run, on top of the
    /// time already banked. `None` before the first lap or when
    /// the target is already reached.
    pub fn projected_finish_range_ms(&self, target_laps: usize) -> Option<(i64, i64)> {
        if !self.laps_consistent() {
            return None;
        }
        let (_, _, mean, stdev) = self.lap_stats()?;
        let remaining = target_laps.checked_sub(self.laps.len())?;
        if remaining == 0 {
            return None;
        }
        let banked = self.laps.last().map(|l| l.total_ms).unwrap_or(0);
        // `remaining as i64` wraps negative for absurd
        // targets, inverting the range below the banked time.
        let rem = i64::try_from(remaining).ok()?;
        let low = banked.saturating_add(mean.saturating_sub(stdev).max(0).saturating_mul(rem));
        let high = banked.saturating_add(mean.saturating_add(stdev).saturating_mul(rem));
        Some((low, high))
    }
}

/// Snooze-escalation policy: the first snoozes get the full
/// base interval, later ones shrink (halving, floor 1 minute)
/// so a repeatedly-snoozed alarm gets harder to ignore, and
/// after `max_snoozes` no further snooze is offered — the
/// caller should keep ringing or dismiss. Pure policy: the
/// snooze count lives with the caller (the store format is
/// unchanged), this type only decides intervals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnoozePolicy {
    pub base_minutes: i64,
    pub max_snoozes: u32,
    /// Snoozes granted at full base length before shrinking.
    pub full_length_snoozes: u32,
}

impl Default for SnoozePolicy {
    fn default() -> Self {
        Self {
            base_minutes: 5,
            max_snoozes: 3,
            full_length_snoozes: 1,
        }
    }
}

impl SnoozePolicy {
    pub fn new(base_minutes: i64, max_snoozes: u32, full_length_snoozes: u32) -> Self {
        Self {
            base_minutes: base_minutes.clamp(1, 120),
            max_snoozes: max_snoozes.clamp(1, 20),
            full_length_snoozes: full_length_snoozes.min(20),
        }
    }

    /// Minutes for the next snooze after `snoozes_so_far`, or
    /// `None` when the policy is exhausted.
    fn is_valid(&self) -> bool {
        // Public fields may be hand-set forged: a policy
        // outside the constructor's ranges grants nothing
        // instead of clamping into a plausible grant
        // (proof 18).
        (1..=120).contains(&self.base_minutes)
            && (1..=20).contains(&self.max_snoozes)
            && self.full_length_snoozes <= 20
    }

    pub fn next_minutes(&self, snoozes_so_far: u32) -> Option<i64> {
        if !self.is_valid() || snoozes_so_far >= self.max_snoozes {
            return None;
        }
        // The first `full_length_snoozes` grants are full
        // length; each grant after that halves once more.
        let shrink_steps = (snoozes_so_far + 1).saturating_sub(self.full_length_snoozes.max(1));
        let mut minutes = self.base_minutes.clamp(1, 120);
        for _ in 0..shrink_steps.min(30) {
            minutes = (minutes / 2).max(1);
        }
        Some(minutes.max(1))
    }

    pub fn remaining_snoozes(&self, snoozes_so_far: u32) -> u32 {
        if self.is_valid() {
            self.max_snoozes.saturating_sub(snoozes_so_far)
        } else {
            0
        }
    }

    /// Total minutes of sleep bought by `count` snoozes under
    /// this policy (capped at `max_snoozes`).
    pub fn total_minutes(&self, count: u32) -> i64 {
        (0..count.min(if self.is_valid() { self.max_snoozes } else { 0 }))
            .filter_map(|i| self.next_minutes(i))
            .sum()
    }

    pub fn urgency_label(&self, snoozes_so_far: u32) -> &'static str {
        match self.remaining_snoozes(snoozes_so_far) {
            0 => "no snoozes left",
            1 => "last snooze",
            _ if snoozes_so_far == 0 => "first snooze",
            _ => "snoozing again",
        }
    }

    /// Apply the next snooze to `alarm`; returns the minutes
    /// granted, or `None` (alarm untouched) when exhausted.
    pub fn apply(&self, alarm: &mut Alarm, now_unix: i64, snoozes_so_far: u32) -> Option<i64> {
        let minutes = self.next_minutes(snoozes_so_far)?;
        // A grant landing exactly on the existing snooze
        // is still a grant: refusal is decided by the
        // resulting instant, not by inequality with the
        // previous value (proof 19).
        let expected = now_unix
            .checked_add(minutes * 60)
            .filter(|until| (1..=crate::persist::MAX_UNIX_SECS).contains(until))?;
        if !alarm.enabled || !alarm.is_valid_time() {
            return None;
        }
        let before = alarm.snooze_until_unix;
        alarm.snooze(now_unix, minutes);
        if alarm.snooze_until_unix == Some(expected) {
            Some(minutes)
        } else {
            alarm.snooze_until_unix = before;
            None
        }
    }
}

/// Two alarms due close together: a likely accidental double
/// booking (or a deliberate backup alarm the user may want to
/// confirm). Triggers are Unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlarmCollision {
    pub first_id: u64,
    pub second_id: u64,
    pub first_trigger: i64,
    pub second_trigger: i64,
    pub gap_secs: i64,
}

/// Adjacent upcoming occurrences from *different* alarms that
/// land within `within_secs` of each other, scanning
/// `window_secs` ahead (clamped to 7 days; `within_secs`
/// clamped 0..=3600). Same-alarm repeats never collide with
/// themselves. Soonest first.
pub fn alarm_collisions(
    alarms: &[Alarm],
    now_unix: i64,
    offset_min: i32,
    window_secs: i64,
    within_secs: i64,
) -> Vec<AlarmCollision> {
    let window = window_secs.clamp(0, 7 * 86_400);
    let within = within_secs.clamp(0, 3600);
    let horizon = now_unix.saturating_add(window);
    // Filter before the cap: disabled/invalid-time alarms
    // never trigger, and snoozed alarms may contribute no
    // in-window occurrence, so taking 512 raw alarms first
    // let a prefix of them hide every real collision
    // behind it (proof rounds 8 and 12). The cap counts
    // alarms that actually contribute in-window
    // occurrences; total scanning stays bounded.
    let mut occurrences: Vec<(i64, u64)> = Vec::new();
    let mut contributing = 0usize;
    // No raw-prefix cap: 4096 snoozed alarms ahead of a
    // colliding pair hid the collision entirely (proof
    // 17). Contributing alarms stay capped at 512.
    for alarm in alarms.iter().filter(|a| a.enabled && a.is_valid_time()) {
        if contributing >= 512 {
            break;
        }
        // Snoozed past the horizon: every occurrence (the
        // snooze, then the resumed schedule) is past it too,
        // so generating the trigger stream is pure waste on
        // a hostile slice (proof 18).
        if alarm.snooze_until_unix.is_some_and(|u| u > horizon) {
            continue;
        }
        let in_window: Vec<i64> = alarm
            .upcoming_triggers(now_unix, offset_min, MAX_PLAN_ENTRIES)
            .into_iter()
            .filter(|t| *t <= horizon)
            .collect();
        if !in_window.is_empty() {
            contributing += 1;
            occurrences.extend(in_window.into_iter().map(|t| (t, alarm.id)));
        }
    }
    occurrences.sort_unstable();
    occurrences
        .windows(2)
        .filter(|w| w[0].1 != w[1].1 && w[1].0.saturating_sub(w[0].0) <= within)
        .map(|w| AlarmCollision {
            first_id: w[0].1,
            second_id: w[1].1,
            first_trigger: w[0].0,
            second_trigger: w[1].0,
            gap_secs: w[1].0.saturating_sub(w[0].0),
        })
        .collect()
}

/// One named segment of an interval program (work/rest,
/// cook/rest, presentation sections...). Unlike timer repeat
/// cycles, segments may all differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntervalSegment {
    pub label: String,
    pub duration_ms: i64,
}

pub const MAX_INTERVAL_SEGMENTS: usize = 64;

/// A fixed sequence of named countdown segments. Pure
/// timeline math: the caller drives a timer/stopwatch and
/// asks where `elapsed_ms` falls. No persistence yet — a
/// program is rebuilt from its definition, like timer
/// presets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntervalProgram {
    segments: Vec<IntervalSegment>,
}

impl IntervalProgram {
    /// Non-positive segments are dropped; at most
    /// [`MAX_INTERVAL_SEGMENTS`] are kept. Labels are trimmed
    /// and blank ones become `Segment N`.
    pub fn new(segments: Vec<IntervalSegment>) -> Self {
        let segments = segments
            .into_iter()
            .filter(|s| s.duration_ms > 0)
            .take(MAX_INTERVAL_SEGMENTS)
            .enumerate()
            .map(|(i, s)| IntervalSegment {
                label: {
                    let label = s.label.trim();
                    if label.is_empty() {
                        format!("Segment {}", i + 1)
                    } else {
                        label.chars().take(80).collect()
                    }
                },
                // Cap segment length (366 days, the store's
                // timer cap) so totals/boundaries cannot
                // saturate into a plausible timeline whose
                // later segments are unreachable (proof 12).
                duration_ms: s.duration_ms.min(366 * 24 * 3600 * 1000),
            })
            .collect();
        Self { segments }
    }

    /// Work/rest rounds with no rest after the final round
    /// (Tabata-style). Rounds clamp to 1..=32.
    pub fn rounds(rounds: u32, work_ms: i64, rest_ms: i64) -> Self {
        if work_ms <= 0 {
            // Rests exist only between kept work segments:
            // a rest-only program is not a program.
            return Self::default();
        }
        let rounds = rounds.clamp(1, 32);
        let mut segments = Vec::new();
        for round in 1..=rounds {
            segments.push(IntervalSegment {
                label: format!("Work {round}"),
                duration_ms: work_ms,
            });
            if round < rounds && rest_ms > 0 {
                segments.push(IntervalSegment {
                    label: format!("Rest {round}"),
                    duration_ms: rest_ms,
                });
            }
        }
        Self::new(segments)
    }

    pub fn segments(&self) -> &[IntervalSegment] {
        &self.segments
    }

    pub fn total_ms(&self) -> i64 {
        self.segments
            .iter()
            .fold(0i64, |acc, s| acc.saturating_add(s.duration_ms))
    }

    /// Cumulative end instant of each segment, ms from start.
    pub fn boundaries_ms(&self) -> Vec<i64> {
        let mut cursor = 0i64;
        self.segments
            .iter()
            .map(|s| {
                cursor = cursor.saturating_add(s.duration_ms);
                cursor
            })
            .collect()
    }

    /// Where `elapsed_ms` falls: `(segment index, ms elapsed
    /// in segment, ms remaining in segment)`. `None` before
    /// the start, at/after the end, or for an empty program.
    pub fn segment_at(&self, elapsed_ms: i64) -> Option<(usize, i64, i64)> {
        if elapsed_ms < 0 {
            return None;
        }
        let mut cursor = 0i64;
        for (i, segment) in self.segments.iter().enumerate() {
            let end = cursor.saturating_add(segment.duration_ms);
            if elapsed_ms < end {
                return Some((i, elapsed_ms - cursor, end - elapsed_ms));
            }
            cursor = end;
        }
        None
    }

    /// 0.0..=1.0 through the whole program.
    pub fn progress(&self, elapsed_ms: i64) -> f32 {
        let total = self.total_ms();
        if total <= 0 {
            return 1.0;
        }
        (elapsed_ms as f32 / total as f32).clamp(0.0, 1.0)
    }

    /// `Work 1 0:20 · Rest 1 0:10 · ... (total 3:50)` summary
    /// for cards and share text. Empty program: empty string.
    pub fn summary_text(&self) -> String {
        if self.segments.is_empty() {
            return String::new();
        }
        let parts: Vec<String> = self
            .segments
            .iter()
            .map(|s| {
                format!(
                    "{} {}",
                    s.label,
                    crate::time::format_duration_ms(s.duration_ms, false)
                )
            })
            .collect();
        format!(
            "{} (total {})",
            parts.join(" · "),
            crate::time::format_duration_ms(self.total_ms(), false)
        )
    }
}

/// Daily focus-goal progress derived from the session's
/// today totals (no new persisted state).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FocusGoalProgress {
    pub goal_sessions: u32,
    pub done_today: u32,
    pub remaining_sessions: u32,
    pub focused_ms_today: i64,
    /// 0..=100, capped at 100 once the goal is met.
    pub percent: f64,
    pub already_met: bool,
    /// When the goal session would finish (Unix ms) if phases
    /// run back to back from `now_ms` — the same
    /// earliest-finish honesty as `FocusSession::plan`.
    /// `None` when already met.
    pub eta_ms: Option<i64>,
}

impl FocusSession {
    pub fn goal_progress(
        &self,
        local_day: i64,
        goal_sessions: u32,
        now_ms: i64,
    ) -> FocusGoalProgress {
        let goal_sessions = goal_sessions.clamp(1, 48);
        let (done_today, focused_ms_today) = self.today_totals(local_day);
        let remaining_sessions = goal_sessions.saturating_sub(done_today);
        let eta_ms = if remaining_sessions == 0 {
            None
        } else {
            // At most two plan entries per remaining session
            // (focus + break). The goal is clamped to 48
            // sessions, so an internal projection past the
            // public plan cap is bounded (<= 98 entries) and
            // the ETA is the goal's real finish, not the
            // capped plan's last focus end.
            let mut focus_seen = 0u32;
            let mut eta = None;
            for entry in self.plan_capped(now_ms, remaining_sessions as usize * 2 + 2) {
                if entry.phase == FocusPhase::Focus {
                    focus_seen += 1;
                    eta = Some(entry.ends_at_ms);
                    if focus_seen >= remaining_sessions {
                        break;
                    }
                }
            }
            eta
        };
        FocusGoalProgress {
            goal_sessions,
            done_today,
            remaining_sessions,
            focused_ms_today,
            percent: (done_today as f64 / goal_sessions as f64 * 100.0).min(100.0),
            already_met: remaining_sessions == 0,
            eta_ms,
        }
    }

    /// Focus vs break milliseconds across the next `count`
    /// planned phases (back-to-back projection, see `plan`).
    pub fn plan_focus_break_ms(&self, now_ms: i64, count: usize) -> (i64, i64) {
        let mut focus_ms = 0i64;
        let mut break_ms = 0i64;
        for entry in self.plan(now_ms, count) {
            let span = entry.ends_at_ms.saturating_sub(entry.starts_at_ms).max(0);
            match entry.phase {
                FocusPhase::Focus => focus_ms = focus_ms.saturating_add(span),
                FocusPhase::ShortBreak | FocusPhase::LongBreak => {
                    break_ms = break_ms.saturating_add(span)
                }
            }
        }
        (focus_ms, break_ms)
    }
}

/// Most alarms one calendar export carries, however many a
/// hostile host hands in (the agent cap is 200; this is the
/// model-level backstop).
pub const MAX_ICS_ALARMS: usize = 512;
/// Most alarms one export will even inspect (the persist
/// cap): beyond it the calendar is empty rather than
/// collecting/sorting an unbounded hostile slice before
/// the event cap applies (proof 17).
pub const MAX_ICS_INPUT_ALARMS: usize = 4096;
/// Label characters kept in one exported SUMMARY.
const MAX_ICS_LABEL_CHARS: usize = 1024;

fn ics_escape(text: &str) -> String {
    // A CRLF pair is one newline, not two; a lone CR is also
    // a newline. Other controls are dropped, so a label can
    // never inject a raw content line.
    let text = text.replace("\r\n", "\n");
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' | '\r' => out.push_str("\\n"),
            c if c.is_control() => {}
            // Bidi/zero-width/tag format characters are
            // dropped like the agent/persist label rules:
            // exported raw they spoof the SUMMARY in other
            // calendar clients (proof 18).
            '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}' => {}
            c => out.push(c),
        }
    }
    out
}

/// SUMMARY value for an alarm: truncated, escaped, and never
/// empty (a blank or control-only label reads as "Alarm").
fn ics_summary(alarm: &Alarm) -> String {
    let label: String = alarm.label.chars().take(MAX_ICS_LABEL_CHARS).collect();
    let escaped = ics_escape(&label);
    if escaped.trim().is_empty() {
        "Alarm".to_string()
    } else {
        escaped
    }
}

/// RFC 5545 line folding: no physical line over 75 octets;
/// continuations start with one space. Folds on character
/// boundaries only, so multi-byte labels survive intact.
fn ics_fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        let mut col = 0usize;
        for c in line.chars() {
            let w = c.len_utf8();
            if col + w > 75 {
                out.push_str("\r\n ");
                col = 1;
            }
            out.push(c);
            col += w;
        }
        out.push_str("\r\n");
    }
    out
}

/// `YYYYMMDDTHHMMSSZ`, or `None` outside the four-digit
/// year range iCalendar date-times can express.
fn ics_utc(unix: i64) -> Option<String> {
    let c = civil_from_unix(unix, 0);
    (0..=9999).contains(&c.year).then(|| {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            c.year, c.month, c.day, c.hour, c.minute, c.second
        )
    })
}

fn ics_local(unix: i64, offset_min: i32) -> Option<String> {
    let c = civil_from_unix(unix, offset_min);
    (0..=9999).contains(&c.year).then(|| {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}",
            c.year, c.month, c.day, c.hour, c.minute, c.second
        )
    })
}

fn ics_offset(offset_min: i32) -> String {
    let sign = if offset_min < 0 { '-' } else { '+' };
    let a = offset_min.unsigned_abs();
    format!("{sign}{:02}{:02}", a / 60, a % 60)
}

fn ics_byday(alarm: &Alarm) -> String {
    const BYDAY: [&str; 7] = ["SU", "MO", "TU", "WE", "TH", "FR", "SA"];
    BYDAY
        .iter()
        .zip(alarm.days.iter())
        .filter(|(_, on)| **on)
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(",")
}

/// `BYDAY` for a UTC-anchored `DTSTART`: the alarm's local
/// weekdays shifted by the UTC/local weekday difference at
/// the trigger instant (Monday 07:00 at UTC+14 is Sunday
/// 17:00 UTC, so the weekly rule must say `SU`, or importers
/// ring on Tuesday local). The offset is fixed for this
/// export, so the shift is the same every week. The
/// TZID-anchored export keeps the local days (`ics_byday`).
fn ics_byday_utc(alarm: &Alarm, trigger_unix: i64, offset_min: i32) -> String {
    const BYDAY: [&str; 7] = ["SU", "MO", "TU", "WE", "TH", "FR", "SA"];
    let utc_weekday = civil_from_unix(trigger_unix, 0).weekday as i64;
    let local_weekday = civil_from_unix(trigger_unix, offset_min).weekday as i64;
    let shift = utc_weekday - local_weekday;
    (0..7i64)
        .filter(|utc_day| alarm.days[(utc_day - shift).rem_euclid(7) as usize])
        .map(|utc_day| BYDAY[utc_day as usize])
        .collect::<Vec<_>>()
        .join(",")
}

/// UID for the `occurrence`-th alarm sharing an id in one
/// export: the first keeps the plain form, duplicates get a
/// suffix so UIDs stay unique within the calendar.
fn ics_uid(alarm: &Alarm, occurrence: usize) -> String {
    if occurrence == 0 {
        format!("crabby-clock-alarm-{}@crabbyfiles", alarm.id)
    } else {
        format!(
            "crabby-clock-alarm-{}-{}@crabbyfiles",
            alarm.id,
            occurrence + 1
        )
    }
}

fn alarm_ics_with_uid(alarm: &Alarm, now_unix: i64, offset_min: i32, uid: &str) -> Option<String> {
    let trigger = alarm.next_trigger(now_unix, offset_min)?;
    let snoozed = alarm
        .snooze_until_unix
        .map(|s| s > now_unix)
        .unwrap_or(false);
    let mut out = String::new();
    out.push_str("BEGIN:VEVENT\r\n");
    out.push_str(&format!("UID:{uid}\r\n"));
    out.push_str(&format!("DTSTAMP:{}\r\n", ics_utc(now_unix)?));
    out.push_str(&format!("DTSTART:{}\r\n", ics_utc(trigger)?));
    if alarm.repeats() && !snoozed {
        out.push_str(&format!(
            "RRULE:FREQ=WEEKLY;BYDAY={}\r\n",
            ics_byday_utc(alarm, trigger, offset_min)
        ));
    }
    out.push_str(&format!("SUMMARY:{}\r\n", ics_summary(alarm)));
    out.push_str("END:VEVENT\r\n");
    Some(ics_fold(&out))
}

/// One alarm as an iCalendar `VEVENT`. `DTSTART` is the next
/// trigger in UTC; a repeating alarm also gets a weekly
/// `RRULE` with `BYDAY`. Honest limit: the rule is anchored
/// in UTC, so across a DST change the imported event can sit
/// an hour off the local wall-clock time — Crabby Clock
/// itself always rings at the local time. A snoozed alarm
/// exports as the single snooze occurrence (no rule), and a
/// disabled or invalid alarm exports nothing (`None`), as
/// does an instant outside the four-digit year range.
pub fn alarm_ics(alarm: &Alarm, now_unix: i64, offset_min: i32) -> Option<String> {
    alarm_ics_with_uid(alarm, now_unix, offset_min, &ics_uid(alarm, 0))
}

/// All enabled alarms as one iCalendar calendar, soonest
/// trigger first, at most [`MAX_ICS_ALARMS`] events. Empty
/// (but valid) calendar when none are enabled or `now_unix`
/// is outside the expressible year range.
pub fn alarms_ics(alarms: &[Alarm], now_unix: i64, offset_min: i32) -> String {
    let mut out = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//CrabbyFiles//Crabby Clock//EN\r\n",
    );
    if ics_utc(now_unix).is_some() && alarms.len() <= MAX_ICS_INPUT_ALARMS {
        let mut enabled: Vec<&Alarm> = alarms.iter().filter(|a| a.enabled).collect();
        enabled.sort_by_key(|a| a.next_trigger(now_unix, offset_min).unwrap_or(i64::MAX));
        let mut seen: std::collections::BTreeMap<u64, usize> = Default::default();
        for alarm in enabled.into_iter().take(MAX_ICS_ALARMS) {
            let occurrence = {
                let entry = seen.entry(alarm.id).or_insert(0);
                let occurrence = *entry;
                *entry += 1;
                occurrence
            };
            if let Some(event) =
                alarm_ics_with_uid(alarm, now_unix, offset_min, &ics_uid(alarm, occurrence))
            {
                out.push_str(&event);
            }
        }
    }
    out.push_str("END:VCALENDAR\r\n");
    ics_fold(&out)
}

/// `VTIMEZONE` for a world-clock city built from the DST
/// engine's actual transitions: an initial observance plus
/// one observance per transition from a year before `now`
/// (clamped to the modelled era, so a city whose era starts
/// inside the look-back window still exports its coming
/// observances) to eleven years after. Explicit onsets, not
/// an RRULE guess, so abolished and permanent-offset regimes
/// (Mexico, Brazil, Paraguay) export exactly as the engine
/// computes them. Beyond the last listed onset the final
/// offset holds, which matches the engine only until the
/// next real transition — the eleven-year horizon is the
/// honest limit of the export.
fn ics_vtimezone(city: &WorldCity, now_unix: i64) -> (String, String) {
    let slug: String = city
        .name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let tzid = format!("Crabby-Clock/{slug}");
    let coverage = crate::dst::coverage_start_for_city(city);
    let from = now_unix.saturating_sub(400 * 86_400).max(coverage);
    let to = from
        .max(now_unix)
        .saturating_add(11 * 366 * 86_400)
        .min(253_402_300_799);
    let transitions = crate::dst::transitions_between(city, from, to);
    let mut out = String::from("BEGIN:VTIMEZONE\r\n");
    out.push_str(&format!("TZID:{tzid}\r\n"));
    let (mut offset, dst) = crate::dst::effective_offset(city, from);
    let observance = |out: &mut String, onset_unix: i64, from_off: i32, to_off: i32, dst: bool| {
        let Some(onset) = ics_local(onset_unix, from_off) else {
            return;
        };
        out.push_str(if dst {
            "BEGIN:DAYLIGHT\r\n"
        } else {
            "BEGIN:STANDARD\r\n"
        });
        // DTSTART is the local wall time at onset read with
        // the offset in force before the transition.
        out.push_str(&format!("DTSTART:{onset}\r\n"));
        out.push_str(&format!("TZOFFSETFROM:{}\r\n", ics_offset(from_off)));
        out.push_str(&format!("TZOFFSETTO:{}\r\n", ics_offset(to_off)));
        out.push_str(&format!("TZNAME:UTC{}\r\n", ics_offset(to_off)));
        out.push_str(if dst {
            "END:DAYLIGHT\r\n"
        } else {
            "END:STANDARD\r\n"
        });
    };
    observance(&mut out, from, offset, offset, dst);
    for (instant, dst_after) in transitions {
        let (new_offset, _) = crate::dst::effective_offset(city, instant);
        observance(&mut out, instant, offset, new_offset, dst_after);
        offset = new_offset;
    }
    out.push_str("END:VTIMEZONE\r\n");
    (tzid, out)
}

/// Next wall-clock occurrence of `alarm` in `city` after
/// `now_unix`: `(trigger unix, local year, month, day)`. The
/// date is chosen by resolving each candidate local date
/// against the DST engine, so the exported DTSTART weekday
/// always matches the alarm's BYDAY set even across a
/// transition (a fixed-offset trigger can land on the wrong
/// local date). Gap times resolve to the transition instant
/// and fold times to the first occurrence, matching
/// `next_trigger_in_city`; the DTSTART wall time itself is
/// the alarm's, which RFC 5545 reads with the pre-transition
/// offset for gap/fold times.
fn next_wall_occurrence(
    alarm: &Alarm,
    now_unix: i64,
    city: &WorldCity,
) -> Option<(i64, i64, u32, u32)> {
    if !alarm.is_valid_time() {
        return None;
    }
    if let Some(snooze) = alarm.snooze_until_unix {
        if snooze > now_unix {
            let (off, _) = crate::dst::effective_offset(city, snooze);
            let date = civil_from_unix(snooze, off);
            return Some((snooze, date.year, date.month, date.day));
        }
    }
    // Pre-coverage wall occurrences are standard time
    // presented as fact (proof 17); a snooze above is an
    // absolute instant and still exports.
    let (offset, _) = crate::dst::effective_offset_checked(city, now_unix)?;
    let today = now_unix
        .saturating_add(offset as i64 * 60)
        .div_euclid(86_400);
    for ahead in -1..8i64 {
        let day = today.checked_add(ahead)?;
        if alarm.repeats() && !alarm.days[weekday_from_days(day) as usize] {
            continue;
        }
        let date = civil_from_unix(day.checked_mul(86_400)?, 0);
        let resolved = crate::dst::resolve_local(
            city,
            date.year,
            date.month,
            date.day,
            alarm.hour,
            alarm.minute,
            0,
        )?;
        let trigger = match resolved {
            crate::dst::LocalResolution::Unique(t) => t,
            crate::dst::LocalResolution::Ambiguous(first, _) => first,
            crate::dst::LocalResolution::Nonexistent(t) => t,
        };
        if trigger > now_unix {
            return Some((trigger, date.year, date.month, date.day));
        }
    }
    None
}

/// All enabled alarms as one iCalendar calendar anchored to
/// `city`'s local wall time, with a `VTIMEZONE` from the DST
/// engine. Unlike [`alarms_ics`] (UTC-anchored), a weekly
/// rule here keeps ringing at the alarm's wall-clock time
/// across DST changes in any importer that honours
/// `VTIMEZONE`. A snoozed alarm exports as its single snooze
/// occurrence. Sorted soonest trigger first, at most
/// [`MAX_ICS_ALARMS`] events; an out-of-range `now_unix`
/// yields an empty calendar rather than a bogus DTSTAMP.
pub fn alarms_ics_tz(alarms: &[Alarm], now_unix: i64, city: &WorldCity) -> String {
    let mut out = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//CrabbyFiles//Crabby Clock//EN\r\n",
    );
    // A forged city (impossible offset for its DST rule, or
    // an unbounded name echoed into the TZID) must not mint
    // a VTIMEZONE with an impossible TZOFFSET (proof 13).
    if ics_utc(now_unix).is_none()
        || alarms.len() > MAX_ICS_INPUT_ALARMS
        || city.name.len() > 128
        || !crate::dst::valid_std_offset(crate::dst::rule_for_city(city), city.offset_min)
    {
        out.push_str("END:VCALENDAR\r\n");
        return ics_fold(&out);
    }
    let mut enabled: Vec<(&Alarm, (i64, i64, u32, u32))> = alarms
        .iter()
        .filter(|a| a.enabled)
        // A wall occurrence in year 10000 cannot be a
        // four-digit DTSTART (proof 18).
        .filter_map(|a| {
            next_wall_occurrence(a, now_unix, city)
                .filter(|occ| (0..=9999).contains(&occ.1))
                .map(|occ| (a, occ))
        })
        .collect();
    enabled.sort_by_key(|(_, (trigger, ..))| *trigger);
    let (tzid, vtimezone) = ics_vtimezone(city, now_unix);
    out.push_str(&vtimezone);
    let mut seen: std::collections::BTreeMap<u64, usize> = Default::default();
    for (alarm, (trigger, year, month, day)) in enabled.into_iter().take(MAX_ICS_ALARMS) {
        let occurrence = {
            let entry = seen.entry(alarm.id).or_insert(0);
            let occurrence = *entry;
            *entry += 1;
            occurrence
        };
        let snoozed = alarm
            .snooze_until_unix
            .map(|s| s > now_unix)
            .unwrap_or(false);
        out.push_str("BEGIN:VEVENT\r\n");
        out.push_str(&format!("UID:{}\r\n", ics_uid(alarm, occurrence)));
        out.push_str(&format!(
            "DTSTAMP:{}\r\n",
            ics_utc(now_unix).unwrap_or_default()
        ));
        if snoozed {
            let (off, _) = crate::dst::effective_offset(city, trigger);
            let Some(local) = ics_local(trigger, off) else {
                // Roll back the partial event.
                let cut = out.rfind("BEGIN:VEVENT\r\n").unwrap_or(out.len());
                out.truncate(cut);
                continue;
            };
            out.push_str(&format!("DTSTART;TZID={tzid}:{local}\r\n"));
        } else {
            out.push_str(&format!(
                "DTSTART;TZID={tzid}:{year:04}{month:02}{day:02}T{:02}{:02}00\r\n",
                alarm.hour, alarm.minute
            ));
            if alarm.repeats() {
                out.push_str(&format!("RRULE:FREQ=WEEKLY;BYDAY={}\r\n", ics_byday(alarm)));
            }
        }
        out.push_str(&format!("SUMMARY:{}\r\n", ics_summary(alarm)));
        out.push_str("END:VEVENT\r\n");
    }
    out.push_str("END:VCALENDAR\r\n");
    ics_fold(&out)
}

#[cfg(test)]
mod leap3_tests {
    use super::*;

    // Tue 2026-12-15 17:05:30 at UTC-5 (demo instant).
    const DEMO_NOW: i64 = 1_797_372_330;

    fn stopwatch_with_laps(laps_ms: &[i64]) -> Stopwatch {
        let mut sw = Stopwatch::new();
        sw.start(0);
        let mut total = 0;
        for lap in laps_ms {
            total += lap;
            sw.lap(total);
        }
        sw
    }

    #[test]
    fn lap_insights_median_trend_consistency() {
        let sw = stopwatch_with_laps(&[12_000, 11_000, 10_000, 9_000]);
        let insights = sw.lap_insights().unwrap();
        assert_eq!(insights.count, 4);
        assert_eq!(insights.median_ms, 10_500);
        assert_eq!(insights.p90_ms, 12_000);
        assert_eq!(insights.first_half_avg_ms, Some(11_500));
        assert_eq!(insights.second_half_avg_ms, Some(9_500));
        assert_eq!(insights.trend_ms, Some(-2_000));
        assert!(insights.negative_split);
        assert!(insights.consistency_percent > 80.0);
        assert_eq!(sw.lap_rankings(), vec![4, 3, 2, 1]);
        // Identical laps: perfect consistency, no trend.
        let even = stopwatch_with_laps(&[10_000, 10_000, 10_000]);
        let insights = even.lap_insights().unwrap();
        assert_eq!(insights.median_ms, 10_000);
        assert_eq!(insights.consistency_percent, 100.0);
        assert_eq!(insights.trend_ms, Some(0));
        assert!(!insights.negative_split);
        // Single lap and empty stopwatch.
        let one = stopwatch_with_laps(&[5_000]);
        assert_eq!(one.lap_insights().unwrap().trend_ms, None);
        assert!(Stopwatch::new().lap_insights().is_none());
        assert!(Stopwatch::new().lap_rankings().is_empty());
    }

    #[test]
    fn projected_finish_range_brackets_average() {
        let sw = stopwatch_with_laps(&[10_000, 12_000]);
        let (low, high) = sw.projected_finish_range_ms(4).unwrap();
        // Banked 22s + 2 laps at 11s avg = 44s inside the range.
        assert!(low <= 44_000 && high >= 44_000, "{low}..{high}");
        assert!(low < high);
        assert_eq!(sw.projected_finish_range_ms(2), None); // reached
        assert_eq!(Stopwatch::new().projected_finish_range_ms(4), None);
    }

    #[test]
    fn snooze_policy_escalates_and_exhausts() {
        let policy = SnoozePolicy::new(10, 4, 1);
        assert_eq!(policy.next_minutes(0), Some(10));
        assert_eq!(policy.next_minutes(1), Some(5));
        assert_eq!(policy.next_minutes(2), Some(2));
        assert_eq!(policy.next_minutes(3), Some(1));
        assert_eq!(policy.next_minutes(4), None);
        assert_eq!(policy.total_minutes(4), 18);
        assert_eq!(policy.total_minutes(99), 18);
        assert_eq!(policy.remaining_snoozes(3), 1);
        assert_eq!(policy.urgency_label(0), "first snooze");
        assert_eq!(policy.urgency_label(3), "last snooze");
        assert_eq!(policy.urgency_label(4), "no snoozes left");
        let mut alarm = Alarm::new(1, "Wake", 7, 0);
        assert_eq!(policy.apply(&mut alarm, DEMO_NOW, 1), Some(5));
        assert_eq!(alarm.snooze_until_unix, Some(DEMO_NOW + 300));
        assert_eq!(policy.apply(&mut alarm, DEMO_NOW, 4), None);
        assert_eq!(alarm.snooze_until_unix, Some(DEMO_NOW + 300)); // untouched
                                                                   // Constructor clamps hostile values.
        let clamped = SnoozePolicy::new(0, 0, 99);
        assert_eq!(clamped.base_minutes, 1);
        assert_eq!(clamped.max_snoozes, 1);
    }

    #[test]
    fn alarm_collisions_find_close_pairs_only() {
        let mut wake = Alarm::new(1, "Wake", 7, 0);
        wake.days = [true; 7];
        let mut backup = Alarm::new(2, "Backup", 7, 5);
        backup.days = [true; 7];
        let mut far = Alarm::new(3, "Gym", 9, 0);
        far.days = [true; 7];
        let alarms = vec![wake, backup, far];
        let collisions = alarm_collisions(&alarms, DEMO_NOW, -300, 86_400, 600);
        assert_eq!(collisions.len(), 1);
        assert_eq!((collisions[0].first_id, collisions[0].second_id), (1, 2));
        assert_eq!(collisions[0].gap_secs, 300);
        // A tighter threshold finds nothing; disabled alarms
        // never collide.
        assert!(alarm_collisions(&alarms, DEMO_NOW, -300, 86_400, 299).is_empty());
        let mut off = alarms.clone();
        off[1].enabled = false;
        assert!(alarm_collisions(&off, DEMO_NOW, -300, 86_400, 600).is_empty());
        assert!(alarm_collisions(&[], DEMO_NOW, -300, 86_400, 600).is_empty());
    }

    #[test]
    fn interval_program_timeline() {
        let program = IntervalProgram::rounds(8, 20_000, 10_000);
        assert_eq!(program.segments().len(), 15); // no trailing rest
        assert_eq!(program.total_ms(), 8 * 20_000 + 7 * 10_000);
        assert_eq!(program.boundaries_ms()[0], 20_000);
        assert_eq!(program.segment_at(0), Some((0, 0, 20_000)));
        assert_eq!(program.segment_at(25_000), Some((1, 5_000, 5_000)));
        assert_eq!(program.segment_at(program.total_ms()), None);
        assert_eq!(program.segment_at(-1), None);
        assert_eq!(program.progress(0), 0.0);
        assert_eq!(program.progress(program.total_ms()), 1.0);
        assert!(program.summary_text().contains("Work 1"));
        assert!(program.summary_text().contains("(total"));
        // Junk segments are dropped, blank labels named.
        let custom = IntervalProgram::new(vec![
            IntervalSegment {
                label: "  ".into(),
                duration_ms: 60_000,
            },
            IntervalSegment {
                label: "Skip".into(),
                duration_ms: 0,
            },
        ]);
        assert_eq!(custom.segments().len(), 1);
        assert_eq!(custom.segments()[0].label, "Segment 1");
        assert_eq!(IntervalProgram::default().summary_text(), "");
        assert_eq!(IntervalProgram::default().progress(5), 1.0);
    }

    #[test]
    fn focus_goal_progress_and_plan_split() {
        let mut focus = FocusSession::new(25, 5, 15, 4);
        focus.completed_today = 3;
        focus.focused_ms_today = 3 * 25 * 60_000;
        focus.today_stamp = 20_000;
        let now_ms = DEMO_NOW * 1000;
        let goal = focus.goal_progress(20_000, 4, now_ms);
        assert_eq!(goal.done_today, 3);
        assert_eq!(goal.remaining_sessions, 1);
        assert_eq!(goal.percent, 75.0);
        assert!(!goal.already_met);
        // One focus phase back to back from now.
        assert_eq!(goal.eta_ms, Some(now_ms + 25 * 60_000));
        let met = focus.goal_progress(20_000, 3, now_ms);
        assert!(met.already_met);
        assert_eq!(met.eta_ms, None);
        assert_eq!(met.percent, 100.0);
        // Stale stamp: yesterday does not count toward today.
        assert_eq!(focus.goal_progress(20_001, 4, now_ms).done_today, 0);
        let (focus_ms, break_ms) = focus.plan_focus_break_ms(now_ms, 3);
        assert_eq!(focus_ms, 2 * 25 * 60_000);
        assert_eq!(break_ms, 5 * 60_000);
    }

    #[test]
    fn alarm_ics_export() {
        let mut wake = Alarm::new(7, "Wake, up; now", 7, 30);
        wake.days = [false, true, true, true, true, true, false];
        let ics = alarm_ics(&wake, DEMO_NOW, -300).unwrap();
        assert!(ics.contains("BEGIN:VEVENT\r\n"), "{ics}");
        assert!(ics.contains("UID:crabby-clock-alarm-7@crabbyfiles\r\n"));
        assert!(ics.contains("RRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\n"));
        assert!(ics.contains("SUMMARY:Wake\\, up\\; now\r\n"));
        // Next trigger Wed 07:30 at UTC-5 = 12:30 UTC.
        assert!(ics.contains("DTSTART:20261216T123000Z\r\n"), "{ics}");
        // One-shot: no rule. Snoozed repeat: single occurrence.
        let once = Alarm::new(8, "Flight", 5, 45);
        assert!(!alarm_ics(&once, DEMO_NOW, -300).unwrap().contains("RRULE"));
        let mut snoozed = wake.clone();
        snoozed.snooze_until_unix = Some(DEMO_NOW + 600);
        let ics = alarm_ics(&snoozed, DEMO_NOW, -300).unwrap();
        assert!(!ics.contains("RRULE"));
        // Disabled exports nothing; calendar wrapper is valid
        // even when empty.
        let mut off = wake.clone();
        off.enabled = false;
        assert_eq!(alarm_ics(&off, DEMO_NOW, -300), None);
        let calendar = alarms_ics(&[off], DEMO_NOW, -300);
        assert!(calendar.starts_with("BEGIN:VCALENDAR\r\n"));
        assert!(calendar.ends_with("END:VCALENDAR\r\n"));
        assert!(!calendar.contains("VEVENT"));
        let calendar = alarms_ics(&[wake, once], DEMO_NOW, -300);
        assert_eq!(calendar.matches("BEGIN:VEVENT").count(), 2);
    }

    #[test]
    fn alarm_ics_tz_wall_clock_and_folding() {
        let ny = WORLD_CITIES.iter().find(|c| c.name == "New York").unwrap();
        let mut wake = Alarm::new(7, "Wake", 7, 30);
        wake.days = [false, true, true, true, true, true, false];
        let ics = alarms_ics_tz(&[wake.clone()], DEMO_NOW, ny);
        // VTIMEZONE with explicit observances from the DST
        // engine: EST -0500 winter, EDT -0400 summer.
        assert!(ics.contains("BEGIN:VTIMEZONE\r\n"), "{ics}");
        assert!(ics.contains("TZID:Crabby-Clock/New-York\r\n"));
        assert!(ics.contains("TZOFFSETTO:-0500\r\n"));
        assert!(ics.contains("TZOFFSETTO:-0400\r\n"));
        assert!(ics.contains("BEGIN:DAYLIGHT\r\n"));
        // DTSTART is wall time with TZID, not UTC, so the
        // weekly rule survives the March spring-forward.
        assert!(
            ics.contains("DTSTART;TZID=Crabby-Clock/New-York:20261216T073000\r\n"),
            "{ics}"
        );
        assert!(ics.contains("RRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\n"));
        // Spring-forward onset: DTSTART 02:00 read at -0500.
        assert!(ics.contains("DTSTART:20270314T020000\r\n"), "{ics}");
        // No-DST city: single standard observance, no DAYLIGHT.
        let tokyo = WORLD_CITIES.iter().find(|c| c.name == "Tokyo").unwrap();
        let ics = alarms_ics_tz(&[wake], DEMO_NOW, tokyo);
        assert!(ics.contains("TZOFFSETTO:+0900\r\n"));
        assert!(!ics.contains("BEGIN:DAYLIGHT"));
        // Long multi-byte labels fold at 75 octets on char
        // boundaries and unfold back to the original line.
        let long = Alarm::new(9, "réveil ".repeat(30), 6, 0);
        let ics = alarm_ics(&long, DEMO_NOW, -300).unwrap();
        assert!(ics.lines().all(|l| l.len() <= 75), "{ics}");
        let unfolded = ics.replace("\r\n ", "");
        assert!(unfolded.contains(&format!("SUMMARY:{}", "réveil ".repeat(30))));
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330; // 2026-12-15 17:05:30 at UTC-5

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }

    #[test]
    fn proof_hostile_alarm_fields_refused() {
        for (hour, minute) in [(24, 0), (23, 60), (u32::MAX, u32::MAX), (100, 100)] {
            let mut alarm = Alarm::new(1, "X", 7, 30);
            alarm.hour = hour;
            alarm.minute = minute;
            alarm.days = [true; 7];
            assert_eq!(alarm.next_trigger(NOW, -300), None, "{hour}:{minute}");
            assert!(!alarm.triggered_between(NOW, NOW + 7 * 86_400, -300));
            assert_eq!(alarm.next_trigger_in_city(NOW, city("Kyiv")), None);
            assert_eq!(alarm.time_label(), "--:--");
            assert_eq!(alarm_ics(&alarm, NOW, -300), None);
            assert!(alarm.upcoming_triggers(NOW, -300, 4).is_empty());
        }
        // Extreme instants: no overflow in city resolution.
        let alarm = Alarm::new(1, "X", 7, 30);
        assert_eq!(alarm.next_trigger_in_city(i64::MAX, city("Kyiv")), None);
        assert_eq!(alarm.next_trigger_in_city(i64::MIN, city("Kyiv")), None);
        assert_eq!(alarm.next_trigger(i64::MAX, i32::MAX), None);
        assert_eq!(alarm.next_trigger(i64::MIN, i32::MIN), None);
    }

    #[test]
    fn proof_timer_poll_huge_cycles_terminates() {
        // Hand-set hostile cycle count with the end saturated
        // at i64::MAX: poll must compute, not iterate 4B times.
        let mut timer = CountdownTimer::new(1, "X", 1);
        timer.cycles_total = u32::MAX;
        timer.start(i64::MAX - 10);
        assert!(timer.poll(i64::MAX));
        assert_eq!(timer.state, TimerState::Finished);
        // Ordinary multi-cycle burn-through still exact.
        let mut timer = CountdownTimer::new(1, "X", 1000);
        timer.set_cycles_total(5);
        timer.start(0);
        assert!(timer.poll(2500));
        assert_eq!(timer.cycles_done, 2);
        assert_eq!(timer.remaining_ms(2500), 500);
        assert!(timer.poll(5000));
        assert_eq!(timer.state, TimerState::Finished);
        assert_eq!(timer.cycles_done, 5);
    }

    #[test]
    fn proof_focus_snooze_stopwatch_hostile_fields() {
        let mut focus = FocusSession::default();
        focus.focus_minutes = i64::MAX;
        assert!(focus.phase_duration_ms() > 0);
        assert!(focus.phase_duration_ms() <= 7 * 24 * 3600 * 1000);
        focus.completed_in_set = u32::MAX;
        focus.cycles_before_long = u32::MAX;
        focus.skip(); // must not overflow completed_in_set
        let policy = SnoozePolicy {
            base_minutes: i64::MIN,
            max_snoozes: u32::MAX,
            full_length_snoozes: u32::MAX,
        };
        // Forged policy fields grant nothing (proof 18).
        assert_eq!(policy.next_minutes(0), None);
        assert_eq!(policy.total_minutes(u32::MAX), 0);
        assert_eq!(policy.remaining_snoozes(0), 0);
        let mut sw = Stopwatch::new();
        sw.start(0);
        sw.lap(10_000);
        // Proof round 6: overflow is None, not a saturated
        // plausible projection.
        assert_eq!(sw.projected_total_ms(usize::MAX), None);
    }

    #[test]
    fn proof_ics_injection_bounds_and_duplicate_uids() {
        // Control-only label still yields a SUMMARY; CRLF in a
        // label is one escaped newline, never a raw line break
        // or an injected property.
        let evil = Alarm::new(1, "\u{0}\u{1}\u{7}", 7, 30);
        let ics = alarm_ics(&evil, NOW, -300).unwrap();
        assert!(ics.contains("SUMMARY:Alarm\r\n"), "{ics}");
        let evil = Alarm::new(2, "Wake\r\nBEGIN:VEVENT\r\nUID:evil", 7, 30);
        let ics = alarm_ics(&evil, NOW, -300).unwrap();
        assert_eq!(ics.matches("\r\nBEGIN:VEVENT\r\n").count(), 0, "{ics}");
        assert!(ics.starts_with("BEGIN:VEVENT\r\n"), "{ics}");
        assert!(
            ics.contains("SUMMARY:Wake\\nBEGIN:VEVENT\\nUID:evil"),
            "{ics}"
        );
        assert!(!ics.contains("\r\nUID:evil"));
        // Overlong labels are truncated, lines still fold.
        let long = Alarm::new(3, "x".repeat(100_000), 7, 30);
        let ics = alarm_ics(&long, NOW, -300).unwrap();
        assert!(ics.len() < 4096, "{}", ics.len());
        assert!(ics.lines().all(|l| l.len() <= 75));
        // Duplicate alarm ids get distinct UIDs.
        let a = Alarm::new(7, "A", 7, 30);
        let b = Alarm::new(7, "B", 8, 30);
        let cal = alarms_ics(&[a.clone(), b.clone()], NOW, -300);
        let uids: Vec<&str> = cal.lines().filter(|l| l.starts_with("UID:")).collect();
        assert_eq!(uids.len(), 2, "{cal}");
        assert_ne!(uids[0], uids[1], "{cal}");
        let cal = alarms_ics_tz(&[a, b], NOW, city("Kyiv"));
        let uids: Vec<&str> = cal.lines().filter(|l| l.starts_with("UID:")).collect();
        assert_eq!(uids.len(), 2, "{cal}");
        assert_ne!(uids[0], uids[1], "{cal}");
        // Export count is capped however many alarms are handed in.
        let many: Vec<Alarm> = (0..5000).map(|i| Alarm::new(i, "A", 7, 30)).collect();
        let cal = alarms_ics(&many, NOW, -300);
        assert!(cal.matches("BEGIN:VEVENT").count() <= 512);
        let cal = alarms_ics_tz(&many, NOW, city("Tokyo"));
        assert!(cal.matches("BEGIN:VEVENT").count() <= 512);
        // Out-of-range instants never emit a bogus DTSTAMP year.
        assert_eq!(alarm_ics(&Alarm::new(1, "A", 7, 30), i64::MAX, 0), None);
        assert_eq!(alarm_ics(&Alarm::new(1, "A", 7, 30), i64::MIN, 0), None);
        for now in [i64::MIN, i64::MAX] {
            let cal = alarms_ics(&[Alarm::new(1, "A", 7, 30)], now, 0);
            assert!(!cal.contains("VEVENT"), "{cal}");
            let cal = alarms_ics_tz(&[Alarm::new(1, "A", 7, 30)], now, city("Kyiv"));
            assert!(!cal.contains("VEVENT"), "{cal}");
            assert!(cal.lines().all(|l| !l.starts_with("DTSTAMP")));
        }
    }

    #[test]
    fn proof_ics_vtimezone_pre_coverage_horizon() {
        // Nuuk in Jan 2024: the look-back window starts before
        // the modelled era, but the VTIMEZONE must still carry
        // the 2024 DST observances.
        let wake = Alarm::new(7, "Wake", 7, 30);
        let jan_2024 = 1_705_320_000; // 2024-01-15T12:00Z
        let ics = alarms_ics_tz(&[wake.clone()], jan_2024, city("Nuuk"));
        assert!(ics.contains("BEGIN:DAYLIGHT"), "{ics}");
        assert!(ics.contains("TZOFFSETTO:-0100"), "{ics}");
        // Asuncion after permanent adoption: no DAYLIGHT
        // observance is invented for the future.
        let ics = alarms_ics_tz(&[wake.clone()], NOW, city("Asuncion"));
        assert!(ics.contains("TZOFFSETTO:-0300"), "{ics}");
        assert!(!ics.contains("BEGIN:DAYLIGHT"), "{ics}");
        // Kyiv weekly alarm DTSTART weekday always matches a
        // BYDAY entry, sampled across both 2026 transitions.
        for (name, base) in [
            ("Kyiv", 1_774_000_000i64),
            ("Nuuk", 1_774_000_000),
            ("Asuncion", 1_727_000_000),
        ] {
            for day_offset in 0..14i64 {
                for hour in [0u32, 1, 2, 3, 23] {
                    let mut alarm = Alarm::new(9, "W", hour, 30);
                    alarm.days = [false, true, false, true, false, true, false];
                    let now = base + day_offset * 86_400;
                    let ics = alarms_ics_tz(&[alarm], now, city(name));
                    let dtstart = ics.lines().find(|l| l.starts_with("DTSTART;TZID")).unwrap();
                    let date = &dtstart[dtstart.len() - 15..dtstart.len() - 7];
                    let (y, m, d) = (
                        date[0..4].parse::<i64>().unwrap(),
                        date[4..6].parse::<u32>().unwrap(),
                        date[6..8].parse::<u32>().unwrap(),
                    );
                    let wd = weekday_from_days(days_from_civil(y, m, d));
                    assert!([1, 3, 5].contains(&wd), "{name} {dtstart}");
                    assert!(ics.contains("BYDAY=MO,WE,FR"), "{ics}");
                }
            }
        }
    }

    #[test]
    fn proof_alarm_collisions_bounded_input() {
        let many: Vec<Alarm> = (0..600)
            .map(|i| {
                let mut a = Alarm::new(i, "A", 7, 30);
                a.days = [true; 7];
                a
            })
            .collect();
        let collisions = alarm_collisions(&many, NOW, -300, 86_400, 0);
        assert!(collisions.len() <= 511, "{}", collisions.len());
        // Hostile window/within values clamp, never panic.
        let _ = alarm_collisions(&many, i64::MAX, i32::MAX, i64::MAX, i64::MAX);
        let _ = alarm_collisions(&many, i64::MIN, i32::MIN, i64::MIN, i64::MIN);
    }
}
