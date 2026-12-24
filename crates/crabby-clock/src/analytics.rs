//! Leap-5 depth bundle: analytics and calendar computation
//! that sit on top of the existing model/planner/dst engines.
//!
//! Five related areas, all pure and offline:
//!
//! 1. **Meeting planner** — scored candidate slots across
//!    world-clock cities with per-participant working windows
//!    and work days, DST-aware via `dst::effective_offset`,
//!    plus a "pain" score so recurring meetings can rotate the
//!    inconvenient hour fairly instead of always punishing the
//!    same timezone.
//! 2. **Adherence analytics** — streaks, met-day rates, best
//!    weekday and gap analysis over a day log (focus goals,
//!    alarm wake-ups, timer habits: the caller decides what a
//!    "planned/done" minute means).
//! 3. **Calendar computations** — Julian day numbers, ordinal
//!    dates, ISO week-date inverse, a synodic moon-phase
//!    approximation, and equinox/solstice estimates from a
//!    low-precision solar-longitude model.
//! 4. **Duration arithmetic** — business (working-time)
//!    seconds between instants, adding working minutes to an
//!    instant, and calendar age/countdown breakdowns.
//! 5. **Session-history statistics** — totals, completion
//!    rates, distribution percentiles, hour/weekday histograms
//!    and trend over recorded timer/stopwatch/focus sessions.
//!
//! Honest limits: moon phase is a mean-synodic approximation
//! (age within roughly half a day; it is not an ephemeris and
//! predicts no eclipse), season instants come from Meeus'
//! low-precision solar longitude (typically within tens of
//! minutes, not arc-second astronomy), meeting pain is a
//! stated heuristic, and adherence/session statistics only
//! describe the records handed in — nothing is collected or
//! persisted here. Every entry point bounds its inputs and
//! is panic-free on adversarial values (extreme integers,
//! NaN-producing magnitudes, oversized slices).

use std::collections::BTreeMap;

use crate::dst::{analytics_coverage_start, effective_offset, next_transition};
use crate::model::WorldCity;
use crate::planner::{CivilDate, MonthEndPolicy};
use crate::time::{
    checked_days_from_civil, civil_from_unix, day_of_year, days_in_year, weekday_from_days,
    weeks_in_iso_year,
};

/// Hard caps so a hostile or buggy caller cannot make any
/// function here allocate or iterate without bound.
pub const MAX_PARTICIPANTS: usize = 16;
pub const MAX_MEETING_DAYS: u32 = 31;
pub const MAX_DAY_LOGS: usize = 36_600; // ~100 years of days
pub const MAX_SESSION_RECORDS: usize = 100_000;
pub const MAX_SCHEDULE_HOLIDAYS: usize = 4_096;
/// Business-duration scans are capped at ~10 years of days.
pub const MAX_BUSINESS_SPAN_DAYS: i64 = 3_660;
/// Largest |unix| accepted by the calendar approximations
/// (year 9999), matching the rest of the crate.
pub const MAX_ANALYTICS_UNIX: i64 = 253_402_300_799;

fn unix_in_range(unix: i64) -> bool {
    (-62_167_219_200..=MAX_ANALYTICS_UNIX).contains(&unix) // year 0 ..= 9999
}

// ----------------------------------------------------------------
// 1. Meeting planner
// ----------------------------------------------------------------

/// One meeting participant: a world-clock city plus their
/// local working window. `work_start_min`/`work_end_min` are
/// minutes after local midnight (`0..=1440`, start < end;
/// overnight windows are deliberately not modelled — split
/// such a participant into two entries). `work_days` is
/// indexed 0 = Sunday, evaluated in the participant's local
/// date, so a Friday-evening slot in Tokyo that is already
/// Saturday there is rejected for a Mon–Fri participant.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Participant<'a> {
    pub city: &'a WorldCity,
    pub work_start_min: u32,
    pub work_end_min: u32,
    pub work_days: [bool; 7],
}

impl<'a> Participant<'a> {
    /// Mon–Fri, 09:00–17:00 local — the common default.
    pub fn standard(city: &'a WorldCity) -> Self {
        Self {
            city,
            work_start_min: 9 * 60,
            work_end_min: 17 * 60,
            work_days: [false, true, true, true, true, true, false],
        }
    }

    fn validate(&self) -> Result<(), String> {
        // A forged city (impossible offset for its DST rule,
        // absurd name echoed into errors) must not produce
        // plausible slots.
        if self.city.name.len() > 128
            || crate::dst::catalogue_offset_mismatch(self.city)
            || !crate::dst::valid_std_offset(
                crate::dst::rule_for_city(self.city),
                self.city.offset_min,
            )
            // Real offsets are quarter-hour multiples and
            // coordinates must be on Earth: a forged
            // "London" at +00:07, lat 91 produced plausible
            // slots (proof 16).
            || self.city.offset_min % 15 != 0
            || !self.city.lat_deg.is_finite()
            || !(-90.0..=90.0).contains(&self.city.lat_deg)
            || !self.city.lon_deg.is_finite()
            || !(-180.0..=180.0).contains(&self.city.lon_deg)
        {
            return Err("participant city is not a real catalogue city".into());
        }
        if self.work_start_min >= self.work_end_min || self.work_end_min > 1440 {
            return Err(format!(
                "{}: working window must satisfy start < end <= 24:00",
                self.city.name
            ));
        }
        if !self.work_days.iter().any(|d| *d) {
            return Err(format!("{}: no working days", self.city.name));
        }
        Ok(())
    }
}

/// Where a slot lands for one participant, local time.
#[derive(Clone, Debug, PartialEq)]
pub struct ParticipantLocal {
    pub city_name: &'static str,
    /// 0 = Sunday, in the participant's local date at slot start.
    pub weekday: u32,
    pub start_min: u32,
    pub end_min: u32,
    pub is_dst: bool,
    /// Inconvenience points for this participant (see
    /// [`meeting_pain`]); 0 is a comfortable core-hours slot.
    pub pain: u32,
}

/// One feasible meeting slot: inside every participant's
/// working window and work days for its whole duration.
#[derive(Clone, Debug, PartialEq)]
pub struct MeetingSlot {
    pub start_unix: i64,
    pub end_unix: i64,
    /// 100 minus total pain, floored at 0. Higher is better.
    pub score: u32,
    pub total_pain: u32,
    pub max_pain: u32,
    pub locals: Vec<ParticipantLocal>,
}

/// Inconvenience of a local start minute for a meeting of
/// `duration_min`: minutes of the meeting that fall before
/// 09:00 or after 17:00 local count double, minutes before
/// 07:00 or after 20:00 count quadruple. A stated heuristic
/// for ranking/rotation, not a physiological claim.
pub fn meeting_pain(local_start_min: u32, duration_min: u32) -> u32 {
    // 1440 is midnight (start of day), not a free slot; a
    // start beyond that is forged and saturates instead of
    // claiming a perfectly comfortable meeting.
    if local_start_min > 1440 {
        return u32::MAX;
    }
    let start = local_start_min % 1440;
    // Whole days contribute the same band total (3240);
    // the remainder is walked minute-by-minute across
    // midnight instead of truncating at 24:00, so a 23:00
    // meeting's post-midnight minutes are not free.
    let full_days = (duration_min / 1440) as u64;
    let mut pain = full_days.saturating_mul(3240);
    for i in 0..duration_min % 1440 {
        let m = (start + i) % 1440;
        pain += match m {
            0..=419 => 4,    // before 07:00
            420..=539 => 2,  // 07:00..09:00
            540..=1019 => 0, // 09:00..17:00 core
            1020..=1199 => 2,
            _ => 4, // from 20:00
        };
    }
    pain.min(u32::MAX as u64) as u32
}

/// Feasible, scored meeting slots for `participants` over the
/// `days` (1..=31) starting at `from_unix`, stepping candidate
/// starts by `step_min` (5..=240). At most `limit` slots are
/// returned (clamped 1..=200), best score first, then earliest.
/// Consecutive equal-score slots are all kept (the caller may
/// want the earliest of a plateau); ranking is stable.
///
/// A slot is feasible only if its *entire* duration sits in
/// every participant's window on a work day, judged on the
/// actual wall clock: a slot spanning a DST transition is
/// checked segment by segment (proof round 3: judging by the
/// start offset reported a spring-forward slot ending at a
/// nonexistent 02:30 and passed night-shift windows it
/// overran), and `end_min` is the wall-clock end minute.
pub fn plan_meetings(
    participants: &[Participant],
    from_unix: i64,
    days: u32,
    duration_min: u32,
    step_min: u32,
    limit: usize,
) -> Result<Vec<MeetingSlot>, String> {
    if participants.is_empty() {
        return Err("at least one participant is required".into());
    }
    if participants.len() > MAX_PARTICIPANTS {
        return Err(format!("at most {MAX_PARTICIPANTS} participants"));
    }
    for p in participants {
        p.validate()?;
    }
    if !(1..=MAX_MEETING_DAYS).contains(&days) {
        return Err(format!("days must be 1..={MAX_MEETING_DAYS}"));
    }
    if !(5..=720).contains(&duration_min) {
        return Err("duration must be 5..=720 minutes".into());
    }
    if !(5..=240).contains(&step_min) {
        return Err("step must be 5..=240 minutes".into());
    }
    if !unix_in_range(from_unix)
        || from_unix as i128 + days as i128 * 86_400 > MAX_ANALYTICS_UNIX as i128 + 1
    {
        // A horizon running past the supported range was
        // silently truncated to the final hour (proof 18).
        return Err("start instant out of supported range".into());
    }
    // Before a participant city's modelled era the unchecked
    // offset is standard time presented as fact (New York in
    // June 1950 was on daylight time); refuse the whole
    // horizon rather than plan on invented offsets, matching
    // `business_overlap`/`conversion_table`. Fixed-offset
    // cities have no era bound (`analytics_coverage_start`
    // is `None` for them).
    if participants
        .iter()
        .any(|p| analytics_coverage_start(p.city).is_some_and(|start| from_unix < start))
    {
        return Err("start instant is before a participant city's modelled DST era".into());
    }
    if !(1..=200).contains(&limit) {
        return Err("limit must be 1..=200".into());
    }
    let step_secs = step_min as i64 * 60;
    // Slots may not end past the supported instant range,
    // even when the requested horizon crosses it.
    let horizon = (from_unix + days as i64 * 86_400).min(MAX_ANALYTICS_UNIX + 1);
    // First candidate aligned to the step grid at/after from.
    let mut t = from_unix.div_euclid(step_secs) * step_secs;
    if t < from_unix {
        t += step_secs;
    }
    let mut slots = Vec::new();
    while t + duration_min as i64 * 60 <= horizon {
        if let Some(slot) = evaluate_slot(participants, t, duration_min) {
            slots.push(slot);
        }
        t += step_secs;
    }
    slots.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.max_pain.cmp(&b.max_pain))
            .then(a.start_unix.cmp(&b.start_unix))
    });
    slots.truncate(limit);
    Ok(slots)
}

fn evaluate_slot(
    participants: &[Participant],
    start_unix: i64,
    duration_min: u32,
) -> Option<MeetingSlot> {
    let mut locals = Vec::with_capacity(participants.len());
    let mut total_pain = 0u32;
    let mut max_pain = 0u32;
    for p in participants {
        let (offset, is_dst) = effective_offset(p.city, start_unix);
        let local = civil_from_unix(start_unix, offset);
        if !p.work_days[local.weekday as usize] {
            return None;
        }
        let start_min = local.hour * 60 + local.minute;
        if start_min < p.work_start_min {
            return None;
        }
        // Wall-clock end, segment by segment across any DST
        // transition inside the slot. Minutes are relative
        // to the local start day, so an end after local
        // midnight reads past 1440 and fails any same-day
        // window. Each segment must lie inside the window:
        // fall-back repeats an hour (both passes count),
        // spring-forward skips one (the end reads later).
        let end_unix = start_unix + duration_min as i64 * 60;
        let start_day = (start_unix + offset as i64 * 60).div_euclid(86_400);
        let wall_min = |unix: i64| -> i64 {
            let (off, _) = effective_offset(p.city, unix);
            let local_secs = unix + off as i64 * 60;
            (local_secs.div_euclid(86_400) - start_day) * 1440 + local_secs.rem_euclid(86_400) / 60
        };
        let mut segment_start = start_min as i64;
        let mut cursor = start_unix;
        let end_min = loop {
            match next_transition(p.city, cursor) {
                // A slot ending exactly at the transition is
                // judged on the wall time it traversed, not
                // the post-jump reading of its end instant:
                // fall-back would otherwise hide the repeated
                // hour it overran, spring-forward would
                // reject a slot that fit before the gap.
                Some((t, _)) if t == end_unix && t > cursor => {
                    break wall_min(t - 60) + 1;
                }
                Some((t, _)) if t > cursor && t < end_unix => {
                    // Segment ends at the transition instant;
                    // its wall end is the minute the clock
                    // jumps from.
                    if wall_min(t - 60) + 1 > p.work_end_min as i64 {
                        return None;
                    }
                    segment_start = wall_min(t);
                    if segment_start < p.work_start_min as i64 {
                        return None;
                    }
                    cursor = t;
                }
                _ => break wall_min(end_unix),
            }
        };
        if end_min > p.work_end_min as i64 || end_min < segment_start {
            return None;
        }
        let end_min = end_min as u32;
        let pain = meeting_pain(start_min, duration_min);
        total_pain = total_pain.saturating_add(pain);
        max_pain = max_pain.max(pain);
        locals.push(ParticipantLocal {
            city_name: p.city.name,
            weekday: local.weekday,
            start_min,
            end_min,
            is_dst,
            pain,
        });
    }
    Some(MeetingSlot {
        start_unix,
        end_unix: start_unix + duration_min as i64 * 60,
        score: 100u32.saturating_sub(total_pain),
        total_pain,
        max_pain,
        locals,
    })
}

/// Pick the slot that is fairest given pain already borne:
/// `history_pain[i]` is participant *i*'s accumulated pain
/// from past meetings. The winner minimises the worst-off
/// participant's new cumulative pain, then total cumulative
/// pain, then prefers the earlier slot. This is the rotation
/// rule for a recurring cross-timezone meeting: nobody is
/// permanently stuck with the 07:00 slot. `None` for no slots
/// or a history length that does not match the slots.
/// Structural consistency of a (possibly forged) slot:
/// totals/score agree with locals, the interval runs
/// forward, and local fields are possible minutes/weekday
/// (proof 18: end-before-start with weekday 99 won).
fn slot_is_consistent(slot: &MeetingSlot) -> bool {
    let total = slot
        .locals
        .iter()
        .fold(0u32, |acc, l| acc.saturating_add(l.pain));
    let max = slot.locals.iter().map(|l| l.pain).max().unwrap_or(0);
    slot.end_unix > slot.start_unix
        && unix_in_range(slot.start_unix)
        && unix_in_range(slot.end_unix)
        && slot.total_pain == total
        && slot.max_pain == max
        && slot.score == 100u32.saturating_sub(total)
        && slot.locals.iter().all(|l| {
            l.weekday <= 6
                && l.start_min < 1440
                && l.end_min > l.start_min
                && l.end_min <= 1440
                && !l.city_name.is_empty()
                && l.city_name.len() <= 128
        })
}

pub fn fairest_slot<'a>(slots: &'a [MeetingSlot], history_pain: &[u32]) -> Option<&'a MeetingSlot> {
    // Every slot must carry one local per history entry;
    // checking only the first let zip silently drop a later
    // slot's missing/extra participant (proof round 3).
    if slots
        .iter()
        .any(|slot| slot.locals.len() != history_pain.len())
    {
        return None;
    }
    // Forged slots whose fields contradict each other
    // must not win on locals alone (proof 16/18).
    if slots.iter().any(|slot| !slot_is_consistent(slot)) {
        return None;
    }
    slots.iter().min_by_key(|slot| {
        let mut worst = 0u64;
        let mut total = 0u64;
        for (local, past) in slot.locals.iter().zip(history_pain) {
            let cum = *past as u64 + local.pain as u64;
            worst = worst.max(cum);
            total += cum;
        }
        (worst, total, slot.start_unix)
    })
}

/// Total pain per participant across a chosen set of slots
/// (e.g. the next 8 weekly meetings), for fairness reporting.
/// A slot whose participant count differs from the first,
/// or whose totals contradict its locals, refuses the
/// whole answer (empty) rather than being silently
/// dropped from the fairness report (proof 17).
pub fn pain_totals(slots: &[MeetingSlot]) -> Vec<u32> {
    let Some(first) = slots.first() else {
        return Vec::new();
    };
    let mut totals = vec![0u32; first.locals.len()];
    for slot in slots {
        if slot.locals.len() != totals.len() || !slot_is_consistent(slot) {
            return Vec::new();
        }
        for (total, local) in totals.iter_mut().zip(&slot.locals) {
            *total = total.saturating_add(local.pain);
        }
    }
    totals
}

// ----------------------------------------------------------------
// 2. Adherence analytics
// ----------------------------------------------------------------

/// One day's plan vs. actual, in minutes. Multiple entries
/// for the same date are summed by [`summarize_adherence`].
/// Negative values are rejected there, not silently clamped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DayLog {
    pub date: CivilDate,
    pub planned_min: i64,
    pub done_min: i64,
}

/// Streak/adherence summary over a day log. A day is "met"
/// when `done >= planned` and `planned > 0`; a logged rest
/// day (`planned == 0`) neither extends nor breaks a streak,
/// and an unlogged day inside the logged range breaks one.
#[derive(Clone, Debug, PartialEq)]
pub struct AdherenceSummary {
    pub days_logged: usize,
    pub days_met: usize,
    pub days_missed: usize,
    pub rest_days: usize,
    pub total_planned_min: i64,
    pub total_done_min: i64,
    /// done/planned as a percentage, capped at 100; `None`
    /// when nothing was ever planned.
    pub adherence_pct: Option<f64>,
    /// Consecutive met days ending today, or yesterday if
    /// today is not (yet) met — a streak is not declared dead
    /// until a full day is missed.
    pub current_streak: u32,
    pub longest_streak: u32,
    /// Weekday (0 = Sunday) with the best met rate among
    /// weekdays with at least one planned day; ties go to the
    /// earliest weekday. `None` when nothing was planned.
    pub best_weekday: Option<u32>,
    /// Met rate per weekday (0 = Sunday); `None` entries had
    /// no planned days.
    pub weekday_met_rate: [Option<f64>; 7],
    /// Longest run of consecutive unlogged days strictly
    /// inside the logged range.
    pub longest_gap_days: u32,
    /// Mean done minutes per logged (non-rest) day.
    pub avg_done_min: f64,
    pub first_date: Option<CivilDate>,
    pub last_date: Option<CivilDate>,
}

/// Shared hostile-input gate for the adherence entry
/// points: a hand-built invalid date must be refused, not
/// merged into the epoch via `CivilDate::to_days`' fallback,
/// and minutes are capped so duplicate-date merging cannot
/// overflow (proof round 3: `rolling_met_rate` had neither
/// the cap nor the date check its sibling had).
fn validate_day_logs(logs: &[DayLog], today: CivilDate) -> Result<(), String> {
    if !today.is_valid() {
        return Err("today is not a valid date".into());
    }
    for log in logs {
        if !log.date.is_valid() {
            return Err("day log date is not a valid date".into());
        }
        // A future log cannot already be met: it credited
        // days_met/streak/adherence (proof round 12).
        if log.date > today {
            return Err(format!("day log date {} is in the future", log.date.iso()));
        }
        if log.planned_min < 0 || log.done_min < 0 {
            return Err(format!("negative minutes on {}", log.date.iso()));
        }
        if log.planned_min > 100_000 || log.done_min > 100_000 {
            return Err(format!("implausible minutes on {}", log.date.iso()));
        }
    }
    Ok(())
}

pub fn summarize_adherence(logs: &[DayLog], today: CivilDate) -> Result<AdherenceSummary, String> {
    if logs.len() > MAX_DAY_LOGS {
        return Err(format!("at most {MAX_DAY_LOGS} day logs"));
    }
    validate_day_logs(logs, today)?;
    // Merge duplicate dates; BTreeMap keeps day order.
    let mut by_day: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
    for log in logs {
        let entry = by_day.entry(log.date.to_days()).or_insert((0, 0));
        entry.0 += log.planned_min;
        entry.1 += log.done_min;
    }
    let met = |planned: i64, done: i64| planned > 0 && done >= planned;

    let mut days_met = 0usize;
    let mut days_missed = 0usize;
    let mut rest_days = 0usize;
    let mut total_planned = 0i64;
    let mut total_done = 0i64;
    let mut weekday_planned = [0u32; 7];
    let mut weekday_met = [0u32; 7];
    for (days, (planned, done)) in &by_day {
        total_planned += planned;
        total_done += done;
        if *planned == 0 {
            rest_days += 1;
            continue;
        }
        let wd = weekday_from_days(*days) as usize;
        weekday_planned[wd] += 1;
        if met(*planned, *done) {
            days_met += 1;
            weekday_met[wd] += 1;
        } else {
            days_missed += 1;
        }
    }

    // Streaks and gaps over the calendar span, rest days
    // transparent, unlogged/missed days breaking.
    let mut longest_streak = 0u32;
    let mut longest_gap = 0u32;
    {
        // Entry-to-entry arithmetic, not a day-by-day scan:
        // two logs at the calendar extremes would otherwise
        // walk ~7.3M days of BTree lookups.
        let mut run = 0u32;
        let mut prev_day: Option<i64> = None;
        for (day, (planned, done)) in &by_day {
            if let Some(prev) = prev_day {
                let unlogged = day - prev - 1;
                if unlogged > 0 {
                    longest_gap = longest_gap.max(unlogged as u32);
                    run = 0; // an unlogged day breaks a streak
                }
            }
            if *planned == 0 {
                // rest: transparent
            } else if met(*planned, *done) {
                run += 1;
                longest_streak = longest_streak.max(run);
            } else {
                run = 0;
            }
            prev_day = Some(*day);
        }
    }

    // Current streak: walk back from today (or yesterday when
    // today is unlogged/unmet), rest days transparent.
    let mut current_streak = 0u32;
    let mut cursor = today.to_days();
    let today_met = matches!(by_day.get(&cursor), Some((p, d)) if met(*p, *d));
    let today_rest = matches!(by_day.get(&cursor), Some((0, _)));
    if !today_met && !today_rest {
        cursor -= 1;
    }
    loop {
        match by_day.get(&cursor) {
            Some((0, _)) => cursor -= 1,
            Some((planned, done)) if met(*planned, *done) => {
                current_streak += 1;
                cursor -= 1;
            }
            _ => break,
        }
        // Bounded by the number of logged days plus rest days.
        if current_streak as usize > by_day.len() {
            break;
        }
    }

    let mut weekday_met_rate = [None; 7];
    let mut best_weekday = None;
    let mut best_rate = -1.0f64;
    for wd in 0..7 {
        if weekday_planned[wd] > 0 {
            let rate = weekday_met[wd] as f64 / weekday_planned[wd] as f64;
            weekday_met_rate[wd] = Some(rate);
            if rate > best_rate {
                best_rate = rate;
                best_weekday = Some(wd as u32);
            }
        }
    }

    let active_days = days_met + days_missed;
    Ok(AdherenceSummary {
        days_logged: by_day.len(),
        days_met,
        days_missed,
        rest_days,
        total_planned_min: total_planned,
        total_done_min: total_done,
        adherence_pct: if total_planned > 0 {
            Some((total_done as f64 / total_planned as f64 * 100.0).min(100.0))
        } else {
            None
        },
        current_streak,
        longest_streak,
        best_weekday,
        weekday_met_rate,
        longest_gap_days: longest_gap,
        avg_done_min: if active_days > 0 {
            // Done minutes on rest days count toward the total
            // but not this per-active-day average's numerator
            // would understate; use total_done deliberately.
            total_done as f64 / active_days as f64
        } else {
            0.0
        },
        first_date: by_day.keys().next().and_then(|d| CivilDate::from_days(*d)),
        last_date: by_day
            .keys()
            .next_back()
            .and_then(|d| CivilDate::from_days(*d)),
    })
}

/// Rolling met-rate over the last `window_days` calendar days
/// ending at `today` (inclusive): met / planned days in the
/// window, `None` when the window has no planned days. This
/// is the "last 7 / last 30 days" number habit UIs show,
/// distinct from the all-time rate in [`AdherenceSummary`].
pub fn rolling_met_rate(
    logs: &[DayLog],
    today: CivilDate,
    window_days: u32,
) -> Result<Option<f64>, String> {
    if !(1..=3660).contains(&window_days) {
        return Err("window must be 1..=3660 days".into());
    }
    if logs.len() > MAX_DAY_LOGS {
        return Err(format!("at most {MAX_DAY_LOGS} day logs"));
    }
    validate_day_logs(logs, today)?;
    let start = today.to_days() - window_days as i64 + 1;
    let mut by_day: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
    for log in logs {
        let days = log.date.to_days();
        if days < start || days > today.to_days() {
            continue;
        }
        let entry = by_day.entry(days).or_insert((0, 0));
        entry.0 += log.planned_min;
        entry.1 += log.done_min;
    }
    let planned_days = by_day.values().filter(|(p, _)| *p > 0).count();
    if planned_days == 0 {
        return Ok(None);
    }
    let met_days = by_day.values().filter(|(p, d)| *p > 0 && d >= p).count();
    Ok(Some(met_days as f64 / planned_days as f64))
}

// ----------------------------------------------------------------
// 3. Calendar computations
// ----------------------------------------------------------------

/// Julian Day Number for a civil date (the integer JDN whose
/// day begins at noon UTC on that date; 2000-01-01 → 2451545,
/// 1970-01-01 → 2440588). Exact integer arithmetic.
pub fn julian_day_number(date: CivilDate) -> i64 {
    // JDN = days since 1970-01-01 + 2440588. Computed from
    // the raw fields (saturating) rather than
    // `CivilDate::to_days`, whose invalid-date fallback of
    // 0 would report the epoch's JDN for a hostile date.
    crate::time::days_from_civil(date.year, date.month, date.day).saturating_add(2_440_588)
}

/// [`julian_day_number`] refusing a forged date instead
/// of reporting a neighbouring real date's JDN (proof 17).
pub fn julian_day_number_checked(date: CivilDate) -> Option<i64> {
    date.to_days_checked()?.checked_add(2_440_588)
}

/// Inverse of [`julian_day_number`]; `None` outside the
/// supported civil year range.
pub fn date_from_julian_day_number(jdn: i64) -> Option<CivilDate> {
    CivilDate::from_days(jdn.checked_sub(2_440_588)?)
}

/// Modified Julian Date (JD − 2400000.5) for an instant, as
/// used in astronomy/satellite work. `None` out of range or
/// for non-finite results (cannot happen for in-range input,
/// but the guard keeps the contract explicit).
pub fn modified_julian_date(unix: i64) -> Option<f64> {
    if !unix_in_range(unix) {
        return None;
    }
    // Unix epoch is MJD 40587.0 exactly.
    let mjd = 40_587.0 + unix as f64 / 86_400.0;
    mjd.is_finite().then_some(mjd)
}

/// Ordinal date: (year, day-of-year 1..=366).
pub fn ordinal_date(date: CivilDate) -> Option<(i64, u32)> {
    if !date.is_valid() {
        return None;
    }
    Some((date.year, day_of_year(date.year, date.month, date.day)?))
}

/// Inverse of [`ordinal_date`]; rejects day 366 of a non-leap
/// year and day 0.
pub fn date_from_ordinal(year: i64, day_of_year_n: u32) -> Option<CivilDate> {
    if day_of_year_n == 0 || day_of_year_n > days_in_year(year) {
        return None;
    }
    let jan1 = CivilDate::new(year, 1, 1)?;
    jan1.add_days(day_of_year_n as i64 - 1)
}

/// Inverse of `time::iso_week_date`: the civil date for an ISO
/// week date (iso_year, week 1..=52/53, weekday Mon=1..Sun=7).
/// Week 53 of a 52-week ISO year is rejected, not rolled.
pub fn date_from_iso_week(iso_year: i64, week: u32, iso_weekday: u32) -> Option<CivilDate> {
    if !(1..=7).contains(&iso_weekday) || week == 0 || week > weeks_in_iso_year(iso_year) {
        return None;
    }
    // Jan 4 is always in ISO week 1; back up to its Monday.
    let jan4 = CivilDate::new(iso_year, 1, 4)?;
    let jan4_iso_wd = (jan4.weekday() + 6) % 7 + 1;
    let week1_monday = jan4.add_days(-(jan4_iso_wd as i64 - 1))?;
    week1_monday.add_days((week as i64 - 1) * 7 + (iso_weekday as i64 - 1))
}

/// Moon phase from the mean synodic month (29.530588853 d)
/// anchored at the new moon of 2000-01-06 18:14 UTC. Age is
/// typically within ~0.5 day of the true phase; illumination
/// follows from the phase angle. Not an ephemeris.
#[derive(Clone, Debug, PartialEq)]
pub struct MoonPhase {
    /// Days since the most recent (mean) new moon, 0..29.53.
    pub age_days: f64,
    /// 0.0 at new, 0.5 at full, approaching 1.0 at next new.
    pub phase_fraction: f64,
    /// Illuminated fraction of the disc, 0..=1.
    pub illumination: f64,
    pub name: &'static str,
    pub waxing: bool,
    /// Approximate next new / full moon instants (mean motion).
    pub next_new_unix: i64,
    pub next_full_unix: i64,
}

const SYNODIC_DAYS: f64 = 29.530_588_853;
/// 2000-01-06 18:14 UTC.
const REFERENCE_NEW_MOON_UNIX: i64 = 947_182_440;

pub fn moon_phase(unix: i64) -> Option<MoonPhase> {
    if !unix_in_range(unix) {
        return None;
    }
    let elapsed_days = (unix - REFERENCE_NEW_MOON_UNIX) as f64 / 86_400.0;
    let cycles = elapsed_days / SYNODIC_DAYS;
    let fraction = cycles.rem_euclid(1.0);
    let age = fraction * SYNODIC_DAYS;
    let illumination = (1.0 - (2.0 * std::f64::consts::PI * fraction).cos()) / 2.0;
    let name = match fraction {
        f if f < 0.0339 || f >= 0.9661 => "New Moon",
        f if f < 0.2161 => "Waxing Crescent",
        f if f < 0.2839 => "First Quarter",
        f if f < 0.4661 => "Waxing Gibbous",
        f if f < 0.5339 => "Full Moon",
        f if f < 0.7161 => "Waning Gibbous",
        f if f < 0.7839 => "Last Quarter",
        _ => "Waning Crescent",
    };
    let secs_per_cycle = SYNODIC_DAYS * 86_400.0;
    let next_new = unix as f64 + (1.0 - fraction) * secs_per_cycle;
    let to_full = if fraction < 0.5 {
        (0.5 - fraction) * secs_per_cycle
    } else {
        (1.5 - fraction) * secs_per_cycle
    };
    // Next events past the supported range would hand
    // back year-10000 instants as fact (proof 16).
    if next_new.round() > MAX_ANALYTICS_UNIX as f64
        || (unix as f64 + to_full).round() > MAX_ANALYTICS_UNIX as f64
    {
        return None;
    }
    Some(MoonPhase {
        age_days: age,
        phase_fraction: fraction,
        illumination: illumination.clamp(0.0, 1.0),
        name,
        waxing: fraction < 0.5,
        next_new_unix: next_new.round() as i64,
        next_full_unix: (unix as f64 + to_full).round() as i64,
    })
}

/// The four season boundary events of a year.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeasonEvent {
    MarchEquinox,
    JuneSolstice,
    SeptemberEquinox,
    DecemberSolstice,
}

impl SeasonEvent {
    pub fn label(self) -> &'static str {
        match self {
            SeasonEvent::MarchEquinox => "March equinox",
            SeasonEvent::JuneSolstice => "June solstice",
            SeasonEvent::SeptemberEquinox => "September equinox",
            SeasonEvent::DecemberSolstice => "December solstice",
        }
    }
    /// Ecliptic longitude of the Sun at the event, degrees.
    fn target_longitude(self) -> f64 {
        match self {
            SeasonEvent::MarchEquinox => 0.0,
            SeasonEvent::JuneSolstice => 90.0,
            SeasonEvent::SeptemberEquinox => 180.0,
            SeasonEvent::DecemberSolstice => 270.0,
        }
    }
    /// Search window (month, first day, last day) that always
    /// contains the event in the Gregorian calendar.
    fn window(self) -> (u32, u32, u32) {
        match self {
            SeasonEvent::MarchEquinox => (3, 17, 23),
            SeasonEvent::JuneSolstice => (6, 18, 24),
            SeasonEvent::SeptemberEquinox => (9, 20, 26),
            SeasonEvent::DecemberSolstice => (12, 19, 25),
        }
    }
}

/// Apparent ecliptic longitude of the Sun in degrees
/// (0..360), NOAA/Meeus apparent-longitude formula (~0.01°). `None`
/// outside the supported instant range.
pub fn sun_longitude_deg(unix: i64) -> Option<f64> {
    if !unix_in_range(unix) {
        return None;
    }
    // NOAA/Meeus apparent longitude: geometric mean longitude
    // and anomaly (T = Julian centuries since J2000.0), the
    // equation of center, then the aberration/nutation
    // correction to apparent longitude. The TT-UTC offset is
    // far below this model's accuracy.
    let t = (unix - 946_728_000) as f64 / (86_400.0 * 36_525.0);
    let mean_long = 280.46646 + t * (36_000.76983 + 0.0003032 * t);
    let anomaly_deg = 357.52911 + t * (35_999.05029 - 0.0001537 * t);
    let anomaly = anomaly_deg.to_radians();
    let center = (1.914602 - t * (0.004817 + 0.000014 * t)) * anomaly.sin()
        + (0.019993 - 0.000101 * t) * (2.0 * anomaly).sin()
        + 0.000289 * (3.0 * anomaly).sin();
    let omega = (125.04 - 1934.136 * t).to_radians();
    let lambda = mean_long + center - 0.00569 - 0.00478 * omega.sin();
    let lambda = lambda.rem_euclid(360.0);
    lambda.is_finite().then_some(lambda)
}

/// Estimated instant of a season event in `year` (UTC), found
/// by bisecting the solar-longitude crossing inside a window
/// that always contains it. Typically within tens of minutes
/// of the true instant. `None` for years outside 1..=9999.
pub fn season_event_unix(year: i64, event: SeasonEvent) -> Option<i64> {
    if !(1..=9999).contains(&year) {
        return None;
    }
    let (month, first, last) = event.window();
    let start_days = checked_days_from_civil(year, month, first)?;
    let mut lo = start_days * 86_400;
    let mut hi = (checked_days_from_civil(year, month, last)? + 1) * 86_400;
    let target = event.target_longitude();
    // Signed smallest angular distance from target; the Sun
    // moves ~1°/day eastward, so this crosses 0 upward once
    // in the window.
    let diff = |unix: i64| -> f64 {
        let lon = sun_longitude_deg(unix).unwrap_or(0.0);
        let mut d = (lon - target).rem_euclid(360.0);
        if d > 180.0 {
            d -= 360.0;
        }
        d
    };
    if diff(lo) > 0.0 || diff(hi) < 0.0 {
        return None; // model/window disagreement: say so
    }
    for _ in 0..48 {
        let mid = lo + (hi - lo) / 2;
        if diff(mid) < 0.0 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(lo + (hi - lo) / 2)
}

/// All four season events of a year, chronological.
pub fn season_events(year: i64) -> Option<Vec<(SeasonEvent, i64)>> {
    let events = [
        SeasonEvent::MarchEquinox,
        SeasonEvent::JuneSolstice,
        SeasonEvent::SeptemberEquinox,
        SeasonEvent::DecemberSolstice,
    ];
    let mut out = Vec::with_capacity(4);
    for event in events {
        out.push((event, season_event_unix(year, event)?));
    }
    Some(out)
}

// ----------------------------------------------------------------
// 4. Duration arithmetic
// ----------------------------------------------------------------

/// A fixed-offset working schedule for business-duration
/// arithmetic. Fixed offset (not a DST city) on purpose: SLA /
/// "business hours" contracts are usually written against one
/// office's clock, and a fixed offset keeps the arithmetic
/// exact and auditable. `work_days` is 0 = Sunday.
#[derive(Clone, Debug, PartialEq)]
pub struct WorkSchedule {
    pub offset_min: i32,
    pub start_min: u32,
    pub end_min: u32,
    pub work_days: [bool; 7],
    pub holidays: Vec<CivilDate>,
}

impl WorkSchedule {
    /// Mon–Fri 09:00–17:00 at `offset_min`, no holidays.
    pub fn standard(offset_min: i32) -> Self {
        Self {
            offset_min,
            start_min: 9 * 60,
            end_min: 17 * 60,
            work_days: [false, true, true, true, true, true, false],
            holidays: Vec::new(),
        }
    }

    fn validate(&self) -> Result<(), String> {
        if !(-12 * 60..=14 * 60).contains(&self.offset_min) {
            return Err("offset outside -12:00..=+14:00".into());
        }
        if self.start_min >= self.end_min || self.end_min > 1440 {
            return Err("working window must satisfy start < end <= 24:00".into());
        }
        if !self.work_days.iter().any(|d| *d) {
            return Err("schedule has no working days".into());
        }
        if self.holidays.len() > MAX_SCHEDULE_HOLIDAYS {
            return Err(format!("at most {MAX_SCHEDULE_HOLIDAYS} holidays"));
        }
        if self.holidays.iter().any(|d| !d.is_valid()) {
            return Err("holiday is not a valid date".into());
        }
        Ok(())
    }

    fn holiday_days(&self) -> std::collections::BTreeSet<i64> {
        self.holidays.iter().map(|d| d.to_days()).collect()
    }

    fn is_work_date(&self, days: i64, holiday_days: &std::collections::BTreeSet<i64>) -> bool {
        // Set lookup: a linear `contains` per scanned day is
        // quadratic in days x holidays on a hostile list.
        self.work_days[weekday_from_days(days) as usize] && !holiday_days.contains(&days)
    }

    /// UTC instant of local midnight starting day-count `days`.
    fn day_start_unix(&self, days: i64) -> i64 {
        days * 86_400 - self.offset_min as i64 * 60
    }
}

/// Working seconds between two instants under `schedule`:
/// only seconds inside the working window on working,
/// non-holiday days count. Signed — swapping the arguments
/// negates the result. `None` for an invalid schedule, an
/// out-of-range instant, or a span over
/// [`MAX_BUSINESS_SPAN_DAYS`] (the scan is day-by-day).
pub fn business_seconds_between(
    schedule: &WorkSchedule,
    from_unix: i64,
    to_unix: i64,
) -> Option<i64> {
    schedule.validate().ok()?;
    if !unix_in_range(from_unix) || !unix_in_range(to_unix) {
        return None;
    }
    if from_unix > to_unix {
        return business_seconds_between(schedule, to_unix, from_unix).map(|s| -s);
    }
    let offset_secs = schedule.offset_min as i64 * 60;
    let first_day = (from_unix + offset_secs).div_euclid(86_400);
    let last_day = (to_unix + offset_secs).div_euclid(86_400);
    if last_day - first_day > MAX_BUSINESS_SPAN_DAYS {
        return None;
    }
    let holiday_days = schedule.holiday_days();
    let mut total = 0i64;
    let mut day = first_day;
    while day <= last_day {
        if schedule.is_work_date(day, &holiday_days) {
            let win_start = schedule.day_start_unix(day) + schedule.start_min as i64 * 60;
            let win_end = schedule.day_start_unix(day) + schedule.end_min as i64 * 60;
            let lo = win_start.max(from_unix);
            let hi = win_end.min(to_unix);
            if hi > lo {
                total += hi - lo;
            }
        }
        day += 1;
    }
    Some(total)
}

/// The instant `minutes` working minutes after `start_unix`
/// (negative walks backwards). If `start_unix` is outside
/// working time, counting begins at the next working instant
/// (or the previous one, walking backwards); adding 0 returns
/// that snapped instant, which makes the function idempotent
/// and easy to reason about for SLA deadlines. `None` for an
/// invalid schedule/instant or a walk over ~10 years.
pub fn add_business_minutes(schedule: &WorkSchedule, start_unix: i64, minutes: i64) -> Option<i64> {
    schedule.validate().ok()?;
    if !unix_in_range(start_unix) || minutes.unsigned_abs() > (MAX_BUSINESS_SPAN_DAYS * 1440) as u64
    {
        return None;
    }
    let holiday_days = schedule.holiday_days();
    let mut remaining = minutes.unsigned_abs() as i64 * 60; // seconds to consume
    let forward = minutes >= 0;
    let offset_secs = schedule.offset_min as i64 * 60;
    let mut cursor = start_unix;
    // Day-stepping loop; each iteration either consumes some
    // working seconds or jumps a day, and the span cap bounds
    // the iterations.
    for _ in 0..=(MAX_BUSINESS_SPAN_DAYS + 2) {
        let local_day = (cursor + offset_secs).div_euclid(86_400);
        if schedule.is_work_date(local_day, &holiday_days) {
            let win_start = schedule.day_start_unix(local_day) + schedule.start_min as i64 * 60;
            let win_end = schedule.day_start_unix(local_day) + schedule.end_min as i64 * 60;
            if forward {
                let from = cursor.max(win_start);
                if from < win_end {
                    let available = win_end - from;
                    if remaining <= available {
                        let result = from + remaining;
                        return unix_in_range(result).then_some(result);
                    }
                    remaining -= available;
                }
                cursor = schedule.day_start_unix(local_day + 1);
            } else {
                let from = cursor.min(win_end);
                // `>=`: at exactly the window open, adding 0
                // returns the open itself (proof round 13:
                // it jumped back to the previous close).
                if from >= win_start {
                    let available = from - win_start;
                    if remaining <= available {
                        let result = from - remaining;
                        return unix_in_range(result).then_some(result);
                    }
                    remaining -= available;
                }
                cursor = schedule.day_start_unix(local_day) - 1;
            }
        } else if forward {
            cursor = schedule.day_start_unix(local_day + 1);
        } else {
            cursor = schedule.day_start_unix(local_day) - 1;
        }
        if !unix_in_range(cursor) {
            return None;
        }
    }
    None
}

/// Calendar breakdown between two dates (age, tenure,
/// countdown-to-date): whole years, then whole months, then
/// days, using clamped month arithmetic (Jan 31 → Feb 28 is
/// one month). `negative` when `end` precedes `start`, with
/// the components describing the reversed span.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateBreakdown {
    pub negative: bool,
    pub years: u32,
    pub months: u32,
    pub days: u32,
    pub total_days: i64,
}

/// [`breakdown_between`] with refusal honesty: `None` for
/// a forged date, whose zero breakdown was
/// indistinguishable from a valid same-date span
/// (proof 18).
pub fn breakdown_between_checked(start: CivilDate, end: CivilDate) -> Option<DateBreakdown> {
    if !start.is_valid() || !end.is_valid() {
        return None;
    }
    Some(breakdown_between(start, end))
}

pub fn breakdown_between(start: CivilDate, end: CivilDate) -> DateBreakdown {
    if !start.is_valid() || !end.is_valid() {
        // Refuse hostile dates with an empty breakdown
        // instead of epoch-anchored arithmetic (and a
        // possible `hi.year - lo.year` overflow).
        return DateBreakdown {
            negative: false,
            years: 0,
            months: 0,
            days: 0,
            total_days: 0,
        };
    }
    let total_days = start.days_until(end);
    let (lo, hi, negative) = if total_days >= 0 {
        (start, end, false)
    } else {
        (end, start, true)
    };
    // Whole years, backing off one if the anniversary overshoots.
    let mut years = (hi.year - lo.year).max(0);
    while years > 0 {
        match lo.add_years(years, MonthEndPolicy::Clamp) {
            Some(anchor) if anchor <= hi => break,
            _ => years -= 1,
        }
    }
    let after_years = lo.add_years(years, MonthEndPolicy::Clamp).unwrap_or(lo);
    let mut months = 0i64;
    while months < 11 {
        match after_years.add_months(months + 1, MonthEndPolicy::Clamp) {
            Some(anchor) if anchor <= hi => months += 1,
            _ => break,
        }
    }
    let after_months = after_years
        .add_months(months, MonthEndPolicy::Clamp)
        .unwrap_or(after_years);
    let days = after_months.days_until(hi).max(0);
    DateBreakdown {
        negative,
        years: years as u32,
        months: months as u32,
        days: days as u32,
        total_days,
    }
}

/// Fixed-length decomposition of a duration in seconds
/// (weeks are exactly 7 days here; for calendar months/years
/// use [`breakdown_between`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurationParts {
    pub negative: bool,
    pub weeks: u64,
    pub days: u64,
    pub hours: u64,
    pub minutes: u64,
    pub seconds: u64,
}

pub fn decompose_duration_secs(secs: i64) -> DurationParts {
    let mut rest = secs.unsigned_abs();
    let weeks = rest / (7 * 86_400);
    rest %= 7 * 86_400;
    let days = rest / 86_400;
    rest %= 86_400;
    let hours = rest / 3600;
    rest %= 3600;
    let minutes = rest / 60;
    let seconds = rest % 60;
    DurationParts {
        negative: secs < 0,
        weeks,
        days,
        hours,
        minutes,
        seconds,
    }
}

/// Human duration from the two largest non-zero units:
/// `2w 3d`, `5h 12m`, `45s`, `0s`. Negative gets a `-` prefix.
pub fn humanize_duration_secs(secs: i64) -> String {
    let p = decompose_duration_secs(secs);
    let units = [
        (p.weeks, "w"),
        (p.days, "d"),
        (p.hours, "h"),
        (p.minutes, "m"),
        (p.seconds, "s"),
    ];
    let shown: Vec<String> = units
        .iter()
        .filter(|(value, _)| *value > 0)
        .take(2)
        .map(|(value, suffix)| format!("{value}{suffix}"))
        .collect();
    let body = if shown.is_empty() {
        "0s".to_string()
    } else {
        shown.join(" ")
    };
    if p.negative {
        format!("-{body}")
    } else {
        body
    }
}

/// Countdown breakdown between two instants: sign, whole
/// weeks/days/hours/minutes/seconds, and the raw signed
/// second delta. Saturating at the `i64` extremes.
pub fn countdown_between(from_unix: i64, to_unix: i64) -> (i64, DurationParts) {
    let delta = to_unix.saturating_sub(from_unix);
    (delta, decompose_duration_secs(delta))
}

// ----------------------------------------------------------------
// 5. Session-history statistics
// ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    Timer,
    Stopwatch,
    Focus,
    Alarm,
}

impl SessionKind {
    pub fn label(self) -> &'static str {
        match self {
            SessionKind::Timer => "timer",
            SessionKind::Stopwatch => "stopwatch",
            SessionKind::Focus => "focus",
            SessionKind::Alarm => "alarm",
        }
    }
    fn index(self) -> usize {
        match self {
            SessionKind::Timer => 0,
            SessionKind::Stopwatch => 1,
            SessionKind::Focus => 2,
            SessionKind::Alarm => 3,
        }
    }
}

/// One recorded session. The caller owns persistence; this is
/// just the shape statistics need. `duration_ms` must be
/// non-negative and `started_unix` in range, else the record
/// is counted as invalid and excluded (never panics, never
/// silently clamped into the statistics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub kind: SessionKind,
    pub started_unix: i64,
    pub duration_ms: i64,
    pub completed: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct KindStats {
    pub sessions: usize,
    pub completed: usize,
    pub total_ms: i64,
    pub completion_rate: Option<f64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SessionSummary {
    pub sessions: usize,
    pub invalid_records: usize,
    pub completed: usize,
    pub completion_rate: Option<f64>,
    pub total_ms: i64,
    pub mean_ms: f64,
    pub median_ms: i64,
    pub p90_ms: i64,
    pub longest_ms: i64,
    pub shortest_ms: i64,
    /// Timer, Stopwatch, Focus, Alarm — in that order.
    pub by_kind: [KindStats; 4],
    /// Session counts by local weekday (0 = Sunday) at the
    /// caller's offset.
    pub by_weekday: [u32; 7],
    /// Session counts by local start hour at the caller's offset.
    pub by_hour: [u32; 24],
    /// Distinct local days with at least one session.
    pub active_days: usize,
    pub longest_active_streak_days: u32,
    /// Percentage change in total duration between the first
    /// and second half of the records *by start time*;
    /// `None` with fewer than 2 sessions or a zero first half.
    pub trend_pct: Option<f64>,
}

pub fn summarize_sessions(
    records: &[SessionRecord],
    offset_min: i32,
) -> Result<SessionSummary, String> {
    if records.len() > MAX_SESSION_RECORDS {
        return Err(format!("at most {MAX_SESSION_RECORDS} session records"));
    }
    if !(-12 * 60..=14 * 60).contains(&offset_min) {
        return Err("offset outside -12:00..=+14:00".into());
    }
    let mut valid: Vec<&SessionRecord> = Vec::with_capacity(records.len());
    let mut invalid = 0usize;
    for record in records {
        if record.duration_ms < 0
            || record.duration_ms > 366 * 86_400_000
            || !unix_in_range(record.started_unix)
        {
            invalid += 1;
        } else {
            valid.push(record);
        }
    }
    let mut by_kind = [KindStats::default(); 4];
    let mut by_weekday = [0u32; 7];
    let mut by_hour = [0u32; 24];
    let mut active: BTreeMap<i64, ()> = BTreeMap::new();
    let mut durations: Vec<i64> = Vec::with_capacity(valid.len());
    let mut total_ms = 0i64;
    let mut completed = 0usize;
    for record in &valid {
        let kind = &mut by_kind[record.kind.index()];
        kind.sessions += 1;
        kind.total_ms += record.duration_ms;
        if record.completed {
            kind.completed += 1;
            completed += 1;
        }
        total_ms += record.duration_ms;
        durations.push(record.duration_ms);
        let local = civil_from_unix(record.started_unix, offset_min);
        by_weekday[local.weekday as usize] += 1;
        by_hour[(local.hour % 24) as usize] += 1;
        let local_day = (record.started_unix + offset_min as i64 * 60).div_euclid(86_400);
        active.insert(local_day, ());
    }
    for kind in &mut by_kind {
        kind.completion_rate = if kind.sessions > 0 {
            Some(kind.completed as f64 / kind.sessions as f64)
        } else {
            None
        };
    }
    durations.sort_unstable();
    let percentile = |pct: usize| -> i64 {
        if durations.is_empty() {
            0
        } else {
            // Nearest-rank.
            let rank = ((pct * durations.len()) as f64 / 100.0).ceil() as usize;
            durations[rank.clamp(1, durations.len()) - 1]
        }
    };
    // Longest run of consecutive active days.
    let mut longest_streak = 0u32;
    let mut run = 0u32;
    let mut prev: Option<i64> = None;
    for day in active.keys() {
        run = match prev {
            Some(p) if *day == p + 1 => run + 1,
            _ => 1,
        };
        longest_streak = longest_streak.max(run);
        prev = Some(*day);
    }
    // Trend: first vs second half by start time.
    let trend_pct = if valid.len() >= 2 {
        let mut by_time: Vec<&SessionRecord> = valid.clone();
        by_time.sort_by_key(|r| r.started_unix);
        let mid = by_time.len() / 2;
        let first: i64 = by_time[..mid].iter().map(|r| r.duration_ms).sum();
        let second: i64 = by_time[mid..].iter().map(|r| r.duration_ms).sum();
        if first > 0 {
            Some((second - first) as f64 / first as f64 * 100.0)
        } else {
            None
        }
    } else {
        None
    };
    Ok(SessionSummary {
        sessions: valid.len(),
        invalid_records: invalid,
        completed,
        completion_rate: if valid.is_empty() {
            None
        } else {
            Some(completed as f64 / valid.len() as f64)
        },
        total_ms,
        mean_ms: if valid.is_empty() {
            0.0
        } else {
            total_ms as f64 / valid.len() as f64
        },
        median_ms: percentile(50),
        p90_ms: percentile(90),
        longest_ms: durations.last().copied().unwrap_or(0),
        shortest_ms: durations.first().copied().unwrap_or(0),
        by_kind,
        by_weekday,
        by_hour,
        active_days: active.len(),
        longest_active_streak_days: longest_streak,
        trend_pct,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{parse_duration, WORLD_CITIES};
    use crate::persist::deserialize_store;
    use crate::time::iso_week_date;

    fn city(name: &str) -> &'static WorldCity {
        WORLD_CITIES.iter().find(|c| c.name == name).unwrap()
    }
    fn date(y: i64, m: u32, d: u32) -> CivilDate {
        CivilDate::new(y, m, d).unwrap()
    }
    fn unix(y: i64, m: u32, d: u32, h: i64, min: i64) -> i64 {
        date(y, m, d).to_days() * 86_400 + h * 3600 + min * 60
    }

    // ---- meeting planner ----

    #[test]
    fn meeting_overlap_new_york_london_winter() {
        // Monday 2026-01-05: New York EST (UTC-5), London GMT.
        // 09-17 both => 14:00..17:00 UTC feasible for 60m.
        let parts = [
            Participant::standard(city("New York")),
            Participant::standard(city("London")),
        ];
        let slots = plan_meetings(&parts, unix(2026, 1, 5, 0, 0), 1, 60, 30, 50).unwrap();
        assert!(!slots.is_empty());
        assert!(slots.iter().all(|s| s.score == 100));
        let earliest = slots.iter().map(|s| s.start_unix).min().unwrap();
        assert_eq!(earliest, unix(2026, 1, 5, 14, 0));
        let latest = slots.iter().map(|s| s.start_unix).max().unwrap();
        assert_eq!(latest, unix(2026, 1, 5, 16, 0));
        let first = &slots[0];
        assert_eq!(first.locals[0].start_min, 9 * 60);
        assert_eq!(first.locals[1].start_min, 14 * 60);
    }

    #[test]
    fn meeting_no_overlap_tokyo_new_york_standard_hours() {
        let parts = [
            Participant::standard(city("Tokyo")),
            Participant::standard(city("New York")),
        ];
        let slots = plan_meetings(&parts, unix(2026, 1, 5, 0, 0), 5, 60, 30, 50).unwrap();
        assert!(slots.is_empty());
    }

    #[test]
    fn meeting_weekend_excluded_per_local_date() {
        // Saturday 2026-01-03 UTC: London participant Mon-Fri.
        let parts = [Participant::standard(city("London"))];
        let slots = plan_meetings(&parts, unix(2026, 1, 3, 0, 0), 2, 60, 60, 50).unwrap();
        assert!(slots.is_empty());
        // Monday yields slots.
        let slots = plan_meetings(&parts, unix(2026, 1, 5, 0, 0), 1, 60, 60, 50).unwrap();
        assert_eq!(slots.len(), 8); // 09:00..16:00 starts
    }

    #[test]
    fn meeting_custom_window_and_pain_ranking() {
        // Wide window 07:00-20:00 London: core-hours slots must
        // outrank early/late ones.
        let mut p = Participant::standard(city("London"));
        p.work_start_min = 7 * 60;
        p.work_end_min = 20 * 60;
        let slots = plan_meetings(&[p], unix(2026, 1, 5, 0, 0), 1, 60, 60, 50).unwrap();
        assert_eq!(slots[0].score, 100);
        assert_eq!(slots[0].locals[0].start_min, 9 * 60);
        let last = slots.last().unwrap();
        assert!(last.score < 100);
        assert_eq!(meeting_pain(9 * 60, 60), 0);
        assert_eq!(meeting_pain(7 * 60, 60), 120); // 60m at weight 2
        assert_eq!(meeting_pain(5 * 60, 60), 240); // weight 4
        assert_eq!(meeting_pain(16 * 60 + 30, 60), 60); // half past 17
    }

    #[test]
    fn meeting_validation() {
        let p = Participant::standard(city("London"));
        assert!(plan_meetings(&[], 0, 1, 60, 30, 10).is_err());
        assert!(plan_meetings(&[p], 0, 0, 60, 30, 10).is_err());
        assert!(plan_meetings(&[p], 0, 32, 60, 30, 10).is_err());
        assert!(plan_meetings(&[p], 0, 1, 4, 30, 10).is_err());
        assert!(plan_meetings(&[p], 0, 1, 60, 4, 10).is_err());
        assert!(plan_meetings(&[p], i64::MAX, 1, 60, 30, 10).is_err());
        assert!(plan_meetings(&[p], i64::MIN, 1, 60, 30, 10).is_err());
        let mut bad = p;
        bad.work_start_min = 17 * 60;
        bad.work_end_min = 9 * 60;
        assert!(plan_meetings(&[bad], 0, 1, 60, 30, 10).is_err());
        let many = vec![p; MAX_PARTICIPANTS + 1];
        assert!(plan_meetings(&many, 0, 1, 60, 30, 10).is_err());
    }

    fn fake_slot(start: i64, pains: &[u32]) -> MeetingSlot {
        MeetingSlot {
            start_unix: start,
            end_unix: start + 3600,
            score: 100 - pains.iter().sum::<u32>().min(100),
            total_pain: pains.iter().sum(),
            max_pain: *pains.iter().max().unwrap_or(&0),
            locals: pains
                .iter()
                .map(|pain| ParticipantLocal {
                    city_name: "X",
                    weekday: 1,
                    start_min: 540,
                    end_min: 600,
                    is_dst: false,
                    pain: *pain,
                })
                .collect(),
        }
    }

    #[test]
    fn fairest_slot_rotates_pain() {
        // Participant 0 has already borne 500 pain; the slot
        // hurting them again must lose even at equal total.
        let slots = vec![fake_slot(100, &[100, 0]), fake_slot(200, &[0, 100])];
        let pick = fairest_slot(&slots, &[500, 0]).unwrap();
        assert_eq!(pick.start_unix, 200);
        // No history: minimises worst pain, then earliest.
        let pick = fairest_slot(&slots, &[0, 0]).unwrap();
        assert_eq!(pick.start_unix, 100);
        assert!(fairest_slot(&[], &[0]).is_none());
        assert!(fairest_slot(&slots, &[0]).is_none());
        assert_eq!(pain_totals(&slots), vec![100, 100]);
        assert!(pain_totals(&[]).is_empty());
    }

    // ---- adherence ----

    fn log(y: i64, m: u32, d: u32, planned: i64, done: i64) -> DayLog {
        DayLog {
            date: date(y, m, d),
            planned_min: planned,
            done_min: done,
        }
    }

    #[test]
    fn adherence_streaks_rest_and_gaps() {
        // 2024-01-01 is a Monday.
        let logs = vec![
            log(2024, 1, 1, 60, 60), // met
            log(2024, 1, 2, 60, 90), // met
            log(2024, 1, 3, 0, 0),   // rest, transparent
            log(2024, 1, 4, 60, 60), // met -> streak 3
            log(2024, 1, 5, 60, 30), // missed
            // Jan 6-7 unlogged: gap 2
            log(2024, 1, 8, 60, 60), // met
            log(2024, 1, 9, 60, 60), // met
        ];
        let s = summarize_adherence(&logs, date(2024, 1, 9)).unwrap();
        assert_eq!(s.days_logged, 7);
        assert_eq!(s.days_met, 5);
        assert_eq!(s.days_missed, 1);
        assert_eq!(s.rest_days, 1);
        assert_eq!(s.longest_streak, 3);
        assert_eq!(s.current_streak, 2);
        assert_eq!(s.longest_gap_days, 2);
        assert_eq!(s.total_planned_min, 360);
        assert_eq!(s.total_done_min, 360);
        assert_eq!(s.adherence_pct, Some(100.0));
        // Today unlogged: streak still counts from yesterday.
        let s = summarize_adherence(&logs, date(2024, 1, 10)).unwrap();
        assert_eq!(s.current_streak, 2);
        // Two days later it is dead.
        let s = summarize_adherence(&logs, date(2024, 1, 11)).unwrap();
        assert_eq!(s.current_streak, 0);
    }

    #[test]
    fn adherence_duplicates_weekday_and_rolling() {
        let logs = vec![
            log(2024, 1, 1, 30, 30),
            log(2024, 1, 1, 30, 10), // same day merges: 60 planned, 40 done -> missed
            log(2024, 1, 2, 60, 60),
            log(2024, 1, 8, 60, 60), // Monday again, met
        ];
        let s = summarize_adherence(&logs, date(2024, 1, 8)).unwrap();
        assert_eq!(s.days_logged, 3);
        assert_eq!(s.days_met, 2);
        assert_eq!(s.weekday_met_rate[1], Some(0.5)); // Mondays
        assert_eq!(s.weekday_met_rate[2], Some(1.0)); // Tuesday
        assert_eq!(s.best_weekday, Some(2));
        assert_eq!(s.weekday_met_rate[0], None);
        let rate = rolling_met_rate(&logs, date(2024, 1, 8), 7).unwrap();
        assert_eq!(rate, Some(1.0)); // only Jan 8 in last 7d window start Jan 2..8 -> Jan2+8 both met
        assert_eq!(rolling_met_rate(&logs, date(2024, 2, 1), 7).unwrap(), None);
        assert!(rolling_met_rate(&logs, date(2024, 1, 8), 0).is_err());
    }

    #[test]
    fn adherence_validation_and_empty() {
        let s = summarize_adherence(&[], date(2024, 1, 1)).unwrap();
        assert_eq!(s.days_logged, 0);
        assert_eq!(s.adherence_pct, None);
        assert_eq!(s.current_streak, 0);
        assert!(summarize_adherence(&[log(2024, 1, 1, -1, 0)], date(2024, 1, 1)).is_err());
        assert!(summarize_adherence(&[log(2024, 1, 1, 0, i64::MAX)], date(2024, 1, 1)).is_err());
    }

    // ---- calendar ----

    #[test]
    fn julian_and_ordinal_roundtrips() {
        assert_eq!(julian_day_number(date(2000, 1, 1)), 2_451_545);
        assert_eq!(julian_day_number(date(1970, 1, 1)), 2_440_588);
        assert_eq!(
            date_from_julian_day_number(2_451_545),
            Some(date(2000, 1, 1))
        );
        assert_eq!(date_from_julian_day_number(i64::MAX), None);
        assert_eq!(date_from_julian_day_number(i64::MIN), None);
        assert_eq!(modified_julian_date(0), Some(40_587.0));
        assert_eq!(modified_julian_date(i64::MAX), None);
        assert_eq!(ordinal_date(date(2024, 12, 31)), Some((2024, 366)));
        assert_eq!(ordinal_date(date(2023, 12, 31)), Some((2023, 365)));
        assert_eq!(date_from_ordinal(2024, 366), Some(date(2024, 12, 31)));
        assert_eq!(date_from_ordinal(2023, 366), None);
        assert_eq!(date_from_ordinal(2024, 0), None);
        assert_eq!(date_from_ordinal(2024, 60), Some(date(2024, 2, 29)));
    }

    #[test]
    fn iso_week_inverse_roundtrips() {
        // Known: 2026-01-01 is ISO 2026-W01-4 (Thursday).
        assert_eq!(iso_week_date(2026, 1, 1), Some((2026, 1, 4)));
        assert_eq!(date_from_iso_week(2026, 1, 4), Some(date(2026, 1, 1)));
        // 2021-01-01 belongs to ISO 2020-W53-5.
        assert_eq!(iso_week_date(2021, 1, 1), Some((2020, 53, 5)));
        assert_eq!(date_from_iso_week(2020, 53, 5), Some(date(2021, 1, 1)));
        // 2021 has 52 ISO weeks: W53 rejected.
        assert_eq!(date_from_iso_week(2021, 53, 1), None);
        assert_eq!(date_from_iso_week(2026, 1, 0), None);
        assert_eq!(date_from_iso_week(2026, 1, 8), None);
        assert_eq!(date_from_iso_week(2026, 0, 1), None);
        for (y, m, d) in [(2024, 2, 29), (2025, 12, 29), (1999, 12, 31), (2030, 6, 15)] {
            let (iy, w, wd) = iso_week_date(y, m, d).unwrap();
            assert_eq!(date_from_iso_week(iy, w, wd), Some(date(y, m, d)));
        }
    }

    #[test]
    fn moon_phase_known_instants() {
        // Solar eclipse 2024-04-08 ~18:21 UTC: new moon.
        let m = moon_phase(unix(2024, 4, 8, 18, 21)).unwrap();
        assert!(m.illumination < 0.02, "illum {}", m.illumination);
        assert_eq!(m.name, "New Moon");
        // Full moon 2025-01-13 ~22:27 UTC.
        let m = moon_phase(unix(2025, 1, 13, 22, 27)).unwrap();
        assert!(m.illumination > 0.98, "illum {}", m.illumination);
        assert_eq!(m.name, "Full Moon");
        assert!(!m.waxing || m.phase_fraction < 0.5);
        // Next new is within one synodic month, after now.
        let now = unix(2026, 12, 18, 12, 0);
        let m = moon_phase(now).unwrap();
        assert!(m.next_new_unix > now && m.next_new_unix <= now + 30 * 86_400);
        assert!(m.next_full_unix > now && m.next_full_unix <= now + 30 * 86_400);
        assert!((0.0..29.54).contains(&m.age_days));
        assert_eq!(moon_phase(i64::MAX), None);
        assert_eq!(moon_phase(i64::MIN), None);
    }

    #[test]
    fn season_events_2025_within_hours() {
        // Published 2025 instants (UTC): Mar 20 09:01,
        // Jun 21 02:42 (Jun 20 22:42 EDT), Sep 22 18:19,
        // Dec 21 15:03.
        let expected = [
            (SeasonEvent::MarchEquinox, unix(2025, 3, 20, 9, 1)),
            (SeasonEvent::JuneSolstice, unix(2025, 6, 21, 2, 42)),
            (SeasonEvent::SeptemberEquinox, unix(2025, 9, 22, 18, 19)),
            (SeasonEvent::DecemberSolstice, unix(2025, 12, 21, 15, 3)),
        ];
        for (event, want) in expected {
            let got = season_event_unix(2025, event).unwrap();
            assert!(
                (got - want).abs() <= 3600,
                "{}: got {got}, want {want}",
                event.label()
            );
        }
        let all = season_events(2026).unwrap();
        assert_eq!(all.len(), 4);
        assert!(all.windows(2).all(|w| w[0].1 < w[1].1));
        assert_eq!(season_event_unix(0, SeasonEvent::MarchEquinox), None);
        assert_eq!(season_event_unix(10_000, SeasonEvent::MarchEquinox), None);
        let lon = sun_longitude_deg(unix(2025, 3, 20, 9, 1)).unwrap();
        assert!(lon < 1.0 || lon > 359.0, "lon {lon}");
        assert_eq!(sun_longitude_deg(i64::MAX), None);
    }

    // ---- business duration / breakdowns ----

    #[test]
    fn business_seconds_weekend_and_holiday() {
        let sched = WorkSchedule::standard(0);
        // Fri 2024-01-05 16:00 -> Mon 2024-01-08 10:00 UTC:
        // 1h Friday + 1h Monday.
        let secs =
            business_seconds_between(&sched, unix(2024, 1, 5, 16, 0), unix(2024, 1, 8, 10, 0));
        assert_eq!(secs, Some(7200));
        // Signed.
        assert_eq!(
            business_seconds_between(&sched, unix(2024, 1, 8, 10, 0), unix(2024, 1, 5, 16, 0)),
            Some(-7200)
        );
        // Monday a holiday: only Friday's hour.
        let mut sched = WorkSchedule::standard(0);
        sched.holidays = vec![date(2024, 1, 8)];
        assert_eq!(
            business_seconds_between(&sched, unix(2024, 1, 5, 16, 0), unix(2024, 1, 8, 10, 0)),
            Some(3600)
        );
        // Entirely inside a weekend: zero.
        assert_eq!(
            business_seconds_between(&sched, unix(2024, 1, 6, 0, 0), unix(2024, 1, 7, 23, 0)),
            Some(0)
        );
        // Offset shifts the window: UTC+1 office, 08:00 UTC = 09:00 local.
        let sched = WorkSchedule::standard(60);
        assert_eq!(
            business_seconds_between(&sched, unix(2024, 1, 8, 8, 0), unix(2024, 1, 8, 9, 0)),
            Some(3600)
        );
    }

    #[test]
    fn add_business_minutes_forward_backward_snap() {
        let sched = WorkSchedule::standard(0);
        // Fri 16:00 + 120 working minutes = Mon 10:00.
        assert_eq!(
            add_business_minutes(&sched, unix(2024, 1, 5, 16, 0), 120),
            Some(unix(2024, 1, 8, 10, 0))
        );
        // And back.
        assert_eq!(
            add_business_minutes(&sched, unix(2024, 1, 8, 10, 0), -120),
            Some(unix(2024, 1, 5, 16, 0))
        );
        // Saturday start snaps to Monday 09:00 for +0 / +60.
        assert_eq!(
            add_business_minutes(&sched, unix(2024, 1, 6, 12, 0), 0),
            Some(unix(2024, 1, 8, 9, 0))
        );
        assert_eq!(
            add_business_minutes(&sched, unix(2024, 1, 6, 12, 0), 60),
            Some(unix(2024, 1, 8, 10, 0))
        );
        // Roundtrip property over a longer walk.
        let start = unix(2024, 1, 2, 10, 30);
        let end = add_business_minutes(&sched, start, 5000).unwrap();
        assert_eq!(
            business_seconds_between(&sched, start, end),
            Some(5000 * 60)
        );
        assert_eq!(add_business_minutes(&sched, i64::MAX, 60), None);
        assert_eq!(add_business_minutes(&sched, start, i64::MAX), None);
        // i64::MIN must be refused, not slip past an abs() bound.
        assert_eq!(add_business_minutes(&sched, start, i64::MIN), None);
        let mut bad = WorkSchedule::standard(0);
        bad.offset_min = 99 * 60;
        assert_eq!(business_seconds_between(&bad, start, end), None);
    }

    #[test]
    fn date_breakdown_ages() {
        let b = breakdown_between(date(2000, 2, 29), date(2024, 2, 29));
        assert_eq!((b.years, b.months, b.days, b.negative), (24, 0, 0, false));
        let b = breakdown_between(date(2024, 1, 31), date(2024, 3, 1));
        assert_eq!((b.years, b.months, b.days), (0, 1, 1));
        let b = breakdown_between(date(2024, 3, 1), date(2024, 1, 31));
        assert!(b.negative);
        assert_eq!(b.total_days, -30);
        let b = breakdown_between(date(2024, 5, 5), date(2024, 5, 5));
        assert_eq!((b.years, b.months, b.days, b.total_days), (0, 0, 0, 0));
        // Day before a birthday.
        let b = breakdown_between(date(1990, 6, 15), date(2024, 6, 14));
        assert_eq!(b.years, 33);
    }

    #[test]
    fn duration_parts_and_humanize() {
        let p = decompose_duration_secs(7 * 86_400 + 2 * 86_400 + 3 * 3600 + 4 * 60 + 5);
        assert_eq!(
            (p.weeks, p.days, p.hours, p.minutes, p.seconds, p.negative),
            (1, 2, 3, 4, 5, false)
        );
        assert_eq!(humanize_duration_secs(0), "0s");
        assert_eq!(humanize_duration_secs(45), "45s");
        assert_eq!(humanize_duration_secs(5 * 3600 + 12 * 60 + 30), "5h 12m");
        assert_eq!(humanize_duration_secs(17 * 86_400), "2w 3d");
        assert_eq!(humanize_duration_secs(-90), "-1m 30s");
        // i64 extremes must not panic.
        let _ = decompose_duration_secs(i64::MIN);
        let _ = humanize_duration_secs(i64::MAX);
        let (delta, parts) = countdown_between(i64::MIN, i64::MAX);
        assert_eq!(delta, i64::MAX);
        assert!(!parts.negative);
    }

    // ---- session history ----

    fn session(kind: SessionKind, started: i64, dur_ms: i64, completed: bool) -> SessionRecord {
        SessionRecord {
            kind,
            started_unix: started,
            duration_ms: dur_ms,
            completed,
        }
    }

    #[test]
    fn session_summary_statistics() {
        // Monday 2024-01-01 .. Wednesday 2024-01-03, UTC.
        let records = vec![
            session(
                SessionKind::Focus,
                unix(2024, 1, 1, 9, 0),
                25 * 60_000,
                true,
            ),
            session(
                SessionKind::Focus,
                unix(2024, 1, 1, 10, 0),
                25 * 60_000,
                true,
            ),
            session(
                SessionKind::Timer,
                unix(2024, 1, 2, 9, 0),
                10 * 60_000,
                false,
            ),
            session(
                SessionKind::Stopwatch,
                unix(2024, 1, 3, 18, 0),
                40 * 60_000,
                true,
            ),
            session(SessionKind::Timer, unix(2024, 1, 3, 19, 0), -5, true), // invalid
            session(SessionKind::Alarm, i64::MAX, 1000, true),              // invalid
        ];
        let s = summarize_sessions(&records, 0).unwrap();
        assert_eq!(s.sessions, 4);
        assert_eq!(s.invalid_records, 2);
        assert_eq!(s.completed, 3);
        assert_eq!(s.completion_rate, Some(0.75));
        assert_eq!(s.total_ms, 100 * 60_000);
        assert_eq!(s.median_ms, 25 * 60_000);
        assert_eq!(s.p90_ms, 40 * 60_000);
        assert_eq!(s.longest_ms, 40 * 60_000);
        assert_eq!(s.shortest_ms, 10 * 60_000);
        assert_eq!(s.by_kind[2].sessions, 2); // focus
        assert_eq!(s.by_kind[2].completion_rate, Some(1.0));
        assert_eq!(s.by_kind[0].completion_rate, Some(0.0)); // timer
        assert_eq!(s.by_weekday[1], 2); // Monday
        assert_eq!(s.by_hour[9], 2);
        assert_eq!(s.by_hour[18], 1);
        assert_eq!(s.active_days, 3);
        assert_eq!(s.longest_active_streak_days, 3);
        // First half (by time) 50m, second half 50m: 0% trend.
        assert_eq!(s.trend_pct, Some(0.0));
    }

    #[test]
    fn session_summary_empty_and_validation() {
        let s = summarize_sessions(&[], 0).unwrap();
        assert_eq!(s.sessions, 0);
        assert_eq!(s.completion_rate, None);
        assert_eq!(s.median_ms, 0);
        assert_eq!(s.trend_pct, None);
        assert!(summarize_sessions(&[], 99 * 60).is_err());
        let many = vec![session(SessionKind::Timer, 0, 1, true); MAX_SESSION_RECORDS + 1];
        assert!(summarize_sessions(&many, 0).is_err());
    }

    // ---- hostile-input hardening across the crate ----

    #[test]
    fn hostile_parser_inputs_do_not_panic() {
        for text in [
            "",
            " ",
            ":",
            "1:2:3:4",
            "99999999999999999999999999h",
            "1.5.2h",
            ".h",
            "NaNh",
            "infh",
            "-5m",
            "5x",
            "５m",         // full-width digit
            "5m\u{1f600}", // emoji after unit
            "\u{0}5m",
            "5 m 5 m 5 m 5 m 5 m 5 m 5 m 5 m",
        ] {
            let _ = parse_duration(text); // must return, not panic
        }
        assert!(parse_duration("99999999999999999999999999h").is_err());
        assert!(parse_duration("NaNh").is_err());
        // Oversized input stays bounded-time and errors or parses.
        let huge = "9".repeat(1_000_000);
        assert!(parse_duration(&huge).is_err());
        let huge_units = "1s ".repeat(100_000);
        let _ = parse_duration(&huge_units);
    }

    #[test]
    fn hostile_store_inputs_do_not_panic() {
        for text in [
            "",
            "crabby-clock-store 5",
            "crabby-clock-store 5\nalarm 999999999999999999999999 99 99 x",
            "crabby-clock-store 5\ntimer -1 -1 -1",
            "crabby-clock-store 5\n\u{0}\u{fffd}",
            "crabby-clock-store 99999999999999999999\n",
        ] {
            let _ = deserialize_store(text, 1_700_000_000_000);
            let _ = deserialize_store(text, i64::MAX);
            let _ = deserialize_store(text, i64::MIN);
        }
        let many_lines = "crabby-clock-store 5\n".to_string() + &"bogus 1\n".repeat(100_000);
        let _ = deserialize_store(&many_lines, 0);
    }

    #[test]
    fn hostile_analytics_inputs_do_not_panic() {
        // Extreme instants everywhere.
        for t in [i64::MIN, i64::MAX, -1, 0] {
            let _ = moon_phase(t);
            let _ = sun_longitude_deg(t);
            let _ = modified_julian_date(t);
            let sched = WorkSchedule::standard(0);
            let _ = business_seconds_between(&sched, t, t);
            let _ = add_business_minutes(&sched, t, 60);
            let _ = countdown_between(t, t.wrapping_neg());
        }
        // Absurd years in calendar inverses.
        assert_eq!(date_from_iso_week(i64::MAX, 1, 1), None);
        assert_eq!(date_from_ordinal(i64::MIN, 1), None);
        assert_eq!(season_events(i64::MAX), None);
        // Pain at boundaries.
        assert_eq!(meeting_pain(0, 1440), 4 * 420 + 2 * 120 + 2 * 180 + 4 * 240);
        assert_eq!(meeting_pain(u32::MAX, u32::MAX), u32::MAX);
    }
}
