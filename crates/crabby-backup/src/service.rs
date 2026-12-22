//! OS-service plan, signal stop, and local-time schedules (Leap-19).
//!
//! Three gaps the daemon loop (Leap-18) left open, closed as far
//! as this crate honestly can:
//!
//! * **Local-time schedules.** [`Schedule`] stays UTC in the jobs
//!   file (byte-compatible), but [`TimeZone`] + [`next_after_local`]
//!   evaluate the same daily/weekly/monthly wall-clock template in
//!   a fixed offset or under US/EU DST rules, with explicit
//!   spring-forward gap and fall-back overlap policies instead of
//!   silently landing an hour off twice a year. This is a small
//!   rule engine, not a tz database: no historical rule changes,
//!   no zone names beyond the two rule families, and the caller
//!   states the standard offset. Nothing here reads the host zone.
//! * **Signal stop.** On Unix the daemon loop can stop on
//!   SIGINT/SIGTERM via [`install_stop_signals`]: the handler only
//!   sets an [`AtomicBool`] (async-signal-safe), and the loop
//!   checks it between ticks and during sliced sleeps, exactly
//!   like the stop file. A tick already running finishes its
//!   current job (the per-job lock + backoff state already
//!   tolerate a hard kill; a graceful stop must not abandon a
//!   half-written snapshot either). On non-Unix this is an honest
//!   unsupported error and the stop file remains the mechanism.
//! * **OS service plan.** [`plan_service`] generates the exact
//!   unit/plist/task files and the host commands that would
//!   install them (systemd user service+timer, launchd agent,
//!   Windows Task Scheduler XML). It writes nothing and runs
//!   nothing: installing a service is a host/user decision with
//!   real privilege implications, so the plan is printed for
//!   review (`--service-plan`) and the steps are named, never
//!   executed behind the user's back. Paths are validated and
//!   escaped per format so a jobs path cannot inject extra unit
//!   directives, plist keys, or XML.

use crate::planning::{DueAssessment, DueState, MAX_COUNTED_MISSED};
use crate::{
    civil_from_unix, days_in_month, invalid, unix_from_civil, BackupJob, Result, Schedule,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

// ---------------------------------------------------------- time zones

/// How a wall-clock time inside the spring-forward gap (a local
/// time that never occurs) resolves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapPolicy {
    /// Move forward by the gap: 02:30 on US spring-forward day
    /// runs at 03:30 daylight time (the usual scheduler choice).
    ShiftForward,
    /// Refuse: no instant maps to that wall time.
    Reject,
}

/// How a wall-clock time inside the fall-back overlap (a local
/// time that occurs twice) resolves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlapPolicy {
    /// The first (daylight) occurrence.
    Earlier,
    /// The second (standard) occurrence.
    Later,
}

/// A stated zone: fixed offset, or standard offset + a DST rule
/// family. Offsets are minutes east of UTC (-12:00..=+14:00).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeZone {
    Fixed {
        offset_mins: i32,
    },
    /// US rules: DST from the second Sunday of March at 02:00
    /// local standard to the first Sunday of November at 02:00
    /// local daylight (+60 min).
    UsDst {
        standard_mins: i32,
    },
    /// EU rules: DST from the last Sunday of March at 01:00 UTC
    /// to the last Sunday of October at 01:00 UTC (+60 min).
    EuDst {
        standard_mins: i32,
    },
}

pub const MIN_OFFSET_MINS: i32 = -12 * 60;
pub const MAX_OFFSET_MINS: i32 = 14 * 60;

fn offset_ok(mins: i32) -> bool {
    (MIN_OFFSET_MINS..=MAX_OFFSET_MINS).contains(&mins) && mins % 15 == 0
}

fn parse_offset(text: &str) -> Option<i32> {
    if text.eq_ignore_ascii_case("utc") || text.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let (sign, rest) = match text.strip_prefix('-') {
        Some(r) => (-1, r),
        None => (1, text.strip_prefix('+').unwrap_or(text)),
    };
    let (h, m) = rest.split_once(':')?;
    // Digits only inside HH:MM: a second sign (`--1:00`,
    // `+01:+0`) parsed as a different offset (proof100).
    if h.len() != 2
        || m.len() != 2
        || !h.bytes().all(|b| b.is_ascii_digit())
        || !m.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let (h, m) = (h.parse::<i32>().ok()?, m.parse::<i32>().ok()?);
    if h > 14 || m > 59 {
        return None;
    }
    let mins = sign * (h * 60 + m);
    offset_ok(mins).then_some(mins)
}

fn offset_label(mins: i32) -> String {
    if mins == 0 {
        return "UTC".into();
    }
    let sign = if mins < 0 { '-' } else { '+' };
    format!("UTC{sign}{:02}:{:02}", mins.abs() / 60, mins.abs() % 60)
}

impl TimeZone {
    pub fn fixed(offset_mins: i32) -> Result<Self> {
        if offset_ok(offset_mins) {
            Ok(Self::Fixed { offset_mins })
        } else {
            invalid(format!(
                "UTC offset {offset_mins} minutes is not a real zone offset (-12:00..=+14:00, quarter hours)"
            ))
        }
    }

    /// Parse `utc`, `+05:30`, `-04:00`, `us:-05:00`, `eu:+01:00`.
    /// The offset in a DST spec is the *standard* offset.
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        let (kind, off) = match text.split_once(':') {
            Some((k, rest)) if k.eq_ignore_ascii_case("us") || k.eq_ignore_ascii_case("eu") => {
                (k.to_ascii_lowercase(), rest)
            }
            _ => (String::new(), text),
        };
        // `us:-05:00` splits above at the first colon; a bare
        // `+05:30` also contains a colon but its head is not a
        // rule name, so it falls through whole. Re-join is not
        // needed because `off` keeps the remainder verbatim.
        let Some(mins) = parse_offset(off) else {
            return invalid(format!(
                "bad time zone {text:?} (want utc, +05:30, us:-05:00, or eu:+01:00)"
            ));
        };
        Ok(match kind.as_str() {
            "us" => Self::UsDst {
                standard_mins: mins,
            },
            "eu" => Self::EuDst {
                standard_mins: mins,
            },
            _ => Self::Fixed { offset_mins: mins },
        })
    }

    pub fn label(&self) -> String {
        match *self {
            Self::Fixed { offset_mins } => offset_label(offset_mins),
            Self::UsDst { standard_mins } => {
                format!("{} standard, US DST", offset_label(standard_mins))
            }
            Self::EuDst { standard_mins } => {
                format!("{} standard, EU DST", offset_label(standard_mins))
            }
        }
    }

    fn standard_mins(&self) -> i32 {
        match *self {
            Self::Fixed { offset_mins } => offset_mins,
            Self::UsDst { standard_mins } | Self::EuDst { standard_mins } => standard_mins,
        }
    }

    /// UTC instant DST starts in `year`, if this zone has DST.
    fn dst_start_unix(&self, year: i64) -> Option<i64> {
        match *self {
            Self::Fixed { .. } => None,
            Self::UsDst { standard_mins } => {
                // Second Sunday of March, 02:00 local standard.
                let day = nth_weekday_of_month(year, 3, 0, 2);
                Some(unix_from_civil(year, 3, day, 2, 0) as i64 - standard_mins as i64 * 60)
            }
            Self::EuDst { .. } => {
                // Last Sunday of March, 01:00 UTC.
                let day = last_weekday_of_month(year, 3, 0);
                Some(unix_from_civil(year, 3, day, 1, 0) as i64)
            }
        }
    }

    /// UTC instant DST ends in `year`, if this zone has DST.
    fn dst_end_unix(&self, year: i64) -> Option<i64> {
        match *self {
            Self::Fixed { .. } => None,
            Self::UsDst { standard_mins } => {
                // First Sunday of November, 02:00 local daylight.
                let day = nth_weekday_of_month(year, 11, 0, 1);
                Some(unix_from_civil(year, 11, day, 2, 0) as i64 - (standard_mins as i64 + 60) * 60)
            }
            Self::EuDst { .. } => {
                let day = last_weekday_of_month(year, 10, 0);
                Some(unix_from_civil(year, 10, day, 1, 0) as i64)
            }
        }
    }

    pub fn is_dst(&self, unix: u64) -> bool {
        let (year, ..) = civil_from_unix(unix);
        match (self.dst_start_unix(year), self.dst_end_unix(year)) {
            (Some(start), Some(end)) => {
                let t = unix as i64;
                // Northern-hemisphere rules only: start < end.
                t >= start && t < end
            }
            _ => false,
        }
    }

    /// Offset (minutes east of UTC) in force at `unix`.
    pub fn offset_mins_at(&self, unix: u64) -> i32 {
        self.standard_mins() + if self.is_dst(unix) { 60 } else { 0 }
    }

    /// Local civil time at `unix`: (y, m, d, h, mi, s).
    pub fn local_civil(&self, unix: u64) -> (i64, u32, u32, u32, u32, u32) {
        let shifted = unix as i64 + self.offset_mins_at(unix) as i64 * 60;
        civil_from_unix(shifted.max(0) as u64)
    }

    /// Format `unix` in this zone, e.g. `2026-12-18 10:58 UTC-05:00`.
    pub fn format_unix(&self, unix: u64) -> String {
        let (y, mo, d, h, mi, _) = self.local_civil(unix);
        format!(
            "{y:04}-{mo:02}-{d:02} {h:02}:{mi:02} {}",
            offset_label(self.offset_mins_at(unix))
        )
    }

    /// Resolve a local wall-clock time to a UTC instant.
    /// `None` only for a gap time under [`GapPolicy::Reject`]
    /// or an invalid civil date.
    pub fn local_to_unix(
        &self,
        year: i64,
        month: u32,
        day: u32,
        hour: u32,
        minute: u32,
        gap: GapPolicy,
        overlap: OverlapPolicy,
    ) -> Option<u64> {
        if !(1..=12).contains(&month)
            || day < 1
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
        {
            return None;
        }
        let wall = unix_from_civil(year, month, day, hour, minute) as i64;
        let std_off = self.standard_mins() as i64 * 60;
        let dst_off = std_off + 3600;
        let has_dst = !matches!(self, Self::Fixed { .. });
        // Candidate instants under each offset; a candidate is
        // real when the offset it assumed is the one in force.
        let cand_std = wall - std_off;
        let cand_dst = wall - dst_off;
        let std_real = cand_std >= 0 && self.offset_mins_at(cand_std as u64) as i64 * 60 == std_off;
        let dst_real =
            has_dst && cand_dst >= 0 && self.offset_mins_at(cand_dst as u64) as i64 * 60 == dst_off;
        let picked = match (std_real, dst_real) {
            (true, true) => Some(match overlap {
                // Daylight candidate is the earlier instant.
                OverlapPolicy::Earlier => cand_dst,
                OverlapPolicy::Later => cand_std,
            }),
            (true, false) => Some(cand_std),
            (false, true) => Some(cand_dst),
            (false, false) => match gap {
                GapPolicy::Reject => None,
                // Shift forward by the gap: the wall time plus
                // one hour, read in daylight time.
                GapPolicy::ShiftForward => Some(wall + 3600 - dst_off),
            },
        }?;
        u64::try_from(picked).ok()
    }
}

/// Weekday (0=Sun) of a civil date. 1970-01-01 was Thursday.
fn weekday_of(year: i64, month: u32, day: u32) -> u32 {
    let days = (unix_from_civil(year, month, day, 0, 0) / 86_400) as i64;
    (days + 4).rem_euclid(7) as u32
}

fn nth_weekday_of_month(year: i64, month: u32, weekday: u32, n: u32) -> u32 {
    let first = weekday_of(year, month, 1);
    let delta = (weekday + 7 - first) % 7;
    1 + delta + (n - 1) * 7
}

fn last_weekday_of_month(year: i64, month: u32, weekday: u32) -> u32 {
    let last = days_in_month(year, month);
    let wd = weekday_of(year, month, last);
    last - (wd + 7 - weekday) % 7
}

/// Next run of `schedule` read as a *local wall-clock* template
/// in `zone`, strictly after `now_unix`. Manual never runs;
/// Hourly is every hour on the hour UTC (an hour is an hour in
/// every zone, and the template carries no minute). Gap times
/// shift forward, overlap times take the earlier occurrence —
/// the scheduler defaults; use [`TimeZone::local_to_unix`]
/// directly for other policies.
pub fn next_after_local(schedule: Schedule, zone: TimeZone, now_unix: u64) -> Option<u64> {
    let (hour, minute) = match schedule {
        Schedule::Manual => return None,
        Schedule::Hourly => return Some((now_unix / 3600 + 1) * 3600),
        Schedule::Daily { hour, minute }
        | Schedule::Weekly { hour, minute, .. }
        | Schedule::Monthly { hour, minute, .. } => (hour as u32, minute as u32),
    };
    // Walk local dates forward from yesterday (an overlap/gap
    // shift can move an instant across local midnight) until a
    // matching date resolves strictly after now. Bounded: a
    // monthly template matches within ~62 days worst case.
    let (y0, m0, d0, ..) = zone.local_civil(now_unix);
    let start_days = (unix_from_civil(y0, m0, d0, 0, 0) / 86_400) as i64 - 1;
    for i in 0..400i64 {
        let date_unix = ((start_days + i).max(0) as u64) * 86_400;
        let (y, m, d, ..) = civil_from_unix(date_unix);
        let matches = match schedule {
            Schedule::Daily { .. } => true,
            Schedule::Weekly { weekday, .. } => weekday_of(y, m, d) == weekday as u32,
            Schedule::Monthly { day, .. } => d == (day as u32).min(days_in_month(y, m)),
            Schedule::Manual | Schedule::Hourly => unreachable!(),
        };
        if !matches {
            continue;
        }
        if let Some(at) = zone.local_to_unix(
            y,
            m,
            d,
            hour,
            minute,
            GapPolicy::ShiftForward,
            OverlapPolicy::Earlier,
        ) {
            if at > now_unix {
                return Some(at);
            }
        }
    }
    None
}

/// Human label for a schedule read in `zone`, e.g.
/// `Daily at 02:00 UTC-05:00 standard, US DST (local)`.
pub fn local_schedule_label(schedule: Schedule, zone: TimeZone) -> String {
    match schedule {
        Schedule::Manual => "Manual only".into(),
        Schedule::Hourly => "Every hour".into(),
        Schedule::Daily { hour, minute } => {
            format!("Daily at {hour:02}:{minute:02} {} (local)", zone.label())
        }
        Schedule::Weekly {
            weekday,
            hour,
            minute,
        } => format!(
            "Weekly on {} at {hour:02}:{minute:02} {} (local)",
            crate::WEEKDAYS[(weekday % 7) as usize],
            zone.label()
        ),
        Schedule::Monthly { day, hour, minute } => format!(
            "Monthly on day {day} at {hour:02}:{minute:02} {} (local)",
            zone.label()
        ),
    }
}

/// Due assessment with the schedule template read as local
/// wall-clock in `zone` (Leap-32): the exact mirror of
/// [`crate::planning::assess_job`] over
/// [`next_after_local`] instead of the UTC template, so
/// Disabled/Manual/NeverRun/Due/Overdue, missed counting
/// (capped), grace split and next-run semantics cannot
/// drift between the UTC daemon assessment and a stated-zone
/// evaluation. This function runs nothing; the stated-zone
/// daemon tick that executes on this assessment is
/// [`crate::zone_tick::run_zone_tick`] (Leap-36).
pub fn assess_job_local(
    job: &BackupJob,
    last_success_unix: Option<u64>,
    zone: TimeZone,
    now_unix: u64,
    grace_secs: u64,
) -> DueAssessment {
    let base = DueAssessment {
        job_id: job.id.clone(),
        state: DueState::NotDue,
        missed_occurrences: 0,
        missed_count_capped: false,
        first_missed_unix: None,
        latest_missed_unix: None,
        next_run_unix: next_after_local(job.schedule, zone, now_unix),
        overdue_secs: 0,
    };
    if !job.enabled {
        return DueAssessment {
            state: DueState::Disabled,
            next_run_unix: None,
            ..base
        };
    }
    if job.schedule == Schedule::Manual {
        return DueAssessment {
            state: DueState::Manual,
            ..base
        };
    }
    let Some(last) = last_success_unix else {
        return DueAssessment {
            state: DueState::NeverRun,
            ..base
        };
    };
    let mut missed = 0u32;
    let mut first = None;
    let mut latest = None;
    let mut capped = false;
    let mut cursor = last;
    while let Some(next) = next_after_local(job.schedule, zone, cursor) {
        if next > now_unix {
            break;
        }
        if missed >= MAX_COUNTED_MISSED {
            capped = true;
            break;
        }
        missed += 1;
        first.get_or_insert(next);
        latest = Some(next);
        cursor = next;
    }
    if missed == 0 {
        return base;
    }
    let overdue_secs = now_unix.saturating_sub(latest.unwrap_or(now_unix));
    DueAssessment {
        state: if overdue_secs <= grace_secs {
            DueState::Due
        } else {
            DueState::Overdue
        },
        missed_occurrences: missed,
        missed_count_capped: capped,
        first_missed_unix: first,
        latest_missed_unix: latest,
        overdue_secs,
        ..base
    }
}

// ---------------------------------------------------------- signal stop

/// Shared stop flag the daemon loop polls. Clone the `Arc` into
/// [`crate::daemon::DaemonLoopConfig::stop_flag`].
pub fn new_stop_flag() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

#[cfg(unix)]
static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn on_stop_signal(_sig: i32) {
    // Async-signal-safe: one atomic store, nothing else.
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

/// Install SIGINT/SIGTERM handlers that set `flag` (Unix).
/// The handler itself only sets a process-global atomic; a
/// forwarder thread mirrors it into `flag` within ~50 ms so
/// the loop's sliced sleep stops promptly. Installing twice
/// is harmless (the same handler is re-registered).
///
/// Non-Unix: honest error — use the stop file there. This
/// crate does not pretend a Windows console handler exists.
pub fn install_stop_signals(flag: &Arc<AtomicBool>) -> Result<()> {
    #[cfg(unix)]
    {
        extern "C" {
            fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
        }
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        // SAFETY: `signal` with a plain fn pointer whose body
        // is a single atomic store; no Rust state is touched
        // from signal context.
        unsafe {
            signal(SIGINT, on_stop_signal);
            signal(SIGTERM, on_stop_signal);
        }
        let flag = Arc::clone(flag);
        std::thread::spawn(move || loop {
            if SIGNAL_STOP.load(Ordering::SeqCst) {
                flag.store(true, Ordering::SeqCst);
                break;
            }
            if flag.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        });
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = flag;
        invalid("signal stop is Unix-only in this build; use --daemon-stop-file")
    }
}

/// True when a stop signal has been received (Unix), for
/// callers that poll instead of sharing a flag.
pub fn stop_signal_received() -> bool {
    #[cfg(unix)]
    {
        SIGNAL_STOP.load(Ordering::SeqCst)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

// ---------------------------------------------------------- service plan

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceKind {
    SystemdUser,
    LaunchdAgent,
    WindowsTask,
}

impl ServiceKind {
    pub fn parse(text: &str) -> Result<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "systemd" | "systemd-user" => Ok(Self::SystemdUser),
            "launchd" | "launchd-agent" => Ok(Self::LaunchdAgent),
            "windows" | "windows-task" | "task-scheduler" => Ok(Self::WindowsTask),
            other => invalid(format!(
                "unknown service kind {other:?} (want systemd, launchd, or windows)"
            )),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::SystemdUser => "systemd user service + timer",
            Self::LaunchdAgent => "launchd agent",
            Self::WindowsTask => "Windows Task Scheduler task",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceFile {
    /// Suggested install location (the host/user writes it).
    pub path: PathBuf,
    pub contents: String,
}

/// A generated, reviewable install plan. Nothing in it has
/// been written or executed; `install_steps` / `uninstall_steps`
/// are commands for the user/host to run deliberately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePlan {
    pub kind: ServiceKind,
    pub files: Vec<ServiceFile>,
    pub install_steps: Vec<String>,
    pub uninstall_steps: Vec<String>,
    /// Honest limits of this plan, printed with it.
    pub notes: Vec<String>,
}

impl ServicePlan {
    pub fn render(&self) -> String {
        let mut out = format!(
            "Crabby Backup OS service plan: {} (plan only - nothing written or installed)\n",
            self.kind.label()
        );
        for f in &self.files {
            out.push_str(&format!("\n--- {} ---\n{}", f.path.display(), f.contents));
            if !f.contents.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str("\nInstall (run deliberately, in order):\n");
        for (i, s) in self.install_steps.iter().enumerate() {
            out.push_str(&format!("  {}. {s}\n", i + 1));
        }
        out.push_str("Uninstall:\n");
        for (i, s) in self.uninstall_steps.iter().enumerate() {
            out.push_str(&format!("  {}. {s}\n", i + 1));
        }
        for n in &self.notes {
            out.push_str(&format!("Note: {n}\n"));
        }
        out
    }
}

fn clean_path(what: &str, path: &Path) -> Result<String> {
    // display() lossy-mangles non-UTF-8 paths: the generated unit
    // would point at a different file while looking ready.
    let Some(s) = path.to_str() else {
        return invalid(format!(
            "{what} path is not valid UTF-8; refusing to embed it in a service file"
        ));
    };
    let s = s.to_string();
    if s.is_empty()
        || crate::has_invisible_format(&s)
        || s.chars()
            .any(|c| c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}'))
    {
        return invalid(format!(
            "{what} path {s:?} is empty or contains control characters; refusing to embed it in a service file"
        ));
    }
    Ok(s)
}

/// systemd unit value quoting: wrap in double quotes, escape
/// backslash/quote, double `%` (specifier expansion) and `$`
/// (environment-variable expansion, which systemd performs even
/// inside quotes; `$$` is the literal dollar).
fn systemd_quote(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('%', "%%")
            .replace('$', "$$")
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    )
}

/// Windows C-runtime argument quoting: backslash runs before a
/// quote (or the closing quote) must be doubled, or a path ending
/// in `\` escapes the closing quote and merges following args.
fn windows_quote(s: &str) -> String {
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in s.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Generate the service plan for running
/// `crabby-backup --daemon-loop <jobs> --daemon-stop-file <stop>`
/// under the OS scheduler. `interval_secs` is the loop tick
/// interval (1..=86400). The stop file lives next to the jobs
/// file so the OS stop command and the loop agree on it.
pub fn plan_service(
    kind: ServiceKind,
    exe: &Path,
    jobs_file: &Path,
    interval_secs: u64,
) -> Result<ServicePlan> {
    if !(1..=86_400).contains(&interval_secs) {
        return invalid("service interval must be 1..=86400 seconds");
    }
    let exe_s = clean_path("executable", exe)?;
    let jobs_s = clean_path("jobs file", jobs_file)?;
    let stop_file = jobs_file.with_extension("stop");
    let stop_s = clean_path("stop file", &stop_file)?;
    let args = [
        "--daemon-loop".to_string(),
        jobs_s.clone(),
        "--daemon-interval-secs".to_string(),
        interval_secs.to_string(),
        "--daemon-stop-file".to_string(),
        stop_s.clone(),
    ];
    let notes = vec![
        "Plan only: Crabby Backup does not install services, write these files, or run these commands.".into(),
        "The daemon loop reloads the jobs file every tick and honours the stop file and (Unix) SIGINT/SIGTERM between ticks; a running backup finishes its current job.".into(),
        "Schedule times in the jobs file are UTC; see TimeZone/next_after_local for local-time evaluation.".into(),
    ];
    Ok(match kind {
        ServiceKind::SystemdUser => {
            let exec_start = std::iter::once(systemd_quote(&exe_s))
                .chain(args.iter().map(|a| systemd_quote(a)))
                .collect::<Vec<_>>()
                .join(" ");
            let service = format!(
                "[Unit]\nDescription=Crabby Backup daemon loop\nAfter=default.target\n\n[Service]\nType=simple\nExecStart={exec_start}\nRestart=on-failure\nRestartSec=60\nNoNewPrivileges=true\nPrivateTmp=true\n\n[Install]\nWantedBy=default.target\n"
            );
            // Timer is the belt to the service's braces: if the
            // loop ever exits cleanly, the timer restarts it.
            let timer = "[Unit]\nDescription=Restart Crabby Backup daemon loop if it exits\n\n[Timer]\nOnBootSec=2min\nOnUnitInactiveSec=5min\nUnit=crabby-backup.service\n\n[Install]\nWantedBy=timers.target\n".to_string();
            ServicePlan {
                kind,
                files: vec![
                    ServiceFile {
                        path: PathBuf::from("~/.config/systemd/user/crabby-backup.service"),
                        contents: service,
                    },
                    ServiceFile {
                        path: PathBuf::from("~/.config/systemd/user/crabby-backup.timer"),
                        contents: timer,
                    },
                ],
                install_steps: vec![
                    "Write the two files above under ~/.config/systemd/user/".into(),
                    "systemctl --user daemon-reload".into(),
                    "systemctl --user enable --now crabby-backup.service crabby-backup.timer"
                        .into(),
                    "systemctl --user status crabby-backup.service".into(),
                ],
                uninstall_steps: vec![
                    "systemctl --user disable --now crabby-backup.timer crabby-backup.service"
                        .into(),
                    "Remove ~/.config/systemd/user/crabby-backup.service and crabby-backup.timer"
                        .into(),
                    "systemctl --user daemon-reload".into(),
                ],
                notes,
            }
        }
        ServiceKind::LaunchdAgent => {
            let mut argv = String::new();
            for a in std::iter::once(&exe_s).chain(args.iter()) {
                argv.push_str(&format!("        <string>{}</string>\n", xml_escape(a)));
            }
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n    <key>Label</key>\n    <string>com.crabbyfiles.backup</string>\n    <key>ProgramArguments</key>\n    <array>\n{argv}    </array>\n    <key>RunAtLoad</key>\n    <true/>\n    <key>KeepAlive</key>\n    <dict>\n        <key>SuccessfulExit</key>\n        <false/>\n    </dict>\n    <key>ThrottleInterval</key>\n    <integer>60</integer>\n</dict>\n</plist>\n"
            );
            ServicePlan {
                kind,
                files: vec![ServiceFile {
                    path: PathBuf::from("~/Library/LaunchAgents/com.crabbyfiles.backup.plist"),
                    contents: plist,
                }],
                install_steps: vec![
                    "Write the file above under ~/Library/LaunchAgents/".into(),
                    "launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.crabbyfiles.backup.plist".into(),
                    "launchctl print gui/$(id -u)/com.crabbyfiles.backup".into(),
                ],
                uninstall_steps: vec![
                    "launchctl bootout gui/$(id -u)/com.crabbyfiles.backup".into(),
                    "Remove ~/Library/LaunchAgents/com.crabbyfiles.backup.plist".into(),
                ],
                notes,
            }
        }
        ServiceKind::WindowsTask => {
            // Task Scheduler XML: logon trigger, restart on
            // failure, run only for the current user (no stored
            // password, no elevation requested by the plan).
            let arguments = args
                .iter()
                .map(|a| windows_quote(a))
                .collect::<Vec<_>>()
                .join(" ");
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n  <RegistrationInfo>\n    <Description>Crabby Backup daemon loop</Description>\n  </RegistrationInfo>\n  <Triggers>\n    <LogonTrigger>\n      <Enabled>true</Enabled>\n    </LogonTrigger>\n  </Triggers>\n  <Principals>\n    <Principal id=\"Author\">\n      <LogonType>InteractiveToken</LogonType>\n      <RunLevel>LeastPrivilege</RunLevel>\n    </Principal>\n  </Principals>\n  <Settings>\n    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n    <RestartOnFailure>\n      <Interval>PT1M</Interval>\n      <Count>3</Count>\n    </RestartOnFailure>\n    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n  </Settings>\n  <Actions Context=\"Author\">\n    <Exec>\n      <Command>{}</Command>\n      <Arguments>{}</Arguments>\n    </Exec>\n  </Actions>\n</Task>\n",
                xml_escape(&exe_s),
                xml_escape(&arguments)
            );
            ServicePlan {
                kind,
                files: vec![ServiceFile {
                    path: PathBuf::from("crabby-backup-task.xml"),
                    contents: xml,
                }],
                install_steps: vec![
                    "Save the XML above as crabby-backup-task.xml".into(),
                    "schtasks /Create /TN \"Crabby Backup\" /XML crabby-backup-task.xml".into(),
                    "schtasks /Run /TN \"Crabby Backup\"".into(),
                ],
                uninstall_steps: vec![
                    "schtasks /End /TN \"Crabby Backup\"".into(),
                    "schtasks /Delete /TN \"Crabby Backup\" /F".into(),
                ],
                notes: {
                    let mut n = notes;
                    n.push("Windows has no Unix signal stop in this build: end the task or create the stop file; the loop honours the stop file during sleeps.".into());
                    n
                },
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unix(y: i64, m: u32, d: u32, h: u32, mi: u32) -> u64 {
        unix_from_civil(y, m, d, h, mi)
    }

    #[test]
    fn zone_parse_and_labels() {
        assert_eq!(
            TimeZone::parse("utc").unwrap(),
            TimeZone::Fixed { offset_mins: 0 }
        );
        assert_eq!(
            TimeZone::parse("+05:30").unwrap(),
            TimeZone::Fixed { offset_mins: 330 }
        );
        assert_eq!(
            TimeZone::parse("us:-05:00").unwrap(),
            TimeZone::UsDst {
                standard_mins: -300
            }
        );
        assert_eq!(
            TimeZone::parse("eu:+01:00").unwrap(),
            TimeZone::EuDst { standard_mins: 60 }
        );
        for bad in [
            "",
            "+5:30",
            "+15:00",
            "-13:00",
            "+05:20",
            "us:",
            "mars:+01:00",
            "+05:60",
        ] {
            assert!(TimeZone::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(TimeZone::parse("+05:30").unwrap().label(), "UTC+05:30");
        assert!(TimeZone::parse("us:-05:00")
            .unwrap()
            .label()
            .contains("US DST"));
    }

    #[test]
    fn fixed_offset_round_trip() {
        let ist = TimeZone::parse("+05:30").unwrap();
        let t = unix(2026, 12, 18, 15, 58);
        assert_eq!(ist.local_civil(t), (2026, 12, 18, 21, 28, 0));
        assert_eq!(
            ist.local_to_unix(
                2026,
                12,
                18,
                21,
                28,
                GapPolicy::Reject,
                OverlapPolicy::Earlier
            ),
            Some(t)
        );
        assert_eq!(ist.format_unix(t), "2026-12-18 21:28 UTC+05:30");
        assert!(!ist.is_dst(t));
    }

    #[test]
    fn us_dst_transitions_2026() {
        // 2026: DST Mar 8 02:00 EST -> Nov 1 02:00 EDT.
        let et = TimeZone::parse("us:-05:00").unwrap();
        assert!(!et.is_dst(unix(2026, 3, 8, 6, 59)));
        assert!(et.is_dst(unix(2026, 3, 8, 7, 0)));
        assert!(et.is_dst(unix(2026, 11, 1, 5, 59)));
        assert!(!et.is_dst(unix(2026, 11, 1, 6, 0)));
        assert_eq!(et.offset_mins_at(unix(2026, 7, 1, 12, 0)), -240);
        assert_eq!(et.offset_mins_at(unix(2026, 1, 1, 12, 0)), -300);
    }

    #[test]
    fn eu_dst_transitions_2026() {
        // 2026: DST Mar 29 01:00 UTC -> Oct 25 01:00 UTC.
        let cet = TimeZone::parse("eu:+01:00").unwrap();
        assert!(!cet.is_dst(unix(2026, 3, 29, 0, 59)));
        assert!(cet.is_dst(unix(2026, 3, 29, 1, 0)));
        assert!(cet.is_dst(unix(2026, 10, 25, 0, 59)));
        assert!(!cet.is_dst(unix(2026, 10, 25, 1, 0)));
    }

    #[test]
    fn gap_and_overlap_policies() {
        let et = TimeZone::parse("us:-05:00").unwrap();
        // 2026-03-08 02:30 never occurs.
        assert_eq!(
            et.local_to_unix(2026, 3, 8, 2, 30, GapPolicy::Reject, OverlapPolicy::Earlier),
            None
        );
        let shifted = et
            .local_to_unix(
                2026,
                3,
                8,
                2,
                30,
                GapPolicy::ShiftForward,
                OverlapPolicy::Earlier,
            )
            .unwrap();
        assert_eq!(et.local_civil(shifted), (2026, 3, 8, 3, 30, 0));
        // 2026-11-01 01:30 occurs twice, one hour apart.
        let early = et
            .local_to_unix(
                2026,
                11,
                1,
                1,
                30,
                GapPolicy::Reject,
                OverlapPolicy::Earlier,
            )
            .unwrap();
        let late = et
            .local_to_unix(2026, 11, 1, 1, 30, GapPolicy::Reject, OverlapPolicy::Later)
            .unwrap();
        assert_eq!(late - early, 3600);
        assert_eq!(et.offset_mins_at(early), -240);
        assert_eq!(et.offset_mins_at(late), -300);
    }

    #[test]
    fn next_after_local_daily_across_dst() {
        let et = TimeZone::parse("us:-05:00").unwrap();
        let daily_2am = Schedule::Daily { hour: 2, minute: 0 };
        // Day before spring forward: next is the gap day,
        // shifted to 03:00 EDT = 07:00 UTC.
        let next = next_after_local(daily_2am, et, unix(2026, 3, 7, 12, 0)).unwrap();
        assert_eq!(next, unix(2026, 3, 8, 7, 0));
        // Summer: 02:00 EDT = 06:00 UTC; winter 07:00 UTC.
        let next = next_after_local(daily_2am, et, unix(2026, 7, 1, 12, 0)).unwrap();
        assert_eq!(next, unix(2026, 7, 2, 6, 0));
        let next = next_after_local(daily_2am, et, unix(2026, 1, 1, 12, 0)).unwrap();
        assert_eq!(next, unix(2026, 1, 2, 7, 0));
        // Strictly after: exactly at a run goes to tomorrow.
        let next = next_after_local(daily_2am, et, unix(2026, 1, 2, 7, 0)).unwrap();
        assert_eq!(next, unix(2026, 1, 3, 7, 0));
    }

    #[test]
    fn next_after_local_weekly_monthly_fixed() {
        let ist = TimeZone::parse("+05:30").unwrap();
        // 2026-12-18 is a Friday. Weekly Sun 03:30 IST = Sat 22:00 UTC.
        let weekly = Schedule::Weekly {
            weekday: 0,
            hour: 3,
            minute: 30,
        };
        let next = next_after_local(weekly, ist, unix(2026, 12, 18, 0, 0)).unwrap();
        assert_eq!(next, unix(2026, 12, 19, 22, 0));
        // Monthly day 31 clamps to Feb 28 (2027), 02:00 IST.
        let monthly = Schedule::Monthly {
            day: 31,
            hour: 2,
            minute: 0,
        };
        let next = next_after_local(monthly, ist, unix(2027, 2, 1, 0, 0)).unwrap();
        assert_eq!(ist.local_civil(next), (2027, 2, 28, 2, 0, 0));
        assert_eq!(next_after_local(Schedule::Manual, ist, 0), None);
        assert_eq!(
            next_after_local(Schedule::Hourly, ist, unix(2026, 1, 1, 0, 30)),
            Some(unix(2026, 1, 1, 1, 0))
        );
        assert!(local_schedule_label(monthly, ist).contains("UTC+05:30"));
    }

    #[test]
    fn service_plans_escape_and_stay_plans() {
        let exe = Path::new("/opt/crabby/crabby-backup");
        let jobs = Path::new("/home/u/My Jobs/backup-jobs.txt");
        let plan = plan_service(ServiceKind::SystemdUser, exe, jobs, 60).unwrap();
        assert_eq!(plan.files.len(), 2);
        let unit = &plan.files[0].contents;
        assert!(unit.contains("ExecStart=\"/opt/crabby/crabby-backup\" \"--daemon-loop\""));
        assert!(unit.contains("\"/home/u/My Jobs/backup-jobs.txt\""));
        assert!(unit.contains("backup-jobs.stop"));
        assert!(plan.render().contains("nothing written or installed"));
        // % specifier in a path is doubled, quote escaped.
        let plan = plan_service(
            ServiceKind::SystemdUser,
            Path::new("/opt/%h/crabby-backup"),
            jobs,
            60,
        )
        .unwrap();
        assert!(plan.files[0].contents.contains("%%h"));

        let plan = plan_service(
            ServiceKind::LaunchdAgent,
            exe,
            Path::new("/tmp/a&b/jobs.txt"),
            120,
        )
        .unwrap();
        assert!(plan.files[0].contents.contains("/tmp/a&amp;b/jobs.txt"));
        assert!(plan.files[0].contents.contains("com.crabbyfiles.backup"));

        let plan = plan_service(
            ServiceKind::WindowsTask,
            Path::new(r"C:\Crabby\crabby-backup.exe"),
            Path::new(r"C:\Users\u\jobs.txt"),
            60,
        )
        .unwrap();
        assert!(plan.files[0].contents.contains("<LogonTrigger>"));
        assert!(plan.files[0].contents.contains("LeastPrivilege"));
        assert!(plan.notes.iter().any(|n| n.contains("stop file")));

        // Injection / nonsense refused.
        assert!(plan_service(
            ServiceKind::SystemdUser,
            Path::new("/x\nExecStart=/bin/sh"),
            jobs,
            60
        )
        .is_err());
        assert!(plan_service(ServiceKind::SystemdUser, exe, jobs, 0).is_err());
        assert!(plan_service(ServiceKind::SystemdUser, exe, jobs, 86_401).is_err());
        assert!(ServiceKind::parse("cron").is_err());
        assert_eq!(
            ServiceKind::parse("windows").unwrap(),
            ServiceKind::WindowsTask
        );
    }

    #[test]
    fn proof5_service_plan_escaping() {
        // systemd expands $VAR even inside quotes; $$ is the literal.
        let plan = plan_service(
            ServiceKind::SystemdUser,
            Path::new("/opt/$HOME/crabby-backup"),
            Path::new("/home/u/${JOBS}/jobs.txt"),
            60,
        )
        .unwrap();
        let unit = &plan.files[0].contents;
        assert!(unit.contains("$$HOME"), "{unit}");
        assert!(unit.contains("$${JOBS}"), "{unit}");
        // Windows: trailing backslash must not escape the closing quote.
        let plan = plan_service(
            ServiceKind::WindowsTask,
            Path::new(r"C:\Crabby\crabby-backup.exe"),
            Path::new(r"C:\Users\u\jobs\"),
            60,
        )
        .unwrap();
        let xml = &plan.files[0].contents;
        assert!(xml.contains(r"&quot;C:\Users\u\jobs\\&quot;"), "{xml}");
        // XML-invalid scalars must be refused, not embedded.
        assert!(plan_service(
            ServiceKind::LaunchdAgent,
            Path::new("/opt/\u{fffe}/crabby-backup"),
            Path::new("/tmp/jobs.txt"),
            60
        )
        .is_err());
    }

    #[test]
    fn leap32_local_due_mirrors_utc_assessment_in_zone() {
        let job = |schedule: Schedule| {
            let mut j = BackupJob::new("Docs", vec![PathBuf::from("/src")], PathBuf::from("/dst"));
            j.schedule = schedule;
            j
        };
        let ist = TimeZone::parse("+05:30").unwrap();
        let daily = job(Schedule::Daily { hour: 2, minute: 0 });
        // 2026-12-19 00:00 UTC = 05:30 IST: today's 02:00 IST
        // occurrence (2026-12-18 20:30 UTC) is 3.5h old.
        let now = unix(2026, 12, 19, 0, 0);
        let a = assess_job_local(&daily, Some(unix(2026, 12, 17, 0, 0)), ist, now, 3600);
        assert_eq!(a.state, DueState::Overdue);
        assert_eq!(a.missed_occurrences, 2);
        assert_eq!(a.latest_missed_unix, Some(unix(2026, 12, 18, 20, 30)));
        assert_eq!(a.next_run_unix, Some(unix(2026, 12, 19, 20, 30)));
        // Within grace of the latest occurrence: Due.
        let a = assess_job_local(
            &daily,
            Some(unix(2026, 12, 18, 0, 0)),
            ist,
            unix(2026, 12, 18, 21, 0),
            3600,
        );
        assert_eq!((a.state, a.missed_occurrences), (DueState::Due, 1));
        // Ran after the latest local occurrence: NotDue, even
        // though the UTC template would still be pending.
        let a = assess_job_local(&daily, Some(unix(2026, 12, 18, 21, 0)), ist, now, 3600);
        assert_eq!((a.state, a.missed_occurrences), (DueState::NotDue, 0));
        // NeverRun / Manual / Disabled mirror the UTC states.
        assert_eq!(
            assess_job_local(&daily, None, ist, now, 0).state,
            DueState::NeverRun
        );
        assert_eq!(
            assess_job_local(&job(Schedule::Manual), None, ist, now, 0).state,
            DueState::Manual
        );
        let mut off = daily.clone();
        off.enabled = false;
        let a = assess_job_local(&off, None, ist, now, 0);
        assert_eq!((a.state, a.next_run_unix), (DueState::Disabled, None));
        // US DST spring-forward: daily 02:30 shifts to 03:30
        // daylight; assessment counts that shifted occurrence.
        let us = TimeZone::parse("us:-05:00").unwrap();
        let gap_job = job(Schedule::Daily {
            hour: 2,
            minute: 30,
        });
        // 2026-03-08 is US spring-forward; 02:30 local shifts
        // to 03:30 EDT = 07:30 UTC.
        let a = assess_job_local(
            &gap_job,
            Some(unix(2026, 3, 7, 12, 0)),
            us,
            unix(2026, 3, 8, 12, 0),
            3600,
        );
        assert_eq!(a.missed_occurrences, 1);
        assert_eq!(a.latest_missed_unix, Some(unix(2026, 3, 8, 7, 30)));
    }
}

#[cfg(test)]
mod proof100_tests {
    use super::*;

    #[test]
    fn proof100_service_clean_path_refuses_format() {
        for c in ['\u{202e}', '\u{fe0f}', '\u{e0100}'] {
            assert!(
                clean_path("exe", Path::new(&format!("/bin/a{c}b"))).is_err(),
                "{c:?}"
            );
        }
        assert!(clean_path("exe", Path::new("/bin/crabby-backup")).is_ok());
    }
}
