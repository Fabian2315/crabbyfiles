//! Headless reminder delivery: reminders fire while the Notes
//! window is closed.
//!
//! Before this module a reminder was in-app only — nothing
//! fired until the next launch surfaced it as overdue. The
//! daemon (`crabby-notes --reminders-daemon`, or a single
//! `--reminders-once` pass for cron/systemd timers) closes
//! that gap without a new service of its own:
//!
//! - each tick re-reads the real notes store (never writes it,
//!   never marks a reminder done — that stays a user action in
//!   the app, and marking a recurring reminder done advances
//!   it to the next occurrence, which then fires in turn);
//! - due occurrences on live notes (not trashed/archived, the
//!   same set the Reminders view shows) are delivered into the
//!   shared Crabby Notifications store, so per-app permission,
//!   focus/DND and digest rules of that center decide banner
//!   vs silent vs suppressed — the daemon does not bypass them,
//!   and overdue reminders stay `Normal` urgency for the same
//!   reason;
//! - exactly-once-per-occurrence is approximated honestly as
//!   at-least-once: an occurrence `(note_id, at)` is recorded
//!   in a strict ledger sidecar (`<store>.reminder-ledger`)
//!   after delivery, so a crash between delivery and ledger
//!   save can refire once (the notification group key coalesces
//!   a rapid duplicate), but a recorded occurrence never
//!   refires. A delivery *failure* records nothing, so the
//!   next tick retries; a *suppressed* delivery (user blocked
//!   the app) is recorded, so it does not retry-spam;
//! - catch-up is bounded: an occurrence overdue by more than
//!   the catch-up window (default 7 days) is recorded
//!   `skipped-stale` and reported, not delivered as a surprise
//!   banner for a long-dead reminder; a per-tick cap delivers
//!   oldest-first and defers the rest to the next tick;
//! - privacy: the notification carries the note title only by
//!   default — no body excerpt unless explicitly opted in, and
//!   a generic-title mode carries neither;
//! - safety mirrors the prefs sidecar: a corrupt/oversized/
//!   non-regular ledger is an error and is never overwritten,
//!   unknown ledger lines from a newer build are preserved,
//!   saves are atomic and private, and a corrupt notes store
//!   is refused untouched. A single-instance lock file keeps
//!   two daemons from double-firing the same store.
//!
//! Honest limits: delivery is into the Crabby Notifications
//! center (banner drawn by that app / its D-Bus server), not an
//! OS-native toast; nothing installs or supervises the daemon
//! (no systemd unit / LaunchAgent / Windows service is written
//! by this module), so "fires while closed" holds while the
//! user runs the daemon or schedules `--reminders-once`;
//! reminder times are UTC, so repeats do not follow local DST
//! (unchanged from the model).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::model::{valid_reminder_at, Id, Store};

pub const MAX_LEDGER_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_LEDGER_ENTRIES: usize = 100_000;
const MAX_LINE_BYTES: usize = 1024;
const HEADER: &str = "crabby-notes-reminder-ledger\tv1";
/// Default catch-up window: occurrences overdue longer than
/// this are recorded skipped-stale instead of delivered.
pub const DEFAULT_CATCH_UP_SECS: i64 = 7 * 86_400;
pub const MAX_CATCH_UP_SECS: i64 = 365 * 86_400;
pub const DEFAULT_MAX_PER_TICK: usize = 20;
pub const MAX_PER_TICK: usize = 200;
/// Stale occurrences recorded per tick (cheap bookkeeping, but
/// still bounded so one tick cannot rewrite a huge ledger).
const MAX_STALE_PER_TICK: usize = 1_000;
pub const MIN_INTERVAL_SECS: u64 = 5;
pub const MAX_INTERVAL_SECS: u64 = 3_600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReminderDaemonConfig {
    pub catch_up_secs: i64,
    pub max_per_tick: usize,
    /// Include a short body excerpt in the notification.
    /// Default off: titles only.
    pub include_excerpt: bool,
    /// Use a generic "Note reminder" title instead of the
    /// note title (for lock-screen privacy).
    pub generic_title: bool,
}

impl Default for ReminderDaemonConfig {
    fn default() -> Self {
        ReminderDaemonConfig {
            catch_up_secs: DEFAULT_CATCH_UP_SECS,
            max_per_tick: DEFAULT_MAX_PER_TICK,
            include_excerpt: false,
            generic_title: false,
        }
    }
}

impl ReminderDaemonConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(0..=MAX_CATCH_UP_SECS).contains(&self.catch_up_secs) {
            return Err(format!(
                "catch-up window {}s outside 0..={MAX_CATCH_UP_SECS}",
                self.catch_up_secs
            ));
        }
        if self.max_per_tick == 0 || self.max_per_tick > MAX_PER_TICK {
            return Err(format!(
                "max per tick {} outside 1..={MAX_PER_TICK}",
                self.max_per_tick
            ));
        }
        Ok(())
    }
}

/// One due occurrence ready to deliver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DueReminder {
    pub note_id: Id,
    pub title: String,
    pub excerpt: Option<String>,
    pub at: i64,
    pub overdue_secs: i64,
    pub repeating: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerOutcome {
    Delivered,
    Silent,
    Suppressed,
    SkippedStale,
}

impl LedgerOutcome {
    pub fn id(self) -> &'static str {
        match self {
            LedgerOutcome::Delivered => "delivered",
            LedgerOutcome::Silent => "silent",
            LedgerOutcome::Suppressed => "suppressed",
            LedgerOutcome::SkippedStale => "skipped-stale",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "delivered" => Some(Self::Delivered),
            "silent" => Some(Self::Silent),
            "suppressed" => Some(Self::Suppressed),
            "skipped-stale" => Some(Self::SkippedStale),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerEntry {
    pub fired_at: i64,
    pub outcome: LedgerOutcome,
}

/// Recorded occurrences, keyed by `(note_id, reminder_at)`.
/// Changing a reminder's time creates a new occurrence key,
/// so a rescheduled reminder fires again; snoozing likewise.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReminderLedger {
    pub entries: BTreeMap<(Id, i64), LedgerEntry>,
    preserved: Vec<String>,
}

fn parse_canonical_i64(s: &str) -> Option<i64> {
    if s.is_empty() || s.starts_with('+') {
        return None;
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

impl ReminderLedger {
    pub fn parse(text: &str) -> Result<ReminderLedger, String> {
        let mut lines = text.lines();
        match lines.next() {
            Some(h) if h == HEADER => {}
            _ => return Err("missing reminder-ledger header".into()),
        }
        let mut ledger = ReminderLedger::default();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            if line.len() > MAX_LINE_BYTES {
                return Err("reminder-ledger line too long".into());
            }
            if let Some(rest) = line.strip_prefix("fired\t") {
                let f: Vec<&str> = rest.split('\t').collect();
                if f.len() != 4 {
                    return Err(format!("malformed fired line {line:?}"));
                }
                let note_id = parse_canonical_i64(f[0])
                    .filter(|v| *v > 0)
                    .ok_or_else(|| format!("bad note id in {line:?}"))?
                    as Id;
                let at = parse_canonical_i64(f[1])
                    .filter(|v| valid_reminder_at(*v))
                    .ok_or_else(|| format!("bad reminder time in {line:?}"))?;
                let fired_at = parse_canonical_i64(f[2])
                    .filter(|v| (0..=valid_reminder_at_max()).contains(v))
                    .ok_or_else(|| format!("bad fired time in {line:?}"))?;
                let outcome =
                    LedgerOutcome::parse(f[3]).ok_or_else(|| format!("bad outcome in {line:?}"))?;
                if ledger
                    .entries
                    .insert((note_id, at), LedgerEntry { fired_at, outcome })
                    .is_some()
                {
                    return Err(format!("duplicate occurrence in {line:?}"));
                }
                if ledger.entries.len() > MAX_LEDGER_ENTRIES {
                    return Err("reminder ledger has too many entries".into());
                }
            } else {
                // Unknown line from a newer build: preserved
                // verbatim across saves, never interpreted.
                ledger.preserved.push(line.to_string());
            }
        }
        Ok(ledger)
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from(HEADER);
        out.push('\n');
        for ((note_id, at), e) in &self.entries {
            out.push_str(&format!(
                "fired\t{note_id}\t{at}\t{}\t{}\n",
                e.fired_at,
                e.outcome.id()
            ));
        }
        for line in &self.preserved {
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    pub fn contains(&self, note_id: Id, at: i64) -> bool {
        self.entries.contains_key(&(note_id, at))
    }
}

fn valid_reminder_at_max() -> i64 {
    crate::model::MAX_REMINDER_AT
}

pub fn ledger_path_for(store_path: &Path) -> PathBuf {
    let mut s = store_path.as_os_str().to_owned();
    s.push(".reminder-ledger");
    PathBuf::from(s)
}

/// Load the ledger for `store_path`. Missing = empty.
/// Present-but-corrupt/oversized/non-regular = error; the
/// caller must not save over it.
pub fn load_ledger(store_path: &Path) -> Result<ReminderLedger, String> {
    let path = ledger_path_for(store_path);
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(format!(
                    "reminder ledger {} is a dangling symlink",
                    path.display()
                ));
            }
            return Ok(ReminderLedger::default());
        }
        Err(e) => return Err(format!("read reminder ledger {}: {e}", path.display())),
    };
    if !meta.is_file() {
        return Err(format!(
            "reminder ledger {} is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_LEDGER_BYTES {
        return Err(format!(
            "reminder ledger {} exceeds {MAX_LEDGER_BYTES} bytes",
            path.display()
        ));
    }
    let file = crate::persist::open_regular(&path, true)
        .map_err(|e| format!("read reminder ledger {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_LEDGER_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read reminder ledger {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_LEDGER_BYTES {
        return Err(format!(
            "reminder ledger {} exceeds {MAX_LEDGER_BYTES} bytes",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("reminder ledger {} is not valid UTF-8", path.display()))?;
    ReminderLedger::parse(&text).map_err(|e| format!("reminder ledger {}: {e}", path.display()))
}

pub fn save_ledger(ledger: &ReminderLedger, store_path: &Path) -> Result<(), String> {
    let path = ledger_path_for(store_path);
    let text = ledger.serialize();
    if text.len() as u64 > MAX_LEDGER_BYTES {
        return Err("reminder ledger too large to save".into());
    }
    // Refuse to write anything this build could not read back.
    ReminderLedger::parse(&text)?;
    crate::persist::atomic_write_private(&path, text.as_bytes())
        .map_err(|e| format!("save reminder ledger {}: {e}", path.display()))
}

/// What one tick decided, before delivery.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TickPlan {
    /// Due and inside the catch-up window, oldest first,
    /// already capped at `max_per_tick`.
    pub due: Vec<DueReminder>,
    /// Due but older than the catch-up window (recorded
    /// skipped-stale), oldest first, capped for bookkeeping.
    pub stale: Vec<DueReminder>,
    /// Due occurrences already in the ledger.
    pub already_fired: usize,
    /// Due occurrences deferred by the per-tick cap.
    pub deferred: usize,
    /// Pending reminders still in the future.
    pub pending_future: usize,
    /// Soonest future reminder instant, for daemon sleep.
    pub next_due_at: Option<i64>,
}

/// Pure planning core: which occurrences fire at `now`.
pub fn plan_tick(
    store: &Store,
    ledger: &ReminderLedger,
    now: i64,
    config: &ReminderDaemonConfig,
) -> TickPlan {
    let mut plan = TickPlan::default();
    let mut due: Vec<DueReminder> = Vec::new();
    let mut stale: Vec<DueReminder> = Vec::new();
    for note in &store.notes {
        if note.trashed || note.archived {
            continue;
        }
        let Some(reminder) = note.reminder else {
            continue;
        };
        if reminder.done || !valid_reminder_at(reminder.at) {
            continue;
        }
        if reminder.at > now {
            plan.pending_future += 1;
            plan.next_due_at = Some(match plan.next_due_at {
                Some(next) => next.min(reminder.at),
                None => reminder.at,
            });
            continue;
        }
        if ledger.contains(note.id, reminder.at) {
            plan.already_fired += 1;
            continue;
        }
        let item = DueReminder {
            note_id: note.id,
            title: note.display_title().to_string(),
            excerpt: config.include_excerpt.then(|| note.excerpt(160)),
            at: reminder.at,
            overdue_secs: now - reminder.at,
            repeating: reminder.is_repeating(),
        };
        if item.overdue_secs > config.catch_up_secs {
            stale.push(item);
        } else {
            due.push(item);
        }
    }
    due.sort_by_key(|d| (d.at, d.note_id));
    stale.sort_by_key(|d| (d.at, d.note_id));
    if due.len() > config.max_per_tick {
        plan.deferred = due.len() - config.max_per_tick;
        due.truncate(config.max_per_tick);
    }
    stale.truncate(MAX_STALE_PER_TICK);
    plan.due = due;
    plan.stale = stale;
    plan
}

/// How the sink disposed of one delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryKind {
    /// Banner/toast shown.
    Delivered,
    /// Stored silently (focus/DND/digest/per-app rule).
    Silent(String),
    /// Refused by per-app permission; recorded, not retried.
    Suppressed(String),
}

impl DeliveryKind {
    fn outcome(&self) -> LedgerOutcome {
        match self {
            DeliveryKind::Delivered => LedgerOutcome::Delivered,
            DeliveryKind::Silent(_) => LedgerOutcome::Silent,
            DeliveryKind::Suppressed(_) => LedgerOutcome::Suppressed,
        }
    }
    pub fn label(&self) -> String {
        match self {
            DeliveryKind::Delivered => "delivered".into(),
            DeliveryKind::Silent(why) => format!("silent ({why})"),
            DeliveryKind::Suppressed(why) => format!("suppressed ({why})"),
        }
    }
}

/// Delivery target. The production sink posts into the shared
/// Crabby Notifications store; tests inject their own.
pub trait ReminderSink {
    fn deliver(
        &mut self,
        due: &DueReminder,
        now: i64,
        config: &ReminderDaemonConfig,
    ) -> Result<DeliveryKind, String>;
}

/// Production sink: the shared notifications store. Delivery
/// honours that center's per-app permission, focus/DND and
/// digest rules; the outcome is reported, never forced.
pub struct NotificationsStoreSink {
    pub path: PathBuf,
}

impl ReminderSink for NotificationsStoreSink {
    fn deliver(
        &mut self,
        due: &DueReminder,
        now: i64,
        config: &ReminderDaemonConfig,
    ) -> Result<DeliveryKind, String> {
        let (title, body) = notification_text(due, config);
        let new =
            crabby_notifications::NewNotification::new("crabby-notes", "Crabby Notes", title, body)
                .category("reminder")
                .group(&format!("note-{}", due.note_id));
        let outcome = crabby_notifications::post_to_store(&self.path, new, now)?;
        Ok(match outcome.delivery {
            crabby_notifications::Delivery::Banner => DeliveryKind::Delivered,
            crabby_notifications::Delivery::Silent(why) => DeliveryKind::Silent(why),
            crabby_notifications::Delivery::Suppressed(why) => DeliveryKind::Suppressed(why),
        })
    }
}

/// Default shared notifications store path, if one can be
/// determined (same resolution the notifications app uses).
pub fn default_notify_store() -> Option<PathBuf> {
    crabby_notifications::default_store_path()
}

/// Human overdue label: `due now`, `overdue by 5m`, `3h`,
/// `2d`. Coarse on purpose; the exact instant is in the app.
pub fn overdue_label(overdue_secs: i64) -> String {
    if overdue_secs < 60 {
        "due now".into()
    } else if overdue_secs < 3_600 {
        format!("overdue by {}m", overdue_secs / 60)
    } else if overdue_secs < 86_400 {
        format!("overdue by {}h", overdue_secs / 3_600)
    } else {
        format!("overdue by {}d", overdue_secs / 86_400)
    }
}

/// Notification title/body for one occurrence. Title-only by
/// default; excerpt only when the config opted in and the
/// plan captured one; generic mode carries neither.
pub fn notification_text(due: &DueReminder, config: &ReminderDaemonConfig) -> (String, String) {
    let title = if config.generic_title {
        "Note reminder".to_string()
    } else {
        due.title.chars().take(120).collect()
    };
    let mut body = format!("Reminder {}", overdue_label(due.overdue_secs));
    if due.repeating {
        body.push_str(" (repeating)");
    }
    body.push_str(". Open Crabby Notes to mark it done or snooze.");
    if config.include_excerpt && !config.generic_title {
        if let Some(excerpt) = &due.excerpt {
            let excerpt = excerpt.trim();
            if !excerpt.is_empty() {
                body.push('\n');
                body.push_str(excerpt);
            }
        }
    }
    (title, body)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FireRecord {
    pub note_id: Id,
    pub at: i64,
    pub outcome: LedgerOutcome,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TickReport {
    pub fired: Vec<FireRecord>,
    pub stale_skipped: Vec<FireRecord>,
    /// Deliveries that failed and were NOT recorded; the next
    /// tick retries them.
    pub failures: Vec<(Id, String)>,
    pub already_fired: usize,
    pub deferred: usize,
    pub pending_future: usize,
    pub next_due_at: Option<i64>,
    pub dry_run: bool,
}

impl TickReport {
    pub fn summary_line(&self) -> String {
        format!(
            "reminders: {} fired, {} stale-skipped, {} failed, {} already fired, {} deferred, {} pending{}",
            self.fired.len(),
            self.stale_skipped.len(),
            self.failures.len(),
            self.already_fired,
            self.deferred,
            self.pending_future,
            if self.dry_run { " (dry run)" } else { "" }
        )
    }
    pub fn has_activity(&self) -> bool {
        !self.fired.is_empty() || !self.stale_skipped.is_empty() || !self.failures.is_empty()
    }
}

/// One tick against the store at `store_path`. The notes
/// store is only read; the ledger is the only file written
/// (plus whatever the sink writes). In dry-run nothing is
/// delivered or recorded.
pub fn run_tick(
    store_path: &Path,
    sink: &mut dyn ReminderSink,
    now: i64,
    config: &ReminderDaemonConfig,
    dry_run: bool,
) -> Result<TickReport, String> {
    config.validate()?;
    let store = crate::persist::load_store(store_path)
        .map_err(|e| format!("load notes store {}: {e}", store_path.display()))?;
    let mut ledger = load_ledger(store_path)?;
    let plan = plan_tick(&store, &ledger, now, config);
    let mut report = TickReport {
        already_fired: plan.already_fired,
        deferred: plan.deferred,
        pending_future: plan.pending_future,
        next_due_at: plan.next_due_at,
        dry_run,
        ..Default::default()
    };
    let mut ledger_changed = false;
    for stale in &plan.stale {
        report.stale_skipped.push(FireRecord {
            note_id: stale.note_id,
            at: stale.at,
            outcome: LedgerOutcome::SkippedStale,
            detail: format!(
                "{} (outside catch-up window)",
                overdue_label(stale.overdue_secs)
            ),
        });
        if !dry_run {
            ledger.entries.insert(
                (stale.note_id, stale.at),
                LedgerEntry {
                    fired_at: now,
                    outcome: LedgerOutcome::SkippedStale,
                },
            );
            ledger_changed = true;
        }
    }
    for due in &plan.due {
        if dry_run {
            report.fired.push(FireRecord {
                note_id: due.note_id,
                at: due.at,
                outcome: LedgerOutcome::Delivered,
                detail: format!("would deliver ({})", overdue_label(due.overdue_secs)),
            });
            continue;
        }
        match sink.deliver(due, now, config) {
            Ok(kind) => {
                let outcome = kind.outcome();
                ledger.entries.insert(
                    (due.note_id, due.at),
                    LedgerEntry {
                        fired_at: now,
                        outcome,
                    },
                );
                ledger_changed = true;
                report.fired.push(FireRecord {
                    note_id: due.note_id,
                    at: due.at,
                    outcome,
                    detail: kind.label(),
                });
            }
            Err(e) => report.failures.push((due.note_id, e)),
        }
    }
    if ledger_changed {
        // Prune oldest-first past the entry cap so a
        // long-lived daemon cannot grow the ledger without
        // bound; pruned occurrences are the oldest, whose
        // reminders have long since been dealt with or gone
        // stale (a still-pending one would re-plan as stale,
        // not refire, once outside the catch-up window).
        while ledger.entries.len() > MAX_LEDGER_ENTRIES {
            let oldest = ledger
                .entries
                .iter()
                .min_by_key(|(_, e)| e.fired_at)
                .map(|(k, _)| *k);
            match oldest {
                Some(key) => {
                    ledger.entries.remove(&key);
                }
                None => break,
            }
        }
        save_ledger(&ledger, store_path).map_err(|e| {
            format!(
                "{e} ({} reminder(s) were delivered but not recorded; they may refire once)",
                report.fired.len()
            )
        })?;
    }
    Ok(report)
}

/// Single-instance lock beside the store. Holds the pid; a
/// lock left by a dead process is reclaimed on Linux via
/// `/proc`, elsewhere a present lock is refused honestly
/// (remove it by hand if no daemon is running).
pub struct DaemonLock {
    path: PathBuf,
    pid: u32,
}

pub fn lock_path_for(store_path: &Path) -> PathBuf {
    let mut s = store_path.as_os_str().to_owned();
    s.push(".reminder-daemon.lock");
    PathBuf::from(s)
}

impl DaemonLock {
    pub fn acquire(store_path: &Path) -> Result<DaemonLock, String> {
        let path = lock_path_for(store_path);
        let pid = std::process::id();
        for attempt in 0..2 {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    use std::io::Write;
                    writeln!(file, "{pid}")
                        .map_err(|e| format!("write daemon lock {}: {e}", path.display()))?;
                    return Ok(DaemonLock { path, pid });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let holder = std::fs::read_to_string(&path)
                        .ok()
                        .and_then(|t| t.trim().parse::<u32>().ok());
                    let alive = holder
                        .map(|h| h == pid || Path::new(&format!("/proc/{h}")).exists())
                        .unwrap_or(false);
                    if alive || attempt == 1 {
                        return Err(format!(
                            "another reminder daemon holds {} (pid {}); not starting a second",
                            path.display(),
                            holder.map(|h| h.to_string()).unwrap_or_else(|| "?".into())
                        ));
                    }
                    // Stale lock from a dead process: reclaim.
                    std::fs::remove_file(&path)
                        .map_err(|e| format!("remove stale daemon lock {}: {e}", path.display()))?;
                }
                Err(e) => return Err(format!("create daemon lock {}: {e}", path.display())),
            }
        }
        Err("could not acquire daemon lock".into())
    }
}

impl Drop for DaemonLock {
    fn drop(&mut self) {
        // Only remove our own lock, never a successor's.
        if let Ok(text) = std::fs::read_to_string(&self.path) {
            if text.trim() == self.pid.to_string() {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// Daemon loop: tick, report activity through `log`, sleep
/// until the next interval or the next due reminder (never
/// less than a second, never more than the interval). Tick
/// errors are logged and backed off (doubling to 5 minutes)
/// instead of killing the daemon on a transient store read;
/// `max_ticks` bounds the loop for tests and supervised runs.
pub fn run_daemon(
    store_path: &Path,
    sink: &mut dyn ReminderSink,
    config: &ReminderDaemonConfig,
    interval_secs: u64,
    max_ticks: Option<u64>,
    log: &mut dyn FnMut(&str),
) -> Result<u64, String> {
    config.validate()?;
    if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&interval_secs) {
        return Err(format!(
            "interval {interval_secs}s outside {MIN_INTERVAL_SECS}..={MAX_INTERVAL_SECS}"
        ));
    }
    let _lock = DaemonLock::acquire(store_path)?;
    let mut ticks: u64 = 0;
    let mut backoff_secs: u64 = interval_secs;
    loop {
        let now = crate::now_unix();
        let sleep_secs = match run_tick(store_path, sink, now, config, false) {
            Ok(report) => {
                backoff_secs = interval_secs;
                if report.has_activity() {
                    log(&report.summary_line());
                    for record in report.fired.iter().chain(report.stale_skipped.iter()) {
                        log(&format!(
                            "  note {} reminder at {}: {}",
                            record.note_id, record.at, record.detail
                        ));
                    }
                    for (note_id, error) in &report.failures {
                        log(&format!("  note {note_id}: delivery failed: {error}"));
                    }
                }
                match report.next_due_at {
                    Some(next) if report.deferred == 0 => {
                        let until = (next - now).max(1) as u64;
                        until.min(interval_secs)
                    }
                    // Deferred work is already due: come back
                    // at the short end of the interval.
                    _ if report.deferred > 0 => MIN_INTERVAL_SECS.min(interval_secs),
                    _ => interval_secs,
                }
            }
            Err(e) => {
                log(&format!("reminder tick failed: {e}"));
                let sleep = backoff_secs;
                backoff_secs = (backoff_secs * 2).min(300);
                sleep
            }
        };
        ticks += 1;
        if max_ticks.map(|max| ticks >= max).unwrap_or(false) {
            return Ok(ticks);
        }
        std::thread::sleep(std::time::Duration::from_secs(sleep_secs.max(1)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Note, Reminder, ReminderFreq, ReminderRepeat};

    fn note(id: Id, title: &str, reminder: Option<Reminder>) -> Note {
        Note {
            id,
            title: title.into(),
            body: "secret body text".into(),
            notebook_id: None,
            tags: Vec::new(),
            pinned: false,
            archived: false,
            trashed: false,
            created_at: 0,
            updated_at: 0,
            attachments: Vec::new(),
            reminder,
        }
    }

    fn store_with(notes: Vec<Note>) -> Store {
        Store {
            notebooks: Vec::new(),
            notes,
            revisions: Vec::new(),
            next_id: 100,
        }
    }

    #[derive(Default)]
    struct FakeSink {
        delivered: Vec<(Id, String, String)>,
        fail_ids: Vec<Id>,
        suppress: bool,
    }

    impl ReminderSink for FakeSink {
        fn deliver(
            &mut self,
            due: &DueReminder,
            _now: i64,
            config: &ReminderDaemonConfig,
        ) -> Result<DeliveryKind, String> {
            if self.fail_ids.contains(&due.note_id) {
                return Err("sink unavailable".into());
            }
            let (title, body) = notification_text(due, config);
            self.delivered.push((due.note_id, title, body));
            if self.suppress {
                Ok(DeliveryKind::Suppressed("app blocked".into()))
            } else {
                Ok(DeliveryKind::Delivered)
            }
        }
    }

    fn temp_store(tag: &str, store: &Store) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-notes-reminder-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notes.crabby");
        crate::persist::save_store(store, &path).unwrap();
        path
    }

    #[test]
    fn plan_selects_due_live_pending_only() {
        let now = 1_000_000;
        let mut trashed = note(4, "trashed", Some(Reminder::once(now - 10)));
        trashed.trashed = true;
        let mut archived = note(5, "archived", Some(Reminder::once(now - 10)));
        archived.archived = true;
        let store = store_with(vec![
            note(1, "due", Some(Reminder::once(now - 60))),
            note(2, "future", Some(Reminder::once(now + 3_600))),
            note(
                3,
                "done",
                Some(Reminder {
                    at: now - 60,
                    done: true,
                    repeat: None,
                }),
            ),
            trashed,
            archived,
            note(6, "none", None),
        ]);
        let plan = plan_tick(&store, &ReminderLedger::default(), now, &Default::default());
        assert_eq!(plan.due.len(), 1);
        assert_eq!(plan.due[0].note_id, 1);
        assert_eq!(plan.pending_future, 1);
        assert_eq!(plan.next_due_at, Some(now + 3_600));
        assert!(plan.stale.is_empty());
    }

    #[test]
    fn plan_caps_oldest_first_and_marks_stale() {
        let now = 10_000_000;
        let config = ReminderDaemonConfig {
            catch_up_secs: 86_400,
            max_per_tick: 2,
            ..Default::default()
        };
        let store = store_with(vec![
            note(1, "a", Some(Reminder::once(now - 300))),
            note(2, "b", Some(Reminder::once(now - 200))),
            note(3, "c", Some(Reminder::once(now - 100))),
            note(4, "ancient", Some(Reminder::once(now - 900_000))),
        ]);
        let plan = plan_tick(&store, &ReminderLedger::default(), now, &config);
        assert_eq!(
            plan.due.iter().map(|d| d.note_id).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(plan.deferred, 1);
        assert_eq!(plan.stale.len(), 1);
        assert_eq!(plan.stale[0].note_id, 4);
    }

    #[test]
    fn ledger_round_trip_and_strictness() {
        let mut ledger = ReminderLedger::default();
        ledger.entries.insert(
            (7, 123_456),
            LedgerEntry {
                fired_at: 123_500,
                outcome: LedgerOutcome::Silent,
            },
        );
        let text = format!("{}future-record\twhatever\n", ledger.serialize());
        let parsed = ReminderLedger::parse(&text).unwrap();
        assert_eq!(parsed.entries, ledger.entries);
        assert!(parsed.serialize().contains("future-record\twhatever"));
        for bad in [
            "no header\n",
            "crabby-notes-reminder-ledger\tv1\nfired\t0\t1\t2\tdelivered\n",
            "crabby-notes-reminder-ledger\tv1\nfired\t07\t1\t2\tdelivered\n",
            "crabby-notes-reminder-ledger\tv1\nfired\t7\t1\t2\tbanana\n",
            "crabby-notes-reminder-ledger\tv1\nfired\t7\t1\t2\tdelivered\nfired\t7\t1\t3\tdelivered\n",
            "crabby-notes-reminder-ledger\tv1\nfired\t7\t99999999999\t2\tdelivered\n",
        ] {
            assert!(ReminderLedger::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn tick_fires_once_then_ledger_suppresses() {
        let now = 2_000_000;
        let store = store_with(vec![note(1, "Call Ana", Some(Reminder::once(now - 30)))]);
        let path = temp_store("once", &store);
        let mut sink = FakeSink::default();
        let config = ReminderDaemonConfig::default();
        let first = run_tick(&path, &mut sink, now, &config, false).unwrap();
        assert_eq!(first.fired.len(), 1);
        assert_eq!(sink.delivered.len(), 1);
        assert_eq!(sink.delivered[0].1, "Call Ana");
        // Title-only by default: no body excerpt leaks.
        assert!(!sink.delivered[0].2.contains("secret body"));
        let second = run_tick(&path, &mut sink, now + 60, &config, false).unwrap();
        assert!(second.fired.is_empty());
        assert_eq!(second.already_fired, 1);
        assert_eq!(sink.delivered.len(), 1);
        // The notes store itself was never edited.
        let reloaded = crate::persist::load_store(&path).unwrap();
        assert_eq!(reloaded.notes[0].reminder, Some(Reminder::once(now - 30)));
    }

    #[test]
    fn tick_failure_retries_and_suppression_records() {
        let now = 2_000_000;
        let store = store_with(vec![
            note(1, "flaky", Some(Reminder::once(now - 30))),
            note(2, "blocked", Some(Reminder::once(now - 20))),
        ]);
        let path = temp_store("retry", &store);
        let config = ReminderDaemonConfig::default();
        let mut sink = FakeSink {
            fail_ids: vec![1],
            ..Default::default()
        };
        let first = run_tick(&path, &mut sink, now, &config, false).unwrap();
        assert_eq!(first.fired.len(), 1);
        assert_eq!(first.failures.len(), 1);
        // Failure recorded nothing: next tick retries note 1.
        sink.fail_ids.clear();
        let second = run_tick(&path, &mut sink, now + 60, &config, false).unwrap();
        assert_eq!(second.fired.len(), 1);
        assert_eq!(second.fired[0].note_id, 1);
        assert_eq!(second.already_fired, 1);

        // Suppressed delivery is recorded, not retried.
        let path2 = temp_store("suppress", &store);
        let mut sink2 = FakeSink {
            suppress: true,
            ..Default::default()
        };
        let report = run_tick(&path2, &mut sink2, now, &config, false).unwrap();
        assert_eq!(report.fired.len(), 2);
        assert!(report
            .fired
            .iter()
            .all(|r| r.outcome == LedgerOutcome::Suppressed));
        let again = run_tick(&path2, &mut sink2, now + 60, &config, false).unwrap();
        assert!(again.fired.is_empty());
        assert_eq!(again.already_fired, 2);
    }

    #[test]
    fn tick_stale_skipped_and_dry_run_writes_nothing() {
        let now = 20_000_000;
        let store = store_with(vec![
            note(1, "ancient", Some(Reminder::once(now - 30 * 86_400))),
            note(2, "due", Some(Reminder::once(now - 30))),
        ]);
        let path = temp_store("stale", &store);
        let config = ReminderDaemonConfig::default();
        let mut sink = FakeSink::default();
        let dry = run_tick(&path, &mut sink, now, &config, true).unwrap();
        assert_eq!(dry.fired.len(), 1);
        assert_eq!(dry.stale_skipped.len(), 1);
        assert!(sink.delivered.is_empty());
        assert!(!ledger_path_for(&path).exists());
        let real = run_tick(&path, &mut sink, now, &config, false).unwrap();
        assert_eq!(real.fired.len(), 1);
        assert_eq!(real.stale_skipped.len(), 1);
        assert_eq!(sink.delivered.len(), 1);
        let again = run_tick(&path, &mut sink, now + 60, &config, false).unwrap();
        assert!(again.fired.is_empty() && again.stale_skipped.is_empty());
        assert_eq!(again.already_fired, 2);
    }

    #[test]
    fn recurring_next_occurrence_fires_after_done_advances() {
        let now = 3_000_000;
        let repeat = ReminderRepeat::new(ReminderFreq::Daily, 1, now - 30);
        let mut store = store_with(vec![note(
            1,
            "standup",
            Some(Reminder {
                at: now - 30,
                done: false,
                repeat: Some(repeat),
            }),
        )]);
        let path = temp_store("recur", &store);
        let config = ReminderDaemonConfig::default();
        let mut sink = FakeSink::default();
        assert_eq!(
            run_tick(&path, &mut sink, now, &config, false)
                .unwrap()
                .fired
                .len(),
            1
        );
        // User marks it done in the app: advances a day.
        store.notes[0].reminder = Some(Reminder {
            at: now - 30 + 86_400,
            done: false,
            repeat: Some(repeat),
        });
        crate::persist::save_store(&store, &path).unwrap();
        let early = run_tick(&path, &mut sink, now + 60, &config, false).unwrap();
        assert!(early.fired.is_empty());
        assert_eq!(early.pending_future, 1);
        let next_day = run_tick(&path, &mut sink, now + 86_400, &config, false).unwrap();
        assert_eq!(next_day.fired.len(), 1);
        assert_eq!(sink.delivered.len(), 2);
        assert!(sink.delivered[1].2.contains("repeating"));
    }

    #[test]
    fn corrupt_ledger_and_store_refused_untouched() {
        let now = 2_000_000;
        let store = store_with(vec![note(1, "due", Some(Reminder::once(now - 30)))]);
        let path = temp_store("corrupt", &store);
        let ledger_path = ledger_path_for(&path);
        std::fs::write(&ledger_path, "garbage\n").unwrap();
        let mut sink = FakeSink::default();
        assert!(run_tick(&path, &mut sink, now, &Default::default(), false).is_err());
        assert_eq!(std::fs::read_to_string(&ledger_path).unwrap(), "garbage\n");
        assert!(sink.delivered.is_empty());
        // Missing notes store: error, nothing created.
        let missing = path.with_file_name("missing.crabby");
        assert!(run_tick(&missing, &mut sink, now, &Default::default(), false).is_err());
        assert!(!missing.exists());
    }

    #[test]
    fn generic_title_and_excerpt_opt_in() {
        let due = DueReminder {
            note_id: 1,
            title: "Private title".into(),
            excerpt: Some("private excerpt".into()),
            at: 100,
            overdue_secs: 7_200,
            repeating: false,
        };
        let (title, body) = notification_text(&due, &Default::default());
        assert_eq!(title, "Private title");
        assert!(body.contains("overdue by 2h"));
        assert!(!body.contains("private excerpt"));
        let generic = ReminderDaemonConfig {
            generic_title: true,
            include_excerpt: true,
            ..Default::default()
        };
        let (title, body) = notification_text(&due, &generic);
        assert_eq!(title, "Note reminder");
        assert!(!body.contains("Private") && !body.contains("private excerpt"));
        let excerpt = ReminderDaemonConfig {
            include_excerpt: true,
            ..Default::default()
        };
        assert!(notification_text(&due, &excerpt)
            .1
            .contains("private excerpt"));
    }

    #[test]
    fn notifications_store_sink_end_to_end() {
        let now = crate::now_unix();
        let store = store_with(vec![note(
            1,
            "Water plants",
            Some(Reminder::once(now - 30)),
        )]);
        let path = temp_store("sink", &store);
        let notify_path = path.with_file_name("notifications.crabby");
        let mut sink = NotificationsStoreSink {
            path: notify_path.clone(),
        };
        let report = run_tick(&path, &mut sink, now, &Default::default(), false).unwrap();
        assert_eq!(report.fired.len(), 1);
        let center = crabby_notifications::load(&notify_path).unwrap();
        assert_eq!(center.items().len(), 1);
        assert_eq!(center.items()[0].app_id, "crabby-notes");
        assert_eq!(center.items()[0].title, "Water plants");
        assert_eq!(center.items()[0].category.as_deref(), Some("reminder"));
    }

    #[test]
    fn daemon_lock_excludes_second_and_reclaims_stale() {
        let store = store_with(vec![]);
        let path = temp_store("lock", &store);
        let lock = DaemonLock::acquire(&path).unwrap();
        assert!(DaemonLock::acquire(&path).is_err());
        drop(lock);
        assert!(!lock_path_for(&path).exists());
        // Stale lock naming a dead pid is reclaimed (Linux
        // /proc check; pid 1 always exists, use a huge pid).
        std::fs::write(lock_path_for(&path), "4194303\n").unwrap();
        if !Path::new("/proc/4194303").exists() {
            let lock = DaemonLock::acquire(&path).unwrap();
            drop(lock);
        }
    }

    #[test]
    fn config_validation_bounds() {
        assert!(ReminderDaemonConfig::default().validate().is_ok());
        assert!(ReminderDaemonConfig {
            max_per_tick: 0,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(ReminderDaemonConfig {
            catch_up_secs: -1,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(ReminderDaemonConfig {
            catch_up_secs: MAX_CATCH_UP_SECS + 1,
            ..Default::default()
        }
        .validate()
        .is_err());
    }
}
