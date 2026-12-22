//! Headless digest daemon: the digest timer without the GUI.
//!
//! The digest queue (`digest`) used to deliver only while a
//! Crabby process ran the GUI tick or someone invoked
//! `--digest flush`: a summary that came due while everything
//! was closed waited (ageing out at the policy max age) until
//! the next run. This module is the missing background half:
//!
//! - [`digest_tick_in_store`] is one tick against the shared
//!   store file, mirroring the GUI tick's order exactly —
//!   expire due items, wake due snoozes, then the non-forced
//!   [`Center::deliver_due_digest`] — under the store lock,
//!   with the fingerprint re-check the other store writers
//!   use. Focus/DND deferral, per-app digest opt-outs, a
//!   blocked digest app, a disabled policy and max-age
//!   pruning are therefore honoured exactly as in the GUI;
//!   a tick never force-flushes.
//! - `--digest-once` runs one tick and exits (cron / systemd
//!   timers); `--digest-daemon` loops, waking for the next
//!   due digest or the bounded poll interval, whichever is
//!   sooner, with capped exponential backoff on tick errors.
//!
//! Honesty bounds: the store file is rewritten only when a
//! tick actually changed it (a delivered/suppressed summary,
//! pruned aged-out entries, expiries or snooze wake-ups) —
//! an idle daemon does not churn mtimes other writers watch.
//! A missing store is reported, never created (the daemon may
//! start before the first post; the next tick picks the store
//! up). A corrupt store is refused untouched and retried with
//! backoff, never overwritten. Logging is counts only, never
//! titles or bodies. Delivery is into the shared Crabby
//! store, not an OS-native toast, and nothing here installs
//! or supervises the daemon (no systemd unit / LaunchAgent /
//! Windows service): starting it is the user's or the suite
//! session's job. Single-instance is an advisory `try_lock`
//! on `<store>.digest-daemon.lock`, released by the kernel
//! when the holder exits, so a crash leaves no stale lock;
//! `--digest-once` deliberately does not take it (timer ticks
//! may overlap a running daemon — the store lock serializes
//! them and the second tick simply finds nothing due).

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::digest::DigestStatus;
use crate::model::{Center, DigestOutcome};
use crate::persist;
use crate::tz::LocalClock;

/// Default seconds between daemon ticks when no digest is
/// due sooner. New posts / focus changes are picked up at
/// most this late; a due digest wakes the daemon on time.
pub const DEFAULT_DIGEST_POLL_SECS: u64 = 60;
pub const MIN_DIGEST_POLL_SECS: u64 = 5;
pub const MAX_DIGEST_POLL_SECS: u64 = 3600;
/// Cap on the error backoff sleep, so a repaired store is
/// picked up within minutes even after a long failure run.
pub const MAX_DIGEST_BACKOFF_SECS: u64 = 300;

/// What one tick found and did. Counts only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestTick {
    /// The store file did not exist; nothing was created.
    pub store_missing: bool,
    /// Items expired by this tick (GUI-tick housekeeping).
    pub expired: usize,
    /// Snoozed items woken by this tick.
    pub woken: usize,
    /// Digest entries pruned past the policy max age.
    pub pruned: usize,
    /// The non-forced delivery outcome.
    pub outcome: DigestOutcome,
    /// Counts-only queue state after the tick.
    pub status: DigestStatus,
    /// The store file was rewritten by this tick.
    pub saved: bool,
    /// Dry run: the tick was computed but not persisted.
    pub dry_run: bool,
}

impl DigestTick {
    fn missing(now_unix: i64, dry_run: bool) -> Self {
        let center = Center::default();
        Self {
            store_missing: true,
            expired: 0,
            woken: 0,
            pruned: 0,
            outcome: DigestOutcome::Empty,
            status: center.digest_status(now_unix),
            saved: false,
            dry_run,
        }
    }

    /// True when the tick changed the center and (outside a
    /// dry run) the store was or would be rewritten.
    pub fn changed(&self) -> bool {
        self.expired > 0
            || self.woken > 0
            || self.pruned > 0
            || !matches!(
                self.outcome,
                DigestOutcome::Empty
                    | DigestOutcome::NotDue { .. }
                    | DigestOutcome::DeferredFocus { .. }
                    | DigestOutcome::Blocked { .. }
            )
    }

    /// One-line machine-readable form (counts only).
    pub fn line(&self) -> String {
        let outcome = match &self.outcome {
            DigestOutcome::Empty => "empty".to_string(),
            DigestOutcome::NotDue { queued, .. } => format!("not_due queued={queued}"),
            DigestOutcome::DeferredFocus { queued, .. } => {
                format!("deferred_focus queued={queued}")
            }
            DigestOutcome::Blocked { queued } => format!("blocked queued={queued}"),
            DigestOutcome::Delivered { summary, outcome } => format!(
                "delivered total={} critical={} id={} delivery={}",
                summary.total,
                summary.critical,
                outcome
                    .id
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "none".into()),
                outcome.delivery.label()
            ),
            DigestOutcome::Suppressed { summary, .. } => {
                format!("suppressed total={}", summary.total)
            }
        };
        format!(
            "digest_tick store_missing={} expired={} woken={} pruned={} \
             outcome={} saved={} dry_run={} {}",
            u8::from(self.store_missing),
            self.expired,
            self.woken,
            self.pruned,
            outcome,
            u8::from(self.saved),
            u8::from(self.dry_run),
            self.status.line()
        )
    }
}

/// One digest tick against the shared store. See the module
/// docs for the exact semantics. `dry_run` computes the tick
/// under the lock but never rewrites the store.
pub fn digest_tick_in_store(
    store: &Path,
    now_unix: i64,
    clock: &LocalClock,
    dry_run: bool,
) -> Result<DigestTick, String> {
    // Checked before the store lock so a missing store (and
    // its parent) is not created as a side effect. If the
    // store appears a moment later, the next tick sees it.
    if !persist::store_entry_exists(store) {
        return Ok(DigestTick::missing(now_unix, dry_run));
    }
    let _lock = persist::acquire_store_lock(store)?;
    for _attempt in 0..3 {
        let before = persist::store_fingerprint(store)?;
        // Deleted between the check and the lock: report
        // missing rather than recreating it from defaults.
        if !persist::store_entry_exists(store) {
            return Ok(DigestTick::missing(now_unix, dry_run));
        }
        let mut center = persist::load(store)?;
        center.set_clock(now_unix, clock);
        let expired = center.expire_due(now_unix);
        let woken = center.wake_due(now_unix).len();
        let queued_before = center.digest.len();
        let outcome = center.deliver_due_digest(now_unix, false);
        let accounted = match &outcome {
            DigestOutcome::Empty => 0,
            DigestOutcome::NotDue { queued, .. }
            | DigestOutcome::DeferredFocus { queued, .. }
            | DigestOutcome::Blocked { queued } => *queued,
            DigestOutcome::Delivered { summary, .. }
            | DigestOutcome::Suppressed { summary, .. } => summary.total,
        };
        // Pruned-by-age is what the outcome does not account
        // for out of the post-expiry queue; saturating keeps
        // a hostile restored queue from underflowing.
        let pruned = queued_before.saturating_sub(accounted);
        let status = center.digest_status(now_unix);
        let mut tick = DigestTick {
            store_missing: false,
            expired,
            woken,
            pruned,
            outcome,
            status,
            saved: false,
            dry_run,
        };
        if dry_run || !tick.changed() {
            return Ok(tick);
        }
        if persist::store_fingerprint(store)? != before {
            continue;
        }
        persist::save_locked(&center, store)?;
        tick.saved = true;
        return Ok(tick);
    }
    Err("notification store kept changing under concurrent writers; retry".into())
}

/// How long the daemon sleeps after a tick: until the next
/// due digest if that is sooner than the poll interval, else
/// the poll interval. A due-but-deferred/blocked/disabled
/// queue still sleeps the poll interval (focus and policy
/// changes are only visible by re-reading the store), never
/// zero — no busy loop.
pub fn digest_next_sleep_secs(tick: &DigestTick, now_unix: i64, poll_secs: u64) -> u64 {
    let poll = poll_secs.clamp(MIN_DIGEST_POLL_SECS, MAX_DIGEST_POLL_SECS);
    if tick.store_missing {
        return poll;
    }
    match tick.status.next_due_unix {
        Some(due) if due > now_unix => poll.min((due - now_unix) as u64).max(1),
        _ => poll,
    }
}

/// Backoff after `consecutive_errors` failed ticks:
/// poll, 2x, 4x, ... capped. Pure so it is testable.
pub fn digest_backoff_secs(consecutive_errors: u32, poll_secs: u64) -> u64 {
    let poll = poll_secs.clamp(MIN_DIGEST_POLL_SECS, MAX_DIGEST_POLL_SECS);
    let shift = consecutive_errors.saturating_sub(1).min(16);
    poll.saturating_mul(1u64 << shift)
        .min(MAX_DIGEST_BACKOFF_SECS)
        .max(poll.min(MAX_DIGEST_BACKOFF_SECS))
}

/// The single-instance lock file beside a store:
/// `<store>.digest-daemon.lock`.
pub fn digest_daemon_lock_path(store: &Path) -> PathBuf {
    let mut name = store.as_os_str().to_os_string();
    name.push(".digest-daemon.lock");
    PathBuf::from(name)
}

/// RAII single-instance guard; dropping it releases the lock.
#[derive(Debug)]
pub struct DigestDaemonLock {
    _file: std::fs::File,
}

/// Take the single-instance daemon lock for `store`, failing
/// closed if another daemon holds it or the lock path is a
/// symlink / non-regular file. The parent directory is
/// created (the daemon is a long-lived writer; unlike a
/// one-shot tick it may start before the first post).
pub fn acquire_digest_daemon_lock(store: &Path) -> Result<DigestDaemonLock, String> {
    if let Some(parent) = store.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
    }
    let lock_path = digest_daemon_lock_path(store);
    match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "digest daemon lock {} is a symlink; refusing to follow it",
                lock_path.display()
            ));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(format!(
                "digest daemon lock {} is not a regular file; refusing",
                lock_path.display()
            ));
        }
        _ => {}
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        // O_NOFOLLOW | O_NONBLOCK, same values as the store
        // lock: never follow a planted symlink, never block
        // opening a planted fifo.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        opts.custom_flags(flags);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| format!("open digest daemon lock {}: {e}", lock_path.display()))?;
    if !file
        .metadata()
        .map_err(|e| format!("stat digest daemon lock {}: {e}", lock_path.display()))?
        .is_file()
    {
        return Err(format!(
            "digest daemon lock {} is not a regular file; refusing",
            lock_path.display()
        ));
    }
    match file.try_lock() {
        Ok(()) => Ok(DigestDaemonLock { _file: file }),
        Err(std::fs::TryLockError::WouldBlock) => Err(format!(
            "another digest daemon already holds {}; not starting a second one",
            lock_path.display()
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("lock {}: {e}", lock_path.display())),
    }
}

/// Run the digest daemon loop until the process is stopped
/// (Ctrl-C / SIGTERM; the kernel releases the lock). The
/// clock is re-resolved every tick so a DST transition or a
/// zone change applies without a restart; a resolution
/// failure keeps the last good clock and is logged once per
/// distinct error. Tick failures (corrupt store, lock
/// contention) are logged once per distinct error and
/// retried with capped backoff — the daemon never overwrites
/// an unreadable store and never exits on a transient
/// failure. Only a failure to take the single-instance lock
/// returns `Err`.
pub fn run_digest_daemon(
    store: &Path,
    poll_secs: u64,
    mut resolve_clock: impl FnMut() -> Result<LocalClock, String>,
    mut log: impl FnMut(&str),
) -> Result<(), String> {
    let _guard = acquire_digest_daemon_lock(store)?;
    let poll = poll_secs.clamp(MIN_DIGEST_POLL_SECS, MAX_DIGEST_POLL_SECS);
    log(&format!(
        "digest daemon started store={} poll_secs={poll} (Ctrl-C stops)",
        store.display()
    ));
    let mut clock = resolve_clock()?;
    let mut last_clock_error: Option<String> = None;
    let mut last_tick_error: Option<String> = None;
    let mut consecutive_errors: u32 = 0;
    loop {
        match resolve_clock() {
            Ok(fresh) => {
                clock = fresh;
                last_clock_error = None;
            }
            Err(e) => {
                if last_clock_error.as_deref() != Some(e.as_str()) {
                    log(&format!(
                        "digest daemon clock resolution failed ({e}); keeping last good clock"
                    ));
                    last_clock_error = Some(e);
                }
            }
        }
        let now = crate::now_unix();
        let sleep = match digest_tick_in_store(store, now, &clock, false) {
            Ok(tick) => {
                consecutive_errors = 0;
                last_tick_error = None;
                // Log state changes and deliveries, not every
                // idle poll.
                if tick.changed() || tick.store_missing {
                    log(&tick.line());
                }
                digest_next_sleep_secs(&tick, now, poll)
            }
            Err(e) => {
                consecutive_errors = consecutive_errors.saturating_add(1);
                if last_tick_error.as_deref() != Some(e.as_str()) {
                    log(&format!(
                        "digest daemon tick failed ({e}); retrying with backoff, store untouched"
                    ));
                    last_tick_error = Some(e);
                }
                digest_backoff_secs(consecutive_errors, poll)
            }
        };
        std::thread::sleep(Duration::from_secs(sleep.max(1)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FocusMode, NewNotification, Urgency, DIGEST_APP_ID};

    const NOW: i64 = 1_797_372_330;

    fn temp_store(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "crabby-notifications-digest-daemon-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("notifications.crabby");
        (dir, store)
    }

    fn clock() -> LocalClock {
        LocalClock::FixedOffsetMin(0)
    }

    /// A store with `n` silenced (DND) notifications queued
    /// for the digest at `queued_unix`, focus back off.
    fn seed_queued(store: &Path, n: usize, queued_unix: i64) {
        let mut center = Center::default();
        center.focus = FocusMode::DoNotDisturb;
        for i in 0..n {
            center
                .post(
                    NewNotification::new("mail", "Mail", format!("Missed {i}"), "body"),
                    queued_unix,
                )
                .unwrap();
        }
        center.focus = FocusMode::Off;
        assert_eq!(center.digest.len(), n);
        persist::save(&center, store).unwrap();
    }

    #[test]
    fn missing_store_creates_nothing() {
        let (dir, store) = temp_store("missing");
        let missing = dir.join("sub").join("notifications.crabby");
        let tick = digest_tick_in_store(&missing, NOW, &clock(), false).unwrap();
        assert!(tick.store_missing && !tick.saved && !tick.changed());
        assert!(!missing.exists());
        assert!(!dir.join("sub").exists(), "parent not created");
        assert!(!persist::store_lock_path(&missing).exists());
        let _ = store;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn due_digest_delivers_once_and_idle_tick_does_not_rewrite() {
        let (dir, store) = temp_store("due");
        seed_queued(&store, 2, NOW - 7200);
        let tick = digest_tick_in_store(&store, NOW, &clock(), false).unwrap();
        assert!(tick.saved && tick.changed());
        assert!(matches!(
            tick.outcome,
            DigestOutcome::Delivered { ref summary, .. } if summary.total == 2
        ));
        assert_eq!(tick.status.queued, 0);
        let on_disk = persist::load(&store).unwrap();
        assert!(on_disk.digest.is_empty());
        assert_eq!(
            on_disk
                .items()
                .iter()
                .filter(|n| n.app_id == DIGEST_APP_ID)
                .count(),
            1
        );
        // Second tick: nothing due, file untouched byte for byte.
        let bytes = std::fs::read(&store).unwrap();
        let tick2 = digest_tick_in_store(&store, NOW + 60, &clock(), false).unwrap();
        assert!(!tick2.saved && !tick2.changed());
        assert!(matches!(tick2.outcome, DigestOutcome::Empty));
        assert_eq!(std::fs::read(&store).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn not_due_focus_blocked_and_disabled_never_drain() {
        let (dir, store) = temp_store("defer");
        // Not due yet (default interval 3600).
        seed_queued(&store, 1, NOW - 60);
        let bytes = std::fs::read(&store).unwrap();
        let tick = digest_tick_in_store(&store, NOW, &clock(), false).unwrap();
        assert!(matches!(
            tick.outcome,
            DigestOutcome::NotDue { queued: 1, .. }
        ));
        assert!(!tick.saved);
        assert_eq!(std::fs::read(&store).unwrap(), bytes);
        // Due but focus on: deferred, queue intact.
        let mut center = persist::load(&store).unwrap();
        center.focus = FocusMode::Focus;
        persist::save(&center, &store).unwrap();
        let tick = digest_tick_in_store(&store, NOW + 7200, &clock(), false).unwrap();
        assert!(matches!(
            tick.outcome,
            DigestOutcome::DeferredFocus { queued: 1, .. }
        ));
        assert_eq!(persist::load(&store).unwrap().digest.len(), 1);
        // Digest app blocked: nothing drains even due+unfocused.
        let mut center = persist::load(&store).unwrap();
        center.focus = FocusMode::Off;
        center.permission_mut(DIGEST_APP_ID, "Digest").allowed = false;
        persist::save(&center, &store).unwrap();
        let tick = digest_tick_in_store(&store, NOW + 7200, &clock(), false).unwrap();
        assert!(matches!(tick.outcome, DigestOutcome::Blocked { queued: 1 }));
        assert_eq!(persist::load(&store).unwrap().digest.len(), 1);
        // Policy disabled: automatic tick never delivers.
        let mut center = persist::load(&store).unwrap();
        center.permission_mut(DIGEST_APP_ID, "Digest").allowed = true;
        let mut policy = center.digest.policy;
        policy.enabled = false;
        center.set_digest_policy(policy);
        persist::save(&center, &store).unwrap();
        let tick = digest_tick_in_store(&store, NOW + 7200, &clock(), false).unwrap();
        assert!(matches!(
            tick.outcome,
            DigestOutcome::NotDue { queued: 1, .. }
        ));
        assert_eq!(persist::load(&store).unwrap().digest.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn aged_out_entries_prune_and_persist_without_summary() {
        let (dir, store) = temp_store("prune");
        // Queued 2h ago with a 1h max age: past max age but
        // the live items (7d TTL) have not expired, so this
        // exercises age-pruning, not expiry removal.
        seed_queued(&store, 3, NOW - 7200);
        let mut center = persist::load(&store).unwrap();
        let mut policy = center.digest.policy;
        policy.max_age_secs = 3600;
        center.set_digest_policy(policy);
        persist::save(&center, &store).unwrap();
        let tick = digest_tick_in_store(&store, NOW, &clock(), false).unwrap();
        assert!(matches!(tick.outcome, DigestOutcome::Empty));
        assert_eq!(tick.pruned, 3);
        assert!(tick.saved);
        let on_disk = persist::load(&store).unwrap();
        assert!(on_disk.digest.is_empty());
        assert!(!on_disk.items().iter().any(|n| n.app_id == DIGEST_APP_ID));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dry_run_reports_without_writing_and_corrupt_store_refused() {
        let (dir, store) = temp_store("dry");
        seed_queued(&store, 2, NOW - 7200);
        let bytes = std::fs::read(&store).unwrap();
        let tick = digest_tick_in_store(&store, NOW, &clock(), true).unwrap();
        assert!(tick.dry_run && !tick.saved && tick.changed());
        assert!(matches!(tick.outcome, DigestOutcome::Delivered { .. }));
        assert_eq!(std::fs::read(&store).unwrap(), bytes);
        assert_eq!(persist::load(&store).unwrap().digest.len(), 2);
        // Corrupt store: error, bytes untouched.
        std::fs::write(&store, "not a store").unwrap();
        assert!(digest_tick_in_store(&store, NOW, &clock(), false).is_err());
        assert_eq!(std::fs::read_to_string(&store).unwrap(), "not a store");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tick_expires_and_wakes_like_gui_tick() {
        let (dir, store) = temp_store("housekeeping");
        let mut center = Center::default();
        let mut expiring = NewNotification::new("mail", "Mail", "Old", "");
        expiring.expires_in_secs = Some(60);
        center.post(expiring, NOW - 3600).unwrap();
        let id = center
            .post(
                NewNotification::new("chat", "Chat", "Snoozed", ""),
                NOW - 3600,
            )
            .unwrap()
            .id
            .unwrap();
        center.snooze(id, 1, NOW - 3600).unwrap();
        persist::save(&center, &store).unwrap();
        let tick = digest_tick_in_store(&store, NOW, &clock(), false).unwrap();
        assert_eq!(tick.expired, 1);
        assert_eq!(tick.woken, 1);
        assert!(tick.saved);
        let on_disk = persist::load(&store).unwrap();
        assert_eq!(on_disk.items().len(), 1);
        assert!(on_disk.items()[0].snoozed_until_unix.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sleep_and_backoff_are_bounded_and_never_zero() {
        let (dir, store) = temp_store("sleep");
        seed_queued(&store, 1, NOW);
        let tick = digest_tick_in_store(&store, NOW, &clock(), false).unwrap();
        // Due in 3600s, poll 60: sleep the poll.
        assert_eq!(digest_next_sleep_secs(&tick, NOW, 60), 60);
        // Poll longer than time-to-due: wake for the due time.
        assert_eq!(digest_next_sleep_secs(&tick, NOW, 3600), 3600);
        let tick = digest_tick_in_store(&store, NOW + 3590, &clock(), false).unwrap();
        assert_eq!(digest_next_sleep_secs(&tick, NOW + 3590, 3600), 10);
        // Overdue/deferred: poll, never zero or negative.
        assert_eq!(digest_next_sleep_secs(&tick, NOW + 99999, 60), 60);
        // Poll clamping.
        assert_eq!(digest_next_sleep_secs(&tick, NOW, 1), MIN_DIGEST_POLL_SECS);
        assert_eq!(
            digest_next_sleep_secs(&tick, NOW + 99999, 99999),
            MAX_DIGEST_POLL_SECS
        );
        assert_eq!(digest_backoff_secs(1, 60), 60);
        assert_eq!(digest_backoff_secs(2, 60), 120);
        assert_eq!(digest_backoff_secs(3, 60), 240);
        assert_eq!(digest_backoff_secs(99, 60), MAX_DIGEST_BACKOFF_SECS);
        assert_eq!(digest_backoff_secs(1, 3600), MAX_DIGEST_BACKOFF_SECS);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_lock_is_single_instance_and_released_on_drop() {
        let (dir, store) = temp_store("lock");
        let guard = acquire_digest_daemon_lock(&store).unwrap();
        let err = acquire_digest_daemon_lock(&store).unwrap_err();
        assert!(err.contains("another digest daemon"), "{err}");
        drop(guard);
        let _guard2 = acquire_digest_daemon_lock(&store).unwrap();
        #[cfg(unix)]
        {
            let link_store = dir.join("linked.crabby");
            std::os::unix::fs::symlink(&store, digest_daemon_lock_path(&link_store)).unwrap();
            assert!(acquire_digest_daemon_lock(&link_store).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tick_line_is_counts_only() {
        let (dir, store) = temp_store("line");
        let mut center = Center::default();
        center.permission_mut("mail", "Mail").banners = false;
        center
            .post(
                NewNotification::new("mail", "Mail", "SecretTitleXYZ", "SecretBodyXYZ")
                    .urgency(Urgency::Critical),
                NOW - 7200,
            )
            .unwrap();
        assert_eq!(center.digest.len(), 1);
        persist::save(&center, &store).unwrap();
        let tick = digest_tick_in_store(&store, NOW, &clock(), false).unwrap();
        let line = tick.line();
        assert!(
            line.contains("outcome=delivered total=1 critical=1"),
            "{line}"
        );
        assert!(!line.contains("SecretTitleXYZ") && !line.contains("SecretBodyXYZ"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
