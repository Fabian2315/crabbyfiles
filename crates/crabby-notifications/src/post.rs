//! Posting API suite apps use to deliver notifications into the
//! shared center. Two routes, same model rules (per-app prefs,
//! DND/focus, history):
//! - in-process: [`Poster`] wraps a borrowed [`Center`];
//! - cross-process: [`post_to_store`] load-post-save against the
//!   shared store file the GUI and `--serve-dbus` also use, so an
//!   app never needs the GUI running to post. The CLI `--post`
//!   flag is a thin wrapper for scripts/other lanes.
//!
//! Coalescing: a repost with the same app + group key + title
//! within [`COALESCE_WINDOW_SECS`] replaces the live item in
//! place instead of stacking duplicates (progress updates).
//! Cross-process posters serialize on the store lock file
//! (see `persist::acquire_store_lock`) held across
//! load-post-save, so concurrent posters cannot lose each
//! other's post; a non-cooperating writer (old binary, hand
//! edit) is still caught by the fingerprint re-check and
//! merged on retry.

use std::path::{Path, PathBuf};

use crate::digest::{DigestPolicy, DigestStatus};
use crate::model::{
    sanitize_text, Center, DigestOutcome, NewNotification, PostOutcome, MAX_TITLE_CHARS,
};
use crate::persist;

pub const COALESCE_WINDOW_SECS: i64 = 60;
pub const STORE_ENV: &str = "CRABBY_NOTIFICATIONS_STORE";

/// Default shared store: `$CRABBY_NOTIFICATIONS_STORE` (an
/// explicit path, honoured as given), else
/// `$XDG_DATA_HOME/crabby/notifications.crabby`, else
/// `~/.local/share/crabby/notifications.crabby`. XDG/HOME
/// bases must be absolute (relative XDG is invalid per
/// freedesktop); there is deliberately no cwd fallback, so
/// `None` means no usable base is known and callers must
/// ask for `--store` instead of writing into the cwd.
pub fn default_store_path() -> Option<PathBuf> {
    default_store_path_from(
        std::env::var_os(STORE_ENV).map(PathBuf::from),
        std::env::var_os("XDG_DATA_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

/// Pure core of [`default_store_path`].
pub fn default_store_path_from(
    store_env: Option<PathBuf>,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(p) = store_env.filter(|p| !p.as_os_str().is_empty()) {
        return Some(p);
    }
    // A base must be a clean absolute directory spelling:
    // root alone, `.`/`..` components, doubled/trailing
    // separators, or control/format/Unicode-whitespace chars
    // name a different (or disguised) directory than the one
    // shown, so they are refused, never repaired.
    let absolute = |p: &PathBuf| {
        if !p.is_absolute() {
            return false;
        }
        let Some(text) = p.to_str() else {
            return false;
        };
        if text.len() <= 1
            || text.ends_with('/')
            || text.ends_with('\\')
            || text.contains("//")
            || text.contains("\\\\")
            || text
                .chars()
                .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
            || sanitize_text(text, text.chars().count(), false) != text
        {
            return false;
        }
        !text.split(['/', '\\']).any(|c| c == "." || c == "..")
    };
    if let Some(x) = xdg_data_home.filter(absolute) {
        return Some(x.join("crabby/notifications.crabby"));
    }
    home.filter(absolute)
        .map(|h| h.join(".local/share/crabby/notifications.crabby"))
}

/// Apply coalescing, then post. Shared by both routes.
pub fn post_coalescing(
    center: &mut Center,
    mut new: NewNotification,
    now_unix: i64,
) -> Result<PostOutcome, String> {
    if new.replaces_id.is_none() {
        if let Some(group) = &new.group_key {
            let app_id = sanitize_text(&new.app_id, 128, false);
            let group = sanitize_text(group, 128, false);
            let title = sanitize_text(&new.title, MAX_TITLE_CHARS, false);
            let hit = center.items().iter().find(|n| {
                n.app_id == app_id
                    && n.group_key.as_deref() == Some(group.as_str())
                    && n.title == title
                    && (0..=COALESCE_WINDOW_SECS).contains(&now_unix.saturating_sub(n.created_unix))
                    // Coalescing replaces in place and resets
                    // read/snooze: folding into a snoozed item
                    // un-snoozes it, and folding into an expired
                    // one resurrects it. Those stack fresh.
                    && !n.is_snoozed(now_unix)
                    && !n.is_expired(now_unix)
                    // Never coalesce across the transient
                    // boundary: that would either persist
                    // live-only content or make a persistent
                    // item vanish from store/history.
                    && n.transient == new.transient
            });
            if let Some(existing) = hit {
                new.replaces_id = Some(existing.id);
            }
        }
    }
    center.post(new, now_unix)
}

/// In-process poster for an app that already holds the center.
pub struct Poster<'a> {
    center: &'a mut Center,
    app_id: String,
    app_name: String,
}

impl<'a> Poster<'a> {
    pub fn new(center: &'a mut Center, app_id: &str, app_name: &str) -> Self {
        Self {
            center,
            // Bounded at construction: a Poster cannot carry
            // megabyte/control-laden identity strings around.
            app_id: sanitize_text(app_id, 128, false),
            app_name: sanitize_text(app_name, 60, false),
        }
    }
    pub fn post(&mut self, title: &str, body: &str, now_unix: i64) -> Result<PostOutcome, String> {
        let new = NewNotification::new(&self.app_id, &self.app_name, title, body);
        post_coalescing(self.center, new, now_unix)
    }
    pub fn post_full(
        &mut self,
        mut new: NewNotification,
        now_unix: i64,
    ) -> Result<PostOutcome, String> {
        new.app_id = self.app_id.clone();
        new.app_name = self.app_name.clone();
        post_coalescing(self.center, new, now_unix)
    }
}

/// Cross-process post into the shared store (created if absent,
/// parent directories created). Returns the delivery outcome so
/// callers can tell banner/silent/suppressed apart.
pub fn post_to_store(
    store: &Path,
    new: NewNotification,
    now_unix: i64,
) -> Result<PostOutcome, String> {
    let clock = crate::tz::discover_local_clock(None, None)
        .unwrap_or(crate::tz::LocalClock::FixedOffsetMin(0));
    post_to_store_with_clock(store, new, now_unix, &clock)
}

/// Like [`post_to_store`] with an explicit local UTC offset
/// (minutes) for quiet-hours/focus-schedule decisions.
pub fn post_to_store_with_offset(
    store: &Path,
    new: NewNotification,
    now_unix: i64,
    offset_min: i32,
) -> Result<PostOutcome, String> {
    post_to_store_with_clock(
        store,
        new,
        now_unix,
        &crate::tz::LocalClock::FixedOffsetMin(offset_min),
    )
}

/// Like [`post_to_store`] with an explicit [`crate::tz::LocalClock`]
/// (DST-aware zone or fixed offset).
pub fn post_to_store_with_clock(
    store: &Path,
    new: NewNotification,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<PostOutcome, String> {
    // Serialize load-post-save on the store lock: no
    // cooperating poster/GUI/server can rename the store
    // between our load and our save, so the old
    // fingerprint-check-to-rename race window is closed. The
    // fingerprint re-check + bounded retry remain as defence
    // against non-cooperating writers (old binary, hand edit)
    // that ignore the advisory lock.
    let _lock = persist::acquire_store_lock(store)?;
    for _attempt in 0..3 {
        // Corrupt/oversized/symlinked store errors out (never
        // clobbered); only a genuinely absent store (no
        // directory entry at all) starts empty.
        let before = persist::store_fingerprint(store)?;
        let mut center = match persist::load(store) {
            Ok(center) => center,
            Err(e) if persist::store_entry_exists(store) => return Err(e),
            Err(_) => Center::default(),
        };
        center.set_clock(now_unix, clock);
        let outcome = post_coalescing(&mut center, new.clone(), now_unix)?;
        if let Some(parent) = store.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
        }
        if persist::store_fingerprint(store)? != before {
            continue; // someone else wrote; merge on retry
        }
        persist::save_locked(&center, store)?;
        return Ok(outcome);
    }
    Err("notification store kept changing under concurrent posters; retry".into())
}

/// One-line machine-readable summary of a store, for `--summary`
/// and other lanes' health checks. Counts only, no bodies.
pub fn store_summary_line(store: &Path, now_unix: i64) -> Result<String, String> {
    let clock = crate::tz::discover_local_clock(None, None)
        .unwrap_or(crate::tz::LocalClock::FixedOffsetMin(0));
    store_summary_line_with_clock(store, now_unix, &clock)
}

pub fn store_summary_line_with_offset(
    store: &Path,
    now_unix: i64,
    offset_min: i32,
) -> Result<String, String> {
    store_summary_line_with_clock(
        store,
        now_unix,
        &crate::tz::LocalClock::FixedOffsetMin(offset_min),
    )
}

pub fn store_summary_line_with_clock(
    store: &Path,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<String, String> {
    let mut center = match persist::load(store) {
        Ok(center) => center,
        Err(e) if persist::store_entry_exists(store) => return Err(e),
        Err(_) => Center::default(),
    };
    center.set_clock(now_unix, clock);
    center.expire_due(now_unix);
    Ok(format!(
        "live={} unread={} snoozed={} critical={} history={} focus={}",
        center.items().len(),
        center.unread(now_unix),
        center.snoozed_count(now_unix),
        center.critical_count(),
        center.history().len(),
        center.effective_focus().tag()
    ))
}

/// Load-mutate-save against the shared store under the
/// store lock, with the same corrupt-store refusal and
/// fingerprint retry as [`post_to_store_with_clock`].
/// `save` false = read-only (status): the file is never
/// rewritten, so a status check cannot resurrect pruned
/// state or touch mtimes other writers watch.
fn with_store<T>(
    store: &Path,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
    save: bool,
    mut f: impl FnMut(&mut Center) -> Result<T, String>,
) -> Result<T, String> {
    let _lock = persist::acquire_store_lock(store)?;
    for _attempt in 0..3 {
        let before = persist::store_fingerprint(store)?;
        let mut center = match persist::load(store) {
            Ok(center) => center,
            Err(e) if persist::store_entry_exists(store) => return Err(e),
            Err(_) => Center::default(),
        };
        center.set_clock(now_unix, clock);
        let out = f(&mut center)?;
        if !save {
            return Ok(out);
        }
        if let Some(parent) = store.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
        }
        if persist::store_fingerprint(store)? != before {
            continue;
        }
        persist::save_locked(&center, store)?;
        return Ok(out);
    }
    Err("notification store kept changing under concurrent writers; retry".into())
}

/// Counts-only digest status of a store (CLI `--digest
/// status`). Read-only: never rewrites the store.
pub fn digest_status_in_store(
    store: &Path,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<DigestStatus, String> {
    with_store(store, now_unix, clock, false, |center| {
        Ok(center.digest_status(now_unix))
    })
}

/// Flush the digest in a store now (CLI `--digest flush`):
/// drains the queue into one summary notification in the
/// same store, under the store lock, so a running GUI
/// merges the result instead of clobbering it.
pub fn flush_digest_in_store(
    store: &Path,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<DigestOutcome, String> {
    with_store(store, now_unix, clock, true, |center| {
        Ok(center.deliver_due_digest(now_unix, true))
    })
}

/// Replace the digest policy in a store (CLI
/// `--digest on|off` and the interval/threshold/max-age
/// flags). Returns the applied (clamped) policy.
pub fn set_digest_policy_in_store(
    store: &Path,
    policy: DigestPolicy,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<DigestPolicy, String> {
    with_store(store, now_unix, clock, true, |center| {
        Ok(center.set_digest_policy(policy))
    })
}

/// Set one app's digest opt-in/opt-out in a store (CLI
/// `--digest-opt-out` / `--digest-opt-in`). Returns how
/// many queued entries the opt-out dropped.
/// Set one app's sound on/off in the shared store (the
/// `--sound-off`/`--sound-on` CLI path). Future posts only;
/// live items keep their recorded decision.
pub fn set_app_sound_in_store(
    store: &Path,
    app_id: &str,
    enabled: bool,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<(), String> {
    with_store(store, now_unix, clock, true, |center| {
        center.set_app_sound(app_id, app_id, enabled)
    })
}

pub fn set_app_digest_in_store(
    store: &Path,
    app_id: &str,
    enabled: bool,
    now_unix: i64,
    clock: &crate::tz::LocalClock,
) -> Result<usize, String> {
    with_store(store, now_unix, clock, true, |center| {
        center.set_app_digest(app_id, app_id, enabled)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FocusMode, Urgency};

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn poster_posts_and_coalesces_progress_updates() {
        let mut center = Center::default();
        let mut poster = Poster::new(&mut center, "crabby-backup", "Crabby Backup");
        let first = poster
            .post_full(
                NewNotification::new("x", "y", "Backing up", "10%").group("job-1"),
                NOW,
            )
            .unwrap();
        let second = poster
            .post_full(
                NewNotification::new("x", "y", "Backing up", "90%").group("job-1"),
                NOW + 30,
            )
            .unwrap();
        assert_eq!(first.id, second.id);
        assert!(second.replaced);
        assert_eq!(poster.center.items().len(), 1);
        assert_eq!(poster.center.items()[0].body, "90%");
        // Outside the window it stacks again.
        let third = poster
            .post_full(
                NewNotification::new("x", "y", "Backing up", "done").group("job-1"),
                NOW + COALESCE_WINDOW_SECS + 120,
            )
            .unwrap();
        assert_ne!(third.id, first.id);
    }

    #[test]
    fn post_to_store_round_trips_and_respects_dnd() {
        let dir = std::env::temp_dir().join(format!("crabby-notify-post-{}", std::process::id()));
        let store = dir.join("nested/notifications.crabby");
        let out = post_to_store(
            &store,
            NewNotification::new("crabby-mail", "Crabby Mail", "New message", "hi"),
            NOW,
        )
        .unwrap();
        assert!(out.delivery.is_banner());
        // Turn DND on in the store; next normal post is silent,
        // critical still banners.
        let mut center = persist::load(&store).unwrap();
        center.focus = FocusMode::DoNotDisturb;
        persist::save(&center, &store).unwrap();
        let silent = post_to_store(
            &store,
            NewNotification::new("crabby-mail", "Crabby Mail", "Another", "hi"),
            NOW + 10,
        )
        .unwrap();
        assert!(!silent.delivery.is_banner());
        let crit = post_to_store(
            &store,
            NewNotification::new("crabby-store", "Crabby Store", "Security", "act")
                .urgency(Urgency::Critical),
            NOW + 20,
        )
        .unwrap();
        assert!(crit.delivery.is_banner());
        let line = store_summary_line(&store, NOW + 20).unwrap();
        assert!(line.contains("live=3"), "{line}");
        assert!(line.contains("focus=dnd"), "{line}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn digest_store_status_flush_policy_and_optout() {
        use crate::model::FocusMode;
        let dir = std::env::temp_dir().join(format!("crabby-notify-digest-{}", std::process::id()));
        let store = dir.join("notifications.crabby");
        let clock = crate::tz::LocalClock::FixedOffsetMin(0);
        // Seed a DND store with two silenced items.
        let mut center = Center::default();
        center.focus = FocusMode::DoNotDisturb;
        center
            .post(NewNotification::new("mail", "Mail", "One", "secret"), NOW)
            .unwrap();
        center
            .post(NewNotification::new("chat", "Chat", "Two", ""), NOW)
            .unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        persist::save(&center, &store).unwrap();
        let before = std::fs::read(&store).unwrap();
        let status = digest_status_in_store(&store, NOW, &clock).unwrap();
        assert_eq!(status.queued, 2);
        assert_eq!(
            std::fs::read(&store).unwrap(),
            before,
            "status is read-only"
        );
        // Opt chat out: queued entry dropped in the store.
        assert_eq!(
            set_app_digest_in_store(&store, "chat", false, NOW, &clock).unwrap(),
            1
        );
        assert_eq!(
            digest_status_in_store(&store, NOW, &clock).unwrap().queued,
            1
        );
        // Retune policy, then flush: summary lands in store.
        let policy = DigestPolicy {
            interval_secs: 1800,
            ..DigestPolicy::default()
        };
        assert_eq!(
            set_digest_policy_in_store(&store, policy, NOW, &clock)
                .unwrap()
                .interval_secs,
            1800
        );
        let outcome = flush_digest_in_store(&store, NOW, &clock).unwrap();
        let (summary, post) = outcome.delivered().expect("flushed");
        assert_eq!(summary.total, 1);
        assert!(!post.delivery.is_banner(), "store focus is DND");
        let back = persist::load(&store).unwrap();
        assert!(back.digest.is_empty());
        assert!(back
            .items()
            .iter()
            .any(|n| n.app_id == crate::model::DIGEST_APP_ID));
        assert!(!back.permission("chat").unwrap().digest);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn default_store_path_absolute_bases_only_no_cwd() {
        #[cfg(not(windows))]
        let (env_path, xdg, home) = ("/tmp/crabby-notify-env.crabby", "/xdg-data", "/home/u");
        #[cfg(windows)]
        let (env_path, xdg, home) = (
            r"C:\tmp\crabby-notify-env.crabby",
            r"C:\xdg-data",
            r"C:\home\u",
        );
        assert_eq!(
            default_store_path_from(Some(PathBuf::from(env_path)), None, None),
            Some(PathBuf::from(env_path))
        );
        assert_eq!(
            default_store_path_from(None, Some(PathBuf::from(xdg)), None),
            Some(
                PathBuf::from(xdg)
                    .join("crabby")
                    .join("notifications.crabby")
            )
        );
        // Relative XDG ignored; absolute HOME used.
        assert_eq!(
            default_store_path_from(
                None,
                Some(PathBuf::from("relative")),
                Some(PathBuf::from(home))
            ),
            Some(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("crabby")
                    .join("notifications.crabby")
            )
        );
        // No absolute base: None, never a cwd-relative path.
        assert_eq!(
            default_store_path_from(
                None,
                Some(PathBuf::from("relative")),
                Some(PathBuf::from("also-relative"))
            ),
            None
        );
        assert_eq!(default_store_path_from(None, None, None), None);
    }

    #[test]
    fn proof25_coalescing_does_not_unsnooze_or_resurrect_expired() {
        let mut center = Center::default();
        let first = post_coalescing(
            &mut center,
            NewNotification::new("mail", "Mail", "Syncing", "10%").group("job"),
            NOW,
        )
        .unwrap();
        center.snooze(first.id.unwrap(), 60, NOW).unwrap();
        let second = post_coalescing(
            &mut center,
            NewNotification::new("mail", "Mail", "Syncing", "90%").group("job"),
            NOW + 30,
        )
        .unwrap();
        assert!(!second.replaced, "snoozed item must not be coalesced into");
        assert_ne!(second.id, first.id);
        assert!(center.get(first.id.unwrap()).unwrap().is_snoozed(NOW + 30));

        let mut center = Center::default();
        let mut expiring = NewNotification::new("mail", "Mail", "Syncing", "10%").group("job");
        expiring.expires_in_secs = Some(10);
        let first = post_coalescing(&mut center, expiring, NOW).unwrap();
        let second = post_coalescing(
            &mut center,
            NewNotification::new("mail", "Mail", "Syncing", "90%").group("job"),
            NOW + 30,
        )
        .unwrap();
        assert!(!second.replaced, "expired item must not be resurrected");
        assert_ne!(second.id, first.id);
    }
}

#[cfg(test)]
mod proof177_tests {
    use super::*;

    #[test]
    #[cfg(not(windows))]
    fn proof177_store_base_hostile_spellings_refused() {
        for bad in [
            "/",
            "/x/../etc",
            "/x/./y",
            "//x",
            "/x//y",
            "/x/",
            "/x\u{a0}y",
            "/x\u{200b}y",
            "/x\ty",
        ] {
            assert_eq!(
                default_store_path_from(None, Some(PathBuf::from(bad)), None),
                None,
                "XDG {bad:?}"
            );
            assert_eq!(
                default_store_path_from(None, None, Some(PathBuf::from(bad))),
                None,
                "HOME {bad:?}"
            );
        }
        // A hostile XDG base falls back to a clean HOME, never to
        // a repaired spelling of itself.
        assert_eq!(
            default_store_path_from(
                None,
                Some(PathBuf::from("/x/../etc")),
                Some(PathBuf::from("/home/u"))
            ),
            Some(PathBuf::from(
                "/home/u/.local/share/crabby/notifications.crabby"
            ))
        );
    }
}
