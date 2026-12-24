//! Live app hosting: the MCP/approval host owns the *real*
//! suite app state instead of the demo/empty facades
//! [`crate::apps::register_suite`] registers.
//!
//! What "live" means here, app by app:
//!
//! - **Persisted stores, loaded at startup and saved after
//!   every successful mutation/undo** (via
//!   [`crate::bus::SemanticApp::persist`]): clock alarms,
//!   clipboard history, calendar, notes, mail, and the browser
//!   profile (history/bookmarks/downloads/privacy/session).
//!   Each uses the GUI app's own file format and, where the GUI
//!   app has one, its own default location / env override
//!   (`CRABBY_CLOCK_STORE`, `CRABBY_CLIPBOARD_STORE`,
//!   `CRABBY_NOTES_STORE`, `CRABBY_BROWSER_PROFILE`,
//!   `CRABBY_MAIL_DATA_DIR`). Clock/clipboard/calendar/notes
//!   GUI apps only persist when launched with `--store`, so the
//!   host gives them a stable per-user home under
//!   `crabby-agent/live/`; point the GUI app's `--store` (or
//!   env var) at the same file to share state with it.
//!   `--live-dir DIR` puts every store under one directory
//!   (portable runs, tests) and ignores env/default locations.
//! - **Settings** load from and merge-save to the shared
//!   settings file (system writes stay off; the shell applies).
//! - **Files** operate on the real filesystem under the host's
//!   granted roots, as before. Devmgr/diskmgr/eventviewer/
//!   services/firewall/security/recovery already had live
//!   system adapters; launcher reads the real suite registry.
//! - **Backup** jobs load from `backup-jobs.txt` in the live
//!   dir (or `CRABBY_BACKUP_JOBS`), the same jobs file the
//!   backup daemon tick reads; absent = empty/session-only,
//!   malformed = startup refusal.
//! - **Session-only** (no store exists to load): calculator,
//!   paint canvas, terminal, task manager (live processes),
//!   text editor, image viewer, media library, pdf document,
//!   archive, store, shell/notifications/search/
//!   quicksettings/widgets/wm models. These start empty/sample
//!   exactly as in the demo registry and are labelled as such
//!   in the [`LiveReport`]; the host does not pretend otherwise.
//!
//! A store file that exists but does not parse refuses
//! startup: the host must never silently replace the user's
//! real data with an empty store and then save over it. A
//! missing file is a fresh store, created on first mutation.
//!
//! [`SharedHost`] is the concurrency shape the GUI approval
//! window uses: one [`Host`] behind a mutex, an approver that
//! defers every confirmation into an inbox the GUI renders,
//! and MCP served on another thread locking per message. The
//! agent channel still cannot reach approval: the inbox and
//! `approve`/`deny` are host-side only.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::apps::{CalculatorApp, ClipboardApp, ClockApp, FilesApp, PaintApp, SuiteHostOptions};
use crate::apps_p1::{
    ArchiveApp, BackupApp, BrowserApp, CalendarApp, MailApp, MediaApp, NotesApp, PdfApp, StoreApp,
};
use crate::bus::{BusError, Registry};
use crate::host::{ApprovalDecision, ApprovalRequest, Host, HostError, SessionId};
use crate::json::{frame_trim, read_frame_line, Json};

/// Store locations for the persisted live apps.
#[derive(Clone, Debug)]
pub struct LivePaths {
    /// Backup jobs file (`backup-jobs.txt`); loaded when it
    /// exists, otherwise backup starts empty/session-only.
    pub backup_jobs: PathBuf,
    pub clock: PathBuf,
    pub clipboard: PathBuf,
    pub calendar: PathBuf,
    pub notes: PathBuf,
    pub mail: PathBuf,
    pub browser_profile: PathBuf,
    /// Persisted store home read (never written) by
    /// `store.import_preview`; applying an import stays
    /// user/CLI.
    pub store_home: PathBuf,
}

impl LivePaths {
    /// Every store under one directory (explicit `--live-dir`).
    pub fn under(dir: &Path) -> LivePaths {
        LivePaths {
            backup_jobs: dir.join("backup-jobs.txt"),
            clock: dir.join("clock-alarms.txt"),
            clipboard: dir.join("clipboard-history.txt"),
            calendar: dir.join("calendar.crabby"),
            notes: dir.join("notes.crabby"),
            mail: dir.join("mailbox.json"),
            browser_profile: dir.join("browser-profile"),
            store_home: dir.join("store-home"),
        }
    }

    /// Resolve store locations: explicit directory wins;
    /// otherwise each app's env override / GUI default, with
    /// clock/clipboard/calendar/notes under the per-user
    /// `crabby-agent/live/` directory.
    pub fn resolve(live_dir: Option<&Path>) -> Result<LivePaths, String> {
        if let Some(dir) = live_dir {
            return Ok(LivePaths::under(dir));
        }
        let base = default_live_dir().ok_or_else(|| {
            "no per-user data directory for live stores; pass --live-dir".to_string()
        })?;
        let env_path = |key: &str| {
            std::env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        Ok(LivePaths {
            backup_jobs: env_path("CRABBY_BACKUP_JOBS")
                .unwrap_or_else(|| base.join("backup-jobs.txt")),
            clock: env_path("CRABBY_CLOCK_STORE").unwrap_or_else(|| base.join("clock-alarms.txt")),
            clipboard: env_path("CRABBY_CLIPBOARD_STORE")
                .unwrap_or_else(|| base.join("clipboard-history.txt")),
            calendar: env_path("CRABBY_CALENDAR_STORE")
                .unwrap_or_else(|| base.join("calendar.crabby")),
            notes: env_path("CRABBY_NOTES_STORE").unwrap_or_else(|| base.join("notes.crabby")),
            mail: crabby_mail::store_path_in(&crabby_mail::app_data_dir()),
            browser_profile: crabby_browser::profile_dir()
                .unwrap_or_else(|| base.join("browser-profile")),
            store_home: env_path("CRABBY_STORE_HOME").unwrap_or_else(|| base.join("store-home")),
        })
    }

    /// `(app, path)` for every persisted store, for display
    /// and for the granted-roots safety check.
    pub fn stores(&self) -> Vec<(&'static str, PathBuf)> {
        vec![
            ("backup", self.backup_jobs.clone()),
            ("clock", self.clock.clone()),
            ("clipboard", self.clipboard.clone()),
            ("calendar", self.calendar.clone()),
            ("notes", self.notes.clone()),
            ("mail", self.mail.clone()),
            ("browser", self.browser_profile.clone()),
            ("store", self.store_home.clone()),
        ]
    }
}

/// Per-user live-store home: beside the default audit log
/// (`$XDG_DATA_HOME/crabby-agent/live`, `%LOCALAPPDATA%\
/// CrabbyAgent\live`, `~/Library/Application Support/
/// CrabbyAgent/live`).
pub fn default_live_dir() -> Option<PathBuf> {
    crate::default_audit_file().and_then(|audit| audit.parent().map(|p| p.join("live")))
}

/// What the live host actually loaded, for the operator/GUI.
/// Counts are real loaded records; `session_only` names the
/// apps with no store to load, honestly.
#[derive(Clone, Debug, Default)]
pub struct LiveReport {
    pub loaded: Vec<(String, String)>,
    pub session_only: Vec<&'static str>,
}

impl LiveReport {
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .loaded
            .iter()
            .map(|(app, what)| format!("{app}: {what}"))
            .collect();
        lines.push(format!(
            "session-only (no store): {}",
            self.session_only.join(", ")
        ));
        lines
    }
}

/// Classify a store path before any loader opens it.
/// `path.exists()` is the wrong test: a FIFO/device at the
/// store path "exists" and hangs the loader on open forever,
/// while a broken symlink does not "exist" and was silently
/// treated as a fresh store, then written through on first
/// mutation. A symlink to a regular file/dir is a legitimate
/// user layout and is followed; anything else refuses.
enum StorePath {
    Missing,
    Present,
}

fn store_preflight(path: &Path, what: &str, expect_dir: bool) -> Result<StorePath, BusError> {
    let refuse = |why: &str| BusError::Failed {
        reason: format!(
            "live {what} store {} {why}; refusing to start rather than \
             hang on it or overwrite it with an empty store",
            path.display()
        ),
    };
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StorePath::Missing),
        Err(e) => Err(refuse(&format!("cannot be inspected ({e})"))),
        Ok(_) => match std::fs::metadata(path) {
            // symlink_metadata succeeded but metadata failed:
            // a broken symlink (or a race) -- not a fresh store.
            Err(e) => Err(refuse(&format!("is a broken symlink or unreadable ({e})"))),
            Ok(meta) if expect_dir && meta.is_dir() => Ok(StorePath::Present),
            Ok(meta) if !expect_dir && meta.is_file() => Ok(StorePath::Present),
            Ok(_) => Err(refuse(if expect_dir {
                "exists but is not a directory"
            } else {
                "exists but is not a regular file"
            })),
        },
    }
}

fn load_or_fresh<T>(
    path: &Path,
    what: &str,
    fresh: impl FnOnce() -> T,
    load: impl FnOnce(&Path) -> Result<T, String>,
) -> Result<T, BusError> {
    match store_preflight(path, what, false)? {
        StorePath::Present => load(path).map_err(|e| BusError::Failed {
            reason: format!(
                "live {what} store {} exists but cannot be loaded ({e}); \
                 refusing to start rather than overwrite it with an empty store",
                path.display()
            ),
        }),
        StorePath::Missing => Ok(fresh()),
    }
}

/// Lexically normalized absolute form of a store path for
/// alias comparison: `.`/`..` segments resolved without
/// touching the filesystem (the file may not exist yet), a
/// relative path anchored at the cwd. Symlink aliases of an
/// existing store are caught by canonicalizing when possible.
fn normalized_store_path(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    // Resolve `.`/`..` lexically first (a `sub/../` alias of a
    // missing store must compare equal even when `sub` exists),
    // then canonicalize the parent: a symlinked parent
    // directory aliases a missing store just as surely as a
    // symlinked store file.
    let mut out = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    match (out.parent(), out.file_name()) {
        (Some(parent), Some(name)) => match std::fs::canonicalize(parent) {
            Ok(canonical_parent) => canonical_parent.join(name),
            Err(_) => out,
        },
        _ => out,
    }
}

/// Two live stores at one path (env overrides pointing clock
/// and notes at the same file, a `./` or `sub/../` alias, a
/// symlinked directory) would load as two stores and then
/// persist over each other in different formats. Refuse
/// before anything is registered or loaded.
fn refuse_store_aliases(
    paths: &LivePaths,
    store_home_override: Option<&Path>,
) -> Result<(), BusError> {
    // The store app reads the P1 override when present; the
    // paths.store_home it replaces is not a live store then
    // and must not false-refuse startup.
    let mut stores = paths.stores();
    if let Some(home) = store_home_override {
        for (app, path) in &mut stores {
            if *app == "store" {
                *path = home.to_path_buf();
            }
        }
    }
    for (i, (app_a, path_a)) in stores.iter().enumerate() {
        for (app_b, path_b) in &stores[i + 1..] {
            if normalized_store_path(path_a) == normalized_store_path(path_b) {
                return Err(BusError::Failed {
                    reason: format!(
                        "live {app_a} store {} and live {app_b} store {} are the same                          path; refusing to start rather than let two stores persist                          over each other",
                        path_a.display(),
                        path_b.display()
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Register the full suite with live state. Same action
/// surface and grants model as
/// [`crate::apps::register_suite`]; only the backing state
/// differs.
pub fn register_live_suite(
    registry: &mut Registry,
    options: SuiteHostOptions,
    paths: &LivePaths,
) -> Result<LiveReport, BusError> {
    refuse_store_aliases(paths, options.p1.store_home.as_deref())?;
    let mut report = LiveReport::default();

    // Search scope from the same policy, before it moves into
    // the files facade (see apps::register_suite).
    let search_scope = crate::shell_apps::SearchScope::from_policy(
        &options.policy,
        options.allow_search_installed_apps,
        options.now_unix,
    );
    registry.register(Box::new(FilesApp::new(
        &options.actor,
        options.policy,
        options.trash_dir,
    )?));
    registry.register(Box::new(CalculatorApp::new(
        crabby_calculator::Calculator::new(),
    )));

    let alarms = load_or_fresh(&paths.clock, "clock", Vec::new, crabby_clock::load_alarms)?;
    report.loaded.push((
        "clock".into(),
        format!("{} alarm(s) from {}", alarms.len(), paths.clock.display()),
    ));
    registry.register(Box::new(
        ClockApp::new(alarms, Vec::new(), 0).with_store(paths.clock.clone()),
    ));

    // Clipboard goes through the same session loader as
    // the GUI (load_history_for_session): per-line recovery,
    // last-good backup recovery when the primary is missing
    // or fatally corrupt, and saving disabled with the
    // files left untouched when something exists but
    // neither copy can be read. Gating the load on the
    // primary existing (the old code) skipped backup
    // recovery for a missing primary and let the first
    // mutation overwrite the backup with an empty history.
    // Same preflight as the other stores: a FIFO would hang
    // the session loader, a broken symlink would be "healed"
    // by writing through it.
    let _ = store_preflight(&paths.clipboard, "clipboard", false)?;
    let (history, clipboard_store) =
        match crabby_clipboard::load_history_for_session(&paths.clipboard) {
            crabby_clipboard::SessionLoad::Loaded(loaded) => {
                let dropped = if loaded.dropped_anything() {
                    format!(
                        " ({} unreadable line(s), {} sensitive, {} duplicate entr(ies) dropped)",
                        loaded.skipped_total, loaded.sensitive_dropped, loaded.duplicates_dropped
                    )
                } else {
                    String::new()
                };
                let source = if loaded.recovered_from_backup {
                    format!(
                        "recovered from last-good backup {} (primary unreadable: {})",
                        crabby_clipboard::backup_path(&paths.clipboard).display(),
                        loaded.primary_error.as_deref().unwrap_or("unknown error")
                    )
                } else {
                    format!("from {}", paths.clipboard.display())
                };
                report.loaded.push((
                    "clipboard".into(),
                    format!(
                        "{} entr(ies) {source}{dropped}",
                        loaded.history.entries.len()
                    ),
                ));
                (loaded.history, Some(paths.clipboard.clone()))
            }
            crabby_clipboard::SessionLoad::Fresh => {
                report.loaded.push((
                    "clipboard".into(),
                    format!("0 entr(ies) from {}", paths.clipboard.display()),
                ));
                (
                    crabby_clipboard::History::new(200),
                    Some(paths.clipboard.clone()),
                )
            }
            crabby_clipboard::SessionLoad::Unreadable(e) => {
                report.loaded.push((
                    "clipboard".into(),
                    format!(
                        "store {} could not be read ({e}); left untouched, \
                         saving off this session, history starts empty",
                        paths.clipboard.display()
                    ),
                ));
                (crabby_clipboard::History::new(200), None)
            }
        };
    let shared_clipboard = std::sync::Arc::new(std::sync::Mutex::new(history));
    let clipboard_app = ClipboardApp::new(crabby_clipboard::History::new(200), false)
        .with_shared(shared_clipboard.clone());
    let clipboard_app = match &clipboard_store {
        Some(store) => clipboard_app.with_store(store.clone()),
        None => clipboard_app,
    };
    registry.register(Box::new(clipboard_app));

    registry.register(Box::new(PaintApp::new(
        crabby_paint::Canvas::new(800, 600, 0xFFFF_FFFF),
        options.export_root,
    )));
    let mut ttev = options.ttev.clone();
    ttev.clipboard = Some(shared_clipboard);
    ttev.clipboard_store = clipboard_store;
    crate::ttev::register_ttev(registry, &ttev);

    // P1 apps: browser/mail/calendar/notes live, the rest as
    // in register_p1 (no store exists for them yet).
    let p1 = &options.p1;
    let profile =
        match store_preflight(&paths.browser_profile, "browser", true)? {
            StorePath::Present => crabby_browser::Profile::load_from(&paths.browser_profile)
                .map_err(|e| BusError::Failed {
                    reason: format!(
                        "live browser profile {} cannot be loaded ({e}); refusing to start",
                        paths.browser_profile.display()
                    ),
                })?,
            StorePath::Missing => crabby_browser::Profile::default(),
        };
    // Snapshot (restore) store: a load error is not an empty
    // store. Swallowing it would let the next save persist an
    // empty snapshot set over the real restore data. Missing
    // files already load as a fresh store inside load_from.
    let snapshot_store = crabby_browser::SnapshotStore::load_from(&paths.browser_profile)
        .map(|loaded| loaded.store)
        .map_err(|e| BusError::Failed {
            reason: format!(
                "live browser snapshot store in {} cannot be loaded ({e}); \
                 refusing to start rather than overwrite it with an empty store",
                paths.browser_profile.display()
            ),
        })?;
    report.loaded.push((
        "browser".into(),
        format!(
            "{} history entr(ies), {} bookmark(s) from {}",
            profile.history.len(),
            profile.bookmarks.len(),
            paths.browser_profile.display()
        ),
    ));
    registry.register(Box::new(
        BrowserApp::new(
            profile.session.unwrap_or_default(),
            profile.history,
            profile.bookmarks,
            profile.downloads,
            profile.privacy,
            p1.allow_history,
        )
        .with_reading_list(profile.reading_list)
        .with_site_permissions(profile.site_permissions)
        .with_snapshot_store(snapshot_store)
        .with_profile_dir(paths.browser_profile.clone()),
    ));

    let mail = load_or_fresh(
        &paths.mail,
        "mail",
        crabby_mail::MailStore::new,
        crabby_mail::MailStore::load_from_path,
    )?;
    report.loaded.push((
        "mail".into(),
        format!(
            "{} account(s), {} message(s) from {}",
            mail.accounts.len(),
            mail.messages.len(),
            paths.mail.display()
        ),
    ));
    registry.register(Box::new(
        MailApp::new(mail, p1.allow_mail_body, p1.allow_mail_queue).with_store(paths.mail.clone()),
    ));

    let mut calendar = load_or_fresh(
        &paths.calendar,
        "calendar",
        crabby_calendar::CalendarStore::new,
        |p| crabby_calendar::load_store(p).map_err(|e| e.to_string()),
    )?;
    // A fresh live store has no calendars and the facade has
    // no create-calendar verb, so `calendar.create_event`
    // could never succeed live (the demo store is seeded with
    // calendars, which hid this). Seed one default calendar
    // in memory; it is persisted with the first mutation,
    // like every other fresh live store.
    if calendar.calendars.is_empty() {
        calendar.add_calendar(crabby_calendar::Calendar::new(
            "personal", "Personal", "#F06423",
        ));
    }
    report.loaded.push((
        "calendar".into(),
        format!(
            "{} calendar(s), {} event(s) from {}",
            calendar.calendars.len(),
            calendar.events.len(),
            paths.calendar.display()
        ),
    ));
    registry.register(Box::new(
        CalendarApp::new(calendar, p1.allow_calendar_details).with_store(paths.calendar.clone()),
    ));

    let notes = load_or_fresh(&paths.notes, "notes", crabby_notes::Store::new, |p| {
        crabby_notes::load_store(p).map_err(|e| e.to_string())
    })?;
    report.loaded.push((
        "notes".into(),
        format!(
            "{} notebook(s), {} note(s) from {}",
            notes.notebooks.len(),
            notes.notes.len(),
            paths.notes.display()
        ),
    ));
    registry.register(Box::new(
        NotesApp::new(notes, p1.allow_notes_body).with_store(paths.notes.clone()),
    ));

    registry.register(Box::new(MediaApp::new(
        crabby_media::Library::new(),
        p1.allow_media_scan,
    )));
    registry.register(Box::new(PdfApp::new(
        crabby_pdf::Document::sample(),
        crabby_pdf::AnnotationStore::new(),
        None,
        p1.allow_pdf_text,
    )));
    registry.register(Box::new(ArchiveApp::new(
        crabby_archive::sample_archive(),
        p1.archive_root.clone(),
        p1.allow_archive_content,
        p1.allow_overwrite,
    )));
    // Backup jobs from the persistent jobs file when present
    // (same format the daemon tick reads); a malformed file
    // refuses startup rather than silently running with zero
    // jobs. Absent file = empty, labelled session-only below.
    let backup_jobs = if matches!(
        store_preflight(&paths.backup_jobs, "backup", false)?,
        StorePath::Present
    ) {
        let jobs =
            crabby_backup::load_jobs_file(&paths.backup_jobs).map_err(|e| BusError::Failed {
                reason: format!(
                    "live backup jobs file {} exists but cannot be loaded ({e}); \
                     refusing to start rather than pretend no jobs exist",
                    paths.backup_jobs.display()
                ),
            })?;
        report.loaded.push((
            "backup".into(),
            format!("{} job(s) from {}", jobs.len(), paths.backup_jobs.display()),
        ));
        Some(jobs)
    } else {
        None
    };
    let backup_loaded = backup_jobs.is_some();
    registry.register(Box::new(BackupApp::new(
        backup_jobs.unwrap_or_default(),
        p1.allow_overwrite,
        p1.allow_backup_prune,
    )));
    let store = StoreApp::new(p1.store_pinned_key, &p1.store_channel);
    let store_home = p1
        .store_home
        .clone()
        .unwrap_or_else(|| paths.store_home.clone());
    registry.register(Box::new(store.with_store_home(store_home)));

    crate::shell_apps::register_shell_suite_live(registry, &options.actor, &search_scope);
    // Auth/login/lock status facades (read-only; credential and
    // unlock verbs are never grantable). No host provider is
    // wired into the live host yet, so status is honestly
    // not_available rather than fabricated.
    match options.auth_status {
        Some(provider) => crate::auth_status::register_auth_status(registry, provider),
        None => crate::auth_status::register_auth_status_unavailable(registry),
    }
    report.loaded.push((
        "settings".into(),
        format!(
            "shared settings file {} (merge-save on mutation)",
            crabby_shell::settings::Settings::file_path().display()
        ),
    ));
    report.session_only = vec![
        "calculator",
        "paint",
        "terminal",
        "text_editor",
        "image_viewer",
        "media",
        "pdf",
        "archive",
        "store",
        "shell",
        "notifications",
        "search",
        "quicksettings",
        "widgets",
        "wm",
    ];
    if !backup_loaded {
        report.session_only.push("backup");
    }
    Ok(report)
}

/// One [`Host`] shared between a transport thread (MCP stdio)
/// and the GUI approval window. Confirmations defer into an
/// inbox; the GUI lists them and calls [`SharedHost::approve`]
/// / [`SharedHost::deny`]. Nothing agent-facing can reach
/// those methods — they exist only on this host-side type.
#[derive(Clone)]
pub struct SharedHost {
    host: Arc<Mutex<Host>>,
    inbox: Arc<Mutex<Vec<ApprovalRequest>>>,
}

impl SharedHost {
    /// Wrap a host, installing the deferring approver. Any
    /// approver the host already had is replaced: with a GUI
    /// attached, the human in the window is the approver.
    pub fn new(mut host: Host) -> SharedHost {
        let inbox: Arc<Mutex<Vec<ApprovalRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let capture = Arc::clone(&inbox);
        // The approver knows each request's expiry and the
        // host TTL, hence the request time: prune expired
        // inbox entries on every push, so an agent cycling
        // gated requests past expiry cannot grow the inbox
        // without bound while the GUI is not polling. A
        // poisoned inbox lock recovers its Vec (plain data)
        // instead of silently dropping the approval request
        // while still telling the agent it is pending.
        let ttl = host.confirmation_ttl();
        host.set_approver(Box::new(move |request| {
            let now = request.expires_at.saturating_sub(ttl);
            let mut queue = capture
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.retain(|r| now <= r.expires_at);
            queue.push(request.clone());
            ApprovalDecision::Defer
        }));
        SharedHost {
            host: Arc::new(Mutex::new(host)),
            inbox,
        }
    }

    fn lock_host(&self) -> std::sync::MutexGuard<'_, Host> {
        // Recover a poisoned lock instead of cascading one
        // panic (e.g. in a facade) into every later GUI and
        // transport call. Host state is plain data (sessions,
        // pending tokens, audit ring); the alternative --
        // permanent denial of the approval window -- is worse.
        self.host
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn open_session(
        &self,
        actor: impl Into<String>,
        grants: Vec<String>,
    ) -> Result<SessionId, HostError> {
        self.lock_host().open_session(actor, grants)
    }

    /// Confirmations awaiting a GUI decision, oldest first.
    /// Expired entries are pruned (their tokens can no longer
    /// execute; the agent must re-request).
    pub fn pending_requests(&self, now_unix: i64) -> Vec<ApprovalRequest> {
        let mut queue = self
            .inbox
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        queue.retain(|r| now_unix <= r.expires_at);
        queue.clone()
    }

    pub fn pending_count(&self, now_unix: i64) -> usize {
        self.pending_requests(now_unix).len()
    }

    /// Approve one inbox entry by its token handle. The agent
    /// still has to re-present the token to execute, exactly
    /// once, before expiry.
    pub fn approve(&self, token: &str, now_unix: i64) -> Result<(), HostError> {
        let result = self.lock_host().approve(token, now_unix);
        // Drop even on failure: an expired/unknown entry is
        // dead weight the GUI would keep showing.
        self.drop_from_inbox(token);
        result
    }

    pub fn deny(&self, token: &str, now_unix: i64) -> Result<(), HostError> {
        let result = self.lock_host().deny(token, now_unix);
        // Drop even on failure: an expired/unknown entry is
        // dead weight the GUI would keep showing.
        self.drop_from_inbox(token);
        result
    }

    fn drop_from_inbox(&self, token: &str) {
        let mut queue = self
            .inbox
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        queue.retain(|r| r.token.as_str() != token);
    }

    /// Handle one MCP JSON-RPC message, locking the host for
    /// just that message so the GUI stays responsive between
    /// agent calls (and can approve while the agent waits to
    /// re-present its token).
    pub fn handle_mcp_message(
        &self,
        session: &SessionId,
        msg: &Json,
        now_unix: i64,
    ) -> Option<Json> {
        let mut host = self.lock_host();
        crate::mcp::handle_message(&mut host, session, msg, now_unix)
    }

    /// Serve MCP stdio until EOF. Intended for a dedicated
    /// thread beside the GUI event loop; stdout is
    /// protocol-only.
    pub fn serve_mcp_stdio<R: BufRead, W: Write>(
        &self,
        session: &SessionId,
        mut input: R,
        mut output: W,
        now: &dyn Fn() -> i64,
    ) -> std::io::Result<()> {
        let mut line = String::new();
        loop {
            // Bounded frame read, same as mcp::serve_stdio:
            // never buffer an endless line whole.
            if !read_frame_line(&mut input, &mut line)? {
                return Ok(());
            }
            let trimmed = frame_trim(&line);
            if trimmed.is_empty() {
                continue;
            }
            let response = match Json::parse(trimmed) {
                Ok(msg) => self.handle_mcp_message(session, &msg, now()),
                Err(e) => Some(Json::obj(vec![
                    ("jsonrpc", Json::s("2.0")),
                    ("id", Json::Null),
                    (
                        "error",
                        Json::obj(vec![
                            ("code", Json::Num(-32700.0)),
                            ("message", Json::s(format!("parse error: {e}"))),
                        ]),
                    ),
                ])),
            };
            if let Some(response) = response {
                writeln!(output, "{}", response.to_string_compact())?;
                output.flush()?;
            }
        }
    }

    /// Audit trail + descriptors for the GUI status pane.
    pub fn audit_tail(&self, max: usize) -> Vec<String> {
        let host = self.lock_host();
        let log = host.registry().audit_log();
        log.iter()
            .rev()
            .take(max)
            .map(|e| {
                // Actor/detail are agent-influenced: escape
                // controls/format chars so one entry cannot
                // forge extra GUI/log lines.
                let clean = |text: &str| {
                    text.chars()
                        .flat_map(|c| {
                            if c.is_control() || crabby_agent_types::is_invisible_format_char(c) {
                                format!("\\u{{{:x}}}", c as u32).chars().collect::<Vec<_>>()
                            } else {
                                vec![c]
                            }
                        })
                        .collect::<String>()
                };
                format!(
                    "{} {} {} {}",
                    clean(&e.actor),
                    clean(&e.action_id),
                    e.outcome.label(),
                    clean(&e.detail)
                )
            })
            .collect()
    }

    /// Snapshot of the in-memory audit ring for the GUI audit
    /// viewer / export. Read-only; exporting never mutates
    /// the log and redaction happens in `audit_export`.
    pub fn audit_snapshot(&self) -> Vec<crate::bus::AuditEntry> {
        self.lock_host().registry().audit_log().to_vec()
    }

    /// Descriptor snapshot for the GUI policy simulator.
    pub fn descriptors_snapshot(&self) -> Vec<crate::bus::ActionDescriptor> {
        self.lock_host()
            .registry()
            .descriptors()
            .into_iter()
            .map(|(desc, _, _)| desc)
            .collect()
    }

    /// Registry grants snapshot (host launch grants) for the
    /// policy simulator's what-if defaults.
    pub fn registry_grants(&self) -> Vec<String> {
        self.lock_host().registry().grants().to_vec()
    }

    pub fn action_count(&self) -> usize {
        self.lock_host().registry().descriptors().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::CallOptions;
    use crate::HostOptions;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-live-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn live_options(dir: &Path) -> HostOptions {
        HostOptions {
            actor: "agent".into(),
            grants: vec!["*".into()],
            live: true,
            live_dir: Some(dir.to_path_buf()),
            no_audit_file: true,
            ..Default::default()
        }
    }

    #[test]
    fn live_notes_mutation_persists_and_reloads() {
        let dir = temp_dir("notes");
        let opts = live_options(&dir);
        let mut registry = opts.build_registry().unwrap();
        registry.set_prompt(Box::new(|_| true));
        let created = registry
            .call(
                "agent",
                "notes.create_note",
                &Json::obj(vec![
                    ("title", Json::s("Live note")),
                    ("body", Json::s("persisted by the host")),
                ]),
                CallOptions {
                    confirmed: true,
                    ..Default::default()
                },
                1_700_000_000,
            )
            .unwrap();
        assert!(created.get("id").is_some(), "{created:?}");
        // The store file exists on disk with the note in it.
        let store_path = dir.join("notes.crabby");
        let text = std::fs::read_to_string(&store_path).unwrap();
        assert!(text.contains("Live note"), "{text}");
        // A fresh live registry (host restart) sees the note.
        let mut registry2 = opts.build_registry().unwrap();
        let listed = registry2
            .call(
                "agent",
                "notes.list_notes",
                &Json::obj(vec![]),
                CallOptions::default(),
                1_700_000_100,
            )
            .unwrap();
        assert!(
            listed.to_string_compact().contains("Live note"),
            "{listed:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_clock_alarm_persists_and_undo_persists() {
        let dir = temp_dir("clock");
        let opts = live_options(&dir);
        let mut registry = opts.build_registry().unwrap();
        registry.set_prompt(Box::new(|_| true));
        let added = registry
            .call(
                "agent",
                "clock.add_alarm",
                &Json::obj(vec![
                    ("label", Json::s("Wake")),
                    ("hour", Json::Num(7.0)),
                    ("minute", Json::Num(30.0)),
                ]),
                CallOptions {
                    confirmed: true,
                    ..Default::default()
                },
                1_700_000_000,
            )
            .unwrap();
        let undo_id = added
            .get("undo_id")
            .and_then(Json::as_str)
            .expect("alarm add returns an undo token")
            .to_string();
        assert!(std::fs::read_to_string(dir.join("clock-alarms.txt"))
            .unwrap()
            .contains("Wake"));
        registry
            .call(
                "agent",
                "bus.undo",
                &Json::obj(vec![("undo_id", Json::s(undo_id))]),
                CallOptions {
                    confirmed: true,
                    ..Default::default()
                },
                1_700_000_100,
            )
            .unwrap();
        // Undo persisted too: a restarted host has no alarm.
        let mut registry2 = opts.build_registry().unwrap();
        let listed = registry2
            .call(
                "agent",
                "clock.list_alarms",
                &Json::obj(vec![]),
                CallOptions::default(),
                1_700_000_200,
            )
            .unwrap();
        assert!(!listed.to_string_compact().contains("Wake"), "{listed:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_calendar_browser_clipboard_read_back_real_stores_not_demo() {
        // Three more facades verified against live stores:
        // state written by one live host is read back by a
        // fresh live host from disk, while the demo registry
        // (no --live) has none of it.
        let dir = temp_dir("p1-live");
        let opts = live_options(&dir);
        let mut registry = opts.build_registry().unwrap();
        registry.set_prompt(Box::new(|_| true));
        let calendars = call(&mut registry, "calendar.list_calendars", Json::obj(vec![]));
        let calendar_id = calendars
            .get("calendars")
            .and_then(Json::as_arr)
            .and_then(|items| items.first())
            .and_then(|c| c.get("id"))
            .and_then(Json::as_str)
            .expect("live calendar store has a default calendar")
            .to_string();
        call(
            &mut registry,
            "calendar.create_event",
            Json::obj(vec![
                ("calendar_id", Json::s(calendar_id)),
                ("title", Json::s("Live dentist")),
                ("start_unix", Json::Num(1_700_100_000.0)),
                ("end_unix", Json::Num(1_700_103_600.0)),
            ]),
        );
        call(
            &mut registry,
            "browser.add_bookmark",
            Json::obj(vec![
                ("title", Json::s("Live bookmark")),
                ("url", Json::s("https://example.invalid/live")),
            ]),
        );
        call(
            &mut registry,
            "clipboard.add",
            Json::obj(vec![("text", Json::s("live clipboard entry"))]),
        );
        drop(registry);

        // Fresh live host: reads come from the persisted
        // stores, not from demo/sample state.
        let mut registry2 = opts.build_registry().unwrap();
        registry2.set_prompt(Box::new(|_| true));
        let events = call(
            &mut registry2,
            "calendar.search_events",
            Json::obj(vec![("query", Json::s("dentist"))]),
        );
        assert!(
            events.to_string_compact().contains("Live dentist"),
            "{events:?}"
        );
        let bookmarks = call(&mut registry2, "browser.list_bookmarks", Json::obj(vec![]));
        assert!(
            bookmarks.to_string_compact().contains("Live bookmark"),
            "{bookmarks:?}"
        );
        let entries = call(&mut registry2, "clipboard.list", Json::obj(vec![]));
        assert!(
            entries.to_string_compact().contains("live clipboard entry"),
            "{entries:?}"
        );

        // The demo registry has none of the live state.
        let mut demo = demo_registry();
        let bookmarks = call(&mut demo, "browser.list_bookmarks", Json::obj(vec![]));
        assert!(
            !bookmarks.to_string_compact().contains("Live bookmark"),
            "{bookmarks:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_live_store_refuses_startup() {
        let dir = temp_dir("corrupt");
        std::fs::write(dir.join("notes.crabby"), "not a notes store").unwrap();
        let opts = live_options(&dir);
        let err = match opts.build_registry() {
            Ok(_) => panic!("corrupt store must refuse"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("refusing to start"), "{err}");
        // The corrupt file is untouched.
        assert_eq!(
            std::fs::read_to_string(dir.join("notes.crabby")).unwrap(),
            "not a notes store"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_clipboard_recovers_from_backup_and_never_clobbers_unreadable() {
        // Missing primary + good backup: the host must
        // recover the history (it used to start empty with
        // saving on, so the first mutation overwrote the
        // backup). Corrupt backup + missing primary: the
        // host starts empty with saving off and a mutation
        // leaves the backup untouched.
        let dir = temp_dir("clipboard-backup");
        let store = dir.join("clipboard-history.txt");
        let mut history = crabby_clipboard::History::new(200);
        history.add(
            "recovered clipboard entry",
            crabby_clipboard::Source::Manual,
            1_700_000_000,
        );
        crabby_clipboard::save_history(&history, &store).unwrap();
        std::fs::remove_file(&store).unwrap();

        let opts = live_options(&dir);
        let mut registry = opts.build_registry().unwrap();
        registry.set_prompt(Box::new(|_| true));
        let entries = call(&mut registry, "clipboard.list", Json::obj(vec![]));
        assert!(
            entries
                .to_string_compact()
                .contains("recovered clipboard entry"),
            "{entries:?}"
        );
        // A mutation now heals the primary from the
        // recovered history instead of replacing it.
        call(
            &mut registry,
            "clipboard.add",
            Json::obj(vec![("text", Json::s("after recovery"))]),
        );
        let healed = std::fs::read_to_string(&store).unwrap();
        assert!(healed.contains("recovered clipboard entry"), "{healed}");
        assert!(healed.contains("after recovery"), "{healed}");
        drop(registry);

        // Corrupt backup only: saving off, mutation must
        // not touch the backup or create a primary.
        std::fs::remove_file(&store).unwrap();
        let backup = crabby_clipboard::backup_path(&store);
        std::fs::write(&backup, "backup junk\n").unwrap();
        let mut registry = opts.build_registry().unwrap();
        registry.set_prompt(Box::new(|_| true));
        call(
            &mut registry,
            "clipboard.add",
            Json::obj(vec![("text", Json::s("session only entry"))]),
        );
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "backup junk\n");
        assert!(!store.exists(), "saving off: no primary created");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_host_defers_to_inbox_and_approves() {
        let dir = temp_dir("shared");
        let opts = live_options(&dir);
        let host = opts.build_host().unwrap();
        let shared = SharedHost::new(host);
        let session = shared.open_session("agent", vec!["*".into()]).unwrap();
        let now = 1_700_000_000;
        // Confirmation-gated mutation via MCP: defers to inbox.
        let msg = Json::parse(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"notes__create_note","arguments":{"title":"Approved in GUI","body":"x"}}}"#,
        )
        .unwrap();
        let resp = shared.handle_mcp_message(&session, &msg, now).unwrap();
        let text = resp.to_string_compact();
        assert!(text.contains("needs_confirmation"), "{text}");
        let pending = shared.pending_requests(now);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].action_id, "notes.create_note");
        let token = pending[0].token.as_str().to_string();
        // GUI approves; agent re-presents the token and it runs.
        shared.approve(&token, now + 1).unwrap();
        assert_eq!(shared.pending_count(now + 1), 0);
        let msg2 = Json::parse(&format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"notes__create_note","arguments":{{"title":"Approved in GUI","body":"x","_confirmation_token":"{token}"}}}}}}"#
        ))
        .unwrap();
        let resp2 = shared.handle_mcp_message(&session, &msg2, now + 2).unwrap();
        let text2 = resp2.to_string_compact();
        assert!(text2.contains("undo_id"), "{text2}");
        assert!(std::fs::read_to_string(dir.join("notes.crabby"))
            .unwrap()
            .contains("Approved in GUI"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn demo_registry() -> crate::bus::Registry {
        let opts = HostOptions {
            actor: "agent".into(),
            grants: vec!["*".into()],
            no_audit_file: true,
            ..Default::default()
        };
        let mut registry = opts.build_registry().unwrap();
        registry.set_prompt(Box::new(|_| true));
        registry
    }

    fn call(registry: &mut crate::bus::Registry, action: &str, args: Json) -> Json {
        registry
            .call(
                "agent",
                action,
                &args,
                CallOptions {
                    confirmed: true,
                    ..Default::default()
                },
                1_700_000_000,
            )
            .unwrap_or_else(|e| panic!("{action}: {e:?}"))
    }

    fn undo(registry: &mut crate::bus::Registry, result: &Json) -> Json {
        let id = result
            .get("undo_id")
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("no undo_id in {result:?}"))
            .to_string();
        call(
            registry,
            "bus.undo",
            Json::obj(vec![("undo_id", Json::s(id))]),
        )
    }

    #[test]
    fn undo_tokens_across_suite_facades() {
        let mut r = demo_registry();
        // Widgets: add -> undo removes; remove -> undo restores.
        let added = call(
            &mut r,
            "widgets.add_widget",
            Json::obj(vec![("kind", Json::s("clock"))]),
        );
        undo(&mut r, &added);
        let listed = call(&mut r, "widgets.list_widgets", Json::obj(vec![]));
        assert!(!listed.to_string_compact().contains("clock"), "{listed:?}");
        // Quick settings: token restores the captured value even
        // after a later change to a different toggle. Use the
        // local-preference toggles (dnd/dark-mode): wifi and
        // bluetooth go through host backends (nmcli/rfkill/
        // bluetoothctl) that a CI runner may not have installed,
        // and this test must not depend on host tools or touch
        // real radios.
        let toggled = call(
            &mut r,
            "quicksettings.set_toggle",
            Json::obj(vec![("id", Json::s("dnd")), ("on", Json::Bool(true))]),
        );
        call(
            &mut r,
            "quicksettings.set_toggle",
            Json::obj(vec![("id", Json::s("dark-mode")), ("on", Json::Bool(true))]),
        );
        undo(&mut r, &toggled);
        let state = call(&mut r, "quicksettings.get_state", Json::obj(vec![]));
        assert_eq!(state.get("dnd").and_then(Json::as_bool), Some(false));
        assert_eq!(
            state.get("dark_mode").and_then(Json::as_bool),
            Some(true),
            "undo must not revert the later dark_mode change"
        );
        // Launcher pin toggle restores previous state.
        let pinned = call(
            &mut r,
            "launcher.set_pinned",
            Json::obj(vec![
                ("app_id", Json::s("suite:files")),
                ("pinned", Json::Bool(false)),
            ]),
        );
        undo(&mut r, &pinned);
        let sections = call(&mut r, "launcher.pinned_recent_frequent", Json::obj(vec![]));
        assert!(
            sections.to_string_compact().contains("suite:files"),
            "{sections:?}"
        );
        // Notes create -> undo trashes.
        let note = call(
            &mut r,
            "notes.create_note",
            Json::obj(vec![
                ("title", Json::s("Undo note")),
                ("body", Json::s("x")),
            ]),
        );
        undo(&mut r, &note);
        let notes = call(&mut r, "notes.list_notes", Json::obj(vec![]));
        assert!(
            !notes.to_string_compact().contains("Undo note"),
            "{notes:?}"
        );
        // Browser bookmark add -> undo removes.
        let bookmark = call(
            &mut r,
            "browser.add_bookmark",
            Json::obj(vec![
                ("url", Json::s("https://example.invalid/undo")),
                ("title", Json::s("Undo bookmark")),
            ]),
        );
        undo(&mut r, &bookmark);
        // Calculator set_memory -> undo restores previous.
        let memory = call(
            &mut r,
            "calculator.set_memory",
            Json::obj(vec![("value", Json::Num(42.0))]),
        );
        undo(&mut r, &memory);
        let value = call(&mut r, "calculator.memory", Json::obj(vec![]));
        assert_eq!(value.get("value"), Some(&Json::Null), "{value:?}");
    }

    #[test]
    fn live_clipboard_bad_header_store_left_untouched_saving_off() {
        // Store v2: a bad header is the only fatal load error.
        // The host must still start (empty session history) and
        // must not overwrite the unreadable file on mutation.
        let dir = temp_dir("clipboard-bad-header");
        let store = dir.join("clipboard-history.txt");
        std::fs::write(&store, "not a crabby store\nentry junk\n").unwrap();
        let opts = live_options(&dir);
        let mut registry = opts.build_registry().unwrap();
        registry.set_prompt(Box::new(|_| true));
        let entries = call(&mut registry, "clipboard.list", Json::obj(vec![]));
        assert!(!entries.to_string_compact().contains("junk"), "{entries:?}");
        call(
            &mut registry,
            "clipboard.add",
            Json::obj(vec![("text", Json::s("session only entry"))]),
        );
        assert_eq!(
            std::fs::read_to_string(&store).unwrap(),
            "not a crabby store\nentry junk\n",
            "unreadable store must be left untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn live_store_fifo_and_broken_symlink_refuse_startup() {
        // A FIFO store path would hang the loader forever on
        // open; a broken symlink looks "missing" to exists()
        // and would be silently treated as a fresh store,
        // then written through on first mutation.
        let dir = temp_dir("fifo-store");
        let fifo = dir.join("notes.crabby");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let opts = live_options(&dir);
        assert!(
            opts.build_registry().is_err(),
            "fifo store must refuse, not hang"
        );
        std::fs::remove_file(&fifo).unwrap();
        std::os::unix::fs::symlink(dir.join("nowhere.crabby"), &fifo).unwrap();
        assert!(
            opts.build_registry().is_err(),
            "broken-symlink store must refuse"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_corrupt_browser_snapshot_refuses_startup() {
        // Snapshot load errors were swallowed into an empty
        // store, which the next save would persist over the
        // real restore data.
        let dir = temp_dir("snapshot-corrupt");
        let profile = dir.join("browser-profile");
        std::fs::create_dir_all(&profile).unwrap();
        // Oversize restore file with no valid backup: load_from errors.
        std::fs::write(profile.join("restore.txt"), "x".repeat(17 * 1024 * 1024)).unwrap();
        let opts = live_options(&dir);
        let err = match opts.build_registry() {
            Ok(_) => panic!("corrupt snapshot store must refuse startup"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("snapshot"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_host_inbox_prunes_expired_entries() {
        // Cycling gated requests past expiry must not grow the
        // GUI inbox without bound when nobody polls it.
        let dir = temp_dir("inbox-prune");
        let opts = live_options(&dir);
        let host = opts.build_host().unwrap();
        let shared = SharedHost::new(host);
        let session = shared.open_session("agent", vec!["*".into()]).unwrap();
        let mut now = 1_700_000_000i64;
        for i in 0..40 {
            let msg = Json::parse(&format!(
                r#"{{"jsonrpc":"2.0","id":{i},"method":"tools/call","params":{{"name":"notes__create_note","arguments":{{"title":"n{i}","body":"x"}}}}}}"#
            )).unwrap();
            let resp = shared.handle_mcp_message(&session, &msg, now).unwrap();
            assert!(
                resp.to_string_compact().contains("needs_confirmation"),
                "{resp:?}"
            );
            now += 1_000; // past the confirmation TTL each round
        }
        // Only the latest (unexpired) entry may remain in the
        // raw inbox, before any GUI poll prunes it.
        assert_eq!(shared.inbox.lock().unwrap().len(), 1);
        assert_eq!(shared.pending_count(now - 1_000 + 1), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
