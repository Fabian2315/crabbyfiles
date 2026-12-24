//! Extension background-host lifecycle model: when an installed
//! extension's background context (MV3 service worker, MV2 event
//! page, MV2 persistent background page) starts, wakes, idles
//! out, crashes, backs off, and restarts.
//!
//! Honest scope: this is the hosting lifecycle/planning layer
//! above the manifest model ([`crate::extensions`]) and beside
//! the installed-extension registry
//! ([`crate::extension_registry`]). It decides and records; it
//! executes no extension script. A future runtime hosts the
//! incarnations this model plans: it calls [`BackgroundHost::wake`]
//! (or a dispatch/install/startup helper), evaluates the
//! background script for the returned generation, reports the
//! listeners that script registered synchronously at top level
//! via [`BackgroundHost::declare_listeners`], then reports the
//! outcome via [`BackgroundHost::complete_start`], which flushes
//! the deliveries queued while the context was starting.
//!
//! Rules modelled on Chrome, labelled where they are subset
//! choices rather than platform guarantees:
//! - Only listeners registered synchronously during top-level
//!   evaluation can wake a stopped context. A listener declared
//!   asynchronously is recorded but named non-waking
//!   ([`SkipReason::AsyncListenerOnly`]) -- the classic MV3
//!   footgun, surfaced instead of silently never firing.
//! - Install/update wakes unconditionally (the new code's
//!   listeners are unknown until it first runs);
//!   `runtime.onStartup` wakes only contexts that declared it
//!   synchronously, except persistent pages, which start with
//!   the browser regardless.
//! - MV3 service workers and MV2 event pages terminate after
//!   30 s without activity; MV3 workers also terminate at a
//!   5-minute maximum lifetime even if active. Activity (event
//!   delivery, API call, message) extends the idle deadline,
//!   never the maximum lifetime. Persistent pages are exempt
//!   from both.
//! - A start that never completes within 30 s, a failed start,
//!   and a crash all count as failures: exponential backoff
//!   (1 s doubling, 60 s cap) before the next start, and
//!   quarantine after 5 failures inside 10 minutes, lifted only
//!   by an update or an explicit reset. These numbers are a
//!   labelled subset policy, not a Chrome guarantee.
//! - Every incarnation carries a generation that only ever
//!   increases for an extension; completions, activity, and
//!   crashes reported for a stale generation are refused by
//!   name, so a slow old context can never mark its replacement
//!   running or dead.
//! - Time is injected monotonic milliseconds. A regressed clock
//!   refuses the operation by name and mutates nothing.
//!
//! Persistence is a bounded length-prefixed state format that
//! re-validates every descriptor, listener, and counter on
//! load and refuses tampered state whole. Running/starting
//! contexts restore stopped (a browser restart kills them);
//! queued deliveries, listener declarations, generations,
//! backoff, and quarantine survive.

use crate::extension_package::is_valid_extension_id;
use crate::extensions::{Background, ExtensionManifest};
use std::collections::BTreeMap;

/// Idle termination for MV3 service workers / MV2 event pages.
pub const IDLE_TIMEOUT_MS: u64 = 30_000;
/// Maximum lifetime of one MV3 service-worker incarnation.
pub const MAX_LIFETIME_MS: u64 = 5 * 60_000;
/// A start not completed within this window counts as failed.
pub const START_TIMEOUT_MS: u64 = 30_000;
/// First crash/start-failure backoff; doubles per failure.
pub const BACKOFF_BASE_MS: u64 = 1_000;
/// Backoff ceiling.
pub const BACKOFF_CAP_MS: u64 = 60_000;
/// Failures inside [`FAILURE_WINDOW_MS`] that quarantine.
pub const QUARANTINE_FAILURES: usize = 5;
/// Sliding window for quarantine accounting.
pub const FAILURE_WINDOW_MS: u64 = 10 * 60_000;
/// Installed extensions tracked at once (subset cap).
pub const MAX_BACKGROUND_EXTENSIONS: usize = 512;
/// Listeners declared per extension (subset cap).
pub const MAX_LISTENERS_PER_EXTENSION: usize = 256;
/// Deliveries queued per extension while starting (subset cap).
pub const MAX_QUEUED_DELIVERIES: usize = 128;
/// Persisted state size cap.
pub const MAX_BACKGROUND_STATE_BYTES: usize = 1024 * 1024;

/// What kind of background context an extension declares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackgroundKind {
    /// MV3 `background.service_worker`.
    ServiceWorker { path: String, module: bool },
    /// MV2 non-persistent scripts/page: wakes on events, idles out.
    EventPage { paths: Vec<String> },
    /// MV2 persistent scripts/page: runs while enabled.
    PersistentPage { paths: Vec<String> },
}

impl BackgroundKind {
    fn from_background(background: &Background) -> BackgroundKind {
        match background {
            Background::ServiceWorker { path, module } => BackgroundKind::ServiceWorker {
                path: path.clone(),
                module: *module,
            },
            Background::Scripts { paths, persistent } => {
                if *persistent {
                    BackgroundKind::PersistentPage {
                        paths: paths.clone(),
                    }
                } else {
                    BackgroundKind::EventPage {
                        paths: paths.clone(),
                    }
                }
            }
            Background::Page { path, persistent } => {
                if *persistent {
                    BackgroundKind::PersistentPage {
                        paths: vec![path.clone()],
                    }
                } else {
                    BackgroundKind::EventPage {
                        paths: vec![path.clone()],
                    }
                }
            }
        }
    }

    pub fn is_persistent(&self) -> bool {
        matches!(self, BackgroundKind::PersistentPage { .. })
    }

    pub fn is_service_worker(&self) -> bool {
        matches!(self, BackgroundKind::ServiceWorker { .. })
    }
}

/// Why a background context is being asked to run. Each reason
/// names the listener event it delivers, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WakeReason {
    /// First install: delivers `runtime.onInstalled`.
    Install,
    /// Updated to a new version: delivers `runtime.onInstalled`.
    Update,
    /// Browser start: delivers `runtime.onStartup`.
    BrowserStartup,
    /// A catalogued `chrome.*` event, e.g. `tabs.onUpdated`.
    Event(String),
    /// `runtime.onMessage` from own content script / page.
    RuntimeMessage,
    /// `runtime.onMessageExternal` from another extension/site.
    ExternalMessage,
    /// `alarms.onAlarm` for the named alarm.
    Alarm(String),
    /// Toolbar action click (`action.onClicked` and MV2 kin).
    ActionClick,
    /// An API call routed to the background context; activity
    /// only, delivers no event, and wakes only a running or
    /// persistent context (an API call cannot conjure a worker
    /// that declared no listener for it).
    ApiCall(String),
}

impl WakeReason {
    /// Listener event this reason delivers, if any.
    pub fn event_name(&self) -> Option<&str> {
        match self {
            WakeReason::Install | WakeReason::Update => Some("runtime.onInstalled"),
            WakeReason::BrowserStartup => Some("runtime.onStartup"),
            WakeReason::Event(name) => Some(name),
            WakeReason::RuntimeMessage => Some("runtime.onMessage"),
            WakeReason::ExternalMessage => Some("runtime.onMessageExternal"),
            WakeReason::Alarm(_) => Some("alarms.onAlarm"),
            WakeReason::ActionClick => Some("action.onClicked"),
            WakeReason::ApiCall(_) => None,
        }
    }

    /// Install/update bypass the listener check: the new code's
    /// top-level registrations are unknown until it first runs.
    fn bypasses_listener_check(&self) -> bool {
        matches!(self, WakeReason::Install | WakeReason::Update)
    }
}

/// One listener a background script registered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackgroundListener {
    pub event: String,
    /// Registered synchronously during top-level evaluation.
    /// Only synchronous listeners can wake a stopped context.
    pub synchronous: bool,
}

/// Lifecycle state of one extension's background context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostState {
    Stopped,
    Starting {
        generation: u64,
        since_ms: u64,
        reason: WakeReason,
    },
    Running {
        generation: u64,
        since_ms: u64,
        last_activity_ms: u64,
    },
}

/// Why a context stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    IdleTimeout,
    MaxLifetime,
    StartTimeout,
    StartFailed,
    Crashed,
    Disabled,
    Uninstalled,
    Updated,
    BrowserShutdown,
    Explicit,
}

/// Why a wake/dispatch did not start or deliver to a context.
/// Every non-wake is named; nothing is silently dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkipReason {
    UnknownExtension,
    Disabled,
    NoBackground,
    /// No listener declared for the event at all.
    NoListener,
    /// Declared, but only asynchronously: cannot wake.
    AsyncListenerOnly,
    /// The event needs a permission the extension was not granted.
    MissingPermission(String),
    /// Event name is not in the known catalog.
    UnknownEvent,
    /// Crash-loop quarantine; lifted by update or reset.
    Quarantined,
    /// Crash backoff still running until this time.
    Backoff {
        until_ms: u64,
    },
    /// Delivery queue full while starting.
    QueueFull,
    /// Injected clock moved backwards; nothing mutated.
    ClockRegression,
}

/// Outcome of asking one context to wake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WakeOutcome {
    /// Caller must now evaluate the background script for this
    /// generation and report via `complete_start`.
    Started {
        generation: u64,
    },
    /// Already running; the delivery (if any) is handed back in
    /// the accompanying delivery list of dispatch helpers, or
    /// is immediate for a direct `wake`.
    AlreadyRunning {
        generation: u64,
    },
    /// Starting already; delivery queued behind the start.
    Queued {
        generation: u64,
    },
    Skipped(SkipReason),
}

/// One event delivery for a running (or just-started) context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackgroundDelivery {
    pub extension_id: String,
    pub generation: u64,
    pub reason: WakeReason,
    /// False when the context turned out to have no synchronous
    /// listener for the event (install/update wake of code that
    /// never registered one): the runtime drops it, by name.
    pub listener_present: bool,
}

/// A context stopped by `tick` or a lifecycle transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopNotice {
    pub extension_id: String,
    pub generation: u64,
    pub reason: StopReason,
}

/// Read-only snapshot of one tracked extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackgroundSnapshot {
    pub extension_id: String,
    pub manifest_version: u8,
    pub kind: Option<BackgroundKind>,
    pub enabled: bool,
    pub state: HostState,
    pub generation: u64,
    pub listeners: Vec<BackgroundListener>,
    pub queued_deliveries: usize,
    pub failures_in_window: usize,
    pub backoff_until_ms: u64,
    pub quarantined: bool,
}

/// Permission an event requires, if the event is catalogued:
/// `None` = unknown event, `Some(None)` = no permission needed,
/// `Some(Some(p))` = needs permission `p` granted.
pub fn event_permission(event: &str) -> Option<Option<&'static str>> {
    Some(match event {
        "runtime.onInstalled"
        | "runtime.onStartup"
        | "runtime.onMessage"
        | "runtime.onMessageExternal"
        | "runtime.onConnect"
        | "runtime.onConnectExternal"
        | "runtime.onUpdateAvailable"
        | "runtime.onSuspend"
        | "action.onClicked"
        | "browserAction.onClicked"
        | "pageAction.onClicked"
        | "commands.onCommand"
        | "omnibox.onInputEntered"
        | "omnibox.onInputChanged"
        | "permissions.onAdded"
        | "permissions.onRemoved"
        | "sidePanel.onOpened"
        | "sidePanel.onClosed" => None,
        "alarms.onAlarm" => Some("alarms"),
        "tabs.onCreated" | "tabs.onUpdated" | "tabs.onRemoved" | "tabs.onActivated"
        | "tabs.onMoved" | "tabs.onAttached" | "tabs.onDetached" | "tabs.onReplaced" => {
            Some("tabs")
        }
        "windows.onCreated" | "windows.onRemoved" | "windows.onFocusChanged" => Some("tabs"),
        "tabGroups.onCreated"
        | "tabGroups.onUpdated"
        | "tabGroups.onRemoved"
        | "tabGroups.onMoved" => Some("tabGroups"),
        "webNavigation.onBeforeNavigate"
        | "webNavigation.onCommitted"
        | "webNavigation.onCompleted"
        | "webNavigation.onDOMContentLoaded"
        | "webNavigation.onErrorOccurred"
        | "webNavigation.onHistoryStateUpdated"
        | "webNavigation.onReferenceFragmentUpdated"
        | "webNavigation.onTabReplaced"
        | "webNavigation.onCreatedNavigationTarget" => Some("webNavigation"),
        "webRequest.onBeforeRequest"
        | "webRequest.onBeforeSendHeaders"
        | "webRequest.onSendHeaders"
        | "webRequest.onHeadersReceived"
        | "webRequest.onAuthRequired"
        | "webRequest.onResponseStarted"
        | "webRequest.onBeforeRedirect"
        | "webRequest.onCompleted"
        | "webRequest.onErrorOccurred" => Some("webRequest"),
        "declarativeNetRequest.onRuleMatchedDebug" => Some("declarativeNetRequestFeedback"),
        "storage.onChanged" => Some("storage"),
        "cookies.onChanged" => Some("cookies"),
        "downloads.onCreated"
        | "downloads.onChanged"
        | "downloads.onErased"
        | "downloads.onDeterminingFilename" => Some("downloads"),
        "notifications.onClicked" | "notifications.onClosed" | "notifications.onButtonClicked" => {
            Some("notifications")
        }
        "contextMenus.onClicked" => Some("contextMenus"),
        "idle.onStateChanged" => Some("idle"),
        "management.onInstalled"
        | "management.onUninstalled"
        | "management.onEnabled"
        | "management.onDisabled" => Some("management"),
        "bookmarks.onCreated"
        | "bookmarks.onChanged"
        | "bookmarks.onRemoved"
        | "bookmarks.onMoved"
        | "bookmarks.onChildrenReordered"
        | "bookmarks.onImportBegan"
        | "bookmarks.onImportEnded" => Some("bookmarks"),
        "history.onVisited" | "history.onVisitRemoved" => Some("history"),
        "sessions.onChanged" => Some("sessions"),
        "scripting.onRegisteredContentScripts" => Some("scripting"),
        "power.onChanged" => Some("power"),
        "system.display.onDisplayChanged" => Some("system.display"),
        _ => return None,
    })
}

#[derive(Clone, Debug)]
struct Tracked {
    manifest_version: u8,
    kind: Option<BackgroundKind>,
    enabled: bool,
    granted: Vec<String>,
    state: HostState,
    generation: u64,
    listeners: Vec<BackgroundListener>,
    queue: Vec<WakeReason>,
    failures: Vec<u64>,
    backoff_until_ms: u64,
    quarantined: bool,
}

impl Tracked {
    fn has_sync_listener(&self, event: &str) -> bool {
        self.listeners
            .iter()
            .any(|l| l.event == event && l.synchronous)
    }
    fn has_any_listener(&self, event: &str) -> bool {
        self.listeners.iter().any(|l| l.event == event)
    }
    /// MV2 action-click aliases: a listener declared under the
    /// MV2 name satisfies an `action.onClicked` wake and back.
    fn listener_event_for(&self, event: &str) -> Option<String> {
        if self.has_sync_listener(event) {
            return Some(event.to_string());
        }
        if event == "action.onClicked" {
            for alias in ["browserAction.onClicked", "pageAction.onClicked"] {
                if self.has_sync_listener(alias) {
                    return Some(alias.to_string());
                }
            }
        }
        None
    }
}

/// The background-host lifecycle model over all installed
/// extensions. Deterministic: extension-ID order everywhere.
#[derive(Clone, Debug, Default)]
pub struct BackgroundHost {
    tracked: BTreeMap<String, Tracked>,
    last_now_ms: u64,
}

impl BackgroundHost {
    pub fn new() -> BackgroundHost {
        BackgroundHost::default()
    }

    fn check_clock(&mut self, now_ms: u64) -> Result<(), SkipReason> {
        if now_ms < self.last_now_ms {
            return Err(SkipReason::ClockRegression);
        }
        self.last_now_ms = now_ms;
        Ok(())
    }

    /// Track an installed extension. `granted` is the permission
    /// set actually granted (required + granted optional), used
    /// to gate event wakes. Refuses invalid IDs, duplicates,
    /// MV/background mismatches, and cap overflow by name.
    pub fn register(
        &mut self,
        extension_id: &str,
        manifest: &ExtensionManifest,
        granted: &[String],
        enabled: bool,
    ) -> Result<(), String> {
        if !is_valid_extension_id(extension_id) {
            return Err(format!("invalid extension id {extension_id:?}"));
        }
        if self.tracked.contains_key(extension_id) {
            return Err(format!("extension {extension_id} already tracked"));
        }
        if self.tracked.len() >= MAX_BACKGROUND_EXTENSIONS {
            return Err("background host extension cap reached".to_string());
        }
        let kind = manifest
            .background
            .as_ref()
            .map(BackgroundKind::from_background);
        validate_kind(manifest.manifest_version, &kind)?;
        let mut granted: Vec<String> = granted.to_vec();
        granted.sort();
        granted.dedup();
        if granted.len() > 512 || granted.iter().any(|g| g.len() > 128) {
            return Err("granted permission list over cap".to_string());
        }
        self.tracked.insert(
            extension_id.to_string(),
            Tracked {
                manifest_version: manifest.manifest_version,
                kind,
                enabled,
                granted,
                state: HostState::Stopped,
                generation: 0,
                listeners: Vec::new(),
                queue: Vec::new(),
                failures: Vec::new(),
                backoff_until_ms: 0,
                quarantined: false,
            },
        );
        Ok(())
    }

    /// Replace the tracked descriptor on update: the old
    /// incarnation stops, listeners/backoff/quarantine clear
    /// (new code, new registrations), generation keeps rising,
    /// then an update wake is attempted. Returns the wake
    /// outcome; an extension that dropped its background gets
    /// `Skipped(NoBackground)`.
    pub fn update(
        &mut self,
        extension_id: &str,
        manifest: &ExtensionManifest,
        granted: &[String],
        now_ms: u64,
    ) -> Result<WakeOutcome, String> {
        if self.check_clock(now_ms).is_err() {
            return Ok(WakeOutcome::Skipped(SkipReason::ClockRegression));
        }
        let kind = manifest
            .background
            .as_ref()
            .map(BackgroundKind::from_background);
        validate_kind(manifest.manifest_version, &kind)?;
        let Some(tracked) = self.tracked.get_mut(extension_id) else {
            return Ok(WakeOutcome::Skipped(SkipReason::UnknownExtension));
        };
        tracked.manifest_version = manifest.manifest_version;
        tracked.kind = kind;
        let mut granted: Vec<String> = granted.to_vec();
        granted.sort();
        granted.dedup();
        tracked.granted = granted;
        tracked.state = HostState::Stopped;
        tracked.listeners.clear();
        tracked.queue.clear();
        tracked.failures.clear();
        tracked.backoff_until_ms = 0;
        tracked.quarantined = false;
        Ok(self.wake_inner(extension_id, WakeReason::Update, now_ms))
    }

    /// Remove an extension entirely. Returns whether it was tracked.
    pub fn uninstall(&mut self, extension_id: &str) -> bool {
        self.tracked.remove(extension_id).is_some()
    }

    /// Enable/disable. Disabling stops the context and drops its
    /// queue. Enabling starts a persistent page immediately and
    /// leaves event/service-worker contexts stopped until woken.
    pub fn set_enabled(&mut self, extension_id: &str, enabled: bool, now_ms: u64) -> WakeOutcome {
        if self.check_clock(now_ms).is_err() {
            return WakeOutcome::Skipped(SkipReason::ClockRegression);
        }
        let Some(tracked) = self.tracked.get_mut(extension_id) else {
            return WakeOutcome::Skipped(SkipReason::UnknownExtension);
        };
        tracked.enabled = enabled;
        if !enabled {
            tracked.state = HostState::Stopped;
            tracked.queue.clear();
            return WakeOutcome::Skipped(SkipReason::Disabled);
        }
        if tracked.kind.as_ref().is_some_and(|k| k.is_persistent()) {
            return self.wake_inner(extension_id, WakeReason::BrowserStartup, now_ms);
        }
        WakeOutcome::Skipped(SkipReason::NoListener)
    }

    /// First-install wake for one extension.
    pub fn install(&mut self, extension_id: &str, now_ms: u64) -> WakeOutcome {
        self.wake(extension_id, WakeReason::Install, now_ms)
    }

    /// Browser startup: persistent pages start, synchronous
    /// `runtime.onStartup` listeners wake, everything else is
    /// reported skipped by name, in extension-ID order.
    pub fn browser_startup(&mut self, now_ms: u64) -> Vec<(String, WakeOutcome)> {
        if self.check_clock(now_ms).is_err() {
            return self
                .tracked
                .keys()
                .map(|id| {
                    (
                        id.clone(),
                        WakeOutcome::Skipped(SkipReason::ClockRegression),
                    )
                })
                .collect();
        }
        let ids: Vec<String> = self.tracked.keys().cloned().collect();
        ids.into_iter()
            .map(|id| {
                let outcome = self.wake_inner(&id, WakeReason::BrowserStartup, now_ms);
                (id, outcome)
            })
            .collect()
    }

    /// Browser shutdown: every context stops, queues drop.
    /// Listener declarations, generations, backoff, and
    /// quarantine survive for the next startup.
    pub fn browser_shutdown(&mut self, now_ms: u64) -> Vec<StopNotice> {
        if self.check_clock(now_ms).is_err() {
            return Vec::new();
        }
        let mut notices = Vec::new();
        for (id, tracked) in &mut self.tracked {
            let generation = match &tracked.state {
                HostState::Starting { generation, .. } | HostState::Running { generation, .. } => {
                    Some(*generation)
                }
                HostState::Stopped => None,
            };
            if let Some(generation) = generation {
                notices.push(StopNotice {
                    extension_id: id.clone(),
                    generation,
                    reason: StopReason::BrowserShutdown,
                });
            }
            tracked.state = HostState::Stopped;
            tracked.queue.clear();
        }
        notices
    }

    /// Ask one context to wake for `reason`.
    pub fn wake(&mut self, extension_id: &str, reason: WakeReason, now_ms: u64) -> WakeOutcome {
        if self.check_clock(now_ms).is_err() {
            return WakeOutcome::Skipped(SkipReason::ClockRegression);
        }
        self.wake_inner(extension_id, reason, now_ms)
    }

    fn wake_inner(&mut self, extension_id: &str, reason: WakeReason, now_ms: u64) -> WakeOutcome {
        let Some(tracked) = self.tracked.get_mut(extension_id) else {
            return WakeOutcome::Skipped(SkipReason::UnknownExtension);
        };
        if !tracked.enabled {
            return WakeOutcome::Skipped(SkipReason::Disabled);
        }
        let Some(kind) = tracked.kind.clone() else {
            return WakeOutcome::Skipped(SkipReason::NoBackground);
        };
        // Event catalog + permission gate applies to every
        // event-bearing reason except install/update/startup,
        // whose events need no permission by catalog.
        if let Some(event) = reason.event_name() {
            match event_permission(event) {
                None => return WakeOutcome::Skipped(SkipReason::UnknownEvent),
                Some(Some(permission)) => {
                    if !tracked.granted.iter().any(|g| g == permission) {
                        return WakeOutcome::Skipped(SkipReason::MissingPermission(
                            permission.to_string(),
                        ));
                    }
                }
                Some(None) => {}
            }
        }
        match &tracked.state {
            HostState::Running { generation, .. } => {
                let generation = *generation;
                if let HostState::Running {
                    last_activity_ms, ..
                } = &mut tracked.state
                {
                    *last_activity_ms = now_ms;
                }
                return WakeOutcome::AlreadyRunning { generation };
            }
            HostState::Starting { generation, .. } => {
                let generation = *generation;
                if reason.event_name().is_some() {
                    if tracked.queue.len() >= MAX_QUEUED_DELIVERIES {
                        return WakeOutcome::Skipped(SkipReason::QueueFull);
                    }
                    tracked.queue.push(reason);
                }
                return WakeOutcome::Queued { generation };
            }
            HostState::Stopped => {}
        }
        if tracked.quarantined {
            return WakeOutcome::Skipped(SkipReason::Quarantined);
        }
        if now_ms < tracked.backoff_until_ms {
            return WakeOutcome::Skipped(SkipReason::Backoff {
                until_ms: tracked.backoff_until_ms,
            });
        }
        // Listener gate for a stopped context.
        let persistent = kind.is_persistent();
        if !reason.bypasses_listener_check() && !persistent {
            match reason.event_name() {
                None => {
                    // ApiCall cannot conjure a stopped worker.
                    return WakeOutcome::Skipped(SkipReason::NoListener);
                }
                Some(event) => {
                    if tracked.listener_event_for(event).is_none() {
                        return WakeOutcome::Skipped(if tracked.has_any_listener(event) {
                            SkipReason::AsyncListenerOnly
                        } else {
                            SkipReason::NoListener
                        });
                    }
                }
            }
        }
        tracked.generation += 1;
        let generation = tracked.generation;
        tracked.state = HostState::Starting {
            generation,
            since_ms: now_ms,
            reason: reason.clone(),
        };
        if reason.event_name().is_some() {
            tracked.queue.push(reason);
        }
        WakeOutcome::Started { generation }
    }

    /// Dispatch a catalogued event to every tracked extension,
    /// in extension-ID order, naming every skip.
    pub fn dispatch_event(&mut self, event: &str, now_ms: u64) -> Vec<(String, WakeOutcome)> {
        if self.check_clock(now_ms).is_err() {
            return self
                .tracked
                .keys()
                .map(|id| {
                    (
                        id.clone(),
                        WakeOutcome::Skipped(SkipReason::ClockRegression),
                    )
                })
                .collect();
        }
        let ids: Vec<String> = self.tracked.keys().cloned().collect();
        ids.into_iter()
            .map(|id| {
                let outcome = self.wake_inner(&id, WakeReason::Event(event.to_string()), now_ms);
                (id, outcome)
            })
            .collect()
    }

    /// Record the listeners one incarnation registered. Only the
    /// current starting/running generation may declare; a stale
    /// generation is refused by name. The batch is validated
    /// whole (catalog, caps, duplicates) before anything
    /// replaces the previous declaration. Returns warnings for
    /// listeners that can never wake (async, or permission not
    /// granted) so the runtime can surface them.
    pub fn declare_listeners(
        &mut self,
        extension_id: &str,
        generation: u64,
        listeners: &[BackgroundListener],
    ) -> Result<Vec<String>, String> {
        if listeners.len() > MAX_LISTENERS_PER_EXTENSION {
            return Err("listener cap exceeded".to_string());
        }
        let mut seen: Vec<&str> = Vec::new();
        for listener in listeners {
            if event_permission(&listener.event).is_none() {
                return Err(format!("unknown event {:?}", listener.event));
            }
            if seen.contains(&listener.event.as_str()) {
                return Err(format!("duplicate listener {:?}", listener.event));
            }
            seen.push(&listener.event);
        }
        let Some(tracked) = self.tracked.get_mut(extension_id) else {
            return Err(format!("unknown extension {extension_id}"));
        };
        let current = match &tracked.state {
            HostState::Starting { generation: g, .. }
            | HostState::Running { generation: g, .. } => Some(*g),
            HostState::Stopped => None,
        };
        if current != Some(generation) {
            return Err(format!(
                "stale generation {generation} for {extension_id} (current {current:?})"
            ));
        }
        let mut warnings = Vec::new();
        for listener in listeners {
            if !listener.synchronous {
                warnings.push(format!(
                    "{} registered asynchronously; it cannot wake the background context",
                    listener.event
                ));
            }
            if let Some(Some(permission)) = event_permission(&listener.event) {
                if !tracked.granted.iter().any(|g| g == permission) {
                    warnings.push(format!(
                        "{} needs permission {permission:?}, which is not granted",
                        listener.event
                    ));
                }
            }
        }
        tracked.listeners = listeners.to_vec();
        Ok(warnings)
    }

    /// Report a start outcome. On success the context runs and
    /// queued deliveries flush in order, each marked whether a
    /// synchronous listener actually exists for it. On failure
    /// the queue drops and backoff/quarantine accounting runs.
    /// Stale generations are refused by name.
    pub fn complete_start(
        &mut self,
        extension_id: &str,
        generation: u64,
        success: bool,
        now_ms: u64,
    ) -> Result<Vec<BackgroundDelivery>, String> {
        if self.check_clock(now_ms).is_err() {
            return Err("clock regression".to_string());
        }
        let Some(tracked) = self.tracked.get_mut(extension_id) else {
            return Err(format!("unknown extension {extension_id}"));
        };
        match &tracked.state {
            HostState::Starting { generation: g, .. } if *g == generation => {}
            other => {
                return Err(format!(
                    "no start in flight for {extension_id} generation {generation} (state {other:?})"
                ));
            }
        }
        if !success {
            tracked.state = HostState::Stopped;
            tracked.queue.clear();
            record_failure(tracked, now_ms);
            return Ok(Vec::new());
        }
        tracked.state = HostState::Running {
            generation,
            since_ms: now_ms,
            last_activity_ms: now_ms,
        };
        let queued = std::mem::take(&mut tracked.queue);
        Ok(queued
            .into_iter()
            .map(|reason| {
                let listener_present = match reason.event_name() {
                    Some(event) => tracked.listener_event_for(event).is_some(),
                    None => false,
                };
                BackgroundDelivery {
                    extension_id: extension_id.to_string(),
                    generation,
                    reason,
                    listener_present,
                }
            })
            .collect())
    }

    /// Activity from a running context (API call, message,
    /// fetch): extends the idle deadline, never max lifetime.
    pub fn activity(
        &mut self,
        extension_id: &str,
        generation: u64,
        now_ms: u64,
    ) -> Result<(), String> {
        if self.check_clock(now_ms).is_err() {
            return Err("clock regression".to_string());
        }
        let Some(tracked) = self.tracked.get_mut(extension_id) else {
            return Err(format!("unknown extension {extension_id}"));
        };
        match &mut tracked.state {
            HostState::Running {
                generation: g,
                last_activity_ms,
                ..
            } if *g == generation => {
                *last_activity_ms = now_ms;
                Ok(())
            }
            other => Err(format!(
                "activity from non-running {extension_id} generation {generation} (state {other:?})"
            )),
        }
    }

    /// A running/starting context crashed: stop it, drop its
    /// queue, and run backoff/quarantine accounting.
    pub fn crash(
        &mut self,
        extension_id: &str,
        generation: u64,
        now_ms: u64,
    ) -> Result<StopNotice, String> {
        if self.check_clock(now_ms).is_err() {
            return Err("clock regression".to_string());
        }
        let Some(tracked) = self.tracked.get_mut(extension_id) else {
            return Err(format!("unknown extension {extension_id}"));
        };
        let current = match &tracked.state {
            HostState::Starting { generation: g, .. }
            | HostState::Running { generation: g, .. } => Some(*g),
            HostState::Stopped => None,
        };
        if current != Some(generation) {
            return Err(format!(
                "crash from stale generation {generation} for {extension_id} (current {current:?})"
            ));
        }
        tracked.state = HostState::Stopped;
        tracked.queue.clear();
        record_failure(tracked, now_ms);
        Ok(StopNotice {
            extension_id: extension_id.to_string(),
            generation,
            reason: StopReason::Crashed,
        })
    }

    /// Explicit stop (developer tools / management UI). No
    /// failure accounting; a persistent page restarts on the
    /// next enable/startup, not by itself.
    pub fn stop(&mut self, extension_id: &str, now_ms: u64) -> Option<StopNotice> {
        if self.check_clock(now_ms).is_err() {
            return None;
        }
        let tracked = self.tracked.get_mut(extension_id)?;
        let generation = match &tracked.state {
            HostState::Starting { generation, .. } | HostState::Running { generation, .. } => {
                Some(*generation)
            }
            HostState::Stopped => None,
        }?;
        tracked.state = HostState::Stopped;
        tracked.queue.clear();
        Some(StopNotice {
            extension_id: extension_id.to_string(),
            generation,
            reason: StopReason::Explicit,
        })
    }

    /// Lift quarantine/backoff/failure history by hand.
    pub fn reset_failures(&mut self, extension_id: &str) -> bool {
        match self.tracked.get_mut(extension_id) {
            Some(tracked) => {
                tracked.failures.clear();
                tracked.backoff_until_ms = 0;
                tracked.quarantined = false;
                true
            }
            None => false,
        }
    }

    /// Advance time: stop idle/max-lifetime/start-timeout
    /// contexts, in extension-ID order. Persistent pages never
    /// stop here. A regressed clock stops nothing.
    pub fn tick(&mut self, now_ms: u64) -> Vec<StopNotice> {
        if self.check_clock(now_ms).is_err() {
            return Vec::new();
        }
        let mut notices = Vec::new();
        for (id, tracked) in &mut self.tracked {
            let persistent = tracked.kind.as_ref().is_some_and(|k| k.is_persistent());
            if persistent {
                continue;
            }
            let service_worker = tracked.kind.as_ref().is_some_and(|k| k.is_service_worker());
            let stop = match &tracked.state {
                HostState::Starting {
                    generation,
                    since_ms,
                    ..
                } if now_ms.saturating_sub(*since_ms) >= START_TIMEOUT_MS => {
                    Some((*generation, StopReason::StartTimeout))
                }
                HostState::Running {
                    generation,
                    since_ms,
                    last_activity_ms,
                } => {
                    if service_worker && now_ms.saturating_sub(*since_ms) >= MAX_LIFETIME_MS {
                        Some((*generation, StopReason::MaxLifetime))
                    } else if now_ms.saturating_sub(*last_activity_ms) >= IDLE_TIMEOUT_MS {
                        Some((*generation, StopReason::IdleTimeout))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some((generation, reason)) = stop {
                tracked.state = HostState::Stopped;
                tracked.queue.clear();
                if reason == StopReason::StartTimeout {
                    record_failure(tracked, now_ms);
                }
                notices.push(StopNotice {
                    extension_id: id.clone(),
                    generation,
                    reason,
                });
            }
        }
        notices
    }

    /// Earliest time `tick` could stop something, for a shell
    /// timer; `None` when nothing is starting/running non-persistently.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        let mut best: Option<u64> = None;
        for tracked in self.tracked.values() {
            if tracked.kind.as_ref().is_some_and(|k| k.is_persistent()) {
                continue;
            }
            let deadline = match &tracked.state {
                HostState::Starting { since_ms, .. } => since_ms + START_TIMEOUT_MS,
                HostState::Running {
                    since_ms,
                    last_activity_ms,
                    ..
                } => {
                    let idle = last_activity_ms + IDLE_TIMEOUT_MS;
                    if tracked.kind.as_ref().is_some_and(|k| k.is_service_worker()) {
                        idle.min(since_ms + MAX_LIFETIME_MS)
                    } else {
                        idle
                    }
                }
                HostState::Stopped => continue,
            };
            best = Some(best.map_or(deadline, |b: u64| b.min(deadline)));
        }
        best
    }

    pub fn snapshot(&self, extension_id: &str) -> Option<BackgroundSnapshot> {
        let tracked = self.tracked.get(extension_id)?;
        Some(BackgroundSnapshot {
            extension_id: extension_id.to_string(),
            manifest_version: tracked.manifest_version,
            kind: tracked.kind.clone(),
            enabled: tracked.enabled,
            state: tracked.state.clone(),
            generation: tracked.generation,
            listeners: tracked.listeners.clone(),
            queued_deliveries: tracked.queue.len(),
            failures_in_window: tracked
                .failures
                .iter()
                .filter(|t| self.last_now_ms.saturating_sub(**t) < FAILURE_WINDOW_MS)
                .count(),
            backoff_until_ms: tracked.backoff_until_ms,
            quarantined: tracked.quarantined,
        })
    }

    pub fn snapshots(&self) -> Vec<BackgroundSnapshot> {
        self.tracked
            .keys()
            .filter_map(|id| self.snapshot(id))
            .collect()
    }

    // ------------------------------------------------ persistence

    /// Bounded length-prefixed state. Running/starting contexts
    /// serialize as stopped with their queue retained, matching
    /// browser-restart semantics.
    pub fn encode_state(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"CBEB1");
        put_u64(&mut out, self.last_now_ms);
        put_u32(&mut out, self.tracked.len() as u32);
        for (id, tracked) in &self.tracked {
            put_str(&mut out, id);
            out.push(tracked.manifest_version);
            match &tracked.kind {
                None => out.push(0),
                Some(BackgroundKind::ServiceWorker { path, module }) => {
                    out.push(1);
                    put_str(&mut out, path);
                    out.push(u8::from(*module));
                }
                Some(BackgroundKind::EventPage { paths }) => {
                    out.push(2);
                    put_strs(&mut out, paths);
                }
                Some(BackgroundKind::PersistentPage { paths }) => {
                    out.push(3);
                    put_strs(&mut out, paths);
                }
            }
            out.push(u8::from(tracked.enabled));
            put_strs(&mut out, &tracked.granted);
            put_u64(&mut out, tracked.generation);
            put_u32(&mut out, tracked.listeners.len() as u32);
            for listener in &tracked.listeners {
                put_str(&mut out, &listener.event);
                out.push(u8::from(listener.synchronous));
            }
            put_u32(&mut out, tracked.queue.len() as u32);
            for reason in &tracked.queue {
                put_reason(&mut out, reason);
            }
            put_u32(&mut out, tracked.failures.len() as u32);
            for failure in &tracked.failures {
                put_u64(&mut out, *failure);
            }
            put_u64(&mut out, tracked.backoff_until_ms);
            out.push(u8::from(tracked.quarantined));
        }
        out
    }

    /// Load state, re-validating everything; tampered or
    /// truncated state refuses whole, never partially.
    pub fn decode_state(bytes: &[u8]) -> Result<BackgroundHost, String> {
        if bytes.len() > MAX_BACKGROUND_STATE_BYTES {
            return Err("background state over size cap".to_string());
        }
        let mut reader = Reader { bytes, pos: 0 };
        if reader.take(5)? != b"CBEB1" {
            return Err("background state bad magic".to_string());
        }
        let last_now_ms = reader.u64()?;
        let count = reader.u32()? as usize;
        if count > MAX_BACKGROUND_EXTENSIONS {
            return Err("background state extension cap".to_string());
        }
        let mut host = BackgroundHost {
            tracked: BTreeMap::new(),
            last_now_ms,
        };
        for _ in 0..count {
            let id = reader.string(64)?;
            if !is_valid_extension_id(&id) {
                return Err(format!("background state invalid id {id:?}"));
            }
            if host.tracked.contains_key(&id) {
                return Err(format!("background state duplicate id {id}"));
            }
            let manifest_version = reader.byte()?;
            let kind = match reader.byte()? {
                0 => None,
                1 => Some(BackgroundKind::ServiceWorker {
                    path: reader.string(1024)?,
                    module: reader.bool()?,
                }),
                2 => Some(BackgroundKind::EventPage {
                    paths: reader.strings(256, 1024)?,
                }),
                3 => Some(BackgroundKind::PersistentPage {
                    paths: reader.strings(256, 1024)?,
                }),
                other => return Err(format!("background state bad kind tag {other}")),
            };
            validate_kind(manifest_version, &kind).map_err(|e| format!("background state {e}"))?;
            if let Some(kind) = &kind {
                let paths: Vec<&String> = match kind {
                    BackgroundKind::ServiceWorker { path, .. } => vec![path],
                    BackgroundKind::EventPage { paths }
                    | BackgroundKind::PersistentPage { paths } => paths.iter().collect(),
                };
                if paths.is_empty()
                    || paths.iter().any(|p| {
                        p.is_empty()
                            || p.starts_with('/')
                            || p.split('/').any(|seg| seg == ".." || seg.is_empty())
                    })
                {
                    return Err("background state bad background path".to_string());
                }
            }
            let enabled = reader.bool()?;
            let granted = reader.strings(512, 128)?;
            let generation = reader.u64()?;
            let listener_count = reader.u32()? as usize;
            if listener_count > MAX_LISTENERS_PER_EXTENSION {
                return Err("background state listener cap".to_string());
            }
            let mut listeners = Vec::new();
            for _ in 0..listener_count {
                let event = reader.string(128)?;
                if event_permission(&event).is_none() {
                    return Err(format!("background state unknown event {event:?}"));
                }
                if listeners
                    .iter()
                    .any(|l: &BackgroundListener| l.event == event)
                {
                    return Err(format!("background state duplicate listener {event:?}"));
                }
                listeners.push(BackgroundListener {
                    event,
                    synchronous: reader.bool()?,
                });
            }
            let queue_count = reader.u32()? as usize;
            if queue_count > MAX_QUEUED_DELIVERIES {
                return Err("background state queue cap".to_string());
            }
            let mut queue = Vec::new();
            for _ in 0..queue_count {
                queue.push(reader.reason()?);
            }
            let failure_count = reader.u32()? as usize;
            if failure_count > 1024 {
                return Err("background state failure cap".to_string());
            }
            let mut failures = Vec::new();
            for _ in 0..failure_count {
                failures.push(reader.u64()?);
            }
            let backoff_until_ms = reader.u64()?;
            let quarantined = reader.bool()?;
            host.tracked.insert(
                id,
                Tracked {
                    manifest_version,
                    kind,
                    enabled,
                    granted,
                    state: HostState::Stopped,
                    generation,
                    listeners,
                    queue,
                    failures,
                    backoff_until_ms,
                    quarantined,
                },
            );
        }
        if reader.pos != bytes.len() {
            return Err("background state trailing bytes".to_string());
        }
        Ok(host)
    }
}

fn validate_kind(manifest_version: u8, kind: &Option<BackgroundKind>) -> Result<(), String> {
    match (manifest_version, kind) {
        (3, Some(BackgroundKind::ServiceWorker { .. })) | (2, Some(_)) | (2 | 3, None) => {
            if manifest_version == 2 && matches!(kind, Some(BackgroundKind::ServiceWorker { .. })) {
                return Err("MV2 background cannot be a service worker".to_string());
            }
            Ok(())
        }
        (3, Some(_)) => Err("MV3 background must be a service worker".to_string()),
        (other, _) => Err(format!("unsupported manifest_version {other}")),
    }
}

fn record_failure(tracked: &mut Tracked, now_ms: u64) {
    tracked
        .failures
        .retain(|t| now_ms.saturating_sub(*t) < FAILURE_WINDOW_MS);
    tracked.failures.push(now_ms);
    let exponent = (tracked.failures.len() as u32).saturating_sub(1).min(16);
    let backoff = BACKOFF_BASE_MS
        .saturating_mul(1u64 << exponent)
        .min(BACKOFF_CAP_MS);
    tracked.backoff_until_ms = now_ms.saturating_add(backoff);
    if tracked.failures.len() >= QUARANTINE_FAILURES {
        tracked.quarantined = true;
    }
}

// ------------------------------------------------------------ encoding

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_str(out: &mut Vec<u8>, value: &str) {
    put_u32(out, value.len() as u32);
    out.extend_from_slice(value.as_bytes());
}
fn put_strs(out: &mut Vec<u8>, values: &[String]) {
    put_u32(out, values.len() as u32);
    for value in values {
        put_str(out, value);
    }
}
fn put_reason(out: &mut Vec<u8>, reason: &WakeReason) {
    match reason {
        WakeReason::Install => out.push(0),
        WakeReason::Update => out.push(1),
        WakeReason::BrowserStartup => out.push(2),
        WakeReason::Event(name) => {
            out.push(3);
            put_str(out, name);
        }
        WakeReason::RuntimeMessage => out.push(4),
        WakeReason::ExternalMessage => out.push(5),
        WakeReason::Alarm(name) => {
            out.push(6);
            put_str(out, name);
        }
        WakeReason::ActionClick => out.push(7),
        WakeReason::ApiCall(name) => {
            out.push(8);
            put_str(out, name);
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, len: usize) -> Result<&[u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| "background state truncated".to_string())?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Result<bool, String> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("background state bad bool {other}")),
        }
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn string(&mut self, cap: usize) -> Result<String, String> {
        let len = self.u32()? as usize;
        if len > cap {
            return Err("background state string over cap".to_string());
        }
        String::from_utf8(self.take(len)?.to_vec())
            .map_err(|_| "background state invalid utf-8".to_string())
    }
    fn strings(&mut self, count_cap: usize, cap: usize) -> Result<Vec<String>, String> {
        let count = self.u32()? as usize;
        if count > count_cap {
            return Err("background state list over cap".to_string());
        }
        (0..count).map(|_| self.string(cap)).collect()
    }
    fn reason(&mut self) -> Result<WakeReason, String> {
        Ok(match self.byte()? {
            0 => WakeReason::Install,
            1 => WakeReason::Update,
            2 => WakeReason::BrowserStartup,
            3 => {
                let name = self.string(128)?;
                if event_permission(&name).is_none() {
                    return Err(format!("background state unknown queued event {name:?}"));
                }
                WakeReason::Event(name)
            }
            4 => WakeReason::RuntimeMessage,
            5 => WakeReason::ExternalMessage,
            6 => WakeReason::Alarm(self.string(256)?),
            7 => WakeReason::ActionClick,
            8 => WakeReason::ApiCall(self.string(128)?),
            other => return Err(format!("background state bad reason tag {other}")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::parse_manifest;

    const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ID_C: &str = "cccccccccccccccccccccccccccccccc";

    fn manifest(json: &str) -> ExtensionManifest {
        let report = parse_manifest(json);
        assert!(
            report.manifest.is_some(),
            "fixture manifest failed: {:?}",
            report.diagnostics
        );
        report.manifest.unwrap()
    }

    fn mv3() -> ExtensionManifest {
        manifest(
            r#"{"manifest_version":3,"name":"X","version":"1","description":"x",
                "background":{"service_worker":"sw.js"},
                "permissions":["alarms","tabs","storage"]}"#,
        )
    }
    fn mv2_event() -> ExtensionManifest {
        manifest(
            r#"{"manifest_version":2,"name":"Y","version":"1","description":"y",
                "background":{"scripts":["bg.js"],"persistent":false},
                "browser_action":{}}"#,
        )
    }
    fn mv2_persistent() -> ExtensionManifest {
        manifest(
            r#"{"manifest_version":2,"name":"Z","version":"1","description":"z",
                "background":{"page":"bg.html","persistent":true}}"#,
        )
    }
    fn listener(event: &str, synchronous: bool) -> BackgroundListener {
        BackgroundListener {
            event: event.to_string(),
            synchronous,
        }
    }
    fn granted() -> Vec<String> {
        vec!["alarms".into(), "tabs".into(), "storage".into()]
    }
    /// Register + install + declare + complete; returns generation.
    fn running(
        host: &mut BackgroundHost,
        id: &str,
        manifest: &ExtensionManifest,
        listeners: &[BackgroundListener],
        now: u64,
    ) -> u64 {
        host.register(id, manifest, &granted(), true).unwrap();
        let WakeOutcome::Started { generation } = host.install(id, now) else {
            panic!("install did not start {id}");
        };
        host.declare_listeners(id, generation, listeners).unwrap();
        let deliveries = host.complete_start(id, generation, true, now).unwrap();
        assert_eq!(deliveries.len(), 1);
        generation
    }

    #[test]
    fn install_wakes_unconditionally_and_flushes_oninstalled() {
        let mut host = BackgroundHost::new();
        host.register(ID_A, &mv3(), &granted(), true).unwrap();
        // No listeners known yet: install still starts the worker.
        let WakeOutcome::Started { generation } = host.install(ID_A, 1_000) else {
            panic!("install must start");
        };
        assert_eq!(generation, 1);
        // Events queue behind the start, in order.
        assert_eq!(
            host.wake(ID_A, WakeReason::Event("tabs.onUpdated".into()), 1_100),
            WakeOutcome::Queued { generation }
        );
        assert_eq!(
            host.wake(ID_A, WakeReason::RuntimeMessage, 1_200),
            WakeOutcome::Queued { generation }
        );
        host.declare_listeners(
            ID_A,
            generation,
            &[
                listener("runtime.onInstalled", true),
                listener("tabs.onUpdated", true),
                // Async onMessage: recorded, cannot wake later.
                listener("runtime.onMessage", false),
            ],
        )
        .unwrap();
        let deliveries = host.complete_start(ID_A, generation, true, 1_300).unwrap();
        assert_eq!(deliveries.len(), 3);
        assert_eq!(deliveries[0].reason, WakeReason::Install);
        assert!(deliveries[0].listener_present);
        assert!(deliveries[1].listener_present);
        // Queued while starting, but no synchronous listener:
        // delivered marked absent, never silently pretended.
        assert!(!deliveries[2].listener_present);
        // Idle out, then the async listener cannot wake it.
        let notices = host.tick(1_300 + IDLE_TIMEOUT_MS);
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].reason, StopReason::IdleTimeout);
        assert_eq!(
            host.wake(ID_A, WakeReason::RuntimeMessage, 40_000),
            WakeOutcome::Skipped(SkipReason::AsyncListenerOnly)
        );
        assert_eq!(
            host.wake(ID_A, WakeReason::Event("cookies.onChanged".into()), 40_000),
            WakeOutcome::Skipped(SkipReason::MissingPermission("cookies".into()))
        );
        assert_eq!(
            host.wake(ID_A, WakeReason::Event("nope.onNope".into()), 40_000),
            WakeOutcome::Skipped(SkipReason::UnknownEvent)
        );
        assert_eq!(
            host.wake(ID_A, WakeReason::Alarm("wake".into()), 40_000),
            WakeOutcome::Skipped(SkipReason::NoListener)
        );
    }

    #[test]
    fn idle_activity_and_max_lifetime() {
        let mut host = BackgroundHost::new();
        let generation = running(
            &mut host,
            ID_A,
            &mv3(),
            &[listener("runtime.onInstalled", true)],
            0,
        );
        // Activity extends idle, repeatedly.
        for step in 1..=9u64 {
            host.activity(ID_A, generation, step * 29_000).unwrap();
            assert!(host.tick(step * 29_000).is_empty());
        }
        // But max lifetime (5 min from start) still terminates.
        let notices = host.tick(MAX_LIFETIME_MS);
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].reason, StopReason::MaxLifetime);
        // Next wake is a fresh generation.
        assert_eq!(
            host.wake(
                ID_A,
                WakeReason::Event("runtime.onInstalled".into()),
                MAX_LIFETIME_MS
            ),
            WakeOutcome::Started { generation: 2 }
        );
        // Start timeout counts as a failure with backoff.
        let notices = host.tick(MAX_LIFETIME_MS + START_TIMEOUT_MS);
        assert_eq!(notices[0].reason, StopReason::StartTimeout);
        let snap = host.snapshot(ID_A).unwrap();
        assert_eq!(snap.failures_in_window, 1);
        assert_eq!(
            snap.backoff_until_ms,
            MAX_LIFETIME_MS + START_TIMEOUT_MS + BACKOFF_BASE_MS
        );
        assert_eq!(
            host.wake(
                ID_A,
                WakeReason::Event("runtime.onInstalled".into()),
                MAX_LIFETIME_MS + START_TIMEOUT_MS
            ),
            WakeOutcome::Skipped(SkipReason::Backoff {
                until_ms: snap.backoff_until_ms
            })
        );
        assert_eq!(host.next_deadline_ms(), None);
    }

    #[test]
    fn persistent_page_starts_with_browser_and_never_idles() {
        let mut host = BackgroundHost::new();
        host.register(ID_A, &mv2_persistent(), &[], true).unwrap();
        host.register(ID_B, &mv3(), &granted(), true).unwrap();
        // B declared onStartup in a previous incarnation.
        let generation_b = {
            let WakeOutcome::Started { generation } = host.install(ID_B, 0) else {
                panic!()
            };
            host.declare_listeners(
                ID_B,
                generation,
                &[
                    listener("runtime.onInstalled", true),
                    listener("runtime.onStartup", true),
                ],
            )
            .unwrap();
            host.complete_start(ID_B, generation, true, 0).unwrap();
            generation
        };
        host.browser_shutdown(1_000);
        let outcomes = host.browser_startup(2_000);
        assert_eq!(outcomes.len(), 2);
        assert!(matches!(outcomes[0].1, WakeOutcome::Started { .. })); // persistent
        assert!(matches!(outcomes[1].1, WakeOutcome::Started { .. })); // onStartup
        let gen_a = match outcomes[0].1 {
            WakeOutcome::Started { generation } => generation,
            _ => unreachable!(),
        };
        host.complete_start(ID_A, gen_a, true, 2_100).unwrap();
        let gen_b2 = match outcomes[1].1 {
            WakeOutcome::Started { generation } => generation,
            _ => unreachable!(),
        };
        assert!(gen_b2 > generation_b);
        host.complete_start(ID_B, gen_b2, true, 2_100).unwrap();
        // Far future: B idles out, persistent A never does.
        let notices = host.tick(10_000_000);
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].extension_id, ID_B);
        assert!(matches!(
            host.snapshot(ID_A).unwrap().state,
            HostState::Running { .. }
        ));
        // Disable stops persistent; enable restarts it.
        assert_eq!(
            host.set_enabled(ID_A, false, 10_000_100),
            WakeOutcome::Skipped(SkipReason::Disabled)
        );
        assert_eq!(host.snapshot(ID_A).unwrap().state, HostState::Stopped);
        assert!(matches!(
            host.set_enabled(ID_A, true, 10_000_200),
            WakeOutcome::Started { .. }
        ));
    }

    #[test]
    fn crash_backoff_quarantine_and_reset() {
        let mut host = BackgroundHost::new();
        let mut now = 0u64;
        let mut generation = running(
            &mut host,
            ID_A,
            &mv3(),
            &[listener("runtime.onInstalled", true)],
            now,
        );
        for failure in 1..=QUARANTINE_FAILURES {
            host.crash(ID_A, generation, now).unwrap();
            let snap = host.snapshot(ID_A).unwrap();
            assert_eq!(snap.failures_in_window, failure);
            let expected_backoff = (BACKOFF_BASE_MS << (failure - 1)).min(BACKOFF_CAP_MS);
            assert_eq!(snap.backoff_until_ms, now + expected_backoff);
            now = snap.backoff_until_ms;
            if failure < QUARANTINE_FAILURES {
                let WakeOutcome::Started { generation: next } =
                    host.wake(ID_A, WakeReason::Event("runtime.onInstalled".into()), now)
                else {
                    panic!("wake after backoff must start");
                };
                generation = next;
                host.complete_start(ID_A, generation, true, now).unwrap();
            }
        }
        assert!(host.snapshot(ID_A).unwrap().quarantined);
        assert_eq!(
            host.wake(ID_A, WakeReason::Install, now + 10_000_000),
            WakeOutcome::Skipped(SkipReason::Quarantined)
        );
        // Manual reset lifts quarantine; update also would.
        assert!(host.reset_failures(ID_A));
        assert!(matches!(
            host.wake(
                ID_A,
                WakeReason::Event("runtime.onInstalled".into()),
                now + 10_000_000
            ),
            WakeOutcome::Started { .. }
        ));
    }

    #[test]
    fn stale_generation_refused_everywhere() {
        let mut host = BackgroundHost::new();
        let generation = running(
            &mut host,
            ID_A,
            &mv3(),
            &[listener("runtime.onInstalled", true)],
            0,
        );
        host.stop(ID_A, 100).unwrap();
        let WakeOutcome::Started { generation: next } =
            host.wake(ID_A, WakeReason::Event("runtime.onInstalled".into()), 200)
        else {
            panic!()
        };
        assert!(next > generation);
        // Old incarnation reporting late must not affect the new one.
        assert!(host.complete_start(ID_A, generation, true, 300).is_err());
        assert!(host
            .declare_listeners(ID_A, generation, &[listener("tabs.onUpdated", true)])
            .is_err());
        assert!(host.crash(ID_A, generation, 300).is_err());
        assert!(host.activity(ID_A, generation, 300).is_err());
        host.complete_start(ID_A, next, true, 400).unwrap();
        assert!(matches!(
            host.snapshot(ID_A).unwrap().state,
            HostState::Running { generation: g, .. } if g == next
        ));
        // Clock regression refuses and mutates nothing.
        assert_eq!(
            host.wake(ID_A, WakeReason::RuntimeMessage, 399),
            WakeOutcome::Skipped(SkipReason::ClockRegression)
        );
        assert!(host.tick(399).is_empty());
    }

    #[test]
    fn dispatch_names_every_skip_in_id_order() {
        let mut host = BackgroundHost::new();
        running(
            &mut host,
            ID_C,
            &mv2_event(),
            &[
                listener("runtime.onInstalled", true),
                listener("browserAction.onClicked", true),
            ],
            0,
        );
        running(
            &mut host,
            ID_A,
            &mv3(),
            &[
                listener("runtime.onInstalled", true),
                listener("tabs.onUpdated", true),
                listener("action.onClicked", true),
            ],
            0,
        );
        // B: no background at all.
        let no_bg =
            manifest(r#"{"manifest_version":3,"name":"N","version":"1","description":"n"}"#);
        host.register(ID_B, &no_bg, &[], true).unwrap();
        host.tick(IDLE_TIMEOUT_MS + 1);
        let outcomes = host.dispatch_event("tabs.onUpdated", IDLE_TIMEOUT_MS + 2);
        assert_eq!(outcomes.len(), 3);
        assert_eq!(outcomes[0].0, ID_A);
        let WakeOutcome::Started { generation: gen_a } = outcomes[0].1 else {
            panic!("A must start on tabs.onUpdated");
        };
        host.complete_start(ID_A, gen_a, true, IDLE_TIMEOUT_MS + 2)
            .unwrap();
        assert_eq!(
            outcomes[1],
            (
                ID_B.to_string(),
                WakeOutcome::Skipped(SkipReason::NoBackground)
            )
        );
        // C declared no tabs listener.
        assert_eq!(
            outcomes[2],
            (
                ID_C.to_string(),
                WakeOutcome::Skipped(SkipReason::NoListener)
            )
        );
        // Action click wakes MV2 via its browserAction alias.
        let WakeOutcome::Started { generation: gen_c } =
            host.wake(ID_C, WakeReason::ActionClick, IDLE_TIMEOUT_MS + 3)
        else {
            panic!("C must start on action click");
        };
        host.complete_start(ID_C, gen_c, true, IDLE_TIMEOUT_MS + 3)
            .unwrap();
        // ApiCall cannot conjure a stopped worker.
        host.tick(IDLE_TIMEOUT_MS * 3 + 2_000);
        assert_eq!(
            host.wake(
                ID_A,
                WakeReason::ApiCall("storage.local.get".into()),
                IDLE_TIMEOUT_MS * 3 + 2_000
            ),
            WakeOutcome::Skipped(SkipReason::NoListener)
        );
    }

    #[test]
    fn update_clears_listeners_quarantine_and_wakes() {
        let mut host = BackgroundHost::new();
        let generation = running(
            &mut host,
            ID_A,
            &mv3(),
            &[listener("tabs.onUpdated", true)],
            0,
        );
        host.crash(ID_A, generation, 10).unwrap();
        let outcome = host.update(ID_A, &mv3(), &granted(), 20).unwrap();
        // Update bypasses backoff (new code) and starts.
        let WakeOutcome::Started { generation: next } = outcome else {
            panic!("update must start, got {outcome:?}");
        };
        assert!(next > generation);
        let snap = host.snapshot(ID_A).unwrap();
        assert!(snap.listeners.is_empty());
        assert_eq!(snap.failures_in_window, 0);
        assert!(!snap.quarantined);
        host.declare_listeners(ID_A, next, &[listener("runtime.onInstalled", true)])
            .unwrap();
        let deliveries = host.complete_start(ID_A, next, true, 30).unwrap();
        assert_eq!(deliveries[0].reason, WakeReason::Update);
        assert!(deliveries[0].listener_present);
        // Update that drops the background: named skip, tracked.
        let no_bg =
            manifest(r#"{"manifest_version":3,"name":"N","version":"2","description":"n"}"#);
        assert_eq!(
            host.update(ID_A, &no_bg, &[], 40).unwrap(),
            WakeOutcome::Skipped(SkipReason::NoBackground)
        );
        assert!(host.uninstall(ID_A));
        assert!(!host.uninstall(ID_A));
        assert_eq!(
            host.wake(ID_A, WakeReason::Install, 50),
            WakeOutcome::Skipped(SkipReason::UnknownExtension)
        );
    }

    #[test]
    fn registration_and_listener_validation() {
        let mut host = BackgroundHost::new();
        assert!(host.register("short", &mv3(), &[], true).is_err());
        assert!(host.register(ID_A, &mv3(), &granted(), true).is_ok());
        assert!(host.register(ID_A, &mv3(), &granted(), true).is_err());
        // MV/background mismatch constructed by hand (parser
        // would refuse; the host re-validates anyway).
        let mut bad = mv3();
        bad.background = Some(Background::Scripts {
            paths: vec!["bg.js".into()],
            persistent: false,
        });
        assert!(host.register(ID_B, &bad, &[], true).is_err());
        let WakeOutcome::Started { generation } = host.install(ID_A, 0) else {
            panic!()
        };
        // Unknown + duplicate listeners refuse the whole batch.
        assert!(host
            .declare_listeners(ID_A, generation, &[listener("nope.onNope", true)])
            .is_err());
        assert!(host
            .declare_listeners(
                ID_A,
                generation,
                &[
                    listener("tabs.onUpdated", true),
                    listener("tabs.onUpdated", false),
                ],
            )
            .is_err());
        assert!(host.snapshot(ID_A).unwrap().listeners.is_empty());
        // Warnings name async + ungranted-permission listeners.
        let warnings = host
            .declare_listeners(
                ID_A,
                generation,
                &[
                    listener("cookies.onChanged", true),
                    listener("runtime.onMessage", false),
                ],
            )
            .unwrap();
        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].contains("cookies"));
        assert!(warnings[1].contains("asynchronously"));
    }

    #[test]
    fn queue_cap_and_failed_start_drops_queue() {
        let mut host = BackgroundHost::new();
        host.register(ID_A, &mv3(), &granted(), true).unwrap();
        let WakeOutcome::Started { generation } = host.install(ID_A, 0) else {
            panic!()
        };
        for _ in 0..MAX_QUEUED_DELIVERIES - 1 {
            assert!(matches!(
                host.wake(ID_A, WakeReason::RuntimeMessage, 1),
                WakeOutcome::Queued { .. }
            ));
        }
        assert_eq!(
            host.wake(ID_A, WakeReason::RuntimeMessage, 2),
            WakeOutcome::Skipped(SkipReason::QueueFull)
        );
        let deliveries = host.complete_start(ID_A, generation, false, 3).unwrap();
        assert!(deliveries.is_empty());
        let snap = host.snapshot(ID_A).unwrap();
        assert_eq!(snap.queued_deliveries, 0);
        assert_eq!(snap.failures_in_window, 1);
    }

    #[test]
    fn persistence_round_trip_and_tamper_refusal() {
        let mut host = BackgroundHost::new();
        let generation = running(
            &mut host,
            ID_A,
            &mv3(),
            &[
                listener("runtime.onInstalled", true),
                listener("runtime.onStartup", true),
                listener("alarms.onAlarm", true),
            ],
            1_000,
        );
        host.register(ID_B, &mv2_persistent(), &[], false).unwrap();
        host.crash(ID_A, generation, 2_000).unwrap();
        let bytes = host.encode_state();
        let mut restored = BackgroundHost::decode_state(&bytes).unwrap();
        let snap = restored.snapshot(ID_A).unwrap();
        assert_eq!(snap.state, HostState::Stopped);
        assert_eq!(snap.generation, generation);
        assert_eq!(snap.listeners.len(), 3);
        assert_eq!(snap.failures_in_window, 1);
        assert_eq!(snap.backoff_until_ms, 2_000 + BACKOFF_BASE_MS);
        assert!(!restored.snapshot(ID_B).unwrap().enabled);
        // Backoff still enforced after restore; then alarm wakes.
        assert!(matches!(
            restored.wake(ID_A, WakeReason::Alarm("x".into()), 2_500),
            WakeOutcome::Skipped(SkipReason::Backoff { .. })
        ));
        assert!(matches!(
            restored.wake(ID_A, WakeReason::Alarm("x".into()), 3_000),
            WakeOutcome::Started { .. }
        ));
        // Tamper: truncation, trailing bytes, bad magic, and
        // single-byte mutations never panic and (except for
        // inert payload bytes) refuse.
        assert!(BackgroundHost::decode_state(&bytes[..bytes.len() - 1]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(BackgroundHost::decode_state(&trailing).is_err());
        assert!(BackgroundHost::decode_state(b"XXXXX").is_err());
        assert!(BackgroundHost::decode_state(&[]).is_err());
        for pos in (0..bytes.len()).step_by(7) {
            let mut mutated = bytes.clone();
            mutated[pos] ^= 0xff;
            let _ = BackgroundHost::decode_state(&mutated); // never panics
        }
    }

    #[test]
    fn seeded_invariant_sweep() {
        // Deterministic LCG driving random lifecycle operations;
        // invariants checked after every step.
        let mut host = BackgroundHost::new();
        host.register(ID_A, &mv3(), &granted(), true).unwrap();
        host.register(ID_B, &mv2_event(), &granted(), true).unwrap();
        host.register(ID_C, &mv2_persistent(), &granted(), true)
            .unwrap();
        let ids = [ID_A, ID_B, ID_C];
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u32
        };
        let mut now = 0u64;
        let mut last_generation = [0u64; 3];
        for _ in 0..2_000 {
            now += (next() % 40_000) as u64;
            let idx = (next() % 3) as usize;
            let id = ids[idx];
            match next() % 8 {
                0 => {
                    let _ = host.wake(id, WakeReason::Install, now);
                }
                1 => {
                    let _ = host.dispatch_event("tabs.onUpdated", now);
                }
                2 => {
                    if let Some(snap) = host.snapshot(id) {
                        if let HostState::Starting { generation, .. } = snap.state {
                            let _ = host.declare_listeners(
                                id,
                                generation,
                                &[
                                    listener("runtime.onInstalled", true),
                                    listener("tabs.onUpdated", true),
                                    listener("runtime.onStartup", true),
                                ],
                            );
                            let _ = host.complete_start(id, generation, next() % 4 != 0, now);
                        }
                    }
                }
                3 => {
                    let _ = host.tick(now);
                }
                4 => {
                    if let Some(snap) = host.snapshot(id) {
                        let generation = match snap.state {
                            HostState::Starting { generation, .. }
                            | HostState::Running { generation, .. } => Some(generation),
                            HostState::Stopped => None,
                        };
                        if let Some(generation) = generation {
                            if next() % 2 == 0 {
                                let _ = host.crash(id, generation, now);
                            } else {
                                let _ = host.activity(id, generation, now);
                            }
                        }
                    }
                }
                5 => {
                    let _ = host.set_enabled(id, next() % 2 == 0, now);
                }
                6 => {
                    let _ = host.browser_startup(now);
                }
                _ => {
                    let _ = host.reset_failures(id);
                }
            }
            for (i, id) in ids.iter().enumerate() {
                let snap = host.snapshot(id).unwrap();
                assert!(
                    snap.generation >= last_generation[i],
                    "generation regressed"
                );
                last_generation[i] = snap.generation;
                assert!(snap.queued_deliveries <= MAX_QUEUED_DELIVERIES);
                if !snap.enabled {
                    assert_eq!(snap.state, HostState::Stopped, "disabled but running");
                }
                if snap.quarantined {
                    assert!(
                        !matches!(snap.state, HostState::Starting { .. }),
                        "quarantined context starting"
                    );
                }
                if let HostState::Running { generation, .. }
                | HostState::Starting { generation, .. } = snap.state
                {
                    assert_eq!(generation, snap.generation);
                    assert!(snap.kind.is_some());
                }
            }
            // State always round-trips.
            let bytes = host.encode_state();
            assert!(BackgroundHost::decode_state(&bytes).is_ok());
        }
    }
}
